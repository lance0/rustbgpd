//! Daemon shutdown toward a receiver the owed-row cap evicted: no cursor is
//! left to read and the recovery resync will not run, so the close flush
//! compares what the receiver was sent with what it should hold.

use std::collections::BTreeSet;

use super::flowspec_cursor::{FAMILIES as FLOWSPEC, rule, send};
use super::*;
use crate::outbound_credit::OutboundCharge;

const L4: (Afi, Safi) = (Afi::Ipv4, Safi::LabeledUnicast);
const L6: (Afi, Safi) = (Afi::Ipv6, Safi::LabeledUnicast);
const V6: (Afi, Safi) = (Afi::Ipv6, Safi::Unicast);
const P4: (Afi, Safi) = (Afi::Ipv4, Safi::MplsVpn);
const P6: (Afi, Safi) = (Afi::Ipv6, Safi::MplsVpn);
const CREDIT: usize = 8;
/// Changed while the receiver is owed: 0 withdrawn first, 1 withdrawn once
/// the cursor has started, 2 announced again with new attributes.
const CHANGED: u16 = 3;

/// Announce `announced` with attributes `variant` and withdraw `withdrawn`.
fn change(
    manager: &mut RibManager,
    family: (Afi, Safi),
    announced: impl IntoIterator<Item = u16>,
    withdrawn: impl IntoIterator<Item = u16>,
    variant: u32,
) {
    if OwedFamily::of(family).unwrap().is_flowspec() {
        let announced = announced
            .into_iter()
            .map(|index| rule(family, u32::from(index), variant))
            .collect();
        let withdrawn = withdrawn
            .into_iter()
            .map(|index| rule(family, u32::from(index), 0).selection_key())
            .collect();
        send(manager, announced, withdrawn);
    } else if family.0 == Afi::BgpLs {
        let row = |i| bgpls_cursor::object(family, u32::from(i), variant);
        bgpls_cursor::send(
            manager,
            announced.into_iter().map(row).collect(),
            withdrawn.into_iter().map(|i| row(i).key()).collect(),
        );
    } else {
        let rows = |keys: Vec<u16>| keys.into_iter().map(|key| (key, 0)).collect::<Vec<_>>();
        typed_received(
            manager,
            family,
            &rows(announced.into_iter().collect()),
            &rows(withdrawn.into_iter().collect()),
            variant,
        );
    }
}

/// A key as the assertions compare it, whatever its family.
fn name(family: (Afi, Safi), index: u16) -> String {
    if OwedFamily::of(family).unwrap().is_flowspec() {
        format!("{:?}", rule(family, u32::from(index), 0).selection_key())
    } else if family.0 == Afi::BgpLs {
        format!(
            "{:?}",
            bgpls_cursor::object(family, u32::from(index), 0).key()
        )
    } else {
        format!("{:?}", typed_key(family, index))
    }
}

/// The keys `updates` announce and withdraw.
fn sent(updates: &[OutboundRouteUpdate]) -> (Vec<String>, Vec<String>) {
    use super::super::super::outbound_owing::OwedKey;
    let (rules_announced, rules_withdrawn) = flowspec_sent(updates);
    let mut announced: Vec<_> = rules_announced
        .iter()
        .map(|key| format!("{key:?}"))
        .collect();
    let mut withdrawn: Vec<_> = rules_withdrawn
        .iter()
        .map(|key| format!("{key:?}"))
        .collect();
    let typed = |list: &mut Vec<String>, key: OwedKey| list.push(format!("{key:?}"));
    for update in updates {
        for route in &update.bgpls_announce {
            announced.push(format!("{:?}", route.key()));
        }
        for key in &update.bgpls_withdraw {
            withdrawn.push(format!("{key:?}"));
        }
        for route in update.announce.iter() {
            typed(&mut announced, OwedKey::Unicast(route.prefix));
        }
        for route in update.evpn_announce.iter() {
            typed(&mut announced, OwedKey::Evpn(route.key()));
        }
        for route in update.vpn_announce.iter() {
            typed(&mut announced, OwedKey::Vpn(route.nlri.key()));
        }
        for route in &update.labeled_announce {
            typed(&mut announced, OwedKey::Labeled(route.nlri.key()));
        }
        for (prefix, _) in update.unicast_withdrawals() {
            typed(&mut withdrawn, OwedKey::Unicast(*prefix));
        }
        for key in &update.evpn_withdraw {
            typed(&mut withdrawn, OwedKey::Evpn(*key));
        }
        for key in &update.vpn_withdraw {
            typed(&mut withdrawn, OwedKey::Vpn(key.nlri_key));
        }
        for key in &update.labeled_withdraw {
            typed(&mut withdrawn, OwedKey::Labeled(key.prefix));
        }
    }
    (announced, withdrawn)
}

struct Stalled {
    peer: PeerId,
    rx: mpsc::Receiver<OutboundRouteUpdate>,
    _charge: OutboundCharge,
}

/// `receivers` that were sent keys `0..held` of `family` and then read
/// nothing, with keys 0 to 2 changed since ([`CHANGED`]).
fn stalled(
    manager: RibManager,
    family: (Afi, Safi),
    receivers: u8,
    held: u16,
) -> (RibManager, Vec<Stalled>) {
    stalled_after_shrink(manager, family, receivers, held, held)
}

/// [`stalled`], after a table of `grown` keys shrank to `held`.
fn stalled_after_shrink(
    mut manager: RibManager,
    family: (Afi, Safi),
    receivers: u8,
    grown: u16,
    held: u16,
) -> (RibManager, Vec<Stalled>) {
    assert!(held >= CHANGED);
    let families = if family == V4 {
        vec![V4]
    } else {
        vec![V4, family]
    };
    std::mem::forget(up(&mut manager, peer_v4(SOURCE), families.clone()));
    let mut outputs: Vec<_> = (1..=receivers)
        .map(|host| {
            let peer = peer_v4(Ipv4Addr::new(10, 0, 61, host));
            let mut rx = up(&mut manager, peer, families.clone());
            send_all(&mut rx);
            (peer, rx)
        })
        .collect();
    let chunks = |keys: std::ops::Range<u16>| {
        let end = keys.end;
        keys.step_by(CHUNK_ROWS)
            .map(move |start| start..end.min(start + u16::try_from(CHUNK_ROWS).unwrap()))
    };
    for keys in chunks(0..grown) {
        change(&mut manager, family, keys, [], 0);
    }
    let receivers = outputs
        .drain(..)
        .map(|(peer, mut rx)| {
            // A refused tail of the first table drains as credit returns.
            let mut rows = 0;
            for _ in 0..usize::from(grown) {
                rows += sent(&send_all(&mut rx)).0.len();
                if rows == usize::from(grown) {
                    break;
                }
                manager.resync_dirty_peers_bounded();
            }
            assert_eq!(rows, usize::from(grown), "{family:?}: the first table");
            for keys in chunks(held..grown) {
                change(&mut manager, family, [], keys, 0);
                send_all(&mut rx);
            }
            let credit = manager.outbound_credit_handle(peer);
            let charge = OutboundCharge::new(&credit, manager.outbound_row_credit());
            Stalled {
                peer,
                rx,
                _charge: charge,
            }
        })
        .collect();
    change(&mut manager, family, [2], [0], 7);
    (manager, receivers)
}

/// Rotate fresh keys through the table until the list cap evicts every one
/// of `receivers`. No tick runs, so nothing recovers.
fn evict(manager: &mut RibManager, family: (Afi, Safi), receivers: &mut [Stalled]) {
    for round in 0..400u16 {
        let base = 20_000 + round * 64;
        let gone = (base - 64..base).filter(|_| round != 0);
        change(manager, family, base..base + 64, gone, 0);
        if round == 30 {
            change(manager, family, [], [1], 0);
        }
        if receivers
            .iter()
            .all(|receiver| manager.owed_row_evicted.contains(&receiver.peer))
        {
            assert!(round > 30, "{family:?}: evicted after the last change");
            for receiver in receivers {
                assert!(
                    held(&mut receiver.rx).is_empty(),
                    "{family:?}: nothing sent"
                );
            }
            return;
        }
    }
    panic!("{family:?}: never evicted");
}

fn grouping(grouped: bool) -> RibManager {
    let mut manager = manager(CREDIT);
    manager.test_force_ungrouped = !grouped;
    manager
}

/// `BeginClose` sends an evicted receiver exactly the two withdrawals it is
/// owed: no announcement, nothing it still should hold, and nothing it was
/// never sent. A family's keyed set covers the first change at most, so the
/// withdrawal behind the cursor is lost without the sent-row pass.
fn assert_close_withdraws(grouped: bool, families: &[(Afi, Safi)]) {
    for &family in families {
        let case = format!("{family:?} grouped={grouped}");
        let (mut manager, mut receivers) = stalled(grouping(grouped), family, 1, 10);
        evict(&mut manager, family, &mut receivers);
        let Stalled { peer, rx, .. } = &mut receivers[0];
        assert_eq!(manager.grouped_member_of(*peer).is_some(), grouped);
        assert_eq!(manager.dirty_peers.contains(peer), !grouped, "{case}");
        let fallbacks = owing_fallbacks(&manager);
        manager.handle_update(RibUpdate::test_begin_close());
        let updates = send_all(rx);
        let (announced, withdrawn) = sent(&updates);
        assert_eq!(announced, Vec::<String>::new(), "{case}");
        assert_eq!(
            withdrawn.iter().cloned().collect::<BTreeSet<_>>(),
            BTreeSet::from([name(family, 0), name(family, 1)]),
            "{case}"
        );
        assert_eq!(withdrawn.len(), 2, "{case}: each once");
        assert!(
            updates.iter().all(|update| update.end_of_rib.is_empty()),
            "{case}: no marker ahead of the announcements still owed"
        );
        assert_eq!(owing_fallbacks(&manager), fallbacks, "{case}");
    }
}

#[test]
fn begin_close_withdraws_flowspec_owed_to_an_evicted_group_member() {
    assert_close_withdraws(true, &FLOWSPEC);
}

#[test]
fn begin_close_withdraws_flowspec_owed_to_an_evicted_ungrouped_receiver() {
    assert_close_withdraws(false, &FLOWSPEC);
}

#[test]
fn begin_close_withdraws_bgpls_owed_to_an_evicted_receiver() {
    for grouped in [true, false] {
        assert_close_withdraws(
            grouped,
            &[(Afi::BgpLs, Safi::BgpLs), (Afi::BgpLs, Safi::BgpLsVpn)],
        );
    }
}

#[test]
fn begin_close_withdraws_unicast_owed_to_an_evicted_receiver() {
    assert_close_withdraws(false, &[V4, V6]);
}

#[test]
fn begin_close_withdraws_labeled_unicast_owed_to_an_evicted_receiver() {
    assert_close_withdraws(true, &[L4, L6]);
    assert_close_withdraws(false, &[L4, L6]);
}

#[test]
fn begin_close_withdraws_vpn_routes_owed_to_an_evicted_receiver() {
    assert_close_withdraws(false, &[P4, P6]);
}

#[test]
fn begin_close_withdraws_evpn_routes_owed_to_an_evicted_receiver() {
    assert_close_withdraws(true, &[EVPN]);
    assert_close_withdraws(false, &[EVPN]);
}

/// Rows drains and flushes have read so far.
fn rows_read(manager: &RibManager) -> usize {
    manager.adj_rib_out_commit_stats.owed_drain_rows_read
}

/// What `BeginClose` withdraws from the first of `receivers`.
fn close_withdraws(manager: &mut RibManager, receivers: &mut [Stalled]) -> BTreeSet<String> {
    manager.handle_update(RibUpdate::test_begin_close());
    let (announced, withdrawn) = sent(&send_all(&mut receivers[0].rx));
    assert_eq!(announced, Vec::<String>::new());
    withdrawn.into_iter().collect()
}

fn both(family: (Afi, Safi)) -> BTreeSet<String> {
    BTreeSet::from([name(family, 0), name(family, 1)])
}

/// A clean receiver that kept its cursor is flushed from its debt alone:
/// the rows it holds are not read.
#[test]
fn begin_close_reads_only_the_debt_of_a_receiver_that_kept_its_cursor() {
    for family in [FLOWSPEC[0], L4, EVPN] {
        let (mut manager, mut receivers) = stalled(grouping(true), family, 1, 200);
        change(&mut manager, family, [], [1], 0);
        assert!(manager.owed_row_evicted.is_empty());
        let read = rows_read(&manager);
        let withdrawn = close_withdraws(&mut manager, &mut receivers);
        assert_eq!(withdrawn, both(family), "{family:?}");
        assert_eq!(
            rows_read(&manager) - read,
            usize::from(CHANGED),
            "{family:?}"
        );
    }
}

/// A receiver sent more rows than the list slack: every `FlowSpec` rule is
/// still compared; a table of any other family is not read.
#[test]
fn begin_close_compares_large_flowspec_tables_and_skips_other_large_tables() {
    const ROWS: u16 = 4_097;
    for (family, read_whole) in [
        (FLOWSPEC[0], true),
        (V4, false),
        (L4, false),
        (P4, false),
        (EVPN, false),
    ] {
        let mut manager = manager(1 << 14);
        manager.test_force_ungrouped = true;
        let (mut manager, mut receivers) = stalled(manager, family, 1, ROWS);
        // Rows it holds have to change to outgrow a large family's keyed set.
        change(&mut manager, family, CHANGED..ROWS, [], 8);
        evict(&mut manager, family, &mut receivers);
        let read = rows_read(&manager);
        let withdrawn = close_withdraws(&mut manager, &mut receivers);
        let (expected, rows) = if read_whole {
            (both(family), usize::from(ROWS))
        } else {
            (BTreeSet::new(), 0)
        };
        assert_eq!(withdrawn, expected, "{family:?}");
        assert_eq!(rows_read(&manager) - read, rows, "{family:?}");
    }
}

/// While a selection hold covers a family its Loc-RIB does not say what a
/// receiver should lose, so an evicted receiver's rows of it stay. `FlowSpec`
/// rules are withdrawn inside a hold, as they are by any drain.
#[test]
fn begin_close_inside_a_selection_hold_withdraws_only_flowspec() {
    for family in [FLOWSPEC[0], V4, L4, P4, EVPN] {
        let manager = deferral_manager(vec![family], CREDIT);
        let (mut manager, mut receivers) = stalled(manager, family, 1, 10);
        evict(&mut manager, family, &mut receivers);
        let waiter = Ipv4Addr::new(192, 0, 2, 83);
        std::mem::forget(connect_families(&mut manager, waiter, vec![family], true));
        assert!(manager.selection_deferred(family), "{family:?}");
        let expected = if family == FLOWSPEC[0] {
            both(family)
        } else {
            BTreeSet::new()
        };
        let withdrawn = close_withdraws(&mut manager, &mut receivers);
        assert_eq!(withdrawn, expected, "{family:?}");
    }
}

/// A unicast release still publishing its batches: a unicast row without a
/// winner may only be waiting for its batch and stays, while the receiver's
/// withdrawals of any other family go.
#[test]
fn begin_close_during_a_unicast_release_withdraws_all_but_unicast() {
    for (family, expected) in [
        (V4, BTreeSet::new()),
        (FLOWSPEC[0], both(FLOWSPEC[0])),
        (L4, both(L4)),
        (P4, both(P4)),
        (EVPN, both(EVPN)),
    ] {
        let (mut manager, mut receivers) = stalled(grouping(false), family, 1, 10);
        evict(&mut manager, family, &mut receivers);
        manager.release_readiness_count = Some(manager.loc_rib.total_best_routes());
        manager.set_owed_release_open(V4, true);
        assert!(manager.selection_release_resync_pending(receivers[0].peer));
        let withdrawn = close_withdraws(&mut manager, &mut receivers);
        assert_eq!(withdrawn, expected, "{family:?}");
    }
}

/// A full channel refuses the flush and leaves the receiver as it was: the
/// refusal is counted as any other, and with room again the same
/// withdrawals go. A closed channel drops the receiver's eviction.
#[test]
fn begin_close_toward_a_full_or_closed_channel_changes_nothing_sent() {
    for grouped in [true, false] {
        let family = FLOWSPEC[0];
        let (mut manager, mut receivers) = stalled(grouping(grouped), family, 2, 10);
        evict(&mut manager, family, &mut receivers);
        let mut gone = receivers.pop().unwrap();
        // Full as well: a session that is gone is not one more refusal.
        let gone_sender = manager.outbound_peers[&gone.peer].clone();
        let _gone_permits: Vec<_> = gone_sender
            .try_reserve_many(gone_sender.capacity())
            .unwrap()
            .collect();
        gone.rx.close();
        let peer = receivers[0].peer;
        let sender = manager.outbound_peers[&peer].clone();
        let permits: Vec<_> = sender
            .try_reserve_many(sender.capacity())
            .unwrap()
            .collect();
        assert_eq!(close_withdraws(&mut manager, &mut receivers), [].into());
        assert_eq!(manager.adj_ribs_out[&peer].flowspec_len(), 10);
        assert!(manager.owed_row_evicted.contains(&peer));
        assert!(!manager.owed_row_evicted.contains(&gone.peer));
        assert!(!manager.dirty_peers.contains(&gone.peer));
        drop(permits);
        assert_eq!(
            close_withdraws(&mut manager, &mut receivers),
            both(family),
            "grouped={grouped}"
        );
        assert_eq!(manager.adj_ribs_out[&peer].flowspec_len(), 8);
    }
}

/// Work count: the flush reads each evicted member's own rows once, so it
/// grows with members times the rules each was sent.
#[test]
fn begin_close_reads_each_evicted_members_rules_once() {
    const RULES: u16 = 1_024;
    for receivers in [8u8, 32] {
        let family = FLOWSPEC[0];
        let mut manager = manager(1 << 14);
        manager.test_force_ungrouped = false;
        let (mut manager, mut stalled) = stalled(manager, family, receivers, RULES);
        let group = manager.grouped_member_of(stalled[0].peer);
        assert!(group.is_some());
        for receiver in &stalled {
            assert_eq!(manager.grouped_member_of(receiver.peer), group);
        }
        evict(&mut manager, family, &mut stalled);
        let read = rows_read(&manager);
        manager.handle_update(RibUpdate::test_begin_close());
        for receiver in &mut stalled {
            let (_, withdrawn) = sent(&send_all(&mut receiver.rx));
            assert_eq!(withdrawn.into_iter().collect::<BTreeSet<_>>(), both(family));
        }
        assert_eq!(
            rows_read(&manager) - read,
            usize::from(receivers) * usize::from(RULES),
            "{receivers} evicted members"
        );
    }
}

/// [`evicted_holding`] five rows of each family.
fn evicted_owing_two(
    manager: RibManager,
    rotated: (Afi, Safi),
    other: (Afi, Safi),
) -> (RibManager, Vec<Stalled>) {
    evicted_holding(manager, rotated, other, 5)
}

/// One ungrouped receiver that was sent keys `0..5` of `rotated` and
/// `0..held` of `other`, owes a withdrawal of each, and was evicted from
/// `rotated`.
fn evicted_holding(
    mut manager: RibManager,
    rotated: (Afi, Safi),
    other: (Afi, Safi),
    held: u16,
) -> (RibManager, Vec<Stalled>) {
    manager.test_force_ungrouped = true;
    let mut families = vec![rotated, other];
    if !families.contains(&V4) {
        families.push(V4);
    }
    std::mem::forget(up(&mut manager, peer_v4(SOURCE), families.clone()));
    let peer = peer_v4(Ipv4Addr::new(10, 0, 61, 1));
    let mut rx = up(&mut manager, peer, families);
    for (family, held) in [(rotated, 5), (other, held)] {
        for start in (0..held).step_by(CHUNK_ROWS) {
            let end = held.min(start + u16::try_from(CHUNK_ROWS).unwrap());
            change(&mut manager, family, start..end, [], 0);
        }
        let mut rows = sent(&send_all(&mut rx)).0.len();
        // A refused tail drains as credit returns.
        while rows < usize::from(held) && manager.resync_tick_pending() {
            manager.resync_dirty_peers_bounded();
            rows += sent(&send_all(&mut rx)).0.len();
        }
        assert_eq!(rows, usize::from(held), "{family:?}");
    }
    let credit = manager.outbound_credit_handle(peer);
    let charge = OutboundCharge::new(&credit, manager.outbound_row_credit());
    for family in [other, rotated] {
        change(&mut manager, family, [], [0], 0);
    }
    let mut receivers = vec![Stalled {
        peer,
        rx,
        _charge: charge,
    }];
    evict(&mut manager, rotated, &mut receivers);
    (manager, receivers)
}

/// A clean group member keeps its record after EVPN eviction. Changes
/// after eviction must still reach the close flush, even after promotion
/// to dirty (when a new withdrawal no longer enters the record).
#[test]
fn begin_close_checks_flowspec_debt_after_evpn_eviction() {
    for (rows, dirty, withdraw) in [
        (32, false, true),
        (32, true, true),
        (32, false, false),
        (128, false, false),
    ] {
        let mut manager = grouping(true);
        let family = FLOWSPEC[0];
        let families = vec![V4, EVPN, family];
        let _source = up(&mut manager, peer_v4(SOURCE), families.clone());
        let peer = peer_v4(Ipv4Addr::new(10, 0, 61, 1));
        let mut rx = up(&mut manager, peer, families);
        send_all(&mut rx);
        for index in 0..rows {
            change(&mut manager, family, [index], [], 0);
            assert_eq!(sent(&send_all(&mut rx)).0, [name(family, index)]);
        }
        change(&mut manager, EVPN, 0..4, [], 0);
        assert_eq!(sent(&send_all(&mut rx)).0.len(), 4);
        let credit = manager.outbound_credit_handle(peer);
        let mut receivers = [Stalled {
            peer,
            rx,
            _charge: OutboundCharge::new(&credit, manager.outbound_row_credit()),
        }];
        change(&mut manager, EVPN, [], [0], 0);
        evict(&mut manager, EVPN, &mut receivers);
        assert!(manager.grouped_member_of(peer).is_some());
        assert!(!manager.dirty_peers.contains(&peer));
        assert!(manager.owing(peer).is_some());
        if dirty {
            manager.mark_outbound_dirty(peer);
        }
        let mut expected = both(EVPN);
        if withdraw {
            let sender = manager.outbound_peers[&peer].clone();
            let _slots: Vec<_> = sender
                .try_reserve_many(sender.capacity())
                .unwrap()
                .collect();
            change(&mut manager, family, [], [0], 0);
            expected.insert(name(family, 0));
        }
        assert_eq!(manager.owes(peer, family), withdraw && !dirty);
        assert!(receivers[0].rx.is_empty());
        let (walked, withdrawn) = close_walk(&mut manager, &mut receivers);
        assert_eq!(withdrawn, expected, "dirty={dirty} withdraw={withdraw}");
        assert_eq!(walked, 4 + if withdraw { usize::from(rows) } else { 0 });
    }
}

/// No peer owes a withdrawal. Even with other families and other rules
/// in the Loc-RIB, each dirty peer compares only its own sent rules once.
#[test]
fn begin_close_walks_only_each_dirty_peers_sent_rules() {
    for (peers, rows) in [(8, 32), (32, 128), (2, 4097)] {
        let mut manager = manager(1 << 16);
        let _source = up(
            &mut manager,
            peer_v4(SOURCE),
            vec![V4, FLOWSPEC[0], FLOWSPEC[1]],
        );
        let mut receivers: Vec<_> = (1..=peers)
            .map(|host| {
                let peer = peer_v4(Ipv4Addr::new(10, 0, 61, host));
                let rx = up(
                    &mut manager,
                    peer,
                    vec![V4, FLOWSPEC[usize::from(host % 2)]],
                );
                (peer, rx)
            })
            .collect();
        change(&mut manager, V4, 0..100, [], 0);
        change(&mut manager, FLOWSPEC[0], 0..rows, [], 0);
        change(&mut manager, FLOWSPEC[1], 0..rows / 2, [], 0);
        let mut expected = 0;
        for (index, (peer, rx)) in receivers.iter_mut().enumerate() {
            let n = usize::from(if index % 2 == 0 { rows / 2 } else { rows });
            assert_eq!(flowspec_sent(&send_all(rx)).0.len(), n);
            assert!(manager.owing(*peer).is_none());
            manager.mark_outbound_dirty(*peer);
            expected += n;
        }
        let read = rows_read(&manager);
        let ((), work) = crate::manager::tests::grouped_move_work::measured(|| {
            manager.handle_update(RibUpdate::test_begin_close());
        });
        assert_eq!(work.total("close rows walked"), expected);
        assert_eq!(work.total("resync winner rows"), 0);
        assert_eq!(rows_read(&manager) - read, expected);
        assert!(receivers.iter().all(|(_, rx)| rx.is_empty()));
    }
}

/// A dirty unicast-only peer without a debt record is not a failed send.
#[test]
fn begin_close_does_not_charge_a_full_writer_with_no_rules_to_check() {
    let mut manager = manager(1024);
    let peer = peer_v4(Ipv4Addr::new(10, 0, 61, 1));
    let mut rx = up_session(&mut manager, peer, 0, vec![V4], 1);
    send_all(&mut rx);
    let sender = manager.outbound_peers[&peer].clone();
    let _slot = sender.try_reserve().unwrap();
    assert!(manager.owing(peer).is_none());
    manager.mark_outbound_dirty(peer);
    let before = refusals(&manager);
    manager.handle_update(RibUpdate::test_begin_close());
    assert!((refusals(&manager) - before).abs() < f64::EPSILON);
}

/// Going dirty does not erase a cursor. Do not walk it again or release
/// its marker after comparing the rules the receiver actually holds.
#[test]
fn begin_close_covers_a_dirty_peers_live_flowspec_cursor_once() {
    let family = FLOWSPEC[0];
    let (mut manager, mut receivers) = stalled(manager(1024), family, 1, 128);
    let peer = receivers[0].peer;
    assert!(manager.owes(peer, family));
    manager.owe_eor(peer, family);
    manager.mark_outbound_dirty(peer);
    let sender = manager.outbound_peers[&peer].clone();
    let slots: Vec<_> = sender
        .try_reserve_many(sender.capacity())
        .unwrap()
        .collect();
    change(&mut manager, family, [], [1], 0);
    drop(slots);
    let before = rows_read(&manager);
    manager.handle_update(RibUpdate::test_begin_close());
    let updates = send_all(&mut receivers[0].rx);
    assert_eq!(rows_read(&manager) - before, 128);
    assert!(updates.iter().all(|update| update.end_of_rib.is_empty()));
    let (announced, withdrawn) = sent(&updates);
    assert_eq!(announced, Vec::<String>::new());
    assert_eq!(withdrawn.len(), 2);
    assert_eq!(BTreeSet::from_iter(withdrawn), both(family));
}

#[test]
fn begin_close_skips_full_and_closed_writers_before_comparison() {
    for (closed, dirty) in [(false, true), (true, true), (false, false), (true, false)] {
        let (mut manager, mut receivers) = stalled(manager(1024), FLOWSPEC[0], 1, 128);
        let peer = receivers[0].peer;
        if dirty {
            manager.mark_outbound_dirty(peer);
        }
        let sender = manager.outbound_peers[&peer].clone();
        let mut slots = Vec::new();
        if closed {
            receivers[0].rx.close();
        } else {
            slots.extend(sender.try_reserve_many(sender.capacity()).unwrap());
        }
        let read = rows_read(&manager);
        assert_eq!(
            close_walk(&mut manager, &mut receivers),
            (0, BTreeSet::new())
        );
        assert_eq!(rows_read(&manager), read);
    }
}

/// A selection hold refuses the envelope of the family `on_hold`; the
/// withdrawals of `free` still go.
fn assert_hold_blocks_one_family(free: (Afi, Safi), on_hold: (Afi, Safi)) {
    let case = format!("{free:?} free, {on_hold:?} on hold");
    let manager = deferral_manager(vec![on_hold], CREDIT);
    let (mut manager, mut receivers) = evicted_owing_two(manager, free, on_hold);
    let waiter = Ipv4Addr::new(192, 0, 2, 83);
    std::mem::forget(connect_families(&mut manager, waiter, vec![on_hold], true));
    assert!(manager.selection_deferred(on_hold), "{case}");
    let withdrawn = close_withdraws(&mut manager, &mut receivers);
    assert_eq!(withdrawn, both(free), "{case}");
}

#[test]
fn begin_close_withdraws_flowspec_while_another_family_is_on_hold() {
    assert_hold_blocks_one_family(FLOWSPEC[0], L4);
    assert_hold_blocks_one_family(FLOWSPEC[0], EVPN);
    assert_hold_blocks_one_family(FLOWSPEC[3], P4);
}

#[test]
fn begin_close_withdraws_ipv6_unicast_while_ipv4_is_on_hold() {
    assert_hold_blocks_one_family(V6, V4);
}

#[test]
fn begin_close_withdraws_ipv6_labeled_and_vpn_while_ipv4_is_on_hold() {
    assert_hold_blocks_one_family(L6, L4);
    assert_hold_blocks_one_family(P6, P4);
}

/// The same release with withdrawals of two families owed: sending the
/// first envelope does not open unicast to the flush.
#[test]
fn begin_close_during_a_unicast_release_keeps_unicast_behind_another_family() {
    for family in [FLOWSPEC[0], L4] {
        let (mut manager, mut receivers) = evicted_owing_two(manager(CREDIT), family, V4);
        manager.release_readiness_count = Some(manager.loc_rib.total_best_routes());
        manager.set_owed_release_open(V4, true);
        let withdrawn = close_withdraws(&mut manager, &mut receivers);
        assert_eq!(withdrawn, both(family), "{family:?}");
        assert!(manager.dirty_peers.contains(&receivers[0].peer));
    }
}

/// Every refused envelope counted so far, whatever the peer and reason.
fn refusals(manager: &RibManager) -> f64 {
    manager
        .metrics
        .registry()
        .gather()
        .iter()
        .filter(|family| {
            [
                "bgp_outbound_route_drops_total",
                "bgp_outbound_commit_refusals_total",
            ]
            .contains(&family.name())
        })
        .map(|family| {
            let series = family.get_metric().iter();
            series
                .map(|metric| metric.get_counter().get_value())
                .sum::<f64>()
        })
        .sum()
}

/// Rows whose withdrawals cannot be sent are not compared, and a table is not
/// walked with no slot left. The slots a channel has go to `FlowSpec` first,
/// and the refusal is counted once.
#[test]
fn begin_close_compares_no_rows_a_channel_has_no_room_for() {
    let rules = FLOWSPEC[0];
    let vpn_rules = FLOWSPEC[3];
    for (rotated, other, room, families, walked, compared) in [
        (L4, rules, 0, vec![], 0, 0),
        (L4, rules, 1, vec![rules], 5, 5),
        (L4, rules, 2, vec![rules, L4], 10, 10),
        // One walk serves both families; the second finds no slot.
        (vpn_rules, rules, 1, vec![rules], 10, 5),
    ] {
        let case = format!("{rotated:?} {other:?} {room} slots");
        let (mut manager, mut receivers) = evicted_owing_two(manager(CREDIT), rotated, other);
        let sender = manager.outbound_peers[&receivers[0].peer].clone();
        let permits: Vec<_> = sender
            .try_reserve_many(sender.capacity() - room)
            .unwrap()
            .collect();
        let (read, before) = (rows_read(&manager), refusals(&manager));
        let (rows, withdrawn) = close_walk(&mut manager, &mut receivers);
        let mut expected = BTreeSet::new();
        for family in families {
            expected.insert(name(family, 0));
            if family == rotated {
                expected.insert(name(family, 1));
            }
        }
        assert_eq!(withdrawn, expected, "{case}");
        assert_eq!(rows, walked, "{case}");
        assert_eq!(rows_read(&manager) - read, compared, "{case}");
        let refused = if room < 2 { 1.0 } else { 0.0 };
        assert!(
            (refusals(&manager) - before - refused).abs() < f64::EPSILON,
            "{case}"
        );
        drop(permits);
    }
}

/// A reload hold admits no envelope, so no row is compared under one.
#[test]
fn begin_close_under_a_reload_hold_compares_no_rows() {
    let family = FLOWSPEC[0];
    let (mut manager, mut receivers) = stalled(grouping(true), family, 1, 10);
    evict(&mut manager, family, &mut receivers);
    let endpoint = receivers[0].peer.endpoint().unwrap();
    let (reply, _done) = tokio::sync::oneshot::channel();
    manager.handle_update(RibUpdate::SetExportReloadHolds {
        peers: BTreeSet::from([endpoint]),
        reply,
    });
    let read = rows_read(&manager);
    assert_eq!(close_withdraws(&mut manager, &mut receivers), [].into());
    assert_eq!(rows_read(&manager), read);
}

/// Rows of the sent tables `BeginClose` walks, and what it withdraws.
fn close_walk(manager: &mut RibManager, receivers: &mut [Stalled]) -> (usize, BTreeSet<String>) {
    let (withdrawn, work) =
        crate::manager::tests::grouped_move_work::measured(|| close_withdraws(manager, receivers));
    (work.total("close rows walked"), withdrawn)
}

/// The families of one table share its walk: each row is read once.
#[test]
fn begin_close_walks_a_table_once_for_all_its_families() {
    for (rotated, other) in [
        (FLOWSPEC[0], FLOWSPEC[3]),
        (FLOWSPEC[1], FLOWSPEC[2]),
        (V6, V4),
        (L6, L4),
        (P6, P4),
    ] {
        let (mut manager, mut receivers) = evicted_owing_two(manager(CREDIT), rotated, other);
        let (walked, withdrawn) = close_walk(&mut manager, &mut receivers);
        let mut expected = both(rotated);
        expected.insert(name(other, 0));
        assert_eq!(withdrawn, expected, "{rotated:?} {other:?}");
        assert_eq!(walked, 10, "{rotated:?} {other:?}");
    }
}

/// The limit covers the rows walked, not the rows of one family: a few
/// `IPv6` rows do not make the flush walk a large `IPv4` table.
#[test]
fn begin_close_walks_no_large_table_for_its_small_family() {
    for (small, large) in [(V6, V4), (L6, L4), (P6, P4)] {
        let (mut manager, mut receivers) = evicted_holding(manager(1 << 14), small, large, 4_092);
        let (walked, withdrawn) = close_walk(&mut manager, &mut receivers);
        assert_eq!(walked, 0, "{small:?} beside {large:?}");
        assert_eq!(withdrawn, [].into(), "{small:?} beside {large:?}");
    }
}

/// A group member keeps its keyed debt when it is evicted. The flush does not
/// try those keys again after a refusal, so the refusal counts once.
#[test]
fn begin_close_tries_a_refused_group_member_once() {
    for on_hold in [false, true] {
        let mut manager = deferral_manager(vec![L4], CREDIT);
        manager.test_force_ungrouped = false;
        let (mut manager, mut receivers) = stalled(manager, L4, 1, 10);
        evict(&mut manager, L4, &mut receivers);
        let peer = receivers[0].peer;
        assert!(manager.grouped_member_of(peer).is_some());
        assert_ne!(manager.owed_key_count(peer, OwedFamily::IPV4_LABELED), 0);
        let sender = manager.outbound_peers[&peer].clone();
        let mut permits = Vec::new();
        if on_hold {
            let waiter = Ipv4Addr::new(192, 0, 2, 83);
            std::mem::forget(connect_families(&mut manager, waiter, vec![L4], true));
            assert!(manager.selection_deferred(L4));
        } else {
            permits.extend(sender.try_reserve_many(sender.capacity()).unwrap());
        }
        let (read, before) = (rows_read(&manager), refusals(&manager));
        assert_eq!(close_withdraws(&mut manager, &mut receivers), [].into());
        let counted = refusals(&manager) - before;
        assert!(
            (counted - 1.0).abs() < f64::EPSILON,
            "on_hold={on_hold}: {counted}"
        );
        assert_eq!(rows_read(&manager) - read, if on_hold { 10 } else { 0 });
    }
}

/// Above the limit nothing is compared, but the keys a group member kept are
/// still tried.
#[test]
fn begin_close_sends_the_kept_keys_of_a_large_group_table() {
    let mut manager = manager(1 << 14);
    manager.test_force_ungrouped = false;
    let (mut manager, mut receivers) = stalled(manager, L4, 1, 4_097);
    change(&mut manager, L4, CHANGED..4_097, [], 8);
    evict(&mut manager, L4, &mut receivers);
    let (walked, withdrawn) = close_walk(&mut manager, &mut receivers);
    assert_eq!(walked, 0);
    assert_eq!(withdrawn, BTreeSet::from([name(L4, 0)]));
}

/// A table that shrank keeps its vacant slots, and the row limit does not
/// count them: the flush must not visit them either.
#[test]
fn begin_close_visits_no_vacant_slot_of_a_table_that_shrank() {
    for family in [FLOWSPEC[0], V4, V6, L4, P4, EVPN] {
        let mut manager = manager(1 << 14);
        manager.test_force_ungrouped = true;
        let (mut manager, mut receivers) = stalled_after_shrink(manager, family, 1, 4_097, CHANGED);
        evict(&mut manager, family, &mut receivers);
        // Not `handle_update`: its test-only checks scan the source's slab.
        let before = crate::test_support::VISITED_SLAB_SLOTS.get();
        manager.begin_outbound_close();
        let visited = crate::test_support::VISITED_SLAB_SLOTS.get() - before;
        assert_eq!(visited, 0, "{family:?}: slots visited");
        let (_, withdrawn) = sent(&send_all(&mut receivers[0].rx));
        assert_eq!(BTreeSet::from_iter(withdrawn), both(family), "{family:?}");
    }
}
