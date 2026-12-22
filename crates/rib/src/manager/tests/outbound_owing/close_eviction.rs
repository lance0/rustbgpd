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
    mut manager: RibManager,
    family: (Afi, Safi),
    receivers: u8,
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
    for start in (0..held).step_by(CHUNK_ROWS) {
        let end = held.min(start + u16::try_from(CHUNK_ROWS).unwrap());
        change(&mut manager, family, start..end, [], 0);
    }
    let receivers = outputs
        .drain(..)
        .map(|(peer, mut rx)| {
            // A refused tail of the first table drains as credit returns.
            let mut rows = 0;
            for _ in 0..usize::from(held) {
                rows += sent(&send_all(&mut rx)).0.len();
                if rows == usize::from(held) {
                    break;
                }
                manager.resync_dirty_peers_bounded();
            }
            assert_eq!(rows, usize::from(held), "{family:?}: the first table");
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
        manager.handle_update(RibUpdate::BeginClose);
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
    manager.handle_update(RibUpdate::BeginClose);
    let (announced, withdrawn) = sent(&send_all(&mut receivers[0].rx));
    assert_eq!(announced, Vec::<String>::new());
    withdrawn.into_iter().collect()
}

fn both(family: (Afi, Safi)) -> BTreeSet<String> {
    BTreeSet::from([name(family, 0), name(family, 1)])
}

/// A receiver that is not evicted is flushed from its debt alone: the rows
/// it holds are not read.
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
        manager.release_readiness_count = Some(manager.loc_rib.len());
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
        manager.handle_update(RibUpdate::BeginClose);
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

/// One ungrouped receiver that was sent keys `0..5` of `rotated` and of
/// `other`, owes a withdrawal of each, and was evicted from `rotated`.
fn evicted_owing_two(
    mut manager: RibManager,
    rotated: (Afi, Safi),
    other: (Afi, Safi),
) -> (RibManager, Vec<Stalled>) {
    manager.test_force_ungrouped = true;
    let mut families = vec![rotated, other];
    if !families.contains(&V4) {
        families.push(V4);
    }
    std::mem::forget(up(&mut manager, peer_v4(SOURCE), families.clone()));
    let peer = peer_v4(Ipv4Addr::new(10, 0, 61, 1));
    let mut rx = up(&mut manager, peer, families);
    for family in [rotated, other] {
        change(&mut manager, family, 0..5, [], 0);
        let mut rows = sent(&send_all(&mut rx)).0.len();
        // A refused tail drains as credit returns.
        while rows < 5 && manager.resync_tick_pending() {
            manager.resync_dirty_peers_bounded();
            rows += sent(&send_all(&mut rx)).0.len();
        }
        assert_eq!(rows, 5, "{family:?}");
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
        manager.release_readiness_count = Some(manager.loc_rib.len());
        manager.set_owed_release_open(V4, true);
        let withdrawn = close_withdraws(&mut manager, &mut receivers);
        assert_eq!(withdrawn, both(family), "{family:?}");
        assert!(manager.dirty_peers.contains(&receivers[0].peer));
    }
}

fn route_drops(manager: &RibManager) -> f64 {
    counter_metric_value(&manager.metrics, "bgp_outbound_route_drops_total", &[])
}

/// Rows whose withdrawals cannot be sent are not compared. The slots a
/// channel has left go to `FlowSpec` first, and the refusal is counted.
#[test]
fn begin_close_compares_no_rows_a_channel_has_no_room_for() {
    let rules = FLOWSPEC[0];
    for (room, families, rows) in [
        (0, vec![], 0),
        (1, vec![rules], 5),
        (2, vec![rules, L4], 10),
    ] {
        let (mut manager, mut receivers) = evicted_owing_two(manager(CREDIT), L4, rules);
        let sender = manager.outbound_peers[&receivers[0].peer].clone();
        let permits: Vec<_> = sender
            .try_reserve_many(sender.capacity() - room)
            .unwrap()
            .collect();
        let (read, drops) = (rows_read(&manager), route_drops(&manager));
        let withdrawn = close_withdraws(&mut manager, &mut receivers);
        let mut expected = BTreeSet::new();
        for family in families {
            expected.insert(name(family, 0));
            if family == L4 {
                expected.insert(name(family, 1));
            }
        }
        assert_eq!(withdrawn, expected, "{room} slots");
        assert_eq!(rows_read(&manager) - read, rows, "{room} slots");
        let refused = if room < 2 { 1.0 } else { 0.0 };
        assert!((route_drops(&manager) - drops - refused).abs() < f64::EPSILON);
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
