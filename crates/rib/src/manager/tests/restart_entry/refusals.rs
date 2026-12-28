//! A departure drops the refusals of the routes it withdraws, a bounded part
//! of them in each turn.

use super::super::exportability::UnindexedRejectionFamily;
use super::super::selection_deferral_dirty_rtbh::{WAITER, manager_with_dormant_waiter};
use super::pages::Driven;
use super::*;
use crate::manager::ROUTES_RECEIVED_CHUNK_SIZE as PAGE;
use crate::manager::source_departure::{QUIET_PAGE_RECEIVER_KEYS, set_quiet_unit_costs};
use crate::update::ExactExportKey;
use std::sync::atomic::{AtomicUsize, Ordering};

/// The backup source also announces the first rows, so their refusals stay.
const BACKED: u32 = 4;

/// The routes of the other source.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Stays {
    /// Backups of the first few refused rows.
    Few,
    /// Backups of every refused row.
    Backups,
    /// The refused rows. The departing source has others.
    Refused,
}

/// Most refusal entries read in one poll by a departure of `count` rows, if
/// every client refused the first `refused` rows of the table.
async fn departure_reads(
    receives: Receives,
    grouped: bool,
    stays: Stays,
    clients: u32,
    refused: u32,
    count: u32,
) -> usize {
    let mut manager = new_manager();
    let keys: HashSet<_> = (0..refused)
        .flat_map(|row| (0..=2).map(move |id| ExactExportKey::Unicast(Prefix::V4(prefix(row)), id)))
        .collect();
    let mut out = Vec::new();
    for index in 0..clients {
        let encoder = MockExactExportEncoder::accepting(41);
        encoder.set_profile(41, keys.clone());
        manager.handle_update(RibUpdate::SetPeerExportEncoder {
            peer: peer_v4(client(index)),
            session_id: 1,
            encoder,
        });
        let (tx, rx) = mpsc::channel(4096);
        let mut up = peer_up(client(index), 1, receives, tx);
        let RibUpdate::PeerUp { export_policy, .. } = &mut up else {
            unreachable!()
        };
        // Half of the clients have a private table, or none.
        *export_policy =
            (!grouped && index % 2 == 0).then(super::update_groups::peer_context_chain);
        manager.handle_update(up);
        out.push(rx);
    }
    let (stay, first) = match stays {
        Stays::Few => (BACKED, 0),
        Stays::Backups => (count, 0),
        Stays::Refused => (count, count),
    };
    announce(&mut manager, OTHER, rows(OTHER, stay, 50));
    let leaving = rows(SOURCE, first + count, 100).split_off(first as usize);
    announce(&mut manager, SOURCE, leaving);
    for index in 0..clients {
        let refusals = &manager.peer_unexportable[&peer_v4(client(index))];
        assert!(refusals.len() >= refused as usize, "{}", refusals.len());
    }
    let reads = Arc::new(AtomicUsize::new(0));
    manager.replacement_readiness_test_hook = Some(Arc::new({
        let reads = Arc::clone(&reads);
        move |stage| {
            let read = usize::from(stage == "exact_rejection_retirement");
            reads.fetch_add(read, Ordering::Relaxed);
        }
    }));
    let (tx, mut driven) = Driven::new(manager);
    tx.try_send(RibUpdate::PeerDown {
        peer: peer_v4(SOURCE),
        session_id: 1,
    })
    .unwrap();
    drop(tx);
    // On a clock that stands still, only the kind of a unit ends a quiet run.
    set_quiet_unit_costs(Some([Duration::ZERO; 2]));
    let mut peak = 0;
    while driven.end.is_none() {
        driven.poll().await;
        peak = peak.max(reads.swap(0, Ordering::Relaxed));
    }
    set_quiet_unit_costs(None);
    let manager = driven.end.unwrap();
    assert_eq!(manager.loc_rib.len(), stay as usize);
    let sent: HashSet<_> = (first.max(refused)..first + count)
        .map(|row| Prefix::V4(prefix(row)))
        .collect();
    for index in 0..clients {
        let left: BTreeSet<_> = manager.peer_unexportable[&peer_v4(client(index))]
            .iter()
            .map(|key| match key {
                ExactExportKey::Unicast(prefix, _) => *prefix,
                other => panic!("{other:?}"),
            })
            .collect();
        let kept: BTreeSet<_> = (0..stay.min(refused))
            .map(|row| Prefix::V4(prefix(row)))
            .collect();
        assert_eq!(left, kept, "client {index}");
        while let Ok(update) = out[index as usize].try_recv().map(delivered) {
            for (gone, _) in update.unicast_withdrawals() {
                assert!(sent.contains(gone), "{gone:?}");
            }
        }
    }
    peak
}

/// No turn of a departure reads more of the clients' refusals than a small
/// multiple of the page size, or the lookups that one page may cost if its
/// clients share a table, however many routes were refused.
#[tokio::test(start_paused = true)]
async fn a_departure_reads_a_bounded_part_of_the_refusals_in_each_turn() {
    let mut read = Vec::new();
    for (receives, grouped, stays) in [
        (Receives::Winner, true, Stays::Few),
        (Receives::Winner, true, Stays::Refused),
        (Receives::Winner, true, Stays::Backups),
        (Receives::Winner, false, Stays::Few),
        (Receives::AddPath, false, Stays::Few),
    ] {
        // Clients with a private table: less than one client's whole set. A
        // route with a backup costs no client a lookup.
        let limit = if grouped && stays != Stays::Backups {
            QUIET_PAGE_RECEIVER_KEYS
        } else {
            2 * PAGE
        };
        // All refusals of the larger case together are more than any limit here.
        const { assert!(32 * 2560 > QUIET_PAGE_RECEIVER_KEYS) };
        for (clients, refused, count) in [(32, 300, 2048), (32, 2560, 2560)] {
            let peak = departure_reads(receives, grouped, stays, clients, refused, count).await;
            read.push((
                receives, grouped, stays, clients, refused, count, peak, limit,
            ));
        }
    }
    assert!(
        read.iter().all(|(.., peak, limit)| peak <= limit),
        "(receives, grouped, stays, clients, refused, rows, most in one turn, allowed): {read:?}"
    );
}

/// Entries and rows read for the refusals in the longest poll, `FlowSpec` rows
/// read in all, and polls that read any, if a source with `rules` rules leaves
/// that each of `clients` clients refused. Another source keeps `stay` rules.
async fn rule_departure_reads(clients: u32, rules: u32, stay: u32) -> (usize, u64, usize) {
    let mut manager = new_manager();
    let _out: Vec<_> = (0..clients)
        .map(|index| join(&mut manager, index, Receives::Winner))
        .collect();
    let gone = rows(SOURCE, 2048, 100);
    announce(&mut manager, SOURCE, gone);
    announce(
        &mut manager,
        OTHER,
        vec![make_route(prefix(100_000), OTHER)],
    );
    for (source, ids) in [(SOURCE, 0..rules), (OTHER, rules..rules + stay)] {
        let rib = manager.ribs.get_mut(&peer_v4(source)).unwrap();
        for id in ids {
            rib.insert_flowspec(UnindexedRejectionFamily::flowspec_route(source, id));
        }
    }
    for index in 0..clients {
        // The last refused rule stays.
        for id in 0..=rules {
            let rule = UnindexedRejectionFamily::flowspec_route(SOURCE, id);
            let key = ExactExportKey::FlowSpec(rule.selection_key());
            manager.set_exact_export_rejection(peer_v4(client(index)), key, true);
        }
    }
    let reads = Arc::new(AtomicUsize::new(0));
    manager.replacement_readiness_test_hook = Some(Arc::new({
        let reads = Arc::clone(&reads);
        move |stage| {
            let read = usize::from(stage == "exact_rejection_retirement");
            reads.fetch_add(read, Ordering::Relaxed);
        }
    }));
    let visits = |manager: &RibManager| {
        (manager.test_exact_export_liveness_row_visits).load(Ordering::Relaxed)
    };
    let before = visits(&manager);
    let (tx, mut driven) = Driven::new(manager);
    tx.try_send(RibUpdate::PeerDown {
        peer: peer_v4(SOURCE),
        session_id: 1,
    })
    .unwrap();
    drop(tx);
    // On a clock that stands still, only the kind of a unit ends a quiet run.
    set_quiet_unit_costs(Some([Duration::ZERO; 2]));
    let (mut peak, mut polls) = (0, 0);
    while driven.end.is_none() {
        driven.poll().await;
        let read = reads.swap(0, Ordering::Relaxed);
        peak = peak.max(read);
        polls += usize::from(read > 0);
    }
    set_quiet_unit_costs(None);
    let manager = driven.end.unwrap();
    for index in 0..clients {
        assert_eq!(manager.peer_unexportable[&peer_v4(client(index))].len(), 1);
    }
    (peak, visits(&manager) - before, polls)
}

/// After the last page each turn reads the refusals of one large client, also
/// if nothing waits and the units are fast. No turn reads the rules that stay.
#[tokio::test(start_paused = true)]
async fn refused_rules_are_read_one_large_client_per_turn_without_the_rules_that_stay() {
    let mut read = Vec::new();
    // Each client also has one rule that stays. The first case fills a
    // page exactly, so even one more client must wait for another turn.
    for (clients, rules, stay) in [(8, 1023, 1024), (32, 1025, 1024), (32, 1025, 16_384)] {
        let (peak, rows, polls) = rule_departure_reads(clients, rules, stay).await;
        read.push((clients, stay, peak, rows, polls));
    }
    assert!(
        (read.iter()).all(|&(clients, _, peak, rows, polls)| {
            peak <= 6 * PAGE && rows == 0 && polls >= clients as usize
        }),
        "(clients, rules that stay, most read in one turn, rule rows read, turns): {read:?}"
    );
}

/// A page keeps the refusal of a route that has a backup, here under another
/// path ID. If the backup leaves too before the departure ends, so does the
/// refusal.
#[tokio::test(start_paused = true)]
async fn a_backup_that_leaves_between_pages_ends_the_refusal() {
    const ROWS: u32 = 4096;
    for down in [false, true] {
        let mut manager = new_manager();
        let encoder = MockExactExportEncoder::accepting(41);
        encoder.set_profile(
            41,
            (0..ROWS).map(|row| ExactExportKey::Unicast(Prefix::V4(prefix(row)), 0)),
        );
        manager.handle_update(RibUpdate::SetPeerExportEncoder {
            peer: peer_v4(client(0)),
            session_id: 1,
            encoder,
        });
        let (out, _out) = mpsc::channel(4096);
        manager.handle_update(peer_up(client(0), 1, Receives::Winner, out));
        let backups = rows(OTHER, ROWS, 50).into_iter();
        let backups = backups.map(|route| Route {
            path_id: 7,
            ..route
        });
        announce(&mut manager, OTHER, backups.collect());
        announce(&mut manager, SOURCE, rows(SOURCE, ROWS, 100));
        let refusals = manager.peer_unexportable[&peer_v4(client(0))].clone();
        assert_eq!(refusals.len(), ROWS as usize);
        let read = Arc::new(AtomicUsize::new(0));
        manager.replacement_readiness_test_hook = Some(Arc::new({
            let read = Arc::clone(&read);
            move |stage| {
                let one = usize::from(stage == "exact_rejection_retirement");
                read.fetch_add(one, Ordering::Relaxed);
            }
        }));
        let (tx, mut driven) = Driven::new(manager);
        tx.try_send(RibUpdate::PeerDown {
            peer: peer_v4(SOURCE),
            session_id: 1,
        })
        .unwrap();
        // The turn that reads refusals ends after that page.
        while read.load(Ordering::Relaxed) == 0 {
            driven.poll().await;
        }
        assert!(read.load(Ordering::Relaxed) < ROWS as usize);
        let gone = |row: &u32| down || row.is_multiple_of(2);
        let leave = if down {
            RibUpdate::PeerDown {
                peer: peer_v4(OTHER),
                session_id: 1,
            }
        } else {
            let mut update = received(OTHER, 1, Vec::new());
            let RibUpdate::RoutesReceived { withdrawn, .. } = &mut update else {
                unreachable!()
            };
            let rows = (0..ROWS).filter(gone);
            withdrawn.extend(rows.map(|row| (Prefix::V4(prefix(row)), 7)));
            update
        };
        tx.try_send(leave).unwrap();
        drop(tx);
        let (manager, ..) = driven.finish().await;
        let left = manager.peer_unexportable.get(&peer_v4(client(0)));
        let kept: HashSet<_> = (0..ROWS)
            .filter(|row| !gone(row))
            .map(|row| ExactExportKey::Unicast(Prefix::V4(prefix(row)), 0))
            .collect();
        assert!(
            left.cloned().unwrap_or_default() == kept,
            "down={down}: {} left, {} expected",
            left.map_or(0, HashSet::len),
            kept.len()
        );
    }
}

/// A client behind a full channel that still owes the withdrawals of a page
/// keeps its refusals until the resync, so it is not sent a withdrawal of a
/// route it never got.
#[tokio::test(start_paused = true)]
async fn a_client_that_owes_a_page_keeps_its_refusals_until_the_resync() {
    const REFUSED: u32 = 2048;
    let mut manager = new_manager();
    let mut out = Vec::new();
    for index in 0..2 {
        let encoder = MockExactExportEncoder::accepting(41);
        let refused = (0..REFUSED).map(|row| ExactExportKey::Unicast(Prefix::V4(prefix(row)), 0));
        encoder.set_profile(41, refused);
        manager.handle_update(RibUpdate::SetPeerExportEncoder {
            peer: peer_v4(client(index)),
            session_id: 1,
            encoder,
        });
        let (tx, rx) = mpsc::channel(64);
        let up = peer_up(client(index), 1, Receives::Winner, tx.clone());
        manager.handle_update(up);
        out.push((tx, rx));
    }
    announce(&mut manager, SOURCE, rows(SOURCE, 4096, 100));
    let slow = peer_v4(client(0));
    assert_eq!(manager.peer_unexportable[&slow].len(), REFUSED as usize);
    let (tx, mut rx) = out.swap_remove(0);
    while rx.try_recv().is_ok() {}
    while tx.try_send(OutboundRouteUpdate::default()).is_ok() {}
    // No room to record what the client was sent.
    manager.pending_group_admitted.set_test_daemon_limit(0);
    let other = vec![make_route(prefix(100_000), OTHER)];
    announce(&mut manager, OTHER, other);
    assert!(manager.dirty_peers.contains(&slow));
    assert!(!manager.pending_group_admitted.contains_key(&slow));

    manager.handle_update(RibUpdate::PeerDown {
        peer: peer_v4(SOURCE),
        session_id: 1,
    });
    let work = manager.source_departure.as_ref().expect("paged departure");
    assert_eq!(work.refusals.looked_up.len(), 2);
    drain_source_departure(&mut manager);
    let clean = peer_v4(client(1));
    assert!(!manager.peer_unexportable.contains_key(&clean));
    assert_eq!(manager.peer_unexportable[&slow].len(), REFUSED as usize);

    let mut withdrawn = BTreeSet::new();
    while manager.dirty_peers.contains(&slow) {
        while let Ok(update) = rx.try_recv().map(delivered) {
            withdrawn.extend(update.unicast_withdrawals().map(|(prefix, _)| *prefix));
        }
        manager.resync_dirty_peers_bounded();
    }
    while let Ok(update) = rx.try_recv().map(delivered) {
        withdrawn.extend(update.unicast_withdrawals().map(|(prefix, _)| *prefix));
    }
    let sent: BTreeSet<_> = (REFUSED..4096).map(|row| Prefix::V4(prefix(row))).collect();
    assert!(withdrawn == sent, "{} withdrawn", withdrawn.len());
    assert!(!manager.peer_unexportable.contains_key(&slow));
}

/// The pages look up no refusals if a neighbor's many paths make that dearer
/// than a page allows, or if a selection hold keeps prefixes off the pages.
/// The turns after the last page then prune whole sets.
#[tokio::test(start_paused = true)]
async fn refusals_that_pages_cannot_look_up_are_pruned_after_the_last_page() {
    for (path_id, hold, looked_up) in [(1, false, true), (5000, false, false), (1, true, false)] {
        let mut manager = manager_with_dormant_waiter();
        let _out = join(&mut manager, 0, Receives::Winner);
        let _other = join(&mut manager, 1, Receives::Winner);
        // A hold from the start leaves the IPv4 prefixes without a best route.
        if hold {
            arm_selection_waiter(&mut manager, peer_v4(WAITER), &[(Afi::Ipv4, Safi::Unicast)]);
        }
        assert_eq!(manager.selection_deferred_any(), hold);
        let v6 = (0..200).map(|row| {
            let net = Ipv6Addr::new(0x2001, 0xdb8, row, 0, 0, 0, 0, 0);
            make_v6_route(Ipv6Prefix::new(net, 48), "2001:db8::1".parse().unwrap())
        });
        let v6 = v6.map(|route| Route {
            peer: peer_v4(SOURCE),
            ..route
        });
        let routes = rows(SOURCE, 4096, 100).into_iter().chain(v6);
        announce(&mut manager, SOURCE, routes.collect());
        for index in 0..2 {
            for row in 0..2048 {
                let key = ExactExportKey::Unicast(Prefix::V4(prefix(row)), path_id);
                manager.set_exact_export_rejection(peer_v4(client(index)), key, true);
            }
        }
        manager.handle_update(RibUpdate::PeerDown {
            peer: peer_v4(SOURCE),
            session_id: 1,
        });
        let work = manager.source_departure.as_ref().expect("paged departure");
        assert_eq!(!work.refusals.looked_up.is_empty(), looked_up);
        drain_source_departure(&mut manager);
        assert!(manager.peer_unexportable.is_empty());
    }
}

/// An UPDATE between two pages can raise the highest refused path ID so far
/// that a page cannot look up even one prefix. The rest of the refusals is then
/// read after the last page.
#[tokio::test(start_paused = true)]
async fn a_departure_stops_lookups_that_a_later_path_id_makes_too_dear() {
    for (path_id, over) in [(1_000, false), (40_000, true)] {
        let mut manager = new_manager();
        let _out = [0, 1].map(|index| join(&mut manager, index, Receives::Winner));
        announce(&mut manager, SOURCE, rows(SOURCE, 4096, 100));
        announce(&mut manager, OTHER, rows(OTHER, 1, 50));
        let refuse = |manager: &mut RibManager, row, id| {
            for index in 0..2 {
                let key = ExactExportKey::Unicast(Prefix::V4(prefix(row)), id);
                manager.set_exact_export_rejection(peer_v4(client(index)), key, true);
            }
        };
        (0..2048).for_each(|row| refuse(&mut manager, row, 0));
        let reads = Arc::new(AtomicUsize::new(0));
        manager.replacement_readiness_test_hook = Some(Arc::new({
            let reads = Arc::clone(&reads);
            move |stage| {
                let read = usize::from(stage == "exact_rejection_retirement");
                reads.fetch_add(read, Ordering::Relaxed);
            }
        }));
        manager.handle_update(RibUpdate::PeerDown {
            peer: peer_v4(SOURCE),
            session_id: 1,
        });
        let work = manager.source_departure.as_ref().expect("paged departure");
        assert_eq!(work.refusals.looked_up.len(), 2);
        refuse(&mut manager, 0, path_id);
        while manager.source_departure.is_some() {
            manager.poll_source_departure_turn();
            let turn = reads.swap(0, Ordering::Relaxed);
            assert!(
                turn <= QUIET_PAGE_RECEIVER_KEYS + PAGE,
                "one page read {turn} refusals"
            );
        }
        for index in 0..2 {
            // The other source still has this row, which reached the clients
            // under path ID 0.
            let late = ExactExportKey::Unicast(Prefix::V4(prefix(0)), path_id);
            let left = &manager.peer_unexportable[&peer_v4(client(index))];
            assert_eq!(*left, HashSet::from([late]));
        }
        let fallback = [("source_departure", "ineligible_shape", 1.0)];
        assert_paced_fallbacks(&manager.metrics, if over { &fallback } else { &[] });
    }
}

/// A teardown whose prefixes are all held starts no departure, so it ends the
/// refusals itself.
#[tokio::test(start_paused = true)]
async fn a_teardown_without_a_departure_ends_the_refusals() {
    let mut manager = manager_with_dormant_waiter();
    let _out = join(&mut manager, 0, Receives::Winner);
    arm_selection_waiter(&mut manager, peer_v4(WAITER), &[(Afi::Ipv4, Safi::Unicast)]);
    announce(&mut manager, SOURCE, rows(SOURCE, 512, 100));
    for row in 0..512 {
        let key = ExactExportKey::Unicast(Prefix::V4(prefix(row)), 0);
        manager.set_exact_export_rejection(peer_v4(client(0)), key, true);
    }
    manager.peer_down_teardown_inner(peer_v4(SOURCE), true);
    let delivers = (manager.source_departure.as_ref()).is_some_and(|work| !work.private_only);
    assert!(!delivers);
    assert!(manager.peer_unexportable.is_empty());
}

/// Refused rows of the source in [`refusals_left`].
const DEAD: u32 = 100;

/// The kinds of row whose refusals a departure ends.
#[derive(Clone, Copy, Debug)]
enum Refused {
    /// The source's route is the best one.
    Winner,
    /// A refused lower rank of the source's paths.
    Rank,
    /// A route no selection picked, because its family is held.
    Held,
    /// The best route is another source's, so the refusal stays.
    Backup,
    Rule,
    /// A rule that lost its winner with its covering route.
    InvalidRule,
    Evpn,
    Vpn,
    Labeled,
    BgpLs,
    Rtc,
}

/// Up to and beyond the most refusals that one turn reads, a departure leaves
/// exactly what a prune of every client in one turn leaves.
#[tokio::test(start_paused = true)]
async fn a_departure_ends_the_refusals_of_every_kind_of_row() {
    use Refused::{Backup, BgpLs, Evpn, Held, InvalidRule, Labeled, Rank, Rtc, Rule, Vpn, Winner};
    let mut wrong = Vec::new();
    for kind in [
        Winner,
        Rank,
        Held,
        Backup,
        Rule,
        InvalidRule,
        Evpn,
        Vpn,
        Labeled,
        BgpLs,
        Rtc,
    ] {
        for held in [PAGE, PAGE + 1] {
            let left = refusals_left(kind, held);
            if left != [0, 0] {
                wrong.push((kind, held, left));
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "(kind, refusals, [dead, lost]): {wrong:?}"
    );
}

/// Announce the source's rules and their covering route, and withdraw that
/// one again for [`Refused::InvalidRule`]. Returns the rules' keys.
fn announce_rules(manager: &mut RibManager, kind: Refused) -> Vec<ExactExportKey> {
    let rules = || (0..DEAD).map(|row| UnindexedRejectionFamily::flowspec_route(SOURCE, row));
    let cover = Ipv4Prefix::new(Ipv4Addr::new(10, 45, 0, 0), 16);
    let cover = make_route_with_as_path(cover, SOURCE, vec![65_001]);
    let mut update = received(SOURCE, 1, vec![cover.clone()]);
    let RibUpdate::RoutesReceived {
        flowspec_announced, ..
    } = &mut update
    else {
        unreachable!()
    };
    flowspec_announced.extend(rules().map(|rule| FlowSpecRoute {
        attributes: cover.attributes.clone(),
        ..rule
    }));
    manager.handle_update(update);
    drain_route_chunks(manager);
    while manager.process_flowspec_validation_chunk() {}
    assert_eq!(manager.loc_rib.flowspec_len(), DEAD as usize);
    if matches!(kind, Refused::InvalidRule) {
        let mut update = received(SOURCE, 1, Vec::new());
        let RibUpdate::RoutesReceived { withdrawn, .. } = &mut update else {
            unreachable!()
        };
        withdrawn.push((cover.prefix, 0));
        manager.handle_update(update);
        drain_route_chunks(manager);
        while manager.process_flowspec_validation_chunk() {}
        assert_eq!(manager.loc_rib.flowspec_len(), 0);
    }
    rules()
        .map(|rule| ExactExportKey::FlowSpec(rule.selection_key()))
        .collect()
}

/// Give the source rows of another family. Returns their keys.
fn insert_other_family(manager: &mut RibManager, family: Refused) -> Vec<ExactExportKey> {
    let octets = 0..u8::try_from(DEAD).unwrap();
    let source = manager.ribs.get_mut(&peer_v4(SOURCE)).unwrap();
    match family {
        Refused::Evpn => (0..DEAD)
            .map(|tag| make_evpn_imet(SOURCE, tag))
            .map(|route| {
                let key = ExactExportKey::Evpn(route.key());
                source.insert_evpn(route);
                key
            })
            .collect(),
        Refused::Vpn => octets
            .map(|octet| make_vpn_rib_route(SOURCE, octet, 100, 100))
            .map(|route| {
                let key = ExactExportKey::Vpn(route.key());
                source.insert_vpn(route);
                key
            })
            .collect(),
        Refused::Labeled => octets
            .map(|octet| make_labeled_rib_route(SOURCE, octet, 100, 100))
            .map(|route| {
                let key = ExactExportKey::Labeled(route.key());
                source.insert_labeled(route);
                key
            })
            .collect(),
        Refused::BgpLs => octets
            .map(|octet| make_bgpls_route(SOURCE, octet, 100))
            .map(|route| {
                let key = ExactExportKey::BgpLs(route.key());
                source.insert_bgpls(route);
                key
            })
            .collect(),
        Refused::Rtc => octets
            .map(|octet| make_rtc_rib_route(SOURCE, octet.into(), 100))
            .map(|route| {
                let key = ExactExportKey::Rtc(route.key());
                source.insert_rtc(route);
                key
            })
            .collect(),
        unicast => unreachable!("{unicast:?}"),
    }
}

/// Refusals that a departure leaves without a route, and those it ends though
/// their route stays, for a client with `held` refusals in all.
fn refusals_left(kind: Refused, held: usize) -> [usize; 2] {
    let mut manager = manager_with_dormant_waiter();
    if matches!(kind, Refused::InvalidRule) {
        manager = manager.with_flowspec_validation(65_000);
    }
    let receives = if matches!(kind, Refused::Rank) {
        Receives::AddPath
    } else {
        Receives::Winner
    };
    let _out: Vec<_> = (0..2)
        .map(|index| join(&mut manager, index, receives))
        .collect();
    let row = |index| ExactExportKey::Unicast(Prefix::V4(prefix(index)), 0);
    let stay = (0..2048).map(|row| make_route(prefix(100_000 + row), OTHER));
    announce(&mut manager, OTHER, stay.collect());
    if matches!(kind, Refused::Held) {
        arm_selection_waiter(&mut manager, peer_v4(WAITER), &[(Afi::Ipv4, Safi::Unicast)]);
    }
    if matches!(kind, Refused::Backup) {
        announce(&mut manager, OTHER, rows(OTHER, DEAD, 200));
    }
    // IPv6 routes start the job also while IPv4 is held.
    let v6 = (0..200).map(|row| {
        let net = Ipv6Addr::new(0x2001, 0xdb8, row, 0, 0, 0, 0, 0);
        let route = make_v6_route(Ipv6Prefix::new(net, 48), "2001:db8::1".parse().unwrap());
        Route {
            peer: peer_v4(SOURCE),
            ..route
        }
    });
    announce(&mut manager, SOURCE, v6.collect());
    let dead: Vec<_> = match kind {
        Refused::Winner | Refused::Held | Refused::Backup => {
            manager.handle_update(received(SOURCE, 1, rows(SOURCE, DEAD, 100)));
            (0..DEAD).map(row).collect()
        }
        Refused::Rank => {
            let paths = (0..DEAD).flat_map(|row| {
                (1..=2).map(move |path_id| Route {
                    path_id,
                    ..make_route_with_lp(prefix(row), SOURCE, 100)
                })
            });
            manager.handle_update(received(SOURCE, 1, paths.collect()));
            (0..DEAD)
                .map(|row| ExactExportKey::Unicast(Prefix::V4(prefix(row)), 2))
                .collect()
        }
        Refused::Rule | Refused::InvalidRule => announce_rules(&mut manager, kind),
        family => insert_other_family(&mut manager, family),
    };
    drain_route_chunks(&mut manager);
    assert_eq!(dead.len(), DEAD as usize);
    let target = peer_v4(client(0));
    let live = (0..).map(|index| row(100_000 + index));
    for key in dead.into_iter().chain(live).take(held) {
        manager.set_exact_export_rejection(target, key, true);
    }
    assert_eq!(manager.peer_unexportable[&target].len(), held);
    manager.handle_update(RibUpdate::PeerDown {
        peer: peer_v4(SOURCE),
        session_id: 1,
    });
    assert!(manager.source_departure.is_some(), "{kind:?}");
    drain_source_departure(&mut manager);
    let left = manager.peer_unexportable[&target].clone();
    manager.prune_exact_export_rejections();
    let pruned = &manager.peer_unexportable[&target];
    let stay = if matches!(kind, Refused::Backup) {
        held
    } else {
        held - DEAD as usize
    };
    [left.difference(pruned).count(), stay - pruned.len()]
}

fn vpn_and_labeled_keys(path_id: u32) -> [ExactExportKey; 2] {
    let mut vpn = crate::manager::tests::make_vpn_rib_route(OTHER, 0, 100, 100).key();
    let mut labeled = crate::manager::tests::make_labeled_rib_route(OTHER, 0, 100, 100).key();
    (vpn.path_id, labeled.path_id) = (path_id, path_id);
    [ExactExportKey::Vpn(vpn), ExactExportKey::Labeled(labeled)]
}

/// A departure whose large clients lose the page lookups counts one fallback.
/// Four thousand and ninety-six lookups per prefix are still allowed.
#[tokio::test(start_paused = true)]
async fn a_departure_that_cannot_look_up_refusals_is_counted_once() {
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Case {
        /// The highest path ID ever refused.
        PathId(u32),
        /// A VPN and a labeled route refused at a path ID that would be too
        /// high for a unicast one.
        OtherFamilies,
        /// Rules, but no client with more refusals than one turn reads.
        SmallClient,
        Hold,
        Rules,
        /// The teardown already counts the other family.
        Counted,
        Kept,
        Deleted,
    }
    use Case::{Counted, Deleted, Hold, Kept, OtherFamilies, PathId, Rules, SmallClient};
    for (case, expected) in [
        (PathId(4095), 0),
        (PathId(4096), 1),
        (OtherFamilies, 0),
        (SmallClient, 0),
        (Hold, 1),
        (Rules, 1),
        (Counted, 1),
        (Kept, 0),
        (Deleted, 1),
    ] {
        let mut manager = if case == Hold {
            manager_with_dormant_waiter()
        } else {
            new_manager()
        };
        let _out: Vec<_> = (0..2)
            .map(|index| join(&mut manager, index, Receives::Winner))
            .collect();
        let stay = (0..2048).map(|row| make_route(prefix(100_000 + row), OTHER));
        announce(&mut manager, OTHER, stay.collect());
        if case == Hold {
            arm_selection_waiter(&mut manager, peer_v4(WAITER), &[(Afi::Ipv4, Safi::Unicast)]);
        }
        let mut routes = rows(SOURCE, 1500, 100);
        if !matches!(case, Kept | Deleted) {
            routes.truncate(512);
        }
        let tag = |route| tagged(route, rustbgpd_wire::COMMUNITY_NO_LLGR);
        if case == Deleted {
            routes = routes.into_iter().map(tag).collect();
        }
        let v6 = Prefix::V6(Ipv6Prefix::new("2001:db8::".parse().unwrap(), 32));
        if case == Hold {
            routes.push(Route {
                prefix: v6,
                ..make_route(prefix(0), SOURCE)
            });
        }
        announce(&mut manager, SOURCE, routes);
        let mut update = received(SOURCE, 1, Vec::new());
        let RibUpdate::RoutesReceived {
            flowspec_announced,
            evpn_announced,
            ..
        } = &mut update
        else {
            unreachable!()
        };
        if matches!(case, Rules | SmallClient) {
            flowspec_announced.push(make_flowspec_route(SOURCE));
        }
        if case == Counted {
            evpn_announced.push(make_evpn_imet(SOURCE, 7));
        }
        manager.handle_update(update);
        drain_route_chunks(&mut manager);
        let path_id = match case {
            PathId(path_id) => path_id,
            Hold | Rules | OtherFamilies => 0,
            SmallClient | Counted | Kept | Deleted => 4096,
        };
        let refused = if case == SmallClient { PAGE } else { PAGE + 1 };
        for row in 0..u32::try_from(refused).unwrap() {
            let key = ExactExportKey::Unicast(Prefix::V4(prefix(100_000 + row)), path_id);
            manager.set_exact_export_rejection(peer_v4(client(0)), key, true);
        }
        if case == OtherFamilies {
            for key in vpn_and_labeled_keys(4096) {
                manager.set_exact_export_rejection(peer_v4(client(0)), key, true);
            }
        }
        let end = match case {
            Kept => restart(SOURCE, 1, 120, 360),
            Deleted => llgr_end(SOURCE),
            _ => RibUpdate::PeerDown {
                peer: peer_v4(SOURCE),
                session_id: 1,
            },
        };
        manager.handle_update(end);
        assert!(manager.source_departure.is_some(), "{case:?}");
        drain_source_departure(&mut manager);
        let counted = [("source_departure", "ineligible_shape", 1.0)];
        let ours = |job: &str| job == "source_departure";
        assert_paced_fallbacks_where(&manager.metrics, ours, &counted[..expected]);
    }
}
