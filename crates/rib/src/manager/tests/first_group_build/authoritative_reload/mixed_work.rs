//! Count the unicast work of a paged mixed unicast + VPN reload.
use super::*;
use crate::adj_rib_out::AdjRibOut;
use crate::manager::first_group_build::authoritative_reload_build_pages;
use crate::manager::slice_timing::checkpoint_count;
use crate::manager::tests::exportability::ReusableExactExportEncoder;
use crate::route::{VpnRibRoute, VpnRibRouteKey};
use rustbgpd_policy::{Policy, PolicyAction, PolicyChain};

const MIXED: [(Afi, Safi); 2] = [(Afi::Ipv4, Safi::Unicast), (Afi::Ipv4, Safi::MplsVpn)];
const VPN_ROWS: u8 = 16;

fn vpn_routes() -> Vec<VpnRibRoute> {
    (1..=VPN_ROWS)
        .map(|octet| {
            let mut row = make_vpn_rib_route_with_rts(SOURCE, octet, vec![rt(100)]);
            row.nlri.prefix =
                rustbgpd_wire::VpnPrefix::v4(Ipv4Addr::new(172, 16, octet, 0), 24).unwrap();
            row
        })
        .collect()
}

fn permit_all() -> PolicyChain {
    let mut permit = deny_statement(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0));
    permit.prefix = None;
    permit.action = PolicyAction::Permit;
    PolicyChain::new(vec![Policy {
        entries: vec![permit],
        default_action: PolicyAction::Deny,
    }])
}

// Only the 10/8 unicast table changes; the real VPN table (172.16/12 at
// the inner prefix) still matches the unchanged permit term.
fn unicast_only_edit(tag: u32) -> PolicyChain {
    unicast_edit_denying(tag, 0)
}

/// Every such policy also denies the first `denied` VPN rows.
fn unicast_edit_denying(tag: u32, denied: u8) -> PolicyChain {
    let mut unicast = deny_statement(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8));
    unicast.ge = Some(8);
    unicast.le = Some(32);
    unicast.action = PolicyAction::Permit;
    unicast.modifications.communities_add.push(tag);
    let mut rest = deny_statement(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0));
    rest.prefix = None;
    rest.action = PolicyAction::Permit;
    let mut entries: Vec<_> = (1..=denied)
        .map(|octet| deny_statement(Ipv4Prefix::new(Ipv4Addr::new(172, 16, octet, 0), 24)))
        .collect();
    entries.extend([unicast, rest]);
    PolicyChain::new(vec![Policy {
        entries,
        default_action: PolicyAction::Deny,
    }])
}

/// Changes every VPN row and leaves the unicast table as it is.
fn tag_vpn_rows() -> PolicyChain {
    let mut tag = deny_statement(Ipv4Prefix::new(Ipv4Addr::new(172, 16, 0, 0), 12));
    tag.ge = Some(12);
    tag.le = Some(32);
    tag.action = PolicyAction::Permit;
    tag.modifications.communities_add.push(NEW);
    let mut target = permit_all();
    target.policies[0].policy.entries.insert(0, tag);
    target
}

fn start_mixed_client(
    manager: &mut RibManager,
    peer: PeerId,
    rtc: bool,
    export_policy: &PolicyChain,
) -> Feed {
    let (out, rx) = mpsc::channel(4096);
    let mut up = test_peer_up(peer, 1, out);
    let RibUpdate::PeerUp {
        is_ebgp,
        route_reflector_client,
        sendable_families,
        export_policy: peer_policy,
        ..
    } = &mut up
    else {
        unreachable!()
    };
    *is_ebgp = false;
    *route_reflector_client = true;
    *sendable_families = MIXED.to_vec();
    if rtc {
        sendable_families.push((Afi::Ipv4, Safi::RtConstrain));
    }
    *peer_policy = Some(export_policy.share());
    manager.handle_update(up);
    rx
}

fn join_mixed_client(
    manager: &mut RibManager,
    peer: PeerId,
    rtc: bool,
    export_policy: &PolicyChain,
) -> Feed {
    let rx = start_mixed_client(manager, peer, rtc, export_policy);
    if rtc {
        let IpAddr::V4(address) = peer.addr() else {
            unreachable!()
        };
        manager.handle_update(RibUpdate::RtcRoutesReceived {
            peer,
            session_id: 1,
            announced: vec![make_rtc_rib_route(address, 100, 100)],
            withdrawn: vec![],
        });
        manager.handle_update(RibUpdate::EndOfRib {
            peer,
            session_id: 1,
            afi: Afi::Ipv4,
            safi: Safi::RtConstrain,
        });
    }
    rx
}

fn drain_initial(rx: &mut Feed) -> (usize, usize) {
    let (mut unicast, mut vpn) = (0, 0);
    while let Ok(update) = rx.try_recv() {
        unicast += update.announce.len();
        vpn += update.vpn_announce.len();
    }
    (unicast, vpn)
}

fn mixed_clients(
    rows: u32,
    clients: u8,
    initial: &PolicyChain,
    rtc: bool,
) -> (RibManager, Vec<Feed>) {
    let (mut manager, _tx, _) = fixture(0);
    manager.cluster_id = Some(Ipv4Addr::new(10, 0, 0, 254));
    manager.initial_dump_defer_min_routes = usize::MAX;
    manager.first_group_build_min_routes = usize::MAX;
    let routes = (0..rows)
        .map(|i| {
            let prefix = Ipv4Prefix::new(Ipv4Addr::from(0x0a00_0000 + i), 32);
            route(Prefix::V4(prefix), SOURCE, 100)
        })
        .collect();
    manager.handle_update(test_routes_received(peer_v4(SOURCE), routes));
    drain_route_chunks(&mut manager);
    manager.handle_update(RibUpdate::VpnRoutesReceived {
        peer: peer_v4(SOURCE),
        session_id: 0,
        announced: vpn_routes(),
        withdrawn: vec![],
    });
    drain_route_chunks(&mut manager);
    assert_eq!(manager.loc_rib.len(), rows as usize);
    assert_eq!(manager.loc_rib.vpn_len(), usize::from(VPN_ROWS));

    let mut feeds = Vec::new();
    for n in 1..=clients {
        let peer = receiver(n);
        let mut rx = join_mixed_client(&mut manager, peer, rtc, initial);
        super::super::finish(&mut manager);
        assert_eq!(
            drain_initial(&mut rx),
            (rows as usize, VPN_ROWS as usize),
            "{peer:?}: initial mixed table"
        );
        assert!(!manager.is_initial_member_replay(peer));
        assert!(manager.grouped_member_of(peer).is_some());
        feeds.push(rx);
    }
    assert!(manager.dirty_peers.is_empty());
    let group = manager.grouped_member_of(receiver(1));
    for n in 2..=clients {
        assert_eq!(manager.grouped_member_of(receiver(n)), group);
    }
    manager.first_group_build_min_routes = 1;
    (manager, feeds)
}

fn reload_mixed(
    manager: &mut RibManager,
    target: &PolicyChain,
    rows: u32,
    clients: u8,
) -> (usize, usize, usize, usize) {
    let (op, mut reply) = command(target, false, clients);
    let pages_before = authoritative_reload_build_pages();
    let before = counters();
    let mut last = checkpoint_count();
    manager.handle_update(op);
    let acceptance = checkpoint_count() - last;
    assert!(
        manager.accepted_reload_build(),
        "{rows} x {clients}: synchronous mixed reload"
    );
    let visits = |count: &Counts| count.discovery + count.repairs + count.sync_rows;
    let mut previous = visits(&counters());
    let mut peak_scan = previous - visits(&before);
    let mut peak = acceptance;
    let mut commit = 0;
    while manager.accepted_reload_build() {
        last = checkpoint_count();
        manager.advance_first_group_build();
        commit = checkpoint_count() - last;
        peak = peak.max(commit);
        let scanned = visits(&counters());
        peak_scan = peak_scan.max(scanned - previous);
        previous = scanned;
    }
    assert!(reply.received());
    let pages = authoritative_reload_build_pages() - pages_before;
    let after = counters();
    assert!(
        pages >= (rows as usize).div_ceil(PAGE),
        "{rows} x {clients}: {pages} mixed reload pages"
    );
    assert_eq!(
        after.staged - before.staged,
        rows as usize,
        "{rows} x {clients}: staged unicast rows"
    );
    assert_eq!(after.sync_rows, before.sync_rows);
    assert_eq!(after.retired_sync, before.retired_sync);
    assert!(
        peak_scan > 0 && peak_scan <= PAGE,
        "{rows} x {clients}: {peak_scan} unicast visits"
    );
    // Includes the shared VPN adoption and per-client writer reservations.
    assert!(
        peak <= 16 * PAGE,
        "{rows} x {clients}: {peak} checkpoints in a turn"
    );
    assert_paced_fallbacks(&manager.metrics, &[]);
    eprintln!(
        "rows={rows} clients={clients} vpn={VPN_ROWS} pages={pages} peak_scan={peak_scan} acceptance={acceptance} peak={peak} commit={commit}"
    );
    (pages, peak_scan, peak, commit)
}

fn check_changed_mixed(feeds: &mut [Feed], rows: u32) {
    for feed in feeds {
        let (mut routes, mut vpn) = (0, 0);
        while let Ok(update) = feed.try_recv() {
            assert_eq!(update.unicast_withdrawals().count(), 0);
            assert_eq!(update.vpn_withdraw, []);
            assert!(update.announce.iter().all(|row| row.communities() == [NEW]));
            assert!(
                update
                    .vpn_announce
                    .iter()
                    .all(|row| row.communities() == [NEW])
            );
            routes += update.announce.len();
            vpn += update.vpn_announce.len();
        }
        assert_eq!((routes, vpn), (rows as usize, VPN_ROWS as usize));
    }
}

fn mixed_reload_cell(rows: u32, clients: u8, rtc: bool) -> usize {
    let initial = policy(OLD);
    let target = policy(NEW);
    let (mut manager, mut feeds) = mixed_clients(rows, clients, &initial, rtc);
    crate::manager::reset_rtc_membership_entries_inspected();
    let (_, peak_scan, ..) = reload_mixed(&mut manager, &target, rows, clients);
    let lookups = crate::manager::rtc_membership_entries_inspected();
    eprintln!("rtc={rtc} interest lookups={lookups}");
    if rtc {
        // All movers have equal but independently received interest. A fresh
        // VPN count per mover already exceeds this bound at eight clients.
        assert!(
            (1..=4 * usize::from(VPN_ROWS)).contains(&lookups),
            "{lookups}"
        );
    }
    for n in 1..=clients {
        assert_eq!(manager.export_policy_for(receiver(n)), Some(&target));
    }
    check_changed_mixed(&mut feeds, rows);
    peak_scan
}

#[test]
fn mixed_reload_bounds_peak_unicast_work_per_step() {
    mixed_reload_cell(32_000, 8, false);
    mixed_reload_cell(4096, 8, true);
}

#[test]
#[ignore = "full 32k/128k × 8/32 client matrix"]
fn mixed_reload_unicast_work_matrix() {
    for rows in [32_000, 128_000] {
        for clients in [8, 32] {
            for rtc in [false, true] {
                let peak_scan = mixed_reload_cell(rows, clients, rtc);
                assert_eq!(peak_scan, PAGE, "{rows} x {clients}, rtc={rtc}");
            }
        }
    }
}

#[test]
fn mixed_reload_unicast_only_edit_sends_no_vpn() {
    for rtc in [false, true] {
        unicast_only_reload(rtc);
    }
}

fn unicast_only_reload(rtc: bool) {
    let (rows, clients) = (4_096, 2);
    let initial = permit_all();
    let target = unicast_only_edit(NEW);
    let (mut manager, mut feeds) = mixed_clients(rows, clients, &initial, rtc);
    for n in 1..=clients {
        let peer = receiver(n);
        assert_eq!(
            manager.grouped_vpn_advertised_lens(peer),
            Some([VPN_ROWS as usize, 0])
        );
    }
    reload_mixed(&mut manager, &target, rows, clients);
    for (index, feed) in feeds.iter_mut().enumerate() {
        let peer = receiver(u8::try_from(index + 1).unwrap());
        let mut unicast = 0;
        while let Ok(update) = feed.try_recv() {
            assert!(
                update.rtc_announce.is_empty() && update.rtc_withdraw.is_empty(),
                "{peer:?}: unicast-only edit resent RTC"
            );
            assert!(
                update.vpn_announce.is_empty() && update.vpn_withdraw.is_empty(),
                "{peer:?}: unicast-only edit emitted VPN rows"
            );
            assert_eq!(update.unicast_withdrawals().count(), 0);
            assert!(update.announce.iter().all(|row| row.communities() == [NEW]));
            unicast += update.announce.len();
        }
        assert_eq!(unicast, rows as usize, "{peer:?}: unicast rows");
        assert_eq!(
            manager.grouped_vpn_advertised_lens(peer),
            Some([VPN_ROWS as usize, 0]),
            "{peer:?}: retained VPN table"
        );
        let group = manager.grouped_member_of(peer).expect("new mixed group");
        assert_eq!(
            manager.group_ribs[&group].table.vpn_len(),
            VPN_ROWS as usize,
            "{peer:?}: new group VPN table"
        );
        assert_eq!(manager.export_policy_for(peer), Some(&target));
    }
    assert_eq!(manager.loc_rib.vpn_len(), VPN_ROWS as usize);
    assert_paced_fallbacks(&manager.metrics, &[]);
}

#[test]
fn mixed_reload_checks_vpn_lengths_once_for_equal_clients() {
    let [two, eight] = [2, 8].map(|clients| {
        let (mut manager, mut feeds) = mixed_clients(4_096, clients, &policy(OLD), false);
        let encoder = ReusableExactExportEncoder::new(1, 1);
        for n in 1..=clients {
            let encoder: Arc<dyn crate::update::ExactExportEncoder> = encoder.clone();
            manager.peer_export_encoders.insert(receiver(n), encoder);
        }
        reload_mixed(&mut manager, &policy(NEW), 4_096, clients);
        check_changed_mixed(&mut feeds, 4_096);
        encoder.probe_count()
    });
    assert!(two >= usize::from(VPN_ROWS), "{two}");
    assert_eq!(two, eight, "length checks grew with the clients");
}

/// Equal encodings share the lengths, not the limit of each session. A
/// client that is the source of a row has not checked that row.
#[test]
fn mixed_reload_applies_each_clients_limit_to_shared_vpn_lengths() {
    for (refused, owner) in [(1, None), (2, None), (1, Some(2)), (2, Some(1))] {
        let (mut manager, _feeds) = mixed_clients(4_096, 2, &policy(OLD), false);
        if let Some(n) = owner {
            manager.handle_update(RibUpdate::VpnRoutesReceived {
                peer: receiver(n),
                session_id: 1,
                announced: vec![make_vpn_rib_route(MEMBER(n), 200, 100, 100)],
                withdrawn: vec![],
            });
            drain_route_chunks(&mut manager);
        }
        for n in [1, 2] {
            let low = owner.is_none() && n == refused;
            let encoder: Arc<dyn crate::update::ExactExportEncoder> =
                ReusableExactExportEncoder::with_vpn_lengths(
                    n.into(),
                    1,
                    if low { 100 } else { 1_000 },
                );
            manager.peer_export_encoders.insert(receiver(n), encoder);
        }
        let (op, reply) = command(&policy(NEW), false, 2);
        let Reply::Forward(mut reply) = reply else {
            unreachable!()
        };
        manager.handle_update(op);
        assert!(manager.accepted_reload_build());
        while manager.accepted_reload_build() {
            manager.advance_first_group_build();
        }
        assert_eq!(reply.try_recv().unwrap().unwrap(), [receiver(refused)]);
    }
}

/// The VPN rows that a client holds. The session skips its own rows.
fn take_vpn(feed: &mut Feed, wire: &mut HashMap<VpnRibRouteKey, VpnRibRoute>) {
    while let Ok(update) = feed.try_recv().map(delivered) {
        for key in &update.vpn_withdraw {
            assert!(wire.remove(key).is_some(), "withdrew an unsent {key:?}");
        }
        for row in update.vpn_announce.iter() {
            if update.announce_source_exclusion != Some(row.peer) {
                wire.insert(row.key(), row.clone());
            }
        }
    }
}

/// Returns the clients that stay on the old policy, in order.
fn run_reload(manager: &mut RibManager, target: &PolicyChain, clients: u8) -> Vec<PeerId> {
    let (paged, left) = try_reload(manager, target, clients);
    assert!(paged);
    left
}

/// Also returns whether the reload was paged.
fn try_reload(manager: &mut RibManager, target: &PolicyChain, clients: u8) -> (bool, Vec<PeerId>) {
    let (op, reply) = command(target, false, clients);
    let Reply::Forward(mut reply) = reply else {
        unreachable!()
    };
    manager.handle_update(op);
    let paged = manager.accepted_reload_build();
    while manager.accepted_reload_build() {
        manager.advance_first_group_build();
    }
    let mut left = reply.try_recv().unwrap().unwrap();
    left.sort_unstable();
    (paged, left)
}

fn retry(manager: &mut RibManager, target: &PolicyChain, clients: &[PeerId]) {
    for &peer in clients {
        let replacement = PeerExportPolicyReplacement {
            peer,
            export_policy: Some(target.share()),
            original_registration: None,
        };
        manager
            .apply_paced_export_policies(vec![replacement], None, false)
            .unwrap();
    }
}

fn announce_vpn(manager: &mut RibManager, peer: PeerId, session_id: u64, row: VpnRibRoute) {
    manager.handle_update(RibUpdate::VpnRoutesReceived {
        peer,
        session_id,
        announced: vec![row],
        withdrawn: vec![],
    });
    drain_route_chunks(manager);
}

/// The VPN table is the same under both policies, so the shared move would
/// send neither client a VPN row: the one that is behind would keep a
/// withdrawn row, and the refused row would stay missing. Only that client
/// moves alone; the other one takes the pages.
#[test]
fn mixed_reload_leaves_behind_and_refused_clients_out_of_the_shared_move() {
    use crate::manager::tests::{
        exportability::MockExactExportEncoder, outbound_prefix_limits::fill_writer,
    };
    use crate::update::ExactExportKey;
    let peer = receiver(1);
    for case in ["behind on VPN", "behind on RTC", "refused", "forced"] {
        let rtc = case == "behind on RTC";
        let old = unicast_only_edit(OLD);
        let (mut manager, mut feeds) = mixed_clients(64, 2, &old, rtc);
        let mut wires: [HashMap<_, _>; 2] =
            [(); 2].map(|()| vpn_routes().into_iter().map(|r| (r.key(), r)).collect());
        let encoder = MockExactExportEncoder::accepting(1);
        manager.peer_export_encoders.insert(peer, encoder.clone());
        let mut row = vpn_routes().remove(0);
        if case == "refused" {
            encoder.set_profile(2, [ExactExportKey::Vpn(row.key())]);
            row.next_hop = IpAddr::V4(OTHER);
            announce_vpn(&mut manager, peer_v4(SOURCE), 0, row);
            encoder.set_profile(3, []);
            assert!(manager.peer_unexportable.contains_key(&peer));
        } else if case == "forced" {
            let permits = fill_writer(&manager, peer);
            manager.handle_refresh_peer_outbound(peer, oneshot::channel().0, None);
            drop(permits);
            assert!(manager.force_outbound_peers.contains(&peer));
            // Every row is owed again, also one that did not change.
            wires[0].clear();
        } else {
            let permits = fill_writer(&manager, peer);
            manager.handle_update(if rtc {
                RibUpdate::RtcRoutesReceived {
                    peer: peer_v4(SOURCE),
                    session_id: 0,
                    announced: vec![make_rtc_rib_route(SOURCE, 300, 100)],
                    withdrawn: vec![],
                }
            } else {
                RibUpdate::VpnRoutesReceived {
                    peer: peer_v4(SOURCE),
                    session_id: 0,
                    announced: vec![],
                    withdrawn: vec![row.key()],
                }
            });
            drain_route_chunks(&mut manager);
            drop(permits);
            assert_eq!(manager.owing(peer).is_some(), rtc);
            assert_eq!(manager.dirty_peers.contains(&peer), !rtc);
        }
        let target = unicast_only_edit(NEW);
        let outcome = try_reload(&mut manager, &target, 2);
        assert_eq!(outcome, (true, vec![peer]), "{case}");
        let cause = match case {
            "behind on VPN" => "already_dirty",
            _ => "ineligible_shape",
        };
        let fallback = ("authoritative_cohort", cause, 1.0);
        assert_paced_fallbacks(&manager.metrics, &[fallback]);
        retry(&mut manager, &target, &outcome.1);
        drain_resync_ticks(&mut manager);
        for (feed, wire) in feeds.iter_mut().zip(&mut wires) {
            take_vpn(feed, wire);
        }
        let [first, second] = wires.map(|wire| {
            let hops = wire.into_iter().map(|(key, row)| (key, row.next_hop));
            hops.collect::<HashMap<_, _>>()
        });
        assert_eq!(first.len(), 16 - usize::from(case == "behind on VPN"));
        assert_eq!(first, second, "{case}");
        let rtc_rows = |peer| {
            manager
                .adj_ribs_out
                .get(&peer)
                .map_or(0, AdjRibOut::rtc_len)
        };
        assert_eq!(rtc_rows(peer) > 1, rtc, "{case}");
        assert!(manager.owing(peer).is_none(), "{case}");
    }
}

/// A client that falls behind while the pages are built moves alone too. The
/// other one still takes them, unless it falls behind as well.
#[test]
fn mixed_reload_leaves_a_client_out_that_falls_behind_during_the_build() {
    use crate::manager::tests::{
        exportability::MockExactExportEncoder, outbound_prefix_limits::fill_writer,
    };
    use crate::update::ExactExportKey;
    let changed = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 1), 32));
    for (case, behind) in [("behind", 1), ("refused", 1), ("refused", 2)] {
        let (mut manager, mut feeds) = mixed_clients(4_096, 2, &unicast_only_edit(OLD), false);
        let target = unicast_only_edit(NEW);
        let (op, Reply::Forward(mut reply)) = command(&target, false, 2) else {
            unreachable!()
        };
        manager.handle_update(op);
        manager.advance_first_group_build();
        assert!(manager.accepted_reload_build());
        let clients: Vec<_> = (1..=behind).map(receiver).collect();
        let mut permits = vec![];
        for &peer in &clients {
            if case == "refused" {
                let encoder = MockExactExportEncoder::accepting(1);
                encoder.set_profile(2, [ExactExportKey::Unicast(changed, 0)]);
                manager.peer_export_encoders.insert(peer, encoder);
            } else {
                permits.push(fill_writer(&manager, peer));
            }
        }
        let mut row = route(changed, SOURCE, 100);
        row.next_hop = IpAddr::V4(OTHER);
        manager.handle_update(test_routes_received(peer_v4(SOURCE), vec![row]));
        drain_route_chunks(&mut manager);
        drop(permits);
        for &peer in &clients {
            assert_eq!(manager.vpn_client_behind(peer), case == "refused");
            assert_eq!(manager.policy_member_lagging(peer), case == "behind");
        }
        while manager.accepted_reload_build() {
            manager.advance_first_group_build();
        }
        let mut left = reply.try_recv().unwrap().unwrap();
        left.sort_unstable();
        assert_eq!(left, clients, "{case}");
        let on_new = |peer| manager.export_policy_for(peer) == Some(&target);
        assert_eq!(on_new(receiver(2)), behind == 1, "{case}");
        let cause = if case == "refused" {
            "ineligible_shape"
        } else {
            "already_dirty"
        };
        let mut fallbacks = vec![("authoritative_cohort", cause, 1.0)];
        if behind == 2 {
            fallbacks.push(("reload_build", "source_changed", 1.0));
        }
        assert_paced_fallbacks(&manager.metrics, &fallbacks);
        for &peer in &clients {
            if case == "refused" {
                let encoder = MockExactExportEncoder::accepting(3);
                manager.peer_export_encoders.insert(peer, encoder);
            }
        }
        retry(&mut manager, &target, &left);
        drain_resync_ticks(&mut manager);
        for feed in &mut feeds {
            let mut held = HashMap::new();
            while let Ok(update) = feed.try_recv().map(delivered) {
                assert!(update.vpn_withdraw.is_empty(), "{case}");
                held.extend(update.announce.iter().map(|r| (r.prefix, r.clone())));
            }
            assert_eq!(held.len(), 4_096, "{case}");
            assert!(held.values().all(|r| r.communities() == [NEW]), "{case}");
            assert_eq!(held[&changed].next_hop, IpAddr::V4(OTHER), "{case}");
        }
    }
}

/// The first table of another client, without VPN routes, holds the
/// only slot for pages. The reload waits for it and then uses the pages.
#[test]
fn mixed_reload_waits_for_the_first_table_of_another_client() {
    for rtc in [false, true] {
        let (mut manager, mut feeds) = mixed_clients(4_096, 2, &policy(OLD), rtc);
        manager.initial_dump_defer_min_routes = 1;
        let _founder = join(&mut manager, receiver(3), 1, &MIXED[..1]);
        manager.advance_pending_initial_registration();
        assert!(manager.first_group_build.is_some() && !manager.accepted_reload_build());

        let before = authoritative_reload_build_pages();
        let (op, mut reply) = command(&policy(NEW), false, 2);
        manager.handle_update(op);
        assert!(!reply.received(), "the reload did not wait");
        assert_eq!(manager.first_group_deferred_intents.len(), 1);
        super::super::finish(&mut manager);
        let waiting = manager.take_first_group_deferred_intent();
        manager.handle_update(waiting.expect("the waiting reload"));
        assert!(manager.accepted_reload_build());
        while manager.accepted_reload_build() {
            manager.advance_first_group_build();
        }
        assert!(reply.received());
        assert!(authoritative_reload_build_pages() - before >= 4_096 / PAGE);
        assert_paced_fallbacks(&manager.metrics, &[]);
        for n in 1..=2 {
            assert_eq!(manager.export_policy_for(receiver(n)), Some(&policy(NEW)));
        }
        check_changed_mixed(&mut feeds, 4_096);
    }
}

/// A held family keeps its clients out from the start, so nothing is paged.
#[test]
fn mixed_reload_leaves_clients_with_a_held_family_out_of_the_shared_move() {
    use crate::{SelectionDeferralConfig, SelectionDeferralWaiterConfig};
    let (manager, _tx, _) = fixture(4);
    let waiter = receiver(9);
    let mut manager = manager.with_selection_deferral(SelectionDeferralConfig {
        timeout: Duration::from_mins(1),
        waiters: vec![SelectionDeferralWaiterConfig {
            peer: waiter.into(),
            families: vec![MIXED[1]],
        }],
    });
    manager.cluster_id = Some(OTHER);
    for update in receive_only_waiter(waiter, 1, &[MIXED[1]]) {
        manager.handle_update(update);
    }
    let mut feeds = MOVERS.map(|n| join(&mut manager, receiver(n), 1, &MIXED));
    super::super::finish(&mut manager);
    announce_vpn(&mut manager, peer_v4(SOURCE), 0, vpn_routes().remove(0));
    let mut wires = [(); 2].map(|()| HashMap::new());
    for (feed, wire) in feeds.iter_mut().zip(&mut wires) {
        take_vpn(feed, wire);
        assert!(wire.is_empty());
    }
    let target = community_chain(NEW);
    let (paged, left) = try_reload(&mut manager, &target, 2);
    assert_eq!((paged, &left), (false, &vec![receiver(1), receiver(2)]));
    retry(&mut manager, &target, &left);
    for (feed, wire) in feeds.iter_mut().zip(&mut wires) {
        take_vpn(feed, wire);
        assert!(wire.is_empty(), "sent a held row");
    }
    manager.handle_update(RibUpdate::EndOfRib {
        peer: waiter,
        session_id: 1,
        afi: MIXED[1].0,
        safi: MIXED[1].1,
    });
    drain_unicast_release(&mut manager);
    drain_resync_ticks(&mut manager);
    for (feed, wire) in feeds.iter_mut().zip(&mut wires) {
        take_vpn(feed, wire);
        assert_eq!(wire.len(), 1);
        assert!(wire.values().all(|row| row.communities().contains(&NEW)));
    }
}

/// Every client is the source of a row, as provider edge routers are.
#[test]
fn mixed_reload_queues_one_vpn_list_for_clients_that_are_sources() {
    let (mut manager, mut feeds) = mixed_clients(64, 4, &permit_all(), false);
    for n in 1..=4 {
        let row = make_vpn_rib_route(MEMBER(n), 200 + n, 100, 100);
        announce_vpn(&mut manager, receiver(n), 1, row);
    }
    for feed in &mut feeds {
        while feed.try_recv().is_ok() {}
    }
    assert_eq!(run_reload(&mut manager, &community_chain(NEW), 4), []);
    let mut lists = Vec::new();
    for (n, feed) in (1..).zip(&mut feeds) {
        let update = std::iter::from_fn(|| feed.try_recv().ok())
            .find(|update| !update.vpn_announce.is_empty())
            .unwrap();
        assert_eq!(update.announce_source_exclusion, Some(receiver(n)));
        assert_eq!(update.vpn_announce.len(), usize::from(VPN_ROWS) + 4);
        lists.push(update.vpn_announce);
    }
    assert!(lists.iter().all(|list| Arc::ptr_eq(list, &lists[0])));
}

/// Give each client an interest of its own beside the common one. With
/// `rows`, the source has a VPN row for each that no other client wants.
fn distinct_interests(manager: &mut RibManager, feeds: &mut [Feed], rows: bool) {
    for n in 1..=u8::try_from(feeds.len()).unwrap() {
        let target = 200 + u16::from(n);
        if rows {
            let mut row = make_vpn_rib_route_with_rts(SOURCE, n, vec![rt(target)]);
            row.nlri.prefix =
                rustbgpd_wire::VpnPrefix::v4(Ipv4Addr::new(172, 17, n, 0), 24).unwrap();
            announce_vpn(manager, peer_v4(SOURCE), 0, row);
        }
        manager.handle_update(RibUpdate::RtcRoutesReceived {
            peer: receiver(n),
            session_id: 1,
            announced: vec![make_rtc_rib_route(MEMBER(n), target, 100)],
            withdrawn: vec![],
        });
    }
    drain_resync_ticks(manager);
    for feed in feeds {
        while feed.try_recv().map(delivered).is_ok() {}
    }
}

/// Clients whose rows differ need lists of 16 + 1 rows. The turn queues no
/// more of them than its two tables have rows. The others move alone.
#[test]
fn mixed_reload_bounds_the_vpn_rows_that_different_interests_queue() {
    for clients in [6, 12] {
        let list = usize::from(VPN_ROWS) + 1;
        let shared = (2 * (16 + usize::from(VPN_ROWS + clients))).div_ceil(list);
        let (mut manager, mut feeds) = mixed_clients(16, clients, &permit_all(), true);
        distinct_interests(&mut manager, &mut feeds, true);
        let target = community_chain(NEW);
        let left = run_reload(&mut manager, &target, clients);
        assert_eq!(left.len(), usize::from(clients) - shared);
        let mut wires = vec![HashMap::new(); clients.into()];
        for (feed, wire) in feeds.iter_mut().zip(&mut wires) {
            take_vpn(feed, wire);
        }
        let sent = wires.iter().map(HashMap::len);
        assert_eq!(sent.filter(|&rows| rows == list).count(), shared);
        retry(&mut manager, &target, &left);
        for (n, (feed, wire)) in (1..).zip(feeds.iter_mut().zip(&mut wires)) {
            take_vpn(feed, wire);
            assert_eq!(wire.len(), list, "client {n}");
            assert!(wire.values().all(|row| row.communities().contains(&NEW)));
            let counts = manager.grouped_vpn_advertised_lens(receiver(n));
            assert_eq!(counts, Some([list, 0]), "client {n}");
        }
    }
}

/// Different interests in the same rows share one list.
#[test]
fn mixed_reload_queues_one_vpn_list_for_interests_in_the_same_rows() {
    let (mut manager, mut feeds) = mixed_clients(16, 12, &permit_all(), true);
    distinct_interests(&mut manager, &mut feeds, false);
    assert_eq!(run_reload(&mut manager, &community_chain(NEW), 12), []);
    let lists = feeds.iter_mut().map(|feed| {
        let updates = std::iter::from_fn(|| feed.try_recv().ok());
        updates
            .map(|u| u.vpn_announce)
            .find(|v| !v.is_empty())
            .unwrap()
    });
    let lists: Vec<_> = lists.collect();
    assert_eq!(lists[0].len(), usize::from(VPN_ROWS));
    assert!(lists.iter().all(|list| Arc::ptr_eq(list, &lists[0])));
}

/// The policy changes no VPN row, so no list reaches the memory limit.
#[test]
fn mixed_reload_reads_the_vpn_tables_once_for_different_interests() {
    let longest = [8, 32].map(|clients| {
        let (mut manager, mut feeds) = mixed_clients(64, clients, &permit_all(), true);
        let rows = (0..1000u32).map(|i| {
            let mut row = make_vpn_rib_route_with_rts(SOURCE, 1, vec![rt(100)]);
            row.nlri.prefix =
                rustbgpd_wire::VpnPrefix::v4(Ipv4Addr::from(0xac20_0000 + i), 32).unwrap();
            row
        });
        manager.handle_update(RibUpdate::VpnRoutesReceived {
            peer: peer_v4(SOURCE),
            session_id: 0,
            announced: rows.collect(),
            withdrawn: vec![],
        });
        drain_route_chunks(&mut manager);
        distinct_interests(&mut manager, &mut feeds, false);
        let (op, _reply) = command(&unicast_only_edit(NEW), false, clients);
        manager.handle_update(op);
        assert!(manager.accepted_reload_build());
        let mut longest = 0;
        while manager.accepted_reload_build() {
            let before = checkpoint_count();
            manager.advance_first_group_build();
            longest = longest.max(checkpoint_count() - before);
        }
        longest
    });
    assert!(longest[1] * 2 <= longest[0] * 3, "{longest:?}");
}

/// Each VPN row has a route target of its own. The step compares them with
/// three interests, and only once with an interest that several clients have.
#[test]
fn mixed_reload_bounds_the_route_targets_compared_with_interests() {
    use crate::manager::distribution::TEST_MAX_COMPARED_TARGETS;
    let old = TEST_MAX_COMPARED_TARGETS.replace(3 * (1 + 6));
    for equal in [false, true] {
        let (mut manager, mut feeds) = mixed_clients(16, 6, &permit_all(), true);
        distinct_interests(&mut manager, &mut feeds, true);
        if equal {
            for n in 1..=6 {
                let all = (1..=6).map(|i| make_rtc_rib_route(MEMBER(n), 200 + i, 100));
                manager.handle_update(RibUpdate::RtcRoutesReceived {
                    peer: receiver(n),
                    session_id: 1,
                    announced: all.collect(),
                    withdrawn: vec![],
                });
            }
            drain_resync_ticks(&mut manager);
        }
        let target = unicast_only_edit(NEW);
        let left = run_reload(&mut manager, &target, 6);
        assert_eq!(left.len(), if equal { 0 } else { 3 });
        retry(&mut manager, &target, &left);
        for n in 1..=6 {
            let peer = receiver(n);
            assert_eq!(manager.export_policy_for(peer), Some(&target));
            let rows = usize::from(VPN_ROWS) + if equal { 6 } else { 1 };
            assert_eq!(manager.grouped_vpn_advertised_lens(peer), Some([rows, 0]));
        }
    }
    TEST_MAX_COMPARED_TARGETS.set(old);
}

/// The routes have one route target and each a Site-of-Origin of its own, in
/// changing order. No interest looks at that one, so each of the 65 interests
/// is compared with a single set.
#[test]
fn mixed_reload_compares_no_community_that_interests_ignore() {
    use crate::manager::distribution::TEST_MAX_COMPARED_TARGETS;
    const CLIENTS: u8 = 65;
    let old = TEST_MAX_COMPARED_TARGETS.replace(CLIENTS.into());
    let (mut manager, mut feeds) = mixed_clients(16, CLIENTS, &permit_all(), true);
    distinct_interests(&mut manager, &mut feeds, false);
    let rows = (0..10_000u32).map(|i| {
        let site = ExtendedCommunity::new(0x0003_FDE9_0000_0000 | u64::from(i));
        let mut communities = vec![rt(100), site, rt(100)];
        communities.rotate_left(i as usize % 3);
        let mut row = make_vpn_rib_route_with_rts(SOURCE, 1, communities);
        row.nlri.prefix =
            rustbgpd_wire::VpnPrefix::v4(Ipv4Addr::from(0xac20_0000 + i), 32).unwrap();
        row
    });
    manager.handle_update(RibUpdate::VpnRoutesReceived {
        peer: peer_v4(SOURCE),
        session_id: 0,
        announced: rows.collect(),
        withdrawn: vec![],
    });
    drain_route_chunks(&mut manager);
    drain_resync_ticks(&mut manager);
    for feed in &mut feeds {
        while feed.try_recv().map(delivered).is_ok() {}
    }
    let left = run_reload(&mut manager, &unicast_only_edit(NEW), CLIENTS);
    TEST_MAX_COMPARED_TARGETS.set(old);
    assert_eq!(left, []);
    let rows = 10_000 + usize::from(VPN_ROWS);
    for n in 1..=CLIENTS {
        let counts = manager.grouped_vpn_advertised_lens(receiver(n));
        assert_eq!(counts, Some([rows, 0]), "client {n}");
    }
}

/// An interest can name an ES-Import target, so two of them stay two sets.
#[test]
fn mixed_reload_tells_es_import_targets_apart() {
    let (mut manager, mut feeds) = mixed_clients(16, 2, &permit_all(), true);
    let target = |n| ExtendedCommunity::es_import_rt([2, 0, 0, 0, 0, n]);
    for n in [1, 2] {
        let mut row = make_vpn_rib_route_with_rts(SOURCE, n, vec![target(n)]);
        row.nlri.prefix = rustbgpd_wire::VpnPrefix::v4(Ipv4Addr::new(172, 17, n, 0), 24).unwrap();
        announce_vpn(&mut manager, peer_v4(SOURCE), 0, row);
        let mut interest = make_rtc_rib_route(MEMBER(n), 100, 100);
        interest.nlri.route_target_bits = target(n).as_u64();
        manager.handle_update(RibUpdate::RtcRoutesReceived {
            peer: receiver(n),
            session_id: 1,
            announced: vec![interest],
            withdrawn: vec![],
        });
    }
    drain_resync_ticks(&mut manager);
    for feed in &mut feeds {
        while feed.try_recv().map(delivered).is_ok() {}
    }
    assert_eq!(run_reload(&mut manager, &tag_vpn_rows(), 2), []);
    for (n, feed) in (1..).zip(&mut feeds) {
        let mut wire = HashMap::new();
        take_vpn(feed, &mut wire);
        assert_eq!(wire.len(), usize::from(VPN_ROWS) + 1, "client {n}");
        let own = |row: &&VpnRibRoute| row.extended_communities().contains(&target(n));
        assert_eq!(wire.values().filter(own).count(), 1, "client {n}");
    }
}

/// Random interests in random communities. Each client is sent the rows whose
/// communities, as received, match its interest.
#[test]
fn mixed_reload_sends_what_random_interests_match() {
    let pool = [
        0x0002_FDE9_0000_0064, // two-octet AS target
        0x4002_FDE9_0000_0064, // the same, non-transitive
        0x0202_0001_0000_0064, // four-octet AS target
        0x0102_0A00_0001_0064, // IPv4 address target
        0x0602_0200_0000_0001, // ES-Import
        0x0003_FDE9_0000_0064, // Site-of-Origin
        0x8002_FDE9_0000_0064, // unknown type with the subtype of a target
    ];
    let mut some = 0;
    for seed in 0..8 {
        let mut draw = super::mixed_histories::draws(seed);
        let mut community = || pool[usize::from(draw(7))] + u64::from(draw(2));
        let (mut manager, mut feeds) = mixed_clients(16, 4, &permit_all(), true);
        for n in 1..=32 {
            let communities = (0..n % 4).map(|_| ExtendedCommunity::new(community()));
            let mut row = make_vpn_rib_route_with_rts(SOURCE, n, communities.collect());
            row.nlri.prefix =
                rustbgpd_wire::VpnPrefix::v4(Ipv4Addr::new(172, 18, n, 0), 24).unwrap();
            announce_vpn(&mut manager, peer_v4(SOURCE), 0, row);
        }
        for n in 1..=4 {
            let interest = [96, 96, 95, 48].map(|length| {
                let mut row = make_rtc_rib_route(MEMBER(n), 0, 100);
                row.nlri = rustbgpd_wire::RtcNlri::new(65_001, community(), length).unwrap();
                row
            });
            manager.handle_update(RibUpdate::RtcRoutesReceived {
                peer: receiver(n),
                session_id: 1,
                announced: interest[..n.into()].to_vec(),
                withdrawn: vec![make_rtc_rib_route(MEMBER(n), 100, 100).key()],
            });
        }
        drain_resync_ticks(&mut manager);
        for feed in &mut feeds {
            while feed.try_recv().map(delivered).is_ok() {}
        }
        assert_eq!(run_reload(&mut manager, &tag_vpn_rows(), 4), []);
        for (n, feed) in (1..).zip(&mut feeds) {
            let mut wire = HashMap::new();
            take_vpn(feed, &mut wire);
            let interest = manager.member_rt_filter(receiver(n)).unwrap();
            let rows = manager.loc_rib.iter_vpn();
            let wanted = rows.filter(|row| interest.matches_any(row.extended_communities()));
            let wanted: HashSet<_> = wanted.map(VpnRibRoute::key).collect();
            some += usize::from(!wanted.is_empty());
            assert_eq!(
                wire.into_keys().collect::<HashSet<_>>(),
                wanted,
                "{seed} {n}"
            );
        }
    }
    assert!(some >= 16, "only {some} clients want a row");
}

/// An interest is compared before the client's queue is known to have room.
/// Five clients without room use up the limit, so the last one moves alone.
#[test]
fn mixed_reload_counts_the_interests_of_full_writers_as_compared() {
    use crate::manager::distribution::TEST_MAX_COMPARED_TARGETS;
    use crate::manager::tests::outbound_prefix_limits::fill_writer;
    for (sets, left_out) in [(6 * (1 + 6), 5), (5 * (1 + 6), 6)] {
        let old = TEST_MAX_COMPARED_TARGETS.replace(sets);
        let (mut manager, mut feeds) = mixed_clients(16, 6, &permit_all(), true);
        distinct_interests(&mut manager, &mut feeds, true);
        let target = tag_vpn_rows();
        let permits: Vec<_> = (1..6).map(|n| fill_writer(&manager, receiver(n))).collect();
        let left = run_reload(&mut manager, &target, 6);
        drop(permits);
        TEST_MAX_COMPARED_TARGETS.set(old);
        assert_eq!(left, (1..=left_out).map(receiver).collect::<Vec<_>>());
        retry(&mut manager, &target, &left);
        for (n, feed) in (1..).zip(&mut feeds) {
            let mut wire = HashMap::new();
            take_vpn(feed, &mut wire);
            assert_eq!(wire.len(), usize::from(VPN_ROWS) + 1, "client {n}");
            assert!(wire.values().all(|row| row.communities().contains(&NEW)));
        }
    }
}

/// The third interest passes the limit. The clients after it have the first
/// one, which needs no comparison.
#[test]
fn mixed_reload_serves_a_compared_interest_after_the_limit() {
    use crate::manager::distribution::TEST_MAX_COMPARED_TARGETS;
    let old = TEST_MAX_COMPARED_TARGETS.replace(3 * (1 + 6));
    let (mut manager, mut feeds) = mixed_clients(16, 6, &permit_all(), true);
    distinct_interests(&mut manager, &mut feeds, true);
    for n in 5..=6 {
        manager.handle_update(RibUpdate::RtcRoutesReceived {
            peer: receiver(n),
            session_id: 1,
            announced: vec![make_rtc_rib_route(MEMBER(n), 201, 100)],
            withdrawn: vec![make_rtc_rib_route(MEMBER(n), 200 + u16::from(n), 100).key()],
        });
    }
    drain_resync_ticks(&mut manager);
    let left = run_reload(&mut manager, &unicast_only_edit(NEW), 6);
    TEST_MAX_COMPARED_TARGETS.set(old);
    assert_eq!(left, [receiver(4)]);
}

/// The source sends a row with two route targets. The client that wants only
/// the second one is sent the change too.
#[test]
fn mixed_reload_sends_a_row_for_its_second_route_target() {
    let (mut manager, mut feeds) = mixed_clients(16, 2, &permit_all(), true);
    let mut row = make_vpn_rib_route_with_rts(SOURCE, 1, vec![rt(300), rt(301)]);
    row.nlri.prefix = rustbgpd_wire::VpnPrefix::v4(Ipv4Addr::new(172, 17, 1, 0), 24).unwrap();
    announce_vpn(&mut manager, peer_v4(SOURCE), 0, row);
    manager.handle_update(RibUpdate::RtcRoutesReceived {
        peer: receiver(2),
        session_id: 1,
        announced: vec![make_rtc_rib_route(MEMBER(2), 301, 100)],
        withdrawn: vec![],
    });
    drain_resync_ticks(&mut manager);
    assert_eq!(run_reload(&mut manager, &tag_vpn_rows(), 2), []);
    for (feed, rows) in feeds.iter_mut().zip([VPN_ROWS, VPN_ROWS + 1]) {
        let mut wire = HashMap::new();
        take_vpn(feed, &mut wire);
        assert_eq!(wire.len(), usize::from(rows));
        assert!(wire.values().all(|row| row.communities().contains(&NEW)));
    }
}

/// Without pages the shared step would send no VPN change.
#[test]
fn mixed_reload_without_pages_moves_each_client_alone() {
    let (mut manager, _feeds) = mixed_clients(64, 2, &permit_all(), true);
    manager.first_group_build_min_routes = usize::MAX;
    let outcome = try_reload(&mut manager, &community_chain(NEW), 2);
    assert_eq!(outcome, (false, vec![receiver(1), receiver(2)]));
}

#[test]
fn mixed_reload_counts_vpn_denials_once_for_equal_clients() {
    let work = |clients: u8, denied: u8| {
        let (mut manager, mut feeds) = mixed_clients(64, clients, &permit_all(), false);
        assert_eq!(
            run_reload(&mut manager, &unicast_edit_denying(OLD, denied), clients),
            []
        );
        while manager.optional_destination_retirement_active() {
            manager.advance_optional_destination_retirement();
        }
        for feed in &mut feeds {
            while feed.try_recv().map(delivered).is_ok() {}
        }
        let before = manager.export_policy_counters[&receiver(1)].snapshot();
        let target = unicast_edit_denying(NEW, denied);
        let (.., commit) = reload_mixed(&mut manager, &target, 64, clients);
        let after = manager.export_policy_counters[&receiver(1)].snapshot();
        assert_eq!(
            after.export_policy_routes_denied - before.export_policy_routes_denied,
            u64::from(denied)
        );
        let gauge = crate::manager::tests::outbound_usage_reload::gauge(
            &manager.metrics,
            "bgp_rib_adj_out_prefixes",
            receiver(1),
            "l3vpn_ipv4_unicast",
        );
        assert_eq!(gauge, Some(f64::from(VPN_ROWS - denied)));
        commit
    };
    assert_eq!(
        work(2, 4) + work(8, 12),
        work(8, 4) + work(2, 12),
        "read the denials for each client"
    );
}

/// The tables hold 1 + 16 and 1 rows. A client that takes no message holds
/// no memory, however many of them there are: with no room at all, or with
/// room for the VPN routes but not for the route targets. If all have room,
/// their withdrawals reach the limit just before the last client.
#[test]
fn mixed_reload_full_writers_leave_the_vpn_limit_to_the_others() {
    use crate::manager::tests::outbound_prefix_limits::fill_writer;
    let withdrawn = std::mem::size_of::<VpnRibRouteKey>() * usize::from(VPN_ROWS);
    let full = u8::try_from((18 * std::mem::size_of::<VpnRibRoute>()).div_ceil(withdrawn)).unwrap();
    for (rtc, room) in [(false, 0), (true, 0), (true, 1), (false, 4096)] {
        let (mut manager, mut feeds) = mixed_clients(1, full + 1, &permit_all(), rtc);
        // The unicast table does not change.
        let mut permit = deny_statement(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8));
        permit.ge = Some(8);
        permit.le = Some(32);
        permit.action = PolicyAction::Permit;
        let target = PolicyChain::new(vec![Policy {
            entries: vec![permit],
            default_action: PolicyAction::Deny,
        }]);
        let permits: Vec<_> = (1..=full)
            .map(|n| {
                let mut permits = fill_writer(&manager, receiver(n));
                permits.truncate(permits.len().saturating_sub(room));
                permits
            })
            .collect();
        let left = run_reload(&mut manager, &target, full + 1);
        let all_ready = room == 4096;
        if all_ready {
            assert_eq!(left, [receiver(full + 1)]);
        } else {
            assert_eq!(left, (1..=full).map(receiver).collect::<Vec<_>>());
        }
        let fallback = if all_ready {
            ("authoritative_cohort", "ineligible_shape", 1.0)
        } else {
            ("authoritative_cohort", "writer_unavailable", full.into())
        };
        assert_paced_fallbacks(&manager.metrics, &[fallback]);
        let last = feeds.last_mut().unwrap();
        let rows = std::iter::from_fn(|| last.try_recv().ok()).map(|u| u.vpn_withdraw.len());
        let sent = usize::from(VPN_ROWS) * usize::from(!all_ready);
        assert_eq!(rows.sum::<usize>(), sent);
        drop(permits);
    }
}

/// The lists of the clients without room would reach the limit.
#[test]
fn mixed_reload_full_writers_leave_the_announcement_limit_to_the_others() {
    use crate::manager::tests::outbound_prefix_limits::fill_writer;
    let clients = 8;
    for room in [0, 1] {
        let (mut manager, mut feeds) = mixed_clients(16, clients, &permit_all(), true);
        distinct_interests(&mut manager, &mut feeds, true);
        let target = tag_vpn_rows();
        let permits: Vec<_> = (1..clients)
            .map(|n| {
                let mut permits = fill_writer(&manager, receiver(n));
                permits.truncate(permits.len() - room);
                permits
            })
            .collect();
        let left = run_reload(&mut manager, &target, clients);
        drop(permits);
        assert_eq!(left, (1..clients).map(receiver).collect::<Vec<_>>());
    }
}

/// Neither table has a row, so no client needs room in its queue.
#[test]
fn mixed_reload_moves_clients_between_empty_tables() {
    for rtc in [false, true] {
        let (mut manager, mut feeds) = mixed_clients(64, 2, &permit_all(), rtc);
        for octet in [10, 11] {
            let deny = deny_statement(Ipv4Prefix::new(Ipv4Addr::new(octet, 0, 0, 0), 8));
            let target = PolicyChain::new(vec![Policy {
                entries: vec![deny],
                default_action: PolicyAction::Deny,
            }]);
            assert_eq!(run_reload(&mut manager, &target, 2), [], "rtc={rtc}");
            for feed in &mut feeds {
                while feed.try_recv().map(delivered).is_ok() {}
            }
            while manager.optional_destination_retirement_active() {
                manager.advance_optional_destination_retirement();
            }
        }
    }
}

/// The route is too long for every session. No client wants it, or all have
/// it already and the policy does not change it. Or many routes are too long
/// for the first client alone.
#[test]
fn mixed_reload_shares_lengths_beside_a_refused_route() {
    let probes = |clients: u8, target: u16, first: usize| {
        let (mut manager, _feeds) = mixed_clients(64, clients, &permit_all(), true);
        let long = make_vpn_rib_route_with_rts(SOURCE, 250, vec![rt(target)]);
        announce_vpn(&mut manager, peer_v4(SOURCE), 0, long);
        let encoders: Vec<_> = (1..=clients)
            .map(|n| {
                let limit = if n == 1 { first } else { 1_000 };
                let encoder = ReusableExactExportEncoder::with_vpn_lengths(n.into(), 1, limit);
                let shared: Arc<dyn crate::update::ExactExportEncoder> = encoder.clone();
                manager.peer_export_encoders.insert(receiver(n), shared);
                encoder
            })
            .collect();
        // Not the route targets, which each client compares for itself.
        let mut tag = if target == 100 {
            deny_statement(Ipv4Prefix::new(Ipv4Addr::new(172, 16, 0, 0), 12))
        } else {
            deny_statement(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0))
        };
        tag.ge = Some(0);
        tag.le = Some(32);
        tag.action = PolicyAction::Permit;
        tag.modifications.communities_add.push(NEW);
        let mut policy = permit_all();
        policy.policies[0].policy.entries.insert(0, tag);
        let refused: &[_] = if first < 1_000 { &[receiver(1)] } else { &[] };
        assert_eq!(run_reload(&mut manager, &policy, clients), refused);
        encoders.iter().map(|e| e.probe_count()).sum::<usize>()
    };
    for (target, first) in [(200, 1_000), (100, 1_000), (200, 100)] {
        assert_eq!(
            probes(8, target, first),
            probes(32, target, first),
            "length checks grew with the clients: {target} {first}"
        );
    }
}

/// The step reads the route target table once for each client that moves.
/// All of them together read no more rows than its floor.
#[test]
fn mixed_reload_bounds_the_route_targets_read_in_the_last_step() {
    const TARGETS: u16 = 250;
    for clients in [8, 32] {
        let (mut manager, mut feeds) = mixed_clients(64, clients, &permit_all(), true);
        manager.handle_update(RibUpdate::RtcRoutesReceived {
            peer: peer_v4(SOURCE),
            session_id: 0,
            announced: (0..TARGETS)
                .map(|n| make_rtc_rib_route(SOURCE, 1_000 + n, 100))
                .collect(),
            withdrawn: vec![],
        });
        drain_resync_ticks(&mut manager);
        for feed in &mut feeds {
            while feed.try_recv().map(delivered).is_ok() {}
        }
        let rows = manager.loc_rib.rtc_len();
        assert!(rows >= TARGETS.into());
        manager.initial_member_replays.min_routes = Some(1);
        let limit = manager.initial_member_replay_min_routes();
        let target = unicast_only_edit(NEW);
        let left = run_reload(&mut manager, &target, clients);
        assert_eq!(usize::from(clients) - left.len(), limit / rows);
        assert_paced_fallbacks(
            &manager.metrics,
            &[(
                "authoritative_cohort",
                "ineligible_shape",
                f64::from(u32::try_from(left.len()).unwrap()),
            )],
        );
        retry(&mut manager, &target, &left);
        drain_resync_ticks(&mut manager);
        for (n, feed) in (1..).zip(&mut feeds) {
            let updates = std::iter::from_fn(|| feed.try_recv().ok().map(delivered));
            let sent: usize = updates
                .map(|u| {
                    assert!(u.rtc_announce.is_empty() && u.rtc_withdraw.is_empty());
                    u.announce.len()
                })
                .sum();
            assert_eq!(sent, 64, "client {n}");
        }
    }
}

/// The VPN rows of the two tables count too: 2 * (64 + 16) rows allow eight
/// clients to read 20 route targets each, the unicast rows alone only six.
#[test]
fn mixed_reload_counts_vpn_rows_for_the_route_targets_read() {
    let old = crate::loc_rib::TEST_PAGE_ROWS.replace(2);
    let (mut manager, mut feeds) = mixed_clients(64, 8, &permit_all(), true);
    let more = 20 - u16::try_from(manager.loc_rib.rtc_len()).unwrap();
    manager.handle_update(RibUpdate::RtcRoutesReceived {
        peer: peer_v4(SOURCE),
        session_id: 0,
        announced: (0..more)
            .map(|n| make_rtc_rib_route(SOURCE, 1_000 + n, 100))
            .collect(),
        withdrawn: vec![],
    });
    drain_resync_ticks(&mut manager);
    for feed in &mut feeds {
        while feed.try_recv().map(delivered).is_ok() {}
    }
    assert_eq!(manager.loc_rib.rtc_len(), 20);
    manager.initial_member_replays.min_routes = Some(1);
    assert!(manager.initial_member_replay_min_routes() < 2 * 64);
    let left = run_reload(&mut manager, &unicast_only_edit(NEW), 8);
    crate::loc_rib::TEST_PAGE_ROWS.set(old);
    assert_eq!(left, []);
}

/// The new client has the pages of its first table, but its route targets
/// are not complete, so it still owes the end of its VPN table.
#[test]
fn mixed_reload_counts_a_new_client_without_its_route_targets() {
    let vpn = MIXED[1];
    let (mut manager, _feeds) = mixed_clients(8_200, 2, &permit_all(), true);
    manager.initial_dump_defer_min_routes = 1;
    manager.initial_member_replays.min_routes = Some(1);
    let peer = receiver(3);
    let mut feed = start_mixed_client(&mut manager, peer, true, &permit_all());
    assert!(manager.is_initial_member_replay(peer));
    let target = community_chain(NEW);
    let (op, reply) = command(&target, false, 3);
    let Reply::Forward(mut reply) = reply else {
        unreachable!()
    };
    manager.handle_update(op);
    assert!(manager.accepted_reload_build());
    for _ in 0..64 {
        while feed.try_recv().map(delivered).is_ok() {}
        manager.wake_initial_member_replay();
        manager.service_initial_member_replay();
    }
    assert!(!manager.is_initial_member_replay(peer));
    assert!(manager.eor.owes(peer, vpn));
    while manager.accepted_reload_build() {
        manager.advance_first_group_build();
    }
    assert_eq!(reply.try_recv().unwrap().unwrap(), [peer]);
    assert_paced_fallbacks(
        &manager.metrics,
        &[("authoritative_cohort", "ineligible_shape", 1.0)],
    );
    retry(&mut manager, &target, &[peer]);
    drain_resync_ticks(&mut manager);
    let mut markers = 0;
    let mut wire = HashMap::new();
    for complete in [false, true] {
        if complete {
            let IpAddr::V4(address) = peer.addr() else {
                unreachable!()
            };
            manager.handle_update(RibUpdate::RtcRoutesReceived {
                peer,
                session_id: 1,
                announced: vec![make_rtc_rib_route(address, 100, 100)],
                withdrawn: vec![],
            });
            manager.handle_update(RibUpdate::EndOfRib {
                peer,
                session_id: 1,
                afi: Afi::Ipv4,
                safi: Safi::RtConstrain,
            });
            for _ in 0..64 {
                manager.wake_initial_member_replay();
                manager.service_initial_member_replay();
            }
            drain_resync_ticks(&mut manager);
        }
        while let Ok(update) = feed.try_recv().map(delivered) {
            markers += update.end_of_rib.iter().filter(|&&f| f == vpn).count();
            wire.extend(update.vpn_announce.iter().map(|r| (r.key(), r.clone())));
        }
        assert_eq!(markers, usize::from(complete));
    }
    assert_eq!(wire.len(), usize::from(VPN_ROWS));
    assert!(wire.values().all(|row| row.communities().contains(&NEW)));
}

/// The pages are encoded for a client that can move. One with a refused route
/// would refuse it again, and the last turn would encode the whole table.
#[test]
fn mixed_reload_does_not_encode_its_pages_for_a_refused_client() {
    let changed = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 1), 32));
    let (mut manager, _feeds) = mixed_clients(4_096, 3, &unicast_only_edit(OLD), false);
    for (n, limit) in [(1, 32), (2, 4_096), (3, 4_096)] {
        let encoder = ReusableExactExportEncoder::with_limits(u64::from(n), 7, 64, limit);
        manager.peer_export_encoders.insert(receiver(n), encoder);
    }
    let mut row = route(changed, SOURCE, 100);
    row.next_hop = IpAddr::V4(OTHER);
    manager.handle_update(test_routes_received(peer_v4(SOURCE), vec![row]));
    drain_route_chunks(&mut manager);
    assert!(manager.peer_unexportable.contains_key(&receiver(1)));
    let left = run_reload(&mut manager, &unicast_only_edit(NEW), 3);
    assert_eq!(left, [receiver(1)]);
    // Without `reload_build/proof_state`, the last turn used the pages.
    let fallback = ("authoritative_cohort", "ineligible_shape", 1.0);
    assert_paced_fallbacks(&manager.metrics, &[fallback]);
}
