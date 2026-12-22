use super::*;

type Family = (Afi, Safi);
const WAITER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 83);
const TARGET: Ipv4Addr = Ipv4Addr::new(10, 0, 43, 9);
const LABELED: Family = (Afi::Ipv4, Safi::LabeledUnicast);
const FAMILIES: [Family; 10] = [
    LABELED,
    (Afi::Ipv6, Safi::LabeledUnicast),
    EVPN,
    (Afi::BgpLs, Safi::BgpLs),
    (Afi::BgpLs, Safi::BgpLsVpn),
    (Afi::Ipv4, Safi::RtConstrain),
    (Afi::Ipv4, Safi::FlowSpec),
    (Afi::Ipv6, Safi::FlowSpec),
    (Afi::Ipv4, Safi::FlowSpecVpn),
    (Afi::Ipv6, Safi::FlowSpecVpn),
];

fn announce(m: &mut RibManager, family: Family) {
    match family.1 {
        Safi::BgpLs | Safi::BgpLsVpn => {
            let mut route = make_bgpls_route(SOURCE, 1, 100);
            if family.1 == Safi::BgpLsVpn {
                route.family = BgpLsFamily::LinkStateVpn;
                route.nlri.route_distinguisher = Some([0, 0, 0, 0, 0, 0, 0, 1]);
            }
            receive_bgpls_release_route(m, &route, false);
        }
        Safi::RtConstrain => {
            m.handle_update(RibUpdate::RtcRoutesReceived {
                peer: peer_v4(SOURCE),
                session_id: 0,
                announced: vec![make_rtc_rib_route(SOURCE, 100, 100)],
                withdrawn: vec![],
            });
            drain_route_chunks(m);
        }
        Safi::FlowSpec | Safi::FlowSpecVpn => {
            let mut rule = credit_rule(family.1, 1, 0);
            if family.0 == Afi::Ipv6 {
                rule.afi = Afi::Ipv6;
                rule.rule.components = vec![rustbgpd_wire::FlowSpecComponent::DestinationPrefix(
                    rustbgpd_wire::FlowSpecPrefix::V6(rustbgpd_wire::Ipv6PrefixOffset {
                        prefix: Ipv6Prefix::new("2001:db8:100::".parse().unwrap(), 64),
                        offset: 0,
                    }),
                )];
            }
            receive_discard_rule(m, &rule, false);
        }
        _ => typed_received(m, family, &[(1, 0)], &[], 0),
    }
}

fn rows(u: &OutboundRouteUpdate) -> usize {
    u.labeled_announce.len()
        + u.evpn_announce.len()
        + u.bgpls_announce.len()
        + u.rtc_announce
            .iter()
            .filter(|r| !r.nlri.is_default())
            .count()
        + u.flowspec_announce.len()
}

fn check_answer(sent: &[OutboundRouteUpdate], family: Family) {
    use rustbgpd_wire::RouteRefreshSubtype::{BoRR, EoRR};
    assert_eq!(sent.iter().map(rows).sum::<usize>(), 1, "{family:?}");
    let body = sent.iter().find(|u| rows(u) != 0).unwrap();
    let bracket = [(family.0, family.1, BoRR), (family.0, family.1, EoRR)];
    assert_eq!(body.refresh_markers, bracket);
    assert_eq!(body.end_of_rib, [family]);
    assert_eq!(
        sent.iter().map(|u| u.refresh_markers.len()).sum::<usize>(),
        2
    );
    assert_eq!(sent.iter().map(|u| u.end_of_rib.len()).sum::<usize>(), 1);
    if family.1 == Safi::RtConstrain {
        assert_eq!(
            body.rtc_announce.len(),
            2,
            "the local default and the learned membership"
        );
    }
}

fn force(m: &mut RibManager) {
    let (reply, mut response) = oneshot::channel();
    m.handle_update(RibUpdate::RefreshPeerOutbound {
        peer: peer_v4(TARGET),
        reply,
        done: None,
    });
    response.try_recv().unwrap().unwrap();
}

fn release(family: Family) -> RibUpdate {
    RibUpdate::EndOfRib {
        peer: peer_v4(WAITER),
        session_id: 83,
        afi: family.0,
        safi: family.1,
    }
}

fn collect(
    m: &mut RibManager,
    rx: &mut mpsc::Receiver<OutboundRouteUpdate>,
) -> Vec<OutboundRouteUpdate> {
    drain_unicast_release(m);
    let mut sent = send_all(rx);
    for _ in 0..16 {
        if !m.resync_tick_pending() {
            break;
        }
        m.resync_dirty_peers_bounded();
        sent.extend(send_all(rx));
    }
    sent
}

#[test]
fn forced_hold_matrix() {
    let peer = peer_v4(TARGET);
    for family in FAMILIES {
        for grouped in [false, true] {
            let mut m = deferral_manager(vec![family], 64);
            m.test_force_ungrouped = !grouped;
            let _source = up(&mut m, peer_v4(SOURCE), vec![V4, family]);
            let mut rx = up(&mut m, peer, vec![V4, family]);
            assert_eq!(m.grouped_member_of(peer).is_some(), grouped, "{family:?}");
            send_all(&mut rx);
            announce(&mut m, family);
            announce(&mut m, V4);
            let initial = collect(&mut m, &mut rx);
            assert_eq!(
                initial.iter().map(rows).sum::<usize>(),
                1,
                "initial {family:?}"
            );
            let before = m.adj_rib_out_commit_stats.resync_builds;
            force(&mut m);
            let open = collect(&mut m, &mut rx);
            assert_eq!(open.iter().map(rows).sum::<usize>(), 1);
            assert!(
                open.iter()
                    .all(|u| u.refresh_markers.is_empty() && u.end_of_rib.is_empty())
            );
            assert_eq!(m.adj_rib_out_commit_stats.resync_builds - before, 1);
            assert!(m.selection_deferred_refresh.is_empty());

            let _waiter = connect_families(&mut m, WAITER, vec![family], true);
            assert!(m.selection_deferred(family));
            force(&mut m);
            let early = collect(&mut m, &mut rx);
            assert_eq!(
                early.iter().map(|u| u.announce.len()).sum::<usize>(),
                1,
                "open {family:?}"
            );
            assert_eq!(early.iter().map(rows).sum::<usize>(), 0);
            m.handle_update(release(family));
            let out = collect(&mut m, &mut rx);
            check_answer(&out, family);
            assert!(out.iter().all(|u| u.announce.is_empty()));
            assert!(m.selection_deferred_refresh.is_empty());
        }
    }
}

fn request(m: &mut RibManager) {
    m.handle_update(RibUpdate::RouteRefreshRequest {
        peer: peer_v4(TARGET),
        session_id: 0,
        afi: LABELED.0,
        safi: LABELED.1,
        queued: Arc::new(std::sync::atomic::AtomicBool::new(true)),
    });
}

#[test]
fn a_second_toggle_or_peer_request_shares_one_answer_even_behind_a_full_queue() {
    let peer = peer_v4(TARGET);
    let orders: [[fn(&mut RibManager); 2]; 3] =
        [[force, force], [request, force], [force, request]];
    for actions in orders {
        for full in [false, true] {
            let mut m = deferral_manager(vec![LABELED], 64);
            let _source = up(&mut m, peer_v4(SOURCE), vec![LABELED]);
            let mut rx = up_session(&mut m, peer, 0, vec![LABELED], 4);
            send_all(&mut rx);
            announce(&mut m, LABELED);
            assert_eq!(send_all(&mut rx).iter().map(rows).sum::<usize>(), 1);
            let _waiter = connect_families(&mut m, WAITER, vec![LABELED], true);
            for action in actions {
                action(&mut m);
            }
            assert!(send_all(&mut rx).is_empty());
            let tx = m.outbound_peers[&peer].clone();
            let permits = full.then(|| tx.try_reserve_many(tx.max_capacity()).unwrap());
            m.handle_update(release(LABELED));
            if full {
                assert!(rx.is_empty());
                assert!(m.pending_refresh[&peer].contains(&LABELED));
            }
            drop(permits);
            check_answer(&collect(&mut m, &mut rx), LABELED);
            assert!(!m.pending_refresh.contains_key(&peer));
        }
    }
}

#[test]
fn a_first_table_or_replacement_does_not_inherit_a_refresh() {
    let peer = peer_v4(TARGET);
    for turnover in ["first", "reconnect", "collision"] {
        let mut m = deferral_manager(vec![LABELED], 64);
        let _source = up(&mut m, peer_v4(SOURCE), vec![LABELED]);
        announce(&mut m, LABELED);
        let mut old = (turnover != "first").then(|| up(&mut m, peer, vec![LABELED]));
        let _waiter = connect_families(&mut m, WAITER, vec![LABELED], true);
        if let Some(rx) = &mut old {
            assert_eq!(send_all(rx).iter().map(rows).sum::<usize>(), 1);
            force(&mut m);
            assert!(m.selection_deferred_refresh[&LABELED].contains(&peer));
            if turnover == "reconnect" {
                m.handle_update(RibUpdate::PeerDown {
                    peer,
                    session_id: 0,
                });
                drain_source_departure(&mut m);
            }
        }
        let mut rx = up_session(&mut m, peer, 1, vec![LABELED], 8);
        assert!(m.eor.owes(peer, LABELED));
        assert!(m.selection_deferred_refresh.is_empty());
        force(&mut m);
        assert!(m.selection_deferred_refresh.is_empty());
        assert!(send_all(&mut rx).is_empty());
        m.handle_update(release(LABELED));
        let out = collect(&mut m, &mut rx);
        let mut trace = vec![];
        for u in &out {
            assert_eq!(u.refresh_markers, [], "{turnover}: unexpected refresh");
            trace.extend(u.labeled_announce.iter().map(|_| "row"));
            trace.extend(u.end_of_rib.iter().map(|_| "eor"));
        }
        assert_eq!(trace, ["row", "eor"], "{turnover}");
        assert!(old.is_none_or(|rx| rx.is_empty()));
    }
}

#[test]
fn typed_family_releases_first_without_an_owed_marker_while_unicast_keeps_the_force() {
    let peer = peer_v4(TARGET);
    for first in [LABELED, V4] {
        let families = vec![V4, LABELED];
        let mut m = deferral_manager(families.clone(), 64);
        let _source = up(&mut m, peer_v4(SOURCE), families.clone());
        let mut rx = up(&mut m, peer, families.clone());
        send_all(&mut rx);
        announce(&mut m, LABELED);
        let mut table = TypedWire::new();
        assert_eq!(apply_typed_wire(&mut table, &send_all(&mut rx)), (1, 0));
        let _waiter = connect_families(&mut m, WAITER, families.clone(), true);
        assert!(m.selection_deferred(V4) && m.selection_deferred(LABELED));
        force(&mut m);
        announce(&mut m, V4);
        assert!(m.force_outbound_peers.contains(&peer));
        assert!(!m.eor.owes(peer, LABELED));
        assert!(send_all(&mut rx).is_empty());
        m.handle_update(release(first));
        let out = collect(&mut m, &mut rx);
        apply_typed_wire(&mut table, &out);
        if first == LABELED {
            assert!(m.selection_deferred(V4));
            assert!(m.force_outbound_peers.contains(&peer));
            assert_eq!(out.iter().map(rows).sum::<usize>(), 1);
            assert!(m.selection_deferred_refresh.is_empty());
            m.handle_update(release(V4));
            let last = collect(&mut m, &mut rx);
            apply_typed_wire(&mut table, &last);
            assert_eq!(last.iter().map(|u| u.announce.len()).sum::<usize>(), 1);
            // The existing whole-peer force may repeat the labeled row at unicast release.
            assert!(last.iter().map(rows).sum::<usize>() <= 1);
            assert!(
                out.iter()
                    .chain(&last)
                    .all(|u| u.refresh_markers.is_empty() && u.end_of_rib.is_empty())
            );
        } else {
            assert_eq!(out.iter().map(|u| u.announce.len()).sum::<usize>(), 1);
            assert_eq!(out.iter().map(rows).sum::<usize>(), 0);
            m.handle_update(release(LABELED));
            let last = collect(&mut m, &mut rx);
            check_answer(&last, LABELED);
            apply_typed_wire(&mut table, &last);
        }
        assert!(!m.force_outbound_peers.contains(&peer));
        assert!(m.selection_deferred_refresh.is_empty() && !m.pending_refresh.contains_key(&peer));
        let mut fresh = up(&mut m, peer_v4(Ipv4Addr::new(10, 0, 43, 10)), families);
        let mut expected = TypedWire::new();
        assert_eq!(
            apply_typed_wire(&mut expected, &collect(&mut m, &mut fresh)),
            (2, 0)
        );
        assert_eq!(table, expected);
    }
}

#[test]
fn the_force_is_transferred_only_after_admission_and_survives_regroup() {
    let peer = peer_v4(TARGET);
    for retry_in_hold in [true, false] {
        let mut m = deferral_manager(vec![LABELED], 64);
        m.test_force_ungrouped = false;
        let _source = up(&mut m, peer_v4(SOURCE), vec![LABELED, V4]);
        let mut rx = up_session(&mut m, peer, 0, vec![LABELED, V4], 8);
        send_all(&mut rx);
        announce(&mut m, LABELED);
        announce(&mut m, V4);
        send_all(&mut rx);
        let _waiter = connect_families(&mut m, WAITER, vec![LABELED], true);
        let tx = m.outbound_peers[&peer].clone();
        let permits = tx.try_reserve_many(tx.max_capacity()).unwrap();
        refresh_full_receiver(&mut m, peer);
        assert!(m.selection_deferred_refresh.is_empty());
        drop(permits);
        if retry_in_hold {
            collect(&mut m, &mut rx);
            assert!(m.selection_deferred_refresh[&LABELED].contains(&peer));
            assert!(m.grouped_member_of(peer).is_some());
            m.replace_peer_export_policy_synchronously(
                peer,
                Some(ungroupable_deny(route_prefix(99))),
            )
            .unwrap();
            assert!(m.grouped_member_of(peer).is_none());
            assert_eq!(collect(&mut m, &mut rx).iter().map(rows).sum::<usize>(), 0);
        }
        m.handle_update(release(LABELED));
        let sent = collect(&mut m, &mut rx);
        assert_eq!(sent.iter().map(rows).sum::<usize>(), 1);
        if retry_in_hold {
            check_answer(&sent, LABELED);
        }
    }
}

#[test]
fn local_flowspec_still_goes_immediately_and_repeats_in_the_complete_answer() {
    let family = (Afi::Ipv4, Safi::FlowSpec);
    let mut m = deferral_manager(vec![family], 64);
    let _source = up(&mut m, peer_v4(SOURCE), vec![family]);
    let mut rx = up(&mut m, peer_v4(TARGET), vec![family]);
    send_all(&mut rx);
    announce(&mut m, family);
    send_all(&mut rx);
    let _waiter = connect_families(&mut m, WAITER, vec![family], true);
    let mut rule = make_flowspec_route(Ipv4Addr::UNSPECIFIED);
    rule.peer = PeerId::LOCAL;
    let (reply, mut result) = oneshot::channel();
    m.handle_update(RibUpdate::InjectFlowSpec { route: rule, reply });
    result.try_recv().unwrap().unwrap();
    send_all(&mut rx);
    force(&mut m);
    let sources = |out: Vec<OutboundRouteUpdate>| {
        out.iter()
            .flat_map(|u| &u.flowspec_announce)
            .map(|r| r.peer)
            .collect::<Vec<_>>()
    };
    assert_eq!(sources(send_all(&mut rx)), [PeerId::LOCAL]);
    m.handle_update(release(family));
    let mut after = sources(collect(&mut m, &mut rx));
    after.sort_unstable();
    let mut expected = [PeerId::LOCAL, peer_v4(SOURCE)];
    expected.sort_unstable();
    assert_eq!(after, expected);
}

#[test]
fn an_orf_reset_keeps_the_unicast_gate_and_recovers_the_held_sibling() {
    let peer = peer_v4(TARGET);
    let mut m = deferral_manager(vec![LABELED], 64);
    let _source = up(&mut m, peer_v4(SOURCE), vec![LABELED, V4]);
    let (out, mut rx) = mpsc::channel(16);
    let mut registration = peer_up_message(peer, vec![V4, LABELED], out);
    if let RibUpdate::PeerUp {
        negotiated_orf_recv,
        ..
    } = &mut registration
    {
        negotiated_orf_recv.push(V4);
    }
    m.handle_update(registration);
    send_all(&mut rx);
    announce(&mut m, LABELED);
    announce(&mut m, V4);
    send_all(&mut rx);
    let _waiter = connect_families(&mut m, WAITER, vec![LABELED], true);
    let (reply, mut result) = oneshot::channel();
    m.handle_update(RibUpdate::PeerOrfUpdate {
        peer,
        session_id: 0,
        afi: V4.0,
        safi: V4.1,
        when: WhenToRefresh::Unknown(0x7f),
        groups: vec![vec![]],
        reply,
    });
    result.try_recv().unwrap().unwrap();
    assert!(send_all(&mut rx).is_empty());
    m.handle_update(release(LABELED));
    let out = collect(&mut m, &mut rx);
    check_answer(&out, LABELED);
    assert!(out.iter().all(|u| u.announce.is_empty()));
    assert!(m.peer_orf_pending[&peer].contains(&V4));
}
