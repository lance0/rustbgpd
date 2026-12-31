//! Compare decoded TCP UPDATEs with a one-turn force. `Member::read_delta`
//! rejects extra End-of-RIBs and terminates at a FIFO keepalive marker.
use super::*;
use rustbgpd_rib::{
    ExactExportCandidate, ExactExportSnapshot, OutboundPrefixLimitConfig, OutboundPrefixLimitPair,
    RibManager,
};
use rustbgpd_wire::COMMUNITY_GRACEFUL_SHUTDOWN;
use std::num::NonZeroU32;

const ROWS: u32 = 10_240;

// Use an already extended-length community attribute. Adding GSHUT then
// costs exactly four more bytes, just beyond the negotiated maximum.
fn borderline(profile: &dyn ExactExportSnapshot) -> Route {
    let make = |count| {
        let mut route = make_sourced_route(SOURCE, v4_prefix(0), 65009);
        AttrSet::edit(&mut route.attributes, |attrs| {
            attrs.push(PathAttribute::Communities((1..=count).collect()));
        });
        route
    };
    let len = |route: &Route| {
        profile
            .probe_announcement(ExactExportCandidate::Unicast {
                route,
                next_hop_override: None,
            })
            .unwrap()
            .encoded_len
    };
    let ceiling = usize::from(rustbgpd_wire::MAX_MESSAGE_LEN);
    let room = ceiling - len(&make(100));
    let row = make(100 + u32::try_from(room / 4).unwrap());
    assert!(len(&row) + 4 > ceiling);
    row
}

#[tokio::test]
async fn local_disposition_reprobes_rs_prepend_after_policy_removes_tag() {
    use rustbgpd_rib::update::RouteExportDisposition::{Committed, Withheld};
    use rustbgpd_wire::LargeCommunity;

    for enabled in [false, true] {
        let (primary, rx) = mpsc::channel(16);
        let (_query, queries) = mpsc::channel(8);
        let mut manager = RibManager::new(rx, queries, None, None, BgpMetrics::new());
        let (mut session, _socket) = shared_group_member(65001).await;
        session.rib_tx = primary.clone();
        session.peer_ip = Ipv4Addr::new(10, 0, 0, 2).into();
        let peer = PeerId::from_addr(session.peer_ip);
        let mut route = borderline(session.publish_export_profile().as_ref());
        route.peer = PeerId::from_ipv4(Ipv4Addr::UNSPECIFIED);
        route.origin_type = rustbgpd_rib::RouteOrigin::Local;
        let tag = LargeCommunity {
            global_admin: 65001,
            local_data1: 103,
            local_data2: 65002,
        };
        AttrSet::edit(&mut route.attributes, |attrs| {
            for attr in attrs.iter_mut() {
                if let PathAttribute::Communities(values) = attr {
                    for value in values {
                        *value |= 65009 << 16;
                    }
                }
            }
            attrs.push(PathAttribute::LargeCommunities(vec![tag]));
        });
        let mut permit = retention_statement(None, PolicyAction::Permit);
        permit.modifications.large_communities_remove.push(tag);
        let policy = PolicyChain::new(vec![Policy {
            entries: vec![permit],
            default_action: PolicyAction::Deny,
        }]);
        if enabled {
            primary
                .send(RibUpdate::SetPeerRsControl {
                    peer,
                    session_id: 1,
                    rs_control_asn: Some(65001),
                })
                .await
                .unwrap();
        }
        let mut exports = register_export_session(&session, 1, Some(policy)).await;
        manager.bench_drain_primary_updates();
        assert_eq!(
            next_export(&mut exports).await.end_of_rib,
            [(Afi::Ipv4, Safi::Unicast)]
        );
        let key = (route.prefix, route.path_id);
        let (reply, injected) = oneshot::channel();
        primary
            .send(RibUpdate::InjectRoute { route, reply })
            .await
            .unwrap();
        manager.bench_drain_primary_updates();
        injected.await.unwrap().unwrap();
        let (reply, result) = oneshot::channel();
        primary
            .send(RibUpdate::QueryLocalRouteExport {
                keys: vec![Some(key)],
                managed: None,
                resume: None,
                page_size: 10,
                reply,
            })
            .await
            .unwrap();
        manager.bench_drain_primary_updates();
        let page = result.await.unwrap().unwrap();
        let row = &page.routes[0].peers[0];
        if enabled {
            assert_eq!(row.disposition, Withheld);
            assert_eq!(row.reason, "exact_export_rejected:message_too_long");
        } else {
            assert_eq!(row.disposition, Committed);
            assert_eq!(row.reason, "");
        }
    }
}

// A nonbinding limit selects the synchronous path without changing a route.
fn limit(manager: &mut RibManager, peer: PeerId) {
    let pair = OutboundPrefixLimitPair {
        ipv4: NonZeroU32::new(ROWS * 2),
        ipv6: None,
    };
    let config = OutboundPrefixLimitConfig {
        neighbors: [(peer.endpoint().unwrap(), pair)].into(),
        ..Default::default()
    };
    let (reply, mut prepared) = oneshot::channel();
    manager.bench_timed_update(RibUpdate::PrepareOutboundPrefixLimits {
        txn: 1,
        config,
        reply,
    });
    prepared.try_recv().unwrap().unwrap();
    let (reply, mut applied) = oneshot::channel();
    manager.bench_timed_update(RibUpdate::ApplyOutboundPrefixLimits {
        txn: 1,
        activate: true,
        reply,
    });
    applied.try_recv().unwrap().unwrap();
}

async fn toggle(member: &mut Member, enabled: bool) {
    let (reply, result) = oneshot::channel();
    assert_eq!(
        member
            .session
            .handle_command(PeerCommand::UpdateGracefulShutdown {
                enabled,
                ticket: crate::CommandTicket::default(),
                reply,
            })
            .await,
        std::ops::ControlFlow::Continue(())
    );
    result.await.unwrap().unwrap();
}

fn check_marker(delta: &Delta, enabled: bool) {
    for attrs in delta.announce.values() {
        let count = attrs
            .iter()
            .filter_map(PathAttribute::communities)
            .flatten()
            .filter(|&&c| c == COMMUNITY_GRACEFUL_SHUTDOWN)
            .count();
        assert_eq!(count, usize::from(enabled));
    }
}

fn refresh(manager: &mut RibManager, peer: PeerId) -> oneshot::Receiver<()> {
    let (reply, mut accepted) = oneshot::channel();
    let (done, completion) = oneshot::channel();
    manager.bench_timed_update(RibUpdate::RefreshPeerOutbound {
        peer,
        reply,
        done: Some(done),
    });
    accepted.try_recv().unwrap().unwrap();
    completion
}

async fn first_marked_page(
    member: &mut Member,
    manager: &mut RibManager,
    peer: PeerId,
) -> oneshot::Receiver<()> {
    toggle(member, true).await;
    let mut pending = refresh(manager, peer);
    for _ in 0..32 {
        assert!(manager.bench_step_refresh_work());
        if !member.exports.is_empty() {
            break;
        }
    }
    let first = member.read_delta().await;
    assert!((1..=1024).contains(&first.announce.len()));
    check_marker(&first, true);
    assert!(matches!(
        pending.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    pending
}

async fn seeded(limited: bool) -> (RibManager, Member, PeerId, Delta) {
    let (primary, rx) = mpsc::channel(32);
    let (_query, queries) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, queries, None, None, BgpMetrics::new());
    let (mut session, socket) = shared_group_member(65001).await;
    session.rib_tx = primary;
    session.peer_ip = Ipv4Addr::new(10, 0, 0, 2).into();
    let peer = PeerId::from_addr(session.peer_ip);
    let row = borderline(session.publish_export_profile().as_ref());
    let exports = register_export_session(&session, 1, None).await;
    let mut member = Member {
        session,
        socket,
        exports,
    };
    manager.bench_drain_primary_updates();
    assert_eq!(
        next_export(&mut member.exports).await.end_of_rib,
        [(Afi::Ipv4, Safi::Unicast)]
    );
    if limited {
        limit(&mut manager, peer);
    }
    let routes = (0..ROWS).map(|i| {
        make_sourced_route(
            SOURCE,
            Ipv4Prefix::new(Ipv4Addr::from(0x0a40_0000 + i), 32),
            65009,
        )
    });
    manager.bench_seed_loc_rib(routes.chain([row]).collect());
    let initial = member.read_delta().await;
    assert_eq!(initial.announce.len(), ROWS as usize + 1);
    assert!(initial.announce.contains_key(&v4_prefix(0)));
    check_marker(&initial, false);
    (manager, member, peer, initial)
}

#[tokio::test]
async fn close_before_page_one_withdraws_the_newly_oversized_route() {
    let (mut manager, mut member, peer, _) = Box::pin(seeded(false)).await;
    toggle(&mut member, true).await;
    let mut done = refresh(&mut manager, peer);
    assert_eq!(done.try_recv(), Err(oneshot::error::TryRecvError::Empty));
    assert!(member.exports.is_empty());
    let (reply, mut closed) = oneshot::channel();
    export::EXACT_BATCH_ROWS.set(0);
    export::UNICAST_PROBE_BUILDS.set(0);
    manager.bench_timed_update(RibUpdate::BeginClose { reply });
    closed.try_recv().unwrap();
    // One shared /32 shape per batch, plus the borderline /24. A scalar
    // probe per row can exhaust the shutdown wait before later writers.
    let rows = ROWS as usize + 1;
    assert_eq!(export::EXACT_BATCH_ROWS.take(), rows);
    assert!(export::UNICAST_PROBE_BUILDS.take() <= rows.div_ceil(1024) + 1);
    let delta = member.read_delta().await;
    assert_eq!(delta.withdraw, BTreeSet::from([v4_prefix(0)]));
    assert!(delta.announce.is_empty());
    assert_eq!(done.try_recv(), Err(oneshot::error::TryRecvError::Closed));
    assert!(!manager.bench_step_refresh_work());
}

async fn run(limited: bool) -> Vec<Delta> {
    let (mut manager, mut member, peer, initial) = Box::pin(seeded(limited)).await;
    let mut phases = Vec::new();
    for (enabled, interrupt) in [(true, false), (false, false), (false, true)] {
        // Clear GSHUT while the first replay is still pending. A continuation
        // rather than a rewind would leave that first page marked.
        let interrupted = if interrupt && !limited {
            Some(first_marked_page(&mut member, &mut manager, peer).await)
        } else {
            None
        };
        toggle(&mut member, enabled).await;
        let mut replay = refresh(&mut manager, peer);
        if let Some(pending) = interrupted {
            assert_eq!(replay.try_recv(), Err(oneshot::error::TryRecvError::Closed));
            replay = pending;
        }
        let mut delta = Delta::default();
        for turn in 0..512 {
            if !member.exports.is_empty() {
                let page = member.read_delta().await;
                if !limited {
                    assert!(page.announce.len() + page.withdraw.len() <= 1024);
                }
                for (key, attrs) in page.announce {
                    assert!(delta.announce.insert(key, attrs).is_none());
                }
                for key in page.withdraw {
                    assert!(delta.withdraw.insert(key));
                }
            }
            if replay.try_recv() == Err(oneshot::error::TryRecvError::Closed) {
                assert_eq!(turn == 0, limited);
                break;
            }
            assert!(turn < 511 && manager.bench_step_refresh_work());
        }
        assert!(!manager.bench_export_pending(peer, Afi::Ipv4));
        check_marker(&delta, enabled);
        if enabled {
            assert_eq!(delta.withdraw, BTreeSet::from([v4_prefix(0)]));
            assert_eq!(delta.announce.len(), ROWS as usize);
            assert!(!delta.announce.contains_key(&v4_prefix(0)));
            assert!(
                delta
                    .announce
                    .keys()
                    .all(|k| initial.announce.contains_key(k))
            );
        } else {
            assert!(
                delta == initial,
                "toggle off did not restore the initial table"
            );
        }
        phases.push(delta);
    }
    phases
}

#[tokio::test]
async fn clean_paged_force_refresh_matches_one_turn_on_the_wire() {
    let expected = Box::pin(run(true)).await;
    let actual = Box::pin(run(false)).await;
    assert!(
        actual == expected,
        "paged and one-turn GSHUT UPDATEs differ"
    );
}
