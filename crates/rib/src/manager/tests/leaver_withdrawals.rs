//! A client that is behind when it leaves its update group holds routes that
//! its private table does not have. Whatever then keeps such a route from the
//! client, a rule of the staging pass or a gate of the final commit, must
//! still withdraw it.

use rustbgpd_policy::{NeighborSetMatch, Policy, PolicyAction, PolicyChain};

use super::outbound_prefix_limits::{apply, limit_config, prepare};
use super::update_groups::deny_statement;
use super::*;
use crate::update::ExactExportKey;

const SOURCE: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
const CLIENT: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
const FOUNDER: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 3);
const RS_ASN: u32 = 64_512;
/// The export policy of both clients denies routes with this community.
const DENIED: u32 = 0xFDE8_029A;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Leave {
    Stays,
    SlowPeerIsolation,
    OwnPolicy,
}

/// Why the client may not keep the route.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Loss {
    // Gates of the final commit.
    OnlyToCustomer,
    Unencodable,
    OutboundLimit,
    // Rules of the staging pass.
    PolicyDeny,
    NoExport,
    NoAdvertise,
    LlgrStale,
    ControlCommunity,
    SplitHorizon,
}

impl Loss {
    const ALL: [Self; 9] = [
        Self::OnlyToCustomer,
        Self::Unencodable,
        Self::OutboundLimit,
        Self::PolicyDeny,
        Self::NoExport,
        Self::NoAdvertise,
        Self::LlgrStale,
        Self::ControlCommunity,
        Self::SplitHorizon,
    ];

    fn attribute(self) -> Option<PathAttribute> {
        let community = match self {
            Self::OnlyToCustomer => return Some(PathAttribute::OnlyToCustomer(64_500)),
            Self::PolicyDeny => DENIED,
            Self::NoExport => rustbgpd_wire::COMMUNITY_NO_EXPORT,
            Self::NoAdvertise => rustbgpd_wire::COMMUNITY_NO_ADVERTISE,
            Self::LlgrStale => rustbgpd_wire::COMMUNITY_LLGR_STALE,
            Self::ControlCommunity => RS_ASN,
            Self::Unencodable | Self::OutboundLimit | Self::SplitHorizon => return None,
        };
        Some(PathAttribute::Communities(vec![community]))
    }
}

#[derive(Clone, Copy, Debug)]
struct Case {
    loss: Loss,
    leave: Leave,
    leaves_first: bool,
    /// The RIB can record what the client holds.
    proof: bool,
    refresh: bool,
}

fn prefix(n: u8) -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::new(10, 200, n, 0), 24)
}

fn policy(own: bool) -> PolicyChain {
    let mut denied = deny_statement(prefix(1));
    denied.prefix = None;
    denied.match_community = vec![rustbgpd_policy::CommunityMatch::Standard { value: DENIED }];
    let mut entries = vec![denied];
    if own {
        let mut other_neighbor = deny_statement(prefix(9));
        other_neighbor.match_neighbor_set = Some(
            NeighborSetMatch {
                addresses: vec![],
                remote_asns: vec![64_999],
                peer_groups: vec![],
            }
            .into(),
        );
        entries.push(other_neighbor);
    }
    PolicyChain::new(vec![Policy {
        entries,
        default_action: PolicyAction::Permit,
    }])
}

fn deliver(rx: &mut mpsc::Receiver<OutboundRouteUpdate>, held: &mut BTreeSet<Prefix>) {
    while let Ok(update) = rx.try_recv() {
        for (key, _) in update.unicast_withdrawals() {
            held.remove(key);
        }
        for (i, route) in update.announce.iter().enumerate() {
            if update.announces(i) {
                held.insert(route.prefix);
            }
        }
    }
}

fn feed(m: &mut RibManager, source: Ipv4Addr, session_id: u64, row: Route) {
    m.handle_update(lifecycle::test_session_routes_received(
        peer_v4(source),
        session_id,
        vec![row],
    ));
    drain_route_chunks(m);
}

fn lose(m: &mut RibManager, encoder: &exportability::MockExactExportEncoder, loss: Loss) {
    let mut row = make_route_with_lp(prefix(1), SOURCE, 200);
    if let Some(attribute) = loss.attribute() {
        AttrSet::edit(&mut row.attributes, |attributes| attributes.push(attribute));
    }
    match loss {
        Loss::Unencodable => {
            encoder.set_profile(1, [ExactExportKey::Unicast(Prefix::V4(prefix(1)), 0)]);
        }
        Loss::OutboundLimit => {
            // Four routes compete for the two places that it allows.
            let config = limit_config(&[(peer_v4(CLIENT), Some(2), None)], &[]);
            prepare(m, 1, config).unwrap();
            apply(m, 1, true).unwrap();
            for other in [0, 3] {
                feed(m, SOURCE, 0, make_route(prefix(other), SOURCE));
            }
        }
        Loss::SplitHorizon => {
            let row = make_route_with_lp(prefix(1), CLIENT, 900);
            return feed(m, CLIENT, 1, row);
        }
        _ => {}
    }
    feed(m, SOURCE, 0, row);
}

fn leave(m: &mut RibManager, how: Leave) {
    let peer = peer_v4(CLIENT);
    match how {
        Leave::Stays => {}
        Leave::SlowPeerIsolation => m.handle_update(RibUpdate::PeerSlowState {
            peer,
            session_id: 1,
            slow: true,
        }),
        Leave::OwnPolicy => m.handle_update(RibUpdate::ReplacePeerExportPolicy {
            peer,
            expected_registration: None,
            export_policy: Some(policy(true)),
            reply: oneshot::channel().0,
        }),
    }
    assert_eq!(
        m.grouped_member_of(peer).is_some(),
        how == Leave::Stays,
        "{how:?}"
    );
}

/// Whether the client keeps the route after its resync, and after the source
/// has withdrawn it.
fn keeps(case: Case) -> [bool; 2] {
    let (_tx, rx) = mpsc::channel(64);
    let mut m = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    register_test_peer(&mut m, peer_v4(SOURCE), 0);
    let client = peer_v4(CLIENT);
    let encoder = exportability::MockExactExportEncoder::accepting(1);
    let mut writers = [FOUNDER, CLIENT].map(|address| {
        let (tx, rx) = mpsc::channel(8);
        let mut up = lifecycle::test_peer_up(peer_v4(address), 1, tx);
        if let RibUpdate::PeerUp { export_policy, .. } = &mut up {
            *export_policy = Some(policy(false));
        }
        for mut update in reconnect_registration(peer_v4(address), 1, up) {
            match &mut update {
                RibUpdate::SetPeerExportContext { local_role, .. } => {
                    *local_role = Some(rustbgpd_wire::BgpRole::Customer);
                }
                RibUpdate::SetPeerRsControl { rs_control_asn, .. } => {
                    *rs_control_asn = Some(RS_ASN);
                }
                RibUpdate::SetPeerExportEncoder { encoder: slot, .. } if address == CLIENT => {
                    *slot = encoder.clone();
                }
                _ => {}
            }
            m.handle_update(update);
        }
        rx
    });
    feed(&mut m, SOURCE, 0, make_route(prefix(1), SOURCE));
    feed(&mut m, SOURCE, 0, make_route(prefix(2), SOURCE));
    let mut held = BTreeSet::new();
    deliver(&mut writers[1], &mut held);
    assert_eq!(held.len(), 2);
    assert!(m.grouped_member_of(client).is_some());
    if !case.proof {
        m.pending_group_admitted.set_test_daemon_limit(0);
    }

    let writer = m.outbound_peers[&client].clone();
    let full: Vec<_> = std::iter::from_fn(|| writer.clone().try_reserve_owned().ok()).collect();
    // A missed update of another route leaves the client behind.
    feed(
        &mut m,
        SOURCE,
        0,
        make_route_with_lp(prefix(2), SOURCE, 300),
    );
    assert!(m.dirty_peers.contains(&client));
    if case.leaves_first {
        leave(&mut m, case.leave);
        lose(&mut m, &encoder, case.loss);
    } else {
        lose(&mut m, &encoder, case.loss);
        leave(&mut m, case.leave);
    }
    assert!(m.dirty_peers.contains(&client));
    assert_eq!(m.pending_group_admitted.get(&client).is_some(), case.proof);
    drop(full);
    for _ in 0..8 {
        deliver(&mut writers[1], &mut held);
        m.resync_dirty_peers(true);
    }
    deliver(&mut writers[1], &mut held);
    assert!(!m.dirty_peers.contains(&client));
    if case.refresh {
        m.handle_update(RibUpdate::RouteRefreshRequest {
            peer: client,
            session_id: 1,
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            queued: Arc::default(),
        });
        deliver(&mut writers[1], &mut held);
    }
    if case.loss == Loss::OutboundLimit {
        // Any two of the routes may stay.
        return [held.len() != 2; 2];
    }
    let route = Prefix::V4(prefix(1));
    let after_resync = held.contains(&route);
    let mut gone = lifecycle::test_routes_received(peer_v4(SOURCE), vec![]);
    if let RibUpdate::RoutesReceived { withdrawn, .. } = &mut gone {
        withdrawn.push((route, 0));
    }
    m.handle_update(gone);
    drain_route_chunks(&mut m);
    deliver(&mut writers[1], &mut held);
    assert!(held.contains(&Prefix::V4(prefix(2))));
    [after_resync, held.contains(&route)]
}

#[test]
fn a_behind_client_that_leaves_its_group_loses_every_route_it_may_not_keep() {
    let mut stale = Vec::new();
    for loss in Loss::ALL {
        for leave in [Leave::Stays, Leave::SlowPeerIsolation, Leave::OwnPolicy] {
            for bits in 0..8 {
                let case = Case {
                    loss,
                    leave,
                    leaves_first: bits & 1 != 0,
                    proof: bits & 2 != 0,
                    refresh: bits & 4 != 0,
                };
                let kept = keeps(case);
                if kept != [false; 2] {
                    stale.push(format!("{case:?}: kept [resync, withdrawal] = {kept:?}"));
                }
            }
        }
    }
    assert!(stale.is_empty(), "\n{}", stale.join("\n"));
}
