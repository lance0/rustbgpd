//! Work that EVPN and L3VPN distribution repeats for every client and route.
//!
//! Each contract runs a fleet of reflection clients and counts one kind of
//! repeated work, and pins what every client receives.

use rustbgpd_policy::{Policy, PolicyAction};

use crate::manager::slice_timing::group_work;

use super::*;

const CLIENTS: u8 = 8;
const ROUTES: u8 = 16;

fn source() -> Ipv4Addr {
    Ipv4Addr::new(192, 0, 2, 1)
}

fn client(n: u8) -> PeerId {
    peer_v4(Ipv4Addr::new(10, 90, 0, n + 1))
}

/// How the receivers and the source of a fleet are configured.
#[derive(Clone)]
struct Fleet {
    families: Vec<(Afi, Safi)>,
    receivers_are_clients: bool,
    source_is_client: bool,
    policy: Option<PolicyChain>,
}

impl Fleet {
    fn clients(families: Vec<(Afi, Safi)>) -> Self {
        Self {
            families,
            receivers_are_clients: true,
            source_is_client: false,
            policy: None,
        }
    }

    fn start(&self) -> (RibManager, Vec<mpsc::Receiver<OutboundRouteUpdate>>) {
        let (_tx, rx) = mpsc::channel(1);
        let cluster_id = Some(Ipv4Addr::new(192, 0, 2, 254));
        let mut manager =
            RibManager::new(rx, dummy_query_rx(), None, cluster_id, BgpMetrics::new());
        let mut join = |peer, is_client, export_policy| {
            let (outbound_tx, mut outbound) = mpsc::channel(8);
            let mut up = super::lifecycle::test_peer_up(peer, 0, outbound_tx);
            if let RibUpdate::PeerUp {
                sendable_families,
                is_ebgp,
                route_reflector_client,
                export_policy: policy,
                ..
            } = &mut up
            {
                sendable_families.clone_from(&self.families);
                *is_ebgp = false;
                *route_reflector_client = is_client;
                *policy = export_policy;
            }
            manager.handle_update(up);
            while outbound.try_recv().map(delivered).is_ok() {}
            outbound
        };
        drop(join(peer_v4(source()), self.source_is_client, None));
        let receivers = (0..CLIENTS)
            .map(|n| join(client(n), self.receivers_are_clients, self.policy.clone()))
            .collect();
        (manager, receivers)
    }
}

/// The units of `stage` that `work` records on this thread.
fn units(stage: &str, work: impl FnOnce()) -> usize {
    let count = || group_work().get(stage).copied().unwrap_or(0);
    let before = count();
    work();
    count() - before
}

fn receive_evpn(manager: &mut RibManager) {
    let mut update = super::lifecycle::test_routes_received(peer_v4(source()), vec![]);
    if let RibUpdate::RoutesReceived { evpn_announced, .. } = &mut update {
        evpn_announced.extend((0..ROUTES).map(|tag| make_evpn_imet(source(), u32::from(tag))));
    }
    manager.handle_update(update);
    while manager.process_next_route_chunk() {}
}

fn receive_vpn(manager: &mut RibManager) {
    receive_vpn_with(manager, 100);
}

fn receive_vpn_with(manager: &mut RibManager, local_pref: u32) {
    manager.handle_update(RibUpdate::VpnRoutesReceived {
        peer: peer_v4(source()),
        session_id: 0,
        announced: (0..ROUTES)
            .map(|n| make_vpn_rib_route(source(), n, 100, local_pref))
            .collect(),
        withdrawn: vec![],
    });
    while manager.process_next_route_chunk() {}
}

/// A chain that permits every route as it is.
fn permit_all() -> PolicyChain {
    PolicyChain::new(vec![Policy {
        entries: vec![],
        default_action: PolicyAction::Permit,
    }])
}

/// How many EVPN and VPN routes each receiver was sent.
fn announced(receivers: &mut [mpsc::Receiver<OutboundRouteUpdate>]) -> Vec<(usize, usize)> {
    receivers
        .iter_mut()
        .map(|outbound| {
            let mut sent = (0, 0);
            while let Ok(update) = outbound.try_recv().map(delivered) {
                sent.0 += update.evpn_announce.len();
                sent.1 += update.vpn_announce.len();
            }
            sent
        })
        .collect()
}

/// A reflection client gets every iBGP route, so nothing depends on whether
/// the route's source is a client too. Only another receiver has to ask: once
/// per EVPN route and receiver, and once per VPN route and update group.
#[test]
fn a_client_receives_routes_without_a_lookup_of_their_source() {
    let routes = usize::from(ROUTES);
    let families = [evpn_sendable(), vpn_sendable()].concat();
    let clients = Fleet::clients(families);
    let ordinary = routes * usize::from(CLIENTS) + routes;
    for (receivers_are_clients, source_is_client, reflected, expected) in [
        // The source is an ordinary receiver, in a VPN group of its own.
        (true, false, true, routes),
        (true, true, true, 0),
        (false, true, true, ordinary),
        (false, false, false, ordinary),
    ] {
        let (mut manager, mut receivers) = Fleet {
            receivers_are_clients,
            source_is_client,
            ..clients.clone()
        }
        .start();
        let lookups = units("rr_source_lookup", || {
            receive_evpn(&mut manager);
            receive_vpn(&mut manager);
        });
        let case = format!("client={receivers_are_clients} source={source_is_client}");
        assert_eq!(lookups, expected, "{case}");
        let each = if reflected { (routes, routes) } else { (0, 0) };
        assert_eq!(
            announced(&mut receivers),
            vec![each; usize::from(CLIENTS)],
            "{case}"
        );
    }
}

/// A client without an export policy is permitted every route, so nothing
/// reads the route's policy context. The permitted counts are still kept.
#[test]
fn routes_without_an_export_policy_build_no_policy_context() {
    let routes = usize::from(ROUTES);
    let clients = usize::from(CLIENTS);
    for (families, evaluated_once_per) in [(evpn_sendable(), clients), (vpn_sendable(), 1)] {
        for (policy, contexts) in [(None, 0), (Some(permit_all()), routes * evaluated_once_per)] {
            let (mut manager, mut receivers) = Fleet {
                source_is_client: true,
                policy,
                ..Fleet::clients(families.clone())
            }
            .start();
            let evpn = families == evpn_sendable();
            let built = units("export_policy_context", || {
                if evpn {
                    receive_evpn(&mut manager);
                } else {
                    receive_vpn(&mut manager);
                }
            });
            assert_eq!(built, contexts, "{families:?}");
            let each = if evpn { (routes, 0) } else { (0, routes) };
            assert_eq!(announced(&mut receivers), vec![each; clients]);
            for n in 0..CLIENTS {
                assert_eq!(
                    manager.export_policy_counters[&client(n)]
                        .snapshot()
                        .export_policy_routes_permitted,
                    u64::from(ROUTES),
                    "{families:?}"
                );
            }
        }
    }
}

#[test]
fn grouped_vpn_refresh_withdraws_every_newly_refused_row() {
    let (mut manager, mut receivers) = Fleet::clients(vpn_sendable()).start();
    receive_vpn(&mut manager);
    let routes = usize::from(ROUTES);
    assert_eq!(
        announced(&mut receivers),
        vec![(0, routes); usize::from(CLIENTS)]
    );
    let peer = client(0);
    let encoder = super::exportability::MockExactExportEncoder::accepting(1);
    manager.peer_export_encoders.insert(peer, encoder.clone());
    let refused = [1, 3].map(|n| make_vpn_rib_route(source(), n, 100, 100).key());
    for (generation, reject, expected) in [(1, false, 0), (2, true, 2), (3, false, 0)] {
        encoder.set_profile(
            generation,
            refused
                .iter()
                .filter(|_| reject)
                .cloned()
                .map(ExactExportKey::Vpn),
        );
        let prior = units("retired_group_prior_keys", || {
            manager.send_route_refresh_response(peer, Afi::Ipv4, Safi::MplsVpn);
        });
        let update = receivers[0].try_recv().map(delivered).unwrap();
        assert_eq!(update.vpn_announce.len(), routes - 2 * usize::from(reject));
        // The withdrawals come from a hash set, in any order.
        assert_eq!(
            update.vpn_withdraw.len(),
            refused.len() * usize::from(reject)
        );
        assert!(
            refused
                .iter()
                .all(|key| update.vpn_withdraw.contains(key) == reject)
        );
        assert_eq!(prior, expected);
    }
}

#[test]
fn grouped_vpn_refresh_only_collects_the_prior_on_probe_failure() {
    let (mut manager, mut receivers) = Fleet::clients(vpn_sendable()).start();
    receive_vpn(&mut manager);
    let routes = usize::from(ROUTES);
    assert_eq!(
        announced(&mut receivers),
        vec![(0, routes); usize::from(CLIENTS)]
    );
    let peer = client(0);
    let encoder = super::exportability::MockExactExportEncoder::accepting(1);
    manager.peer_export_encoders.insert(peer, encoder.clone());
    let refused = make_vpn_rib_route(source(), 3, 100, 100).key();
    for (generation, reject, expected) in [(1, false, 0), (2, true, 1), (3, false, 0)] {
        encoder.set_profile(
            generation,
            reject.then(|| ExactExportKey::Vpn(refused.clone())),
        );
        let prior = units("retired_group_prior_keys", || {
            manager.send_route_refresh_response(peer, Afi::Ipv4, Safi::MplsVpn);
        });
        let update = receivers[0].try_recv().map(delivered).unwrap();
        assert_eq!(update.vpn_announce.len(), routes - usize::from(reject));
        assert_eq!(
            update.vpn_withdraw,
            if reject {
                vec![refused.clone()]
            } else {
                vec![]
            }
        );
        assert_eq!(prior, expected);
    }
}

#[test]
fn vpn_regroup_reuses_only_a_fresh_projection_and_skips_redundant_prior() {
    for count in [8_u8, 32] {
        for inherited in [false, true] {
            let (mut manager, mut receivers) = Fleet::clients(vpn_sendable()).start();
            let peer = client(0);
            manager.handle_update(RibUpdate::VpnRoutesReceived {
                peer: peer_v4(source()),
                session_id: 0,
                announced: (0..count)
                    .map(|n| make_vpn_rib_route(source(), n, 100, 100))
                    .collect(),
                withdrawn: vec![],
            });
            while manager.process_next_route_chunk() {}
            let initial = receivers[0].try_recv().map(delivered).unwrap();
            let sent: HashSet<_> = initial.vpn_announce.iter().map(VpnRibRoute::key).collect();
            assert_eq!(sent.len(), usize::from(count));
            if inherited {
                assert!(manager.capture_group_admitted_keys(peer));
            }
            let mut checked = 0;
            let copied = units("vpn_baseline_prior", || {
                checked = units("vpn_baseline_retain", || {
                    let (reply, _done) = oneshot::channel();
                    manager.handle_update(RibUpdate::ReplacePeerExportPolicy {
                        peer,
                        expected_registration: None,
                        export_policy: Some(PolicyChain::new(vec![Policy {
                            entries: vec![],
                            default_action: PolicyAction::Deny,
                        }])),
                        reply,
                    });
                    manager.resync_dirty_peers(true);
                });
            });
            let update = receivers[0].try_recv().map(delivered).unwrap();
            assert!(update.vpn_announce.is_empty());
            assert_eq!(
                update.vpn_withdraw.iter().cloned().collect::<HashSet<_>>(),
                sent
            );
            assert_eq!(
                (checked, copied),
                (if inherited { sent.len() } else { 0 }, 0)
            );
        }
    }
}

/// A replaced VPN route is announced over the one a client holds. What the
/// client held matters only where its session cannot encode the new route
/// and it is owed a withdrawal; no other client collects those keys.
#[test]
fn only_a_client_with_a_refused_vpn_route_collects_what_it_held() {
    let (mut manager, mut receivers) = Fleet {
        source_is_client: true,
        ..Fleet::clients(vpn_sendable())
    }
    .start();
    let routes = usize::from(ROUTES);
    let clients = usize::from(CLIENTS);
    let everything = vec![(0, routes); clients];
    let held = units("vpn_group_prior_keys", || {
        receive_vpn_with(&mut manager, 100);
    });
    assert_eq!((held, announced(&mut receivers)), (0, everything.clone()));
    let held = units("vpn_group_prior_keys", || {
        receive_vpn_with(&mut manager, 110);
    });
    assert_eq!((held, announced(&mut receivers)), (0, everything));

    let refused = make_vpn_rib_route(source(), 3, 100, 120).key();
    let encoder = super::exportability::MockExactExportEncoder::accepting(1);
    encoder.set_profile(1, [ExactExportKey::Vpn(refused.clone())]);
    manager.peer_export_encoders.insert(client(2), encoder);
    let held = units("vpn_group_prior_keys", || {
        receive_vpn_with(&mut manager, 120);
    });
    assert_eq!(held, routes);
    for (n, outbound) in receivers.iter_mut().enumerate() {
        let update = outbound.try_recv().map(delivered).unwrap();
        let (sent, owed) = if n == 2 {
            (routes - 1, vec![refused.clone()])
        } else {
            (routes, vec![])
        };
        assert_eq!(update.vpn_announce.len(), sent, "client {n}");
        assert_eq!(update.vpn_withdraw, owed, "client {n}");
    }
    // The client no longer holds the route, so refusing it again owes nothing.
    receive_vpn_with(&mut manager, 130);
    let update = receivers[2].try_recv().map(delivered).unwrap();
    assert_eq!(update.vpn_announce.len(), routes - 1);
    assert_eq!(update.vpn_withdraw, vec![]);
}

/// Clients that share one VPN payload and one wire encoding probe it once.
/// A client that encodes differently, one that takes shorter messages and
/// one with a refused route still get an answer of their own.
#[test]
fn vpn_clients_with_one_wire_encoding_probe_a_shared_payload_once() {
    use super::exportability::ReusableExactExportEncoder;
    let mut edit = super::update_groups::deny_statement(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0));
    edit.prefix = None;
    edit.action = PolicyAction::Permit;
    edit.modifications.set_med = Some(7);
    let (mut manager, mut receivers) = Fleet {
        source_is_client: true,
        policy: Some(PolicyChain::new(vec![Policy {
            entries: vec![edit],
            default_action: PolicyAction::Deny,
        }])),
        ..Fleet::clients(vpn_sendable())
    }
    .start();
    let routes = usize::from(ROUTES);
    let clients = usize::from(CLIENTS);
    let install = |manager: &mut RibManager, n: u8, encoder: &Arc<ReusableExactExportEncoder>| {
        let encoder: Arc<dyn crate::update::ExactExportEncoder> = encoder.clone();
        manager.peer_export_encoders.insert(client(n), encoder);
    };
    let same: Vec<_> = (0..CLIENTS)
        .map(|n| ReusableExactExportEncoder::new(u64::from(n), 1))
        .collect();
    for (n, encoder) in (0..).zip(&same) {
        install(&mut manager, n, encoder);
    }
    let probes = |encoders: &[Arc<ReusableExactExportEncoder>]| {
        encoders
            .iter()
            .map(|encoder| encoder.probe_count())
            .sum::<usize>()
    };
    // The group edits its one attribute set once, and the edited payload is
    // the one that is probed.
    let edits = units("export_intern_lookups", || {
        receive_vpn_with(&mut manager, 100);
    });
    assert_eq!(edits, 1);
    assert_eq!(announced(&mut receivers), vec![(0, routes); clients]);
    assert_eq!(probes(&same), routes);
    // The answer holds for one pass: the next one probes its own payload.
    receive_vpn_with(&mut manager, 110);
    assert_eq!(announced(&mut receivers), vec![(0, routes); clients]);
    assert_eq!(probes(&same), 2 * routes);

    let differs = ReusableExactExportEncoder::new(20, 2);
    let short = ReusableExactExportEncoder::with_limits(21, 1, 64, 63);
    install(&mut manager, 3, &differs);
    install(&mut manager, 5, &short);
    receive_vpn_with(&mut manager, 120);
    assert_eq!(probes(&same), 3 * routes);
    assert_eq!(
        (differs.probe_count(), short.probe_count()),
        (routes, routes)
    );
    for (n, outbound) in receivers.iter_mut().enumerate() {
        let update = outbound.try_recv().map(delivered).unwrap();
        let sent = (update.vpn_announce.len(), update.vpn_withdraw.len());
        let expected = if n == 5 { (0, routes) } else { (routes, 0) };
        assert_eq!(sent, expected, "client {n}");
    }

    // The refused client's session now takes longer messages. Its record of
    // refused routes has to be settled route by route, so it probes them.
    let longer = ReusableExactExportEncoder::new(22, 1);
    install(&mut manager, 5, &longer);
    receive_vpn_with(&mut manager, 130);
    assert_eq!(announced(&mut receivers), vec![(0, routes); clients]);
    assert_eq!(longer.probe_count(), routes);
    assert!(!manager.peer_unexportable.contains_key(&client(5)));
    // Now it shares again. Members are visited in no fixed order, so it may
    // be the one that probes for the others.
    let before = probes(&same) + longer.probe_count();
    receive_vpn_with(&mut manager, 140);
    assert_eq!(announced(&mut receivers), vec![(0, routes); clients]);
    assert_eq!(probes(&same) + longer.probe_count(), before + routes);
}

/// The message limits of the clients below, for routes of 64 to 184 bytes:
/// above all, one short of the longest, between shortest and longest, and
/// below all.
const LIMITS: [usize; 4] = [4_096, 183, 120, 63];

/// The third octets of the routes one client was sent, had withdrawn, and
/// has on record as refused.
#[derive(Debug, Default, PartialEq)]
struct Sent {
    announced: Vec<u8>,
    withdrawn: Vec<u8>,
    refused: Vec<u8>,
}

/// Runs passes with routes of different length and returns what each client
/// got in each, and how many probes that took. Results are in visiting order
/// and the client at `at` takes `LIMITS[(at + first) % 4]`. With `held`, all
/// clients have every route before the limits apply. Unless `share`, no two
/// clients have the same wire encoding, so each probes alone.
fn vpn_passes_with_lengths(first: usize, held: bool, share: bool) -> Vec<(Vec<Sent>, usize)> {
    use super::exportability::ReusableExactExportEncoder;
    fn octet(key: &crate::route::VpnRibRouteKey) -> u8 {
        match key.nlri_key.prefix {
            rustbgpd_wire::VpnPrefix::V4 { addr, .. } => addr.octets()[2],
            rustbgpd_wire::VpnPrefix::V6 { .. } => unreachable!("the routes are VPNv4"),
        }
    }
    let sorted = |octets: &mut dyn Iterator<Item = u8>| {
        let mut octets: Vec<_> = octets.collect();
        octets.sort_unstable();
        octets
    };
    let (mut manager, mut receivers) = Fleet {
        source_is_client: true,
        ..Fleet::clients(vpn_sendable())
    }
    .start();
    if held {
        receive_vpn_with(&mut manager, 90);
        assert_eq!(
            announced(&mut receivers),
            vec![(0, usize::from(ROUTES)); usize::from(CLIENTS)]
        );
    }
    // A pass visits its receivers in the order of this map.
    let order: Vec<u8> = manager
        .outbound_peers
        .keys()
        .filter_map(|peer| (0..CLIENTS).find(|&n| client(n) == *peer))
        .collect();
    assert_eq!(order.len(), usize::from(CLIENTS));
    let mut encoders = Vec::new();
    for (at, &n) in order.iter().enumerate() {
        let id = u64::from(n);
        let limit = LIMITS[(at + first) % LIMITS.len()];
        let profile = if share { 1 } else { 1 + id };
        let encoder = ReusableExactExportEncoder::with_vpn_lengths(id, profile, limit);
        encoders.push(Arc::clone(&encoder));
        manager.peer_export_encoders.insert(client(n), encoder);
    }
    let mut probed = 0;
    [100, 110]
        .into_iter()
        .map(|local_pref| {
            receive_vpn_with(&mut manager, local_pref);
            let sent = order
                .iter()
                .map(|&n| {
                    let mut sent = Sent::default();
                    while let Ok(update) = receivers[usize::from(n)].try_recv().map(delivered) {
                        let rows = update.vpn_announce.iter();
                        sent.announced.extend(rows.map(|route| octet(&route.key())));
                        sent.withdrawn.extend(update.vpn_withdraw.iter().map(octet));
                    }
                    let refused = manager.peer_unexportable.get(&client(n));
                    Sent {
                        announced: sorted(&mut sent.announced.into_iter()),
                        withdrawn: sorted(&mut sent.withdrawn.into_iter()),
                        refused: sorted(&mut refused.into_iter().flatten().map(|key| match key {
                            crate::update::ExactExportKey::Vpn(key) => octet(key),
                            _ => unreachable!("the routes are VPN routes"),
                        })),
                    }
                })
                .collect();
            let before = probed;
            probed = encoders.iter().map(|encoder| encoder.probe_count()).sum();
            (sent, probed - before)
        })
        .collect()
}

/// A shared probe answers for the longest route only. A client whose limit
/// lies below it gets exactly what it gets when it probes alone, whether it
/// comes before or after the client whose probes are shared.
#[test]
fn vpn_clients_share_probes_of_routes_with_different_lengths() {
    let clients = usize::from(CLIENTS);
    let routes = usize::from(ROUTES);
    for first in 0..LIMITS.len() {
        for held in [false, true] {
            let shared = vpn_passes_with_lengths(first, held, true);
            let alone = vpn_passes_with_lengths(first, held, false);
            for (pass, (shared, alone)) in shared.iter().zip(&alone).enumerate() {
                let context = format!("first {first} held {held} pass {pass}");
                assert_eq!(shared.0, alone.0, "{context}");
                // Only the second client with room for every route saves its probes.
                assert_eq!(alone.1, clients * routes, "{context}");
                assert_eq!(shared.1, (clients - 1) * routes, "{context}");
                for (at, sent) in shared.0.iter().enumerate() {
                    let limit = LIMITS[(at + first) % LIMITS.len()];
                    let (fits, refused): (Vec<_>, Vec<_>) =
                        (0..ROUTES).partition(|&n| 64 + 8 * usize::from(n) <= limit);
                    let withdrawn = if held && pass == 0 {
                        refused.clone()
                    } else {
                        vec![]
                    };
                    let expected = Sent {
                        announced: fits,
                        withdrawn,
                        refused,
                    };
                    assert_eq!(*sent, expected, "{context} client {at}");
                }
            }
        }
    }
}
