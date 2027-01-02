//! Opt-in replay of the cases written by `formal/bestpath/Vectors.lean`.
//!
//! `pair` checks the comparators, `select` a one-shot `LocRib` recompute and
//! `update` the Loc-RIB best after each received UPDATE, where the manager may
//! keep the stored best instead of reading every candidate.

use std::cmp::Ordering;
use std::io::BufRead;
use std::str::FromStr;

use rustbgpd_wire::{AspaValidation, COMMUNITY_LLGR_STALE};

use super::*;
use crate::best_path::{
    ValidationRanking, best_path_cmp, best_path_cmp_orr, best_path_cmp_orr_with_reason,
    best_path_cmp_with_reason,
};
use crate::loc_rib::{
    LocRib, labeled_tiebreak, labeled_tiebreak_orr, vpn_tiebreak, vpn_tiebreak_orr,
};
use crate::peer_id::PeerEndpoint;
use crate::route::{AspaContextId, LabeledRibRoute, ReceivedAt, RouteOrigin};

fn prefix() -> Prefix {
    Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24))
}

/// `-` is an absent value.
fn opt<T: FromStr>(field: &str) -> Option<T> {
    (field != "-").then(|| {
        field
            .parse()
            .unwrap_or_else(|_| panic!("bad field {field}"))
    })
}

fn indexes(field: &str) -> Vec<usize> {
    let list = (field != "-").then(|| field.split(','));
    list.into_iter()
        .flatten()
        .map(|index| index.parse().unwrap())
        .collect()
}

fn as_path(field: &str) -> AsPath {
    let segment = |segment: &str| {
        let (kind, len) = segment.split_at(3);
        let asns = vec![65001; len.parse().unwrap()];
        match kind {
            "seq" => AsPathSegment::AsSequence(asns),
            "set" => AsPathSegment::AsSet(asns),
            _ => panic!("bad segment {segment}"),
        }
    };
    let segments = (field != "empty").then(|| field.split('+').map(segment));
    AsPath {
        segments: segments.into_iter().flatten().collect(),
    }
}

fn parse_origin(field: &str) -> Origin {
    match field {
        "igp" => Origin::Igp,
        "egp" => Origin::Egp,
        "incomplete" => Origin::Incomplete,
        _ => panic!("bad origin {field}"),
    }
}

/// One generated route in each family's type.
struct Candidate {
    unicast: Route,
    vpn: VpnRibRoute,
    labeled: LabeledRibRoute,
    cost: Option<u64>,
}

impl Candidate {
    /// The next hop carries the position in the case, so an equally ranked
    /// path with a stale payload is a mismatch too.
    fn parse(fields: &[&str], index: usize, peers: &[PeerId]) -> Self {
        let &[
            handle,
            path_id,
            kind,
            router_id,
            stale,
            llgr_stale,
            llgr_community,
            rpki,
            aspa,
            local_pref,
            path,
            origin,
            med,
            originator_id,
            cluster_list,
            cost,
            srv6_usable,
            listed,
        ] = fields
        else {
            panic!("bad route {fields:?}")
        };
        let mut attributes = vec![];
        attributes.extend(opt(local_pref).map(PathAttribute::LocalPref));
        attributes.extend((path != "-").then(|| PathAttribute::AsPath(as_path(path))));
        attributes.extend((origin != "-").then(|| PathAttribute::Origin(parse_origin(origin))));
        attributes.extend(opt(med).map(PathAttribute::Med));
        attributes.extend(
            opt(originator_id).map(|id| PathAttribute::OriginatorId(Ipv4Addr::from_bits(id))),
        );
        attributes.extend(
            opt(cluster_list)
                .map(|len| PathAttribute::ClusterList(vec![Ipv4Addr::new(192, 0, 2, 9); len])),
        );
        if llgr_community == "1" {
            attributes.push(PathAttribute::Communities(vec![COMMUNITY_LLGR_STALE]));
        }
        if srv6_usable == "0" {
            attributes.push(crate::srv6::tests::service_attribute(
                5,
                "2001:db8:111:1::".parse().unwrap(),
                19,
                Some([255; 6]),
            ));
        }
        let mut unicast = Route {
            prefix: prefix(),
            next_hop: IpAddr::V4(Ipv4Addr::new(198, 51, 100, u8::try_from(index).unwrap())),
            link_local_next_hop: None,
            next_hop_scope: None,
            peer: peers[handle.parse::<usize>().unwrap()],
            attributes: AttrSet::new(attributes),
            received_at: ReceivedAt::now(),
            origin_type: match kind {
                "ebgp" => RouteOrigin::Ebgp,
                "ibgp" => RouteOrigin::Ibgp,
                "local" => RouteOrigin::Local,
                _ => panic!("bad kind {kind}"),
            },
            peer_router_id: Ipv4Addr::from_bits(router_id.parse().unwrap()),
            is_stale: stale == "1",
            status: (llgr_stale == "1").into(),
            path_id: path_id.parse().unwrap(),
            validation_state: match rpki {
                "valid" => RpkiValidation::Valid,
                "notFound" => RpkiValidation::NotFound,
                "invalid" => RpkiValidation::Invalid,
                _ => panic!("bad RPKI state {rpki}"),
            },
            aspa_state: match aspa {
                "valid" => AspaValidation::Valid,
                "unknown" => AspaValidation::Unknown,
                "invalid" => AspaValidation::Invalid,
                _ => panic!("bad ASPA state {aspa}"),
            },
            received_as_path: None,
            aspa_context: AspaContextId::DEFAULT,
        };
        unicast.status.set_listed(listed == "1");
        macro_rules! same_inputs {
            ($route:expr) => {{
                let mut route = $route;
                route.next_hop = unicast.next_hop;
                route.peer = unicast.peer;
                route.attributes = Arc::clone(&unicast.attributes);
                route.origin_type = unicast.origin_type;
                route.peer_router_id = unicast.peer_router_id;
                route.is_stale = unicast.is_stale;
                route.set_llgr_stale(unicast.is_llgr_stale());
                route.path_id = unicast.path_id;
                route
            }};
        }
        Self {
            vpn: same_inputs!(make_vpn_rib_route(Ipv4Addr::UNSPECIFIED, 0, 100, 100)),
            labeled: same_inputs!(make_labeled_rib_route(Ipv4Addr::UNSPECIFIED, 0, 100, 100)),
            cost: opt(cost),
            unicast,
        }
    }
}

fn position(next_hop: IpAddr) -> usize {
    let IpAddr::V4(next_hop) = next_hop else {
        panic!("generated next hop")
    };
    usize::from(next_hop.octets()[3])
}

/// The Loc-RIB best as a position in the case.
fn installed(loc_rib: &LocRib, family: &str, case: &[Candidate]) -> Option<usize> {
    let next_hop = match family {
        "unicast" => loc_rib.get(&prefix()).map(|best| best.next_hop),
        "vpn" => loc_rib
            .get_vpn(&case[0].vpn.nlri.key())
            .map(|best| best.next_hop),
        "labeled" => loc_rib
            .get_labeled(&case[0].labeled.nlri.key())
            .map(|best| best.next_hop),
        _ => panic!("bad family {family}"),
    };
    next_hop.map(position)
}

/// `0.0.0.0` originates local routes; every other endpoint gets a session.
fn register(managers: &mut [RibManager; 2], version: &str, addr: &str, interface: &str) -> PeerId {
    let addr = match version {
        "4" => IpAddr::V4(Ipv4Addr::from_bits(addr.parse().unwrap())),
        _ => IpAddr::V6(Ipv6Addr::from_bits(addr.parse().unwrap())),
    };
    if PeerId::from_addr(addr) == LOCAL_PEER {
        return LOCAL_PEER;
    }
    let interface = (interface != "-").then_some(interface);
    let peer = PeerId::allocate(PeerEndpoint::new(addr, interface, None));
    for manager in managers {
        register_test_peer(manager, peer, 0);
    }
    peer
}

/// One UPDATE from one neighbor through the production receive path. Local
/// routes come from the configuration or the injection commands.
fn receive(manager: &mut RibManager, family: &str, withdrawn: &[&Candidate], new: &[&Candidate]) {
    let Some(first) = withdrawn.iter().chain(new).next() else {
        return;
    };
    let peer = first.unicast.peer;
    match family {
        "unicast" if peer == LOCAL_PEER => {
            let configured = |routes: &[&Candidate]| -> Vec<Route> {
                let routes = routes.iter().map(|route| route.unicast.clone());
                routes.filter(Route::is_configured).collect()
            };
            let (routes, gone) = (configured(new), configured(withdrawn));
            if !(routes.is_empty() && gone.is_empty()) {
                manager.handle_update(RibUpdate::UpdateConfiguredRoutes {
                    withdrawn: gone.iter().map(|route| route.prefix).collect(),
                    routes,
                });
                drain_route_chunks(manager);
            }
            let injected = |route: &&&Candidate| !route.unicast.is_configured();
            for route in withdrawn.iter().filter(injected) {
                let (reply, mut result) = oneshot::channel();
                manager.handle_update(RibUpdate::WithdrawInjected {
                    prefix: prefix(),
                    path_id: route.unicast.path_id,
                    allow_missing: true,
                    owner: String::new(),
                    override_owner: false,
                    reply,
                });
                drain_route_chunks(manager);
                assert!(result.try_recv().unwrap().is_ok());
            }
            for route in new.iter().filter(injected) {
                let (reply, mut result) = oneshot::channel();
                let route = route.unicast.clone();
                manager.handle_update(RibUpdate::InjectRoute { route, reply });
                drain_route_chunks(manager);
                assert!(result.try_recv().unwrap().is_ok());
            }
        }
        "unicast" => manager.enqueue_routes_received(
            peer,
            new.iter().map(|route| route.unicast.clone()).collect(),
            withdrawn
                .iter()
                .map(|route| (prefix(), route.unicast.path_id))
                .collect(),
            vec![],
            vec![],
            vec![],
            vec![],
            None,
        ),
        "vpn" => manager.handle_update(RibUpdate::VpnRoutesReceived {
            peer,
            session_id: 0,
            announced: new.iter().map(|route| route.vpn.clone()).collect(),
            withdrawn: withdrawn.iter().map(|route| route.vpn.key()).collect(),
        }),
        "labeled" => manager.handle_update(RibUpdate::LabeledRoutesReceived {
            peer,
            session_id: 0,
            announced: new.iter().map(|route| route.labeled.clone()).collect(),
            withdrawn: withdrawn.iter().map(|route| route.labeled.key()).collect(),
        }),
        _ => panic!("bad family {family}"),
    }
    drain_route_chunks(manager);
}

fn compare(
    family: &str,
    ranking: ValidationRanking,
    a: &Candidate,
    b: &Candidate,
    orr: bool,
) -> (Ordering, Option<String>) {
    match (family, orr) {
        ("unicast", false) => {
            let (ordering, reason) = best_path_cmp_with_reason(&a.unicast, &b.unicast, ranking);
            assert_eq!(ordering, best_path_cmp(&a.unicast, &b.unicast, ranking));
            (ordering, Some(reason.to_string()))
        }
        ("unicast", true) => {
            let (ordering, reason) =
                best_path_cmp_orr_with_reason(&a.unicast, &b.unicast, a.cost, b.cost, ranking);
            assert_eq!(
                ordering,
                best_path_cmp_orr(&a.unicast, &b.unicast, a.cost, b.cost, ranking)
            );
            (ordering, Some(reason.to_string()))
        }
        ("vpn", false) => (vpn_tiebreak(&a.vpn, &b.vpn), None),
        ("vpn", true) => (vpn_tiebreak_orr(&a.vpn, &b.vpn, a.cost, b.cost), None),
        ("labeled", false) => (labeled_tiebreak(&a.labeled, &b.labeled), None),
        ("labeled", true) => (
            labeled_tiebreak_orr(&a.labeled, &b.labeled, a.cost, b.cost),
            None,
        ),
        _ => panic!("bad family {family}"),
    }
}

fn select(
    family: &str,
    ranking: ValidationRanking,
    case: &[Candidate],
    order: &[usize],
) -> Option<usize> {
    let mut loc_rib = LocRib::new();
    loc_rib.set_validation_ranking(ranking);
    let order = order.iter().map(|&index| &case[index]);
    match family {
        "unicast" => {
            // The RIB marks its rows; here only these candidates exist.
            let mut routes: Vec<_> = order.map(|route| route.unicast.clone()).collect();
            let listed = routes.iter().any(Route::is_configured);
            for route in &mut routes {
                let local = route.origin_type == RouteOrigin::Local;
                route.status.set_listed(listed && local);
            }
            loc_rib.recompute(prefix(), routes.iter())
        }
        "vpn" => loc_rib.recompute_vpn(case[0].vpn.nlri.key(), order.map(|route| &route.vpn)),
        "labeled" => loc_rib.recompute_labeled(
            case[0].labeled.nlri.key(),
            order.map(|route| &route.labeled),
        ),
        _ => panic!("bad family {family}"),
    };
    installed(&loc_rib, family, case)
}

#[test]
#[ignore = "requires BESTPATH_VECTORS from formal/bestpath/check.sh"]
fn replay_lean_cases() {
    let path = std::env::var_os("BESTPATH_VECTORS").expect("BESTPATH_VECTORS is unset");
    let file = std::io::BufReader::new(std::fs::File::open(path).unwrap());
    // One manager per setting, indexed by it: the choice is fixed at startup.
    let mut managers = [ValidationRanking::Off, ValidationRanking::On].map(|ranking| {
        let (_tx, rx) = mpsc::channel(8);
        RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
            .with_validation_ranking(ranking)
    });
    let mut ranked = 0;
    let mut peers = vec![];
    let mut family = String::new();
    let mut case: Vec<Candidate> = vec![];
    // Per record kind: how many were checked, how many differed, the first difference.
    let mut results: BTreeMap<String, (usize, usize, String)> = BTreeMap::new();
    let mut header = String::new();
    // A last empty case withdraws what the previous one left behind.
    let lines = file.lines().map(Result::unwrap);
    for line in lines.chain(["case end unicast 0".to_owned()]) {
        let (record, rest) = line.split_once(' ').unwrap();
        let fields: Vec<&str> = rest.split(' ').collect();
        let pick = |list: &str| -> Vec<&Candidate> {
            indexes(list)
                .into_iter()
                .map(|index| &case[index])
                .collect()
        };
        let manager = &mut managers[ranked];
        let ranking = manager.loc_rib.validation_ranking();
        let matches = match (record, fields.as_slice()) {
            ("peer", &[handle, version, addr, interface]) => {
                assert_eq!(handle.parse(), Ok(peers.len()));
                peers.push(register(&mut managers, version, addr, interface));
                continue;
            }
            ("case", &[_, next, validation]) => {
                for route in &case {
                    receive(manager, &family, &[route], &[]);
                }
                assert!(case.is_empty() || installed(&manager.loc_rib, &family, &case).is_none());
                case.clear();
                next.clone_into(&mut family);
                ranked = usize::from(validation == "1");
                header.clone_from(&line);
                continue;
            }
            ("route", fields) => {
                case.push(Candidate::parse(fields, case.len(), &peers));
                continue;
            }
            ("pair", &[a, b, orr, ordering, reason]) => {
                let (a, b) = (
                    &case[a.parse::<usize>().unwrap()],
                    &case[b.parse::<usize>().unwrap()],
                );
                let expected = match ordering {
                    "lt" => Ordering::Less,
                    "eq" => Ordering::Equal,
                    "gt" => Ordering::Greater,
                    _ => panic!("bad ordering {ordering}"),
                };
                let (forward, code) = compare(&family, ranking, a, b, orr == "1");
                let (backward, _) = compare(&family, ranking, b, a, orr == "1");
                forward == expected
                    && backward == expected.reverse()
                    && code.is_none_or(|code| code == reason)
            }
            ("update", &[withdrawn, new, bests]) => {
                receive(manager, &family, &pick(withdrawn), &pick(new));
                let bests = indexes(bests);
                installed(&manager.loc_rib, &family, &case)
                    .map_or(bests.is_empty(), |best| bests.contains(&best))
            }
            ("select", &[order, best]) => {
                select(&family, ranking, &case, &indexes(order)) == opt::<usize>(best)
            }
            _ => panic!("bad record {line}"),
        };
        let result = results.entry(format!("{family} {record}")).or_default();
        result.0 += 1;
        if !matches {
            result.1 += 1;
            if result.2.is_empty() {
                result.2 = format!("{header}: {line}");
            }
        }
    }
    for peer in peers {
        let _ = peer.release();
    }
    assert_eq!(results.len(), 9, "every record kind of every family");
    for (kind, (checked, differed, first)) in &results {
        println!("{kind}: checked {checked}, differed {differed} {first}");
    }
    assert!(
        results.values().all(|(_, differed, _)| *differed == 0),
        "Rust selection differs from the Lean spec"
    );
}
