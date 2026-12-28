use super::*;
use crate::PeerId;
use crate::manager::helpers::AspaInvalidHopSummary;
use crate::test_support::peer_v4;

mod paged;
mod paired;

/// Red proof: retention, eviction/admission accounting, or counts/order break exact output.
#[test]
fn aspa_invalid_hop_summary_keeps_smallest_pairs_and_exact_suppression() {
    let mut summary = AspaInvalidHopSummary::default();
    for customer_asn in 2..=9 {
        summary.observe(rustbgpd_rpki::AspaInvalidHop {
            customer_asn,
            provider_asn: customer_asn + 100,
        });
    }
    for _ in 0..2 {
        summary.observe(rustbgpd_rpki::AspaInvalidHop {
            customer_asn: 9,
            provider_asn: 109,
        });
    }
    summary.observe(rustbgpd_rpki::AspaInvalidHop {
        customer_asn: 1,
        provider_asn: 101,
    });
    for _ in 0..2 {
        summary.observe(rustbgpd_rpki::AspaInvalidHop {
            customer_asn: 10,
            provider_asn: 110,
        });
        summary.observe(rustbgpd_rpki::AspaInvalidHop {
            customer_asn: 1,
            provider_asn: 101,
        });
    }
    assert_eq!(summary.routes, 15);
    assert_eq!(summary.suppressed_routes, 5);
    let rendered = summary.render();
    assert_eq!(
        rendered,
        "1>101:3, 2>102:1, 3>103:1, 4>104:1, 5>105:1, 6>106:1, 7>107:1, 8>108:1"
    );
    assert!(rendered.len() <= 512);
}

/// Red proof: deleting/splitting the event or skipping unchanged Invalid breaks exact fields.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "single-subscriber event fixture asserts the complete bounded log contract"
)]
fn aspa_cache_update_emits_one_bounded_completion_event() {
    use std::collections::BTreeMap;
    use std::sync::{Arc as StdArc, Mutex};

    use rustbgpd_rpki::{AspaRecord, AspaTable};
    use tracing::field::{Field, Visit};
    use tracing::span::{Attributes, Id, Record};
    use tracing::{Event, Metadata, Subscriber};

    #[derive(Default)]
    struct Fields(BTreeMap<String, String>);
    impl Visit for Fields {
        fn record_u64(&mut self, field: &Field, value: u64) {
            self.0.insert(field.name().to_string(), value.to_string());
        }
        fn record_str(&mut self, field: &Field, value: &str) {
            self.0.insert(field.name().to_string(), value.to_string());
        }
        fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
            self.0
                .insert(field.name().to_string(), format!("{value:?}"));
        }
    }

    struct Capture(StdArc<Mutex<Vec<Fields>>>);
    impl Subscriber for Capture {
        fn enabled(&self, _: &Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &Attributes<'_>) -> Id {
            Id::from_u64(1)
        }
        fn record(&self, _: &Id, _: &Record<'_>) {}
        fn record_follows_from(&self, _: &Id, _: &Id) {}
        fn event(&self, event: &Event<'_>) {
            let mut fields = Fields::default();
            event.record(&mut fields);
            self.0.lock().unwrap().push(fields);
        }
        fn enter(&self, _: &Id) {}
        fn exit(&self, _: &Id) {}
    }

    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let mut first = make_route_with_as_path(
        Ipv4Prefix::new(Ipv4Addr::new(10, 0, 1, 0), 24),
        Ipv4Addr::new(1, 0, 0, 8),
        vec![65002, 65003],
    );
    first.aspa_state = rustbgpd_wire::AspaValidation::Valid;
    let mut unchanged = make_route_with_as_path(
        Ipv4Prefix::new(Ipv4Addr::new(10, 0, 2, 0), 24),
        Ipv4Addr::new(1, 0, 0, 8),
        vec![65004, 65005],
    );
    unchanged.aspa_state = rustbgpd_wire::AspaValidation::Invalid;
    insert_routes(
        &mut manager,
        Ipv4Addr::new(1, 0, 0, 8),
        vec![first, unchanged],
    );

    let captured = StdArc::new(Mutex::new(Vec::new()));
    manager.aspa_table = Some(Arc::new(AspaTable::new(vec![])));
    let table = Arc::new(AspaTable::new(vec![
        AspaRecord {
            customer_asn: 65003,
            provider_asns: vec![99],
        },
        AspaRecord {
            customer_asn: 65005,
            provider_asns: vec![99],
        },
    ]));
    tracing::subscriber::with_default(Capture(StdArc::clone(&captured)), || {
        // Sibling tests in this module drive the same completion callsite
        // through `manager.run()` on tokio workers that have no subscriber
        // installed. Whichever thread wins a callsite's one-shot registration
        // decides its cached `Interest`, and a no-subscriber thread caches
        // `Interest::never()` for it process-wide; a scoped subscriber does
        // not invalidate that cache, so the measured call below can be
        // dropped on the macro's cached-interest fast path before any
        // subscriber sees it. Warm the callsite on a throwaway manager, then
        // re-register it against this subscriber — a callsite registers once,
        // so the measured call cannot lose that race afterwards.
        let (_warm_tx, warm_rx) = mpsc::channel(1);
        let mut warm = RibManager::new(warm_rx, dummy_query_rx(), None, None, BgpMetrics::new());
        warm.handle_aspa_cache_update(Arc::clone(&table), None);
        tracing::callsite::rebuild_interest_cache();
        captured.lock().unwrap().clear();

        manager.handle_aspa_cache_update(
            table,
            Some(crate::fast_hash::AspaAsnSet::from_iter([65003])),
        );
    });

    // Count *the* completion event, not this thread's global event volume.
    let all = captured.lock().unwrap();
    let events: Vec<&Fields> = all
        .iter()
        .filter(|fields| {
            fields
                .0
                .get("message")
                .is_some_and(|message| message == "ASPA cache update re-validation complete")
        })
        .collect();
    assert_eq!(events.len(), 1);
    let fields = &events[0].0;
    for (name, value) in [
        ("records", "2"),
        ("mode", "delta"),
        ("routes_scanned", "2"),
        ("routes_revalidated", "1"),
        ("changed_routes", "1"),
        ("affected_prefixes", "1"),
        ("invalid_hop_routes", "1"),
        ("suppressed_routes", "0"),
    ] {
        assert_eq!(fields.get(name).map(String::as_str), Some(value), "{name}");
    }
    assert_eq!(
        fields.get("invalid_hops").map(String::as_str),
        Some("65003>65002:1")
    );
    assert!(fields.contains_key("elapsed_ms"));
}

#[test]
fn aspa_delta_revalidates_only_intersecting_paths_across_segments() {
    use rustbgpd_rpki::AspaTable;
    use rustbgpd_wire::AspaValidation;

    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer = peer_v4(Ipv4Addr::new(192, 0, 2, 1));
    let paths = [
        vec![65010, 65100],
        vec![65101, 65010, 65102],
        vec![65103, 65010],
        vec![65200, 65201],
    ];
    let mut routes = Vec::new();
    for (octet, path) in (1_u8..).zip(paths) {
        let mut route = make_route_with_as_path(
            Ipv4Prefix::new(Ipv4Addr::new(10, 0, octet, 0), 24),
            Ipv4Addr::new(192, 0, 2, 1),
            path,
        );
        route.aspa_state = AspaValidation::Valid;
        routes.push(route);
    }
    let mut as_set = make_route_with_as_path(
        Ipv4Prefix::new(Ipv4Addr::new(10, 0, 5, 0), 24),
        Ipv4Addr::new(192, 0, 2, 1),
        vec![],
    );
    as_set.attributes = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSet(vec![65010, 65300])],
        }),
    ]);
    as_set.aspa_state = AspaValidation::Valid;
    routes.push(as_set);
    insert_routes(&mut manager, Ipv4Addr::new(192, 0, 2, 1), routes);
    manager.aspa_table = Some(Arc::new(AspaTable::new(vec![])));

    manager.handle_aspa_cache_update(
        Arc::new(AspaTable::new(vec![])),
        Some(crate::fast_hash::AspaAsnSet::from_iter([65010])),
    );

    let states: Vec<_> = manager.ribs[&peer]
        .iter()
        .map(|route| route.aspa_state)
        .collect();
    assert_eq!(
        states
            .iter()
            .filter(|state| **state == AspaValidation::Unknown)
            .count(),
        3
    );
    assert_eq!(
        states
            .iter()
            .filter(|state| **state == AspaValidation::Invalid)
            .count(),
        1
    );
    assert_eq!(
        states
            .iter()
            .filter(|state| **state == AspaValidation::Valid)
            .count(),
        1
    );
    assert_eq!(
        manager.ribs[&peer]
            .iter()
            .find(
                |route| route.prefix == Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 4, 0), 24))
            )
            .unwrap()
            .aspa_state,
        AspaValidation::Valid,
        "disjoint poison proves the route was scanned but not revalidated"
    );
}

#[test]
fn aspa_first_delta_forces_full_rescan() {
    use rustbgpd_rpki::AspaTable;
    use rustbgpd_wire::AspaValidation;

    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer = peer_v4(Ipv4Addr::new(192, 0, 2, 2));
    let mut route = make_route_with_as_path(
        Ipv4Prefix::new(Ipv4Addr::new(10, 1, 0, 0), 24),
        Ipv4Addr::new(192, 0, 2, 2),
        vec![65100, 65101],
    );
    route.aspa_state = AspaValidation::Valid;
    insert_routes(&mut manager, Ipv4Addr::new(192, 0, 2, 2), vec![route]);

    manager.handle_aspa_cache_update(
        Arc::new(AspaTable::new(vec![])),
        Some(crate::fast_hash::AspaAsnSet::from_iter([65010])),
    );
    assert_eq!(
        manager.ribs[&peer].iter().next().unwrap().aspa_state,
        AspaValidation::Unknown
    );
}

#[test]
fn aspa_none_forces_full_rescan() {
    use rustbgpd_rpki::AspaTable;
    use rustbgpd_wire::AspaValidation;

    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer = peer_v4(Ipv4Addr::new(192, 0, 2, 3));
    let mut route = make_route_with_as_path(
        Ipv4Prefix::new(Ipv4Addr::new(10, 2, 0, 0), 24),
        Ipv4Addr::new(192, 0, 2, 3),
        vec![65100, 65101],
    );
    route.aspa_state = AspaValidation::Valid;
    insert_routes(&mut manager, Ipv4Addr::new(192, 0, 2, 3), vec![route]);
    manager.aspa_table = Some(Arc::new(AspaTable::new(vec![])));

    manager.handle_aspa_cache_update(Arc::new(AspaTable::new(vec![])), None);
    assert_eq!(
        manager.ribs[&peer].iter().next().unwrap().aspa_state,
        AspaValidation::Unknown
    );
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one differential fixture keeps the 40-step state-machine oracle auditable"
)]
fn aspa_delta_matches_full_rescan_on_deterministic_sequences() {
    use rustbgpd_rpki::{AspaRecord, AspaTable};

    fn fixture_manager() -> RibManager {
        let (_tx, rx) = mpsc::channel(1);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        for peer_octet in [10_u8, 11] {
            let peer = Ipv4Addr::new(192, 0, 2, peer_octet);
            let mut routes = vec![
                make_route_with_as_path(
                    Ipv4Prefix::new(Ipv4Addr::new(10, 3, 1, 0), 24),
                    peer,
                    vec![65001, 65002],
                ),
                make_route_with_as_path(
                    Ipv4Prefix::new(Ipv4Addr::new(10, 3, 2, 0), 24),
                    peer,
                    vec![65003, 65004, 65004],
                ),
                make_route_with_as_path(
                    Ipv4Prefix::new(Ipv4Addr::new(10, 3, 3, 0), 24),
                    peer,
                    vec![],
                ),
                make_route_with_as_path(
                    Ipv4Prefix::new(Ipv4Addr::new(10, 3, 4, 0), 24),
                    peer,
                    vec![],
                ),
                make_route_with_as_path(
                    Ipv4Prefix::new(Ipv4Addr::new(10, 3, 5, 0), 24),
                    peer,
                    vec![65006, 65007],
                ),
                make_route_with_as_path(
                    Ipv4Prefix::new(Ipv4Addr::new(10, 3, 6, 0), 24),
                    peer,
                    vec![65008, 65009, 65010],
                ),
            ];
            routes[2].attributes = AttrSet::new(vec![
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::AsPath(AsPath {
                    segments: vec![
                        AsPathSegment::AsSequence(vec![65005]),
                        AsPathSegment::AsSet(vec![65006, 65007]),
                    ],
                }),
            ]);
            routes[3].attributes = AttrSet::new(vec![PathAttribute::Origin(Origin::Igp)]);
            routes[4].origin_type = crate::route::RouteOrigin::Ibgp;

            register_test_peer(&mut manager, peer_v4(peer), 0);
            manager.handle_update(RibUpdate::RoutesReceived {
                session_id: 0,
                peer: peer_v4(peer),
                announced: routes,
                withdrawn: vec![],
                flowspec_announced: vec![],
                flowspec_withdrawn: vec![],
                evpn_announced: vec![],
                evpn_withdrawn: vec![],
                validated_with: None,
            });
        }
        manager
    }

    fn snapshot(manager: &RibManager) -> (Vec<String>, Vec<String>) {
        let mut adj: Vec<_> = manager
            .ribs
            .iter()
            .flat_map(|(peer, rib)| {
                rib.iter().map(move |route| {
                    format!(
                        "{peer}|{}|{}|{:?}",
                        route.prefix, route.path_id, route.aspa_state
                    )
                })
            })
            .collect();
        let mut loc: Vec<_> = manager
            .loc_rib
            .iter()
            .map(|route| {
                format!(
                    "{}|{}|{}|{:?}",
                    route.prefix, route.peer, route.path_id, route.aspa_state
                )
            })
            .collect();
        adj.sort_unstable();
        loc.sort_unstable();
        (adj, loc)
    }

    fn table(records: &BTreeMap<u32, Vec<u32>>) -> Arc<AspaTable> {
        Arc::new(AspaTable::new(
            records
                .iter()
                .map(|(customer_asn, provider_asns)| AspaRecord {
                    customer_asn: *customer_asn,
                    provider_asns: provider_asns.clone(),
                })
                .collect(),
        ))
    }

    let mut delta_manager = fixture_manager();
    let mut full_manager = fixture_manager();
    let mut records = BTreeMap::new();
    records.insert(65002, vec![65001]);
    let mut current = table(&records);
    delta_manager.handle_aspa_cache_update(Arc::clone(&current), None);
    full_manager.handle_aspa_cache_update(Arc::clone(&current), None);
    assert_eq!(snapshot(&delta_manager), snapshot(&full_manager));

    let mut distributed = 0;
    let mut suppressed = 0;
    for step in 0_u32..40 {
        let customer = 65001 + (step % 10);
        match step % 5 {
            0 => {
                records.insert(customer, vec![66000 + (step % 3)]);
            }
            1 => {
                records.insert(customer, vec![66000, 66001]);
            }
            2 => {
                records.remove(&customer);
            }
            3 => {
                records.insert(customer, vec![66001, 66002]);
            }
            _ => {}
        }
        let next = table(&records);
        if *next == *current {
            suppressed += 1;
            continue;
        }
        delta_manager.handle_aspa_cache_update(
            Arc::clone(&next),
            Some(crate::fast_hash::AspaAsnSet::from_iter([customer])),
        );
        full_manager.handle_aspa_cache_update(Arc::clone(&next), None);
        current = next;
        distributed += 1;
        assert_eq!(
            snapshot(&delta_manager),
            snapshot(&full_manager),
            "diverged at deterministic step {step}"
        );
    }
    assert_eq!(distributed + suppressed, 40);
    assert!(distributed > 0);
    assert!(suppressed >= 4);
}

#[test]
fn validate_route_rpki_valid() {
    use rustbgpd_rpki::{VrpEntry, VrpTable};
    let table = VrpTable::new(vec![VrpEntry {
        prefix: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)),
        prefix_len: 24,
        max_len: 24,
        origin_asn: 65001,
    }]);
    let route = make_route_with_as_path(
        Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24),
        Ipv4Addr::new(1, 0, 0, 1),
        vec![65001],
    );
    assert_eq!(
        super::validate_route_rpki(&route, &table, Some(65000)),
        RpkiValidation::Valid,
    );
}

#[test]
fn validate_route_rpki_invalid() {
    use rustbgpd_rpki::{VrpEntry, VrpTable};
    let table = VrpTable::new(vec![VrpEntry {
        prefix: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)),
        prefix_len: 24,
        max_len: 24,
        origin_asn: 65001,
    }]);
    // Origin AS 65002 doesn't match VRP
    let route = make_route_with_as_path(
        Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24),
        Ipv4Addr::new(1, 0, 0, 1),
        vec![65002],
    );
    assert_eq!(
        super::validate_route_rpki(&route, &table, Some(65000)),
        RpkiValidation::Invalid,
    );
}

#[test]
fn validate_route_rpki_not_found() {
    use rustbgpd_rpki::{VrpEntry, VrpTable};
    let table = VrpTable::new(vec![VrpEntry {
        prefix: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)),
        prefix_len: 24,
        max_len: 24,
        origin_asn: 65001,
    }]);
    // Prefix 192.168.1.0/24 not covered by any VRP
    let route = make_route_with_as_path(
        Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24),
        Ipv4Addr::new(1, 0, 0, 1),
        vec![65001],
    );
    assert_eq!(
        super::validate_route_rpki(&route, &table, Some(65000)),
        RpkiValidation::NotFound,
    );
}

#[test]
fn validate_route_rpki_no_as_path() {
    use rustbgpd_rpki::{VrpEntry, VrpTable};
    let table = VrpTable::new(vec![VrpEntry {
        prefix: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)),
        prefix_len: 24,
        max_len: 24,
        origin_asn: 65001,
    }]);
    // iBGP / local route with no AS_PATH validates against local AS (RFC 6811 §2).
    let mut route = make_route(
        Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24),
        Ipv4Addr::new(1, 0, 0, 1),
    );
    route.origin_type = crate::route::RouteOrigin::Ibgp;
    assert_eq!(
        super::validate_route_rpki(&route, &table, Some(65001)),
        RpkiValidation::Valid,
    );
    assert_eq!(
        super::validate_route_rpki(&route, &table, Some(65002)),
        RpkiValidation::Invalid,
    );
    // eBGP route with no AS_PATH never maps to local AS (origin NONE -> Invalid when covered).
    route.origin_type = crate::route::RouteOrigin::Ebgp;
    assert_eq!(
        super::validate_route_rpki(&route, &table, Some(65001)),
        RpkiValidation::Invalid,
    );
}

#[test]
fn validate_route_rpki_empty_as_path() {
    use rustbgpd_rpki::{VrpEntry, VrpTable};
    let table = VrpTable::new(vec![VrpEntry {
        prefix: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)),
        prefix_len: 24,
        max_len: 24,
        origin_asn: 65001,
    }]);
    // iBGP route with empty AS_PATH (no segments) validates against local AS (RFC 6811 §2).
    let mut route = Route {
        prefix: Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24)),
        next_hop: IpAddr::V4(Ipv4Addr::new(1, 0, 0, 1)),
        link_local_next_hop: None,
        next_hop_scope: None,
        peer: peer_v4(Ipv4Addr::new(1, 0, 0, 1)),
        attributes: AttrSet::new(vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath { segments: vec![] }),
            PathAttribute::LocalPref(100),
        ]),
        received_at: crate::route::ReceivedAt::now(),
        origin_type: crate::route::RouteOrigin::Ibgp,
        peer_router_id: Ipv4Addr::new(1, 0, 0, 1),
        is_stale: false,
        is_llgr_stale: false,
        path_id: 0,
        validation_state: RpkiValidation::NotFound,
        aspa_state: rustbgpd_wire::AspaValidation::Unknown,
        received_as_path: None,
        aspa_context: crate::route::AspaContextId::DEFAULT,
    };
    assert_eq!(
        super::validate_route_rpki(&route, &table, Some(65001)),
        RpkiValidation::Valid,
    );
    assert_eq!(
        super::validate_route_rpki(&route, &table, Some(65002)),
        RpkiValidation::Invalid,
    );
    // eBGP route with empty AS_PATH must use origin NONE (Invalid when covered, NotFound when uncovered).
    route.origin_type = crate::route::RouteOrigin::Ebgp;
    assert_eq!(
        super::validate_route_rpki(&route, &table, Some(65001)),
        RpkiValidation::Invalid,
    );
    route.prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24));
    assert_eq!(
        super::validate_route_rpki(&route, &table, Some(65001)),
        RpkiValidation::NotFound,
    );
}

/// RFC 6811 §2: a path whose final segment is an `AS_SET` has origin `NONE`
/// (not the local AS and not an earlier `AS_SEQUENCE` ASN) — `Invalid` when
/// covered by any VRP and `NotFound` when uncovered.
#[test]
fn validate_route_rpki_as_set_final_uses_origin_none() {
    use rustbgpd_rpki::{VrpEntry, VrpTable};
    let table = VrpTable::new(vec![VrpEntry {
        prefix: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)),
        prefix_len: 24,
        max_len: 24,
        origin_asn: 65001,
    }]);
    let make_set_route = |prefix: Ipv4Prefix, segments: Vec<AsPathSegment>| Route {
        prefix: Prefix::V4(prefix),
        next_hop: IpAddr::V4(Ipv4Addr::new(1, 0, 0, 1)),
        link_local_next_hop: None,
        next_hop_scope: None,
        peer: peer_v4(Ipv4Addr::new(1, 0, 0, 1)),
        attributes: AttrSet::new(vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath { segments }),
            PathAttribute::LocalPref(100),
        ]),
        received_at: crate::route::ReceivedAt::now(),
        origin_type: crate::route::RouteOrigin::Ebgp,
        peer_router_id: Ipv4Addr::new(1, 0, 0, 1),
        is_stale: false,
        is_llgr_stale: false,
        path_id: 0,
        validation_state: RpkiValidation::NotFound,
        aspa_state: rustbgpd_wire::AspaValidation::Unknown,
        received_as_path: None,
        aspa_context: crate::route::AspaContextId::DEFAULT,
    };

    let covered = Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24);
    let uncovered = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);
    let seq_then_set = vec![
        AsPathSegment::AsSequence(vec![65001]),
        AsPathSegment::AsSet(vec![65002, 65003]),
    ];
    let set_only = vec![AsPathSegment::AsSet(vec![65001, 65002])];

    assert_eq!(
        super::validate_route_rpki(
            &make_set_route(covered, seq_then_set.clone()),
            &table,
            Some(65001)
        ),
        RpkiValidation::Invalid,
    );
    assert_eq!(
        super::validate_route_rpki(
            &make_set_route(covered, set_only.clone()),
            &table,
            Some(65001)
        ),
        RpkiValidation::Invalid,
    );
    assert_eq!(
        super::validate_route_rpki(
            &make_set_route(uncovered, seq_then_set),
            &table,
            Some(65001)
        ),
        RpkiValidation::NotFound,
    );
    assert_eq!(
        super::validate_route_rpki(&make_set_route(uncovered, set_only), &table, Some(65001)),
        RpkiValidation::NotFound,
    );
}

#[tokio::test]
async fn injected_empty_as_path_validates_against_rib_local_as_and_revalidates() {
    use rustbgpd_rpki::{VrpEntry, VrpTable};

    let (tx, rx) = mpsc::channel(64);
    let manager =
        RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new()).with_local_as(65001);
    let handle = tokio::spawn(manager.run());

    let own_vrp = VrpEntry {
        prefix: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 0)),
        prefix_len: 24,
        max_len: 24,
        origin_asn: 65001,
    };
    let foreign_vrp = VrpEntry {
        origin_asn: 65009,
        ..own_vrp.clone()
    };

    tx.send(RibUpdate::ValidationTables {
        update: rustbgpd_rpki::RpkiTableUpdate {
            table: Arc::new(VrpTable::new(vec![own_vrp.clone()])),
            delta: None,
        }
        .into(),
        admission: None,
    })
    .await
    .unwrap();

    let mut route = make_route(
        Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24),
        Ipv4Addr::new(192, 0, 2, 1),
    );
    route.origin_type = crate::route::RouteOrigin::Local;
    route.peer = crate::manager::helpers::LOCAL_PEER;
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(RibUpdate::InjectRoute {
        route,
        reply: reply_tx,
    })
    .await
    .unwrap();
    reply_rx.await.unwrap().unwrap();

    let best = query_best_routes(&tx).await;
    assert_eq!(best.len(), 1);
    assert_eq!(
        best[0].validation_state,
        RpkiValidation::Valid,
        "injected empty-AS_PATH route with covering VRP for local_as must be Valid"
    );

    // Delta VRP update replacing own_vrp with foreign_vrp must flip to Invalid.
    tx.send(RibUpdate::ValidationTables {
        update: rustbgpd_rpki::RpkiTableUpdate {
            table: Arc::new(VrpTable::new(vec![foreign_vrp.clone()])),
            delta: Some(vec![own_vrp.clone(), foreign_vrp]),
        }
        .into(),
        admission: None,
    })
    .await
    .unwrap();
    let best = query_best_routes(&tx).await;
    assert_eq!(
        best[0].validation_state,
        RpkiValidation::Invalid,
        "delta VRP update naming another AS must flip injected empty-AS_PATH route to Invalid"
    );

    // Full VRP update restoring own_vrp must flip back to Valid.
    tx.send(RibUpdate::ValidationTables {
        update: rustbgpd_rpki::RpkiTableUpdate {
            table: Arc::new(VrpTable::new(vec![own_vrp])),
            delta: None,
        }
        .into(),
        admission: None,
    })
    .await
    .unwrap();
    let best = query_best_routes(&tx).await;
    assert_eq!(best[0].validation_state, RpkiValidation::Valid);

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn routes_validated_on_insert_with_vrp_table() {
    use rustbgpd_rpki::{VrpEntry, VrpTable};
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    // Send RPKI cache update first
    let table = Arc::new(VrpTable::new(vec![VrpEntry {
        prefix: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)),
        prefix_len: 24,
        max_len: 24,
        origin_asn: 65001,
    }]));
    tx.send(RibUpdate::ValidationTables {
        update: rustbgpd_rpki::RpkiTableUpdate { table, delta: None }.into(),
        admission: None,
    })
    .await
    .unwrap();

    // Now send a route with matching origin
    let peer = peer_v4(Ipv4Addr::new(1, 0, 0, 1));
    tx.send(registering_peer_up(peer, 0)).await.unwrap();
    let route = make_route_with_as_path(
        Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24),
        Ipv4Addr::new(1, 0, 0, 1),
        vec![65001],
    );
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer,
        announced: vec![route],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    // Query received routes — should have Valid validation state
    let routes = query_received_routes(&tx, peer).await;
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0].validation_state, RpkiValidation::Valid);

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn rpki_cache_update_revalidates_existing_routes() {
    use rustbgpd_rpki::{VrpEntry, VrpTable};
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let peer = peer_v4(Ipv4Addr::new(1, 0, 0, 1));
    tx.send(registering_peer_up(peer, 0)).await.unwrap();
    let route = make_route_with_as_path(
        Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24),
        Ipv4Addr::new(1, 0, 0, 1),
        vec![65001],
    );

    // Insert route (no VRP table yet → NotFound)
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer,
        announced: vec![route],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    // Verify it's NotFound
    let routes = query_received_routes(&tx, peer).await;
    assert_eq!(routes[0].validation_state, RpkiValidation::NotFound);

    // Now send VRP table that covers the route
    let table = Arc::new(VrpTable::new(vec![VrpEntry {
        prefix: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)),
        prefix_len: 24,
        max_len: 24,
        origin_asn: 65001,
    }]));
    tx.send(RibUpdate::ValidationTables {
        update: rustbgpd_rpki::RpkiTableUpdate { table, delta: None }.into(),
        admission: None,
    })
    .await
    .unwrap();

    // Query again — should be Valid now
    let routes = query_received_routes(&tx, peer).await;
    assert_eq!(routes[0].validation_state, RpkiValidation::Valid);

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn rpki_cache_update_changes_best_path() {
    use rustbgpd_rpki::{VrpEntry, VrpTable};
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let peer1 = peer_v4(Ipv4Addr::new(1, 0, 0, 1));
    tx.send(registering_peer_up(peer1, 0)).await.unwrap();
    let peer2 = peer_v4(Ipv4Addr::new(1, 0, 0, 2));
    tx.send(registering_peer_up(peer2, 0)).await.unwrap();
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24);

    // Both routes same LP, same AS_PATH length. peer1 has the lower BGP
    // Identifier → wins initially.
    let route1 = make_route_with_as_path(prefix, Ipv4Addr::new(1, 0, 0, 1), vec![65001]);
    let route2 = make_route_with_as_path(prefix, Ipv4Addr::new(1, 0, 0, 2), vec![65002]);

    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer1,
        announced: vec![route1],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer2,
        announced: vec![route2],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    // Before RPKI: peer1 should be best (lower BGP Identifier)
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(RibUpdate::QueryBestRoutes {
        deadline: full_snapshot_query_deadline(),
        reply: reply_tx,
    })
    .await
    .unwrap();
    let best = reply_rx.await.unwrap();
    assert_eq!(best.len(), 1);
    assert_eq!(best[0].peer, peer1);

    // Now send VRP that only validates peer2's origin
    let table = Arc::new(VrpTable::new(vec![VrpEntry {
        prefix: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)),
        prefix_len: 24,
        max_len: 24,
        origin_asn: 65002,
    }]));
    tx.send(RibUpdate::ValidationTables {
        update: rustbgpd_rpki::RpkiTableUpdate { table, delta: None }.into(),
        admission: None,
    })
    .await
    .unwrap();

    // After RPKI: peer2 should be best (Valid > NotFound)
    // But peer1's route has origin 65001, not covered → still NotFound.
    // peer2's route has origin 65002, covered with matching ASN → Valid.
    // Wait a moment for processing...
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(RibUpdate::QueryBestRoutes {
        deadline: full_snapshot_query_deadline(),
        reply: reply_tx,
    })
    .await
    .unwrap();
    let best = reply_rx.await.unwrap();
    assert_eq!(best.len(), 1);
    // peer2 wins: Valid beats NotFound
    assert_eq!(best[0].peer, peer2);

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn rpki_cache_update_invalid_demotes_best_path() {
    use rustbgpd_rpki::{VrpEntry, VrpTable};
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let peer1 = peer_v4(Ipv4Addr::new(1, 0, 0, 1));
    tx.send(registering_peer_up(peer1, 0)).await.unwrap();
    let peer2 = peer_v4(Ipv4Addr::new(1, 0, 0, 2));
    tx.send(registering_peer_up(peer2, 0)).await.unwrap();
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24);

    // peer1 has the lower BGP Identifier → wins initially
    let route1 = make_route_with_as_path(prefix, Ipv4Addr::new(1, 0, 0, 1), vec![65001]);
    let route2 = make_route_with_as_path(prefix, Ipv4Addr::new(1, 0, 0, 2), vec![65002]);

    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer1,
        announced: vec![route1],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer2,
        announced: vec![route2],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    // VRP covers the prefix but only for AS 65002 → peer1 (65001) becomes Invalid
    let table = Arc::new(VrpTable::new(vec![VrpEntry {
        prefix: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)),
        prefix_len: 24,
        max_len: 24,
        origin_asn: 65002,
    }]));
    tx.send(RibUpdate::ValidationTables {
        update: rustbgpd_rpki::RpkiTableUpdate { table, delta: None }.into(),
        admission: None,
    })
    .await
    .unwrap();

    // peer1 is now Invalid (VRP covers prefix but wrong origin), peer2 is Valid
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(RibUpdate::QueryBestRoutes {
        deadline: full_snapshot_query_deadline(),
        reply: reply_tx,
    })
    .await
    .unwrap();
    let best = reply_rx.await.unwrap();
    assert_eq!(best.len(), 1);
    assert_eq!(best[0].peer, peer2);

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn rpki_no_table_all_not_found() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let peer = peer_v4(Ipv4Addr::new(1, 0, 0, 1));
    tx.send(registering_peer_up(peer, 0)).await.unwrap();
    let route = make_route_with_as_path(
        Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24),
        Ipv4Addr::new(1, 0, 0, 1),
        vec![65001],
    );
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer,
        announced: vec![route],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    let routes = query_received_routes(&tx, peer).await;
    assert_eq!(routes[0].validation_state, RpkiValidation::NotFound);

    drop(tx);
    handle.await.unwrap();
}

/// Load-bearing RIB replay proof: removing the `!route.is_ebgp()` guard makes
/// insertion evaluate Valid and the cache update evaluate Invalid, so both
/// exact Unknown assertions fail.
#[tokio::test]
async fn ibgp_aspa_stays_unknown_on_insert_and_cache_revalidation() {
    use rustbgpd_rpki::{AspaRecord, AspaTable};

    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());
    let peer = peer_v4(Ipv4Addr::new(1, 0, 0, 5));
    tx.send(registering_peer_up(peer, 0)).await.unwrap();
    let valid_table = Arc::new(AspaTable::new(vec![AspaRecord {
        customer_asn: 65003,
        provider_asns: vec![65002],
    }]));
    tx.send(RibUpdate::ValidationTables {
        update: rustbgpd_rpki::AspaTableUpdate {
            table: valid_table,
            changed_customer_asns: None,
        }
        .into(),
        admission: None,
    })
    .await
    .unwrap();

    let mut route = make_route_with_as_path(
        Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24),
        Ipv4Addr::new(1, 0, 0, 5),
        vec![65002, 65003],
    );
    route.origin_type = crate::route::RouteOrigin::Ibgp;
    route.aspa_context =
        crate::route::AspaContextId::intern(rustbgpd_wire::AspaValidationContext {
            neighbor_asn: Some(65002),
            local_role: None,
            first_as_check_exempt: false,
        });
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer,
        announced: vec![route],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    let query = async |tx: &mpsc::Sender<RibUpdate>| query_received_routes(tx, peer).await;
    let inserted = query(&tx).await;
    assert_eq!(
        inserted[0].aspa_state,
        rustbgpd_wire::AspaValidation::Unknown
    );

    let invalid_table = Arc::new(AspaTable::new(vec![AspaRecord {
        customer_asn: 65003,
        provider_asns: vec![65099],
    }]));
    tx.send(RibUpdate::ValidationTables {
        update: rustbgpd_rpki::AspaTableUpdate {
            table: invalid_table,
            changed_customer_asns: None,
        }
        .into(),
        admission: None,
    })
    .await
    .unwrap();
    let revalidated = query(&tx).await;
    assert_eq!(
        revalidated[0].aspa_state,
        rustbgpd_wire::AspaValidation::Unknown
    );

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn aspa_cache_update_revalidates_with_stored_downstream_context() {
    use rustbgpd_rpki::{AspaRecord, AspaTable};

    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let peer = peer_v4(Ipv4Addr::new(1, 0, 0, 4));
    tx.send(registering_peer_up(peer, 0)).await.unwrap();
    let mut route = make_route_with_as_path(
        Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24),
        Ipv4Addr::new(1, 0, 0, 4),
        vec![65004, 65003, 65002, 65001],
    );
    route.aspa_context =
        crate::route::AspaContextId::intern(rustbgpd_wire::AspaValidationContext {
            neighbor_asn: Some(65004),
            local_role: Some(rustbgpd_wire::BgpRole::Customer),
            first_as_check_exempt: false,
        });

    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer,
        announced: vec![route],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    let table = Arc::new(AspaTable::new(vec![
        AspaRecord {
            customer_asn: 65004,
            provider_asns: vec![65003],
        },
        AspaRecord {
            customer_asn: 65003,
            provider_asns: vec![65002],
        },
        AspaRecord {
            customer_asn: 65002,
            provider_asns: vec![65001],
        },
    ]));
    tx.send(RibUpdate::ValidationTables {
        update: rustbgpd_rpki::AspaTableUpdate {
            table,
            changed_customer_asns: None,
        }
        .into(),
        admission: None,
    })
    .await
    .unwrap();

    let routes = query_received_routes(&tx, peer).await;
    assert_eq!(routes[0].aspa_state, rustbgpd_wire::AspaValidation::Valid);

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn rpki_cache_update_no_change_no_redistribution() {
    use rustbgpd_rpki::{VrpEntry, VrpTable};
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let peer = peer_v4(Ipv4Addr::new(1, 0, 0, 1));
    let (out_tx, mut out_rx) = mpsc::channel(16);

    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: out_tx,
        export_policy: None,
        sendable_families: ipv4_sendable(),
        is_ebgp: true,
        route_reflector_client: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();
    drain_eor(&mut out_rx).await;

    // Insert route with origin 65001
    let route = make_route_with_as_path(
        Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24),
        Ipv4Addr::new(1, 0, 0, 1),
        vec![65001],
    );
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer,
        announced: vec![route],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    // Consume the outbound update from route insertion (split-horizon blocks it
    // since peer == route.peer, so nothing should arrive)
    // Send an unrelated VRP table that doesn't cover our prefix
    let table = Arc::new(VrpTable::new(vec![VrpEntry {
        prefix: IpAddr::V4(Ipv4Addr::new(192, 168, 0, 0)),
        prefix_len: 16,
        max_len: 24,
        origin_asn: 65099,
    }]));
    tx.send(RibUpdate::ValidationTables {
        update: rustbgpd_rpki::RpkiTableUpdate { table, delta: None }.into(),
        admission: None,
    })
    .await
    .unwrap();

    // Verify route stays NotFound — no VRP covers 10.0.0.0/24
    let routes = query_received_routes(&tx, peer).await;
    assert_eq!(routes[0].validation_state, RpkiValidation::NotFound);

    drop(tx);
    handle.await.unwrap();
}

/// The RIB releases a table update's admission permit once it has applied
/// the update, so the sender, which waits for that permit, can queue its
/// next table.
#[tokio::test]
async fn validation_table_updates_release_their_admission_once_applied() {
    use rustbgpd_rpki::{AspaTable, VrpTable};
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());
    let admission = Arc::new(tokio::sync::Semaphore::new(1));
    let take = || async {
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            Arc::clone(&admission).acquire_owned(),
        )
        .await
        .expect("the RIB released the previous update's permit")
        .unwrap()
    };

    tx.send(RibUpdate::ValidationTables {
        update: rustbgpd_rpki::RpkiTableUpdate {
            table: Arc::new(VrpTable::new(Vec::new())),
            delta: None,
        }
        .into(),
        admission: Some(take().await),
    })
    .await
    .unwrap();
    tx.send(RibUpdate::ValidationTables {
        update: rustbgpd_rpki::AspaTableUpdate {
            table: Arc::new(AspaTable::new(Vec::new())),
            changed_customer_asns: None,
        }
        .into(),
        admission: Some(take().await),
    })
    .await
    .unwrap();
    drop(take().await);

    drop(tx);
    handle.await.unwrap();
}

// ---- Add-Path multi-path send tests ----

// ---- Delta-scoped revalidation (LAN-1029) ----
//
// Correctness fence: the delta arm must produce validation outcomes
// identical to a full rescan — only which routes get revisited changes.
// Several tests poison an uncovered route's stored state as a sentinel:
// the delta arm must NOT touch it (a full rescan would repair it), which
// proves both the scoping and which arm actually ran.

fn delta_vrp(addr: Ipv4Addr, prefix_len: u8, max_len: u8, asn: u32) -> rustbgpd_rpki::VrpEntry {
    rustbgpd_rpki::VrpEntry {
        prefix: IpAddr::V4(addr),
        prefix_len,
        max_len,
        origin_asn: asn,
    }
}

fn delta_table(entries: &[rustbgpd_rpki::VrpEntry]) -> Arc<rustbgpd_rpki::VrpTable> {
    Arc::new(rustbgpd_rpki::VrpTable::new(entries.to_vec()))
}

fn delta_manager() -> RibManager {
    let (_tx, rx) = mpsc::channel(1);
    RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
}

fn insert_routes(manager: &mut RibManager, peer: Ipv4Addr, routes: Vec<Route>) {
    let peer = peer_v4(peer);
    let mut rib = crate::adj_rib_in::AdjRibIn::new(peer);
    for route in routes {
        manager.register_unicast_announcer(peer, route.prefix);
        rib.insert(route);
    }
    manager.ribs.insert(peer, rib);
}

fn set_state(manager: &mut RibManager, peer: PeerId, prefix: Prefix, state: RpkiValidation) {
    assert!(
        manager
            .ribs
            .get_mut(&peer)
            .unwrap()
            .transition_rpki_validation(&prefix, 0, state)
    );
}

fn state_of(manager: &RibManager, peer: PeerId, prefix: Prefix) -> RpkiValidation {
    manager
        .ribs
        .get(&peer)
        .unwrap()
        .iter()
        .find(|r| r.prefix == prefix)
        .unwrap()
        .validation_state
}

fn rpki_states(manager: &RibManager) -> Vec<(PeerId, Prefix, u32, RpkiValidation)> {
    let mut out: Vec<(PeerId, Prefix, u32, RpkiValidation)> = manager
        .ribs
        .iter()
        .flat_map(|(peer, rib)| {
            rib.iter()
                .map(move |r| (*peer, r.prefix, r.path_id, r.validation_state))
        })
        .collect();
    out.sort_unstable_by_key(|&(peer, prefix, path_id, _)| (peer, prefix, path_id));
    out
}

#[tokio::test]
async fn bmp_peer_stats_distinguish_missing_vrp_authority_from_authoritative_counts() {
    let mut manager = delta_manager();
    let peer = Ipv4Addr::new(1, 0, 0, 1);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24);
    insert_routes(
        &mut manager,
        peer,
        vec![make_route_with_as_path(prefix, peer, vec![65001])],
    );
    let peer = peer_v4(peer);

    let (reply, receive) = tokio::sync::oneshot::channel();
    manager.handle_query_bmp_peer_stats(reply);
    let unavailable = receive.await.unwrap();
    assert_eq!(unavailable.rpki_adj_rib_in_post, None);

    manager.vrp_table = Some(delta_table(&[]));
    let (reply, receive) = tokio::sync::oneshot::channel();
    manager.handle_query_bmp_peer_stats(reply);
    let authoritative = receive.await.unwrap();
    assert_eq!(
        authoritative.rpki_adj_rib_in_post.unwrap()[&peer],
        vec![(
            (Afi::Ipv4, Safi::Unicast),
            crate::update::RpkiValidationCounts {
                invalid: 0,
                valid: 0,
                not_found: 1,
            },
        )]
    );
}

#[test]
fn rpki_delta_revalidates_only_covered_routes() {
    let mut manager = delta_manager();
    let peer = Ipv4Addr::new(1, 0, 0, 1);
    let covered = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24));
    let more_specific = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 1, 0), 25));
    let outside = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(192, 168, 0, 0), 24));
    insert_routes(
        &mut manager,
        peer,
        vec![
            make_route_with_as_path(
                Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24),
                peer,
                vec![65001],
            ),
            make_route_with_as_path(
                Ipv4Prefix::new(Ipv4Addr::new(10, 0, 1, 0), 25),
                peer,
                vec![65002],
            ),
            make_route_with_as_path(
                Ipv4Prefix::new(Ipv4Addr::new(192, 168, 0, 0), 24),
                peer,
                vec![65003],
            ),
        ],
    );
    let peer = peer_v4(peer);

    // Baseline snapshot (first table always full-rescans): everything NotFound.
    manager.handle_rpki_cache_update(delta_table(&[]), None);
    assert_eq!(state_of(&manager, peer, covered), RpkiValidation::NotFound);

    // Sentinel: poison the uncovered route's stored state.
    set_state(&mut manager, peer, outside, RpkiValidation::Valid);

    // Announce 10.0.0.0/16 max_len 25 AS65001 as an incremental delta.
    let announced = delta_vrp(Ipv4Addr::new(10, 0, 0, 0), 16, 25, 65001);
    manager.handle_rpki_cache_update(
        delta_table(std::slice::from_ref(&announced)),
        Some(vec![announced]),
    );

    // The covered set includes more-specifics of the announced VRP.
    assert_eq!(state_of(&manager, peer, covered), RpkiValidation::Valid);
    // Covered, within max_len, wrong origin → Invalid.
    assert_eq!(
        state_of(&manager, peer, more_specific),
        RpkiValidation::Invalid
    );
    // Uncovered sentinel untouched — the delta path did not scan it.
    assert_eq!(state_of(&manager, peer, outside), RpkiValidation::Valid);
}

#[test]
fn rpki_delta_withdrawal_flips_states_and_respects_overlap() {
    let mut manager = delta_manager();
    let peer1 = Ipv4Addr::new(1, 0, 0, 1);
    let peer2 = Ipv4Addr::new(1, 0, 0, 2);
    let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24));
    insert_routes(
        &mut manager,
        peer1,
        vec![make_route_with_as_path(
            Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24),
            peer1,
            vec![65001],
        )],
    );
    insert_routes(
        &mut manager,
        peer2,
        vec![make_route_with_as_path(
            Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24),
            peer2,
            vec![65002],
        )],
    );
    let (peer1, peer2) = (peer_v4(peer1), peer_v4(peer2));

    let general = delta_vrp(Ipv4Addr::new(10, 0, 0, 0), 16, 24, 65001);
    let specific = delta_vrp(Ipv4Addr::new(10, 0, 0, 0), 24, 24, 65002);
    manager.handle_rpki_cache_update(delta_table(&[general.clone(), specific.clone()]), None);
    assert_eq!(state_of(&manager, peer1, prefix), RpkiValidation::Valid);
    assert_eq!(state_of(&manager, peer2, prefix), RpkiValidation::Valid);

    // Withdraw the general VRP: the specific one still covers, so peer1's
    // route flips Valid→Invalid (covered, wrong origin) — NOT NotFound —
    // and peer2's route is revisited but stays Valid.
    manager.handle_rpki_cache_update(
        delta_table(std::slice::from_ref(&specific)),
        Some(vec![general]),
    );
    assert_eq!(state_of(&manager, peer1, prefix), RpkiValidation::Invalid);
    assert_eq!(state_of(&manager, peer2, prefix), RpkiValidation::Valid);

    // Withdraw the last covering VRP: both flip to NotFound.
    manager.handle_rpki_cache_update(delta_table(&[]), Some(vec![specific]));
    assert_eq!(state_of(&manager, peer1, prefix), RpkiValidation::NotFound);
    assert_eq!(state_of(&manager, peer2, prefix), RpkiValidation::NotFound);
}

#[test]
fn rpki_delta_max_len_gates_valid_but_not_coverage() {
    let mut manager = delta_manager();
    let peer = Ipv4Addr::new(1, 0, 0, 1);
    let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24));
    insert_routes(
        &mut manager,
        peer,
        vec![make_route_with_as_path(
            Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24),
            peer,
            vec![65001],
        )],
    );
    let peer = peer_v4(peer);
    manager.handle_rpki_cache_update(delta_table(&[]), None);

    // The announced VRP authorizes only up to /16, but coverage is by
    // prefix-length containment: the /24 must be revisited and flip
    // NotFound→Invalid even though it can never be Valid under this VRP.
    let tight = delta_vrp(Ipv4Addr::new(10, 0, 0, 0), 16, 16, 65001);
    manager.handle_rpki_cache_update(
        delta_table(std::slice::from_ref(&tight)),
        Some(vec![tight.clone()]),
    );
    assert_eq!(state_of(&manager, peer, prefix), RpkiValidation::Invalid);

    // A second VRP for the same network with max_len 24 makes it Valid...
    let loose = delta_vrp(Ipv4Addr::new(10, 0, 0, 0), 16, 24, 65001);
    manager.handle_rpki_cache_update(
        delta_table(&[tight.clone(), loose.clone()]),
        Some(vec![loose.clone()]),
    );
    assert_eq!(state_of(&manager, peer, prefix), RpkiValidation::Valid);

    // ...and withdrawing it flips back to Invalid under the surviving
    // tighter VRP.
    manager.handle_rpki_cache_update(delta_table(std::slice::from_ref(&tight)), Some(vec![loose]));
    assert_eq!(state_of(&manager, peer, prefix), RpkiValidation::Invalid);
}

/// A full table that replaces a held one, as after a cache resynchronizes,
/// arrives with the entries the two tables differ in. The RIB then revisits
/// only the routes those entries cover, where a table without a delta
/// revisits every route, and both reach the same states.
#[test]
fn rpki_replacing_table_with_its_difference_revalidates_only_covered_routes() {
    const ROUTES: u8 = 200;
    let peer = Ipv4Addr::new(1, 0, 0, 1);
    let net = |i: u8| Ipv4Addr::new(10, 0, i, 0);
    let vrp = |i: u8, asn: u32| delta_vrp(net(i), 24, 24, asn);
    let held: Vec<_> = (0..ROUTES).map(|i| vrp(i, 65001)).collect();
    // One VRP gone (its route becomes NotFound) and one added beside an
    // existing one (its route stays Valid).
    let mut replacement = held.clone();
    replacement.remove(7);
    replacement.push(vrp(9, 65099));
    let difference = vec![vrp(7, 65001), vrp(9, 65099)];

    let work = |delta: Option<Vec<rustbgpd_rpki::VrpEntry>>| {
        let mut manager = delta_manager();
        insert_routes(
            &mut manager,
            peer,
            (0..ROUTES)
                .map(|i| make_route_with_as_path(Ipv4Prefix::new(net(i), 24), peer, vec![65001]))
                .collect(),
        );
        manager.handle_rpki_cache_update(delta_table(&held), None);
        let work = manager.handle_rpki_cache_update(delta_table(&replacement), delta);
        (work, rpki_states(&manager))
    };

    let ((revalidated, changed), states) = work(Some(difference));
    assert_eq!((revalidated, changed), (2, 1));
    let ((full_revalidated, full_changed), full_states) = work(None);
    assert_eq!((full_revalidated, full_changed), (u64::from(ROUTES), 1));
    assert_eq!(states, full_states);
    let not_found = states
        .iter()
        .filter(|(.., state)| *state == RpkiValidation::NotFound)
        .count();
    assert_eq!(not_found, 1);
}

/// Two caches serve nearly the same VRPs and one of them expires. The
/// merged table loses only the VRP that cache alone held, and with that as
/// the delta the RIB revisits one route. The expired cache's whole set as
/// the delta would reach the same states by revisiting every route it
/// covers, one covered-range lookup per entry.
#[test]
fn rpki_cache_expiry_beside_an_overlapping_cache_revalidates_only_the_difference() {
    const ROUTES: u8 = 200;
    let peer = Ipv4Addr::new(1, 0, 0, 1);
    let net = |i: u8| Ipv4Addr::new(10, 0, i, 0);
    let vrp = |i: u8| delta_vrp(net(i), 24, 24, 65001);
    // The expiring cache held every VRP; the other one all but number 7.
    let expiring: Vec<_> = (0..ROUTES).map(vrp).collect();
    let remaining: Vec<_> = (0..ROUTES).filter(|i| *i != 7).map(vrp).collect();

    let work = |delta: Vec<rustbgpd_rpki::VrpEntry>| {
        let mut manager = delta_manager();
        insert_routes(
            &mut manager,
            peer,
            (0..ROUTES)
                .map(|i| make_route_with_as_path(Ipv4Prefix::new(net(i), 24), peer, vec![65001]))
                .collect(),
        );
        manager.handle_rpki_cache_update(delta_table(&expiring), None);
        let work = manager.handle_rpki_cache_update(delta_table(&remaining), Some(delta));
        (work, rpki_states(&manager))
    };

    let (difference_work, states) = work(vec![vrp(7)]);
    assert_eq!(difference_work, (1, 1));
    let (whole_set_work, whole_set_states) = work(expiring.clone());
    assert_eq!(whole_set_work, (u64::from(ROUTES), 1));
    assert_eq!(states, whole_set_states);
}

#[test]
fn rpki_first_table_with_delta_forces_full_rescan() {
    let mut manager = delta_manager();
    let peer = Ipv4Addr::new(1, 0, 0, 1);
    let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24));
    insert_routes(
        &mut manager,
        peer,
        vec![make_route_with_as_path(
            Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24),
            peer,
            vec![65001],
        )],
    );
    let peer = peer_v4(peer);
    // Poison before any table exists.
    set_state(&mut manager, peer, prefix, RpkiValidation::Valid);

    // The first-ever update arrives claiming a delta that does not cover
    // the route. With no baseline to delta from, the manager must ignore
    // the delta, full-rescan, and repair the poisoned state.
    let unrelated = delta_vrp(Ipv4Addr::new(192, 168, 0, 0), 24, 24, 65099);
    manager.handle_rpki_cache_update(
        delta_table(std::slice::from_ref(&unrelated)),
        Some(vec![unrelated]),
    );
    assert_eq!(state_of(&manager, peer, prefix), RpkiValidation::NotFound);
}

#[test]
fn rpki_delta_covers_ipv6_routes() {
    fn v6_route(addr: &str, len: u8, peer: Ipv4Addr, asns: Vec<u32>) -> Route {
        let mut route =
            make_route_with_as_path(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0), peer, asns);
        route.prefix = Prefix::V6(rustbgpd_wire::Ipv6Prefix::new(addr.parse().unwrap(), len));
        route
    }

    let mut manager = delta_manager();
    let peer = Ipv4Addr::new(1, 0, 0, 1);
    let covered = Prefix::V6(rustbgpd_wire::Ipv6Prefix::new(
        "2001:db8:1::".parse().unwrap(),
        48,
    ));
    let outside = Prefix::V6(rustbgpd_wire::Ipv6Prefix::new(
        "2001:db9::".parse().unwrap(),
        32,
    ));
    insert_routes(
        &mut manager,
        peer,
        vec![
            v6_route("2001:db8:1::", 48, peer, vec![65001]),
            v6_route("2001:db9::", 32, peer, vec![65001]),
        ],
    );
    let peer = peer_v4(peer);
    manager.handle_rpki_cache_update(delta_table(&[]), None);
    set_state(&mut manager, peer, outside, RpkiValidation::Invalid);

    let announced = rustbgpd_rpki::VrpEntry {
        prefix: IpAddr::V6("2001:db8::".parse().unwrap()),
        prefix_len: 32,
        max_len: 48,
        origin_asn: 65001,
    };
    manager.handle_rpki_cache_update(
        delta_table(std::slice::from_ref(&announced)),
        Some(vec![announced]),
    );
    assert_eq!(state_of(&manager, peer, covered), RpkiValidation::Valid);
    // Same family, different network: the sentinel proves it was skipped.
    assert_eq!(state_of(&manager, peer, outside), RpkiValidation::Invalid);
}

/// Differential fence: a random announce/withdraw sequence applied through
/// the delta arm and through full rescans must land every route of every
/// peer in identical validation states at every step.
#[test]
fn rpki_delta_matches_full_rescan_on_random_sequences() {
    fn rng_next(state: &mut u64) -> u64 {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        *state
    }

    // VRP candidate universe with deliberate overlap: a /8 umbrella, /16s
    // and /24s at competing origins and max lengths.
    let mut candidates = vec![delta_vrp(Ipv4Addr::new(10, 0, 0, 0), 8, 24, 65001)];
    for x in 0..4u8 {
        for &(asn, max_len) in &[(65001u32, 16u8), (65001, 24), (65002, 20)] {
            candidates.push(delta_vrp(Ipv4Addr::new(10, x, 0, 0), 16, max_len, asn));
        }
        for y in 0..2u8 {
            for &(asn, max_len) in &[(65001u32, 24u8), (65002, 32), (65003, 25)] {
                candidates.push(delta_vrp(Ipv4Addr::new(10, x, y, 0), 24, max_len, asn));
            }
        }
    }

    // Identical route sets in both managers: 4 peers × mixed lengths and
    // origins across the candidate networks, plus one never-covered route
    // per peer.
    let build = || {
        let mut manager = delta_manager();
        for p in 1..=4u8 {
            let peer = Ipv4Addr::new(1, 0, 0, p);
            let mut routes = Vec::new();
            for x in 0..4u8 {
                for &(y, len) in &[(0u8, 16u8), (0, 20), (0, 24), (0, 25), (1, 24), (1, 32)] {
                    let origin = 65001 + u32::from((x + y + p) % 4);
                    routes.push(make_route_with_as_path(
                        Ipv4Prefix::new(Ipv4Addr::new(10, x, y, 0), len),
                        peer,
                        vec![64900, origin],
                    ));
                }
            }
            routes.push(make_route_with_as_path(
                Ipv4Prefix::new(Ipv4Addr::new(172, 16, p, 0), 24),
                peer,
                vec![65001],
            ));
            insert_routes(&mut manager, peer, routes);
        }
        manager
    };
    let mut with_delta = build();
    let mut with_full = build();

    let mut rng = 0x1029_5EED_u64;
    let mut current: Vec<rustbgpd_rpki::VrpEntry> = Vec::new();
    let mut prev_table = delta_table(&[]);
    for step in 0..40 {
        // 1-3 withdrawals then 1-3 announcements of random candidates,
        // mirroring the VRP manager's withdraw-before-announce order and
        // its delta = withdrawn + announced construction.
        let mut delta = Vec::new();
        for _ in 0..=(rng_next(&mut rng) % 3) {
            let pick = usize::try_from(rng_next(&mut rng)).unwrap_or(usize::MAX);
            let entry = candidates[pick % candidates.len()].clone();
            current.retain(|c| c != &entry);
            delta.push(entry);
        }
        for _ in 0..=(rng_next(&mut rng) % 3) {
            let pick = usize::try_from(rng_next(&mut rng)).unwrap_or(usize::MAX);
            let entry = candidates[pick % candidates.len()].clone();
            if !current.contains(&entry) {
                current.push(entry.clone());
            }
            delta.push(entry);
        }
        let table = delta_table(&current);
        // Mirror the VRP manager's deep-equality suppression: an update
        // that leaves the merged table unchanged is never distributed, so
        // its delta is dropped for both arms.
        if *table == *prev_table {
            continue;
        }
        prev_table = Arc::clone(&table);
        with_delta.handle_rpki_cache_update(Arc::clone(&table), Some(delta));
        with_full.handle_rpki_cache_update(table, None);
        assert_eq!(
            rpki_states(&with_delta),
            rpki_states(&with_full),
            "delta and full rescan diverged at step {step}"
        );
    }
}

/// Timing receipt: 100 peers × 1k routes,
/// 1-entry delta. Two managers with identical state take the same T1→T2
/// transition, one through each arm, so the timed sections do identical
/// recompute work and differ only in revalidation scan scope. Outcomes are
/// asserted identical; timings print to stderr (run with --nocapture).
#[test]
fn rpki_delta_timing_receipt() {
    let build = || {
        let mut manager = delta_manager();
        for p in 0..100u8 {
            let peer = Ipv4Addr::new(1, 0, p, 1);
            let mut routes = Vec::with_capacity(1_000);
            for a in 0..4u8 {
                for b in 0..250u8 {
                    // 10.0.0.0/24 carries origin 65002 so the delta below
                    // flips exactly that route on every peer.
                    let origin = if a == 0 && b == 0 { 65002 } else { 65001 };
                    routes.push(make_route_with_as_path(
                        Ipv4Prefix::new(Ipv4Addr::new(10, a, b, 0), 24),
                        peer,
                        vec![64900, origin],
                    ));
                }
            }
            insert_routes(&mut manager, peer, routes);
        }
        manager
    };

    // T1: one VRP per route prefix authorizing AS65001.
    let mut t1_entries = Vec::with_capacity(1_000);
    for a in 0..4u8 {
        for b in 0..250u8 {
            t1_entries.push(delta_vrp(Ipv4Addr::new(10, a, b, 0), 24, 24, 65001));
        }
    }
    let t1 = delta_table(&t1_entries);
    // T2 = T1 + one VRP authorizing AS65002 on 10.0.0.0/24.
    let extra = delta_vrp(Ipv4Addr::new(10, 0, 0, 0), 24, 24, 65002);
    let mut t2_entries = t1_entries.clone();
    t2_entries.push(extra.clone());
    let t2 = delta_table(&t2_entries);

    let mut with_full = build();
    let mut with_delta = build();
    with_full.handle_rpki_cache_update(Arc::clone(&t1), None);
    with_delta.handle_rpki_cache_update(Arc::clone(&t1), None);

    let target = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24));
    let probe_peer = peer_v4(Ipv4Addr::new(1, 0, 0, 1));
    assert_eq!(
        state_of(&with_full, probe_peer, target),
        RpkiValidation::Invalid
    );
    assert_eq!(
        state_of(&with_delta, probe_peer, target),
        RpkiValidation::Invalid
    );

    let started = std::time::Instant::now();
    with_full.handle_rpki_cache_update(Arc::clone(&t2), None);
    let full_elapsed = started.elapsed();
    let started = std::time::Instant::now();
    with_delta.handle_rpki_cache_update(t2, Some(vec![extra]));
    let delta_elapsed = started.elapsed();

    // Identical outcomes on every peer: the 10.0.0.0/24 route flipped
    // Invalid→Valid through both arms.
    assert_eq!(rpki_states(&with_full), rpki_states(&with_delta));
    for p in 0..100u8 {
        let peer = peer_v4(Ipv4Addr::new(1, 0, p, 1));
        assert_eq!(state_of(&with_delta, peer, target), RpkiValidation::Valid);
    }
    eprintln!(
        "rpki revalidation receipt (100 peers x 1k routes, 1-entry delta): \
         full={full_elapsed:?} delta={delta_elapsed:?}"
    );
}

#[test]
fn received_validation_path_does_not_split_export_attribute_identity() {
    use crate::attr_intern::AttrInternTable;
    let mut original = make_route_with_as_path(
        Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24),
        Ipv4Addr::new(10, 0, 0, 2),
        vec![65001, 65002, 65003],
    );
    let mut modified = original.clone();
    modified.attributes = AttrSet::new(original.attributes.to_vec());
    modified.received_as_path = Some(Arc::new(Some(AsPath {
        segments: vec![AsPathSegment::AsSequence(vec![65002, 65003])],
    })));
    let mut intern = AttrInternTable::new();
    intern.intern(&mut original.attributes);
    intern.intern(&mut modified.attributes);
    assert!(Arc::ptr_eq(&original.attributes, &modified.attributes));
    assert!(crate::manager::helpers::routes_equal(&original, &modified));
    assert_eq!(
        modified.as_path().unwrap().asns().collect::<Vec<_>>(),
        vec![65001, 65002, 65003]
    );
    assert_eq!(
        modified
            .validation_as_path()
            .unwrap()
            .asns()
            .collect::<Vec<_>>(),
        vec![65002, 65003]
    );
    assert_eq!(original.validation_as_path(), original.as_path());
    let cloned = modified.clone();
    assert!(Arc::ptr_eq(
        cloned.received_as_path.as_ref().unwrap(),
        modified.received_as_path.as_ref().unwrap()
    ));
}

#[test]
fn received_validation_path_preserves_absent_and_empty_origins() {
    use rustbgpd_rpki::{VrpEntry, VrpTable};
    let mut route = make_route_with_as_path(
        Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24),
        Ipv4Addr::new(10, 0, 0, 2),
        vec![65001],
    );
    route.origin_type = crate::route::RouteOrigin::Ibgp;
    let table = VrpTable::new(vec![VrpEntry {
        prefix: "192.0.2.0".parse().unwrap(),
        prefix_len: 24,
        max_len: 24,
        origin_asn: 65001,
    }]);
    assert_eq!(
        super::validate_route_rpki(&route, &table, Some(65002)),
        RpkiValidation::Valid
    );
    route.received_as_path = Some(Arc::new(None));
    assert!(route.validation_as_path().is_none());
    assert_eq!(
        super::validate_route_rpki(&route, &table, Some(65002)),
        RpkiValidation::Invalid
    );
    assert_eq!(
        super::validate_route_rpki(&route, &table, Some(65001)),
        RpkiValidation::Valid
    );
    route.received_as_path = Some(Arc::new(Some(AsPath { segments: vec![] })));
    assert_eq!(route.validation_as_path().unwrap().segments.len(), 0);
    assert_eq!(
        super::validate_route_rpki(&route, &table, Some(65002)),
        RpkiValidation::Invalid
    );
    assert_eq!(
        super::validate_route_rpki(&route, &table, Some(65001)),
        RpkiValidation::Valid
    );
}

/// A GR-retained route keeps the ASPA context of the session that sent it.
/// The reconnect negotiates a different role, so a context looked up by peer
/// alone would re-verify the stale route with the new session's direction.
#[tokio::test]
async fn aspa_revalidation_keeps_each_route_session_context_across_gr_reconnect() {
    use rustbgpd_rpki::{AspaRecord, AspaTable};

    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let peer_addr = Ipv4Addr::new(1, 0, 0, 7);
    let peer = peer_v4(peer_addr);
    let asns = vec![65004, 65003, 65002, 65001];
    let old_session = rustbgpd_wire::AspaValidationContext {
        neighbor_asn: Some(65004),
        local_role: Some(rustbgpd_wire::BgpRole::Customer),
        first_as_check_exempt: false,
    };
    let new_session = rustbgpd_wire::AspaValidationContext {
        local_role: Some(rustbgpd_wire::BgpRole::Peer),
        ..old_session
    };
    let table = Arc::new(AspaTable::new(vec![
        AspaRecord {
            customer_asn: 65004,
            provider_asns: vec![65003],
        },
        AspaRecord {
            customer_asn: 65003,
            provider_asns: vec![65002],
        },
        AspaRecord {
            customer_asn: 65002,
            provider_asns: vec![65001],
        },
    ]));
    let path = AsPath {
        segments: vec![AsPathSegment::AsSequence(asns.clone())],
    };
    let expected_old =
        rustbgpd_rpki::aspa_verify::verify_detailed(&path, &table, old_session).state;
    let expected_new =
        rustbgpd_rpki::aspa_verify::verify_detailed(&path, &table, new_session).state;
    assert_ne!(expected_old, expected_new, "the two contexts must disagree");

    let routes_received = |announced| RibUpdate::RoutesReceived {
        session_id: 0,
        peer,
        announced,
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    };
    let old_prefix = Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24);
    let new_prefix = Ipv4Prefix::new(Ipv4Addr::new(10, 0, 1, 0), 24);

    // First session: one route under the old context, then a GR restart.
    let mut route = make_route_with_as_path(old_prefix, peer_addr, asns.clone());
    route.aspa_context = crate::route::AspaContextId::intern(old_session);
    tx.send(registering_peer_up(peer, 0)).await.unwrap();
    tx.send(routes_received(vec![route])).await.unwrap();
    tx.send(RibUpdate::PeerGracefulRestart {
        session_id: 0,
        peer,
        restart_time: 120,
        stale_routes_time: 360,
        gr_families: vec![(Afi::Ipv4, Safi::Unicast)],
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: vec![],
        llgr_stale_time: 0,
    })
    .await
    .unwrap();

    // Second session: a different role, one fresh route, no End-of-RIB yet.
    let mut route = make_route_with_as_path(new_prefix, peer_addr, asns);
    route.aspa_context = crate::route::AspaContextId::intern(new_session);
    tx.send(registering_peer_up(peer, 0)).await.unwrap();
    tx.send(routes_received(vec![route])).await.unwrap();

    tx.send(RibUpdate::ValidationTables {
        update: rustbgpd_rpki::AspaTableUpdate {
            table,
            changed_customer_asns: None,
        }
        .into(),
        admission: None,
    })
    .await
    .unwrap();

    let routes = query_received_routes(&tx, peer).await;
    let find = |prefix: Ipv4Prefix| {
        routes
            .iter()
            .find(|route| route.prefix == Prefix::V4(prefix))
            .expect("route retained")
    };
    let old = find(old_prefix);
    assert!(old.is_stale, "the GR-retained route is kept, not flushed");
    assert_eq!(old.aspa_state, expected_old);
    let new = find(new_prefix);
    assert!(!new.is_stale);
    assert_eq!(new.aspa_state, expected_new);

    drop(tx);
    handle.await.unwrap();
}

/// A route whose context did not fit the table keeps its stored verdict
/// rather than being verified under a guessed context.
#[test]
fn aspa_revalidation_keeps_the_verdict_of_an_unresolved_context() {
    let table = rustbgpd_rpki::AspaTable::new(vec![]);
    let mut route = make_route_with_as_path(
        Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24),
        Ipv4Addr::new(1, 0, 0, 8),
        vec![65004, 65001],
    );
    route.aspa_state = rustbgpd_wire::AspaValidation::Invalid;
    route.aspa_context = crate::route::AspaContextId::UNRESOLVED;
    let contexts = crate::route::AspaContextId::snapshot();
    let result = crate::manager::helpers::validate_route_aspa_detailed(&route, &table, &contexts);
    assert_eq!(result.state, rustbgpd_wire::AspaValidation::Invalid);
    assert_eq!(result.invalid_hop, None);

    route.aspa_context = crate::route::AspaContextId::DEFAULT;
    let result = crate::manager::helpers::validate_route_aspa_detailed(&route, &table, &contexts);
    assert_ne!(result.state, rustbgpd_wire::AspaValidation::Invalid);
}

// Batch validation provenance: the session sends the tables it validated a
// batch against, and the RIB re-validates only against a table it did not use.

fn session_snapshot(
    vrp: &Arc<rustbgpd_rpki::VrpTable>,
    aspa: &Arc<rustbgpd_rpki::AspaTable>,
) -> crate::update::ValidationProvenance {
    crate::update::ValidationProvenance::from(&rustbgpd_rpki::ValidationSnapshot {
        vrp_table: Some(Arc::clone(vrp)),
        aspa_table: Some(Arc::clone(aspa)),
    })
}

fn receive_batch(
    manager: &mut RibManager,
    peer: PeerId,
    announced: Vec<Route>,
    validated_with: Option<crate::update::ValidationProvenance>,
) {
    register_test_peer(manager, peer, 0);
    manager.handle_update(RibUpdate::RoutesReceived {
        peer,
        session_id: 0,
        announced,
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with,
    });
}

fn stored_verdicts(
    manager: &RibManager,
    peer: PeerId,
) -> Vec<(Prefix, RpkiValidation, rustbgpd_wire::AspaValidation)> {
    let mut out: Vec<_> = manager
        .ribs
        .get(&peer)
        .unwrap()
        .iter()
        .map(|r| (r.prefix, r.validation_state, r.aspa_state))
        .collect();
    out.sort_unstable_by_key(|&(prefix, _, _)| prefix);
    out
}

/// A route from neighbor 65002 whose origin 65003 attests 65002 as provider.
fn provenance_route(third_octet: u8, neighbor_asn: u32) -> Route {
    let mut route = make_route_with_as_path(
        Ipv4Prefix::new(Ipv4Addr::new(10, 0, third_octet, 0), 24),
        Ipv4Addr::new(1, 0, 0, 9),
        vec![65002, 65003],
    );
    route.aspa_context =
        crate::route::AspaContextId::intern(rustbgpd_wire::AspaValidationContext {
            neighbor_asn: Some(neighbor_asn),
            local_role: None,
            first_as_check_exempt: false,
        });
    route
}

fn provenance_vrps(asn: u32) -> Arc<rustbgpd_rpki::VrpTable> {
    delta_table(&[delta_vrp(Ipv4Addr::new(10, 0, 0, 0), 16, 24, asn)])
}

fn provenance_aspa(provider: u32) -> Arc<rustbgpd_rpki::AspaTable> {
    Arc::new(rustbgpd_rpki::AspaTable::new(vec![
        rustbgpd_rpki::AspaRecord {
            customer_asn: 65003,
            provider_asns: vec![provider],
        },
    ]))
}

#[test]
fn explain_best_path_proves_aspa_hops_from_received_paths_and_current_table() {
    use rustbgpd_rpki::AspaInvalidHop;
    use rustbgpd_wire::AspaValidation;

    let mut manager = delta_manager();
    manager.handle_aspa_cache_update(provenance_aspa(65099), None);
    let mut winner = provenance_route(0, 65002);
    let prefix = winner.prefix;
    let peer = winner.peer;
    // Import rewrote the path; the received hop, not the displayed path,
    // must supply the evidence. The second path fails the first-AS check.
    winner.received_as_path = Some(Arc::new(winner.as_path().cloned()));
    winner.attributes = AttrSet::new(vec![PathAttribute::AsPath(AsPath {
        segments: vec![AsPathSegment::AsSequence(vec![65002])],
    })]);
    let mut structural = provenance_route(0, 65098);
    structural.path_id = 1;
    receive_batch(&mut manager, peer, vec![winner, structural], None);
    while manager.process_next_route_chunk() {}

    let explain = |manager: &mut RibManager, lookup: bool| {
        let (tx, mut rx) = oneshot::channel();
        if lookup {
            manager.handle_lookup_best_path(prefix, tx);
        } else {
            manager.handle_explain_best_path(prefix, None, tx);
        }
        rx.try_recv().unwrap().unwrap()
    };
    let hop = Some(AspaInvalidHop {
        customer_asn: 65003,
        provider_asn: 65002,
    });
    for lookup in [false, true] {
        let reply = explain(&mut manager, lookup);
        assert_eq!(reply.best.unwrap().aspa_state, AspaValidation::Invalid);
        assert_eq!(reply.best_aspa_invalid_hop, hop);
        assert_eq!(
            reply.candidates[0].route.aspa_state,
            AspaValidation::Invalid
        );
        assert_eq!(reply.candidates[0].aspa_invalid_hop, None);
    }

    // An authorized alternative makes the original winner a losing candidate.
    let mut valid = provenance_route(0, 65002);
    valid.path_id = 2;
    valid.received_as_path = Some(Arc::new(Some(AsPath {
        segments: vec![AsPathSegment::AsSequence(vec![65002])],
    })));
    receive_batch(&mut manager, peer, vec![valid], None);
    while manager.process_next_route_chunk() {}
    for lookup in [false, true] {
        let reply = explain(&mut manager, lookup);
        assert_eq!(reply.best.unwrap().path_id, 2);
        assert_eq!(reply.best_aspa_invalid_hop, None);
        let losing = reply
            .candidates
            .iter()
            .find(|c| c.route.path_id == 0)
            .unwrap();
        assert_eq!(losing.aspa_invalid_hop, hop);
    }

    manager.handle_aspa_cache_update(provenance_aspa(65002), None);
    let reply = explain(&mut manager, false);
    assert_eq!(reply.best.unwrap().aspa_state, AspaValidation::Valid);
    assert_eq!(reply.best_aspa_invalid_hop, None);
    assert!(
        reply
            .candidates
            .iter()
            .all(|c| c.aspa_invalid_hop.is_none())
    );
}

/// A batch whose weak provenance has expired must re-validate against the
/// RIB's current table rather than keep its session verdicts.
#[test]
fn expired_validation_provenance_revalidates_against_the_current_table() {
    let mut manager = delta_manager();
    let peer = peer_v4(Ipv4Addr::new(1, 0, 0, 9));
    let old_vrps = provenance_vrps(65003);
    let old_aspa = provenance_aspa(65002);
    manager.handle_rpki_cache_update(Arc::clone(&old_vrps), None);
    manager.handle_aspa_cache_update(Arc::clone(&old_aspa), None);
    let mut route = provenance_route(0, 65002);
    route.validation_state = RpkiValidation::Invalid;
    route.aspa_state = rustbgpd_wire::AspaValidation::Invalid;
    receive_batch(
        &mut manager,
        peer,
        vec![route],
        Some(session_snapshot(&old_vrps, &old_aspa)),
    );

    // Replace both tables with fresh allocations of the same contents and
    // release the old strong references before the parked batch is applied.
    let new_vrps = provenance_vrps(65003);
    let new_aspa = provenance_aspa(65002);
    manager.handle_rpki_cache_update(Arc::clone(&new_vrps), None);
    manager.handle_aspa_cache_update(Arc::clone(&new_aspa), None);
    drop((old_vrps, old_aspa));
    while manager.process_next_route_chunk() {}

    assert_eq!(
        stored_verdicts(&manager, peer),
        vec![(
            Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24)),
            RpkiValidation::Valid,
            rustbgpd_wire::AspaValidation::Valid,
        )],
        "a batch whose provenance expired must re-validate against the current table"
    );
}

/// A routes message waiting in a queue, such as a session's backlog behind a
/// full RIB mailbox, does not keep its validation tables alive.
#[test]
fn queued_routes_message_does_not_keep_validation_tables_alive() {
    let vrps = provenance_vrps(65003);
    let aspa = provenance_aspa(65002);
    let message = RibUpdate::RoutesReceived {
        peer: peer_v4(Ipv4Addr::new(1, 0, 0, 9)),
        session_id: 0,
        announced: vec![provenance_route(0, 65002)],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: Some(session_snapshot(&vrps, &aspa)),
    };
    let (vrps_alive, aspa_alive) = (Arc::downgrade(&vrps), Arc::downgrade(&aspa));
    drop((vrps, aspa));
    assert!(
        vrps_alive.upgrade().is_none() && aspa_alive.upgrade().is_none(),
        "the queued message kept its validation tables alive"
    );
    drop(message);
}

/// Batches waiting in the RIB's chunked-insert queue name the tables they
/// were validated against without keeping replaced tables alive.
#[test]
fn parked_route_batches_do_not_keep_replaced_validation_tables_alive() {
    let mut manager = delta_manager();
    let peer = peer_v4(Ipv4Addr::new(1, 0, 0, 9));
    register_test_peer(&mut manager, peer, 0);
    let mut held = Vec::new();
    let mut vrps_alive = Vec::new();
    let mut aspa_alive = Vec::new();
    for i in 0..8u8 {
        let vrps = provenance_vrps(65003 + u32::from(i));
        let aspa = provenance_aspa(65002 + u32::from(i));
        vrps_alive.push(Arc::downgrade(&vrps));
        aspa_alive.push(Arc::downgrade(&aspa));
        manager.handle_update(RibUpdate::RoutesReceived {
            peer,
            session_id: 0,
            announced: vec![provenance_route(i, 65002)],
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: Some(session_snapshot(&vrps, &aspa)),
        });
        held.push((vrps, aspa));
    }
    assert_eq!(manager.pending_route_batches.len(), 8);
    manager.handle_rpki_cache_update(provenance_vrps(65100), None);
    manager.handle_aspa_cache_update(provenance_aspa(65100), None);
    drop(held);
    let live_vrps = vrps_alive
        .iter()
        .filter(|table| table.upgrade().is_some())
        .count();
    let live_aspa = aspa_alive
        .iter()
        .filter(|table| table.upgrade().is_some())
        .count();
    assert_eq!(
        (live_vrps, live_aspa),
        (0, 0),
        "parked batches kept replaced validation tables alive"
    );
}

/// Red proof: re-validating a batch the session validated against the RIB's
/// own tables overwrites the stand-in verdicts with (Valid, Valid).
#[test]
fn batch_validated_against_the_rib_tables_keeps_session_verdicts() {
    let mut manager = delta_manager();
    let peer = peer_v4(Ipv4Addr::new(1, 0, 0, 9));
    let vrps = provenance_vrps(65003);
    let aspa = provenance_aspa(65002);
    manager.handle_rpki_cache_update(Arc::clone(&vrps), None);
    manager.handle_aspa_cache_update(Arc::clone(&aspa), None);

    // Stand-in session verdicts that the tables would not produce, so the
    // assertion observes whether the RIB re-ran validation.
    let mut route = provenance_route(0, 65002);
    route.validation_state = RpkiValidation::Invalid;
    route.aspa_state = rustbgpd_wire::AspaValidation::Invalid;
    receive_batch(
        &mut manager,
        peer,
        vec![route],
        Some(session_snapshot(&vrps, &aspa)),
    );
    while manager.process_next_route_chunk() {}

    assert_eq!(
        stored_verdicts(&manager, peer),
        vec![(
            Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24)),
            RpkiValidation::Invalid,
            rustbgpd_wire::AspaValidation::Invalid,
        )]
    );
}

/// A cache update that lands after the batch was queued but before its chunk
/// is ingested leaves the session's tables stale; the RIB must re-validate
/// against the tables it holds at insert. Red proof: trusting any
/// session-validated batch stores the stale (`NotFound`, Unknown).
#[test]
fn cache_update_between_receive_and_insert_revalidates_the_batch() {
    let mut manager = delta_manager();
    let peer = peer_v4(Ipv4Addr::new(1, 0, 0, 9));
    let old_vrps = delta_table(&[]);
    let old_aspa = Arc::new(rustbgpd_rpki::AspaTable::new(vec![]));
    manager.handle_rpki_cache_update(Arc::clone(&old_vrps), None);
    manager.handle_aspa_cache_update(Arc::clone(&old_aspa), None);

    // Correct verdicts under the old tables.
    let route = provenance_route(0, 65002);
    receive_batch(
        &mut manager,
        peer,
        vec![route],
        Some(session_snapshot(&old_vrps, &old_aspa)),
    );
    manager.handle_rpki_cache_update(provenance_vrps(65003), None);
    manager.handle_aspa_cache_update(provenance_aspa(65002), None);
    while manager.process_next_route_chunk() {}

    assert_eq!(
        stored_verdicts(&manager, peer),
        vec![(
            Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24)),
            RpkiValidation::Valid,
            rustbgpd_wire::AspaValidation::Valid,
        )]
    );
}

/// A batch validated against a table the RIB has not installed yet is
/// re-validated against the RIB's current table, and routes whose verdict
/// was kept are still revalidated by later incremental cache updates.
#[test]
fn skipped_and_ahead_of_rib_batches_follow_later_vrp_updates() {
    let mut manager = delta_manager();
    let peer = peer_v4(Ipv4Addr::new(1, 0, 0, 9));
    let covered = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24));
    let ahead = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 1, 0), 24));
    let aspa = Arc::new(rustbgpd_rpki::AspaTable::new(vec![]));
    let valid_vrp = delta_vrp(Ipv4Addr::new(10, 0, 0, 0), 16, 24, 65003);
    let current = delta_table(std::slice::from_ref(&valid_vrp));
    manager.handle_rpki_cache_update(Arc::clone(&current), None);
    manager.handle_aspa_cache_update(Arc::clone(&aspa), None);

    // Validated by the session against the RIB's table: verdict kept.
    let mut kept = provenance_route(0, 65002);
    kept.validation_state = RpkiValidation::Valid;
    receive_batch(
        &mut manager,
        peer,
        vec![kept],
        Some(session_snapshot(&current, &aspa)),
    );
    // Validated against a newer table the RIB has not installed yet (it
    // withdraws the VRP): the RIB judges with its own table, as before.
    let newer = delta_table(&[]);
    let mut early = provenance_route(1, 65002);
    early.validation_state = RpkiValidation::NotFound;
    receive_batch(
        &mut manager,
        peer,
        vec![early],
        Some(session_snapshot(&newer, &aspa)),
    );
    while manager.process_next_route_chunk() {}
    assert_eq!(state_of(&manager, peer, covered), RpkiValidation::Valid);
    assert_eq!(state_of(&manager, peer, ahead), RpkiValidation::Valid);

    // The newer table arrives as a withdrawal delta; both routes follow it.
    manager.handle_rpki_cache_update(newer, Some(vec![valid_vrp]));
    assert_eq!(state_of(&manager, peer, covered), RpkiValidation::NotFound);
    assert_eq!(state_of(&manager, peer, ahead), RpkiValidation::NotFound);
}

/// Each table is matched on its own: a matching VRP table keeps the session's
/// origin verdict while a different ASPA table is re-verified per route, with
/// the route's own session context and the iBGP rule. Red proof: one combined
/// identity check either keeps the stand-in ASPA verdicts or overwrites the
/// stand-in origin verdicts.
#[test]
fn aspa_mismatch_revalidates_with_each_route_context_and_ibgp_rule() {
    let mut manager = delta_manager();
    let peer = peer_v4(Ipv4Addr::new(1, 0, 0, 9));
    let vrps = provenance_vrps(65003);
    let session_aspa = Arc::new(rustbgpd_rpki::AspaTable::new(vec![]));
    manager.handle_rpki_cache_update(Arc::clone(&vrps), None);
    manager.handle_aspa_cache_update(provenance_aspa(65002), None);

    let neighbor = provenance_route(0, 65002);
    let first_as_mismatch = provenance_route(1, 65009);
    let mut ibgp = provenance_route(2, 65002);
    ibgp.origin_type = crate::route::RouteOrigin::Ibgp;
    let routes: Vec<Route> = [neighbor, first_as_mismatch, ibgp]
        .into_iter()
        .map(|mut route| {
            route.validation_state = RpkiValidation::Invalid;
            route.aspa_state = rustbgpd_wire::AspaValidation::Valid;
            route
        })
        .collect();
    receive_batch(
        &mut manager,
        peer,
        routes,
        Some(session_snapshot(&vrps, &session_aspa)),
    );
    while manager.process_next_route_chunk() {}

    let prefix = |octet| Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, octet, 0), 24));
    assert_eq!(
        stored_verdicts(&manager, peer),
        vec![
            (
                prefix(0),
                RpkiValidation::Invalid,
                rustbgpd_wire::AspaValidation::Valid
            ),
            (
                prefix(1),
                RpkiValidation::Invalid,
                rustbgpd_wire::AspaValidation::Invalid
            ),
            (
                prefix(2),
                RpkiValidation::Invalid,
                rustbgpd_wire::AspaValidation::Unknown
            ),
        ]
    );
}

/// At startup the session watch receives a table before the RIB does. A
/// batch validated against that table while the RIB holds none must get the
/// RIB's no-table verdict (`NotFound`), not the session's; the RIB's first
/// table then revalidates it. Red proof: treating "RIB has no table" like a
/// matching table keeps the session's Valid.
#[test]
fn batch_validated_against_a_vrp_table_the_rib_lacks_stores_not_found() {
    let mut manager = delta_manager();
    let peer = peer_v4(Ipv4Addr::new(1, 0, 0, 9));
    let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24));
    let vrps = provenance_vrps(65003);
    let mut route = provenance_route(0, 65002);
    route.validation_state = RpkiValidation::Valid;
    receive_batch(
        &mut manager,
        peer,
        vec![route],
        Some(crate::update::ValidationProvenance::from(
            &rustbgpd_rpki::ValidationSnapshot {
                vrp_table: Some(Arc::clone(&vrps)),
                aspa_table: None,
            },
        )),
    );
    while manager.process_next_route_chunk() {}
    assert_eq!(state_of(&manager, peer, prefix), RpkiValidation::NotFound);

    manager.handle_rpki_cache_update(vrps, None);
    assert_eq!(state_of(&manager, peer, prefix), RpkiValidation::Valid);
}

/// The ASPA counterpart: a batch verified against an ASPA table the RIB has
/// not installed yet is stored Unknown, then verified by the RIB's first
/// table. Red proof: keeping the session's verdict stores Valid first.
#[test]
fn batch_validated_against_an_aspa_table_the_rib_lacks_stores_unknown() {
    let mut manager = delta_manager();
    let peer = peer_v4(Ipv4Addr::new(1, 0, 0, 9));
    let aspa = provenance_aspa(65002);
    let mut route = provenance_route(0, 65002);
    route.aspa_state = rustbgpd_wire::AspaValidation::Valid;
    receive_batch(
        &mut manager,
        peer,
        vec![route],
        Some(crate::update::ValidationProvenance::from(
            &rustbgpd_rpki::ValidationSnapshot {
                vrp_table: None,
                aspa_table: Some(Arc::clone(&aspa)),
            },
        )),
    );
    while manager.process_next_route_chunk() {}
    let aspa_state = |manager: &RibManager| stored_verdicts(manager, peer)[0].2;
    assert_eq!(aspa_state(&manager), rustbgpd_wire::AspaValidation::Unknown);

    manager.handle_aspa_cache_update(aspa, None);
    assert_eq!(aspa_state(&manager), rustbgpd_wire::AspaValidation::Valid);
}

/// An incremental ASPA U-SPAS update and a subsequent cache clear both
/// re-evaluate every affected IPv6 Add-Path candidate (`Valid`, `Invalid`,
/// `Unknown`) and re-run the BGP decision process.
#[test]
fn aspa_cache_update_revalidates_ipv6_add_path_and_reruns_selection() {
    use rustbgpd_rpki::{AspaRecord, AspaTable};
    use rustbgpd_wire::{AspaValidation, Ipv6Prefix};
    use std::net::Ipv6Addr;

    let mut manager = delta_manager();
    let peer = peer_v4(Ipv4Addr::new(192, 0, 2, 10));
    register_test_peer(&mut manager, peer, 0);

    let prefix = Prefix::V6(Ipv6Prefix::new(
        Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0),
        32,
    ));
    let ctx_id = crate::route::AspaContextId::intern(
        rustbgpd_rpki::aspa_verify::validation_context(65002, None),
    );
    let make_v6_path = |path_id: u32, origin: u32| Route {
        prefix,
        next_hop: IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 2)),
        link_local_next_hop: None,
        next_hop_scope: None,
        peer,
        attributes: AttrSet::new(vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65002, origin])],
            }),
        ]),
        received_at: crate::route::ReceivedAt::now(),
        origin_type: crate::route::RouteOrigin::Ebgp,
        peer_router_id: Ipv4Addr::new(192, 0, 2, 10),
        is_stale: false,
        is_llgr_stale: false,
        path_id,
        validation_state: RpkiValidation::NotFound,
        aspa_state: AspaValidation::Unknown,
        aspa_context: ctx_id,
        received_as_path: None,
    };

    receive_batch(
        &mut manager,
        peer,
        vec![make_v6_path(1, 65003), make_v6_path(2, 65004)],
        None,
    );
    while manager.process_next_route_chunk() {}

    // Initial full ASPA table: path_id 1 Valid (65003 -> 65002), path_id 2 Invalid (65004 -> 65099).
    let initial = Arc::new(AspaTable::new(vec![
        AspaRecord {
            customer_asn: 65003,
            provider_asns: vec![65002],
        },
        AspaRecord {
            customer_asn: 65004,
            provider_asns: vec![65099],
        },
    ]));
    manager.handle_aspa_cache_update(initial, None);
    assert_eq!(
        manager.ribs[&peer].get(&prefix, 1).unwrap().aspa_state,
        AspaValidation::Valid
    );
    assert_eq!(
        manager.ribs[&peer].get(&prefix, 2).unwrap().aspa_state,
        AspaValidation::Invalid
    );
    assert_eq!(manager.loc_rib.get(&prefix).unwrap().path_id, 1);

    // Incremental U-SPAS flip: path_id 1 becomes Invalid, path_id 2 becomes Valid -> best flips to 2.
    let flipped = Arc::new(AspaTable::new(vec![
        AspaRecord {
            customer_asn: 65003,
            provider_asns: vec![65099],
        },
        AspaRecord {
            customer_asn: 65004,
            provider_asns: vec![65002],
        },
    ]));
    manager.handle_aspa_cache_update(flipped, Some([65003, 65004].into_iter().collect()));
    assert_eq!(
        manager.ribs[&peer].get(&prefix, 1).unwrap().aspa_state,
        AspaValidation::Invalid
    );
    assert_eq!(
        manager.ribs[&peer].get(&prefix, 2).unwrap().aspa_state,
        AspaValidation::Valid
    );
    assert_eq!(manager.loc_rib.get(&prefix).unwrap().path_id, 2);

    // Cache expiry / clear: both paths return to Unknown, decision process re-runs (tiebreaks to path_id 1).
    manager.handle_aspa_cache_update(
        Arc::new(AspaTable::new(vec![])),
        Some([65003, 65004].into_iter().collect()),
    );
    assert_eq!(
        manager.ribs[&peer].get(&prefix, 1).unwrap().aspa_state,
        AspaValidation::Unknown
    );
    assert_eq!(
        manager.ribs[&peer].get(&prefix, 2).unwrap().aspa_state,
        AspaValidation::Unknown
    );
    assert_eq!(manager.loc_rib.get(&prefix).unwrap().path_id, 1);
}

fn advertised_validation_fixture(
    grouped: bool,
    export_policy: Option<rustbgpd_policy::PolicyChain>,
) -> (
    RibManager,
    PeerId,
    mpsc::Receiver<crate::update::OutboundRouteUpdate>,
) {
    let mut manager = if grouped {
        let (_tx, rx) = mpsc::channel(1);
        RibManager::new(
            rx,
            dummy_query_rx(),
            None,
            Some(Ipv4Addr::new(192, 0, 2, 254)),
            BgpMetrics::new(),
        )
    } else {
        delta_manager()
    };
    let target = peer_v4(Ipv4Addr::new(1, 0, 0, 2));
    let (outbound_tx, outbound_rx) = mpsc::channel(4096);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer: target,
        peer_asn: 65001,
        peer_router_id: Ipv4Addr::new(1, 0, 0, 2),
        outbound_tx,
        export_policy,
        sendable_families: ipv4_sendable(),
        is_ebgp: true,
        route_reflector_client: false,
        orr_vantage: None,
        add_path_send_families: if grouped {
            vec![]
        } else {
            vec![((Afi::Ipv4, Safi::Unicast), 8)]
        },
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    });
    assert_eq!(manager.grouped_member_of(target).is_some(), grouped);
    (manager, target, outbound_rx)
}

fn advertised_route_validation_state_case(grouped: bool) {
    use crate::update::RouteQueryFilter;
    use rustbgpd_rpki::{AspaRecord, AspaTable, VrpEntry, VrpTable};
    use rustbgpd_wire::{AspaValidation, AspaValidationContext};

    let (mut manager, target, _outbound_rx) = advertised_validation_fixture(grouped, None);
    let source = Ipv4Addr::new(1, 0, 0, 1);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24);
    let mut route = make_route_with_as_path(prefix, source, vec![65002, 65001]);
    route.aspa_context = crate::route::AspaContextId::intern(AspaValidationContext {
        neighbor_asn: Some(65002),
        local_role: None,
        first_as_check_exempt: false,
    });
    receive_batch(&mut manager, peer_v4(source), vec![route], None);
    drain_route_chunks(&mut manager);

    let advertised = |manager: &mut RibManager, filter: Option<&RouteQueryFilter>| {
        let (reply, mut response) = oneshot::channel();
        manager.handle_query_routes_page_versioned(
            RouteQueryScope::Advertised { peer: target },
            filter,
            None,
            None,
            10,
            reply,
        );
        response.try_recv().unwrap().unwrap().routes
    };
    let rows = advertised(&mut manager, None);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].validation_state, RpkiValidation::NotFound);
    assert_eq!(rows[0].aspa_state, AspaValidation::Unknown);
    let valid_filter: RouteQueryFilter = Box::new(|route| {
        route.validation_state == RpkiValidation::Valid && route.aspa_state == AspaValidation::Valid
    });
    assert!(advertised(&mut manager, Some(&valid_filter)).is_empty());

    let vrps = Arc::new(VrpTable::new(vec![VrpEntry {
        prefix: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0)),
        prefix_len: 24,
        max_len: 24,
        origin_asn: 65001,
    }]));
    manager.handle_rpki_cache_update(vrps, None);
    let aspa = Arc::new(AspaTable::new(vec![AspaRecord {
        customer_asn: 65001,
        provider_asns: vec![65002],
    }]));
    manager.handle_aspa_cache_update(aspa, None);

    let best = manager.loc_rib.get(&Prefix::V4(prefix)).unwrap();
    assert_eq!(best.validation_state, RpkiValidation::Valid);
    assert_eq!(best.aspa_state, AspaValidation::Valid);
    let rows = advertised(&mut manager, None);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].validation_state, RpkiValidation::Valid);
    assert_eq!(rows[0].aspa_state, AspaValidation::Valid);
    let rows = advertised(&mut manager, Some(&valid_filter));
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].validation_state, RpkiValidation::Valid);
    assert_eq!(rows[0].aspa_state, AspaValidation::Valid);
}

#[test]
fn advertised_route_validation_state_follows_cache_updates() {
    advertised_route_validation_state_case(false);
    advertised_route_validation_state_case(true);
}

fn advertised_route_validation_state_two_candidates_case(grouped: bool) {
    use crate::update::RouteQueryFilter;
    use rustbgpd_rpki::{AspaRecord, AspaTable, VrpEntry, VrpTable};
    use rustbgpd_wire::{AspaValidation, AspaValidationContext};

    let (mut manager, target, mut outbound_rx) = advertised_validation_fixture(grouped, None);
    let source = Ipv4Addr::new(1, 0, 0, 1);

    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24);
    let context = |neighbor_asn| {
        crate::route::AspaContextId::intern(AspaValidationContext {
            neighbor_asn: Some(neighbor_asn),
            local_role: None,
            first_as_check_exempt: false,
        })
    };
    let mut first = make_route_with_as_path(prefix, source, vec![65002, 65001]);
    first.path_id = 1;
    first.aspa_context = context(65002);
    let mut second = make_route_with_as_path(prefix, source, vec![65002, 65004]);
    second.path_id = 2;
    second.aspa_context = context(65002);
    receive_batch(&mut manager, peer_v4(source), vec![first, second], None);
    drain_route_chunks(&mut manager);
    while outbound_rx.try_recv().is_ok() {}

    let advertised = |manager: &mut RibManager, filter: Option<&RouteQueryFilter>| {
        let (reply, mut response) = oneshot::channel();
        manager.handle_query_routes_page_versioned(
            RouteQueryScope::Advertised { peer: target },
            filter,
            None,
            None,
            10,
            reply,
        );
        response.try_recv().unwrap().unwrap().routes
    };
    assert!(advertised(&mut manager, None).iter().all(|route| {
        route.validation_state == RpkiValidation::NotFound
            && route.aspa_state == AspaValidation::Unknown
    }));

    let vrps = Arc::new(VrpTable::new(vec![VrpEntry {
        prefix: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0)),
        prefix_len: 24,
        max_len: 24,
        origin_asn: 65001,
    }]));
    manager.handle_rpki_cache_update(vrps, None);
    let aspa = Arc::new(AspaTable::new(vec![
        AspaRecord {
            customer_asn: 65001,
            provider_asns: vec![65002],
        },
        AspaRecord {
            customer_asn: 65004,
            provider_asns: vec![65005],
        },
    ]));
    manager.handle_aspa_cache_update(aspa, None);

    let best = manager.loc_rib.get(&Prefix::V4(prefix)).unwrap();
    let (best_validation, best_aspa) = (best.validation_state, best.aspa_state);
    assert_eq!(best_validation, RpkiValidation::Valid);
    assert_eq!(best_aspa, AspaValidation::Valid);
    assert!(outbound_rx.is_empty(), "verdict-only change sent an UPDATE");
    AdjRibIn::take_path_visits();
    let rows = advertised(&mut manager, None);
    if grouped {
        // Only stale flags need a sibling scan for an ordinary winner.
        assert_eq!(AdjRibIn::take_path_visits(), 2);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].validation_state, best_validation);
        assert_eq!(rows[0].aspa_state, best_aspa);
    } else {
        assert_eq!(rows.len(), 2);
        for row in &rows {
            let expected = match row.as_path().unwrap().origin_asn() {
                Some(65001) => (RpkiValidation::Valid, AspaValidation::Valid),
                Some(65004) => (RpkiValidation::Invalid, AspaValidation::Invalid),
                other => panic!("unexpected origin: {other:?}"),
            };
            assert_eq!((row.validation_state, row.aspa_state), expected);
        }
    }
    let valid_filter: RouteQueryFilter = Box::new(|route| {
        route.validation_state == RpkiValidation::Valid && route.aspa_state == AspaValidation::Valid
    });
    let filtered = advertised(&mut manager, Some(&valid_filter));
    assert_eq!(filtered.len(), 1);
    if !grouped {
        let invalid_filter: RouteQueryFilter = Box::new(|route| {
            route.validation_state == RpkiValidation::Invalid
                && route.aspa_state == AspaValidation::Invalid
        });
        assert_eq!(advertised(&mut manager, Some(&invalid_filter)).len(), 1);
    }
}

#[test]
fn advertised_route_validation_state_follows_cache_updates_for_two_candidates() {
    advertised_route_validation_state_two_candidates_case(false);
    advertised_route_validation_state_two_candidates_case(true);
}
