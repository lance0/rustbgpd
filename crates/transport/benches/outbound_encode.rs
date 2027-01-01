//! Session-side outbound encode: `send_route_update` grouping, UPDATE build
//! and writer-queue enqueue for one announce-only envelope, against an
//! in-memory writer queue. Only `send_route_update` is timed; draining the
//! queue happens outside the measurement.
//!
//! - `shared_arc`: every route shares one attribute allocation (the common
//!   case: interned source attributes and a pass-scoped export memo).
//! - `equal_values`: equal attribute values behind one allocation per route
//!   (a replay of routes stored across many distribution passes).
//! - `distinct_values`: a distinct MED per route (a diverse table: one
//!   UPDATE per route whatever the grouping key).
//!
//!
//! `failover_encode` times one grouped distribution pass across identical
//! update-group members sharing one encode cell: `announce_only`, and
//! `mixed` (the same announcements plus withdrawals, the shape of a member
//! failover where some prefixes have an alternate source and some do not).
//! Each cell reports the summed session time of all members.
//!
//! `outbound_admission` drives the production pending cursor with completed
//! writer watermarks between steps. It includes slicing and encoding;
//! large-frame cells exercise the byte limit under both message-size modes.
//! `shared_arc_extended`, `add_path_shared_arc`, `withdraw` and
//! `ipv6_shared_arc` are 10,000-entry same-attribute groups that split into
//! several UPDATEs each slice.
//!
//! `typed_exact_export` measures the RIB's exact announcement probe, not
//! the sender. Reuse the admission routes to compare one source attribute
//! allocation with a distinct MED per row. Batches and snapshot are built
//! outside the timed loop.
//!
//!   cargo bench -p rustbgpd-transport --features bench-internals --bench outbound_encode

use rustbgpd_rib::PeerId;
use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use rustbgpd_rib::AttrSet;
use rustbgpd_rib::{
    EvpnRibRoute, ExactExportCandidate, OutboundRouteUpdate, Route, RouteOrigin, VpnRibRoute,
};
use rustbgpd_transport::{OutboundEncodeBench, OutboundGroupBench, fanout_bench_export_encoder};
use rustbgpd_wire::{
    Afi, AsPath, AsPathSegment, EthernetSegmentIdentifier, EthernetTagId, EvpnIpPrefixRoute,
    EvpnIpPrefixValue, EvpnRoute, Ipv4Prefix, Ipv6Prefix, MplsLabel, MplsLabelEntry, Origin,
    PathAttribute, Prefix, Safi, VpnNlri, VpnPrefix,
};

/// Benches link the allocator the daemon ships with, so allocation-heavy
/// paths are timed under jemalloc rather than the system allocator.
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn attrs(med: Option<u32>) -> Vec<PathAttribute> {
    let mut attrs = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65_002, 64_600, 64_700])],
        }),
        PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
        PathAttribute::Communities(vec![0xFF78_03E8, 0xFDE8_0064]),
    ];
    if let Some(med) = med {
        attrs.push(PathAttribute::Med(med));
    }
    attrs
}

fn routes(count: u32, shape: &str) -> Arc<Vec<Route>> {
    let shared = AttrSet::new(attrs(None));
    (0..count)
        .map(|i| Route {
            prefix: Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from((20 << 24) | (i << 8)), 24)),
            next_hop: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            link_local_next_hop: None,
            next_hop_scope: None,
            peer: PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
            attributes: match shape {
                "shared_arc" => Arc::clone(&shared),
                "equal_values" => AttrSet::new(attrs(None)),
                _ => AttrSet::new(attrs(Some(i))),
            },
            received_at: rustbgpd_rib::route::ReceivedAt::now(),
            origin_type: RouteOrigin::Ebgp,
            peer_router_id: Ipv4Addr::new(10, 0, 0, 2),
            is_stale: false,
            status: rustbgpd_rib::route::PathStatus::default(),
            path_id: 0,
            validation_state: rustbgpd_wire::RpkiValidation::NotFound,
            aspa_state: rustbgpd_wire::AspaValidation::Unknown,
            received_as_path: None,
            aspa_context: rustbgpd_rib::route::AspaContextId::DEFAULT,
        })
        .collect::<Vec<_>>()
        .into()
}

fn bench(c: &mut Criterion) {
    let mut group = c.benchmark_group("outbound_encode");
    for shape in ["shared_arc", "equal_values", "distinct_values"] {
        for count in [100u32, 1_000, 10_000] {
            let announce = routes(count, shape);
            let mut bench = OutboundEncodeBench::new(1 << 16);
            group.throughput(Throughput::Elements(u64::from(count)));
            group.bench_with_input(BenchmarkId::new(shape, count), &announce, |b, announce| {
                b.iter_custom(|iterations| {
                    (0..iterations)
                        .map(|_| bench.send(black_box(announce)))
                        .sum()
                });
            });
        }
    }
    group.finish();
}

fn admission(c: &mut Criterion) {
    let mut group = c.benchmark_group("outbound_admission");
    for shape in ["shared_arc", "equal_values", "distinct_values"] {
        let announce = routes(10_000, shape);
        let mut bench = OutboundEncodeBench::new(4_096);
        group.throughput(Throughput::Elements(10_000));
        group.bench_function(shape, |b| {
            b.iter_custom(|iterations| {
                (0..iterations)
                    .map(|_| bench.send_paced(black_box(&announce), false))
                    .sum()
            });
        });
    }
    // Same-attribute groups in the shapes the message packing differs for:
    // the Extended Message limit, Add-Path NLRI, a withdrawal burst and
    // IPv6 `MP_REACH_NLRI`.
    let announce = routes(10_000, "shared_arc");
    let mut bench = OutboundEncodeBench::new(4_096);
    group.throughput(Throughput::Elements(10_000));
    group.bench_function("shared_arc_extended", |b| {
        b.iter_custom(|iterations| {
            (0..iterations)
                .map(|_| bench.send_paced(black_box(&announce), true))
                .sum()
        });
    });
    let mut add_path = routes(10_000, "shared_arc");
    for (path_id, route) in (1..).zip(Arc::make_mut(&mut add_path)) {
        route.path_id = path_id;
    }
    let mut bench = OutboundEncodeBench::new(4_096);
    bench.negotiate_add_path_send((Afi::Ipv4, Safi::Unicast));
    group.bench_function("add_path_shared_arc", |b| {
        b.iter_custom(|iterations| {
            (0..iterations)
                .map(|_| bench.send_paced(black_box(&add_path), false))
                .sum()
        });
    });
    let withdraw: Vec<(Prefix, u32)> = announce.iter().map(|route| (route.prefix, 0)).collect();
    let mut bench = OutboundEncodeBench::new(4_096);
    group.bench_function("withdraw", |b| {
        b.iter_custom(|iterations| {
            (0..iterations)
                .map(|_| {
                    bench.send_paced_update(
                        OutboundRouteUpdate {
                            withdraw: black_box(&withdraw).clone(),
                            ..OutboundRouteUpdate::default()
                        },
                        (Afi::Ipv4, Safi::Unicast),
                        false,
                    )
                })
                .sum()
        });
    });
    let next_hop = IpAddr::V6("2001:db8::2".parse().unwrap());
    let ipv6: Arc<Vec<Route>> = (0..10_000u32)
        .map(|i| Route {
            prefix: Prefix::V6(Ipv6Prefix::new(
                Ipv6Addr::from((0x2001_0db8_u128 << 96) | (u128::from(i) << 80)),
                48,
            )),
            next_hop,
            ..announce[0].clone()
        })
        .collect::<Vec<_>>()
        .into();
    let mut bench = OutboundEncodeBench::new(4_096);
    group.bench_function("ipv6_shared_arc", |b| {
        b.iter_custom(|iterations| {
            (0..iterations)
                .map(|_| {
                    bench.send_paced_update(
                        OutboundRouteUpdate {
                            announce: Arc::clone(black_box(&ipv6)),
                            next_hop_override: vec![None; ipv6.len()].into(),
                            ..OutboundRouteUpdate::default()
                        },
                        (Afi::Ipv6, Safi::Unicast),
                        false,
                    )
                })
                .sum()
        });
    });
    for (shape, extended, communities) in [
        ("large_standard", false, 1_000u32),
        ("large_extended", true, 16_350),
    ] {
        let mut announce = routes(2_049, "distinct_values");
        for route in Arc::make_mut(&mut announce) {
            AttrSet::edit(&mut route.attributes, |attrs| {
                attrs.retain(|attr| !matches!(attr, PathAttribute::Communities(_)));
                attrs.push(PathAttribute::Communities((0..communities).collect()));
            });
        }
        let mut bench = OutboundEncodeBench::new(4_096);
        group.throughput(Throughput::Elements(2_049));
        group.bench_function(shape, |b| {
            b.iter_custom(|iterations| {
                (0..iterations)
                    .map(|_| bench.send_paced(black_box(&announce), extended))
                    .sum()
            });
        });
    }
    group.finish();
}

fn evpn_routes(count: u32, shape: &str) -> Arc<Vec<EvpnRibRoute>> {
    routes(count, shape)
        .iter()
        .map(|base| {
            let Prefix::V4(prefix) = base.prefix else {
                unreachable!()
            };
            EvpnRibRoute {
                route: EvpnRoute::IpPrefix(EvpnIpPrefixRoute {
                    rd: "65000:1".parse().unwrap(),
                    esi: EthernetSegmentIdentifier::ZERO,
                    ethernet_tag: EthernetTagId(0),
                    prefix: EvpnIpPrefixValue::V4(prefix),
                    gateway: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                    label: MplsLabel::new(100),
                }),
                next_hop: base.next_hop,
                link_local_next_hop: None,
                peer: base.peer,
                attributes: Arc::clone(&base.attributes),
                received_at: std::time::Instant::now(),
                origin_type: base.origin_type,
                peer_router_id: base.peer_router_id,
                is_stale: false,
                is_llgr_stale: false,
            }
        })
        .collect::<Vec<_>>()
        .into()
}

fn vpn_routes(count: u32, shape: &str) -> Arc<Vec<VpnRibRoute>> {
    routes(count, shape)
        .iter()
        .map(|base| {
            let Prefix::V4(prefix) = base.prefix else {
                unreachable!()
            };
            VpnRibRoute {
                nlri: VpnNlri {
                    labels: vec![MplsLabelEntry::try_new(100, 0, true).unwrap()],
                    route_distinguisher: "65000:1".parse().unwrap(),
                    prefix: VpnPrefix::v4(prefix.addr, prefix.len).unwrap(),
                },
                next_hop: base.next_hop,
                link_local_next_hop: None,
                next_hop_scope: None,
                peer: base.peer,
                attributes: Arc::clone(&base.attributes),
                received_at: std::time::Instant::now(),
                origin_type: base.origin_type,
                peer_router_id: base.peer_router_id,
                is_stale: false,
                status: rustbgpd_rib::route::PathStatus::default(),
                path_id: 0,
            }
        })
        .collect::<Vec<_>>()
        .into()
}

fn typed_exact_export(c: &mut Criterion) {
    let mut group = c.benchmark_group("typed_exact_export");
    let snapshot = fanout_bench_export_encoder().snapshot();
    group.throughput(Throughput::Elements(64));
    for shape in ["shared_arc", "distinct_values"] {
        let evpn = evpn_routes(64, shape);
        let vpn = vpn_routes(64, shape);
        for (family, candidates) in [
            (
                "evpn",
                evpn.iter()
                    .map(ExactExportCandidate::Evpn)
                    .collect::<Vec<_>>(),
            ),
            (
                "vpn",
                vpn.iter()
                    .map(ExactExportCandidate::Vpn)
                    .collect::<Vec<_>>(),
            ),
        ] {
            let results = snapshot.probe_announcements(&candidates);
            assert_eq!(results.len(), candidates.len());
            for (candidate, result) in candidates.iter().zip(results) {
                let result = result.expect("typed route must be encodable");
                assert!(result.encoded_len > 19 && result.encoded_len <= result.max_len);
                assert_eq!(result, snapshot.probe_announcement(*candidate).unwrap());
            }
            group.bench_function(format!("{family}_{shape}"), |b| {
                b.iter(|| snapshot.probe_announcements(black_box(&candidates)));
            });
        }
    }
    group.finish();
}

fn family_admission(c: &mut Criterion) {
    let mut group = c.benchmark_group("outbound_admission");
    group.throughput(Throughput::Elements(10_000));
    for shape in ["shared_arc", "distinct_values"] {
        let evpn = evpn_routes(10_000, shape);
        let vpn = vpn_routes(10_000, shape);
        let mut bench = OutboundEncodeBench::new(4_096);
        group.bench_function(format!("evpn_{shape}"), |b| {
            b.iter_custom(|iterations| {
                (0..iterations)
                    .map(|_| {
                        bench.send_paced_update(
                            OutboundRouteUpdate {
                                evpn_announce: Arc::clone(black_box(&evpn)),
                                ..OutboundRouteUpdate::default()
                            },
                            (Afi::L2Vpn, Safi::Evpn),
                            false,
                        )
                    })
                    .sum()
            });
        });
        group.bench_function(format!("vpn_{shape}"), |b| {
            b.iter_custom(|iterations| {
                (0..iterations)
                    .map(|_| {
                        bench.send_paced_update(
                            OutboundRouteUpdate {
                                vpn_announce: Arc::clone(black_box(&vpn)),
                                ..OutboundRouteUpdate::default()
                            },
                            (Afi::Ipv4, Safi::MplsVpn),
                            false,
                        )
                    })
                    .sum()
            });
        });
    }
    let evpn: Vec<_> = evpn_routes(10_000, "shared_arc")
        .iter()
        .map(EvpnRibRoute::key)
        .collect();
    let vpn: Vec<_> = vpn_routes(10_000, "shared_arc")
        .iter()
        .map(VpnRibRoute::key)
        .collect();
    let mut bench = OutboundEncodeBench::new(4_096);
    group.bench_function("evpn_withdraw", |b| {
        b.iter_custom(|iterations| {
            (0..iterations)
                .map(|_| {
                    bench.send_paced_update(
                        OutboundRouteUpdate {
                            evpn_withdraw: black_box(&evpn).clone(),
                            ..OutboundRouteUpdate::default()
                        },
                        (Afi::L2Vpn, Safi::Evpn),
                        false,
                    )
                })
                .sum()
        });
    });
    group.bench_function("vpn_withdraw", |b| {
        b.iter_custom(|iterations| {
            (0..iterations)
                .map(|_| {
                    bench.send_paced_update(
                        OutboundRouteUpdate {
                            vpn_withdraw: black_box(&vpn).clone(),
                            ..OutboundRouteUpdate::default()
                        },
                        (Afi::Ipv4, Safi::MplsVpn),
                        false,
                    )
                })
                .sum()
        });
    });
    group.finish();
}

/// 50 sources x 40 prefixes, one interned attribute set per source.
fn failover_announce() -> Arc<Vec<Route>> {
    let template = routes(1, "shared_arc")[0].clone();
    (1..=50u8)
        .flat_map(|s| {
            let source = Ipv4Addr::new(10, 1, 0, s);
            let mut source_attrs = attrs(None);
            source_attrs[1] = PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![64_600 + u32::from(s)])],
            });
            source_attrs[2] = PathAttribute::NextHop(source);
            let shared = AttrSet::new(source_attrs);
            let template = template.clone();
            (0..40u32).map(move |j| {
                let i = u32::from(s - 1) * 40 + j;
                Route {
                    prefix: Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from((20 << 24) | (i << 8)), 24)),
                    peer: PeerId::from_addr(IpAddr::V4(source)),
                    next_hop: IpAddr::V4(source),
                    attributes: Arc::clone(&shared),
                    ..template.clone()
                }
            })
        })
        .collect::<Vec<_>>()
        .into()
}

fn failover(c: &mut Criterion) {
    let mut group = c.benchmark_group("failover_encode");
    let announce = failover_announce();
    let withdraw: Vec<(Prefix, u32)> = (0..1_000u32)
        .map(|i| {
            (
                Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from((30 << 24) | (i << 8)), 24)),
                0,
            )
        })
        .collect();
    for (shape, withdraw) in [("announce_only", &[][..]), ("mixed", &withdraw[..])] {
        for members in [8usize, 32] {
            let mut bench = OutboundGroupBench::new(members, 1 << 16);
            group.bench_function(BenchmarkId::new(shape, members), |b| {
                b.iter_custom(|iterations| {
                    (0..iterations)
                        .map(|_| bench.send(black_box(&announce), black_box(withdraw)))
                        .sum()
                });
            });
        }
    }
    group.finish();
}

fn run_benches(c: &mut Criterion) {
    // Admission can arm the slow-peer timer. Enter its reactor once, outside
    // all measured intervals; the session work remains synchronously polled.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let _guard = runtime.enter();
    bench(c);
    admission(c);
    family_admission(c);
    typed_exact_export(c);
    failover(c);
}

criterion_group!(benches, run_benches);
criterion_main!(benches);
