use super::*;
use std::sync::Mutex;

const FAMILIES: [(Afi, Safi); 7] = [
    (Afi::Ipv4, Safi::Unicast),
    (Afi::Ipv4, Safi::FlowSpec),
    (Afi::L2Vpn, Safi::Evpn),
    (Afi::BgpLs, Safi::BgpLs),
    (Afi::Ipv4, Safi::MplsVpn),
    (Afi::Ipv4, Safi::LabeledUnicast),
    (Afi::Ipv4, Safi::RtConstrain),
];

fn sibling(family: (Afi, Safi)) -> Option<(Afi, Safi)> {
    match family {
        (Afi::Ipv4, Safi::Unicast | Safi::FlowSpec | Safi::MplsVpn | Safi::LabeledUnicast) => {
            Some((Afi::Ipv6, family.1))
        }
        (Afi::BgpLs, Safi::BgpLs) => Some((Afi::BgpLs, Safi::BgpLsVpn)),
        _ => None,
    }
}

fn assert_rib_prefix_gauge(manager: &RibManager, peer: PeerId, family: &str, count: usize) {
    let label = peer.to_string();
    let gauge = super::gauge_metric_value(
        &manager.metrics,
        "bgp_rib_prefixes",
        &[("peer", label.as_str()), ("family", family)],
    );
    assert_eq!(
        gauge,
        f64::from(u32::try_from(count).expect("test route count fits in u32")),
        "{family}: bgp_rib_prefixes gauge after retention change"
    );
}

#[expect(
    clippy::too_many_lines,
    reason = "one fixture sends the same retention cases through all seven real receive paths"
)]
fn announce_case(manager: &mut RibManager, family: (Afi, Safi), index: u8, other_family: bool) {
    let addr = Ipv4Addr::new(10, 0, 0, 1);
    let peer = peer_v4(addr);
    register_test_peer(manager, peer, 0);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, index, 0), 24);
    let v6 = Ipv6Prefix::new(
        Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, u16::from(index), 0),
        112,
    );
    let attrs = match index {
        1 => vec![PathAttribute::Communities(vec![
            rustbgpd_wire::COMMUNITY_NO_LLGR,
        ])],
        2 => vec![PathAttribute::CommunitiesPartial(vec![
            rustbgpd_wire::COMMUNITY_LLGR_STALE,
        ])],
        4 => vec![PathAttribute::Communities(vec![
            rustbgpd_wire::COMMUNITY_LLGR_STALE,
        ])],
        _ => Vec::new(),
    };
    let stale = other_family || index < 3;
    let llgr = !other_family && index == 4;
    let mut unicast = Vec::new();
    let mut flowspec = Vec::new();
    let mut evpn = Vec::new();
    let update = match family.1 {
        Safi::Unicast => {
            let mut route = make_route(prefix, addr);
            if other_family {
                route.prefix = Prefix::V6(v6);
            }
            route.attributes = AttrSet::new(attrs);
            route.is_stale = stale;
            route.status.set_llgr_stale(llgr);
            unicast.push(route);
            None
        }
        Safi::FlowSpec => {
            let mut route = make_flowspec_route(addr);
            let destination = if other_family {
                route.afi = Afi::Ipv6;
                rustbgpd_wire::FlowSpecPrefix::V6(rustbgpd_wire::Ipv6PrefixOffset {
                    prefix: v6,
                    offset: 0,
                })
            } else {
                rustbgpd_wire::FlowSpecPrefix::V4(prefix)
            };
            route.rule.components = vec![rustbgpd_wire::FlowSpecComponent::DestinationPrefix(
                destination,
            )];
            route.attributes = AttrSet::new(attrs);
            route.is_stale = stale;
            route.is_llgr_stale = llgr;
            flowspec.push(route);
            None
        }
        Safi::Evpn => {
            let mut route = make_evpn_imet(addr, u32::from(index));
            route.attributes = AttrSet::new(attrs);
            route.is_stale = stale;
            route.is_llgr_stale = llgr;
            evpn.push(route);
            None
        }
        Safi::BgpLs => {
            let mut route = make_bgpls_route(addr, index, 100);
            if other_family {
                route.family = BgpLsFamily::LinkStateVpn;
                route.nlri.route_distinguisher = Some([0, 0, 0xfd, 0xe8, 0, 0, 0, 1]);
            }
            route.attributes = AttrSet::new(attrs);
            route.is_stale = stale;
            route.is_llgr_stale = llgr;
            Some(RibUpdate::BgpLsRoutesReceived {
                session_id: 0,
                peer,
                announced: vec![route],
                withdrawn: Vec::new(),
            })
        }
        Safi::MplsVpn => {
            let mut route = make_vpn_rib_route(addr, index, 100, 100);
            if other_family {
                route.nlri.prefix = VpnPrefix::v6(v6.addr, v6.len).unwrap();
            }
            route.attributes = AttrSet::new(attrs);
            route.is_stale = stale;
            route.status.set_llgr_stale(llgr);
            Some(RibUpdate::VpnRoutesReceived {
                session_id: 0,
                peer,
                announced: vec![route],
                withdrawn: Vec::new(),
            })
        }
        Safi::LabeledUnicast => {
            let mut route = make_labeled_rib_route(addr, index, 100, 100);
            if other_family {
                route.nlri.prefix = Prefix::V6(v6);
            }
            route.attributes = AttrSet::new(attrs);
            route.is_stale = stale;
            route.is_llgr_stale = llgr;
            Some(RibUpdate::LabeledRoutesReceived {
                session_id: 0,
                peer,
                announced: vec![route],
                withdrawn: Vec::new(),
            })
        }
        Safi::RtConstrain => {
            let mut route = make_rtc_rib_route(addr, u16::from(index), 100);
            route.attributes = AttrSet::new(attrs);
            route.is_stale = stale;
            route.is_llgr_stale = llgr;
            Some(RibUpdate::RtcRoutesReceived {
                session_id: 0,
                peer,
                announced: vec![route],
                withdrawn: Vec::new(),
            })
        }
        _ => unreachable!("fixture family"),
    };
    manager.handle_update(update.unwrap_or(RibUpdate::RoutesReceived {
        session_id: 0,
        peer,
        announced: unicast,
        withdrawn: Vec::new(),
        flowspec_announced: flowspec,
        flowspec_withdrawn: Vec::new(),
        evpn_announced: evpn,
        evpn_withdrawn: Vec::new(),
        validated_with: None,
    }));
    drain_route_chunks(manager);
}

fn retention_rows(rib: &AdjRibIn, family: (Afi, Safi)) -> Vec<(bool, bool, bool, bool)> {
    macro_rules! rows {
        ($routes:expr) => {
            $routes
                .map(|route| {
                    (
                        route.is_stale,
                        route.is_llgr_stale(),
                        route.attributes.iter().any(|attr| {
                            attr.communities().is_some_and(|values| {
                                values.contains(&rustbgpd_wire::COMMUNITY_LLGR_STALE)
                            })
                        }),
                        route.attributes.iter().any(|attr| {
                            attr.communities().is_some_and(|values| {
                                values.contains(&rustbgpd_wire::COMMUNITY_NO_LLGR)
                            })
                        }),
                    )
                })
                .collect::<Vec<_>>()
        };
    }
    let mut rows = match family.1 {
        Safi::Unicast => rows!(
            rib.iter()
                .filter(|route| super::super::helpers::prefix_family(&route.prefix) == family)
        ),
        Safi::FlowSpec => rows!(rib.iter_flowspec().filter(|route| route.afi == family.0)),
        Safi::Evpn => rows!(rib.iter_evpn()),
        Safi::BgpLs | Safi::BgpLsVpn => rows!(
            rib.iter_bgpls()
                .filter(|route| route.family.to_afi_safi() == family)
        ),
        Safi::MplsVpn => rows!(rib.iter_vpn().filter(|route| route.afi_safi() == family)),
        Safi::LabeledUnicast => rows!(
            rib.iter_labeled()
                .filter(|route| route.afi_safi() == family)
        ),
        Safi::RtConstrain => rows!(rib.iter_rtc()),
        _ => unreachable!("fixture family"),
    };
    rows.sort_unstable();
    rows
}

#[expect(
    clippy::too_many_lines,
    reason = "the actual timer caller proves interior replies, changing counts, fenced lanes and exact family retention together"
)]
fn run_timer_case(family: (Afi, Safi), excluded: u8, promote: bool) -> usize {
    let (tx, rx) = mpsc::channel(1);
    let (query_tx, query_rx) = mpsc::channel(1);
    let (summary_tx, summary_rx) = mpsc::channel(1);
    let (readiness_tx, readiness_rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, query_rx, None, None, BgpMetrics::new())
        .with_readiness_queries(readiness_rx)
        .with_summary_queries(summary_rx);
    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    manager.ribs.insert(peer, AdjRibIn::new(peer));
    for index in 0..5 + excluded {
        announce_case(&mut manager, family, index, false);
    }
    if sibling(family).is_some() {
        announce_case(&mut manager, family, 100, true);
    }
    let initial_count = manager.loc_rib.total_best_routes();
    let removed = if promote { 1 } else { 3 };
    let final_count = initial_count - removed;
    let original_deadline = tokio::time::Instant::now() + Duration::from_secs(120);
    manager
        .llgr_stale_deadlines
        .insert((peer, family.0, family.1), original_deadline);
    manager
        .llgr_peers
        .insert(peer, [family].into_iter().collect());
    let configured = if promote {
        family
    } else if family == FAMILIES[0] {
        FAMILIES[1]
    } else {
        FAMILIES[0]
    };
    manager.llgr_peer_config.insert(
        peer,
        super::super::helpers::LlgrPeerConfig {
            peer_llgr_capable: true,
            peer_llgr_families: vec![rustbgpd_wire::LlgrFamily {
                afi: configured.0,
                safi: configured.1,
                forwarding_preserved: true,
                stale_time: 3600,
            }],
            local_llgr_stale_time: 3600,
            stale_routes_time: 360,
        },
    );
    manager
        .gr_peers
        .insert(peer, [family].into_iter().collect());
    manager
        .gr_stale_deadlines
        .insert(peer, tokio::time::Instant::now());
    let orphans: Vec<_> = (0..32)
        .map(|med| {
            let mut attrs = AttrSet::new(vec![PathAttribute::Med(med)]);
            manager.attr_intern.intern(&mut attrs);
            Arc::downgrade(&attrs)
        })
        .collect();
    let (reply, general) = oneshot::channel();
    query_tx
        .try_send(RibUpdate::QueryLocRibCount { reply })
        .unwrap();
    let general = Arc::new(Mutex::new(general));
    let (reply, mutation) = oneshot::channel();
    tx.try_send(RibUpdate::QueryLocRibCount { reply }).unwrap();
    let mutation = Arc::new(Mutex::new(mutation));
    let (reply, summary) = oneshot::channel();
    summary_tx
        .try_send(crate::RibSummaryQuery::NeighborRibSnapshots {
            peers: vec![peer],
            comparison: None,
            include_retained: crate::RetainedRows::All,
            reply,
        })
        .unwrap();
    let summary = Arc::new(Mutex::new(summary));
    let pending = Arc::new(Mutex::new(
        None::<(
            &'static str,
            oneshot::Receiver<Result<usize, crate::RibReadinessError>>,
        )>,
    ));
    let observations = Arc::new(Mutex::new(Vec::new()));
    manager.flush_poll_budget = Duration::ZERO;
    manager.replacement_readiness_test_hook = Some(Arc::new({
        let pending = Arc::clone(&pending);
        let observations = Arc::clone(&observations);
        let general = Arc::clone(&general);
        let mutation = Arc::clone(&mutation);
        let summary = Arc::clone(&summary);
        move |stage| {
            assert!(matches!(
                general.lock().unwrap().try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            ));
            assert!(matches!(
                mutation.lock().unwrap().try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            ));
            assert!(matches!(
                summary.lock().unwrap().try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            ));
            if let Some((previous, mut reply)) = pending.lock().unwrap().take() {
                observations.lock().unwrap().push((
                    previous,
                    reply
                        .try_recv()
                        .expect("preceding interior checkpoint must answer readiness")
                        .unwrap(),
                ));
            }
            let (reply, response) = oneshot::channel();
            readiness_tx
                .try_send(crate::RibReadinessQuery::LocRibCount {
                    reply,
                    enqueued: Instant::now(),
                })
                .unwrap();
            *pending.lock().unwrap() = Some((stage, response));
        }
    }));
    manager.sweep_gr_stale(peer);
    manager.replacement_readiness_test_hook = None;
    let (stage, mut reply) = pending
        .lock()
        .unwrap()
        .take()
        .expect("actual caller installed an owner");
    observations
        .lock()
        .unwrap()
        .push((stage, reply.try_recv().unwrap().unwrap()));
    let observations = observations.lock().unwrap();
    let walked = if promote {
        "llgr_promotion"
    } else {
        "llgr_purge"
    };
    for stage in [walked, "llgr_inventory", "llgr_intern_cleanup"] {
        assert!(
            observations
                .iter()
                .filter(|(seen, _)| *seen == stage)
                .count()
                >= 2,
            "{family:?}: no interior {stage} service"
        );
    }
    assert!(
        observations
            .iter()
            .all(|(_, count)| (final_count..=initial_count).contains(count))
    );
    assert_eq!(observations.last().unwrap().1, final_count);
    assert_eq!(manager.loc_rib.total_best_routes(), final_count);
    if family.1 == Safi::Unicast {
        let counts: Vec<_> = observations
            .iter()
            .filter_map(|(stage, count)| (*stage == "selection_recompute").then_some(*count))
            .collect();
        assert_eq!(counts.len(), 3);
        assert_eq!(counts.last(), Some(&final_count));
        if !promote {
            assert_eq!(
                counts,
                (1..=removed)
                    .map(|removed| initial_count - removed)
                    .collect::<Vec<_>>(),
                "every completed unicast withdrawal publishes its exact count"
            );
        }
    }
    let mut expected = vec![(false, false, false, false); 1 + usize::from(excluded)];
    expected.extend(std::iter::repeat_n(
        (false, true, true, false),
        if promote { 3 } else { 1 },
    ));
    assert_eq!(retention_rows(&manager.ribs[&peer], family), expected);
    if let Some(sibling) = sibling(family) {
        assert_eq!(
            retention_rows(&manager.ribs[&peer], sibling),
            [(true, false, false, false)]
        );
    }
    let retained = manager.ribs[&peer]
        .stale_route_counts()
        .find(|(seen, _)| *seen == family)
        .unwrap()
        .1;
    assert_eq!(retained.stale, 0);
    assert_eq!(retained.llgr_stale, if promote { 3 } else { 1 });
    assert_eq!(
        manager.llgr_stale_deadlines[&(peer, family.0, family.1)],
        original_deadline
    );
    assert!(!manager.gr_stale_deadlines.contains_key(&peer));
    assert!(
        orphans.iter().all(|attrs| attrs.upgrade().is_none()),
        "{family:?}: unreachable intern entries survived cleanup"
    );
    // Recomputing the winner releases the Loc-RIB's last references.
    // No further collection should be needed to reclaim them.
    let live = manager.attr_intern.len();
    manager.attr_intern.gc();
    assert_eq!(manager.attr_intern.len(), live, "{family:?}");
    let rib = &manager.ribs[&peer];
    for (gauge_family, count) in [
        ("ipv4_unicast", rib.unicast_lens()[0]),
        ("ipv6_unicast", rib.unicast_lens()[1]),
        ("l2vpn_evpn", rib.evpn_len()),
    ] {
        assert_rib_prefix_gauge(&manager, peer, gauge_family, count);
    }
    assert_eq!(manager.primary_backlog(), 1);
    assert!(matches!(
        summary.lock().unwrap().try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    manager.drain_queries(1);
    assert_eq!(general.lock().unwrap().try_recv().unwrap(), final_count);
    assert!(matches!(
        mutation.lock().unwrap().try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    assert_eq!(
        manager.ribs[&peer].maintained_stale_route_counts(),
        manager.ribs[&peer].scanned_stale_route_counts()
    );
    if promote && excluded == 0 {
        manager.handle_update(gr_with_llgr(peer, 120, vec![family], vec![family], 3600));
        manager.sweep_gr_stale(peer);
        assert_eq!(
            retention_rows(&manager.ribs[&peer], family),
            [(false, true, true, false); 4],
            "another restart preserves the previous LLGR rows and promotes the fresh row"
        );
        assert_eq!(
            manager.llgr_stale_deadlines[&(peer, family.0, family.1)],
            original_deadline,
            "another restart must not restart the original LLGR stale timer"
        );
    }
    observations
        .iter()
        .filter(|(stage, _)| *stage == walked)
        .count()
}

#[test]
fn llgr_timer_promotion_services_all_family_writers_and_excluded_routes() {
    for family in FAMILIES {
        let baseline = run_timer_case(family, 0, true);
        let excluded = run_timer_case(family, 8, true);
        assert!(
            excluded >= baseline + 16,
            "{family:?}: both promotion scans must checkpoint excluded rows"
        );
    }
}

#[test]
fn llgr_timer_nonnegotiated_purge_services_all_family_writers() {
    for family in FAMILIES {
        let baseline = run_timer_case(family, 0, false);
        let excluded = run_timer_case(family, 8, false);
        assert!(
            excluded >= baseline + 8,
            "{family:?}: purge must checkpoint excluded rows"
        );
    }
}

const BGPLS: (Afi, Safi) = (Afi::BgpLs, Safi::BgpLs);
const ORR_STAGES: [&str; 7] = [
    "orr_scan",
    "orr_build",
    "orr_compare",
    "orr_vantages",
    "orr_spf",
    "orr_signature",
    "orr_retire",
];

pub(super) fn orr_vantage() -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(10, 0, 1, 2))
}

/// A bidirectional chain of `nodes` with one prefix per node; node 1 owns
/// the vantage's interface address.
pub(super) fn chain_topology(peer: Ipv4Addr, nodes: u8) -> Vec<crate::route::BgpLsRibRoute> {
    use crate::orr::fixtures::{link_route, prefix_route, v4_interface, v4_neighbor};
    let mut routes = Vec::new();
    for node in 1..=nodes {
        routes.push(prefix_route(
            peer,
            node,
            Ipv4Addr::new(172, 16, node, 0),
            24,
            Some(1),
        ));
        if node < nodes {
            for (local, remote) in [(node, node + 1), (node + 1, node)] {
                routes.push(link_route(
                    peer,
                    local,
                    remote,
                    Some(1),
                    &[
                        v4_interface(Ipv4Addr::new(10, 0, local, remote)),
                        v4_neighbor(Ipv4Addr::new(10, 0, remote, local)),
                    ],
                ));
            }
        }
    }
    routes
}

/// Drive the actual GR-timer caller into LLGR with ORR configured. One BGP-LS
/// feeder restarts; a steady feeder advertises the same topology, so the
/// rebuild still scans, compares, runs SPF and retires a full topology after
/// a purge. Returns how many queued readiness queries each stage answered,
/// and the capacity growth of every ORR rebuild destination.
fn run_orr_llgr_case(
    nodes: u8,
    promote: bool,
    empty_peers: usize,
) -> (
    BTreeMap<&'static str, usize>,
    crate::orr::rebuild_growth::Growth,
) {
    let (mut manager, readiness_tx) = readiness_manager();
    let restarting = Ipv4Addr::new(10, 9, 9, 1);
    let steady = Ipv4Addr::new(10, 9, 9, 2);
    manager.bind_orr_vantage(peer_v4(Ipv4Addr::new(10, 0, 0, 2)), orr_vantage());
    for feed in [restarting, steady] {
        let peer = peer_v4(feed);
        register_test_peer(&mut manager, peer, 0);
        manager.ribs.insert(peer, AdjRibIn::new(peer));
        manager.handle_update(RibUpdate::BgpLsRoutesReceived {
            session_id: 0,
            peer,
            announced: chain_topology(feed, nodes),
            withdrawn: Vec::new(),
        });
        drain_route_chunks(&mut manager);
    }
    assert_eq!(manager.orr.resolved.get(&orr_vantage()), Some(&true));
    let peer = peer_v4(restarting);
    let routes = manager.ribs[&peer].bgpls_len();
    let unicast = (Afi::Ipv4, Safi::Unicast);
    let llgr = if promote { BGPLS } else { unicast };
    manager.handle_update(gr_with_llgr(
        peer,
        120,
        vec![BGPLS, unicast],
        vec![llgr],
        3600,
    ));

    for index in 0..empty_peers {
        let empty = peer_v4(Ipv4Addr::new(
            10,
            8,
            u8::try_from(index / 256).unwrap(),
            u8::try_from(index % 256).unwrap(),
        ));
        manager.ribs.insert(empty, AdjRibIn::new(empty));
    }

    crate::orr::rebuild_growth::take();
    let answered = sweep_gr_stale_with_readiness_probe(&mut manager, readiness_tx, peer);
    let growth = crate::orr::rebuild_growth::take();

    let retained: Vec<_> = manager.ribs[&peer]
        .iter_bgpls()
        .map(|route| (route.is_stale, route.is_llgr_stale))
        .collect();
    if promote {
        assert_eq!(retained, vec![(false, true); routes]);
    } else {
        assert!(retained.is_empty(), "non-LLGR BGP-LS must purge");
    }
    assert_eq!(manager.orr.resolved.get(&orr_vantage()), Some(&true));
    assert_eq!(manager.orr.topology.node_count(), usize::from(nodes));
    assert_eq!(
        manager.orr.topology.link_count(),
        2 * usize::from(nodes - 1)
    );
    (answered, growth)
}

/// Run the actual GR-timer caller while every readiness checkpoint queues a
/// query that the next checkpoint must find already answered. Returns how
/// many queries each stage answered.
fn sweep_gr_stale_with_readiness_probe(
    manager: &mut RibManager,
    readiness_tx: mpsc::Sender<crate::RibReadinessQuery>,
    peer: PeerId,
) -> BTreeMap<&'static str, usize> {
    run_with_readiness_probe(manager, readiness_tx, |manager| {
        manager.sweep_gr_stale(peer);
    })
}

/// Stage key recording whether a query queued before `work` was answered
/// by the time `work` returned.
pub(super) const PRE_QUEUED: &str = "pre_queued_answered_inside";

/// Run actual-caller `work` while every readiness checkpoint queues a query
/// that the next checkpoint must find already answered. A query is also
/// queued before `work`; `PRE_QUEUED` counts it when `work` answered it.
/// Returns how many queries each stage answered.
pub(super) fn run_with_readiness_probe(
    manager: &mut RibManager,
    readiness_tx: mpsc::Sender<crate::RibReadinessQuery>,
    work: impl FnOnce(&mut RibManager),
) -> BTreeMap<&'static str, usize> {
    run_with_readiness_observations(manager, readiness_tx, work).0
}

/// [`run_with_readiness_probe`] that also returns every answered query's
/// `(stage, Loc-RIB count)` in order, including the query answered by the
/// owner's final checkpoint.
fn run_with_readiness_observations(
    manager: &mut RibManager,
    readiness_tx: mpsc::Sender<crate::RibReadinessQuery>,
    work: impl FnOnce(&mut RibManager),
) -> (BTreeMap<&'static str, usize>, Vec<(&'static str, usize)>) {
    let (reply, mut pre_queued) = oneshot::channel();
    readiness_tx
        .try_send(crate::RibReadinessQuery::LocRibCount {
            reply,
            enqueued: Instant::now(),
        })
        .unwrap();
    let pending = Arc::new(Mutex::new(
        None::<(
            &'static str,
            oneshot::Receiver<Result<usize, crate::RibReadinessError>>,
        )>,
    ));
    let observations = Arc::new(Mutex::new(Vec::<(&'static str, usize)>::new()));
    manager.flush_poll_budget = Duration::ZERO;
    manager.replacement_readiness_test_hook = Some(Arc::new({
        let pending = Arc::clone(&pending);
        let observations = Arc::clone(&observations);
        move |stage| {
            // These two only mark the ends of a unit; no query is answered.
            if stage.ends_with("_before") || stage.ends_with("_after") {
                return;
            }
            if let Some((previous, mut reply)) = pending.lock().unwrap().take() {
                let count = reply
                    .try_recv()
                    .unwrap_or_else(|error| {
                        panic!("{previous}: queued readiness query not answered inside: {error}")
                    })
                    .unwrap();
                observations.lock().unwrap().push((previous, count));
            }
            let (reply, response) = oneshot::channel();
            readiness_tx
                .try_send(crate::RibReadinessQuery::LocRibCount {
                    reply,
                    enqueued: Instant::now(),
                })
                .unwrap();
            *pending.lock().unwrap() = Some((stage, response));
        }
    }));
    work(manager);
    manager.replacement_readiness_test_hook = None;
    let mut observations = observations.lock().unwrap().clone();
    if let Some((stage, mut reply)) = pending.lock().unwrap().take()
        && let Ok(count) = reply.try_recv()
    {
        observations.push((stage, count.unwrap()));
    }
    let mut answered = BTreeMap::new();
    for (stage, _) in &observations {
        *answered.entry(*stage).or_default() += 1;
    }
    if pre_queued.try_recv().is_ok() {
        answered.insert(PRE_QUEUED, 1);
    }
    (answered, observations)
}

pub(super) fn readiness_manager() -> (RibManager, mpsc::Sender<crate::RibReadinessQuery>) {
    let (_tx, rx) = mpsc::channel(1);
    // One query queued before the work plus one outstanding per checkpoint.
    let (readiness_tx, readiness_rx) = mpsc::channel(2);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_readiness_queries(readiness_rx);
    (manager, readiness_tx)
}

/// LLGR promotion and non-LLGR purge of a mostly withdrawn unicast slab:
/// the walk services readiness between vacant slots, so the walked stage
/// gains at least one answered query per vacancy (two promotion passes,
/// one purge pass) over a dense table holding the same routes.
fn run_sparse_unicast_case(total: u16, kept: u16, promote: bool) -> usize {
    let (mut manager, readiness_tx) = readiness_manager();
    // The slab walk of a table that the pages cannot take.
    manager.full_restart_entry = true;
    let addr = Ipv4Addr::new(10, 0, 0, 1);
    let peer = peer_v4(addr);
    let mut rib = AdjRibIn::new(peer);
    let prefix = |index: u16| {
        let [high, low] = index.to_be_bytes();
        Ipv4Prefix::new(Ipv4Addr::new(203, high, low, 0), 24)
    };
    for index in 0..total {
        rib.insert(make_route(prefix(index), addr));
    }
    for index in 0..total - kept {
        assert!(rib.withdraw(&Prefix::V4(prefix(index)), 0));
    }
    assert_eq!(rib.len(), usize::from(kept));
    manager.ribs.insert(peer, rib);
    let unicast = (Afi::Ipv4, Safi::Unicast);
    let flowspec = (Afi::Ipv4, Safi::FlowSpec);
    let llgr = if promote { unicast } else { flowspec };
    manager.handle_update(gr_with_llgr(
        peer,
        120,
        vec![unicast, flowspec],
        vec![llgr],
        3600,
    ));
    let answered = sweep_gr_stale_with_readiness_probe(&mut manager, readiness_tx, peer);
    let retained: Vec<_> = manager.ribs[&peer]
        .iter()
        .map(|route| (route.is_stale, route.status.is_llgr_stale()))
        .collect();
    if promote {
        assert_eq!(retained, vec![(false, true); usize::from(kept)]);
    } else {
        assert!(retained.is_empty(), "non-LLGR unicast must purge");
    }
    assert_eq!(
        manager.ribs[&peer].maintained_stale_route_counts(),
        manager.ribs[&peer].scanned_stale_route_counts()
    );
    let walked = if promote {
        "llgr_promotion"
    } else {
        "llgr_purge"
    };
    answered.get(walked).copied().unwrap_or(0)
}

#[test]
fn llgr_sparse_unicast_slab_services_readiness_between_vacant_slots() {
    // (promote, passes, dense, sparse) for the promotion and purge walks.
    let walks: Vec<_> = [(true, 2), (false, 1)]
        .into_iter()
        .map(|(promote, passes)| {
            (
                promote,
                passes,
                run_sparse_unicast_case(8, 8, promote),
                run_sparse_unicast_case(2048, 8, promote),
            )
        })
        .collect();
    assert!(
        walks
            .iter()
            .all(|&(_, passes, dense, sparse)| sparse >= dense + passes * 2040),
        "each pass over 2040 vacant slots must answer once per slot: {walks:?}"
    );
}

/// A topology page read without vantages caches a graph; the GR timer's
/// LLGR entry must retire it under the readiness owner, not drop it whole
/// while advancing page versions before the owner opens.
#[test]
fn llgr_timer_retires_cached_orr_page_topology_under_readiness() {
    let (mut manager, readiness_tx) = readiness_manager();
    let feed = Ipv4Addr::new(10, 9, 9, 1);
    let peer = peer_v4(feed);
    manager.ribs.insert(peer, AdjRibIn::new(peer));

    register_test_peer(&mut manager, peer, 0);
    manager.handle_update(RibUpdate::BgpLsRoutesReceived {
        session_id: 0,
        peer,
        announced: chain_topology(feed, 32),
        withdrawn: Vec::new(),
    });
    drain_route_chunks(&mut manager);
    manager.handle_update(gr_with_llgr(peer, 120, vec![BGPLS], vec![BGPLS], 3600));
    // An operator walks the retained topology while the peer is restarting.
    let (reply, mut page) = oneshot::channel();
    manager.handle_update(RibUpdate::QueryOrrTopologyLinksPage {
        after: None,
        expected_version: None,
        page_size: 1000,
        reply,
    });
    let links = page.try_recv().unwrap().unwrap().total;
    assert_eq!(links, 62);
    assert!(
        manager.orr_page_topology.is_some(),
        "the read cached a graph"
    );

    let answered = sweep_gr_stale_with_readiness_probe(&mut manager, readiness_tx, peer);
    assert!(manager.orr_page_topology.is_none());
    let retired = answered.get("llgr_orr_page_retire").copied().unwrap_or(0);
    assert!(
        u64::try_from(retired).unwrap() >= 2 * links,
        "cached graph of {links} links retired with {retired} answered queries: {answered:?}"
    );
}

/// The ORR scan yields once per Adj-RIB-In, including peers that hold no
/// BGP-LS routes: each empty table adds a sizing and a traversal boundary.
#[test]
fn llgr_orr_scan_services_readiness_across_empty_bgpls_peers() {
    let (without, _) = run_orr_llgr_case(8, true, 0);
    let (with, _) = run_orr_llgr_case(8, true, 512);
    let scans = |answered: &BTreeMap<&str, usize>| answered.get("orr_scan").copied().unwrap_or(0);
    assert!(
        scans(&with) >= scans(&without) + 2 * 512,
        "512 empty peers answered {} vs {} orr_scan queries",
        scans(&with),
        scans(&without)
    );
}

/// BGP-LS LLGR promotion and purge reached from the GR timer rebuild ORR
/// under the readiness owner; a readiness query queued during every ORR
/// unit is answered inside that unit, not after the rebuild.
#[test]
fn llgr_bgpls_orr_rebuild_answers_readiness_inside_every_unit() {
    for promote in [true, false] {
        let (answered, _) = run_orr_llgr_case(8, promote, 0);
        for stage in ORR_STAGES {
            assert!(
                answered.get(stage).copied().unwrap_or(0) >= 2,
                "promote={promote}: no interior {stage} service: {answered:?}"
            );
        }
    }
}

/// Growth control per unit: as the BGP-LS inventory quadruples, every
/// inventory-sized ORR unit adds interior checkpoints at least in step with
/// the added nodes, the vantage unit stays independent of inventory, and no
/// reserved rebuild destination grows inside a checkpoint slice.
#[test]
fn llgr_bgpls_orr_rebuild_work_between_checkpoints_stays_bounded() {
    for promote in [true, false] {
        let (small, small_growth) = run_orr_llgr_case(16, promote, 0);
        let (large, large_growth) = run_orr_llgr_case(64, promote, 0);
        for stage in ORR_STAGES {
            let small = small.get(stage).copied().unwrap_or(0);
            let large = large.get(stage).copied().unwrap_or(0);
            if stage == "orr_vantages" {
                assert!(
                    small >= 2,
                    "promote={promote}: {stage} has no interior service"
                );
                assert_eq!(
                    small, large,
                    "promote={promote}: vantage work must not scale with BGP-LS inventory"
                );
            } else {
                assert!(
                    large >= small + 48,
                    "promote={promote}: {stage} checkpoints {small} -> {large} \
                     do not grow with 48 added nodes"
                );
            }
        }
        for (nodes, growth) in [(16, &small_growth), (64, &large_growth)] {
            let mut failures = Vec::new();
            for destination in [
                "orr_build_order",
                "orr_build_seen",
                "orr_build_node_keys",
                "orr_build_node_ix",
                "orr_build_links",
                "orr_build_addr_index",
                "orr_build_adjacency",
                "orr_prefix_signature",
                "orr_vantages",
                "orr_spf_dist",
                "orr_spf_heap",
                "orr_spf_signature",
                "orr_changed",
                "orr_spf_results",
                "orr_resolved",
                "orr_signatures",
            ] {
                let (fills, largest) = growth.get(destination).copied().unwrap_or_default();
                if fills == 0 || largest != 0 {
                    failures.push((destination, fills, largest));
                }
            }
            assert!(
                failures.is_empty(),
                "promote={promote}, nodes={nodes}: (destination, fills, growth inside one \
                 checkpoint slice) must be filled without growth: {failures:?}"
            );
        }
    }
}

const EXPIRY_UNITS: [&str; 3] = [
    "llgr_expiry_purge",
    "llgr_expiry_inventory",
    "llgr_intern_cleanup",
];

/// Make the peer's LLGR deadline for `family` due now, and keep a later
/// deadline on another tuple so expiry stays non-terminal: departed-peer
/// teardown has its own owner and must not stand in for this one.
fn make_llgr_expiry_due(manager: &mut RibManager, peer: PeerId, family: (Afi, Safi)) {
    let now = tokio::time::Instant::now();
    manager
        .llgr_stale_deadlines
        .insert((peer, family.0, family.1), now);
    manager.llgr_stale_deadlines.insert(
        (peer, Afi::Ipv6, Safi::Unicast),
        now + Duration::from_secs(3600),
    );
}

/// Retain `routes` LLGR-stale routes of `family` through the actual GR
/// timer promotion, after announcing `vacated` more unicast routes and
/// withdrawing them so the slab keeps vacant slots, then run the actual
/// LLGR timer arm under the readiness probe.
fn run_llgr_expiry_case(
    family: (Afi, Safi),
    routes: u8,
    vacated: u8,
) -> BTreeMap<&'static str, usize> {
    run_llgr_expiry_case_with_fresh(family, routes, vacated, 0)
}

/// Announce one route that is neither GR- nor LLGR-stale and never expires
/// with `family`: an IPv6 `FlowSpec` rule beside expiring IPv4 `FlowSpec`, or a
/// fresh RT-Constrain route beside expiring RTC routes.
fn announce_fresh(manager: &mut RibManager, family: (Afi, Safi), index: u8) {
    let addr = Ipv4Addr::new(10, 0, 0, 1);
    let peer = peer_v4(addr);
    register_test_peer(manager, peer, 0);
    let update = match family.1 {
        Safi::FlowSpec => {
            let mut route = make_flowspec_route(addr);
            route.afi = Afi::Ipv6;
            route.rule.components = vec![rustbgpd_wire::FlowSpecComponent::DestinationPrefix(
                rustbgpd_wire::FlowSpecPrefix::V6(rustbgpd_wire::Ipv6PrefixOffset {
                    prefix: Ipv6Prefix::new(
                        Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, u16::from(index), 0),
                        112,
                    ),
                    offset: 0,
                }),
            )];
            RibUpdate::RoutesReceived {
                session_id: 0,
                peer,
                announced: Vec::new(),
                withdrawn: Vec::new(),
                flowspec_announced: vec![route],
                flowspec_withdrawn: Vec::new(),
                evpn_announced: Vec::new(),
                evpn_withdrawn: Vec::new(),
                validated_with: None,
            }
        }
        Safi::RtConstrain => RibUpdate::RtcRoutesReceived {
            session_id: 0,
            peer,
            announced: vec![make_rtc_rib_route(addr, 1000 + u16::from(index), 100)],
            withdrawn: Vec::new(),
        },
        _ => unreachable!("fresh fixture families"),
    };
    manager.handle_update(update);
    drain_route_chunks(manager);
}

/// [`run_llgr_expiry_case`] with `fresh` non-expiring routes announced
/// after promotion, before the LLGR deadline fires.
#[expect(
    clippy::too_many_lines,
    reason = "one actual-caller fixture pins retention, survivors and every readiness count together"
)]
fn run_llgr_expiry_case_with_fresh(
    family: (Afi, Safi),
    routes: u8,
    vacated: u8,
    fresh: u8,
) -> BTreeMap<&'static str, usize> {
    let (mut manager, readiness_tx) = readiness_manager();
    let addr = Ipv4Addr::new(10, 0, 0, 1);
    let peer = peer_v4(addr);
    manager.ribs.insert(peer, AdjRibIn::new(peer));
    for index in 5..5 + vacated + routes {
        announce_case(&mut manager, family, index, false);
    }
    if vacated > 0 {
        assert_eq!(
            family,
            (Afi::Ipv4, Safi::Unicast),
            "slab vacancies are unicast"
        );
        manager.handle_update(RibUpdate::RoutesReceived {
            session_id: 0,
            peer,
            announced: Vec::new(),
            withdrawn: (5..5 + vacated)
                .map(|index| {
                    (
                        Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, index, 0), 24)),
                        0,
                    )
                })
                .collect(),
            flowspec_announced: Vec::new(),
            flowspec_withdrawn: Vec::new(),
            evpn_announced: Vec::new(),
            evpn_withdrawn: Vec::new(),
            validated_with: None,
        });
        drain_route_chunks(&mut manager);
    }
    manager.handle_update(gr_with_llgr(peer, 120, vec![family], vec![family], 3600));
    manager.sweep_gr_stale(peer);
    let retained = |manager: &RibManager| {
        manager.ribs[&peer]
            .stale_route_counts()
            .find(|(seen, _)| *seen == family)
            .map_or(0, |(_, counts)| counts.llgr_stale)
    };
    assert_eq!(retained(&manager), u64::from(routes), "{family:?}");
    for index in 0..fresh {
        announce_fresh(&mut manager, family, index);
    }
    make_llgr_expiry_due(&mut manager, peer, family);
    let initial_count = manager.loc_rib.total_best_routes();

    // Growth recorded during setup is not the expiry's.
    crate::orr::rebuild_growth::take();
    let (answered, observations) =
        run_with_readiness_observations(&mut manager, readiness_tx, |manager: &mut RibManager| {
            manager.sweep_expired_llgr_stale(tokio::time::Instant::now());
        });
    assert_eq!(
        retained(&manager),
        0,
        "{family:?}: expiry purges the family"
    );
    // Every completed withdrawal drops one selected route in any family.
    let final_count = initial_count - usize::from(routes);
    let selections: Vec<_> = observations
        .iter()
        .filter_map(|&(stage, count)| (stage == "selection_recompute").then_some(count))
        .collect();
    let expected_selections: Vec<_> = (1..=usize::from(routes))
        .map(|removed| initial_count - removed)
        .collect();
    assert_eq!(
        selections, expected_selections,
        "{family:?}: every completed withdrawal publishes its exact count"
    );
    assert!(
        observations
            .iter()
            .all(|&(_, count)| (final_count..=initial_count).contains(&count)),
        "{family:?}: counts outside [{final_count}, {initial_count}]: {observations:?}"
    );
    assert_eq!(
        observations.last().map(|&(_, count)| count),
        Some(final_count),
        "{family:?}: the final answer is the settled count"
    );
    let survivors = match family.1 {
        Safi::FlowSpec => manager.ribs[&peer].flowspec_lens()[1],
        Safi::RtConstrain => manager.ribs[&peer].rtc_len(),
        _ => 0,
    };
    assert_eq!(
        survivors,
        usize::from(fresh),
        "{family:?}: fresh routes survive"
    );
    assert!(
        !manager
            .llgr_stale_deadlines
            .contains_key(&(peer, family.0, family.1))
    );
    assert_eq!(
        manager.loc_rib.total_best_routes(),
        final_count,
        "{family:?}"
    );
    assert_eq!(
        manager.ribs[&peer].maintained_stale_route_counts(),
        manager.ribs[&peer].scanned_stale_route_counts()
    );
    super::assert_paced_fallbacks(
        &manager.metrics,
        &[("source_departure", "ineligible_shape", 1.0)],
    );
    let rib = &manager.ribs[&peer];
    for (gauge_family, count) in [
        ("ipv4_unicast", rib.unicast_lens()[0]),
        ("ipv6_unicast", rib.unicast_lens()[1]),
        ("l2vpn_evpn", rib.evpn_len()),
    ] {
        assert_rib_prefix_gauge(&manager, peer, gauge_family, count);
    }
    answered
}

/// The LLGR timer arm sweeps every family under the readiness owner: a
/// query queued before the sweep and one queued at each checkpoint of the
/// purge, affected-inventory and intern-cleanup units are answered inside
/// the sweep.
#[test]
fn llgr_expiry_timer_answers_readiness_inside_every_family_sweep() {
    let mut failures = Vec::new();
    for family in FAMILIES {
        let answered = run_llgr_expiry_case(family, 32, 0);
        for stage in std::iter::once(PRE_QUEUED).chain(EXPIRY_UNITS) {
            let count = answered.get(stage).copied().unwrap_or(0);
            if count < usize::from(stage != PRE_QUEUED) + 1 {
                failures.push((family, stage, count));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "(family, stage, answered) without interior readiness service: {failures:?}"
    );
}

/// Per-unit work-count control: as the retained inventory grows from 8 to
/// 40 routes, the purge unit answers at least twice per added route (walk
/// and removal) and the inventory unit at least once per added key, for
/// every family. A unicast slab with 240 vacant slots adds a purge answer
/// per vacancy.
#[test]
fn llgr_expiry_work_counts_grow_per_unit() {
    let count = |answered: &BTreeMap<&str, usize>, stage| answered.get(stage).copied().unwrap_or(0);
    let mut failures = Vec::new();
    for family in FAMILIES {
        let small = run_llgr_expiry_case(family, 8, 0);
        let large = run_llgr_expiry_case(family, 40, 0);
        for (stage, per_route) in [("llgr_expiry_purge", 2), ("llgr_expiry_inventory", 1)] {
            let (small, large) = (count(&small, stage), count(&large, stage));
            if large < small + per_route * 32 {
                failures.push((family, stage, small, large));
            }
        }
    }
    let unicast = (Afi::Ipv4, Safi::Unicast);
    let dense = count(&run_llgr_expiry_case(unicast, 8, 0), "llgr_expiry_purge");
    let sparse = count(&run_llgr_expiry_case(unicast, 8, 240), "llgr_expiry_purge");
    if sparse < dense + 240 {
        failures.push((unicast, "llgr_expiry_purge vacant slots", dense, sparse));
    }
    assert!(
        failures.is_empty(),
        "(family, unit, small, large) answered counts do not grow with the work: {failures:?}"
    );
}

/// LLGR expiry of a BGP-LS feeder with ORR configured rebuilds ORR inside
/// the readiness owner, and retires a topology page cache inside it too.
#[test]
fn llgr_expiry_rebuilds_orr_and_retires_page_cache_under_readiness() {
    for vantage in [true, false] {
        let (mut manager, readiness_tx) = readiness_manager();
        let restarting = Ipv4Addr::new(10, 9, 9, 1);
        let steady = Ipv4Addr::new(10, 9, 9, 2);
        if vantage {
            manager.bind_orr_vantage(peer_v4(Ipv4Addr::new(10, 0, 0, 2)), orr_vantage());
        }
        for feed in [restarting, steady] {
            let peer = peer_v4(feed);
            manager.ribs.insert(peer, AdjRibIn::new(peer));

            register_test_peer(&mut manager, peer, 0);
            manager.handle_update(RibUpdate::BgpLsRoutesReceived {
                session_id: 0,
                peer,
                announced: chain_topology(feed, 16),
                withdrawn: Vec::new(),
            });
            drain_route_chunks(&mut manager);
        }
        let peer = peer_v4(restarting);
        manager.handle_update(gr_with_llgr(peer, 120, vec![BGPLS], vec![BGPLS], 3600));
        manager.sweep_gr_stale(peer);
        make_llgr_expiry_due(&mut manager, peer, BGPLS);
        let mut links = 0;
        if !vantage {
            // An operator walks the retained topology during LLGR.
            let (reply, mut page) = oneshot::channel();
            manager.handle_update(RibUpdate::QueryOrrTopologyLinksPage {
                after: None,
                expected_version: None,
                page_size: 1000,
                reply,
            });
            links = page.try_recv().unwrap().unwrap().total;
            assert_eq!(links, 30);
            assert!(manager.orr_page_topology.is_some());
        }

        let answered =
            run_with_readiness_probe(&mut manager, readiness_tx, |manager: &mut RibManager| {
                manager.sweep_expired_llgr_stale(tokio::time::Instant::now());
            });
        assert_eq!(manager.ribs[&peer].bgpls_len(), 0);
        if vantage {
            assert_eq!(manager.orr.resolved.get(&orr_vantage()), Some(&true));
            for stage in ORR_STAGES {
                assert!(
                    answered.get(stage).copied().unwrap_or(0) >= 2,
                    "no interior {stage} service during LLGR expiry: {answered:?}"
                );
            }
        } else {
            assert!(manager.orr_page_topology.is_none());
            let retired = answered.get("llgr_orr_page_retire").copied().unwrap_or(0);
            assert!(
                u64::try_from(retired).unwrap() >= 2 * links,
                "cached graph of {links} links retired with {retired} answered queries: \
                 {answered:?}"
            );
        }
    }
}

/// Expiring IPv4 must preserve the counts for the fresh IPv6 rules.
#[test]
fn llgr_expiry_flowspec_preserves_fresh_family_counts() {
    run_llgr_expiry_case_with_fresh((Afi::Ipv4, Safi::FlowSpec), 8, 0, 128);
}

/// Expiring RT-Constrain routes beside fresh ones: rebuilding the surviving
/// membership answers readiness per collected entry, and per entry that is
/// split off, sorted and deduped.
#[test]
fn llgr_expiry_rtc_membership_rebuild_services_readiness_per_unit() {
    let rtc = (Afi::Ipv4, Safi::RtConstrain);
    let small = run_llgr_expiry_case_with_fresh(rtc, 8, 0, 8);
    let large = run_llgr_expiry_case_with_fresh(rtc, 8, 0, 136);
    let failures: Vec<_> = [("selection_rtc_membership", 1), ("rtc_membership_sort", 3)]
        .into_iter()
        .map(|(stage, steps)| {
            (
                stage,
                steps,
                small.get(stage).copied().unwrap_or(0),
                large.get(stage).copied().unwrap_or(0),
            )
        })
        .filter(|&(_, steps, small, large)| large < small + steps * 128)
        .collect();
    assert!(
        failures.is_empty(),
        "(unit, steps, answered with 8 fresh, with 136 fresh) must grow per fresh route and step: \
         {failures:?}"
    );
}

/// A large unicast expiry selects into a `changed` set reserved up front,
/// so no insert rehashes between selection checkpoints.
#[test]
fn llgr_expiry_unicast_selection_changed_set_never_grows() {
    let answered = run_llgr_expiry_case((Afi::Ipv4, Safi::Unicast), 200, 0);
    let growth = crate::orr::rebuild_growth::take();
    assert!(answered.get("selection_recompute").copied().unwrap_or(0) >= 200);
    assert_eq!(
        growth.get("recompute_best_changed"),
        Some(&(1, 0)),
        "one selection pass, no capacity growth inside it: {growth:?}"
    );
}

/// GR-cycle walks reached through their actual callers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GrWalk {
    /// `PeerGracefulRestart` marking every retained route stale.
    Entry,
    /// End-of-RIB while the family is GR-stale.
    EorGr,
    /// End-of-RIB while the family is LLGR-stale.
    EorLlgr,
    /// GR timer expiry without LLGR: the whole-table purge.
    ExpiryNoLlgr,
}

const GR_WALKS: [GrWalk; 4] = [
    GrWalk::Entry,
    GrWalk::EorGr,
    GrWalk::EorLlgr,
    GrWalk::ExpiryNoLlgr,
];

impl GrWalk {
    /// The walk's route-visiting unit and its affected-inventory unit.
    fn units(self) -> [&'static str; 2] {
        match self {
            Self::Entry => ["gr_mark", "gr_inventory"],
            Self::EorGr | Self::EorLlgr => ["eor_sweep", "eor_inventory"],
            Self::ExpiryNoLlgr => ["gr_expiry_purge", "gr_expiry_inventory"],
        }
    }
}

/// Withdraw the unicast, VPN or labeled routes `announce_case` announced at
/// `indexes`, through the receive path, so the family's slab keeps their
/// vacant slots.
fn withdraw_cases(manager: &mut RibManager, family: (Afi, Safi), indexes: std::ops::Range<u8>) {
    if indexes.is_empty() {
        return;
    }
    let addr = Ipv4Addr::new(10, 0, 0, 1);
    let peer = peer_v4(addr);
    manager.handle_update(match family.1 {
        Safi::MplsVpn => RibUpdate::VpnRoutesReceived {
            session_id: 0,
            peer,
            announced: Vec::new(),
            withdrawn: indexes
                .map(|index| make_vpn_rib_route(addr, index, 100, 100).key())
                .collect(),
        },
        Safi::LabeledUnicast => RibUpdate::LabeledRoutesReceived {
            session_id: 0,
            peer,
            announced: Vec::new(),
            withdrawn: indexes
                .map(|index| make_labeled_rib_route(addr, index, 100, 100).key())
                .collect(),
        },
        _ => {
            assert_eq!(
                family,
                (Afi::Ipv4, Safi::Unicast),
                "slab vacancies are unicast, VPN or labeled"
            );
            RibUpdate::RoutesReceived {
                session_id: 0,
                peer,
                announced: Vec::new(),
                withdrawn: indexes
                    .map(|index| {
                        (
                            Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, index, 0), 24)),
                            0,
                        )
                    })
                    .collect(),
                flowspec_announced: Vec::new(),
                flowspec_withdrawn: Vec::new(),
                evpn_announced: Vec::new(),
                evpn_withdrawn: Vec::new(),
                validated_with: None,
            }
        }
    });
    drain_route_chunks(manager);
}

/// Run `walk` through its actual caller over `routes` retained routes of
/// `family` under the readiness probe, after announcing `vacated` more
/// unicast, VPN or labeled routes and withdrawing them so the family's slab
/// keeps vacant slots. No route is re-advertised, so every walk but GR
/// entry removes them all.
/// Every answered readiness count must lie between the settled and the
/// initial Loc-RIB count, end on the settled count, and step down by one
/// per completed withdrawal.
#[expect(
    clippy::too_many_lines,
    reason = "one actual-caller fixture pins route, gauge and fallback accounting together"
)]
fn run_gr_walk_case(
    family: (Afi, Safi),
    walk: GrWalk,
    routes: u8,
    vacated: u8,
) -> BTreeMap<&'static str, usize> {
    let (mut manager, readiness_tx) = readiness_manager();
    let addr = Ipv4Addr::new(10, 0, 0, 1);
    let peer = peer_v4(addr);
    manager.ribs.insert(peer, AdjRibIn::new(peer));
    for index in 5..5 + vacated + routes {
        announce_case(&mut manager, family, index, false);
    }
    withdraw_cases(&mut manager, family, 5..5 + vacated);
    let gr = if walk == GrWalk::EorLlgr {
        gr_with_llgr(peer, 120, vec![family], vec![family], 3600)
    } else {
        gr_with_llgr(peer, 120, vec![family], Vec::new(), 0)
    };
    let eor = RibUpdate::EndOfRib {
        session_id: 0,
        peer,
        afi: family.0,
        safi: family.1,
    };
    let work: Box<dyn FnOnce(&mut RibManager)> = match walk {
        GrWalk::Entry => Box::new(move |manager| manager.handle_update(gr)),
        GrWalk::EorGr => {
            manager.handle_update(gr);
            manager.handle_update(registering_peer_up(peer, 0));
            Box::new(move |manager| manager.handle_update(eor))
        }
        GrWalk::EorLlgr => {
            manager.handle_update(gr);
            manager.handle_update(registering_peer_up(peer, 0));
            manager.sweep_gr_stale(peer);
            Box::new(move |manager| manager.handle_update(eor))
        }
        GrWalk::ExpiryNoLlgr => {
            manager.handle_update(gr);
            // A surviving deadline on another tuple keeps the expiry
            // non-terminal: departed-peer teardown has its own owner.
            manager.llgr_stale_deadlines.insert(
                (peer, Afi::Ipv6, Safi::Unicast),
                tokio::time::Instant::now() + Duration::from_secs(3600),
            );
            Box::new(move |manager| manager.sweep_gr_stale(peer))
        }
    };
    if walk == GrWalk::Entry {
        // Measure retained-route walks, not the zero-work teardown of an empty exporter.
        assert!(manager.adj_ribs_out[&peer].is_empty_all_families());
        manager.adj_ribs_out.remove(&peer);
    }
    let initial = manager.loc_rib.total_best_routes();
    crate::orr::rebuild_growth::take();
    let (answered, observations) =
        run_with_readiness_observations(&mut manager, readiness_tx, work);
    let removed = if walk == GrWalk::Entry {
        0
    } else {
        usize::from(routes)
    };
    let settled = initial - removed;
    assert_eq!(
        manager.loc_rib.total_best_routes(),
        settled,
        "{walk:?} {family:?}"
    );
    let selections: Vec<_> = observations
        .iter()
        .filter_map(|&(stage, count)| (stage == "selection_recompute").then_some(count))
        .filter(|&count| count != initial)
        .collect();
    assert_eq!(
        selections,
        (1..=removed).map(|step| initial - step).collect::<Vec<_>>(),
        "{walk:?} {family:?}: every completed withdrawal publishes its exact count"
    );
    assert!(
        observations
            .iter()
            .all(|&(_, count)| (settled..=initial).contains(&count)),
        "{walk:?} {family:?}: counts outside [{settled}, {initial}]: {observations:?}"
    );
    assert_eq!(
        observations.last().map(|&(_, count)| count),
        Some(settled),
        "{walk:?} {family:?}: the final answer is the settled count"
    );
    let retained = manager.ribs[&peer].retained_stale_count();
    let expected = if walk == GrWalk::Entry {
        u64::from(routes)
    } else {
        0
    };
    assert_eq!(
        retained, expected,
        "{walk:?} {family:?}: retention after the walk"
    );
    assert_eq!(
        manager.ribs[&peer].maintained_stale_route_counts(),
        manager.ribs[&peer].scanned_stale_route_counts()
    );
    if walk == GrWalk::ExpiryNoLlgr {
        super::assert_paced_fallbacks(
            &manager.metrics,
            &[("source_departure", "ineligible_shape", 1.0)],
        );
        let rib = &manager.ribs[&peer];
        for (gauge_family, count) in [
            ("ipv4_unicast", rib.unicast_lens()[0]),
            ("ipv6_unicast", rib.unicast_lens()[1]),
            ("l2vpn_evpn", rib.evpn_len()),
        ] {
            assert_rib_prefix_gauge(&manager, peer, gauge_family, count);
        }
    }
    answered
}

/// GR entry, End-of-RIB from the GR and the LLGR phase, and GR expiry
/// without LLGR each run under the readiness owner for every family: a
/// query queued before the walk and one queued at each checkpoint of the
/// route walk and the affected inventory are answered inside the walk.
#[test]
fn gr_walks_answer_readiness_inside_every_family_walk() {
    let mut failures = Vec::new();
    for walk in GR_WALKS {
        for family in FAMILIES {
            let answered = run_gr_walk_case(family, walk, 32, 0);
            for stage in std::iter::once(PRE_QUEUED).chain(walk.units()) {
                let count = answered.get(stage).copied().unwrap_or(0);
                if count < usize::from(stage != PRE_QUEUED) + 1 {
                    failures.push((walk, family, stage, count));
                }
            }
        }
    }
    assert!(
        failures.is_empty(),
        "(walk, family, unit, answered) without interior readiness service: {failures:?}"
    );
}

/// Per-unit work-count control: from 8 to 40 retained routes, every walk's
/// route unit answers at least twice per added route and its inventory
/// unit at least once, for every family; 240 vacant slab slots add an
/// answer per vacancy to every unit that walks the unicast, VPN or labeled
/// slab; and GR entry's affected sets never grow past their reservation.
#[test]
fn gr_walk_work_counts_grow_per_unit() {
    let count = |answered: &BTreeMap<&str, usize>, stage| answered.get(stage).copied().unwrap_or(0);
    let unicast = (Afi::Ipv4, Safi::Unicast);
    let mut failures = Vec::new();
    for walk in GR_WALKS {
        let [route_unit, inventory_unit] = walk.units();
        for family in FAMILIES {
            let small = run_gr_walk_case(family, walk, 8, 0);
            let large = run_gr_walk_case(family, walk, 40, 0);
            for (unit, per_route) in [(route_unit, 2), (inventory_unit, 1)] {
                let (small, large) = (count(&small, unit), count(&large, unit));
                if large < small + per_route * 32 {
                    failures.push((walk, family, unit, small, large));
                }
            }
        }
        let dense = run_gr_walk_case(unicast, walk, 8, 0);
        let sparse = run_gr_walk_case(unicast, walk, 8, 240);
        // GR entry also re-collects the retained unicast routes slot by slot.
        let units: &[&str] = if walk == GrWalk::Entry {
            &[route_unit, inventory_unit]
        } else {
            &[route_unit]
        };
        for &unit in units {
            let (dense, sparse) = (count(&dense, unit), count(&sparse, unit));
            if sparse < dense + 240 {
                failures.push((walk, unicast, unit, dense, sparse));
            }
        }
        // VPN and labeled walks visit their slabs slot by slot, in the route
        // unit and in every inventory that walks the table (GR expiry's
        // inventory does not walk it).
        let units: &[&str] = if walk == GrWalk::ExpiryNoLlgr {
            &[route_unit]
        } else {
            &[route_unit, inventory_unit]
        };
        for family in [
            (Afi::Ipv4, Safi::MplsVpn),
            (Afi::Ipv4, Safi::LabeledUnicast),
        ] {
            let dense = run_gr_walk_case(family, walk, 8, 0);
            let sparse = run_gr_walk_case(family, walk, 8, 240);
            for &unit in units {
                let (dense, sparse) = (count(&dense, unit), count(&sparse, unit));
                if sparse < dense + 240 {
                    failures.push((walk, family, unit, dense, sparse));
                }
            }
        }
    }
    assert!(
        failures.is_empty(),
        "(walk, family, unit, small, large) answered counts do not grow with the work: {failures:?}"
    );
    for family in FAMILIES {
        run_gr_walk_case(family, GrWalk::Entry, 64, 0);
        let growth = crate::orr::rebuild_growth::take();
        let grown: Vec<_> = growth
            .iter()
            .filter(|(name, (_, largest))| name.starts_with("gr_entry_") && *largest != 0)
            .collect();
        assert!(
            grown.is_empty() && growth.keys().any(|name| name.starts_with("gr_entry_")),
            "{family:?}: GR-entry affected sets must fill without growth: {growth:?}"
        );
    }
}

/// GR entry withdraws the routes of a family outside the peer's GR
/// capability key by key, collecting them slot by slot: 240 vacant VPN or
/// labeled slots add at least one `gr_mark` checkpoint each. The retained
/// family holds no routes, so no stale-marking walk adds checkpoints.
#[test]
fn gr_entry_withdraw_of_non_gr_family_checkpoints_vacant_slots() {
    let mark = |family: (Afi, Safi), vacated: u8| {
        let (mut manager, _readiness_tx) = readiness_manager();
        let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
        manager.ribs.insert(peer, AdjRibIn::new(peer));
        for index in 5..13 + vacated {
            announce_case(&mut manager, family, index, false);
        }
        withdraw_cases(&mut manager, family, 13..13 + vacated);
        let gr = gr_with_llgr(peer, 120, vec![(Afi::Ipv6, Safi::Unicast)], Vec::new(), 0);
        let observed = owned_checkpoints(&mut manager, |manager| manager.handle_update(gr));
        let rib = &manager.ribs[&peer];
        assert_eq!(rib.vpn_len() + rib.labeled_len(), 0, "{family:?} withdrawn");
        observed
            .iter()
            .filter(|(stage, _)| *stage == "gr_mark")
            .count()
    };
    for family in [
        (Afi::Ipv4, Safi::MplsVpn),
        (Afi::Ipv4, Safi::LabeledUnicast),
    ] {
        let (dense, sparse) = (mark(family, 0), mark(family, 240));
        assert!(
            sparse >= dense + 240,
            "{family:?}: gr_mark checkpoints {dense} dense, {sparse} with 240 vacant slots"
        );
    }
}

/// A consecutive restart deletes every `FlowSpec` rule still GR-stale from the
/// previous one. Each deleted rule is visited, removed between two
/// checkpoints and its owned key released between checkpoints too, so GR
/// entry's route unit answers at least four queries per deleted rule.
#[test]
fn gr_entry_consecutive_restart_releases_deleted_flowspec_rules() {
    let run = |rules: u8| {
        let flowspec = (Afi::Ipv4, Safi::FlowSpec);
        let (mut manager, readiness_tx) = readiness_manager();
        let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
        manager.ribs.insert(peer, AdjRibIn::new(peer));
        for index in 5..5 + rules {
            announce_case(&mut manager, flowspec, index, false);
        }
        manager.handle_update(gr_with_llgr(peer, 120, vec![flowspec], Vec::new(), 0));
        let answered = run_with_readiness_probe(&mut manager, readiness_tx, |manager| {
            manager.handle_update(gr_with_llgr(peer, 120, vec![flowspec], Vec::new(), 0));
        });
        assert_eq!(
            manager.ribs[&peer].flowspec_len(),
            0,
            "every stale rule is deleted"
        );
        answered.get("gr_mark").copied().unwrap_or(0)
    };
    let (small, large) = (run(8), run(40));
    assert!(
        large >= small + 4 * 32,
        "gr_mark answered {small} for 8 deleted rules and {large} for 40"
    );
}

/// Announce `paths` Add-Path routes of an indexed family (unicast, VPN or
/// labeled) from one peer, all on one NLRI or one per NLRI, retain them
/// LLGR-stale through the actual GR timer, expire them through the actual
/// LLGR timer arm, and return the purge unit's answered readiness count.
fn run_add_path_expiry_case(family: (Afi, Safi), paths: u8, one_nlri: bool) -> usize {
    let (mut manager, readiness_tx) = readiness_manager();
    let addr = Ipv4Addr::new(10, 0, 0, 1);
    let peer = peer_v4(addr);
    register_test_peer(&mut manager, peer, 0);
    manager.ribs.insert(peer, AdjRibIn::new(peer));
    let nlri = |path: u8| if one_nlri { 1 } else { path + 1 };
    let path_id = |path: u8| if one_nlri { u32::from(path) + 1 } else { 0 };
    let update = match family.1 {
        Safi::Unicast => RibUpdate::RoutesReceived {
            session_id: 0,
            peer,
            announced: (0..paths)
                .map(|path| {
                    let mut route = make_route(
                        Ipv4Prefix::new(Ipv4Addr::new(203, 0, nlri(path), 0), 24),
                        addr,
                    );
                    route.path_id = path_id(path);
                    route
                })
                .collect(),
            withdrawn: Vec::new(),
            flowspec_announced: Vec::new(),
            flowspec_withdrawn: Vec::new(),
            evpn_announced: Vec::new(),
            evpn_withdrawn: Vec::new(),
            validated_with: None,
        },
        Safi::MplsVpn => RibUpdate::VpnRoutesReceived {
            session_id: 0,
            peer,
            announced: (0..paths)
                .map(|path| {
                    let mut route = make_vpn_rib_route(addr, nlri(path), 100, 100);
                    route.path_id = path_id(path);
                    route
                })
                .collect(),
            withdrawn: Vec::new(),
        },
        Safi::LabeledUnicast => RibUpdate::LabeledRoutesReceived {
            session_id: 0,
            peer,
            announced: (0..paths)
                .map(|path| {
                    let mut route = make_labeled_rib_route(addr, nlri(path), 100, 100);
                    route.path_id = path_id(path);
                    route
                })
                .collect(),
            withdrawn: Vec::new(),
        },
        _ => unreachable!("indexed fixture families"),
    };
    manager.handle_update(update);
    drain_route_chunks(&mut manager);
    manager.handle_update(gr_with_llgr(peer, 120, vec![family], vec![family], 3600));
    manager.sweep_gr_stale(peer);
    let retained = |manager: &RibManager| manager.ribs[&peer].retained_stale_count();
    assert_eq!(retained(&manager), u64::from(paths), "{family:?}");
    make_llgr_expiry_due(&mut manager, peer, family);
    let answered =
        run_with_readiness_probe(&mut manager, readiness_tx, |manager: &mut RibManager| {
            manager.sweep_expired_llgr_stale(tokio::time::Instant::now());
        });
    assert_eq!(
        retained(&manager),
        0,
        "{family:?}: expiry purges every path"
    );
    answered.get("llgr_expiry_purge").copied().unwrap_or(0)
}

/// Indexed removals answer readiness at the route scan, before/after the
/// outer removal and before/after the index operation: at least five answers
/// per route. Crowding paths on one NLRI adds no linear path-list scan.
#[test]
fn llgr_expiry_add_path_removals_answer_readiness_without_path_scans() {
    let failures: Vec<_> = [
        (Afi::Ipv4, Safi::Unicast),
        (Afi::Ipv4, Safi::MplsVpn),
        (Afi::Ipv4, Safi::LabeledUnicast),
    ]
    .into_iter()
    .map(|family| {
        (
            family,
            run_add_path_expiry_case(family, 64, false),
            run_add_path_expiry_case(family, 64, true),
        )
    })
    .filter(|&(_, spread, one)| one != spread || one < 5 * 64)
    .collect();
    assert!(
        failures.is_empty(),
        "(family, 64 NLRIs, one NLRI with 64 paths) purge answers must cover each \
         indexed removal without path-list scans: {failures:?}"
    );
}

/// A large typed-family expiry selects into sets reserved from their
/// bounded inputs, so no insert rehashes between selection checkpoints.
#[test]
fn llgr_expiry_typed_selection_sets_never_grow() {
    let mut failures = Vec::new();
    for (family, sets) in [
        ((Afi::Ipv4, Safi::FlowSpec), &["changed_keys_flowspec"][..]),
        ((Afi::L2Vpn, Safi::Evpn), &["changed_keys_evpn"][..]),
        (
            (Afi::BgpLs, Safi::BgpLs),
            &["selected_bgpls", "changed_keys_bgpls"][..],
        ),
        (
            (Afi::Ipv4, Safi::MplsVpn),
            &["selected_vpn", "changed_keys_vpn"][..],
        ),
        (
            (Afi::Ipv4, Safi::LabeledUnicast),
            &["selected_labeled", "changed_keys_labeled"][..],
        ),
        ((Afi::Ipv4, Safi::RtConstrain), &["changed_keys_rtc"][..]),
    ] {
        run_llgr_expiry_case(family, 200, 0);
        let growth = crate::orr::rebuild_growth::take();
        for &set in sets {
            let (fills, largest) = growth.get(set).copied().unwrap_or_default();
            if fills == 0 || largest != 0 {
                failures.push((family, set, fills, largest));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "(family, set, fills, growth inside one checkpoint slice) must fill without growth: \
         {failures:?}"
    );
}

/// An RT-Constrain client re-established during its RTC LLGR window holds
/// `fresh` re-advertised RTs that match none of `vpn` VPN routes from
/// another peer, plus one unrefreshed RT. The actual LLGR timer arm sweeps
/// that RT, rebuilds the client's membership and restages its VPN view;
/// returns the answered readiness counts of that expiry.
fn run_rtc_restage_expiry_case(fresh: u16, vpn: u8) -> BTreeMap<&'static str, usize> {
    let (mut manager, readiness_tx) = readiness_manager();
    let source = Ipv4Addr::new(10, 0, 0, 9);
    let client = Ipv4Addr::new(10, 0, 0, 1);
    let rtc = (Afi::Ipv4, Safi::RtConstrain);
    for addr in [source, client] {
        manager
            .ribs
            .insert(peer_v4(addr), AdjRibIn::new(peer_v4(addr)));
    }
    register_test_peer(&mut manager, peer_v4(source), 0);
    manager.handle_update(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: peer_v4(source),
        announced: (0..vpn)
            .map(|octet| make_vpn_rib_route_with_rts(source, octet, vec![rt(9)]))
            .collect(),
        withdrawn: Vec::new(),
    });
    let peer_up = |manager: &mut RibManager| {
        let (outbound_tx, outbound_rx) = mpsc::channel(4096);
        manager.handle_update(RibUpdate::PeerUp {
            supersedes: None,
            per_client_best: false,
            interpret_rfc1997: true,
            session_id: 0,
            peer: peer_v4(client),
            peer_asn: 65000,
            peer_router_id: Ipv4Addr::UNSPECIFIED,
            outbound_tx,
            export_policy: None,
            sendable_families: vpn_rtc_sendable(),
            is_ebgp: true,
            route_reflector_client: false,
            sole_neighbor: false,
            orr_vantage: None,
            add_path_send_families: vec![],
            negotiated_orf_recv: Vec::new(),
            negotiated_llgr_families: Vec::new(),
        });
        outbound_rx
    };
    let announce = |manager: &mut RibManager, admins: &mut dyn Iterator<Item = u16>| {
        manager.handle_update(RibUpdate::RtcRoutesReceived {
            session_id: 0,
            peer: peer_v4(client),
            announced: admins
                .map(|admin| make_rtc_rib_route(client, admin, 100))
                .collect(),
            withdrawn: Vec::new(),
        });
    };
    let _first = peer_up(&mut manager);
    announce(&mut manager, &mut (1000..1000 + fresh).chain([7]));
    manager.handle_update(gr_with_llgr(
        peer_v4(client),
        120,
        vec![rtc],
        vec![rtc],
        3600,
    ));
    manager.sweep_gr_stale(peer_v4(client));
    let _second = peer_up(&mut manager);
    announce(&mut manager, &mut (1000..1000 + fresh));
    make_llgr_expiry_due(&mut manager, peer_v4(client), rtc);
    let answered =
        run_with_readiness_probe(&mut manager, readiness_tx, |manager: &mut RibManager| {
            manager.sweep_expired_llgr_stale(tokio::time::Instant::now());
        });
    assert_eq!(manager.ribs[&peer_v4(client)].rtc_len(), usize::from(fresh));
    answered
}

/// The re-established client is a VPN group member, so publishing its
/// rebuilt membership walks the group's staged VPN routes and looks each
/// up in the old and the new membership. Every staged route and every
/// membership lookup answers readiness inside the expiry; the indexed lookup
/// means growing the membership by 128 non-matching RTs adds no per-entry
/// answers.
#[test]
fn llgr_expiry_rtc_restage_matching_answers_readiness() {
    let small = run_rtc_restage_expiry_case(8, 64);
    let large = run_rtc_restage_expiry_case(136, 64);
    let count = |answered: &BTreeMap<&str, usize>, stage| answered.get(stage).copied().unwrap_or(0);
    let failures: Vec<_> = [
        ("rtc_membership_delta", 64, 0),
        ("rtc_membership_match", 64 * 2, 0),
    ]
    .into_iter()
    .map(|(unit, floor, growth)| {
        (
            unit,
            floor,
            growth,
            count(&small, unit),
            count(&large, unit),
        )
    })
    .filter(|&(_, floor, growth, small, large)| small < floor || large < small + growth)
    .collect();
    assert!(
        failures.is_empty(),
        "(unit, floor, growth, answered with 8 fresh RTs, with 136) must cover the restage: {failures:?}"
    );
}

/// GR-phase End-of-RIB answers readiness at the route scan, before/after
/// the outer removal and before/after the index operation. Crowded and
/// single-path prefixes use the same checkpoints, at least five per route.
#[test]
fn eor_add_path_removals_answer_readiness_without_path_scans() {
    let run = |one_prefix: bool| {
        let unicast = (Afi::Ipv4, Safi::Unicast);
        let (mut manager, readiness_tx) = readiness_manager();
        let addr = Ipv4Addr::new(10, 0, 0, 1);
        let peer = peer_v4(addr);
        manager.ribs.insert(peer, AdjRibIn::new(peer));

        register_test_peer(&mut manager, peer, 0);
        manager.handle_update(RibUpdate::RoutesReceived {
            session_id: 0,
            peer,
            announced: (0..64u8)
                .map(|path| {
                    let octet = if one_prefix { 1 } else { path + 1 };
                    let mut route =
                        make_route(Ipv4Prefix::new(Ipv4Addr::new(203, 0, octet, 0), 24), addr);
                    route.path_id = if one_prefix { u32::from(path) + 1 } else { 0 };
                    route
                })
                .collect(),
            withdrawn: Vec::new(),
            flowspec_announced: Vec::new(),
            flowspec_withdrawn: Vec::new(),
            evpn_announced: Vec::new(),
            evpn_withdrawn: Vec::new(),
            validated_with: None,
        });
        drain_route_chunks(&mut manager);
        manager.handle_update(gr_with_llgr(peer, 120, vec![unicast], Vec::new(), 0));
        manager.handle_update(registering_peer_up(peer, 0));
        let answered = run_with_readiness_probe(&mut manager, readiness_tx, |manager| {
            manager.handle_update(RibUpdate::EndOfRib {
                session_id: 0,
                peer,
                afi: unicast.0,
                safi: unicast.1,
            });
        });
        assert_eq!(
            manager.ribs[&peer].len(),
            0,
            "every unrefreshed path is removed"
        );
        answered.get("eor_sweep").copied().unwrap_or(0)
    };
    let (spread, one) = (run(false), run(true));
    assert!(
        one == spread && one >= 5 * 64,
        "eor_sweep answered {spread} for 64 prefixes and {one} for one prefix with 64 paths"
    );
}

/// Announce `flowspec` IPv4 `FlowSpec` rules and `unicast` IPv4 routes, enter
/// GR for both families, then resolve the `FlowSpec` family's End-of-RIB
/// with nothing re-advertised. Returns the `eor_sweep` answers.
fn run_flowspec_eor_case(flowspec: u8, unicast: u8) -> usize {
    let families = [(Afi::Ipv4, Safi::FlowSpec), (Afi::Ipv4, Safi::Unicast)];
    let (mut manager, readiness_tx) = readiness_manager();
    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    manager.ribs.insert(peer, AdjRibIn::new(peer));
    for (family, count) in families.into_iter().zip([flowspec, unicast]) {
        for index in 5..5 + count {
            announce_case(&mut manager, family, index, false);
        }
    }
    manager.handle_update(gr_with_llgr(peer, 120, families.to_vec(), Vec::new(), 0));
    manager.handle_update(registering_peer_up(peer, 0));
    let answered = run_with_readiness_probe(&mut manager, readiness_tx, |manager| {
        manager.handle_update(RibUpdate::EndOfRib {
            session_id: 0,
            peer,
            afi: Afi::Ipv4,
            safi: Safi::FlowSpec,
        });
    });
    assert_eq!(
        manager.ribs[&peer].flowspec_len(),
        0,
        "unrefreshed rules are swept"
    );
    assert_eq!(
        manager.ribs[&peer].len(),
        usize::from(unicast),
        "unicast is untouched"
    );
    answered.get("eor_sweep").copied().unwrap_or(0)
}

/// End-of-RIB sweeps a large stale `FlowSpec` set: every swept rule is
/// visited, removed between two checkpoints, its route key released and the
/// returned rule released between checkpoints too, so the sweep answers at
/// least five queries per swept rule.
#[test]
fn eor_flowspec_sweep_releases_swept_rules_under_readiness() {
    let (small, large) = (run_flowspec_eor_case(8, 0), run_flowspec_eor_case(72, 0));
    assert!(
        large >= small + 5 * 64,
        "eor_sweep answered {small} for 8 swept rules and {large} for 72"
    );
}

/// A `FlowSpec` End-of-RIB never walks the unicast slab: its sweep answers
/// the same number of queries however many unicast routes the peer holds.
#[test]
fn eor_flowspec_sweep_skips_the_unicast_slab() {
    let (small, large) = (run_flowspec_eor_case(8, 8), run_flowspec_eor_case(8, 200));
    assert_eq!(
        small, large,
        "eor_sweep answered {small} with 8 unicast routes and {large} with 200"
    );
}

/// How an inbound enhanced-refresh window is closed.
#[derive(Clone, Copy, Debug)]
enum RefreshFinish {
    /// The peer's End-of-RIB-Refresh.
    Eorr,
    /// The session's refresh-window timeout message.
    TimeoutMessage,
    /// The RIB's own refresh-window deadline.
    TimerExpiry,
}

const REFRESH_FINISHES: [RefreshFinish; 3] = [
    RefreshFinish::Eorr,
    RefreshFinish::TimeoutMessage,
    RefreshFinish::TimerExpiry,
];

/// The finish's key-collection, withdrawal and intern-cleanup units.
const REFRESH_FINISH_UNITS: [&str; 3] = ["eorr_inventory", "eorr_sweep", "peer_attribute_gc"];

/// Open a refresh window over `routes` routes of `family`, re-advertise
/// nothing, and close it through `finish`'s actual caller under the
/// readiness probe. Every answered count lies between the settled and the
/// initial Loc-RIB count, steps down by one per completed unicast
/// withdrawal and ends on the settled count.
fn run_refresh_finish_case(
    family: (Afi, Safi),
    finish: RefreshFinish,
    routes: u8,
) -> BTreeMap<&'static str, usize> {
    let (mut manager, readiness_tx) = readiness_manager();
    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    manager.ribs.insert(peer, AdjRibIn::new(peer));
    for index in 5..5 + routes {
        announce_case(&mut manager, family, index, false);
    }
    let (afi, safi) = family;
    manager.handle_update(RibUpdate::BeginRouteRefresh {
        session_id: 0,
        peer,
        afi,
        safi,
    });
    assert_eq!(
        manager.refresh_stale_counts.get(&(peer, afi, safi)),
        Some(&usize::from(routes)),
        "{finish:?} {family:?}: the window snapshots every route"
    );
    let initial = manager.loc_rib.total_best_routes();
    let (answered, observations) =
        run_with_readiness_observations(&mut manager, readiness_tx, |manager| match finish {
            RefreshFinish::Eorr => manager.handle_update(RibUpdate::EndRouteRefresh {
                session_id: 0,
                peer,
                afi,
                safi,
            }),
            RefreshFinish::TimeoutMessage => {
                manager.handle_update(RibUpdate::RouteRefreshTimeout {
                    session_id: 0,
                    peer,
                    afi,
                    safi,
                });
            }
            RefreshFinish::TimerExpiry => manager
                .expire_refresh_windows(tokio::time::Instant::now() + Duration::from_secs(3600)),
        });
    assert!(
        !manager.refresh_in_progress.contains_key(&peer),
        "{finish:?} {family:?}: the window is closed"
    );
    let rib = &manager.ribs[&peer];
    assert_eq!(
        rib.len()
            + rib.flowspec_len()
            + rib.evpn_len()
            + rib.bgpls_len()
            + rib.vpn_len()
            + rib.labeled_len()
            + rib.rtc_len(),
        0,
        "{finish:?} {family:?}: every unreplaced route is withdrawn"
    );
    let removed = usize::from(routes);
    let settled = initial - removed;
    assert_eq!(
        manager.loc_rib.total_best_routes(),
        settled,
        "{finish:?} {family:?}"
    );
    let selections: Vec<_> = observations
        .iter()
        .filter_map(|&(stage, count)| (stage == "selection_recompute").then_some(count))
        .collect();
    assert_eq!(
        selections,
        (1..=removed).map(|step| initial - step).collect::<Vec<_>>(),
        "{finish:?} {family:?}: every completed withdrawal publishes its exact count"
    );
    assert!(
        observations
            .iter()
            .all(|&(_, count)| (settled..=initial).contains(&count)),
        "{finish:?} {family:?}: counts outside [{settled}, {initial}]: {observations:?}"
    );
    assert_eq!(
        observations.last().map(|&(_, count)| count),
        Some(settled),
        "{finish:?} {family:?}: the final answer is the settled count"
    );
    answered
}

/// End-of-RIB-Refresh, the refresh-timeout message and the refresh-window
/// timer each close a window nothing was re-advertised in under the
/// readiness owner, for every family: a query queued before the finish and
/// one queued at each checkpoint of its key collection, withdrawal and
/// intern cleanup are answered inside it.
#[test]
fn refresh_finish_answers_readiness_inside_every_family_sweep() {
    let mut failures = Vec::new();
    for finish in REFRESH_FINISHES {
        for family in FAMILIES {
            let answered = run_refresh_finish_case(family, finish, 32);
            for stage in std::iter::once(PRE_QUEUED).chain(REFRESH_FINISH_UNITS) {
                let count = answered.get(stage).copied().unwrap_or(0);
                if count < usize::from(stage != PRE_QUEUED) + 1 {
                    failures.push((finish, family, stage, count));
                }
            }
        }
    }
    assert!(
        failures.is_empty(),
        "(finish, family, unit, answered) without interior readiness service: {failures:?}"
    );
}

/// Per-unit work-count control: from 8 to 40 unreplaced routes, the finish
/// answers at least once more per added route while collecting keys and
/// once more while withdrawing them, for every family and caller. No
/// stretch between two answers grows with the window's size.
#[test]
fn refresh_finish_work_counts_grow_per_unit() {
    let count = |answered: &BTreeMap<&str, usize>, stage| answered.get(stage).copied().unwrap_or(0);
    let mut failures = Vec::new();
    for finish in REFRESH_FINISHES {
        for family in FAMILIES {
            let small = run_refresh_finish_case(family, finish, 8);
            let large = run_refresh_finish_case(family, finish, 40);
            for unit in ["eorr_inventory", "eorr_sweep"] {
                let (small, large) = (count(&small, unit), count(&large, unit));
                if large < small + 32 {
                    failures.push((finish, family, unit, small, large));
                }
            }
        }
    }
    assert!(
        failures.is_empty(),
        "(finish, family, unit, small, large) answered counts do not grow with the work: {failures:?}"
    );
}

/// Two windows due together close under one readiness owner each, so the
/// timer arm answers readiness at the boundary between them.
#[test]
fn refresh_window_expiry_answers_readiness_between_windows() {
    let (mut manager, readiness_tx) = readiness_manager();
    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    manager.ribs.insert(peer, AdjRibIn::new(peer));
    let families = [(Afi::Ipv4, Safi::Unicast), (Afi::Ipv4, Safi::FlowSpec)];
    for (afi, safi) in families {
        for index in 5..13 {
            announce_case(&mut manager, (afi, safi), index, false);
        }
        manager.handle_update(RibUpdate::BeginRouteRefresh {
            session_id: 0,
            peer,
            afi,
            safi,
        });
    }
    manager.replacement_readiness_receipts.clear();
    let answered = run_with_readiness_probe(&mut manager, readiness_tx, |manager| {
        manager.expire_refresh_windows(tokio::time::Instant::now() + Duration::from_secs(3600));
    });
    assert!(manager.refresh_in_progress.is_empty());
    let owners: Vec<_> = manager
        .replacement_readiness_receipts
        .iter()
        .map(|receipt| (receipt.kind, receipt.serviced > 0))
        .collect();
    assert_eq!(
        owners,
        [(ReadinessOwnerKind::SelectionRelease, true); 2],
        "each window closes under its own serviced owner"
    );
    assert_eq!(
        answered.get("terminal_cleanup"),
        Some(&2),
        "a query queued as each window ends is answered: {answered:?}"
    );
}

#[test]
fn llgr_promotion_reclaims_evicted_evpn_attributes() {
    let (mut manager, _readiness_tx) = readiness_manager();
    let addr = Ipv4Addr::new(10, 0, 0, 1);
    let peer = peer_v4(addr);
    manager.ribs.insert(peer, AdjRibIn::new(peer));
    register_test_peer(&mut manager, peer, 0);
    let mut route = make_evpn_imet(addr, 7);
    route.attributes = AttrSet::new(vec![PathAttribute::Med(4242)]);
    route.is_stale = true;
    manager.handle_update(RibUpdate::RoutesReceived {
        session_id: 0,
        peer,
        announced: Vec::new(),
        withdrawn: Vec::new(),
        flowspec_announced: Vec::new(),
        flowspec_withdrawn: Vec::new(),
        evpn_announced: vec![route],
        evpn_withdrawn: Vec::new(),
        validated_with: None,
    });
    drain_route_chunks(&mut manager);
    // Fill the bounded EVPN event-history ring so the promotion's new event
    // evicts an older event whose unique attribute becomes unreferenced then.
    let mut evicted_attrs = AttrSet::new(vec![PathAttribute::Med(9001)]);
    manager.attr_intern.intern(&mut evicted_attrs);
    let mut evicted_route = make_evpn_imet(addr, 98);
    evicted_route.attributes = evicted_attrs;
    let evicted_key = evicted_route.key();
    let filler = Arc::new(crate::event::EvpnRouteEvent {
        event_type: RouteEventType::Withdrawn,
        key: make_evpn_imet(addr, 4096).key(),
        best: None,
        previous_best: None,
        peer: None,
        previous_peer: None,
        peer_interface: None,
        previous_peer_interface: None,
        timestamp_unix_ms: 1,
    });
    manager.evpn_route_event_history.clear();
    manager
        .evpn_route_event_history
        .push_front(Arc::new(crate::event::EvpnRouteEvent {
            event_type: RouteEventType::Withdrawn,
            key: evicted_key,
            best: None,
            previous_best: Some(evicted_route),
            peer: None,
            previous_peer: Some(IpAddr::V4(addr)),
            peer_interface: None,
            previous_peer_interface: None,
            timestamp_unix_ms: 1,
        }));
    manager
        .evpn_route_event_history
        .resize(EVPN_ROUTE_EVENT_HISTORY_CAPACITY, Arc::clone(&filler));
    let evpn = (Afi::L2Vpn, Safi::Evpn);
    manager.gr_peers.insert(peer, [evpn].into_iter().collect());
    manager.llgr_peer_config.insert(
        peer,
        super::super::helpers::LlgrPeerConfig {
            peer_llgr_capable: true,
            peer_llgr_families: vec![rustbgpd_wire::LlgrFamily {
                afi: Afi::L2Vpn,
                safi: Safi::Evpn,
                forwarding_preserved: true,
                stale_time: 3600,
            }],
            local_llgr_stale_time: 3600,
            stale_routes_time: 360,
        },
    );
    manager.sweep_gr_stale(peer);
    assert_eq!(
        retention_rows(&manager.ribs[&peer], evpn),
        vec![(false, true, true, false)],
        "the EVPN route is promoted before its attribute cleanup is checked"
    );
    let live = manager.attr_intern.len();
    manager.attr_intern.gc();
    assert_eq!(
        manager.attr_intern.len(),
        live,
        "the sweep must reclaim EVPN attributes evicted from the event history"
    );
}

#[test]
fn gr_expiry_rtc_sweep_withdraws_vpn_from_reestablished_peer() {
    let (mut manager, _readiness_tx) = readiness_manager();
    let source_addr = Ipv4Addr::new(10, 0, 0, 9);
    let client_addr = Ipv4Addr::new(10, 0, 0, 1);
    let source = peer_v4(source_addr);
    let client = peer_v4(client_addr);
    let rtc = (Afi::Ipv4, Safi::RtConstrain);
    manager.ribs.insert(source, AdjRibIn::new(source));
    manager.ribs.insert(client, AdjRibIn::new(client));
    register_test_peer(&mut manager, source, 0);
    let vpn = make_vpn_rib_route_with_rts(source_addr, 5, vec![rt(9)]);
    let vpn_key = vpn.key();
    manager.handle_update(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![vpn],
        withdrawn: Vec::new(),
    });
    let peer_up = |manager: &mut RibManager| {
        let (out_tx, out_rx) = mpsc::channel(4096);
        manager.handle_update(RibUpdate::PeerUp {
            supersedes: None,
            per_client_best: false,
            interpret_rfc1997: true,
            session_id: 0,
            peer: client,
            peer_asn: 65000,
            peer_router_id: Ipv4Addr::UNSPECIFIED,
            outbound_tx: out_tx,
            export_policy: None,
            sendable_families: vpn_rtc_sendable(),
            is_ebgp: true,
            route_reflector_client: false,
            sole_neighbor: false,
            orr_vantage: None,
            add_path_send_families: Vec::new(),
            negotiated_orf_recv: Vec::new(),
            negotiated_llgr_families: Vec::new(),
        });
        out_rx
    };
    let mut first = peer_up(&mut manager);
    manager.handle_update(RibUpdate::RtcRoutesReceived {
        session_id: 0,
        peer: client,
        announced: vec![make_rtc_rib_route(client_addr, 9, 100)],
        withdrawn: Vec::new(),
    });
    let mut announced = false;
    while let Ok(update) = first.try_recv() {
        announced |= update
            .vpn_announce
            .iter()
            .any(|route| route.key() == vpn_key);
    }
    assert!(
        announced,
        "the client's RT 9 interest must receive the matching VPN route"
    );
    manager.handle_update(gr_with_llgr(client, 120, vec![rtc], Vec::new(), 0));
    let mut second = peer_up(&mut manager);
    manager.handle_update(RibUpdate::RtcRoutesReceived {
        session_id: 0,
        peer: client,
        announced: vec![make_rtc_rib_route(client_addr, 1000, 100)],
        withdrawn: Vec::new(),
    });
    while second.try_recv().is_ok() {}
    manager.sweep_gr_stale(client);
    assert_eq!(manager.ribs[&client].rtc_len(), 1);
    let mut withdrew = false;
    while let Ok(update) = second.try_recv() {
        withdrew |= update.vpn_withdraw.contains(&vpn_key);
    }
    assert!(
        withdrew,
        "GR expiry must withdraw VPN routes no longer covered by the preserved RT membership"
    );
}
