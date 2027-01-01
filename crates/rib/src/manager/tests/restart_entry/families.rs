//! Random restart histories of the other address families. After every event
//! the stored best route must be the one a fresh selection finds, with its
//! flags, and clients must be sent what the full pass sends.

use super::oracle::Rng;
use super::*;
use crate::manager::RoutePageVersion;

const SOURCES: [Ipv4Addr; 2] = [SOURCE, OTHER];
const FAMILIES: [(Afi, Safi); 6] = [
    (Afi::Ipv4, Safi::MplsVpn),
    (Afi::Ipv4, Safi::LabeledUnicast),
    (Afi::Ipv4, Safi::FlowSpec),
    (Afi::Ipv4, Safi::RtConstrain),
    (Afi::BgpLs, Safi::BgpLs),
    (Afi::L2Vpn, Safi::Evpn),
];
const SEEDS: u64 = 40;

#[derive(Clone, Copy, Debug)]
enum Event {
    End {
        restart: u16,
        llgr: bool,
        kept: bool,
    },
    Up,
    Announce {
        row: u8,
        path_id: u32,
        preference: u32,
        community: u32,
    },
    EndOfRib,
    RestartExpiry,
    LongLivedExpiry,
}

fn flowspec_route(source: Ipv4Addr, row: u8) -> crate::route::FlowSpecRoute {
    let mut route = make_flowspec_route(source);
    route.rule.components = vec![rustbgpd_wire::FlowSpecComponent::DestinationPrefix(
        rustbgpd_wire::FlowSpecPrefix::V4(prefix(row.into())),
    )];
    route
}

fn update(session_id: u64, source: Ipv4Addr, family: (Afi, Safi), event: Event) -> RibUpdate {
    let peer = peer_v4(source);
    let (row, id, attributes) = match event {
        Event::Announce {
            row,
            path_id,
            preference,
            community,
        } => (
            row,
            path_id,
            AttrSet::new(vec![
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::LocalPref(preference),
                PathAttribute::Communities(vec![community]),
            ]),
        ),
        Event::Up => return registering_peer_up(peer, session_id),
        Event::EndOfRib => {
            return RibUpdate::EndOfRib {
                peer,
                session_id,
                afi: family.0,
                safi: family.1,
            };
        }
        Event::End {
            restart,
            llgr,
            kept,
        } => {
            return RibUpdate::PeerGracefulRestart {
                peer,
                session_id,
                restart_time: restart,
                stale_routes_time: 360,
                gr_families: vec![family],
                peer_notification_gr: kept,
                peer_llgr_capable: llgr,
                peer_llgr_families: vec![rustbgpd_wire::LlgrFamily {
                    afi: family.0,
                    safi: family.1,
                    forwarding_preserved: true,
                    stale_time: 600,
                }],
                llgr_stale_time: 600,
            };
        }
        Event::RestartExpiry | Event::LongLivedExpiry => unreachable!("a timer"),
    };
    macro_rules! only {
        ($message:ident, $route:expr) => {{
            let mut route = $route;
            route.attributes = attributes;
            route.path_id = id;
            RibUpdate::$message {
                session_id,
                peer,
                announced: vec![route],
                withdrawn: vec![],
            }
        }};
    }
    match family.1 {
        Safi::MplsVpn => only!(VpnRoutesReceived, make_vpn_rib_route(source, row, 100, 0)),
        Safi::LabeledUnicast => {
            only!(
                LabeledRoutesReceived,
                make_labeled_rib_route(source, row, 100, 0)
            )
        }
        Safi::RtConstrain => {
            only!(
                RtcRoutesReceived,
                make_rtc_rib_route(source, u16::from(row), 0)
            )
        }
        Safi::BgpLs => only!(BgpLsRoutesReceived, make_bgpls_route(source, row, 0)),
        _ => {
            let mut message = received(source, session_id, vec![]);
            let RibUpdate::RoutesReceived {
                flowspec_announced,
                evpn_announced,
                ..
            } = &mut message
            else {
                unreachable!()
            };
            if family.1 == Safi::Evpn {
                let mut route = super::super::evpn::make_evpn_macip(source, [row; 6], None, false);
                route.attributes = attributes;
                evpn_announced.push(route);
            } else {
                let mut route = flowspec_route(source, row);
                route.attributes = attributes;
                flowspec_announced.push(route);
            }
            message
        }
    }
}

/// A route as a client sees it, or as a read shows it with its flags.
macro_rules! lines {
    ($routes:expr) => {
        $routes.map(|route| {
            let attributes: Vec<_> = route.attributes.iter().collect();
            format!("{:?} {} {attributes:?}", route.key(), route.peer)
        })
    };
    ($routes:expr, flags) => {
        $routes.map(|route| {
            let attributes: Vec<_> = route.attributes.iter().collect();
            let flags = [route.is_stale, route.is_llgr_stale()];
            format!("{:?} {} {flags:?} {attributes:?}", route.key(), route.peer)
        })
    };
}

fn table(rib: &AdjRibIn) -> Vec<String> {
    lines!(rib.iter_vpn(), flags)
        .chain(lines!(rib.iter_labeled(), flags))
        .chain(lines!(rib.iter_flowspec(), flags))
        .chain(lines!(rib.iter_rtc(), flags))
        .chain(lines!(rib.iter_bgpls(), flags))
        .chain(lines!(rib.iter_evpn(), flags))
        .collect()
}

fn best_routes(loc: &LocRib) -> BTreeSet<String> {
    lines!(loc.iter_vpn(), flags)
        .chain(lines!(loc.iter_labeled(), flags))
        .chain(lines!(loc.iter_flowspec(), flags))
        .chain(lines!(loc.iter_rtc(), flags))
        .chain(lines!(loc.iter_bgpls(), flags))
        .chain(lines!(loc.iter_evpn(), flags))
        .collect()
}

/// Select every key again from the received routes alone.
fn fresh_selection(manager: &RibManager) -> BTreeSet<String> {
    let mut loc = LocRib::new();
    let ribs = || manager.ribs.values();
    for rib in ribs() {
        for route in rib.iter_vpn() {
            let key = route.nlri.key();
            loc.recompute_vpn(key, ribs().flat_map(|rib| rib.iter_vpn_for_nlri(&key)));
        }
        for route in rib.iter_labeled() {
            let key = route.nlri.prefix;
            loc.recompute_labeled(
                key,
                ribs().flat_map(|rib| rib.iter_labeled_for_prefix(&key)),
            );
        }
        for route in rib.iter_flowspec() {
            let key = route.selection_key();
            let paths = ribs().flat_map(AdjRibIn::iter_flowspec);
            loc.recompute_flowspec(
                key.clone(),
                paths.filter(|path| path.selection_key() == key),
            );
        }
        for route in rib.iter_rtc() {
            let key = route.key();
            loc.recompute_rtc(key.clone(), ribs().filter_map(|rib| rib.get_rtc(&key)));
        }
        for route in rib.iter_bgpls() {
            let key = route.key();
            loc.recompute_bgpls(key.clone(), ribs().filter_map(|rib| rib.get_bgpls(&key)));
        }
        for route in rib.iter_evpn() {
            let key = route.key();
            loc.recompute_evpn(key, ribs().filter_map(|rib| rib.get_evpn(&key)));
        }
    }
    best_routes(&loc)
}

struct Side {
    manager: RibManager,
    clients: Vec<mpsc::Receiver<OutboundRouteUpdate>>,
}

/// What one event did: messages to each client, EVPN events.
type Effect = (Vec<Vec<String>>, Vec<String>);

impl Side {
    fn new(family: (Afi, Safi), full: bool) -> Self {
        let mut manager = new_manager();
        manager.cluster_id = Some(Ipv4Addr::new(192, 0, 2, 254));
        manager.full_restart_entry = full;
        let add_path = matches!(family.1, Safi::MplsVpn | Safi::LabeledUnicast);
        let clients = (0..=u32::from(add_path))
            .map(|index| {
                let (tx, rx) = mpsc::channel(4096);
                let mut up = registration_with_sender(peer_v4(client(index)), 1, tx);
                let RibUpdate::PeerUp {
                    sendable_families,
                    is_ebgp,
                    route_reflector_client,
                    add_path_send_families,
                    ..
                } = &mut up
                else {
                    unreachable!()
                };
                *sendable_families = vec![family];
                *is_ebgp = false;
                *route_reflector_client = true;
                if index == 1 {
                    *add_path_send_families = add_path_limits([family], 2);
                }
                manager.handle_update(up);
                rx
            })
            .collect();
        Self { manager, clients }
    }

    fn versions(&self) -> [Option<RoutePageVersion>; 2] {
        let manager = &self.manager;
        [
            manager.route_page_table_version,
            manager.flowspec_page_table_version,
        ]
    }

    fn apply(&mut self, id: u64, source: Ipv4Addr, family: (Afi, Safi), event: Event) -> Effect {
        let peer = peer_v4(source);
        let rows = |manager: &RibManager| manager.ribs.get(&peer).map(table).unwrap_or_default();
        let (rows_before, before) = (rows(&self.manager), self.versions());
        let events = self.manager.next_evpn_route_event_seq;
        let evpn = |manager: &RibManager| -> BTreeSet<_> {
            lines!(manager.loc_rib.iter_evpn(), flags).collect()
        };
        let dataplane = (evpn(&self.manager), self.manager.evpn_dataplane_generation);
        match event {
            Event::RestartExpiry => self.manager.sweep_gr_stale(peer),
            Event::LongLivedExpiry => self.manager.sweep_llgr_stale(peer, &[family]),
            _ => self
                .manager
                .handle_update(update(id, source, family, event)),
        }
        drain_route_chunks(&mut self.manager);
        drain_source_departure(&mut self.manager);

        assert_eq!(
            best_routes(&self.manager.loc_rib),
            fresh_selection(&self.manager)
        );
        if evpn(&self.manager) != dataplane.0 {
            let generation = self.manager.evpn_dataplane_generation;
            assert_ne!(generation, dataplane.1, "the dataplane snapshot is current");
        }
        // A read that spans the event must not mix old and new flags.
        if rows(&self.manager) != rows_before {
            let page = usize::from(family.1 == Safi::FlowSpec);
            assert_ne!(self.versions()[page], before[page], "the pages are current");
        }

        let sent = (self.clients.iter_mut())
            .map(|out| {
                let mut lines = Vec::new();
                while let Ok(update) = out.try_recv().map(delivered) {
                    lines.extend(lines!(update.vpn_announce.iter()));
                    lines.extend(lines!(update.labeled_announce.iter()));
                    lines.extend(lines!(update.flowspec_announce.iter()));
                    lines.extend(lines!(update.rtc_announce.iter()));
                    lines.extend(lines!(update.bgpls_announce.iter()));
                    lines.extend(lines!(update.evpn_announce.iter()));
                    let gone = |key: &dyn std::fmt::Debug| format!("withdraw {key:?}");
                    lines.extend(update.vpn_withdraw.iter().map(|key| gone(key)));
                    lines.extend(update.labeled_withdraw.iter().map(|key| gone(key)));
                    lines.extend(update.flowspec_withdraw.iter().map(|key| gone(key)));
                    lines.extend(update.rtc_withdraw.iter().map(|key| gone(key)));
                    lines.extend(update.bgpls_withdraw.iter().map(|key| gone(key)));
                    lines.extend(update.evpn_withdraw.iter().map(|key| gone(key)));
                }
                lines.sort();
                lines
            })
            .collect();
        let new = self.manager.next_evpn_route_event_seq - events;
        let mut published: Vec<_> = (self.manager.evpn_route_event_history.iter().rev())
            .take(usize::try_from(new).unwrap())
            .map(|event| {
                let route =
                    |route: &Option<EvpnRibRoute>| lines!(route.iter(), flags).collect::<Vec<_>>();
                let (best, previous) = (route(&event.best), route(&event.previous_best));
                format!("{:?} {best:?} {previous:?}", event.event_type)
            })
            .collect();
        published.sort();
        (sent, published)
    }
}

#[test]
fn random_histories_of_every_family_match_a_fresh_selection() {
    let mut unchanged = [0_u32; FAMILIES.len()];
    let histories =
        crate::manager::tests::orr_and_held_first_table::setting("RESTART_HISTORIES", SEEDS);
    for (index, family) in FAMILIES.into_iter().enumerate() {
        // The other families have no received path IDs.
        let add_path = matches!(family.1, Safi::MplsVpn | Safi::LabeledUnicast);
        for seed in 0..histories {
            let mut rng = Rng(seed);
            let mut sides = [true, false].map(|full| Side::new(family, full));
            let mut sessions = [0_u64; 2];
            let mut up = [false; 2];
            for step in 0..60 {
                let at = usize::try_from(rng.below(2)).unwrap();
                let source = SOURCES[at];
                let peer = peer_v4(source);
                let event = if up[at] {
                    match rng.below(12) {
                        0 | 1 => Event::End {
                            restart: rng.pick([120, 120, 0]),
                            llgr: rng.pick([true, false]),
                            kept: rng.pick([true, false]),
                        },
                        2 => Event::EndOfRib,
                        3 => Event::RestartExpiry,
                        4 => Event::LongLivedExpiry,
                        _ => Event::Announce {
                            row: rng.pick([1, 2]),
                            path_id: if add_path { rng.pick([0, 0, 1]) } else { 0 },
                            preference: rng.pick([100, 100, 200]),
                            community: rng.pick([
                                1,
                                1,
                                1,
                                1,
                                rustbgpd_wire::COMMUNITY_LLGR_STALE,
                                rustbgpd_wire::COMMUNITY_NO_LLGR,
                            ]),
                        },
                    }
                } else {
                    rng.pick([
                        Event::Up,
                        Event::Up,
                        Event::RestartExpiry,
                        Event::LongLivedExpiry,
                    ])
                };
                let manager = &sides[1].manager;
                let due = match event {
                    Event::RestartExpiry => manager.gr_peers.contains_key(&peer),
                    Event::LongLivedExpiry => {
                        let key = (peer, family.0, family.1);
                        manager.llgr_stale_deadlines.contains_key(&key)
                    }
                    _ => true,
                };
                if !due {
                    continue;
                }
                match event {
                    Event::Up => {
                        up[at] = true;
                        sessions[at] += 1;
                    }
                    Event::End { .. } => up[at] = false,
                    _ => {}
                }
                let stale = |side: &Side| {
                    let rib = side.manager.ribs.get(&peer);
                    rib.map_or(0, |rib| rib.gr_stale_family_len(family))
                };
                let before = stale(&sides[1]);
                let [full, skip] = sides
                    .each_mut()
                    .map(|side| side.apply(sessions[at], source, family, event));
                assert_eq!(full, skip, "{family:?} seed {seed} step {step} {event:?}");
                if stale(&sides[1]) != before && skip.0.iter().all(Vec::is_empty) {
                    unchanged[index] += 1;
                }
            }
        }
    }
    eprintln!("flag changes that sent nothing: {unchanged:?}");
    assert!(unchanged.iter().all(|&count| count > 50), "{unchanged:?}");
}

/// `rows` equal routes in one message.
fn table_update(session_id: u64, family: (Afi, Safi), rows: u8) -> RibUpdate {
    let row = |row| {
        let event = Event::Announce {
            row,
            path_id: 0,
            preference: 100,
            community: 1,
        };
        update(session_id, SOURCE, family, event)
    };
    let mut table = row(0);
    for next in (1..rows).map(row) {
        match (&mut table, next) {
            (
                RibUpdate::RoutesReceived {
                    flowspec_announced,
                    evpn_announced,
                    ..
                },
                RibUpdate::RoutesReceived {
                    flowspec_announced: flowspec,
                    evpn_announced: evpn,
                    ..
                },
            ) => {
                flowspec_announced.extend(flowspec);
                evpn_announced.extend(evpn);
            }
            (
                RibUpdate::VpnRoutesReceived { announced, .. },
                RibUpdate::VpnRoutesReceived {
                    announced: next, ..
                },
            ) => announced.extend(next),
            (
                RibUpdate::LabeledRoutesReceived { announced, .. },
                RibUpdate::LabeledRoutesReceived {
                    announced: next, ..
                },
            ) => announced.extend(next),
            (
                RibUpdate::RtcRoutesReceived { announced, .. },
                RibUpdate::RtcRoutesReceived {
                    announced: next, ..
                },
            ) => announced.extend(next),
            (
                RibUpdate::BgpLsRoutesReceived { announced, .. },
                RibUpdate::BgpLsRoutesReceived {
                    announced: next, ..
                },
            ) => announced.extend(next),
            _ => unreachable!("one family"),
        }
    }
    table
}

/// Marking a source, its unchanged routes coming back and its End-of-RIB
/// visit no route for selection.
#[test]
fn an_unchanged_restart_costs_no_selection_in_any_family() {
    let work = |family: (Afi, Safi), full, rows: u8| {
        // The family's own selection: new RT-Constrain routes also walk VPN.
        let own = match family.1 {
            Safi::MplsVpn => "selection_vpn",
            Safi::LabeledUnicast => "selection_labeled",
            Safi::RtConstrain => "selection_rtc",
            Safi::BgpLs => "selection_bgpls",
            Safi::Evpn => "selection_evpn",
            _ => "selection_flowspec",
        };
        let mut side = Side::new(family, full);
        side.manager
            .handle_update(update(1, SOURCE, family, Event::Up));
        side.manager.handle_update(table_update(1, family, rows));
        drain_route_chunks(&mut side.manager);
        // Selection reports a checkpoint for each route it visits, plus a
        // fixed number for each message.
        let steps = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = Arc::clone(&steps);
        side.manager.replacement_readiness_test_hook = Some(Arc::new(move |stage| {
            if stage == own {
                count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        }));
        let end = Event::End {
            restart: 120,
            llgr: false,
            kept: false,
        };
        [
            update(1, SOURCE, family, end),
            update(2, SOURCE, family, Event::Up),
            table_update(2, family, rows),
            update(2, SOURCE, family, Event::EndOfRib),
        ]
        .map(|message| {
            side.manager.with_selection_readiness(|manager| {
                manager.handle_update(message);
                drain_route_chunks(manager);
            });
            steps.swap(0, std::sync::atomic::Ordering::Relaxed)
        })
    };
    // 24 more routes are 24 more visits, or none but a few shared steps.
    for family in FAMILIES {
        let growth = |full| {
            let (few, many) = (work(family, full, 8), work(family, full, 32));
            std::array::from_fn::<_, 4, _>(|event| many[event].saturating_sub(few[event]))
        };
        let (skip, full) = (growth(false), growth(true));
        assert!(skip.iter().all(|&steps| steps < 4), "{family:?} {skip:?}");
        for event in [0, 2] {
            assert!(full[event] >= 24, "{family:?} {full:?}");
        }
    }
}

macro_rules! differs {
    ($route:expr, $($field:ident = $value:expr),+ $(,)?) => {{
        let new = $route;
        let mut old = new.clone();
        old.is_stale = true;
        assert!(old.gr_refreshed_by(&new));
        assert!(!new.gr_refreshed_by(&new), "not stale");
        $(
            let mut changed = new.clone();
            changed.$field = $value;
            assert!(!old.gr_refreshed_by(&changed), "{}", stringify!($field));
        )+
        let mut long_lived = new.clone();
        long_lived.set_llgr_stale(true);
        assert!(!old.gr_refreshed_by(&long_lived), "long-lived stale");
        old.set_llgr_stale(true);
        assert!(!old.gr_refreshed_by(&new), "was long-lived stale");
    }};
}

/// A returning route skips selection only if nothing but its receive time and
/// the restart flag differs from the stored one.
#[test]
fn a_returning_route_that_differs_is_selected_again() {
    let other = IpAddr::V4(OTHER);
    let link_local = Some("fe80::1".parse().unwrap());
    let scope = || {
        Some(Box::new(crate::route::NextHopScope {
            interface: "eth0".into(),
            ifindex: 7,
        }))
    };
    let attributes = || AttrSet::new(vec![PathAttribute::LocalPref(7)]);
    let local = crate::route::RouteOrigin::Local;
    differs!(
        make_route(prefix(1), SOURCE),
        prefix = Prefix::V4(prefix(2)),
        path_id = 7,
        next_hop = other,
        link_local_next_hop = link_local,
        next_hop_scope = scope(),
        validation_state = rustbgpd_wire::RpkiValidation::Valid,
        aspa_state = rustbgpd_wire::AspaValidation::Valid,
        received_as_path = Some(Arc::new(None)),
        aspa_context = crate::route::AspaContextId::UNRESOLVED,
        peer = peer_v4(OTHER),
        peer_router_id = OTHER,
        origin_type = local,
        attributes = attributes(),
    );
    differs!(
        make_vpn_rib_route(SOURCE, 1, 100, 100),
        nlri = make_vpn_rib_route(SOURCE, 1, 200, 100).nlri,
        path_id = 7,
        next_hop = other,
        link_local_next_hop = link_local,
        next_hop_scope = scope(),
        peer = peer_v4(OTHER),
        peer_router_id = OTHER,
        origin_type = local,
        attributes = attributes(),
    );
    differs!(
        make_labeled_rib_route(SOURCE, 1, 100, 100),
        nlri = make_labeled_rib_route(SOURCE, 1, 200, 100).nlri,
        path_id = 7,
        next_hop = other,
        link_local_next_hop = link_local,
        next_hop_scope = scope(),
        peer = peer_v4(OTHER),
        peer_router_id = OTHER,
        origin_type = local,
        attributes = attributes(),
    );
}

#[test]
fn a_returning_evpn_flowspec_bgpls_or_rtc_route_that_differs_is_selected_again() {
    let other = IpAddr::V4(OTHER);
    let link_local = Some("fe80::1".parse().unwrap());
    let attributes = || AttrSet::new(vec![PathAttribute::LocalPref(7)]);
    let local = crate::route::RouteOrigin::Local;
    differs!(
        super::super::evpn::make_evpn_macip(SOURCE, [1; 6], None, false),
        route = super::super::evpn::make_evpn_macip(SOURCE, [2; 6], None, false).route,
        next_hop = other,
        link_local_next_hop = link_local,
        peer = peer_v4(OTHER),
        peer_router_id = OTHER,
        origin_type = local,
        attributes = attributes(),
    );
    differs!(
        make_flowspec_route(SOURCE),
        path_id = 7,
        received_as_path = Some(Arc::new(None)),
        peer = peer_v4(OTHER),
        peer_router_id = OTHER,
        origin_type = local,
        attributes = attributes(),
    );
    differs!(
        make_bgpls_route(SOURCE, 1, 100),
        next_hop = other,
        peer = peer_v4(OTHER),
        peer_router_id = OTHER,
        origin_type = local,
        attributes = attributes(),
    );
    differs!(
        make_rtc_rib_route(SOURCE, 1, 100),
        next_hop = other,
        peer = peer_v4(OTHER),
        peer_router_id = OTHER,
        origin_type = local,
        attributes = attributes(),
    );
}

/// The bit of the capability that keeps a stale route decides whether the
/// route survives the reconnect. Both kinds are retained again when the next
/// session ends, whatever its OPEN said.
#[test]
fn a_clear_forwarding_bit_ends_the_stale_routes_of_its_own_phase() {
    for family in FAMILIES {
        let ids: &[u32] = match family.1 {
            Safi::MplsVpn | Safi::LabeledUnicast => &[0, 1],
            _ => &[0],
        };
        for case in 0..16 {
            let [long_lived, gr, llgr, one_row] = [1, 2, 4, 8].map(|bit| case & bit != 0);
            let context = format!("{family:?} long-lived {long_lived} bits {gr} {llgr}");
            let mut side = Side::new(family, false);
            if one_row {
                side.manager.retention_page_rows = 1;
            }
            let announce = |row, path_id, preference| Event::Announce {
                row,
                path_id,
                preference,
                community: 1,
            };
            side.apply(1, OTHER, family, Event::Up);
            side.apply(1, OTHER, family, announce(1, 0, 100));
            side.apply(1, SOURCE, family, Event::Up);
            for row in [1, 2] {
                for &id in ids {
                    side.apply(1, SOURCE, family, announce(row, id, 200));
                }
            }
            let end = |restart| Event::End {
                restart,
                llgr: true,
                kept: false,
            };
            side.apply(1, SOURCE, family, end(if long_lived { 0 } else { 120 }));
            let peer = peer_v4(SOURCE);
            let held = |side: &Side| {
                let rib = side.manager.ribs.get(&peer);
                rib.map_or(0, |rib| rib.family_table_lengths().into_iter().sum())
            };
            let all = 2 * ids.len();
            assert_eq!(held(&side), all, "{context}");
            let (afi, safi) = family;
            side.manager
                .handle_update(RibUpdate::SetPeerGracefulRestartContext {
                    peer,
                    session_id: 2,
                    peer_restart_state: false,
                    peer_gr_helper: true,
                    peer_restart_time: 120,
                    peer_gr_families: vec![rustbgpd_wire::GracefulRestartFamily {
                        afi,
                        safi,
                        forwarding_preserved: gr,
                    }],
                    peer_enhanced_refresh: false,
                    peer_llgr_families: vec![rustbgpd_wire::LlgrFamily {
                        afi,
                        safi,
                        forwarding_preserved: llgr,
                        stale_time: 600,
                    }],
                    local_llgr_stale_time: 600,
                });
            side.apply(2, SOURCE, family, Event::Up);
            let kept = if long_lived { llgr } else { gr };
            assert_eq!(held(&side), if kept { all } else { 0 }, "{context}");
            assert_eq!(side.manager.in_graceful_restart(peer), kept, "{context}");
            for &id in ids {
                side.apply(2, SOURCE, family, announce(1, id, 200));
            }
            side.apply(2, SOURCE, family, end(120));
            let again = if kept { all } else { ids.len() };
            assert_eq!(held(&side), again, "{context}");
            assert_eq!(side.manager.retained_stale_count(peer), again as u64);
        }
    }
}
