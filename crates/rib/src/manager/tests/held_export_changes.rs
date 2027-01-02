//! An export input that changes while a family's selection is held.
//!
//! A hold can start after clients already have routes. The change must then
//! reach them at the release even though no winner changed. Each case ends by
//! comparing every client with one that joins after the release. That client
//! is private on purpose: a grouped one would adopt the table under test.

use rustbgpd_policy::datasets::{DatasetBindings, DatasetData, DatasetHandle, DatasetKind};
use rustbgpd_policy::rpol::RpolFile;
use rustbgpd_policy::sets::{AsnSet, SetStore};

use super::selection_deferral_denied_blackhole::reload_together;
use super::*;
use crate::update::DatasetSwap;

mod mixed_first_tables;
mod private_pages;
mod random;

const SOURCE: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
const WAITER: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 9);
/// Never returns after the planned restart.
const MISSING: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 77);
const FRESH: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 99);
/// Origin AS and route target of each of the source's two rows.
const ROWS: [(u32, u16); 2] = [(65_101, 101), (65_102, 102)];
/// A route target that no row has.
const UNUSED: u16 = 199;
/// More keys than any case touches.
const LEDGER: usize = 100;
const RTC: (Afi, Safi) = (Afi::Ipv4, Safi::RtConstrain);

const FAMILIES: [(Afi, Safi); 6] = [
    (Afi::Ipv4, Safi::Unicast),
    (Afi::Ipv4, Safi::MplsVpn),
    (Afi::Ipv4, Safi::LabeledUnicast),
    (Afi::L2Vpn, Safi::Evpn),
    (Afi::Ipv4, Safi::FlowSpec),
    (Afi::BgpLs, Safi::BgpLs),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Change {
    /// The dataset denies the first row; `bounded` names the swap.
    Dataset { bounded: bool },
    /// The retained source reconnects with the other client role.
    ClientRole { to: bool },
    /// Each client's export policy starts or stops denying the first row.
    Policy { deny: bool },
    /// All clients take a policy that denies the first row, as one reload.
    PolicyTogether,
    /// Each client swaps its interest from the first row to the second.
    RouteTargets,
    /// Each client gives up its interest in the first row, and has no other.
    FewerRouteTargets,
}

/// A client and the table its updates have left it with.
struct Client {
    peer: PeerId,
    rx: mpsc::Receiver<OutboundRouteUpdate>,
    table: BTreeMap<String, String>,
    /// The table at each End-of-RIB, by family.
    ended: Vec<((Afi, Safi), BTreeMap<String, String>)>,
}

/// What the RIB can name of the rows that a client had before the hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Record {
    Kept,
    /// There was no space for a record, and the client waits for a resync.
    Refused,
    /// The same, but the client is up to date. It is if one unicast family is
    /// held and the other is not.
    RefusedUpToDate,
}

impl Change {
    fn of_interest(self) -> bool {
        matches!(self, Change::RouteTargets | Change::FewerRouteTargets)
    }
}

impl Client {
    fn read(&mut self) {
        fn put(
            table: &mut BTreeMap<String, String>,
            key: impl std::fmt::Debug,
            attributes: &AttrSet,
        ) {
            table.insert(format!("{key:?}"), format!("{attributes:?}"));
        }
        fn gone<K: std::fmt::Debug>(
            table: &mut BTreeMap<String, String>,
            keys: impl IntoIterator<Item = K>,
        ) {
            for key in keys {
                table.remove(&format!("{key:?}"));
            }
        }
        let table = &mut self.table;
        while let Ok(update) = self.rx.try_recv() {
            gone(table, &update.withdraw);
            gone(table, update.shared_withdraw.iter());
            gone(table, &update.vpn_withdraw);
            gone(table, &update.labeled_withdraw);
            gone(table, &update.evpn_withdraw);
            gone(table, &update.flowspec_withdraw);
            gone(table, &update.bgpls_withdraw);
            for route in update.announce.iter() {
                if update.announce_source_exclusion != Some(route.peer) {
                    put(table, (route.prefix, route.path_id), &route.attributes);
                }
            }
            for route in update.vpn_announce.iter() {
                put(table, route.key(), &route.attributes);
            }
            for route in &update.labeled_announce {
                put(table, route.key(), &route.attributes);
            }
            for route in update.evpn_announce.iter() {
                put(table, route.key(), &route.attributes);
            }
            for route in &update.flowspec_announce {
                put(table, route.selection_key(), &route.attributes);
            }
            for route in &update.bgpls_announce {
                put(table, route.key(), &route.attributes);
            }
            for family in update.end_of_rib {
                self.ended.push((family, table.clone()));
            }
        }
    }
}

fn tagged(attributes: &mut Arc<AttrSet>, (origin_as, target): (u32, u16)) {
    AttrSet::edit(attributes, |attrs| {
        attrs.push(PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![origin_as])],
        }));
        attrs.push(PathAttribute::ExtendedCommunities(vec![rt(target)]));
    });
}

/// The source's two rows of `family`.
fn send_rows(manager: &mut RibManager, family: (Afi, Safi), preference: u32) {
    fn rows<R>(make: impl Fn(u8) -> R, attributes: impl Fn(&mut R) -> &mut Arc<AttrSet>) -> Vec<R> {
        (1..)
            .zip(ROWS)
            .map(|(octet, row)| {
                let mut route = make(octet);
                tagged(attributes(&mut route), row);
                route
            })
            .collect()
    }
    let peer = peer_v4(SOURCE);
    let mut update = (vec![], vec![], vec![]);
    let other = match family.1 {
        Safi::Unicast => {
            update.0 = rows(
                |octet| {
                    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, octet, 0), 24);
                    let mut route = make_route(prefix, SOURCE);
                    route.origin_type = crate::route::RouteOrigin::Ibgp;
                    route.peer_router_id = SOURCE;
                    route
                },
                |route| &mut route.attributes,
            );
            None
        }
        Safi::FlowSpec => {
            update.1 = rows(
                |octet| {
                    let mut route = make_flowspec_route(SOURCE);
                    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 0, octet, 0), 24);
                    route.rule.components =
                        vec![rustbgpd_wire::FlowSpecComponent::DestinationPrefix(
                            rustbgpd_wire::FlowSpecPrefix::V4(prefix),
                        )];
                    route.origin_type = crate::route::RouteOrigin::Ibgp;
                    route.peer_router_id = SOURCE;
                    route
                },
                |route| &mut route.attributes,
            );
            None
        }
        Safi::Evpn => {
            update.2 = rows(
                |octet| make_evpn_imet(SOURCE, u32::from(octet)),
                |route| &mut route.attributes,
            );
            None
        }
        Safi::MplsVpn => Some(RibUpdate::VpnRoutesReceived {
            peer,
            session_id: 1,
            announced: rows(
                |octet| make_vpn_rib_route(SOURCE, octet, 100, preference),
                |route| &mut route.attributes,
            ),
            withdrawn: vec![],
        }),
        Safi::LabeledUnicast => Some(RibUpdate::LabeledRoutesReceived {
            peer,
            session_id: 1,
            announced: rows(
                |octet| make_labeled_rib_route(SOURCE, octet, 100, preference),
                |route| &mut route.attributes,
            ),
            withdrawn: vec![],
        }),
        Safi::BgpLs => Some(RibUpdate::BgpLsRoutesReceived {
            peer,
            session_id: 1,
            announced: rows(
                |octet| make_bgpls_route(SOURCE, octet, preference),
                |route| &mut route.attributes,
            ),
            withdrawn: vec![],
        }),
        _ => unreachable!(),
    };
    let (announced, flowspec_announced, evpn_announced) = update;
    manager.handle_update(other.unwrap_or(RibUpdate::RoutesReceived {
        peer,
        session_id: 1,
        announced,
        withdrawn: vec![],
        flowspec_announced,
        flowspec_withdrawn: vec![],
        evpn_announced,
        evpn_withdrawn: vec![],
        validated_with: None,
    }));
    drain_route_chunks(manager);
}

fn dataset(name: &str, denied: &[u32]) -> Arc<DatasetHandle> {
    Arc::new(DatasetHandle::new(
        name,
        DatasetKind::Asn,
        DatasetData::Asn(AsnSet::new(denied.iter().copied())),
    ))
}

/// Rejects the origin ASes `denied` lists.
fn policy(denied: &Arc<DatasetHandle>) -> PolicyChain {
    let name = denied.name();
    let mut bindings = DatasetBindings::new();
    bindings.insert(Arc::clone(denied));
    let compiled = RpolFile::parse(&format!(
        "dataset asn-set {name}\n\
         policy p {{ term t {{ if route.origin-as in {name} {{ reject }} accept }} }}"
    ))
    .unwrap()
    .compile_policy_bound("p", &[], &mut SetStore::new(), &bindings)
    .unwrap()
    .unwrap();
    PolicyChain::from_named(vec![rustbgpd_policy::NamedPolicy::from_rpol(
        "p".to_string(),
        Arc::new(compiled),
    )])
}

struct Case {
    manager: RibManager,
    family: (Afi, Safi),
    held: Vec<(Afi, Safi)>,
    sendable: Vec<(Afi, Safi)>,
    clients: Vec<Client>,
    /// The source and waiter sessions, kept up.
    others: Vec<Client>,
}

impl Case {
    fn up(
        &mut self,
        addr: Ipv4Addr,
        session_id: u64,
        route_reflector_client: bool,
        export_policy: Option<PolicyChain>,
    ) -> Client {
        let peer = peer_v4(addr);
        let (outbound_tx, rx) = mpsc::channel(4096);
        self.manager
            .handle_update(RibUpdate::SetPeerGracefulRestartContext {
                peer,
                session_id,
                peer_restart_state: false,
                peer_gr_helper: true,
                peer_restart_time: 120,
                peer_gr_families: preserved(self.held.clone()),
                peer_enhanced_refresh: false,
                peer_llgr_families: vec![],
                local_llgr_stale_time: 0,
            });
        self.manager.handle_update(RibUpdate::PeerUp {
            peer,
            session_id,
            supersedes: std::num::NonZeroU64::new(session_id - 1),
            peer_router_id: addr,
            peer_asn: 65_000,
            outbound_tx,
            export_policy,
            sendable_families: self.sendable.clone(),
            is_ebgp: false,
            route_reflector_client,
            sole_neighbor: false,
            orr_vantage: None,
            per_client_best: false,
            interpret_rfc1997: true,
            add_path_send_families: vec![],
            negotiated_orf_recv: vec![],
            negotiated_llgr_families: vec![],
        });
        Client {
            peer,
            rx,
            table: BTreeMap::new(),
            ended: vec![],
        }
    }

    fn end_of_rib(&mut self, peer: PeerId, (afi, safi): (Afi, Safi)) {
        self.manager.handle_update(RibUpdate::EndOfRib {
            peer,
            session_id: 1,
            afi,
            safi,
        });
    }

    /// `peer`'s only interest becomes route target `add`.
    fn interest(&mut self, peer: PeerId, add: u16, remove: Option<u16>) {
        let IpAddr::V4(addr) = peer.addr() else {
            unreachable!()
        };
        self.manager.handle_update(RibUpdate::RtcRoutesReceived {
            peer,
            session_id: 1,
            announced: vec![make_rtc_rib_route(addr, add, 100)],
            withdrawn: remove
                .map(|target| make_rtc_rib_route(addr, target, 100).key())
                .into_iter()
                .collect(),
        });
    }

    /// Register the clients that wait for a first table, as the actor does
    /// between messages.
    fn register(&mut self) {
        for _ in 0..256 {
            if !self.manager.registration_runnable() {
                return;
            }
            self.manager.advance_pending_initial_registration();
            if self.manager.optional_destination_retirement_active() {
                self.manager.advance_optional_destination_retirement();
            }
        }
        panic!("the registrations do not finish");
    }

    /// Every session reads between ticks: unread updates keep their credit,
    /// and a private client is sent nothing more until it has some.
    fn settle(&mut self) {
        self.register();
        drain_unicast_release(&mut self.manager);
        for _ in 0..64 {
            for client in self.clients.iter_mut().chain(&mut self.others) {
                client.read();
            }
            if !self.manager.resync_tick_pending() {
                return;
            }
            self.manager.resync_dirty_peers_bounded();
        }
        panic!("the resync ticks do not finish");
    }

    fn tables(&self) -> Vec<BTreeMap<String, String>> {
        self.clients.iter().map(|c| c.table.clone()).collect()
    }

    /// Export evaluations the clients' shared group has made.
    fn evaluations(&self) -> u64 {
        let gid = self.manager.grouped_member_of(self.clients[0].peer);
        let chain = self.manager.group_ribs[&gid.unwrap()].export_chain.as_ref();
        chain
            .unwrap()
            .term_hit_rows()
            .iter()
            .map(|row| row.hits)
            .sum()
    }

    /// The source's session drops and its rows are retained as stale.
    fn retain_source(&mut self) {
        self.manager.handle_update(RibUpdate::PeerGracefulRestart {
            session_id: 1,
            peer: peer_v4(SOURCE),
            restart_time: 120,
            stale_routes_time: 360,
            gr_families: vec![self.family],
            peer_notification_gr: false,
            peer_llgr_capable: false,
            peer_llgr_families: vec![],
            llgr_stale_time: 0,
        });
    }

    /// Hold the family, remembering at most `ledger` of the keys it touches.
    fn hold(&mut self, ledger: usize) {
        self.manager
            .set_deferred_selection_limits_for_test(ledger, usize::MAX);
        let waiter = self.up(WAITER, 1, false, None);
        self.others.push(waiter);
        for family in &self.held {
            assert!(self.manager.selection_deferred(*family));
        }
    }

    fn release(&mut self) {
        for family in self.held.clone() {
            self.end_of_rib(peer_v4(WAITER), family);
            self.settle();
            assert!(!self.manager.selection_deferred(family));
        }
    }

    /// Deny the first row by a refresh of the dataset every client's policy
    /// reads.
    fn refresh(&mut self, handle: &Arc<DatasetHandle>, bounded: bool) {
        let prior = handle.pin();
        let denied = DatasetData::Asn(AsnSet::new([ROWS[0].0]));
        assert!(handle.refresh(denied).is_some());
        let (reply, mut result) = oneshot::channel();
        self.manager
            .handle_update(RibUpdate::ReevaluatePeerExportPolicies {
                peers: self.clients.iter().map(|c| c.peer).collect(),
                swaps: bounded.then(|| {
                    vec![DatasetSwap {
                        handle: Arc::clone(handle),
                        prior,
                    }]
                }),
                reply,
            });
        result.try_recv().unwrap().unwrap();
    }

    fn apply(&mut self, change: Change, handle: &Arc<DatasetHandle>, after: &PolicyChain) {
        let peers: Vec<_> = self.clients.iter().map(|c| c.peer).collect();
        match change {
            Change::Dataset { bounded } => self.refresh(handle, bounded),
            Change::ClientRole { to } => {
                let source = self.up(SOURCE, 2, to, None);
                self.others.push(source);
            }
            Change::Policy { .. } => {
                for peer in peers {
                    let (reply, mut result) = oneshot::channel();
                    self.manager
                        .handle_update(RibUpdate::ReplacePeerExportPolicy {
                            peer,
                            expected_registration: None,
                            export_policy: Some(after.clone()),
                            reply,
                        });
                    result.try_recv().unwrap().unwrap();
                }
            }
            Change::PolicyTogether => reload_together(&mut self.manager, &peers, after),
            Change::RouteTargets => {
                for peer in peers {
                    self.interest(peer, ROWS[1].1, Some(ROWS[0].1));
                }
            }
            Change::FewerRouteTargets => {
                for peer in peers {
                    self.interest(peer, UNUSED, Some(ROWS[0].1));
                }
            }
        }
    }
}

/// When the wait for a neighbor that never returns ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Awaited {
    BeforeRelease,
    AfterRelease,
}

/// The awaited neighbor's limit passes. Until then no client has the family's
/// End-of-RIB.
fn end_wait(case: &mut Case) {
    let family = case.family;
    let none = case
        .clients
        .iter()
        .all(|c| c.ended.iter().all(|e| e.0 != family));
    assert!(none, "{family:?}: End-of-RIB before the wait ended");
    let due = case.manager.next_eor_source_deadline().unwrap();
    case.manager.expire_eor_holds(due);
    case.settle();
}

/// A client asks for a route target while RT-Constrain is held, and never sends
/// that End-of-RIB. At the cap its VPN End-of-RIB comes without the route, which
/// follows the release. A client that did send it gets the route first.
#[test]
fn a_route_target_asked_for_in_a_hold_is_served_after_the_cap() {
    let vpn = (Afi::Ipv4, Safi::MplsVpn);
    for grouped in [true, false] {
        let (_tx, rx) = mpsc::channel(1);
        let cluster = Some(Ipv4Addr::new(10, 0, 0, 254));
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, cluster, BgpMetrics::new())
            .with_selection_deferral(crate::SelectionDeferralConfig {
                timeout: Duration::from_hours(1),
                waiters: vec![crate::SelectionDeferralWaiterConfig {
                    peer: peer_v4(WAITER).into(),
                    families: vec![RTC],
                }],
            });
        manager.test_force_ungrouped = !grouped;
        let mut case = Case {
            manager,
            family: vpn,
            held: vec![RTC],
            sendable: vec![vpn, RTC],
            clients: vec![],
            others: vec![],
        };
        let source = case.up(SOURCE, 1, true, None);
        case.others.push(source);
        send_rows(&mut case.manager, vpn, 100);
        case.hold(LEDGER);
        for last in 0..2 {
            let client = case.up(Ipv4Addr::new(10, 0, 1, last), 1, true, None);
            case.interest(client.peer, ROWS[0].1, None);
            case.clients.push(client);
        }
        case.end_of_rib(case.clients[1].peer, RTC);
        case.settle();
        // The number of routes at each VPN End-of-RIB, and now.
        let seen = |case: &Case| {
            [0, 1].map(|at: usize| {
                let client = &case.clients[at];
                let ended = client.ended.iter().filter(|(family, _)| *family == vpn);
                let ended: Vec<_> = ended.map(|(_, table)| table.len()).collect();
                (ended, client.table.len())
            })
        };
        assert_eq!(seen(&case), [(vec![], 0), (vec![], 0)], "{grouped}");
        let cap = tokio::time::Instant::now() + crate::manager::RTC_EOR_HOLD_CAP;
        case.manager.expire_eor_holds(cap);
        case.settle();
        assert_eq!(seen(&case), [(vec![0], 0), (vec![], 0)], "{grouped}");
        case.release();
        assert_eq!(seen(&case), [(vec![0], 1), (vec![1], 1)], "{grouped}");
    }
}

/// `clients` clients that already have the source's rows of `family`. Without
/// space for a record they also use IPv6 unicast, which is never held.
fn case(
    family: (Afi, Safi),
    change: Change,
    grouped: bool,
    clients: u8,
    before: &PolicyChain,
    awaited: bool,
    record: Record,
) -> Case {
    let ipv4 = (Afi::Ipv4, Safi::Unicast);
    let mut held = vec![family];
    if record == Record::RefusedUpToDate && family != ipv4 {
        held.push(ipv4);
    }
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(
        rx,
        dummy_query_rx(),
        None,
        Some(Ipv4Addr::new(10, 0, 0, 254)),
        BgpMetrics::new(),
    )
    .with_selection_deferral(crate::SelectionDeferralConfig {
        timeout: Duration::from_hours(1),
        waiters: vec![crate::SelectionDeferralWaiterConfig {
            peer: peer_v4(WAITER).into(),
            families: held.clone(),
        }],
    });
    if awaited {
        let start = tokio::time::Instant::now();
        let missing = crate::SelectionDeferralWaiterConfig {
            peer: peer_v4(MISSING).into(),
            families: vec![family],
        };
        manager = manager.with_eor_source_wait([missing], start, start + Duration::from_hours(1));
    }
    manager.test_force_ungrouped = !grouped;
    let mut sendable = held.clone();
    if change.of_interest() {
        sendable.push(RTC);
    }
    if record != Record::Kept {
        sendable.push((Afi::Ipv6, Safi::Unicast));
    }
    let mut case = Case {
        manager,
        family,
        held,
        sendable,
        clients: vec![],
        others: vec![],
    };
    let source = case.up(SOURCE, 1, change != Change::ClientRole { to: true }, None);
    case.others.push(source);
    send_rows(&mut case.manager, family, 100);
    for last in 0..clients {
        let addr = Ipv4Addr::new(10, 0, 1, last);
        let client = case.up(addr, 1, false, Some(before.clone()));
        if change.of_interest() {
            case.interest(client.peer, ROWS[0].1, None);
            case.end_of_rib(client.peer, RTC);
        }
        case.clients.push(client);
    }
    case.settle();
    if matches!(family.1, Safi::Unicast | Safi::MplsVpn) {
        let gid = case.manager.grouped_member_of(case.clients[0].peer);
        assert_eq!(gid.is_some(), grouped);
        for client in &case.clients {
            assert_eq!(case.manager.grouped_member_of(client.peer), gid);
        }
    }
    let rows = match change {
        Change::ClientRole { to: true } => 0,
        Change::Policy { deny: false } | Change::RouteTargets | Change::FewerRouteTargets => 1,
        _ => 2,
    };
    let tables = case.tables();
    assert!(
        tables.iter().all(|table| table.len() == rows),
        "{family:?} {change:?} grouped={grouped}: {tables:?}"
    );
    case
}

/// What is wrong with the clients' tables after `change`, if anything. `hold`
/// is the ledger limit of the hold it happens in; a limit of 0 overflows.
fn check(
    family: (Afi, Safi),
    change: Change,
    grouped: bool,
    hold: Option<usize>,
    awaited: Option<Awaited>,
    record: Record,
) -> Result<(), String> {
    let label =
        format!("{family:?} {change:?} grouped={grouped} hold={hold:?} {awaited:?} {record:?}");
    let handle = dataset("denied", &[]);
    let (open, denying) = (policy(&handle), policy(&dataset("blocked", &[ROWS[0].0])));
    let (before, after) = match change {
        Change::Policy { deny: false } => (&denying, &open),
        Change::Policy { deny: true } | Change::PolicyTogether => (&open, &denying),
        _ => (&open, &open),
    };
    let mut case = case(
        family,
        change,
        grouped,
        2,
        before,
        awaited.is_some(),
        record,
    );
    if matches!(change, Change::ClientRole { .. }) {
        // Enter retention before the hold so the new session can change role.
        case.retain_source();
        case.settle();
    }
    if record != Record::Kept {
        let records = &mut case.manager.pending_group_admitted;
        records.set_test_peer_limit(0);
    }
    if let Some(ledger) = hold {
        case.hold(ledger);
    }
    if record != Record::Kept {
        case.settle();
        for Client { peer, .. } in &case.clients {
            assert!(!case.manager.pending_group_admitted.contains_key(peer));
            let behind = case.manager.dirty_peers.contains(peer);
            let up_to_date = record == Record::RefusedUpToDate || family.1 == Safi::Unicast;
            assert!(!behind || !up_to_date, "{label}");
        }
    }
    let initial = case.tables();
    case.apply(change, &handle, after);
    case.settle();
    if hold.is_some() {
        // A FlowSpec rule that may no longer be sent does not wait.
        if family.1 != Safi::FlowSpec && case.tables() != initial {
            return Err(format!("{label}: sent during the hold"));
        }
        if awaited == Some(Awaited::BeforeRelease) {
            end_wait(&mut case);
        }
        case.release();
    }
    if awaited.is_some_and(|end| hold.is_none() || end == Awaited::AfterRelease) {
        end_wait(&mut case);
    }

    case.manager.test_force_ungrouped = true;
    let fresh = case.up(FRESH, 1, false, Some(after.clone()));
    let peer = fresh.peer;
    case.clients.push(fresh);
    if change.of_interest() {
        let target = match change {
            Change::RouteTargets => ROWS[1].1,
            _ => UNUSED,
        };
        case.interest(peer, target, None);
        case.end_of_rib(peer, RTC);
    }
    assert_eq!(case.manager.grouped_member_of(peer), None, "{label}");
    case.settle();
    let rows = match change {
        Change::ClientRole { to: false } | Change::FewerRouteTargets => 0,
        Change::ClientRole { to: true } | Change::Policy { deny: false } => 2,
        _ => 1,
    };
    let mut tables = case.tables();
    let fresh = tables.pop().unwrap();
    for client in &case.clients[..tables.len()] {
        let mut ended = client.ended.iter().filter(|end| end.0 == family);
        // The wait held it, so it comes once and behind every change.
        if awaited.is_some()
            && (ended.next().is_none_or(|end| end.1 != fresh) || ended.next().is_some())
        {
            return Err(format!("{label}: End-of-RIB not once behind the changes"));
        }
    }
    assert_eq!(fresh.len(), rows, "{label}: {fresh:?}");
    tables
        .iter()
        .all(|table| *table == fresh)
        .then_some(())
        .ok_or_else(|| {
            let has: Vec<_> = tables.iter().map(BTreeMap::len).collect();
            format!("{label}: clients have {has:?} rows, a fresh one {rows}")
        })
}

#[test]
fn an_export_change_during_a_hold_reaches_every_client_at_the_release() {
    let changes = [
        Change::Dataset { bounded: true },
        Change::Dataset { bounded: false },
        Change::ClientRole { to: false },
        Change::ClientRole { to: true },
        Change::Policy { deny: true },
        Change::Policy { deny: false },
        Change::RouteTargets,
        Change::FewerRouteTargets,
    ];
    let mut wrong = Vec::new();
    for family in FAMILIES {
        for change in changes {
            if change.of_interest() && !matches!(family.1, Safi::MplsVpn | Safi::Evpn) {
                continue;
            }
            for grouped in [true, false] {
                for hold in [None, Some(LEDGER), Some(0)] {
                    for awaited in [
                        None,
                        Some(Awaited::BeforeRelease),
                        Some(Awaited::AfterRelease),
                    ] {
                        wrong.extend(
                            check(family, change, grouped, hold, awaited, Record::Kept).err(),
                        );
                    }
                }
            }
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

/// The space for the record of sent routes can run out. The clients must still
/// get the change at the release.
#[test]
fn an_export_change_during_a_hold_reaches_clients_without_a_record() {
    let mut wrong = Vec::new();
    for change in [
        Change::Dataset { bounded: true },
        Change::Dataset { bounded: false },
        Change::ClientRole { to: false },
        Change::ClientRole { to: true },
        Change::Policy { deny: true },
        Change::Policy { deny: false },
        Change::PolicyTogether,
        Change::RouteTargets,
        Change::FewerRouteTargets,
    ] {
        for family in FAMILIES {
            if change.of_interest() && !matches!(family.1, Safi::MplsVpn | Safi::Evpn) {
                continue;
            }
            for record in [Record::Refused, Record::RefusedUpToDate] {
                for ledger in [LEDGER, 0] {
                    wrong.extend(check(family, change, true, Some(ledger), None, record).err());
                }
            }
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

/// A release evaluates a VPN key once for a group, whatever its size: when
/// the winner changed, when an export input changed, and when both did. A key
/// nothing touched during the hold is not evaluated.
#[test]
fn a_vpn_release_evaluates_each_touched_key_once_for_a_group() {
    let family = (Afi::Ipv4, Safi::MplsVpn);
    let change = Change::Dataset { bounded: true };
    for clients in [1, 8, 32] {
        for (refreshed, reannounced, evaluated) in [
            (false, false, 0),
            (true, false, 2),
            (false, true, 2),
            (true, true, 2),
        ] {
            let handle = dataset("denied", &[]);
            let mut case = case(
                family,
                change,
                true,
                clients,
                &policy(&handle),
                false,
                Record::Kept,
            );
            case.hold(LEDGER);
            if refreshed {
                case.refresh(&handle, true);
            }
            if reannounced {
                send_rows(&mut case.manager, family, 200);
            }
            case.settle();
            let before = case.evaluations();
            case.release();
            assert_eq!(
                case.evaluations() - before,
                evaluated,
                "{clients} clients, refreshed={refreshed} reannounced={reannounced}"
            );
        }
    }
}

/// A client that gives up a route target during a hold can have a whole VPN
/// table to give back. A readiness request is answered between the routes.
#[test]
fn noting_held_vpn_withdrawals_has_a_checkpoint_for_each_route() {
    const ROUTES: u32 = 100;
    let family = (Afi::Ipv4, Safi::MplsVpn);
    let open = PolicyChain::new(vec![]);
    let change = Change::FewerRouteTargets;
    let mut case = case(
        family,
        change,
        true,
        1,
        &open,
        false,
        Record::RefusedUpToDate,
    );
    let announced = (0..ROUTES)
        .map(|n| {
            let mut route = make_vpn_rib_route(SOURCE, 1, 100, 100);
            let address = Ipv4Addr::from(0x1400_0000 + n);
            route.nlri.prefix = rustbgpd_wire::VpnPrefix::v4(address, 32).unwrap();
            AttrSet::edit(&mut route.attributes, |attributes| {
                attributes.push(PathAttribute::ExtendedCommunities(vec![rt(ROWS[0].1)]));
            });
            route
        })
        .collect();
    case.manager.handle_update(RibUpdate::VpnRoutesReceived {
        peer: peer_v4(SOURCE),
        session_id: 1,
        announced,
        withdrawn: vec![],
    });
    case.settle();
    case.manager.pending_group_admitted.set_test_peer_limit(0);
    case.hold(LEDGER);
    case.settle();
    let peer = case.clients[0].peer;
    let work = super::work_scaling::checkpoints_in(|| {
        case.interest(peer, UNUSED, Some(ROWS[0].1));
    });
    let noted = case.manager.pending_extra_withdraws[&peer].vpn.len();
    assert!(noted > ROUTES as usize);
    assert_eq!(work.get("held_vpn_withdrawals"), Some(&noted));
}
