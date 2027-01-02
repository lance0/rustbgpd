//! ADR-0137 slice 3: the conditional-advertisement export gate through the
//! real export path. Every test drives the actor's own handlers — route
//! ingestion, the settle timer, the bounded dirty resync — under a paused
//! clock and observes the target's outbound UPDATE stream and Adj-RIB-Out.

use crate::PeerId;
use crate::test_support::{make_route, peer_v4};
use std::collections::BTreeSet;
use std::time::Duration;

use rustbgpd_policy::PolicyChain;
use rustbgpd_policy::datasets::{DatasetBindings, DatasetData, DatasetHandle, DatasetKind};
use rustbgpd_policy::rpol::RpolFile;
use rustbgpd_policy::sets::{PrefixSet, PrefixSetEntry, SetStore};
use tokio::time::advance;

use super::*;
use crate::update::{ExplainAdvertisedRoute, ExplainDecision};
use crate::{ConditionalAdvertiseIf, ConditionalAdvertisement, ConditionalAdvertisementSet};

const SOURCE: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
const TARGET: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
const SOURCE2: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 3);
const BYSTANDER: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 4);
const NAME: &str = "backup";
const SETTLE: Duration = Duration::from_secs(5);
const JUST_BEFORE_SETTLE: Duration = Duration::from_millis(4_999);
/// 65000:100 marks a route the tagged advertise policy controls.
const TAG: u32 = 0xFDE8_0064;

fn controlled() -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24)
}
fn other() -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24)
}
fn condition() -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 1), 32)
}
fn v4(prefix: Ipv4Prefix) -> Prefix {
    Prefix::V4(prefix)
}
fn ip(addr: Ipv4Addr) -> PeerId {
    peer_v4(addr)
}

fn rpol(source: &str, name: &str) -> PolicyChain {
    let compiled = RpolFile::parse(source)
        .expect("clean rpol")
        .compile_policy(name, &[], &mut SetStore::new())
        .expect("policy exists");
    PolicyChain::from_named(vec![rustbgpd_policy::NamedPolicy::from_rpol(
        name.to_string(),
        Arc::new(compiled),
    )])
}

/// Selects exactly the controlled prefix.
pub(super) fn prefix_predicate() -> PolicyChain {
    rpol(
        "policy ctl { term t { if route.prefix == 203.0.113.0/24 { accept } } term rest { reject } }",
        "ctl",
    )
}

/// Selects routes tagged 65000:100.
fn tagged_predicate() -> PolicyChain {
    rpol(
        "policy tagged { term t { if route.communities has 65000:100 { accept } } term rest { reject } }",
        "tagged",
    )
}

/// Selects MED 0, rejects any other MED, and errors on a route without an
/// origin AS in the fall-through `set med route.origin-as` action (a
/// condition never fails and arithmetic saturates; only an action can).
fn med_predicate() -> PolicyChain {
    rpol(
        "policy guard { term t { if route.med == 0 { accept } } term t3 { set med route.origin-as } term rest { reject } }",
        "guard",
    )
}

fn definition(
    advertise_policy: PolicyChain,
    advertise_if: ConditionalAdvertiseIf,
) -> ConditionalAdvertisement {
    ConditionalAdvertisement {
        name: Arc::from(NAME),
        advertise_policy,
        advertise_if,
        condition_prefixes: vec![rustbgpd_policy::sets::PrefixSetEntry::exact(
            v4(condition()),
        )],
        condition_policy: None,
        settle_time: SETTLE,
        retiring: false,
    }
}

fn install_set(
    definition: ConditionalAdvertisement,
    peers: &[Ipv4Addr],
) -> ConditionalAdvertisementSet {
    ConditionalAdvertisementSet {
        definitions: vec![definition],
        attachments: peers
            .iter()
            .map(|peer| (ip(*peer).addr().into(), vec![Arc::from(NAME)]))
            .collect(),
    }
}

fn manager_with(set: ConditionalAdvertisementSet) -> RibManager {
    let (_tx, rx) = mpsc::channel(8);
    RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_conditional_advertisements(set)
}

#[derive(Clone, Copy, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent peer-shape switches of the fixture"
)]
struct Shape {
    ibgp: bool,
    rr_client: bool,
    per_client_best: bool,
    add_path: bool,
    vantage: Option<IpAddr>,
}

fn peer_up(
    manager: &mut RibManager,
    peer: Ipv4Addr,
    shape: Shape,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    peer_up_with_policy(manager, peer, shape, None)
}

fn peer_up_with_policy(
    manager: &mut RibManager,
    peer: Ipv4Addr,
    shape: Shape,
    export_policy: Option<PolicyChain>,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let (outbound_tx, outbound_rx) = mpsc::channel(256);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        peer: ip(peer),
        session_id: 0,
        peer_asn: if shape.ibgp { 65001 } else { 65100 },
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx,
        export_policy,
        sendable_families: ipv4_sendable(),
        is_ebgp: !shape.ibgp,
        route_reflector_client: shape.rr_client,
        sole_neighbor: false,
        orr_vantage: shape.vantage,
        per_client_best: shape.per_client_best,
        interpret_rfc1997: true,
        add_path_send_families: if shape.add_path {
            add_path_limits(ipv4_sendable(), 8)
        } else {
            Vec::new()
        },
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    });
    outbound_rx
}

fn route(prefix: Ipv4Prefix, source: Ipv4Addr, local_pref: u32, tagged: bool) -> Route {
    let mut route = make_multipath_route(prefix, source, vec![65100], local_pref);
    if tagged {
        AttrSet::edit(&mut route.attributes, |attrs| {
            attrs.push(PathAttribute::Communities(vec![TAG]));
        });
    }
    route
}

fn announce(manager: &mut RibManager, source: Ipv4Addr, routes: Vec<Route>) {
    register_test_peer(manager, ip(source), 0);

    manager.handle_update(RibUpdate::RoutesReceived {
        peer: ip(source),
        session_id: 0,
        announced: routes,
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(manager);
}

fn withdraw(manager: &mut RibManager, source: Ipv4Addr, prefix: Ipv4Prefix) {
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: ip(source),
        session_id: 0,
        announced: vec![],
        withdrawn: vec![(v4(prefix), 0)],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(manager);
}

/// The bounded resync tick, as the run loop drives it.
fn resync(manager: &mut RibManager) {
    while manager.resync_dirty_peers_bounded() {}
}

/// Let `by` elapse, fire due settle timers (which mark the attached peers
/// dirty), and run the resync tick.
async fn elapse(manager: &mut RibManager, by: Duration) {
    advance(by).await;
    let _ = manager.fire_conditional_advertisement_timers(tokio::time::Instant::now());
    resync(manager);
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Wire {
    announced: BTreeSet<(Prefix, u32)>,
    withdrawn: BTreeSet<(Prefix, u32)>,
}

fn drain(rx: &mut mpsc::Receiver<OutboundRouteUpdate>) -> Wire {
    let mut wire = Wire::default();
    while let Ok(update) = rx.try_recv().map(delivered) {
        wire.announced.extend(
            update
                .announce
                .iter()
                .map(|route| (route.prefix, route.path_id)),
        );
        wire.withdrawn.extend(update.unicast_withdrawals().copied());
    }
    wire
}

fn wire(announced: &[(Ipv4Prefix, u32)], withdrawn: &[(Ipv4Prefix, u32)]) -> Wire {
    Wire {
        announced: announced.iter().map(|(p, id)| (v4(*p), *id)).collect(),
        withdrawn: withdrawn.iter().map(|(p, id)| (v4(*p), *id)).collect(),
    }
}

/// Advertised `(prefix, path id) -> source peer`.
fn advertised(manager: &RibManager, peer: Ipv4Addr) -> BTreeMap<(Prefix, u32), PeerId> {
    manager
        .adj_ribs_out
        .get(&ip(peer))
        .map(|rib| {
            rib.iter()
                .map(|route| ((route.prefix, route.path_id), route.peer))
                .collect()
        })
        .unwrap_or_default()
}

fn has(manager: &RibManager, peer: Ipv4Addr, prefix: Ipv4Prefix) -> bool {
    advertised(manager, peer)
        .keys()
        .any(|(advertised, _)| *advertised == v4(prefix))
}

fn explain(manager: &mut RibManager, peer: Ipv4Addr, prefix: Ipv4Prefix) -> ExplainAdvertisedRoute {
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::ExplainAdvertisedRoute {
        peer: ip(peer),
        prefix: v4(prefix),
        rd: None,
        labeled: false,
        source: None,
        reply,
    });
    response
        .try_recv()
        .expect("explain answers synchronously")
        .expect("explain succeeds")
}

fn first_stop(explanation: &ExplainAdvertisedRoute) -> Option<&'static str> {
    explanation
        .gates
        .iter()
        .find(|step| step.verdict == crate::update::ExportGateVerdict::Stop)
        .map(|step| step.code)
}

fn conditional_step(explanation: &ExplainAdvertisedRoute) -> &crate::update::ExportGateStep {
    explanation
        .gates
        .iter()
        .find(|step| step.gate == "conditional_advertisement")
        .expect("conditional advertisement step in the ladder")
}

fn vrps(prefix: Ipv4Prefix, origins: &[u32]) -> RibUpdate {
    use rustbgpd_rpki::{VrpEntry, VrpTable};
    RibUpdate::ValidationTables {
        update: rustbgpd_rpki::RpkiTableUpdate::new(
            Arc::new(VrpTable::new(
                origins
                    .iter()
                    .map(|&origin_asn| VrpEntry {
                        prefix: prefix.addr.into(),
                        prefix_len: prefix.len,
                        max_len: prefix.len,
                        origin_asn,
                    })
                    .collect(),
            )),
            None,
        )
        .into(),
        admission: None,
    }
}

fn validation_set(settle: Duration) -> ConditionalAdvertisementSet {
    let mut set = definition(prefix_predicate(), ConditionalAdvertiseIf::Present);
    set.condition_prefixes = [condition(), other()]
        .map(|p| rustbgpd_policy::sets::PrefixSetEntry::exact(v4(p)))
        .to_vec();
    set.condition_policy = Some(rpol(
        "policy c { term v { if route.rpki == valid { accept } } term rest { reject } }",
        "c",
    ));
    set.settle_time = settle;
    install_set(set, &[TARGET])
}

fn validation_gate(settle: Duration) -> RibManager {
    manager_with(validation_set(settle))
}

#[tokio::test(start_paused = true)]
async fn validation_move_of_the_only_match_never_withdraws_the_controlled_route() {
    for filler in [0, 1100_u32] {
        let mut m = validation_gate(Duration::ZERO);
        m.handle_update(vrps(condition(), &[65001]));
        let mk = |p| make_route_with_as_path(p, SOURCE, vec![65001]);
        let mut rows = vec![mk(condition())];
        rows.extend((0..filler).map(|n| mk(Ipv4Prefix::new(Ipv4Addr::from(0x0b00_0000 + n), 32))));
        rows.extend([mk(other()), mk(controlled())]);
        announce(&mut m, SOURCE, rows);
        let mut out = peer_up(&mut m, TARGET, Shape::default());
        resync(&mut m);
        assert!(drain(&mut out).announced.contains(&(v4(controlled()), 0)));
        m.handle_update(vrps(other(), &[65001]));
        loop {
            resync(&mut m);
            let w = drain(&mut out);
            assert!(!w.withdrawn.contains(&(v4(controlled()), 0)), "{w:?}");
            if !m.advance_validation_walk() {
                break;
            }
        }
        assert!(has(&m, TARGET, controlled()));
    }
}

/// Both complete tables have exactly one match. The first page loses it
/// before the last page finds the replacement, twice before the timer fires.
#[tokio::test(start_paused = true)]
async fn validation_moving_match_preserves_the_running_settle_interval() {
    #[derive(Debug)]
    enum DuringWalk {
        NoChange,
        Restore,
        Reload,
    }
    use DuringWalk::{NoChange, Reload, Restore};

    for action in [NoChange, Restore, Reload] {
        let set = validation_set(SETTLE);
        let mut m = manager_with(set.clone());
        m.handle_update(vrps(condition(), &[65001]));
        let mk = |p| make_route_with_as_path(p, SOURCE, vec![65001]);
        let mut rows = vec![mk(condition())];
        rows.extend(
            (0..1100_u32).map(|n| mk(Ipv4Prefix::new(Ipv4Addr::from(0x0b00_0000 + n), 32))),
        );
        rows.extend([mk(other()), mk(controlled())]);
        announce(&mut m, SOURCE, rows);
        let start = tokio::time::Instant::now();
        let due = start + SETTLE;
        assert_eq!(m.next_conditional_advertisement_deadline(), Some(due));
        for (index, target) in [other(), condition(), other()].into_iter().enumerate() {
            advance(Duration::from_secs(1)).await;
            m.handle_update(vrps(target, &[65001]));
            assert!(m.validation_walk.is_some());
            match action {
                NoChange => {}
                Restore => {
                    let capture = m.handle_install_conditional_advertisements(
                        ConditionalAdvertisementSet::default(),
                        &[],
                    );
                    m.handle_restore_conditional_advertisements(capture);
                }
                Reload => {
                    // The unchanged install reuses the definition. A source
                    // context edit in the same reload forces a live rescan.
                    m.handle_install_conditional_advertisements(set.clone(), &[]);
                    m.reobserve_conditional_advertisement_source(ip(SOURCE));
                }
            }
            if index == 2 {
                advance(Duration::from_secs(2)).await;
                assert_eq!(
                    m.fire_conditional_advertisement_timers(due),
                    Vec::<Arc<str>>::new()
                );
            }
            while m.advance_validation_walk() {}
            assert_eq!(
                m.next_conditional_advertisement_deadline(),
                Some(due),
                "{action:?}"
            );
            assert_eq!(
                m.conditional_advertisement_status()[0].observed_for,
                start.elapsed()
            );
        }
        assert_eq!(m.fire_conditional_advertisement_timers(due).len(), 1);
        assert_eq!(applied(&m), "advertise");
    }
}

#[tokio::test(start_paused = true)]
async fn validation_aspa_condition_waits_for_the_complete_sweep() {
    use rustbgpd_rpki::{AspaRecord, AspaTable};
    let mut set = definition(prefix_predicate(), ConditionalAdvertiseIf::Present);
    set.condition_prefixes = [condition(), other()]
        .map(|p| rustbgpd_policy::sets::PrefixSetEntry::exact(v4(p)))
        .to_vec();
    set.condition_policy = Some(rpol(
        "policy c { term v { if route.aspa == valid { accept } } term rest { reject } }",
        "c",
    ));
    set.settle_time = Duration::ZERO;
    let mut m = manager_with(install_set(set, &[TARGET]));
    let cache = |provider| RibUpdate::ValidationTables {
        update: rustbgpd_rpki::AspaTableUpdate::new(
            Arc::new(AspaTable::new(vec![AspaRecord {
                customer_asn: 65003,
                provider_asns: vec![provider],
            }])),
            None,
        )
        .into(),
        admission: None,
    };
    let mk = |p, provider| {
        let mut r = make_route_with_as_path(p, SOURCE, vec![provider, 65003]);
        r.aspa_context =
            crate::route::AspaContextId::intern(rustbgpd_wire::AspaValidationContext {
                neighbor_asn: Some(provider),
                local_role: None,
                first_as_check_exempt: false,
            });
        r
    };
    m.handle_update(cache(65001));
    let mut rows = vec![mk(condition(), 65001)];
    rows.extend((0..1100_u32).map(|n| make_indexed_route(n, SOURCE)));
    rows.extend([mk(other(), 65002), mk(controlled(), 65002)]);
    announce(&mut m, SOURCE, rows);
    let mut out = peer_up(&mut m, TARGET, Shape::default());
    resync(&mut m);
    assert!(drain(&mut out).announced.contains(&(v4(controlled()), 0)));
    m.handle_update(cache(65002));
    assert!(m.validation_walk.is_some());
    resync(&mut m);
    while m.advance_validation_walk() {
        resync(&mut m);
    }
    assert!(!drain(&mut out).withdrawn.contains(&(v4(controlled()), 0)));
    m.handle_update(cache(65004));
    while m.advance_validation_walk() {}
    resync(&mut m);
    assert!(drain(&mut out).withdrawn.contains(&(v4(controlled()), 0)));
}

#[tokio::test(start_paused = true)]
async fn validation_freezes_armed_condition_through_input_and_departure() {
    let mut m = validation_gate(SETTLE);
    m.handle_update(vrps(condition(), &[65001]));
    announce(
        &mut m,
        SOURCE,
        vec![make_route_with_as_path(condition(), SOURCE, vec![65001])],
    );
    announce(
        &mut m,
        SOURCE2,
        (0..2200_u32)
            .map(|n| {
                make_route_with_as_path(
                    Ipv4Prefix::new(Ipv4Addr::from(0x0b00_0000 + n), 32),
                    SOURCE2,
                    vec![65001],
                )
            })
            .chain([make_route_with_as_path(controlled(), SOURCE2, vec![65001])])
            .collect(),
    );
    let mut out = peer_up(&mut m, TARGET, Shape::default());
    resync(&mut m);
    drain(&mut out);
    assert!(m.next_conditional_advertisement_deadline().is_some());
    m.handle_update(vrps(condition(), &[65001]));
    assert!(m.validation_walk.is_some());
    assert!(m.next_conditional_advertisement_deadline().is_none());
    elapse(&mut m, SETTLE).await;
    assert!(!has(&m, TARGET, controlled()));
    m.handle_update(RibUpdate::PeerDown {
        peer: ip(SOURCE),
        session_id: 0,
    });
    drain_source_departure(&mut m);
    announce(
        &mut m,
        SOURCE2,
        vec![make_route_with_as_path(condition(), SOURCE2, vec![65001])],
    );
    assert!(m.next_conditional_advertisement_deadline().is_none());
    while m.advance_validation_walk() {}
    elapse(&mut m, JUST_BEFORE_SETTLE).await;
    assert!(!has(&m, TARGET, controlled()));
    elapse(&mut m, Duration::from_millis(1)).await;
    assert!(has(&m, TARGET, controlled()));
}

#[test]
fn validation_changed_loser_reaches_add_path_when_the_best_does_not_change() {
    let mut m = manager_with(ConditionalAdvertisementSet::default());
    let key = condition();
    m.handle_update(vrps(key, &[65001]));
    let announce_from = |m: &mut RibManager, source, asns| {
        announce(m, source, vec![make_route_with_as_path(key, source, asns)]);
    };
    announce_from(&mut m, SOURCE, vec![65001]);
    announce_from(&mut m, SOURCE2, vec![65002, 65003]);
    let (tx, mut rx) = mpsc::channel(8);
    let mut up = registration_with_sender(ip(TARGET), 1, tx);
    let RibUpdate::PeerUp {
        sendable_families,
        peer_asn,
        export_policy,
        add_path_send_families,
        ..
    } = &mut up
    else {
        unreachable!()
    };
    *sendable_families = ipv4_sendable();
    *peer_asn = 65100;
    *add_path_send_families = add_path_limits(ipv4_sendable(), 2);
    *export_policy = Some(rpol(
        "policy p { term v { if route.rpki == valid { accept } } term rest { reject } }",
        "p",
    ));
    m.handle_update(up);
    drain_resync_ticks(&mut m);
    assert_eq!(drain(&mut rx).announced.len(), 1);
    m.handle_update(vrps(key, &[65001, 65003]));
    assert_eq!(m.loc_rib.get(&v4(key)).unwrap().peer, ip(SOURCE));
    assert_eq!(drain(&mut rx).announced.len(), 1);
}

/// `advertise_if = "present"`: the controlled route follows the condition with
/// exact withdrawals and re-advertisements after each settle window; other
/// routes never move.
#[tokio::test(start_paused = true)]
async fn present_absent_present_withdraws_and_readvertises_exactly() {
    let mut manager = manager_with(install_set(
        definition(prefix_predicate(), ConditionalAdvertiseIf::Present),
        &[TARGET],
    ));
    announce(
        &mut manager,
        SOURCE,
        vec![
            route(controlled(), SOURCE, 100, false),
            route(other(), SOURCE, 100, false),
            route(condition(), SOURCE, 100, false),
        ],
    );
    let mut rx = peer_up(&mut manager, TARGET, Shape::default());

    // Startup is `pending`: the initial dump withholds the controlled route.
    assert_eq!(drain(&mut rx), wire(&[(other(), 0), (condition(), 0)], &[]),);
    assert!(!has(&manager, TARGET, controlled()));

    // Present for a full settle window: advertised, nothing else re-sent.
    elapse(&mut manager, SETTLE).await;
    assert_eq!(drain(&mut rx), wire(&[(controlled(), 0)], &[]));

    // Absent: still advertised until the window closes, then one withdraw.
    withdraw(&mut manager, SOURCE, condition());
    assert_eq!(drain(&mut rx), wire(&[], &[(condition(), 0)]));
    elapse(&mut manager, JUST_BEFORE_SETTLE).await;
    assert_eq!(drain(&mut rx), Wire::default());
    assert!(has(&manager, TARGET, controlled()));
    elapse(&mut manager, Duration::from_millis(1)).await;
    assert_eq!(drain(&mut rx), wire(&[], &[(controlled(), 0)]));
    assert!(!has(&manager, TARGET, controlled()));

    // Churn on a controlled route while suppressed stays off the wire.
    announce(
        &mut manager,
        SOURCE,
        vec![route(controlled(), SOURCE, 200, false)],
    );
    assert_eq!(drain(&mut rx), Wire::default());

    // Present again: one re-advertisement after the window.
    announce(
        &mut manager,
        SOURCE,
        vec![route(condition(), SOURCE, 100, false)],
    );
    assert_eq!(drain(&mut rx), wire(&[(condition(), 0)], &[]));
    elapse(&mut manager, SETTLE).await;
    assert_eq!(drain(&mut rx), wire(&[(controlled(), 0)], &[]));
    assert!(has(&manager, TARGET, other()));
}

/// `advertise_if = "absent"` (the backup edge): the backup prefix is announced
/// only while the primary's condition route is gone. A peer without the
/// attachment always receives it.
#[tokio::test(start_paused = true)]
async fn absent_mode_announces_the_backup_only_while_the_condition_is_gone() {
    let mut manager = manager_with(install_set(
        definition(prefix_predicate(), ConditionalAdvertiseIf::Absent),
        &[TARGET],
    ));
    announce(
        &mut manager,
        SOURCE,
        vec![
            route(controlled(), SOURCE, 100, false),
            route(condition(), SOURCE, 100, false),
        ],
    );
    let mut rx = peer_up(&mut manager, TARGET, Shape::default());
    let mut bystander = peer_up(&mut manager, BYSTANDER, Shape::default());
    let _ = drain(&mut rx);
    assert!(
        drain(&mut bystander)
            .announced
            .contains(&(v4(controlled()), 0))
    );

    elapse(&mut manager, SETTLE).await;
    assert!(
        !has(&manager, TARGET, controlled()),
        "primary present: backup held"
    );

    withdraw(&mut manager, SOURCE, condition());
    let _ = drain(&mut rx);
    elapse(&mut manager, SETTLE).await;
    assert_eq!(drain(&mut rx), wire(&[(controlled(), 0)], &[]));

    announce(
        &mut manager,
        SOURCE,
        vec![route(condition(), SOURCE, 100, false)],
    );
    let _ = drain(&mut rx);
    elapse(&mut manager, SETTLE).await;
    assert_eq!(drain(&mut rx), wire(&[], &[(controlled(), 0)]));
    assert!(
        !drain(&mut bystander)
            .withdrawn
            .contains(&(v4(controlled()), 0)),
        "an unattached peer is never gated"
    );
}

/// Add-Path: each suppressed candidate leaves the walk on its own, and the
/// Adj-RIB-Out diff withdraws exactly the path IDs no longer staged.
#[tokio::test(start_paused = true)]
async fn add_path_withdraws_per_path_id() {
    let mut manager = manager_with(install_set(
        definition(tagged_predicate(), ConditionalAdvertiseIf::Present),
        &[TARGET],
    ));
    announce(
        &mut manager,
        SOURCE,
        vec![route(controlled(), SOURCE, 200, true)],
    );
    announce(
        &mut manager,
        SOURCE2,
        vec![
            route(controlled(), SOURCE2, 100, false),
            route(condition(), SOURCE2, 100, false),
        ],
    );
    let mut rx = peer_up(
        &mut manager,
        TARGET,
        Shape {
            add_path: true,
            ..Shape::default()
        },
    );
    let _ = drain(&mut rx);
    // Pending: only the untagged path is staged, at rank 1.
    assert_eq!(
        advertised(&manager, TARGET).get(&(v4(controlled()), 1)),
        Some(&ip(SOURCE2))
    );
    elapse(&mut manager, SETTLE).await;
    // The tagged path now ranks first but takes a new path ID; the
    // untagged one keeps path ID 1.
    let both = advertised(&manager, TARGET);
    assert_eq!(both.get(&(v4(controlled()), 1)), Some(&ip(SOURCE2)));
    assert_eq!(both.get(&(v4(controlled()), 2)), Some(&ip(SOURCE)));
    let _ = drain(&mut rx);

    withdraw(&mut manager, SOURCE2, condition());
    let _ = drain(&mut rx);
    elapse(&mut manager, SETTLE).await;
    // The tagged path left: only its path ID is withdrawn, and nothing is
    // re-announced.
    assert_eq!(drain(&mut rx), wire(&[], &[(controlled(), 2)]));
    let after = advertised(&manager, TARGET);
    assert_eq!(after.get(&(v4(controlled()), 1)), Some(&ip(SOURCE2)));
    assert!(!after.contains_key(&(v4(controlled()), 2)));
}

/// Peer-scoped `ExplainBestPath` applies the gate live Add-Path staging
/// applies: a suppressed sibling holds no advertised path ID, exactly like
/// the Adj-RIB-Out, and takes the staged one once the condition settles.
#[tokio::test(start_paused = true)]
async fn explain_best_path_add_path_ranks_follow_the_gate() {
    let mut manager = manager_with(install_set(
        definition(tagged_predicate(), ConditionalAdvertiseIf::Present),
        &[TARGET],
    ));
    announce(
        &mut manager,
        SOURCE,
        vec![route(controlled(), SOURCE, 200, false)],
    );
    announce(
        &mut manager,
        SOURCE2,
        vec![
            route(controlled(), SOURCE2, 100, true),
            route(condition(), SOURCE2, 100, false),
        ],
    );
    let mut rx = peer_up(
        &mut manager,
        TARGET,
        Shape {
            add_path: true,
            ..Shape::default()
        },
    );
    let _ = drain(&mut rx);

    // Pending: live staging withholds the tagged sibling.
    let (explained, held) =
        explain_ranks_and_adj_rib_out(&mut manager, ip(TARGET), v4(controlled()));
    assert!(held.is_empty(), "{held:?}");
    assert_eq!(explained, held);

    // Present for a settle window: the sibling is staged, and explain agrees.
    elapse(&mut manager, SETTLE).await;
    let (explained, held) =
        explain_ranks_and_adj_rib_out(&mut manager, ip(TARGET), v4(controlled()));
    assert!(held.contains_key(&ip(SOURCE2)), "{held:?}");
    assert_eq!(explained, held);
}

/// An `advertise_policy` that reads the AS-path string: peer-scoped
/// `ExplainBestPath` renders it for the gate, as live staging does, so a
/// matching sibling is withheld while pending and staged once present.
#[tokio::test(start_paused = true)]
async fn explain_best_path_add_path_ranks_follow_an_as_path_gate() {
    let as_path_predicate = rpol(
        r#"policy viapath { term t { if route.as-path matches "65200$" { accept } } term rest { reject } }"#,
        "viapath",
    );
    let mut manager = manager_with(install_set(
        definition(as_path_predicate, ConditionalAdvertiseIf::Present),
        &[TARGET],
    ));
    announce(
        &mut manager,
        SOURCE,
        vec![make_multipath_route(controlled(), SOURCE, vec![65100], 200)],
    );
    announce(
        &mut manager,
        SOURCE2,
        vec![
            make_multipath_route(controlled(), SOURCE2, vec![65200], 100),
            make_multipath_route(condition(), SOURCE2, vec![65100], 100),
        ],
    );
    let mut rx = peer_up(
        &mut manager,
        TARGET,
        Shape {
            add_path: true,
            ..Shape::default()
        },
    );
    let _ = drain(&mut rx);

    let (explained, held) =
        explain_ranks_and_adj_rib_out(&mut manager, ip(TARGET), v4(controlled()));
    assert!(held.is_empty(), "{held:?}");
    assert_eq!(explained, held);
    elapse(&mut manager, SETTLE).await;
    let (explained, held) =
        explain_ranks_and_adj_rib_out(&mut manager, ip(TARGET), v4(controlled()));
    assert!(held.contains_key(&ip(SOURCE2)), "{held:?}");
    assert_eq!(explained, held);
}

/// Add-Path `send_max = 1` with the best path gated: the gated best takes
/// no slot, so explain names the sibling at the path ID live staging sends.
#[tokio::test(start_paused = true)]
async fn explain_best_path_gated_best_frees_the_only_add_path_slot() {
    let mut manager = manager_with(install_set(
        definition(tagged_predicate(), ConditionalAdvertiseIf::Present),
        &[TARGET],
    ));
    announce(
        &mut manager,
        SOURCE,
        vec![route(controlled(), SOURCE, 200, true)],
    );
    announce(
        &mut manager,
        SOURCE2,
        vec![
            route(controlled(), SOURCE2, 100, false),
            route(condition(), SOURCE2, 100, false),
        ],
    );
    let (outbound_tx, mut rx) = mpsc::channel(256);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        peer: ip(TARGET),
        session_id: 0,
        peer_asn: 65100,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx,
        export_policy: None,
        sendable_families: ipv4_sendable(),
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: add_path_limits(ipv4_sendable(), 1),
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    });
    let _ = drain(&mut rx);

    let (explained, held) =
        explain_ranks_and_adj_rib_out(&mut manager, ip(TARGET), v4(controlled()));
    assert!(held.contains_key(&ip(SOURCE2)), "{held:?}");
    assert_eq!(explained, held);
}

/// `per_client_best`: a suppressed best candidate works like an export
/// denial in the first-permitted walk, so the next candidate is staged.
#[tokio::test(start_paused = true)]
async fn per_client_best_moves_to_the_next_permitted_candidate() {
    let mut manager = manager_with(install_set(
        definition(tagged_predicate(), ConditionalAdvertiseIf::Present),
        &[TARGET],
    ));
    announce(
        &mut manager,
        SOURCE,
        vec![route(controlled(), SOURCE, 200, true)],
    );
    announce(
        &mut manager,
        SOURCE2,
        vec![route(controlled(), SOURCE2, 100, false)],
    );
    let mut rx = peer_up(
        &mut manager,
        TARGET,
        Shape {
            per_client_best: true,
            ..Shape::default()
        },
    );
    let _ = drain(&mut rx);
    assert_eq!(
        advertised(&manager, TARGET).get(&(v4(controlled()), 0)),
        Some(&ip(SOURCE2)),
        "pending suppresses the tagged best; the runner-up is advertised"
    );
    let explanation = explain(&mut manager, TARGET, controlled());
    let suppressed = explanation
        .reasons
        .iter()
        .find(|reason| reason.code == "conditional_advertisement_suppressed")
        .expect("explain records the suppressed candidate with the conditional code");
    assert!(
        suppressed
            .message
            .starts_with("candidate 1 of 2 (from 10.0.0.1"),
        "{}",
        suppressed.message
    );
    assert_eq!(explanation.route_peer, Some(ip(SOURCE2)));

    // The condition arrives: the tagged best is staged at path 0 in place.
    announce(
        &mut manager,
        SOURCE2,
        vec![route(condition(), SOURCE2, 100, false)],
    );
    let _ = drain(&mut rx);
    elapse(&mut manager, SETTLE).await;
    assert_eq!(drain(&mut rx), wire(&[(controlled(), 0)], &[]));
    assert_eq!(
        advertised(&manager, TARGET).get(&(v4(controlled()), 0)),
        Some(&ip(SOURCE))
    );
}

/// `per_client_best` explain with one candidate conditionally suppressed and
/// the other denied by export policy keeps both causes: the conditional rung
/// and a terminal outcome that does not blame export policy for everything.
#[tokio::test(start_paused = true)]
async fn per_client_best_explain_keeps_both_causes_when_nothing_wins() {
    let mut manager = manager_with(install_set(
        definition(tagged_predicate(), ConditionalAdvertiseIf::Present),
        &[TARGET],
    ));
    announce(
        &mut manager,
        SOURCE,
        vec![route(controlled(), SOURCE, 200, true)],
    );
    announce(
        &mut manager,
        SOURCE2,
        vec![route(controlled(), SOURCE2, 100, false)],
    );
    let mut rx = peer_up(
        &mut manager,
        TARGET,
        Shape {
            per_client_best: true,
            ..Shape::default()
        },
    );
    drain(&mut rx);
    // The export chain permits only tagged routes: pending suppresses the
    // tagged candidate, and the chain denies the untagged one.
    let (reply, _result) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPolicy {
        expected_registration: None,
        peer: ip(TARGET),
        export_policy: Some(tagged_predicate()),
        reply,
    });
    resync(&mut manager);
    let _ = drain(&mut rx);
    assert!(!has(&manager, TARGET, controlled()));

    let explanation = explain(&mut manager, TARGET, controlled());
    assert_eq!(explanation.decision, ExplainDecision::Deny);
    assert_eq!(
        conditional_step(&explanation).code,
        "conditional_advertisement_suppressed"
    );
    let terminal = explanation
        .gates
        .iter()
        .find(|step| step.code == "per_client_all_denied")
        .expect("terminal per-client outcome");
    assert!(
        terminal
            .detail
            .contains("1 suppressed by conditional advertisement, 1 denied by export policy"),
        "{}",
        terminal.detail
    );
}

/// The gate runs after RFC 4456: it never makes a route reflectable, and a
/// reflected route toward a client is gated like any other.
#[tokio::test(start_paused = true)]
async fn route_reflection_rules_run_before_the_gate() {
    let mut manager = RibManager::new(
        mpsc::channel(8).1,
        dummy_query_rx(),
        None,
        Some(Ipv4Addr::new(10, 255, 255, 255)),
        BgpMetrics::new(),
    )
    .with_conditional_advertisements(install_set(
        definition(prefix_predicate(), ConditionalAdvertiseIf::Present),
        &[TARGET, BYSTANDER],
    ));
    let ibgp = Shape {
        ibgp: true,
        ..Shape::default()
    };
    let mut source_rx = peer_up(&mut manager, SOURCE, ibgp);
    let mut client = peer_up(
        &mut manager,
        TARGET,
        Shape {
            ibgp: true,
            rr_client: true,
            ..Shape::default()
        },
    );
    let mut non_client = peer_up(&mut manager, BYSTANDER, ibgp);
    let mut ibgp_route = route(controlled(), SOURCE, 100, false);
    ibgp_route.origin_type = crate::route::RouteOrigin::Ibgp;
    let mut ibgp_condition = route(condition(), SOURCE, 100, false);
    ibgp_condition.origin_type = crate::route::RouteOrigin::Ibgp;
    announce(&mut manager, SOURCE, vec![ibgp_route, ibgp_condition]);
    let _ = (
        drain(&mut source_rx),
        drain(&mut client),
        drain(&mut non_client),
    );

    // Pending suppresses toward the client; non-client to non-client is
    // stopped first by reflection, exactly as without the attachment.
    assert!(!has(&manager, TARGET, controlled()));
    assert_eq!(
        first_stop(&explain(&mut manager, TARGET, controlled())),
        Some("conditional_advertisement_suppressed")
    );
    assert_eq!(
        first_stop(&explain(&mut manager, BYSTANDER, controlled())),
        Some("rr_non_client_to_non_client")
    );

    elapse(&mut manager, SETTLE).await;
    assert_eq!(drain(&mut client), wire(&[(controlled(), 0)], &[]));
    assert_eq!(
        drain(&mut non_client),
        Wire::default(),
        "advertising does not make a route reflectable"
    );
}

/// For every unicast body, a route an earlier gate stops reports the same
/// first denial, live and in both explain paths, whether or not an active
/// suppression would also stop it.
#[tokio::test(start_paused = true)]
async fn first_denial_is_unchanged_in_every_body() {
    let shapes = [
        ("single_best", Shape::default()),
        (
            "add_path",
            Shape {
                add_path: true,
                ..Shape::default()
            },
        ),
        (
            "per_client_best",
            Shape {
                per_client_best: true,
                ..Shape::default()
            },
        ),
    ];
    for (label, shape) in shapes {
        let mut outcomes = Vec::new();
        for attached in [false, true] {
            let peers: &[Ipv4Addr] = if attached { &[TARGET] } else { &[] };
            let mut manager = manager_with(install_set(
                definition(prefix_predicate(), ConditionalAdvertiseIf::Present),
                peers,
            ));
            let mut no_advertise = route(controlled(), SOURCE, 100, false);
            AttrSet::edit(&mut no_advertise.attributes, |attrs| {
                attrs.push(PathAttribute::Communities(vec![
                    rustbgpd_wire::COMMUNITY_NO_ADVERTISE,
                ]));
            });
            announce(&mut manager, SOURCE, vec![no_advertise]);
            let mut rx = peer_up(&mut manager, TARGET, shape);
            let live = drain(&mut rx);
            let explanation = explain(&mut manager, TARGET, controlled());
            assert!(
                !explanation
                    .gates
                    .iter()
                    .any(|step| step.code.starts_with("conditional_advertisement_")),
                "{label}: the gate ran ahead of an earlier stop"
            );
            outcomes.push((
                live,
                advertised(&manager, TARGET),
                explanation.decision,
                first_stop(&explanation),
                manager
                    .export_policy_counters
                    .get(&ip(TARGET))
                    .map(crate::update::ExportPolicyCounters::snapshot),
            ));
        }
        assert_eq!(outcomes[0], outcomes[1], "{label}: first denial changed");
        assert!(
            outcomes[0].3.is_some(),
            "{label}: an earlier gate must stop the route"
        );
    }
}

/// An `advertise_policy` evaluation error while suppressing fails closed
/// with its own explain code; a clean rejection reaches the export chain.
#[tokio::test(start_paused = true)]
async fn evaluation_error_fails_closed_and_differs_from_a_clean_reject() {
    let mut manager = manager_with(install_set(
        definition(med_predicate(), ConditionalAdvertiseIf::Present),
        &[TARGET],
    ));
    let med = |prefix, value| {
        let mut route = route(prefix, SOURCE, 100, false);
        AttrSet::edit(&mut route.attributes, |attrs| {
            attrs.push(PathAttribute::Med(value));
        });
        route
    };
    // The controlled route's AS_SET-only path has no origin AS.
    let mut set_only = med(controlled(), 5);
    AttrSet::edit(&mut set_only.attributes, |attrs| {
        for attr in attrs.iter_mut() {
            if let PathAttribute::AsPath(path) = attr {
                *path = AsPath {
                    segments: vec![AsPathSegment::AsSet(vec![65100, 65101])],
                };
            }
        }
    });
    announce(&mut manager, SOURCE, vec![set_only, med(other(), 5)]);
    let mut rx = peer_up(&mut manager, TARGET, Shape::default());
    assert_eq!(drain(&mut rx), wire(&[(other(), 0)], &[]));

    let error = explain(&mut manager, TARGET, controlled());
    assert_eq!(error.decision, ExplainDecision::Deny);
    let step = conditional_step(&error);
    assert_eq!(step.code, "conditional_advertisement_eval_error");
    assert!(
        step.detail.contains(
            "advertise_policy guard failed in term t3 (evaluation error); failing closed"
        ),
        "{}",
        step.detail
    );
    let clean = explain(&mut manager, TARGET, other());
    assert_eq!(clean.decision, ExplainDecision::Advertise);
    let step = conditional_step(&clean);
    assert_eq!(step.code, "conditional_advertisement");
    assert_eq!(
        step.verdict,
        crate::update::ExportGateVerdict::NotApplicable
    );
    assert_eq!(
        step.detail,
        "route not selected by any attached advertise policy"
    );
}

/// An `advertise_policy` guard whose operand is missing is a clean reject,
/// not a fail-closed error: an `AS_SET`-only route has no origin AS, so it
/// reaches the export chain.
#[tokio::test(start_paused = true)]
async fn a_missing_operand_in_the_advertise_policy_is_a_clean_reject() {
    let predicate = rpol(
        "policy guard { term t { if route.origin-as >= 65100 && route.origin-as <= 65100 { accept } } term rest { reject } }",
        "guard",
    );
    let mut manager = manager_with(install_set(
        definition(predicate, ConditionalAdvertiseIf::Present),
        &[TARGET],
    ));
    let mut set_only = route(controlled(), SOURCE, 100, false);
    AttrSet::edit(&mut set_only.attributes, |attrs| {
        for attr in attrs.iter_mut() {
            if let PathAttribute::AsPath(path) = attr {
                *path = AsPath {
                    segments: vec![AsPathSegment::AsSet(vec![65100, 65101])],
                };
            }
        }
    });
    announce(&mut manager, SOURCE, vec![set_only]);
    let mut rx = peer_up(&mut manager, TARGET, Shape::default());
    assert_eq!(drain(&mut rx), wire(&[(controlled(), 0)], &[]));

    let explained = explain(&mut manager, TARGET, controlled());
    assert_eq!(explained.decision, ExplainDecision::Advertise);
    let step = conditional_step(&explained);
    assert_eq!(step.code, "conditional_advertisement");
    assert_eq!(
        step.verdict,
        crate::update::ExportGateVerdict::NotApplicable
    );
}

const PRIOR: &str = "private prior gate";

fn pair(
    manager: &mut RibManager,
    old: &ConditionalAdvertisement,
    mut next: ConditionalAdvertisementSet,
) -> crate::ConditionalAdvertisementCapture {
    let mut copy = old.clone();
    copy.retiring = true;
    copy.name = Arc::from(PRIOR);
    for names in next.attachments.values_mut() {
        names.push(Arc::clone(&copy.name));
    }
    let aliases = BTreeMap::from([(Arc::clone(&old.name), Arc::clone(&copy.name))]);
    next.definitions.push(copy);
    manager.install_paired_conditional_advertisements(next, &[], &aliases)
}

#[tokio::test(start_paused = true)]
async fn paired_gate_tracks_the_candidate_timer_but_keeps_the_prior_decision() {
    let old = definition(prefix_predicate(), ConditionalAdvertiseIf::Present);
    for commit in [false, true] {
        let mut manager = manager_with(install_set(old.clone(), &[TARGET]));
        announce(
            &mut manager,
            SOURCE,
            vec![route(controlled(), SOURCE, 100, false)],
        );
        elapse(&mut manager, SETTLE).await;
        let mut rx = peer_up(&mut manager, TARGET, Shape::default());
        assert_eq!(drain(&mut rx), Wire::default());
        let mut edited = old.clone();
        edited.settle_time = SETTLE * 2;
        let next = install_set(edited, &[TARGET]);
        let prior = pair(&mut manager, &old, next.clone());
        announce(
            &mut manager,
            SOURCE,
            vec![route(condition(), SOURCE, 100, false)],
        );
        elapse(&mut manager, SETTLE).await;
        assert_eq!(
            manager.conditional_advertisement_status()[0].applied,
            "suppress"
        );
        elapse(&mut manager, SETTLE).await;
        let status = manager.conditional_advertisement_status();
        assert_eq!(status.len(), 1);
        assert_eq!((&*status[0].name, status[0].applied), (NAME, "advertise"));
        assert_eq!(drain(&mut rx), wire(&[(condition(), 0)], &[]));
        let explanation = explain(&mut manager, TARGET, controlled());
        let step = conditional_step(&explanation);
        assert_eq!(step.verdict, crate::update::ExportGateVerdict::Stop);
        assert!(!step.detail.contains(PRIOR));
        assert!(!manager.metrics.registry().gather().iter().any(|family| {
            family.get_metric().iter().any(|metric| {
                metric
                    .get_label()
                    .iter()
                    .any(|label| label.value() == PRIOR)
            })
        }));
        if commit {
            manager.handle_install_conditional_advertisements(next, &[]);
        } else {
            manager.handle_restore_conditional_advertisements(prior);
        }
        resync(&mut manager);
        assert_eq!(has(&manager, TARGET, controlled()), commit);
        if !commit {
            elapse(&mut manager, SETTLE).await;
        }
        assert_eq!(drain(&mut rx), wire(&[(controlled(), 0)], &[]));
    }
}

#[tokio::test(start_paused = true)]
async fn unchanged_decision_keeps_the_route_and_costs_one_resync() {
    use super::grouped_move_work::measured;
    let old = definition(prefix_predicate(), ConditionalAdvertiseIf::Absent);
    for size in [8u8, 32] {
        let peers: Vec<_> = (1..=size).map(|n| Ipv4Addr::new(192, 0, 2, n)).collect();
        let mut edited = old.clone();
        edited.settle_time = SETTLE * 2;
        let next = install_set(edited, &peers);
        let run = async |paired| {
            let mut manager = manager_with(install_set(old.clone(), &peers));
            let mut routes = vec![route(controlled(), SOURCE, 100, false)];
            routes.extend((0..64).map(|n| {
                route(
                    Ipv4Prefix::new(Ipv4Addr::new(10, 1, n, 0), 24),
                    SOURCE,
                    100,
                    false,
                )
            }));
            announce(&mut manager, SOURCE, routes);
            elapse(&mut manager, SETTLE).await;
            let mut receivers: Vec<_> = peers
                .iter()
                .map(|&p| peer_up(&mut manager, p, Shape::default()))
                .collect();
            for rx in &mut receivers {
                assert_eq!(drain(rx).announced.len(), 65);
            }
            let ((), work) = measured(|| {
                if paired {
                    pair(&mut manager, &old, next.clone());
                    resync(&mut manager);
                    // The old decision must actually permit a fresh evaluation.
                    assert_eq!(
                        explain(&mut manager, peers[0], controlled()).decision,
                        ExplainDecision::Advertise
                    );
                }
                manager.handle_install_conditional_advertisements(next.clone(), &[]);
                resync(&mut manager);
            });
            for rx in &mut receivers {
                assert_eq!(
                    drain(rx),
                    Wire::default(),
                    "no flap on an unchanged decision"
                );
            }
            work.total("resync winner rows")
        };
        let direct = run(false).await;
        let paired = run(true).await;
        assert_eq!(direct, usize::from(size) * 65);
        assert_eq!(paired, direct, "winner visits at K={size}");
    }
}

/// Explain reports the suppression with the definition, condition, and
/// state; the pass names the advertising definition.
#[tokio::test(start_paused = true)]
async fn explain_names_the_definition_condition_and_state() {
    let mut manager = manager_with(install_set(
        definition(prefix_predicate(), ConditionalAdvertiseIf::Absent),
        &[TARGET],
    ));
    announce(
        &mut manager,
        SOURCE,
        vec![
            route(controlled(), SOURCE, 100, false),
            route(condition(), SOURCE, 100, false),
        ],
    );
    let _rx = peer_up(&mut manager, TARGET, Shape::default());
    let _bystander = peer_up(&mut manager, BYSTANDER, Shape::default());

    assert_eq!(
        conditional_step(&explain(&mut manager, TARGET, controlled())).detail,
        "suppressed by conditional advertisement backup: pending initial evaluation; \
         observed present for 0s, applies after settle_time 5s"
    );
    elapse(&mut manager, SETTLE).await;
    let step = conditional_step(&explain(&mut manager, TARGET, controlled())).clone();
    assert_eq!(step.code, "conditional_advertisement_suppressed");
    assert_eq!(
        step.detail,
        "suppressed by conditional advertisement backup: condition prefix 198.51.100.1/32 \
         present (advertise if absent)"
    );
    withdraw(&mut manager, SOURCE, condition());
    // Settle window: the suppression stands, but nothing is present now.
    assert_eq!(
        conditional_step(&explain(&mut manager, TARGET, controlled())).detail,
        "suppressed by conditional advertisement backup: condition present when last \
         applied (advertise if absent); observed absent for 0s, applies after settle_time 5s"
    );
    elapse(&mut manager, SETTLE).await;
    let step = conditional_step(&explain(&mut manager, TARGET, controlled())).clone();
    assert_eq!(step.verdict, crate::update::ExportGateVerdict::Pass);
    assert_eq!(
        step.detail,
        "conditional advertisement backup permits: condition prefix 198.51.100.1/32 absent \
         (advertise if absent)"
    );
    announce(
        &mut manager,
        SOURCE,
        vec![route(condition(), SOURCE, 100, false)],
    );
    assert_eq!(
        conditional_step(&explain(&mut manager, TARGET, controlled())).detail,
        "conditional advertisement backup permits: condition prefix 198.51.100.1/32 absent \
         when last applied (advertise if absent); observed present for 0s, applies after \
         settle_time 5s"
    );
    let unattached = explain(&mut manager, BYSTANDER, controlled());
    assert_eq!(
        conditional_step(&unattached).detail,
        "no conditional advertisement attached"
    );
}

fn live_hits(
    chain: &PolicyChain,
) -> (
    u64,
    u64,
    Option<rustbgpd_policy::EvalError>,
    Vec<rustbgpd_policy::TermHitRow>,
) {
    let hits = chain.hit_counters();
    (
        hits.evals(),
        hits.eval_errors(),
        hits.last_error(),
        hits.term_hit_rows(),
    )
}

/// Explain renders the condition-policy error recorded with the unknown
/// observation, even after an unobserved dataset publication swaps its input;
/// it never re-evaluates the condition policy.
#[tokio::test(start_paused = true)]
async fn explain_keeps_the_observed_condition_error_across_a_dataset_refresh() {
    let handle = Arc::new(DatasetHandle::new(
        "allowed",
        DatasetKind::Prefix,
        data(Some(condition())),
    ));
    let condition_policy = condition_dataset_guard(&handle);
    let counters = condition_policy.share();
    let mut set = install_set(
        definition(prefix_predicate(), ConditionalAdvertiseIf::Present),
        &[TARGET],
    );
    set.definitions[0].condition_policy = Some(condition_policy);
    let mut manager = manager_with(set);

    let mut failing = make_route(condition(), SOURCE);
    AttrSet::edit(&mut failing.attributes, |attrs| {
        attrs.push(PathAttribute::Med(u32::MAX));
    });
    announce(
        &mut manager,
        SOURCE,
        vec![route(controlled(), SOURCE, 100, false), failing],
    );
    let _target = peer_up(&mut manager, TARGET, Shape::default());
    assert_eq!(
        manager.conditional_advertisement_status()[0].observed,
        "unknown"
    );

    let before_hits = live_hits(&counters);
    let before = conditional_step(&explain(&mut manager, TARGET, controlled()))
        .detail
        .clone();
    assert!(
        before.contains("condition unknown: condition_policy guard failed in term "),
        "{before}"
    );
    assert_eq!(
        live_hits(&counters),
        before_hits,
        "explain must not evaluate the condition policy"
    );

    handle.refresh(data(None));
    assert_eq!(
        manager.conditional_advertisement_status()[0].observed,
        "unknown",
        "the publication alone does not re-observe the condition"
    );
    let after = conditional_step(&explain(&mut manager, TARGET, controlled()))
        .detail
        .clone();
    assert_eq!(
        after, before,
        "explain keeps the recorded condition-policy error"
    );
    assert_eq!(
        live_hits(&counters),
        before_hits,
        "explain must not evaluate the condition policy after a dataset refresh"
    );
}

/// Explain never evaluates a condition policy to render a known observed
/// state, even when another in-range entry is unknown.
#[tokio::test(start_paused = true)]
async fn explain_does_not_evaluate_the_condition_policy_for_a_known_state() {
    let condition_policy = rpol(
        "policy guard { term t { if route.med == 0 { accept } if route.med == 4294967295 { set med route.origin-as } } term rest { reject } }",
        "guard",
    );
    let counters = condition_policy.share();
    let mut set = install_set(
        definition(prefix_predicate(), ConditionalAdvertiseIf::Present),
        &[TARGET],
    );
    set.definitions[0].condition_prefixes = [condition(), other()]
        .map(|p| PrefixSetEntry::exact(v4(p)))
        .to_vec();
    set.definitions[0].condition_policy = Some(condition_policy);
    let mut manager = manager_with(set);

    let med_route = |prefix, med| {
        let mut route = make_route(prefix, SOURCE);
        AttrSet::edit(&mut route.attributes, |attrs| {
            attrs.push(PathAttribute::Med(med));
        });
        route
    };
    announce(
        &mut manager,
        SOURCE,
        vec![
            route(controlled(), SOURCE, 100, false),
            med_route(condition(), u32::MAX),
            med_route(other(), 0),
        ],
    );
    let _target = peer_up(&mut manager, TARGET, Shape::default());
    {
        let statuses = manager.conditional_advertisement_status();
        let status = &statuses[0];
        assert_eq!(status.observed, "present");
        let verdicts: Vec<_> = status
            .conditions
            .iter()
            .map(|condition| condition.state)
            .collect();
        assert_eq!(verdicts, ["unknown", "present"]);
    }

    let before_hits = live_hits(&counters);
    let explained = explain(&mut manager, TARGET, controlled());
    let step = conditional_step(&explained);
    assert!(
        step.detail.contains("pending initial evaluation"),
        "{}",
        step.detail
    );
    assert!(
        !step.detail.contains("condition unknown"),
        "{}",
        step.detail
    );
    assert_eq!(
        live_hits(&counters),
        before_hits,
        "a known observed state must not evaluate the unknown entry's policy"
    );

    // The earlier prefix now fails too. Withdrawing it must not quote its
    // error for the remaining prefix or reevaluate that prefix on a read.
    announce(&mut manager, SOURCE, vec![med_route(other(), u32::MAX)]);
    withdraw(&mut manager, SOURCE, other());
    let before_hits = live_hits(&counters);
    let explained = explain(&mut manager, TARGET, controlled());
    let detail = &conditional_step(&explained).detail;
    assert!(
        detail.contains("condition unknown: condition_policy evaluation failed; holding"),
        "{detail}"
    );
    assert_eq!(live_hits(&counters), before_hits);
}

/// An attached peer takes the per-peer path with the visible
/// `conditional_advertisement` reason; detaching restores grouping.
#[tokio::test(start_paused = true)]
async fn attachment_selects_the_fallback_reason_and_detach_regroups() {
    let mut manager = manager_with(install_set(
        definition(prefix_predicate(), ConditionalAdvertiseIf::Present),
        &[TARGET],
    ));
    let _target = peer_up(&mut manager, TARGET, Shape::default());
    let _bystander = peer_up(&mut manager, BYSTANDER, Shape::default());
    let label = |manager: &RibManager, peer| manager.update_groups.members[&ip(peer)].label();
    assert_eq!(label(&manager, TARGET), "conditional_advertisement");
    assert!(label(&manager, BYSTANDER).starts_with("group:"));

    let _ = manager
        .handle_install_conditional_advertisements(ConditionalAdvertisementSet::default(), &[]);
    assert_eq!(label(&manager, TARGET), label(&manager, BYSTANDER));

    let _ = manager.handle_install_conditional_advertisements(
        install_set(
            definition(prefix_predicate(), ConditionalAdvertiseIf::Present),
            &[TARGET],
        ),
        &[],
    );
    assert_eq!(label(&manager, TARGET), "conditional_advertisement");
}

/// Reinstalling identical content keeps the tracker state and resyncs
/// nothing; changed content is evaluated immediately and resyncs.
#[tokio::test(start_paused = true)]
async fn reload_content_identity() {
    let installed = || {
        install_set(
            definition(prefix_predicate(), ConditionalAdvertiseIf::Present),
            &[TARGET],
        )
    };
    let mut manager = manager_with(installed());
    announce(
        &mut manager,
        SOURCE,
        vec![
            route(controlled(), SOURCE, 100, false),
            route(condition(), SOURCE, 100, false),
        ],
    );
    let mut rx = peer_up(&mut manager, TARGET, Shape::default());
    elapse(&mut manager, SETTLE).await;
    let _ = drain(&mut rx);
    withdraw(&mut manager, SOURCE, condition());
    let _ = drain(&mut rx);
    let deadline = manager.next_conditional_advertisement_deadline();
    assert!(deadline.is_some(), "absent observation is settling");

    let _ = manager.handle_install_conditional_advertisements(installed(), &[]);
    assert!(
        manager.dirty_peers.is_empty(),
        "identical content resyncs nothing"
    );
    assert_eq!(manager.next_conditional_advertisement_deadline(), deadline);
    resync(&mut manager);
    assert_eq!(drain(&mut rx), Wire::default());

    // A changed advertise mode applies at once: absent now advertises.
    let _ = manager.handle_install_conditional_advertisements(
        install_set(
            definition(prefix_predicate(), ConditionalAdvertiseIf::Absent),
            &[TARGET],
        ),
        &[],
    );
    assert!(manager.dirty_peers.contains(&ip(TARGET)));
    assert_eq!(manager.next_conditional_advertisement_deadline(), None);
    resync(&mut manager);
    assert_eq!(
        drain(&mut rx),
        Wire::default(),
        "still advertised under the new definition"
    );
    assert!(has(&manager, TARGET, controlled()));
}

/// Compensation during an active settle window reinstates the prior
/// applied state, its deadline, and its wire effect without re-evaluating.
#[tokio::test(start_paused = true)]
async fn restore_during_a_settle_window_reinstates_state_and_wire() {
    let mut manager = manager_with(install_set(
        definition(prefix_predicate(), ConditionalAdvertiseIf::Present),
        &[TARGET],
    ));
    announce(
        &mut manager,
        SOURCE,
        vec![
            route(controlled(), SOURCE, 100, false),
            route(condition(), SOURCE, 100, false),
        ],
    );
    let mut rx = peer_up(&mut manager, TARGET, Shape::default());
    drain(&mut rx);
    elapse(&mut manager, SETTLE).await;
    withdraw(&mut manager, SOURCE, condition());
    let _ = drain(&mut rx);
    advance(Duration::from_secs(2)).await;
    let deadline = manager.next_conditional_advertisement_deadline();

    // A failed generation detaches the peer, then compensates. The session
    // sends each resync before the next.
    let capture = manager
        .handle_install_conditional_advertisements(ConditionalAdvertisementSet::default(), &[]);
    resync(&mut manager);
    let mut withdrawn = drain(&mut rx).withdrawn;
    assert_eq!(manager.next_conditional_advertisement_deadline(), None);
    manager.handle_restore_conditional_advertisements(capture);
    resync(&mut manager);
    withdrawn.extend(drain(&mut rx).withdrawn);
    assert_eq!(
        manager.next_conditional_advertisement_deadline(),
        deadline,
        "restored, not re-evaluated: the original settle deadline stands"
    );
    assert!(
        has(&manager, TARGET, controlled()),
        "prior applied advertise state restored"
    );
    assert_eq!(
        manager.update_groups.members[&ip(TARGET)].label(),
        "conditional_advertisement"
    );

    elapse(&mut manager, Duration::from_secs(3)).await;
    withdrawn.extend(drain(&mut rx).withdrawn);
    assert_eq!(withdrawn, BTreeSet::from([(v4(controlled()), 0)]));
}

pub(super) fn data(prefix: Option<Ipv4Prefix>) -> DatasetData {
    DatasetData::Prefix(PrefixSet::new(
        prefix.map(|prefix| PrefixSetEntry::exact(v4(prefix))),
    ))
}

fn condition_dataset_guard(handle: &Arc<DatasetHandle>) -> PolicyChain {
    let mut bindings = DatasetBindings::new();
    bindings.insert(Arc::clone(handle));
    let compiled = RpolFile::parse(
        "dataset prefix-set allowed\n\
         policy guard { term t { if route.prefix in allowed && route.med == 4294967295 { set med route.origin-as } } term rest { reject } }",
    )
    .expect("clean rpol")
    .compile_policy_bound("guard", &[], &mut SetStore::new(), &bindings)
    .expect("bound compilation")
    .expect("policy exists");
    PolicyChain::from_named(vec![rustbgpd_policy::NamedPolicy::from_rpol(
        "guard".to_string(),
        Arc::new(compiled),
    )])
}

pub(super) fn dataset_chain(name: &str, handle: &Arc<DatasetHandle>, rule: &str) -> PolicyChain {
    let mut bindings = DatasetBindings::new();
    bindings.insert(Arc::clone(handle));
    let compiled = RpolFile::parse(&format!(
        "dataset prefix-set {name}\npolicy p {{ term t {{ if route.prefix in {name}{rule} }} }}"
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

// The old second predicate and the new first predicate each stop the route.
// Neither live export nor explain may combine the two passing halves.
#[tokio::test(start_paused = true)]
async fn publication_between_export_walks_cannot_open_a_route() {
    for shape in [
        Shape::default(),
        Shape {
            add_path: true,
            ..Shape::default()
        },
        Shape {
            per_client_best: true,
            ..Shape::default()
        },
        Shape {
            ibgp: true,
            rr_client: true,
            vantage: Some(Ipv4Addr::new(10, 0, 1, 3).into()),
            ..Shape::default()
        },
    ] {
        for two_gates in [false, true] {
            interleaved_export(shape, two_gates);
        }
    }
}

fn dataset_receiver(
    shape: Shape,
    two_gates: bool,
    first: &Arc<DatasetHandle>,
    second: &Arc<DatasetHandle>,
) -> (RibManager, mpsc::Receiver<OutboundRouteUpdate>) {
    let gate = |name, handle| {
        definition(
            dataset_chain(name, handle, " { accept } reject"),
            ConditionalAdvertiseIf::Present,
        )
    };
    let mut set = install_set(gate("first", first), &[TARGET]);
    let export = if two_gates {
        let mut next = gate("second", second);
        next.name = Arc::from("other-gate");
        set.attachments
            .values_mut()
            .next()
            .unwrap()
            .push(Arc::clone(&next.name));
        set.definitions.push(next);
        None
    } else {
        Some(dataset_chain("second", second, " { reject } accept"))
    };
    let mut manager = manager_with(set);
    if shape.vantage.is_some() {
        register_test_peer(&mut manager, ip(BYSTANDER), 0);
        manager.handle_bgpls_routes_received(
            ip(BYSTANDER),
            crate::orr::fixtures::square_topology(BYSTANDER),
            vec![],
        );
    }
    let rx = peer_up_with_policy(&mut manager, TARGET, shape, export);
    if let Some(vantage) = shape.vantage {
        assert!(
            manager.orr.spf.contains_key(&vantage),
            "must take the ORR path"
        );
    }
    (manager, rx)
}

fn move_prefix(from: Arc<DatasetHandle>, to: Arc<DatasetHandle>) {
    let changes = [(from, data(None)), (to, data(Some(controlled())))];
    assert_eq!(DatasetHandle::refresh_batch(changes).count(), 2);
}

fn interleaved_export(shape: Shape, two_gates: bool) {
    use crate::manager::conditional_advertisement::AFTER_ADVERTISE_POLICY;
    let first = Arc::new(DatasetHandle::new("first", DatasetKind::Prefix, data(None)));
    let second = Arc::new(DatasetHandle::new(
        "second",
        DatasetKind::Prefix,
        data(Some(controlled())),
    ));
    let (mut manager, mut rx) = dataset_receiver(shape, two_gates, &first, &second);
    let publish = || {
        let first = Arc::clone(&first);
        let second = Arc::clone(&second);
        AFTER_ADVERTISE_POLICY.set(Some(Box::new(move || move_prefix(second, first))));
    };
    publish();
    announce(
        &mut manager,
        SOURCE,
        vec![route(controlled(), SOURCE, 100, false)],
    );
    assert!(AFTER_ADVERTISE_POLICY.take().is_none());
    assert_eq!(
        drain(&mut rx),
        Wire::default(),
        "mixed decision, two gates: {two_gates}"
    );
    assert!(!has(&manager, TARGET, controlled()));

    let reset = || {
        move_prefix(Arc::clone(&first), Arc::clone(&second));
        publish();
    };
    reset();
    assert_eq!(
        explain(&mut manager, TARGET, controlled()).decision,
        ExplainDecision::Deny
    );
    assert!(AFTER_ADVERTISE_POLICY.take().is_none());
    if shape.add_path {
        // Best-path explain reports ranks on siblings, not the best.
        announce(
            &mut manager,
            SOURCE2,
            vec![route(controlled(), SOURCE2, 50, false)],
        );
        reset();
        let evals = |manager: &RibManager| {
            manager
                .export_policy_for(ip(TARGET))
                .map(|chain| chain.hit_counters().evals())
        };
        let before = evals(&manager);
        let (ranks, _) = explain_ranks_and_adj_rib_out(&mut manager, ip(TARGET), v4(controlled()));
        assert_eq!(evals(&manager), before);
        assert!(AFTER_ADVERTISE_POLICY.take().is_none());
        assert!(ranks.is_empty(), "{ranks:?}");
    }
    // A later decision sees fresh contents. Removing both stops must permit.
    first.refresh(data(None)).unwrap();
    announce(
        &mut manager,
        SOURCE,
        vec![route(controlled(), SOURCE, 200, false)],
    );
    assert!(has(&manager, TARGET, controlled()));
    assert_eq!(
        explain(&mut manager, TARGET, controlled()).decision,
        ExplainDecision::Advertise
    );
    if shape.add_path {
        let (ranks, held) =
            explain_ranks_and_adj_rib_out(&mut manager, ip(TARGET), v4(controlled()));
        assert!(held.contains_key(&ip(SOURCE2)));
        assert_eq!(ranks, held);
    }
}

/// An advertising definition skips evaluation but still occupies its slot.
/// Publish after the first candidate: a missing slot makes the second gate
/// fall back to a fresh walk and leaks the other candidate, in either order.
#[tokio::test(start_paused = true)]
async fn advertising_gate_preserves_the_next_predicates_dataset_pin() {
    use crate::manager::conditional_advertisement::AFTER_ADVERTISE_POLICY;
    let prefixes = [controlled(), other()];
    let blocked = Arc::new(DatasetHandle::new(
        "blocked",
        DatasetKind::Prefix,
        DatasetData::Prefix(PrefixSet::new(
            prefixes.map(|p| PrefixSetEntry::exact(v4(p))),
        )),
    ));
    let mut set = install_set(
        definition(prefix_predicate(), ConditionalAdvertiseIf::Absent),
        &[TARGET],
    );
    let mut second = definition(
        dataset_chain("blocked", &blocked, " { accept } reject"),
        ConditionalAdvertiseIf::Present,
    );
    second.name = Arc::from("second");
    set.attachments
        .values_mut()
        .next()
        .unwrap()
        .push(Arc::clone(&second.name));
    set.definitions.push(second);
    let mut manager = manager_with(set);
    elapse(&mut manager, SETTLE).await;
    let mut rx = peer_up(&mut manager, TARGET, Shape::default());
    AFTER_ADVERTISE_POLICY.set(Some(Box::new(move || {
        blocked.refresh(data(None)).unwrap();
    })));
    let routes = |pref| prefixes.map(|p| route(p, SOURCE, pref, false)).into();
    announce(&mut manager, SOURCE, routes(100));
    assert!(AFTER_ADVERTISE_POLICY.take().is_none());
    assert_eq!(drain(&mut rx), Wire::default());
    assert!(prefixes.iter().all(|&p| !has(&manager, TARGET, p)));

    // A new pass sees the empty dataset. The first definition would
    // still suppress controlled() if it had not settled to Advertise.
    announce(&mut manager, SOURCE, routes(200));
    assert_eq!(
        drain(&mut rx),
        wire(&[(controlled(), 0), (other(), 0)], &[])
    );
}

#[tokio::test(start_paused = true)]
async fn conditional_pin_work_skips_unattached_peers() {
    let frames = || {
        super::super::slice_timing::group_work()
            .get("conditional_dataset_frames")
            .copied()
            .unwrap_or_default()
    };
    for k in [8_u8, 32] {
        let peers: Vec<_> = (1..=k).map(|i| Ipv4Addr::new(192, 0, 2, i)).collect();
        let dataset = Arc::new(DatasetHandle::new(
            "blocked",
            DatasetKind::Prefix,
            data(None),
        ));
        for attached in [false, true] {
            let set = install_set(
                definition(
                    dataset_chain("blocked", &dataset, " { accept } reject"),
                    ConditionalAdvertiseIf::Present,
                ),
                if attached { &peers } else { &[] },
            );
            let mut manager = manager_with(set);
            manager.test_force_ungrouped = true;
            let mut outputs: Vec<_> = peers
                .iter()
                .map(|&peer| {
                    let export = dataset_chain("blocked", &dataset, " { reject } accept");
                    peer_up_with_policy(&mut manager, peer, Shape::default(), Some(export))
                })
                .collect();
            let before = frames();
            announce(
                &mut manager,
                SOURCE,
                vec![
                    route(controlled(), SOURCE, 100, false),
                    route(other(), SOURCE, 100, false),
                ],
            );
            assert_eq!(
                frames() - before,
                if attached { 2 * usize::from(k) } else { 0 }
            );
            for (&peer, rx) in peers.iter().zip(&mut outputs) {
                assert_eq!(drain(rx), wire(&[(controlled(), 0), (other(), 0)], &[]));
                let hits = manager.export_policy_for(ip(peer)).unwrap().hit_counters();
                assert_eq!(hits.evals(), 2);
            }
        }
    }
}

/// A dataset swap reaches both predicates: `ReevaluatePeerExportPolicies`
/// re-gates an attached peer's `advertise_policy`, and a re-observation
/// moves a `condition_policy` under the debounce.
#[tokio::test(start_paused = true)]
async fn dataset_swap_reaches_both_predicates() {
    let dataset_policy = |name: &str, handle: &Arc<DatasetHandle>, extra: &str| {
        dataset_chain(name, handle, &format!("{extra} {{ accept }} reject"))
    };
    let advertised_set = Arc::new(DatasetHandle::new(
        "controlled",
        DatasetKind::Prefix,
        data(None),
    ));
    let condition_set = Arc::new(DatasetHandle::new(
        "primary",
        DatasetKind::Prefix,
        data(Some(condition())),
    ));
    let mut definition = definition(
        dataset_policy("controlled", &advertised_set, ""),
        ConditionalAdvertiseIf::Present,
    );
    definition.condition_policy = Some(dataset_policy("primary", &condition_set, ""));
    let mut manager = manager_with(install_set(definition.clone(), &[TARGET]));
    announce(
        &mut manager,
        SOURCE,
        vec![
            route(controlled(), SOURCE, 100, false),
            route(condition(), SOURCE, 100, false),
        ],
    );
    let mut rx = peer_up(&mut manager, TARGET, Shape::default());
    // Pending, but the predicate selects nothing yet: advertised.
    assert!(has(&manager, TARGET, controlled()));
    elapse(&mut manager, SETTLE).await;
    let _ = drain(&mut rx);

    // condition_policy dataset drops the condition: re-observed, debounced.
    condition_set.refresh(data(None));
    manager.handle_reobserve_conditional_advertisement_datasets(&["primary".to_string()], &[]);
    assert!(manager.next_conditional_advertisement_deadline().is_some());
    // advertise_policy dataset now selects the controlled prefix, and the
    // export re-evaluation the peer manager sends for it re-gates.
    advertised_set.refresh(data(Some(controlled())));
    let (reply, _result) = oneshot::channel();
    manager.handle_update(RibUpdate::ReevaluatePeerExportPolicies {
        peers: vec![ip(TARGET)],
        swaps: None,
        reply,
    });
    resync(&mut manager);
    assert!(
        has(&manager, TARGET, controlled()),
        "still advertising until the window closes"
    );
    elapse(&mut manager, SETTLE).await;
    assert_eq!(drain(&mut rx), wire(&[], &[(controlled(), 0)]));

    // Hold a changed definition for publication. Only the last validation
    // page makes the published dataset's matching route valid.
    let mut manager = open_walk();
    definition.condition_policy = Some(dataset_policy(
        "primary",
        &condition_set,
        " && route.rpki == valid",
    ));
    let swapping = ["primary".to_string()];
    manager
        .handle_install_conditional_advertisements(install_set(definition, &[TARGET]), &swapping);
    condition_set.refresh(data(Some(condition())));
    manager.handle_reobserve_conditional_advertisement_datasets(&swapping, &[Arc::from(NAME)]);
    assert_eq!(applied(&manager), "suppress");
    while manager.advance_validation_walk() {}
    assert_eq!(applied(&manager), "advertise");
    assert_eq!(manager.next_conditional_advertisement_deadline(), None);

    // A dataset-only change still takes effect, but unlike the new
    // definition above it owes a full interval after validation finishes.
    manager.handle_update(vrps(condition(), &[65001]));
    assert!(manager.validation_walk.is_some());
    condition_set.refresh(data(None));
    manager.handle_reobserve_conditional_advertisement_datasets(&swapping, &[]);
    while manager.advance_validation_walk() {}
    elapse(&mut manager, JUST_BEFORE_SETTLE).await;
    assert_eq!(applied(&manager), "advertise");
    elapse(&mut manager, Duration::from_millis(1)).await;
    assert_eq!(applied(&manager), "suppress");
}

/// The actor's own run loop: the settle timer fires, the transition marks
/// the peer dirty, and the bounded resync tick withdraws on the wire.
#[tokio::test(start_paused = true)]
async fn run_loop_withdraws_after_the_settle_window() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_conditional_advertisements(install_set(
            definition(prefix_predicate(), ConditionalAdvertiseIf::Present),
            &[TARGET],
        ));
    let handle = tokio::spawn(manager.run());
    let send = |update| {
        let tx = tx.clone();
        async move { tx.send(update).await.unwrap() }
    };
    send(registering_peer_up(ip(SOURCE), 0)).await;
    send(RibUpdate::RoutesReceived {
        peer: ip(SOURCE),
        session_id: 0,
        announced: vec![
            route(controlled(), SOURCE, 100, false),
            route(condition(), SOURCE, 100, false),
        ],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await;
    let (outbound_tx, mut out_rx) = mpsc::channel(64);
    send(RibUpdate::PeerUp {
        supersedes: None,
        peer: ip(TARGET),
        session_id: 0,
        peer_asn: 65100,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx,
        export_policy: None,
        sendable_families: ipv4_sendable(),
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: Vec::new(),
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await;
    let started = tokio::time::Instant::now();
    let announced_at = tokio::time::timeout(Duration::from_mins(1), async {
        loop {
            let update = out_rx.recv().await.map(delivered).unwrap();
            if update
                .announce
                .iter()
                .any(|route| route.prefix == v4(controlled()))
            {
                break tokio::time::Instant::now();
            }
        }
    })
    .await
    .expect("the settle timer advertises the controlled route");
    assert!(
        announced_at >= started + SETTLE,
        "advertised only after the window"
    );

    send(RibUpdate::RoutesReceived {
        peer: ip(SOURCE),
        session_id: 0,
        announced: vec![],
        withdrawn: vec![(v4(condition()), 0)],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await;
    let lost = tokio::time::Instant::now();
    let withdrawn_at = tokio::time::timeout(Duration::from_mins(1), async {
        loop {
            let update = out_rx.recv().await.map(delivered).unwrap();
            if update
                .unicast_withdrawals()
                .any(|row| row == &(v4(controlled()), 0))
            {
                break tokio::time::Instant::now();
            }
        }
    })
    .await
    .expect("the settle timer withdraws the controlled route");
    assert!(withdrawn_at >= lost + SETTLE);
    drop(tx);
    handle.await.unwrap();
}

/// A peer that registered before the install that attaches it is regrouped
/// and resynced by that install, so it cannot keep exporting ungated.
#[tokio::test(start_paused = true)]
async fn install_gates_a_peer_registered_before_it() {
    let mut manager = manager_with(ConditionalAdvertisementSet::default());
    announce(
        &mut manager,
        SOURCE,
        vec![route(controlled(), SOURCE, 100, false)],
    );
    let mut rx = peer_up(&mut manager, TARGET, Shape::default());
    let _bystander = peer_up(&mut manager, BYSTANDER, Shape::default());
    assert!(drain(&mut rx).announced.contains(&(v4(controlled()), 0)));

    // Warm install of a changed definition: evaluated at once (absent, so
    // advertise-if-present suppresses) and the attached peer is resynced.
    let _ = manager.handle_install_conditional_advertisements(
        install_set(
            definition(prefix_predicate(), ConditionalAdvertiseIf::Present),
            &[TARGET],
        ),
        &[],
    );
    assert_eq!(
        manager.update_groups.members[&ip(TARGET)].label(),
        "conditional_advertisement"
    );
    resync(&mut manager);
    assert_eq!(drain(&mut rx), wire(&[], &[(controlled(), 0)]));
}

/// Acceptance: two neighbors on one link-local address, on different
/// interfaces, each get only their own conditional advertisements. eth0
/// advertises the controlled route only while condition A is present, eth1
/// only while condition B is present; with A present and B absent, only
/// eth0 exports it. Keyed by address, the two attachments collapse into one.
#[tokio::test(start_paused = true)]
async fn same_address_neighbors_keep_their_own_conditional_attachments() {
    let endpoint =
        |name: &str| crate::PeerEndpoint::new("fe80::1".parse().unwrap(), Some(name), None);
    let (eth0, eth1) = (
        PeerId::allocate(endpoint("eth0")),
        PeerId::allocate(endpoint("eth1")),
    );
    let condition_b = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 2), 32);
    let gated = |name: &str, condition: Ipv4Prefix| ConditionalAdvertisement {
        name: Arc::from(name),
        condition_prefixes: vec![rustbgpd_policy::sets::PrefixSetEntry::exact(v4(condition))],
        ..definition(prefix_predicate(), ConditionalAdvertiseIf::Present)
    };
    let mut manager = manager_with(ConditionalAdvertisementSet {
        definitions: vec![gated("needs_a", condition()), gated("needs_b", condition_b)],
        attachments: [
            (endpoint("eth0"), vec![Arc::from("needs_a")]),
            (endpoint("eth1"), vec![Arc::from("needs_b")]),
        ]
        .into_iter()
        .collect(),
    });
    announce(
        &mut manager,
        SOURCE,
        vec![
            route(controlled(), SOURCE, 100, false),
            route(condition(), SOURCE, 100, false),
        ],
    );
    let mut receivers = [eth0, eth1].map(|peer| {
        let (outbound_tx, outbound_rx) = mpsc::channel(256);
        manager.handle_update(RibUpdate::PeerUp {
            supersedes: None,
            peer,
            session_id: 0,
            peer_asn: 65100,
            peer_router_id: Ipv4Addr::UNSPECIFIED,
            outbound_tx,
            export_policy: None,
            sendable_families: ipv4_sendable(),
            is_ebgp: true,
            route_reflector_client: false,
            sole_neighbor: false,
            orr_vantage: None,
            per_client_best: false,
            interpret_rfc1997: true,
            add_path_send_families: Vec::new(),
            negotiated_orf_recv: Vec::new(),
            negotiated_llgr_families: Vec::new(),
        });
        outbound_rx
    });
    // The sessions send their initial dumps before the settle timer fires.
    let initial = receivers.each_mut().map(drain);
    assert!(
        !initial[1].announced.contains(&(v4(controlled()), 0)),
        "eth1's initial dump does not export it"
    );
    elapse(&mut manager, SETTLE).await;
    let exported = |rx: &mut mpsc::Receiver<OutboundRouteUpdate>| {
        drain(rx).announced.contains(&(v4(controlled()), 0))
    };
    assert!(exported(&mut receivers[0]), "eth0's condition is present");
    assert!(!exported(&mut receivers[1]), "eth1's condition is absent");
    let advertises = |peer: PeerId| {
        manager.adj_ribs_out[&peer]
            .iter()
            .any(|route| route.prefix == v4(controlled()))
    };
    assert!(advertises(eth0) && !advertises(eth1));
    assert!(eth0.release() && eth1.release());
}

/// A zero-settle condition that applies during a clean pass's preparation
/// dirties its attached peer there; that pass's resync and shared cleanup
/// run under owners inside an executor handoff.
#[tokio::test(start_paused = true)]
async fn peer_dirtied_by_condition_during_preparation_owns_cleanup() {
    let mut zero_settle = definition(prefix_predicate(), ConditionalAdvertiseIf::Present);
    zero_settle.settle_time = Duration::ZERO;
    let mut manager = manager_with(install_set(zero_settle, &[TARGET]));
    announce(
        &mut manager,
        SOURCE,
        vec![
            route(controlled(), SOURCE, 100, false),
            route(other(), SOURCE, 100, false),
        ],
    );
    let mut rx = peer_up(&mut manager, TARGET, Shape::default());
    drain(&mut rx);
    assert!(!has(&manager, TARGET, controlled()));
    assert!(manager.dirty_peers.is_empty());
    manager.replacement_readiness_receipts.clear();
    let observed = owned_checkpoints(&mut manager, |manager| {
        announce(
            manager,
            SOURCE,
            vec![route(condition(), SOURCE, 100, false)],
        );
    });
    assert_owned_inside_handoff("condition-dirtied pass", &observed, "terminal_cleanup");
    // The dirty member's resync and the shared cleanup.
    assert_eq!(
        manager.replacement_readiness_receipts.len(),
        2,
        "{observed:?}"
    );
    assert!(has(&manager, TARGET, controlled()));
    assert!(manager.dirty_peers.is_empty());
}

/// With a conditional advertisement defined, a condition prefix gates
/// another prefix's export, so a session end that removes the condition's
/// last path is not independent of an UPDATE for the gated prefix. The
/// queue keeps strict arrival order: nothing passes the session end, and
/// the attached receiver's UPDATE stream is that of arrival order.
#[tokio::test(start_paused = true)]
async fn a_defined_conditional_advertisement_keeps_the_queue_in_arrival_order() {
    async fn stream(strict: bool) -> (Vec<Wire>, f64) {
        let (tx, rx) = mpsc::channel(64);
        let mut manager = manager_with(install_set(
            definition(prefix_predicate(), ConditionalAdvertiseIf::Present),
            &[TARGET],
        ));
        manager.rx = rx;
        manager.parked.strict_fifo = strict;
        announce(
            &mut manager,
            SOURCE,
            vec![route(condition(), SOURCE, 100, false)],
        );
        register_test_peer(&mut manager, ip(SOURCE2), 0);
        register_test_peer(&mut manager, ip(BYSTANDER), 0);
        let mut target = peer_up(&mut manager, TARGET, Shape::default());
        elapse(&mut manager, SETTLE).await;
        let mut stream = vec![drain(&mut target)];
        let routes = |source: Ipv4Addr, announced: Vec<Route>| RibUpdate::RoutesReceived {
            peer: ip(source),
            session_id: 0,
            announced,
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        };
        let table = (0..20_u8)
            .map(|n| {
                route(
                    Ipv4Prefix::new(Ipv4Addr::new(172, 16, n, 0), 24),
                    SOURCE2,
                    100,
                    false,
                )
            })
            .collect();
        // A table, the end of the condition's only session, then the
        // controlled prefix from a bystander.
        tx.try_send(routes(SOURCE2, table)).unwrap();
        tx.try_send(RibUpdate::PeerDown {
            peer: ip(SOURCE),
            session_id: 0,
        })
        .unwrap();
        tx.try_send(routes(
            BYSTANDER,
            vec![route(controlled(), BYSTANDER, 100, false)],
        ))
        .unwrap();
        let actor = tokio::spawn(manager.run_actor());
        // Each step of the actor's own handling, as the receiver saw it.
        for _ in 0..8 {
            tokio::time::sleep(Duration::from_millis(500)).await;
            let seen = drain(&mut target);
            if seen != Wire::default() {
                stream.push(seen);
            }
        }
        tokio::time::sleep(SETTLE * 2).await;
        stream.push(drain(&mut target));
        drop(tx);
        let manager = actor.await.unwrap();
        let passed = manager
            .metrics
            .registry()
            .gather()
            .iter()
            .find(|family| family.name() == "bgp_rib_inbound_overtake_total")
            .unwrap()
            .get_metric()
            .iter()
            .map(|metric| metric.get_counter().get_value())
            .sum();
        (stream, passed)
    }
    let (fifo, _) = Box::pin(stream(true)).await;
    let (lane, passed) = Box::pin(stream(false)).await;
    assert_eq!(lane, fifo, "the receiver's UPDATE stream changed");
    assert!(
        passed == 0.0,
        "an UPDATE passed the condition holder's session end"
    );
}

/// A reload installs a new condition while a validation walk is open.
/// The condition holds before, during and after it; without a walk the
/// install applies it at once and the client never loses the route.
fn install_condition(walk: bool) -> Wire {
    let mut manager = manager_with(ConditionalAdvertisementSet::default());
    let mk = |p| make_route_with_as_path(p, SOURCE, vec![65001]);
    let mut rows = vec![mk(condition()), mk(controlled())];
    rows.extend((0..1100_u32).map(|n| mk(Ipv4Prefix::new(Ipv4Addr::from(0x0b00_0000 + n), 32))));
    announce(&mut manager, SOURCE, rows);
    let mut out = peer_up(&mut manager, TARGET, Shape::default());
    resync(&mut manager);
    assert!(drain(&mut out).announced.contains(&(v4(controlled()), 0)));
    if walk {
        manager.handle_update(vrps(condition(), &[65001]));
        assert!(manager.validation_walk.is_some());
    }
    let set = definition(prefix_predicate(), ConditionalAdvertiseIf::Present);
    manager.handle_install_conditional_advertisements(install_set(set, &[TARGET]), &[]);
    resync(&mut manager);
    let wire = drain(&mut out);
    assert!(has(&manager, TARGET, controlled()));
    wire
}

#[tokio::test(start_paused = true)]
async fn an_installed_condition_applies_at_once() {
    let wire = install_condition(false);
    assert!(!wire.withdrawn.contains(&(v4(controlled()), 0)));
}

#[tokio::test(start_paused = true)]
async fn a_condition_installed_during_a_validation_walk_applies_at_once() {
    let wire = install_condition(true);
    assert!(
        !wire.withdrawn.contains(&(v4(controlled()), 0)),
        "withdrawn by a true condition"
    );
}

#[tokio::test(start_paused = true)]
async fn validation_corrects_a_new_condition_on_the_last_page_without_debounce() {
    let mut manager = open_walk();
    manager.handle_install_conditional_advertisements(verdict_set(), &[]);
    assert_eq!(applied(&manager), "suppress");
    while manager.advance_validation_walk() {}
    assert_eq!(applied(&manager), "advertise");
    assert_eq!(manager.next_conditional_advertisement_deadline(), None);
}

#[tokio::test(start_paused = true)]
async fn validation_keeps_an_untouched_conditions_original_deadline() {
    let mut manager = validation_gate(SETTLE);
    manager.handle_update(vrps(condition(), &[65001]));
    let mk = |p| make_route_with_as_path(p, SOURCE, vec![65001]);
    let mut rows = vec![mk(condition()), mk(controlled())];
    rows.extend((0..1100_u32).map(|n| mk(Ipv4Prefix::new(Ipv4Addr::from(0x0b00_0000 + n), 32))));
    announce(&mut manager, SOURCE, rows);
    let deadline = manager.next_conditional_advertisement_deadline().unwrap();
    advance(Duration::from_secs(1)).await;
    manager.handle_update(vrps(condition(), &[65001]));
    assert!(manager.validation_walk.is_some());
    while manager.advance_validation_walk() {}
    assert_eq!(
        manager.next_conditional_advertisement_deadline(),
        Some(deadline)
    );
}

/// End-of-RIB releases a held family while a validation walk is
/// open. The startup condition must settle after it, as without the walk.
async fn release_condition(walk: bool, settle: Duration) -> String {
    use rustbgpd_rpki::{VrpEntry, VrpTable};
    let mut set = definition(prefix_predicate(), ConditionalAdvertiseIf::Present);
    let first = Ipv4Prefix::new([10, 1, 0, 0].into(), 24);
    set.condition_prefixes = vec![rustbgpd_policy::sets::PrefixSetEntry::exact(v4(first))];
    set.condition_policy = None;
    set.settle_time = settle;
    let (tx, rx) = mpsc::channel(64);
    let mut manager = super::paced_selection_release::gated_source(rx)
        .with_conditional_advertisements(install_set(set, &[TARGET]));
    let source = super::paced_selection_release::SOURCE;
    let mk = |p: Ipv4Prefix| {
        let mut r = make_route_with_as_path(p, source, vec![65001]);
        r.path_id = 0;
        r
    };
    let mut rows = vec![mk(first), mk(controlled())];
    rows.extend((0..3000_u32).map(|n| mk(Ipv4Prefix::new(Ipv4Addr::from(0x0b00_0000 + n), 32))));
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: peer_v4(source),
        session_id: 1,
        announced: rows,
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(&mut manager);
    if walk {
        let table = Arc::new(VrpTable::new(vec![VrpEntry {
            prefix: IpAddr::V4([11, 0, 0, 0].into()),
            prefix_len: 8,
            max_len: 32,
            origin_asn: 65001,
        }]));
        manager.handle_update(RibUpdate::ValidationTables {
            update: rustbgpd_rpki::RpkiTableUpdate::new(table, None).into(),
            admission: None,
        });
        assert!(manager.validation_walk.is_some());
    }
    manager.handle_update(RibUpdate::EndOfRib {
        peer: peer_v4(source),
        session_id: 1,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    });
    assert!(manager.release_owns_selection());
    let actor = tokio::spawn(manager.run_actor());
    tokio::time::sleep(Duration::from_secs(60)).await;
    drop(tx);
    let manager = actor.await.unwrap();
    assert!(manager.loc_rib.len() > 3000);
    manager.conditional_advertisement_status()[0]
        .applied
        .to_string()
}

#[tokio::test(start_paused = true)]
async fn a_released_family_settles_its_startup_condition() {
    for s in [0, 5] {
        assert_eq!(
            release_condition(false, Duration::from_secs(s)).await,
            "advertise"
        );
    }
}
#[tokio::test(start_paused = true)]
async fn a_family_released_during_a_validation_walk_settles_its_startup_condition() {
    for s in [0, 5] {
        assert_eq!(
            release_condition(true, Duration::from_secs(s)).await,
            "advertise",
            "settle {s} s"
        );
    }
}

fn verdict_set() -> ConditionalAdvertisementSet {
    let mut set = definition(prefix_predicate(), ConditionalAdvertiseIf::Present);
    set.condition_policy = Some(rpol(
        "policy c { term v { if route.rpki == valid { accept } } term rest { reject } }",
        "c",
    ));
    install_set(set, &[TARGET])
}

/// A walk over 1,102 routes; the condition becomes valid on its last page.
fn open_walk() -> RibManager {
    let mut manager = manager_with(ConditionalAdvertisementSet::default());
    let mk = |p| make_route_with_as_path(p, SOURCE, vec![65001]);
    let mut rows = (0..1100_u32)
        .map(|n| mk(Ipv4Prefix::new(Ipv4Addr::from(0x0b00_0000 + n), 32)))
        .collect::<Vec<_>>();
    rows.extend([mk(condition()), mk(controlled())]);
    announce(&mut manager, SOURCE, rows);
    manager.handle_update(vrps(condition(), &[65001]));
    assert!(manager.validation_walk.is_some());
    manager
}

fn applied(m: &RibManager) -> String {
    m.conditional_advertisement_status()[0].applied.to_string()
}

/// A capture taken during the walk and restored after it.
#[tokio::test(start_paused = true)]
async fn a_condition_restored_after_the_walk_is_corrected_at_once() {
    let mut m = open_walk();
    m.handle_install_conditional_advertisements(verdict_set(), &[]);
    let capture =
        m.handle_install_conditional_advertisements(ConditionalAdvertisementSet::default(), &[]);
    while m.advance_validation_walk() {}
    m.handle_restore_conditional_advertisements(capture);
    assert_eq!(applied(&m), "advertise");
    withdraw(&mut m, SOURCE, condition());
    assert_eq!(applied(&m), "advertise", "skipped its settle wait");
    assert!(m.next_conditional_advertisement_deadline().is_some());
}

/// The same, with no observation change between capture and restore.
#[tokio::test(start_paused = true)]
async fn a_condition_restored_after_the_walk_settles_its_next_change() {
    let mut m = open_walk();
    let mut set = definition(prefix_predicate(), ConditionalAdvertiseIf::Present);
    set.condition_policy = None;
    m.handle_install_conditional_advertisements(install_set(set, &[TARGET]), &[]);
    let capture =
        m.handle_install_conditional_advertisements(ConditionalAdvertisementSet::default(), &[]);
    while m.advance_validation_walk() {}
    m.handle_restore_conditional_advertisements(capture);
    assert_eq!(applied(&m), "advertise");
    withdraw(&mut m, SOURCE, condition());
    assert_eq!(applied(&m), "advertise", "skipped its settle wait");
}

/// A second edit keeps the correction; retiring cancels it.
#[tokio::test(start_paused = true)]
async fn a_second_edit_during_the_walk_is_corrected_at_once_and_then_settles() {
    let mut m = open_walk();
    m.handle_install_conditional_advertisements(verdict_set(), &[]);
    assert_eq!(applied(&m), "suppress");
    let mut second = verdict_set();
    second.definitions[0].settle_time = Duration::from_secs(9);
    m.handle_install_conditional_advertisements(second.clone(), &[]);
    // Unchanged content keeps the pending correction.
    m.handle_install_conditional_advertisements(second, &[]);
    while m.advance_validation_walk() {}
    assert_eq!(applied(&m), "advertise");
    assert_eq!(m.next_conditional_advertisement_deadline(), None);
    withdraw(&mut m, SOURCE, condition());
    assert_eq!(applied(&m), "advertise", "skipped its settle wait");

    let mut m = open_walk();
    m.handle_install_conditional_advertisements(verdict_set(), &[]);
    let mut gone = verdict_set();
    gone.definitions[0].retiring = true;
    m.handle_install_conditional_advertisements(gone, &[]);
    while m.advance_validation_walk() {}
    assert_eq!(m.next_conditional_advertisement_deadline(), None);
}

fn refresh(manager: &mut RibManager) {
    manager.handle_update(RibUpdate::RouteRefreshRequest {
        peer: ip(TARGET),
        session_id: 0,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
        queued: Arc::default(),
    });
}

fn settle_refresh(manager: &mut RibManager) {
    for _ in 0..8 {
        resync(manager);
        if !manager.deferred_refresh_pending() {
            return;
        }
        manager.retry_deferred_refreshes(std::time::Instant::now());
    }
    assert!(!manager.deferred_refresh_pending());
}

/// A local route can be the watched condition or the controlled prefix. The
/// gate re-evaluates it across export-policy edits, refreshes and deletion.
#[tokio::test(start_paused = true)]
async fn local_watch_and_controlled_routes_follow_the_gate() {
    for when in [
        ConditionalAdvertiseIf::Present,
        ConditionalAdvertiseIf::Absent,
    ] {
        let mut set = definition(prefix_predicate(), when);
        set.condition_policy = Some(tagged_predicate());
        let mut manager = manager_with(install_set(set, &[TARGET]));
        let mut rx = peer_up_with_policy(
            &mut manager,
            TARGET,
            Shape::default(),
            Some(deny_prefixes_chain(&[v4(condition())])),
        );
        inject_local(&mut manager, local_route(v4(controlled()), 120));
        elapse(&mut manager, SETTLE).await;
        assert_eq!(
            has(&manager, TARGET, controlled()),
            when == ConditionalAdvertiseIf::Absent,
            "{when:?} initial"
        );
        let _ = drain(&mut rx);

        let mut watched = local_route(v4(condition()), 50);
        AttrSet::edit(&mut watched.attributes, |attrs| {
            attrs.push(PathAttribute::Communities(vec![TAG]));
        });
        inject_local(&mut manager, watched);
        elapse(&mut manager, SETTLE).await;
        assert_eq!(
            has(&manager, TARGET, controlled()),
            when == ConditionalAdvertiseIf::Present,
            "{when:?} watched"
        );
        let _ = drain(&mut rx);

        inject_local(&mut manager, local_route(v4(controlled()), 210));
        resync(&mut manager);
        assert_eq!(
            has(&manager, TARGET, controlled()),
            when == ConditionalAdvertiseIf::Present,
            "{when:?} update"
        );
        let _ = drain(&mut rx);

        refresh(&mut manager);
        settle_refresh(&mut manager);
        let refreshed = drain(&mut rx);
        assert_eq!(
            refreshed.announced.contains(&(v4(controlled()), 0)),
            when == ConditionalAdvertiseIf::Present,
            "{when:?} refresh"
        );

        manager
            .replace_peer_export_policy_synchronously(
                ip(TARGET),
                Some(deny_prefixes_chain(&[v4(controlled())])),
            )
            .unwrap();
        resync(&mut manager);
        assert!(!has(&manager, TARGET, controlled()), "{when:?} denied");
        let _ = drain(&mut rx);

        manager
            .replace_peer_export_policy_synchronously(
                ip(TARGET),
                Some(deny_prefixes_chain(&[v4(condition())])),
            )
            .unwrap();
        resync(&mut manager);
        assert_eq!(
            has(&manager, TARGET, controlled()),
            when == ConditionalAdvertiseIf::Present,
            "{when:?} restored"
        );
        let _ = drain(&mut rx);

        withdraw_local(&mut manager, v4(condition()));
        elapse(&mut manager, SETTLE).await;
        assert_eq!(
            has(&manager, TARGET, controlled()),
            when == ConditionalAdvertiseIf::Absent,
            "{when:?} watch removed"
        );
        let _ = drain(&mut rx);

        withdraw_local(&mut manager, v4(controlled()));
        resync(&mut manager);
        assert!(
            !has(&manager, TARGET, controlled()),
            "{when:?} controlled removed"
        );
    }
}
