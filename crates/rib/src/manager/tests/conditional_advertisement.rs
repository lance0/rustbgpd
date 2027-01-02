//! ADR-0137 slice 2: condition-tracker state machine under a paused clock.

use crate::PeerId;
use crate::test_support::peer_v4;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use rustbgpd_policy::PolicyChain;
use rustbgpd_policy::rpol::RpolFile;
use rustbgpd_policy::sets::{PrefixSetEntry, SetStore};
use rustbgpd_wire::{Afi, Ipv4Prefix, Prefix, Safi};
use tokio::time::{Instant, advance};

use super::super::helpers::LOCAL_PEER;

use super::super::conditional_advertisement::{AppliedConditionalState, ConditionObservation};
use super::*;
use crate::attr_set::AttrSet;
use crate::{
    ConditionalAdvertiseIf, ConditionalAdvertisement, ConditionalAdvertisementSet,
    SelectionDeferralConfig, SelectionDeferralWaiterConfig,
};

const NAME: &str = "backup";
const SETTLE: Duration = Duration::from_secs(5);
const JUST_BEFORE_SETTLE: Duration = Duration::from_millis(4_999);

fn prefix(octet: u8) -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, octet), 32)
}

fn condition() -> Prefix {
    Prefix::V4(prefix(1))
}

fn peer(octet: u8) -> PeerId {
    peer_v4(Ipv4Addr::new(10, 0, 0, octet))
}

fn manager_with(metrics: &BgpMetrics) -> RibManager {
    let (_tx, rx) = mpsc::channel(8);
    RibManager::new(rx, dummy_query_rx(), None, None, metrics.clone())
}

fn manager() -> RibManager {
    manager_with(&BgpMetrics::new())
}

fn rpol_chain(source: &str, name: &str) -> PolicyChain {
    let compiled = RpolFile::parse(source)
        .expect("clean rpol")
        .compile_policy(name, &[], &mut SetStore::new())
        .expect("policy exists");
    PolicyChain::from_named(vec![rustbgpd_policy::NamedPolicy::from_rpol(
        name.to_string(),
        Arc::new(compiled),
    )])
}

/// Matches MED 0, misses any other MED, and errors on MED `u32::MAX`. The
/// error is the fall-through `set med route.origin-as`, which these test
/// routes (no AS path) cannot compute: a condition never fails, arithmetic
/// saturates, and a `set` before `reject` is never evaluated.
fn med_guard() -> PolicyChain {
    rpol_chain(
        "policy guard { term t { if route.med == 0 { accept } if route.med == 4294967295 { set med route.origin-as } } term rest { reject } }",
        "guard",
    )
}

fn definition(
    advertise_if: ConditionalAdvertiseIf,
    condition_policy: Option<PolicyChain>,
    settle_time: Duration,
) -> ConditionalAdvertisement {
    ConditionalAdvertisement {
        name: Arc::from(NAME),
        advertise_policy: PolicyChain::default(),
        advertise_if,
        condition_prefixes: vec![rustbgpd_policy::sets::PrefixSetEntry::exact(condition())],
        condition_policy,
        settle_time,
        retiring: false,
    }
}

pub(super) fn absent_if(settle: Duration) -> ConditionalAdvertisement {
    definition(ConditionalAdvertiseIf::Absent, None, settle)
}

fn state(
    manager: &RibManager,
) -> (
    ConditionObservation,
    AppliedConditionalState,
    Option<Instant>,
) {
    manager.conditional_advertisement_state(NAME).unwrap()
}

fn applied(manager: &RibManager) -> AppliedConditionalState {
    state(manager).1
}

fn route_with_med(source: PeerId, p: Ipv4Prefix, med: Option<u32>) -> Route {
    let IpAddr::V4(source) = source.addr() else {
        unreachable!()
    };
    let mut route = make_route(p, source);
    if let Some(med) = med {
        AttrSet::edit(&mut route.attributes, |attrs| {
            attrs.push(rustbgpd_wire::PathAttribute::Med(med));
        });
    }
    route
}

fn inject(manager: &mut RibManager, p: Ipv4Prefix, med: Option<u32>) {
    let mut route = route_with_med(peer(254), p, med);
    route.peer = LOCAL_PEER;
    route.origin_type = crate::route::RouteOrigin::Local;
    let (reply, _rx) = oneshot::channel();
    manager.handle_inject_route(route, reply);
}

fn withdraw_injected(manager: &mut RibManager, p: Ipv4Prefix) {
    let (reply, _rx) = oneshot::channel();
    manager.handle_withdraw_injected(Prefix::V4(p), 0, false, "", false, reply);
}

fn peer_up(manager: &mut RibManager, source: PeerId, session_id: u64) {
    manager.handle_update(peer_up_update(source, session_id, 65001));
}

fn peer_up_update(source: PeerId, session_id: u64, peer_asn: u32) -> RibUpdate {
    let (outbound_tx, _outbound_rx) = mpsc::channel(8);
    RibUpdate::PeerUp {
        supersedes: None,
        peer: source,
        session_id,
        peer_asn,
        peer_router_id: Ipv4Addr::new(192, 0, 2, 254),
        outbound_tx,
        export_policy: None,
        sendable_families: Vec::new(),
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: Vec::new(),
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    }
}

fn routes_received(
    source: PeerId,
    session_id: u64,
    announced: Vec<Route>,
    withdrawn: Vec<(Prefix, u32)>,
) -> RibUpdate {
    RibUpdate::RoutesReceived {
        peer: source,
        session_id,
        announced,
        withdrawn,
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    }
}

/// Round-trip one primary message through a running actor: every message
/// queued before it has been applied once its reply arrives.
async fn barrier(tx: &mpsc::Sender<RibUpdate>) {
    let mut route = route_with_med(
        peer(254),
        Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24),
        None,
    );
    route.peer = LOCAL_PEER;
    route.origin_type = crate::route::RouteOrigin::Local;
    let (reply, response) = oneshot::channel();
    tx.send(RibUpdate::InjectRoute { route, reply })
        .await
        .unwrap();
    response.await.unwrap().unwrap();
}

fn received(
    manager: &mut RibManager,
    source: PeerId,
    session_id: u64,
    announced: Vec<Route>,
    withdrawn: Vec<(Prefix, u32)>,
) {
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: source,
        session_id,
        announced,
        withdrawn,
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(manager);
}

async fn settle(manager: &mut RibManager, by: Duration) {
    advance(by).await;
    let _ = manager.fire_conditional_advertisement_timers(tokio::time::Instant::now());
}

fn condition_gauge(metrics: &BgpMetrics, state: &str) -> f64 {
    gauge_metric_value(
        metrics,
        "bgp_conditional_advertisement_condition",
        &[("name", NAME), ("state", state)],
    )
}

fn permitted_gauge(metrics: &BgpMetrics) -> f64 {
    gauge_metric_value(
        metrics,
        "bgp_conditional_advertisement_permitted",
        &[("name", NAME), ("advertise_if", "absent")],
    )
}

fn transitions(metrics: &BgpMetrics) -> f64 {
    counter_metric_value(
        metrics,
        "bgp_conditional_advertisement_transitions_total",
        &[("name", NAME)],
    )
}

/// A startup install is `pending` until the observation has been stable for
/// `settle_time`; every later change waits the full interval again.
#[tokio::test(start_paused = true)]
async fn settle_applies_only_after_a_stable_interval() {
    let metrics = BgpMetrics::new();
    let mut manager = manager_with(&metrics);
    let _ = manager.install_conditional_advertisements(vec![absent_if(SETTLE)]);
    let (observed, applied_state, deadline) = state(&manager);
    assert_eq!(observed, ConditionObservation::Absent);
    assert_eq!(applied_state, AppliedConditionalState::Pending);
    assert_eq!(deadline, Some(Instant::now() + SETTLE));
    assert_eq!(manager.next_conditional_advertisement_deadline(), deadline);

    settle(&mut manager, JUST_BEFORE_SETTLE).await;
    assert_eq!(applied(&manager), AppliedConditionalState::Pending);
    assert!(permitted_gauge(&metrics) < 0.5);
    settle(&mut manager, Duration::from_millis(1)).await;
    assert_eq!(applied(&manager), AppliedConditionalState::Advertise);
    assert!((permitted_gauge(&metrics) - 1.0).abs() < f64::EPSILON);
    assert!((condition_gauge(&metrics, "absent") - 1.0).abs() < f64::EPSILON);

    inject(&mut manager, prefix(1), None);
    let (observed, applied_state, deadline) = state(&manager);
    assert_eq!(observed, ConditionObservation::Present);
    assert_eq!(applied_state, AppliedConditionalState::Advertise);
    assert_eq!(deadline, Some(Instant::now() + SETTLE));
    assert!((condition_gauge(&metrics, "present") - 1.0).abs() < f64::EPSILON);
    assert!(condition_gauge(&metrics, "absent") < 0.5);

    settle(&mut manager, SETTLE).await;
    assert_eq!(applied(&manager), AppliedConditionalState::Suppress);
    assert!(permitted_gauge(&metrics) < 0.5);
    assert!((transitions(&metrics) - 2.0).abs() < f64::EPSILON);
}

/// A condition that flips back inside the settle window never changes the
/// applied state, however long it keeps flapping.
#[tokio::test(start_paused = true)]
async fn flapping_inside_the_window_keeps_the_applied_state() {
    let metrics = BgpMetrics::new();
    let mut manager = manager_with(&metrics);
    let _ = manager.install_conditional_advertisements(vec![absent_if(SETTLE)]);
    settle(&mut manager, SETTLE).await;
    assert_eq!(applied(&manager), AppliedConditionalState::Advertise);

    for _ in 0..10 {
        inject(&mut manager, prefix(1), None);
        settle(&mut manager, Duration::from_secs(2)).await;
        withdraw_injected(&mut manager, prefix(1));
        settle(&mut manager, Duration::from_secs(2)).await;
        assert_eq!(applied(&manager), AppliedConditionalState::Advertise);
    }
    settle(&mut manager, SETTLE).await;
    assert_eq!(applied(&manager), AppliedConditionalState::Advertise);
    assert!((transitions(&metrics) - 1.0).abs() < f64::EPSILON);
}

/// `unknown` cancels the timer and holds the applied state; a known
/// observation returning after it arms the full interval again, even when it
/// matches the observation before the error.
#[tokio::test(start_paused = true)]
async fn unknown_cancels_and_a_returning_observation_rearms_in_full() {
    let metrics = BgpMetrics::new();
    let mut manager = manager_with(&metrics);
    let started = Instant::now();
    let _ = manager.install_conditional_advertisements(vec![definition(
        ConditionalAdvertiseIf::Absent,
        Some(med_guard()),
        SETTLE,
    )]);
    assert_eq!(state(&manager).2, Some(started + SETTLE));

    advance(Duration::from_secs(2)).await;
    inject(&mut manager, prefix(1), Some(u32::MAX));
    let (observed, applied_state, deadline) = state(&manager);
    assert_eq!(observed, ConditionObservation::Unknown);
    assert_eq!(applied_state, AppliedConditionalState::Pending);
    assert_eq!(deadline, None);
    assert!((condition_gauge(&metrics, "unknown") - 1.0).abs() < f64::EPSILON);
    assert!(
        counter_metric_value(
            &metrics,
            "bgp_policy_eval_errors_total",
            &[("direction", "condition"), ("kind", "absent-operand")],
        ) >= 1.0
    );

    advance(Duration::from_secs(1)).await;
    let returned = Instant::now();
    withdraw_injected(&mut manager, prefix(1));
    assert_eq!(state(&manager).0, ConditionObservation::Absent);
    assert_eq!(state(&manager).2, Some(returned + SETTLE));

    // The original deadline (started + 5s) passes without effect.
    settle(&mut manager, JUST_BEFORE_SETTLE).await;
    assert_eq!(applied(&manager), AppliedConditionalState::Pending);
    settle(&mut manager, Duration::from_millis(1)).await;
    assert_eq!(applied(&manager), AppliedConditionalState::Advertise);

    // A failing candidate holds the applied state indefinitely.
    inject(&mut manager, prefix(1), Some(u32::MAX));
    settle(&mut manager, SETTLE * 10).await;
    assert_eq!(
        state(&manager),
        (
            ConditionObservation::Unknown,
            AppliedConditionalState::Advertise,
            None
        )
    );
}

/// A `condition_policy` guard whose operand is missing is a miss, not an
/// evaluation error: an injected candidate has no peer ASN, so the
/// condition is absent rather than unknown, and a received candidate from
/// AS 65001 makes it present.
#[tokio::test(start_paused = true)]
async fn a_missing_operand_in_the_condition_policy_is_a_miss() {
    let mut manager = manager();
    let _ = manager.install_conditional_advertisements(vec![definition(
        ConditionalAdvertiseIf::Absent,
        Some(rpol_chain(
            "policy asn { term t { if peer.asn >= 65001 && peer.asn <= 65001 { accept } } term rest { reject } }",
            "asn",
        )),
        SETTLE,
    )]);
    inject(&mut manager, prefix(1), None);
    assert_eq!(state(&manager).0, ConditionObservation::Absent);

    let source = peer(1);
    peer_up(&mut manager, source, 1);
    received(
        &mut manager,
        source,
        1,
        vec![route_with_med(source, prefix(1), None)],
        vec![],
    );
    assert_eq!(state(&manager).0, ConditionObservation::Present);
}

/// A clean match beats an erroring candidate, and a clean rejection is a
/// miss rather than an error.
#[tokio::test(start_paused = true)]
async fn clean_match_beats_error_and_rejection_is_a_miss() {
    let mut manager = manager();
    let source = peer(1);
    peer_up(&mut manager, source, 1);
    let _ = manager.install_conditional_advertisements(vec![definition(
        ConditionalAdvertiseIf::Absent,
        Some(med_guard()),
        SETTLE,
    )]);
    received(
        &mut manager,
        source,
        1,
        vec![route_with_med(source, prefix(1), Some(5))],
        vec![],
    );
    assert_eq!(state(&manager).0, ConditionObservation::Absent);

    inject(&mut manager, prefix(1), Some(u32::MAX));
    assert_eq!(state(&manager).0, ConditionObservation::Unknown);

    received(
        &mut manager,
        source,
        1,
        vec![route_with_med(source, prefix(1), Some(0))],
        vec![],
    );
    assert_eq!(state(&manager).0, ConditionObservation::Present);
}

/// A locally injected candidate has no peer context: a peer-address match
/// and its negation both miss it, while a route-type `local` match selects
/// it. A received candidate carries its source peer's address.
#[tokio::test(start_paused = true)]
async fn local_candidates_have_absent_peer_context() {
    let observe = |policy: PolicyChain, received_from: Option<PeerId>| {
        let mut manager = manager();
        let _ = manager.install_conditional_advertisements(vec![definition(
            ConditionalAdvertiseIf::Present,
            Some(policy),
            SETTLE,
        )]);
        if let Some(source) = received_from {
            peer_up(&mut manager, source, 1);
            received(
                &mut manager,
                source,
                1,
                vec![route_with_med(source, prefix(1), None)],
                vec![],
            );
        } else {
            inject(&mut manager, prefix(1), None);
        }
        state(&manager).0
    };
    let equals = || {
        rpol_chain(
            "policy p { term t { if peer.address == 10.0.0.2 { accept } } term r { reject } }",
            "p",
        )
    };
    let differs = || {
        rpol_chain(
            "policy p { term t { if peer.address != 10.0.0.2 { accept } } term r { reject } }",
            "p",
        )
    };
    let local = rpol_chain(
        "policy p { term t { if route.route-type == local { accept } } term r { reject } }",
        "p",
    );
    assert_eq!(observe(equals(), None), ConditionObservation::Absent);
    assert_eq!(observe(differs(), None), ConditionObservation::Absent);
    assert_eq!(observe(local, None), ConditionObservation::Present);
    assert_eq!(
        observe(equals(), Some(peer(2))),
        ConditionObservation::Present
    );
    assert_eq!(
        observe(differs(), Some(peer(3))),
        ConditionObservation::Present
    );
    assert_eq!(
        observe(differs(), Some(peer(2))),
        ConditionObservation::Absent
    );
}

/// Route churn outside the condition prefixes visits no condition candidate:
/// the observation is driven by the prefix index, not a table walk. The
/// condition prefix holds a candidate throughout, so any re-observation of
/// the definition would be counted.
#[tokio::test(start_paused = true)]
async fn observation_is_indexed_and_never_walks_the_table() {
    let mut manager = manager();
    let source = peer(1);
    peer_up(&mut manager, source, 1);
    let _ = manager.install_conditional_advertisements(vec![absent_if(SETTLE)]);
    inject(&mut manager, prefix(1), None);
    assert_eq!(state(&manager).0, ConditionObservation::Present);
    let baseline = manager.conditional_advertisement_candidate_visits();

    let others: Vec<_> = (2..=200)
        .map(|octet| route_with_med(source, prefix(octet), None))
        .collect();
    received(&mut manager, source, 1, others, vec![]);
    let withdrawn: Vec<_> = (2..=200)
        .map(|octet| (Prefix::V4(prefix(octet)), 0))
        .collect();
    received(&mut manager, source, 1, vec![], withdrawn);
    assert_eq!(
        manager.conditional_advertisement_candidate_visits(),
        baseline
    );

    // A second candidate on the condition prefix is observed (both are
    // candidates; the first one visited already decides presence).
    received(
        &mut manager,
        source,
        1,
        vec![route_with_med(source, prefix(1), None)],
        vec![],
    );
    assert!(manager.conditional_advertisement_candidate_visits() > baseline);

    // Losing every candidate (withdrawal plus peer teardown) is absence.
    withdraw_injected(&mut manager, prefix(1));
    assert_eq!(state(&manager).0, ConditionObservation::Present);
    manager.handle_update(RibUpdate::PeerDown {
        peer: source,
        session_id: 1,
    });
    drain_route_chunks(&mut manager);
    assert_eq!(state(&manager).0, ConditionObservation::Absent);
}

/// RFC 4724 selection deferral holds a definition `pending` with no armed
/// timer; the release arms a fresh interval from the release time.
#[tokio::test(start_paused = true)]
async fn selection_deferral_holds_pending_until_release() {
    let waiter = peer(9);
    let mut manager = manager().with_selection_deferral(SelectionDeferralConfig {
        timeout: Duration::from_secs(30),
        waiters: vec![SelectionDeferralWaiterConfig {
            peer: waiter.into(),
            families: vec![(Afi::Ipv4, Safi::Unicast)],
        }],
    });
    super::arm_selection_waiter(&mut manager, waiter, &[(Afi::Ipv4, Safi::Unicast)]);
    let _ = manager.install_conditional_advertisements(vec![absent_if(SETTLE)]);
    assert_eq!(
        state(&manager),
        (
            ConditionObservation::Absent,
            AppliedConditionalState::Pending,
            None
        )
    );
    inject(&mut manager, prefix(1), None);
    withdraw_injected(&mut manager, prefix(1));
    settle(&mut manager, Duration::from_secs(29)).await;
    assert_eq!(state(&manager).2, None);
    assert_eq!(applied(&manager), AppliedConditionalState::Pending);
    let held = &manager.conditional_advertisement_status()[0];
    assert!(held.selection_deferred);
    assert_eq!((held.applied, held.settle_remaining), ("pending", None));

    advance(Duration::from_secs(1)).await;
    manager.expire_selection_deferral();
    let released = Instant::now();
    assert_eq!(state(&manager).2, Some(released + SETTLE));
    settle(&mut manager, SETTLE).await;
    assert_eq!(applied(&manager), AppliedConditionalState::Advertise);
}

/// A ranged condition includes received candidates throughout selection
/// deferral. Opening the gate and replaying its inventory must start the full
/// interval without inspecting those candidates a second time.
#[tokio::test(start_paused = true)]
async fn unicast_release_uses_the_condition_observed_during_the_hold() {
    let waiter = peer(9);
    let source = peer(1);
    let family = (Afi::Ipv4, Safi::Unicast);
    let mut manager = manager().with_selection_deferral(SelectionDeferralConfig {
        timeout: Duration::from_secs(30),
        waiters: vec![SelectionDeferralWaiterConfig {
            peer: waiter.into(),
            families: vec![family],
        }],
    });
    super::arm_selection_waiter(&mut manager, waiter, &[family]);
    peer_up(&mut manager, source, 1);
    let _ = manager.install_conditional_advertisements(vec![ranged(
        NAME,
        vec![range(v4(0, 0, 0, 8), None, Some(32))],
        SETTLE,
    )]);
    let routes = (0..=63)
        .map(|octet| route_with_med(source, v4(0, 0, octet, 32), None))
        .collect();
    received(&mut manager, source, 1, routes, vec![]);
    received(
        &mut manager,
        source,
        1,
        vec![],
        vec![(Prefix::V4(v4(0, 0, 17, 32)), 0)],
    );
    assert_eq!(status(&manager, NAME).conditions[0].present_count, 63);
    assert_eq!(state(&manager).2, None);
    let before = manager.conditional_advertisement_candidate_visits();

    advance(Duration::from_secs(30)).await;
    manager.expire_selection_deferral();
    assert_eq!(
        state(&manager),
        (
            ConditionObservation::Present,
            AppliedConditionalState::Pending,
            Some(Instant::now() + SETTLE),
        )
    );
    drain_unicast_release(&mut manager);
    assert_eq!(manager.conditional_advertisement_candidate_visits(), before);
    settle(&mut manager, SETTLE).await;
    assert_eq!(applied(&manager), AppliedConditionalState::Suppress);
}

/// A later install keeps unchanged definitions' state and applies a changed
/// definition immediately. Compensation restores the prior applied state and
/// deadline without evaluating again; a RIB change during the failed
/// generation restarts the debounce from the restore time.
#[tokio::test(start_paused = true)]
async fn install_and_rollback_preserve_the_debounce() {
    let metrics = BgpMetrics::new();
    let mut manager = manager_with(&metrics);
    let started = Instant::now();
    let _ = manager.install_conditional_advertisements(vec![absent_if(Duration::from_secs(10))]);
    advance(Duration::from_secs(3)).await;

    // Unchanged content: same state, same deadline.
    let (_, transitions) =
        manager.install_conditional_advertisements(vec![absent_if(Duration::from_secs(10))]);
    assert_eq!(transitions, Vec::<Arc<str>>::new());
    assert_eq!(state(&manager).2, Some(started + Duration::from_secs(10)));

    // Changed content applies at once, then compensation restores.
    let (capture, transitions) =
        manager.install_conditional_advertisements(vec![absent_if(Duration::from_secs(20))]);
    assert_eq!(transitions, vec![Arc::from(NAME)]);
    assert_eq!(
        state(&manager),
        (
            ConditionObservation::Absent,
            AppliedConditionalState::Advertise,
            None
        )
    );
    assert!((self::transitions(&metrics) - 1.0).abs() < f64::EPSILON);
    let transitions = manager.restore_conditional_advertisements(capture.clone());
    assert_eq!(transitions, vec![Arc::from(NAME)]);
    assert_eq!(
        state(&manager),
        (
            ConditionObservation::Absent,
            AppliedConditionalState::Pending,
            Some(started + Duration::from_secs(10))
        )
    );
    // Restoring a different applied state is itself a counted transition.
    assert!((self::transitions(&metrics) - 2.0).abs() < f64::EPSILON);
    assert!(permitted_gauge(&metrics) < 0.5);
    settle(&mut manager, Duration::from_secs(7)).await;
    assert_eq!(applied(&manager), AppliedConditionalState::Advertise);
    assert!((self::transitions(&metrics) - 3.0).abs() < f64::EPSILON);

    // Rollback while the RIB moved during the failed generation.
    let mut manager = self::manager();
    let started = Instant::now();
    let _ = manager.install_conditional_advertisements(vec![absent_if(Duration::from_secs(10))]);
    advance(Duration::from_secs(3)).await;
    let (capture, _) =
        manager.install_conditional_advertisements(vec![absent_if(Duration::from_secs(20))]);
    advance(Duration::from_secs(1)).await;
    inject(&mut manager, prefix(1), None);
    advance(Duration::from_secs(1)).await;
    let restored_at = Instant::now();
    let _ = manager.restore_conditional_advertisements(capture);
    assert_eq!(
        state(&manager),
        (
            ConditionObservation::Present,
            AppliedConditionalState::Pending,
            Some(restored_at + Duration::from_secs(10))
        )
    );
    assert_ne!(restored_at, started + Duration::from_secs(10));
}

fn allowed_prefixes(listed: bool) -> rustbgpd_policy::datasets::DatasetData {
    rustbgpd_policy::datasets::DatasetData::Prefix(rustbgpd_policy::sets::PrefixSet::new(
        listed.then_some(PrefixSetEntry::exact(condition())),
    ))
}

fn dataset_guard() -> (Arc<rustbgpd_policy::datasets::DatasetHandle>, PolicyChain) {
    use rustbgpd_policy::datasets::{DatasetBindings, DatasetHandle, DatasetKind};

    let handle = Arc::new(DatasetHandle::new(
        "allowed",
        DatasetKind::Prefix,
        allowed_prefixes(false),
    ));
    let mut bindings = DatasetBindings::new();
    bindings.insert(Arc::clone(&handle));
    let compiled = RpolFile::parse(
        "dataset prefix-set allowed\npolicy p { term t { if route.prefix in allowed { accept } reject } }",
    )
    .unwrap()
    .compile_policy_bound("p", &[], &mut SetStore::new(), &bindings)
    .unwrap()
    .unwrap();
    let policy = PolicyChain::from_named(vec![rustbgpd_policy::NamedPolicy::from_rpol(
        "p".to_string(),
        Arc::new(compiled),
    )]);

    (handle, policy)
}

/// A dataset swap re-observes only the definitions whose `condition_policy`
/// references the swapped dataset, under the ordinary debounce.
#[tokio::test(start_paused = true)]
async fn dataset_swap_reobserves_only_dependent_definitions() {
    let (handle, policy) = dataset_guard();
    let mut manager = manager();
    let _ = manager.install_conditional_advertisements(vec![definition(
        ConditionalAdvertiseIf::Present,
        Some(policy),
        SETTLE,
    )]);
    inject(&mut manager, prefix(1), None);
    assert_eq!(state(&manager).0, ConditionObservation::Absent);

    handle.refresh(allowed_prefixes(true));
    let visits = manager.conditional_advertisement_candidate_visits();
    let _ = manager.reevaluate_conditional_advertisement_datasets(&["unrelated".to_string()], &[]);
    assert_eq!(manager.conditional_advertisement_candidate_visits(), visits);
    assert_eq!(state(&manager).0, ConditionObservation::Absent);

    let swapped = Instant::now();
    let _ = manager.reevaluate_conditional_advertisement_datasets(&["allowed".to_string()], &[]);
    assert_eq!(state(&manager).0, ConditionObservation::Present);
    assert_eq!(state(&manager).2, Some(swapped + SETTLE));

    // A definition its generation just installed against the prior
    // contents applies at once and cancels the armed deadline.
    let _ = manager.reevaluate_conditional_advertisement_datasets(
        &["allowed".to_string()],
        &[Arc::from(NAME)],
    );
    assert_eq!(
        state(&manager),
        (
            ConditionObservation::Present,
            AppliedConditionalState::Advertise,
            None
        )
    );
}

/// Dataset contents publish outside the RIB actor. Release can precede the
/// dependent refresh in the mailbox; a zero-interval condition must already
/// use the published data at release.
#[tokio::test(start_paused = true)]
async fn unicast_release_observes_a_dataset_published_before_its_refresh() {
    let waiter = peer(9);
    let family = (Afi::Ipv4, Safi::Unicast);
    let mut manager = manager().with_selection_deferral(SelectionDeferralConfig {
        timeout: Duration::from_secs(30),
        waiters: vec![SelectionDeferralWaiterConfig {
            peer: waiter.into(),
            families: vec![family],
        }],
    });
    super::arm_selection_waiter(&mut manager, waiter, &[family]);
    let (handle, policy) = dataset_guard();
    let _ = manager.install_conditional_advertisements(vec![definition(
        ConditionalAdvertiseIf::Present,
        Some(policy),
        Duration::ZERO,
    )]);
    inject(&mut manager, prefix(1), None);
    assert_eq!(state(&manager).0, ConditionObservation::Absent);
    handle.refresh(allowed_prefixes(true));

    advance(Duration::from_secs(30)).await;
    manager.expire_selection_deferral();
    assert_eq!(
        state(&manager),
        (
            ConditionObservation::Present,
            AppliedConditionalState::Advertise,
            None
        ),
    );
}

/// A definition installed while its `condition_policy` dataset is being
/// swapped stays held: route churn before the publish does not observe it
/// against the prior contents. Only the post-publish re-observation clears
/// the hold, after which churn observes it as usual.
#[tokio::test(start_paused = true)]
async fn held_definition_ignores_route_churn_until_the_publish() {
    use rustbgpd_policy::datasets::{DatasetBindings, DatasetData, DatasetHandle, DatasetKind};
    use rustbgpd_policy::sets::{PrefixSet, PrefixSetEntry};

    let data = |listed: bool| {
        DatasetData::Prefix(PrefixSet::new(listed.then_some(PrefixSetEntry {
            prefix: condition(),
            ge: None,
            le: None,
        })))
    };
    let handle = Arc::new(DatasetHandle::new(
        "allowed",
        DatasetKind::Prefix,
        data(true),
    ));
    let mut bindings = DatasetBindings::new();
    bindings.insert(Arc::clone(&handle));
    let compiled = Arc::new(
        RpolFile::parse(
            "dataset prefix-set allowed\npolicy p { term t { if route.prefix in allowed { accept } reject } }",
        )
        .unwrap()
        .compile_policy_bound("p", &[], &mut SetStore::new(), &bindings)
        .unwrap()
        .unwrap(),
    );
    let policy = || {
        PolicyChain::from_named(vec![rustbgpd_policy::NamedPolicy::from_rpol(
            "p".to_string(),
            Arc::clone(&compiled),
        )])
    };
    let install =
        |manager: &mut RibManager, entry: PrefixSetEntry, condition_policy, swapping: &[String]| {
            let mut definition = definition(
                ConditionalAdvertiseIf::Absent,
                condition_policy,
                Duration::ZERO,
            );
            definition.condition_prefixes = vec![entry];
            let _ = manager.handle_install_conditional_advertisements(
                crate::ConditionalAdvertisementSet {
                    definitions: vec![definition],
                    attachments: BTreeMap::new(),
                },
                swapping,
            );
        };

    // An exact condition, then a range whose churn reaches the definition
    // through the range tracker's cover walk.
    let in_range = PrefixSetEntry {
        prefix: Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24)),
        ge: None,
        le: Some(32),
    };
    for entry in [PrefixSetEntry::exact(condition()), in_range] {
        handle.refresh(data(true));
        let mut manager = manager();
        install(&mut manager, entry, None, &[]);
        assert_eq!(state(&manager).1, AppliedConditionalState::Advertise);

        // The edit adds a `condition_policy` that passes the condition route
        // under the prior `allowed` contents but not under the candidate's.
        install(
            &mut manager,
            entry,
            Some(policy()),
            &["allowed".to_string()],
        );
        assert_eq!(state(&manager).1, AppliedConditionalState::Advertise);
        let visits = manager.conditional_advertisement_candidate_visits();
        inject(&mut manager, prefix(1), None);
        assert_eq!(
            state(&manager).1,
            AppliedConditionalState::Advertise,
            "{entry}: churn before the publish must not flip the gate on the prior contents"
        );
        assert_eq!(
            manager.conditional_advertisement_candidate_visits(),
            visits,
            "churn before the publish does not observe a held definition"
        );

        handle.refresh(data(false));
        let _ =
            manager.reevaluate_conditional_advertisement_datasets(&["allowed".to_string()], &[]);
        assert_eq!(
            state(&manager),
            (
                ConditionObservation::Absent,
                AppliedConditionalState::Advertise,
                None
            )
        );
        // Released: churn observes it again.
        handle.refresh(data(true));
        inject(&mut manager, prefix(1), Some(6));
        assert_eq!(state(&manager).1, AppliedConditionalState::Suppress);
    }
}

/// A rejected dataset reload restores the capture taken before the
/// publication. Only a condition that reads the dataset goes back to it. One
/// that doesn't keeps what it observed, settled and applied meanwhile, or its
/// neighbors would see the route change undone and then made again.
#[tokio::test(start_paused = true)]
async fn restoring_a_dataset_swap_keeps_conditions_that_do_not_read_it() {
    let (handle, policy) = dataset_guard();
    let (_unswapped, other_policy) = dataset_guard();
    let named = |name: &str, octet: u8, policy: Option<PolicyChain>| {
        let mut definition = definition(ConditionalAdvertiseIf::Absent, policy, SETTLE);
        definition.name = Arc::from(name);
        definition.condition_prefixes = vec![PrefixSetEntry::exact(Prefix::V4(prefix(octet)))];
        definition
    };
    let mut manager = manager();
    let _ = manager.install_conditional_advertisements(vec![
        named("reader", 1, Some(policy)),
        named("settled", 2, None),
        named("settling", 3, None),
        named("other-dataset", 4, Some(other_policy)),
    ]);
    settle(&mut manager, SETTLE).await;
    inject(&mut manager, prefix(1), None);

    let visits = manager.conditional_advertisement_candidate_visits();
    let capture = manager.handle_reobserve_conditional_advertisement_datasets(&[], &[]);
    assert_eq!(
        manager.conditional_advertisement_candidate_visits(),
        visits,
        "a capture reads no route"
    );
    handle.refresh(allowed_prefixes(true));
    inject(&mut manager, prefix(1), Some(1));
    inject(&mut manager, prefix(2), None);
    settle(&mut manager, SETTLE).await;
    inject(&mut manager, prefix(3), None);
    let settling = Instant::now() + SETTLE;
    advance(Duration::from_secs(1)).await;
    let of = |manager: &RibManager, name: &str| manager.conditional_advertisement_state(name);
    assert_eq!(
        of(&manager, "reader").unwrap().1,
        AppliedConditionalState::Suppress
    );
    let kept = ["settled", "settling", "other-dataset"];
    let before = kept.map(|name| of(&manager, name));
    assert_eq!(before[0].unwrap().1, AppliedConditionalState::Suppress);
    assert_eq!(before[1].unwrap().2, Some(settling));

    handle.refresh(allowed_prefixes(false));
    let transitions = manager.restore_conditional_advertisements(capture);
    assert_eq!(transitions, [Arc::from("reader")]);
    assert_eq!(
        of(&manager, "reader").unwrap(),
        (
            ConditionObservation::Absent,
            AppliedConditionalState::Advertise,
            None
        )
    );
    assert_eq!(kept.map(|name| of(&manager, name)), before);
}

/// The restore keeps live state only for a definition that stayed installed
/// throughout. One that was edited and put back was judged afresh each time,
/// and a retiring copy takes its decision from the install.
#[tokio::test(start_paused = true)]
async fn a_restore_reinstates_what_an_install_decided() {
    let mut copy = absent_if(SETTLE);
    copy.name = Arc::from("backup (retiring)");
    copy.retiring = true;
    let set = |settle| ConditionalAdvertisementSet {
        definitions: vec![absent_if(settle), copy.clone()],
        attachments: BTreeMap::new(),
    };
    let mut manager = manager();
    let _ = manager.handle_install_conditional_advertisements(set(SETTLE), &[]);
    settle(&mut manager, SETTLE).await;
    inject(&mut manager, prefix(1), None);
    let names = [NAME, "backup (retiring)"];
    let seen = |manager: &RibManager| {
        names.map(|name| manager.conditional_advertisement_state(name).unwrap())
    };
    let before = seen(&manager);
    assert_eq!(before[0].1, AppliedConditionalState::Advertise);
    assert_eq!(before[0].2, Some(Instant::now() + SETTLE));
    assert_eq!(before[1].1, AppliedConditionalState::Pending);

    let pairs = BTreeMap::from([(Arc::from(NAME), Arc::from(names[1]))]);
    let capture = manager.install_paired_conditional_advertisements(set(SETTLE * 2), &[], &pairs);
    let _ = manager.handle_install_conditional_advertisements(set(SETTLE), &[]);
    let changed = seen(&manager);
    assert_eq!(changed[0].1, AppliedConditionalState::Suppress);
    assert_eq!(changed[1].1, AppliedConditionalState::Advertise);

    manager.handle_restore_conditional_advertisements(capture);
    let restored = seen(&manager);
    assert_eq!(restored[0], before[0]);
    assert_eq!(restored[1].1, before[1].1);
}

/// The actor's run loop arms and fires the settle timer itself.
#[tokio::test(start_paused = true)]
async fn run_loop_fires_the_settle_timer() {
    let metrics = BgpMetrics::new();
    let (tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, metrics.clone());
    let _ = manager.install_conditional_advertisements(vec![absent_if(SETTLE)]);
    let handle = tokio::spawn(manager.run());

    tokio::time::sleep(JUST_BEFORE_SETTLE).await;
    assert!(permitted_gauge(&metrics) < 0.5);
    tokio::time::sleep(Duration::from_millis(2)).await;
    assert!((permitted_gauge(&metrics) - 1.0).abs() < f64::EPSILON);

    drop(tx);
    handle.await.unwrap();
}

/// The definition changes before any member commits. A primary predecessor
/// delays the early expiry and is still counted at the authoritative cutoff.
#[tokio::test(start_paused = true)]
async fn service_fires_an_unattached_settle_during_precommit_only_with_fifo_authority() {
    use std::task::{Context, Waker};
    for queued in [false, true] {
        let (mut manager, peers, _outputs) =
            super::update_groups::direct_clean_transition_manager(17, 2, None);
        let (primary, rx) = mpsc::channel(4);
        manager.rx = rx;
        manager.flush_poll_budget = Duration::ZERO;
        let metrics = manager.metrics.clone();
        let _ = manager.install_conditional_advertisements(vec![absent_if(SETTLE)]);
        let policy = super::update_groups::community_chain(0xFDE8_6200);
        let mut committed =
            super::update_groups::start_clean_transition(&mut manager, &peers, &policy);
        let mut actor = std::pin::pin!(manager.run());
        assert!(
            actor
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        let (reply, mut preceding) = oneshot::channel();
        if queued {
            primary
                .try_send(RibUpdate::QueryLocRibCount { reply })
                .unwrap();
        }
        tokio::time::advance(SETTLE + super::super::FLUSH_POLL_BUDGET).await;
        assert!(
            actor
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        assert!(matches!(
            committed.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        assert_eq!(permitted_gauge(&metrics) > 0.5, !queued);
        if queued {
            assert!(matches!(
                preceding.try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            ));
        }
    }
}

#[tokio::test(start_paused = true)]
async fn service_expires_an_unbound_grace_window_before_the_first_member_commits() {
    let (manager, peers, _outputs) =
        super::update_groups::direct_clean_transition_manager(17, 2, None);
    let deadline = Instant::now() + super::super::FLUSH_POLL_BUDGET;
    let mut manager = manager.with_eor_grace(crate::EorGraceConfig {
        peers: vec![crate::EorGracePeerConfig {
            peer: crate::EorGraceTarget::Interface("swp1".into()),
            deadline,
            families: vec![(Afi::Ipv4, Safi::Unicast)],
        }],
        replay_owners: vec![],
    });
    let mut committed = super::update_groups::start_clean_transition(
        &mut manager,
        &peers,
        &super::update_groups::community_chain(0xFDE8_6200),
    );
    tokio::time::advance(super::super::FLUSH_POLL_BUDGET).await;
    manager.offer_paced_service();
    assert!(manager.next_eor_grace_deadline().is_none());
    assert!(manager.pending_clean_policy_transition.is_some());
    assert!(matches!(
        committed.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
}

/// A capture taken during selection deferral has no deadline. When the
/// release happens while the failed generation is installed, the restore
/// must arm the restored definition, or it stays `pending` for good.
#[tokio::test(start_paused = true)]
async fn rollback_after_deferral_release_arms_the_restored_definition() {
    let waiter = peer(9);
    let metrics = BgpMetrics::new();
    let mut manager = manager_with(&metrics).with_selection_deferral(SelectionDeferralConfig {
        timeout: Duration::from_secs(30),
        waiters: vec![SelectionDeferralWaiterConfig {
            peer: waiter.into(),
            families: vec![(Afi::Ipv4, Safi::Unicast)],
        }],
    });
    super::arm_selection_waiter(&mut manager, waiter, &[(Afi::Ipv4, Safi::Unicast)]);
    let _ = manager.install_conditional_advertisements(vec![absent_if(SETTLE)]);
    let (capture, _) = manager.install_conditional_advertisements(vec![absent_if(SETTLE * 2)]);
    assert_eq!(
        state(&manager),
        (
            ConditionObservation::Absent,
            AppliedConditionalState::Pending,
            None
        )
    );

    advance(Duration::from_secs(30)).await;
    manager.expire_selection_deferral();
    assert!(state(&manager).2.is_some());

    advance(Duration::from_secs(1)).await;
    let restored_at = Instant::now();
    let _ = manager.restore_conditional_advertisements(capture);
    assert_eq!(
        state(&manager),
        (
            ConditionObservation::Absent,
            AppliedConditionalState::Pending,
            Some(restored_at + SETTLE)
        )
    );
    settle(&mut manager, SETTLE).await;
    assert_eq!(applied(&manager), AppliedConditionalState::Advertise);
}

/// A candidate retained in Adj-RIB-In but skipped by selection (an invalid
/// `SRv6` service SID structure) is still an accepted condition candidate.
#[tokio::test(start_paused = true)]
async fn selection_ineligible_candidate_still_counts() {
    use crate::srv6::tests::service_attribute;

    let mut manager = manager();
    let _ = manager.install_conditional_advertisements(vec![absent_if(SETTLE)]);
    let mut route = route_with_med(peer(254), prefix(1), None);
    route.peer = LOCAL_PEER;
    route.origin_type = crate::route::RouteOrigin::Local;
    AttrSet::edit(&mut route.attributes, |attrs| {
        attrs.push(service_attribute(
            5,
            "2001:db8:111:1::".parse().unwrap(),
            19,
            Some([100, 24, 16, 0, 0, 0]),
        ));
    });
    let (reply, _rx) = oneshot::channel();
    manager.handle_inject_route(route, reply);
    assert!(manager.loc_rib.get(&condition()).is_none());
    assert_eq!(state(&manager).0, ConditionObservation::Present);
}

/// A `condition_policy` that reads the source peer's group re-observes when
/// that membership changes, with no route churn at all.
#[tokio::test(start_paused = true)]
async fn source_peer_group_change_reobserves_without_route_churn() {
    let source = peer(1);
    let mut manager = manager();
    peer_up(&mut manager, source, 1);
    let _ = manager.install_conditional_advertisements(vec![definition(
        ConditionalAdvertiseIf::Present,
        Some(rpol_chain(
            r#"policy p { term t { if peer.group == "transit" { accept } } term r { reject } }"#,
            "p",
        )),
        SETTLE,
    )]);
    received(
        &mut manager,
        source,
        1,
        vec![route_with_med(source, prefix(1), None)],
        vec![],
    );
    assert_eq!(state(&manager).0, ConditionObservation::Absent);

    let joined = Instant::now();
    manager.handle_set_peer_policy_context(source, Some("transit".to_string()));
    assert_eq!(state(&manager).0, ConditionObservation::Present);
    assert_eq!(state(&manager).2, Some(joined + SETTLE));

    advance(Duration::from_secs(1)).await;
    manager.handle_set_peer_policy_context(source, None);
    assert_eq!(state(&manager).0, ConditionObservation::Absent);
}

/// A settle deadline that passes while a route batch is queued applies the
/// observation of the finished batch, not the one the batch made obsolete,
/// whichever of the timer and the ready update the actor sees first.
#[tokio::test(start_paused = true)]
async fn expiry_during_an_open_batch_waits_for_its_observation() {
    let metrics = BgpMetrics::new();
    let source = peer(1);
    let (tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, metrics.clone());
    let _ = manager.install_conditional_advertisements(vec![absent_if(SETTLE)]);
    let handle = tokio::spawn(manager.run());

    tx.send(peer_up_update(source, 1, 65001)).await.unwrap();
    tokio::time::sleep(JUST_BEFORE_SETTLE).await;
    assert!(condition_gauge(&metrics, "absent") > 0.5);

    // The condition arrives first in a multi-chunk batch queued just before
    // the deadline; the deadline passes before the actor runs again.
    let mut announced = vec![route_with_med(source, prefix(1), None)];
    announced.extend((0..2_048_u32).map(|index| {
        let [_, _, high, low] = index.to_be_bytes();
        route_with_med(
            source,
            Ipv4Prefix::new(Ipv4Addr::new(203, high, low, 0), 24),
            None,
        )
    }));
    tx.send(routes_received(source, 1, announced, vec![]))
        .await
        .unwrap();
    advance(Duration::from_millis(2)).await;
    tokio::time::sleep(Duration::from_millis(1)).await;

    assert!((condition_gauge(&metrics, "present") - 1.0).abs() < f64::EPSILON);
    assert!(permitted_gauge(&metrics) < 0.5);
    assert!(transitions(&metrics) < 0.5);

    tokio::time::sleep(SETTLE).await;
    assert!(permitted_gauge(&metrics) < 0.5);
    assert!((transitions(&metrics) - 1.0).abs() < f64::EPSILON);

    drop(tx);
    handle.await.unwrap();
}

/// A GR-retained candidate outlives its session; a reconnect that changes
/// the source peer's ASN re-observes a `condition_policy` that reads it.
#[tokio::test(start_paused = true)]
async fn retained_route_reconnect_with_a_new_asn_reobserves() {
    let source = peer(1);
    let mut manager = manager();
    manager.handle_update(peer_up_update(source, 1, 65001));
    let _ = manager.install_conditional_advertisements(vec![definition(
        ConditionalAdvertiseIf::Present,
        Some(rpol_chain(
            "policy p { term t { if peer.asn == 65002 { accept } } term r { reject } }",
            "p",
        )),
        SETTLE,
    )]);
    received(
        &mut manager,
        source,
        1,
        vec![route_with_med(source, prefix(1), None)],
        vec![],
    );
    assert_eq!(state(&manager).0, ConditionObservation::Absent);

    manager.handle_update(RibUpdate::PeerGracefulRestart {
        peer: source,
        session_id: 1,
        restart_time: 120,
        stale_routes_time: 360,
        gr_families: vec![(Afi::Ipv4, Safi::Unicast)],
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: vec![],
        llgr_stale_time: 0,
    });
    drain_route_chunks(&mut manager);
    assert!(
        manager.ribs[&source]
            .iter_prefix(&condition())
            .next()
            .is_some()
    );
    assert_eq!(state(&manager).0, ConditionObservation::Absent);

    let reconnected = Instant::now();
    manager.handle_update(peer_up_update(source, 2, 65002));
    assert!(
        manager.ribs[&source]
            .iter_prefix(&condition())
            .next()
            .is_some()
    );
    assert_eq!(state(&manager).0, ConditionObservation::Present);
    assert_eq!(state(&manager).2, Some(reconnected + SETTLE));
}

/// Sustained unrelated traffic while another timer (a GR stale deadline)
/// is overdue cannot starve a due settle deadline: the channel stays full
/// because each send waits for the actor to free a slot.
#[tokio::test(start_paused = true)]
async fn settle_expiry_is_served_beside_an_overdue_timer_under_traffic() {
    let metrics = BgpMetrics::new();
    let (source, restarting) = (peer(1), peer(2));
    let (tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, metrics.clone());
    let _ = manager.install_conditional_advertisements(vec![absent_if(SETTLE)]);
    let handle = tokio::spawn(manager.run());

    tx.send(peer_up_update(source, 1, 65001)).await.unwrap();
    tx.send(peer_up_update(restarting, 1, 65002)).await.unwrap();
    tx.send(routes_received(
        restarting,
        1,
        vec![route_with_med(restarting, prefix(9), None)],
        vec![],
    ))
    .await
    .unwrap();
    tx.send(RibUpdate::PeerGracefulRestart {
        peer: restarting,
        session_id: 1,
        restart_time: 1,
        stale_routes_time: 360,
        gr_families: vec![(Afi::Ipv4, Safi::Unicast)],
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: vec![],
        llgr_stale_time: 0,
    })
    .await
    .unwrap();
    barrier(&tx).await;

    let unrelated = || {
        routes_received(
            source,
            1,
            vec![route_with_med(source, prefix(7), None)],
            vec![],
        )
    };
    for _ in 0..8 {
        tx.send(unrelated()).await.unwrap();
    }
    // Both deadlines are now overdue, with the mailbox full.
    advance(SETTLE + Duration::from_millis(1)).await;
    let mut sent = 0;
    while permitted_gauge(&metrics) < 0.5 {
        assert!(
            sent < 1_000,
            "settle expiry starved behind unrelated updates"
        );
        tx.send(unrelated()).await.unwrap();
        sent += 1;
    }
    assert!((transitions(&metrics) - 1.0).abs() < f64::EPSILON);

    drop(tx);
    handle.await.unwrap();
}

fn unrelated_two_chunk(source: PeerId, octet: u8) -> RibUpdate {
    routes_received(
        source,
        1,
        vec![route_with_med(source, prefix(octet), None)],
        vec![(Prefix::V4(prefix(octet.wrapping_add(100))), 0)],
    )
}

async fn spawn_with_source(
    metrics: &BgpMetrics,
    source: PeerId,
) -> (mpsc::Sender<RibUpdate>, tokio::task::JoinHandle<()>) {
    let (tx, rx) = mpsc::channel(16);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, metrics.clone());
    // Coalescing must not depend on wall-clock speed under test load, and
    // neither may the actor's poll: a spent wall-clock poll budget yields
    // after an update, before the loop top observes a due deadline.
    manager.distribution_window_limits.elapsed = Duration::from_secs(3_600);
    manager.flush_poll_budget = Duration::from_secs(3_600);
    let _ = manager.install_conditional_advertisements(vec![absent_if(SETTLE)]);
    let handle = tokio::spawn(manager.run());
    tx.send(peer_up_update(source, 1, 65001)).await.unwrap();
    barrier(&tx).await;
    (tx, handle)
}

/// A batch already open when the deadline falls due finishes first, but its
/// distribution window must not coalesce a message that arrived after the
/// cutoff: that later condition change cannot cancel the due expiry.
#[tokio::test(start_paused = true)]
async fn expiry_cutoff_stops_an_open_batch_window_from_extending() {
    let metrics = BgpMetrics::new();
    let source = peer(1);
    let (tx, handle) = spawn_with_source(&metrics, source).await;

    advance(JUST_BEFORE_SETTLE).await;
    // Three chunks: two withdrawal chunks and one announcement.
    let withdrawn: Vec<_> = (0..1_025_u32)
        .map(|index| {
            let [_, _, high, low] = index.to_be_bytes();
            (
                Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, high, low, 0), 24)),
                0,
            )
        })
        .collect();
    tx.send(routes_received(
        source,
        1,
        vec![route_with_med(source, prefix(7), None)],
        withdrawn,
    ))
    .await
    .unwrap();
    // The actor receives the batch and runs its first chunk.
    tokio::task::yield_now().await;
    advance(Duration::from_millis(2)).await;
    // The actor saw the deadline due with the batch open; this message is
    // after the cutoff.
    tx.send(routes_received(
        source,
        1,
        vec![route_with_med(source, prefix(1), None)],
        vec![],
    ))
    .await
    .unwrap();
    barrier(&tx).await;

    assert!((transitions(&metrics) - 1.0).abs() < f64::EPSILON);
    assert!((condition_gauge(&metrics, "present") - 1.0).abs() < f64::EPSILON);

    drop(tx);
    handle.await.unwrap();
}

/// Messages queued when the deadline falls due are admitted before it fires,
/// coalesced or not, and each admission is charged: a condition change
/// queued after them, even one a window could coalesce, waits for expiry.
#[tokio::test(start_paused = true)]
async fn expiry_cutoff_charges_coalesced_queued_messages() {
    let metrics = BgpMetrics::new();
    let source = peer(1);
    let (tx, handle) = spawn_with_source(&metrics, source).await;

    for octet in [7, 8, 9] {
        tx.send(unrelated_two_chunk(source, octet)).await.unwrap();
    }
    advance(SETTLE + Duration::from_millis(1)).await;
    tx.send(routes_received(
        source,
        1,
        vec![route_with_med(source, prefix(1), None)],
        vec![],
    ))
    .await
    .unwrap();
    barrier(&tx).await;
    assert!((transitions(&metrics) - 1.0).abs() < f64::EPSILON);
    assert!((condition_gauge(&metrics, "present") - 1.0).abs() < f64::EPSILON);

    drop(tx);
    handle.await.unwrap();

    // The same condition change queued before the deadline does cancel it.
    let metrics = BgpMetrics::new();
    let (tx, handle_2) = spawn_with_source(&metrics, source).await;
    for octet in [7, 8] {
        tx.send(unrelated_two_chunk(source, octet)).await.unwrap();
    }
    tx.send(routes_received(
        source,
        1,
        vec![route_with_med(source, prefix(1), None)],
        vec![],
    ))
    .await
    .unwrap();
    advance(SETTLE + Duration::from_millis(1)).await;
    barrier(&tx).await;
    assert!(transitions(&metrics) < 0.5);
    assert!((condition_gauge(&metrics, "present") - 1.0).abs() < f64::EPSILON);

    drop(tx);
    handle_2.await.unwrap();
}

/// A settle deadline that falls due together with the RFC 4684 RTC
/// End-of-RIB hold cap keeps its own cutoff. The RTC branch runs first and
/// drains its backlog; a condition change that arrives during that drain is
/// after the settle deadline and must wait for the expiry, not be counted as
/// pre-deadline work.
#[tokio::test(start_paused = true)]
async fn expiry_cutoff_holds_when_the_rtc_end_of_rib_cap_is_due_too() {
    let metrics = BgpMetrics::new();
    let source = peer(1);
    let (tx, handle) = spawn_with_source(&metrics, source).await;
    // An RT-Constrain peer with an empty membership arms the 60-second
    // End-of-RIB hold cap.
    let _rtc_rx = vpn_rtc_peer_up(&tx, peer(3)).await;
    barrier(&tx).await;
    // Let the actor finish the barrier's turn and park in its select, so
    // the clock passes both deadlines while it waits there.
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }

    for octet in [7, 8, 9] {
        tx.send(unrelated_two_chunk(source, octet)).await.unwrap();
    }
    // Both the settle deadline and the RTC cap are now overdue. The parked
    // actor wakes on the first queued update before the timer driver fires
    // either sleep, so it handles that update in its receive branch and only
    // then reaches the loop top that captures the cutoffs. Nothing in that
    // branch may yield before the capture, or the condition change below
    // would enter the captured backlog.
    advance(Duration::from_secs(61)).await;
    tx.send(routes_received(
        source,
        1,
        vec![route_with_med(source, prefix(1), None)],
        vec![],
    ))
    .await
    .unwrap();
    barrier(&tx).await;
    assert!(
        (transitions(&metrics) - 1.0).abs() < f64::EPSILON,
        "the post-deadline condition change cancelled the due expiry"
    );
    assert!((condition_gauge(&metrics, "present") - 1.0).abs() < f64::EPSILON);

    drop(tx);
    handle.await.unwrap();
}

/// `(entry, state)` per condition entry of a status row.
fn condition_states(status: &crate::ConditionalAdvertisementStatus) -> Vec<(String, &'static str)> {
    status
        .conditions
        .iter()
        .map(|condition| (condition.entry.to_string(), condition.state))
        .collect()
}

fn status(manager: &RibManager, name: &str) -> crate::ConditionalAdvertisementStatus {
    manager
        .conditional_advertisement_status()
        .into_iter()
        .find(|status| &*status.name == name)
        .unwrap()
}

/// The status view: definitions in name order with their attached peers,
/// each condition prefix's own observation (present, absent, or unknown
/// beside a clean match), the applied state, and the settle timer pending
/// with its remaining time or settled.
#[tokio::test(start_paused = true)]
async fn status_reports_conditions_applied_state_settle_and_attachments() {
    let mut manager = manager();
    let core = ConditionalAdvertisement {
        name: Arc::from("core"),
        advertise_policy: PolicyChain::default(),
        advertise_if: ConditionalAdvertiseIf::Present,
        condition_prefixes: vec![
            rustbgpd_policy::sets::PrefixSetEntry::exact(Prefix::V4(prefix(2))),
            rustbgpd_policy::sets::PrefixSetEntry::exact(Prefix::V4(prefix(3))),
        ],
        condition_policy: Some(med_guard()),
        settle_time: Duration::ZERO,
        retiring: false,
    };
    let _ = manager.handle_install_conditional_advertisements(
        crate::ConditionalAdvertisementSet {
            definitions: vec![core, absent_if(SETTLE)],
            attachments: [
                (peer(1).addr().into(), vec![Arc::from(NAME)]),
                (
                    peer(2).addr().into(),
                    vec![Arc::from(NAME), Arc::from("core")],
                ),
            ]
            .into_iter()
            .collect(),
        },
        &[],
    );
    let names: Vec<String> = manager
        .conditional_advertisement_status()
        .iter()
        .map(|status| status.name.to_string())
        .collect();
    assert_eq!(names, [NAME, "core"]);

    // Startup: pending behind an armed settle timer.
    let backup = status(&manager, NAME);
    assert_eq!(backup.advertise_if, ConditionalAdvertiseIf::Absent);
    assert_eq!(
        condition_states(&backup),
        [(condition().to_string(), "absent")]
    );
    assert_eq!((backup.observed, backup.applied), ("absent", "pending"));
    assert_eq!(backup.settle_time, SETTLE);
    assert_eq!(backup.settle_remaining, Some(SETTLE));
    assert!(!backup.selection_deferred);
    // settle_time 0 applies at install: settled, nothing armed.
    let core = status(&manager, "core");
    assert_eq!((core.observed, core.applied), ("absent", "suppress"));
    assert_eq!(core.settle_remaining, None);

    // A changed observation restarts the timer; time shows on both clocks.
    advance(Duration::from_secs(2)).await;
    inject(&mut manager, prefix(1), None);
    advance(Duration::from_secs(2)).await;
    let backup = status(&manager, NAME);
    assert_eq!(
        condition_states(&backup),
        [(condition().to_string(), "present")]
    );
    assert_eq!((backup.observed, backup.applied), ("present", "pending"));
    assert_eq!(backup.observed_for, Duration::from_secs(2));
    assert_eq!(backup.settle_remaining, Some(Duration::from_secs(3)));
    settle(&mut manager, Duration::from_secs(3)).await;
    let backup = status(&manager, NAME);
    assert_eq!(
        (backup.applied, backup.settle_remaining),
        ("suppress", None)
    );

    // Per-prefix observations: a clean match on one prefix and an
    // evaluation error on the other leave the whole condition present.
    inject(&mut manager, prefix(2), Some(0));
    inject(&mut manager, prefix(3), Some(u32::MAX));
    let core = status(&manager, "core");
    assert_eq!(
        condition_states(&core),
        [
            (prefix(2).to_string(), "present"),
            (prefix(3).to_string(), "unknown")
        ]
    );
    assert_eq!((core.observed, core.applied), ("present", "advertise"));
    // Without the match, the error makes the whole condition unknown and
    // the applied state holds.
    withdraw_injected(&mut manager, prefix(2));
    let core = status(&manager, "core");
    assert_eq!(
        condition_states(&core),
        [
            (prefix(2).to_string(), "absent"),
            (prefix(3).to_string(), "unknown")
        ]
    );
    assert_eq!((core.observed, core.applied), ("unknown", "advertise"));
}

/// The query is served through the actor's channel like any RIB read.
#[tokio::test(start_paused = true)]
async fn status_query_is_served_by_the_running_actor() {
    let (tx, rx) = mpsc::channel(8);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_conditional_advertisements(crate::ConditionalAdvertisementSet {
            definitions: vec![absent_if(SETTLE)],
            attachments: [(peer(1).addr().into(), vec![Arc::from(NAME)])]
                .into_iter()
                .collect(),
        });
    let actor = tokio::spawn(manager.run());
    let (reply, response) = oneshot::channel();
    tx.send(RibUpdate::QueryConditionalAdvertisements { reply })
        .await
        .unwrap();
    let statuses = response.await.unwrap();
    assert_eq!(statuses.len(), 1);
    assert_eq!(&*statuses[0].name, NAME);
    assert_eq!(
        statuses[0].attached_neighbors,
        [crate::PeerEndpoint::new(peer(1).addr(), None, None)]
    );
    drop(tx);
    actor.await.unwrap();
}

fn v4(a: u8, b: u8, c: u8, len: u8) -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::new(10, a, b, c), len)
}

fn range(base: Ipv4Prefix, ge: Option<u8>, le: Option<u8>) -> PrefixSetEntry {
    PrefixSetEntry {
        prefix: Prefix::V4(base),
        ge,
        le,
    }
}

fn ranged(name: &str, entries: Vec<PrefixSetEntry>, settle: Duration) -> ConditionalAdvertisement {
    ConditionalAdvertisement {
        name: Arc::from(name),
        advertise_policy: PolicyChain::default(),
        advertise_if: ConditionalAdvertiseIf::Absent,
        condition_prefixes: entries,
        condition_policy: None,
        settle_time: settle,
        retiring: false,
    }
}

fn observed(manager: &RibManager, name: &str) -> ConditionObservation {
    manager.conditional_advertisement_state(name).unwrap().0
}

/// A range condition (`10.0.0.0/8 le 24`) through the real RIB path: a
/// prefix already held at install counts (the full rescan), a received or
/// injected prefix inside the range makes it present under the ordinary
/// debounce, the condition stays present until the last in-range prefix
/// goes, and prefixes outside the range never count.
#[tokio::test(start_paused = true)]
async fn range_condition_appears_and_disappears() {
    let mut manager = manager();
    let source = peer(1);
    peer_up(&mut manager, source, 1);
    received(
        &mut manager,
        source,
        1,
        vec![route_with_med(source, v4(9, 0, 0, 16), None)],
        vec![],
    );
    let _ = manager.install_conditional_advertisements(vec![ranged(
        NAME,
        vec![range(v4(0, 0, 0, 8), None, Some(24))],
        SETTLE,
    )]);
    assert_eq!(state(&manager).0, ConditionObservation::Present);
    received(
        &mut manager,
        source,
        1,
        vec![],
        vec![(Prefix::V4(v4(9, 0, 0, 16)), 0)],
    );
    assert_eq!(state(&manager).0, ConditionObservation::Absent);
    settle(&mut manager, SETTLE).await;
    assert_eq!(applied(&manager), AppliedConditionalState::Advertise);

    // Outside the range: a longer prefix than `le`, and another /8.
    inject(&mut manager, v4(3, 3, 0, 25), None);
    inject(
        &mut manager,
        Ipv4Prefix::new(Ipv4Addr::new(11, 1, 0, 0), 16),
        None,
    );
    assert_eq!(state(&manager).0, ConditionObservation::Absent);

    inject(&mut manager, v4(1, 0, 0, 16), None);
    let (observed_now, applied_now, deadline) = state(&manager);
    assert_eq!(observed_now, ConditionObservation::Present);
    assert_eq!(applied_now, AppliedConditionalState::Advertise);
    assert_eq!(deadline, Some(Instant::now() + SETTLE));
    settle(&mut manager, SETTLE).await;
    assert_eq!(applied(&manager), AppliedConditionalState::Suppress);

    // Two in-range prefixes: losing one keeps the condition present.
    received(
        &mut manager,
        source,
        1,
        vec![route_with_med(source, v4(2, 0, 0, 24), None)],
        vec![],
    );
    withdraw_injected(&mut manager, v4(1, 0, 0, 16));
    assert_eq!(state(&manager).0, ConditionObservation::Present);
    received(
        &mut manager,
        source,
        1,
        vec![],
        vec![(Prefix::V4(v4(2, 0, 0, 24)), 0)],
    );
    assert_eq!(state(&manager).0, ConditionObservation::Absent);
    settle(&mut manager, SETTLE).await;
    assert_eq!(applied(&manager), AppliedConditionalState::Advertise);
}

/// Overlapping ranges in two definitions: one prefix inside both drives
/// both; a prefix inside only the wider range drives only that one.
#[tokio::test(start_paused = true)]
async fn overlapping_ranges_across_definitions_track_independently() {
    let mut manager = manager();
    let _ = manager.install_conditional_advertisements(vec![
        ranged("wide", vec![range(v4(0, 0, 0, 8), None, Some(24))], SETTLE),
        ranged(
            "narrow",
            vec![range(v4(1, 0, 0, 16), Some(24), Some(24))],
            SETTLE,
        ),
    ]);
    inject(&mut manager, v4(1, 2, 0, 24), None);
    assert_eq!(observed(&manager, "wide"), ConditionObservation::Present);
    assert_eq!(observed(&manager, "narrow"), ConditionObservation::Present);

    inject(&mut manager, v4(2, 0, 0, 16), None);
    withdraw_injected(&mut manager, v4(1, 2, 0, 24));
    assert_eq!(observed(&manager, "wide"), ConditionObservation::Present);
    assert_eq!(observed(&manager, "narrow"), ConditionObservation::Absent);

    withdraw_injected(&mut manager, v4(2, 0, 0, 16));
    assert_eq!(observed(&manager, "wide"), ConditionObservation::Absent);
}

/// `ge`/`le` bounds are inclusive: a prefix one bit outside either bound
/// misses, and one on each bound matches.
#[tokio::test(start_paused = true)]
async fn range_bounds_match_inclusively_and_miss_one_bit_outside() {
    let mut manager = manager();
    let _ = manager.install_conditional_advertisements(vec![ranged(
        NAME,
        vec![range(v4(0, 0, 0, 8), Some(16), Some(24))],
        SETTLE,
    )]);
    for outside in [v4(0, 0, 0, 15), v4(0, 0, 0, 25), v4(0, 0, 0, 8)] {
        inject(&mut manager, outside, None);
        assert_eq!(
            state(&manager).0,
            ConditionObservation::Absent,
            "{outside} is outside ge 16 le 24"
        );
        withdraw_injected(&mut manager, outside);
    }
    for inside in [v4(0, 0, 0, 16), v4(0, 0, 0, 24)] {
        inject(&mut manager, inside, None);
        assert_eq!(
            state(&manager).0,
            ConditionObservation::Present,
            "{inside} is on a bound of ge 16 le 24"
        );
        withdraw_injected(&mut manager, inside);
        assert_eq!(state(&manager).0, ConditionObservation::Absent);
    }
}

fn v6(addr: &str, len: u8) -> Prefix {
    Prefix::V6(rustbgpd_wire::Ipv6Prefix::new(addr.parse().unwrap(), len))
}

fn v6_route(source: PeerId, prefix: Prefix) -> Route {
    let mut route = route_with_med(source, v4(0, 0, 0, 32), None);
    route.prefix = prefix;
    route
}

/// An IPv6 range (`2001:db8::/32 ge 40 le 48`) through the IPv6 trie: the
/// install rescan finds a held /48 under the range root and skips held
/// prefixes outside it, and received announcements and withdrawals match on
/// the bounds and miss one bit outside them, or outside the root.
#[tokio::test(start_paused = true)]
async fn ipv6_range_bounds_match_through_the_rescan_and_route_churn() {
    let mut manager = manager();
    let source = peer(1);
    peer_up(&mut manager, source, 1);
    let held = v6("2001:db8:1::", 48);
    let held_outside = [
        v6("2001:db8::", 32),
        v6("2001:db8:2::", 49),
        v6("2001:db9::", 48),
    ];
    received(
        &mut manager,
        source,
        1,
        std::iter::once(held)
            .chain(held_outside)
            .map(|prefix| v6_route(source, prefix))
            .collect(),
        vec![],
    );
    let _ = manager.install_conditional_advertisements(vec![ranged(
        NAME,
        vec![PrefixSetEntry {
            prefix: v6("2001:db8::", 32),
            ge: Some(40),
            le: Some(48),
        }],
        SETTLE,
    )]);
    assert_eq!(state(&manager).0, ConditionObservation::Present);
    let row = status(&manager, NAME);
    assert_eq!(row.conditions[0].present_count, 1);
    assert_eq!(row.conditions[0].present_sample, [held]);

    received(&mut manager, source, 1, vec![], vec![(held, 0)]);
    assert_eq!(
        state(&manager).0,
        ConditionObservation::Absent,
        "only the /48 was in range"
    );

    for outside in [
        v6("2001:db8::", 39),
        v6("2001:db8:3::", 49),
        v6("2001:db9:1::", 48),
    ] {
        received(
            &mut manager,
            source,
            1,
            vec![v6_route(source, outside)],
            vec![],
        );
        assert_eq!(
            state(&manager).0,
            ConditionObservation::Absent,
            "{outside} is outside 2001:db8::/32 ge 40 le 48"
        );
        received(&mut manager, source, 1, vec![], vec![(outside, 0)]);
    }
    for inside in [v6("2001:db8:100::", 40), v6("2001:db8:4::", 48)] {
        received(
            &mut manager,
            source,
            1,
            vec![v6_route(source, inside)],
            vec![],
        );
        assert_eq!(
            state(&manager).0,
            ConditionObservation::Present,
            "{inside} is on a bound of ge 40 le 48"
        );
        received(&mut manager, source, 1, vec![], vec![(inside, 0)]);
        assert_eq!(state(&manager).0, ConditionObservation::Absent);
    }
}

/// The status view of a range entry: its bounds, its own state, the count of
/// present in-range prefixes, and at most eight of them in address order.
/// An entry with only evaluation errors in range reports `unknown`.
#[tokio::test(start_paused = true)]
async fn status_reports_range_counts_with_a_bounded_sample() {
    let mut manager = manager();
    let mut definition = ranged(
        NAME,
        vec![
            range(v4(0, 0, 0, 8), None, Some(24)),
            range(v4(200, 0, 0, 16), Some(24), None),
            PrefixSetEntry::exact(condition()),
        ],
        SETTLE,
    );
    definition.condition_policy = Some(med_guard());
    let _ = manager.install_conditional_advertisements(vec![definition]);
    for octet in (1..=10).rev() {
        inject(&mut manager, v4(octet, 0, 0, 16), Some(0));
    }
    inject(&mut manager, v4(200, 0, 7, 24), Some(u32::MAX));

    let row = status(&manager, NAME);
    assert_eq!(
        condition_states(&row),
        [
            ("10.0.0.0/8 le 24".to_string(), "present"),
            ("10.200.0.0/16 ge 24".to_string(), "unknown"),
            (condition().to_string(), "absent"),
        ]
    );
    let wide = &row.conditions[0];
    assert_eq!(wide.present_count, 10);
    assert_eq!(
        wide.present_sample,
        (1..=8)
            .map(|octet| Prefix::V4(v4(octet, 0, 0, 16)))
            .collect::<Vec<_>>()
    );
    assert_eq!(row.conditions[1].present_count, 0);
    assert_eq!(row.conditions[1].present_sample, Vec::<Prefix>::new());
    assert_eq!(row.observed, "present");
}

/// The status view reads each entry's tracked count and the head of its own
/// set: a range holding many present prefixes costs at most
/// `CONDITION_STATUS_SAMPLE` prefix visits per entry, not a walk of the
/// range, and an entry overlapping another keeps its own count.
#[tokio::test(start_paused = true)]
async fn status_work_is_bounded_per_entry() {
    let mut manager = manager();
    let _ = manager.install_conditional_advertisements(vec![ranged(
        NAME,
        vec![
            range(v4(0, 0, 0, 8), None, Some(32)),
            range(v4(1, 0, 0, 16), Some(24), Some(24)),
        ],
        SETTLE,
    )]);
    for a in 1..=4 {
        for b in 0..50 {
            inject(&mut manager, v4(a, b, 0, 24), None);
        }
    }
    let before = manager.conditional_advertisement_status_prefix_visits();
    let row = status(&manager, NAME);
    assert_eq!(
        manager.conditional_advertisement_status_prefix_visits() - before,
        2 * crate::manager::conditional_advertisement::CONDITION_STATUS_SAMPLE,
        "one sample per entry, not a walk of the 200 present prefixes"
    );
    assert_eq!(row.conditions[0].present_count, 200);
    assert_eq!(row.conditions[1].present_count, 50);

    // Withdrawing a prefix inside both ranges updates both counts.
    withdraw_injected(&mut manager, v4(1, 0, 0, 24));
    let row = status(&manager, NAME);
    assert_eq!(row.conditions[0].present_count, 199);
    assert_eq!(row.conditions[1].present_count, 49);
    assert_eq!(
        row.conditions[1].present_sample[0],
        Prefix::V4(v4(1, 1, 0, 24))
    );
}

/// The status query copies the tracked per-prefix observations: it visits
/// no condition candidate and evaluates no `condition_policy`, however many
/// candidates the condition prefix holds.
#[tokio::test(start_paused = true)]
async fn status_query_evaluates_no_policy() {
    let mut manager = manager();
    let _ = manager.install_conditional_advertisements(vec![definition(
        ConditionalAdvertiseIf::Absent,
        Some(med_guard()),
        SETTLE,
    )]);
    for octet in 1..=10 {
        let source = peer(octet);
        peer_up(&mut manager, source, 1);
        received(
            &mut manager,
            source,
            1,
            vec![route_with_med(source, prefix(1), Some(7))],
            vec![],
        );
    }
    assert!(manager.conditional_advertisement_candidate_visits() >= 10);
    let before = manager.conditional_advertisement_candidate_visits();
    let status = manager.conditional_advertisement_status();
    assert_eq!(
        condition_states(&status[0]),
        [(condition().to_string(), "absent")]
    );
    assert_eq!(
        manager.conditional_advertisement_candidate_visits(),
        before,
        "the status query must not evaluate condition candidates"
    );
}

/// Route churn on one condition prefix re-observes only that prefix: the
/// other prefixes of the same definition keep their cached observations
/// instead of re-evaluating their candidates on the actor.
#[tokio::test(start_paused = true)]
async fn route_churn_reobserves_only_the_affected_condition_prefix() {
    let mut manager = manager();
    let mut multi = definition(ConditionalAdvertiseIf::Absent, Some(med_guard()), SETTLE);
    multi.condition_prefixes = (1..=3)
        .map(|octet| PrefixSetEntry::exact(Prefix::V4(prefix(octet))))
        .collect();
    let _ = manager.install_conditional_advertisements(vec![multi]);
    for octet in 1..=10 {
        let source = peer(octet);
        peer_up(&mut manager, source, 1);
        received(
            &mut manager,
            source,
            1,
            vec![
                route_with_med(source, prefix(2), Some(7)),
                route_with_med(source, prefix(3), Some(7)),
            ],
            vec![],
        );
    }
    let before = manager.conditional_advertisement_candidate_visits();
    let source = peer(11);
    peer_up(&mut manager, source, 1);
    received(
        &mut manager,
        source,
        1,
        vec![route_with_med(source, prefix(1), Some(7))],
        vec![],
    );
    assert_eq!(
        manager.conditional_advertisement_candidate_visits() - before,
        1,
        "only the one candidate on the churned prefix is visited"
    );
    let status = manager.conditional_advertisement_status();
    assert!(
        status[0]
            .conditions
            .iter()
            .all(|condition| condition.state == "absent")
    );
}

/// Two neighbors on one link-local address, on different interfaces, both
/// attached: the status names each one with its interface, in address then
/// interface order.
#[tokio::test(start_paused = true)]
async fn status_names_same_address_attachments_by_interface() {
    let mut manager = manager();
    let scoped =
        |name: &str| crate::PeerEndpoint::new("fe80::1".parse().unwrap(), Some(name), None);
    let _ = manager.handle_install_conditional_advertisements(
        crate::ConditionalAdvertisementSet {
            definitions: vec![absent_if(SETTLE)],
            attachments: [scoped("eth1"), scoped("eth0")]
                .into_iter()
                .map(|endpoint| (endpoint, vec![Arc::from(NAME)]))
                .collect(),
        },
        &[],
    );
    let backup = status(&manager, NAME);
    assert_eq!(backup.attached_neighbors, [scoped("eth0"), scoped("eth1")]);
}

/// A retiring copy, which the peer manager installs for a peer still
/// registered after the configuration edited the definition it names, is
/// never evaluated. It stays `pending`, so it suppresses what it controls
/// even while its condition says advertise, across a later install and
/// condition changes, and it publishes no metric series and no status.
#[tokio::test(start_paused = true)]
async fn a_retiring_copy_stays_pending_and_unpublished() {
    const COPY: &str = "backup (retiring)";
    let metrics = BgpMetrics::new();
    let mut manager = manager_with(&metrics);
    let mut copy = absent_if(Duration::ZERO);
    copy.name = Arc::from(COPY);
    copy.retiring = true;
    let copy_applied = |manager: &RibManager| {
        manager
            .conditional_advertisement_state(COPY)
            .expect("the copy is installed")
            .1
    };
    let _ =
        manager.install_conditional_advertisements(vec![absent_if(Duration::ZERO), copy.clone()]);
    // The condition is absent: the configured definition advertises at once.
    assert_eq!(applied(&manager), AppliedConditionalState::Advertise);
    // Mutation-red: evaluating the copy like any definition advertises too.
    assert_eq!(copy_applied(&manager), AppliedConditionalState::Pending);

    let _ = manager.install_conditional_advertisements(vec![absent_if(Duration::ZERO), copy]);
    inject(&mut manager, prefix(1), None);
    withdraw_injected(&mut manager, prefix(1));
    settle(&mut manager, SETTLE).await;
    assert_eq!(applied(&manager), AppliedConditionalState::Advertise);
    assert_eq!(copy_applied(&manager), AppliedConditionalState::Pending);

    let labelled = metrics.registry().gather().iter().any(|family| {
        family
            .get_metric()
            .iter()
            .any(|metric| metric.get_label().iter().any(|label| label.value() == COPY))
    });
    assert!(!labelled, "no metric series names the copy");
    let names: Vec<String> = manager
        .conditional_advertisement_status()
        .iter()
        .map(|status| status.name.to_string())
        .collect();
    assert_eq!(names, [NAME]);
}

/// Every series of `name`, of any conditional-advertisement metric.
fn series_named(metrics: &BgpMetrics, name: &str) -> usize {
    metrics
        .registry()
        .gather()
        .iter()
        .flat_map(|family| family.get_metric().iter())
        .filter(|metric| metric.get_label().iter().any(|label| label.value() == name))
        .count()
}

/// A retiring copy that takes the name of a published definition, at an
/// install or by a rollback, reaps that definition's series, and no full
/// re-observation (here the restore's) scans a retiring copy's condition.
#[tokio::test(start_paused = true)]
async fn a_retiring_copy_reaps_a_published_namesake_and_is_never_scanned() {
    const COPY: &str = "backup (retiring)";
    let metrics = BgpMetrics::new();
    let mut manager = manager_with(&metrics);
    let named = |retiring: bool| {
        let mut definition = absent_if(Duration::ZERO);
        definition.name = Arc::from(COPY);
        definition.retiring = retiring;
        definition
    };
    let _ = manager.install_conditional_advertisements(vec![named(false)]);
    assert!(
        series_named(&metrics, COPY) > 0,
        "the configured definition publishes"
    );
    // Mutation-red: inserting the copy without reaping its namesake keeps
    // the configured definition's series.
    let _ = manager.install_conditional_advertisements(vec![named(true)]);
    assert_eq!(
        series_named(&metrics, COPY),
        0,
        "replaced by a retiring copy"
    );

    let (capture, _) = manager.install_conditional_advertisements(vec![named(false)]);
    assert!(series_named(&metrics, COPY) > 0);
    // Mutation-red: a restore that counts the retiring copy as a restored
    // namesake keeps the series.
    let _ = manager.restore_conditional_advertisements(capture);
    assert_eq!(
        series_named(&metrics, COPY),
        0,
        "rolled back to the retiring copy"
    );

    // The restore re-observes every definition; the copy's condition is
    // present, but it is not scanned. Mutation-red: scanning it sees present.
    inject(&mut manager, prefix(1), None);
    let (capture, _) = manager.install_conditional_advertisements(Vec::new());
    let _ = manager.restore_conditional_advertisements(capture);
    let (observed, applied, _) = manager.conditional_advertisement_state(COPY).unwrap();
    assert_eq!(applied, AppliedConditionalState::Pending);
    assert_ne!(observed, ConditionObservation::Present, "never scanned");
}

#[tokio::test(start_paused = true)]
async fn ordinary_summary_and_general_drains_yield_to_the_due_service_opportunity() {
    let (_primary, rx) = mpsc::channel(2);
    let (general_tx, general_rx) = mpsc::channel(2);
    let (summary_tx, summary_rx) = mpsc::channel(2);
    let metrics = BgpMetrics::new();
    let mut manager = RibManager::new(rx, general_rx, None, None, metrics.clone());
    manager.summary_rx = Some(summary_rx);
    let _ = manager.install_conditional_advertisements(vec![absent_if(SETTLE)]);
    manager.service_deadline = Some(tokio::time::Instant::now() + super::super::FLUSH_POLL_BUDGET);
    let (reply, mut general) = oneshot::channel();
    general_tx
        .try_send(RibUpdate::QueryLocRibCount { reply })
        .unwrap();
    let (reply, mut summary) = oneshot::channel();
    summary_tx
        .try_send(crate::update::RibSummaryQuery::NeighborRibSnapshots {
            peers: vec![],
            comparison: None,
            include_retained: crate::RetainedRows::None,
            reply,
        })
        .unwrap();
    tokio::time::advance(SETTLE + super::super::FLUSH_POLL_BUDGET).await;
    manager.drain_queries(super::super::QUERY_BUDGET_PER_CHUNK);
    assert!(matches!(
        general.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    assert!(matches!(
        summary.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    assert!(permitted_gauge(&metrics) < 0.5);
    assert!(!manager.offer_paced_service());
    assert!(general.try_recv().is_ok());
    assert!(permitted_gauge(&metrics) > 0.5);
    assert!(matches!(
        summary.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    assert!(manager.offer_paced_service());
    assert!(summary.try_recv().is_ok());
}

#[tokio::test(start_paused = true)]
async fn a_parked_general_mutation_waits_for_the_last_captured_primary_and_its_expiry() {
    let (primary, rx) = mpsc::channel(2);
    let (general, qr) = mpsc::channel(2);
    let metrics = BgpMetrics::new();
    let mut manager = RibManager::new(rx, qr, None, None, metrics.clone());
    let _ = manager.install_conditional_advertisements(vec![absent_if(SETTLE)]);
    tokio::time::advance(SETTLE).await;
    let now = tokio::time::Instant::now();
    manager.service_deadline = Some(now);
    let (reply, mut counted) = oneshot::channel();
    primary
        .try_send(RibUpdate::QueryLocRibCount { reply })
        .unwrap();
    manager.expiry_cutoffs.observe(
        super::super::ExpiryTimer::Conditional,
        Some(now),
        now,
        manager.primary_backlog(),
    );
    let (reply, mut applied) = oneshot::channel();
    general
        .try_send(RibUpdate::ReplacePeerExportPolicies {
            preparation: None,
            replacements: vec![],
            reply,
        })
        .unwrap();
    assert!(!manager.offer_paced_service());
    assert!(
        manager
            .drain_before_expiry(super::super::ExpiryTimer::Conditional)
            .await
    );
    assert!(counted.try_recv().is_ok());
    assert!(manager.expiry_cutoffs.any_exhausted());
    manager.drain_query_budget(1, true);
    assert!(matches!(
        applied.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    assert!(permitted_gauge(&metrics) < 0.5);
    assert!(!manager.offer_paced_service());
    assert!(permitted_gauge(&metrics) > 0.5);
    manager.drain_query_budget(1, true);
    assert!(applied.try_recv().unwrap().is_ok());
}

/// A held definition is not judged again when its source peer's group
/// changes: its datasets still have the old contents until the publish.
#[tokio::test(start_paused = true)]
async fn a_held_definition_is_not_judged_when_its_source_changes_group() {
    let (_handle, policy) = dataset_guard();
    let source = peer(1);
    let mut manager = manager();
    peer_up(&mut manager, source, 1);
    let route = route_with_med(source, prefix(1), None);
    received(&mut manager, source, 1, vec![route], vec![]);
    let held = definition(ConditionalAdvertiseIf::Present, Some(policy), SETTLE);
    let _ = manager.handle_install_conditional_advertisements(
        crate::ConditionalAdvertisementSet {
            definitions: vec![held],
            attachments: BTreeMap::new(),
        },
        &["allowed".to_string()],
    );
    assert_eq!(state(&manager).0, ConditionObservation::Unknown);
    manager.handle_set_peer_policy_context(source, Some("transit".to_string()));
    assert_eq!(state(&manager).0, ConditionObservation::Unknown);
}
