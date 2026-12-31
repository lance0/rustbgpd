//! ADR-0140 planner, discovery and controller tests. The `netns` module
//! drives the real controller against kernel bonds and veths.

use rustbgpd_rib::PeerId;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::time::Duration;

use rustbgpd_evpn_linux::AdminLinkState;
use rustbgpd_rib::EvpnSessionsSync;
use tokio::time::Instant;

use super::receipt::{HostIdentity, LinkIdentity, NetnsId, OwnedLink};
use super::*;
use crate::config::{CoreIsolationBinding, CoreIsolationSnapshot, EvpnCoreIsolationConfig};

fn settings(hold: u64, backstop: u64) -> EvpnCoreIsolationConfig {
    EvpnCoreIsolationConfig {
        enabled: true,
        uplinks: Vec::new(),
        hold_after_sync_seconds: hold,
        backstop_seconds: backstop,
    }
}

fn bindings(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|n| (*n).to_string()).collect()
}

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

/// Sessions up and synced, with `bond0`'s remote ES peers.
fn core_up(synced: bool, peers: &[&str]) -> Observation {
    Observation {
        sessions: EvpnSessionsSync {
            established: 1,
            stale: 0,
            synced,
        },
        uplinks_down: false,
        peers: Some(BTreeMap::from([(
            "bond0".to_string(),
            peers.iter().map(|p| ip(p)).collect(),
        )])),
    }
}

/// Every EVPN session down and nothing GR-retained.
fn core_lost() -> Observation {
    Observation::default()
}

fn hold(planner: &HoldPlanner) -> bool {
    matches!(planner.decision("bond0"), HoldDecision::Hold(_))
}

/// A released planner whose core is up with one remote ES peer latched.
fn steady(hold_secs: u64, backstop: u64) -> HoldPlanner {
    let mut planner = HoldPlanner::released(&settings(hold_secs, backstop));
    planner.observe(
        &bindings(&["bond0"]),
        &core_up(true, &["10.0.0.2"]),
        Instant::now(),
    );
    assert_eq!(planner.decision("bond0"), HoldDecision::Release("released"));
    planner
}

#[tokio::test(start_paused = true)]
async fn boot_hold_holds_every_binding_until_sync_settles() {
    let b = bindings(&["bond0", "bond1"]);
    let mut planner = HoldPlanner::startup(&settings(10, 180), Instant::now());
    planner.expire(&b, Instant::now());
    assert_eq!(
        planner.decision("bond0"),
        HoldDecision::Hold("startup_hold")
    );
    assert_eq!(
        planner.decision("bond1"),
        HoldDecision::Hold("startup_hold")
    );

    // Sessions come up but have not sent End-of-RIB: still held.
    tokio::time::advance(Duration::from_secs(20)).await;
    planner.observe(&b, &core_up(false, &[]), Instant::now());
    assert!(hold(&planner));
    // Synced: the settle hold starts, and the link stays down for it.
    planner.observe(&b, &core_up(true, &[]), Instant::now());
    tokio::time::advance(Duration::from_secs(9)).await;
    planner.observe(&b, &core_up(true, &[]), Instant::now());
    assert!(hold(&planner), "released before the settle hold elapsed");
    tokio::time::advance(Duration::from_secs(1)).await;
    let events = planner.observe(&b, &core_up(true, &[]), Instant::now());
    assert_eq!(planner.decision("bond0"), HoldDecision::Release("released"));
    assert_eq!(events[0].0, "released");
}

/// Before the first EVPN sync no peer can be latched, so a core lost then
/// stays under the startup hold instead of becoming a peerless (and so
/// released) isolation. After a sync it becomes an isolation hold.
#[tokio::test(start_paused = true)]
async fn core_lost_before_first_sync_keeps_the_startup_hold() {
    let b = bindings(&["bond0"]);
    let mut planner = HoldPlanner::startup(&settings(10, 180), Instant::now());
    planner.observe(&b, &core_up(false, &["10.0.0.2"]), Instant::now());
    planner.observe(&b, &core_lost(), Instant::now());
    assert_eq!(
        planner.decision("bond0"),
        HoldDecision::Hold("startup_hold")
    );

    planner.observe(&b, &core_up(true, &["10.0.0.2"]), Instant::now());
    planner.observe(&b, &core_lost(), Instant::now());
    assert_eq!(planner.decision("bond0"), HoldDecision::Hold("isolated"));
}

#[tokio::test(start_paused = true)]
async fn isolation_holds_a_segment_whose_peer_was_seen_while_the_core_was_up() {
    let b = bindings(&["bond0"]);
    let mut planner = steady(10, 180);
    let events = planner.observe(&b, &core_lost(), Instant::now());
    assert_eq!(planner.decision("bond0"), HoldDecision::Hold("isolated"));
    assert_eq!(events[0].0, "isolated");
}

#[tokio::test(start_paused = true)]
async fn recovery_waits_for_sync_and_the_settle_hold_before_release() {
    let b = bindings(&["bond0"]);
    let mut planner = steady(10, 180);
    planner.observe(&b, &core_lost(), Instant::now());

    // Core back but not synced: recovering, held.
    planner.observe(&b, &core_up(false, &["10.0.0.2"]), Instant::now());
    assert_eq!(planner.decision("bond0"), HoldDecision::Hold("recovering"));
    tokio::time::advance(Duration::from_secs(60)).await;
    planner.observe(&b, &core_up(false, &["10.0.0.2"]), Instant::now());
    assert!(hold(&planner));
    // Synced: held for exactly the settle time.
    planner.observe(&b, &core_up(true, &["10.0.0.2"]), Instant::now());
    tokio::time::advance(Duration::from_secs(5)).await;
    // A sync blip restarts the settle hold.
    planner.observe(&b, &core_up(false, &["10.0.0.2"]), Instant::now());
    planner.observe(&b, &core_up(true, &["10.0.0.2"]), Instant::now());
    tokio::time::advance(Duration::from_secs(9)).await;
    planner.observe(&b, &core_up(true, &["10.0.0.2"]), Instant::now());
    assert!(hold(&planner));
    tokio::time::advance(Duration::from_secs(1)).await;
    planner.observe(&b, &core_up(true, &["10.0.0.2"]), Instant::now());
    assert_eq!(planner.decision("bond0"), HoldDecision::Release("released"));
}

#[tokio::test(start_paused = true)]
async fn backstop_releases_before_sync_with_a_warning_state() {
    let b = bindings(&["bond0"]);
    let mut planner = steady(10, 180);
    planner.observe(&b, &core_lost(), Instant::now());
    tokio::time::advance(Duration::from_secs(600)).await;
    // The backstop clock starts at the core-up edge, not at isolation.
    planner.observe(&b, &core_up(false, &["10.0.0.2"]), Instant::now());
    tokio::time::advance(Duration::from_secs(179)).await;
    planner.observe(&b, &core_up(false, &["10.0.0.2"]), Instant::now());
    assert!(hold(&planner));
    tokio::time::advance(Duration::from_secs(1)).await;
    let events = planner.observe(&b, &core_up(false, &["10.0.0.2"]), Instant::now());
    assert_eq!(events[0].0, "backstop_unsynced");
    assert_eq!(
        planner.decision("bond0"),
        HoldDecision::Release("backstop_released")
    );
    // The warning state holds until a sync is observed.
    planner.observe(&b, &core_up(false, &["10.0.0.2"]), Instant::now());
    assert_eq!(
        planner.decision("bond0"),
        HoldDecision::Release("backstop_released")
    );
    planner.observe(&b, &core_up(true, &["10.0.0.2"]), Instant::now());
    assert_eq!(planner.decision("bond0"), HoldDecision::Release("released"));

    // The startup backstop runs from daemon start, also with a RIB that
    // never answers.
    let start = Instant::now();
    let mut boot = HoldPlanner::startup(&settings(10, 180), start);
    tokio::time::advance(Duration::from_secs(180)).await;
    assert_eq!(boot.expire(&b, Instant::now())[0].0, "backstop_unsynced");
    assert_eq!(
        boot.decision("bond0"),
        HoldDecision::Release("backstop_released")
    );
}

#[tokio::test(start_paused = true)]
async fn gr_stale_retention_is_not_isolation() {
    let b = bindings(&["bond0"]);
    let mut planner = steady(10, 180);
    let stale = Observation {
        sessions: EvpnSessionsSync {
            established: 0,
            stale: 1,
            synced: false,
        },
        ..Observation::default()
    };
    planner.observe(&b, &stale, Instant::now());
    assert_eq!(planner.decision("bond0"), HoldDecision::Release("released"));
    // Once retention ends with no session back, the PE is isolated.
    planner.observe(&b, &core_lost(), Instant::now());
    assert_eq!(planner.decision("bond0"), HoldDecision::Hold("isolated"));
}

#[tokio::test(start_paused = true)]
async fn peer_latch_survives_the_last_session_down_flush_but_not_a_withdrawal() {
    let b = bindings(&["bond0"]);
    // The flush empties the Type 4 set in the same read that shows no
    // session: that read must not clear the latch.
    let mut planner = steady(10, 180);
    let flushed = Observation {
        peers: Some(BTreeMap::from([("bond0".to_string(), BTreeSet::new())])),
        ..core_lost()
    };
    planner.observe(&b, &flushed, Instant::now());
    assert_eq!(planner.decision("bond0"), HoldDecision::Hold("isolated"));

    // A peer that withdrew while the core was up leaves no other member:
    // isolation is suppressed and the CE keeps this PE.
    let mut planner = steady(10, 180);
    planner.observe(&b, &core_up(true, &[]), Instant::now());
    planner.observe(&b, &core_lost(), Instant::now());
    assert_eq!(
        planner.decision("bond0"),
        HoldDecision::Release("suppressed_no_peer")
    );
}

/// The controller reads sessions and Type 4 rows in one RIB turn through
/// the O(Type 4) snapshot, never a filtered walk of the EVPN Loc-RIB, and
/// latches peers only while EVPN is synced.
#[tokio::test]
async fn rib_poll_uses_one_indexed_snapshot_and_latches_only_when_synced() {
    let (rib_tx, mut rib_rx) = mpsc::channel(8);
    let mut controller = Controller::new(CoreIsolationDeps {
        rib_tx,
        metrics: BgpMetrics::new(),
        directory: None,
        start: Instant::now(),
    });
    controller.snapshot = Arc::new(snapshot("bond0", Some(esi(1))));
    let rib = tokio::spawn(async move {
        let mut synced = true;
        while let Some(update) = rib_rx.recv().await {
            match update {
                RibUpdate::QueryEvpnEsSnapshot { reply } => {
                    let _ = reply.send(rustbgpd_rib::EvpnEsSnapshot {
                        sessions: EvpnSessionsSync {
                            established: 1,
                            stale: 0,
                            synced,
                        },
                        es_routes: vec![remote_type4(esi(1), "10.0.0.2")],
                    });
                    synced = false;
                }
                RibUpdate::QueryEvpnRoutes { .. } => {
                    panic!("the poll must not walk the EVPN Loc-RIB")
                }
                _ => panic!("unexpected RIB query"),
            }
        }
    });
    let peers = controller
        .poll_rib()
        .await
        .expect("synced snapshot latches");
    assert_eq!(peers["bond0"], BTreeSet::from([ip("10.0.0.2")]));
    assert!(
        controller.poll_rib().await.is_none(),
        "an unsynced session cannot present its partial Type 4 set"
    );
    assert_eq!(controller.last_sessions.map(|s| s.established), Some(1));
    drop(controller);
    rib.await.unwrap();
}

fn snapshot_with(
    esi_text: &str,
    id: Option<rustbgpd_wire::EthernetSegmentIdentifier>,
    originator: &str,
) -> Arc<CoreIsolationSnapshot> {
    let mut snap = snapshot("bond0", id);
    let binding = snap.bindings.get_mut("bond0").unwrap();
    binding.esi_text = esi_text.to_string();
    binding.originator_ip = Some(ip(originator));
    Arc::new(snap)
}

#[tokio::test(start_paused = true)]
async fn removed_binding_loses_its_peer_even_without_a_rib_reading() {
    let mut controller = controller_with_three_members();
    controller.receipt.clear();
    controller.startup = false;
    let config = |id| {
        let mut next = snapshot("bond1", Some(esi(1)));
        if let Some(seed) = id {
            let mut added = snapshot("bond0", Some(esi(seed)));
            added.bindings.get_mut("bond0").unwrap().esi_text = "auto-lacp".into();
            next.bindings.extend(added.bindings);
        }
        Arc::new(next)
    };
    controller.apply_config(config(Some(2)));
    let up = core_up(true, &["10.0.0.2"]);
    controller.last_sessions = Some(up.sessions);
    controller.plan(&[], up.peers);
    controller.last_sessions = None;
    for next in [config(None), config(Some(3))] {
        controller.apply_config(next);
        controller.plan(&[], None);
    }
    controller.last_sessions = Some(core_lost().sessions);
    controller.plan(&[], None);
    assert_eq!(
        controller.planner.unwrap().decision("bond0"),
        HoldDecision::Release("suppressed_no_peer")
    );
}

/// An isolated binding whose segment identity changes on a live reload
/// loses its latch and its hold: its members go back up through the
/// guarded release, and it is not held again until a Type 4 is seen for
/// the new identity. An `auto-lacp` ESI that only goes unresolved (its
/// own members are held down) keeps the hold.
#[tokio::test(start_paused = true)]
async fn identity_change_drops_the_peer_latch_and_the_hold() {
    let isolated = |steps: Vec<Arc<CoreIsolationSnapshot>>| {
        let (rib_tx, _rib_rx) = mpsc::channel(1);
        let mut controller = Controller::new(CoreIsolationDeps {
            rib_tx,
            metrics: BgpMetrics::new(),
            directory: None,
            start: Instant::now(),
        });
        controller.startup = false;
        controller.apply_config(snapshot_with("auto-lacp", Some(esi(1)), "10.0.0.1"));
        let b = bindings(&["bond0"]);
        let planner = controller.planner.as_mut().unwrap();
        planner.observe(&b, &core_up(true, &["10.0.0.2"]), Instant::now());
        planner.observe(&b, &core_lost(), Instant::now());
        assert_eq!(planner.decision("bond0"), HoldDecision::Hold("isolated"));
        for next in steps {
            controller.apply_config(next);
        }
        let planner = controller.planner.as_mut().unwrap();
        let decision = planner.decision("bond0");
        // Still isolated: without a fresh Type 4 it is never re-held.
        planner.observe(&b, &core_lost(), Instant::now());
        assert_eq!(planner.decision("bond0"), decision);
        decision
    };
    let unresolved = || snapshot_with("auto-lacp", None, "10.0.0.1");
    for steps in [
        vec![snapshot_with(
            "00:00:00:00:00:00:00:00:00:07",
            Some(esi(7)),
            "10.0.0.1",
        )],
        vec![snapshot_with("auto-lacp", Some(esi(9)), "10.0.0.1")],
        vec![snapshot_with("auto-lacp", Some(esi(1)), "10.0.0.5")],
        // A CE replaced behind the bond: unresolved, then a different ESI.
        vec![
            unresolved(),
            snapshot_with("auto-lacp", Some(esi(9)), "10.0.0.1"),
        ],
    ] {
        assert_eq!(
            isolated(steps),
            HoldDecision::Release("suppressed_no_peer"),
            "a new segment identity must not inherit the old peer latch"
        );
    }
    for steps in [
        vec![unresolved()],
        vec![
            unresolved(),
            snapshot_with("auto-lacp", Some(esi(1)), "10.0.0.1"),
        ],
    ] {
        assert_eq!(
            isolated(steps),
            HoldDecision::Hold("isolated"),
            "an auto-lacp ESI lost to our own hold, or regained unchanged, is the same segment"
        );
    }
}

/// A peer counts only if seen while the core was up by both signals.
/// Synced sessions behind dead uplinks latch nothing, so after the startup
/// backstop the next isolation does not take the links down again. A later
/// legitimate hold is not suppressed by the backstop.
#[tokio::test(start_paused = true)]
async fn uplink_isolation_latches_no_peer_across_the_startup_backstop() {
    let b = bindings(&["bond0"]);
    let uplinks_dead = Observation {
        uplinks_down: true,
        ..core_up(true, &["10.0.0.2"])
    };
    let mut planner = HoldPlanner::startup(&settings(10, 180), Instant::now());
    planner.observe(&b, &uplinks_dead, Instant::now());
    tokio::time::advance(Duration::from_secs(180)).await;
    planner.observe(&b, &uplinks_dead, Instant::now());
    assert_eq!(
        planner.decision("bond0"),
        HoldDecision::Release("backstop_released")
    );
    planner.observe(&b, &uplinks_dead, Instant::now());
    assert_eq!(
        planner.decision("bond0"),
        HoldDecision::Release("suppressed_no_peer"),
        "a peer seen behind dead uplinks must not re-hold the links after the backstop"
    );

    // Uplinks back and synced: the peer latches; losing the uplinks again
    // is a real isolation and holds.
    planner.observe(&b, &core_up(true, &["10.0.0.2"]), Instant::now());
    planner.observe(&b, &uplinks_dead, Instant::now());
    assert_eq!(planner.decision("bond0"), HoldDecision::Hold("isolated"));
}

/// Failures outrank `disabled`: a release that fails after the table is
/// disabled, or after the binding is removed, stays visible.
#[test]
fn release_failure_after_disable_is_reported_not_disabled() {
    let metrics = BgpMetrics::with_registry(prometheus::Registry::new());
    let (rib_tx, _rib_rx) = mpsc::channel(1);
    let mut controller = Controller::new(CoreIsolationDeps {
        rib_tx,
        metrics: metrics.clone(),
        directory: None,
        start: Instant::now(),
    });
    let active = |interface: &str| -> Vec<String> {
        metrics
            .registry()
            .gather()
            .iter()
            .filter(|f| f.name() == "evpn_es_core_isolation_state")
            .flat_map(|f| f.get_metric().to_vec())
            .filter(|m| {
                (m.get_gauge().get_value() - 1.0).abs() < f64::EPSILON
                    && m.get_label()
                        .iter()
                        .any(|l| l.name() == "interface" && l.value() == interface)
            })
            .flat_map(|m| {
                m.get_label()
                    .iter()
                    .filter(|l| l.name() == "state")
                    .map(|l| l.value().to_string())
                    .collect::<Vec<_>>()
            })
            .collect()
    };
    let mut disabled = snapshot("bond0", Some(esi(1)));
    disabled.settings.as_mut().unwrap().enabled = false;
    controller.apply_config(Arc::new(disabled.clone()));
    controller.publish_states();
    assert_eq!(active("bond0"), ["disabled"]);

    controller.runtime.get_mut("bond0").unwrap().action_failed = true;
    controller.publish_states();
    assert_eq!(active("bond0"), ["action_failed"]);

    // The binding leaves the config while one of its releases fails.
    let mut unbound = disabled;
    unbound.bindings.clear();
    controller.apply_config(Arc::new(unbound));
    controller
        .runtime
        .entry("bond0".to_string())
        .or_default()
        .action_failed = true;
    controller.publish_states();
    assert_eq!(active("bond0"), ["action_failed"]);
    controller.runtime.get_mut("bond0").unwrap().action_failed = false;
    controller.publish_states();
    assert!(active("bond0").is_empty(), "series go once nothing fails");
}

/// The table and the binding leave together, and the kernel does not answer
/// the first release. The fault is reported until a later pass finds the
/// member up.
#[tokio::test]
async fn a_failed_release_after_removal_ends_with_the_release() {
    let mut controller = controller_with_three_members();
    controller.receipt.truncate(1);
    let mut removed = snapshot("bond0", Some(esi(1)));
    controller.apply_config(Arc::new(removed.clone()));
    controller.publish_states();
    removed.settings = None;
    removed.bindings.clear();
    controller.apply_config(Arc::new(removed));
    controller.links = Some(kernel(vec![Err(libc::ENOMEM)]));
    let failed = |controller: &Controller| {
        let families = controller.deps.metrics.registry().gather();
        families
            .iter()
            .filter(|family| family.name() == "evpn_es_core_isolation_state")
            .flat_map(prometheus::proto::MetricFamily::get_metric)
            .any(|series| series.get_gauge().get_value() > 0.0)
    };
    for (admin_up, fault) in [(false, true), (true, false)] {
        let links = [
            link(3, "bond0", None, true),
            link(7, "m0", Some(3), admin_up),
        ];
        controller.act(&links).await;
        controller.publish_states();
        assert_eq!(controller.receipt.is_empty(), !fault);
        assert_eq!(failed(&controller), fault);
    }
}

/// Disabling or removing the table clears the signal gauge, and an
/// unbound interface loses its state series.
#[test]
fn disable_and_unbind_leave_no_stale_series() {
    let metrics = BgpMetrics::with_registry(prometheus::Registry::new());
    let (rib_tx, _rib_rx) = mpsc::channel(1);
    let mut controller = Controller::new(CoreIsolationDeps {
        rib_tx,
        metrics: metrics.clone(),
        directory: None,
        start: Instant::now(),
    });
    let series = |family: &str| -> usize {
        metrics
            .registry()
            .gather()
            .iter()
            .filter(|f| f.name() == family)
            .map(|f| f.get_metric().len())
            .sum()
    };
    controller.apply_config(Arc::new(snapshot("bond0", Some(esi(1)))));
    controller.publish_states();
    metrics.set_evpn_core_isolated(true, false);
    assert!(series("evpn_es_core_isolation_state") > 0);
    assert_eq!(series("evpn_core_isolated"), 2);

    // Disabled in place: the binding reports `disabled`, the signals go.
    let mut disabled = snapshot("bond0", Some(esi(1)));
    disabled.settings.as_mut().unwrap().enabled = false;
    controller.apply_config(Arc::new(disabled));
    controller.publish_states();
    assert_eq!(series("evpn_core_isolated"), 0);

    // Unbound: the interface's state series are removed.
    let mut unbound = snapshot("bond0", Some(esi(1)));
    unbound.bindings.clear();
    controller.apply_config(Arc::new(unbound));
    controller.publish_states();
    assert_eq!(series("evpn_es_core_isolation_state"), 0);

    // Removed table with a binding left: no series either.
    metrics.set_evpn_core_isolated(true, true);
    let mut removed = snapshot("bond0", Some(esi(1)));
    removed.settings = None;
    controller.apply_config(Arc::new(removed));
    controller.publish_states();
    assert_eq!(series("evpn_es_core_isolation_state"), 0);
    assert_eq!(series("evpn_core_isolated"), 0);
}

fn esi(seed: u8) -> rustbgpd_wire::EthernetSegmentIdentifier {
    rustbgpd_wire::EthernetSegmentIdentifier::new([0, 0, 0, 0, 0, 0, 0, 0, 0, seed])
}

fn remote_type4(
    id: rustbgpd_wire::EthernetSegmentIdentifier,
    originator: &str,
) -> rustbgpd_rib::route::EvpnRibRoute {
    use rustbgpd_wire::{EvpnEs, ExtendedCommunity, PathAttribute};
    rustbgpd_rib::route::EvpnRibRoute {
        route: EvpnRoute::Es(EvpnEs {
            rd: crate::test_support::rd(65000, 100),
            esi: id,
            originator_ip: ip(originator),
        }),
        next_hop: ip(originator),
        link_local_next_hop: None,
        peer: PeerId::from_addr(ip(originator)),
        attributes: rustbgpd_rib::AttrSet::new(vec![PathAttribute::ExtendedCommunities(vec![
            ExtendedCommunity::es_import_rt(crate::evpn_segment::es_import_rt_from_esi(id)),
        ])]),
        received_at: std::time::Instant::now(),
        origin_type: rustbgpd_rib::route::RouteOrigin::Ibgp,
        peer_router_id: "192.0.2.1".parse().unwrap(),
        is_stale: false,
        is_llgr_stale: false,
    }
}

fn snapshot(
    interface: &str,
    id: Option<rustbgpd_wire::EthernetSegmentIdentifier>,
) -> CoreIsolationSnapshot {
    CoreIsolationSnapshot {
        settings: Some(settings(10, 180)),
        bindings: BTreeMap::from([(
            interface.to_string(),
            CoreIsolationBinding {
                esi_text: "00:00:00:00:00:00:00:00:00:01".to_string(),
                esi: id,
                collision: false,
                originator_ip: Some(ip("10.0.0.1")),
            },
        )]),
    }
}

#[test]
fn peers_count_only_other_originators_with_the_es_import_rt() {
    let bindings = snapshot("bond0", Some(esi(1))).bindings;
    let mut no_rt = remote_type4(esi(1), "10.0.0.3");
    no_rt.attributes = rustbgpd_rib::AttrSet::new(Vec::new());
    let routes = vec![
        remote_type4(esi(1), "10.0.0.2"),
        remote_type4(esi(1), "10.0.0.1"),
        remote_type4(esi(2), "10.0.0.4"),
        no_rt,
    ];
    assert_eq!(
        peers_by_binding(&bindings, &routes)["bond0"],
        BTreeSet::from([ip("10.0.0.2")])
    );
    // An `auto-lacp` binding with no ready ESI keeps its latch.
    assert!(peers_by_binding(&snapshot("bond0", None).bindings, &routes).is_empty());
}

#[test]
fn colliding_bond_forgets_its_peers_and_ignores_the_winning_segment() {
    let (config, esis, prior) = crate::config::auto_lacp_collision();
    let snapshot = Arc::new(config.core_isolation_snapshot(&esis));
    let explicit = snapshot.bindings["eth9"].esi.unwrap();
    let names = snapshot.bindings.keys().cloned().collect();
    // First latch a peer on a different, previously valid partner. A collision
    // is not a temporary loss of carrier caused by our own hold.
    let (rib_tx, _rx) = mpsc::channel(1);
    let mut controller = Controller::new(CoreIsolationDeps {
        rib_tx,
        metrics: BgpMetrics::new(),
        directory: None,
        start: Instant::now(),
    });
    controller.startup = false;
    controller.apply_config(Arc::new(prior));
    let old_esi = controller.snapshot.bindings["bond0"].esi.unwrap();
    let before = Observation {
        peers: Some(peers_by_binding(
            &controller.snapshot.bindings,
            &[remote_type4(old_esi, "10.0.0.3")],
        )),
        ..core_up(true, &[])
    };
    let planner = controller.planner.as_mut().unwrap();
    planner.observe(&names, &before, Instant::now());
    assert!(!planner.peers["bond0"].is_empty());
    controller.apply_config(Arc::clone(&snapshot));
    let planner = controller.planner.as_mut().unwrap();
    let routes = [remote_type4(explicit, "10.0.0.2")];
    let up = Observation {
        peers: Some(peers_by_binding(&snapshot.bindings, &routes)),
        ..core_up(true, &[])
    };
    let now = Instant::now();
    planner.observe(&names, &up, now);
    planner.observe(&names, &core_lost(), now);
    assert_eq!(
        planner.decision("bond0"),
        HoldDecision::Release("suppressed_no_peer")
    );
    assert!(matches!(planner.decision("eth9"), HoldDecision::Hold(_)));
}

fn link(ifindex: u32, name: &str, master: Option<u32>, admin_up: bool) -> AdminLinkState {
    AdminLinkState {
        ifindex,
        name: name.into(),
        admin_up,
        carrier: admin_up,
        is_bond: name.starts_with("bond"),
        master,
        lower: None,
        address: Some(vec![2, 0, 0, 0, 0, 1]),
        perm_address: None,
        bond_perm_hwaddr: master.map(|_| vec![2, 0, 0, 0, 1, u8::try_from(ifindex).unwrap()]),
    }
}

fn host() -> HostIdentity {
    HostIdentity {
        boot_id: "boot".into(),
        netns: NetnsId { dev: 1, ino: 2 },
    }
}

#[test]
fn uplink_under_a_bound_bond_is_excluded_so_isolation_can_release() {
    let snap = snapshot("bond0", Some(esi(1)));
    // eth1 was enslaved under the bound bond at runtime; the hold took it
    // down, so it has no carrier.
    let links = vec![
        link(3, "bond0", None, true),
        link(4, "eth1", Some(3), false),
        link(5, "eth2", None, false),
    ];
    let (down, overlaps) = uplink_signal(&["eth1".to_string()], &snap, &links, &[]);
    assert!(!down, "an excluded uplink cannot hold the PE isolated");
    assert_eq!(overlaps, vec![("eth1".to_string(), "bond0".to_string())]);

    // With it excluded, recovery releases the hold.
    let b = bindings(&["bond0"]);
    let mut planner = steady(0, 180);
    planner.observe(
        &b,
        &Observation {
            uplinks_down: true,
            ..core_up(true, &["10.0.0.2"])
        },
        Instant::now(),
    );
    assert!(hold(&planner));
    planner.observe(
        &b,
        &Observation {
            uplinks_down: down,
            ..core_up(true, &["10.0.0.2"])
        },
        Instant::now(),
    );
    planner.observe(
        &b,
        &Observation {
            uplinks_down: down,
            ..core_up(true, &["10.0.0.2"])
        },
        Instant::now(),
    );
    assert_eq!(planner.decision("bond0"), HoldDecision::Release("released"));

    // One redundant uplink with carrier keeps the PE connected; all
    // down isolates; a missing uplink counts as down.
    let uplinks = ["eth2".to_string(), "eth9".to_string()];
    assert!(uplink_signal(&uplinks, &snap, &links, &[]).0);
    let mut up = links.clone();
    up[2].carrier = true;
    assert!(!uplink_signal(&uplinks, &snap, &up, &[]).0);
}

/// `link` stacked on `lower` (`IFLA_LINK`), such as a VLAN.
fn stacked(ifindex: u32, name: &str, lower: u32) -> AdminLinkState {
    AdminLinkState {
        lower: Some(lower),
        ..link(ifindex, name, None, false)
    }
}

#[test]
fn uplink_stacked_on_a_bound_bond_is_excluded_so_isolation_can_release() {
    let snap = snapshot("bond0", Some(esi(1)));
    // The hold took bond0's members down, so bond0 and every VLAN on it
    // lost carrier.
    let mut links = vec![
        link(3, "bond0", None, false),
        link(7, "m0", Some(3), false),
        stacked(20, "bond0.100", 3),
        // QinQ: two hops down to the bound bond.
        stacked(21, "bond0.100.5", 20),
        // On a member of the bound bond: excluded through its master.
        stacked(22, "m0.200", 7),
        // A lower device that is gone, and a veth pair's IFLA_LINK cycle.
        stacked(23, "gone.300", 99),
        stacked(30, "v0", 31),
        stacked(31, "v1", 30),
    ];
    let (down, overlaps) = uplink_signal(&["bond0.100".to_string()], &snap, &links, &[]);
    assert!(!down, "our own hold must not keep the PE isolated");
    assert_eq!(
        overlaps,
        vec![("bond0.100".to_string(), "bond0".to_string())]
    );
    for uplink in ["bond0.100.5", "m0.200"] {
        let (_, overlaps) = uplink_signal(&[uplink.to_string()], &snap, &links, &[]);
        assert_eq!(overlaps, vec![(uplink.to_string(), "bond0".to_string())]);
    }

    // A broken or cyclic chain is not an overlap: the uplink stays in the
    // signal with its own carrier.
    let uplinks = ["gone.300".to_string(), "v0".to_string()];
    let (down, overlaps) = uplink_signal(&uplinks, &snap, &links, &[]);
    assert!(down && overlaps.is_empty());
    links[6].carrier = true;
    assert!(!uplink_signal(&uplinks, &snap, &links, &[]).0);
}

#[test]
fn discovery_downs_new_members_and_never_re_downs_an_override() {
    let binding = snapshot("bond0", Some(esi(1))).bindings["bond0"].clone();
    let links = vec![
        link(3, "bond0", None, true),
        link(7, "m0", Some(3), true),
        link(8, "m1", Some(3), true),
        link(9, "m2", Some(3), false),
        link(10, "other", None, true),
    ];
    let owned_m0 = OwnedLink {
        boot_id: host().boot_id,
        netns: host().netns,
        esi: binding.esi_text.clone(),
        binding: "bond0".into(),
        link: LinkIdentity::in_dump(&links[1], &links),
    };
    let actions = discover(
        "bond0",
        &binding,
        &links,
        std::slice::from_ref(&owned_m0),
        &BTreeSet::new(),
        &BTreeSet::new(),
        &BTreeSet::new(),
        &host(),
    );
    assert_eq!(actions.len(), 2, "{actions:?}");
    assert!(matches!(&actions[0], MemberAction::Overridden { entry, .. } if *entry == owned_m0));
    assert!(matches!(&actions[1], MemberAction::TakeDown(e) if e.link.name == "m1"));

    // After the override is recorded, discovery does not treat m0 as new.
    let overridden = BTreeSet::from([(7, "m0".to_string())]);
    let actions = discover(
        "bond0",
        &binding,
        &links,
        &[],
        &overridden,
        &BTreeSet::new(),
        &BTreeSet::new(),
        &host(),
    );
    assert_eq!(actions.len(), 1, "{actions:?}");
    assert!(matches!(&actions[0], MemberAction::TakeDown(e) if e.link.name == "m1"));

    // A link bound directly (not a bond) is its own member.
    let actions = discover(
        "other",
        &binding,
        &links,
        &[],
        &BTreeSet::new(),
        &BTreeSet::new(),
        &BTreeSet::new(),
        &host(),
    );
    assert!(matches!(&actions[..], [MemberAction::TakeDown(e)] if e.link.name == "other"));

    // An owned member seen outside the bond during this hold and enslaved
    // again comes back admin-up: it is taken down again, not overridden.
    let left_bond = BTreeSet::from([(7, "m0".to_string())]);
    let actions = discover(
        "bond0",
        &binding,
        &links,
        std::slice::from_ref(&owned_m0),
        &BTreeSet::new(),
        &left_bond,
        &BTreeSet::new(),
        &host(),
    );
    assert!(matches!(&actions[0], MemberAction::Redown { entry, .. } if *entry == owned_m0));
}

/// An `auto-lacp` binding the startup hold left unresolved cannot latch a
/// peer. A core lost after the first sync must keep the startup hold for
/// it, not suppress it as peerless and raise its members while isolated.
#[tokio::test(start_paused = true)]
async fn unlatched_binding_keeps_the_startup_hold_when_the_core_is_lost() {
    let b = bindings(&["bond0"]);
    let mut planner = HoldPlanner::startup(&settings(10, 180), Instant::now());
    tokio::time::advance(Duration::from_secs(20)).await;
    let unresolved = Observation {
        sessions: EvpnSessionsSync {
            established: 1,
            stale: 0,
            synced: true,
        },
        uplinks_down: false,
        // `peers_by_binding` omits a binding with no resolved ESI.
        peers: Some(BTreeMap::new()),
    };
    planner.observe(&b, &unresolved, Instant::now());
    tokio::time::advance(Duration::from_secs(5)).await;
    planner.observe(&b, &core_lost(), Instant::now());
    assert_eq!(
        planner.decision("bond0"),
        HoldDecision::Hold("startup_hold")
    );

    // An explicit binding that latched, even empty, is a peer record: the
    // startup hold becomes an isolation hold for it.
    let mut planner = HoldPlanner::startup(&settings(10, 180), Instant::now());
    planner.observe(&b, &core_up(true, &[]), Instant::now());
    planner.observe(&b, &core_lost(), Instant::now());
    assert_eq!(
        planner.decision("bond0"),
        HoldDecision::Release("suppressed_no_peer")
    );
}

/// A RIB that stops answering is no reading: nothing is decided on the
/// last one, and an isolation hold is released after `backstop_seconds`
/// without an answer, so a stall never pins links down.
#[tokio::test(start_paused = true)]
async fn stalled_rib_is_no_reading_and_cannot_pin_an_isolation_hold() {
    let (rib_tx, mut rib_rx) = mpsc::channel(8);
    let mut controller = Controller::new(CoreIsolationDeps {
        rib_tx,
        metrics: BgpMetrics::new(),
        directory: None,
        start: Instant::now(),
    });
    controller.snapshot = Arc::new(snapshot("bond0", Some(esi(1))));
    controller.planner = Some(HoldPlanner::startup(&settings(10, 180), Instant::now()));
    controller.last_sessions = Some(core_up(true, &[]).sessions);
    controller.plan(&[], None);
    // Hold every query unanswered.
    let rib = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Some(update) = rib_rx.recv().await {
            held.push(update);
        }
    });
    let started = Instant::now();
    assert!(controller.poll_rib().await.is_none());
    assert!(
        started.elapsed() < POLL_INTERVAL,
        "a stalled poll must not block the loop for a whole poll interval"
    );
    assert_eq!(
        controller.last_sessions, None,
        "a timed-out poll must not replay the last reading"
    );
    controller.plan(&[], None);
    tokio::time::advance(Duration::from_secs(11)).await;
    controller.last_sessions = Some(core_up(true, &[]).sessions);
    controller.plan(&[], None);
    assert!(hold(controller.planner.as_ref().unwrap()));
    tokio::time::advance(Duration::from_secs(10)).await;
    controller.plan(&[], None);
    assert!(!hold(controller.planner.as_ref().unwrap()));
    drop(controller);
    rib.await.unwrap();

    let b = bindings(&["bond0"]);
    let mut planner = steady(10, 180);
    planner.observe(&b, &core_lost(), Instant::now());
    assert_eq!(planner.decision("bond0"), HoldDecision::Hold("isolated"));
    planner.expire(&b, Instant::now());
    tokio::time::advance(Duration::from_secs(179)).await;
    planner.expire(&b, Instant::now());
    assert!(hold(&planner));
    tokio::time::advance(Duration::from_secs(1)).await;
    assert_eq!(planner.expire(&b, Instant::now())[0].0, "backstop_unsynced");
    assert_eq!(
        planner.decision("bond0"),
        HoldDecision::Release("backstop_released")
    );
}

/// Startup reconcile drops an ambiguous entry once nothing is left to
/// own (its link is gone, or the operator raised it) and keeps one whose
/// link is still down. Dropping never raises a link.
#[tokio::test]
async fn startup_reconcile_drops_ambiguous_entries_with_nothing_left_down() {
    let mut controller = controller_with_three_members();
    // m0 renamed and still down; m1 renamed and raised by the operator;
    // m2 deleted.
    let now = vec![
        link(3, "bond0", None, true),
        link(7, "m0x", Some(3), false),
        link(8, "m1x", Some(3), true),
    ];
    controller.links = Some(kernel(vec![Ok(now.clone())]));
    controller.reconcile_at_start(&now).await.unwrap();
    assert_eq!(names(&controller.receipt), ["m0"]);
}

/// A controller that took the members `m0` (7), `m1` (8) and `m2` (9) of
/// `bond0` (3) down.
fn controller_with_three_members() -> Controller {
    let (rib_tx, _rib_rx) = mpsc::channel(1);
    let mut controller = Controller::new(CoreIsolationDeps {
        rib_tx,
        metrics: BgpMetrics::new(),
        directory: None,
        start: Instant::now(),
    });
    controller.host = Some(host());
    let links = [
        link(3, "bond0", None, true),
        link(7, "m0", Some(3), false),
        link(8, "m1", Some(3), false),
        link(9, "m2", Some(3), false),
    ];
    controller.receipt = links[1..]
        .iter()
        .map(|member| OwnedLink {
            boot_id: host().boot_id,
            netns: host().netns,
            esi: "auto-lacp".into(),
            binding: "bond0".into(),
            link: LinkIdentity::in_dump(member, &links),
        })
        .collect();
    controller
}

fn names(receipt: &[OwnedLink]) -> Vec<&str> {
    receipt.iter().map(|e| e.link.name.as_str()).collect()
}

/// A kernel that lists only `bond0`. Each request for a single link takes
/// the next answer, an errno or the links that exist then; the last one
/// repeats.
fn kernel(mut answers: Vec<Result<Vec<AdminLinkState>, i32>>) -> AdminLinks {
    use netlink_packet_route::RouteNetlinkMessage;
    use netlink_packet_route::link::{LinkAttribute, LinkFlags, LinkMessage};
    use rtnetlink::packet_core::{ErrorMessage, NLM_F_DUMP, NetlinkPayload};

    let row = |state: AdminLinkState| {
        let mut link = LinkMessage::default();
        link.header.index = state.ifindex;
        if state.admin_up {
            link.header.flags = LinkFlags::Up;
        }
        if let Some(master) = state.master {
            link.attributes.push(LinkAttribute::Controller(master));
        }
        link.attributes.push(LinkAttribute::IfName(state.name));
        RouteNetlinkMessage::NewLink(link)
    };
    AdminLinks::from_handle(crate::scripted_socket::handle(move |request| {
        let NetlinkPayload::InnerMessage(RouteNetlinkMessage::GetLink(get)) = &request.payload
        else {
            panic!("unexpected request: {request:?}");
        };
        if request.header.flags & NLM_F_DUMP != 0 {
            let bond = row(link(3, "bond0", None, true));
            return crate::scripted_socket::dump((vec![bond], false));
        }
        let answer = if answers.len() > 1 {
            answers.remove(0)
        } else {
            answers[0].clone()
        };
        let link = answer.and_then(|links| {
            let found = links.into_iter().find(|l| l.ifindex == get.header.index);
            found.ok_or(libc::ENODEV)
        });
        let payload = match link {
            Ok(state) => NetlinkPayload::InnerMessage(row(state)),
            Err(errno) => {
                let mut error = ErrorMessage::default();
                error.code = std::num::NonZeroI32::new(-errno);
                NetlinkPayload::Error(error)
            }
        };
        vec![(payload, 0)]
    }))
}

/// A list can leave out a live link. Without its entry, the member would
/// stay down for good.
#[tokio::test]
async fn startup_reconcile_keeps_a_member_that_only_the_list_lost() {
    let mut controller = controller_with_three_members();
    let listed = [link(3, "bond0", None, true), link(7, "m0", Some(3), false)];
    let m1 = link(8, "m1", Some(3), false);
    controller.links = Some(kernel(vec![Ok(vec![m1])]));
    controller.reconcile_at_start(&listed).await.unwrap();
    assert_eq!(names(&controller.receipt), ["m0", "m1"], "m2 is gone");
}

/// An error is no answer: the whole receipt stays, and the next poll asks
/// again.
#[tokio::test]
async fn startup_reconcile_waits_until_the_kernel_answers() {
    let dir = tempfile::tempdir().unwrap();
    let mut controller = controller_with_three_members();
    controller.receipt_loaded = true;
    controller.store =
        Some(receipt::ReceiptStore::lock(std::fs::File::open(dir.path()).unwrap()).unwrap());
    controller.links = Some(kernel(vec![Ok(vec![]), Err(libc::ENOMEM), Ok(vec![])]));
    controller.step(false).await;
    assert_eq!(names(&controller.receipt), ["m0", "m1", "m2"]);
    controller.step(false).await;
    assert_eq!(names(&controller.receipt), [] as [&str; 0]);
}

#[tokio::test]
async fn foreign_namespace_is_not_proof_that_a_link_is_gone() {
    let mut controller = controller_with_three_members();
    controller.receipt.truncate(1);
    controller.receipt[0].netns.ino += 1;
    let entries = controller.receipt.clone();
    let links = kernel(vec![Ok(vec![])]);
    let kept = release_entries(&links, &host(), &[], entries.clone())
        .await
        .unwrap();
    controller.links = Some(links);
    controller.reconcile_at_start(&[]).await.unwrap();
    assert_eq!(controller.receipt, entries);
    assert_eq!(kept, entries);
}

#[tokio::test]
async fn release_helper_drops_only_entries_whose_link_is_gone() {
    let entries = controller_with_three_members().receipt;
    let listed = [link(3, "bond0", None, true)];
    let m1 = link(8, "m1", Some(3), false);
    let links = kernel(vec![Err(libc::ENOMEM), Ok(vec![m1])]);
    let kept = release_entries(&links, &host(), &listed, entries)
        .await
        .unwrap();
    assert_eq!(names(&kept), ["m0", "m1"], "m0 unknown, m1 still down");
}

/// Nothing may wait forever while the receipt is locked, and no answer
/// must not count as "gone". The check before a write asks the same way.
#[tokio::test(start_paused = true)]
async fn silent_kernel_keeps_every_entry() {
    let silent = || AdminLinks::from_handle(crate::scripted_socket::handle(|_| vec![]));
    let listed = [link(3, "bond0", None, true)];
    let limit = std::time::Duration::from_secs(60);
    let mut controller = controller_with_three_members();
    controller.links = Some(silent());
    let started = tokio::time::timeout(limit, controller.reconcile_at_start(&listed)).await;
    assert!(started.expect("startup waits without a limit").is_err());
    assert_eq!(names(&controller.receipt), ["m0", "m1", "m2"]);
    let listed_down = [link(3, "bond0", None, true), link(7, "m0", Some(3), false)];
    let entry = controller.receipt[0].clone();
    let raised = tokio::time::timeout(limit, controller.release_entry(&entry, &listed_down)).await;
    raised.expect("the check before a write waits without a limit");
    assert_eq!(names(&controller.receipt), ["m0", "m1", "m2"]);

    let entries = controller.receipt;
    let release = release_entries(&silent(), &host(), &listed, entries).await;
    assert_eq!(names(&release.unwrap()), ["m0", "m1", "m2"]);
}

#[test]
fn ambiguous_entry_is_stale_only_with_nothing_left_down() {
    use super::receipt::ambiguous_entry_is_stale as stale;
    let recorded = vec![link(3, "bond0", None, true), link(7, "m0", Some(3), false)];
    let entry = OwnedLink {
        boot_id: host().boot_id,
        netns: host().netns,
        esi: "auto-lacp".into(),
        binding: "bond0".into(),
        link: LinkIdentity::in_dump(&recorded[1], &recorded),
    };
    assert!(stale(&entry, &recorded[..1]), "link gone");
    assert!(stale(&entry, &[link(7, "m0x", None, true)]), "raised");
    assert!(!stale(&entry, &[link(7, "m0x", None, false)]), "still down");
    assert!(
        !stale(
            &entry,
            &[link(7, "m0x", None, true), link(9, "m0", None, false)]
        ),
        "a down candidate by name keeps it"
    );
}

/// A receipt that is unreadable on one pass and repaired before the next
/// clears the read error: bindings do not stay at `action_failed`.
#[test]
fn repaired_receipt_clears_the_read_error() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(
        dir.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    let receipt_path = dir.path().join(receipt::RECEIPT_FILE);
    std::fs::write(&receipt_path, b"not json").unwrap();
    std::fs::set_permissions(
        &receipt_path,
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )
    .unwrap();

    let metrics = BgpMetrics::with_registry(prometheus::Registry::new());
    let (rib_tx, _rib_rx) = mpsc::channel(1);
    let mut controller = Controller::new(CoreIsolationDeps {
        rib_tx,
        metrics: metrics.clone(),
        directory: None,
        start: Instant::now(),
    });
    controller.store =
        Some(receipt::ReceiptStore::lock(std::fs::File::open(dir.path()).unwrap()).unwrap());
    controller.apply_config(Arc::new(snapshot("bond0", Some(esi(1)))));
    let state = || -> Vec<String> {
        metrics
            .registry()
            .gather()
            .iter()
            .filter(|f| f.name() == "evpn_es_core_isolation_state")
            .flat_map(|f| f.get_metric().to_vec())
            .filter(|m| (m.get_gauge().get_value() - 1.0).abs() < f64::EPSILON)
            .flat_map(|m| {
                m.get_label()
                    .iter()
                    .filter(|l| l.name() == "state")
                    .map(|l| l.value().to_string())
                    .collect::<Vec<_>>()
            })
            .collect()
    };

    assert!(!controller.load_receipt());
    controller.publish_states();
    assert_eq!(state(), ["action_failed"]);

    std::fs::remove_file(&receipt_path).unwrap();
    assert!(controller.load_receipt());
    controller.publish_states();
    assert_eq!(
        state(),
        ["startup_hold"],
        "a repaired receipt must not leave the binding at action_failed"
    );
}

#[cfg(target_os = "linux")]
mod netns;

/// A controller with an empty receipt and a locked store.
fn controller_with_store() -> (Controller, tempfile::TempDir) {
    let mut controller = controller_with_three_members();
    controller.receipt.clear();
    controller.receipt_loaded = true;
    let directory = tempfile::tempdir().unwrap();
    controller.store =
        Some(receipt::ReceiptStore::lock(std::fs::File::open(directory.path()).unwrap()).unwrap());
    (controller, directory)
}

/// A kernel whose member `m0` (7) can be raised or lowered. Reads listed in
/// `silent_reads` get no answer; writes return no answer and lower `m0` only
/// after `land_after` writes.
fn member_kernel(
    state: std::sync::Arc<std::sync::Mutex<Vec<AdminLinkState>>>,
    writes: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    silent_reads: Vec<usize>,
    land_after: usize,
    end_on_write: bool,
    ack_writes: bool,
) -> AdminLinks {
    use netlink_packet_route::RouteNetlinkMessage;
    use netlink_packet_route::link::{LinkAttribute, LinkFlags, LinkMessage};
    use rtnetlink::packet_core::{ErrorMessage, NLM_F_DUMP, NetlinkPayload};

    let reads = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let row = |state: AdminLinkState| {
        let mut link = LinkMessage::default();
        link.header.index = state.ifindex;
        if state.admin_up {
            link.header.flags = LinkFlags::Up;
        }
        if let Some(master) = state.master {
            link.attributes.push(LinkAttribute::Controller(master));
        }
        link.attributes.push(LinkAttribute::IfName(state.name));
        RouteNetlinkMessage::NewLink(link)
    };
    AdminLinks::from_handle(crate::scripted_socket::handle(move |request| {
        let NetlinkPayload::InnerMessage(message) = &request.payload else {
            panic!("unexpected request: {request:?}");
        };
        match message {
            RouteNetlinkMessage::GetLink(get) => {
                if request.header.flags & NLM_F_DUMP != 0 {
                    let rows = state
                        .lock()
                        .unwrap()
                        .iter()
                        .cloned()
                        .map(row)
                        .collect::<Vec<_>>();
                    return crate::scripted_socket::dump((rows, false));
                }
                let read = reads.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
                if silent_reads.contains(&read) {
                    return Vec::new();
                }
                match state
                    .lock()
                    .unwrap()
                    .iter()
                    .find(|link| link.ifindex == get.header.index)
                {
                    Some(found) => vec![(NetlinkPayload::InnerMessage(row(found.clone())), 0)],
                    None => Vec::new(),
                }
            }
            RouteNetlinkMessage::SetLink(message) => {
                assert!(!end_on_write, "the connection ends");
                let write = writes.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
                if write > land_after {
                    let up = message.header.flags.contains(LinkFlags::Up);
                    for link in state.lock().unwrap().iter_mut() {
                        if link.ifindex == 7 {
                            link.admin_up = up;
                        }
                    }
                }
                if ack_writes {
                    vec![(NetlinkPayload::Error(ErrorMessage::default()), 0)]
                } else {
                    Vec::new()
                }
            }
            other => panic!("unexpected request: {other:?}"),
        }
    }))
}

fn m0_entry() -> (OwnedLink, Vec<AdminLinkState>) {
    let mut m0 = link(7, "m0", Some(3), true);
    m0.address = None;
    m0.bond_perm_hwaddr = None;
    let links = vec![link(3, "bond0", None, true), m0];
    let entry = OwnedLink {
        boot_id: host().boot_id,
        netns: host().netns,
        esi: "auto-lacp".into(),
        binding: "bond0".into(),
        link: LinkIdentity::in_dump(&links[1], &links),
    };
    (entry, links)
}

#[tokio::test(start_paused = true)]
async fn an_unconfirmed_take_down_is_retried_until_the_link_is_seen_down() {
    let (mut controller, _directory) = controller_with_store();
    let (entry, initial) = m0_entry();
    let state = std::sync::Arc::new(std::sync::Mutex::new(initial));
    let writes = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    controller.links = Some(member_kernel(
        std::sync::Arc::clone(&state),
        std::sync::Arc::clone(&writes),
        vec![3],
        1,
        false,
        false,
    ));
    controller.take_down(entry.clone()).await;
    assert_eq!(names(&controller.receipt), ["m0"]);
    assert!(
        controller.runtime["bond0"]
            .unconfirmed
            .contains(&(7, "m0".to_string()))
    );

    let binding = snapshot("bond0", Some(esi(1))).bindings["bond0"].clone();
    let up = state.lock().unwrap().clone();
    controller.hold_pass("bond0", &binding, &up).await;
    assert_eq!(writes.load(std::sync::atomic::Ordering::Relaxed), 2);
    assert_eq!(names(&controller.receipt), ["m0"]);
    assert!(
        !state
            .lock()
            .unwrap()
            .iter()
            .find(|l| l.ifindex == 7)
            .unwrap()
            .admin_up
    );
    assert!(
        !controller.runtime["bond0"]
            .unconfirmed
            .contains(&(7, "m0".to_string()))
    );

    // Seen down: held, no action. A later raise is an override.
    let down = state.lock().unwrap().clone();
    controller.hold_pass("bond0", &binding, &down).await;
    state
        .lock()
        .unwrap()
        .iter_mut()
        .find(|l| l.ifindex == 7)
        .unwrap()
        .admin_up = true;
    let raised = state.lock().unwrap().clone();
    controller.hold_pass("bond0", &binding, &raised).await;
    assert!(controller.receipt.is_empty(), "the raise is overridden");
}

#[tokio::test(start_paused = true)]
async fn a_definite_failed_take_down_drops_the_record_and_retries() {
    let (mut controller, _directory) = controller_with_store();
    let (entry, initial) = m0_entry();
    let state = std::sync::Arc::new(std::sync::Mutex::new(initial));
    let writes = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    controller.links = Some(member_kernel(
        std::sync::Arc::clone(&state),
        std::sync::Arc::clone(&writes),
        Vec::new(),
        99,
        false,
        false,
    ));
    controller.take_down(entry).await;
    assert!(
        controller.receipt.is_empty(),
        "the write definitely did not land"
    );
    let binding = snapshot("bond0", Some(esi(1))).bindings["bond0"].clone();
    let up = state.lock().unwrap().clone();
    controller.hold_pass("bond0", &binding, &up).await;
    assert_eq!(writes.load(std::sync::atomic::Ordering::Relaxed), 2);
    assert!(controller.receipt.is_empty(), "a definite failure drops it");
    controller.hold_pass("bond0", &binding, &up).await;
    assert_eq!(
        writes.load(std::sync::atomic::Ordering::Relaxed),
        3,
        "the next poll tries again"
    );
}

#[tokio::test(start_paused = true)]
async fn an_unconfirmed_raise_keeps_the_record() {
    let (mut controller, _directory) = controller_with_store();
    let (entry, mut initial) = m0_entry();
    initial[1].admin_up = false;
    let state = std::sync::Arc::new(std::sync::Mutex::new(initial.clone()));
    let writes = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    controller.receipt.push(entry.clone());
    controller.links = Some(member_kernel(
        std::sync::Arc::clone(&state),
        std::sync::Arc::clone(&writes),
        vec![3, 6],
        99,
        false,
        false,
    ));
    let down = initial.clone();
    controller.release_entry(&entry, &down).await;
    assert_eq!(names(&controller.receipt), ["m0"]);
    let kept = release_entries(
        controller.links.as_ref().unwrap(),
        &host(),
        &down,
        vec![entry],
    )
    .await
    .unwrap();
    assert_eq!(kept.len(), 1, "the helper keeps it too");
}

#[tokio::test(start_paused = true)]
async fn an_ended_connection_keeps_the_record() {
    let (mut controller, _directory) = controller_with_store();
    let (entry, mut initial) = m0_entry();
    initial[1].admin_up = false;
    let state = std::sync::Arc::new(std::sync::Mutex::new(initial.clone()));
    let writes = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    controller.receipt.push(entry.clone());
    controller.links = Some(member_kernel(
        std::sync::Arc::clone(&state),
        std::sync::Arc::clone(&writes),
        Vec::new(),
        99,
        true,
        false,
    ));
    let down = initial.clone();
    controller.release_entry(&entry, &down).await;
    assert_eq!(names(&controller.receipt), ["m0"]);

    // The helper uses a fresh connection; ending its write stream is the
    // same case.
    let handle = member_kernel(
        std::sync::Arc::clone(&state),
        std::sync::Arc::clone(&writes),
        Vec::new(),
        99,
        true,
        false,
    );
    let kept = release_entries(&handle, &host(), &down, vec![entry])
        .await
        .unwrap();
    assert_eq!(kept.len(), 1, "an ended write keeps the entry");
}

#[test]
fn an_unconfirmed_member_is_taken_down_again() {
    let links = vec![link(3, "bond0", None, true), link(7, "m0", Some(3), true)];
    let entry = OwnedLink {
        boot_id: host().boot_id,
        netns: host().netns,
        esi: "auto-lacp".into(),
        binding: "bond0".into(),
        link: LinkIdentity::in_dump(&links[1], &links),
    };
    let actions = discover(
        "bond0",
        &snapshot("bond0", Some(esi(1))).bindings["bond0"],
        &links,
        &[entry],
        &BTreeSet::new(),
        &BTreeSet::new(),
        &BTreeSet::from([(7, "m0".to_string())]),
        &host(),
    );
    assert!(
        matches!(&actions[..], [MemberAction::Redown { entry, .. }] if entry.link.ifindex == 7)
    );
}

/// A kernel that acknowledges the take-down, then another writer raises the
/// member before the next poll.
fn ack_then_raise_kernel(
    state: std::sync::Arc<std::sync::Mutex<Vec<AdminLinkState>>>,
    writes: std::sync::Arc<std::sync::atomic::AtomicUsize>,
) -> AdminLinks {
    use netlink_packet_route::RouteNetlinkMessage;
    use netlink_packet_route::link::{LinkAttribute, LinkFlags, LinkMessage};
    use rtnetlink::packet_core::{ErrorMessage, NLM_F_DUMP, NetlinkPayload};

    let row = |state: AdminLinkState| {
        let mut link = LinkMessage::default();
        link.header.index = state.ifindex;
        if state.admin_up {
            link.header.flags = LinkFlags::Up;
        }
        if let Some(master) = state.master {
            link.attributes.push(LinkAttribute::Controller(master));
        }
        link.attributes.push(LinkAttribute::IfName(state.name));
        RouteNetlinkMessage::NewLink(link)
    };
    AdminLinks::from_handle(crate::scripted_socket::handle(move |request| {
        let NetlinkPayload::InnerMessage(message) = &request.payload else {
            panic!("unexpected request: {request:?}");
        };
        match message {
            RouteNetlinkMessage::GetLink(get) => {
                if request.header.flags & NLM_F_DUMP != 0 {
                    let rows = state
                        .lock()
                        .unwrap()
                        .iter()
                        .cloned()
                        .map(row)
                        .collect::<Vec<_>>();
                    return crate::scripted_socket::dump((rows, false));
                }
                state
                    .lock()
                    .unwrap()
                    .iter()
                    .find(|link| link.ifindex == get.header.index)
                    .map(|found| vec![(NetlinkPayload::InnerMessage(row(found.clone())), 0)])
                    .unwrap_or_default()
            }
            RouteNetlinkMessage::SetLink(_) => {
                writes.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                for link in state.lock().unwrap().iter_mut() {
                    if link.ifindex == 7 {
                        link.admin_up = false;
                    }
                }
                for link in state.lock().unwrap().iter_mut() {
                    if link.ifindex == 7 {
                        link.admin_up = true;
                    }
                }
                vec![(NetlinkPayload::Error(ErrorMessage::default()), 0)]
            }
            other => panic!("unexpected request: {other:?}"),
        }
    }))
}

#[tokio::test(start_paused = true)]
async fn a_confirmed_take_down_is_not_read_or_repeated() {
    let (mut controller, _directory) = controller_with_store();
    let (entry, initial) = m0_entry();
    let state = std::sync::Arc::new(std::sync::Mutex::new(initial));
    let writes = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    controller.links = Some(ack_then_raise_kernel(
        std::sync::Arc::clone(&state),
        std::sync::Arc::clone(&writes),
    ));
    controller.take_down(entry).await;
    assert_eq!(writes.load(std::sync::atomic::Ordering::Relaxed), 1);
    assert_eq!(names(&controller.receipt), ["m0"]);
    assert!(
        controller
            .runtime
            .get("bond0")
            .is_none_or(|runtime| runtime.unconfirmed.is_empty())
    );

    state
        .lock()
        .unwrap()
        .iter_mut()
        .find(|l| l.ifindex == 7)
        .unwrap()
        .admin_up = true;
    let binding = snapshot("bond0", Some(esi(1))).bindings["bond0"].clone();
    let raised = state.lock().unwrap().clone();
    controller.hold_pass("bond0", &binding, &raised).await;
    assert_eq!(
        writes.load(std::sync::atomic::Ordering::Relaxed),
        1,
        "a confirmed write is never repeated after another writer raises the link"
    );
    assert!(controller.receipt.is_empty(), "the raise is Overridden");
}

#[tokio::test(start_paused = true)]
async fn an_unconfirmed_landed_take_down_clears_when_seen_down() {
    let (mut controller, _directory) = controller_with_store();
    let (entry, initial) = m0_entry();
    let state = std::sync::Arc::new(std::sync::Mutex::new(initial));
    let writes = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    controller.links = Some(member_kernel(
        std::sync::Arc::clone(&state),
        std::sync::Arc::clone(&writes),
        vec![3],
        0,
        false,
        false,
    ));
    controller.take_down(entry).await;
    assert_eq!(names(&controller.receipt), ["m0"]);
    assert!(
        controller.runtime["bond0"]
            .unconfirmed
            .contains(&(7, "m0".into()))
    );

    let binding = snapshot("bond0", Some(esi(1))).bindings["bond0"].clone();
    let down = state.lock().unwrap().clone();
    controller.hold_pass("bond0", &binding, &down).await;
    assert!(controller.runtime["bond0"].unconfirmed.is_empty());
    state
        .lock()
        .unwrap()
        .iter_mut()
        .find(|l| l.ifindex == 7)
        .unwrap()
        .admin_up = true;
    let raised = state.lock().unwrap().clone();
    controller.hold_pass("bond0", &binding, &raised).await;
    assert!(
        controller.receipt.is_empty(),
        "the next raise is Overridden"
    );
}

#[tokio::test(start_paused = true)]
async fn a_redown_timeout_clears_once_back_in_the_bond() {
    let (mut controller, _directory) = controller_with_store();
    let (entry, initial) = m0_entry();
    let state = std::sync::Arc::new(std::sync::Mutex::new(initial));
    let writes = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    controller.receipt.push(entry);
    controller
        .runtime
        .entry("bond0".into())
        .or_default()
        .left_bond
        .insert((7, "m0".into()));
    controller.links = Some(member_kernel(
        std::sync::Arc::clone(&state),
        std::sync::Arc::clone(&writes),
        vec![3],
        99,
        false,
        false,
    ));
    let binding = snapshot("bond0", Some(esi(1))).bindings["bond0"].clone();
    let up = state.lock().unwrap().clone();
    controller.hold_pass("bond0", &binding, &up).await;
    assert!(
        controller.runtime["bond0"]
            .unconfirmed
            .contains(&(7, "m0".into()))
    );
    assert!(
        controller.runtime["bond0"]
            .left_bond
            .contains(&(7, "m0".into()))
    );

    state
        .lock()
        .unwrap()
        .iter_mut()
        .find(|l| l.ifindex == 7)
        .unwrap()
        .admin_up = false;
    let down = state.lock().unwrap().clone();
    controller.hold_pass("bond0", &binding, &down).await;
    assert!(controller.runtime["bond0"].unconfirmed.is_empty());
    assert!(controller.runtime["bond0"].left_bond.is_empty());

    state
        .lock()
        .unwrap()
        .iter_mut()
        .find(|l| l.ifindex == 7)
        .unwrap()
        .admin_up = true;
    let raised = state.lock().unwrap().clone();
    controller.hold_pass("bond0", &binding, &raised).await;
    assert!(controller.receipt.is_empty(), "a later raise is Overridden");
}

#[tokio::test(start_paused = true)]
async fn one_silent_member_ends_the_pass() {
    let (mut controller, directory) = controller_with_store();
    let mut initial = vec![link(3, "bond0", None, true)];
    for (ifindex, name) in [(7, "m0"), (8, "m1"), (9, "m2")] {
        initial.push(link(ifindex, name, Some(3), true));
    }
    let state = std::sync::Arc::new(std::sync::Mutex::new(initial));
    controller.links = Some(AdminLinks::from_handle(crate::scripted_socket::handle(
        |_| Vec::new(),
    )));
    let binding = snapshot("bond0", Some(esi(1))).bindings["bond0"].clone();
    let up = state.lock().unwrap().clone();
    let started = tokio::time::Instant::now();
    controller.hold_pass("bond0", &binding, &up).await;
    assert_eq!(started.elapsed(), std::time::Duration::from_secs(5));
    assert!(
        controller.receipt.is_empty(),
        "no write was sent, so the receipt is empty"
    );
    let directory = std::fs::File::open(directory.path()).unwrap();
    assert!(!receipt::ReceiptStore::receipt_exists(&directory));
}

#[tokio::test(start_paused = true)]
async fn a_redown_that_is_already_down_clears_its_reasons() {
    let (mut controller, _directory) = controller_with_store();
    let (entry, mut links) = m0_entry();
    links[1].admin_up = false;
    controller.receipt.push(entry);
    controller
        .runtime
        .entry("bond0".into())
        .or_default()
        .left_bond
        .insert((7, "m0".into()));
    controller
        .runtime
        .entry("bond0".into())
        .or_default()
        .unconfirmed
        .insert((7, "m0".into()));
    let state = std::sync::Arc::new(std::sync::Mutex::new(links.clone()));
    let writes = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    controller.links = Some(member_kernel(
        std::sync::Arc::clone(&state),
        std::sync::Arc::clone(&writes),
        Vec::new(),
        99,
        false,
        true,
    ));
    let binding = snapshot("bond0", Some(esi(1))).bindings["bond0"].clone();
    // The dump is stale and still shows the member up.
    links[1].admin_up = true;
    controller.hold_pass("bond0", &binding, &links).await;
    assert_eq!(writes.load(std::sync::atomic::Ordering::Relaxed), 0);
    assert!(controller.runtime["bond0"].left_bond.is_empty());
    assert!(controller.runtime["bond0"].unconfirmed.is_empty());

    state
        .lock()
        .unwrap()
        .iter_mut()
        .find(|l| l.ifindex == 7)
        .unwrap()
        .admin_up = true;
    let raised = state.lock().unwrap().clone();
    controller.hold_pass("bond0", &binding, &raised).await;
    assert!(
        controller.receipt.is_empty(),
        "the later raise is Overridden"
    );
}

#[tokio::test(start_paused = true)]
async fn a_closed_link_subscription_drops_the_dead_handle() {
    let (config_tx, config_rx) = watch::channel(std::sync::Arc::default());
    let (event_tx, event_rx) = watch::channel(0u64);
    let stop = tokio_util::sync::CancellationToken::new();
    let mut controller = controller_with_three_members();
    controller.link_events = Some(event_rx);
    controller.links = Some(AdminLinks::from_handle(crate::scripted_socket::handle(
        |_| Vec::new(),
    )));
    let task_stop = stop.clone();
    let task = tokio::spawn(controller.run(config_rx, task_stop));
    tokio::time::advance(Duration::from_secs(2)).await;
    drop(event_tx);
    tokio::time::advance(Duration::from_secs(2)).await;
    stop.cancel();
    let controller = task.await.unwrap();
    drop(config_tx);
    assert!(
        controller.links.is_none(),
        "the dead handle is dropped so the next ensure_kernel reopens"
    );
}

#[tokio::test(start_paused = true)]
async fn a_timed_out_pre_write_read_never_claims_the_member() {
    let (mut controller, _directory) = controller_with_store();
    let (entry, initial) = m0_entry();
    let state = std::sync::Arc::new(std::sync::Mutex::new(initial));
    let writes = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    controller.links = Some(AdminLinks::from_handle(crate::scripted_socket::handle(
        |_| Vec::new(),
    )));
    controller.take_down(entry).await;
    assert_eq!(controller.receipt.len(), 0);
    assert_eq!(writes.load(std::sync::atomic::Ordering::Relaxed), 0);

    // The operator takes it down instead, and the core recovers.
    state
        .lock()
        .unwrap()
        .iter_mut()
        .find(|l| l.ifindex == 7)
        .unwrap()
        .admin_up = false;
    controller.links = Some(member_kernel(
        std::sync::Arc::clone(&state),
        std::sync::Arc::clone(&writes),
        Vec::new(),
        99,
        false,
        true,
    ));
    controller.release_all().await;
    assert_eq!(
        writes.load(std::sync::atomic::Ordering::Relaxed),
        0,
        "the daemon does not raise a member it never took down"
    );
}

#[tokio::test(start_paused = true)]
async fn a_definite_read_error_does_not_stop_the_pass() {
    let (mut controller, _directory) = controller_with_store();
    let mut initial = vec![link(3, "bond0", None, true)];
    for (ifindex, name) in [(7, "m0"), (8, "m1")] {
        let mut member = link(ifindex, name, Some(3), true);
        member.address = None;
        member.bond_perm_hwaddr = None;
        initial.push(member);
    }
    let state = std::sync::Arc::new(std::sync::Mutex::new(initial.clone()));
    let writes = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    controller.links = Some({
        use netlink_packet_route::RouteNetlinkMessage;
        use netlink_packet_route::link::{LinkAttribute, LinkFlags, LinkMessage};
        use rtnetlink::packet_core::{ErrorMessage, NLM_F_DUMP, NetlinkPayload};
        let state = std::sync::Arc::clone(&state);
        let writes = std::sync::Arc::clone(&writes);
        let row = |state: AdminLinkState| {
            let mut link = LinkMessage::default();
            link.header.index = state.ifindex;
            if state.admin_up {
                link.header.flags = LinkFlags::Up;
            }
            if let Some(master) = state.master {
                link.attributes.push(LinkAttribute::Controller(master));
            }
            link.attributes.push(LinkAttribute::IfName(state.name));
            RouteNetlinkMessage::NewLink(link)
        };
        AdminLinks::from_handle(crate::scripted_socket::handle(move |request| {
            let NetlinkPayload::InnerMessage(message) = &request.payload else {
                panic!("unexpected request: {request:?}");
            };
            match message {
                RouteNetlinkMessage::GetLink(get) => {
                    if request.header.flags & NLM_F_DUMP != 0 {
                        let rows = state
                            .lock()
                            .unwrap()
                            .iter()
                            .cloned()
                            .map(row)
                            .collect::<Vec<_>>();
                        return crate::scripted_socket::dump((rows, false));
                    }
                    if get.header.index == 7 {
                        let mut error = ErrorMessage::default();
                        error.code = std::num::NonZeroI32::new(-libc::EINVAL);
                        return vec![(NetlinkPayload::Error(error), 0)];
                    }
                    state
                        .lock()
                        .unwrap()
                        .iter()
                        .find(|link| link.ifindex == get.header.index)
                        .map(|found| vec![(NetlinkPayload::InnerMessage(row(found.clone())), 0)])
                        .unwrap_or_default()
                }
                RouteNetlinkMessage::SetLink(_) => {
                    writes.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    Vec::new()
                }
                other => panic!("unexpected request: {other:?}"),
            }
        }))
    });
    let binding = snapshot("bond0", Some(esi(1))).bindings["bond0"].clone();
    let up = state.lock().unwrap().clone();
    controller.hold_pass("bond0", &binding, &up).await;
    assert_eq!(
        writes.load(std::sync::atomic::Ordering::Relaxed),
        1,
        "the second member was still attempted in the same pass"
    );
    assert_eq!(names(&controller.receipt), [] as [&str; 0]);
}

fn pass_kernel(
    state: std::sync::Arc<std::sync::Mutex<Vec<AdminLinkState>>>,
    reads: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    silent: std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> AdminLinks {
    use netlink_packet_route::RouteNetlinkMessage;
    use netlink_packet_route::link::{LinkAttribute, LinkFlags, LinkMessage};
    use rtnetlink::packet_core::{ErrorMessage, NLM_F_DUMP, NetlinkPayload};

    let row = |state: AdminLinkState| {
        let mut link = LinkMessage::default();
        link.header.index = state.ifindex;
        if state.admin_up {
            link.header.flags = LinkFlags::Up;
        }
        if let Some(master) = state.master {
            link.attributes.push(LinkAttribute::Controller(master));
        }
        link.attributes.push(LinkAttribute::IfName(state.name));
        RouteNetlinkMessage::NewLink(link)
    };
    AdminLinks::from_handle(crate::scripted_socket::handle(move |request| {
        let NetlinkPayload::InnerMessage(message) = &request.payload else {
            panic!("unexpected request: {request:?}");
        };
        match message {
            RouteNetlinkMessage::GetLink(get) => {
                if request.header.flags & NLM_F_DUMP != 0 {
                    let rows = state
                        .lock()
                        .unwrap()
                        .iter()
                        .cloned()
                        .map(row)
                        .collect::<Vec<_>>();
                    return crate::scripted_socket::dump((rows, false));
                }
                reads.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if silent.load(std::sync::atomic::Ordering::Relaxed) {
                    return Vec::new();
                }
                state
                    .lock()
                    .unwrap()
                    .iter()
                    .find(|link| link.ifindex == get.header.index)
                    .map(|found| vec![(NetlinkPayload::InnerMessage(row(found.clone())), 0)])
                    .unwrap_or_default()
            }
            RouteNetlinkMessage::SetLink(message) => {
                let up = message.header.flags.contains(LinkFlags::Up);
                for link in state.lock().unwrap().iter_mut() {
                    if link.ifindex == message.header.index {
                        link.admin_up = up;
                    }
                }
                vec![(NetlinkPayload::Error(ErrorMessage::default()), 0)]
            }
            other => panic!("unexpected request: {other:?}"),
        }
    }))
}

fn links_without_mac(mut link: AdminLinkState) -> AdminLinkState {
    link.address = None;
    link.bond_perm_hwaddr = None;
    link
}

#[tokio::test(start_paused = true)]
async fn act_stops_the_whole_pass_after_one_unanswered_read() {
    let (mut controller, _directory) = controller_with_store();
    controller.receipt.clear();
    let mut snapshot = snapshot("bond0", Some(esi(1)));
    let mut bond1 = snapshot.bindings["bond0"].clone();
    bond1.esi_text = "00:00:00:00:00:00:00:00:00:02".into();
    bond1.esi = Some(esi(2));
    snapshot.bindings.insert("bond1".into(), bond1);
    let held: BTreeSet<String> = snapshot.bindings.keys().cloned().collect();
    controller.snapshot = std::sync::Arc::new(snapshot);
    let mut planner = HoldPlanner::startup(&settings(10, 180), Instant::now());
    planner.expire(&held, Instant::now());
    controller.planner = Some(planner);

    let initial = vec![
        link(3, "bond0", None, true),
        link(4, "bond1", None, true),
        links_without_mac(link(7, "m0", Some(3), true)),
        links_without_mac(link(8, "m1", Some(4), true)),
        links_without_mac(link(9, "m2", None, false)),
    ];
    let state = std::sync::Arc::new(std::sync::Mutex::new(initial.clone()));
    let reads = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let silent = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    controller.links = Some(pass_kernel(
        std::sync::Arc::clone(&state),
        std::sync::Arc::clone(&reads),
        std::sync::Arc::clone(&silent),
    ));
    let entry = OwnedLink {
        boot_id: host().boot_id,
        netns: host().netns,
        esi: "unbound".into(),
        binding: "bond9".into(),
        link: LinkIdentity::in_dump(&initial[4], &initial),
    };
    controller.receipt.push(entry);
    let started = Instant::now();
    controller.act(&initial).await;
    assert_eq!(reads.load(std::sync::atomic::Ordering::Relaxed), 1);
    assert!(started.elapsed() < Duration::from_secs(10));
    assert_eq!(
        names(&controller.receipt),
        ["m2"],
        "the release waits for the next pass"
    );

    silent.store(false, std::sync::atomic::Ordering::Relaxed);
    let updated = state.lock().unwrap().clone();
    controller.act(&updated).await;
    let routes = state.lock().unwrap();
    assert!(!routes.iter().find(|l| l.ifindex == 7).unwrap().admin_up);
    assert!(!routes.iter().find(|l| l.ifindex == 8).unwrap().admin_up);
    assert!(routes.iter().find(|l| l.ifindex == 9).unwrap().admin_up);
    assert_eq!(names(&controller.receipt), ["m0", "m1"]);
}

#[tokio::test(start_paused = true)]
async fn act_stops_releases_after_one_unanswered_read() {
    let (mut controller, _directory) = controller_with_store();
    controller.receipt.clear();
    let mut snapshot = snapshot("bond0", Some(esi(1)));
    snapshot.bindings.clear();
    controller.snapshot = std::sync::Arc::new(snapshot);
    controller.planner = Some(HoldPlanner::startup(&settings(10, 180), Instant::now()));

    let initial = vec![
        link(3, "bond0", None, true),
        links_without_mac(link(9, "m2", None, false)),
        links_without_mac(link(10, "m3", None, false)),
    ];
    let state = std::sync::Arc::new(std::sync::Mutex::new(initial.clone()));
    let reads = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let silent = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    controller.links = Some(pass_kernel(
        std::sync::Arc::clone(&state),
        std::sync::Arc::clone(&reads),
        std::sync::Arc::clone(&silent),
    ));
    for ifindex in [9, 10] {
        let index = initial.iter().position(|l| l.ifindex == ifindex).unwrap();
        controller.receipt.push(OwnedLink {
            boot_id: host().boot_id,
            netns: host().netns,
            esi: "unbound".into(),
            binding: "bond9".into(),
            link: LinkIdentity::in_dump(&initial[index], &initial),
        });
    }
    controller.act(&initial).await;
    assert_eq!(reads.load(std::sync::atomic::Ordering::Relaxed), 1);

    silent.store(false, std::sync::atomic::Ordering::Relaxed);
    let updated = state.lock().unwrap().clone();
    controller.act(&updated).await;
    let routes = state.lock().unwrap();
    assert!(routes.iter().find(|l| l.ifindex == 9).unwrap().admin_up);
    assert!(routes.iter().find(|l| l.ifindex == 10).unwrap().admin_up);
    assert_eq!(controller.receipt.len(), 0);
}
