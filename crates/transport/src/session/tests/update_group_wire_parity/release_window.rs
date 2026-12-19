//! Startup release can publish a selected row while another input still owns its ingest permit.
use std::collections::BTreeSet;
use std::task::{Context, Waker};

use rustbgpd_rib::{
    SelectionDeferralConfig, SelectionDeferralWaiterConfig, ingest_budget::IngestBudget,
};

use super::*;

const FAMILY: (Afi, Safi) = (Afi::Ipv4, Safi::Unicast);
const OLD: u8 = 51;
const HELD: u8 = 52;
const LATER: u8 = 53;
const MEMBERS: u8 = 34;

fn tagged(n: u8) -> Route {
    let mut row = make_sourced_route(C, v4_prefix(n), 65_100);
    AttrSet::edit(&mut row.attributes, |attrs| {
        attrs.push(PathAttribute::Communities(vec![0xFDE8_0000 + u32::from(n)]));
    });
    row
}

fn member(n: u8) -> Ipv4Addr {
    Ipv4Addr::new(203, 0, 113, n)
}

async fn connect(run: &mut Run, n: u8) {
    let addr = member(n);
    let mut peer = PeerConfig::new(LOCAL_ASN, 65_002, CLUSTER_ID);
    peer.families = vec![FAMILY];
    let mut config = TransportConfig::new(peer, SocketAddr::new(addr.into(), 179));
    config.route_server_client = true;
    run.establish(addr, config, PolicyChain::new(vec![])).await;
}

async fn setup(run: &mut Run, waiter: PeerId) {
    register_test_source(&run.rib_tx, PeerId::from_ipv4(C), 0).await;
    connect(run, 1).await;
    run.routes(C, vec![tagged(OLD)], vec![]).await;
    run.settle().await;
    run.send(RibUpdate::SetPeerGracefulRestartContext {
        peer: waiter,
        session_id: 1,
        peer_restart_state: false,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: vec![FAMILY],
        peer_enhanced_refresh: true,
        peer_llgr_families: vec![],
        local_llgr_stale_time: 0,
    })
    .await;
    register_test_source(&run.rib_tx, waiter, 1).await;
    run.routes(C, vec![tagged(HELD)], vec![]).await;
    run.settle().await;
    for n in 2..=MEMBERS {
        connect(run, n).await;
    }
    let mut labels = BTreeSet::new();
    for receiver in &run.receivers {
        let (reply, result) = oneshot::channel();
        run.rib_tx
            .try_send(RibUpdate::QueryPeerUpdateGroup {
                peer: PeerId::from_ipv4(receiver.addr),
                reply,
            })
            .unwrap();
        labels.insert(result.await.unwrap());
    }
    assert_eq!(labels.len(), 1);
    assert!(labels.first().unwrap().starts_with("group:"));
}

fn work_counts(metrics: &BgpMetrics) -> BTreeMap<String, u64> {
    metrics
        .registry()
        .gather()
        .into_iter()
        .find(|family| family.name() == "bgp_rib_actor_work_duration_seconds")
        .unwrap()
        .get_metric()
        .iter()
        .map(|series| {
            let unit = series
                .get_label()
                .iter()
                .find(|label| label.name() == "work_unit")
                .unwrap();
            (
                unit.value().to_owned(),
                series.get_histogram().get_sample_count(),
            )
        })
        .collect()
}

#[tokio::test]
async fn staged_release_preserves_receiver_history_across_an_open_ingest_window() {
    run_release_window(ReleaseOrder::Overlap, false).await;
}

#[tokio::test]
async fn settled_ingest_preserves_late_receiver_history_before_release() {
    run_release_window(ReleaseOrder::Settled, false).await;
}

#[tokio::test]
async fn late_markers_run_before_a_younger_update_spends_its_credit() {
    run_release_window(ReleaseOrder::Overlap, true).await;
}

#[tokio::test]
async fn queued_gr_end_precedes_due_selection_expiry_on_each_receiver() {
    run_release_window(ReleaseOrder::BeforeExpiry, false).await;
}

/// Continuous primary ingest must not extend an already pending distribution
/// or defer the release marker walk behind it.
#[tokio::test]
async fn marker_walk_finishes_under_continuous_update_ingest() {
    const POLL_LIMIT: usize = 32;
    let waiter = PeerId::from_ipv4(A);
    let (mut run, manager) = Run::unstarted(false);
    let mut actor = Box::pin(
        manager
            .with_selection_deferral(SelectionDeferralConfig {
                timeout: Duration::from_secs(60),
                waiters: vec![SelectionDeferralWaiterConfig {
                    peer: waiter.into(),
                    families: vec![FAMILY],
                }],
            })
            .run(),
    );
    tokio::select! {
        () = setup(&mut run, waiter) => {}
        () = &mut actor => panic!("RIB stopped during registration"),
    }
    queue_updates(&mut run, false).await;
    run.send(RibUpdate::EndOfRib {
        peer: waiter,
        session_id: 1,
        afi: FAMILY.0,
        safi: FAMILY.1,
    })
    .await;

    let mut marked = BTreeSet::new();
    let mut polls = 0;
    while polls < POLL_LIMIT {
        for step in 0..2 {
            let n = 100 + u8::try_from((polls * 2 + step) % 100).unwrap();
            run.rib_tx
                .try_send(unicast_update(C, vec![tagged(n)], vec![]))
                .unwrap();
        }
        assert!(
            actor
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        polls += 1;
        for receiver in &mut run.receivers {
            while let Ok(update) = receiver.session.outbound_rx.try_recv() {
                if update.end_of_rib.contains(&FAMILY) {
                    marked.insert(receiver.addr);
                }
                receiver.session.test_drain_outbound(update).await;
            }
        }
        if marked.len() == usize::from(MEMBERS - 1) {
            break;
        }
    }
    assert_eq!(
        marked.len(),
        usize::from(MEMBERS - 1),
        "marker walk did not finish within {POLL_LIMIT} polls"
    );
    assert!(!marked.contains(&member(1)));
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReleaseOrder {
    Settled,
    Overlap,
    BeforeExpiry,
}

async fn queue_updates(
    run: &mut Run,
    queued_successor: bool,
) -> (Arc<IngestBudget>, Arc<IngestBudget>) {
    let budget = IngestBudget::new();
    run.send(RibUpdate::SessionRoutes {
        permit: budget.charge(2),
        routes: Box::new(unicast_update(
            C,
            vec![tagged(LATER)],
            vec![Prefix::V4(v4_prefix(OLD))],
        )),
    })
    .await;

    let younger = IngestBudget::new();
    if queued_successor {
        run.send(RibUpdate::SessionRoutes {
            permit: younger.charge(1),
            routes: Box::new(unicast_update(C, vec![tagged(LATER)], vec![])),
        })
        .await;
    }

    (budget, younger)
}

async fn run_release_window(order: ReleaseOrder, queued_successor: bool) {
    let waiter = PeerId::from_ipv4(A);
    let (mut run, manager) = Run::unstarted(false);
    let mut actor = Box::pin(
        manager
            .with_selection_deferral(SelectionDeferralConfig {
                timeout: Duration::from_secs(60),
                waiters: vec![SelectionDeferralWaiterConfig {
                    peer: waiter.into(),
                    families: vec![FAMILY],
                }],
            })
            .run(),
    );
    tokio::select! {
        () = setup(&mut run, waiter) => {}
        () = &mut actor => panic!("RIB stopped during registration"),
    }

    let before = work_counts(&run.metrics);
    let eor = || RibUpdate::EndOfRib {
        peer: waiter,
        session_id: 1,
        afi: FAMILY.0,
        safi: FAMILY.1,
    };
    if order != ReleaseOrder::Settled {
        run.send(eor()).await;
    }
    let (budget, younger) = queue_updates(&mut run, queued_successor).await;

    if order == ReleaseOrder::BeforeExpiry {
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(61)).await;
        tokio::time::resume();
    }
    if order == ReleaseOrder::Settled {
        tokio::select! {
            () = run.settle() => {}
            () = &mut actor => panic!("RIB stopped before release"),
        }
        assert_eq!(budget.unfinished(), 0);
        run.send(eor()).await;
    }

    drive_release(
        &mut run,
        &mut actor,
        order,
        &before,
        &budget,
        &younger,
        queued_successor,
    )
    .await;
    if order == ReleaseOrder::BeforeExpiry {
        let releases = counter_samples(&run.metrics, "bgp_selection_deferral_releases_total");
        assert!(
            releases
                .iter()
                .any(|(labels, count)| labels["family"] == "ipv4_unicast"
                    && labels["reason"] == "all_eor"
                    && (*count - 1.0).abs() < f64::EPSILON)
        );
    }
    run.manager = Some(tokio::spawn(actor));
    run.routes(C, vec![], vec![Prefix::V4(v4_prefix(HELD))])
        .await;
    run.settle().await;

    let frames = run.finish().await.frames;
    for (addr, frames) in frames {
        check_receiver(addr, &frames);
    }
}

async fn drive_release(
    run: &mut Run,
    actor: &mut std::pin::Pin<Box<impl Future<Output = ()>>>,
    order: ReleaseOrder,
    before: &BTreeMap<String, u64>,
    budget: &IngestBudget,
    younger: &IngestBudget,
    queued_successor: bool,
) {
    let mut delivered = BTreeSet::new();
    let mut markers = BTreeSet::new();
    for _ in 0..256 {
        assert!(
            actor
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        let first_delivery = delivered.is_empty();
        for receiver in &mut run.receivers {
            while let Ok(update) = receiver.session.outbound_rx.try_recv() {
                if update
                    .announce
                    .iter()
                    .any(|row| row.prefix == Prefix::V4(v4_prefix(HELD)))
                {
                    assert!(delivered.insert(receiver.addr));
                }
                if update.end_of_rib.contains(&FAMILY) {
                    if queued_successor && markers.is_empty() {
                        assert_eq!(budget.unfinished(), 0);
                        assert_eq!(younger.unfinished(), 1);
                    }
                    assert!(delivered.contains(&receiver.addr));
                    assert!(markers.insert(receiver.addr));
                }
                receiver.session.test_drain_outbound(update).await;
            }
        }
        if order == ReleaseOrder::Overlap && first_delivery && !delivered.is_empty() {
            assert!(
                delivered.len() < run.receivers.len(),
                "delivery is still staged"
            );
            let at_delivery = work_counts(&run.metrics);
            assert_eq!(at_delivery["route_chunk"], before["route_chunk"] + 1);
            assert_eq!(
                at_delivery["exact_export_retire"],
                before["exact_export_retire"]
            );
            assert_eq!(budget.unfinished(), 2);
        }
        if markers.len() == usize::from(MEMBERS - 1) && budget.unfinished() == 0 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(delivered.len(), usize::from(MEMBERS));
    assert_eq!(markers.len(), usize::from(MEMBERS - 1));
    assert!(!markers.contains(&member(1)));
    assert_eq!(budget.unfinished(), 0);
}

fn check_receiver(addr: Ipv4Addr, frames: &[Vec<u8>]) {
    let wire = trace(frames);
    let key = |n| ((1, 1), vec![24, 10, 200, n]);
    assert_eq!(wire.state.keys().collect::<Vec<_>>(), [&key(LATER)]);
    assert!(matches!(&wire.events[&key(LATER)][..], [(_, Some(_))]));
    let held = &wire.events[&key(HELD)];
    assert!(matches!(&held[..], [(_, Some(_)), (_, None)]));
    assert_eq!(wire.eors[&(1, 1)].len(), 1);
    let marker = &wire.eors[&(1, 1)][0];
    if addr == member(1) {
        assert!(matches!(
            &wire.events[&key(OLD)][..],
            [(_, Some(_)), (_, None)]
        ));
        assert!(!marker.contains_key(&key(HELD)));
    } else {
        assert!(!wire.events.contains_key(&key(OLD)), "stale initial export");
        assert_eq!(marker.get(&key(HELD)), Some(&1));
    }
    for n in [OLD, HELD, LATER] {
        let Some(events) = wire.events.get(&key(n)) else {
            continue;
        };
        let (raw, _) = events[0].1.as_ref().unwrap();
        let attrs = rustbgpd_wire::attribute::decode_path_attributes(raw, true, &[]).unwrap();
        let expected = tagged(n).attributes;
        assert_eq!(attrs.len(), expected.len());
        assert!(
            expected.iter().all(|attribute| attrs.contains(attribute)),
            "{attrs:?}"
        );
    }
}
