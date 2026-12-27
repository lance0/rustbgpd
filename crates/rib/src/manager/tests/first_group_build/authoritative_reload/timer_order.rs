//! The same batch either claims a founder's plain table or builds a new one.
//! A timer can still change its input until the primary frontier has drained.
use super::*;
use crate::manager::tests::{
    conditional_advertisement::absent_if, lifecycle::test_session_routes_received, timer_cutoffs,
};
use std::cell::Cell;
use std::task::{Context, Waker};
use tokio::time::{Instant, advance};

const ROWS: u16 = 2049;
const TIMED: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 40);
const WAIT: Duration = Duration::from_secs(10);

fn arm(m: &mut RibManager, timer: ExpiryTimer, count: u16) -> Feed {
    let peer = peer_v4(TIMED);
    let family = DUAL[usize::from(timer == ExpiryTimer::SelectionDeferral)];
    let (out, rx) = mpsc::channel(128);
    let mut up = test_peer_up(peer, 1, out);
    let RibUpdate::PeerUp {
        sendable_families, ..
    } = &mut up
    else {
        unreachable!()
    };
    *sendable_families = if timer == ExpiryTimer::RtcEor {
        vec![(Afi::Ipv4, Safi::MplsVpn), (Afi::Ipv4, Safi::RtConstrain)]
    } else {
        vec![family]
    };
    if timer == ExpiryTimer::SelectionDeferral {
        classify(m, peer, family);
    }
    m.handle_update(up);
    if matches!(timer, ExpiryTimer::Conditional | ExpiryTimer::RtcEor) {
        return rx;
    }
    let rows = (0..count)
        .map(|i| {
            route(
                prefixes(ROWS + i)[usize::from(family == DUAL[1])],
                TIMED,
                100,
            )
        })
        .collect();
    m.handle_update(test_session_routes_received(peer, 1, rows));
    drain_route_chunks(m);
    m.handle_update(match timer {
        ExpiryTimer::GrStale => timer_cutoffs::restart(TIMED, 1, 10, 360),
        ExpiryTimer::LlgrStale => timer_cutoffs::llgr_end(TIMED),
        ExpiryTimer::RefreshWindow => RibUpdate::BeginRouteRefresh {
            peer,
            session_id: 1,
            afi: family.0,
            safi: family.1,
        },
        ExpiryTimer::SelectionDeferral => {
            assert!(m.selection_deferred(family));
            return rx;
        }
        _ => unreachable!(),
    });
    rx
}

fn classify(m: &mut RibManager, peer: PeerId, family: (Afi, Safi)) {
    m.handle_update(RibUpdate::SetPeerGracefulRestartContext {
        peer,
        session_id: 1,
        peer_restart_state: false,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: preserved([family]),
        peer_enhanced_refresh: true,
        peer_llgr_families: vec![],
        local_llgr_stale_time: 0,
    });
}

fn configured(
    mut m: RibManager,
    timer: ExpiryTimer,
    mut waiters: Vec<crate::SelectionDeferralWaiterConfig>,
) -> RibManager {
    if timer == ExpiryTimer::SelectionDeferral {
        waiters.push(crate::SelectionDeferralWaiterConfig {
            peer: peer_v4(TIMED).into(),
            families: vec![DUAL[1]],
        });
    }
    if !waiters.is_empty() {
        m = m.with_selection_deferral(crate::SelectionDeferralConfig {
            timeout: WAIT,
            waiters,
        });
    }
    if timer == ExpiryTimer::Conditional {
        let d = absent_if(WAIT);
        m = m.with_conditional_advertisements(crate::ConditionalAdvertisementSet {
            attachments: BTreeMap::from([(IpAddr::V4(TIMED).into(), vec![d.name.clone()])]),
            definitions: vec![d],
        });
    }
    m
}

#[tokio::test(start_paused = true)]
async fn staged_delivery_holds_every_protocol_deadline() {
    use ExpiryTimer::{Conditional, GrStale, LlgrStale, RefreshWindow, RtcEor, SelectionDeferral};
    for timer in [
        GrStale,
        LlgrStale,
        RefreshWindow,
        Conditional,
        SelectionDeferral,
        RtcEor,
    ] {
        Box::pin(during_delivery(timer)).await;
    }
}

async fn during_delivery(timer: ExpiryTimer) {
    let (tx, rx) = mpsc::channel(32);
    let m = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let index = usize::from(timer != ExpiryTimer::SelectionDeferral);
    let family = DUAL[index];
    let peer = peer_v4(SOURCE);
    let mut m = configured(
        m,
        timer,
        vec![crate::SelectionDeferralWaiterConfig {
            peer: peer.into(),
            families: vec![family],
        }],
    );
    m.first_group_build_min_routes = usize::MAX;
    m.test_force_ungrouped = true;
    for update in receive_only_waiter(peer, 1, &[family]) {
        m.handle_update(update);
    }
    let mut out = join(&mut m, receiver(1), 1, &[family]);
    let _witness = arm(&mut m, timer, 1);
    let rows = (0..ROWS)
        .map(|i| route(prefixes(i)[index], SOURCE, 100))
        .collect();
    m.handle_update(test_session_routes_received(peer, 1, rows));
    drain_route_chunks(&mut m);
    m.handle_update(RibUpdate::EndOfRib {
        peer,
        session_id: 1,
        afi: family.0,
        safi: family.1,
    });
    for _ in 0..128 {
        if m.release_delivery_pending() {
            break;
        }
        m.advance_unicast_release();
    }
    assert!(m.release_delivery_pending(), "{timer:?}");
    let deadlines = m.protocol_deadlines();
    let due = deadlines
        .iter()
        .find(|(kind, _)| *kind == timer)
        .unwrap()
        .1
        .unwrap();
    advance(due - Instant::now()).await;
    assert!(!m.offer_paced_service());
    assert!(m.stale_expiry.is_none());
    assert_eq!(m.protocol_deadlines(), deadlines);
    let actor = tokio::spawn(m.run_actor());
    let mut seen = BTreeSet::new();
    tokio::time::timeout(WAIT, async {
        loop {
            let page = out.recv().await.unwrap();
            assert_eq!(page.unicast_withdrawals().count(), 0);
            for row in page.announce.iter() {
                assert!(seen.insert(row.prefix));
            }
            if !page.end_of_rib.is_empty() {
                assert_eq!(page.end_of_rib, [family]);
                break;
            }
        }
    })
    .await
    .expect("release marker");
    assert_eq!(seen, (0..ROWS).map(|i| prefixes(i)[index]).collect());
    drop(tx);
    let mut m = actor.await.unwrap();
    assert!(m.protocol_deadlines().iter().all(|(_, d)| d.is_none()));
    assert_eq!(
        m.loc_rib.len(),
        usize::from(ROWS) + usize::from(timer == ExpiryTimer::SelectionDeferral)
    );
}

thread_local! {
    static FIRED_BEFORE_REPLY: Cell<bool> = const { Cell::new(false) };
}

fn waiting_writer(
    timer: ExpiryTimer,
    reload: bool,
    count: u16,
) -> (RibManager, mpsc::Sender<RibUpdate>, Reply, Vec<Feed>, Feed) {
    let (mut m, tx, _) = fixture(0);
    m.first_group_build_min_routes = usize::MAX;
    // A hold in the movers' own family excludes both builders. IPv6 release
    // still changes the same Loc-RIB and registration repair log.
    m = configured(m, timer, vec![]);
    let witness = arm(&mut m, timer, count);
    let rows = (0..ROWS)
        .map(|i| route(prefixes(i)[0], SOURCE, 100))
        .collect();
    m.handle_update(test_routes_received(peer_v4(SOURCE), rows));
    drain_route_chunks(&mut m);
    let mut feeds = vec![];
    for n in 1..=if reload { 2 } else { 3 } {
        let (out, rx) = mpsc::channel(128);
        let mut up = test_peer_up(receiver(n), 1, out);
        let RibUpdate::PeerUp {
            is_ebgp,
            route_reflector_client,
            export_policy,
            negotiated_llgr_families,
            ..
        } = &mut up
        else {
            unreachable!()
        };
        *is_ebgp = false;
        *route_reflector_client = true;
        *negotiated_llgr_families = ipv4_sendable();
        if n < 3 {
            *export_policy = Some(community_chain(OLD));
        } else {
            m.first_group_build_min_routes = 1;
        }
        m.handle_update(up);
        feeds.push(rx);
    }
    m.first_group_build_min_routes = 1;
    let (mut batch, reply) = command(&community_chain(NEW), false, 2);
    if !reload
        && let RibUpdate::ReplacePeerExportPoliciesAuthoritatively { replacements, .. } = &mut batch
    {
        for r in replacements {
            r.export_policy = None;
        }
    }
    m.handle_update(batch);
    assert!(
        m.first_group_pending_writer().is_some(),
        "{timer:?} reload={reload}"
    );
    assert_eq!(m.accepted_reload_build(), reload);
    (m, tx, reply, feeds, witness)
}

async fn run(timer: ExpiryTimer, reload: bool, sealed: bool, count: u16) {
    let (mut m, tx, mut reply, mut feeds, mut witness) = waiting_writer(timer, reload, count);
    let due = m
        .protocol_deadlines()
        .into_iter()
        .find(|(kind, _)| *kind == timer)
        .unwrap()
        .1
        .unwrap();
    assert_eq!(m.first_group_commit_remaining, None);
    if sealed {
        m.capture_first_group_commit_frontier();
        assert!(m.first_group_commit_frontier_reached());
    }
    FIRED_BEFORE_REPLY.set(false);
    m.actor_turn_check = Some(|m| {
        if m.first_group_pending_writer().is_some()
            && m.gr_stale_deadlines.first().is_none()
            && m.llgr_stale_deadlines.first().is_none()
            && m.refresh_deadlines.is_empty()
            && m.next_selection_deferral_deadline().is_none()
            && m.next_conditional_advertisement_deadline().is_none()
        {
            FIRED_BEFORE_REPLY.set(true);
        }
    });
    let mut actor = Box::pin(m.run_actor());
    // A timer can leave holes in the published table. Its new member
    // then receives pages, each of which needs the previous send released.
    let mut views = vec![Wire::new(); feeds.len()];
    let mut poll = || {
        assert!(
            actor
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        for (rx, view) in feeds.iter_mut().zip(&mut views) {
            fold(rx, view);
        }
    };
    poll();
    assert!(!reply.received());
    advance(due - Instant::now()).await;
    let mut replied = false;
    for _ in 0..128 {
        poll();
        if !replied {
            replied = reply.received();
        }
    }
    assert!(replied, "{timer:?} reload={reload} sealed={sealed}");
    assert_eq!(
        FIRED_BEFORE_REPLY.get(),
        !sealed,
        "{timer:?} reload={reload} sealed={sealed}"
    );
    advance(crate::manager::DIRTY_RESYNC_INTERVAL).await;
    poll();
    drop(tx);
    let mut m = actor.await;
    assert!(m.protocol_deadlines().iter().all(|(_, d)| d.is_none()));
    for (rx, view) in feeds.iter_mut().zip(&mut views) {
        fold(rx, view);
    }
    check_exports(timer, reload, sealed, &views, &mut witness);
    let released = if timer == ExpiryTimer::SelectionDeferral {
        count
    } else {
        0
    };
    assert_eq!(m.loc_rib.len(), usize::from(ROWS + released));
    for i in 0..released {
        assert!(m.loc_rib.get(&prefixes(ROWS + i)[1]).is_some());
    }
    if count > 4096 && !sealed {
        let job = if reload {
            "reload_build"
        } else {
            "first_group_build"
        };
        // A writer waiting for a founder also reports reload_build/slot_busy.
        crate::manager::tests::assert_paced_fallbacks_where(
            &m.metrics,
            |name| name == job,
            &[(job, "scan_repair_limit", 1.0)],
        );
    }
}

fn check_exports(
    timer: ExpiryTimer,
    reload: bool,
    sealed: bool,
    views: &[Wire],
    witness: &mut Feed,
) {
    let expected: Wire = (0..ROWS)
        .map(|i| {
            (
                prefixes(i)[0],
                (
                    peer_v4(SOURCE),
                    100,
                    if reload { vec![NEW] } else { vec![] },
                ),
            )
        })
        .collect();
    for (i, view) in views.iter().enumerate() {
        assert!(
            view == &expected,
            "{timer:?} reload={reload} sealed={sealed} client={i}: {} rows",
            view.len()
        );
    }
    if timer == ExpiryTimer::Conditional {
        let mut view = Wire::new();
        fold(witness, &mut view);
        assert!(view.keys().eq(expected.keys()));
    }
}

#[tokio::test(start_paused = true)]
async fn deadlines_on_either_side_of_a_waiting_writer_and_a_reload_build() {
    use ExpiryTimer::{Conditional, GrStale, LlgrStale, RefreshWindow, SelectionDeferral};
    for timer in [
        GrStale,
        LlgrStale,
        RefreshWindow,
        Conditional,
        SelectionDeferral,
    ] {
        for reload in [false, true] {
            for sealed in [false, true] {
                Box::pin(run(
                    timer,
                    reload,
                    sealed,
                    if timer == SelectionDeferral { 4097 } else { 1 },
                ))
                .await;
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn refresh_timeout_overflows_the_reload_repair_log() {
    run(ExpiryTimer::RefreshWindow, true, false, 4097).await;
}
