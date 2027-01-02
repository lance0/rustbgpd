use super::*;
use rustbgpd_rib::AttrSet;

#[cfg(all(feature = "retention-probe", target_os = "linux"))]
mod retention_probe;

/// RIB staging normally removes OTC-blocked routes. The shared encoder must
/// still defer a blocked payload to the per-session path for diagnostics.
#[test]
fn shared_unicast_otc_gate_falls_back_only_for_blocked_roles() {
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    for (role, blocks_tagged) in [
        (Some(BgpRole::Customer), true),
        (Some(BgpRole::Peer), true),
        (Some(BgpRole::RouteServerClient), true),
        (Some(BgpRole::Provider), false),
        (Some(BgpRole::RouteServer), false),
        (None, false),
    ] {
        let mut session = make_test_session(65001, 65002);
        session.config.peer.local_role = role;
        session.negotiated = Some(Arc::new(negotiated_session(65002, false)));
        let profile = session.publish_export_profile();
        for otc in [
            None,
            Some(PathAttribute::OnlyToCustomer(65003)),
            Some(PathAttribute::OnlyToCustomerPartial(65003)),
        ] {
            let tagged = otc.is_some();
            let mut route = make_sourced_route(Ipv4Addr::new(10, 45, 0, 3), prefix, 65003);
            if let Some(otc) = otc {
                AttrSet::edit(&mut route.attributes, |attrs| attrs.push(otc));
            }
            let chunks = super::shared_group::encode_shared_unicast_slice(
                &profile,
                &mut super::export::PreparedAttrCache::default(),
                std::slice::from_ref(&route),
                &[None],
                &[],
                &[0],
            );
            if tagged && blocks_tagged {
                assert!(
                    chunks.is_none(),
                    "role {role:?} must defer a tagged payload to per-session handling"
                );
            } else {
                let chunks = chunks.unwrap_or_else(|| {
                    panic!("role {role:?}, tagged={tagged}: permitted payload must encode")
                });
                assert_eq!(chunks.len(), 1);
                assert_eq!(chunks[0].afi, Afi::Ipv4);
                let parsed = parse_frame(&chunks[0].bytes, false);
                assert_eq!(parsed.announced, vec![Ipv4NlriEntry { path_id: 0, prefix }]);
                if tagged {
                    assert_eq!(
                        parsed
                            .attributes
                            .iter()
                            .filter_map(PathAttribute::only_to_customer)
                            .collect::<Vec<_>>(),
                        vec![65003]
                    );
                }
            }
        }
    }
}

impl PeerSession {
    /// Direct encoder fixtures explicitly drive the same bounded cursor used
    /// by `run()`; control responsiveness is tested through the real actor.
    pub(super) async fn test_drain_outbound(&mut self, update: OutboundRouteUpdate) {
        self.handle_outbound_route_update(update).await;
        while let Some(pending) = self.pending_outbound.as_ref() {
            pending.ready(self.writer_bulk_tx.as_ref()).await;
            self.advance_pending_outbound();
        }
    }
}

fn shared_query_update(
    member: &PeerSession,
    announce: &[Route],
) -> (
    Arc<super::shared_group::ProgressiveGroupEncode>,
    OutboundRouteUpdate,
    Vec<super::shared_group::SharedAnnounceChunk>,
) {
    let profile = (*member.publish_export_profile()).clone();
    let shared = Arc::new(rustbgpd_rib::SharedGroupEncode::default());
    let update = shared_group_envelope(
        member,
        &shared,
        Ipv4Addr::new(10, 43, 0, 254),
        &Arc::new(announce.to_vec()),
    );
    let typed = Arc::new(super::shared_group::ProgressiveGroupEncode::test_new(
        profile.clone(),
        &update,
    ));
    assert!(
        shared
            .cell
            .set(Arc::clone(&typed) as Arc<dyn std::any::Any + Send + Sync>)
            .is_ok()
    );
    let chunks = super::shared_group::encode_shared_unicast_slice(
        &profile,
        &mut super::export::PreparedAttrCache::default(),
        announce,
        &vec![None; announce.len()],
        &[],
        &(0..announce.len()).collect::<Vec<_>>(),
    )
    .expect("control inventory encodes");
    (typed, update, chunks)
}

fn refresh_frame_kind(mut frame: Bytes) -> String {
    match rustbgpd_wire::decode_message(&mut frame, rustbgpd_wire::MAX_MESSAGE_LEN).unwrap() {
        Message::RouteRefresh(refresh) => format!("refresh:{}", refresh.subtype_raw),
        Message::Update(update) => {
            let parsed = update.parse(true, false, &[]).unwrap();
            format!(
                "update:{}/{}",
                parsed.withdrawn.len(),
                parsed.announced.len()
            )
        }
        other => panic!("unexpected refresh frame: {other:?}"),
    }
}

/// A one-slot writer makes each marker, withdrawal and shared chunk a
/// separate admission. Both producers and followers retain the envelope
/// through its terminal; a successful eager producer never repeats a chunk.
#[expect(
    clippy::too_many_lines,
    reason = "one-slot producer and follower matrix keeps marker order, exact prefix coverage and terminal ownership in one scenario"
)]
#[tokio::test]
async fn shared_group_refresh_terminals_follow_chunks_at_one_slot_capacity() {
    for enhanced in [false, true] {
        for with_withdrawal in [false, true] {
            let shared = Arc::new(rustbgpd_rib::SharedGroupEncode::default());
            let routes: Vec<_> = (0..2)
                .map(|index| {
                    let mut route = make_route(100);
                    route.prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 1, index, 0), 24));
                    AttrSet::edit(&mut route.attributes, |attrs| {
                        attrs.push(PathAttribute::Med(u32::from(index)));
                    });
                    route
                })
                .collect();
            let routes = Arc::new(routes);
            for producer in [true, false] {
                let (mut member, _commands, _) = shared_fairness_member();
                if enhanced {
                    install_enhanced_refresh_session(
                        &mut member,
                        vec![(Afi::Ipv4, Safi::Unicast)],
                        false,
                    );
                }
                let (bulk, mut frames) = mpsc::channel(1);
                member.writer_bulk_tx = Some(bulk);
                let mut update =
                    shared_group_envelope(&member, &shared, Ipv4Addr::new(10, 43, 0, 254), &routes);
                update.end_of_rib = vec![(Afi::Ipv4, Safi::Unicast)];
                if enhanced {
                    update.refresh_markers = vec![
                        (Afi::Ipv4, Safi::Unicast, RouteRefreshSubtype::BoRR),
                        (Afi::Ipv4, Safi::Unicast, RouteRefreshSubtype::EoRR),
                    ];
                }
                if with_withdrawal {
                    update.withdraw = vec![(
                        Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(100, 64, 1, 0), 24)),
                        0,
                    )];
                }
                let before = shared.cell.get().cloned();
                member.handle_outbound_route_update(update).await;
                assert!(
                    shared.cell.get().is_some(),
                    "fixture must use shared encoding"
                );
                if !producer {
                    assert!(Arc::ptr_eq(
                        before.as_ref().unwrap(),
                        shared.cell.get().unwrap()
                    ));
                }
                let mut observed = Vec::new();
                let mut announced = std::collections::BTreeMap::new();
                for _ in 0..16 {
                    while let Ok(frame) = frames.try_recv() {
                        if frame[18] == 2 {
                            let parsed = parse_frame(&frame, false);
                            for entry in parsed.announced {
                                let index = entry.prefix.addr.octets()[2];
                                assert!(
                                    parsed
                                        .attributes
                                        .contains(&PathAttribute::Med(u32::from(index)))
                                );
                                *announced.entry(entry.prefix.to_string()).or_insert(0_usize) += 1;
                            }
                        }
                        observed.push(refresh_frame_kind(frame));
                    }
                    if member.pending_outbound.is_none() {
                        break;
                    }
                    member.advance_pending_outbound();
                }
                assert!(
                    member.pending_outbound.is_none(),
                    "terminal must eventually admit"
                );
                assert_eq!(
                    announced,
                    routes
                        .iter()
                        .map(|route| (route.prefix.to_string(), 1))
                        .collect(),
                    "every successful shared announcement appears exactly once"
                );
                let mut expected = Vec::new();
                if enhanced {
                    expected.push("refresh:1".to_owned());
                }
                if with_withdrawal {
                    expected.push("update:1/0".to_owned());
                }
                expected.extend(["update:0/1".to_owned(), "update:0/1".to_owned()]);
                expected.push(if enhanced { "refresh:2" } else { "update:0/0" }.to_owned());
                assert_eq!(
                    observed, expected,
                    "producer={producer}, enhanced={enhanced}, withdrawal={with_withdrawal}"
                );
                // Only after the terminal has admitted may a later envelope
                // use the slot; its marker cannot appear inside this replay.
                member
                    .test_drain_outbound(OutboundRouteUpdate {
                        end_of_rib: vec![(Afi::Ipv4, Safi::Unicast)],
                        ..OutboundRouteUpdate::default()
                    })
                    .await;
                assert_eq!(refresh_frame_kind(frames.try_recv().unwrap()), "update:0/0");
            }
        }
    }
}

/// Both later envelopes are queued while the initial replay owns a full
/// writer slot. The real actor must admit its `EoR` before the later `BoRR`.
#[tokio::test]
async fn shared_group_initial_eor_precedes_queued_refresh_in_real_actor() {
    for producer in [true, false] {
        let (mut member, commands, _rib_rx) = make_test_session_with_channels(65001, 65002, 64);
        let (client, _wire) = connected_stream_pair().await;
        member.test_install_stream(client);
        member.config.route_server_client = true;
        establish_test_session(&mut member, 65002).await;
        install_enhanced_refresh_session(&mut member, vec![(Afi::Ipv4, Safi::Unicast)], true);
        member.timers.hold = None;
        member.writer_join.take().unwrap().abort();
        let (bulk, mut frames) = mpsc::channel(1);
        member.writer_bulk_tx = Some(bulk);
        let routes = [make_route(100)];
        let routes = Arc::new(routes.to_vec());
        let mut initial = if producer {
            shared_group_envelope(
                &member,
                &Arc::new(rustbgpd_rib::SharedGroupEncode::default()),
                Ipv4Addr::new(10, 43, 0, 254),
                &routes,
            )
        } else {
            let (typed, update, chunks) = shared_query_update(&member, &routes);
            typed.test_publish(chunks);
            typed.test_finish(super::shared_group::StreamTerminal::Complete);
            update
        };
        initial.end_of_rib = vec![(Afi::Ipv4, Safi::Unicast)];
        let mut refresh = shared_group_envelope(
            &member,
            initial.shared_group_encode.as_ref().unwrap(),
            Ipv4Addr::new(10, 43, 0, 254),
            &routes,
        );
        refresh.refresh_markers = vec![
            (Afi::Ipv4, Safi::Unicast, RouteRefreshSubtype::BoRR),
            (Afi::Ipv4, Safi::Unicast, RouteRefreshSubtype::EoRR),
        ];
        let outbound = member.outbound_tx.clone();
        outbound.try_send(refresh).unwrap();
        outbound
            .try_send(OutboundRouteUpdate {
                end_of_rib: vec![(Afi::Ipv4, Safi::Unicast)],
                ..OutboundRouteUpdate::default()
            })
            .unwrap();
        member.handle_outbound_route_update(initial).await;
        assert!(member.pending_outbound.is_some());
        assert_eq!(outbound.capacity(), outbound.max_capacity() - 2);
        let actor = tokio::spawn(async move { member.run().await });
        for expected in [
            "update:0/1",
            "update:0/0",
            "refresh:1",
            "update:0/1",
            "refresh:2",
            "update:0/0",
        ] {
            let frame = tokio::time::timeout(Duration::from_secs(2), frames.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(refresh_frame_kind(frame), expected, "producer={producer}");
        }
        let (reply, response) = oneshot::channel();
        commands
            .send(PeerCommand::QueryState { reply })
            .await
            .unwrap();
        assert_eq!(response.await.unwrap().fsm_state, SessionState::Established);
        assert!(
            frames.try_recv().is_err(),
            "no duplicate successful replay frame"
        );
        commands.send(PeerCommand::Shutdown).await.unwrap();
        actor.await.unwrap().unwrap();
    }
}

/// An admitted import snapshot must not spend its complete RPC budget waiting
/// for an unrelated shared-output stream to reach its terminal.
#[expect(
    clippy::too_many_lines,
    reason = "real actor proof keeps admission, held stream, deadline, positive control, and cleanup together"
)]
#[tokio::test(start_paused = true)]
async fn shared_group_consumer_answers_import_query_before_stream_terminal() {
    use super::shared_group::StreamTerminal;
    use crate::{PeerHandle, SessionQueryOutcome};
    use std::future::{Future, poll_fn};
    use std::task::Poll;

    let (mut member, commands, _rib_rx) = make_test_session_with_channels(65001, 65002, 64);
    let (client, _wire) = connected_stream_pair().await;
    member.test_install_stream(client);
    member.config.route_server_client = true;
    establish_test_session(&mut member, 65002).await;
    member.install_import_policy(Some(PolicyChain::new(vec![Policy {
        entries: vec![],
        default_action: PolicyAction::Permit,
    }])));
    let generation = member.import_policy_generation;
    let announce = [make_sourced_route(
        Ipv4Addr::new(10, 43, 0, 1),
        Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24),
        64_601,
    )];
    let (typed, update, chunks) = shared_query_update(&member, &announce);
    let outbound = member.outbound_tx.clone();
    outbound.try_send(update).unwrap();

    let result = {
        let actor = member.run();
        tokio::pin!(actor);
        assert!(
            poll_fn(|cx| Poll::Ready(actor.as_mut().poll(cx)))
                .await
                .is_pending()
        );
        assert_eq!(
            outbound.capacity(),
            outbound.max_capacity(),
            "actor consumed the envelope"
        );
        assert_eq!(
            typed.test_snapshot(),
            (0, None),
            "consumer awaits an unfinished stream"
        );

        // Neighbor polling shares this FIFO with import stats during reload.
        let (state_reply, mut state_response) = oneshot::channel();
        commands
            .try_send(PeerCommand::QueryState { reply: state_reply })
            .unwrap();
        let started = tokio::time::Instant::now();
        let deadline = started + Duration::from_secs(2);
        let query =
            PeerHandle::query_import_policy_term_hits_with_deadline(commands.clone(), deadline);
        tokio::pin!(query);
        assert!(
            poll_fn(|cx| Poll::Ready(query.as_mut().poll(cx)))
                .await
                .is_pending()
        );
        assert_eq!(
            commands.capacity(),
            commands.max_capacity() - 2,
            "state and import queries admitted to session queue"
        );
        let result = tokio::select! {
            result = &mut query => result,
            stopped = &mut actor => panic!("session stopped before query reply: {stopped:?}"),
        };
        assert_eq!(
            typed.test_snapshot(),
            (0, None),
            "observed query outcome before stream terminal"
        );
        assert_eq!(
            state_response
                .try_recv()
                .expect("neighbor query replied")
                .fsm_state,
            SessionState::Established
        );

        // Canceled reads must not become barriers for the next live snapshot.
        let (reply, response) = oneshot::channel();
        drop(response);
        commands
            .try_send(PeerCommand::QueryState { reply })
            .unwrap();
        let (reply, response) = oneshot::channel();
        drop(response);
        commands
            .try_send(PeerCommand::QueryImportPolicyTermHits { reply })
            .unwrap();
        let after_cancel = PeerHandle::query_import_policy_term_hits_with_deadline(
            commands.clone(),
            tokio::time::Instant::now() + Duration::from_secs(2),
        );
        let after_cancel = tokio::select! {
            result = after_cancel => result,
            stopped = &mut actor => panic!("session stopped after canceled query: {stopped:?}"),
        };
        assert!(matches!(after_cancel, SessionQueryOutcome::Reply(Some(_))));
        assert_eq!(typed.test_snapshot(), (0, None));

        // Positive control: releasing the same consumer permits a fresh query.
        typed.test_publish(chunks);
        typed.test_finish(StreamTerminal::Complete);
        let control = PeerHandle::query_import_policy_term_hits_with_deadline(
            commands.clone(),
            tokio::time::Instant::now() + Duration::from_secs(2),
        );
        let control = tokio::select! {
            result = control => result,
            stopped = &mut actor => panic!("session stopped before control reply: {stopped:?}"),
        };
        match control {
            SessionQueryOutcome::Reply(Some(snapshot)) => {
                assert_eq!(snapshot.generation, generation);
                assert_eq!(
                    snapshot.evals, 0,
                    "stats reads do not evaluate the import chain"
                );
            }
            other => panic!("completed stream must release the import query: {other:?}"),
        }
        result
    };
    // Reap the fixture's writer before asserting the pre-terminal outcome.
    let writer = member.writer_join.take().unwrap();
    writer.abort();
    let _ = writer.await;
    assert!(
        matches!(result, SessionQueryOutcome::Reply(Some(_))),
        "admitted import-counter query must reply before the unfinished stream consumes its two-second deadline; got {result:?}"
    );
}

async fn assert_shared_group_canceled_read_releases_snapshots<T>(
    command: PeerCommand,
    response: oneshot::Receiver<T>,
    cancel_after_dispatch: bool,
) {
    use crate::{PeerHandle, SessionQueryOutcome};
    use std::future::{Future, poll_fn};
    use std::task::Poll;

    let (mut member, commands, _rib_rx) = make_test_session_with_channels(65001, 65002, 64);
    let (client, _wire) = connected_stream_pair().await;
    member.test_install_stream(client);
    member.config.route_server_client = true;
    establish_test_session(&mut member, 65002).await;
    member.install_import_policy(Some(PolicyChain::new(vec![Policy {
        entries: vec![],
        default_action: PolicyAction::Permit,
    }])));
    let generation = member.import_policy_generation;
    let (typed, update, chunks) = shared_query_update(&member, &[make_route(100)]);
    let outbound = member.outbound_tx.clone();
    outbound.try_send(update).unwrap();
    let outcome = {
        let actor = member.run();
        tokio::pin!(actor);
        assert!(
            poll_fn(|cx| Poll::Ready(actor.as_mut().poll(cx)))
                .await
                .is_pending()
        );
        assert_eq!(outbound.capacity(), outbound.max_capacity());
        assert_eq!(typed.test_snapshot(), (0, None));

        let mut response = Some(response);
        if !cancel_after_dispatch {
            drop(response.take());
        }
        commands.try_send(command).unwrap();
        let (reply, state) = oneshot::channel();
        commands
            .try_send(PeerCommand::QueryState { reply })
            .unwrap();
        let (reply, counters) = oneshot::channel();
        commands
            .try_send(PeerCommand::QueryImportPolicyTermHits { reply })
            .unwrap();

        if cancel_after_dispatch {
            assert!(
                poll_fn(|cx| Poll::Ready(actor.as_mut().poll(cx)))
                    .await
                    .is_pending()
            );
            // A diagnostic may already have completed; abandoning its reply
            // must not obstruct later snapshots or output progress.
            drop(response.take());
        }

        let outcome = tokio::select! {
            result = tokio::time::timeout(Duration::from_secs(2), async {
                (state.await, counters.await)
            }) => result,
            stopped = &mut actor => panic!("session stopped before snapshots: {stopped:?}"),
        };
        assert_eq!(typed.test_snapshot(), (0, None));

        // Complete the same envelope and drive the actor past its terminal.
        typed.test_publish(chunks);
        typed.test_finish(super::shared_group::StreamTerminal::Complete);
        let control = PeerHandle::query_import_policy_term_hits_with_deadline(
            commands.clone(),
            tokio::time::Instant::now() + Duration::from_secs(2),
        );
        let control = tokio::select! {
            result = control => result,
            stopped = &mut actor => panic!("session stopped before control: {stopped:?}"),
        };
        assert!(matches!(control, SessionQueryOutcome::Reply(Some(_))));
        outcome
    };
    let writer = member.writer_join.take().unwrap();
    writer.abort();
    let _ = writer.await;
    let (state, counters) = outcome.expect(
        "canceled diagnostic must release live snapshots before the held stream's terminal",
    );
    assert_eq!(state.unwrap().fsm_state, SessionState::Established);
    let counters = counters.unwrap().unwrap();
    assert_eq!(counters.generation, generation);
    assert_eq!(
        counters.evals, 0,
        "snapshots do not evaluate the import chain"
    );
    assert!(member.deferred_commands.is_empty());
}

#[tokio::test(start_paused = true)]
async fn shared_group_canceled_explain_releases_snapshots() {
    for cancel_after_dispatch in [false, true] {
        let (reply, response) = oneshot::channel();
        assert_shared_group_canceled_read_releases_snapshots(
            PeerCommand::ExplainImportPolicy {
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
                prefix: Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24)),
                path_id: None,
                reply,
            },
            response,
            cancel_after_dispatch,
        )
        .await;
    }
}

#[tokio::test(start_paused = true)]
async fn shared_group_canceled_rejected_routes_releases_snapshots() {
    for cancel_after_dispatch in [false, true] {
        let (reply, response) = oneshot::channel();
        assert_shared_group_canceled_read_releases_snapshots(
            PeerCommand::ListRejectedRoutes {
                after: None,
                page_size: None,
                reply,
            },
            response,
            cancel_after_dispatch,
        )
        .await;
    }
}

#[tokio::test(start_paused = true)]
async fn shared_group_canceled_pre_policy_routes_releases_snapshots() {
    for cancel_after_dispatch in [false, true] {
        let (reply, response) = oneshot::channel();
        assert_shared_group_canceled_read_releases_snapshots(
            PeerCommand::ListPrePolicyRoutes {
                afi: None,
                after: None,
                page_size: 1,
                reply,
            },
            response,
            cancel_after_dispatch,
        )
        .await;
    }
}

#[tokio::test(start_paused = true)]
async fn shared_group_canceled_warm_checkpoint_releases_snapshots() {
    for cancel_after_dispatch in [false, true] {
        let (reply, response) = oneshot::channel();
        assert_shared_group_canceled_read_releases_snapshots(
            PeerCommand::QueryWarmCheckpointState { reply },
            response,
            cancel_after_dispatch,
        )
        .await;
    }
}

#[tokio::test]
async fn shared_group_pending_stream_waits_without_self_waking() {
    use std::future::Future;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Wake, Waker};
    struct WakeCount(AtomicUsize);
    impl Wake for WakeCount {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
    let (mut member, _wire) = shared_group_member(65001).await;
    let (typed, update, chunks) = shared_query_update(&member, &[make_route(100)]);
    member.handle_outbound_route_update(update).await;
    {
        let pending = member.pending_outbound.as_ref().unwrap();
        let ready = pending.ready(member.writer_bulk_tx.as_ref());
        tokio::pin!(ready);
        let notifications = Arc::new(WakeCount(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&notifications));
        let mut cx = Context::from_waker(&waker);
        assert!(ready.as_mut().poll(&mut cx).is_pending());
        let yields = notifications.0.load(Ordering::SeqCst);
        assert!(ready.as_mut().poll(&mut cx).is_pending());
        assert_eq!(
            notifications.0.load(Ordering::SeqCst),
            yields,
            "waiting for publication must not self-wake"
        );
        typed.test_publish(chunks);
        typed.test_finish(super::shared_group::StreamTerminal::Complete);
        ready.await;
    }
    member.advance_pending_outbound();
    assert_eq!(member.config.neighbor_counters.updates_sent(), 1);
    assert!(member.pending_outbound.is_none());
    member.writer_join.take().unwrap().abort();
}

#[expect(
    clippy::too_many_lines,
    reason = "real actor test retains mutation FIFO, failed-stream fallback, and wire assertions together"
)]
async fn assert_shared_group_failed_stream_keeps_mutation_before_later_query(cancel_ack: bool) {
    use crate::{PeerHandle, SessionQueryOutcome};
    use std::future::{Future, poll_fn};
    use std::task::Poll;

    let (mut member, commands, _rib_rx) = make_test_session_with_channels(65001, 65002, 64);
    let (client, mut wire) = connected_stream_pair().await;
    member.test_install_stream(client);
    member.config.route_server_client = true;
    establish_test_session(&mut member, 65002).await;
    read_single_bgp_message(&mut wire).await;
    read_single_bgp_message(&mut wire).await;
    let generation = member.import_policy_generation;
    let prefix_a = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let prefix_b = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    let announce = [
        make_sourced_route(Ipv4Addr::new(10, 43, 0, 1), prefix_a, 64_601),
        make_sourced_route(Ipv4Addr::new(10, 43, 0, 2), prefix_b, 64_602),
    ];
    let (typed, update, chunks) = shared_query_update(&member, &announce);
    typed.test_publish(vec![chunks[0].clone()]);
    let outbound = member.outbound_tx.clone();
    outbound.try_send(update).unwrap();
    {
        let actor = member.run();
        tokio::pin!(actor);
        assert!(
            poll_fn(|cx| Poll::Ready(actor.as_mut().poll(cx)))
                .await
                .is_pending()
        );
        assert_eq!(outbound.capacity(), outbound.max_capacity());
        let (reply, mutation) = oneshot::channel();
        let mut mutation = Some(mutation);
        if cancel_ack {
            drop(mutation.take());
        }
        commands
            .try_send(PeerCommand::UpdateImportPolicy {
                limits: None,
                policy: Some(Box::new(PolicyChain::new(vec![Policy {
                    entries: vec![],
                    default_action: PolicyAction::Deny,
                }]))),
                // An ordering probe, not a policy change: exempt from the
                // Route Refresh refusal.
                install: crate::handle::ImportPolicyInstall::Restore,
                ticket: crate::CommandTicket::default(),
                reply,
            })
            .unwrap();
        let query = PeerHandle::query_import_policy_term_hits_with_deadline(
            commands.clone(),
            tokio::time::Instant::now() + Duration::from_secs(2),
        );
        tokio::pin!(query);
        assert!(
            poll_fn(|cx| Poll::Ready(query.as_mut().poll(cx)))
                .await
                .is_pending()
        );
        assert!(
            poll_fn(|cx| Poll::Ready(actor.as_mut().poll(cx)))
                .await
                .is_pending()
        );
        let result = tokio::select! {
            result = &mut query => result,
            stopped = &mut actor => panic!("session stopped before mutation/query: {stopped:?}"),
        };
        if let Some(mutation) = mutation.as_mut() {
            mutation
                .try_recv()
                .expect("deferred mutation acknowledged")
                .expect("mutation succeeds");
        }
        let SessionQueryOutcome::Reply(Some(snapshot)) = result else {
            panic!("query after mutation must see its installed chain: {result:?}");
        };
        assert_eq!(
            snapshot.generation,
            generation + 1,
            "query cannot bypass the policy mutation"
        );
        assert_eq!(snapshot.evals, 0);
        assert_eq!(
            typed.test_snapshot().1,
            None,
            "FIFO mutation and query do not wait for output publication"
        );
        typed.test_finish(super::shared_group::StreamTerminal::Failed);
    }
    while let Some(pending) = member.pending_outbound.as_ref() {
        pending.ready(member.writer_bulk_tx.as_ref()).await;
        member.advance_pending_outbound();
    }
    assert!(member.deferred_commands.is_empty());
    let mut expected = vec![
        Prefix::V4(prefix_a),
        Prefix::V4(prefix_a),
        Prefix::V4(prefix_b),
    ];
    expected.sort_unstable();
    assert_eq!(
        read_announced_prefixes(&mut wire, 3).await,
        expected,
        "failed stream repeats the head and preserves all fallback routes"
    );
    let writer = member.writer_join.take().unwrap();
    writer.abort();
    let _ = writer.await;
}

#[tokio::test(start_paused = true)]
async fn shared_group_failed_stream_keeps_mutation_before_later_query() {
    assert_shared_group_failed_stream_keeps_mutation_before_later_query(false).await;
}

#[tokio::test(start_paused = true)]
async fn shared_group_failed_stream_keeps_closed_ack_mutation_before_later_query() {
    assert_shared_group_failed_stream_keeps_mutation_before_later_query(true).await;
}

#[tokio::test]
async fn shared_group_encoder_and_buffered_consumer_service_queued_reads() {
    for elected_encoder in [true, false] {
        let (mut member, _wire) = shared_group_member(65001).await;
        let (commands, receiver) = mpsc::channel(8);
        member.commands = receiver;
        let (reply, state) = oneshot::channel();
        commands
            .try_send(PeerCommand::QueryState { reply })
            .unwrap();
        let (reply, counters) = oneshot::channel();
        commands
            .try_send(PeerCommand::QueryImportPolicyTermHits { reply })
            .unwrap();
        // Two producer slices; hold consumer capacity until both reads reply.
        let announce: Vec<_> = (0..2100_u32)
            .map(|index| {
                make_sourced_route(
                    Ipv4Addr::new(10, 44, 0, 1),
                    Ipv4Prefix::new(Ipv4Addr::from(0x0A40_0000 + index * 256), 24),
                    64_601,
                )
            })
            .collect();
        let mut held_writer = None;
        let announce = Arc::new(announce);
        let update = if elected_encoder {
            shared_group_envelope(
                &member,
                &Arc::new(rustbgpd_rib::SharedGroupEncode::default()),
                Ipv4Addr::new(10, 43, 0, 254),
                &announce,
            )
        } else {
            let (typed, update, chunks) = shared_query_update(&member, &announce);
            assert_eq!(chunks.len(), 2100);
            let writer = member.writer_join.take().unwrap();
            writer.abort();
            let _ = writer.await;
            let (bulk, held) = mpsc::channel(2048);
            member.writer_bulk_tx = Some(bulk);
            held_writer = Some(held);
            typed.test_publish(chunks);
            typed.test_finish(super::shared_group::StreamTerminal::Complete);
            update
        };
        member.handle_outbound_route_update(update).await;
        if !elected_encoder {
            assert_eq!(member.config.neighbor_counters.updates_sent(), 2048);
            assert!(member.pending_outbound.is_some());
            assert_eq!(member.writer_bulk_tx.as_ref().unwrap().capacity(), 0);
        }
        {
            let actor = member.run();
            tokio::pin!(actor);
            let (snapshot, counters_reply) = tokio::select! {
                replies = async { (state.await.unwrap(), counters.await.unwrap()) } => replies,
                stopped = &mut actor => panic!("actor stopped before snapshots: {stopped:?}"),
            };
            assert!(snapshot.updates_sent < 2100);
            assert!(counters_reply.is_none());
        }
        let mut drained = 0;
        if let Some(held) = &mut held_writer {
            // Capacity stays held until both queued reads have replied.
            assert_eq!(member.config.neighbor_counters.updates_sent(), 2048);
            while held.try_recv().is_ok() {
                drained += 1;
            }
            assert_eq!(drained, 2048);
        }
        while let Some(pending) = member.pending_outbound.as_ref() {
            pending.ready(member.writer_bulk_tx.as_ref()).await;
            member.advance_pending_outbound();
        }
        if let Some(held) = &mut held_writer {
            while held.try_recv().is_ok() {
                drained += 1;
            }
            assert_eq!(drained, 2100);
            assert_eq!(member.config.neighbor_counters.updates_sent(), 2100);
        }
        assert!(member.deferred_commands.is_empty());
        if let Some(writer) = member.writer_join.take() {
            writer.abort();
            let _ = writer.await;
        }
    }
}

pub(super) fn shared_fairness_routes() -> Vec<Route> {
    (0..=4 * super::shared_group::PROGRESSIVE_SLICE_ROUTES)
        .map(|index| {
            let index = u32::try_from(index).unwrap();
            let source = Ipv4Addr::new(10, 44, 0, if index % 2 == 0 { 1 } else { 2 });
            let mut route = make_sourced_route(
                source,
                Ipv4Prefix::new(Ipv4Addr::from((20 << 24) | index), 32),
                64_601,
            );
            AttrSet::edit(&mut route.attributes, |attrs| {
                attrs.push(PathAttribute::Med(index));
            });
            route
        })
        .collect()
}

pub(super) fn shared_fairness_member() -> (
    PeerSession,
    mpsc::Sender<PeerCommand>,
    mpsc::Receiver<Bytes>,
) {
    let (mut member, commands, _rib_rx) = make_test_session_with_channels(65001, 65002, 64);
    member.negotiated = Some(Arc::new(negotiated_session(65002, false)));
    member.config.route_server_client = true;
    let (bulk, frames) = mpsc::channel(1 << 16);
    member.writer_bulk_tx = Some(bulk);
    (member, commands, frames)
}

/// The synchronous benchmark must drive real slice yields without polling an executor.
#[cfg(feature = "bench-internals")]
#[test]
fn shared_group_benchmark_drives_slice_yields_without_executor_polling() {
    assert!(tokio::runtime::Handle::try_current().is_err());
    // Match the benchmark's timer context without scheduling its delivery future.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let _guard = runtime.enter();
    let mut bench = crate::OutboundGroupBench::new(2, 1 << 16);
    let _ = bench.send(&Arc::new(shared_fairness_routes()), &[]);
}

/// A read queued after encoding starts must run before all slices complete,
/// even with enough writer capacity to admit the entire inventory immediately.
#[tokio::test]
async fn shared_group_elected_encoder_yields_for_new_reads() {
    use super::shared_group::{ProgressiveGroupEncode, StreamTerminal};
    use std::future::Future;
    use std::task::{Context, Waker};

    let (mut member, commands, _frames) = shared_fairness_member();
    let shared = Arc::new(rustbgpd_rib::SharedGroupEncode::default());
    let routes = shared_fairness_routes();
    let routes = Arc::new(routes);
    let update = shared_group_envelope(&member, &shared, Ipv4Addr::new(10, 44, 0, 2), &routes);
    let mut delivery = std::pin::pin!(member.handle_outbound_route_update(update));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(delivery.as_mut().poll(&mut cx).is_pending());
    let stream = shared
        .cell
        .get()
        .unwrap()
        .downcast_ref::<ProgressiveGroupEncode>()
        .unwrap();
    let (published, terminal) = stream.test_snapshot();
    assert_eq!(published, 2 * super::shared_group::PROGRESSIVE_SLICE_ROUTES);
    assert_eq!(terminal, None);

    let (reply, mut response) = oneshot::channel();
    commands
        .try_send(PeerCommand::QueryState { reply })
        .unwrap();
    assert!(delivery.as_mut().poll(&mut cx).is_pending());
    let snapshot = response
        .try_recv()
        .expect("new read answered between slices");
    assert_eq!(snapshot.updates_sent, u64::try_from(published).unwrap());
    assert_eq!(stream.test_snapshot().1, None);
    assert!(delivery.as_mut().poll(&mut cx).is_ready());
    assert_eq!(stream.test_snapshot().1, Some(StreamTerminal::Complete));
}

/// Routine commands queued during a group encode neither wait for it to end
/// nor fail it: a held mutation plus two later commands leave the encode to
/// complete for the group, and the run loop then runs all three in order. A
/// close, alone or behind a mutation, or a full queue stops the encode at the
/// next slice; the group falls back to per-member encoding.
#[expect(
    clippy::too_many_lines,
    reason = "one table of command shapes keeps the stop reasons, stream terminal and run-loop order together"
)]
#[tokio::test]
async fn shared_group_elected_encoder_queues_routine_commands_and_stops_for_a_close() {
    use super::shared_group::{
        DEFERRED_COMMAND_LIMIT, ProgressiveGroupEncode, SharedEncodeStops, StreamTerminal,
    };
    use std::future::Future;
    use std::task::{Context, Waker};

    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Shape {
        Routine,
        StopBehindMutation,
        ReconnectStopBehindMutation,
        BfdDownAlone,
        QueueFull,
    }
    for shape in [
        Shape::Routine,
        Shape::StopBehindMutation,
        Shape::ReconnectStopBehindMutation,
        Shape::BfdDownAlone,
        Shape::QueueFull,
    ] {
        let (mut member, commands, _frames) = shared_fairness_member();
        let generation = member.import_policy_generation;
        let shared = Arc::new(rustbgpd_rib::SharedGroupEncode::default());
        let routes = Arc::new(shared_fairness_routes());
        assert!(routes.len() > 3 * super::shared_group::PROGRESSIVE_SLICE_ROUTES);
        let update = shared_group_envelope(&member, &shared, Ipv4Addr::new(10, 44, 0, 2), &routes);
        let mut delivery = Box::pin(member.handle_outbound_route_update(update));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(delivery.as_mut().poll(&mut cx).is_pending());
        let mut acks = Vec::new();
        let mut mutation = |commands: &mpsc::Sender<PeerCommand>| {
            let (reply, ack) = oneshot::channel();
            acks.push(ack);
            commands
                .try_send(PeerCommand::UpdateImportPolicy {
                    limits: None,
                    policy: Some(Box::new(PolicyChain::new(vec![Policy {
                        entries: vec![],
                        default_action: PolicyAction::Deny,
                    }]))),
                    // An ordering probe, not a policy change: exempt from the
                    // Route Refresh refusal.
                    install: crate::handle::ImportPolicyInstall::Restore,
                    ticket: crate::CommandTicket::default(),
                    reply,
                })
                .unwrap();
        };
        let mut state = None;
        match shape {
            Shape::Routine => {
                mutation(&commands);
                let (reply, response) = oneshot::channel();
                state = Some(response);
                commands
                    .try_send(PeerCommand::QueryState { reply })
                    .unwrap();
                commands.try_send(PeerCommand::CheckLinks).unwrap();
            }
            Shape::StopBehindMutation => {
                mutation(&commands);
                commands.try_send(PeerCommand::disable(None)).unwrap();
            }
            Shape::ReconnectStopBehindMutation => {
                mutation(&commands);
                commands
                    .try_send(PeerCommand::StopForReconnect { reason: None })
                    .unwrap();
            }
            Shape::BfdDownAlone => commands.try_send(PeerCommand::BfdDown).unwrap(),
            Shape::QueueFull => {
                for _ in 0..DEFERRED_COMMAND_LIMIT {
                    mutation(&commands);
                }
            }
        }
        let stream = shared
            .cell
            .get()
            .unwrap()
            .downcast_ref::<ProgressiveGroupEncode>()
            .unwrap();
        let expected_stops = match shape {
            Shape::Routine => SharedEncodeStops::default(),
            Shape::StopBehindMutation
            | Shape::ReconnectStopBehindMutation
            | Shape::BfdDownAlone => SharedEncodeStops {
                close: 1,
                queue_full: 0,
            },
            Shape::QueueFull => SharedEncodeStops {
                close: 0,
                queue_full: 1,
            },
        };
        if shape == Shape::Routine {
            while delivery.as_mut().poll(&mut cx).is_pending() {}
            assert_eq!(
                stream.test_snapshot(),
                (routes.len(), Some(StreamTerminal::Complete)),
                "{shape:?}: the group encode completes"
            );
        } else {
            assert!(delivery.as_mut().poll(&mut cx).is_ready(), "{shape:?}");
            assert_eq!(
                stream.test_snapshot(),
                (
                    2 * super::shared_group::PROGRESSIVE_SLICE_ROUTES,
                    Some(StreamTerminal::Failed)
                ),
                "{shape:?}: stopped at the next slice"
            );
        }
        drop(delivery);
        assert_eq!(member.shared_encode_stops, expected_stops, "{shape:?}");
        {
            let actor = member.run();
            tokio::pin!(actor);
            let (reply, last) = oneshot::channel();
            commands
                .try_send(PeerCommand::QueryState { reply })
                .unwrap();
            tokio::select! {
                last = last => { last.unwrap(); }
                stopped = &mut actor => panic!("{shape:?}: actor stopped: {stopped:?}"),
            }
        }
        assert!(member.deferred_commands.is_empty());
        let closed = matches!(
            shape,
            Shape::StopBehindMutation | Shape::ReconnectStopBehindMutation | Shape::BfdDownAlone
        );
        assert_eq!(member.stop_requested, closed, "{shape:?}: close observed");
        for mut ack in acks {
            ack.try_recv()
                .expect("held mutation runs before later commands")
                .unwrap();
        }
        if let Some(mut state) = state {
            assert_eq!(member.import_policy_generation, generation + 1, "{shape:?}");
            state
                .try_recv()
                .expect("the read queued behind the mutation is answered");
        }
    }
}

/// Snapshots whose callers left after they were queued free their queue
/// slots: they never count toward a full queue, so the encode completes.
#[tokio::test]
async fn shared_group_elected_encoder_prunes_canceled_queued_reads() {
    use super::shared_group::{
        DEFERRED_COMMAND_LIMIT, ProgressiveGroupEncode, SharedEncodeStops, StreamTerminal,
    };
    use std::future::Future;
    use std::task::{Context, Waker};

    let (mut member, commands, _frames) = shared_fairness_member();
    let shared = Arc::new(rustbgpd_rib::SharedGroupEncode::default());
    let routes = Arc::new(shared_fairness_routes());
    let update = shared_group_envelope(&member, &shared, Ipv4Addr::new(10, 44, 0, 2), &routes);
    let mut delivery = Box::pin(member.handle_outbound_route_update(update));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(delivery.as_mut().poll(&mut cx).is_pending());
    let mut abandoned = Vec::new();
    for _ in 0..DEFERRED_COMMAND_LIMIT - 1 {
        let (reply, response) = oneshot::channel();
        abandoned.push(response);
        commands
            .try_send(PeerCommand::QueryWarmCheckpointState { reply })
            .unwrap();
    }
    assert!(delivery.as_mut().poll(&mut cx).is_pending());
    assert_eq!(
        commands.capacity(),
        commands.max_capacity(),
        "all seven queued"
    );
    drop(abandoned);
    let mut live = Vec::new();
    for _ in 0..2 {
        let (reply, response) = oneshot::channel();
        live.push(response);
        commands
            .try_send(PeerCommand::QueryWarmCheckpointState { reply })
            .unwrap();
    }
    while delivery.as_mut().poll(&mut cx).is_pending() {}
    drop(delivery);
    let stream = shared
        .cell
        .get()
        .unwrap()
        .downcast_ref::<ProgressiveGroupEncode>()
        .unwrap();
    assert_eq!(
        stream.test_snapshot(),
        (routes.len(), Some(StreamTerminal::Complete))
    );
    assert_eq!(member.shared_encode_stops, SharedEncodeStops::default());
    assert_eq!(member.deferred_commands.len(), 2, "only live reads remain");
    {
        let actor = member.run();
        tokio::pin!(actor);
        for response in live {
            tokio::select! {
                reply = response => { reply.unwrap(); }
                stopped = &mut actor => panic!("actor stopped: {stopped:?}"),
            }
        }
    }
}

/// A link check read during a group encode is judged on arrival. With its
/// interface up it does nothing, so it takes no queue slot and the encode
/// completes. With its interface down it closes the session, so the encode
/// stops at the next slice and the run loop closes the connection.
#[tokio::test]
async fn shared_group_elected_encoder_judges_link_checks_on_arrival() {
    use super::interface_down::{feed, healthy, iface, set};
    use super::shared_group::{
        PROGRESSIVE_SLICE_ROUTES, ProgressiveGroupEncode, SharedEncodeStops, StreamTerminal,
    };
    use std::future::Future;
    use std::task::{Context, Waker};

    for link_down in [false, true] {
        let (mut member, commands, _frames) = shared_fairness_member();
        let (links, link_state) = feed(healthy());
        member.config.link_state = link_state;
        let (client, _server) = connected_stream_pair().await;
        member.test_install_stream(client);
        let (bulk, _bulk_frames) = mpsc::channel(1 << 16);
        member.writer_bulk_tx = Some(bulk);
        let shared = Arc::new(rustbgpd_rib::SharedGroupEncode::default());
        let routes = Arc::new(shared_fairness_routes());
        assert!(routes.len() > 3 * PROGRESSIVE_SLICE_ROUTES);
        let update = shared_group_envelope(&member, &shared, Ipv4Addr::new(10, 44, 0, 2), &routes);
        let mut delivery = Box::pin(member.handle_outbound_route_update(update));
        let mut cx = Context::from_waker(Waker::noop());
        // The first slice is published; the encode yields before the next.
        assert!(delivery.as_mut().poll(&mut cx).is_pending());
        if link_down {
            set(&links, iface(1, true, false, &["127.0.0.1"]));
        }
        commands.try_send(PeerCommand::CheckLinks).unwrap();
        let stream = shared
            .cell
            .get()
            .unwrap()
            .downcast_ref::<ProgressiveGroupEncode>()
            .unwrap();
        if link_down {
            assert!(
                delivery.as_mut().poll(&mut cx).is_ready(),
                "a link-down check stops the encode at the next slice"
            );
            assert_eq!(
                stream.test_snapshot(),
                (2 * PROGRESSIVE_SLICE_ROUTES, Some(StreamTerminal::Failed))
            );
        } else {
            while delivery.as_mut().poll(&mut cx).is_pending() {}
            assert_eq!(
                stream.test_snapshot(),
                (routes.len(), Some(StreamTerminal::Complete))
            );
        }
        drop(delivery);
        assert_eq!(
            member.shared_encode_stops,
            SharedEncodeStops {
                close: u64::from(link_down),
                queue_full: 0,
            },
            "link down {link_down}"
        );
        assert_eq!(
            member.deferred_commands.len(),
            usize::from(link_down),
            "link down {link_down}: only a check with work to do takes a slot"
        );
        {
            let actor = member.run();
            tokio::pin!(actor);
            let (reply, state) = oneshot::channel();
            commands
                .try_send(PeerCommand::QueryState { reply })
                .unwrap();
            tokio::select! {
                state = state => { state.unwrap(); }
                stopped = &mut actor => panic!("actor stopped: {stopped:?}"),
            }
        }
        assert_eq!(
            member.read_half.is_none(),
            link_down,
            "link down {link_down}: the run loop ran the check"
        );
    }
}

/// A link check whose only effect is purging routes retained from an
/// earlier connection is held as a routine command: the encode completes,
/// and the run loop then purges them. Later checks while one is held add
/// nothing and take no slot. The held check reads the current snapshot at
/// each slice, so a live link that goes down afterwards stops the encode.
#[expect(
    clippy::too_many_lines,
    reason = "both variants share the retained connection, the encode polls and the run-loop purge"
)]
#[tokio::test]
async fn shared_group_holds_a_retained_only_link_check_until_the_live_link_fails() {
    use super::interface_down::{feed, healthy, iface, merge, set};
    use super::shared_group::{
        PROGRESSIVE_SLICE_ROUTES, ProgressiveGroupEncode, SharedEncodeStops, StreamTerminal,
    };
    use std::future::Future;
    use std::task::{Context, Waker};

    for live_fails_later in [false, true] {
        let (mut member, commands, mut rib_rx) = make_test_session_with_channels(65001, 65002, 64);
        member.negotiated = Some(Arc::new(negotiated_session(65002, false)));
        member.config.route_server_client = true;
        let (links, link_state) = feed(merge(healthy(), iface(7, true, true, &["127.0.0.3"])));
        member.config.link_state = link_state;
        let (client, _server) = connected_stream_pair().await;
        member.test_install_stream(client);
        let (bulk, _frames) = mpsc::channel(1 << 16);
        member.writer_bulk_tx = Some(bulk);
        member
            .gr_retained_connection
            .set(Some(crate::session::RetainedConnection {
                connection: Some(crate::session::ConnectionStamp {
                    local: "127.0.0.3:40000".parse().unwrap(),
                    remote: "127.0.0.1:179".parse().unwrap(),
                    vrf: None,
                    carrier: Some(7),
                }),
                ebgp: true,
                session_id: 17,
            }));
        let shared = Arc::new(rustbgpd_rib::SharedGroupEncode::default());
        let routes = Arc::new(shared_fairness_routes());
        assert!(routes.len() > 3 * PROGRESSIVE_SLICE_ROUTES);
        let update = shared_group_envelope(&member, &shared, Ipv4Addr::new(10, 44, 0, 2), &routes);
        let mut delivery = Box::pin(member.handle_outbound_route_update(update));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(delivery.as_mut().poll(&mut cx).is_pending());
        set(
            &links,
            merge(healthy(), iface(7, true, false, &["127.0.0.3"])),
        );
        commands.try_send(PeerCommand::CheckLinks).unwrap();
        commands.try_send(PeerCommand::CheckLinks).unwrap();
        assert!(
            delivery.as_mut().poll(&mut cx).is_pending(),
            "a retained-only check does not stop the encode"
        );
        let stream = shared
            .cell
            .get()
            .unwrap()
            .downcast_ref::<ProgressiveGroupEncode>()
            .unwrap();
        if live_fails_later {
            set(
                &links,
                merge(
                    iface(1, true, false, &["127.0.0.1"]),
                    iface(7, true, false, &["127.0.0.3"]),
                ),
            );
            commands.try_send(PeerCommand::CheckLinks).unwrap();
            assert!(
                delivery.as_mut().poll(&mut cx).is_ready(),
                "the held check now closes the session"
            );
            let (published, terminal) = stream.test_snapshot();
            assert!(published < routes.len(), "stopped before the last slice");
            assert_eq!(terminal, Some(StreamTerminal::Failed));
        } else {
            while delivery.as_mut().poll(&mut cx).is_pending() {}
            assert_eq!(
                stream.test_snapshot(),
                (routes.len(), Some(StreamTerminal::Complete))
            );
        }
        drop(delivery);
        assert_eq!(
            member.shared_encode_stops,
            SharedEncodeStops {
                close: u64::from(live_fails_later),
                queue_full: 0,
            },
            "live fails later {live_fails_later}"
        );
        assert_eq!(
            member.deferred_commands.len(),
            1,
            "live fails later {live_fails_later}: one check held, the rest coalesced"
        );
        while rib_rx.try_recv().is_ok() {}
        {
            let actor = member.run();
            tokio::pin!(actor);
            let (reply, state) = oneshot::channel();
            commands
                .try_send(PeerCommand::QueryState { reply })
                .unwrap();
            tokio::select! {
                state = state => { state.unwrap(); }
                stopped = &mut actor => panic!("actor stopped: {stopped:?}"),
            }
        }
        assert!(
            std::iter::from_fn(|| rib_rx.try_recv().ok())
                .any(|update| matches!(update, RibUpdate::PeerDown { session_id: 17, .. })),
            "live fails later {live_fails_later}: the retained routes are purged"
        );
        assert_eq!(member.read_half.is_none(), live_fails_later);
    }
}

/// A yield must not let a later read pass the first deferred policy mutation.
#[tokio::test]
async fn shared_group_elected_encoder_keeps_mutation_before_later_read() {
    use std::future::Future;
    use std::task::{Context, Waker};

    let (mut member, commands, _frames) = shared_fairness_member();
    let generation = member.import_policy_generation;
    let shared = Arc::new(rustbgpd_rib::SharedGroupEncode::default());
    let update = shared_group_envelope(
        &member,
        &shared,
        Ipv4Addr::new(10, 44, 0, 2),
        &Arc::new(shared_fairness_routes()),
    );
    let mut delivery = Box::pin(member.handle_outbound_route_update(update));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(delivery.as_mut().poll(&mut cx).is_pending());
    let (reply, mut mutation) = oneshot::channel();
    commands
        .try_send(PeerCommand::UpdateImportPolicy {
            limits: None,
            policy: Some(Box::new(PolicyChain::new(vec![Policy {
                entries: vec![],
                default_action: PolicyAction::Deny,
            }]))),
            // An ordering probe, not a policy change: exempt from the
            // Route Refresh refusal.
            install: crate::handle::ImportPolicyInstall::Restore,
            ticket: crate::CommandTicket::default(),
            reply,
        })
        .unwrap();
    let (reply, mut response) = oneshot::channel();
    commands
        .try_send(PeerCommand::QueryImportPolicyTermHits { reply })
        .unwrap();
    assert!(delivery.as_mut().poll(&mut cx).is_pending());
    assert!(matches!(
        response.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    assert!(matches!(
        mutation.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    assert!(delivery.as_mut().poll(&mut cx).is_ready());
    drop(delivery);
    assert!(matches!(
        response.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    {
        let actor = member.run();
        tokio::pin!(actor);
        let snapshot = tokio::select! {
            reply = &mut response => reply.unwrap().unwrap(),
            stopped = &mut actor => panic!("actor stopped before ordered reply: {stopped:?}"),
        };
        assert_eq!(snapshot.generation, generation + 1);
        mutation
            .try_recv()
            .expect("mutation acknowledged before snapshot")
            .unwrap();
    }
}

/// Dropping an initialized producer at its real yield wakes a waiting follower,
/// which retains source exclusion while replaying the complete local fallback.
#[expect(
    clippy::too_many_lines,
    reason = "real-yield cancellation proof keeps producer guard drop, follower wakeup, complete fallback and terminal order together"
)]
#[tokio::test]
async fn shared_group_elected_encoder_cancellation_wakes_follower_and_falls_back() {
    use super::shared_group::{ProgressiveGroupEncode, StreamTerminal};
    use std::future::Future;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Wake, Waker};

    struct WakeCount(AtomicUsize);
    impl Wake for WakeCount {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
    let (mut encoder, _commands, _own_frames) = shared_fairness_member();
    let (mut follower, _commands, mut frames) = shared_fairness_member();
    for member in [&mut encoder, &mut follower] {
        install_enhanced_refresh_session(member, vec![(Afi::Ipv4, Safi::Unicast)], false);
    }
    let shared = Arc::new(rustbgpd_rib::SharedGroupEncode::default());
    let routes = shared_fairness_routes();
    let excluded = Ipv4Addr::new(10, 44, 0, 2);
    let routes = Arc::new(routes);
    let mut update = shared_group_envelope(&encoder, &shared, excluded, &routes);
    update.refresh_markers = vec![
        (Afi::Ipv4, Safi::Unicast, RouteRefreshSubtype::BoRR),
        (Afi::Ipv4, Safi::Unicast, RouteRefreshSubtype::EoRR),
    ];
    let mut producer = Box::pin(encoder.handle_outbound_route_update(update));
    assert!(
        producer
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    let stream = shared
        .cell
        .get()
        .unwrap()
        .downcast_ref::<ProgressiveGroupEncode>()
        .unwrap();
    assert_eq!(
        stream.test_snapshot(),
        (2 * super::shared_group::PROGRESSIVE_SLICE_ROUTES, None)
    );
    let mut update = shared_group_envelope(&follower, &shared, excluded, &routes);
    update.refresh_markers = vec![
        (Afi::Ipv4, Safi::Unicast, RouteRefreshSubtype::BoRR),
        (Afi::Ipv4, Safi::Unicast, RouteRefreshSubtype::EoRR),
    ];
    follower.handle_outbound_route_update(update).await;
    assert_eq!(refresh_frame_kind(frames.try_recv().unwrap()), "refresh:1");
    follower.advance_pending_outbound();
    assert_eq!(follower.config.neighbor_counters.updates_sent(), 2048);
    follower.advance_pending_outbound();
    assert_eq!(follower.config.neighbor_counters.updates_sent(), 4096);
    {
        let pending = follower.pending_outbound.as_ref().unwrap();
        let ready = pending.ready(follower.writer_bulk_tx.as_ref());
        tokio::pin!(ready);
        let notifications = Arc::new(WakeCount(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&notifications));
        assert!(
            ready
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        let before = notifications.0.load(Ordering::SeqCst);
        drop(producer);
        assert_eq!(stream.test_snapshot().1, Some(StreamTerminal::Failed));
        assert!(
            notifications.0.load(Ordering::SeqCst) > before,
            "registered follower was notified"
        );
        assert!(
            ready
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_ready()
        );
    }
    while follower.pending_outbound.is_some() {
        follower.advance_pending_outbound();
    }
    let mut counts = std::collections::BTreeMap::new();
    let mut ended = false;
    while let Ok(frame) = frames.try_recv() {
        if frame[18] == 5 {
            assert!(!ended, "one EoRR after the entire fallback");
            assert_eq!(refresh_frame_kind(frame), "refresh:2");
            ended = true;
            continue;
        }
        assert!(!ended, "no announcement after EoRR");
        let parsed = parse_frame(&frame, false);
        for entry in parsed.announced {
            let index = u32::from(entry.prefix.addr) & 0x00ff_ffff;
            assert_eq!(index % 2, 0, "excluded source must never reach the writer");
            assert!(parsed.attributes.contains(&PathAttribute::Med(index)));
            *counts.entry(entry.prefix).or_insert(0_usize) += 1;
        }
    }
    assert_eq!(
        counts.len(),
        2 * super::shared_group::PROGRESSIVE_SLICE_ROUTES + 1
    );
    assert_eq!(
        counts.values().filter(|&&count| count == 2).count(),
        2 * super::shared_group::PROGRESSIVE_SLICE_ROUTES
    );
    assert_eq!(counts.values().filter(|&&count| count == 1).count(), 1);
    assert!(ended, "fallback retains the terminal marker");
}

#[tokio::test]
async fn shared_group_buffered_consumer_yields_for_new_reads() {
    let (mut member, commands, _rib_rx) = make_test_session_with_channels(65001, 65002, 64);
    let (client, _wire) = connected_stream_pair().await;
    member.test_install_stream(client);
    member.config.route_server_client = true;
    establish_test_session(&mut member, 65002).await;
    member.install_import_policy(Some(PolicyChain::new(vec![Policy {
        entries: vec![],
        default_action: PolicyAction::Permit,
    }])));
    let generation = member.import_policy_generation;
    let announce: Vec<_> = (0..4097_u32)
        .map(|index| {
            make_sourced_route(
                Ipv4Addr::new(10, 44, 0, 1),
                Ipv4Prefix::new(Ipv4Addr::from(0x0A40_0000 + index * 256), 24),
                64_601,
            )
        })
        .collect();
    let (typed, update, chunks) = shared_query_update(&member, &announce);
    assert_eq!(chunks.len(), 4097);
    typed.test_publish(chunks);
    typed.test_finish(super::shared_group::StreamTerminal::Complete);
    member.writer_join.take().unwrap().abort();
    let (bulk, _held) = mpsc::channel(2048);
    member.writer_bulk_tx = Some(bulk);
    member.handle_outbound_route_update(update).await;
    assert_eq!(member.config.neighbor_counters.updates_sent(), 2048);
    let (reply, state) = oneshot::channel();
    commands
        .try_send(PeerCommand::QueryState { reply })
        .unwrap();
    let (reply, counters) = oneshot::channel();
    commands
        .try_send(PeerCommand::QueryImportPolicyTermHits { reply })
        .unwrap();
    let actor = tokio::spawn(async move { member.run().await });
    let state = state.await.unwrap();
    assert!(state.updates_sent >= 2048 && state.updates_sent < 4097);
    let counters = counters.await.unwrap().unwrap();
    assert_eq!(counters.generation, generation);
    assert_eq!(counters.evals, 0);
    commands.send(PeerCommand::Shutdown).await.unwrap();
    actor.await.unwrap().unwrap();
}

#[tokio::test]
async fn shared_transition_payload_excludes_only_the_target_source() {
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    let negotiated = negotiated_session(65002, false);
    session.negotiated = Some(Arc::new(negotiated));

    let own = make_route(100);
    assert_eq!(own.peer, PeerId::from_addr(session.peer_ip));
    let other_prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    let other = Route {
        prefix: Prefix::V4(other_prefix),
        peer: PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9))),
        ..own.clone()
    };
    let mut update = empty_outbound_update();
    update.exact_export_snapshot = Some(session.publish_export_profile());
    update.announce_source_exclusion = Some(PeerId::from_addr(session.peer_ip));
    update.announce = vec![own, other.clone()].into();
    update.next_hop_override = vec![None, None].into();
    session.send_route_update(update);

    let Message::Update(message) = read_single_bgp_message(&mut server).await else {
        panic!("expected UPDATE");
    };
    let parsed = message.parse(true, false, &[]).unwrap();
    assert_eq!(parsed.announced.len(), 1);
    assert_eq!(parsed.announced[0].prefix, other_prefix);
}

/// The first member of a grouped fanout encodes the shared inventory once;
/// the second reuses the published bytes. Each member's stream is the
/// inventory minus its own source's chunks (split horizon composes from
/// whole per-source chunks).
#[tokio::test]
async fn shared_group_encode_first_member_encodes_and_second_reuses() {
    let source_a = Ipv4Addr::new(10, 30, 0, 1);
    let source_b = Ipv4Addr::new(10, 30, 0, 2);
    let source_c = Ipv4Addr::new(10, 30, 0, 3);
    let prefix_a = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let prefix_b = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    let prefix_c = Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24);
    let announce = vec![
        make_sourced_route(source_a, prefix_a, 64_601),
        make_sourced_route(source_b, prefix_b, 64_602),
        make_sourced_route(source_c, prefix_c, 64_603),
    ];
    let shared = Arc::new(rustbgpd_rib::SharedGroupEncode::default());

    let (mut member_a, mut wire_a) = shared_group_member(65001).await;
    let announce = Arc::new(announce);
    let update = shared_group_envelope(&member_a, &shared, source_a, &announce);
    member_a.test_drain_outbound(update).await;
    let published = shared.cell.get().expect("first member publishes the cell");
    let (chunk_count, terminal) = published
        .downcast_ref::<super::shared_group::ProgressiveGroupEncode>()
        .expect("cell payload is the transport shared-encode type")
        .test_snapshot();
    assert_eq!(
        terminal,
        Some(super::shared_group::StreamTerminal::Complete),
        "uniform-profile inventory must complete"
    );
    assert_eq!(chunk_count, 3, "one chunk per source at this size");
    assert_eq!(
        read_announced_prefixes(&mut wire_a, 2).await,
        {
            let mut expected = vec![Prefix::V4(prefix_b), Prefix::V4(prefix_c)];
            expected.sort_unstable();
            expected
        },
        "member A receives the table minus its own source"
    );

    let (mut member_b, mut wire_b) = shared_group_member(65001).await;
    let update = shared_group_envelope(&member_b, &shared, source_b, &announce);
    member_b.test_drain_outbound(update).await;
    assert!(
        Arc::ptr_eq(shared.cell.get().unwrap(), published),
        "second member reuses the published encode"
    );
    assert_eq!(
        read_announced_prefixes(&mut wire_b, 2).await,
        {
            let mut expected = vec![Prefix::V4(prefix_a), Prefix::V4(prefix_c)];
            expected.sort_unstable();
            expected
        },
        "member B receives the table minus its own source"
    );
}

/// A member whose export profile is not provably wire-identical to the
/// encoder's must fall back to its ordinary per-session encode and still
/// deliver a correct stream.
#[tokio::test]
async fn shared_group_encode_profile_mismatch_falls_back_to_local_encode() {
    let source_a = Ipv4Addr::new(10, 31, 0, 1);
    let source_b = Ipv4Addr::new(10, 31, 0, 2);
    let prefix_a = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let prefix_b = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    let announce = vec![
        make_sourced_route(source_a, prefix_a, 64_601),
        make_sourced_route(source_b, prefix_b, 64_602),
    ];
    let shared = Arc::new(rustbgpd_rib::SharedGroupEncode::default());

    let (mut member_a, mut wire_a) = shared_group_member(65001).await;
    let announce = Arc::new(announce);
    let update = shared_group_envelope(&member_a, &shared, source_a, &announce);
    member_a.test_drain_outbound(update).await;
    assert!(shared.cell.get().is_some());
    assert_eq!(
        read_announced_prefixes(&mut wire_a, 1).await,
        vec![Prefix::V4(prefix_b)]
    );

    // Different local ASN = different wire bytes (AS_PATH prepend) — the
    // equality proof must reject the published encode.
    let (mut member_b, mut wire_b) = shared_group_member(64_999).await;
    let update = shared_group_envelope(&member_b, &shared, source_b, &announce);
    member_b.test_drain_outbound(update).await;
    assert_eq!(
        read_announced_prefixes(&mut wire_b, 1).await,
        vec![Prefix::V4(prefix_a)],
        "fallback member still delivers its correct per-session stream"
    );
}

/// Shared chunks carry their family; a member that did not negotiate a
/// family skips those chunks even though the encoder produced them.
#[tokio::test]
async fn shared_group_encode_skips_chunks_of_unnegotiated_families() {
    let source_a = Ipv4Addr::new(10, 32, 0, 1);
    let source_b = Ipv4Addr::new(10, 32, 0, 2);
    let prefix_v4 = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let v6_route = Route {
        prefix: Prefix::V6(Ipv6Prefix::new(
            "2001:db8:2::".parse::<Ipv6Addr>().unwrap(),
            48,
        )),
        next_hop: IpAddr::V6("2001:db8::b".parse::<Ipv6Addr>().unwrap()),
        ..make_sourced_route(source_b, prefix_v4, 64_602)
    };
    let announce = vec![make_sourced_route(source_a, prefix_v4, 64_601), v6_route];
    let shared = Arc::new(rustbgpd_rib::SharedGroupEncode::default());

    // Encoder negotiated IPv4 only, and its own source is excluded — its
    // wire stream must skip the IPv6 chunk it still encoded for the group.
    let (mut member_a, mut wire_a) = shared_group_member(65001).await;
    let announce = Arc::new(announce);
    let update = shared_group_envelope(&member_a, &shared, source_a, &announce);
    member_a.test_drain_outbound(update).await;
    let published = shared.cell.get().expect("cell published");
    let (chunk_count, terminal) = published
        .downcast_ref::<super::shared_group::ProgressiveGroupEncode>()
        .unwrap()
        .test_snapshot();
    assert_eq!(
        terminal,
        Some(super::shared_group::StreamTerminal::Complete)
    );
    assert_eq!(
        chunk_count, 2,
        "encoder produced the IPv6 chunk for dual-stack members"
    );
    // Member A negotiated only IPv4-unicast and excluded source A: nothing
    // but the IPv6 chunk remains, and that chunk is skipped — so the next
    // message on the wire would block forever. Prove the skip by sending a
    // sentinel envelope through the ordinary path and reading it back.
    let mut sentinel = empty_outbound_update();
    sentinel.exact_export_snapshot = Some(member_a.publish_export_profile());
    let sentinel_prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 128), 25);
    sentinel.announce = vec![make_sourced_route(source_b, sentinel_prefix, 64_602)].into();
    sentinel.next_hop_override = vec![None].into();
    member_a.test_drain_outbound(sentinel).await;
    assert_eq!(
        read_announced_prefixes(&mut wire_a, 1).await,
        vec![Prefix::V4(sentinel_prefix)],
        "no IPv6 UPDATE preceded the sentinel on an IPv4-only session"
    );
}

/// A stream that terminates `Failed` after a member already sent shared
/// chunks must fall back to the full local encode: the receiver sees the
/// head chunk again (byte-identical, idempotent) and every remaining route
/// exactly once — repetition is possible, skipping is not.
#[tokio::test]
async fn shared_group_encode_midstream_failure_falls_back_without_skips() {
    use super::shared_group::{ProgressiveGroupEncode, StreamTerminal};
    let source_a = Ipv4Addr::new(10, 33, 0, 1);
    let source_b = Ipv4Addr::new(10, 33, 0, 2);
    let source_x = Ipv4Addr::new(10, 33, 0, 9);
    let prefix_a = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let prefix_b = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    let announce = vec![
        make_sourced_route(source_a, prefix_a, 64_601),
        make_sourced_route(source_b, prefix_b, 64_602),
    ];

    let (mut member, mut wire) = shared_group_member(65001).await;
    let profile = (*member.publish_export_profile()).clone();
    let shared = Arc::new(rustbgpd_rib::SharedGroupEncode::default());
    // Exclusion targets an uninvolved source, so this member wants both
    // routes.
    let announce = Arc::new(announce);
    let update = shared_group_envelope(&member, &shared, source_x, &announce);
    let encode = ProgressiveGroupEncode::test_new(profile.clone(), &update);
    // Simulate an encoder that published the first source's chunk and then
    // hit an anomaly.
    let mut cache = super::export::PreparedAttrCache::default();
    let head = super::shared_group::encode_shared_unicast_slice(
        &profile,
        &mut cache,
        &announce[..1],
        &[None],
        &[],
        &[0],
    )
    .expect("head slice encodes");
    encode.test_publish(head);
    encode.test_finish(StreamTerminal::Failed);
    assert!(
        shared
            .cell
            .set(Arc::new(encode) as Arc<dyn std::any::Any + Send + Sync>)
            .is_ok(),
        "fresh cell"
    );
    member.test_drain_outbound(update).await;

    // Wire: the shared head chunk (prefix A), then the full local fallback
    // stream (prefix A and prefix B in distinct-attr UPDATEs).
    assert_eq!(
        read_announced_prefixes(&mut wire, 3).await,
        {
            let mut expected = vec![
                Prefix::V4(prefix_a),
                Prefix::V4(prefix_a),
                Prefix::V4(prefix_b),
            ];
            expected.sort_unstable();
            expected
        },
        "head chunk repeats (idempotent), nothing is skipped"
    );
}

/// The encoder unwinding without a terminal must leave `Failed`, never a
/// stream consumers could wait on forever.
#[tokio::test]
async fn shared_group_encoder_guard_publishes_failed_on_unwind() {
    use super::shared_group::{EncoderGuard, ProgressiveGroupEncode, StreamTerminal};
    let (member, _wire) = shared_group_member(65001).await;
    let encode = ProgressiveGroupEncode::test_new(
        (*member.publish_export_profile()).clone(),
        &empty_outbound_update(),
    );
    drop(EncoderGuard(&encode));
    assert_eq!(encode.test_snapshot(), (0, Some(StreamTerminal::Failed)));
}

/// An inventory larger than one encoder slice is published progressively
/// across slices and streams completely to a consumer, with split horizon
/// still composed from whole per-source chunks.
#[tokio::test]
async fn shared_group_encode_streams_multiple_slices() {
    let sources = [
        Ipv4Addr::new(10, 34, 0, 1),
        Ipv4Addr::new(10, 34, 0, 2),
        Ipv4Addr::new(10, 34, 0, 3),
    ];
    // One attribute Arc per source so same-source routes group into shared
    // chunks (mirroring interned route-server tables).
    let attrs: Vec<Arc<AttrSet>> = sources
        .iter()
        .enumerate()
        .map(|(i, source)| {
            AttrSet::new(vec![
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::AsPath(AsPath {
                    segments: vec![AsPathSegment::AsSequence(vec![
                        64_601 + u32::try_from(i).unwrap(),
                    ])],
                }),
                PathAttribute::NextHop(*source),
            ])
        })
        .collect();
    let total = 2_100_usize; // > one 2048-route slice
    let announce: Vec<Route> = (0..total)
        .map(|i| {
            let source = sources[i % 3];
            Route {
                prefix: Prefix::V4(Ipv4Prefix::new(
                    Ipv4Addr::from(0x0A40_0000_u32 + u32::try_from(i).unwrap() * 256),
                    24,
                )),
                peer: PeerId::from_addr(IpAddr::V4(source)),
                next_hop: IpAddr::V4(source),
                attributes: Arc::clone(&attrs[i % 3]),
                ..make_route(100)
            }
        })
        .collect();
    let shared = Arc::new(rustbgpd_rib::SharedGroupEncode::default());

    let (mut member_a, mut wire_a) = shared_group_member(65001).await;
    let announce = Arc::new(announce);
    let update = shared_group_envelope(&member_a, &shared, sources[0], &announce);
    member_a.test_drain_outbound(update).await;
    let (chunk_count, terminal) = shared
        .cell
        .get()
        .unwrap()
        .downcast_ref::<super::shared_group::ProgressiveGroupEncode>()
        .unwrap()
        .test_snapshot();
    assert_eq!(
        terminal,
        Some(super::shared_group::StreamTerminal::Complete)
    );
    assert_eq!(
        chunk_count, 4,
        "source-sorted iteration keeps per-source chunks dense: three whole \
         sources in slice one, the third source's tail in slice two"
    );

    let expected_a: Vec<Prefix> = {
        let mut v: Vec<Prefix> = announce
            .iter()
            .filter(|route| route.peer != PeerId::from_addr(IpAddr::V4(sources[0])))
            .map(|route| route.prefix)
            .collect();
        v.sort_unstable();
        v
    };
    assert_eq!(read_announced_prefixes(&mut wire_a, 3).await, expected_a);

    let (mut member_b, mut wire_b) = shared_group_member(65001).await;
    let update = shared_group_envelope(&member_b, &shared, sources[1], &announce);
    member_b.test_drain_outbound(update).await;
    let expected_b: Vec<Prefix> = {
        let mut v: Vec<Prefix> = announce
            .iter()
            .filter(|route| route.peer != PeerId::from_addr(IpAddr::V4(sources[1])))
            .map(|route| route.prefix)
            .collect();
        v.sort_unstable();
        v
    };
    assert_eq!(read_announced_prefixes(&mut wire_b, 3).await, expected_b);
}

/// Two different source peers whose routes carry a pointer-identical
/// attribute `Arc` (the shape global attribute interning produces) must
/// still land in distinct per-source chunks. If the shared group key ever
/// merged them, split horizon would compose wrongly: the excluded member
/// would either lose the other source's route (silent under-advertise) or
/// receive its own route back (leak).
#[tokio::test]
async fn shared_group_interned_attrs_across_sources_never_merge_chunks() {
    let shared_attrs = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![64_601])],
        }),
        PathAttribute::NextHop(Ipv4Addr::new(10, 40, 0, 9)),
    ]);
    let source_a = Ipv4Addr::new(10, 40, 0, 1);
    let source_b = Ipv4Addr::new(10, 40, 0, 2);
    let source_c = Ipv4Addr::new(10, 40, 0, 3);
    let prefix_a = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let prefix_b = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    let prefix_c = Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24);
    let route_a = Route {
        prefix: Prefix::V4(prefix_a),
        peer: PeerId::from_addr(IpAddr::V4(source_a)),
        next_hop: IpAddr::V4(Ipv4Addr::new(10, 40, 0, 9)),
        attributes: Arc::clone(&shared_attrs),
        ..make_route(100)
    };
    let route_b = Route {
        prefix: Prefix::V4(prefix_b),
        peer: PeerId::from_addr(IpAddr::V4(source_b)),
        next_hop: IpAddr::V4(Ipv4Addr::new(10, 40, 0, 9)),
        attributes: Arc::clone(&shared_attrs),
        ..make_route(100)
    };
    let route_c = make_sourced_route(source_c, prefix_c, 64_603);
    let announce = vec![route_a, route_b, route_c];
    let shared = Arc::new(rustbgpd_rib::SharedGroupEncode::default());

    let (mut member_a, mut wire_a) = shared_group_member(65001).await;
    let announce = Arc::new(announce);
    let update = shared_group_envelope(&member_a, &shared, source_a, &announce);
    member_a.test_drain_outbound(update).await;
    let (chunk_count, terminal) = shared
        .cell
        .get()
        .unwrap()
        .downcast_ref::<super::shared_group::ProgressiveGroupEncode>()
        .unwrap()
        .test_snapshot();
    assert_eq!(
        terminal,
        Some(super::shared_group::StreamTerminal::Complete)
    );
    assert_eq!(
        chunk_count, 3,
        "pointer-identical attrs across two sources must still yield two distinct chunks"
    );
    let map_a = shared_group_read_prefix_attr_map(&mut wire_a, 2).await;
    assert_eq!(
        map_a
            .keys()
            .cloned()
            .collect::<std::collections::BTreeSet<_>>(),
        [prefix_b.to_string(), prefix_c.to_string()].into(),
        "member A: everything except its own source, despite interned attrs"
    );

    let (mut member_b, mut wire_b) = shared_group_member(65001).await;
    let update = shared_group_envelope(&member_b, &shared, source_b, &announce);
    member_b.test_drain_outbound(update).await;
    let map_b = shared_group_read_prefix_attr_map(&mut wire_b, 2).await;
    assert_eq!(
        map_b
            .keys()
            .cloned()
            .collect::<std::collections::BTreeSet<_>>(),
        [prefix_a.to_string(), prefix_c.to_string()].into(),
        "member B: everything except its own source"
    );

    // Ordinary-path reference with an identical profile: same envelope, no
    // cell. The shared bytes must be attribute-identical per prefix.
    let (mut member_r, mut wire_r) = shared_group_member(65001).await;
    let mut reference = shared_group_envelope(&member_r, &shared, source_b, &announce);
    reference.shared_group_encode = None;
    member_r.test_drain_outbound(reference).await;
    let map_r = shared_group_read_prefix_attr_map(&mut wire_r, 2).await;
    assert_eq!(
        map_b, map_r,
        "shared stream must be attribute-identical to the ordinary per-session encode"
    );
}

/// The encoder's index groups each source contiguously, in address order,
/// keeping inventory order within a source, for any first-appearance order
/// and for mixed address families.
#[test]
fn shared_group_source_order_groups_each_source_contiguously() {
    let v4 = |last: u8| IpAddr::V4(Ipv4Addr::new(10, 46, 0, last));
    let v6: IpAddr = "2001:db8::7".parse().unwrap();
    let pattern = [
        v4(9),
        v6,
        v4(2),
        v4(9),
        v4(5),
        v4(2),
        v6,
        v4(9),
        v4(5),
        v4(2),
    ];
    let announce: Vec<Route> = pattern
        .iter()
        .map(|&peer| Route {
            peer: PeerId::from_addr(peer),
            ..make_route(100)
        })
        .collect();
    let order = super::shared_group::source_grouped_order(&announce);
    assert_eq!(
        order,
        vec![2, 5, 9, 4, 8, 0, 3, 7, 1, 6],
        "sources ascending (.2, .5, .9, then IPv6), inventory order within each"
    );
    assert_eq!(
        super::shared_group::source_grouped_order(&[]),
        Vec::<usize>::new()
    );
}

/// Chunks per source within each slice of the source-grouped walk: the
/// minimum UPDATE count the shared stream can produce when every source
/// carries one attribute set.
fn grouped_chunks_per_source(announce: &[Route]) -> std::collections::BTreeMap<PeerId, usize> {
    let mut peers: Vec<PeerId> = announce.iter().map(|route| route.peer).collect();
    peers.sort();
    let mut chunks = std::collections::BTreeMap::new();
    for slice in peers.chunks(super::shared_group::PROGRESSIVE_SLICE_ROUTES) {
        let distinct: std::collections::BTreeSet<_> = slice.iter().collect();
        for &peer in distinct {
            *chunks.entry(peer).or_insert(0) += 1;
        }
    }
    chunks
}

/// A multi-slice inventory with irregularly interleaved sources, first seen
/// out of address order, must still encode each source as one contiguous
/// run: no member may receive more UPDATEs than the source-grouped minimum.
/// Walking the inventory in table order would split every source in every
/// slice.
#[tokio::test]
async fn shared_group_mixed_source_inventory_keeps_minimal_updates_per_member() {
    // First seen out of address order. Twelve sources keep each source's
    // run within one slice under one UPDATE, so the minimum is exact.
    let sources: Vec<Ipv4Addr> = [12, 3, 7, 1, 10, 5, 2, 11, 8, 4, 6, 9]
        .into_iter()
        .map(|last| Ipv4Addr::new(10, 47, 0, last))
        .collect();
    let attrs: Vec<Arc<AttrSet>> = sources
        .iter()
        .enumerate()
        .map(|(i, source)| {
            AttrSet::new(vec![
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::AsPath(AsPath {
                    segments: vec![AsPathSegment::AsSequence(vec![
                        64_701 + u32::try_from(i).unwrap(),
                    ])],
                }),
                PathAttribute::NextHop(*source),
            ])
        })
        .collect();
    // Uneven (source 0 twice per cycle), interleaved across three slices.
    let pick = |i: usize| [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0][(i * 5) % 13];
    let total = 5_000_usize;
    let announce: Vec<Route> = (0..total)
        .map(|i| {
            let s = pick(i);
            Route {
                prefix: Prefix::V4(Ipv4Prefix::new(
                    Ipv4Addr::from(0x0A40_0000_u32 + u32::try_from(i).unwrap() * 256),
                    24,
                )),
                peer: PeerId::from_addr(IpAddr::V4(sources[s])),
                next_hop: IpAddr::V4(sources[s]),
                attributes: Arc::clone(&attrs[s]),
                ..make_route(100)
            }
        })
        .collect();
    let per_source = grouped_chunks_per_source(&announce);
    let minimal: usize = per_source.values().sum();
    let table_order: usize = announce
        .chunks(super::shared_group::PROGRESSIVE_SLICE_ROUTES)
        .map(|slice| {
            slice
                .iter()
                .map(|route| route.peer)
                .collect::<std::collections::BTreeSet<_>>()
                .len()
        })
        .sum();
    assert!(
        minimal < table_order,
        "fixture must interleave sources: grouped {minimal} vs table order {table_order}"
    );
    let shared = Arc::new(rustbgpd_rib::SharedGroupEncode::default());

    let announce = Arc::new(announce);
    for excluded in [sources[0], sources[1]] {
        let (mut member, mut wire) = shared_group_member(65001).await;
        let update = shared_group_envelope(&member, &shared, excluded, &announce);
        member.test_drain_outbound(update).await;
        let (chunk_count, terminal) = shared
            .cell
            .get()
            .unwrap()
            .downcast_ref::<super::shared_group::ProgressiveGroupEncode>()
            .unwrap()
            .test_snapshot();
        assert_eq!(
            terminal,
            Some(super::shared_group::StreamTerminal::Complete)
        );
        assert_eq!(chunk_count, minimal, "shared stream UPDATE count");
        let member_updates = minimal - per_source[&PeerId::from_addr(IpAddr::V4(excluded))];
        let mut expected: Vec<Prefix> = announce
            .iter()
            .filter(|route| route.peer != PeerId::from_addr(IpAddr::V4(excluded)))
            .map(|route| route.prefix)
            .collect();
        expected.sort_unstable();
        assert_eq!(
            read_announced_prefixes(&mut wire, member_updates).await,
            expected,
            "every non-excluded prefix in exactly {member_updates} UPDATEs"
        );
    }
}

/// The encoder walks the inventory through a source-sorted index while
/// `next_hop_override` stays parallel to the ORIGINAL announce order. If
/// the encoder ever indexed the overrides by sorted position, an override
/// would land on the wrong prefix — a silent wrong next hop on the wire.
#[tokio::test]
async fn shared_group_nh_override_alignment_survives_source_sort() {
    // Original order deliberately unsorted by source so the sorted index
    // walk permutes positions: sources .3, .1, .2.
    let prefix_0 = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let prefix_1 = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    let prefix_2 = Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24);
    let announce = vec![
        make_sourced_route(Ipv4Addr::new(10, 41, 0, 3), prefix_0, 64_603),
        make_sourced_route(Ipv4Addr::new(10, 41, 0, 1), prefix_1, 64_601),
        make_sourced_route(Ipv4Addr::new(10, 41, 0, 2), prefix_2, 64_602),
    ];
    let overrides: Vec<Option<rustbgpd_policy::NextHopAction>> =
        vec![None, Some(rustbgpd_policy::NextHopAction::Self_), None];
    let excluded = Ipv4Addr::new(10, 41, 0, 9);
    let shared = Arc::new(rustbgpd_rib::SharedGroupEncode::default());

    let (mut member, mut wire) = shared_group_member(65001).await;
    let announce = Arc::new(announce);
    let mut update = shared_group_envelope(&member, &shared, excluded, &announce);
    update.next_hop_override = overrides.clone().into();
    member.test_drain_outbound(update).await;
    let map_shared = shared_group_read_prefix_attr_map(&mut wire, 3).await;

    let self_hop = format!("{:?}", PathAttribute::NextHop(Ipv4Addr::LOCALHOST));
    assert!(
        map_shared[&prefix_1.to_string()].contains(&self_hop),
        "override at original index 1 must produce next-hop-self on prefix_1; got {:?}",
        map_shared[&prefix_1.to_string()]
    );
    assert!(
        map_shared[&prefix_0.to_string()].contains(&format!(
            "{:?}",
            PathAttribute::NextHop(Ipv4Addr::new(10, 41, 0, 3))
        )),
        "prefix_0 keeps its source next hop"
    );
    assert!(
        map_shared[&prefix_2.to_string()].contains(&format!(
            "{:?}",
            PathAttribute::NextHop(Ipv4Addr::new(10, 41, 0, 2))
        )),
        "prefix_2 keeps its source next hop"
    );

    // Attribute-equivalence against the ordinary path with the same
    // overrides.
    let (mut member_r, mut wire_r) = shared_group_member(65001).await;
    let mut reference = shared_group_envelope(&member_r, &shared, excluded, &announce);
    reference.next_hop_override = overrides.into();
    reference.shared_group_encode = None;
    member_r.test_drain_outbound(reference).await;
    let map_r = shared_group_read_prefix_attr_map(&mut wire_r, 3).await;
    assert_eq!(map_shared, map_r);
}

/// A consumer that starts streaming BEFORE the encoder has published
/// anything must observe every later slice and the terminal, with
/// publications racing its notify loop (lost-wakeup / stale-snapshot
/// regression guard).
#[tokio::test]
async fn shared_group_consumer_streams_concurrently_with_live_encoder() {
    use super::shared_group::{ProgressiveGroupEncode, StreamTerminal};
    let source_a = Ipv4Addr::new(10, 42, 0, 1);
    let source_b = Ipv4Addr::new(10, 42, 0, 2);
    let prefix_a = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let prefix_b = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    let announce = vec![
        make_sourced_route(source_a, prefix_a, 64_601),
        make_sourced_route(source_b, prefix_b, 64_602),
    ];
    let (member, mut wire) = shared_group_member(65001).await;
    let profile = (*member.publish_export_profile()).clone();
    let mut cache = super::export::PreparedAttrCache::default();
    let slice_1 = super::shared_group::encode_shared_unicast_slice(
        &profile,
        &mut cache,
        &announce,
        &[None, None],
        &[],
        &[0],
    )
    .unwrap();
    let slice_2 = super::shared_group::encode_shared_unicast_slice(
        &profile,
        &mut cache,
        &announce,
        &[None, None],
        &[],
        &[1],
    )
    .unwrap();
    let shared = Arc::new(rustbgpd_rib::SharedGroupEncode::default());
    let announce = Arc::new(announce);
    let update = shared_group_envelope(&member, &shared, Ipv4Addr::new(10, 42, 0, 9), &announce);
    let typed = Arc::new(ProgressiveGroupEncode::test_new(profile, &update));
    assert!(
        shared
            .cell
            .set(Arc::clone(&typed) as Arc<dyn std::any::Any + Send + Sync>)
            .is_ok()
    );
    let mut member = member;
    // The consumer hands the member back: dropping a session aborts its writer.
    let consumer = tokio::spawn(async move {
        member.test_drain_outbound(update).await;
        member
    });
    // Publish while the consumer is (very likely) parked on the notify.
    tokio::time::sleep(Duration::from_millis(50)).await;
    typed.test_publish(slice_1);
    tokio::time::sleep(Duration::from_millis(50)).await;
    typed.test_publish(slice_2);
    typed.test_finish(StreamTerminal::Complete);
    let _member = tokio::time::timeout(Duration::from_secs(5), consumer)
        .await
        .expect("consumer must terminate once the stream completes")
        .unwrap();
    let map = shared_group_read_prefix_attr_map(&mut wire, 2).await;
    assert_eq!(
        map.keys().cloned().collect::<Vec<_>>(),
        {
            let mut v = vec![prefix_a.to_string(), prefix_b.to_string()];
            v.sort();
            v
        },
        "both progressively published slices reach the wire, none skipped"
    );
}

/// The wire-equivalence proof must ignore ONLY byte-inert fields. Extended
/// Messages changes the negotiated ceiling but never the bytes of a
/// 4096-fitting message (shared chunks are encoded at the standard
/// ceiling), so it must NOT break sharing; Add-Path send changes NLRI
/// framing and MUST break it.
#[tokio::test]
async fn shared_group_wire_equivalence_proof_ignores_only_byte_inert_fields() {
    let (a, _wire_a) = shared_group_member(65001).await;
    let (mut b, _wire_b) = shared_group_member(65001).await;
    let mut negotiated = b.negotiated.as_deref().unwrap().clone();
    negotiated.peer_extended_message = true;
    b.negotiated = Some(Arc::new(negotiated));
    let profile_a = a.publish_export_profile();
    let profile_b = b.publish_export_profile();
    assert!(
        profile_a.has_same_wire_encoding(&profile_b),
        "extended-message ceiling is byte-inert at the shared 4096 ceiling"
    );
    let (mut c, _wire_c) = shared_group_member(65001).await;
    let mut negotiated = c.negotiated.as_deref().unwrap().clone();
    negotiated
        .add_path_families
        .insert((Afi::Ipv4, Safi::Unicast), AddPathMode::Send);
    c.negotiated = Some(Arc::new(negotiated));
    let profile_c = c.publish_export_profile();
    assert!(
        !profile_a.has_same_wire_encoding(&profile_c),
        "Add-Path send changes NLRI bytes and must break the proof"
    );
}

/// A failover pass: two prefixes lost their only path (withdrawals) while
/// three others moved to an alternate source (displacing announcements).
/// The announce table order is deliberately not source-sorted, so a member
/// that re-encodes locally emits a different UPDATE order than the shared
/// source-sorted stream.
fn mixed_failover_pass() -> (Vec<Route>, Vec<(Prefix, u32)>) {
    let announce = vec![
        make_sourced_route(
            Ipv4Addr::new(10, 44, 0, 3),
            Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24),
            64_603,
        ),
        make_sourced_route(
            Ipv4Addr::new(10, 44, 0, 1),
            Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24),
            64_601,
        ),
        make_sourced_route(
            Ipv4Addr::new(10, 44, 0, 2),
            Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24),
            64_602,
        ),
    ];
    let withdraw = vec![
        (
            Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(100, 64, 1, 0), 24)),
            0,
        ),
        (
            Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(100, 64, 2, 0), 24)),
            0,
        ),
    ];
    (announce, withdraw)
}

async fn read_raw_frames(stream: &mut TcpStream, count: usize) -> Vec<Vec<u8>> {
    let mut frames = Vec::with_capacity(count);
    for _ in 0..count {
        frames.push(
            tokio::time::timeout(Duration::from_secs(5), read_single_raw_bgp_message(stream))
                .await
                .expect("wire read timed out"),
        );
    }
    frames
}

fn parse_frame(frame: &[u8], add_path: bool) -> rustbgpd_wire::ParsedUpdate {
    let mut buf = Bytes::from(frame.to_vec());
    let Message::Update(message) =
        rustbgpd_wire::decode_message(&mut buf, rustbgpd_wire::MAX_MESSAGE_LEN).unwrap()
    else {
        panic!("expected UPDATE");
    };
    message.parse(true, add_path, &[]).unwrap()
}

/// Proves the stream ended at `frames` by sending a sentinel envelope
/// through the ordinary path: the next frame on the wire must be it.
async fn assert_stream_ends(member: &mut PeerSession, wire: &mut TcpStream, add_path: bool) {
    let sentinel_prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 128), 25);
    let mut sentinel = empty_outbound_update();
    sentinel.exact_export_snapshot = Some(member.publish_export_profile());
    sentinel.announce = vec![make_sourced_route(
        Ipv4Addr::new(10, 44, 0, 8),
        sentinel_prefix,
        64_608,
    )]
    .into();
    sentinel.next_hop_override = vec![None].into();
    member.test_drain_outbound(sentinel).await;
    let parsed = parse_frame(&read_raw_frames(wire, 1).await[0], add_path);
    assert_eq!(
        parsed
            .announced
            .iter()
            .map(|nlri| nlri.prefix)
            .collect::<Vec<_>>(),
        vec![sentinel_prefix],
        "no frame beyond the expected stream"
    );
}

/// The ungrouped oracle: the same member profile encoding the same
/// envelope on the ordinary per-session path.
async fn ungrouped_frames(
    local_asn: u32,
    announce: &[Route],
    withdraw: &[(Prefix, u32)],
    excluded: Ipv4Addr,
    frames: usize,
) -> Vec<Vec<u8>> {
    let (mut control, mut wire) = shared_group_member(local_asn).await;
    let unused = Arc::new(rustbgpd_rib::SharedGroupEncode::default());
    let mut update =
        shared_group_envelope(&control, &unused, excluded, &Arc::new(announce.to_vec()));
    update.shared_group_encode = None;
    update.withdraw = withdraw.to_vec();
    control.test_drain_outbound(update).await;
    let out = read_raw_frames(&mut wire, frames).await;
    assert_stream_ends(&mut control, &mut wire, false).await;
    out
}

fn raw_unicast_attributes(frame: &[u8]) -> Vec<u8> {
    let attributes_offset = 21 + usize::from(u16::from_be_bytes([frame[19], frame[20]]));
    let attributes_len = usize::from(u16::from_be_bytes([
        frame[attributes_offset],
        frame[attributes_offset + 1],
    ]));
    frame[attributes_offset + 2..attributes_offset + 2 + attributes_len].to_vec()
}

fn prefix_attr_map(frames: &[Vec<u8>]) -> std::collections::BTreeMap<String, Vec<u8>> {
    let mut map = std::collections::BTreeMap::new();
    for frame in frames {
        let parsed = parse_frame(frame, false);
        let attrs = raw_unicast_attributes(frame);
        for nlri in &parsed.announced {
            assert!(
                map.insert(nlri.prefix.to_string(), attrs.clone()).is_none(),
                "prefix announced twice"
            );
        }
    }
    map
}

/// Encoder parity only: every member receives the same handcrafted envelope,
/// and the elected encoder and shared follower must produce the per-key NLRI
/// and attribute bytes, ordered events and `EoR` coverage that the private
/// encoder produces for it. This does not show that grouped RIB output equals
/// per-peer RIB output; `update_group_wire_parity` compares those on the wire.
#[expect(
    clippy::too_many_lines,
    reason = "pins elected encoder, follower and private wire events plus EoR coverage in one sequence"
)]
#[tokio::test]
async fn shared_group_encode_per_key_wire_bytes_and_eor_match_private_encode() {
    let (initial, _) = mixed_failover_pass();
    let mut replacement = initial[0].clone();
    replacement.attributes = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![64_603])],
        }),
        PathAttribute::NextHop(Ipv4Addr::new(10, 44, 0, 7)),
        PathAttribute::Communities(vec![0xFDE8_002A]),
        PathAttribute::OriginatorId(Ipv4Addr::new(192, 0, 2, 9)),
        PathAttribute::ClusterList(vec![Ipv4Addr::new(192, 0, 2, 10)]),
    ]);
    replacement.next_hop = IpAddr::V4(Ipv4Addr::new(10, 44, 0, 7));
    let excluded = Ipv4Addr::new(10, 44, 0, 1);
    let removed = (initial[2].prefix, initial[2].path_id);
    let passes = [
        (initial.clone(), vec![], true, 3),
        (vec![replacement], vec![removed], false, 2),
        (vec![initial[2].clone()], vec![], true, 2),
    ];
    let shared_cells: Vec<_> = passes
        .iter()
        .map(|_| Arc::new(rustbgpd_rib::SharedGroupEncode::default()))
        .collect();
    let (mut encoder, mut encoder_wire) = shared_group_member(65001).await;
    let (mut follower, mut follower_wire) = shared_group_member(65001).await;
    let (mut private, mut private_wire) = shared_group_member(65001).await;
    let mut streams = [Vec::new(), Vec::new(), Vec::new()];
    for ((announce, withdraw, eor, frame_count), shared) in passes.iter().zip(&shared_cells) {
        let announce = Arc::new(announce.clone());
        for (index, (member, wire)) in [
            (&mut encoder, &mut encoder_wire),
            (&mut follower, &mut follower_wire),
            (&mut private, &mut private_wire),
        ]
        .into_iter()
        .enumerate()
        {
            let mut update = shared_group_envelope(member, shared, excluded, &announce);
            update.withdraw.clone_from(withdraw);
            if *eor {
                update.end_of_rib = vec![(Afi::Ipv4, Safi::Unicast)];
            }
            if index == 2 {
                update.shared_group_encode = None;
            }
            member.test_drain_outbound(update).await;
            streams[index].extend(read_raw_frames(wire, *frame_count).await);
        }
    }
    // Packing and cross-key order may differ; each key's final attribute
    // bytes and ordered events, and the state covered by EoR, may not.
    let trace = |frames: &[Vec<u8>]| {
        let mut events = std::collections::BTreeMap::<_, Vec<(Vec<u8>, Option<Vec<u8>>)>>::new();
        let mut state = std::collections::BTreeMap::new();
        let mut eor_states = Vec::new();
        for frame in frames {
            let parsed = parse_frame(frame, false);
            let nlri_bytes = |mut bytes: &[u8]| {
                let mut rows = Vec::new();
                while !bytes.is_empty() {
                    let length = 1 + usize::from(bytes[0]).div_ceil(8);
                    rows.push(bytes[..length].to_vec());
                    bytes = &bytes[length..];
                }
                rows
            };
            let withdrawn_len = usize::from(u16::from_be_bytes([frame[19], frame[20]]));
            let withdrawn = nlri_bytes(&frame[21..21 + withdrawn_len]);
            assert_eq!(withdrawn.len(), parsed.withdrawn.len());
            for (nlri, bytes) in parsed.withdrawn.iter().zip(withdrawn) {
                let key = (nlri.prefix, nlri.path_id);
                assert!(
                    state.remove(&key).is_some(),
                    "unknown or duplicate withdrawal"
                );
                events.entry(key).or_default().push((bytes, None));
            }
            let attributes = raw_unicast_attributes(frame);
            let announced = nlri_bytes(&frame[23 + withdrawn_len + attributes.len()..]);
            assert_eq!(announced.len(), parsed.announced.len());
            for (nlri, bytes) in parsed.announced.iter().zip(announced) {
                let key = (nlri.prefix, nlri.path_id);
                state.insert(key, attributes.clone());
                events
                    .entry(key)
                    .or_default()
                    .push((bytes, Some(attributes.clone())));
            }
            if frame[19..] == [0, 0, 0, 0] {
                let progress: std::collections::BTreeMap<_, _> = events
                    .iter()
                    .map(|(key, events)| (*key, events.len()))
                    .collect();
                eor_states.push((state.clone(), progress));
            }
        }
        (events, state, eor_states)
    };
    let expected = trace(&streams[2]);
    assert_eq!(expected.2.len(), 2, "both EoR barriers must be exercised");
    assert_eq!(trace(&streams[0]), expected, "elected encoder");
    assert_eq!(trace(&streams[1]), expected, "shared follower");
    for (member, wire) in [
        (&mut encoder, &mut encoder_wire),
        (&mut follower, &mut follower_wire),
        (&mut private, &mut private_wire),
    ] {
        assert_stream_ends(member, wire, false).await;
    }
}

/// A mixed failover pass (withdrawals plus displacing announcements) stays
/// on encode-once: the first member encodes the announce inventory once,
/// the second streams the published bytes, and each member sends its
/// withdrawals first. Withdrawal frames are byte-identical to the ungrouped
/// path, announcement frames are the published shared chunks, and every
/// announced prefix carries exactly the ungrouped path's attributes.
#[tokio::test]
async fn shared_group_mixed_failover_pass_stays_on_encode_once() {
    use super::shared_group::{ProgressiveGroupEncode, StreamTerminal};
    let (announce, withdraw) = mixed_failover_pass();
    let announce = Arc::new(announce);
    let shared = Arc::new(rustbgpd_rib::SharedGroupEncode::default());
    let members = [
        (Ipv4Addr::new(10, 44, 0, 1), true),
        (Ipv4Addr::new(10, 44, 0, 2), false),
    ];
    for (excluded, encoder) in members {
        let (mut member, mut wire) = shared_group_member(65001).await;
        let mut update = shared_group_envelope(&member, &shared, excluded, &announce);
        update.withdraw.clone_from(&withdraw);
        let before = shared.cell.get().map(Arc::clone);
        member.test_drain_outbound(update).await;
        let cell = shared
            .cell
            .get()
            .expect("a mixed pass must still elect a shared encoder");
        if !encoder {
            assert!(
                Arc::ptr_eq(before.as_ref().unwrap(), cell),
                "the second member reuses the first member's encode"
            );
        }
        let encode = cell
            .downcast_ref::<ProgressiveGroupEncode>()
            .expect("transport shared-encode payload");
        assert_eq!(
            encode.test_snapshot(),
            (3, Some(StreamTerminal::Complete)),
            "one chunk per source, encoded once"
        );
        let published: Vec<Vec<u8>> = encode
            .snapshot_from(0, usize::MAX)
            .0
            .into_iter()
            .filter(|chunk| chunk.source != PeerId::from_addr(IpAddr::V4(excluded)))
            .map(|chunk| chunk.bytes.to_vec())
            .collect();
        assert_eq!(published.len(), 2);

        let frames = read_raw_frames(&mut wire, 3).await;
        assert_stream_ends(&mut member, &mut wire, false).await;
        let oracle = ungrouped_frames(65001, &announce, &withdraw, excluded, 3).await;
        assert_eq!(
            frames[0], oracle[0],
            "withdrawals go first, byte-identical to the ungrouped path"
        );
        let first = parse_frame(&frames[0], false);
        assert_eq!(first.withdrawn.len(), 2);
        assert_eq!(first.announced.len(), 0);
        assert_eq!(
            frames[1..],
            published[..],
            "announcements are the shared chunks in stream order"
        );
        assert_ne!(
            frames[1..],
            oracle[1..],
            "fixture must distinguish the shared stream from a local re-encode"
        );
        assert_eq!(
            prefix_attr_map(&frames[1..]),
            prefix_attr_map(&oracle[1..]),
            "every announced prefix carries the ungrouped attributes"
        );
    }
}

/// Members the wire-equivalence proof rejects (Add-Path send, a different
/// export profile) receive the same mixed envelope with the group's cell
/// and must fall back to output byte-identical to the ungrouped path.
#[tokio::test]
async fn shared_group_mixed_pass_fallback_members_match_ungrouped_bytes() {
    let (announce, withdraw) = mixed_failover_pass();
    let announce = Arc::new(announce);
    let excluded = Ipv4Addr::new(10, 44, 0, 9);
    let shared = Arc::new(rustbgpd_rib::SharedGroupEncode::default());
    let (mut encoder, mut encoder_wire) = shared_group_member(65001).await;
    let mut update = shared_group_envelope(&encoder, &shared, excluded, &announce);
    update.withdraw.clone_from(&withdraw);
    encoder.test_drain_outbound(update).await;
    drop(read_raw_frames(&mut encoder_wire, 4).await);
    assert!(shared.cell.get().is_some());

    for add_path in [false, true] {
        let local_asn = if add_path { 65001 } else { 64_999 };
        let configure = |session: &mut PeerSession| {
            if add_path {
                let mut negotiated = session.negotiated.as_deref().unwrap().clone();
                negotiated
                    .add_path_families
                    .insert((Afi::Ipv4, Safi::Unicast), AddPathMode::Send);
                session.negotiated = Some(Arc::new(negotiated));
            }
        };
        let (mut member, mut wire) = shared_group_member(local_asn).await;
        configure(&mut member);
        let mut update = shared_group_envelope(&member, &shared, excluded, &announce);
        update.withdraw.clone_from(&withdraw);
        member.test_drain_outbound(update).await;
        let frames = read_raw_frames(&mut wire, 4).await;
        assert_stream_ends(&mut member, &mut wire, add_path).await;

        let (mut control, mut control_wire) = shared_group_member(local_asn).await;
        configure(&mut control);
        let mut update = shared_group_envelope(&control, &shared, excluded, &announce);
        update.shared_group_encode = None;
        update.withdraw.clone_from(&withdraw);
        control.test_drain_outbound(update).await;
        let oracle = read_raw_frames(&mut control_wire, 4).await;
        assert_stream_ends(&mut control, &mut control_wire, add_path).await;
        assert_eq!(frames, oracle, "add_path={add_path}");
        assert_eq!(parse_frame(&frames[0], add_path).withdrawn.len(), 2);
    }
}

/// A stream that fails after the member's withdrawals were admitted falls
/// back to the local announce encode without resending the withdrawals:
/// an already-sent shared chunk may repeat, a withdrawal may not follow it.
#[tokio::test]
async fn shared_group_mixed_pass_failure_resumes_at_announcements() {
    use super::shared_group::{ProgressiveGroupEncode, StreamTerminal};
    let (announce, withdraw) = mixed_failover_pass();
    let announce = Arc::new(announce);
    let excluded = Ipv4Addr::new(10, 44, 0, 9);
    let (mut member, mut wire) = shared_group_member(65001).await;
    let profile = (*member.publish_export_profile()).clone();
    let shared = Arc::new(rustbgpd_rib::SharedGroupEncode::default());
    let mut update = shared_group_envelope(&member, &shared, excluded, &announce);
    let encode = ProgressiveGroupEncode::test_new(profile.clone(), &update);
    let head = super::shared_group::encode_shared_unicast_slice(
        &profile,
        &mut super::export::PreparedAttrCache::default(),
        &announce,
        &[None, None, None],
        &[],
        &[1],
    )
    .expect("head slice encodes");
    let head_bytes = head[0].bytes.to_vec();
    encode.test_publish(head);
    encode.test_finish(StreamTerminal::Failed);
    assert!(
        shared
            .cell
            .set(Arc::new(encode) as Arc<dyn std::any::Any + Send + Sync>)
            .is_ok()
    );
    update.withdraw.clone_from(&withdraw);
    member.test_drain_outbound(update).await;

    let frames = read_raw_frames(&mut wire, 5).await;
    assert_stream_ends(&mut member, &mut wire, false).await;
    let oracle = ungrouped_frames(65001, &announce, &withdraw, excluded, 4).await;
    assert_eq!(frames[0], oracle[0], "withdrawals first");
    assert_eq!(frames[1], head_bytes, "the published head chunk");
    assert_eq!(
        frames[2..],
        oracle[1..],
        "fallback re-encodes announcements only"
    );
}

/// A member's own withdrawals are admitted while the group's shared stream
/// has published nothing yet: waiting for the next step must depend only on
/// writer capacity until the cursor reaches the announce phase.
#[tokio::test]
async fn shared_group_withdrawals_do_not_wait_for_the_first_shared_chunk() {
    use std::future::Future;
    use std::task::{Context, Poll, Waker};
    let (mut member, _wire) = shared_group_member(65001).await;
    member.writer_join.take().unwrap().abort();
    // One frame of writer capacity: each step admits a single withdrawal
    // UPDATE, so the second one needs a later step.
    let (bulk, mut frames) = tokio::sync::mpsc::channel(1);
    member.writer_bulk_tx = Some(bulk);
    let (typed, mut update, chunks) = shared_query_update(&member, &[make_route(100)]);
    update.withdraw = vec![
        (
            Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(100, 64, 1, 0), 24)),
            0,
        ),
        (
            Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(100, 64, 2, 0), 24)),
            0,
        ),
    ];
    let withdrawn = |frame: bytes::Bytes| {
        let mut frame = frame;
        let Message::Update(message) =
            rustbgpd_wire::decode_message(&mut frame, rustbgpd_wire::MAX_MESSAGE_LEN).unwrap()
        else {
            panic!("expected UPDATE");
        };
        let parsed = message.parse(true, false, &[]).unwrap();
        (parsed.withdrawn.len(), parsed.announced.len())
    };

    member.handle_outbound_route_update(update).await;
    assert_eq!(withdrawn(frames.try_recv().unwrap()), (1, 0));
    {
        let pending = member.pending_outbound.as_ref().unwrap();
        let ready = pending.ready(member.writer_bulk_tx.as_ref());
        tokio::pin!(ready);
        let mut cx = Context::from_waker(Waker::noop());
        assert!(
            matches!(ready.as_mut().poll(&mut cx), Poll::Ready(())),
            "the next withdrawal waits only for writer capacity, not the shared stream"
        );
    }
    member.advance_pending_outbound();
    assert_eq!(
        withdrawn(frames.try_recv().unwrap()),
        (1, 0),
        "the second withdrawal is admitted before anything is published"
    );
    assert!(member.pending_outbound.is_some());

    typed.test_publish(chunks);
    typed.test_finish(super::shared_group::StreamTerminal::Complete);
    let mut announcements = 0;
    while let Some(pending) = member.pending_outbound.as_ref() {
        pending.ready(member.writer_bulk_tx.as_ref()).await;
        member.advance_pending_outbound();
        while let Ok(frame) = frames.try_recv() {
            assert_eq!(withdrawn(frame), (0, 1), "then the shared announcement");
            announcements += 1;
        }
    }
    assert_eq!(announcements, 1);
}

/// Two members stream the group's shared chunks after their own
/// withdrawals: one is the source of a shared route (excluded from its own
/// stream), the other sources nothing in the pass. With the rib-out tap on,
/// every BMP `RouteMonitoring` PDU is byte-identical to the frame that
/// reached the wire, in wire order: the withdrawal frame each member encoded
/// locally and the shared chunks it streamed, whatever the frame partition.
#[tokio::test]
async fn shared_group_mixed_pass_rib_out_bmp_mirrors_emitted_frames() {
    let (announce, withdraw) = mixed_failover_pass();
    let announce = Arc::new(announce);
    let shared = Arc::new(rustbgpd_rib::SharedGroupEncode::default());
    let members = [
        (Ipv4Addr::new(10, 44, 0, 2), true),
        (Ipv4Addr::new(10, 44, 0, 9), false),
    ];
    for (excluded, sources_a_route) in members {
        let (mut member, _rib_rx, mut bmp_rx) = make_test_session_with_rib_and_bmp(65001, 65002);
        member.config.bmp_rib_out = true;
        member.config.route_server_client = true;
        let (client, mut wire) = connected_stream_pair().await;
        member.test_install_stream(client);
        member.negotiated = Some(Arc::new(negotiated_session(65002, false)));
        let mut update = shared_group_envelope(&member, &shared, excluded, &announce);
        update.withdraw.clone_from(&withdraw);
        member.test_drain_outbound(update).await;
        assert!(
            shared.cell.get().is_some(),
            "the pass keeps a shared encoder"
        );

        let announced_frames = if sources_a_route { 2 } else { 3 };
        let frames = read_raw_frames(&mut wire, 1 + announced_frames).await;
        let first = parse_frame(&frames[0], false);
        assert_eq!(
            first
                .withdrawn
                .iter()
                .map(|nlri| (Prefix::V4(nlri.prefix), 0))
                .collect::<Vec<_>>(),
            withdraw,
            "exactly the member's withdrawals go first"
        );
        assert_eq!(first.announced.len(), 0);
        let mut announced: Vec<_> = frames[1..]
            .iter()
            .flat_map(|frame| parse_frame(frame, false).announced)
            .map(|nlri| Prefix::V4(nlri.prefix))
            .collect();
        announced.sort_unstable();
        let mut expected: Vec<_> = announce
            .iter()
            .filter(|route| route.peer != PeerId::from_addr(IpAddr::V4(excluded)))
            .map(|route| route.prefix)
            .collect();
        expected.sort_unstable();
        assert_eq!(expected.len(), announced_frames);
        assert_eq!(
            announced, expected,
            "exactly the shared routes minus the member's own"
        );
        let mirrored: Vec<Vec<u8>> = std::iter::from_fn(|| bmp_rx.try_recv().ok())
            .map(|event| expect_rib_out_rm(event).to_vec())
            .collect();
        assert_eq!(
            mirrored, frames,
            "BMP rib-out must mirror the emitted frames byte for byte"
        );
    }
}

/// A shared update-group pass drops an export-policy IPv6 next hop for
/// every member without Extended Next Hop. The encoding member reports it
/// once for the whole group; members reusing the encode add nothing.
#[tokio::test]
async fn shared_group_dropped_ipv6_next_hop_warns_once_per_pass() {
    let announce: Vec<Route> = (1..=3u8)
        .map(|octet| {
            make_sourced_route(
                Ipv4Addr::new(10, 43, 0, octet),
                Ipv4Prefix::new(Ipv4Addr::new(203, 0, octet, 0), 24),
                64_600 + u32::from(octet),
            )
        })
        .collect();
    let v6_override = Some(rustbgpd_policy::NextHopAction::Specific(IpAddr::V6(
        "2001:db8::1".parse().unwrap(),
    )));
    let excluded = Ipv4Addr::new(10, 43, 0, 9);
    let shared = Arc::new(rustbgpd_rib::SharedGroupEncode::default());
    super::export::IPV6_NEXT_HOP_FALLBACKS.with(|count| count.set(0));

    // Members stay alive: dropping a session aborts its writer.
    let (mut members, mut wires) = (Vec::new(), Vec::new());
    let announce = Arc::new(announce);
    for _ in 0..2 {
        let (mut member, wire) = shared_group_member(65001).await;
        let mut update = shared_group_envelope(&member, &shared, excluded, &announce);
        update.next_hop_override = vec![v6_override.clone(); announce.len()].into();
        member.test_drain_outbound(update).await;
        members.push(member);
        wires.push(wire);
    }
    let (_, terminal) = shared
        .cell
        .get()
        .expect("the first member publishes the cell")
        .downcast_ref::<super::shared_group::ProgressiveGroupEncode>()
        .unwrap()
        .test_snapshot();
    assert_eq!(
        terminal,
        Some(super::shared_group::StreamTerminal::Complete)
    );
    assert_eq!(
        super::export::IPV6_NEXT_HOP_FALLBACKS.with(std::cell::Cell::get),
        1,
        "one warning for the group's pass"
    );
    for wire in &mut wires {
        assert_eq!(read_announced_prefixes(wire, 3).await.len(), 3);
    }
}

#[tokio::test]
async fn shared_vpn_withdrawals_and_terminals_keep_order_at_one_slot_capacity() {
    let family = (Afi::Ipv4, Safi::MplsVpn);
    let shared = Arc::new(rustbgpd_rib::SharedGroupEncode::default());
    let mut route = make_vpn_rib_route(101);
    let withdrawn = route.key();
    route.nlri.prefix = VpnPrefix::v4(Ipv4Addr::new(10, 253, 0, 0), 24).unwrap();
    let announce = Arc::new(vec![route.clone()]);
    for producer in [true, false] {
        let mut member = make_test_session(65001, 65002);
        install_enhanced_refresh_session(&mut member, vec![family], false);
        let (bulk, mut frames) = mpsc::channel(1);
        member.writer_bulk_tx = Some(bulk);
        let update = OutboundRouteUpdate {
            exact_export_snapshot: Some(member.publish_export_profile()),
            refresh_markers: vec![
                (family.0, family.1, RouteRefreshSubtype::BoRR),
                (family.0, family.1, RouteRefreshSubtype::EoRR),
            ],
            vpn_announce: Arc::clone(&announce),
            vpn_withdraw: vec![withdrawn.clone()],
            shared_group_encode: Some(Arc::clone(&shared)),
            ..OutboundRouteUpdate::default()
        };
        let previous = shared.cell.get().cloned();
        member.handle_outbound_route_update(update).await;
        assert!(member.pending_outbound.as_ref().unwrap().shared.is_some());
        if !producer {
            assert!(Arc::ptr_eq(
                previous.as_ref().unwrap(),
                shared.cell.get().unwrap()
            ));
        }
        let mut observed = Vec::new();
        for _ in 0..12 {
            while let Ok(frame) = frames.try_recv() {
                if frame[18] == 5 {
                    observed.push(refresh_frame_kind(frame));
                } else {
                    let parsed = parse_frame(&frame, false);
                    for attr in parsed.attributes {
                        match attr {
                            PathAttribute::MpUnreachNlri(mp) => {
                                assert_eq!(mp.vpn_withdrawn.len(), 1);
                                observed.push("withdraw".to_owned());
                            }
                            PathAttribute::MpReachNlri(mp) => {
                                assert_eq!(mp.vpn_announced.len(), 1);
                                assert_eq!(mp.vpn_announced[0].nlri, route.nlri);
                                assert_eq!(mp.next_hop, route.next_hop);
                                observed.push("announce".to_owned());
                            }
                            _ => {}
                        }
                    }
                }
            }
            if member.pending_outbound.is_none() {
                break;
            }
            member.advance_pending_outbound();
        }
        assert!(member.pending_outbound.is_none());
        assert_eq!(
            observed,
            ["refresh:1", "withdraw", "announce", "refresh:2"],
            "producer={producer}"
        );
    }
}

/// A policy reload queues one VPN list for all clients. A client that is the
/// source of some of its rows sends only the others, however it encodes.
#[tokio::test]
async fn vpn_rows_of_the_excluded_source_are_not_sent() {
    let other = make_vpn_rib_route(16);
    let mut own = make_vpn_rib_route(17);
    own.nlri.prefix = VpnPrefix::v4(Ipv4Addr::new(10, 0, 2, 0), 24).unwrap();
    own.peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3)));
    for shared in [false, true] {
        let mut member = make_test_session(65001, 65002);
        install_enhanced_refresh_session(&mut member, vec![(Afi::Ipv4, Safi::MplsVpn)], false);
        let (bulk, mut frames) = mpsc::channel(4);
        member.writer_bulk_tx = Some(bulk);
        let update = OutboundRouteUpdate {
            exact_export_snapshot: Some(member.publish_export_profile()),
            announce_source_exclusion: Some(own.peer),
            vpn_announce: vec![own.clone(), other.clone()].into(),
            shared_group_encode: shared.then(Arc::default),
            ..OutboundRouteUpdate::default()
        };
        if shared {
            assert!(member.prepare_shared_group(&update).await.is_some());
        } else {
            member.test_drain_outbound(update).await;
        }
        let parsed = parse_frame(&frames.try_recv().unwrap(), false);
        let sent = parsed.attributes.iter().find_map(|attr| match attr {
            PathAttribute::MpReachNlri(mp) => Some(&mp.vpn_announced),
            _ => None,
        });
        assert_eq!(sent.unwrap().len(), 1, "shared {shared}");
        assert_eq!(sent.unwrap()[0].nlri, other.nlri, "shared {shared}");
        assert!(frames.try_recv().is_err(), "shared {shared}: own row sent");
    }
}

#[tokio::test]
async fn shared_vpn_profile_mismatch_and_invalid_labels_fall_back() {
    let family = (Afi::Ipv4, Safi::MplsVpn);
    let shared = Arc::new(rustbgpd_rib::SharedGroupEncode::default());
    let announce = Arc::new(vec![make_vpn_rib_route(101)]);
    for add_path in [false, true] {
        let mut member = make_test_session(65001, 65002);
        let mut negotiated = negotiated_session(65002, false);
        negotiated.negotiated_families = vec![family];
        if add_path {
            negotiated
                .add_path_families
                .insert(family, AddPathMode::Send);
        }
        member.negotiated = Some(Arc::new(negotiated));
        let (bulk, mut frames) = mpsc::channel(4);
        member.writer_bulk_tx = Some(bulk);
        let mut update = OutboundRouteUpdate {
            exact_export_snapshot: Some(member.publish_export_profile()),
            vpn_announce: Arc::clone(&announce),
            shared_group_encode: Some(Arc::clone(&shared)),
            ..OutboundRouteUpdate::default()
        };
        let prepared = member.prepare_shared_group(&update).await;
        assert_eq!(prepared.is_some(), !add_path);
        if add_path {
            update.shared_group_encode = None;
            member.test_drain_outbound(update).await;
        }
        let mut frame = frames.try_recv().unwrap();
        let Message::Update(message) =
            rustbgpd_wire::decode_message(&mut frame, rustbgpd_wire::MAX_MESSAGE_LEN).unwrap()
        else {
            panic!("expected VPN UPDATE")
        };
        let parsed = message
            .parse(
                true,
                false,
                if add_path {
                    std::slice::from_ref(&family)
                } else {
                    &[]
                },
            )
            .unwrap();
        assert!(parsed.attributes.iter().any(|attr| matches!(attr, PathAttribute::MpReachNlri(mp) if mp.vpn_announced.len() == 1 && mp.vpn_announced[0].nlri == announce[0].nlri)));
    }
    let member = make_test_session(65001, 65002);
    let profile = member.publish_export_profile();
    let mut malformed = announce[0].clone();
    malformed
        .nlri
        .labels
        .insert(0, MplsLabelEntry::try_new(102, 0, false).unwrap());
    assert!(super::shared_group::encode_shared_vpn_slice(&profile, &[malformed], &[0]).is_none());
    let mut extended = announce[0].clone();
    extended.next_hop = IpAddr::V6(Ipv6Addr::LOCALHOST);
    assert!(super::shared_group::encode_shared_vpn_slice(&profile, &[extended], &[0]).is_none());
}

#[expect(
    clippy::too_many_lines,
    reason = "the controlled cancellation keeps partial publication, follower withdrawal, private fallback and terminal ordering in one scenario"
)]
#[tokio::test]
async fn shared_vpn_canceled_producer_falls_back_after_withdrawals_without_missing_keys() {
    use super::shared_group::{ProgressiveGroupEncode, StreamTerminal};
    use std::future::Future;
    use std::task::{Context, Waker};
    let family = (Afi::Ipv4, Safi::MplsVpn);
    let (mut encoder, _commands, _own_frames) = shared_fairness_member();
    let (mut follower, _commands, mut frames) = shared_fairness_member();
    for member in [&mut encoder, &mut follower] {
        let mut negotiated = negotiated_session(65002, false);
        negotiated.negotiated_families = vec![family];
        member.negotiated = Some(Arc::new(negotiated));
    }
    let routes: Arc<Vec<_>> = Arc::new(
        (0..4097u32)
            .map(|i| {
                let mut route = make_vpn_rib_route(101);
                route.nlri.prefix = VpnPrefix::v4(Ipv4Addr::from(0x0afd_0000 + i), 32).unwrap();
                AttrSet::edit(&mut route.attributes, |attrs| {
                    attrs.push(PathAttribute::Med(i));
                });
                route
            })
            .collect(),
    );
    let shared = Arc::new(rustbgpd_rib::SharedGroupEncode::default());
    let withdrawn = make_vpn_rib_route(100).key();
    let update = |member: &PeerSession| OutboundRouteUpdate {
        exact_export_snapshot: Some(member.publish_export_profile()),
        end_of_rib: vec![family],
        vpn_announce: Arc::clone(&routes),
        vpn_withdraw: vec![withdrawn.clone()],
        shared_group_encode: Some(Arc::clone(&shared)),
        ..OutboundRouteUpdate::default()
    };
    let envelope = update(&encoder);
    let mut producer = Box::pin(encoder.handle_outbound_route_update(envelope));
    assert!(
        producer
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    let stream = shared
        .cell
        .get()
        .unwrap()
        .downcast_ref::<ProgressiveGroupEncode>()
        .unwrap();
    assert_eq!(stream.test_snapshot(), (4096, None));
    follower
        .handle_outbound_route_update(update(&follower))
        .await;
    follower.advance_pending_outbound();
    follower.advance_pending_outbound();
    assert_eq!(
        follower.config.neighbor_counters.updates_sent(),
        4097,
        "one withdrawal plus two shared slices admitted before cancellation"
    );
    drop(producer);
    assert_eq!(stream.test_snapshot().1, Some(StreamTerminal::Failed));
    for _ in 0..12 {
        if follower.pending_outbound.is_none() {
            break;
        }
        follower.advance_pending_outbound();
    }
    assert!(follower.pending_outbound.is_none());
    let mut announced = std::collections::BTreeMap::<String, usize>::new();
    let mut withdrawals = 0;
    let mut terminal = false;
    while let Ok(frame) = frames.try_recv() {
        let parsed = parse_frame(&frame, false);
        for attr in parsed.attributes {
            match attr {
                PathAttribute::MpReachNlri(mp) => {
                    assert!(!terminal, "VPN announcement after terminal");
                    assert_eq!(
                        withdrawals, 1,
                        "VPN withdrawal must precede shared and private announcements"
                    );
                    for entry in mp.vpn_announced {
                        *announced
                            .entry(format!("{:?}", entry.nlri.key()))
                            .or_default() += 1;
                    }
                }
                PathAttribute::MpUnreachNlri(mp) if mp.vpn_withdrawn.is_empty() => {
                    assert_eq!(announced.len(), routes.len());
                    assert!(!terminal, "one terminal only");
                    terminal = true;
                }
                PathAttribute::MpUnreachNlri(mp) => {
                    assert!(announced.is_empty(), "fallback must not repeat withdrawals");
                    assert_eq!(mp.vpn_withdrawn.len(), 1);
                    assert_eq!(mp.vpn_withdrawn[0].nlri.key(), withdrawn.nlri_key);
                    withdrawals += 1;
                }
                _ => {}
            }
        }
    }
    assert!(terminal);
    assert_eq!(withdrawals, 1);
    assert_eq!(announced.len(), routes.len());
    for route in routes.iter() {
        assert!(matches!(
            announced.get(&format!("{:?}", route.nlri.key())),
            Some(1 | 2)
        ));
    }
    assert_eq!(announced.values().sum::<usize>(), 4096 + routes.len());
}

fn shared_evpn_route(tag: u32) -> rustbgpd_rib::EvpnRibRoute {
    let mut route = make_smet_route(2);
    route.route = EvpnRoute::Imet(rustbgpd_wire::EvpnImet {
        rd: "65000:100".parse().unwrap(),
        ethernet_tag: rustbgpd_wire::EthernetTagId(tag),
        originator_ip: "192.0.2.10".parse().unwrap(),
    });
    route
}

#[tokio::test]
async fn shared_evpn_withdrawals_and_terminals_keep_order_at_one_slot_capacity() {
    let family = (Afi::L2Vpn, Safi::Evpn);
    let shared = Arc::new(rustbgpd_rib::SharedGroupEncode::default());
    let mut route = shared_evpn_route(101);
    let withdrawn = route.key();
    route.route = shared_evpn_route(102).route;
    let announce = Arc::new(vec![route.clone()]);
    for producer in [true, false] {
        let mut member = make_test_session(65001, 65002);
        install_enhanced_refresh_session(&mut member, vec![family], false);
        let (bulk, mut frames) = mpsc::channel(1);
        member.writer_bulk_tx = Some(bulk);
        let update = OutboundRouteUpdate {
            exact_export_snapshot: Some(member.publish_export_profile()),
            refresh_markers: vec![
                (family.0, family.1, RouteRefreshSubtype::BoRR),
                (family.0, family.1, RouteRefreshSubtype::EoRR),
            ],
            evpn_announce: Arc::clone(&announce),
            evpn_withdraw: vec![withdrawn],
            shared_group_encode: Some(Arc::clone(&shared)),
            ..OutboundRouteUpdate::default()
        };
        let previous = shared.cell.get().cloned();
        member.handle_outbound_route_update(update).await;
        assert!(member.pending_outbound.as_ref().unwrap().shared.is_some());
        if !producer {
            assert!(Arc::ptr_eq(
                previous.as_ref().unwrap(),
                shared.cell.get().unwrap()
            ));
        }
        let mut observed = Vec::new();
        for _ in 0..12 {
            while let Ok(frame) = frames.try_recv() {
                if frame[18] == 5 {
                    observed.push(refresh_frame_kind(frame));
                } else {
                    let parsed = parse_frame(&frame, false);
                    for attr in parsed.attributes {
                        match attr {
                            PathAttribute::MpUnreachNlri(mp) => {
                                assert_eq!(mp.evpn_withdrawn.len(), 1);
                                observed.push("withdraw".to_owned());
                            }
                            PathAttribute::MpReachNlri(mp) => {
                                assert_eq!(mp.evpn_announced.len(), 1);
                                assert_eq!(mp.evpn_announced[0], route.route);
                                assert_eq!(mp.next_hop, route.next_hop);
                                observed.push("announce".to_owned());
                            }
                            _ => {}
                        }
                    }
                }
            }
            if member.pending_outbound.is_none() {
                break;
            }
            member.advance_pending_outbound();
        }
        assert!(member.pending_outbound.is_none());
        assert_eq!(
            observed,
            ["refresh:1", "withdraw", "announce", "refresh:2"],
            "producer={producer}"
        );
    }
}

#[tokio::test]
async fn shared_evpn_profile_mismatch_falls_back_to_private_encoding() {
    let family = (Afi::L2Vpn, Safi::Evpn);
    let shared = Arc::new(rustbgpd_rib::SharedGroupEncode::default());
    let routes = Arc::new(vec![shared_evpn_route(101)]);
    for local_asn in [65001, 65003] {
        let mut member = make_test_session(local_asn, 65002);
        install_enhanced_refresh_session(&mut member, vec![family], false);
        let (bulk, mut frames) = mpsc::channel(4);
        member.writer_bulk_tx = Some(bulk);
        let mut update = OutboundRouteUpdate {
            exact_export_snapshot: Some(member.publish_export_profile()),
            evpn_announce: Arc::clone(&routes),
            shared_group_encode: Some(Arc::clone(&shared)),
            ..OutboundRouteUpdate::default()
        };
        let prepared = member.prepare_shared_group(&update).await;
        assert_eq!(prepared.is_some(), local_asn == 65001);
        if prepared.is_none() {
            update.shared_group_encode = None;
            member.test_drain_outbound(update).await;
        }
        let frame = frames.try_recv().unwrap();
        let parsed = parse_frame(&frame, false);
        assert!(parsed.attributes.iter().any(|attr| matches!(attr,
            PathAttribute::MpReachNlri(mp) if mp.evpn_announced == vec![routes[0].route.clone()])));
        assert!(parsed.attributes.iter().any(|attr| matches!(attr,
            PathAttribute::AsPath(path) if path.segments.iter().any(|segment|
                matches!(segment, AsPathSegment::AsSequence(asns) if asns.first() == Some(&local_asn))))));
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "the controlled cancellation keeps partial publication, follower withdrawal, private fallback and terminal ordering in one scenario"
)]
#[tokio::test]
async fn shared_evpn_canceled_producer_falls_back_after_withdrawals_without_missing_keys() {
    use super::shared_group::{ProgressiveGroupEncode, StreamTerminal};
    use std::future::Future;
    use std::task::{Context, Waker};
    let family = (Afi::L2Vpn, Safi::Evpn);
    let (mut encoder, _commands, _own_frames) = shared_fairness_member();
    let (mut follower, _commands, mut frames) = shared_fairness_member();
    for member in [&mut encoder, &mut follower] {
        let mut negotiated = negotiated_session(65002, false);
        negotiated.negotiated_families = vec![family];
        member.negotiated = Some(Arc::new(negotiated));
    }
    let routes: Arc<Vec<_>> = Arc::new(
        (0..4097u32)
            .map(|i| {
                let mut route = shared_evpn_route(i);
                AttrSet::edit(&mut route.attributes, |attrs| {
                    attrs.push(PathAttribute::Med(i));
                });
                route
            })
            .collect(),
    );
    let shared = Arc::new(rustbgpd_rib::SharedGroupEncode::default());
    let withdrawn = shared_evpn_route(5000).key();
    let update = |member: &PeerSession| OutboundRouteUpdate {
        exact_export_snapshot: Some(member.publish_export_profile()),
        end_of_rib: vec![family],
        evpn_announce: Arc::clone(&routes),
        evpn_withdraw: vec![withdrawn],
        shared_group_encode: Some(Arc::clone(&shared)),
        ..OutboundRouteUpdate::default()
    };
    let envelope = update(&encoder);
    let mut producer = Box::pin(encoder.handle_outbound_route_update(envelope));
    assert!(
        producer
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    let stream = shared
        .cell
        .get()
        .unwrap()
        .downcast_ref::<ProgressiveGroupEncode>()
        .unwrap();
    assert_eq!(stream.test_snapshot(), (4096, None));
    follower
        .handle_outbound_route_update(update(&follower))
        .await;
    follower.advance_pending_outbound();
    follower.advance_pending_outbound();
    assert_eq!(
        follower.config.neighbor_counters.updates_sent(),
        4097,
        "one withdrawal plus two shared slices admitted before cancellation"
    );
    drop(producer);
    assert_eq!(stream.test_snapshot().1, Some(StreamTerminal::Failed));
    for _ in 0..12 {
        if follower.pending_outbound.is_none() {
            break;
        }
        follower.advance_pending_outbound();
    }
    assert!(follower.pending_outbound.is_none());
    let mut announced = std::collections::BTreeMap::<String, usize>::new();
    let mut withdrawals = 0;
    let mut terminal = false;
    while let Ok(frame) = frames.try_recv() {
        let parsed = parse_frame(&frame, false);
        for attr in parsed.attributes {
            match attr {
                PathAttribute::MpReachNlri(mp) => {
                    assert!(!terminal, "EVPN announcement after terminal");
                    assert_eq!(
                        withdrawals, 1,
                        "EVPN withdrawal must precede shared and private announcements"
                    );
                    for entry in mp.evpn_announced {
                        *announced.entry(format!("{:?}", entry.key())).or_default() += 1;
                    }
                }
                PathAttribute::MpUnreachNlri(mp) if mp.evpn_withdrawn.is_empty() => {
                    assert_eq!(announced.len(), routes.len());
                    assert!(!terminal, "one terminal only");
                    terminal = true;
                }
                PathAttribute::MpUnreachNlri(mp) => {
                    assert!(announced.is_empty(), "fallback must not repeat withdrawals");
                    assert_eq!(mp.evpn_withdrawn.len(), 1);
                    assert_eq!(mp.evpn_withdrawn[0].key(), withdrawn);
                    withdrawals += 1;
                }
                _ => {}
            }
        }
    }
    assert!(terminal);
    assert_eq!(withdrawals, 1);
    assert_eq!(announced.len(), routes.len());
    for route in routes.iter() {
        assert!(matches!(
            announced.get(&format!("{:?}", route.route.key())),
            Some(1 | 2)
        ));
    }
    assert_eq!(announced.values().sum::<usize>(), 4096 + routes.len());
}

/// One encode cell reaching envelopes with different announce payloads must
/// not let a member stream another member's inventory. Whether the cell was
/// elected by a unicast cohort payload or by another EVPN inventory, a member
/// carrying its own EVPN routes refuses the stream and encodes privately.
#[tokio::test]
async fn shared_encode_cell_refuses_a_mismatched_payload() {
    let families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::L2Vpn, Safi::Evpn)];
    let member = || {
        let mut member = make_test_session(65001, 65002);
        install_enhanced_refresh_session(&mut member, families.clone(), false);
        let (bulk, frames) = mpsc::channel(8);
        member.writer_bulk_tx = Some(bulk);
        (member, frames)
    };
    for elect_unicast in [true, false] {
        let shared = Arc::new(rustbgpd_rib::SharedGroupEncode::default());
        let (mut encoder, _encoder_frames) = member();
        let mut electing = OutboundRouteUpdate {
            exact_export_snapshot: Some(encoder.publish_export_profile()),
            shared_group_encode: Some(Arc::clone(&shared)),
            ..OutboundRouteUpdate::default()
        };
        if elect_unicast {
            electing.announce = Arc::new(vec![make_sourced_route(
                Ipv4Addr::new(10, 45, 0, 1),
                Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24),
                64_601,
            )]);
            electing.next_hop_override = Arc::new(vec![None]);
        } else {
            electing.evpn_announce = Arc::new(vec![shared_evpn_route(101)]);
        }
        encoder.test_drain_outbound(electing).await;
        assert!(shared.cell.get().is_some(), "the first envelope elects");

        let (mut follower, mut frames) = member();
        let routes = Arc::new(vec![shared_evpn_route(202)]);
        let update = OutboundRouteUpdate {
            exact_export_snapshot: Some(follower.publish_export_profile()),
            evpn_announce: Arc::clone(&routes),
            shared_group_encode: Some(Arc::clone(&shared)),
            ..OutboundRouteUpdate::default()
        };
        assert!(
            follower.prepare_shared_group(&update).await.is_none(),
            "elect_unicast={elect_unicast}: a different payload must not join the stream"
        );
        follower.test_drain_outbound(update).await;
        let mut announced = Vec::new();
        while let Ok(frame) = frames.try_recv() {
            for attr in parse_frame(&frame, false).attributes {
                if let PathAttribute::MpReachNlri(mp) = attr {
                    announced.extend(mp.evpn_announced);
                }
            }
        }
        assert_eq!(
            announced,
            vec![routes[0].route.clone()],
            "elect_unicast={elect_unicast}: the member sends exactly its own routes"
        );
    }
}

/// Two update-group members sharing one inventory of `total` routes, each
/// with an unsent envelope and a writer queue of `capacity` frames. Unicast
/// routes share one attribute set and VPN routes another; `held` counts
/// live routes through it.
struct RetirementFixture {
    held: Arc<AttrSet>,
    base: usize,
    members: Vec<(
        PeerSession,
        mpsc::Receiver<RibUpdate>,
        mpsc::Receiver<Bytes>,
    )>,
    updates: Vec<OutboundRouteUpdate>,
}

impl RetirementFixture {
    fn new(vpn: bool, total: usize, capacity: usize) -> Self {
        let source = Ipv4Addr::new(10, 46, 0, 1);
        let unicast_template = make_sourced_route(
            source,
            Ipv4Prefix::new(Ipv4Addr::new(20, 0, 0, 0), 24),
            64_601,
        );
        let vpn_template = make_vpn_rib_route(101);
        let held = Arc::clone(if vpn {
            &vpn_template.attributes
        } else {
            &unicast_template.attributes
        });
        let count = u32::try_from(total).unwrap();
        let unicast: Arc<Vec<Route>> = Arc::new(if vpn {
            Vec::new()
        } else {
            (0..count)
                .map(|i| Route {
                    prefix: Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from(0x1400_0000 + (i << 8)), 24)),
                    ..unicast_template.clone()
                })
                .collect()
        });
        let vpn_routes: Arc<Vec<_>> = Arc::new(if vpn {
            (0..count)
                .map(|i| {
                    let mut route = vpn_template.clone();
                    route.nlri.prefix = VpnPrefix::v4(Ipv4Addr::from(0x0a00_0000 | i), 32).unwrap();
                    route
                })
                .collect()
        } else {
            Vec::new()
        });
        drop((unicast_template, vpn_template));
        let base = Arc::strong_count(&held) - total;
        let shared = Arc::new(rustbgpd_rib::SharedGroupEncode::default());
        let mut members = Vec::new();
        let mut updates = Vec::new();
        for _ in 0..2 {
            let (mut session, rib_rx) = make_test_session_with_rib(65001, 65002);
            let mut negotiated = negotiated_session(65002, false);
            if vpn {
                negotiated.negotiated_families = vec![(Afi::Ipv4, Safi::MplsVpn)];
            }
            session.negotiated = Some(Arc::new(negotiated));
            session.config.route_server_client = true;
            let (bulk, frames) = mpsc::channel(capacity);
            session.writer_bulk_tx = Some(bulk);
            let update = if vpn {
                OutboundRouteUpdate {
                    exact_export_snapshot: Some(session.publish_export_profile()),
                    vpn_announce: Arc::clone(&vpn_routes),
                    shared_group_encode: Some(Arc::clone(&shared)),
                    ..OutboundRouteUpdate::default()
                }
            } else {
                shared_group_envelope(&session, &shared, Ipv4Addr::new(10, 46, 0, 254), &unicast)
            };
            updates.push(update);
            members.push((session, rib_rx, frames));
        }
        Self {
            held,
            base,
            members,
            updates,
        }
    }

    fn live(&self) -> usize {
        Arc::strong_count(&self.held) - self.base
    }

    /// Advance member `index` until its envelope is gone, recording what
    /// each advance released.
    async fn drain(&mut self, index: usize, released: &mut Vec<usize>) {
        loop {
            let (member, _, frames) = &mut self.members[index];
            let Some(pending) = member.pending_outbound.as_ref() else {
                return;
            };
            pending.ready(member.writer_bulk_tx.as_ref()).await;
            let before = Arc::strong_count(&self.held);
            member.advance_pending_outbound();
            while frames.try_recv().is_ok() {}
            released.push(before - Arc::strong_count(&self.held));
        }
    }
}

const RETIRE_SLICE: usize = super::shared_group::PROGRESSIVE_SLICE_ROUTES;
const RETIRE_TOTAL: usize = 4 * RETIRE_SLICE + 1;

/// The election cell must survive an unstarted follower, but a member that
/// has consumed the stream no longer needs its encoded chunks while `EoR` is
/// blocked or its route inventory is retiring. Only weak observations of
/// the actual production stream remain outside the two outbound envelopes.
#[tokio::test]
async fn shared_chunks_release_before_blocked_eor_and_inventory_retirement() {
    use super::shared_group::ProgressiveGroupEncode;

    for vpn in [false, true] {
        let mut fixture = RetirementFixture::new(vpn, RETIRE_TOTAL, 100_000);
        let family = (Afi::Ipv4, if vpn { Safi::MplsVpn } else { Safi::Unicast });
        fixture.updates[1].end_of_rib = vec![family];
        let update = fixture.updates.remove(0);
        fixture.members[0].0.test_drain_outbound(update).await;
        while fixture.members[0].2.try_recv().is_ok() {}

        let (stream, retained) = {
            let cell = fixture.updates[0].shared_group_encode.as_ref().unwrap();
            let stream = Arc::clone(cell.cell.get().unwrap())
                .downcast::<ProgressiveGroupEncode>()
                .unwrap();
            (Arc::downgrade(&stream), stream.test_retained_bytes())
        };
        assert!(
            stream.upgrade().is_some(),
            "the unstarted follower needs the stream"
        );
        assert!(retained.0 > 1 && retained.1 > 0 && retained.2 > 0);

        // One slot pins EoR immediately behind the last announcement.
        let (writer, frames) = mpsc::channel(1);
        fixture.members[1].0.writer_bulk_tx = Some(writer);
        fixture.members[1].2 = frames;
        let update = fixture.updates.remove(0);
        fixture.members[1]
            .0
            .handle_outbound_route_update(update)
            .await;
        let mut announced = 0;
        for _ in 0..retained.0 + 16 {
            let (member, _, frames) = &mut fixture.members[1];
            let pending = member.pending_outbound.as_ref().expect("EoR still pending");
            if pending.shared.is_none() {
                break;
            }
            if let Ok(frame) = frames.try_recv() {
                let parsed = parse_frame(&frame, false);
                announced += if vpn {
                    parsed
                        .attributes
                        .iter()
                        .map(|attr| match attr {
                            PathAttribute::MpReachNlri(mp) => mp.vpn_announced.len(),
                            _ => 0,
                        })
                        .sum::<usize>()
                } else {
                    parsed.announced.len()
                };
            }
            member.advance_pending_outbound();
        }
        assert_eq!(fixture.live(), RETIRE_TOTAL);
        let (member, _, frames) = &mut fixture.members[1];
        assert!(member.pending_outbound.as_ref().unwrap().shared.is_none());
        assert_eq!(member.writer_bulk_tx.as_ref().unwrap().capacity(), 0);
        assert!(!member.pending_outbound.as_ref().unwrap().retiring());
        eprintln!(
            "vpn={vpn} chunks={} wire_bytes={} chunk_capacity_bytes={} retained_after_announce={}",
            retained.0,
            retained.1,
            retained.2,
            stream.upgrade().is_some()
        );
        assert!(
            stream.upgrade().is_none(),
            "completed shared chunks remain behind EoR"
        );

        let parsed = parse_frame(&frames.try_recv().unwrap(), false);
        announced += if vpn {
            parsed
                .attributes
                .iter()
                .map(|attr| match attr {
                    PathAttribute::MpReachNlri(mp) => mp.vpn_announced.len(),
                    _ => 0,
                })
                .sum::<usize>()
        } else {
            parsed.announced.len()
        };
        assert_eq!(announced, RETIRE_TOTAL, "all announcements precede EoR");
        member.advance_pending_outbound();
        let terminal = parse_frame(
            &frames.try_recv().expect("EoR follows announcements"),
            false,
        );
        assert_eq!(terminal.announced.len(), 0);
        if vpn {
            assert!(terminal.attributes.iter().any(|attr| matches!(attr,
                PathAttribute::MpUnreachNlri(mp) if mp.vpn_withdrawn.is_empty())));
        } else {
            assert!(terminal.attributes.is_empty() && terminal.withdrawn.is_empty());
        }
        assert!(member.pending_outbound.as_ref().unwrap().retiring());
        assert!(stream.upgrade().is_none());
        let mut released = Vec::new();
        fixture.drain(1, &mut released).await;
        assert_eq!(fixture.live(), 0);
    }
}

/// The member that holds the last reference to a completed shared inventory
/// releases it one bounded batch per advance after its final frame, not in
/// the one turn that admits that frame. Unicast and VPN alike.
#[tokio::test]
async fn shared_group_last_owner_retires_inventory_in_bounded_steps() {
    for vpn in [false, true] {
        let mut fixture = RetirementFixture::new(vpn, RETIRE_TOTAL, 100_000);
        assert_eq!(fixture.live(), RETIRE_TOTAL);

        // The first member completes while the second still holds the inventory.
        let update = fixture.updates.remove(0);
        fixture.members[0].0.test_drain_outbound(update).await;
        assert_eq!(
            fixture.live(),
            RETIRE_TOTAL,
            "vpn={vpn}: a non-last member releases nothing"
        );

        let before = fixture.live();
        let update = fixture.updates.remove(0);
        fixture.members[1]
            .0
            .handle_outbound_route_update(update)
            .await;
        let mut released = vec![before - fixture.live()];
        fixture.drain(1, &mut released).await;
        assert_eq!(
            fixture.live(),
            0,
            "vpn={vpn}: the last owner releases every route"
        );
        assert!(
            released.iter().all(|&batch| batch <= RETIRE_SLICE),
            "vpn={vpn}: one advance released more than a slice: {released:?}"
        );
    }
}

/// Members completing at the same moment each consume their reference, so
/// exactly one of them owns the inventory and paces its release. Neither
/// may leave a whole inventory to whichever envelope happens to drop last.
#[tokio::test]
async fn shared_group_concurrent_completions_still_retire_in_bounded_steps() {
    for vpn in [false, true] {
        // A one-frame writer queue keeps both envelopes open.
        let mut fixture = RetirementFixture::new(vpn, RETIRE_TOTAL, 1);
        let mut pendings = Vec::new();
        for (member, update) in fixture
            .members
            .iter_mut()
            .zip(std::mem::take(&mut fixture.updates))
        {
            member.0.handle_outbound_route_update(update).await;
            pendings.push(
                member
                    .0
                    .pending_outbound
                    .take()
                    .expect("envelope stays open"),
            );
        }
        assert_eq!(fixture.live(), RETIRE_TOTAL);

        // Both complete before either envelope is dropped.
        let retiring: Vec<bool> = pendings
            .iter_mut()
            .map(super::outbound::PendingOutbound::begin_retirement)
            .collect();
        assert_eq!(
            retiring.iter().filter(|&&r| r).count(),
            1,
            "vpn={vpn}: exactly one completion owns the inventory"
        );
        let mut released = Vec::new();
        for ((member, _, _), (pending, retiring)) in fixture
            .members
            .iter_mut()
            .zip(pendings.into_iter().zip(retiring))
        {
            let before = Arc::strong_count(&fixture.held);
            if retiring {
                member.pending_outbound = Some(pending);
            } else {
                drop(pending);
            }
            released.push(before - Arc::strong_count(&fixture.held));
        }
        for index in 0..2 {
            fixture.drain(index, &mut released).await;
        }
        assert_eq!(fixture.live(), 0, "vpn={vpn}: every route released");
        assert!(
            released.iter().all(|&batch| batch <= RETIRE_SLICE),
            "vpn={vpn}: one step released more than a slice: {released:?}"
        );
    }
}

/// A session task cancelled at one of the elected encoder's slice yields,
/// as an abort does, while its envelope holds the last reference to the
/// inventory, still hands that inventory to the paced release.
/// Mutation-red: holding the envelope in a plain local across the encode
/// frees it whole when the task is cancelled.
#[tokio::test]
async fn cancelled_shared_encoder_hands_its_inventory_to_paced_release() {
    let mut fixture = RetirementFixture::new(false, RETIRE_TOTAL, 100_000);
    let RetirementFixture {
        held,
        base,
        members,
        updates,
    } = &mut fixture;
    let live = || Arc::strong_count(held) - *base;
    drop(updates.pop());
    let update = updates.pop().expect("the encoder's envelope");
    assert_eq!(
        live(),
        RETIRE_TOTAL,
        "this envelope holds the last reference"
    );
    let mut released = Vec::new();
    {
        let mut handle = std::pin::pin!(members[0].0.handle_outbound_route_update(update));
        let polled =
            std::future::poll_fn(|cx| std::task::Poll::Ready(handle.as_mut().poll(cx))).await;
        assert!(polled.is_pending(), "the encoder yields between slices");
        assert_eq!(live(), RETIRE_TOTAL);
    }
    released.push(RETIRE_TOTAL - live());
    for _ in 0..2 * RETIRE_TOTAL / RETIRE_SLICE {
        let before = live();
        tokio::task::yield_now().await;
        released.push(before - live());
    }
    assert_eq!(live(), 0, "every route is released: {released:?}");
    assert!(
        released.iter().all(|&batch| batch <= RETIRE_SLICE),
        "one step released more than a slice: {released:?}"
    );
}

/// A disconnect while the last owner is still releasing its inventory keeps
/// the bounded release going instead of dropping the remainder at once.
#[tokio::test]
async fn shared_group_disconnect_during_retirement_keeps_release_bounded() {
    for vpn in [false, true] {
        let mut fixture = RetirementFixture::new(vpn, RETIRE_TOTAL, 100_000);
        let update = fixture.updates.remove(0);
        fixture.members[0].0.test_drain_outbound(update).await;
        let update = fixture.updates.remove(0);
        fixture.members[1]
            .0
            .handle_outbound_route_update(update)
            .await;
        let mut released = Vec::new();
        // Advance until the envelope has completed and retirement has begun.
        while fixture.live() == RETIRE_TOTAL {
            let (member, _, frames) = &mut fixture.members[1];
            let pending = member.pending_outbound.as_ref().expect("still open");
            pending.ready(member.writer_bulk_tx.as_ref()).await;
            member.advance_pending_outbound();
            while frames.try_recv().is_ok() {}
        }
        assert!(
            fixture.live() > RETIRE_SLICE,
            "vpn={vpn}: retirement is still under way"
        );

        let before = fixture.live();
        fixture.members[1].0.handle_tcp_disconnect();
        released.push(before - fixture.live());
        fixture.drain(1, &mut released).await;
        assert_eq!(fixture.live(), 0, "vpn={vpn}: every route released");
        assert!(
            released.iter().all(|&batch| batch <= RETIRE_SLICE),
            "vpn={vpn}: the disconnect released more than a slice: {released:?}"
        );
    }
}

/// An abandoned mixed-family envelope, as the RIB's combined commit builds,
/// releases at most one slice per step across all of its families together,
/// not one slice per family.
#[tokio::test]
async fn abandoned_mixed_family_envelope_retires_one_slice_per_step() {
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    session.negotiated = Some(Arc::new(negotiated_session(65002, false)));
    // A full one-slot writer queue keeps every route unsent.
    let (bulk, _frames) = mpsc::channel(1);
    bulk.try_send(Bytes::from_static(b"held")).unwrap();
    session.writer_bulk_tx = Some(bulk);
    let held = AttrSet::new(vec![PathAttribute::Origin(Origin::Igp)]);
    let base = Arc::strong_count(&held);
    let live = || Arc::strong_count(&held) - base;
    let per_family = RETIRE_SLICE + 1;
    let count = u32::try_from(per_family).unwrap();
    let unicast_template = make_sourced_route(
        Ipv4Addr::new(10, 47, 0, 1),
        Ipv4Prefix::new(Ipv4Addr::new(20, 0, 0, 0), 24),
        64_601,
    );
    let update = OutboundRouteUpdate {
        exact_export_snapshot: Some(session.publish_export_profile()),
        announce: (0..count)
            .map(|i| Route {
                prefix: Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from(0x1400_0000 | (i << 8)), 24)),
                attributes: Arc::clone(&held),
                ..unicast_template.clone()
            })
            .collect::<Vec<_>>()
            .into(),
        vpn_announce: (0..count)
            .map(|i| {
                let mut route = make_vpn_rib_route(101);
                route.nlri.prefix = VpnPrefix::v4(Ipv4Addr::from(0x0a00_0000 | i), 32).unwrap();
                route.attributes = Arc::clone(&held);
                route
            })
            .collect::<Vec<_>>()
            .into(),
        evpn_announce: (0..count)
            .map(|i| {
                let mut route = shared_evpn_route(i);
                route.attributes = Arc::clone(&held);
                route
            })
            .collect::<Vec<_>>()
            .into(),
        labeled_announce: (0..count)
            .map(|i| {
                let mut route = make_labeled_rib_route(16);
                route.nlri.prefix =
                    Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from(0x1e00_0000 | (i << 8)), 24));
                route.attributes = Arc::clone(&held);
                route
            })
            .collect(),
        ..OutboundRouteUpdate::default()
    };
    session.handle_outbound_route_update(update).await;
    assert!(
        session.pending_outbound.is_some(),
        "the envelope stays open"
    );
    assert_eq!(live(), 4 * per_family, "nothing was sent");

    let mut released = Vec::new();
    let before = live();
    session.handle_tcp_disconnect();
    released.push(before - live());
    while session.pending_outbound.is_some() {
        let before = live();
        session.advance_pending_outbound();
        released.push(before - live());
    }
    assert_eq!(live(), 0, "every family's routes are released");
    assert!(
        released.iter().all(|&batch| batch <= RETIRE_SLICE),
        "one step released more than a slice across families: {released:?}"
    );
}

/// An edit that mixes another family's rows into a grouped envelope.
type Mix<'a> = Box<dyn Fn(&mut OutboundRouteUpdate) + 'a>;

/// A grouped envelope that mixes one family's announcements with another
/// family's withdrawals takes the ordinary per-session path: the shared
/// encode is never elected. Unicast with VPN or EVPN withdrawals, VPN with
/// unicast (own or shared) withdrawals, and EVPN likewise. Red with the
/// eligibility test reduced to any of its conjuncts, or always eligible.
#[tokio::test]
async fn shared_group_encode_skips_mixed_family_envelopes() {
    let source = Ipv4Addr::new(10, 47, 0, 1);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let unicast = Arc::new(vec![make_sourced_route(source, prefix, 64_601)]);
    let vpn = make_vpn_rib_route(100);
    let evpn = shared_evpn_route(1);
    let unicast_key = (Prefix::V4(prefix), 0);
    let cases: Vec<(&str, Mix<'_>)> = vec![
        (
            "unicast with a VPN withdrawal",
            Box::new(|update| update.vpn_withdraw = vec![vpn.key()]),
        ),
        (
            "unicast with an EVPN withdrawal",
            Box::new(|update| update.evpn_withdraw = vec![evpn.key()]),
        ),
        (
            "VPN with a unicast withdrawal",
            Box::new(|update| {
                update.announce = Arc::default();
                update.next_hop_override = Arc::default();
                update.vpn_announce = Arc::new(vec![vpn.clone()]);
                update.withdraw = vec![unicast_key];
            }),
        ),
        (
            "VPN with a shared withdrawal",
            Box::new(|update| {
                update.announce = Arc::default();
                update.next_hop_override = Arc::default();
                update.vpn_announce = Arc::new(vec![vpn.clone()]);
                update.shared_withdraw = Arc::new(vec![unicast_key]).into();
            }),
        ),
        (
            "EVPN with a unicast withdrawal",
            Box::new(|update| {
                update.announce = Arc::default();
                update.next_hop_override = Arc::default();
                update.evpn_announce = Arc::new(vec![evpn.clone()]);
                update.withdraw = vec![unicast_key];
            }),
        ),
        (
            "EVPN with a shared withdrawal",
            Box::new(|update| {
                update.announce = Arc::default();
                update.next_hop_override = Arc::default();
                update.evpn_announce = Arc::new(vec![evpn.clone()]);
                update.shared_withdraw = Arc::new(vec![unicast_key]).into();
            }),
        ),
    ];
    for (name, mix) in cases {
        let shared = Arc::new(rustbgpd_rib::SharedGroupEncode::default());
        let (mut member, _wire) = shared_group_member(65001).await;
        let mut update = shared_group_envelope(&member, &shared, source, &unicast);
        mix(&mut update);
        member.test_drain_outbound(update).await;
        assert!(shared.cell.get().is_none(), "{name}: ordinary path");
    }
}

/// A refresh-capable, Established fairness member with an open priority
/// channel and the writer's per-family pending-request set, optionally with
/// Enhanced Route Refresh negotiated.
fn shared_refresh_member(
    enhanced: bool,
) -> (
    PeerSession,
    mpsc::Sender<PeerCommand>,
    mpsc::Receiver<Bytes>,
    mpsc::UnboundedReceiver<Bytes>,
) {
    let (mut member, commands, frames) = shared_fairness_member();
    if enhanced {
        install_enhanced_refresh_session(&mut member, vec![(Afi::Ipv4, Safi::Unicast)], false);
    } else {
        let mut negotiated = negotiated_session(65002, false);
        negotiated.peer_route_refresh = true;
        install_test_negotiated_session(&mut member, negotiated);
        enter_test_fsm_established(&mut member);
    }
    let (priority, priority_frames) = mpsc::unbounded_channel();
    member.writer_priority_tx = Some(priority);
    // No writer task takes frames here, so a queued request stays claimed.
    member.writer_refresh_pending = Some(super::writer::RefreshPending::default());
    (member, commands, frames, priority_frames)
}

/// A ROUTE-REFRESH request read during a multi-slice group encode is
/// answered before the encode completes, so a bounded caller (a reload's
/// deferred refresh) does not wait for the whole table. The request goes on
/// the priority channel and never into the bulk stream; a second request for
/// the family while the first is still queued is acknowledged without a
/// second frame. With Enhanced Route Refresh the encode's own `BoRR`/`EoRR`
/// bracket is unchanged.
#[tokio::test]
async fn shared_group_elected_encoder_answers_route_refresh_before_stream_terminal() {
    use super::shared_group::{ProgressiveGroupEncode, StreamTerminal};
    use std::future::Future;
    use std::task::{Context, Waker};

    for enhanced in [false, true] {
        let (mut member, commands, mut frames, mut priority) = shared_refresh_member(enhanced);
        let shared = Arc::new(rustbgpd_rib::SharedGroupEncode::default());
        let routes = Arc::new(shared_fairness_routes());
        let mut update =
            shared_group_envelope(&member, &shared, Ipv4Addr::new(10, 44, 0, 2), &routes);
        if enhanced {
            update.refresh_markers = vec![
                (Afi::Ipv4, Safi::Unicast, RouteRefreshSubtype::BoRR),
                (Afi::Ipv4, Safi::Unicast, RouteRefreshSubtype::EoRR),
            ];
        }
        let mut delivery = Box::pin(member.handle_outbound_route_update(update));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(delivery.as_mut().poll(&mut cx).is_pending());
        let stream = shared
            .cell
            .get()
            .unwrap()
            .downcast_ref::<ProgressiveGroupEncode>()
            .unwrap();
        assert_eq!(stream.test_snapshot().1, None, "enhanced={enhanced}");

        let mut responses = Vec::new();
        for _ in 0..2 {
            let (reply, response) = oneshot::channel();
            responses.push(response);
            commands
                .try_send(PeerCommand::SendRouteRefresh {
                    afi: Afi::Ipv4,
                    safi: Safi::Unicast,
                    replay_retained: false,
                    only_if_owed: false,
                    ticket: crate::CommandTicket::default(),
                    reply,
                })
                .unwrap();
        }
        assert!(delivery.as_mut().poll(&mut cx).is_pending());
        for mut response in responses {
            let answer = response.try_recv();
            answer.expect("refresh answered between slices").unwrap();
        }
        assert_eq!(
            stream.test_snapshot().1,
            None,
            "enhanced={enhanced}: answered while the encode is still running"
        );
        assert_eq!(
            refresh_frame_kind(priority.try_recv().unwrap()),
            "refresh:0",
            "enhanced={enhanced}: one plain request on the priority channel"
        );
        assert!(
            priority.try_recv().is_err(),
            "enhanced={enhanced}: the queued request covers the second"
        );
        while delivery.as_mut().poll(&mut cx).is_pending() {}
        drop(delivery);
        assert_eq!(
            stream.test_snapshot(),
            (routes.len(), Some(StreamTerminal::Complete)),
            "enhanced={enhanced}: the group encode completes"
        );
        assert!(member.deferred_commands.is_empty());

        let mut observed = Vec::new();
        for _ in 0..64 {
            while let Ok(frame) = frames.try_recv() {
                observed.push(refresh_frame_kind(frame));
            }
            if member.pending_outbound.is_none() {
                break;
            }
            member.advance_pending_outbound();
        }
        assert!(member.pending_outbound.is_none());
        assert!(
            observed.iter().any(|kind| kind.starts_with("update:0/")),
            "enhanced={enhanced}: the member's announcements were checked: {observed:?}"
        );
        assert!(
            !observed.contains(&"refresh:0".to_owned()),
            "enhanced={enhanced}: no request in the bulk stream: {observed:?}"
        );
        let markers: Vec<_> = observed
            .iter()
            .filter(|kind| kind.starts_with("refresh:"))
            .collect();
        if enhanced {
            assert_eq!(markers, ["refresh:1", "refresh:2"]);
            assert_eq!(observed.first().unwrap(), "refresh:1", "BoRR leads");
            assert_eq!(observed.last().unwrap(), "refresh:2", "EoRR closes");
        } else {
            assert!(markers.is_empty(), "{observed:?}");
        }
        assert!(priority.try_recv().is_err(), "no second request");
    }
}

/// A ROUTE-REFRESH request read during a group encode behind a held
/// mutation keeps its place: it is not answered or sent until the run loop
/// has run the mutation.
#[tokio::test]
async fn shared_group_elected_encoder_keeps_mutation_before_later_route_refresh() {
    use std::future::Future;
    use std::task::{Context, Waker};

    let (mut member, commands, _frames, mut priority) = shared_refresh_member(false);
    let generation = member.import_policy_generation;
    let shared = Arc::new(rustbgpd_rib::SharedGroupEncode::default());
    let update = shared_group_envelope(
        &member,
        &shared,
        Ipv4Addr::new(10, 44, 0, 2),
        &Arc::new(shared_fairness_routes()),
    );
    let mut delivery = Box::pin(member.handle_outbound_route_update(update));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(delivery.as_mut().poll(&mut cx).is_pending());
    let (reply, mut mutation) = oneshot::channel();
    commands
        .try_send(PeerCommand::UpdateImportPolicy {
            limits: None,
            policy: Some(Box::new(PolicyChain::new(vec![Policy {
                entries: vec![],
                default_action: PolicyAction::Deny,
            }]))),
            // An ordering probe, not a policy change: exempt from the
            // Route Refresh refusal.
            install: crate::handle::ImportPolicyInstall::Restore,
            ticket: crate::CommandTicket::default(),
            reply,
        })
        .unwrap();
    let (reply, mut response) = oneshot::channel();
    commands
        .try_send(PeerCommand::SendRouteRefresh {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            replay_retained: false,
            only_if_owed: false,
            ticket: crate::CommandTicket::default(),
            reply,
        })
        .unwrap();
    while delivery.as_mut().poll(&mut cx).is_pending() {
        assert!(matches!(
            response.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        assert!(priority.try_recv().is_err(), "not sent past the mutation");
    }
    drop(delivery);
    assert!(matches!(
        mutation.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    assert!(matches!(
        response.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    assert!(priority.try_recv().is_err());
    {
        let actor = member.run();
        tokio::pin!(actor);
        tokio::select! {
            reply = &mut response => assert_eq!(reply.unwrap(), Ok(crate::RefreshAnswer::Requested)),
            stopped = &mut actor => panic!("actor stopped before the refresh reply: {stopped:?}"),
        }
        mutation
            .try_recv()
            .expect("mutation acknowledged before the refresh")
            .unwrap();
    }
    assert_eq!(member.import_policy_generation, generation + 1);
    assert_eq!(
        refresh_frame_kind(priority.try_recv().unwrap()),
        "refresh:0"
    );
}

/// Shared frames carry no path IDs. A member that negotiated Add-Path, or a
/// route with a path ID, needs its own encoding.
#[test]
fn shared_vpn_and_evpn_frames_exclude_add_path() {
    use super::shared_group::{encode_shared_evpn_slice, encode_shared_vpn_slice};
    let profile = |family, add_path| {
        let mut member = make_test_session(65001, 65002);
        let mut negotiated = negotiated_session(65002, false);
        negotiated.negotiated_families = vec![family];
        if add_path {
            negotiated
                .add_path_families
                .insert(family, AddPathMode::Send);
        }
        member.negotiated = Some(Arc::new(negotiated));
        member.publish_export_profile()
    };
    let evpn = [shared_evpn_route(101)];
    for add_path in [false, true] {
        let profile = profile((Afi::L2Vpn, Safi::Evpn), add_path);
        let shared = encode_shared_evpn_slice(&profile, &evpn, &[0]);
        assert_eq!(shared.is_some(), !add_path);
    }

    let vpn = profile((Afi::Ipv4, Safi::MplsVpn), false);
    let mut route = make_vpn_rib_route(101);
    assert!(encode_shared_vpn_slice(&vpn, std::slice::from_ref(&route), &[0]).is_some());
    route.path_id = 1;
    assert!(encode_shared_vpn_slice(&vpn, &[route], &[0]).is_none());
}

/// An update made for another session must not become this session's frames,
/// nor those of the other group members.
#[tokio::test]
async fn an_update_made_for_another_session_is_not_encoded_for_the_group() {
    let (mut member, _commands, _frames) = shared_fairness_member();
    let shared = Arc::new(rustbgpd_rib::SharedGroupEncode::default());
    let routes = Arc::new(shared_fairness_routes());
    let mut update = shared_group_envelope(&member, &shared, Ipv4Addr::new(10, 44, 0, 2), &routes);
    update.exact_export_snapshot = Some(make_test_session(65001, 65003).publish_export_profile());
    assert!(member.prepare_shared_group(&update).await.is_none());
    assert!(shared.cell.get().is_none());
}

/// Two eBGP neighbors with different `local_asn` sharing an update group never
/// reuse each other's wire bytes: the elected encoder writes its own
/// `local_asn`, and the follower rejects `has_same_wire_encoding` and encodes
/// with its own `local_asn`.
#[tokio::test]
async fn different_local_asn_members_never_share_wire_bytes() {
    let make_member = |local_asn: u32, remote_asn: u32| {
        let (mut member, _commands, _rib_rx) =
            make_test_session_with_channels(65001, remote_asn, 64);
        member.config.peer = member.config.peer.clone().with_local_asn(local_asn);
        member.negotiated = Some(Arc::new(negotiated_session(remote_asn, false)));
        member.config.local_address = Some(IpAddr::V4(Ipv4Addr::new(10, 44, 0, 1)));
        let (bulk, frames) = mpsc::channel(1 << 16);
        member.writer_bulk_tx = Some(bulk);
        (member, frames)
    };
    let (mut member_a, mut frames_a) = make_member(65100, 65002);
    let (mut member_b, mut frames_b) = make_member(65200, 65003);

    let shared = Arc::new(rustbgpd_rib::SharedGroupEncode::default());
    let mut route = make_route(65009);
    route.origin_type = rustbgpd_rib::RouteOrigin::Ebgp;
    route.attributes = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65009])],
        }),
        PathAttribute::NextHop(Ipv4Addr::new(10, 44, 0, 9)),
    ]);
    let routes = Arc::new(vec![route]);

    let update_a = shared_group_envelope(&member_a, &shared, Ipv4Addr::new(10, 44, 0, 2), &routes);
    let update_b = shared_group_envelope(&member_b, &shared, Ipv4Addr::new(10, 44, 0, 3), &routes);

    // Member A is elected encoder and sends frames carrying 65100.
    let encoded_a = member_a.prepare_shared_group(&update_a).await;
    assert!(encoded_a.is_some(), "member A should elect and encode");
    // Member B has a different local_asn, so it must NOT reuse member A's shared wire chunks.
    assert!(
        member_b.prepare_shared_group(&update_b).await.is_none(),
        "member B with different local_asn must not reuse member A's shared wire bytes"
    );

    // Verify wire bytes for A contain 65100 (and not 65200) and B's own outbound path writes 65200.
    let raw_a = frames_a.try_recv().expect("member A should emit UPDATE");
    let mut body_a = raw_a.slice(rustbgpd_wire::constants::HEADER_LEN..);
    let len_a = body_a.len();
    let parsed_a = UpdateMessage::decode(&mut body_a, len_a)
        .unwrap()
        .parse(true, false, &[])
        .unwrap();
    let path_a = parsed_a
        .attributes
        .iter()
        .find_map(|a| match a {
            PathAttribute::AsPath(p) => Some(p),
            _ => None,
        })
        .unwrap();
    assert_eq!(
        path_a.segments,
        vec![AsPathSegment::AsSequence(vec![65100, 65009])]
    );

    member_b.send_route_update(update_b);
    let raw_b = frames_b
        .try_recv()
        .expect("member B should emit its own UPDATE");
    let mut body_b = raw_b.slice(rustbgpd_wire::constants::HEADER_LEN..);
    let len_b = body_b.len();
    let parsed_b = UpdateMessage::decode(&mut body_b, len_b)
        .unwrap()
        .parse(true, false, &[])
        .unwrap();
    let path_b = parsed_b
        .attributes
        .iter()
        .find_map(|a| match a {
            PathAttribute::AsPath(p) => Some(p),
            _ => None,
        })
        .unwrap();
    assert_eq!(
        path_b.segments,
        vec![AsPathSegment::AsSequence(vec![65200, 65009])]
    );
}

/// Rule 6: two eBGP neighbors with the same `local_asn` but different
/// `local_asn_mode` (`replace` vs `keep-global`) never reuse each other's
/// shared wire bytes and emit their distinct `AS_PATH`s.
#[tokio::test]
async fn different_local_asn_mode_members_never_share_wire_bytes() {
    let make_member = |mode: rustbgpd_fsm::LocalAsnMode, remote_asn: u32| {
        let (mut member, _commands, _rib_rx) =
            make_test_session_with_channels(65001, remote_asn, 64);
        member.config.peer = member
            .config
            .peer
            .clone()
            .with_local_asn(65100)
            .with_local_asn_mode(mode);
        member.negotiated = Some(Arc::new(negotiated_session(remote_asn, false)));
        member.config.local_address = Some(IpAddr::V4(Ipv4Addr::new(10, 45, 0, 1)));
        let (bulk, frames) = mpsc::channel(1 << 16);
        member.writer_bulk_tx = Some(bulk);
        (member, frames)
    };
    let (mut member_a, mut frames_a) = make_member(rustbgpd_fsm::LocalAsnMode::Replace, 65002);
    let (mut member_b, mut frames_b) = make_member(rustbgpd_fsm::LocalAsnMode::KeepGlobal, 65003);

    let shared = Arc::new(rustbgpd_rib::SharedGroupEncode::default());
    let mut route = make_route(65009);
    route.origin_type = rustbgpd_rib::RouteOrigin::Ebgp;
    route.attributes = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65009])],
        }),
        PathAttribute::NextHop(Ipv4Addr::new(10, 45, 0, 9)),
    ]);
    let routes = Arc::new(vec![route]);

    let update_a = shared_group_envelope(&member_a, &shared, Ipv4Addr::new(10, 45, 0, 2), &routes);
    let update_b = shared_group_envelope(&member_b, &shared, Ipv4Addr::new(10, 45, 0, 3), &routes);

    assert!(
        member_a.prepare_shared_group(&update_a).await.is_some(),
        "member A (replace) should elect and encode"
    );
    assert!(
        member_b.prepare_shared_group(&update_b).await.is_none(),
        "member B (keep-global) must not reuse member A's shared wire bytes"
    );

    let raw_a = frames_a.try_recv().expect("member A should emit UPDATE");
    let mut body_a = raw_a.slice(rustbgpd_wire::constants::HEADER_LEN..);
    let len_a = body_a.len();
    let parsed_a = UpdateMessage::decode(&mut body_a, len_a)
        .unwrap()
        .parse(true, false, &[])
        .unwrap();
    let path_a = parsed_a
        .attributes
        .iter()
        .find_map(|a| match a {
            PathAttribute::AsPath(p) => Some(p),
            _ => None,
        })
        .unwrap();
    assert_eq!(
        path_a.segments,
        vec![AsPathSegment::AsSequence(vec![65100, 65009])]
    );

    member_b.send_route_update(update_b);
    let raw_b = frames_b
        .try_recv()
        .expect("member B should emit its own UPDATE");
    let mut body_b = raw_b.slice(rustbgpd_wire::constants::HEADER_LEN..);
    let len_b = body_b.len();
    let parsed_b = UpdateMessage::decode(&mut body_b, len_b)
        .unwrap()
        .parse(true, false, &[])
        .unwrap();
    let path_b = parsed_b
        .attributes
        .iter()
        .find_map(|a| match a {
            PathAttribute::AsPath(p) => Some(p),
            _ => None,
        })
        .unwrap();
    assert_eq!(
        path_b.segments,
        vec![AsPathSegment::AsSequence(vec![65100, 65001, 65009])]
    );
}
