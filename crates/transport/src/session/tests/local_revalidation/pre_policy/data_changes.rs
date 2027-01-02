use super::limits::deny_origins_in;
use super::replay::owed;
use super::*;
use crate::PeerCommandError;
use crate::session::validation_retention::REPLAY_CHUNK;
use rustbgpd_policy::datasets::{DatasetHandle, DatasetKind};
use rustbgpd_policy::rpol::parse_dataset_text;
use rustbgpd_wire::{AspaValidation, RpkiValidation};

type Delivered = BTreeMap<Prefix, (RpkiValidation, AspaValidation)>;

fn collect(f: &mut Fixture, routes: &mut Delivered) {
    while let Ok(update) = f.rib_rx.try_recv() {
        if let RibUpdate::RoutesReceived {
            announced,
            withdrawn,
            ..
        } = update
        {
            for (key, _) in &withdrawn {
                routes.remove(key);
            }
            for row in &announced {
                routes.insert(row.prefix, (row.validation_state, row.aspa_state));
            }
        }
    }
}

fn data(origin: u32, provider: u32) -> ValidationSnapshot {
    let mut s = vrps(vec![vrp(VALID, origin), vrp(OTHER, 65004)]);
    s.aspa_table = aspa(vec![(65004, provider), (65005, 65002)]).aspa_table;
    s
}

fn both() -> PolicyChain {
    import_chain(vec![
        deny_invalid_statement(true),
        deny_invalid_statement(false),
    ])
}

async fn send(f: &mut Fixture, origin: u32) {
    f.session
        .process_update(announce_from(VALID, vec![65002, origin]))
        .await;
}

async fn fresh(s: ValidationSnapshot, chain: PolicyChain, origin: u32) -> Delivered {
    let mut f = fixture(s, chain).await;
    send(&mut f, origin).await;
    let mut expected = Delivered::new();
    collect(&mut f, &mut expected);
    expected
}

// Drive the command the manager sends: local_revalidation selects RevalidateImport,
// otherwise SoftResetTarget sends SendRouteRefresh with replay_retained set.
async fn update(
    f: &mut Fixture,
    local: bool,
    s: ValidationSnapshot,
    delta: ValidationDelta,
) -> Result<(), PeerCommandError> {
    let change = leading_to(&s, delta);
    f.validation.send_replace(s);
    if local
        && matches!(
            f.session.revalidate_import(&change),
            ImportRevalidation::Local { .. }
        )
    {
        return Ok(());
    }
    f.replay(V4).await
}

/// A peer without Route Refresh whose End-of-RIB is awaited after a graceful
/// restart.
async fn restarting(local: bool, s: ValidationSnapshot) -> Fixture {
    restarting_with(local, s, both()).await
}

async fn restarting_with(local: bool, s: ValidationSnapshot, chain: PolicyChain) -> Fixture {
    let mut peer = PeerConfig::new(65001, 65002, Ipv4Addr::new(10, 0, 0, 1));
    peer.families = vec![V4];
    peer.graceful_restart = true;
    let mut config = TransportConfig::new(peer, "10.0.0.2:179".parse().unwrap());
    config.local_revalidation = local;
    config.retain_pre_policy = true;
    let (validation, rx) = watch::channel(s);
    let (_commands, cmd_rx) = mpsc::channel(8);
    let (tx, rib_rx) = mpsc::channel(64);
    let mut session = PeerSession::new(
        config,
        BgpMetrics::new(),
        cmd_rx,
        tx,
        Some(chain),
        None,
        None,
        None,
        Some(rx),
        false,
    );
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    session.drive_fsm(Event::ManualStart).await;
    session
        .drive_fsm(Event::OpenReceived(rustbgpd_wire::OpenMessage {
            version: 4,
            my_as: 65002,
            hold_time: 90,
            bgp_identifier: Ipv4Addr::new(10, 0, 0, 2),
            capabilities: vec![
                Capability::MultiProtocol {
                    afi: V4.0,
                    safi: V4.1,
                },
                Capability::FourOctetAs { asn: 65002 },
                Capability::GracefulRestart {
                    restart_state: true,
                    notification: false,
                    restart_time: 120,
                    families: vec![rustbgpd_wire::GracefulRestartFamily {
                        afi: V4.0,
                        safi: V4.1,
                        forwarding_preserved: true,
                    }],
                },
            ],
        }))
        .await;
    session.drive_fsm(Event::KeepaliveReceived).await;
    assert_eq!(session.fsm.state(), SessionState::Established);
    read_single_bgp_message(&mut server).await;
    read_single_bgp_message(&mut server).await;
    assert!(session.rib_may_retain(V4));
    assert!(!session.negotiated.as_ref().unwrap().peer_route_refresh);
    Fixture {
        session,
        rib_rx,
        validation,
        server,
    }
}

async fn eor(f: &mut Fixture) {
    f.session
        .process_update(UpdateMessage::build(
            &[],
            &[],
            &[],
            true,
            false,
            Ipv4UnicastMode::Body,
        ))
        .await;
    assert!(!f.session.rib_may_retain(V4));
}

#[expect(
    clippy::fn_params_excessive_bools,
    reason = "one row of a table of cases"
)]
async fn at_restart(local: bool, before: bool, rpki: bool, allow: bool) {
    let valid = data(65004, 65002);
    let invalid = if rpki {
        data(65099, 65002)
    } else {
        data(65004, 65099)
    };
    let (start, end) = if allow {
        (invalid, valid)
    } else {
        (valid, invalid)
    };
    let mut f = restarting(local, start).await;
    send(&mut f, 65004).await;
    let mut sent = Delivered::new();
    collect(&mut f, &mut sent);
    assert_eq!(sent.is_empty(), allow);
    assert_eq!(f.retained(VALID), Some(!allow));
    if !before {
        eor(&mut f).await;
    }
    let delta = if rpki {
        ValidationDelta::Rpki(None)
    } else {
        ValidationDelta::Aspa(None)
    };
    let answer = update(&mut f, local, end.clone(), delta).await;
    f.drain().await;
    if before {
        eor(&mut f).await;
    }
    f.drain().await;
    collect(&mut f, &mut sent);
    let expected = fresh(end, both(), 65004).await;
    assert_eq!(expected.is_empty(), !allow);
    assert_eq!(
        (sent, f.retained(VALID)),
        (expected, Some(allow)),
        "local={local}, before={before}, rpki={rpki}, allow={allow}, answer={answer:?}"
    );
}

#[tokio::test]
async fn new_data_reaches_a_restarted_peers_routes_before_and_after_end_of_rib() {
    for (local, before) in [(true, true), (true, false), (false, true), (false, false)] {
        for rpki in [true, false] {
            for allow in [true, false] {
                Box::pin(at_restart(local, before, rpki, allow)).await;
            }
        }
    }
}
async fn publish(rib: &mpsc::Sender<RibUpdate>, s: &ValidationSnapshot) {
    let fence = Arc::new(tokio::sync::Semaphore::new(1));
    let vrps = rustbgpd_rpki::RpkiTableUpdate::new(s.vrp_table.clone().unwrap(), None);
    let aspas = rustbgpd_rpki::AspaTableUpdate::new(s.aspa_table.clone().unwrap(), None);
    rib.send(RibUpdate::ValidationTables {
        update: rustbgpd_rpki::ValidationTableUpdate::new(Some(vrps), Some(aspas)),
        admission: Some(fence.clone().try_acquire_owned().unwrap()),
    })
    .await
    .unwrap();
    drop(fence.acquire().await.unwrap());
}

async fn rows(rib: &mpsc::Sender<RibUpdate>, scope: rustbgpd_rib::RouteQueryScope) -> Delivered {
    let (reply, page) = oneshot::channel();
    rib.send(RibUpdate::QueryRoutesPage {
        accept_releasing: false,
        live: false,
        scope,
        filter: None,
        after: None,
        expected_version: None,
        page_size: 10,
        reply,
    })
    .await
    .unwrap();
    page.await
        .unwrap()
        .unwrap()
        .routes
        .into_iter()
        .map(|r| {
            assert!(!r.is_stale);
            (r.prefix, (r.validation_state, r.aspa_state))
        })
        .collect()
}

async fn register_client(
    rib: &mpsc::Sender<RibUpdate>,
) -> (PeerId, mpsc::Receiver<OutboundRouteUpdate>) {
    let addr = Ipv4Addr::new(10, 0, 0, 3);
    let peer = PeerId::from_ipv4(addr);
    let mut sink = make_test_session(65001, 65003);
    sink.session_identity = SessionIdentity::primary(3);
    sink.peer_ip = addr.into();
    sink.test_set_export_local_addr(Some(Ipv4Addr::new(10, 0, 0, 1).into()));
    install_test_negotiated_session(&mut sink, negotiated_session(65003, false));
    sink.publish_export_profile();
    rib.send(RibUpdate::SetPeerExportEncoder {
        peer,
        session_id: 3,
        encoder: sink.export_encoder.clone(),
    })
    .await
    .unwrap();
    let (outbound_tx, mut output) = mpsc::channel(32);
    rib.send(RibUpdate::PeerUp {
        peer,
        session_id: 3,
        supersedes: None,
        peer_asn: 65003,
        peer_router_id: addr,
        outbound_tx,
        export_policy: None,
        sendable_families: vec![V4],
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: vec![],
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    })
    .await
    .unwrap();
    assert!(output.recv().await.unwrap().end_of_rib.contains(&V4));
    (peer, output)
}

#[expect(
    clippy::fn_params_excessive_bools,
    reason = "one row of a table of cases"
)]
async fn observe(local: bool, rpki: bool, allow: bool, clean: bool) -> Delivered {
    use rustbgpd_rib::RouteQueryScope;
    let (rib, rx) = mpsc::channel(64);
    let (_query_tx, query_rx) = mpsc::channel(8);
    let task = tokio::spawn(
        rustbgpd_rib::RibManager::new(rx, query_rx, None, None, BgpMetrics::new()).run(),
    );
    let (peer, mut output) = register_client(&rib).await;
    let good = data(65004, 65002);
    let bad = if rpki {
        data(65099, 65002)
    } else {
        data(65004, 65099)
    };
    let (first, last) = if allow { (bad, good) } else { (good, bad) };
    let start = if clean { last.clone() } else { first };
    publish(&rib, &start).await;
    let mut f = restarting(local, start).await;
    send(&mut f, 65004).await;
    while let Ok(msg) = f.rib_rx.try_recv() {
        rib.send(msg).await.unwrap();
    }
    let initial = rows(&rib, RouteQueryScope::Advertised { peer }).await;
    assert_eq!(!initial.is_empty(), if clean { allow } else { !allow });
    if !clean {
        publish(&rib, &last).await;
        let delta = if rpki {
            ValidationDelta::Rpki(None)
        } else {
            ValidationDelta::Aspa(None)
        };
        let _answer = update(&mut f, local, last, delta).await;
        f.drain().await;
    }
    eor(&mut f).await;
    f.drain().await;
    while let Ok(msg) = f.rib_rx.try_recv() {
        rib.send(msg).await.unwrap();
    }
    let received = rows(&rib, RouteQueryScope::Received { peer: None }).await;
    let advertised = rows(&rib, RouteQueryScope::Advertised { peer }).await;
    assert_eq!(received, advertised);
    let mut delivered = BTreeSet::new();
    while let Ok(batch) = output.try_recv() {
        for (prefix, _) in batch.unicast_withdrawals() {
            delivered.remove(prefix);
        }
        delivered.extend(batch.announce.iter().map(|r| r.prefix));
    }
    assert_eq!(delivered, advertised.keys().copied().collect());
    task.abort();
    let _ = task.await;
    advertised
}

#[tokio::test]
async fn new_data_before_end_of_rib_reaches_the_clients() {
    let mut different = Vec::new();
    for rpki in [true, false] {
        for allow in [true, false] {
            let expected = Box::pin(observe(false, rpki, allow, true)).await;
            assert_eq!(!expected.is_empty(), allow);
            assert_eq!(Box::pin(observe(true, rpki, allow, false)).await, expected);
            let got = Box::pin(observe(false, rpki, allow, false)).await;
            if got != expected {
                different.push((rpki, allow, got, expected));
            }
        }
    }
    assert!(
        different.is_empty(),
        "(RPKI, allow, advertised, fresh) = {different:?}"
    );
}

#[tokio::test]
async fn both_tables_swap_and_expire_under_each_retention_mode() {
    for (local, keep) in [(false, false), (true, false), (false, true), (true, true)] {
        let mut f = fixture_with(ValidationSnapshot::default(), both(), |c| {
            c.local_revalidation = local;
            c.retain_pre_policy = keep;
        })
        .await;
        negotiate(&mut f.session, true, false);
        let mut sent = Delivered::new();
        send(&mut f, 65004).await;
        collect(&mut f, &mut sent);
        assert_eq!(
            sent.values().next(),
            Some(&(RpkiValidation::NotFound, AspaValidation::Unknown))
        );
        for (s, delta) in [
            (data(65099, 65002), ValidationDelta::Rpki(None)),
            (
                data(65004, 65002),
                changed_vrps(vec![vrp(VALID, 65099), vrp(VALID, 65004)]),
            ),
            (data(65004, 65099), changed_asns(&[65004])),
            (
                vrps(vec![vrp(VALID, 65004), vrp(OTHER, 65004)]),
                ValidationDelta::Aspa(None),
            ),
            (vrps(vec![]), ValidationDelta::Rpki(None)),
        ] {
            update(&mut f, local, s.clone(), delta).await.unwrap();
            if !local && !keep {
                assert_eq!(f.next_refresh_request().await, Some(Afi::Ipv4));
                f.session.begin_refresh_accounting(V4.0, V4.1);
                send(&mut f, 65004).await;
                f.session.end_refresh_accounting(V4.0, V4.1);
            }
            f.drain().await;
            collect(&mut f, &mut sent);
            assert_eq!(
                sent,
                fresh(s, both(), 65004).await,
                "local={local},keep={keep}"
            );
        }
    }
}

/// One cache transfer makes the origin Invalid and the provider authorized,
/// or the reverse. Whichever delta comes first, and with every way to bring
/// routes current, the RIB hears of no verdict that neither state gives.
#[tokio::test]
async fn a_change_of_both_tables_delivers_no_verdict_between_them() {
    let permit_valid = |rpki: bool| PolicyStatement {
        action: PolicyAction::Permit,
        match_rpki_validation: rpki.then_some(RpkiValidation::Valid),
        match_aspa_validation: (!rpki).then_some(AspaValidation::Valid),
        ..deny_invalid_statement(rpki)
    };
    let either_valid = PolicyChain::new(vec![Policy {
        entries: vec![permit_valid(true), permit_valid(false)],
        default_action: PolicyAction::Deny,
    }]);
    // The first chain denies the route in both states, the second permits it.
    for (chain, permitted) in [(both(), false), (either_valid, true)] {
        for case in 0..16 {
            let bit = |b: u32| case >> b & 1 == 1;
            let (local, keep, swapped, aspa_first) = (bit(0), bit(1), bit(2), bit(3));
            let context = format!("{permitted} {local} {keep} {swapped} {aspa_first}");
            let mut states = [data(65099, 65002), data(65004, 65099)];
            let mut deltas = [
                changed_vrps(vec![vrp(VALID, 65099), vrp(VALID, 65004)]),
                changed_asns(&[65004]),
            ];
            if swapped {
                states.reverse();
            }
            if aspa_first {
                deltas.reverse();
            }
            let [old, new] = states;
            let mut f = fixture_with(old, chain.clone(), |c| {
                c.local_revalidation = local;
                c.retain_pre_policy = keep;
            })
            .await;
            negotiate(&mut f.session, true, false);
            send(&mut f, 65004).await;
            let mut before = Delivered::new();
            collect(&mut f, &mut before);
            assert_eq!(!before.is_empty(), permitted, "{context}");
            let after = fresh(new.clone(), chain.clone(), 65004).await;

            f.validation.send_replace(new.clone());
            let mut sent = before.clone();
            for delta in deltas {
                update(&mut f, local, new.clone(), delta).await.unwrap();
                if !local && !keep {
                    assert_eq!(f.next_refresh_request().await, Some(Afi::Ipv4));
                    f.session.begin_refresh_accounting(V4.0, V4.1);
                    send(&mut f, 65004).await;
                    f.session.end_refresh_accounting(V4.0, V4.1);
                }
                f.drain().await;
                while let Ok(update) = f.rib_rx.try_recv() {
                    let RibUpdate::RoutesReceived {
                        announced,
                        withdrawn,
                        ..
                    } = update
                    else {
                        continue;
                    };
                    assert!(!permitted || withdrawn.is_empty(), "{context}: withdrawn");
                    for row in &announced {
                        let state = (row.validation_state, row.aspa_state);
                        assert!(
                            before.get(&row.prefix) == Some(&state)
                                || after.get(&row.prefix) == Some(&state),
                            "{context}: {state:?}, not {before:?} or {after:?}"
                        );
                        sent.insert(row.prefix, state);
                    }
                }
            }
            assert_eq!(sent, after, "{context}");
        }
    }
}

#[tokio::test]
async fn policy_starts_and_stops_reading_during_cache_change() {
    for (local, keep) in [(false, false), (true, false), (false, true), (true, true)] {
        let mut f = fixture_with(data(65004, 65002), import_chain(vec![]), |c| {
            c.local_revalidation = local;
            c.retain_pre_policy = keep;
        })
        .await;
        negotiate(&mut f.session, true, false);
        let mut sent = Delivered::new();
        send(&mut f, 65004).await;
        collect(&mut f, &mut sent);
        for (s, chain) in [
            (data(65099, 65002), deny_invalid(true)),
            (data(65004, 65099), deny_invalid(false)),
            (data(65099, 65099), import_chain(vec![])),
        ] {
            f.install(chain.clone()).await.unwrap();
            f.replay(V4).await.unwrap();
            f.validation.send_replace(s.clone());
            if !keep {
                assert_eq!(f.next_refresh_request().await, Some(Afi::Ipv4));
                f.session.begin_refresh_accounting(V4.0, V4.1);
                send(&mut f, 65004).await;
                f.session.end_refresh_accounting(V4.0, V4.1);
            }
            f.drain().await;
            collect(&mut f, &mut sent);
            assert_eq!(
                sent,
                fresh(s, chain, 65004).await,
                "local={local},keep={keep}"
            );
        }
    }
}

#[tokio::test]
async fn repeat_and_refresh_during_two_overlapping_walks() {
    for (local, keep) in [(true, false), (false, true), (true, true)] {
        for refresh in [false, true] {
            let mut f = fixture_with(data(65004, 65002), both(), |c| {
                c.local_revalidation = local;
                c.retain_pre_policy = keep;
            })
            .await;
            negotiate(&mut f.session, true, false);
            let mut sent = Delivered::new();
            send(&mut f, 65004).await;
            collect(&mut f, &mut sent);
            // Earlier keys keep VALID on the second page.
            sweep::fill(&mut f.session, Afi::Ipv4, 0..REPLAY_CHUNK);
            update(
                &mut f,
                local,
                data(65099, 65002),
                ValidationDelta::Rpki(None),
            )
            .await
            .unwrap();
            f.session.advance_retention(true).await;
            assert!(f.session.revalidation_pending());
            f.rib_routes();
            if refresh {
                f.session.begin_refresh_accounting(V4.0, V4.1);
            }
            send(&mut f, 65005).await;
            let end = data(65005, 65099);
            update(&mut f, local, end.clone(), changed_asns(&[65004]))
                .await
                .unwrap();
            update(
                &mut f,
                local,
                end.clone(),
                changed_vrps(vec![vrp(VALID, 65099), vrp(VALID, 65005)]),
            )
            .await
            .unwrap();
            f.drain().await;
            if refresh {
                f.session.end_refresh_accounting(V4.0, V4.1);
                f.finish_sweep().await;
            }
            collect(&mut f, &mut sent);
            sent.retain(|key, _| *key == Prefix::V4(prefix(VALID)));
            assert_eq!(
                sent,
                fresh(end, both(), 65005).await,
                "local={local},keep={keep},refresh={refresh}"
            );
            assert_eq!(f.retained(VALID), Some(true));
        }
    }
}

#[tokio::test]
async fn flap_clears_queued_replay_and_changes_direction() {
    for (old, new) in [
        (BgpRole::Provider, BgpRole::Customer),
        (BgpRole::Customer, BgpRole::Provider),
    ] {
        let s = data(65004, 65099);
        let mut f = fixture_with(s.clone(), both(), |c| c.peer.local_role = Some(old)).await;
        send(&mut f, 65004).await;
        let old_verdict = f.retained(VALID);
        update(
            &mut f,
            true,
            data(65004, 65002),
            ValidationDelta::Aspa(None),
        )
        .await
        .unwrap();
        assert!(f.session.revalidation_pending());
        f.session
            .drive_fsm(Event::ManualStop { reason: None })
            .await;
        assert!(!f.session.revalidation_pending());
        assert_eq!(f.retained(VALID), None);
        let mut replacement =
            fixture_with(s.clone(), both(), |c| c.peer.local_role = Some(new)).await;
        send(&mut replacement, 65004).await;
        assert_ne!(old_verdict, replacement.retained(VALID));
        update(
            &mut replacement,
            true,
            data(65004, 65002),
            changed_asns(&[65004]),
        )
        .await
        .unwrap();
        replacement.drain().await;
        update(&mut replacement, true, s.clone(), changed_asns(&[65004]))
            .await
            .unwrap();
        replacement.drain().await;
        let mut reference = fixture_with(s, both(), |c| c.peer.local_role = Some(new)).await;
        send(&mut reference, 65004).await;
        let (mut got, mut expected) = (Delivered::new(), Delivered::new());
        collect(&mut replacement, &mut got);
        collect(&mut reference, &mut expected);
        assert_eq!(got, expected);
    }
}

/// A dataset takes the same way. The peer never sends its End-of-RIB, which a
/// new import policy, unlike new data, has to wait for.
#[tokio::test]
async fn a_dataset_change_does_not_wait_for_end_of_rib() {
    let listed = |asn: &str| parse_dataset_text(asn, DatasetKind::Asn).unwrap();
    let dataset = DatasetHandle::new("refused", DatasetKind::Asn, listed("65098\n"));
    let dataset = Arc::new(dataset);
    let mut f = restarting_with(false, vrps(vec![]), deny_origins_in(&dataset)).await;
    send(&mut f, 65004).await;
    let mut sent = Delivered::new();
    collect(&mut f, &mut sent);
    for (asn, accepted) in [("65004\n", false), ("65098\n", true)] {
        assert!(f.session.import_data_replay_available());
        dataset.refresh(listed(asn)).unwrap();
        f.replay(V4).await.unwrap();
        f.drain().await;
        collect(&mut f, &mut sent);
        assert_eq!(sent.len(), usize::from(accepted), "{asn}");
        assert_eq!(f.retained(VALID), Some(accepted), "{asn}");
    }
    assert!(!f.session.import_replay_available());
    assert!(matches!(
        f.install(both()).await,
        Err(PeerCommandError::AwaitingEndOfRib)
    ));
    assert!(!f.session.revalidation_pending());
}

/// New data comes while the last is still being applied, with End-of-RIB in
/// between or not, and the session can end first.
#[tokio::test]
async fn a_second_change_or_the_end_of_the_session_before_end_of_rib() {
    for ends in [false, true] {
        for eor_between in [false, true] {
            let mut f = restarting(false, data(65004, 65002)).await;
            let mut sent = Delivered::new();
            send(&mut f, 65004).await;
            collect(&mut f, &mut sent);
            // Earlier keys keep VALID on the second page.
            sweep::fill(&mut f.session, Afi::Ipv4, 0..REPLAY_CHUNK);
            let all = ValidationDelta::Rpki(None);
            update(&mut f, false, data(65099, 65002), all.clone())
                .await
                .unwrap();
            f.session.advance_retention(true).await;
            assert!(f.session.revalidation_pending());
            f.rib_routes();
            if eor_between {
                eor(&mut f).await;
            }
            if ends {
                f.session
                    .drive_fsm(Event::ManualStop { reason: None })
                    .await;
                assert!(!f.session.revalidation_pending());
                assert_eq!(f.retained(VALID), None);
                continue;
            }
            let end = data(65004, 65099);
            update(&mut f, false, end.clone(), all).await.unwrap();
            f.drain().await;
            collect(&mut f, &mut sent);
            sent.retain(|key, _| *key == Prefix::V4(prefix(VALID)));
            assert_eq!(sent, fresh(end, both(), 65004).await);
            assert_eq!(f.retained(VALID), Some(false));
        }
    }
}

/// A peer that can resend its routes is asked for a new policy, and for a
/// dataset that changes before its answer has ended, but not for new data
/// alone. The data here stands for a dataset: it goes by the command that the
/// manager sends for one.
#[tokio::test]
async fn before_end_of_rib_only_a_new_policy_asks_a_peer_with_route_refresh() {
    let mut f = restarting(false, data(65004, 65002)).await;
    let negotiated = Arc::make_mut(f.session.negotiated.as_mut().unwrap());
    negotiated.peer_route_refresh = true;
    negotiated.peer_enhanced_route_refresh = true;
    let mut sent = Delivered::new();
    send(&mut f, 65004).await;
    collect(&mut f, &mut sent);

    let all = || ValidationDelta::Rpki(None);
    update(&mut f, false, data(65099, 65002), all())
        .await
        .unwrap();
    f.drain().await;
    collect(&mut f, &mut sent);
    assert!(sent.is_empty());

    f.install(deny_invalid(true)).await.unwrap();
    f.replay(V4).await.unwrap();
    assert_eq!(f.next_refresh_request().await, Some(Afi::Ipv4));
    assert!(owed(&f.session));
    let end = data(65004, 65099);
    update(&mut f, false, end.clone(), all()).await.unwrap();
    assert_eq!(f.next_refresh_request().await, Some(Afi::Ipv4));
    f.drain().await;
    // Its answer, whose begin and end do not count before End-of-RIB.
    send(&mut f, 65004).await;
    collect(&mut f, &mut sent);
    assert_eq!(sent, fresh(end, deny_invalid(true), 65004).await);
    assert!(owed(&f.session), "routes from before the restart are left");

    eor(&mut f).await;
    update(&mut f, false, data(65099, 65002), all())
        .await
        .unwrap();
    f.drain().await;
    collect(&mut f, &mut sent);
    assert!(sent.is_empty());
    assert!(!owed(&f.session));
}

/// Send the validation change through the session command the peer manager
/// uses for retained input, without depending on the manager itself.
async fn revalidate_through_command(
    f: &mut Fixture,
    snapshot: ValidationSnapshot,
    delta: ValidationDelta,
) {
    let change = leading_to(&snapshot, delta);
    f.validation.send_replace(snapshot);
    let (reply, answer) = oneshot::channel();
    let _ = f
        .session
        .handle_command(PeerCommand::RevalidateImport {
            delta: change,
            reply,
        })
        .await;
    assert!(
        matches!(answer.await.unwrap(), ImportRevalidation::Local { .. }),
        "retained input covers a family that lacks only withheld routes"
    );
}

/// RPKI data that change while the peer owes its answer to a new policy run
/// over the kept routes. The peer is not asked again and still owes the answer.
#[tokio::test]
async fn before_end_of_rib_rpki_data_do_not_repeat_the_request_for_a_new_policy() {
    let mut f = restarting(false, data(65004, 65002)).await;
    let negotiated = Arc::make_mut(f.session.negotiated.as_mut().unwrap());
    negotiated.peer_route_refresh = true;
    negotiated.peer_enhanced_route_refresh = true;
    let mut sent = Delivered::new();
    send(&mut f, 65004).await;
    collect(&mut f, &mut sent);
    f.install(deny_invalid(true)).await.unwrap();
    f.replay(V4).await.unwrap();
    assert_eq!(f.next_refresh_request().await, Some(Afi::Ipv4));
    let end = data(65099, 65002);
    revalidate_through_command(&mut f, end.clone(), ValidationDelta::Rpki(None)).await;
    f.drain().await;
    collect(&mut f, &mut sent);
    assert_eq!(sent, fresh(end, deny_invalid(true), 65004).await);
    assert!(sent.is_empty());
    assert!(owed(&f.session));
    f.assert_wire_silent().await;
}

/// A new policy, then new RPKI data, around the End-of-RIB and the answer of a
/// restarted peer. The policy decides about one route and the data about the
/// other, and both end as in a new session. A change that lists its prefixes
/// leaves the first to the peer's answer.
#[tokio::test]
async fn a_policy_then_rpki_data_around_end_of_rib_end_as_in_a_new_session() {
    let table = |origin| vrps(vec![vrp(VALID, 65004), vrp(OTHER, origin)]);
    let [valid, other] = [VALID, OTHER].map(|route| Prefix::V4(prefix(route)));
    let routes = || [VALID, OTHER].map(|route| announce_from(route, vec![65002, 65004]));
    for bits in 0..32u8 {
        let [local, deny, allow, listed, answers] = [0, 1, 2, 3, 4].map(|bit| bits >> bit & 1 == 1);
        // End-of-RIB after the policy, after the data, or after the answer.
        for eor_after in 0..3 {
            let case = format!(
                "local={local} deny={deny} allow={allow} listed={listed} answers={answers} \
                 end-of-rib after step {eor_after}"
            );
            let mut chains = [deny_invalid(true), static_deny(&[valid])];
            let mut origins = [65004, 65099];
            if !deny {
                chains.reverse();
            }
            if allow {
                origins.reverse();
            }
            let [old, new] = chains;
            let mut f = restarting_with(local, table(origins[0]), old).await;
            let negotiated = Arc::make_mut(f.session.negotiated.as_mut().unwrap());
            negotiated.peer_route_refresh = true;
            let mut sent = Delivered::new();
            for route in routes() {
                f.session.process_update(route).await;
            }
            collect(&mut f, &mut sent);
            assert_eq!(sent.contains_key(&valid), deny, "{case}");
            assert_eq!(sent.contains_key(&other), !allow, "{case}");

            f.install(new.clone()).await.unwrap();
            f.replay(V4).await.unwrap();
            assert_eq!(f.next_refresh_request().await, Some(Afi::Ipv4), "{case}");
            if eor_after == 0 {
                eor(&mut f).await;
            }
            let change = listed.then(|| {
                (
                    origins.map(|origin| vrp(OTHER, origin)).to_vec().into(),
                    std::sync::Weak::new(),
                )
            });
            let end = table(origins[1]);
            revalidate_through_command(&mut f, end.clone(), ValidationDelta::Rpki(change)).await;
            f.drain().await;
            if eor_after == 1 {
                eor(&mut f).await;
            }
            if answers {
                for route in routes() {
                    f.session.process_update(route).await;
                }
            }
            if eor_after == 2 {
                eor(&mut f).await;
            }
            f.drain().await;
            collect(&mut f, &mut sent);
            f.assert_wire_silent().await;

            let mut clean = fixture(end, new).await;
            for route in routes() {
                clean.session.process_update(route).await;
            }
            let mut expected = Delivered::new();
            collect(&mut clean, &mut expected);
            assert_eq!(expected.contains_key(&valid), !deny, "{case}");
            assert_eq!(expected.contains_key(&other), allow, "{case}");
            if listed && !answers {
                assert_eq!(
                    sent.contains_key(&valid),
                    deny,
                    "{case}: waits for the peer"
                );
                sent.remove(&valid);
                expected.remove(&valid);
            }
            assert_eq!(sent, expected, "{case}");
        }
    }
}

/// Without Route Refresh the same policy is refused until End-of-RIB, so no
/// route can wait for an answer that never comes.
#[tokio::test]
async fn a_policy_before_end_of_rib_is_refused_without_route_refresh() {
    let valid = Prefix::V4(prefix(VALID));
    for local in [false, true] {
        let mut f = restarting_with(local, data(65004, 65002), both()).await;
        let mut sent = Delivered::new();
        send(&mut f, 65004).await;
        let refused = f.install(static_deny(&[valid])).await;
        assert!(refused.is_err(), "local={local}: {refused:?}");
        assert!(!owed(&f.session));
        let end = data(65099, 65002);
        revalidate_through_command(&mut f, end.clone(), ValidationDelta::Rpki(None)).await;
        f.drain().await;
        eor(&mut f).await;
        collect(&mut f, &mut sent);
        assert_eq!(sent, fresh(end, both(), 65004).await, "local={local}");
        f.install(deny_invalid(false)).await.unwrap();
        f.replay(V4).await.unwrap();
        f.drain().await;
        collect(&mut f, &mut sent);
        assert!(sent.contains_key(&valid), "local={local}");
        assert!(!owed(&f.session));
    }
}

/// A validation change withdraws the accepted route without waiting for
/// a peer reply. The route withheld at the received limit stays missing.
#[tokio::test]
async fn partial_validation_change_withdraws_the_advertised_route_without_peer_reply() {
    use rustbgpd_rib::RouteQueryScope;
    for rpki in [true, false] {
        let (rib, rx) = mpsc::channel(64);
        let (_query_tx, query_rx) = mpsc::channel(8);
        let task = tokio::spawn(
            rustbgpd_rib::RibManager::new(rx, query_rx, None, None, BgpMetrics::new()).run(),
        );
        let (peer, mut output) = register_client(&rib).await;
        let good = data(65004, 65002);
        let bad = if rpki {
            data(65099, 65002)
        } else {
            data(65004, 65099)
        };
        let mut f = fixture_with(good.clone(), both(), |c| {
            c.local_revalidation = false;
            c.retain_pre_policy = true;
            c.max_prefixes_received_ipv4 = Some(1);
            c.max_prefix_action = MaxPrefixAction::Block;
        })
        .await;
        let mut n = negotiated_session(65002, false);
        n.negotiated_families = vec![V4];
        n.peer_route_refresh = true;
        n.peer_enhanced_route_refresh = false;
        install_test_negotiated_session(&mut f.session, n);
        register_test_source(&rib, f.session.rib_peer(), f.session.session_identity.id).await;
        publish(&rib, &good).await;
        send(&mut f, 65004).await;
        f.session
            .process_update(announce_from(OTHER, vec![65002, 65004]))
            .await;
        while let Ok(msg) = f.rib_rx.try_recv() {
            rib.send(msg).await.unwrap();
        }
        let initial = rows(&rib, RouteQueryScope::Advertised { peer }).await;
        assert_eq!(
            initial.keys().copied().collect::<Vec<_>>(),
            vec![Prefix::V4(prefix(VALID))],
            "the accepted route only; the withheld route stays missing"
        );
        assert_eq!(
            coverage(&f.session, Afi::Ipv4),
            Coverage::Partial(PrePolicyGap::LimitWithheld)
        );
        publish(&rib, &bad).await;
        let delta = if rpki {
            ValidationDelta::Rpki(None)
        } else {
            ValidationDelta::Aspa(None)
        };
        revalidate_through_command(&mut f, bad.clone(), delta).await;
        f.drain().await;
        while let Ok(msg) = f.rib_rx.try_recv() {
            rib.send(msg).await.unwrap();
        }
        let advertised = rows(&rib, RouteQueryScope::Advertised { peer }).await;
        assert_eq!(advertised, fresh(bad, both(), 65004).await);
        assert!(advertised.is_empty());
        let mut delivered = BTreeSet::new();
        let mut withdrawn = BTreeSet::new();
        while let Ok(batch) = output.try_recv() {
            for (key, _) in batch.unicast_withdrawals() {
                delivered.remove(key);
                withdrawn.insert(*key);
            }
            delivered.extend(batch.announce.iter().map(|r| r.prefix));
        }
        assert!(delivered.is_empty());
        assert!(
            withdrawn.contains(&Prefix::V4(prefix(VALID))),
            "the accepted route is actually withdrawn from the client"
        );
        assert!(
            !delivered.contains(&Prefix::V4(prefix(OTHER))),
            "the withheld route stays missing, as documented"
        );
        f.assert_wire_silent().await;
        task.abort();
    }
}

/// A validation change left in the owed slot also uses retained input for a
/// family missing only withheld routes. Only an outstanding policy change
/// also requests a peer refresh.
#[tokio::test]
async fn owed_partial_validation_change_replays_locally_with_and_without_refresh() {
    for (refresh, every_family) in [(true, false), (false, false), (true, true)] {
        for rpki in [true, false] {
            let mut f = fixture_with(data(65004, 65002), both(), |c| {
                c.local_revalidation = false;
                c.retain_pre_policy = true;
                c.max_prefixes_received_ipv4 = Some(1);
                c.max_prefix_action = MaxPrefixAction::Block;
            })
            .await;
            let mut n = negotiated_session(65002, false);
            n.negotiated_families = vec![V4];
            n.peer_route_refresh = refresh;
            n.peer_enhanced_route_refresh = false;
            install_test_negotiated_session(&mut f.session, n);
            send(&mut f, 65004).await;
            f.session
                .process_update(announce_from(OTHER, vec![65002, 65004]))
                .await;
            let mut sent = Delivered::new();
            collect(&mut f, &mut sent);
            assert_eq!(sent.len(), 1, "the accepted route only");
            let after = if rpki {
                data(65099, 65002)
            } else {
                data(65004, 65099)
            };
            f.validation.send_replace(after.clone());
            f.session.settle_owed_import_refresh(every_family);
            f.drain().await;
            collect(&mut f, &mut sent);
            let expected = fresh(after, both(), 65004).await;
            assert!(expected.is_empty());
            assert_eq!(sent, expected, "refresh={refresh}, rpki={rpki}");
            assert!(
                !sent.contains_key(&Prefix::V4(prefix(OTHER))),
                "the withheld route stays missing, as documented"
            );
            if every_family {
                assert_eq!(f.next_refresh_request().await, Some(Afi::Ipv4));
            } else {
                f.assert_wire_silent().await;
            }
        }
    }
}
