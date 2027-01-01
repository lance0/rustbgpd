//! What the owed-refresh slot asks for, by family and by capability, and that
//! a slot filled over and over neither starves the session nor ends with an
//! older table.

use super::*;

async fn session_with(local: bool, route_refresh: bool) -> Fixture {
    negotiate(local, route_refresh, true).await
}

async fn negotiate(local: bool, route_refresh: bool, unicast: bool) -> Fixture {
    let mut peer = PeerConfig::new(65001, 65002, Ipv4Addr::new(10, 0, 0, 1));
    peer.families = vec![
        (Afi::Ipv4, Safi::Unicast),
        (Afi::Ipv4, Safi::LabeledUnicast),
        (Afi::Ipv4, Safi::MplsVpn),
        (Afi::Ipv4, Safi::FlowSpec),
        (Afi::Ipv4, Safi::FlowSpecVpn),
    ];
    let mut capabilities = peer
        .families
        .iter()
        .filter(|(_, safi)| unicast || *safi != Safi::Unicast)
        .map(|&(afi, safi)| Capability::MultiProtocol { afi, safi })
        .collect::<Vec<_>>();
    capabilities.push(Capability::FourOctetAs { asn: 65002 });
    if route_refresh {
        capabilities.push(Capability::RouteRefresh);
    }
    let mut config = TransportConfig::new(peer, "10.0.0.2:179".parse().unwrap());
    config.local_revalidation = local;
    let (validation, validation_rx) = watch::channel(vrps(vec![vrp(VALID, 65002)]));
    let (_commands, command_rx) = mpsc::channel(8);
    let (rib_tx, rib_rx) = mpsc::channel(64);
    let mut session = PeerSession::new(
        config,
        BgpMetrics::new(),
        command_rx,
        rib_tx,
        Some(deny_invalid(true)),
        None,
        None,
        None,
        Some(validation_rx),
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
            capabilities,
        }))
        .await;
    session.drive_fsm(Event::KeepaliveReceived).await;
    assert_eq!(session.fsm.state(), SessionState::Established);
    assert_eq!(
        session.negotiated_families().len(),
        if unicast { 5 } else { 4 }
    );
    read_single_bgp_message(&mut server).await;
    read_single_bgp_message(&mut server).await;
    let mut fixture = Fixture {
        session,
        rib_rx,
        validation,
        server,
    };
    fixture.rib_routes();
    fixture
}

#[tokio::test]
async fn the_slot_asks_for_what_the_pass_would_ask_for() {
    let every = vec![(1, 1), (1, 4), (1, 128), (1, 133)];
    for (local, route_refresh, want) in [
        (false, true, every),
        (true, true, vec![(1, 133)]),
        (true, false, vec![]),
        (false, false, vec![]),
    ] {
        let mut f = session_with(local, route_refresh).await;
        f.announce(VALID).await;
        f.rib_routes();
        f.validation.send_replace(vrps(vec![vrp(VALID, 65099)]));
        let (_commands, command_rx) = mpsc::channel(8);
        f.session.commands = command_rx;
        for _ in 0..3 {
            f.session.owed_import_refresh.ask(false);
        }
        let run = tokio::time::timeout(Duration::from_millis(150), f.session.run()).await;
        assert!(run.is_err(), "the session stays up");
        assert_eq!(f.session.fsm.state(), SessionState::Established);
        let mut asked = Vec::new();
        while let Ok(message) = tokio::time::timeout(
            Duration::from_millis(50),
            read_single_bgp_message(&mut f.server),
        )
        .await
        {
            if let Message::RouteRefresh(refresh) = message {
                asked.push((refresh.afi_raw, refresh.safi_raw));
            }
        }
        assert_eq!(asked, want, "local={local} route_refresh={route_refresh}");
        let gone = f.rib_routes().1;
        let want = if local {
            vec![Prefix::V4(prefix(VALID))]
        } else {
            vec![]
        };
        assert_eq!(gone, want, "local={local} route_refresh={route_refresh}");
    }
}

const ROUTES: u32 = 10_000;

fn covering_table(invalid: bool) -> ValidationSnapshot {
    vrps(vec![VrpEntry {
        prefix: IpAddr::V4(Ipv4Addr::new(11, 0, 0, 0)),
        prefix_len: 8,
        max_len: 32,
        origin_asn: if invalid { 65099 } else { 65002 },
    }])
}

/// A session that keeps more routes than one chunk re-evaluates, all valid.
async fn session_with_many_routes() -> Fixture {
    let address = |route: u32| Ipv4Addr::from(0x0b00_0000 + (route << 8));
    let mut f = session_with(true, false).await;
    f.validation.send_replace(covering_table(false));
    let attributes = announce_from(VALID, vec![65002])
        .parse(true, false, &[])
        .unwrap()
        .attributes;
    for first in (0..ROUTES).step_by(500) {
        let routes: Vec<_> = (first..first + 500)
            .map(|route| Ipv4NlriEntry {
                path_id: 0,
                prefix: Ipv4Prefix::new(address(route), 24),
            })
            .collect();
        let update = UpdateMessage::build(
            &routes,
            &[],
            &attributes,
            true,
            false,
            Ipv4UnicastMode::Body,
        );
        f.session.process_update(update).await;
    }
    f
}

/// The tables change again when the session has re-evaluated a part of its
/// routes: that part goes through the last table too.
#[tokio::test]
async fn a_change_during_the_re_evaluation_reaches_every_route() {
    let mut f = session_with_many_routes().await;
    f.validation.send_replace(covering_table(false));
    f.session.settle_owed_import_refresh(false);
    f.session.advance_revalidation().await;
    assert!(f.session.revalidation_pending(), "a part is left");
    f.rib_routes();
    f.validation.send_replace(covering_table(true));
    f.session.settle_owed_import_refresh(false);
    let mut gone = std::collections::HashSet::new();
    while f.session.revalidation_pending() {
        f.session.advance_revalidation().await;
        gone.extend(f.rib_routes().1);
    }
    assert_eq!(gone.len(), ROUTES as usize);
}

/// The slot is full before every turn, and the table is another one.
#[tokio::test]
async fn a_slot_that_is_always_full_starves_nothing() {
    let mut f = session_with_many_routes().await;
    let (commands, command_rx) = mpsc::channel(8);
    f.session.commands = command_rx;
    let slot = Arc::clone(&f.session.owed_import_refresh);
    let Fixture {
        mut session,
        mut rib_rx,
        validation,
        server,
    } = f;
    let judge = tokio::spawn(async move {
        let mut accepted = std::collections::HashSet::new();
        let mut updates = 0;
        while let Ok(Some(update)) =
            tokio::time::timeout(Duration::from_millis(500), rib_rx.recv()).await
        {
            if let RibUpdate::RoutesReceived {
                announced,
                withdrawn,
                ..
            } = update.unmetered()
            {
                updates += 1;
                accepted.extend(announced.iter().map(|route| route.prefix));
                for (prefix, _) in withdrawn {
                    accepted.remove(prefix);
                }
            }
        }
        (accepted, updates)
    });
    let actor = tokio::spawn(async move { session.run().await });
    for turn in 0..400 {
        validation.send_replace(covering_table(turn % 2 == 0));
        slot.ask(false);
        if turn % 20 == 0 {
            let state =
                crate::PeerHandle::query_state_with(commands.clone(), Duration::from_secs(2));
            assert!(state.await.is_some(), "the session still answers");
        }
        tokio::task::yield_now().await;
    }
    for invalid in [false, true] {
        validation.send_replace(covering_table(invalid));
        slot.ask(false);
    }
    let (accepted, updates) = judge.await.unwrap();
    assert!(updates > 0);
    assert_eq!(accepted.len(), 0, "every route is judged by the last table");
    actor.abort();
    drop(server);
}

/// The slot is emptied while the session waits for room in the RIB. What it
/// asked for runs behind the input held before it.
#[tokio::test]
async fn a_parked_session_keeps_what_the_slot_asked_for() {
    let mut f = session_with(true, false).await;
    while f
        .session
        .rib_tx
        .try_send(placeholder_routes_received())
        .is_ok()
    {}
    f.announce(VALID).await;
    assert_eq!(f.session.rib_backlog.len(), 1);
    f.validation.send_replace(vrps(vec![vrp(VALID, 65099)]));
    let (_commands, command_rx) = mpsc::channel(8);
    f.session.commands = command_rx;
    f.session.owed_import_refresh.ask(false);
    let run = tokio::time::timeout(Duration::from_millis(100), f.session.run()).await;
    assert!(run.is_err());
    assert_eq!(f.session.rib_backlog.len(), 1, "still parked");
    assert!(f.session.owed_import_refresh.take().is_none());
    f.rib_routes();
    let run = tokio::time::timeout(Duration::from_millis(100), f.session.run()).await;
    assert!(run.is_err());
    let route = Prefix::V4(prefix(VALID));
    assert_eq!(f.rib_routes(), (vec![route], vec![route]));
}

/// Kept input that lost a rejected route cannot settle the change, so the
/// slot asks the peer.
#[tokio::test]
async fn incomplete_kept_input_asks_the_peer() {
    let mut f = fixture(
        vrps(vec![vrp(VALID, 65099), vrp(INVALID, 65099)]),
        deny_invalid(true),
    )
    .await;
    let mut negotiated = negotiated_session(65002, false);
    negotiated.peer_route_refresh = true;
    install_test_negotiated_session(&mut f.session, negotiated);
    let store = f.session.validation_retention.as_mut().unwrap();
    store.set_reject_limit(1);
    f.announce(VALID).await;
    f.announce(INVALID).await;
    f.session.settle_owed_import_refresh(false);
    let refresh = tokio::time::timeout(
        Duration::from_secs(1),
        read_single_bgp_message(&mut f.server),
    )
    .await
    .expect("the slot asks for the family");
    assert!(
        matches!(&refresh, Message::RouteRefresh(refresh) if (refresh.afi_raw, refresh.safi_raw) == (1, 1)),
        "{refresh:?}"
    );
    f.assert_wire_silent().await;
}

/// With `retain_pre_policy` alone, kept input settles the change for a peer
/// that cannot send its routes again.
#[tokio::test]
async fn kept_input_settles_the_slot_without_route_refresh() {
    let mut f = fixture_with(
        vrps(vec![vrp(VALID, 65002)]),
        deny_invalid(true),
        |config| {
            config.local_revalidation = false;
            config.retain_pre_policy = true;
        },
    )
    .await;
    f.announce(VALID).await;
    f.rib_routes();
    f.validation.send_replace(vrps(vec![vrp(VALID, 65099)]));
    f.session.settle_owed_import_refresh(false);
    while f.session.revalidation_pending() {
        f.session.advance_revalidation().await;
    }
    assert_eq!(f.rib_routes(), (vec![], vec![Prefix::V4(prefix(VALID))]));
    f.assert_wire_silent().await;
}

/// The slot logs what happened to each family, so the answer tells kept input,
/// a request and a family that is never requested apart.
#[tokio::test]
async fn the_answer_says_what_settled_a_family() {
    use crate::session::commands::RefreshAnswer::{KeptRoutes, NothingToSend, Requested};
    let mut f = session_with(false, true).await;
    for (safi, want) in [
        (Safi::Unicast, Requested),
        (Safi::FlowSpecVpn, NothingToSend),
    ] {
        let answer = f.session.answer_route_refresh(Afi::Ipv4, safi, true);
        assert_eq!(answer, Ok(want), "{safi:?}");
    }
    let mut f = fixture_with(vrps(vec![]), deny_invalid(true), |config| {
        config.local_revalidation = false;
        config.retain_pre_policy = true;
    })
    .await;
    let answer = f
        .session
        .answer_route_refresh(Afi::Ipv4, Safi::Unicast, true);
    assert_eq!(answer, Ok(KeptRoutes));
}

/// A route that the policy before refused whatever its validation state was
/// not kept. If that policy change still owes its refresh, the slot applies the
/// validation change to the kept routes and asks the peer for the rest, once.
#[tokio::test]
async fn an_owed_policy_refresh_asks_the_peer_as_well() {
    let mut refused = deny_invalid_statement(true);
    refused.match_rpki_validation = None;
    refused.prefix = Some(Prefix::V4(prefix(OTHER)));
    let older = import_chain(vec![refused, deny_invalid_statement(true)]);
    for owed in [false, true] {
        let mut f = fixture(vrps(vec![vrp(VALID, 65002)]), older.clone()).await;
        let mut negotiated = negotiated_session(65002, false);
        negotiated.peer_route_refresh = true;
        install_test_negotiated_session(&mut f.session, negotiated);
        f.announce(VALID).await;
        f.announce(OTHER).await;
        assert_eq!(f.rib_routes().0, vec![Prefix::V4(prefix(VALID))]);
        assert_eq!(f.retained(OTHER), None);
        f.session.install_import_policy(Some(deny_invalid(true)));
        f.validation.send_replace(vrps(vec![vrp(VALID, 65099)]));

        f.session.owed_import_refresh.ask(owed);
        f.session.owed_import_refresh.ask(false);
        let (_commands, command_rx) = mpsc::channel(8);
        f.session.commands = command_rx;
        let run = tokio::time::timeout(Duration::from_millis(150), f.session.run()).await;
        assert!(run.is_err(), "the session stays up");

        assert_eq!(f.rib_routes(), (vec![], vec![Prefix::V4(prefix(VALID))]));
        if owed {
            let refresh = tokio::time::timeout(
                Duration::from_secs(1),
                read_single_bgp_message(&mut f.server),
            )
            .await
            .expect("the slot asks for the family");
            assert!(
                matches!(&refresh, Message::RouteRefresh(refresh) if (refresh.afi_raw, refresh.safi_raw) == (1, 1)),
                "{refresh:?}"
            );
        }
        f.assert_wire_silent().await;
    }
}

async fn asks_in(f: &mut Fixture) -> usize {
    let (_commands, command_rx) = mpsc::channel(8);
    f.session.commands = command_rx;
    let run = tokio::time::timeout(Duration::from_millis(150), f.session.run()).await;
    assert!(run.is_err(), "the session stays up");
    let mut asked = 0;
    while let Ok(message) = tokio::time::timeout(
        Duration::from_millis(50),
        read_single_bgp_message(&mut f.server),
    )
    .await
    {
        asked += usize::from(matches!(message, Message::RouteRefresh(_)));
    }
    asked
}

/// The request for every family is for one turn, and for one connection.
#[tokio::test]
async fn the_slot_forgets_every_family_once_it_is_emptied() {
    let mut f = session_with(true, true).await;
    f.session.owed_import_refresh.ask(true);
    assert_eq!(asks_in(&mut f).await, 4);
    f.session.owed_import_refresh.ask(false);
    assert_eq!(asks_in(&mut f).await, 1, "only FlowSpec, which is not kept");

    f.session.owed_import_refresh.ask(true);
    assert_eq!(f.session.owed_import_refresh.take(), Some(true));
    f.session.owed_import_refresh.ask(false);
    assert_eq!(asks_in(&mut f).await, 1, "taken by a new connection");
}

/// Unicast was configured but the peer offered only labeled, VPN and
/// `FlowSpec` families. No unicast refresh will ever arrive to complete a
/// store started after OPEN. Only ordinary `FlowSpec` needs the VRP change.
#[tokio::test]
async fn late_retention_without_negotiated_unicast_refreshes_only_flowspec() {
    for local in [false, true] {
        let mut f = negotiate(local, true, false).await;
        if local {
            f.session.install_import_policy(None);
            f.session.install_import_policy(Some(deny_invalid(true)));
        } else {
            f.session.set_retain_pre_policy(true);
        }
        assert_eq!(
            f.session.revalidate_import(&ValidationDelta::Rpki(None)),
            ImportRevalidation::Local {
                refresh_families: vec![(Afi::Ipv4, Safi::FlowSpec)],
            }
        );
        f.session.owed_import_refresh.ask(false);
        assert_eq!(asks_in(&mut f).await, 1, "validation change");
        f.session.owed_import_refresh.ask(true);
        assert_eq!(asks_in(&mut f).await, 3, "policy change");
    }
}
