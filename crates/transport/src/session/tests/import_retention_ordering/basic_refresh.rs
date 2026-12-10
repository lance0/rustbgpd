use super::*;

async fn install_and_read_refresh(
    session: &mut PeerSession,
    peer: &mut TcpStream,
    policy: Option<PolicyChain>,
) {
    install_change(session, policy).await;
    session
        .send_route_refresh(Afi::Ipv4, Safi::Unicast)
        .unwrap();
    session.gr_retained_connection.commit_import_claim();
    loop {
        match read_single_bgp_message(peer).await {
            Message::RouteRefresh(_) => return,
            Message::Keepalive | Message::Open(_) => (),
            other => panic!("expected the refresh, got {other:?}"),
        }
    }
}

async fn basic_session(rib: &mut GatedRib) -> (PeerSession, TcpStream) {
    let (mut session, mut peer) = session_with_one_retained_route(rib).await;
    Arc::make_mut(session.negotiated.as_mut().unwrap()).peer_enhanced_route_refresh = false;
    install_and_read_refresh(&mut session, &mut peer, Some(accept_chain())).await;
    (session, peer)
}

async fn resend(session: &mut PeerSession) {
    receive(session, first());
    session.process_read_buffer().await;
}

/// Inspect the selected row and stale input after the session's ordered end,
/// not just the claim's view of whether the family still owes a replay.
async fn assert_drop(mut session: PeerSession, rib: &mut GatedRib, retains: bool) {
    let peer = session.rib_peer();
    tcp_fails(&mut session).await;
    rib.release().await;
    let expected = usize::from(retains);
    assert_eq!(
        rib.loc_rib_count().await,
        expected,
        "selected row after disconnect"
    );
    assert_eq!(
        rib.retained_stale(peer).await,
        expected,
        "stale row after disconnect"
    );
}

#[tokio::test(start_paused = true)]
async fn basic_refresh_keeps_debt_for_one_minute_but_allows_retention_at_six() {
    for (minutes, retains) in [(1, false), (6, true)] {
        let mut rib = GatedRib::spawn();
        let (mut session, _peer) = basic_session(&mut rib).await;
        resend(&mut session).await;
        tokio::time::advance(Duration::from_secs(60 * minutes)).await;
        assert_drop(session, &mut rib, retains).await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_second_install_restarts_the_basic_window() {
    let mut rib = GatedRib::spawn();
    let (mut session, mut peer) = basic_session(&mut rib).await;
    resend(&mut session).await;
    tokio::time::advance(Duration::from_secs(240)).await;
    install_and_read_refresh(&mut session, &mut peer, None).await;
    resend(&mut session).await;
    tokio::time::advance(Duration::from_secs(120)).await;
    assert_drop(session, &mut rib, false).await;
}

#[test]
fn a_silent_basic_family_keeps_its_debt_and_logs_once() {
    // The existing thread-local capture records the actual disconnect log.
    let logs = crate::session::tests::notification::capture_session_logs(|| {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap()
            .block_on(async {
                let mut rib = GatedRib::spawn();
                let (mut session, _peer) = basic_session(&mut rib).await;
                tokio::time::advance(Duration::from_secs(360)).await;
                // An UPDATE after the window does not excuse silence inside it.
                resend(&mut session).await;
                assert_drop(session, &mut rib, false).await;
            });
    });
    let silent: Vec<_> = logs
        .iter()
        .filter(|fields| {
            fields
                .get("reason")
                .is_some_and(|reason| reason == "basic_refresh_silent")
        })
        .collect();
    assert_eq!(
        silent.len(),
        1,
        "one diagnostic for the silent family: {logs:?}"
    );
    assert_eq!(silent[0]["level"], "INFO");
    assert_eq!(silent[0]["afi"], "Ipv4");
    assert_eq!(silent[0]["safi"], "Unicast");
}

#[tokio::test(start_paused = true)]
async fn activity_in_one_family_does_not_cover_rows_in_another() {
    for silent_family_has_rows in [true, false] {
        let cell = crate::handle::RetainedConnectionState::default();
        cell.arm_import_replay_debt([(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)]);
        for afi in [Afi::Ipv4, Afi::Ipv6] {
            cell.basic_refresh_receipt(afi, Safi::Unicast)
                .unwrap()
                .set(tokio::time::Instant::now())
                .unwrap();
        }
        cell.commit_import_claim();
        cell.observe_basic_update(|afi, _| afi == Afi::Ipv4);
        tokio::time::advance(rustbgpd_rib::ERR_REFRESH_TIMEOUT).await;
        let may_retain = cell.finish_connection(Some(retained()), "test", |afi, _| {
            afi == Afi::Ipv4 || silent_family_has_rows
        });
        assert_eq!(may_retain, !silent_family_has_rows);
    }
}
