//! Static link-local peers follow the configured name. A learned endpoint
//! belongs to the interface index on which it was discovered.

use super::*;
use crate::link::{LinkSnapshot, LinkState, LinkStateFeed};
use std::collections::BTreeMap;
use tokio::sync::watch;

const MISSING: &str = "rbgp-ll-missing0";

fn snapshot_with(name: &str, ifindex: u32) -> LinkSnapshot {
    LinkSnapshot {
        valid: true,
        links: BTreeMap::from([(
            ifindex,
            LinkState {
                name: name.into(),
                altnames: Vec::new(),
                admin_up: true,
                lower_up: true,
                vrf: None,
            },
        )]),
        addresses: BTreeMap::new(),
    }
}

fn scoped_config(interface: &str, scope: u32, snapshot: LinkSnapshot) -> TransportConfig {
    let mut peer_config = PeerConfig::new(65001, 65002, Ipv4Addr::new(10, 0, 0, 1));
    peer_config.families = vec![(Afi::Ipv6, Safi::Unicast)];
    let mut config = TransportConfig::new(
        peer_config,
        SocketAddr::V6(std::net::SocketAddrV6::new(
            "fe80::2".parse().unwrap(),
            179,
            0,
            scope,
        )),
    );
    config.peer_interface = Some(interface.to_owned());
    config.peer_scope_id = Some(scope);
    let (_tx, rx) = watch::channel(Arc::new(snapshot));
    config.link_state = LinkStateFeed::new(rx, true);
    config
}

fn scope_of(config: &TransportConfig) -> Option<u32> {
    match config.remote_addr {
        SocketAddr::V6(addr) => Some(addr.scope_id()),
        SocketAddr::V4(_) => None,
    }
}

#[test]
fn refresh_follows_the_current_index_by_name() {
    let mut config = scoped_config("eth1", 4, snapshot_with("eth1", 9));
    assert_eq!(config.refresh_link_local_scope(), Ok(true));
    assert_eq!(config.peer_scope_id, Some(9));
    assert_eq!(scope_of(&config), Some(9));
    assert_eq!(config.refresh_link_local_scope(), Ok(false), "unchanged");
}

#[test]
fn refresh_reports_a_missing_interface_and_keeps_the_old_scope() {
    let mut config = scoped_config(MISSING, 4, snapshot_with("eth1", 9));
    assert_eq!(config.refresh_link_local_scope(), Err(MISSING.to_owned()));
    assert_eq!(config.peer_scope_id, Some(4));
}

/// With no valid snapshot (monitor absent, or between dumps) the kernel is
/// asked directly.
#[test]
fn refresh_falls_back_to_the_kernel_without_a_valid_snapshot() {
    let mut invalid = snapshot_with("lo", 77);
    invalid.valid = false;
    let mut config = scoped_config("lo", 4, invalid);
    let lo = crate::socket_opts::interface_index("lo").expect("loopback exists");
    assert_eq!(config.refresh_link_local_scope(), Ok(lo != 4));
    assert_eq!(config.peer_scope_id, Some(lo));
}

#[test]
fn numbered_peers_are_not_rescoped() {
    let mut config = TransportConfig::new(
        PeerConfig::new(65001, 65002, Ipv4Addr::new(10, 0, 0, 1)),
        "10.0.0.2:179".parse().unwrap(),
    );
    config.peer_interface = Some("eth1".into());
    assert_eq!(config.refresh_link_local_scope(), Ok(false));
    assert_eq!(config.peer_scope_id, None);
}

fn scoped_session(config: TransportConfig) -> PeerSession {
    let metrics = BgpMetrics::new();
    let (_cmd_tx, cmd_rx) = mpsc::channel(8);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    PeerSession::new(
        config, metrics, cmd_rx, rib_tx, None, None, None, None, None, false,
    )
}

#[tokio::test]
async fn collision_start_cannot_borrow_a_replacement_permit_on_the_same_index() {
    use crate::link::BfdPermit;
    let mut config = scoped_config("eth1", 4, snapshot_with("eth1", 4));
    let feed = config.link_state.clone();
    let old = Arc::new(());
    feed.set_bfd_scope(Some(4), Some(BfdPermit::new(&old)));
    config.set_link_local_scope(4);
    let mut session = scoped_session(config);
    let (stream, mut remote) = connected_stream_pair().await;
    session.test_install_stream(stream);
    drop(old);
    let replacement = Arc::new(());
    feed.set_bfd_scope(Some(4), Some(BfdPermit::new(&replacement)));
    assert!(feed.bfd_permits_scope(4));
    assert!(
        session
            .handle_command(PeerCommand::Start)
            .await
            .is_continue()
    );
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), remote.read(&mut [0; 19]))
            .await
            .unwrap()
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn outbound_dial_completing_after_retirement_sends_no_open() {
    for retire in [false, true] {
        let mut session = scoped_session(scoped_config("eth1", 4, snapshot_with("eth1", 4)));
        let mut owner = Some(Arc::new(()));
        let permit = owner.as_ref().map(crate::link::BfdPermit::new);
        session.config.link_state.set_bfd_scope(Some(4), permit);
        session.drive_fsm(Event::ManualStart).await;
        assert_eq!(session.fsm.state(), SessionState::Connect);
        // Supply a real connected stream at the dial completion boundary.
        session.connect_task.take().unwrap().abort();
        let (stream, mut remote) = connected_stream_pair().await;
        if retire {
            drop(owner.take());
        }
        session.handle_connect_success(stream, None).await;
        tokio::time::timeout(Duration::from_secs(2), async {
            if retire {
                assert_eq!(remote.read(&mut [0; 19]).await.unwrap(), 0, "sent OPEN");
                assert!(matches!(
                    session.fsm.state(),
                    SessionState::Idle | SessionState::Active
                ));
            } else {
                assert!(matches!(
                    read_single_bgp_message(&mut remote).await,
                    Message::Open(_)
                ));
            }
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn reconnect_requires_a_permit_for_the_resolved_scope() {
    let config = scoped_config("eth1", 4, snapshot_with("eth1", 9));
    let manager = config.link_state.clone();
    let mut session = scoped_session(config);
    let owner = Arc::new(());
    let permit = crate::link::BfdPermit::new(&owner);
    manager.set_bfd_scope(Some(4), Some(permit.clone()));
    session.start_connect_attempt();
    assert_eq!(scope_of(&session.config), Some(4));
    assert_eq!(
        session.link_local_next_hop_scope.as_ref().unwrap().ifindex,
        4
    );
    let error = session
        .connect_task
        .take()
        .unwrap()
        .await
        .unwrap()
        .expect_err("scope 9 has no permit");
    assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
    manager.set_bfd_scope(Some(9), None);
    assert!(!manager.bfd_permits_scope(9));
    manager.set_bfd_scope(Some(9), Some(permit));
    session.start_connect_attempt();
    assert_eq!(scope_of(&session.config), Some(9));
    assert_eq!(
        session.link_local_next_hop_scope.as_ref().unwrap().ifindex,
        9
    );
    session.connect_task.take().unwrap().abort();
}

#[tokio::test]
async fn a_retry_cannot_dial_a_learned_address_on_another_port() {
    let mut config = scoped_config("swp1", 7, snapshot_with("swp1", 9));
    config.interface_only = true;
    let mut session = scoped_session(config);
    session.start_connect_attempt();
    assert_eq!(scope_of(&session.config), Some(7));
    assert_eq!(session.config.peer_scope_id, Some(7));
    let task = session.connect_task.take().expect("attempt recorded");
    let error = task
        .await
        .unwrap()
        .expect_err("must wait for a new binding");
    assert_eq!(error.kind(), std::io::ErrorKind::NotFound);

    let mut fresh = scoped_config("swp1", 9, snapshot_with("swp1", 9));
    fresh.interface_only = true;
    assert_eq!(fresh.refresh_link_local_scope(), Ok(false));
}

/// The connect attempt dials the recreated interface's index and carries it
/// into the next-hop scope of routes learned on the new session.
#[tokio::test]
async fn a_connect_attempt_dials_the_recreated_interface_index() {
    let mut session = scoped_session(scoped_config("eth1", 4, snapshot_with("eth1", 9)));
    assert_eq!(
        session.link_local_next_hop_scope.as_ref().unwrap().ifindex,
        4
    );
    session.start_connect_attempt();
    assert_eq!(scope_of(&session.config), Some(9));
    assert_eq!(session.config.peer_scope_id, Some(9));
    assert_eq!(
        session.link_local_next_hop_scope.as_ref().unwrap().ifindex,
        9
    );
    if let Some(task) = session.connect_task.take() {
        task.abort();
    }
}

/// No interface by that name now: "cannot dial yet", reported as a failed
/// connect attempt (so the retry timer runs), never a stale index.
#[tokio::test]
async fn a_missing_interface_fails_the_attempt_without_dialing() {
    let mut session = scoped_session(scoped_config(MISSING, 4, snapshot_with("eth1", 9)));
    session.start_connect_attempt();
    let task = session.connect_task.take().expect("attempt recorded");
    let error = task.await.unwrap().expect_err("cannot dial yet");
    assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
    assert!(error.to_string().contains(MISSING), "{error}");
    assert_eq!(session.config.peer_scope_id, Some(4));
}

/// Acceptance: two sessions on one link-local address, on different
/// interfaces, label their series with their own scoped `peer` value, so
/// their message counters (`messages_received`/`messages_sent` in neighbor
/// state) and every other session series stay per neighbor.
#[tokio::test]
async fn same_address_sessions_label_their_series_by_interface() {
    let metrics = BgpMetrics::new();
    let session = |interface: &str, scope: u32| {
        let (_cmd_tx, cmd_rx) = mpsc::channel(8);
        let (rib_tx, _rib_rx) = mpsc::channel(8);
        PeerSession::new_with_identity_and_lifecycle(
            scoped_config(interface, scope, snapshot_with(interface, scope)),
            metrics.clone(),
            cmd_rx,
            rib_tx,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            false,
            SessionIdentity::default(),
        )
    };
    let (eth0, eth1) = (session("eth0", 2), session("eth1", 3));
    assert_eq!(eth0.peer_label, "fe80::2%eth0");
    assert_eq!(eth1.peer_label, "fe80::2%eth1");
    metrics.record_message_received(&eth0.peer_label, "update");
    metrics.record_message_sent(&eth1.peer_label, "keepalive");
    assert_eq!(metrics.peer_message_totals(&eth0.peer_label), (1, 0));
    assert_eq!(metrics.peer_message_totals(&eth1.peer_label), (0, 1));
}

/// A deferred startup peer starts with `peer_scope_id = None` and scope 0 on
/// `remote_addr`. It must keep its opt-in Capability 77 (`link_local_next_hop`)
/// enabled, retry with `NotFound` while the interface is absent, and populate
/// both `link_local_next_hop_scope` and the export encoder profile once the
/// interface appears.
#[tokio::test]
async fn deferred_startup_scope_preserves_cap77_and_activates_scope_on_appear() {
    let mut peer_config = PeerConfig::new(65001, 65002, Ipv4Addr::new(10, 0, 0, 1));
    peer_config.families = vec![(Afi::Ipv6, Safi::Unicast)];
    peer_config.link_local_next_hop = true;
    let mut config = TransportConfig::new(
        peer_config,
        SocketAddr::V6(std::net::SocketAddrV6::new(
            "fe80::2".parse().unwrap(),
            179,
            0,
            0,
        )),
    );
    config.peer_interface = Some(MISSING.to_owned());
    config.peer_scope_id = None;
    let (links_tx, links_rx) = watch::channel(Arc::new(snapshot_with("eth1", 4)));
    config.link_state = LinkStateFeed::new(links_rx, true);

    let mut session = scoped_session(config);
    assert!(
        session.config.peer.link_local_next_hop,
        "deferred link-local peer must keep Capability 77 opt-in"
    );
    assert!(session.link_local_next_hop_scope.is_none());

    // While the interface is absent, connect attempts fail NotFound without
    // setting a scope, so the retry timer keeps trying.
    session.start_connect_attempt();
    let task = session.connect_task.take().expect("attempt recorded");
    let error = task
        .await
        .unwrap()
        .expect_err("cannot dial missing interface");
    assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
    assert_eq!(session.config.peer_scope_id, None);
    assert!(session.link_local_next_hop_scope.is_none());

    // Once the interface appears, dialing adopts the live index, builds
    // `link_local_next_hop_scope`, and republishes the export encoder profile.
    links_tx.send_replace(Arc::new(snapshot_with(MISSING, 9)));
    session.start_connect_attempt();
    assert_eq!(scope_of(&session.config), Some(9));
    assert_eq!(session.config.peer_scope_id, Some(9));
    let nh_scope = session
        .link_local_next_hop_scope
        .as_ref()
        .expect("next-hop scope must be built when deferred interface appears");
    assert_eq!(nh_scope.interface.as_ref(), MISSING);
    assert_eq!(nh_scope.ifindex, 9);
    let export = session.export_encoder.snapshot();
    assert!(
        export.is_scoped_link_local_peer(),
        "export encoder profile must refresh when deferred interface appears"
    );
    assert_eq!(
        export.next_hop_scope().map(|scope| scope.ifindex),
        Some(9),
        "export encoder next-hop scope must carry the new ifindex"
    );
    if let Some(task) = session.connect_task.take() {
        task.abort();
    }
}
