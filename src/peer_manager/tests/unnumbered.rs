//! ADR-0142 interface-only neighbors: binding, address change, carrier loss
//! and the duplicate-address admission guard, driven through the discovery
//! event stream and the link snapshot.

use std::net::Ipv6Addr;

use rustbgpd_api::peer_types::AdminDownReason;
use rustbgpd_fsm::SessionState;
use rustbgpd_rib::{PeerId, PeerRetention};
use rustbgpd_transport::handle::ImportLimits;
use rustbgpd_transport::{LinkSnapshot, LinkState as KernelLink};
use tokio::sync::watch;

use super::*;
use crate::ra_discovery::{Command, DiscoveryEvent, Endpoint, LinkEvent, LinkState, RaDiscovery};

#[path = "unnumbered_mutation_state.rs"]
mod mutation_state;

mod combined_transaction;
mod scoped_honor_identity;
mod transaction_limit;

#[path = "unnumbered_wait_rounds.rs"]
mod wait_rounds;

fn ll(last: u16) -> Ipv6Addr {
    Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, last)
}

/// Interfaces by (name, ifindex, carrier up).
pub(super) fn snapshot(valid: bool, links: &[(&str, u32, bool)]) -> Arc<LinkSnapshot> {
    Arc::new(LinkSnapshot {
        valid,
        links: links
            .iter()
            .map(|&(name, ifindex, up)| {
                (
                    ifindex,
                    KernelLink {
                        name: name.into(),
                        altnames: Vec::new(),
                        admin_up: true,
                        lower_up: up,
                        vrf: None,
                    },
                )
            })
            .collect(),
        addresses: std::collections::BTreeMap::new(),
    })
}

struct Harness {
    mgr: PeerManager,
    tx: mpsc::Sender<PeerManagerCommand>,
    commands: mpsc::UnboundedReceiver<Command>,
    links: watch::Sender<Arc<LinkSnapshot>>,
    rib_rx: mpsc::Receiver<RibUpdate>,
    /// Retention queries [`Harness::answer_retention`] answered.
    retention_queries: Arc<AtomicU32>,
}

/// A manager with one interface-only neighbor per name in `interfaces`
/// (`remote_asn = "external"`), discovery recorded, and `links` reported by
/// the link monitor.
fn harness(interfaces: &[&str], links: &[(&str, u32, bool)]) -> Harness {
    harness_with(interfaces, links, "", "", None)
}

/// A configured BMP collector: admission then refuses a shared address.
const BMP_COLLECTOR: &str = "[bmp]\n[[bmp.collectors]]\naddress = \"127.0.0.1:11019\"\n";

/// [`harness`] with `neighbor_extra` added to every interface-only stanza,
/// `extra` appended to the configuration, and `gtsm` standing in for the
/// listener's learned-selector update.
fn harness_with(
    interfaces: &[&str],
    links: &[(&str, u32, bool)],
    neighbor_extra: &str,
    extra: &str,
    gtsm: Option<LearnedGtsmUpdate>,
) -> Harness {
    harness_at(interfaces, links, neighbor_extra, extra, gtsm, None)
}

/// [`harness`] started by a planned restart whose window ends at
/// `restart_until`: the configured neighbors are its roster, as at startup.
fn restarted_harness(interfaces: &[&str], links: &[(&str, u32, bool)]) -> Harness {
    let restart_until = std::time::Instant::now() + Duration::from_secs(60);
    harness_at(interfaces, links, "", "", None, Some(restart_until))
}

fn harness_at(
    interfaces: &[&str],
    links: &[(&str, u32, bool)],
    neighbor_extra: &str,
    extra: &str,
    gtsm: Option<LearnedGtsmUpdate>,
    restart_until: Option<std::time::Instant>,
) -> Harness {
    let neighbors = interfaces
        .iter()
        .map(|name| {
            format!(
                "[[neighbors]]\ninterface = \"{name}\"\nremote_asn = \"external\"\nfamilies = [\"ipv6_unicast\"]\n{neighbor_extra}"
            )
        })
        .collect::<Vec<_>>()
        .concat();
    let config: crate::config::Config = toml::from_str(&format!(
        "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n\
         [global.telemetry]\nlog_format = \"json\"\n{neighbors}{extra}"
    ))
    .unwrap();
    let (tx, rx) = mpsc::channel(16);
    let (rib_tx, rib_rx) = mpsc::channel(64);
    let router_id = Ipv4Addr::new(10, 0, 0, 1);
    let mgr = if let Some(restart_until) = restart_until {
        // The daemon's construction: the startup configuration and the
        // restart window together name the planned restart's roster.
        let (_internal_tx, internal_rx) = mpsc::channel(1);
        PeerManager::new_with_config(
            rx,
            internal_rx,
            65001,
            router_id,
            None,
            Some(restart_until),
            BgpMetrics::new(),
            rib_tx,
            None,
            None,
            config,
        )
    } else {
        let mut mgr = PeerManager::new(
            rx,
            65001,
            router_id,
            None,
            None,
            BgpMetrics::new(),
            rib_tx,
            None,
        );
        mgr.current_config = config;
        mgr
    };
    let (links_tx, links_rx) = watch::channel(snapshot(true, links));
    let (discovery, commands) = RaDiscovery::recording();
    let (_events_tx, events_rx) = crate::ra_discovery::event_channel();
    let mgr = match gtsm {
        Some(update) => mgr.with_gtsm_update(update),
        None => mgr,
    };
    let mgr = mgr
        .with_link_failover(links_rx)
        .with_unnumbered(Unnumbered::new(discovery, events_rx));
    Harness {
        mgr,
        tx,
        commands,
        links: links_tx,
        rib_rx,
        retention_queries: Arc::default(),
    }
}

impl Harness {
    fn drain(&mut self) -> Vec<Command> {
        std::iter::from_fn(|| self.commands.try_recv().ok()).collect()
    }

    async fn bind(&mut self, interface: &str, current: Option<Endpoint>) {
        self.mgr
            .handle_discovery_event(DiscoveryEvent::BindingChanged {
                port: port_of(&self.mgr, interface),
                interface: interface.into(),
                previous: None,
                current,
            });
        self.reconcile().await;
    }

    async fn reconcile(&mut self) {
        if self.mgr.unnumbered_reconcile_due() {
            self.mgr.reconcile_unnumbered().await;
        }
    }

    fn links_changed(&mut self, snapshot: Arc<LinkSnapshot>) {
        self.links.send_replace(snapshot);
        self.mgr.handle_links_changed();
    }

    /// Swap the bound peer's session for `handle`, keeping its scope.
    fn replace_session(&mut self, key: &PeerKey, handle: PeerHandle) {
        let scope = self.mgr.peers[key].transport_config.peer_scope_id;
        insert_test_managed_peer_for_key(&mut self.mgr, key, 0, handle, false);
        self.mgr
            .peers
            .get_mut(key)
            .unwrap()
            .transport_config
            .set_link_local_scope(scope.unwrap());
    }

    /// Answer the RIB's retention queries with the returned value, as it
    /// stands when each query arrives. Every other RIB message is dropped.
    fn answer_retention(&mut self) -> Arc<std::sync::Mutex<PeerRetention>> {
        let retention = Arc::new(std::sync::Mutex::new(PeerRetention {
            stale_routes: 0,
            next_deadline: None,
        }));
        let (_tx, rx) = mpsc::channel(1);
        let mut rib_rx = std::mem::replace(&mut self.rib_rx, rx);
        let answer = Arc::clone(&retention);
        let queries = Arc::clone(&self.retention_queries);
        tokio::spawn(async move {
            while let Some(update) = rib_rx.recv().await {
                if let RibUpdate::QueryPeerRetention { reply, .. } = update {
                    queries.fetch_add(1, Ordering::SeqCst);
                    let _ = reply.send(*answer.lock().unwrap());
                }
            }
        });
        retention
    }

    /// The peers at `address`, in key order.
    fn peers_at(&self, address: Ipv6Addr) -> Vec<PeerKey> {
        let mut keys = self.mgr.peer_keys_for_address(IpAddr::V6(address), None);
        keys.sort();
        keys
    }
}

/// The link monitor's and the recorded discovery's ends of one port.
pub(super) type PortChannels = (
    watch::Sender<Arc<LinkSnapshot>>,
    mpsc::UnboundedReceiver<Command>,
);

/// For the wait inventory: give `mgr` one interface-only neighbor (`swp1`)
/// whose binding was just lost, so its next reconcile asks the RIB whether
/// the neighbor's routes are still retained. The returned channels keep the
/// link monitor and the recorded discovery open.
pub(super) async fn attach_unbound_port(mut mgr: PeerManager) -> (PeerManager, PortChannels) {
    mgr.current_config = toml::from_str(
        "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n\
         [global.telemetry]\nlog_format = \"json\"\n\
         [[neighbors]]\ninterface = \"swp1\"\nremote_asn = \"external\"\n\
         families = [\"ipv6_unicast\"]\n",
    )
    .unwrap();
    let (mut mgr, channels) = attach_bound_port(mgr).await;
    mgr.handle_discovery_event(DiscoveryEvent::BindingChanged {
        port: port_of(&mgr, "swp1"),
        interface: "swp1".into(),
        previous: None,
        current: None,
    });
    (mgr, channels)
}

/// Bind the interface-only neighbor on `swp1` in `mgr`'s configuration to
/// `fe80::2%7`.
pub(super) async fn attach_bound_port(mgr: PeerManager) -> (PeerManager, PortChannels) {
    let (links, links_rx) = watch::channel(snapshot(true, &[("swp1", 7, true)]));
    let (discovery, commands) = RaDiscovery::recording();
    let (_events_tx, events_rx) = crate::ra_discovery::event_channel();
    let mut mgr = mgr
        .with_link_failover(links_rx)
        .with_unnumbered(Unnumbered::new(discovery, events_rx));
    mgr.handle_discovery_event(DiscoveryEvent::BindingChanged {
        port: port_of(&mgr, "swp1"),
        interface: "swp1".into(),
        previous: None,
        current: Some(endpoint(2, 7)),
    });
    mgr.reconcile_unnumbered().await;
    (mgr, (links, commands))
}

fn port_of(mgr: &PeerManager, interface: &str) -> u64 {
    mgr.discovery_port_number(interface).unwrap_or(u64::MAX)
}

/// `fe80::<last>` is learned on `swp1`.
pub(super) fn learned(last: u16) -> DiscoveryEvent {
    learned_at(last, 1)
}

fn learned_at(last: u16, port: u64) -> DiscoveryEvent {
    DiscoveryEvent::BindingChanged {
        port,
        interface: "swp1".into(),
        previous: None,
        current: Some(endpoint(last, 7)),
    }
}

fn endpoint(last: u16, ifindex: u32) -> Endpoint {
    Endpoint {
        address: ll(last),
        ifindex,
    }
}

fn swp1_key(last: u16) -> PeerKey {
    PeerKey::new(IpAddr::V6(ll(last)), Some("swp1".into()), None)
}

/// Install a JSON subscriber on this thread, returning the file it writes
/// and the guard that keeps the subscriber installed.
fn capture_json_logs() -> (tempfile::NamedTempFile, tracing::subscriber::DefaultGuard) {
    let log = tempfile::NamedTempFile::new().unwrap();
    let writer = log.reopen().unwrap();
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_writer(move || writer.try_clone().unwrap())
        .finish();
    (log, crate::test_support::capture_logs(subscriber))
}

fn json_log_len(log: &tempfile::NamedTempFile) -> usize {
    usize::try_from(std::fs::metadata(log.path()).unwrap().len()).unwrap()
}

fn json_log_rows(log: &tempfile::NamedTempFile, since: usize) -> Vec<serde_json::Value> {
    let bytes = std::fs::read(log.path()).unwrap();
    String::from_utf8_lossy(&bytes[since..])
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
        .collect()
}

#[tokio::test]
async fn sequential_group_delete_preserves_a_bound_port_and_refuses_its_group() {
    use crate::policy_admin::CatalogKind;
    use crate::reload::scoped_honor::delete_once;
    let mut h = harness_with(
        &["swp1"],
        &[("swp1", 7, true)],
        "peer_group='member'\n",
        "[peer_groups.member]\n[peer_groups.spare]\n[peer_groups.clamped]\ntcp_mss=1360\n[[bfd_profiles]]\nname='fast'\n[peer_groups.protected]\nbfd={profile='fast',strict=true}",
        None,
    );
    h.bind("swp1", Some(endpoint(2, 7))).await;
    let key = swp1_key(2);
    let session = h.mgr.peers[&key].session_id();
    let mut working = h.mgr.current_config.clone();
    for name in ["member", "clamped", "protected", "spare"] {
        let result = Box::pin(delete_once(
            &mut working,
            CatalogKind::Group,
            name,
            async |input| Box::pin(h.mgr.sequential_catalog_delete(input)).await,
        ))
        .await;
        if name == "spare" {
            assert_eq!(result.unwrap().affected, 0);
        } else {
            let error = result.unwrap_err();
            assert!(
                error.contains(match name {
                    "member" => "peer group member is still referenced by neighbor interface swp1",
                    "clamped" => "tcp_mss changes require a daemon restart",
                    "protected" => "changes affecting BFD membership",
                    _ => unreachable!(),
                }),
                "{error}"
            );
        }
        assert_eq!(h.mgr.unnumbered_bound_peer("swp1"), Some(key.clone()));
        assert_eq!(h.mgr.peers[&key].session_id(), session);
    }
}

#[tokio::test]
async fn a_binding_becomes_a_scoped_peer_and_session_state_reaches_discovery() {
    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    assert_eq!(
        h.drain(),
        [
            Command::Start("swp1".into(), 1),
            Command::Link(LinkEvent {
                ifindex: 7,
                name: "swp1".into(),
                state: LinkState::Up,
            }),
        ]
    );

    h.bind("swp1", Some(endpoint(2, 7))).await;
    let key = swp1_key(2);
    let managed = h.mgr.peers.get(&key).expect("bound peer added");
    assert_eq!(managed.transport_config.peer_scope_id, Some(7));
    assert!(managed.transport_config.peer.remote_asn_external);
    assert!(managed.transport_config.fast_external_failover);

    h.mgr
        .note_unnumbered_session_state(&key, SessionState::OpenConfirm, SessionState::Established);
    assert_eq!(
        h.drain(),
        [Command::SessionEstablished("swp1".into(), ll(2))]
    );
    h.mgr
        .note_unnumbered_session_state(&key, SessionState::Established, SessionState::Idle);
    assert_eq!(h.drain(), [Command::SessionFailed("swp1".into())]);
}

/// The replaced session of a bound port reports its loss, but discovery keeps
/// the binding of the session that took its place.
#[tokio::test]
async fn a_retiring_session_loss_leaves_the_bound_port_established() {
    use rustbgpd_api::peer_types::SessionLifecycleEventType;
    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    let key = swp1_key(2);
    h.mgr
        .note_unnumbered_session_state(&key, SessionState::OpenConfirm, SessionState::Established);
    h.drain();
    let retiring = h.mgr.allocate_session_id();
    h.mgr.register_session(retiring, &key);
    h.mgr.retiring_sessions.insert(retiring, key.clone());

    h.mgr.handle_session_lifecycle_notification(
        &rustbgpd_transport::SessionLifecycleNotification::StateChanged {
            session_id: retiring,
            role: rustbgpd_transport::SessionRole::Primary,
            peer_addr: key.address,
            peer_asn: None,
            old: Some(SessionState::Established),
            new: SessionState::Idle,
            teardown_cause: Some("test cause".into()),
        },
    );

    assert_eq!(h.drain(), []);
    let row = h.mgr.session_event_history.back().unwrap();
    assert_eq!(row.event_type, SessionLifecycleEventType::Lost);
    assert_eq!(row.peer_label.as_deref(), Some(key.label().as_str()));
    assert!(row.reason.ends_with("; test cause"), "{}", row.reason);
}

#[tokio::test]
async fn an_address_change_replaces_the_peer_only_once_the_session_is_down() {
    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    h.mgr.note_unnumbered_session_state(
        &swp1_key(2),
        SessionState::OpenConfirm,
        SessionState::Established,
    );

    // Mutation-red: dropping the Established guard ends the healthy session.
    h.bind("swp1", Some(endpoint(3, 7))).await;
    assert!(
        h.mgr.peers.contains_key(&swp1_key(2)),
        "never displaced while Established"
    );
    assert!(!h.mgr.peers.contains_key(&swp1_key(3)));

    h.mgr.note_unnumbered_session_state(
        &swp1_key(2),
        SessionState::Established,
        SessionState::Idle,
    );
    h.reconcile().await;
    assert!(
        !h.mgr.peers.contains_key(&swp1_key(2)),
        "old endpoint purged"
    );
    assert!(
        h.mgr.peers.contains_key(&swp1_key(3)),
        "same neighbor, new endpoint"
    );
}

/// An address change is a session down then up under the same RIB
/// identity: the old endpoint's peer is deleted without releasing the
/// handle, and the RIB moves the handle to the new endpoint before the new
/// session starts.
#[tokio::test]
async fn an_address_change_keeps_the_neighbors_rib_identity() {
    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    let first = h.mgr.rib_peer_of(&swp1_key(2));
    assert_ne!(
        first,
        PeerId::from_addr(IpAddr::V6(ll(2))),
        "an allocated handle"
    );
    assert_eq!(first.interface().as_deref(), Some("swp1"));
    while h.rib_rx.try_recv().is_ok() {}

    h.bind("swp1", Some(endpoint(3, 7))).await;
    assert!(h.mgr.peers.contains_key(&swp1_key(3)));
    assert_eq!(
        h.mgr.rib_peer_of(&swp1_key(3)),
        first,
        "same neighbor, same handle"
    );
    let sent: Vec<RibUpdate> = std::iter::from_fn(|| h.rib_rx.try_recv().ok()).collect();
    let deleted = sent
        .iter()
        .position(|update| matches!(update, RibUpdate::PeerDeleted { peer, .. } if *peer == first))
        .expect("the old endpoint's state is deleted");
    let rebound = sent
        .iter()
        .position(|update| {
            matches!(update, RibUpdate::RebindPeer { peer, endpoint }
                if *peer == first && endpoint.addr == IpAddr::V6(ll(3))
                    && endpoint.interface.as_deref() == Some("swp1"))
        })
        .expect("the handle moves to the new endpoint");
    assert!(deleted < rebound);
    assert!(
        !sent
            .iter()
            .any(|update| matches!(update, RibUpdate::ReleasePeer { .. })),
        "the handle is never released"
    );
    assert!(first.is_live());
}

/// The RIB applies rebinds in its own message order, so the peer manager
/// cannot skip one by reading the handle's current endpoint: with A → B
/// still queued, the move back to A must be queued too, or the RIB lands
/// on B while the session runs at A.
#[tokio::test]
async fn a_change_back_to_the_previous_endpoint_is_queued_behind_a_pending_rebind() {
    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    let handle = h.mgr.rib_peer_of(&swp1_key(2));
    while h.rib_rx.try_recv().is_ok() {}

    // Nothing drains the RIB channel, so the table still says ll(2).
    h.bind("swp1", Some(endpoint(3, 7))).await;
    h.bind("swp1", Some(endpoint(2, 7))).await;
    assert_eq!(h.mgr.rib_peer_of(&swp1_key(2)), handle);
    let rebinds: Vec<IpAddr> = std::iter::from_fn(|| h.rib_rx.try_recv().ok())
        .filter_map(|update| match update {
            RibUpdate::RebindPeer { peer, endpoint } if peer == handle => Some(endpoint.addr),
            _ => None,
        })
        .collect();
    assert_eq!(rebinds, [IpAddr::V6(ll(3)), IpAddr::V6(ll(2))]);
}

#[tokio::test]
async fn a_lost_binding_keeps_an_established_peer_while_the_link_is_up() {
    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    h.answer_retention();
    h.bind("swp1", Some(endpoint(2, 7))).await;
    h.mgr.note_unnumbered_session_state(
        &swp1_key(2),
        SessionState::OpenConfirm,
        SessionState::Established,
    );
    // Mutation-red: treating a lost binding as an unbind removes the peer.
    h.bind("swp1", None).await;
    assert!(h.mgr.peers.contains_key(&swp1_key(2)));
}

/// A lost binding whose session reached Established unreported is read from
/// the session, and discovery learns that session's address, against which
/// it counts later sources.
/// Mutation-red: reporting any other address from that read fails here.
#[tokio::test]
async fn a_lost_binding_reports_the_established_session_address_to_discovery() {
    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    h.answer_retention();
    h.bind("swp1", Some(endpoint(2, 7))).await;
    h.replace_session(
        &swp1_key(2),
        fake_peer_handle(
            IpAddr::V6(ll(2)),
            SessionState::Established,
            None,
            Arc::new(FakePeerCounters::default()),
        ),
    );
    h.drain();
    h.bind("swp1", None).await;
    assert!(h.mgr.peers.contains_key(&swp1_key(2)), "kept");
    assert_eq!(
        h.drain(),
        [Command::SessionEstablished("swp1".into(), ll(2))]
    );
}

/// ADR-0142: the binding expires under an Established session, which then
/// fails with Graceful Restart. The neighbor keeps redialing its last
/// address, reserved against every other link while BMP collectors are
/// configured, until the stale timer retires the routes; then the peer is
/// removed and the address released.
#[tokio::test(start_paused = true)]
async fn an_unbound_neighbors_address_is_reserved_until_its_gr_routes_retire() {
    let mut h = harness_with(
        &["swp1", "swp2"],
        &[("swp1", 7, true), ("swp2", 8, true)],
        "",
        BMP_COLLECTOR,
        None,
    );
    let retention = h.answer_retention();
    h.bind("swp1", Some(endpoint(2, 7))).await;
    let key = swp1_key(2);
    h.mgr
        .note_unnumbered_session_state(&key, SessionState::OpenConfirm, SessionState::Established);
    h.bind("swp1", None).await;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(120);
    *retention.lock().unwrap() = PeerRetention {
        stale_routes: 3,
        next_deadline: Some(deadline),
    };
    h.mgr.note_unnumbered_session_idle(&key);
    h.reconcile().await;
    // Mutation-red: releasing without reading the retention removes it here.
    assert_eq!(
        h.peers_at(ll(2)),
        std::slice::from_ref(&key),
        "reserved while retained"
    );
    assert_eq!(
        h.mgr.unnumbered_retry_at(),
        Some(deadline),
        "checked again at the RIB's timer"
    );
    let swp2 = PeerKey::new(IpAddr::V6(ll(2)), Some("swp2".into()), None);
    h.bind("swp2", Some(endpoint(2, 8))).await;
    assert_eq!(
        h.peers_at(ll(2)),
        std::slice::from_ref(&key),
        "another link is refused"
    );

    // The stale timer sweeps the routes.
    tokio::time::sleep_until(deadline).await;
    *retention.lock().unwrap() = PeerRetention {
        stale_routes: 0,
        next_deadline: None,
    };
    h.mgr.unnumbered_retry_due();
    h.reconcile().await;
    h.reconcile().await;
    // Mutation-red: keeping every unbound peer leaves swp1 holding it.
    assert_eq!(h.peers_at(ll(2)), [swp2], "released, then admitted on swp2");
}

/// The session establishes and fails with GR after the retention check but
/// before the conditional shutdown, which then succeeds on a down session.
/// The retention that failure left keeps the stopped peer, and its address.
async fn retention_left_after_the_check() -> (
    Harness,
    Arc<std::sync::Mutex<PeerRetention>>,
    tokio::time::Instant,
) {
    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    let retention = h.answer_retention();
    h.bind("swp1", Some(endpoint(2, 7))).await;
    let key = swp1_key(2);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(120);
    let (tx, mut rx) = mpsc::channel::<PeerCommand>(8);
    let flip = Arc::clone(&retention);
    let task = tokio::spawn(async move {
        while let Some(command) = rx.recv().await {
            match command {
                PeerCommand::QueryState { reply } => {
                    let _ = reply.send(policy_test_peer_state(
                        IpAddr::V6(ll(2)),
                        SessionState::Active,
                    ));
                }
                PeerCommand::ShutdownUnlessConnected { reply, .. } => {
                    *flip.lock().unwrap() = PeerRetention {
                        stale_routes: 3,
                        next_deadline: Some(deadline),
                    };
                    let _ = reply.send(Ok(true));
                    break;
                }
                _ => {}
            }
        }
        Ok(())
    });
    h.replace_session(&key, PeerHandle::from_parts(tx, task));

    // Mutation-red: deciding on the first query alone purges that retention.
    h.bind("swp1", None).await;
    assert_eq!(
        h.peers_at(ll(2)),
        std::slice::from_ref(&key),
        "kept, stopped"
    );
    assert_eq!(h.mgr.unnumbered_retry_at(), Some(deadline));
    (h, retention, deadline)
}

#[tokio::test(start_paused = true)]
async fn retention_left_after_the_check_keeps_the_stopped_peer_until_it_retires() {
    let (mut h, retention, deadline) = retention_left_after_the_check().await;
    tokio::time::sleep_until(deadline).await;
    *retention.lock().unwrap() = PeerRetention {
        stale_routes: 0,
        next_deadline: None,
    };
    h.mgr.unnumbered_retry_due();
    h.reconcile().await;
    assert_eq!(h.peers_at(ll(2)), []);
}

/// A binding that returns to the stopped peer's address replaces it with a
/// live session instead of keeping the stopped one.
#[tokio::test(start_paused = true)]
async fn a_returning_binding_replaces_a_stopped_retained_peer() {
    let (mut h, _retention, _) = retention_left_after_the_check().await;
    // Mutation-red: keeping the same endpoint leaves the stopped session.
    h.bind("swp1", Some(endpoint(2, 7))).await;
    assert_eq!(h.peers_at(ll(2)), [swp1_key(2)]);
    assert!(matches!(
        h.mgr.peers[&swp1_key(2)]
            .handle()
            .query_state_outcome(Duration::from_secs(1))
            .await,
        rustbgpd_transport::StateQueryOutcome::State(_)
    ));
}

/// An inbound reconnect installs a new session for the stopped peer before
/// the RA binding returns: the stop no longer describes the peer, so neither
/// a reconcile nor the returning binding ends that session.
#[tokio::test(start_paused = true)]
async fn an_inbound_reconnect_clears_the_stop_of_a_retained_peer() {
    let (mut h, retention, _) = retention_left_after_the_check().await;
    *retention.lock().unwrap() = PeerRetention {
        stale_routes: 0,
        next_deadline: None,
    };
    let counters = Arc::new(FakePeerCounters::default());
    h.replace_session(
        &swp1_key(2),
        fake_peer_handle(
            IpAddr::V6(ll(2)),
            SessionState::Established,
            None,
            Arc::clone(&counters),
        ),
    );
    // Mutation-red: a mark kept across the new session deletes it here,
    // or at the returning binding.
    h.mgr.unnumbered_retry_due();
    h.reconcile().await;
    h.bind("swp1", Some(endpoint(2, 7))).await;
    assert_eq!(h.peers_at(ll(2)), [swp1_key(2)]);
    assert_eq!(counters.shutdown.load(Ordering::SeqCst), 0);
    assert_eq!(counters.stop.load(Ordering::SeqCst), 0);
}

/// A release's conditional shutdown goes unanswered, then runs after the
/// session established and failed with GR. The settled exit leaves no
/// binding, so the stopped peer waits on that retention like any other.
#[tokio::test(start_paused = true)]
async fn a_late_release_shutdown_after_a_gr_teardown_keeps_the_retention() {
    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    let retention = h.answer_retention();
    h.bind("swp1", Some(endpoint(2, 7))).await;
    let key = swp1_key(2);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(120);
    let (release, released) = oneshot::channel::<()>();
    let (exited_tx, exited) = oneshot::channel::<()>();
    let (tx, mut rx) = mpsc::channel::<PeerCommand>(8);
    let flip = Arc::clone(&retention);
    let task = tokio::spawn(async move {
        let mut released = Some(released);
        while let Some(command) = rx.recv().await {
            match command {
                PeerCommand::QueryState { reply } => {
                    let _ = reply.send(policy_test_peer_state(
                        IpAddr::V6(ll(2)),
                        SessionState::Active,
                    ));
                }
                PeerCommand::ShutdownUnlessConnected { reply, .. } => {
                    if let Some(released) = released.take() {
                        let _ = released.await;
                    }
                    *flip.lock().unwrap() = PeerRetention {
                        stale_routes: 3,
                        next_deadline: Some(deadline),
                    };
                    let _ = reply.send(Ok(true));
                    break;
                }
                _ => {}
            }
        }
        drop(rx);
        let _ = exited_tx.send(());
        Ok(())
    });
    h.replace_session(&key, PeerHandle::from_parts(tx, task));

    h.bind("swp1", None).await;
    assert_eq!(h.peers_at(ll(2)), std::slice::from_ref(&key), "unanswered");
    release.send(()).unwrap();
    exited.await.unwrap();

    // Mutation-red: deleting the settled exit purges the new retention.
    h.mgr.unnumbered_retry_due();
    h.reconcile().await;
    assert_eq!(h.peers_at(ll(2)), std::slice::from_ref(&key), "retained");
    assert_eq!(h.mgr.unnumbered_retry_at(), Some(deadline));

    tokio::time::sleep_until(deadline).await;
    *retention.lock().unwrap() = PeerRetention {
        stale_routes: 0,
        next_deadline: None,
    };
    h.mgr.unnumbered_retry_due();
    h.reconcile().await;
    assert_eq!(h.peers_at(ll(2)), []);
}

/// An inbound connection learned without an RA is mid-handshake when a
/// reconcile runs for another port: the router is live, so it is kept.
#[tokio::test(start_paused = true)]
async fn an_inbound_handshake_without_an_ra_is_not_released() {
    let mut h = harness(&["swp1", "swp2"], &[("swp1", 7, true), ("swp2", 8, true)]);
    h.answer_retention();
    let _client = inbound(&mut h, 2, 7).await;
    let key = swp1_key(2);
    assert_eq!(h.peers_at(ll(2)), std::slice::from_ref(&key));
    let counters = Arc::new(FakePeerCounters::default());
    h.replace_session(
        &key,
        fake_peer_handle(
            IpAddr::V6(ll(2)),
            SessionState::OpenConfirm,
            None,
            Arc::clone(&counters),
        ),
    );
    h.mgr.peers.get_mut(&key).unwrap().pending_inbound = None;

    // Mutation-red: treating any state short of Established as down shuts
    // the handshake down.
    h.bind("swp2", Some(endpoint(5, 8))).await;
    h.mgr.unnumbered_retry_due();
    h.reconcile().await;
    assert_eq!(h.peers_at(ll(2)), std::slice::from_ref(&key));
    assert_eq!(counters.shutdown.load(Ordering::SeqCst), 0);
}

/// The session starts a handshake while the release waits on the RIB's
/// retention reply. The release's shutdown is decided by the session in its
/// own turn, so the now-connected session is kept.
#[tokio::test(start_paused = true)]
async fn a_handshake_that_starts_during_the_retention_query_is_kept() {
    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    let key = swp1_key(2);

    // The RIB answers the first retention query only once released.
    let (asked_tx, asked) = oneshot::channel::<()>();
    let (answer, answered) = oneshot::channel::<()>();
    let (_tx, rx) = mpsc::channel(1);
    let mut rib_rx = std::mem::replace(&mut h.rib_rx, rx);
    tokio::spawn(async move {
        let (mut asked_tx, mut answered) = (Some(asked_tx), Some(answered));
        while let Some(update) = rib_rx.recv().await {
            if let RibUpdate::QueryPeerRetention { reply, .. } = update {
                if let (Some(asked_tx), Some(answered)) = (asked_tx.take(), answered.take()) {
                    let _ = asked_tx.send(());
                    let _ = answered.await;
                }
                let _ = reply.send(PeerRetention {
                    stale_routes: 0,
                    next_deadline: None,
                });
            }
        }
    });

    let state = Arc::new(std::sync::Mutex::new(SessionState::Active));
    let shut_down = Arc::new(AtomicU32::new(0));
    let (tx, mut rx) = mpsc::channel::<PeerCommand>(8);
    let (session_state, session_shut_down) = (Arc::clone(&state), Arc::clone(&shut_down));
    let task = tokio::spawn(async move {
        while let Some(command) = rx.recv().await {
            let now = *session_state.lock().unwrap();
            let (reply, spared) = match command {
                PeerCommand::QueryState { reply } => {
                    let _ = reply.send(policy_test_peer_state(IpAddr::V6(ll(2)), now));
                    continue;
                }
                PeerCommand::ShutdownUnlessEstablished { reply, .. } => {
                    (reply, now == SessionState::Established)
                }
                PeerCommand::ShutdownUnlessConnected { reply, .. } => (
                    reply,
                    matches!(
                        now,
                        SessionState::OpenSent
                            | SessionState::OpenConfirm
                            | SessionState::Established
                    ),
                ),
                _ => continue,
            };
            let _ = reply.send(Ok(!spared));
            if !spared {
                session_shut_down.fetch_add(1, Ordering::SeqCst);
                break;
            }
        }
        Ok(())
    });
    h.replace_session(&key, PeerHandle::from_parts(tx, task));

    // Mutation-red: the Established-only shutdown closes the handshake.
    let handshake = async {
        asked.await.unwrap();
        *state.lock().unwrap() = SessionState::OpenSent;
        answer.send(()).unwrap();
    };
    tokio::join!(h.bind("swp1", None), handshake);
    assert_eq!(shut_down.load(Ordering::SeqCst), 0, "the handshake is kept");
    assert_eq!(h.peers_at(ll(2)), std::slice::from_ref(&key));

    // The handshake then fails in OpenSent, back to Active, which reports
    // nothing. Mutation-red: with no retry armed the address stays held.
    assert!(h.mgr.unnumbered_retry_at().is_some(), "checked again");
    *state.lock().unwrap() = SessionState::Active;
    h.mgr.unnumbered_retry_due();
    h.reconcile().await;
    assert_eq!(h.peers_at(ll(2)), [], "released after the failed handshake");
}

/// A session found mid-handshake by the release's state read is kept and
/// checked again: a failure in `OpenSent` falls back to Active silently, and
/// the next check releases the address.
#[tokio::test(start_paused = true)]
async fn a_handshake_that_fails_after_the_state_read_releases_the_address() {
    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    h.answer_retention();
    h.bind("swp1", Some(endpoint(2, 7))).await;
    let key = swp1_key(2);
    let state = Arc::new(std::sync::Mutex::new(SessionState::OpenSent));
    let (tx, mut rx) = mpsc::channel::<PeerCommand>(8);
    let session_state = Arc::clone(&state);
    let task = tokio::spawn(async move {
        while let Some(command) = rx.recv().await {
            let now = *session_state.lock().unwrap();
            match command {
                PeerCommand::QueryState { reply } => {
                    let _ = reply.send(policy_test_peer_state(IpAddr::V6(ll(2)), now));
                }
                PeerCommand::ShutdownUnlessConnected { reply, .. } => {
                    let quiet = !matches!(
                        now,
                        SessionState::OpenSent
                            | SessionState::OpenConfirm
                            | SessionState::Established
                    );
                    let _ = reply.send(Ok(quiet));
                    if quiet {
                        break;
                    }
                }
                _ => {}
            }
        }
        Ok(())
    });
    h.replace_session(&key, PeerHandle::from_parts(tx, task));

    h.bind("swp1", None).await;
    assert_eq!(
        h.peers_at(ll(2)),
        std::slice::from_ref(&key),
        "kept mid-handshake"
    );
    // Mutation-red: with no retry armed nothing checks the session again.
    assert!(h.mgr.unnumbered_retry_at().is_some(), "checked again");
    *state.lock().unwrap() = SessionState::Active;
    h.mgr.unnumbered_retry_due();
    h.reconcile().await;
    assert_eq!(h.peers_at(ll(2)), [], "released after the failed handshake");
}

/// A stopped peer kept for its retention has no session task: disable and
/// enable still apply, and a binding that returns carries the state to the
/// peer that replaces it.
#[tokio::test(start_paused = true)]
async fn disable_and_enable_apply_to_a_stopped_retained_peer() {
    let (mut h, _retention, _) = retention_left_after_the_check().await;
    let key = swp1_key(2);
    // Mutation-red: requiring the exited task to answer Stop or Start fails
    // both and leaves the neighbor disabled.
    h.mgr.disable_peer(key.clone(), None).await.unwrap();
    assert!(!h.mgr.peers[&key].enabled);
    h.mgr.enable_peer(key.clone()).await.unwrap();
    assert!(h.mgr.peers[&key].enabled);
    h.mgr.disable_peer(key.clone(), None).await.unwrap();

    h.bind("swp1", Some(endpoint(2, 7))).await;
    assert_eq!(h.peers_at(ll(2)), std::slice::from_ref(&key));
    assert!(
        !h.mgr.peers[&key].enabled,
        "the disable carries to the replacement"
    );
}

/// An all-peers graceful-shutdown clear also clears the intent an unbound
/// neighbor holds for its next peer. Mutation-red: clearing only the managed
/// peers rebinds the neighbor still advertising `GRACEFUL_SHUTDOWN`.
#[tokio::test(start_paused = true)]
async fn an_all_peers_gshut_clear_reaches_an_unbound_neighbors_held_intent() {
    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    h.answer_retention();
    h.bind("swp1", Some(endpoint(2, 7))).await;
    let key = swp1_key(2);
    // The session is not Established, so its outbound refresh may fail; the
    // intent is stored regardless.
    let _ = h.mgr.set_graceful_shutdown(Some(key.clone()), true).await;
    assert!(h.mgr.peers[&key].advertise_graceful_shutdown);
    h.mgr
        .note_unnumbered_session_state(&key, SessionState::OpenConfirm, SessionState::Established);
    h.bind("swp1", None).await;
    h.mgr.note_unnumbered_session_idle(&key);
    h.reconcile().await;
    assert_eq!(
        h.peers_at(ll(2)),
        [],
        "unbound: only the held state remains"
    );

    let _ = h.mgr.set_graceful_shutdown(None, false).await;

    h.bind("swp1", Some(endpoint(2, 7))).await;
    assert!(
        !h.mgr.peers[&key].advertise_graceful_shutdown,
        "the next peer must not restore a cleared intent"
    );
}

/// An all-peers graceful-shutdown set also sets the intent an unbound
/// neighbor holds for its next peer. Mutation-red: setting only the managed
/// peers rebinds the neighbor without `GRACEFUL_SHUTDOWN`.
#[tokio::test(start_paused = true)]
async fn an_all_peers_gshut_set_reaches_an_unbound_neighbors_held_intent() {
    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    h.answer_retention();
    h.bind("swp1", Some(endpoint(2, 7))).await;
    let key = swp1_key(2);
    assert!(!h.mgr.peers[&key].advertise_graceful_shutdown);
    h.mgr
        .note_unnumbered_session_state(&key, SessionState::OpenConfirm, SessionState::Established);
    h.bind("swp1", None).await;
    h.mgr.note_unnumbered_session_idle(&key);
    h.reconcile().await;
    assert_eq!(
        h.peers_at(ll(2)),
        [],
        "unbound: only the held state remains"
    );

    let _ = h.mgr.set_graceful_shutdown(None, true).await;

    h.bind("swp1", Some(endpoint(2, 7))).await;
    assert!(
        h.mgr.peers[&key].advertise_graceful_shutdown,
        "the next peer must take the all-peers set"
    );
}

/// An all-peers graceful-shutdown set also reaches a configured
/// interface-only neighbor that has never bound, and an all-peers clear
/// undoes it. Mutation-red: recording the set only in a retired endpoint's
/// held state binds the neighbor's first peer without `GRACEFUL_SHUTDOWN`.
#[tokio::test(start_paused = true)]
async fn an_all_peers_gshut_set_reaches_a_never_bound_neighbor() {
    let mut h = harness(&["swp1", "swp2"], &[("swp1", 7, true), ("swp2", 8, true)]);
    h.answer_retention();
    let _ = h.mgr.set_graceful_shutdown(None, true).await;

    h.bind("swp1", Some(endpoint(2, 7))).await;
    assert!(
        h.mgr.peers[&swp1_key(2)].advertise_graceful_shutdown,
        "the first peer must take the all-peers set"
    );

    let _ = h.mgr.set_graceful_shutdown(None, false).await;
    h.bind("swp2", Some(endpoint(3, 8))).await;
    let swp2 = h.peers_at(ll(3));
    assert_eq!(swp2.len(), 1, "swp2 bound");
    assert!(
        !h.mgr.peers[&swp2[0]].advertise_graceful_shutdown,
        "the first peer must not take a cleared intent"
    );
}

/// Without retained routes the address is released as soon as the session
/// is down.
#[tokio::test(start_paused = true)]
async fn an_unbound_neighbor_without_retained_routes_is_released_at_once() {
    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    h.answer_retention();
    h.bind("swp1", Some(endpoint(2, 7))).await;
    let key = swp1_key(2);
    h.mgr
        .note_unnumbered_session_state(&key, SessionState::OpenConfirm, SessionState::Established);
    h.bind("swp1", None).await;
    assert_eq!(h.peers_at(ll(2)), std::slice::from_ref(&key));

    h.mgr.note_unnumbered_session_idle(&key);
    h.reconcile().await;
    assert_eq!(h.peers_at(ll(2)), []);
}

/// The bound session inherited its predecessor's registration, as an
/// inbound reconnect does, while that predecessor's restart end is still
/// held for fleet rows after its shutdown was aborted; the new session then
/// failed its handshake with nothing of its own held. The end, the rows and
/// the RIB are real ([`member_with_held_end`]), and the RIB answers for
/// that neighbor. At RA expiry the retention check waits for the end within
/// its round and, running out, retries instead of releasing the binding;
/// once the end lands, the routes it retains keep the binding. Red proof: a
/// query sent without waiting reaches the RIB first, reads no retained
/// route, and the binding is deleted.
///
/// [`member_with_held_end`]: super::dynamic_retention::member_with_held_end
#[tokio::test]
async fn retention_check_waits_for_a_predecessors_held_end() {
    let (member_mgr, rib, rib_task, others, member) =
        super::dynamic_retention::member_with_held_end().await;
    let (registration, predecessor) = member_mgr.retained_dynamic
        [&key(super::dynamic_retention::MEMBER)]
        .retired
        .clone();

    // Only the round's own bound moves the clock from here on.
    tokio::time::pause();
    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    let (_lane, lane) = mpsc::channel(1);
    let mut rib_rx = std::mem::replace(&mut h.rib_rx, lane);
    tokio::spawn(async move {
        while let Some(update) = rib_rx.recv().await {
            if let RibUpdate::QueryPeerRetention { reply, .. } = update {
                let query = RibUpdate::QueryPeerRetention {
                    peer: member,
                    reply,
                };
                if rib.send(query).await.is_err() {
                    break;
                }
            }
        }
    });
    let key = swp1_key(2);
    let (tx, mut rx) = mpsc::channel::<PeerCommand>(8);
    let task = tokio::spawn(async move {
        while let Some(command) = rx.recv().await {
            match command {
                PeerCommand::QueryState { reply } => {
                    let _ = reply.send(policy_test_peer_state(
                        IpAddr::V6(ll(2)),
                        SessionState::Active,
                    ));
                }
                PeerCommand::ShutdownUnlessConnected { reply, .. } => {
                    let _ = reply.send(Ok(true));
                    break;
                }
                _ => {}
            }
        }
        Ok(())
    });
    let session = PeerHandle::from_parts(tx, task);
    session.inherit_rib_registration(&registration, predecessor);
    h.replace_session(&key, session);

    h.bind("swp1", None).await;
    assert_eq!(
        h.peers_at(ll(2)),
        std::slice::from_ref(&key),
        "the binding was released while the predecessor's restart end was held"
    );
    let retry = h
        .mgr
        .unnumbered_retry_at()
        .expect("the unanswered check retries");

    drop(others);
    tokio::time::sleep_until(retry).await;
    h.mgr.unnumbered_retry_due();
    h.reconcile().await;
    assert_eq!(
        h.peers_at(ll(2)),
        std::slice::from_ref(&key),
        "the retained routes keep the binding"
    );
    assert!(
        h.mgr
            .unnumbered_retry_at()
            .is_some_and(|at| at > tokio::time::Instant::now() + Duration::from_secs(60)),
        "checked again at the RIB's restart deadline"
    );
    drop(member_mgr);
    rib_task.abort();
}

#[tokio::test]
async fn confirmed_carrier_loss_removes_the_peer_and_an_invalid_snapshot_does_nothing() {
    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    h.drain();

    // Unknown is never down: a snapshot that cannot be trusted, even one
    // that shows the carrier gone, passes nothing on and removes nothing.
    h.links_changed(snapshot(false, &[("swp1", 7, false)]));
    assert_eq!(h.drain(), [], "nothing replayed from an invalid snapshot");
    h.reconcile().await;
    assert!(h.mgr.peers.contains_key(&swp1_key(2)));

    // Mutation-red: ignoring a confirmed Down keeps the peer and its routes.
    h.links_changed(snapshot(true, &[("swp1", 7, false)]));
    assert_eq!(
        h.drain(),
        [Command::Link(LinkEvent {
            ifindex: 7,
            name: "swp1".into(),
            state: LinkState::Down,
        })]
    );
    h.reconcile().await;
    assert!(
        !h.mgr.peers.contains_key(&swp1_key(2)),
        "carrier loss purges"
    );
    assert_eq!(h.drain(), [Command::SessionFailed("swp1".into())]);

    // The level is passed on once, not per publication.
    h.links_changed(snapshot(true, &[("swp1", 7, false)]));
    assert_eq!(h.drain(), []);

    // Removal of the interface is passed on with its last index.
    h.links_changed(snapshot(true, &[]));
    assert_eq!(
        h.drain(),
        [Command::Link(LinkEvent {
            ifindex: 7,
            name: "swp1".into(),
            state: LinkState::Removed,
        })]
    );
}

/// Without BMP, two links that discover one address each bind their own
/// neighbor: the RIB keys each by its own identity.
#[tokio::test]
async fn two_links_discovering_one_address_admit_both_without_bmp() {
    let mut h = harness(&["swp1", "swp2"], &[("swp1", 7, true), ("swp2", 8, true)]);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    h.bind("swp2", Some(endpoint(2, 8))).await;
    let swp2 = PeerKey::new(IpAddr::V6(ll(2)), Some("swp2".into()), None);
    assert_eq!(h.peers_at(ll(2)), [swp1_key(2), swp2.clone()]);

    // Carrier loss on one link removes only that neighbor's peer.
    h.links_changed(snapshot(true, &[("swp1", 7, false), ("swp2", 8, true)]));
    h.reconcile().await;
    assert_eq!(h.peers_at(ll(2)), [swp2]);
}

/// While BMP collectors are configured, a collector could not tell two
/// sessions at one address apart: exactly one link is admitted.
#[tokio::test]
async fn two_links_discovering_one_address_admit_exactly_one_while_bmp_monitors() {
    let mut h = harness_with(
        &["swp1", "swp2"],
        &[("swp1", 7, true), ("swp2", 8, true)],
        "",
        BMP_COLLECTOR,
        None,
    );
    h.mgr
        .handle_discovery_event(DiscoveryEvent::BindingChanged {
            port: port_of(&h.mgr, "swp1"),
            interface: "swp1".into(),
            previous: None,
            current: Some(endpoint(2, 7)),
        });
    h.mgr
        .handle_discovery_event(DiscoveryEvent::BindingChanged {
            port: port_of(&h.mgr, "swp2"),
            interface: "swp2".into(),
            previous: None,
            current: Some(endpoint(2, 8)),
        });
    h.reconcile().await;
    // Mutation-red: removing the admission check admits both.
    assert_eq!(h.peers_at(ll(2)), [swp1_key(2)]);
    // The refused neighbor reports why as its last error, which
    // `rbgp neighbor` and `rbgp doctor` show.
    let refused = h.mgr.unbound_interface_only_infos();
    assert_eq!(refused.len(), 1);
    assert!(
        refused[0]
            .last_error
            .starts_with("bmp_identity_conflict: learned address fe80::2 refused"),
        "{}",
        refused[0].last_error
    );

    // No sticky refusal: once the admitted link loses carrier, the other is
    // admitted.
    h.links_changed(snapshot(true, &[("swp1", 7, false), ("swp2", 8, true)]));
    h.reconcile().await;
    assert_eq!(
        h.peers_at(ll(2)),
        [PeerKey::new(IpAddr::V6(ll(2)), Some("swp2".into()), None)]
    );
}

/// Without BMP, a static neighbor and an interface-only neighbor on other
/// interfaces may share an address in either order.
#[tokio::test]
async fn learned_and_static_neighbors_share_an_address_without_bmp() {
    let mut h = harness(&["swp1", "swp2"], &[("swp1", 7, true), ("swp2", 8, true)]);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    let mut static_peer = make_config(IpAddr::V6(ll(2)), 65002);
    static_peer.interface = Some("eth9".into());
    static_peer.scope_id = Some(9);
    h.mgr.add_peer(static_peer).await.unwrap();
    assert_eq!(
        h.peers_at(ll(2)),
        [
            PeerKey::new(IpAddr::V6(ll(2)), Some("eth9".into()), None),
            swp1_key(2)
        ]
    );

    let mut static_peer = make_config(IpAddr::V6(ll(5)), 65002);
    static_peer.interface = Some("eth9".into());
    static_peer.scope_id = Some(9);
    h.mgr.add_peer(static_peer).await.unwrap();
    h.bind("swp2", Some(endpoint(5, 8))).await;
    assert_eq!(
        h.peers_at(ll(5)),
        [
            PeerKey::new(IpAddr::V6(ll(5)), Some("eth9".into()), None),
            PeerKey::new(IpAddr::V6(ll(5)), Some("swp2".into()), None)
        ]
    );
}

/// A static link-local neighbor with BFD (keyed by the bare address).
const STATIC_BFD_NEIGHBOR: &str = "[[bfd_profiles]]\nname = \"fast\"\n\
    [[neighbors]]\naddress = \"fe80::2\"\ninterface = \"eth9\"\nremote_asn = 65002\n\
    bfd = { profile = \"fast\" }\n";

/// Whatever BMP does, a neighbor whose BFD session is keyed by its bare
/// address cannot share it: an interface-only neighbor learning that
/// address is refused, with no retry storm, as is the static neighbor
/// added at runtime beside a learned one.
#[tokio::test]
async fn a_shared_address_refuses_an_address_keyed_feature_without_bmp() {
    let mut h = harness_with(
        &["swp1"],
        &[("swp1", 7, true)],
        "",
        STATIC_BFD_NEIGHBOR,
        None,
    );
    h.bind("swp1", Some(endpoint(2, 7))).await;
    assert_eq!(h.peers_at(ll(2)), [], "the learned address is refused");
    assert!(
        h.mgr.unnumbered_retry_at().is_none(),
        "a refusal is not retried"
    );

    let mut h = harness_with(
        &["swp1"],
        &[("swp1", 7, true)],
        "",
        STATIC_BFD_NEIGHBOR,
        None,
    );
    h.bind("swp1", Some(endpoint(3, 7))).await;
    let mut static_peer = make_config(IpAddr::V6(ll(3)), 65002);
    static_peer.interface = Some("eth9".into());
    static_peer.scope_id = Some(9);
    // Move the configured BFD neighbor to the learned fe80::3, as a
    // runtime add would record it.
    h.mgr
        .current_config
        .neighbors
        .iter_mut()
        .find(|neighbor| neighbor.interface.as_deref() == Some("eth9"))
        .unwrap()
        .address = ll(3).to_string();
    let error = h.mgr.add_peer(static_peer).await.unwrap_err();
    assert!(error.to_string().contains("BFD"), "{error}");
    assert_eq!(h.peers_at(ll(3)), [swp1_key(3)]);
}

/// A static link-local neighbor without BFD, and the BFD profile a reload
/// may attach to it.
const STATIC_PLAIN_NEIGHBOR: &str = "[[bfd_profiles]]\nname = \"fast\"\n\
    [[neighbors]]\naddress = \"fe80::2\"\ninterface = \"eth9\"\nremote_asn = 65002\n";

/// The static `fe80::2%eth9` record in `config`.
fn eth9_record(config: &mut crate::config::Config) -> &mut crate::config::Neighbor {
    config
        .neighbors
        .iter_mut()
        .find(|neighbor| neighbor.interface.as_deref() == Some("eth9"))
        .unwrap()
}

/// A reload that would enable BFD on a static neighbor already sharing a
/// learned address is refused before any effect: the live pair would leave
/// BFD unable to select a unique peer.
#[tokio::test]
async fn a_reload_enabling_bfd_on_a_shared_address_is_refused_with_no_effect() {
    let mut h = harness_with(
        &["swp1"],
        &[("swp1", 7, true)],
        "",
        STATIC_PLAIN_NEIGHBOR,
        None,
    );
    let mut static_peer = make_config(IpAddr::V6(ll(2)), 65002);
    static_peer.interface = Some("eth9".into());
    static_peer.scope_id = Some(9);
    h.mgr.add_peer(static_peer).await.unwrap();
    h.bind("swp1", Some(endpoint(2, 7))).await;
    assert_eq!(h.peers_at(ll(2)).len(), 2, "the pair shares fe80::2");

    let before = h.mgr.current_config.clone();
    let mut candidate = before.clone();
    eth9_record(&mut candidate).bfd = Some(crate::config::BfdConfig {
        profile: "fast".into(),
        enabled: true,
        strict: false,
        multihop: false,
    });
    let outcome = Box::pin(h.mgr.apply_reload_generation(
        candidate,
        Vec::new(),
        crate::config::PreparedDatasetGeneration::default(),
    ))
    .await;
    // Mutation-red: without the live check the generation applies.
    let ReloadGenerationOutcome::RejectedNoEffect(error) = outcome else {
        panic!("expected a refusal with no effect: {outcome:?}");
    };
    assert!(error.contains("BFD"), "{error}");
    assert_eq!(h.mgr.current_config, before, "nothing changed");
    assert_eq!(h.peers_at(ll(2)).len(), 2);
}

/// Every reload route runs the preflight, the sequential one included, so a
/// change giving neighbors that share a link-local address a feature keyed by
/// the bare address is refused before the route's first effect: TCP MD5 on a
/// static neighbor already beside a learned one, or a static neighbor with
/// BFD added beside it.
#[tokio::test]
async fn the_route_preflight_refuses_an_address_keyed_feature_on_a_shared_address() {
    let mut h = harness_with(
        &["swp1"],
        &[("swp1", 7, true)],
        "",
        STATIC_PLAIN_NEIGHBOR,
        None,
    );
    let mut static_peer = make_config(IpAddr::V6(ll(2)), 65002);
    static_peer.interface = Some("eth9".into());
    static_peer.scope_id = Some(9);
    h.mgr.add_peer(static_peer).await.unwrap();
    h.bind("swp1", Some(endpoint(2, 7))).await;
    assert_eq!(h.peers_at(ll(2)).len(), 2, "the pair shares fe80::2");

    let mut md5 = h.mgr.current_config.clone();
    eth9_record(&mut md5).md5_password = Some("secret".into());
    let mut bfd = h.mgr.current_config.clone();
    bfd.neighbors.push(
        toml::from_str::<crate::config::Neighbor>(
            "address = \"fe80::2\"\ninterface = \"lo\"\nremote_asn = 65003\n\
             bfd = { profile = \"fast\" }\n",
        )
        .unwrap(),
    );
    for (feature, candidate) in [("MD5", md5), ("BFD", bfd)] {
        let route = Arc::new(());
        // Mutation-red: grouping only the live endpoints passes the BFD add,
        // whose static neighbor is not yet in the table.
        let error = h
            .mgr
            .preflight_reload_generation(&candidate, Arc::downgrade(&route))
            .unwrap_err();
        assert!(error.contains(feature), "{feature}: {error}");
        assert_eq!(h.peers_at(ll(2)).len(), 2, "{feature}");
    }
}

/// A learned address refused for a static neighbor's BFD binds once a
/// reload removes that BFD: the configuration swap rechecks refused ports.
#[tokio::test]
async fn removing_bfd_by_reload_admits_a_refused_learned_address() {
    let mut h = harness_with(
        &["swp1"],
        &[("swp1", 7, true)],
        "",
        STATIC_BFD_NEIGHBOR,
        None,
    );
    h.bind("swp1", Some(endpoint(2, 7))).await;
    assert_eq!(h.peers_at(ll(2)), [], "refused while eth9 runs BFD");

    let mut candidate = h.mgr.current_config.clone();
    eth9_record(&mut candidate).bfd = None;
    h.mgr.replace_current_config(candidate);
    // Mutation-red: without the recheck no reconcile is due and the port
    // stays unbound, since unchanged RAs raise no new binding.
    h.reconcile().await;
    assert_eq!(h.peers_at(ll(2)), [swp1_key(2)]);
}

/// Two BMP collectors, both set to exclude identity conflicts.
const BMP_EXCLUDING_COLLECTORS: &str = "[bmp]\n\
    [[bmp.collectors]]\naddress = \"127.0.0.1:11019\"\non_identity_conflict = \"exclude\"\n\
    [[bmp.collectors]]\naddress = \"127.0.0.1:11020\"\non_identity_conflict = \"exclude\"\n";

/// When every collector excludes identity conflicts, the second link to
/// learn an address establishes with its session left out of BMP, and the
/// first keeps its monitoring. The exclusion is reported in neighbor state
/// and metrics, survives the first link losing and regaining carrier, and ends with
/// the excluded neighbor's peer.
#[tokio::test]
async fn a_shared_learned_address_is_excluded_from_bmp_when_every_collector_excludes() {
    let mut h = harness_with(
        &["swp1", "swp2"],
        &[("swp1", 7, true), ("swp2", 8, true)],
        "",
        BMP_EXCLUDING_COLLECTORS,
        None,
    );
    let (bmp_tx, _bmp_rx) = mpsc::channel(8);
    h.mgr.bmp_tx = Some(bmp_tx);
    let swp2 = PeerKey::new(IpAddr::V6(ll(2)), Some("swp2".into()), None);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    h.bind("swp2", Some(endpoint(2, 8))).await;
    assert_eq!(h.peers_at(ll(2)), [swp1_key(2), swp2.clone()]);

    assert!(
        h.mgr.session_bmp_tx(&swp1_key(2)).is_some(),
        "first link monitored"
    );
    assert!(
        h.mgr.session_bmp_tx(&swp2).is_none(),
        "second link excluded"
    );
    assert!(
        !h.mgr
            .get_peer_info(&swp1_key(2))
            .await
            .unwrap()
            .bmp_identity_excluded
    );
    assert!(
        h.mgr
            .get_peer_info(&swp2)
            .await
            .unwrap()
            .bmp_identity_excluded
    );
    assert!(
        h.mgr
            .list_peers()
            .await
            .iter()
            .any(|info| info.interface.as_deref() == Some("swp2") && info.bmp_identity_excluded)
    );
    assert_eq!(
        bmp_identity_conflict_metric(&h.mgr.metrics, "excluded"),
        Some(1.0)
    );
    assert_eq!(
        bmp_identity_conflict_metric(&h.mgr.metrics, "refused"),
        Some(0.0)
    );
    assert_eq!(
        process_global_metric(&h.mgr.metrics, "bgp_bmp_identity_excluded_neighbors"),
        Some(1.0)
    );

    // An excluded neighbor is not a monitored holder: carrier loss and
    // recovery of the first link readmits it with its monitoring.
    h.links_changed(snapshot(true, &[("swp1", 7, false), ("swp2", 8, true)]));
    h.reconcile().await;
    h.links_changed(snapshot(true, &[("swp1", 7, true), ("swp2", 8, true)]));
    h.bind("swp1", Some(endpoint(2, 7))).await;
    assert!(h.mgr.session_bmp_tx(&swp1_key(2)).is_some());
    assert!(h.mgr.session_bmp_tx(&swp2).is_none());

    // The exclusion ends with the excluded neighbor's peer.
    h.links_changed(snapshot(true, &[("swp1", 7, true), ("swp2", 8, false)]));
    h.reconcile().await;
    assert_eq!(h.peers_at(ll(2)), [swp1_key(2)]);
    assert!(h.mgr.bmp_excluded.is_empty());
    assert_eq!(
        process_global_metric(&h.mgr.metrics, "bgp_bmp_identity_excluded_neighbors"),
        Some(0.0)
    );
}

/// Collector modes combine strictly: one refusing collector refuses the
/// conflict even when another excludes.
#[tokio::test]
async fn one_refusing_collector_refuses_a_shared_learned_address() {
    let mixed = "[bmp]\n\
        [[bmp.collectors]]\naddress = \"127.0.0.1:11019\"\non_identity_conflict = \"exclude\"\n\
        [[bmp.collectors]]\naddress = \"127.0.0.1:11020\"\n";
    let mut h = harness_with(
        &["swp1", "swp2"],
        &[("swp1", 7, true), ("swp2", 8, true)],
        "",
        mixed,
        None,
    );
    h.bind("swp1", Some(endpoint(2, 7))).await;
    h.bind("swp2", Some(endpoint(2, 8))).await;
    assert_eq!(h.peers_at(ll(2)), [swp1_key(2)]);
    assert_eq!(
        bmp_identity_conflict_metric(&h.mgr.metrics, "refused"),
        Some(1.0)
    );
    assert!(h.mgr.bmp_excluded.is_empty());
}

/// A static neighbor added at runtime at a learned address follows the
/// same rule: excluded when every collector excludes.
#[tokio::test]
async fn a_static_neighbor_at_a_learned_address_is_excluded_when_every_collector_excludes() {
    let mut h = harness_with(
        &["swp1"],
        &[("swp1", 7, true)],
        "",
        BMP_EXCLUDING_COLLECTORS,
        None,
    );
    h.bind("swp1", Some(endpoint(2, 7))).await;
    let mut static_peer = make_config(IpAddr::V6(ll(2)), 65002);
    static_peer.interface = Some("eth9".into());
    static_peer.scope_id = Some(9);
    h.mgr.add_peer(static_peer).await.unwrap();
    let eth9 = PeerKey::new(IpAddr::V6(ll(2)), Some("eth9".into()), None);
    assert!(h.mgr.bmp_excluded.contains(&eth9));
    assert!(!h.mgr.bmp_excluded.contains(&swp1_key(2)));
}

/// The session of a removed interface-only neighbor ends only after the
/// commit, so it still counts when the same change makes a collector refuse.
#[tokio::test]
async fn a_removed_interface_only_neighbor_still_blocks_a_refusing_collector() {
    let mut h = harness_with(
        &["swp1"],
        &[("swp1", 7, true)],
        "",
        &format!("{BMP_EXCLUDING_COLLECTORS}{STATIC_PLAIN_NEIGHBOR}"),
        None,
    );
    let mut static_peer = make_config(IpAddr::V6(ll(2)), 65002);
    static_peer.interface = Some("eth9".into());
    static_peer.scope_id = Some(9);
    h.mgr.add_peer(static_peer).await.unwrap();
    h.bind("swp1", Some(endpoint(2, 7))).await;
    assert_eq!(h.peers_at(ll(2)).len(), 2);
    let mut candidate = h.mgr.current_config.clone();
    for collector in &mut candidate.bmp.as_mut().unwrap().collectors {
        collector.on_identity_conflict = crate::config::BmpIdentityConflict::Refuse;
    }
    candidate.neighbors = vec![eth9_record(&mut candidate).clone()].into();
    let error = h
        .mgr
        .validate_live_shared_addresses(&candidate)
        .unwrap_err();
    assert!(error.contains("bmp_identity_conflict"), "{error}");
}

#[tokio::test]
async fn learned_and_static_admission_refuse_each_other_while_bmp_monitors() {
    let mut h = harness_with(
        &["swp1", "swp2"],
        &[("swp1", 7, true), ("swp2", 8, true)],
        "",
        BMP_COLLECTOR,
        None,
    );
    h.bind("swp1", Some(endpoint(2, 7))).await;

    // Static admission against a bound learned address.
    let mut static_peer = make_config(IpAddr::V6(ll(2)), 65002);
    static_peer.interface = Some("eth9".into());
    static_peer.scope_id = Some(9);
    let error = h.mgr.add_peer(static_peer).await.unwrap_err();
    assert!(
        error.to_string().contains("bmp_identity_conflict"),
        "{error}"
    );

    // Learned admission against a static neighbor's address.
    let mut static_peer = make_config(IpAddr::V6(ll(5)), 65002);
    static_peer.interface = Some("eth9".into());
    static_peer.scope_id = Some(9);
    h.mgr.add_peer(static_peer).await.unwrap();
    h.bind("swp2", Some(endpoint(5, 8))).await;
    assert_eq!(
        h.peers_at(ll(5)),
        [PeerKey::new(IpAddr::V6(ll(5)), Some("eth9".into()), None)]
    );
}

#[tokio::test]
async fn operator_deletion_of_a_discovery_owned_peer_is_refused() {
    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    // Mutation-red: without the ownership check the RPC deletes the peer and
    // discovery stays bound to nothing.
    let Err(error) = h.mgr.delete_peer_runtime(swp1_key(2), true).await else {
        panic!("deletion of a discovery-owned peer must be refused");
    };
    assert!(
        matches!(
            error,
            rustbgpd_api::peer_types::PeerLifecycleError::Precondition(_)
        ),
        "{error}"
    );
    assert!(
        error.to_string().contains("by its interface") && error.to_string().contains("swp1"),
        "names the interface selector: {error}"
    );
    assert!(h.mgr.peers.contains_key(&swp1_key(2)));
}

#[tokio::test]
async fn a_bound_peer_already_gone_is_cleared_on_reconcile() {
    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    // The peer leaves the table without discovery's reconcile.
    h.mgr.delete_peer(swp1_key(2), false).await.unwrap();
    // Mutation-red: treating NotFound as a failed removal keeps `bound` set
    // and the new address is never admitted.
    h.bind("swp1", Some(endpoint(3, 7))).await;
    assert!(h.mgr.peers.contains_key(&swp1_key(3)));
}

#[tokio::test]
async fn an_external_peers_identity_series_shows_the_open_asn() {
    let mut mgr = test_peer_manager();
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let peer = key(addr);
    insert_test_managed_peer_with_asn(
        &mut mgr,
        addr,
        0,
        fake_peer_handle(
            addr,
            SessionState::OpenSent,
            None,
            Arc::new(FakePeerCounters::default()),
        ),
        false,
    );
    mgr.peers
        .get_mut(&peer)
        .unwrap()
        .transport_config
        .peer
        .remote_asn_external = true;
    mgr.publish_peer_info_metric(&peer);
    let session_id = mgr.peers[&peer].session_id();
    mgr.handle_session_notification(SessionNotification::OpenReceived {
        session_id,
        role: rustbgpd_transport::SessionRole::Primary,
        peer_addr: addr,
        remote_router_id: Ipv4Addr::new(10, 0, 0, 2),
        peer_asn: 65002,
        graceful_restart: false,
    })
    .await;

    // Mutation-red: learning only for dynamic peers leaves the label at 0.
    let label = mgr
        .metrics
        .registry()
        .gather()
        .into_iter()
        .find(|family| family.name() == "bgp_peer_info")
        .and_then(|family| {
            family.get_metric().iter().find_map(|metric| {
                let labels = metric.get_label();
                labels
                    .iter()
                    .any(|l| l.name() == "peer" && l.value() == "10.0.0.2")
                    .then(|| {
                        labels
                            .iter()
                            .find(|l| l.name() == "remote_asn")
                            .map(|l| l.value().to_string())
                    })
                    .flatten()
            })
        });
    assert_eq!(label.as_deref(), Some("65002"));
    // The configured mode is untouched: any other ASN still matches.
    let transport = &mgr.peers[&peer].transport_config.peer;
    assert!(transport.remote_asn_external);
    assert_eq!(transport.remote_asn, 0);
}

/// The lossy `StateChanged` stream may drop Established→Idle. The lossless
/// `BackToIdle` notification still releases discovery, so the port converges
/// on the new address.
#[tokio::test]
async fn a_dropped_established_to_idle_transition_still_converges() {
    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    h.mgr.note_unnumbered_session_state(
        &swp1_key(2),
        SessionState::OpenConfirm,
        SessionState::Established,
    );
    h.drain();
    // Established -> Idle is never delivered; only BackToIdle arrives.
    let session_id = h.mgr.peers[&swp1_key(2)].session_id();
    h.mgr
        .handle_session_notification(SessionNotification::BackToIdle {
            session_id,
            role: rustbgpd_transport::SessionRole::Primary,
            peer_addr: IpAddr::V6(ll(2)),
        })
        .await;
    // Mutation-red: without the BackToIdle hook discovery stays frozen and
    // the bound session counts as Established forever.
    assert_eq!(h.drain(), [Command::SessionFailed("swp1".into())]);
    h.bind("swp1", Some(endpoint(3, 7))).await;
    assert!(h.mgr.peers.contains_key(&swp1_key(3)));
    assert!(!h.mgr.peers.contains_key(&swp1_key(2)));
}

/// A dropped Idle→Established transition leaves the port believing the
/// session is down. Reconciliation reads the session's state before
/// replacing it, so a healthy session is never displaced.
#[tokio::test]
async fn a_dropped_transition_to_established_never_displaces_the_session() {
    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    h.drain();
    // The bound session is Established, but no transition said so.
    h.replace_session(
        &swp1_key(2),
        fake_peer_handle(
            IpAddr::V6(ll(2)),
            SessionState::Established,
            None,
            Arc::new(FakePeerCounters::default()),
        ),
    );
    // Mutation-red: trusting the edge-event flag alone replaces it.
    h.bind("swp1", Some(endpoint(3, 7))).await;
    assert!(h.mgr.peers.contains_key(&swp1_key(2)), "kept");
    assert!(!h.mgr.peers.contains_key(&swp1_key(3)));
    assert_eq!(
        h.drain(),
        [Command::SessionEstablished("swp1".into(), ll(2))]
    );
}

/// A bound session that does not answer its state query is kept, nothing is
/// claimed to discovery, and reconciliation is retried.
#[tokio::test(start_paused = true)]
async fn an_unanswered_state_query_keeps_the_session_and_retries() {
    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    h.drain();
    // A session task that never answers.
    let (commands, _held) = mpsc::channel(8);
    let silent = PeerHandle::from_parts(commands, tokio::spawn(async { Ok(()) }));
    h.replace_session(&swp1_key(2), silent);

    h.bind("swp1", Some(endpoint(3, 7))).await;
    assert!(h.mgr.peers.contains_key(&swp1_key(2)), "kept on doubt");
    assert!(!h.mgr.peers.contains_key(&swp1_key(3)));
    // Mutation-red: asserting Established to discovery on a timeout freezes
    // the binding until the next BackToIdle, and no retry is armed.
    assert_eq!(h.drain(), []);
    assert!(h.mgr.unnumbered_retry_at().is_some(), "retry armed");
    h.mgr.unnumbered_retry_due();
    assert!(h.mgr.unnumbered_reconcile_due());
}

/// A peer-group edit that changes an interface-only neighbor's session
/// settings is detected for it, so the owner rebinds it.
#[test]
fn a_group_session_edit_is_detected_for_its_interface_only_neighbor() {
    let config = |hold: u16| -> crate::config::Config {
        toml::from_str(&format!(
            "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n\
             [global.telemetry]\nlog_format = \"json\"\n\
             [peer_groups.fabric]\nhold_time = {hold}\n\
             [peer_groups.other]\nhold_time = 90\n\
             [[neighbors]]\ninterface = \"swp1\"\nremote_asn = \"external\"\npeer_group = \"fabric\"\n"
        ))
        .unwrap()
    };
    let (old, new) = (config(9), config(30));
    // Mutation-red: comparing only the neighbor records misses the edit.
    assert_eq!(
        crate::config::interface_only_session_changes(&old, &new),
        ["swp1"]
    );
    assert!(crate::config::diff_config(&old, &new).interface_only_neighbors_changed);
    // Group-inherited settings the manager owns, outside the transport
    // config. Mutation-red: comparing the transport config alone misses both.
    let with_group = |group: &str| {
        let mut config = old.clone();
        config.peer_groups.insert(
            "fabric".to_string(),
            toml::from_str::<crate::config::PeerGroupConfig>(group).unwrap(),
        );
        config
    };
    for (before, after) in [
        ("hold_time = 9", "hold_time = 9\nadmin_down = true"),
        (
            "hold_time = 9\nmax_prefixes = 10",
            "hold_time = 9\nmax_prefixes = 10\nmax_prefix_restart_seconds = 60",
        ),
    ] {
        assert_eq!(
            crate::config::interface_only_session_changes(&with_group(before), &with_group(after)),
            ["swp1"],
            "{after}"
        );
    }
    let mut unrelated: crate::config::Config = old.clone();
    unrelated.peer_groups.get_mut("other").unwrap().hold_time = Some(60);
    assert_eq!(
        crate::config::interface_only_session_changes(&old, &unrelated),
        Vec::<&str>::new()
    );
}

/// A max-prefix shutdown and an operator disable belong to the neighbor:
/// carrier loss and a new learned address do not lift them.
#[tokio::test(start_paused = true)]
async fn operator_and_max_prefix_state_survive_endpoint_retirement() {
    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    let old = swp1_key(2);
    let session = h.mgr.peers[&old].session_id();
    h.mgr
        .install_max_prefix_latch(old.clone(), session, "max-prefix".into(), Some(60));
    if let Some(managed) = h.mgr.peers.get_mut(&old) {
        managed.enabled = false;
    }
    let deadline = h.mgr.max_prefix_latches[&old].deadline;

    // Carrier flap, then the same address again.
    h.links_changed(snapshot(true, &[("swp1", 7, false)]));
    h.reconcile().await;
    assert!(!h.mgr.peers.contains_key(&old));
    // Unbound, the row still reports the shutdown and its countdown.
    // Mutation-red: projecting only `held.enabled` drops both.
    let rows = h.mgr.list_peers().await;
    let unbound = rows
        .iter()
        .find(|info| info.interface.as_deref() == Some("swp1"))
        .expect("the unbound row");
    assert!(!unbound.enabled);
    assert_eq!(unbound.last_error, "max-prefix");
    assert_eq!(unbound.max_prefix_action, "restart");
    assert!(unbound.max_prefix_restart_remaining_millis.is_some());
    h.links_changed(snapshot(true, &[("swp1", 7, true)]));
    h.bind("swp1", Some(endpoint(2, 7))).await;
    // Mutation-red: a fresh peer comes back enabled with no latch.
    assert!(!h.mgr.peers[&old].enabled, "still disabled");
    assert_eq!(
        h.mgr.max_prefix_latches[&old].deadline, deadline,
        "same deadline"
    );

    // A new learned address: the latch and its deadline migrate.
    h.links_changed(snapshot(true, &[("swp1", 7, false)]));
    h.reconcile().await;
    h.links_changed(snapshot(true, &[("swp1", 7, true)]));
    h.bind("swp1", Some(endpoint(3, 7))).await;
    let new = swp1_key(3);
    assert!(!h.mgr.peers[&new].enabled);
    assert_eq!(h.mgr.max_prefix_latches[&new].deadline, deadline);
    assert!(!h.mgr.max_prefix_latches.contains_key(&old));

    // An explicit enable still lifts it.
    h.mgr.enable_peer(new.clone()).await.unwrap();
    assert!(h.mgr.peers[&new].enabled);
    assert!(!h.mgr.max_prefix_latches.contains_key(&new));
}

/// A session-crash latch belongs to the neighbor too: a new learned
/// address carries it, with its error, and leaves nothing under the old
/// endpoint, so an enable at the new one lifts it for good.
/// Red proof: leaving the record under the old endpoint's key binds the
/// new one disabled without the latch or its error.
#[tokio::test(start_paused = true)]
async fn a_session_crash_latch_moves_with_a_new_learned_address() {
    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    let old = swp1_key(2);
    for _ in 0..super::session_crash::SESSION_CRASH_LATCH {
        let crash = super::session_crash::install_crashing_primary(&mut h.mgr, &old);
        super::session_crash::crash_primary(&mut h.mgr, crash).await;
    }
    assert!(h.mgr.session_crash_latched(&old));
    assert_eq!(
        super::peer_identity_gauge(
            &h.mgr.metrics,
            "bgp_session_crash_latched",
            &rustbgpd_telemetry::interface_peer_label("swp1"),
            "swp1",
        ),
        Some(1.0)
    );

    h.links_changed(snapshot(true, &[("swp1", 7, false)]));
    h.reconcile().await;
    assert!(!h.mgr.peers.contains_key(&old));
    assert_eq!(
        super::peer_identity_gauge(
            &h.mgr.metrics,
            "bgp_session_crash_latched",
            &rustbgpd_telemetry::interface_peer_label("swp1"),
            "swp1",
        ),
        Some(1.0),
        "the latch gauge holds while the neighbor is unbound"
    );
    // Unbound, the row still says why it is down.
    // Mutation-red: projecting only the held max-prefix latch drops it.
    let rows = h.mgr.list_peers().await;
    let unbound = rows
        .iter()
        .find(|info| info.interface.as_deref() == Some("swp1"))
        .expect("the unbound row");
    assert!(!unbound.enabled);
    assert!(
        unbound.last_error.contains("latched disabled"),
        "{}",
        unbound.last_error
    );
    // Mutation-red: without the crash overlay's owner it reads Operator.
    assert_eq!(
        unbound.admin_down_reason,
        Some(AdminDownReason::SessionCrashLatched)
    );
    h.links_changed(snapshot(true, &[("swp1", 7, true)]));
    h.bind("swp1", Some(endpoint(3, 7))).await;
    let new = swp1_key(3);
    assert!(!h.mgr.peers[&new].enabled);
    assert!(h.mgr.session_crash_latched(&new), "carried");
    assert!(!h.mgr.session_crash_latched(&old), "nothing left behind");
    assert_eq!(
        super::peer_identity_gauge(
            &h.mgr.metrics,
            "bgp_session_crash_latched",
            &rustbgpd_telemetry::interface_peer_label("swp1"),
            "swp1",
        ),
        Some(1.0),
        "the restored row shows the latch again"
    );
    // The recovery names the neighbor by its interface, which `rbgp
    // neighbor` selects, not the endpoint the latch was recorded at.
    // Mutation-red: naming the key gives `fe80::2%swp1`.
    let info = h.mgr.get_peer_info(&new).await.unwrap();
    assert!(
        info.last_error.contains("latched disabled")
            && info.last_error.contains("'rbgp neighbor swp1 enable'"),
        "{}",
        info.last_error
    );

    // Enabled at the new endpoint, the neighbor comes back enabled at the
    // old one.
    h.mgr.enable_peer(new.clone()).await.unwrap();
    h.links_changed(snapshot(true, &[("swp1", 7, false)]));
    h.reconcile().await;
    h.links_changed(snapshot(true, &[("swp1", 7, true)]));
    h.bind("swp1", Some(endpoint(2, 7))).await;
    assert!(h.mgr.peers[&old].enabled);
    assert!(!h.mgr.session_crash_latched(&old));
    assert_eq!(
        super::peer_identity_gauge(
            &h.mgr.metrics,
            "bgp_session_crash_latched",
            &rustbgpd_telemetry::interface_peer_label("swp1"),
            "swp1",
        ),
        Some(0.0),
        "enable cleared the latch gauge"
    );
}

/// An operator disable alone (no latch) also survives a carrier flap.
#[tokio::test]
async fn an_operator_disable_survives_a_carrier_flap() {
    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    h.mgr.disable_peer(swp1_key(2), None).await.unwrap();
    h.links_changed(snapshot(true, &[("swp1", 7, false)]));
    h.reconcile().await;
    h.links_changed(snapshot(true, &[("swp1", 7, true)]));
    h.bind("swp1", Some(endpoint(2, 7))).await;
    // Mutation-red: re-adding with the config's default enables it.
    assert!(!h.mgr.peers[&swp1_key(2)].enabled);
}

#[tokio::test]
async fn interface_altname_follows_carrier_rename_and_transfer() {
    let mut h = harness(&["swp1"], &[]);
    assert_eq!(h.drain(), [Command::Start("swp1".into(), 1)]);
    let links = |primary, index, up| {
        let mut links = snapshot(true, &[(primary, 7, up), ("eth1", 9, true)]);
        Arc::make_mut(&mut links)
            .links
            .get_mut(&index)
            .unwrap()
            .altnames
            .push("swp1".into());
        links
    };
    let event = |ifindex, state| {
        Command::Link(LinkEvent {
            name: "swp1".into(),
            ifindex,
            state,
        })
    };

    h.links_changed(links("eth0", 7, true));
    assert_eq!(h.drain(), [event(7, LinkState::Up)]);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    let session = h.mgr.peers[&swp1_key(2)].session_id();
    h.links_changed(links("renamed", 7, true));
    h.reconcile().await;
    assert_eq!(h.drain(), []);
    assert_eq!(h.mgr.peers[&swp1_key(2)].session_id(), session);

    h.links_changed(links("renamed", 7, false));
    assert_eq!(h.drain(), [event(7, LinkState::Down)]);
    h.reconcile().await;
    assert_eq!(h.peers_at(ll(2)), []);

    h.links_changed(links("renamed", 7, true));
    h.bind("swp1", Some(endpoint(2, 7))).await;
    h.drain();
    h.links_changed(links("renamed", 9, true));
    assert_eq!(h.drain(), [event(9, LinkState::Up)]);
    h.reconcile().await;
    assert_eq!(h.peers_at(ll(2)), []);
    assert_eq!(h.drain(), [Command::SessionFailed("swp1".into())]);
    h.bind("swp1", Some(endpoint(2, 9))).await;
    assert_eq!(
        h.mgr.peers[&swp1_key(2)].transport_config.peer_scope_id,
        Some(9)
    );
    h.links_changed(snapshot(true, &[("renamed", 7, true), ("eth1", 9, true)]));
    assert_eq!(h.drain(), [event(9, LinkState::Removed)]);
    h.reconcile().await;
    assert_eq!(h.peers_at(ll(2)), []);
}

/// The monitor may report a same-name recreation as Up on the old index,
/// then Up on the new one, with no Down between them. The old scoped peer
/// is retired at once even though discovery never cleared its binding.
#[tokio::test]
async fn an_up_to_up_index_change_retires_the_old_scoped_peer() {
    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    h.mgr.note_unnumbered_session_state(
        &swp1_key(2),
        SessionState::OpenConfirm,
        SessionState::Established,
    );
    h.links_changed(snapshot(true, &[("swp1", 9, true)]));
    h.reconcile().await;
    // Mutation-red: judging only Up/Down keeps the peer on the dead index.
    assert!(!h.mgr.peers.contains_key(&swp1_key(2)), "old index retired");
    // A late binding event for the old index is stale and binds nothing.
    h.bind("swp1", Some(endpoint(2, 7))).await;
    assert!(!h.mgr.peers.contains_key(&swp1_key(2)));
    // The binding on the new index is taken.
    h.bind("swp1", Some(endpoint(2, 9))).await;
    assert_eq!(
        h.mgr.peers[&swp1_key(2)].transport_config.peer_scope_id,
        Some(9)
    );
}

/// A peer rediscovered inside a planned restart's window advertises the
/// Restart State bit like configured neighbors (RFC 4724), so helpers keep
/// the routes they retained; after the window it does not.
#[tokio::test]
async fn a_rediscovered_peer_carries_the_restart_state_only_within_the_window() {
    let mut h = restarted_harness(&["swp1"], &[("swp1", 7, true)]);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    // Mutation-red: binding as not restart-eligible clears the deadline.
    assert!(
        h.mgr.peers[&swp1_key(2)]
            .transport_config
            .gr_restart_until
            .is_some(),
        "R=1 inside the window"
    );

    h.mgr.local_gr_restart_until = std::time::Instant::now().checked_sub(Duration::from_secs(1));
    h.links_changed(snapshot(true, &[("swp1", 7, false)]));
    h.reconcile().await;
    h.links_changed(snapshot(true, &[("swp1", 7, true)]));
    h.bind("swp1", Some(endpoint(3, 7))).await;
    assert_eq!(
        h.mgr.peers[&swp1_key(3)].transport_config.gr_restart_until,
        None,
        "R=0 after the window"
    );
}

const SWP1_NEIGHBOR: &str = "[[neighbors]]\ninterface = \"swp1\"\nremote_asn = \"external\"\nfamilies = [\"ipv6_unicast\"]\n";

/// Like a static neighbor added at runtime, an interface-only neighbor that
/// is not in the planned restart's roster binds with R=0 even inside the
/// window: it is not a selection-deferral waiter.
#[tokio::test]
async fn a_neighbor_outside_the_restart_roster_binds_without_the_restart_state() {
    let mut h = restarted_harness(&[], &[("swp1", 7, true)]);
    h.reload(config_with(SWP1_NEIGHBOR)).await;
    h.bind("swp1", Some(endpoint(2, 7))).await;
    assert_eq!(
        h.mgr.peers[&swp1_key(2)].transport_config.gr_restart_until,
        None,
        "R=0 for a neighbor added after the restart"
    );
}

/// A roster neighbor removed and re-added inside the window leaves the
/// roster for good (the RIB ends its waiter), so it rebinds with R=0.
#[tokio::test]
async fn a_removed_and_readded_roster_neighbor_binds_without_the_restart_state() {
    // A second neighbor keeps discovery running across the removal.
    let mut h = restarted_harness(&["swp1", "swp2"], &[("swp1", 7, true), ("swp2", 8, true)]);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    assert!(
        h.mgr.peers[&swp1_key(2)]
            .transport_config
            .gr_restart_until
            .is_some(),
        "R=1 for the startup roster neighbor"
    );
    let original = h.mgr.current_config.clone();
    let mut removed = original.clone();
    removed.neighbors.set_interface_only("swp1", None);
    h.reload(removed).await;
    assert!(
        !h.mgr.peers.contains_key(&swp1_key(2)),
        "the removed neighbor's peer is gone"
    );
    h.reload(original).await;
    h.bind("swp1", Some(endpoint(3, 7))).await;
    assert_eq!(
        h.mgr.peers[&swp1_key(3)].transport_config.gr_restart_until,
        None,
        "R=0 once the neighbor has left the roster"
    );
}

/// A bind that fails once is retried on the reconcile timer: refreshed RAs
/// and an unchanged link raise no new event to retry it.
#[tokio::test]
async fn a_failed_bind_is_retried_without_a_new_event() {
    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    // The first attempt fails: the neighbor's record is briefly unavailable.
    let config = h.mgr.current_config.clone();
    let mut moved = config.neighbors.interface_only()[0].clone();
    moved.interface = Some("swp9".into());
    h.mgr
        .current_config
        .neighbors
        .set_interface_only_for_test(vec![moved]);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    assert!(!h.mgr.peers.contains_key(&swp1_key(2)));
    // Mutation-red: without arming the retry nothing ever re-attempts it.
    assert!(h.mgr.unnumbered_retry_at().is_some(), "retry armed");

    h.mgr.current_config = config;
    h.mgr.unnumbered_retry_due();
    h.reconcile().await;
    assert!(
        h.mgr.peers.contains_key(&swp1_key(2)),
        "recovered on the retry"
    );
}

/// Carrier loss can win the race with a queued Established report: the
/// report reaches discovery after the Down. Retirement then releases
/// discovery last, so the neighbor can rebind.
#[tokio::test]
async fn a_late_established_report_is_released_by_retirement() {
    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    h.drain();
    h.links_changed(snapshot(true, &[("swp1", 7, false)]));
    // Drained while the retiring session is still registered.
    h.mgr.note_unnumbered_session_state(
        &swp1_key(2),
        SessionState::OpenConfirm,
        SessionState::Established,
    );
    h.reconcile().await;
    assert!(!h.mgr.peers.contains_key(&swp1_key(2)));
    // Mutation-red: without the release, Established is discovery's last word.
    assert_eq!(
        h.drain().last(),
        Some(&Command::SessionFailed("swp1".into()))
    );
}

/// An inbound connection from `fe80::<last>` arriving on interface index
/// `scope`, as the listener reports it.
async fn inbound(h: &mut Harness, last: u16, scope: u32) -> TcpStream {
    let (server, client) = super::inbound_admission::localhost_inbound_stream().await;
    let source = std::net::SocketAddrV6::new(ll(last), 50179, 0, scope);
    h.mgr
        .handle_inbound(server, SocketAddr::V6(source), None, None)
        .await;
    client
}

#[tokio::test]
async fn same_address_inbound_cannot_hide_a_port_move() {
    let mut h = harness(&["swp1"], &[("swp1", 7, true), ("swp2", 9, true)]);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    let key = swp1_key(2);
    let session = h.mgr.peers[&key].session_id();
    let established = fake_peer_handle(
        key.address,
        SessionState::Established,
        None,
        Arc::new(FakePeerCounters::default()),
    );
    h.mgr
        .peers
        .replace_handle(&key, established, session)
        .unwrap();
    h.mgr
        .note_unnumbered_session_state(&key, SessionState::OpenConfirm, SessionState::Established);

    // Both links stay up. The listener wins the race with the manager's
    // link notification, but the shared snapshot already names port 9.
    h.links
        .send_replace(snapshot(true, &[("swp2", 7, true), ("swp1", 9, true)]));
    let _client = inbound(&mut h, 2, 9).await;
    assert_eq!(
        dropped(&h, "unconfigured"),
        1.0,
        "different-port refusal counted once"
    );
    h.mgr.handle_links_changed();
    h.reconcile().await;
    assert_eq!(h.peers_at(ll(2)), [], "the session on 7 must retire");

    h.bind("swp1", Some(endpoint(2, 9))).await;
    let fresh = &h.mgr.peers[&key];
    assert_ne!(fresh.session_id(), session);
    assert_eq!(fresh.transport_config.peer_scope_id, Some(9));
}

#[tokio::test]
async fn unmatched_inbound_learning_cannot_reuse_a_binding_from_another_port() {
    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    assert_eq!(
        h.mgr.learn_inbound_endpoint("swp1", ll(2), 7).await,
        Some(swp1_key(2))
    );
    h.links.send_replace(snapshot(true, &[("swp1", 9, true)]));
    assert_eq!(h.mgr.learn_inbound_endpoint("swp1", ll(2), 9).await, None);
}

/// `bgp_inbound_connections_dropped_total` for `reason`.
fn dropped(h: &Harness, reason: &str) -> f64 {
    inbound_drop_metric(&h.mgr.metrics, reason).expect("exported from startup")
}

/// ADR-0142 secondary discovery: a peer that sends no RAs dials us, and its
/// connection is matched by arrival scope to the interface-only neighbor on
/// that interface, which binds its source address and takes the connection
/// through the ordinary collision path.
#[tokio::test]
async fn an_inbound_connection_binds_the_neighbor_on_its_arrival_interface() {
    let mut h = harness(&["swp1", "swp2"], &[("swp1", 7, true), ("swp2", 8, true)]);
    // Mutation-red: without inbound learning the arrival is dropped as
    // unconfigured and nothing is bound.
    let _client = inbound(&mut h, 9, 8).await;
    let swp2 = PeerKey::new(IpAddr::V6(ll(9)), Some("swp2".into()), None);
    assert_eq!(
        h.peers_at(ll(9)),
        std::slice::from_ref(&swp2),
        "bound on swp2 only"
    );
    let managed = &h.mgr.peers[&swp2];
    assert_eq!(managed.transport_config.peer_scope_id, Some(8));
    assert!(managed.transport_config.peer.remote_asn_external);
    assert!(
        managed.pending_inbound.is_some(),
        "the connection enters the ordinary collision path"
    );
    assert_eq!(
        h.mgr.unnumbered_owner_of(&swp2),
        Some("swp2"),
        "discovery owns the learned peer"
    );

    assert_eq!(dropped(&h, "unconfigured"), 0.0, "an accepted arrival");

    // A second router dials while that candidate is opening: the primary
    // is not, but the bound address is live.
    // Mutation-red: checking only the primary retires both sessions.
    let _second = inbound(&mut h, 12, 8).await;
    assert_eq!(h.peers_at(ll(9)), std::slice::from_ref(&swp2), "kept");
    assert_eq!(h.peers_at(ll(12)), []);
    assert_eq!(dropped(&h, "unconfigured"), 1.0);

    // An arrival scope that belongs to no interface-only neighbor still
    // drops, whatever the address.
    let _client = inbound(&mut h, 10, 99).await;
    assert_eq!(h.peers_at(ll(10)), []);
    assert_eq!(dropped(&h, "unconfigured"), 2.0);

    // A confirmed-down link refuses learning, and the refusal is counted.
    h.links_changed(snapshot(true, &[("swp1", 7, true), ("swp2", 8, false)]));
    h.reconcile().await;
    // Mutation-red: a refusal that is only logged leaves the count at 2.
    let _client = inbound(&mut h, 11, 8).await;
    assert_eq!(h.peers_at(ll(11)), []);
    assert_eq!(
        dropped(&h, "unconfigured"),
        3.0,
        "link-down refusal counted"
    );
}

/// Accepted only while the neighbor has no Established session: an
/// Established session drops a connection from a new address, and a session
/// that is down lets the new address replace the old binding.
#[tokio::test]
async fn an_inbound_connection_rebinds_only_while_the_neighbor_is_not_established() {
    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    let _client = inbound(&mut h, 2, 7).await;
    assert!(h.mgr.peers.contains_key(&swp1_key(2)));
    h.replace_session(
        &swp1_key(2),
        fake_peer_handle(
            IpAddr::V6(ll(2)),
            SessionState::Established,
            None,
            Arc::new(FakePeerCounters::default()),
        ),
    );
    // Mutation-red: without the Established refusal the healthy session is
    // retired for the new address.
    let _client = inbound(&mut h, 3, 7).await;
    assert!(h.mgr.peers.contains_key(&swp1_key(2)), "kept");
    assert!(!h.mgr.peers.contains_key(&swp1_key(3)));
    assert_eq!(
        dropped(&h, "unconfigured"),
        1.0,
        "Established refusal counted"
    );

    // The peer moved address and its session is down: the new source binds.
    h.replace_session(
        &swp1_key(2),
        fake_peer_handle(
            IpAddr::V6(ll(2)),
            SessionState::Active,
            None,
            Arc::new(FakePeerCounters::default()),
        ),
    );
    let _client = inbound(&mut h, 3, 7).await;
    assert!(
        !h.mgr.peers.contains_key(&swp1_key(2)),
        "old endpoint retired"
    );
    assert!(h.mgr.peers.contains_key(&swp1_key(3)));
    assert_eq!(h.mgr.unnumbered_owner_of(&swp1_key(3)), Some("swp1"));
    assert_eq!(dropped(&h, "unconfigured"), 1.0, "a rebind is not a drop");
}

/// A live RA binding or a bound session past TCP establishment is a second
/// router on the link, and NOTIFICATION backoff on the bound session holds
/// the neighbor's inbound connections whatever their source.
#[tokio::test]
async fn an_inbound_connection_keeps_the_existing_gates() {
    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    let _client = inbound(&mut h, 3, 7).await;
    assert_eq!(h.peers_at(ll(3)), [], "RA binding to another router holds");
    assert_eq!(dropped(&h, "unconfigured"), 1.0);

    // The RA binding expired; the session to it is opening.
    h.bind("swp1", None).await;
    h.replace_session(
        &swp1_key(2),
        fake_peer_handle(
            IpAddr::V6(ll(2)),
            SessionState::OpenConfirm,
            None,
            Arc::new(FakePeerCounters::default()),
        ),
    );
    let _client = inbound(&mut h, 3, 7).await;
    assert_eq!(h.peers_at(ll(3)), [], "opening session holds");
    assert_eq!(dropped(&h, "unconfigured"), 2.0);

    // Idle in an escalated NOTIFICATION reconnect wait.
    h.replace_session(
        &swp1_key(2),
        super::inbound_admission::backoff_session_handle(
            IpAddr::V6(ll(2)),
            SessionState::Idle,
            2,
            60,
            Arc::default(),
        ),
    );
    let _client = inbound(&mut h, 3, 7).await;
    assert_eq!(h.peers_at(ll(3)), [], "NOTIFICATION backoff holds");
    assert_eq!(h.peers_at(ll(2)), [swp1_key(2)]);
    // Counted once, under the existing backoff reason.
    assert_eq!(dropped(&h, "notification_backoff"), 1.0);
    assert_eq!(dropped(&h, "unconfigured"), 2.0);
}

/// Without BMP, inbound learning binds an address another neighbor on
/// another interface holds.
#[tokio::test]
async fn an_inbound_connection_from_a_shared_address_binds_without_bmp() {
    let mut h = harness(&["swp1", "swp2"], &[("swp1", 7, true), ("swp2", 8, true)]);
    let mut static_peer = make_config(IpAddr::V6(ll(5)), 65002);
    static_peer.interface = Some("eth9".into());
    static_peer.scope_id = Some(9);
    h.mgr.add_peer(static_peer).await.unwrap();
    let _client = inbound(&mut h, 5, 7).await;
    assert_eq!(
        h.peers_at(ll(5)),
        [
            PeerKey::new(IpAddr::V6(ll(5)), Some("eth9".into()), None),
            swp1_key(5)
        ]
    );
    assert_eq!(dropped(&h, "unconfigured"), 0.0);
}

/// An inbound-only refusal, from a router that sends no RAs, is reported as
/// the neighbor's last error as an RA refusal is, survives a reconcile that
/// finds the conflict still standing, and clears once the holder goes.
/// Load-bearing proof: not recording the inbound refusal leaves the last
/// error empty, so doctor shows discovery hints instead of the refusal.
#[tokio::test]
async fn an_inbound_only_refusal_is_reported_until_its_conflict_ends() {
    let mut h = harness_with(&["swp1"], &[("swp1", 7, true)], "", BMP_COLLECTOR, None);
    let mut static_peer = make_config(IpAddr::V6(ll(5)), 65002);
    static_peer.interface = Some("eth9".into());
    static_peer.scope_id = Some(9);
    h.mgr.add_peer(static_peer).await.unwrap();
    let last_error = |h: &Harness| {
        let infos = h.mgr.unbound_interface_only_infos();
        assert_eq!(infos.len(), 1, "swp1 is unbound");
        infos[0].last_error.clone()
    };
    assert_eq!(last_error(&h), "");

    let _client = inbound(&mut h, 5, 7).await;
    assert_eq!(h.peers_at(ll(5)).len(), 1, "refused");
    let reported = last_error(&h);
    assert!(
        reported.starts_with("bmp_identity_conflict: learned address fe80::5 refused"),
        "{reported}"
    );
    h.mgr.unnumbered_retry_due();
    h.reconcile().await;
    assert_eq!(last_error(&h), reported, "the conflict still stands");

    let holder = PeerKey::new(IpAddr::V6(ll(5)), Some("eth9".into()), None);
    h.mgr.delete_peer(holder, false).await.unwrap();
    h.reconcile().await;
    assert_eq!(last_error(&h), "", "cleared once the holder is gone");
}

/// Inbound learning admits an address through the same atomic check as an
/// RA binding: while BMP collectors are configured, one held by a static
/// neighbor or by another interface-only neighbor is refused with
/// `bmp_identity_conflict`.
#[tokio::test]
async fn an_inbound_connection_from_a_held_address_is_refused_while_bmp_monitors() {
    let mut h = harness_with(
        &["swp1", "swp2"],
        &[("swp1", 7, true), ("swp2", 8, true)],
        "",
        BMP_COLLECTOR,
        None,
    );
    let mut static_peer = make_config(IpAddr::V6(ll(5)), 65002);
    static_peer.interface = Some("eth9".into());
    static_peer.scope_id = Some(9);
    h.mgr.add_peer(static_peer).await.unwrap();
    // Mutation-red: without the admission check the static neighbor's
    // address is admitted a second time on swp1.
    let _client = inbound(&mut h, 5, 7).await;
    assert_eq!(
        h.peers_at(ll(5)),
        [PeerKey::new(IpAddr::V6(ll(5)), Some("eth9".into()), None)]
    );
    assert_eq!(
        dropped(&h, "unconfigured"),
        1.0,
        "held-address refusal counted"
    );

    let _client = inbound(&mut h, 2, 7).await;
    let _client = inbound(&mut h, 2, 8).await;
    assert_eq!(
        h.peers_at(ll(2)),
        [swp1_key(2)],
        "exactly one link admitted"
    );
    assert_eq!(dropped(&h, "unconfigured"), 2.0);

    // The bound session is down and a held address dials: the refusal
    // leaves the current endpoint bound.
    h.replace_session(
        &swp1_key(2),
        fake_peer_handle(
            IpAddr::V6(ll(2)),
            SessionState::Active,
            None,
            Arc::new(FakePeerCounters::default()),
        ),
    );
    // Mutation-red: checking the holder only after retirement unbinds swp1.
    let _client = inbound(&mut h, 5, 7).await;
    assert_eq!(h.peers_at(ll(2)), [swp1_key(2)], "still bound");
    assert_eq!(dropped(&h, "unconfigured"), 3.0);
}

/// A max-prefix shutdown the old session reported as it went Idle is applied
/// before that session is retired for an inbound-learned address, so the
/// replacement starts latched instead of enabled.
#[tokio::test]
async fn an_inbound_rebind_keeps_a_max_prefix_shutdown_queued_by_the_old_session() {
    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    let _client = inbound(&mut h, 2, 7).await;
    h.replace_session(
        &swp1_key(2),
        fake_peer_handle(
            IpAddr::V6(ll(2)),
            SessionState::Idle,
            None,
            Arc::new(FakePeerCounters::default()),
        ),
    );
    let session_id = h.mgr.peers[&swp1_key(2)].session_id();
    h.mgr
        .session_notify_tx
        .send(SessionNotification::MaxPrefixExceeded {
            session_id,
            role: rustbgpd_transport::SessionRole::Primary,
            peer_addr: IpAddr::V6(ll(2)),
            count: 501,
            bound: 500,
            family: None,
            received: false,
            path_limit: false,
        })
        .unwrap();

    let _client = inbound(&mut h, 3, 7).await;
    assert!(
        !h.mgr.peers.contains_key(&swp1_key(2)),
        "old endpoint retired"
    );
    // Mutation-red: capturing the state before draining loses the latch, and
    // the replacement starts enabled.
    assert!(
        h.mgr.max_prefix_latches.contains_key(&swp1_key(3)),
        "latch carried"
    );
    assert!(!h.mgr.peers[&swp1_key(3)].enabled, "replacement held down");
}

/// While a config transaction snapshot is staged, `current_config` is
/// provisional and a rollback would not undo a new peer's installed
/// policies. An inbound connection then neither binds an unbound neighbor
/// nor replaces a bound endpoint; learning resumes once the commit or
/// rollback clears the stage (both clear `config_snapshot_staged`).
#[tokio::test]
async fn a_staged_transaction_holds_inbound_learning_for_an_unbound_neighbor() {
    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    h.mgr.config_snapshot_staged = true;
    // Mutation-red: learning ahead of the staged guard binds from the
    // provisional config.
    let _client = inbound(&mut h, 9, 7).await;
    assert_eq!(h.peers_at(ll(9)), [], "no bind while staged");
    h.mgr.config_snapshot_staged = false;
    let _client = inbound(&mut h, 9, 7).await;
    assert_eq!(h.peers_at(ll(9)), [swp1_key(9)], "learning resumes");
}

/// The same hold for an endpoint replacement on a bound neighbor whose
/// session is down.
#[tokio::test]
async fn a_staged_transaction_holds_an_inbound_endpoint_replacement() {
    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    let _client = inbound(&mut h, 9, 7).await;
    h.replace_session(
        &swp1_key(9),
        fake_peer_handle(
            IpAddr::V6(ll(9)),
            SessionState::Active,
            None,
            Arc::new(FakePeerCounters::default()),
        ),
    );
    h.mgr.config_snapshot_staged = true;
    // Mutation-red: learning ahead of the staged guard retires the bound
    // endpoint and binds the new one from the provisional config.
    let _client = inbound(&mut h, 3, 7).await;
    assert_eq!(h.peers_at(ll(9)), [swp1_key(9)], "kept while staged");
    assert_eq!(h.peers_at(ll(3)), []);
    h.mgr.config_snapshot_staged = false;
    let _client = inbound(&mut h, 3, 7).await;
    assert_eq!(h.peers_at(ll(9)), [], "replaced after the stage clears");
    assert_eq!(h.peers_at(ll(3)), [swp1_key(3)]);
}

/// The RA path binds from the same `current_config`: a binding or an
/// endpoint replacement waits out a staged transaction, and reconciliation
/// stays due so the next loop pass after the commit or rollback applies it.
#[tokio::test]
async fn a_staged_transaction_defers_an_ra_binding() {
    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    h.mgr.config_snapshot_staged = true;
    // Mutation-red: binding while staged resolves the provisional config.
    h.bind("swp1", Some(endpoint(2, 7))).await;
    assert_eq!(h.peers_at(ll(2)), [], "no bind while staged");
    assert!(h.mgr.unnumbered_reconcile_due(), "still due");
    h.mgr.config_snapshot_staged = false;
    h.reconcile().await;
    assert_eq!(
        h.peers_at(ll(2)),
        [swp1_key(2)],
        "bound after the stage clears"
    );

    h.mgr.config_snapshot_staged = true;
    h.bind("swp1", Some(endpoint(3, 7))).await;
    assert_eq!(h.peers_at(ll(2)), [swp1_key(2)], "kept while staged");
    assert_eq!(h.peers_at(ll(3)), []);
    h.mgr.config_snapshot_staged = false;
    h.reconcile().await;
    assert_eq!(h.peers_at(ll(2)), []);
    assert_eq!(h.peers_at(ll(3)), [swp1_key(3)]);
}

// ---------------------------------------------------------------------------
// Live configuration of interface-only neighbors: reload, transactions and
// the RPCs all replace `current_config`; the owner reconciles its ports to it.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn stale_totals_follow_the_installed_session_during_owner_change() {
    let mut mgr = test_peer_manager();
    let mut config = make_config(IpAddr::V6(ll(2)), 65002);
    config.interface = Some("swp1".into());
    config.scope_id = Some(7);
    mgr.add_peer_with_admin_state(config, false).await.unwrap();
    let peer = swp1_key(2);
    let installed = mgr.peers[&peer].transport_config.peer_label();
    // Reload publishes the new configuration before retiring the static peer.
    mgr.current_config = config_with(&port_stanza("swp1", ""));
    let latest = mgr.peer_metric_label(&peer);
    assert_eq!(installed, "fe80::2%swp1");
    assert_eq!(latest, "interface:swp1");
    mgr.metrics.record_message_received(&installed, "update");
    mgr.metrics.record_message_sent(&latest, "update");
    mgr.peers[&peer].handle().abort_for_transport_safety();
    let single = mgr.get_peer_info(&peer).await.unwrap();
    let listed = mgr.list_peers().await;
    mgr.operator_rx = Some(mpsc::channel(4).1);
    let (reply, detached) = oneshot::channel();
    assert!(mgr.detach_list_peers(reply).is_ok());
    let detached = detached.await.unwrap();
    for row in [
        &single,
        listed.iter().find(|r| r.address == peer.address).unwrap(),
        detached.iter().find(|r| r.address == peer.address).unwrap(),
    ] {
        assert!(row.stale);
        assert_eq!((row.messages_received, row.messages_sent), (1, 0));
    }
}

/// An interface-only neighbor stanza (`remote_asn = "external"` unless
/// `extra` sets it).
fn port_stanza(name: &str, extra: &str) -> String {
    let asn = if extra.contains("remote_asn") {
        ""
    } else {
        "remote_asn = \"external\"\n"
    };
    format!("[[neighbors]]\ninterface = \"{name}\"\n{asn}families = [\"ipv6_unicast\"]\n{extra}")
}

fn config_with(body: &str) -> crate::config::Config {
    toml::from_str(&format!(
        "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n\
         [global.telemetry]\nlog_format = \"json\"\n{body}"
    ))
    .unwrap()
}

type Launched = Arc<std::sync::Mutex<Vec<mpsc::UnboundedReceiver<Command>>>>;

/// A launcher that records every discovery it opens.
fn recording_launcher(mgr: &mut PeerManager) -> Launched {
    let launched: Launched = Arc::default();
    let sink = Arc::clone(&launched);
    mgr.unnumbered_runtime.spawn = Box::new(move |_, _| {
        let (discovery, commands) = RaDiscovery::recording();
        sink.lock().unwrap().push(commands);
        Ok((discovery, crate::ra_discovery::event_channel().1))
    });
    launched
}

impl Harness {
    /// The startup harness with a recording launcher: no interface-only
    /// neighbor configured, discovery not running.
    fn without_discovery(links: &[(&str, u32, bool)]) -> (Self, Launched) {
        let mut h = harness(&[], links);
        h.mgr.unnumbered = None;
        let launched = recording_launcher(&mut h.mgr);
        (h, launched)
    }

    /// Install `config` the way every runtime config path does, then run the
    /// owner loop's reconcile pass.
    async fn reload(&mut self, config: crate::config::Config) {
        self.mgr.replace_current_config(config);
        self.reconcile().await;
    }

    fn session(&self, key: &PeerKey) -> u64 {
        self.mgr.peers[key].session_id()
    }

    fn rib_sent(&mut self) -> Vec<RibUpdate> {
        std::iter::from_fn(|| self.rib_rx.try_recv().ok()).collect()
    }
}

fn drain_launched(launched: &Launched) -> Vec<Command> {
    launched
        .lock()
        .unwrap()
        .iter_mut()
        .flat_map(|commands| std::iter::from_fn(|| commands.try_recv().ok()).collect::<Vec<_>>())
        .collect()
}

#[tokio::test]
async fn a_reload_adds_the_first_interface_only_neighbor_and_starts_discovery() {
    let (mut h, launched) = Harness::without_discovery(&[("swp1", 7, true), ("swp2", 8, true)]);
    // Mutation-red: without the port-set pass the added neighbor never
    // reaches discovery and no peer can bind.
    h.reload(config_with(&port_stanza("swp1", ""))).await;
    assert_eq!(launched.lock().unwrap().len(), 1, "discovery started");
    assert_eq!(
        drain_launched(&launched),
        [
            Command::Start("swp1".into(), 1),
            Command::Link(LinkEvent {
                ifindex: 7,
                name: "swp1".into(),
                state: LinkState::Up,
            }),
        ]
    );
    h.bind("swp1", Some(endpoint(2, 7))).await;
    let session = h.session(&swp1_key(2));

    // A second neighbor joins the running discovery; the first keeps its
    // session.
    h.reload(config_with(&format!(
        "{}{}",
        port_stanza("swp1", ""),
        port_stanza("swp2", "")
    )))
    .await;
    assert_eq!(launched.lock().unwrap().len(), 1, "no second actor");
    assert_eq!(
        drain_launched(&launched),
        [
            Command::Start("swp2".into(), 2),
            Command::Link(LinkEvent {
                ifindex: 8,
                name: "swp2".into(),
                state: LinkState::Up,
            }),
        ]
    );
    assert_eq!(h.session(&swp1_key(2)), session, "unchanged neighbor kept");
}

#[tokio::test]
async fn interface_only_removal_sends_peer_deconfigured() {
    use super::collision::{expect_cease, mock_open, read_bgp_message, send_bgp_message};

    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    let mut socket = inbound(&mut h, 2, 7).await;
    let mut buf = BytesMut::new();
    let mut open = mock_open(Ipv4Addr::new(10, 0, 0, 2));
    open.capabilities.push(Capability::MultiProtocol {
        afi: Afi::Ipv6,
        safi: Safi::Unicast,
    });
    tokio::time::timeout(Duration::from_secs(5), async {
        assert!(matches!(read_bgp_message(&mut socket, &mut buf).await, Message::Open(_)));
        send_bgp_message(&mut socket, &Message::Open(open)).await;
        send_bgp_message(&mut socket, &Message::Keepalive).await;
        loop {
            tokio::select! {
                Some(notice) = h.mgr.session_notify_rx.recv() => h.mgr.handle_session_notification(notice).await,
                Some(update) = h.rib_rx.recv() => if matches!(update, RibUpdate::PeerUp { .. }) { break; },
            }
        }
    }).await.expect("the interface-only peer establishes");
    h.reload(config_with("")).await;
    expect_cease(&mut socket, &mut buf, 3, &[]).await;
}

#[tokio::test]
async fn deleting_an_interface_only_neighbor_ends_its_session_and_releases_its_identity() {
    let mut h = harness(&["swp1", "swp2"], &[("swp1", 7, true), ("swp2", 8, true)]);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    h.bind("swp2", Some(endpoint(3, 8))).await;
    let swp2 = PeerKey::new(IpAddr::V6(ll(3)), Some("swp2".into()), None);
    let swp2_session = h.session(&swp2);
    let identity = h.mgr.rib_peer_of(&swp1_key(2));
    h.drain();
    h.rib_sent();

    h.reload(config_with(&port_stanza("swp2", ""))).await;
    assert!(!h.mgr.peers.contains_key(&swp1_key(2)), "session ended");
    assert_eq!(h.session(&swp2), swp2_session, "the other neighbor is kept");
    assert_eq!(h.drain(), [Command::Stop("swp1".into())]);
    let sent = h.rib_sent();
    let deleted = sent
        .iter()
        .position(
            |update| matches!(update, RibUpdate::PeerDeleted { peer, .. } if *peer == identity),
        )
        .expect("its RIB state is purged");
    // The port leaves first, so the deletion releases the identity instead
    // of keeping it as an endpoint change does.
    let released = sent
        .iter()
        .position(|update| matches!(update, RibUpdate::ReleasePeer { peer } if *peer == identity))
        .expect("its RIB identity is released");
    assert!(deleted < released);

    // The address is no longer reserved: a static neighbor may take it.
    let mut static_peer = make_config(IpAddr::V6(ll(2)), 65002);
    static_peer.interface = Some("eth9".into());
    static_peer.scope_id = Some(9);
    h.mgr.add_peer(static_peer).await.unwrap();

    // Deleting the last one stops discovery and closes its sockets.
    h.reload(config_with("")).await;
    assert!(!h.mgr.peers.contains_key(&swp2));
    assert_eq!(h.drain(), [Command::Stop("swp2".into())]);
    assert!(h.mgr.unnumbered.is_none(), "discovery shut down");
}

/// A neighbor deleted while unbound still releases the identity its earlier
/// bindings held.
#[tokio::test]
async fn deleting_an_unbound_neighbor_releases_its_earlier_identity() {
    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    let identity = h.mgr.rib_peer_of(&swp1_key(2));
    // Carrier loss retires the peer but keeps the neighbor's identity.
    h.links_changed(snapshot(true, &[("swp1", 7, false)]));
    h.reconcile().await;
    assert!(!h.mgr.peers.contains_key(&swp1_key(2)));
    h.rib_sent();

    h.reload(config_with("")).await;
    // Mutation-red: releasing only through a peer deletion leaks it.
    assert!(
        h.rib_sent()
            .iter()
            .any(|update| matches!(update, RibUpdate::ReleasePeer { peer } if *peer == identity)),
        "identity released"
    );
}

#[tokio::test]
async fn a_reconfigured_neighbor_is_rebound_under_its_identity() {
    let mut h = harness(&["swp1", "swp2"], &[("swp1", 7, true), ("swp2", 8, true)]);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    h.bind("swp2", Some(endpoint(3, 8))).await;
    let swp2 = PeerKey::new(IpAddr::V6(ll(3)), Some("swp2".into()), None);
    let (swp1_session, swp2_session) = (h.session(&swp1_key(2)), h.session(&swp2));
    let identity = h.mgr.rib_peer_of(&swp1_key(2));
    h.rib_sent();

    // `remote_asn` mode changes from "external" to a number.
    h.reload(config_with(&format!(
        "{}{}",
        port_stanza("swp1", "remote_asn = 65002\n"),
        port_stanza("swp2", "")
    )))
    .await;
    // Mutation-red: comparing only the port set keeps the old session.
    let rebound = &h.mgr.peers[&swp1_key(2)];
    assert_ne!(rebound.session_id(), swp1_session, "rebound");
    assert_eq!(rebound.transport_config.peer.remote_asn, 65002);
    assert!(!rebound.transport_config.peer.remote_asn_external);
    assert_eq!(h.mgr.rib_peer_of(&swp1_key(2)), identity, "same identity");
    assert!(
        !h.rib_sent()
            .iter()
            .any(|update| matches!(update, RibUpdate::ReleasePeer { .. })),
        "the identity is kept"
    );
    assert_eq!(h.session(&swp2), swp2_session, "unchanged neighbor kept");

    // Reloading the same configuration again rebinds nothing.
    let session = h.session(&swp1_key(2));
    h.reload(config_with(&format!(
        "{}{}",
        port_stanza("swp1", "remote_asn = 65002\n"),
        port_stanza("swp2", "")
    )))
    .await;
    assert_eq!(h.session(&swp1_key(2)), session);
}

#[tokio::test]
async fn a_peer_group_edit_rebinds_only_its_interface_only_members() {
    let groups = |fabric_hold: u16, swp2_group: &str| {
        config_with(&format!(
            "[peer_groups.fabric]\nhold_time = {fabric_hold}\n\
             [peer_groups.other]\nhold_time = 90\n{}{}",
            port_stanza("swp1", "peer_group = \"fabric\"\n"),
            port_stanza("swp2", &format!("peer_group = \"{swp2_group}\"\n"))
        ))
    };
    let mut h = harness(&[], &[("swp1", 7, true), ("swp2", 8, true)]);
    h.reload(groups(9, "other")).await;
    h.bind("swp1", Some(endpoint(2, 7))).await;
    h.bind("swp2", Some(endpoint(3, 8))).await;
    let swp2 = PeerKey::new(IpAddr::V6(ll(3)), Some("swp2".into()), None);
    let (swp1_session, swp2_session) = (h.session(&swp1_key(2)), h.session(&swp2));

    // Mutation-red: comparing neighbor records alone misses a group edit.
    h.reload(groups(30, "other")).await;
    assert_ne!(
        h.session(&swp1_key(2)),
        swp1_session,
        "fabric member rebound"
    );
    assert_eq!(h.mgr.peers[&swp1_key(2)].hold_time, Some(30));
    assert_eq!(h.session(&swp2), swp2_session, "other group untouched");

    // Moving swp2 into the group rebinds it.
    h.reload(groups(30, "fabric")).await;
    assert_ne!(h.session(&swp2), swp2_session);
    assert_eq!(h.mgr.peers[&swp2].hold_time, Some(30));
}

/// A staged transaction snapshot is provisional: the port set follows it
/// only once the commit clears the stage.
#[tokio::test]
async fn a_staged_snapshot_changes_no_port_until_the_commit() {
    let (mut h, launched) = Harness::without_discovery(&[("swp1", 7, true)]);
    h.mgr.config_snapshot_staged = true;
    // Mutation-red: syncing ports under the stage starts discovery that a
    // rollback could not undo.
    h.reload(config_with(&port_stanza("swp1", ""))).await;
    assert!(launched.lock().unwrap().is_empty(), "nothing while staged");
    assert!(h.mgr.unnumbered_reconcile_due(), "still due");
    h.mgr.config_snapshot_staged = false;
    h.reconcile().await;
    assert_eq!(
        launched.lock().unwrap().len(),
        1,
        "applied after the commit"
    );
}

#[tokio::test]
async fn the_first_interface_only_neighbor_needs_cap_net_raw_and_the_link_monitor() {
    let (mut h, launched) = Harness::without_discovery(&[("swp1", 7, true)]);
    let candidate = config_with(&port_stanza("swp1", ""));
    h.mgr.unnumbered_runtime.probe = || {
        Err(
            "interface-only neighbor discovery needs CAP_NET_RAW to open a raw ICMPv6 socket"
                .into(),
        )
    };
    let before = h.mgr.current_config.clone();
    // Mutation-red: without the preflight the generation applies.
    let outcome = Box::pin(h.mgr.apply_reload_generation(
        candidate.clone(),
        Vec::new(),
        crate::config::PreparedDatasetGeneration::default(),
    ))
    .await;
    let crate::peer_manager::generation::ReloadGenerationOutcome::RejectedNoEffect(error) = outcome
    else {
        panic!("{outcome:?}");
    };
    assert!(error.contains("CAP_NET_RAW"), "{error}");
    assert_eq!(h.mgr.current_config, before, "running config untouched");
    h.reconcile().await;
    assert!(launched.lock().unwrap().is_empty(), "no discovery");
    assert!(h.mgr.unnumbered.is_none());

    // Without the link monitor the same change is refused by name.
    h.mgr.link_check.state = None;
    let error = h.mgr.unnumbered_preflight(&candidate).unwrap_err();
    assert!(error.contains("link monitor"), "{error}");

    // A running interface-only neighbor already holds the capability.
    let h = harness(&["swp1"], &[("swp1", 7, true)]);
    let mut mgr = h.mgr;
    mgr.unnumbered_runtime.probe = || Err("CAP_NET_RAW".into());
    let more = config_with(&format!(
        "{}{}",
        port_stanza("swp1", ""),
        port_stanza("swp2", "")
    ));
    assert_eq!(mgr.unnumbered_preflight(&more), Ok(()));
}

/// While BMP collectors are configured, a static link-local neighbor added
/// by reload is checked against learned endpoints before any effect, whether
/// the endpoint is bound or reserved by a neighbor whose binding was lost.
#[tokio::test]
async fn a_static_add_is_refused_against_a_learned_endpoint_before_any_effect() {
    let mut h = harness_with(&["swp1"], &[("swp1", 7, true)], "", BMP_COLLECTOR, None);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    let mut candidate = h.mgr.current_config.clone();
    candidate.neighbors.push(
        toml::from_str::<crate::config::Neighbor>(
            "address = \"fe80::2\"\ninterface = \"eth9\"\nremote_asn = 65002\n",
        )
        .unwrap(),
    );
    for state in ["bound", "reserved"] {
        if state == "reserved" {
            // The binding is lost while the link stays up: the peer, and its
            // address, are kept.
            h.bind("swp1", None).await;
            assert!(h.mgr.peers.contains_key(&swp1_key(2)));
        }
        let before = h.mgr.current_config.clone();
        let refused_before = bmp_identity_conflict_metric(&h.mgr.metrics, "refused");
        // The reload route's preflight refuses it first.
        let route = Arc::new(());
        let error = h
            .mgr
            .preflight_reload_generation(&candidate, Arc::downgrade(&route))
            .unwrap_err();
        assert!(error.contains("bmp_identity_conflict"), "{state}: {error}");
        drop(route);
        // Mutation-red: without the static check the generation adds it.
        let outcome = Box::pin(h.mgr.apply_reload_generation(
            candidate.clone(),
            Vec::new(),
            crate::config::PreparedDatasetGeneration::default(),
        ))
        .await;
        let crate::peer_manager::generation::ReloadGenerationOutcome::RejectedNoEffect(error) =
            outcome
        else {
            panic!("{state}: {outcome:?}");
        };
        assert!(error.contains("bmp_identity_conflict"), "{state}: {error}");
        assert!(error.contains("swp1"), "{state}: names the holder: {error}");
        assert_eq!(h.mgr.current_config, before, "{state}");
        assert_eq!(h.peers_at(ll(2)), [swp1_key(2)], "{state}");
        // Reload preflights are read-only: neither counts an admission.
        assert_eq!(
            bmp_identity_conflict_metric(&h.mgr.metrics, "refused"),
            refused_before,
            "{state}"
        );
    }
}

/// SIGHUP deletes a bound interface-only neighbor through the real
/// generation executor: the generation skips the bound peer whose neighbor
/// the candidate no longer has, and the port reconcile ends it after the
/// commit.
#[tokio::test]
async fn a_reload_generation_deletes_a_bound_interface_only_neighbor() {
    let mut h = harness(&["swp1", "swp2"], &[("swp1", 7, true), ("swp2", 8, true)]);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    h.bind("swp2", Some(endpoint(3, 8))).await;
    let swp2 = PeerKey::new(IpAddr::V6(ll(3)), Some("swp2".into()), None);
    let swp2_session = h.session(&swp2);
    let candidate = config_with(&port_stanza("swp2", ""));
    let actions =
        crate::config::plan_reload_peer_actions(&h.mgr.current_config, &candidate).unwrap();
    // Mutation-red: without the skip the generation is rejected for the
    // bound peer that has no record in the candidate.
    let outcome = Box::pin(h.mgr.apply_reload_generation(
        candidate,
        actions,
        crate::config::PreparedDatasetGeneration::default(),
    ))
    .await;
    assert!(
        matches!(
            outcome,
            crate::peer_manager::generation::ReloadGenerationOutcome::Applied(_)
        ),
        "{outcome:?}"
    );
    h.reconcile().await;
    assert!(
        !h.mgr.peers.contains_key(&swp1_key(2)),
        "deleted after commit"
    );
    assert_eq!(h.session(&swp2), swp2_session, "the other neighbor is kept");
}

/// A transaction's policy-only edit reaches a bound interface-only peer
/// live: the target names the interface, the peer manager applies it to the
/// bound peer, and the session is kept.
#[tokio::test]
async fn a_policy_impact_target_reaches_the_bound_interface_only_peer() {
    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    let session = h.session(&swp1_key(2));
    let deny = rustbgpd_policy::PolicyChain::new(vec![rustbgpd_policy::Policy {
        entries: vec![],
        default_action: rustbgpd_policy::PolicyAction::Deny,
    }]);
    let target = rustbgpd_api::peer_types::ResolvedPeerPolicy {
        address: IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
        interface: Some("swp1".into()),
        vrf: None,
        import_policy: Some(deny.clone()),
        export_policy: None,
    };
    // Mutation-red: without the interface mapping the target names no peer.
    let priors = h
        .mgr
        .apply_policy_impact_snapshot(vec![target], Vec::new())
        .await
        .unwrap();
    assert_eq!(priors.len(), 1);
    assert_eq!(
        priors[0].address,
        IpAddr::V6(ll(2)),
        "prior is the bound peer"
    );
    assert_eq!(
        h.mgr.peers[&swp1_key(2)].import_policy.as_ref(),
        Some(&deny)
    );
    assert_eq!(h.session(&swp1_key(2)), session, "session kept");
}

/// A rebind follows the configured admin state only when it changed, and
/// otherwise keeps the operator's toggle.
#[tokio::test]
async fn a_rebind_follows_a_changed_admin_down_and_keeps_an_operator_toggle() {
    let config = |admin_down: bool, hold: u16| {
        config_with(&port_stanza(
            "swp1",
            &format!(
                "hold_time = {hold}\n{}",
                if admin_down {
                    "admin_down = true\n"
                } else {
                    ""
                }
            ),
        ))
    };
    let mut h = harness(&[], &[("swp1", 7, true)]);
    h.reload(config(true, 90)).await;
    // Unbound, the configured hold is the row's owner.
    // Mutation-red: reporting every unbound hold as an operator disable.
    let unbound = h.mgr.unbound_interface_only_infos();
    assert_eq!(
        (unbound[0].enabled, unbound[0].admin_down_reason),
        (false, Some(AdminDownReason::ConfigAdminDown))
    );
    h.bind("swp1", Some(endpoint(2, 7))).await;
    assert!(!h.mgr.peers[&swp1_key(2)].enabled, "configured down");

    // Mutation-red (AND of the old toggle): clearing admin_down left the
    // replacement disabled.
    h.reload(config(false, 90)).await;
    assert!(
        h.mgr.peers[&swp1_key(2)].enabled,
        "a cleared admin_down enables"
    );

    // An operator disable survives an unrelated edit.
    h.mgr.disable_peer(swp1_key(2), None).await.unwrap();
    h.reload(config(false, 60)).await;
    assert_eq!(h.mgr.peers[&swp1_key(2)].hold_time, Some(60), "rebound");
    assert!(!h.mgr.peers[&swp1_key(2)].enabled, "operator disable kept");
}

/// What holds the only neighbor, which has no endpoint, down.
fn unbound_state(h: &Harness) -> Option<AdminDownReason> {
    let rows = h.mgr.unbound_interface_only_infos();
    assert_eq!(rows[0].enabled, rows[0].admin_down_reason.is_none());
    rows[0].admin_down_reason
}

/// `bgp_peer_admin_enabled` of the neighbor on `swp1`.
fn admin_gauge(h: &Harness) -> Option<bool> {
    let gauge = sample(
        h,
        "bgp_peer_admin_enabled",
        &[("peer", "interface:swp1"), ("interface", "swp1")],
    );
    gauge.map(|value| value > 0.0)
}

/// An `admin_down` edit takes effect while the neighbor has no endpoint: a
/// later clear neither revives the countdown nor lifts the latch.
#[tokio::test(start_paused = true)]
async fn an_unbound_neighbor_follows_each_admin_down_edit() {
    let config = |line: &str| {
        config_with(&port_stanza(
            "swp1",
            &format!("max_prefix_restart_seconds = 60\n{line}"),
        ))
    };
    let down = "admin_down = true\n";
    // `before` is configured when the prefix limit stops the neighbor. An
    // operator had enabled the one configured down.
    for (before, edits) in [("", [down, ""]), (down, ["", down])] {
        let mut h = harness(&[], &[("swp1", 7, true)]);
        h.reload(config(before)).await;
        h.bind("swp1", Some(endpoint(2, 7))).await;
        let key = swp1_key(2);
        let session = h.mgr.peers[&key].session_id();
        h.mgr
            .install_max_prefix_latch(key.clone(), session, "max-prefix".into(), Some(60));
        h.mgr.peers.get_mut(&key).unwrap().enabled = false;
        h.links_changed(snapshot(true, &[("swp1", 7, false)]));
        h.reconcile().await;
        assert!(!h.mgr.peers.contains_key(&key));
        let remaining = |h: &Harness| {
            h.mgr.unbound_interface_only_infos()[0].max_prefix_restart_remaining_millis
        };
        assert!(remaining(&h).is_some());
        // A staged edit that rolls back leaves the countdown alone.
        h.mgr.config_snapshot_staged = true;
        h.reload(config(edits[0])).await;
        h.mgr.config_snapshot_staged = false;
        h.reload(config(before)).await;
        assert!(remaining(&h).is_some());
        for edit in edits {
            h.reload(config(edit)).await;
            assert_eq!(unbound_state(&h), Some(AdminDownReason::MaxPrefixLatched));
            assert_eq!(admin_gauge(&h), Some(false));
        }
        assert_eq!(remaining(&h), None);
        h.links_changed(snapshot(true, &[("swp1", 7, true)]));
        h.bind("swp1", Some(endpoint(3, 7))).await;
        let next = swp1_key(3);
        tokio::time::advance(std::time::Duration::from_secs(61)).await;
        h.mgr.handle_due_max_prefix_restarts().await;
        assert!(!h.mgr.peers[&next].enabled, "no automatic restart");
        assert!(h.mgr.max_prefix_latches.contains_key(&next));
    }
    // Without an incident, an operator's own disable survives both edits, but
    // an enable ends with the `admin_down` it overrode. The row without an
    // endpoint already shows what the next one gets.
    let (by_config, by_operator) = (AdminDownReason::ConfigAdminDown, AdminDownReason::Operator);
    for (before, operator, edits, held) in [
        ("", None, &[down, ""][..], None),
        ("", Some(false), &[down, ""], Some(by_operator)),
        ("", Some(false), &[down], Some(by_config)),
        (down, Some(true), &["", down], Some(by_config)),
        (down, Some(true), &[], None),
        (down, None, &[down, ""], None),
        (down, None, &[], Some(by_config)),
    ] {
        let mut h = harness(&[], &[("swp1", 7, true)]);
        h.reload(config(before)).await;
        h.bind("swp1", Some(endpoint(2, 7))).await;
        match operator {
            Some(true) => h.mgr.enable_peer(swp1_key(2)).await.unwrap(),
            Some(false) => h.mgr.disable_peer(swp1_key(2), None).await.unwrap(),
            None => {}
        }
        h.links_changed(snapshot(true, &[("swp1", 7, false)]));
        h.reconcile().await;
        let case = format!("{before:?} {operator:?} {edits:?}");
        for edit in edits {
            h.reload(config(edit)).await;
            assert_eq!(admin_gauge(&h), Some(unbound_state(&h).is_none()), "{case}");
        }
        assert_eq!(unbound_state(&h), held, "{case}");
        h.links_changed(snapshot(true, &[("swp1", 7, true)]));
        h.bind("swp1", Some(endpoint(3, 7))).await;
        let managed = &h.mgr.peers[&swp1_key(3)];
        assert_eq!(managed.enabled, held.is_none(), "{case}");
    }
}

/// `admin_down` reaches the countdown of a neighbor that loses its endpoint in
/// the same round, and of one that learns its next while the edit is staged.
#[tokio::test(start_paused = true)]
async fn admin_down_cancels_the_restart_across_a_rebind() {
    let config = |line: &str| {
        config_with(&port_stanza(
            "swp1",
            &format!("max_prefix_restart_seconds = 60\n{line}"),
        ))
    };
    let down = "admin_down = true\n";
    for staged in [false, true] {
        let mut h = harness(&[], &[("swp1", 7, true)]);
        h.reload(config("")).await;
        h.bind("swp1", Some(endpoint(2, 7))).await;
        let key = swp1_key(2);
        let session = h.mgr.peers[&key].session_id();
        h.mgr
            .install_max_prefix_latch(key.clone(), session, "max-prefix".into(), Some(60));
        h.mgr.peers.get_mut(&key).unwrap().enabled = false;
        h.links_changed(snapshot(true, &[("swp1", 7, false)]));
        if staged {
            h.reconcile().await;
            h.mgr.config_snapshot_staged = true;
            h.reload(config(down)).await;
        } else {
            h.reload(config(down)).await;
            h.reload(config("")).await;
        }
        h.links_changed(snapshot(true, &[("swp1", 7, true)]));
        h.bind("swp1", Some(endpoint(3, 7))).await;
        h.mgr.config_snapshot_staged = false;
        h.reconcile().await;
        tokio::time::advance(std::time::Duration::from_secs(61)).await;
        h.mgr.handle_due_max_prefix_restarts().await;
        assert!(!h.mgr.peers[&swp1_key(3)].enabled, "staged {staged}");
    }
}

/// A label is no session setting: an edit of `description`, its undo and its
/// removal keep the bound peer's session.
#[tokio::test]
async fn a_description_edit_keeps_the_bound_session() {
    let config = |line: &str| config_with(&port_stanza("swp1", line));
    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    let key = swp1_key(2);
    let session = h.mgr.peers[&key].session_id();
    for (line, description) in [
        ("description = \"rack 1\"\n", "rack 1"),
        ("description = \"rack 2\"\n", "rack 2"),
        ("", "fe80::2"),
    ] {
        let rebinds = crate::config::interface_only_rebinds(&h.mgr.current_config, &config(line));
        assert_eq!(rebinds, [""; 0]);
        h.reload(config(line)).await;
        assert_eq!(h.mgr.peers[&key].session_id(), session, "{line}");
        assert_eq!(h.mgr.peers[&key].description, description);
    }
}

/// Without a peer on the interface there is no session that could reset.
#[tokio::test]
async fn a_live_diff_counts_only_a_bound_neighbor_as_a_reset() {
    let edited = config_with(&port_stanza("swp1", "hold_time = 60\n"));
    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    assert_eq!(h.mgr.live_rotation_diff(&edited).session_reset_entries(), 0);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    assert_eq!(h.mgr.live_rotation_diff(&edited).session_reset_entries(), 1);
}

/// Configuring `admin_down` on a latched neighbor cancels its restart, as on
/// a static neighbor: the latch stays, and only an enable lifts it.
#[tokio::test(start_paused = true)]
async fn a_configured_admin_down_cancels_a_carried_max_prefix_restart() {
    let config = |line: &str| {
        config_with(&port_stanza(
            "swp1",
            &format!("max_prefix_restart_seconds = 60\n{line}"),
        ))
    };
    let mut h = harness(&[], &[("swp1", 7, true)]);
    h.reload(config("")).await;
    h.bind("swp1", Some(endpoint(2, 7))).await;
    let key = swp1_key(2);
    let session = h.mgr.peers[&key].session_id();
    h.mgr
        .install_max_prefix_latch(key.clone(), session, "max-prefix".into(), Some(60));
    h.mgr.peers.get_mut(&key).unwrap().enabled = false;

    h.reload(config("description = \"edited\"\n")).await;
    assert!(
        h.mgr.max_prefix_latches[&key].deadline.is_some(),
        "an unrelated edit keeps the countdown"
    );
    h.reload(config("admin_down = true\n")).await;
    assert_eq!(h.mgr.max_prefix_latches[&key].deadline, None);
    tokio::time::advance(std::time::Duration::from_secs(61)).await;
    h.mgr.handle_due_max_prefix_restarts().await;
    assert!(!h.mgr.peers[&key].enabled, "still configured down");
}

/// A config rebind keeps the endpoint the peer ran on when discovery holds
/// no binding for it (an expired RA, or an inbound-learned endpoint).
#[tokio::test]
async fn a_rebind_keeps_the_endpoint_without_a_discovery_binding() {
    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    h.bind("swp1", None).await;
    assert!(
        h.mgr.peers.contains_key(&swp1_key(2)),
        "lost binding keeps the peer"
    );
    // Mutation-red: retiring without keeping the endpoint leaves no peer.
    h.reload(config_with(&port_stanza("swp1", "remote_asn = 65002\n")))
        .await;
    let rebound = &h.mgr.peers[&swp1_key(2)];
    assert_eq!(rebound.transport_config.peer.remote_asn, 65002);
    assert_eq!(rebound.transport_config.peer_scope_id, Some(7));

    // A link that went down in between invalidates it.
    h.links_changed(snapshot(true, &[("swp1", 7, false)]));
    h.reconcile().await;
    assert!(!h.mgr.peers.contains_key(&swp1_key(2)));
}

#[tokio::test]
async fn a_rebind_does_not_turn_an_inbound_address_into_a_live_ra() {
    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    h.answer_retention();
    let key = swp1_key(2);
    let client = inbound(&mut h, 2, 7).await;
    h.reload(config_with(&port_stanza("swp1", "hold_time = 60\n")))
        .await;
    drop(client);
    assert!(h.mgr.peers.contains_key(&key));
    h.mgr
        .note_unnumbered_session_state(&key, SessionState::OpenConfirm, SessionState::Established);
    h.mgr.note_unnumbered_session_idle(&key);
    h.reconcile().await;
    assert_eq!(h.peers_at(ll(2)), []);
    let _moved = inbound(&mut h, 3, 7).await;
    assert!(h.mgr.peers.contains_key(&swp1_key(3)));
}

/// The first discovery actor that fails to start is retried until it starts.
#[tokio::test]
async fn a_discovery_actor_that_fails_to_start_is_retried() {
    let (mut h, launched) = Harness::without_discovery(&[("swp1", 7, true)]);
    let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let sink = Arc::clone(&launched);
    let counter = Arc::clone(&attempts);
    h.mgr.unnumbered_runtime.spawn = Box::new(move |_, _| {
        if counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
            return Err("transient".to_string());
        }
        let (discovery, commands) = RaDiscovery::recording();
        sink.lock().unwrap().push(commands);
        Ok((discovery, crate::ra_discovery::event_channel().1))
    });
    h.reload(config_with(&port_stanza("swp1", ""))).await;
    assert!(launched.lock().unwrap().is_empty());
    for name in [
        "bgp_rfc8212_missing_import_policy",
        "bgp_rfc8212_missing_export_policy",
        "bgp_peer_info",
    ] {
        assert!(
            sample(&h, name, &[("peer", "interface:swp1")]).is_some(),
            "{name} missing during retry"
        );
    }
    // Mutation-red: with no deadline outside the actor nothing retries.
    assert!(h.mgr.unnumbered_retry_at().is_some(), "retry armed");
    h.mgr.unnumbered_retry_due();
    h.reconcile().await;
    assert_eq!(launched.lock().unwrap().len(), 1, "started on retry");
    assert_eq!(attempts.load(std::sync::atomic::Ordering::SeqCst), 2);
}

#[tokio::test]
async fn removal_before_discovery_retry_reaps_configured_metrics() {
    let (mut h, _) = Harness::without_discovery(&[("swp1", 7, true)]);
    h.mgr.unnumbered_runtime.spawn = Box::new(|_, _| Err("transient".to_string()));
    let mut config = config_with(&port_stanza("swp1", ""));
    config.global.ebgp_requires_policy = Some(true);
    h.reload(config).await;
    let peer = [("peer", "interface:swp1")];
    assert_eq!(
        sample(&h, "bgp_rfc8212_missing_import_policy", &peer),
        Some(1.0)
    );
    h.reload(config_with("")).await;
    assert_eq!(sample(&h, "bgp_rfc8212_missing_import_policy", &peer), None);
    assert_eq!(sample(&h, "bgp_rfc8212_missing_export_policy", &peer), None);
    assert_eq!(sample(&h, "bgp_peer_info", &peer), None);
}

/// A settings rebind keeps the address the session ran on, even when
/// discovery has meanwhile bound another router's address.
#[tokio::test]
async fn a_settings_rebind_keeps_the_working_address_over_a_new_discovery_binding() {
    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    h.mgr.note_unnumbered_session_state(
        &swp1_key(2),
        SessionState::OpenConfirm,
        SessionState::Established,
    );
    h.bind("swp1", Some(endpoint(3, 7))).await;
    assert!(h.mgr.peers.contains_key(&swp1_key(2)), "Established kept");
    // Mutation-red (get_or_insert): the rebind moves the peer to fe80::3.
    h.reload(config_with(&port_stanza("swp1", "hold_time = 60\n")))
        .await;
    assert_eq!(h.mgr.peers[&swp1_key(2)].hold_time, Some(60));
    assert!(!h.mgr.peers.contains_key(&swp1_key(3)));
}

/// An operator's graceful-shutdown advertisement outlives a settings
/// rebind, as it does a static neighbor's reconfigure.
#[tokio::test(start_paused = true)]
async fn a_settings_rebind_keeps_graceful_shutdown() {
    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    // The session is not Established, so its outbound refresh times out;
    // the intent is stored regardless.
    let _ = h.mgr.set_graceful_shutdown(Some(swp1_key(2)), true).await;
    assert!(h.mgr.peers[&swp1_key(2)].advertise_graceful_shutdown);
    let session = h.session(&swp1_key(2));
    h.reload(config_with(&port_stanza("swp1", "hold_time = 60\n")))
        .await;
    assert_ne!(h.session(&swp1_key(2)), session, "rebound");
    // Mutation-red: without the held flag the new peer advertises nothing.
    assert_eq!(h.mgr.drain_at_spawn, Some(true), "before refresh replay");
    assert!(h.mgr.peers[&swp1_key(2)].advertise_graceful_shutdown);
}

/// Neighbor listings report an interface-only neighbor by its interface:
/// a bound one through its peer with the learned address, an unbound one
/// as a row of its own with where discovery stands, both with the
/// configured `remote_asn` mode.
#[tokio::test]
async fn listed_rows_report_discovery_state_learned_address_and_mode() {
    use rustbgpd_api::peer_types::{NeighborDiscoveryState, RemoteAsnMode};
    let mut h = harness(
        &["swp1", "swp2", "swp3"],
        &[("swp1", 7, true), ("swp2", 8, false)],
    );
    h.bind("swp1", Some(endpoint(2, 7))).await;
    let rows = h.mgr.list_peers().await;
    let row = |interface: &str| {
        rows.iter()
            .find(|info| info.interface.as_deref() == Some(interface))
            .unwrap_or_else(|| panic!("no row for {interface}"))
    };
    // Mutation-red: without the unbound rows, swp2 and swp3 are absent.
    assert_eq!(rows.len(), 3);
    let bound = row("swp1");
    let state = bound.interface_only.as_ref().expect("interface-only");
    assert_eq!(state.discovery, NeighborDiscoveryState::Bound);
    assert_eq!(state.learned_address, Some(ll(2)));
    assert_eq!(bound.remote_asn_mode, RemoteAsnMode::External);
    for (interface, discovery) in [
        ("swp2", NeighborDiscoveryState::LinkDown),
        ("swp3", NeighborDiscoveryState::InterfaceMissing),
    ] {
        let unbound = row(interface);
        let state = unbound.interface_only.as_ref().expect("interface-only");
        assert_eq!(state.discovery, discovery, "{interface}");
        assert_eq!(state.learned_address, None);
        assert_eq!(unbound.remote_asn_mode, RemoteAsnMode::External);
        assert!(!unbound.stale);
    }
    // A link that comes up without a binding is awaiting discovery.
    h.links_changed(snapshot(true, &[("swp1", 7, true), ("swp2", 8, true)]));
    let rows = h.mgr.list_peers().await;
    let swp2 = rows
        .iter()
        .find(|info| info.interface.as_deref() == Some("swp2"))
        .unwrap();
    assert_eq!(
        swp2.interface_only.as_ref().unwrap().discovery,
        NeighborDiscoveryState::AwaitingDiscovery
    );
}

/// Unbound interface-only rows are projected from configured settings: a
/// listing compiles no policy chain, and each row's RFC 8212 status is the
/// one the neighbor's compiled chains give.
#[tokio::test]
async fn unbound_rows_compile_no_policy_and_keep_the_compiled_rfc8212_status() {
    use rustbgpd_api::peer_types::Rfc8212PolicyStatus as Status;
    let mut h = harness(&["swp1", "swp2", "swp3"], &[("swp1", 7, true)]);
    h.mgr.current_config = toml::from_str(
        r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
ebgp_requires_policy = true

[global.telemetry]
log_format = "json"

[policy.definitions.permit-all]
default_action = "permit"

[peer_groups.edge]
export_policy_chain = ["permit-all"]

[[neighbors]]
interface = "swp1"
remote_asn = "external"
import_policy_chain = ["permit-all"]
export_policy_chain = ["permit-all"]

[[neighbors]]
interface = "swp2"
remote_asn = "external"
peer_group = "edge"

[[neighbors]]
interface = "swp3"
remote_asn = "internal"
"#,
    )
    .unwrap();

    let before = crate::config::POLICY_RESOLUTIONS.with(std::cell::Cell::get);
    let rows = h.mgr.list_peers().await;
    // Mutation-red: resolving each unbound row's chains counts here.
    assert_eq!(
        crate::config::POLICY_RESOLUTIONS.with(std::cell::Cell::get),
        before,
        "no policy compiled for unbound rows"
    );
    assert_eq!(rows.len(), 3);
    let enforced_by = h.mgr.current_config.rfc8212_posture().policy_effective;
    for (interface, expected) in [
        ("swp1", (Status::Present, Status::Present)),
        ("swp2", (Status::Missing, Status::Present)),
        ("swp3", (Status::NotRequired, Status::NotRequired)),
    ] {
        let row = rows
            .iter()
            .find(|info| info.interface.as_deref() == Some(interface))
            .unwrap();
        let reported = (row.rfc8212_import_policy, row.rfc8212_export_policy);
        assert_eq!(reported, expected, "{interface}");
        let neighbor = h
            .mgr
            .current_config
            .neighbors
            .interface_only_on(interface)
            .unwrap();
        let compiled = h
            .mgr
            .current_config
            .resolve_bound_interface_neighbor(neighbor, ll(1), 0)
            .unwrap();
        let enforced = enforced_by && compiled.rfc8212_external;
        assert_eq!(
            reported,
            (
                super::snapshot::rfc8212_status(
                    enforced,
                    compiled.import_policy.as_ref(),
                    crate::config::RFC8212_MISSING_IMPORT_POLICY,
                ),
                super::snapshot::rfc8212_status(
                    enforced,
                    compiled.export_policy.as_ref(),
                    crate::config::RFC8212_MISSING_EXPORT_POLICY,
                ),
            ),
            "{interface}: as the compiled chains report"
        );
    }
}

/// A bound session that answers its state query with `reported`, and then,
/// before it handles its next command, processes a KEEPALIVE and becomes
/// Established: the actor's own command order pins the race between the
/// manager's state read and its retirement.
fn establishes_after_its_state_query(
    peer_addr: IpAddr,
    reported: SessionState,
    shutdowns: Arc<std::sync::atomic::AtomicU32>,
) -> PeerHandle {
    let (tx, mut rx) = mpsc::channel::<PeerCommand>(8);
    let task = tokio::spawn(async move {
        let mut state = reported;
        while let Some(command) = rx.recv().await {
            match command {
                PeerCommand::QueryState { reply } => {
                    let _ = reply.send(policy_test_peer_state(peer_addr, state));
                    state = SessionState::Established;
                }
                PeerCommand::ShutdownUnlessEstablished { reply, .. } => {
                    let shut_down = state != SessionState::Established;
                    let _ = reply.send(Ok(shut_down));
                    if shut_down {
                        shutdowns.fetch_add(1, Ordering::SeqCst);
                        break;
                    }
                }
                PeerCommand::Shutdown => {
                    shutdowns.fetch_add(1, Ordering::SeqCst);
                    break;
                }
                _ => {}
            }
        }
        Ok(())
    });
    PeerHandle::from_parts(tx, task)
}

/// An address change read the bound session as `OpenConfirm`, and the
/// session reached Established before the retirement: the Established
/// session survives and discovery is told it is Established.
#[tokio::test]
async fn an_address_change_never_retires_a_session_established_after_the_state_read() {
    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    let shutdowns = Arc::new(std::sync::atomic::AtomicU32::new(0));
    h.replace_session(
        &swp1_key(2),
        establishes_after_its_state_query(
            IpAddr::V6(ll(2)),
            SessionState::OpenConfirm,
            shutdowns.clone(),
        ),
    );
    h.drain();

    // Mutation-red: retiring on the state read alone shuts it down.
    h.bind("swp1", Some(endpoint(3, 7))).await;
    assert_eq!(shutdowns.load(Ordering::SeqCst), 0, "never shut down");
    assert_eq!(h.peers_at(ll(2)), [swp1_key(2)], "Established session kept");
    assert_eq!(h.peers_at(ll(3)), []);
    assert_eq!(
        h.drain(),
        [Command::SessionEstablished("swp1".into(), ll(2))]
    );
}

/// The same guarantee on the inbound-learning path, which retires a bound
/// session it read as down for a connection from a new address.
#[tokio::test]
async fn an_inbound_address_change_never_retires_a_session_established_after_the_state_read() {
    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    let _client = inbound(&mut h, 2, 7).await;
    let shutdowns = Arc::new(std::sync::atomic::AtomicU32::new(0));
    h.replace_session(
        &swp1_key(2),
        establishes_after_its_state_query(
            IpAddr::V6(ll(2)),
            SessionState::Active,
            shutdowns.clone(),
        ),
    );

    // Mutation-red: retiring on the state read alone shuts it down.
    let _client = inbound(&mut h, 3, 7).await;
    assert_eq!(shutdowns.load(Ordering::SeqCst), 0, "never shut down");
    assert_eq!(h.peers_at(ll(2)), [swp1_key(2)], "Established session kept");
    assert_eq!(h.peers_at(ll(3)), []);
    assert_eq!(dropped(&h, "unconfigured"), 1.0, "the refusal is counted");
}

/// Confirmed carrier loss and interface recreation stay unconditional: an
/// Established session on the lost link is retired.
#[tokio::test]
async fn carrier_loss_and_recreation_retire_an_established_session() {
    for recreated in [false, true] {
        let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
        h.bind("swp1", Some(endpoint(2, 7))).await;
        h.replace_session(
            &swp1_key(2),
            fake_peer_handle(
                IpAddr::V6(ll(2)),
                SessionState::Established,
                None,
                Arc::new(FakePeerCounters::default()),
            ),
        );
        // Mutation-red: making these retirements conditional keeps the
        // session on a link that is gone.
        let links = if recreated {
            [("swp1", 9, true)]
        } else {
            [("swp1", 7, false)]
        };
        h.links_changed(snapshot(true, &links));
        h.reconcile().await;
        assert_eq!(h.peers_at(ll(2)), [], "retired (recreated: {recreated})");
    }
}

/// Hold an unclaimed conditional command until its caller withdraws it.
/// The receipt reports consumption; a withdrawn command leaves the actor live.
fn retirement_answered_after_release(
    peer_addr: IpAddr,
    release: oneshot::Receiver<()>,
    exited: oneshot::Sender<()>,
) -> PeerHandle {
    let (tx, mut rx) = mpsc::channel::<PeerCommand>(8);
    let task = tokio::spawn(async move {
        let mut release = Some(release);
        let mut checked = Some(exited);
        while let Some(command) = rx.recv().await {
            match command {
                PeerCommand::QueryState { reply } => {
                    let _ = reply.send(policy_test_peer_state(peer_addr, SessionState::Active));
                }
                PeerCommand::ShutdownUnlessEstablished { reply, ticket }
                | PeerCommand::ShutdownUnlessConnected { reply, ticket } => {
                    if let Some(release) = release.take() {
                        let _ = release.await;
                    }
                    let claimed = ticket.claim();
                    if let Some(checked) = checked.take() {
                        let _ = checked.send(());
                    }
                    if claimed {
                        let _ = reply.send(Ok(true));
                        break;
                    }
                }
                PeerCommand::Shutdown => break,
                _ => {}
            }
        }
        drop(rx);
        Ok(())
    });
    PeerHandle::from_parts(tx, task)
}

/// A withdrawn command leaves the original session alive. A returning
/// binding keeps it; an expired binding starts a fresh conditional release.
async fn settle_an_unanswered_retirement(reverted: bool) {
    {
        let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
        h.answer_retention();
        h.bind("swp1", Some(endpoint(2, 7))).await;
        let (release, released) = oneshot::channel();
        let (exited_tx, exited) = oneshot::channel();
        h.replace_session(
            &swp1_key(2),
            retirement_answered_after_release(IpAddr::V6(ll(2)), released, exited_tx),
        );
        h.bind("swp1", Some(endpoint(3, 7))).await;
        assert_eq!(h.peers_at(ll(2)), [swp1_key(2)], "kept on doubt");
        assert!(h.mgr.unnumbered_retry_at().is_some(), "retry armed");

        let session_id = h.mgr.peers[&swp1_key(2)].session_id();
        // The actor observes the withdrawn ticket without ending its session.
        release.send(()).unwrap();
        exited.await.unwrap();

        // The unchanged endpoint must not replace a still-live actor.
        let back = reverted.then(|| endpoint(2, 7));
        h.bind("swp1", back).await;
        if !reverted {
            assert_eq!(h.peers_at(ll(2)), [], "released");
            return;
        }
        assert_eq!(h.peers_at(ll(2)), [swp1_key(2)]);
        assert_eq!(h.mgr.peers[&swp1_key(2)].session_id(), session_id);
        assert!(
            matches!(
                h.mgr.peers[&swp1_key(2)]
                    .handle()
                    .query_state_outcome(Duration::from_secs(1))
                    .await,
                rustbgpd_transport::StateQueryOutcome::State(_)
            ),
            "the withdrawn retirement keeps the live session"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn an_unanswered_retirement_then_an_expired_endpoint_releases_the_address() {
    settle_an_unanswered_retirement(false).await;
}

#[tokio::test(start_paused = true)]
async fn a_withdrawn_retirement_then_a_reverted_endpoint_keeps_the_session() {
    settle_an_unanswered_retirement(true).await;
}

/// A pending inbound connection from the bound address has reported its OPEN
/// and holds the peer's KEEPALIVE. Retiring the primary would let the
/// retirement's own notification drain promote that candidate, which then
/// establishes only to be deleted: the binding is kept instead.
#[tokio::test]
async fn an_address_change_never_promotes_a_pending_candidate_into_a_retired_peer() {
    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    let primary = Arc::new(FakePeerCounters::default());
    h.replace_session(
        &swp1_key(2),
        fake_peer_handle(
            IpAddr::V6(ll(2)),
            SessionState::Active,
            None,
            primary.clone(),
        ),
    );
    let mut client = inbound(&mut h, 2, 7).await;
    assert!(h.mgr.peers[&swp1_key(2)].pending_inbound.is_some());
    let mut buf = BytesMut::with_capacity(4096);
    // The candidate has the peer's OPEN and KEEPALIVE and reported the OPEN;
    // it stays queued for the next drain.
    let open_received =
        super::collision::candidate_open_exchange(&mut h.mgr, &mut client, &mut buf).await;
    h.mgr.session_notify_tx.send(open_received).unwrap();

    // Mutation-red: retiring with a candidate pending shuts the primary down,
    // and the drain promotes the candidate before the deletion.
    h.bind("swp1", Some(endpoint(3, 7))).await;
    assert_eq!(primary.shutdown.load(Ordering::SeqCst), 0, "primary kept");
    assert_eq!(h.peers_at(ll(2)), [swp1_key(2)]);
    assert!(
        h.mgr.peers[&swp1_key(2)].pending_inbound.is_some(),
        "candidate still pending"
    );
    assert_eq!(h.peers_at(ll(3)), []);
}

/// A successful release discovers retention left after its first check.
/// A staged replacement preserves that stopped peer and its GR ownership.
async fn an_exited_peer_whose_deferred_replacement_expired(
    retained: bool,
) -> (Harness, Arc<std::sync::Mutex<PeerRetention>>) {
    let (mut h, retention, _) = retention_left_after_the_check().await;
    if !retained {
        *retention.lock().unwrap() = PeerRetention {
            stale_routes: 0,
            next_deadline: None,
        };
    }

    h.mgr.config_snapshot_staged = true;
    h.bind("swp1", Some(endpoint(3, 7))).await;
    assert_eq!(h.peers_at(ll(2)), [swp1_key(2)], "kept while staged");
    assert_eq!(h.peers_at(ll(3)), [], "replacement deferred");
    // The expiry leaves the stopped peer to its retention at once: a
    // release binds nothing, so it does not wait for the stage.
    let asked = h.retention_queries.load(Ordering::SeqCst);
    h.bind("swp1", None).await;
    assert!(
        h.retention_queries.load(Ordering::SeqCst) > asked,
        "decided by the retention"
    );
    h.mgr.config_snapshot_staged = false;
    h.mgr.unnumbered_retry_due();
    h.reconcile().await;
    (h, retention)
}

/// Nothing retained: the exited peer is released, leaving no stale peer,
/// and a fresh RA at the new endpoint then creates the session normally.
#[tokio::test(start_paused = true)]
async fn an_exited_peer_whose_deferred_replacement_expired_is_released() {
    let (mut h, _) = an_exited_peer_whose_deferred_replacement_expired(false).await;
    // Mutation-red: the old recovery rebinds the exited endpoint instead.
    assert_eq!(h.peers_at(ll(2)), [], "released");
    assert_eq!(h.peers_at(ll(3)), []);
    assert!(h.mgr.peers.is_empty(), "no stale peer");
    assert_eq!(
        h.mgr.unnumbered_owner_of(&swp1_key(2)),
        None,
        "port unbound"
    );

    h.bind("swp1", Some(endpoint(3, 7))).await;
    assert_eq!(h.peers_at(ll(3)), [swp1_key(3)]);
    assert_eq!(h.mgr.unnumbered_owner_of(&swp1_key(3)), Some("swp1"));
    assert!(matches!(
        h.mgr.peers[&swp1_key(3)]
            .handle()
            .query_state_outcome(Duration::from_secs(1))
            .await,
        rustbgpd_transport::StateQueryOutcome::State(_)
    ));
}

/// Routes still retained from the exited session: the peer and its address
/// are kept until the retention ends, then released, and an inbound
/// connection from the new endpoint creates the session normally.
#[tokio::test(start_paused = true)]
async fn an_exited_peer_whose_deferred_replacement_expired_waits_on_its_retention() {
    let (mut h, retention) = an_exited_peer_whose_deferred_replacement_expired(true).await;
    // Mutation-red: deleting the exited peer in the staged pass purges it.
    assert_eq!(h.peers_at(ll(2)), [swp1_key(2)], "kept while retained");
    let deadline = h
        .mgr
        .unnumbered_retry_at()
        .expect("checked again at the RIB's timer");

    tokio::time::sleep_until(deadline).await;
    *retention.lock().unwrap() = PeerRetention {
        stale_routes: 0,
        next_deadline: None,
    };
    h.mgr.unnumbered_retry_due();
    h.reconcile().await;
    assert_eq!(h.peers_at(ll(2)), [], "released once nothing is retained");
    assert!(h.mgr.peers.is_empty());

    let _client = inbound(&mut h, 3, 7).await;
    assert_eq!(h.peers_at(ll(3)), [swp1_key(3)]);
    assert_eq!(h.mgr.unnumbered_owner_of(&swp1_key(3)), Some("swp1"));
}

/// Confirmed carrier loss and interface recreation stay unconditional while
/// a retirement is unsettled: the unresponsive session is not read first,
/// and a session that has exited is not rebound at the vanished index.
async fn a_lost_link_overrides_an_unsettled_retirement(recreated: bool, exits: bool) {
    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    let (release, released) = oneshot::channel();
    let (exited_tx, exited) = oneshot::channel();
    h.replace_session(
        &swp1_key(2),
        retirement_answered_after_release(IpAddr::V6(ll(2)), released, exited_tx),
    );
    h.bind("swp1", Some(endpoint(3, 7))).await;
    assert_eq!(h.peers_at(ll(2)), [swp1_key(2)], "unsettled");
    // Unreleased, the session answers nothing more.
    let _held = if exits {
        release.send(()).unwrap();
        exited.await.unwrap();
        h.mgr.peers[&swp1_key(2)]
            .handle()
            .commands_sender()
            .send(PeerCommand::Shutdown)
            .await
            .unwrap();
        assert!(matches!(
            h.mgr.peers[&swp1_key(2)]
                .handle()
                .query_state_outcome(Duration::from_secs(1))
                .await,
            rustbgpd_transport::StateQueryOutcome::SessionGone
        ));
        None
    } else {
        Some(release)
    };

    let links = if recreated {
        [("swp1", 9, true)]
    } else {
        [("swp1", 7, false)]
    };
    // Mutation-red: settling first blocks on the unresponsive session, or
    // rebinds an exited one at the old index.
    h.links_changed(snapshot(true, &links));
    h.reconcile().await;
    assert_eq!(
        h.peers_at(ll(2)),
        [],
        "retired (recreated: {recreated}, exits: {exits})"
    );
}

#[tokio::test(start_paused = true)]
async fn carrier_loss_retires_an_unresponsive_session_with_an_unsettled_retirement() {
    a_lost_link_overrides_an_unsettled_retirement(false, false).await;
}

#[tokio::test(start_paused = true)]
async fn recreation_retires_an_unresponsive_session_with_an_unsettled_retirement() {
    a_lost_link_overrides_an_unsettled_retirement(true, false).await;
}

#[tokio::test(start_paused = true)]
async fn recreation_never_rebinds_an_exited_session_at_the_old_index() {
    a_lost_link_overrides_an_unsettled_retirement(true, true).await;
}

// ---------------------------------------------------------------------------
// ADR-0142 "Lifecycle", BFD: an interface-only neighbor's binding registers
// its single-hop session at runtime through the acknowledged replacement
// path; rebinding replaces it and unbinding removes it.
// ---------------------------------------------------------------------------

struct DelayedBfdReply {
    installed: crate::bfd_runtime::BfdRuntimeConfig,
    reply: oneshot::Sender<Vec<crate::bfd_runtime::BfdStateChange>>,
    states: Vec<crate::bfd_runtime::BfdStateChange>,
}

/// The BFD runtime side of a [`Harness`]: every acknowledged membership the
/// manager asks for, and the state the fake actor reports for each session.
struct BfdSide {
    #[cfg(target_os = "linux")]
    desired: watch::Receiver<crate::bfd_runtime::BfdRuntimeConfig>,
    applied: mpsc::UnboundedReceiver<crate::bfd_runtime::BfdRuntimeConfig>,
    state: Arc<std::sync::Mutex<rustbgpd_bfd::SessionState>>,
    /// Apply the next membership change but leave its reply with the test.
    unanswered: Arc<std::sync::atomic::AtomicBool>,
    delayed: mpsc::UnboundedReceiver<DelayedBfdReply>,
}

impl BfdSide {
    fn next_applied(&mut self) -> crate::bfd_runtime::BfdRuntimeConfig {
        self.applied
            .try_recv()
            .expect("a membership change was acknowledged")
    }

    fn sessions(config: &crate::bfd_runtime::BfdRuntimeConfig) -> Vec<(IpAddr, Option<u32>)> {
        let mut sessions: Vec<_> = config
            .sessions
            .iter()
            .map(|params| (params.peer, params.scope_id))
            .collect();
        sessions.sort();
        sessions
    }
}

/// A harness whose interface-only neighbors run BFD (`strict` or not) with a
/// fake BFD actor acknowledging every membership change.
fn bfd_harness(
    interfaces: &[&str],
    links: &[(&str, u32, bool)],
    strict: bool,
) -> (Harness, BfdSide) {
    attach_bfd(
        harness_with(
            interfaces,
            links,
            &format!("bfd = {{ profile = \"fast\", strict = {strict} }}\n"),
            "[[bfd_profiles]]\nname = \"fast\"\n",
            None,
        ),
        &[],
    )
}

/// A BFD session parameter set for `peer` (scoped when link-local).
fn session_params(peer: IpAddr, scope: Option<u32>) -> crate::bfd_runtime::BfdSessionParams {
    crate::bfd_runtime::BfdSessionParams {
        revision: 1,
        peer,
        peer_label: peer.to_string(),
        peer_interface: String::new(),
        scope_id: scope,
        destination: crate::bfd_runtime::bfd_destination(peer, scope, false).unwrap(),
        desired_min_tx_us: 300_000,
        required_min_rx_us: 300_000,
        detect_mult: 3,
        strict: false,
        enabled: true,
        multihop: false,
        source: None,
    }
}

/// Attach BFD coupling with a fake actor acknowledging every membership
/// change, plus configured single-hop members at `statics` (IPv4). The IPv6
/// and IPv4 single-hop sockets count as already open, so tests bind none.
fn attach_bfd(h: Harness, statics: &[IpAddr]) -> (Harness, BfdSide) {
    let Harness {
        mgr,
        tx,
        commands,
        links,
        rib_rx,
        retention_queries,
    } = h;
    let opened: IpAddr = "fe80::ffff".parse().unwrap();
    let mut configured = HashMap::from([(opened, session_params(opened, Some(1)))]);
    for peer in statics {
        configured.insert(*peer, session_params(*peer, None));
    }
    configured
        .entry("192.0.2.255".parse().unwrap())
        .or_insert_with(|| session_params("192.0.2.255".parse().unwrap(), None));
    let (desired_tx, desired) = watch::channel(crate::bfd_runtime::BfdRuntimeConfig::default());
    #[cfg(not(target_os = "linux"))]
    drop(desired);
    let (_state_tx, state_rx) = crate::bfd_runtime::state_change_channel();
    let (reload_tx, mut reload_rx) = mpsc::channel::<crate::bfd_runtime::BfdReloadCommand>(1);
    let mut mgr = mgr
        .with_bfd_coupling(desired_tx, state_rx, configured)
        .with_bfd_reload(reload_tx);
    mgr.bfd_coupling
        .as_mut()
        .unwrap()
        .configured
        .retain(|peer, _| statics.contains(peer));
    let state = Arc::new(std::sync::Mutex::new(rustbgpd_bfd::SessionState::Down));
    let (applied_tx, applied) = mpsc::unbounded_channel();
    let reported = state.clone();
    let metrics = mgr.metrics.clone();
    let unanswered = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let unanswer = Arc::clone(&unanswered);
    let (delayed_tx, delayed) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Some(command) = reload_rx.recv().await {
            let state = *reported.lock().unwrap();
            // As the actor does, seed each running session's gauge before
            // acknowledging.
            for params in command
                .desired
                .sessions
                .iter()
                .filter(|params| params.enabled)
            {
                let up = state == rustbgpd_bfd::SessionState::Up;
                metrics.record_bfd_state(&params.peer_label, up, up);
            }
            let acks = command
                .desired
                .sessions
                .iter()
                .filter(|params| params.enabled)
                .map(|params| crate::bfd_runtime::BfdStateChange {
                    scope_permit: super::live_scope_permit(params.peer),
                    revision: params.revision,
                    peer: params.peer,
                    state,
                    diagnostic: rustbgpd_bfd::Diagnostic::None,
                    remote_admin_down: false,
                    previous: None,
                })
                .collect();
            if unanswer.swap(false, Ordering::SeqCst) {
                let _ = delayed_tx.send(DelayedBfdReply {
                    installed: command.desired,
                    reply: command.reply,
                    states: acks,
                });
                continue;
            }
            let _ = applied_tx.send(command.desired);
            let _ = command.reply.send(acks);
        }
    });
    (
        Harness {
            mgr,
            tx,
            commands,
            links,
            rib_rx,
            retention_queries,
        },
        BfdSide {
            #[cfg(target_os = "linux")]
            desired,
            applied,
            state,
            unanswered,
            delayed,
        },
    )
}

/// The actor reconciles before acknowledging a bind. Checking only the watch
/// after peer creation would miss a short-lived session at the new address.
#[cfg(target_os = "linux")]
#[tokio::test(start_paused = true)]
async fn disabled_binding_never_answers_bfd_before_enable() {
    for inherited in [true, false] {
        let (mut h, mut bfd) = attach_bfd(
            harness_with(
                &["swp1"],
                &[("swp1", 7, true)],
                "peer_group = \"edge\"\n",
                &format!(
                    "[peer_groups.edge]\nadmin_down = {inherited}\nbfd = {{ profile = \"fast\", strict = true }}\n[[bfd_profiles]]\nname = \"fast\"\nmin_tx_interval = 250\nmin_rx_interval = 350\nmultiplier = 5\n"
                ),
                None,
            ),
            &[],
        );
        let host = if inherited {
            2
        } else {
            h.bind("swp1", Some(endpoint(2, 7))).await;
            assert!(bfd.next_applied().sessions[0].enabled);
            h.mgr.disable_peer(swp1_key(2), None).await.unwrap();
            3
        };
        h.bind("swp1", Some(endpoint(host, 7))).await;
        if !inherited {
            assert!(
                bfd.next_applied().sessions.is_empty(),
                "previous binding retired"
            );
        }
        let first = bfd.next_applied().sessions.pop().unwrap();
        assert_eq!(first.peer, IpAddr::V6(ll(host)));
        assert!(
            crate::bfd_runtime::binding_replies(first.clone())
                .await
                .is_empty(),
            "disabled endpoint answered Down: inherited={inherited}"
        );
        assert!(!first.enabled);
        h.mgr.enable_peer(swp1_key(host)).await.unwrap();
        let enabled = bfd.desired.borrow().sessions[0].clone();
        assert!(enabled.enabled && enabled.strict && enabled.revision > first.revision);
        assert_eq!((enabled.peer, enabled.scope_id), (first.peer, Some(7)));
        assert_eq!(
            (
                enabled.desired_min_tx_us,
                enabled.required_min_rx_us,
                enabled.detect_mult
            ),
            (250_000, 350_000, 5)
        );
        assert!(
            crate::bfd_runtime::binding_replies(enabled)
                .await
                .iter()
                .any(|p| p.state == rustbgpd_bfd::SessionState::Init
                    && p.your_discriminator == 0xdead)
        );
    }
}

/// A carried max-prefix latch keeps the next binding's BFD session disabled
/// even after `admin_down` is cleared while the neighbor has no endpoint:
/// the first membership list the BFD actor sees already has `enabled: false`,
/// before peer registration can correct it.
#[cfg(target_os = "linux")]
#[tokio::test(start_paused = true)]
async fn carried_max_prefix_latch_keeps_bound_bfd_disabled() {
    let (mut h, mut bfd) = attach_bfd(
        harness_with(
            &["swp1"],
            &[("swp1", 7, true)],
            "admin_down = true\nmax_prefix_restart_seconds = 60\nbfd = { profile = \"fast\" }\n",
            "[[bfd_profiles]]\nname = \"fast\"\nmin_tx_interval = 250\nmin_rx_interval = 350\nmultiplier = 5\n",
            None,
        ),
        &[],
    );
    h.bind("swp1", Some(endpoint(2, 7))).await;
    let key = swp1_key(2);
    let first = bfd.next_applied().sessions.pop().unwrap();
    assert!(!first.enabled, "configured admin_down starts disabled");
    let session = h.mgr.peers[&key].session_id();
    h.mgr
        .install_max_prefix_latch(key.clone(), session, "max-prefix".into(), Some(60));
    h.mgr.peers.get_mut(&key).unwrap().enabled = false;

    // Carrier loss leaves the latch and the disabled operator state held.
    h.links_changed(snapshot(true, &[("swp1", 7, false)]));
    h.reconcile().await;
    assert!(!h.mgr.peers.contains_key(&key));
    assert_eq!(BfdSide::sessions(&bfd.next_applied()), []);
    assert!(h.mgr.held_latch("swp1").is_some(), "latch carried");

    // Clear admin_down while the neighbor has no address. Without a latch
    // this enables the next binding; the latch alone must keep BFD off.
    let mut cleared = h.mgr.current_config.clone();
    let mut neighbor = cleared.neighbors.interface_only_on("swp1").unwrap().clone();
    neighbor.admin_down = None;
    cleared.neighbors.set_interface_only("swp1", Some(neighbor));
    h.reload(cleared).await;
    assert_eq!(unbound_state(&h), Some(AdminDownReason::MaxPrefixLatched));

    h.links_changed(snapshot(true, &[("swp1", 7, true)]));
    h.bind("swp1", Some(endpoint(3, 7))).await;
    let first = bfd.next_applied().sessions.pop().unwrap();
    assert_eq!(first.peer, IpAddr::V6(ll(3)));
    assert!(
        !first.enabled,
        "the carried latch keeps the first BFD membership disabled"
    );
    assert!(h.mgr.max_prefix_latches.contains_key(&swp1_key(3)));
    assert!(
        !h.mgr.peers[&swp1_key(3)].enabled,
        "peer stays latched down"
    );
}

fn bfd_revision(h: &Harness, peer: Ipv6Addr) -> u64 {
    h.mgr.bfd_coupling.as_ref().unwrap().configured[&IpAddr::V6(peer)].revision
}

/// No session exists before a binding; binding registers the single-hop
/// session to the learned address on the binding's index; an address change
/// removes it and registers the new endpoint under a fresh revision; carrier
/// loss removes it. Every change goes through the acknowledged path.
#[tokio::test]
async fn a_binding_registers_replaces_and_removes_its_bfd_session() {
    let (mut h, mut bfd) = bfd_harness(&["swp1"], &[("swp1", 7, true)], false);
    assert!(h.mgr.bfd_coupling.as_ref().unwrap().configured.is_empty());

    // Mutation-red: without registration the bound peer runs no BFD.
    h.bind("swp1", Some(endpoint(2, 7))).await;
    assert_eq!(
        BfdSide::sessions(&bfd.next_applied()),
        [(IpAddr::V6(ll(2)), Some(7))]
    );
    let first = bfd_revision(&h, ll(2));

    h.bind("swp1", Some(endpoint(3, 7))).await;
    assert_eq!(BfdSide::sessions(&bfd.next_applied()), []);
    assert_eq!(
        BfdSide::sessions(&bfd.next_applied()),
        [(IpAddr::V6(ll(3)), Some(7))]
    );
    assert!(bfd_revision(&h, ll(3)) > first, "a fresh revision");

    h.links_changed(snapshot(true, &[("swp1", 7, false)]));
    h.reconcile().await;
    assert_eq!(BfdSide::sessions(&bfd.next_applied()), []);
    assert!(h.mgr.bfd_coupling.as_ref().unwrap().configured.is_empty());
    assert!(h.mgr.bfd_coupling.as_ref().unwrap().bound.is_empty());
}

/// A strict neighbor is added withheld and released only by BFD Up for the
/// current binding's revision; an Up for a retired binding never releases
/// the new one.
#[tokio::test]
async fn a_strict_binding_waits_for_bfd_up_on_its_own_session() {
    let (mut h, mut bfd) = bfd_harness(&["swp1"], &[("swp1", 7, true)], true);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    bfd.next_applied();
    let peer = IpAddr::V6(ll(2));
    // Mutation-red: registering after the peer is added starts it unheld.
    assert!(h.mgr.bfd_withholding(&peer), "held until BFD is Up");
    let old = bfd_revision(&h, ll(2));

    // The address changes before BFD came up.
    h.bind("swp1", Some(endpoint(3, 7))).await;
    bfd.next_applied();
    bfd.next_applied();
    let new_peer = IpAddr::V6(ll(3));
    assert!(h.mgr.bfd_withholding(&new_peer));
    let up = |peer, revision| crate::bfd_runtime::BfdStateChange {
        scope_permit: super::live_scope_permit(peer),
        revision,
        peer,
        state: rustbgpd_bfd::SessionState::Up,
        diagnostic: rustbgpd_bfd::Diagnostic::None,
        remote_admin_down: false,
        previous: Some(rustbgpd_bfd::SessionState::Init),
    };
    h.mgr.handle_bfd_state_change(up(new_peer, old)).await;
    assert!(
        h.mgr.bfd_withholding(&new_peer),
        "a stale revision never releases"
    );
    h.mgr
        .handle_bfd_state_change(up(new_peer, bfd_revision(&h, ll(3))))
        .await;
    assert!(!h.mgr.bfd_withholding(&new_peer), "released by its own Up");
}

/// BFD down is a session-down input for a bound peer: its BGP session gets
/// `BfdDown` and is held until BFD permits BGP again.
#[tokio::test]
async fn bfd_down_tears_down_a_bound_session() {
    let (mut h, mut bfd) = bfd_harness(&["swp1"], &[("swp1", 7, true)], false);
    *bfd.state.lock().unwrap() = rustbgpd_bfd::SessionState::Up;
    h.bind("swp1", Some(endpoint(2, 7))).await;
    bfd.next_applied();
    let (tx, mut rx) = mpsc::channel::<PeerCommand>(8);
    h.replace_session(
        &swp1_key(2),
        PeerHandle::from_parts(tx, tokio::spawn(std::future::pending())),
    );
    let peer = IpAddr::V6(ll(2));
    h.mgr
        .handle_bfd_state_change(crate::bfd_runtime::BfdStateChange {
            scope_permit: None,
            revision: bfd_revision(&h, ll(2)),
            peer,
            state: rustbgpd_bfd::SessionState::Down,
            diagnostic: rustbgpd_bfd::Diagnostic::ControlDetectionTimeExpired,
            remote_admin_down: false,
            previous: Some(rustbgpd_bfd::SessionState::Up),
        })
        .await;
    assert!(matches!(rx.try_recv(), Ok(PeerCommand::BfdDown)));
    assert!(h.mgr.bfd_withholding(&peer));
}

/// A reload rebuilds BFD membership from configuration, which has no
/// address for an interface-only neighbor: the binding's session is carried
/// over unchanged.
#[tokio::test]
async fn a_reload_keeps_a_bindings_bfd_session() {
    let (mut h, mut bfd) = bfd_harness(&["swp1"], &[("swp1", 7, true)], false);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    bfd.next_applied();
    let revision = bfd_revision(&h, ll(2));
    let candidate = h.mgr.current_config.clone();
    // Mutation-red: without the carry-over the reload drops the session.
    let prepared = h.mgr.prepare_bfd_reload(&candidate).unwrap();
    h.mgr.commit_bfd_reload(prepared).await.unwrap();
    assert_eq!(
        BfdSide::sessions(&bfd.next_applied()),
        [(IpAddr::V6(ll(2)), Some(7))]
    );
    assert_eq!(bfd_revision(&h, ll(2)), revision, "unchanged");

    // Editing the active definition is refused before the actor sees it.
    let mut edited = h.mgr.current_config.clone();
    edited.bfd_profiles[0].multiplier = 5;
    assert!(
        matches!(h.mgr.prepare_bfd_reload(&edited), Err(reason) if reason.contains("swp1") && reason.contains("fast"))
    );
    assert!(bfd.applied.try_recv().is_err());
    assert_eq!(bfd_revision(&h, ll(2)), revision);

    // Attaching a new profile still rebuilds the session on the same binding.
    let mut candidate = h.mgr.current_config.clone();
    let mut profile = edited.bfd_profiles.remove(0);
    "slower".clone_into(&mut profile.name);
    let mut neighbor = candidate
        .neighbors
        .interface_only_on("swp1")
        .unwrap()
        .clone();
    neighbor
        .bfd
        .as_mut()
        .unwrap()
        .profile
        .clone_from(&profile.name);
    candidate.bfd_profiles.push(profile);
    candidate
        .neighbors
        .set_interface_only("swp1", Some(neighbor));
    let prepared = h.mgr.prepare_bfd_reload(&candidate).unwrap();
    h.mgr.commit_bfd_reload(prepared).await.unwrap();
    bfd.next_applied();
    let session = &h.mgr.bfd_coupling.as_ref().unwrap().configured[&IpAddr::V6(ll(2))];
    assert_eq!((session.detect_mult, session.scope_id), (5, Some(7)));
    assert_ne!(session.revision, revision, "replaced");
}

/// A recreated interface moves a binding's session only by rebinding it,
/// never through the configured link-local scope refresh: one mechanism
/// owns each session.
#[tokio::test]
async fn a_recreated_interface_moves_a_bindings_bfd_session_only_by_rebinding() {
    let (mut h, mut bfd) = bfd_harness(&["swp1"], &[("swp1", 7, true)], false);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    bfd.next_applied();

    h.links_changed(snapshot(true, &[("swp1", 9, true)]));
    h.mgr.run_due_bfd_scope_refresh().await;
    // Mutation-red: the scope refresh would move it to index 9 itself.
    assert!(bfd.applied.try_recv().is_err(), "no refresh replacement");
    assert_eq!(
        h.mgr.bfd_coupling.as_ref().unwrap().configured[&IpAddr::V6(ll(2))].scope_id,
        Some(7)
    );

    h.reconcile().await;
    assert_eq!(BfdSide::sessions(&bfd.next_applied()), [], "retired");
    h.bind("swp1", Some(endpoint(2, 9))).await;
    assert_eq!(
        BfdSide::sessions(&bfd.next_applied()),
        [(IpAddr::V6(ll(2)), Some(9))],
        "rebound on the new index"
    );
}

/// A neighbor deleted through the runtime API leaves its BFD member
/// drained. A binding's membership change must not publish it enabled again,
/// on bind or on unbind.
#[tokio::test]
async fn a_binding_change_never_restarts_a_deleted_neighbors_bfd_session() {
    let deleted: IpAddr = "192.0.2.9".parse().unwrap();
    let (mut h, mut bfd) = attach_bfd(
        harness_with(
            &["swp1"],
            &[("swp1", 7, true)],
            "bfd = { profile = \"fast\" }\n",
            "[[bfd_profiles]]\nname = \"fast\"\n",
            None,
        ),
        &[deleted],
    );
    insert_test_managed_peer(
        &mut h.mgr,
        deleted,
        fake_peer_handle(
            deleted,
            SessionState::Established,
            None,
            Arc::new(FakePeerCounters::default()),
        ),
        false,
    );
    h.mgr
        .delete_peer_runtime(PeerKey::new(deleted, None, None), false)
        .await
        .unwrap();
    let drained = |config: &crate::bfd_runtime::BfdRuntimeConfig| {
        config
            .sessions
            .iter()
            .find(|params| params.peer == deleted)
            .is_some_and(|params| !params.enabled)
    };

    // Mutation-red: rebuilding the disabled set from live peers only
    // re-enables the deleted neighbor's session.
    h.bind("swp1", Some(endpoint(2, 7))).await;
    assert!(drained(&bfd.next_applied()), "still drained after a bind");
    h.links_changed(snapshot(true, &[("swp1", 7, false)]));
    h.reconcile().await;
    assert!(
        drained(&bfd.next_applied()),
        "still drained after an unbind"
    );
}

/// Prepare and commit the BFD side of a reload to `candidate`, then adopt it.
async fn reload(h: &mut Harness, candidate: crate::config::Config) {
    let prepared = h.mgr.prepare_bfd_reload(&candidate).unwrap();
    h.mgr.commit_bfd_reload(prepared).await.unwrap();
    h.mgr.current_config = candidate;
}

/// Inherited BFD enabled, disabled and enabled again by peer-group reloads
/// reaches an interface-only neighbor that is already bound, without a
/// rebind: the session is registered (and a strict one holds BGP until Up),
/// removed, and registered again.
#[tokio::test]
async fn a_reload_enables_disables_and_reenables_bfd_on_a_bound_neighbor() {
    let (mut h, mut bfd) = attach_bfd(
        harness_with(
            &["swp1"],
            &[("swp1", 7, true)],
            "peer_group = \"fabric\"\n",
            "[[bfd_profiles]]\nname = \"fast\"\n[peer_groups.fabric]\n",
            None,
        ),
        &[],
    );
    h.bind("swp1", Some(endpoint(2, 7))).await;
    assert!(bfd.applied.try_recv().is_err(), "no BFD configured yet");
    let peer = IpAddr::V6(ll(2));
    let with_bfd = |h: &Harness, bfd: Option<&str>| {
        let mut candidate = h.mgr.current_config.clone();
        candidate.peer_groups.get_mut("fabric").unwrap().bfd =
            bfd.map(|bfd| toml::from_str::<crate::config::BfdConfig>(bfd).unwrap());
        candidate
    };

    // Mutation-red: rebuilding only existing sessions never adds one.
    let enabled = with_bfd(&h, Some("profile = \"fast\"\nstrict = true"));
    reload(&mut h, enabled).await;
    assert_eq!(BfdSide::sessions(&bfd.next_applied()), [(peer, Some(7))]);
    assert!(h.mgr.bfd_withholding(&peer), "strict holds BGP until Up");

    let disabled = with_bfd(&h, None);
    reload(&mut h, disabled).await;
    assert_eq!(BfdSide::sessions(&bfd.next_applied()), []);
    assert!(!h.mgr.bfd_withholding(&peer), "released with its session");
    assert!(!h.mgr.bfd_coupling.as_ref().unwrap().bound.contains(&peer));

    let enabled = with_bfd(&h, Some("profile = \"fast\""));
    reload(&mut h, enabled).await;
    assert_eq!(BfdSide::sessions(&bfd.next_applied()), [(peer, Some(7))]);
    assert!(h.mgr.bfd_coupling.as_ref().unwrap().bound.contains(&peer));
}

/// With no link monitor, the scope poll re-resolves configured link-local
/// BFD sessions only: it is not armed for binding-owned sessions alone, and
/// when it runs it moves a configured session to its interface's current
/// index while a binding-owned session keeps its binding's index.
#[tokio::test(start_paused = true)]
async fn the_no_monitor_scope_poll_never_moves_a_bindings_bfd_session() {
    let (mut h, mut bfd) = bfd_harness(&["swp1"], &[("swp1", 7, true)], false);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    bfd.next_applied();
    h.mgr.link_check.changes = None;
    // Mutation-red: arming for any link-local member polls for nothing.
    assert_eq!(h.mgr.bfd_scope_deadline(), None, "binding-owned only");

    // A configured link-local neighbor on `lo`, at a stale index.
    let configured: IpAddr = "fe80::9".parse().unwrap();
    let key = PeerKey::new(configured, Some("lo".to_owned()), None);
    insert_test_managed_peer_for_key(
        &mut h.mgr,
        &key,
        65002,
        fake_peer_handle(
            configured,
            SessionState::Active,
            None,
            Arc::new(FakePeerCounters::default()),
        ),
        false,
    );
    let transport = &mut h.mgr.peers.get_mut(&key).unwrap().transport_config;
    transport.peer_interface = Some("lo".to_owned());
    transport.peer_scope_id = Some(4242);
    h.mgr
        .bfd_coupling
        .as_mut()
        .unwrap()
        .configured
        .insert(configured, session_params(configured, Some(4242)));
    // The binding's interface now resolves elsewhere, unreported.
    h.links.send_replace(snapshot(true, &[("swp1", 9, true)]));

    let due = h
        .mgr
        .bfd_scope_deadline()
        .expect("polled for the configured one");
    tokio::time::sleep_until(due).await;
    h.mgr.bfd_scope_retry_due();
    h.mgr.run_due_bfd_scope_refresh().await;
    let lo = nix::net::if_::if_nametoindex("lo").unwrap();
    // Mutation-red: without the refresh skip the binding's session moves too.
    assert_eq!(
        BfdSide::sessions(&bfd.next_applied()),
        [(IpAddr::V6(ll(2)), Some(7)), (configured, Some(lo))]
    );
}

fn bfd_session_up(h: &Harness, peer: &str) -> Option<f64> {
    h.mgr
        .metrics
        .registry()
        .gather()
        .into_iter()
        .find(|family| family.name() == "bfd_session_up")
        .and_then(|family| {
            family.get_metric().iter().find_map(|metric| {
                metric
                    .get_label()
                    .iter()
                    .any(|label| label.name() == "peer" && label.value() == peer)
                    .then(|| metric.get_gauge().get_value())
            })
        })
}

/// A non-strict binding whose remote never answers BFD keeps its
/// `bfd_session_up 0` series: the registration's own Down acknowledgement,
/// which arrives before the bound peer exists, is not a deletion, and the
/// series survives a reconcile.
#[tokio::test]
async fn an_unanswered_bindings_bfd_gauge_stays_at_zero() {
    let (mut h, mut bfd) = bfd_harness(&["swp1"], &[("swp1", 7, true)], false);
    // Mutation-red: reaping for a peer that is only awaiting insertion
    // drops the series the actor just seeded.
    h.bind("swp1", Some(endpoint(2, 7))).await;
    bfd.next_applied();
    // The neighbor's series name its interface (ADR-0142 metrics).
    let label = "interface:swp1";
    assert_eq!(bfd_session_up(&h, label), Some(0.0));
    h.bind("swp1", Some(endpoint(2, 7))).await;
    assert_eq!(bfd_session_up(&h, label), Some(0.0), "after a reconcile");
}

/// A rejected reload preparation stages nothing: the next unrelated
/// membership commit must not publish a stale binding-owned set.
#[tokio::test]
async fn a_rejected_reload_preparation_leaves_no_staged_bindings() {
    let (mut h, mut bfd) = bfd_harness(
        &["swp1", "swp2"],
        &[("swp1", 7, true), ("swp2", 8, true)],
        false,
    );
    h.bind("swp1", Some(endpoint(2, 7))).await;
    bfd.next_applied();
    // A candidate without BFD on the interface-only neighbors, with an
    // addressed neighbor naming a missing profile: preparation fails after
    // the binding sessions are rebuilt.
    let candidate: crate::config::Config = toml::from_str(
        "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n\
         [global.telemetry]\nlog_format = \"json\"\n\
         [[neighbors]]\ninterface = \"swp1\"\nremote_asn = \"external\"\nfamilies = [\"ipv6_unicast\"]\n\
         [[neighbors]]\ninterface = \"swp2\"\nremote_asn = \"external\"\nfamilies = [\"ipv6_unicast\"]\n\
         [[neighbors]]\naddress = \"192.0.2.7\"\nremote_asn = 65002\nbfd = { profile = \"missing\" }\n",
    )
    .unwrap();
    assert!(h.mgr.prepare_bfd_reload(&candidate).is_err());

    // Mutation-red: a stage left by the rejection overwrites this commit's
    // binding-owned set.
    h.bind("swp2", Some(endpoint(3, 8))).await;
    bfd.next_applied();
    let bound = &h.mgr.bfd_coupling.as_ref().unwrap().bound;
    assert!(bound.contains(&IpAddr::V6(ll(2))) && bound.contains(&IpAddr::V6(ll(3))));
}

/// A static link-local neighbor on `lo`, which every host has, so a
/// generation can add it.
fn static_on_lo(last: u16) -> crate::config::Neighbor {
    toml::from_str(&format!(
        "address = \"fe80::{last:x}\"\ninterface = \"lo\"\nremote_asn = 65002\n"
    ))
    .unwrap()
}

/// A SIGHUP generation whose preflight passed holds its static link-local
/// address closed to discovery until it applies: the reload route makes
/// effects outside the peer manager in between, and the generation's own
/// check must not fail after them. The generation then adds its static
/// neighbor; a route that ends without dispatching lets the hold lapse.
#[tokio::test]
async fn a_preflighted_generation_holds_its_static_address_from_discovery() {
    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    let mut candidate = h.mgr.current_config.clone();
    candidate.neighbors.push(static_on_lo(2));
    let route = Arc::new(());
    h.mgr
        .preflight_reload_generation(&candidate, Arc::downgrade(&route))
        .unwrap();
    // Mutation-red: without the hold discovery binds the address here and
    // the generation is refused after the route's effects.
    h.bind("swp1", Some(endpoint(2, 7))).await;
    assert_eq!(h.peers_at(ll(2)), [], "held for the pending generation");
    assert!(h.mgr.unnumbered_retry_at().is_some(), "asked again later");
    let actions =
        crate::config::plan_reload_peer_actions(&h.mgr.current_config, &candidate).unwrap();
    let outcome = Box::pin(h.mgr.apply_reload_generation(
        candidate,
        actions,
        crate::config::PreparedDatasetGeneration::default(),
    ))
    .await;
    assert!(
        matches!(
            outcome,
            crate::peer_manager::generation::ReloadGenerationOutcome::Applied(_)
        ),
        "{outcome:?}"
    );
    let static_key = PeerKey::new(IpAddr::V6(ll(2)), Some("lo".into()), None);
    assert_eq!(h.peers_at(ll(2)), [static_key]);
    drop(route);

    // The route returned before dispatching: the hold lapses with it.
    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    let mut candidate = h.mgr.current_config.clone();
    candidate.neighbors.push(static_on_lo(2));
    let route = Arc::new(());
    h.mgr
        .preflight_reload_generation(&candidate, Arc::downgrade(&route))
        .unwrap();
    h.bind("swp1", Some(endpoint(2, 7))).await;
    assert_eq!(h.peers_at(ll(2)), []);
    drop(route);
    h.mgr.unnumbered_retry_due();
    h.reconcile().await;
    assert_eq!(
        h.peers_at(ll(2)),
        [swp1_key(2)],
        "bound once the hold lapsed"
    );
}

/// A listener edit takes the sequential route. Between its reconciliation and
/// the adopted snapshot, learned addresses are checked against the old record
/// of the static neighbor, so its address stays reserved until then, and no
/// longer.
#[tokio::test]
async fn sequential_reload_keeps_a_static_address_reserved_until_snapshot_adoption() {
    use crate::reload::{HonorRedrive, SighupReloadOutcome, SighupReloadPlan};

    let owner = PeerKey::new(IpAddr::V6(ll(2)), Some("lo".into()), None);
    for adds_password in [true, false] {
        let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
        let mut prior = static_on_lo(2);
        prior.md5_password = (!adds_password).then(|| "test-key".into());
        h.mgr.current_config.neighbors.push(prior.clone());
        let resolved = h.mgr.current_config.resolve_neighbor(&prior).unwrap();
        let peer = PeerManager::peer_manager_config_from_resolved(resolved, false);
        Box::pin(h.mgr.add_peer(peer)).await.unwrap();
        let mut next = h.mgr.current_config.clone();
        next.neighbors[0].md5_password = adds_password.then(|| "test-key".into());
        let (internal, mut requests) = mpsc::channel(4);
        let plan = SighupReloadPlan {
            running_cluster_id: None,
            baseline_runtime: h.mgr.current_config.clone(),
            desired: crate::config::AcceptedConfigSnapshot::from_config_for_test(next),
            honor_redrive: HonorRedrive::default(),
        };
        let reload = crate::reload::reload_config_with_tcp_ao(
            plan,
            None,
            None,
            &h.tx,
            Some(&internal),
            None,
            None,
            None,
            None,
            None,
        );
        let manager = async {
            let Some(InternalCommand::PreflightReloadGeneration {
                candidate,
                route,
                reply,
            }) = requests.recv().await
            else {
                panic!("expected a preflight")
            };
            let checked = h.mgr.preflight_reload_generation(&candidate, route);
            reply.send(checked).unwrap();
            let command = h.mgr.rx.recv().await.unwrap();
            assert!(matches!(command, PeerManagerCommand::ReconcilePeers { .. }));
            let _ = Box::pin(h.mgr.dispatch_command(command)).await;
        };
        let both = async { tokio::join!(Box::pin(reload), Box::pin(manager)) };
        let (outcome, ()) = tokio::time::timeout(Duration::from_secs(10), both)
            .await
            .expect("sequential reconciliation finishes");
        let SighupReloadOutcome::Acknowledged(authority) = outcome else {
            panic!("{outcome:?}")
        };
        h.bind("swp1", Some(endpoint(2, 7))).await;
        assert_eq!(
            h.peers_at(ll(2)),
            std::slice::from_ref(&owner),
            "reserved while the snapshot is old"
        );
        // The authority outlives this turn in the daemon too, so adoption
        // itself has to end the reservation.
        h.mgr
            .adopt_sighup_catalog(authority.runtime.clone(), Vec::new());
        h.reconcile().await;
        assert_eq!(
            h.peers_at(ll(2)).contains(&swp1_key(2)),
            !adds_password,
            "only a neighbor without a password shares its address"
        );
        drop(authority);
    }
}

/// Answer the RIB requests a running manager awaits; drop the rest.
fn answer_rib(mut rib_rx: mpsc::Receiver<RibUpdate>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        while let Some(update) = rib_rx.recv().await {
            match update {
                RibUpdate::PublishDampeningOwners { reply, .. } => {
                    let _ = reply.send(Ok(()));
                }
                RibUpdate::QueryUpdateGroupSnapshot { reply } => {
                    let _ = reply.send(rustbgpd_rib::UpdateGroupSnapshot::default());
                }
                _ => {}
            }
        }
    })
}

/// While BMP collectors are configured, discovery binds an address after a
/// transaction's plan accepted a static add of the same address and before
/// the snapshot is staged. The owner rechecks while staging, so the
/// transaction is refused with nothing installed instead of starting earlier
/// static peers first.
#[tokio::test]
async fn a_binding_between_plan_and_stage_refuses_the_static_add() {
    let (tx, rx) = mpsc::channel(16);
    let (internal_tx, internal_rx) = mpsc::channel(1);
    let (rib_tx, rib_rx) = mpsc::channel(64);
    let config = harness_with(&["swp1"], &[], "", BMP_COLLECTOR, None)
        .mgr
        .current_config
        .clone();
    let (links_tx, links_rx) = watch::channel(snapshot(true, &[("swp1", 7, true)]));
    let (discovery, _commands) = RaDiscovery::recording();
    let (events_tx, events_rx) = crate::ra_discovery::event_channel();
    let mgr = PeerManager::new_with_config(
        rx,
        internal_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
        None,
        config.clone(),
    )
    .with_link_failover(links_rx)
    .with_unnumbered(Unnumbered::new(discovery, events_rx));
    let rib = answer_rib(rib_rx);
    let task = tokio::spawn(mgr.run());

    let mut candidate = config;
    candidate.neighbors.push(static_on_lo(2));
    let (reply_tx, reply_rx) = oneshot::channel();
    internal_tx
        .send(InternalCommand::PlanTransactionConfig {
            candidate: Box::new(candidate),
            expected_runtime_snapshot_token: None,
            reply: reply_tx,
        })
        .await
        .unwrap();
    let planned = reply_rx.await.unwrap().unwrap();
    assert_eq!(
        planned.plan.status,
        rustbgpd_api::peer_types::RuntimeConfigTransactionStatus::Committable,
        "{:?}",
        planned.plan
    );

    // Handshake: the owner reports the bound peer before the stage is sent.
    events_tx.send(DiscoveryEvent::BindingChanged {
        port: 1,
        interface: "swp1".into(),
        previous: None,
        current: Some(endpoint(2, 7)),
    });
    let peers = || async {
        let (list_tx, list_rx) = oneshot::channel();
        tx.send(PeerManagerCommand::ListPeers { reply: list_tx })
            .await
            .unwrap();
        list_rx.await.unwrap()
    };
    let mut bound = false;
    for _ in 0..1000 {
        if peers()
            .await
            .iter()
            .any(|peer| peer.address == IpAddr::V6(ll(2)))
        {
            bound = true;
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(bound, "discovery bound swp1");

    let (stage_tx, stage_rx) = oneshot::channel();
    internal_tx
        .send(InternalCommand::StageTransactionConfig {
            candidate: planned.candidate,
            scope: TransactionConfigScope::Full,
            reply: stage_tx,
        })
        .await
        .unwrap();
    // Mutation-red: without the recheck the stage installs the candidate.
    let Err(ConfigTransactionApplyError::InvalidArgument(error)) = stage_rx.await.unwrap() else {
        panic!("the stage installed a duplicate address");
    };
    assert!(error.contains("bmp_identity_conflict"), "{error}");
    assert!(error.contains("swp1"), "names the holder: {error}");
    let peers = peers().await;
    assert_eq!(peers.len(), 1, "only the learned peer: {peers:?}");

    tx.send(PeerManagerCommand::Shutdown).await.unwrap();
    task.await.unwrap();
    drop(links_tx);
    rib.abort();
}

/// On different links these peers can coexist without BMP. The executor that
/// adds neighbors with their own catalog still requires the bare address to
/// be free. One generation does not.
#[tokio::test]
async fn a_binding_between_plan_and_stage_refuses_the_mixed_new_neighbor_catalog() {
    use rustbgpd_api::peer_types::RuntimeConfigTransactionStatus as Status;

    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    let rib = answer_rib(std::mem::replace(&mut h.rib_rx, mpsc::channel(1).1));
    let mut candidate = h.mgr.current_config.clone();
    candidate
        .peer_groups
        .insert("edge".into(), crate::config::PeerGroupConfig::default());
    let mut peer = static_on_lo(2);
    peer.peer_group = Some("edge".into());
    candidate.neighbors.push(peer);
    let plan = h
        .mgr
        .plan_preloaded_config_transaction(&mut candidate, None, false)
        .await
        .unwrap();
    assert_eq!(plan.status, Status::Committable, "{plan:?}");

    h.bind("swp1", Some(endpoint(2, 7))).await;
    assert_eq!(h.peers_at(ll(2)), [swp1_key(2)]);
    h.mgr.unnumbered_preflight(&candidate).unwrap();
    let fresh = h
        .mgr
        .plan_preloaded_config_transaction(
            &mut candidate,
            Some(&plan.runtime_snapshot_token),
            false,
        )
        .await
        .unwrap();
    // The token covers a learned session once it is established. Until then an
    // apply plans the same change again and, as a reload does, takes it.
    assert_eq!(fresh.status, Status::Committable, "{fresh:?}");
    assert!(!plan.generation && fresh.generation);
    let result = h
        .mgr
        .stage_transaction_config(
            candidate.clone(),
            TransactionConfigScope::NewNeighborCatalog,
        )
        .await;
    assert!(
        matches!(&result, Err(ConfigTransactionApplyError::FailedPrecondition(message))
            if message.contains("no longer available")),
        "{result:?}"
    );
    assert!(h.mgr.current_config.peer_groups.is_empty());
    assert!(h.mgr.current_config.neighbors.is_empty());
    assert!(
        h.mgr
            .current_config
            .neighbors
            .interface_only_on("swp1")
            .is_some()
    );
    assert_eq!(h.peers_at(ll(2)), [swp1_key(2)]);

    let first = h.session(&swp1_key(2));
    let before = h.mgr.current_config.clone();
    combined_transaction::transact(&mut h, candidate, false).await;
    let added = PeerKey::new(IpAddr::V6(ll(2)), Some("lo".into()), None);
    assert!(h.mgr.peers.contains_key(&added));
    assert_eq!(h.session(&swp1_key(2)), first);
    combined_transaction::transact(&mut h, before, true).await;
    assert_eq!(h.peers_at(ll(2)), [swp1_key(2)]);
    assert_eq!(h.session(&swp1_key(2)), first);
    rib.abort();
}

// ---------------------------------------------------------------------------
// The neighbor and peer-group RPCs: an owned mutation of `current_config`,
// then the same port reconcile as a reload.
// ---------------------------------------------------------------------------

/// An `AddNeighbor` create for the interface-only neighbor on `interface`.
fn interface_only_create(
    interface: &str,
    mode: rustbgpd_api::peer_types::RemoteAsnMode,
) -> Box<rustbgpd_api::peer_types::PresenceAwareNeighborCreate> {
    Box::new(rustbgpd_api::peer_types::PresenceAwareNeighborCreate {
        address: None,
        interface: Some(interface.into()),
        remote_asn: 0,
        remote_asn_mode: mode,
        description: None,
        peer_group: None,
        local_address: None,
        local_asn: None,
        local_asn_mode: None,
        session_options: rustbgpd_transport::SessionOptions::default(),
        hold_time: None,
        min_hold_time: None,
        send_hold_time: None,
        max_prefixes: None,
        max_prefix_restart_seconds: None,
        remove_private_as: None,
        discard_path_attributes: None,
        local_role: None,
        families: Some(vec![(
            rustbgpd_wire::Afi::Ipv6,
            rustbgpd_wire::Safi::Unicast,
        )]),
        required_families: None,
        route_server_client: None,
        per_client_best: None,
        strict_role: None,
        add_path: None,
    })
}

impl Harness {
    async fn owned_neighbor(
        &mut self,
        mutation: rustbgpd_api::peer_types::OwnedNeighborMutation,
    ) -> rustbgpd_api::peer_types::OwnedNeighborMutationOutcome {
        let (reply, outcome) = oneshot::channel();
        let _ = Box::pin(
            self.mgr
                .dispatch_command(PeerManagerCommand::OwnedNeighborMutation { mutation, reply }),
        )
        .await;
        outcome.await.unwrap()
    }
}

fn refused(
    outcome: rustbgpd_api::peer_types::OwnedNeighborMutationOutcome,
) -> rustbgpd_api::peer_types::PeerLifecycleError {
    match outcome {
        rustbgpd_api::peer_types::OwnedNeighborMutationOutcome::RejectedNoEffect(
            rustbgpd_api::peer_types::OwnedNeighborMutationError::Peer(error),
        ) => error,
        other => panic!("expected a refusal with no effect, got {other:?}"),
    }
}

/// `AddNeighbor` of an interface-only neighbor installs it in the running
/// configuration with its `remote_asn` mode; the reconcile starts discovery
/// and a binding creates its peer. A second add on the interface exists.
#[tokio::test]
async fn an_rpc_add_starts_discovery_and_carries_the_remote_asn_mode() {
    use rustbgpd_api::peer_types::{OwnedNeighborMutation, OwnedNeighborMutationOutcome};
    let (mut h, launched) = Harness::without_discovery(&[("swp1", 7, true)]);
    h.mgr.unnumbered_runtime.probe = || Ok(());
    let internal = rustbgpd_api::peer_types::RemoteAsnMode::Internal;
    let outcome = h
        .owned_neighbor(OwnedNeighborMutation::Add(interface_only_create(
            "swp1", internal,
        )))
        .await;
    assert!(
        matches!(outcome, OwnedNeighborMutationOutcome::Success),
        "{outcome:?}"
    );
    let neighbor = h
        .mgr
        .current_config
        .neighbors
        .interface_only_on("swp1")
        .expect("configured");
    assert_eq!(neighbor.remote_asn, crate::config::RemoteAsn::Internal);
    // Mutation-red: without installing the neighbor no discovery starts.
    h.reconcile().await;
    assert_eq!(launched.lock().unwrap().len(), 1, "discovery started");
    assert_eq!(
        drain_launched(&launched).first(),
        Some(&Command::Start("swp1".into(), 1))
    );
    h.bind("swp1", Some(endpoint(2, 7))).await;
    assert_eq!(h.peers_at(ll(2)), [swp1_key(2)]);

    let again = h
        .owned_neighbor(OwnedNeighborMutation::Add(interface_only_create(
            "swp1", internal,
        )))
        .await;
    assert!(
        matches!(
            refused(again),
            rustbgpd_api::peer_types::PeerLifecycleError::InterfaceOnlyExists(_)
        ),
        "already configured"
    );
}

/// The first interface-only neighbor added without `CAP_NET_RAW` is
/// refused as a failed precondition naming it, with nothing changed: no
/// configuration, port, discovery actor or peer.
#[tokio::test]
async fn a_refused_rpc_add_changes_nothing() {
    use rustbgpd_api::peer_types::OwnedNeighborMutation;
    let (mut h, launched) = Harness::without_discovery(&[("swp1", 7, true)]);
    h.mgr.unnumbered_runtime.probe = || {
        Err(
            "interface-only neighbor discovery needs CAP_NET_RAW to open a raw ICMPv6 socket"
                .into(),
        )
    };
    let before = h.mgr.current_config.clone();
    // Mutation-red: without the preflight the add is installed.
    let error = refused(
        h.owned_neighbor(OwnedNeighborMutation::Add(interface_only_create(
            "swp1",
            rustbgpd_api::peer_types::RemoteAsnMode::External,
        )))
        .await,
    );
    let rustbgpd_api::peer_types::PeerLifecycleError::Precondition(message) = &error else {
        panic!("{error:?}");
    };
    assert!(message.contains("CAP_NET_RAW"), "{message}");
    assert_eq!(h.mgr.current_config, before, "running config untouched");
    h.reconcile().await;
    assert!(launched.lock().unwrap().is_empty(), "no discovery");
    assert!(h.mgr.unnumbered.is_none(), "no port");
    assert!(h.mgr.peers.is_empty(), "no peer");
}

/// While BMP collectors are configured, a static link-local `AddNeighbor`
/// whose address a learned endpoint holds, bound or reserved, is a failed
/// precondition with nothing changed. One at the learned endpoint's own key,
/// its address on the same interface, already exists whatever BMP does, and
/// without BMP one on another interface shares the address.
#[tokio::test]
async fn an_rpc_static_add_against_a_learned_address_changes_nothing() {
    use rustbgpd_api::peer_types::OwnedNeighborMutation;
    let static_add = |interface: &str| {
        let mut create =
            interface_only_create(interface, rustbgpd_api::peer_types::RemoteAsnMode::Numeric);
        create.address = Some(IpAddr::V6(ll(2)));
        create.remote_asn = 65002;
        create
    };
    let mut h = harness_with(&["swp1"], &[("swp1", 7, true)], "", BMP_COLLECTOR, None);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    for state in ["bound", "reserved"] {
        if state == "reserved" {
            h.bind("swp1", None).await;
        }
        for interface in ["lo", "swp1"] {
            let before = h.mgr.current_config.clone();
            let refused_before =
                bmp_identity_conflict_metric(&h.mgr.metrics, "refused").unwrap_or(0.0);
            // Mutation-red: without the preflight the add replaces the
            // config, fails admission and is reported as compensated.
            let error = refused(
                h.owned_neighbor(OwnedNeighborMutation::Add(static_add(interface)))
                    .await,
            );
            match (&error, interface) {
                (rustbgpd_api::peer_types::PeerLifecycleError::Precondition(message), "lo") => {
                    assert!(
                        message.contains("bmp_identity_conflict") && message.contains("swp1"),
                        "{state}: names the reason and the holder: {message}"
                    );
                    // Mutation-red: the RPC admission refuses it without
                    // counting the identity conflict.
                    assert_eq!(
                        bmp_identity_conflict_metric(&h.mgr.metrics, "refused"),
                        Some(refused_before + 1.0),
                        "{state}: counted once"
                    );
                }
                (rustbgpd_api::peer_types::PeerLifecycleError::AlreadyExists(key), "swp1") => {
                    assert_eq!(*key, swp1_key(2), "{state}");
                    assert_eq!(
                        bmp_identity_conflict_metric(&h.mgr.metrics, "refused"),
                        Some(refused_before),
                        "{state}: not an identity conflict"
                    );
                }
                _ => panic!("{state} {interface}: {error:?}"),
            }
            assert_eq!(h.mgr.current_config, before, "{state} {interface}");
            assert_eq!(h.peers_at(ll(2)), [swp1_key(2)], "{state} {interface}");
        }
    }

    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    let outcome = h
        .owned_neighbor(OwnedNeighborMutation::Add(static_add("lo")))
        .await;
    assert!(
        matches!(
            outcome,
            rustbgpd_api::peer_types::OwnedNeighborMutationOutcome::Success
        ),
        "{outcome:?}"
    );
    assert_eq!(
        h.peers_at(ll(2)),
        [
            PeerKey::new(IpAddr::V6(ll(2)), Some("lo".into()), None),
            swp1_key(2)
        ],
        "without BMP the static neighbor shares the address"
    );
}

/// `DeleteNeighbor` by interface ends a bound interface-only neighbor's
/// session through the reconcile, stops discovery on it, keeps the other
/// neighbor's session, and refuses an interface with no such neighbor.
#[tokio::test]
async fn an_rpc_delete_ends_a_bound_interface_only_neighbor() {
    use rustbgpd_api::peer_types::{OwnedNeighborMutation, OwnedNeighborMutationOutcome};
    let mut h = harness(&["swp1", "swp2"], &[("swp1", 7, true), ("swp2", 8, true)]);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    h.bind("swp2", Some(endpoint(3, 8))).await;
    let swp2 = PeerKey::new(IpAddr::V6(ll(3)), Some("swp2".into()), None);
    let swp2_session = h.session(&swp2);
    h.drain();
    let outcome = h
        .owned_neighbor(OwnedNeighborMutation::DeleteInterfaceOnly("swp1".into()))
        .await;
    assert!(
        matches!(outcome, OwnedNeighborMutationOutcome::Success),
        "{outcome:?}"
    );
    assert!(
        h.mgr
            .current_config
            .neighbors
            .interface_only_on("swp1")
            .is_none()
    );
    // Mutation-red: without removing the stanza the session survives.
    h.reconcile().await;
    assert!(!h.mgr.peers.contains_key(&swp1_key(2)), "session ended");
    assert_eq!(h.drain(), [Command::Stop("swp1".into())]);
    assert_eq!(h.session(&swp2), swp2_session, "the other neighbor is kept");

    let missing = refused(
        h.owned_neighbor(OwnedNeighborMutation::DeleteInterfaceOnly("swp9".into()))
            .await,
    );
    assert!(
        matches!(
            missing,
            rustbgpd_api::peer_types::PeerLifecycleError::InterfaceOnlyNotFound(_)
        ),
        "{missing:?}"
    );
}

/// Removing a bound interface-only neighbor behind a full RIB mailbox that
/// does not drain does not wait for room: its deletion, its interface's
/// End-of-RIB grace retirement and its identity release are deferred, in
/// that order, and reach the RIB once it drains.
#[tokio::test]
async fn removing_an_interface_only_neighbor_behind_a_full_rib_mailbox_does_not_wait() {
    use rustbgpd_api::peer_types::{OwnedNeighborMutation, OwnedNeighborMutationOutcome};
    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    let rib_peer = h.mgr.rib_peer_of(&swp1_key(2));
    h.drain();
    let (rib_tx, mut rib_rx) = mpsc::channel(1);
    h.mgr.rib_tx = rib_tx.clone();
    rib_tx
        .try_send(RibUpdate::ReleasePeer {
            peer: PeerId::UNASSIGNED,
        })
        .unwrap();

    let outcome = h
        .owned_neighbor(OwnedNeighborMutation::DeleteInterfaceOnly("swp1".into()))
        .await;
    assert!(
        matches!(outcome, OwnedNeighborMutationOutcome::Success),
        "{outcome:?}"
    );
    tokio::time::timeout(Duration::from_secs(5), h.reconcile())
        .await
        .expect("the removal does not wait for mailbox room");
    assert!(!h.mgr.peers.contains_key(&swp1_key(2)), "session ended");
    assert_eq!(h.drain(), [Command::Stop("swp1".into())]);

    let drain = tokio::spawn(async move {
        let mut admitted = Vec::new();
        while let Some(update) = rib_rx.recv().await {
            let done = matches!(update, RibUpdate::ReleasePeer { peer } if peer == rib_peer);
            admitted.push(match update {
                RibUpdate::PeerDeleted { peer, .. } if peer == rib_peer => "PeerDeleted",
                RibUpdate::RetireEorGraceInterface { .. } => "RetireEorGraceInterface",
                RibUpdate::ReleasePeer { peer } if peer == rib_peer => "ReleasePeer",
                RibUpdate::ReleasePeer { .. } => "filler",
                _ => "other",
            });
            if done {
                break;
            }
        }
        admitted
    });
    h.mgr
        .flush_deferred_rib_updates(super::OperatorReadAdmission::Served)
        .await
        .unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(5), drain)
            .await
            .unwrap()
            .unwrap(),
        [
            "filler",
            "PeerDeleted",
            "RetireEorGraceInterface",
            "ReleasePeer"
        ]
    );
}

/// An inbound connection that would bind an interface-only neighbor whose
/// bind would wait for RIB mailbox room is refused and counted before its
/// bound endpoint is retired (so it stays bound): under the label of a
/// queued cleanup, and with nothing queued but no room for its
/// `RebindPeer`.
#[tokio::test]
async fn inbound_learning_behind_deferred_cleanup_is_refused_without_waiting() {
    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    let _client = inbound(&mut h, 2, 7).await;
    h.replace_session(
        &swp1_key(2),
        fake_peer_handle(
            IpAddr::V6(ll(2)),
            SessionState::Active,
            None,
            Arc::new(FakePeerCounters::default()),
        ),
    );
    let (rib_tx, _rib_rx) = mpsc::channel(1);
    h.mgr.rib_tx = rib_tx.clone();
    rib_tx
        .try_send(RibUpdate::ReleasePeer {
            peer: PeerId::UNASSIGNED,
        })
        .unwrap();

    // A cleanup already queued under the interface's label: the bound
    // endpoint is not retired for a connection that would be refused.
    let label = rustbgpd_telemetry::interface_peer_label("swp1");
    h.mgr
        .defer_rib_update(
            Some(label),
            RibUpdate::RetireEorGraceInterface {
                interface: "swp1".into(),
            },
        )
        .unwrap();
    let _client = tokio::time::timeout(Duration::from_secs(5), inbound(&mut h, 3, 7))
        .await
        .expect("refused without waiting for mailbox room");
    assert!(h.mgr.peers.contains_key(&swp1_key(2)), "still bound");
    assert!(!h.mgr.peers.contains_key(&swp1_key(3)));
    assert_eq!(dropped(&h, "rib_cleanup_pending"), 1.0);

    // Nothing queued, but no room in the mailbox for the neighbor's
    // `RebindPeer`: still refused before the bound endpoint is retired.
    h.mgr.deferred_rib.queue.clear();
    h.mgr.deferred_rib.sender = None;
    let _client = tokio::time::timeout(Duration::from_secs(5), inbound(&mut h, 3, 7))
        .await
        .expect("refused without waiting for mailbox room");
    assert!(h.mgr.peers.contains_key(&swp1_key(2)), "still bound");
    assert!(
        !h.mgr.peers.contains_key(&swp1_key(3)),
        "refused, not bound"
    );
    assert_eq!(dropped(&h, "rib_cleanup_pending"), 2.0);
}

/// An RA moves a bound interface-only neighbor to a new address while the
/// RIB mailbox is full and does not drain. Retiring the old endpoint defers
/// its deletion, and binding the new one would send its `RebindPeer` behind
/// it, so the bind is retried on the reconcile timer instead of waiting in
/// the actor. It completes once the RIB has drained.
#[tokio::test(start_paused = true)]
async fn an_ra_bind_behind_deferred_cleanup_is_retried_instead_of_waiting() {
    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    h.replace_session(
        &swp1_key(2),
        fake_peer_handle(
            IpAddr::V6(ll(2)),
            SessionState::Active,
            None,
            Arc::new(FakePeerCounters::default()),
        ),
    );
    let (rib_tx, mut rib_rx) = mpsc::channel(1);
    h.mgr.rib_tx = rib_tx.clone();
    rib_tx
        .try_send(RibUpdate::ReleasePeer {
            peer: PeerId::UNASSIGNED,
        })
        .unwrap();

    tokio::time::timeout(
        Duration::from_secs(60),
        h.bind("swp1", Some(endpoint(3, 7))),
    )
    .await
    .expect("the bind does not wait for mailbox room");
    assert!(
        !h.mgr.peers.contains_key(&swp1_key(2)),
        "old endpoint retired"
    );
    assert!(
        !h.mgr.peers.contains_key(&swp1_key(3)),
        "the bind is deferred"
    );
    assert!(!h.mgr.deferred_rib.queue.is_empty());
    let retry = h.mgr.unnumbered_retry_at().expect("the bind is retried");

    tokio::spawn(async move { while rib_rx.recv().await.is_some() {} });
    h.mgr
        .flush_deferred_rib_updates(super::OperatorReadAdmission::Served)
        .await
        .unwrap();
    tokio::time::sleep_until(retry).await;
    h.mgr.unnumbered_retry_due();
    h.reconcile().await;
    assert!(h.mgr.peers.contains_key(&swp1_key(3)), "bound once drained");
}

/// An inbound connection would bind an interface-only neighbor that keeps
/// its RIB handle while the RIB mailbox is full (a cleanup under another
/// label is deferred behind it). Its `RebindPeer` has no room, so the
/// connection is refused and counted before the bound endpoint is retired.
#[tokio::test]
async fn inbound_learning_with_a_kept_handle_behind_a_full_mailbox_is_refused() {
    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    let _client = inbound(&mut h, 2, 7).await;
    h.replace_session(
        &swp1_key(2),
        fake_peer_handle(
            IpAddr::V6(ll(2)),
            SessionState::Active,
            None,
            Arc::new(FakePeerCounters::default()),
        ),
    );
    let (rib_tx, _rib_rx) = mpsc::channel(1);
    h.mgr.rib_tx = rib_tx.clone();
    rib_tx
        .try_send(RibUpdate::ReleasePeer {
            peer: PeerId::UNASSIGNED,
        })
        .unwrap();
    h.mgr.reap_deleted_peer_metric_series_for_key(&PeerKey::new(
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9)),
        None,
        None,
    ));
    let _client = tokio::time::timeout(Duration::from_secs(5), inbound(&mut h, 3, 7))
        .await
        .expect("refused without waiting for mailbox room");
    assert!(h.mgr.peers.contains_key(&swp1_key(2)), "still bound");
    assert!(!h.mgr.peers.contains_key(&swp1_key(3)));
    assert_eq!(dropped(&h, "rib_cleanup_pending"), 1.0);
}

/// A `SetPeerGroup` session edit that reaches an interface-only member is
/// applied: the member rebinds under the new settings on the reconcile,
/// and a neighbor of another group keeps its session.
#[tokio::test]
async fn a_peer_group_rpc_rebinds_only_the_changed_members() {
    let groups = config_with(&format!(
        "[peer_groups.fabric]\nhold_time = 9\n[peer_groups.other]\nhold_time = 90\n{}{}",
        port_stanza("swp1", "peer_group = \"fabric\"\n"),
        port_stanza("swp2", "peer_group = \"other\"\n")
    ));
    let mut h = harness(&[], &[("swp1", 7, true), ("swp2", 8, true)]);
    h.reload(groups).await;
    h.bind("swp1", Some(endpoint(2, 7))).await;
    h.bind("swp2", Some(endpoint(3, 8))).await;
    let swp2 = PeerKey::new(IpAddr::V6(ll(3)), Some("swp2".into()), None);
    let (swp1_session, swp2_session) = (h.session(&swp1_key(2)), h.session(&swp2));

    let mut definition =
        crate::policy_admin::config_peer_group_to_api(&h.mgr.current_config.peer_groups["fabric"]);
    definition.hold_time = Some(30);
    let (reply, outcome) = oneshot::channel();
    let _ = Box::pin(
        h.mgr
            .dispatch_command(PeerManagerCommand::OwnedCatalogMutation {
                mutation: rustbgpd_api::peer_types::OwnedCatalogMutation::SetPeerGroup {
                    name: "fabric".to_string(),
                    definition: Box::new(definition),
                },
                reply,
            }),
    )
    .await;
    // Mutation-red: with the old refusal the edit is rejected.
    let outcome = outcome.await.unwrap();
    assert!(
        matches!(
            outcome,
            rustbgpd_api::peer_types::OwnedCatalogMutationOutcome::Success
        ),
        "{outcome:?}"
    );
    h.reconcile().await;
    assert_ne!(
        h.session(&swp1_key(2)),
        swp1_session,
        "fabric member rebound"
    );
    assert_eq!(h.mgr.peers[&swp1_key(2)].hold_time, Some(30));
    assert_eq!(h.session(&swp2), swp2_session, "other group untouched");
}

/// A static neighbor that replaces an interface-only stanza at its learned
/// address on the same interface collides with the still-bound peer, whose
/// key it shares. The preflight refuses it before any effect.
#[tokio::test]
async fn a_static_neighbor_at_the_bound_key_is_refused_before_any_effect() {
    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    let mut candidate = config_with("");
    candidate.neighbors.push(
        toml::from_str::<crate::config::Neighbor>(
            "address = \"fe80::2\"\ninterface = \"swp1\"\nremote_asn = 65002\n",
        )
        .unwrap(),
    );
    // Mutation-red: excluding the identical key passes the preflight.
    let error = h.mgr.unnumbered_preflight(&candidate).unwrap_err();
    assert!(error.contains("duplicate_link_local_address"), "{error}");
    assert!(error.contains("swp1"), "names the holder: {error}");
    // The reload route's preflight command refuses it the same way, before
    // either executor runs.
    let before = h.mgr.current_config.clone();
    let route = Arc::new(());
    let error = h
        .mgr
        .preflight_reload_generation(&candidate, Arc::downgrade(&route))
        .unwrap_err();
    assert!(error.contains("duplicate_link_local_address"), "{error}");
    assert_eq!(h.mgr.current_config, before);
    assert_eq!(h.peers_at(ll(2)), [swp1_key(2)]);
}

/// `[policy.explain]` and `[policy.reject_retention]` apply to sessions
/// created later and leave a bound interface-only session in place, as for
/// a static neighbor.
#[tokio::test]
async fn an_explain_or_retention_edit_keeps_bound_interface_only_sessions() {
    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    let session = h.session(&swp1_key(2));
    let stanza = port_stanza("swp1", "");
    for policy in [
        "[policy.explain]\nenabled = true\ncache_size = 64\n",
        "[policy.reject_retention]\nenabled = false\n",
    ] {
        // Mutation-red: projecting these transport fields rebinds swp1.
        h.reload(config_with(&format!("{stanza}{policy}"))).await;
        assert_eq!(h.session(&swp1_key(2)), session, "kept: {policy}");
    }
}

/// The listener's learned-selector updates, in order, each with whether the
/// RIB had already been told the previous endpoint was deleted.
use crate::peer_manager::unnumbered::{LearnedGtsmOutcome, LearnedGtsmUpdate, ListenerGtsmRequest};

type GtsmLog = Arc<std::sync::Mutex<Vec<(String, Option<Ipv6Addr>, bool)>>>;

/// A GTSM neighbor's harness whose listener answers `outcome` and logs
/// each update; the harness's RIB receiver is shared with the log so an
/// update can record what the RIB had seen when it arrived.
fn gtsm_harness(outcome: Arc<std::sync::Mutex<LearnedGtsmOutcome>>) -> (Harness, GtsmLog) {
    let log: GtsmLog = Arc::default();
    let rib: Arc<std::sync::Mutex<Option<mpsc::Receiver<RibUpdate>>>> = Arc::default();
    let update: LearnedGtsmUpdate = {
        let (log, rib) = (Arc::clone(&log), Arc::clone(&rib));
        Arc::new(move |request| {
            let ListenerGtsmRequest::Selector {
                interface,
                selector,
            } = request
            else {
                return Box::pin(async { LearnedGtsmOutcome::Applied });
            };
            let deleted = rib.lock().unwrap().as_mut().is_some_and(|rib| {
                std::iter::from_fn(|| rib.try_recv().ok())
                    .any(|update| matches!(update, RibUpdate::PeerDeleted { .. }))
            });
            log.lock().unwrap().push((
                interface,
                selector.map(|selector| selector.address),
                deleted,
            ));
            let outcome = outcome.lock().unwrap().clone();
            Box::pin(async move { outcome })
        })
    };
    let mut h = harness_with(
        &["swp1"],
        &[("swp1", 7, true)],
        "ttl_security = true\n",
        "",
        Some(update),
    );
    let (_tx, placeholder) = mpsc::channel(1);
    *rib.lock().unwrap() = Some(std::mem::replace(&mut h.rib_rx, placeholder));
    (h, log)
}

/// ADR-0142 GTSM: the learned endpoint's selector is installed before the
/// peer exists, so no inbound connection is matched without it, and a
/// selector the listener did not apply leaves the neighbor unbound.
#[tokio::test]
async fn a_gtsm_neighbor_binds_only_once_the_listener_has_its_selector() {
    let outcome = Arc::new(std::sync::Mutex::new(LearnedGtsmOutcome::Failed(
        "listener gone".into(),
    )));
    let (mut h, log) = gtsm_harness(Arc::clone(&outcome));
    h.bind("swp1", Some(endpoint(2, 7))).await;
    // Mutation-red: adding the peer first admits it without the selector.
    assert_eq!(h.peers_at(ll(2)), [], "refused while unapplied");
    assert_eq!(
        log.lock().unwrap().as_slice(),
        [("swp1".into(), Some(ll(2)), false)]
    );

    *outcome.lock().unwrap() = LearnedGtsmOutcome::Applied;
    h.mgr.unnumbered_retry_due();
    h.reconcile().await;
    assert_eq!(h.peers_at(ll(2)), [swp1_key(2)]);
    let hops = h.mgr.peers[&swp1_key(2)].transport_config.ttl_security_hops;
    assert_eq!(
        hops,
        Some(std::num::NonZeroU8::MIN),
        "active opens use TTL 255"
    );
}

/// A connection whose GTSM retry fails before admission still spends its
/// source's one connection allowance.
#[tokio::test(start_paused = true)]
async fn repeated_gtsm_retry_failures_of_one_source_are_reported_ten_times() {
    let (log, _guard) = crate::test_support::capture_json_log();
    let (mut h, _gtsm_log) =
        gtsm_harness(Arc::new(std::sync::Mutex::new(LearnedGtsmOutcome::Applied)));
    h.bind("swp1", Some(endpoint(2, 7))).await;
    assert_eq!(
        h.mgr.peers[&swp1_key(2)].transport_config.ttl_security_hops,
        Some(std::num::NonZeroU8::MIN)
    );
    // The IPv4 accepted socket cannot install the IPv6 neighbor's Hop Limit
    // minimum, so every retry fails at the GTSM gate.
    for _ in 0..25 {
        let _client = inbound(&mut h, 2, 7).await;
    }
    let retries = crate::test_support::json_log_rows(&log)
        .into_iter()
        .filter(|row| {
            row["fields"]["message"]
                .as_str()
                .unwrap()
                .starts_with("rejecting inbound connection: GTSM TTL policy could not be installed")
        })
        .count();
    assert_eq!(retries, 10);
}

/// A rebind removes the old endpoint's selector only after that peer is
/// deleted, then installs the new one before the new peer; a carrier loss
/// removes it after the peer is gone.
#[tokio::test]
async fn a_rebind_replaces_the_gtsm_selector_after_the_old_peer_is_retired() {
    let (mut h, log) = gtsm_harness(Arc::new(std::sync::Mutex::new(LearnedGtsmOutcome::Applied)));
    h.bind("swp1", Some(endpoint(2, 7))).await;
    h.bind("swp1", Some(endpoint(3, 7))).await;
    assert_eq!(h.peers_at(ll(3)), [swp1_key(3)]);
    h.links_changed(snapshot(true, &[("swp1", 7, false)]));
    h.reconcile().await;
    assert_eq!(h.peers_at(ll(3)), []);
    // Mutation-red: removing before the deletion leaves the old peer
    // matchable without its selector (`false` in the third field).
    assert_eq!(
        log.lock().unwrap().as_slice(),
        [
            ("swp1".into(), Some(ll(2)), false),
            ("swp1".into(), None, true),
            ("swp1".into(), Some(ll(3)), false),
            ("swp1".into(), None, true),
        ]
    );
}

/// Deleting a bound GTSM neighbor removes its selector only once its peer
/// is gone, and a removal the listener did not apply is retried: a later
/// neighbor at that address on that interface must not inherit GTSM.
#[tokio::test(start_paused = true)]
async fn deleting_a_gtsm_neighbor_removes_its_selector_after_its_peer() {
    let outcome = Arc::new(std::sync::Mutex::new(LearnedGtsmOutcome::Applied));
    let (mut h, log) = gtsm_harness(Arc::clone(&outcome));
    h.bind("swp1", Some(endpoint(2, 7))).await;
    *outcome.lock().unwrap() = LearnedGtsmOutcome::Failed("listener busy".into());
    // Mutation-red: a deletion that skips the selector leaves it enforced.
    h.reload(config_with("")).await;
    assert!(!h.mgr.peers.contains_key(&swp1_key(2)), "session ended");
    let removal = ("swp1".to_owned(), None, true);
    assert_eq!(log.lock().unwrap()[1..], *std::slice::from_ref(&removal));

    *outcome.lock().unwrap() = LearnedGtsmOutcome::Applied;
    let retry = h
        .mgr
        .unnumbered_retry_at()
        .expect("a failed removal is retried");
    tokio::time::sleep_until(retry).await;
    h.mgr.unnumbered_retry_due();
    h.reconcile().await;
    h.mgr.unnumbered_retry_due();
    h.reconcile().await;
    assert_eq!(
        log.lock().unwrap()[1..],
        [removal, ("swp1".to_owned(), None, false)],
        "retried once, then settled"
    );
}

/// A connection the listener accepted under a GTSM selector that a reload
/// has since turned off: it was queued with the old Hop Limit minimum, and
/// the replacement non-GTSM session must not inherit it, or a peer sending
/// a lower Hop Limit stalls. The minimum is cleared before the session gets
/// the connection.
#[tokio::test]
async fn an_accept_queued_under_a_gtsm_selector_a_reload_turned_off_is_cleared() {
    use tokio::io::AsyncWriteExt as _;
    let (mut h, _log) = gtsm_harness(Arc::new(std::sync::Mutex::new(LearnedGtsmOutcome::Applied)));
    h.bind("swp1", Some(endpoint(2, 7))).await;
    h.reload(config_with(&port_stanza("swp1", ""))).await;
    h.reconcile().await;
    assert_eq!(
        h.mgr.peers[&swp1_key(2)].transport_config.ttl_security_hops,
        None,
        "rebound without GTSM"
    );

    let listener = tokio::net::TcpListener::bind((Ipv6Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let (client, accepted) = tokio::join!(TcpStream::connect(addr), listener.accept());
    let (mut client, server) = (client.unwrap(), accepted.unwrap().0);
    // As the listener's old selector set it at accept.
    rustbgpd_transport::set_gtsm(
        &socket2::SockRef::from(&server),
        addr,
        std::num::NonZeroU8::MIN,
    )
    .unwrap();
    let probe = std::net::TcpStream::from(
        std::os::fd::AsFd::as_fd(&server)
            .try_clone_to_owned()
            .unwrap(),
    );
    let source = std::net::SocketAddrV6::new(ll(2), 50179, 0, 7);
    h.mgr
        .handle_inbound(server, SocketAddr::V6(source), None, None)
        .await;

    // Mutation-red: with the stale minimum kept, the client's Hop Limit 64
    // segment is dropped and never reaches the socket. The runtime is held
    // here, so the session cannot read it first.
    client.write_all(b"x").await.unwrap();
    let mut byte = [0u8; 1];
    let delivered = (0..200).any(|_| {
        let peeked = probe.peek(&mut byte).is_ok_and(|n| n == 1);
        if !peeked {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        peeked
    });
    assert!(delivered, "a lower Hop Limit reaches the non-GTSM session");
}

/// A neighbor without `ttl_security` never touches the listener.
#[tokio::test]
async fn a_neighbor_without_gtsm_installs_no_selector() {
    let log: GtsmLog = Arc::default();
    let update: LearnedGtsmUpdate = {
        let log = Arc::clone(&log);
        Arc::new(move |request| {
            let ListenerGtsmRequest::Selector {
                interface,
                selector,
            } = request
            else {
                panic!("no Hop Limit raise without GTSM");
            };
            log.lock()
                .unwrap()
                .push((interface, selector.map(|selector| selector.address), false));
            Box::pin(async { LearnedGtsmOutcome::Applied })
        })
    };
    let mut h = harness_with(&["swp1"], &[("swp1", 7, true)], "", "", Some(update));
    h.bind("swp1", Some(endpoint(2, 7))).await;
    h.links_changed(snapshot(true, &[("swp1", 7, false)]));
    h.reconcile().await;
    assert_eq!(log.lock().unwrap().as_slice(), []);
}

/// Listener GTSM requests: a raise of the IPv6 Hop Limit (with the number of
/// discovery actors launched when it arrived, answered from `outcome`) or a
/// selector update (applied).
type RaiseLog = Arc<std::sync::Mutex<Vec<String>>>;

fn raise_recorder(
    launched: &Launched,
    outcome: Arc<std::sync::Mutex<LearnedGtsmOutcome>>,
) -> (LearnedGtsmUpdate, RaiseLog) {
    let raises: RaiseLog = Arc::default();
    let (log, launched) = (Arc::clone(&raises), Arc::clone(launched));
    let update: LearnedGtsmUpdate = Arc::new(move |request| {
        let ListenerGtsmRequest::Selector { interface, .. } = request else {
            let count = launched.lock().unwrap().len();
            log.lock().unwrap().push(format!("raise, {count} launched"));
            let outcome = outcome.lock().unwrap().clone();
            return Box::pin(async move { outcome });
        };
        log.lock().unwrap().push(format!("selector {interface}"));
        Box::pin(async { LearnedGtsmOutcome::Applied })
    });
    (update, raises)
}

/// A reload that adds an interface-only GTSM neighbor raises the listener's
/// IPv6 Hop Limit before discovery starts for it, so an RA-silent GTSM peer
/// can complete an inbound handshake and be learned; a failed raise is
/// retried, and a confirmed one is not repeated.
#[tokio::test(start_paused = true)]
async fn a_reload_that_adds_interface_only_gtsm_raises_the_listener_hop_limit() {
    let launched: Launched = Arc::default();
    let outcome = Arc::new(std::sync::Mutex::new(LearnedGtsmOutcome::Failed(
        "listener busy".into(),
    )));
    let (update, raises) = raise_recorder(&launched, Arc::clone(&outcome));
    let mut h = harness_with(&[], &[("swp1", 7, true)], "", "", Some(update));
    h.mgr.unnumbered = None;
    let sink = Arc::clone(&launched);
    h.mgr.unnumbered_runtime.spawn = Box::new(move |_, _| {
        let (discovery, commands) = RaDiscovery::recording();
        sink.lock().unwrap().push(commands);
        Ok((discovery, crate::ra_discovery::event_channel().1))
    });

    // Mutation-red: without the raise in the port-set pass the listener
    // keeps the default Hop Limit until an RA installs a selector.
    h.reload(config_with(&port_stanza("swp1", "ttl_security = true\n")))
        .await;
    assert_eq!(
        raises.lock().unwrap().as_slice(),
        ["raise, 0 launched"],
        "before discovery starts"
    );
    assert_eq!(
        drain_launched(&launched)[0],
        Command::Start("swp1".into(), 1),
        "a failed raise still adds the neighbor"
    );

    *outcome.lock().unwrap() = LearnedGtsmOutcome::Applied;
    let retry = h
        .mgr
        .unnumbered_retry_at()
        .expect("a failed raise is retried");
    tokio::time::sleep_until(retry).await;
    h.mgr.unnumbered_retry_due();
    h.reconcile().await;
    assert_eq!(raises.lock().unwrap().len(), 2, "retried");
    h.reload(config_with(&port_stanza("swp1", "ttl_security = true\n")))
        .await;
    assert_eq!(
        raises.lock().unwrap().len(),
        2,
        "not repeated once confirmed"
    );

    // Discovery started by the reload still reaches the listener: the
    // binding installs its selector before the peer is added.
    h.bind("swp1", Some(endpoint(2, 7))).await;
    assert_eq!(h.peers_at(ll(2)), [swp1_key(2)]);
    assert_eq!(raises.lock().unwrap()[2], "selector swp1");
}

/// A config transaction that turns on GTSM for a configured interface-only
/// neighbor raises the listener's IPv6 Hop Limit once the stage commits,
/// before the neighbor can bind under the committed settings.
#[tokio::test]
async fn a_committed_transaction_that_enables_interface_only_gtsm_raises_the_listener_hop_limit() {
    let outcome = Arc::new(std::sync::Mutex::new(LearnedGtsmOutcome::Applied));
    let (update, raises) = raise_recorder(&Launched::default(), outcome);
    let mut h = harness_with(&["swp1"], &[("swp1", 7, true)], "", "", Some(update));
    h.mgr.unnumbered_retry_due();
    h.reconcile().await;
    assert!(raises.lock().unwrap().is_empty(), "no GTSM, no raise");
    let mut candidate = h.mgr.current_config.clone();
    candidate.neighbors = config_with(&port_stanza("swp1", "ttl_security = true\n")).neighbors;

    // As `StageTransactionConfig` installs a full-scope candidate.
    h.mgr.replace_current_config(candidate);
    h.mgr.config_snapshot_staged = true;
    h.reconcile().await;
    assert!(raises.lock().unwrap().is_empty(), "held while staged");

    // Mutation-red: without the raise the committed neighbor waits for an
    // RA while its RA-silent GTSM peer's handshakes fail.
    let (reply, committed) = oneshot::channel();
    let _ = Box::pin(
        h.mgr
            .dispatch_command(PeerManagerCommand::CommitConfigSnapshotStage { reply }),
    )
    .await;
    committed.await.unwrap().unwrap();
    h.reconcile().await;
    assert_eq!(raises.lock().unwrap().len(), 1, "raised at commit");
}

/// Every `peer` value exported for `interface`'s neighbor family `name`.
fn peer_values(h: &Harness, name: &str) -> Vec<String> {
    let mut values: Vec<String> = h
        .mgr
        .metrics
        .registry()
        .gather()
        .into_iter()
        .filter(|family| family.name() == name)
        .flat_map(|family| family.get_metric().to_vec())
        .filter_map(|metric| {
            metric
                .get_label()
                .iter()
                .find(|label| label.name() == "peer")
                .map(|label| label.value().to_owned())
        })
        .collect();
    values.sort();
    values.dedup();
    values
}

/// One `family` sample's value for `labels`, if exported.
fn sample(h: &Harness, family: &str, labels: &[(&str, &str)]) -> Option<f64> {
    h.mgr
        .metrics
        .registry()
        .gather()
        .into_iter()
        .filter(|candidate| candidate.name() == family)
        .flat_map(|candidate| candidate.get_metric().to_vec())
        .find(|metric| {
            labels.iter().all(|(name, value)| {
                metric
                    .get_label()
                    .iter()
                    .any(|label| label.name() == *name && label.value() == *value)
            })
        })
        // A family is one type; the other reads 0.
        .map(|metric| metric.get_counter().get_value() + metric.get_gauge().get_value())
}

#[tokio::test]
async fn unbound_peer_info_follows_description_without_rebinding() {
    let mut h = harness_with(
        &["swp1"],
        &[("swp1", 7, true)],
        "description = \"old\"\n",
        "",
        None,
    );
    let peer = ("peer", "interface:swp1");
    h.bind("swp1", Some(endpoint(2, 7))).await;
    h.bind("swp1", Some(endpoint(3, 7))).await;
    h.links_changed(snapshot(true, &[("swp1", 7, false)]));
    h.reconcile().await;
    assert_eq!(
        sample(&h, "bgp_peer_info", &[peer, ("description", "old")]),
        Some(1.0)
    );
    h.reload(config_with(&port_stanza("swp1", "description = \"new\"\n")))
        .await;
    assert!(h.mgr.peers.is_empty());
    assert_eq!(
        sample(&h, "bgp_peer_info", &[peer, ("description", "new")]),
        Some(1.0)
    );
    assert_eq!(
        sample(&h, "bgp_peer_info", &[peer, ("description", "old")]),
        None
    );
    assert_eq!(peer_values(&h, "bgp_peer_info"), ["interface:swp1"]);
    assert_eq!(
        peer_values(&h, "bgp_unnumbered_peer_address_info"),
        Vec::<String>::new()
    );
    assert_eq!(
        sample(&h, "bgp_unnumbered_address_changes_total", &[peer]),
        Some(1.0)
    );
    h.reload(config_with("")).await;
    assert_eq!(peer_values(&h, "bgp_peer_info"), Vec::<String>::new());
}

#[tokio::test]
async fn unbound_policy_gauges_follow_effective_policy_and_deletion() {
    use rustbgpd_api::peer_types::Rfc8212PolicyStatus as Status;
    let (mut h, _launcher) = Harness::without_discovery(&[("swp1", 7, true)]);
    let gauges = |h: &Harness| {
        [
            "bgp_rfc8212_missing_import_policy",
            "bgp_rfc8212_missing_export_policy",
        ]
        .map(|family| sample(h, family, &[("peer", "interface:swp1")]))
    };
    let mut config = config_with(&port_stanza("swp1", ""));
    config.global.ebgp_requires_policy = Some(true);
    h.reload(config).await;
    let row = &h.mgr.unbound_interface_only_infos()[0];
    assert_eq!(
        (row.rfc8212_import_policy, row.rfc8212_export_policy),
        (Status::Missing, Status::Missing)
    );
    assert_eq!(gauges(&h), [Some(1.0), Some(1.0)]);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    assert!(h.mgr.peers.contains_key(&swp1_key(2)));
    h.links_changed(snapshot(true, &[("swp1", 7, false)]));
    h.reconcile().await;
    assert!(h.mgr.peers.is_empty());
    let mut config = config_with(&port_stanza(
        "swp1",
        "[policy]\nimport_chain = [\"allow\"]\n[policy.definitions.allow]\ndefault_action = \"permit\"\n",
    ));
    config.global.ebgp_requires_policy = Some(true);
    h.reload(config).await;
    assert_eq!(gauges(&h), [Some(0.0), Some(1.0)]);
    h.reload(config_with("")).await;
    assert_eq!(gauges(&h), [None, None]);
}

#[tokio::test]
async fn unbound_limit_series_follow_edits_without_an_endpoint() {
    let mut h = harness_with(&["swp1"], &[], "max_prefixes = 10\n", "", None);
    let count = |h: &Harness| {
        sample(
            h,
            "bgp_max_prefix_exceeded_total",
            &[
                ("peer", "interface:swp1"),
                ("family", "aggregate"),
                ("stage", "accepted"),
            ],
        )
    };
    assert_eq!(count(&h), Some(0.0));
    h.reload(config_with(&port_stanza("swp1", ""))).await;
    assert_eq!(count(&h), None);
    h.reload(config_with(&port_stanza("swp1", "max_prefixes = 5\n")))
        .await;
    assert_eq!(count(&h), Some(0.0));
}

#[tokio::test]
async fn unbound_peer_metrics_exist_before_first_discovery() {
    let h = harness_with(&["swp1"], &[], "retain_pre_policy = true\n", "", None);
    let peer = [("peer", "interface:swp1")];
    assert_eq!(
        sample(&h, "bgp_rfc8212_missing_import_policy", &peer),
        Some(0.0)
    );
    assert_eq!(
        sample(&h, "bgp_rfc8212_missing_export_policy", &peer),
        Some(0.0)
    );
    assert_eq!(sample(&h, "bgp_peer_info", &peer), Some(1.0));
    assert_eq!(sample(&h, "bgp_import_retained_routes", &peer), Some(0.0));
}

/// ADR-0142 metrics: an interface-only neighbor's series are labelled
/// `peer="interface:swp1"` at every endpoint and survive an address change,
/// which is counted once, while the address metadata follows the binding.
#[tokio::test]
async fn an_interface_only_neighbors_series_follow_the_interface_across_endpoints() {
    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    let description = |h: &Harness, value: &str| {
        sample(
            h,
            "bgp_peer_info",
            &[("peer", "interface:swp1"), ("description", value)],
        )
    };
    assert_eq!(description(&h, "interface:swp1"), Some(1.0));
    h.bind("swp1", Some(endpoint(2, 7))).await;
    assert_eq!(description(&h, "interface:swp1"), None);
    assert_eq!(description(&h, "fe80::2"), Some(1.0));
    // Mutation-red: labelling from the key emits `fe80::2%swp1`.
    assert_eq!(
        peer_values(&h, "bgp_peer_admin_enabled"),
        ["interface:swp1"]
    );
    assert_eq!(peer_values(&h, "bgp_peer_info"), ["interface:swp1"]);
    assert_eq!(
        h.mgr.rib_peer_of(&swp1_key(2)).label(),
        "interface:swp1",
        "the RIB emits the same value"
    );
    assert_eq!(
        h.mgr.peers[&swp1_key(2)].transport_config.peer_label(),
        "interface:swp1",
        "and so does the session"
    );
    let info = [("peer", "interface:swp1"), ("interface", "swp1")];
    assert_eq!(
        sample(
            &h,
            "bgp_unnumbered_peer_address_info",
            &[info[0], ("address", "fe80::2")]
        ),
        Some(1.0)
    );
    assert_eq!(
        sample(&h, "bgp_unnumbered_address_changes_total", &info[..1]),
        None
    );
    while h.rib_rx.try_recv().is_ok() {}

    h.bind("swp1", Some(endpoint(3, 7))).await;
    assert!(h.mgr.peers.contains_key(&swp1_key(3)));
    // Mutation-red: reaping on retirement drops the identity series.
    assert_eq!(
        peer_values(&h, "bgp_peer_admin_enabled"),
        ["interface:swp1"]
    );
    assert_eq!(
        sample(&h, "bgp_unnumbered_address_changes_total", &info[..1]),
        Some(1.0)
    );
    assert_eq!(
        sample(
            &h,
            "bgp_unnumbered_peer_address_info",
            &[info[0], ("address", "fe80::2")]
        ),
        None,
        "the old address is gone"
    );
    assert_eq!(
        sample(
            &h,
            "bgp_unnumbered_peer_address_info",
            &[info[0], ("address", "fe80::3")]
        ),
        Some(1.0)
    );
    let deleted: Vec<bool> = std::iter::from_fn(|| h.rib_rx.try_recv().ok())
        .filter_map(|update| match update {
            RibUpdate::PeerDeleted { keep_series, .. } => Some(keep_series),
            _ => None,
        })
        .collect();
    assert_eq!(deleted, [true], "the RIB keeps the series too");

    // Carrier loss unbinds: no address series, the identity stays.
    h.links_changed(snapshot(true, &[("swp1", 7, false)]));
    h.reconcile().await;
    assert_eq!(h.peers_at(ll(3)), []);
    assert!(!h.mgr.metrics.registry().gather().iter().any(|family| {
        family.name() == "bgp_unnumbered_peer_address_info" && !family.get_metric().is_empty()
    }));
    assert_eq!(
        peer_values(&h, "bgp_peer_admin_enabled"),
        ["interface:swp1"]
    );
}

/// A second router on the link is counted for the neighbor, from a Router
/// Advertisement and from an inbound connection alike. One discovery record
/// counts every conflict it stands for.
/// Mutation-red: counting a record once ignores its held returns.
#[tokio::test]
async fn second_routers_on_the_link_are_counted_for_the_neighbor() {
    let (log, _guard) = capture_json_logs();
    let conflict = || DiscoveryEvent::Conflict {
        interface: "swp1".into(),
        bound: ll(2),
        other: ll(9),
        count: 100_000,
    };
    let mut warm = harness(&["swp1"], &[("swp1", 7, true)]);
    warm.bind("swp1", Some(endpoint(2, 7))).await;
    warm.mgr.handle_discovery_event(conflict());
    // A sibling test may have cached the callsite interest-never before this
    // subscriber existed; warm it, then rebuild while ours is installed.
    tracing::callsite::rebuild_interest_cache();
    let start = json_log_len(&log);

    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    h.mgr.handle_discovery_event(conflict());
    let _client = inbound(&mut h, 9, 7).await;
    assert_eq!(
        sample(
            &h,
            "bgp_unnumbered_ra_conflicts_total",
            &[("peer", "interface:swp1")]
        ),
        Some(100_001.0)
    );

    let rows = json_log_rows(&log, start);
    let warnings: Vec<_> = rows
        .iter()
        .filter(|row| {
            row["fields"]["message"]
                == "unnumbered: a second router advertises on an interface-only link"
        })
        .collect();
    assert_eq!(warnings.len(), 1, "{rows:?}");
    assert_eq!(warnings[0]["level"], "WARN");
    assert_eq!(warnings[0]["fields"]["interface"], "swp1");
    assert_eq!(warnings[0]["fields"]["bound"], "fe80::2");
    assert_eq!(warnings[0]["fields"]["other"], "fe80::9");
    assert_eq!(warnings[0]["fields"]["conflicts"], 100_000);
    assert_eq!(warnings[0]["fields"]["reason"], "multiple_routers_on_link");
}

/// The presence events of an interface-only neighbor's endpoints carry why
/// the endpoint changed: learned, address changed, link down, interface
/// removed.
#[tokio::test]
async fn endpoint_presence_events_carry_the_reason() {
    let (log, _guard) = capture_json_logs();
    let mut warm = harness(&["swp1"], &[("swp1", 7, true)]);
    warm.bind("swp1", Some(endpoint(2, 7))).await;
    warm.bind("swp1", Some(endpoint(3, 7))).await;
    // A sibling test may have cached these callsites interest-never before
    // this subscriber existed; warm them, then rebuild while ours is installed.
    tracing::callsite::rebuild_interest_cache();
    let start = json_log_len(&log);

    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    h.bind("swp1", Some(endpoint(3, 7))).await;
    h.links_changed(snapshot(true, &[("swp1", 7, false)]));
    h.reconcile().await;
    h.links_changed(snapshot(true, &[("swp1", 7, true)]));
    h.bind("swp1", Some(endpoint(3, 7))).await;
    h.links_changed(snapshot(true, &[]));
    h.reconcile().await;
    let events = query_session_event_history(
        &h.mgr,
        None,
        [
            SessionLifecycleEventType::PeerAdded,
            SessionLifecycleEventType::PeerRemoved,
        ]
        .into_iter()
        .collect(),
        0,
    )
    .await;
    let reasons: Vec<&str> = events.iter().map(|event| event.reason.as_str()).collect();
    // Mutation-red: without the port's reason the events read "added".
    assert_eq!(
        reasons,
        [
            "peer fe80::2%swp1 added: peer_address_learned",
            "peer fe80::2%swp1 removed: peer_address_changed",
            "peer fe80::3%swp1 added: peer_address_changed",
            "peer fe80::3%swp1 removed: link_down",
            "peer fe80::3%swp1 added: peer_address_learned",
            "peer fe80::3%swp1 removed: interface_removed",
        ]
    );

    let rows = json_log_rows(&log, start);
    let changed: Vec<_> = rows
        .iter()
        .filter(|row| row["fields"]["message"] == "unnumbered: peer address changed")
        .collect();
    assert_eq!(changed.len(), 1, "{rows:?}");
    assert_eq!(changed[0]["level"], "INFO");
    assert_eq!(changed[0]["fields"]["interface"], "swp1");
    assert_eq!(changed[0]["fields"]["previous"], "fe80::2");
    assert_eq!(changed[0]["fields"]["address"], "fe80::3");
    let ending: Vec<_> = rows
        .iter()
        .filter(|row| {
            row["fields"]["message"] == "unnumbered: ending the bound session"
                && row["fields"]["reason"] == "peer_address_changed"
        })
        .collect();
    assert_eq!(ending.len(), 1, "{rows:?}");
    assert_eq!(ending[0]["level"], "INFO");
    assert_eq!(ending[0]["fields"]["interface"], "swp1");
    assert_eq!(ending[0]["fields"]["peer"], "fe80::2%swp1");
    assert_eq!(ending[0]["fields"]["reason"], "peer_address_changed");
}

/// A failed start of an interface-only neighbor's replacement endpoint
/// keeps the neighbor's identity series, its down history included; the
/// retry's peer reports under the same series.
#[tokio::test]
async fn a_failed_endpoint_start_keeps_the_neighbors_identity_series() {
    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    h.mgr.metrics.record_session_down(
        "interface:swp1",
        "swp1",
        rustbgpd_telemetry::reason_labels::SessionDownReason::TransportError,
    );
    let down = |h: &Harness| {
        sample(
            h,
            "bgp_session_down_total",
            &[("peer", "interface:swp1"), ("reason", "transport_error")],
        )
    };
    assert_eq!(down(&h), Some(1.0));
    let failed = h
        .mgr
        .provision_new_peer_session(
            &swp1_key(3),
            true,
            true,
            closed_peer_handle(),
            "test start",
            &ImportLimits::default(),
        )
        .await;
    assert!(failed.is_err(), "the closed session cannot start");
    // Mutation-red: reaping on this path drops the down counter.
    assert_eq!(down(&h), Some(1.0));
    h.bind("swp1", Some(endpoint(3, 7))).await;
    assert_eq!(h.peers_at(ll(3)), [swp1_key(3)], "the retry binds");
    assert_eq!(down(&h), Some(1.0));
}

/// A neighbor learned from an inbound connection has no RA binding, so a
/// second router seen only by RA, or only by another inbound connection, is
/// still counted once each: the inbound one by the owner, the RA one by
/// discovery, which learns the Established peer's address.
#[tokio::test]
async fn second_routers_beside_an_inbound_learned_session_are_counted() {
    let conflicts = |h: &Harness| {
        sample(
            h,
            "bgp_unnumbered_ra_conflicts_total",
            &[("peer", "interface:swp1")],
        )
    };
    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    let _client = inbound(&mut h, 2, 7).await;
    h.replace_session(
        &swp1_key(2),
        fake_peer_handle(
            IpAddr::V6(ll(2)),
            SessionState::Established,
            None,
            Arc::new(FakePeerCounters::default()),
        ),
    );
    h.mgr.note_unnumbered_session_state(
        &swp1_key(2),
        SessionState::OpenConfirm,
        SessionState::Established,
    );
    // No RA binding: an inbound connection from another address while
    // Established. Mutation-red: refusing it as `unconfigured` alone leaves
    // the counter empty.
    let _client = inbound(&mut h, 3, 7).await;
    assert_eq!(conflicts(&h), Some(1.0));
    assert!(h.mgr.peers.contains_key(&swp1_key(2)), "kept");

    // Discovery learns the Established peer's address, so it raises the
    // conflict for a second router's first RA itself; the binding change
    // that RA also causes is not counted a second time.
    assert!(
        h.drain()
            .contains(&Command::SessionEstablished("swp1".into(), ll(2)))
    );
    h.bind("swp1", Some(endpoint(9, 7))).await;
    assert_eq!(conflicts(&h), Some(1.0));
    assert!(h.mgr.peers.contains_key(&swp1_key(2)), "still kept");
}

/// The inbound-learned Established peer of the conflict-count test.
const INBOUND_OWN: u16 = 2;

/// One input to discovery in the conflict-count test.
#[derive(Clone, Copy)]
enum RaStep {
    /// Discovery applies the owner's Established report.
    Told,
    /// An RA from `fe80::<router>` with this Router Lifetime, in seconds.
    Ra(u16, u16),
    /// The clock advances this many seconds and discovery expires what ran out.
    Advance(u64),
}

/// Each of `routers`' RA, then its expiry.
fn ra_pairs(routers: impl IntoIterator<Item = u16>) -> Vec<RaStep> {
    routers
        .into_iter()
        .flat_map(|router| [RaStep::Ra(router, 30), RaStep::Advance(30)])
        .collect()
}

/// `count` distinct foreign router addresses.
fn foreign_routers(count: u16) -> impl Iterator<Item = u16> {
    (0..count).map(|n| 0x100 + n)
}

/// Discovery's events for `steps`, told what the owner told it.
fn inbound_conflict_discovery_events(told: &[Command], steps: &[RaStep]) -> Vec<DiscoveryEvent> {
    let mut now = std::time::Instant::now();
    let mut engine = crate::ra_discovery::engine::Engine::new(
        crate::ra_discovery::DiscoveryConfig::default(),
        1,
    );
    engine.start("swp1");
    engine.on_link(
        &LinkEvent {
            ifindex: 7,
            name: "swp1".into(),
            state: LinkState::Up,
        },
        now,
    );
    let generation = engine.bound_interfaces().next().unwrap().2;
    for step in steps {
        match *step {
            RaStep::Told => {
                for command in told {
                    if let Command::SessionEstablished(name, peer) = command {
                        engine.session_established(name, *peer, now);
                    }
                }
            }
            RaStep::Ra(router, lifetime) => engine
                .on_router_advertisement(7, generation, ll(router), lifetime, now, |_, _| {
                    Some(false)
                })
                .unwrap(),
            RaStep::Advance(secs) => {
                now += Duration::from_secs(secs);
                engine.poll(now);
            }
        }
    }
    std::mem::take(&mut engine.events)
}

/// The conflict count and peer presence events after delivering the events
/// of `steps`, coalesced or one at a time.
async fn deliver_inbound_conflict_events(
    steps: &[RaStep],
    coalesced: bool,
) -> (Option<f64>, Vec<String>) {
    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    let _client = inbound(&mut h, INBOUND_OWN, 7).await;
    h.replace_session(
        &swp1_key(INBOUND_OWN),
        fake_peer_handle(
            IpAddr::V6(ll(INBOUND_OWN)),
            SessionState::Established,
            None,
            Arc::new(FakePeerCounters::default()),
        ),
    );
    h.mgr.note_unnumbered_session_state(
        &swp1_key(INBOUND_OWN),
        SessionState::OpenConfirm,
        SessionState::Established,
    );
    let mut events = inbound_conflict_discovery_events(&h.drain(), steps);
    if coalesced {
        let (tx, mut rx) = crate::ra_discovery::event_channel();
        for event in events {
            tx.send(event);
        }
        drop(tx);
        events = Vec::new();
        while let Some(event) = rx.recv().await {
            events.push(event);
        }
    }
    for event in events {
        h.mgr.handle_discovery_event(event);
        h.reconcile().await;
    }
    assert_eq!(
        h.mgr.peers.keys().collect::<Vec<_>>(),
        [&swp1_key(INBOUND_OWN)]
    );
    let presence = query_session_event_history(
        &h.mgr,
        None,
        [
            SessionLifecycleEventType::PeerAdded,
            SessionLifecycleEventType::PeerRemoved,
        ]
        .into_iter()
        .collect(),
        0,
    )
    .await
    .iter()
    .map(|event| event.reason.clone())
    .collect();
    let conflicts = sample(
        &h,
        "bgp_unnumbered_ra_conflicts_total",
        &[("peer", "interface:swp1")],
    );
    (conflicts, presence)
}

/// Discovery raises a conflict for each foreign router beside an
/// Established peer learned from an inbound connection, so the count is the
/// same whether the owner receives every event as it happens or only the
/// coalesced backlog after falling behind by many candidate lifetimes. The
/// table's routers each send one RA, which becomes the interface's first
/// binding, and then expire. A foreign router whose RA discovery processed
/// before the Established report is counted once: by a conflict naming it
/// then, or when the report arrives. A first binding that expired before
/// the report with no conflict, or was named only beside another foreign
/// router, is not counted on its own. The owner reconciles between
/// delivered events and adds or removes no peer for any dropped address.
/// Mutation-red: counting a conflict from the owner's `previous: None`
/// binding instead loses every foreign first binding the backlog replaced;
/// not checking the live sources at the report leaves the early ones
/// uncounted.
#[tokio::test]
async fn ra_conflicts_beside_an_inbound_learned_session_count_exactly_when_coalesced() {
    use RaStep::{Advance, Ra, Told};
    const OWN: u16 = INBOUND_OWN;
    let (a, b, f) = (0x200, 0x201, 0x300);
    let told_then = |routers: Vec<u16>| [vec![Told], ra_pairs(routers)].concat();
    let sequences: Vec<(&str, Vec<RaStep>, f64)> = vec![
        (
            "16 foreign, own",
            told_then(foreign_routers(16).chain([OWN]).collect()),
            16.0,
        ),
        (
            "15 foreign, own, 2 foreign",
            told_then(foreign_routers(15).chain([OWN, a, b]).collect()),
            17.0,
        ),
        (
            "16 foreign, own x3",
            told_then(foreign_routers(16).chain([OWN; 3]).collect()),
            16.0,
        ),
        ("20 foreign", told_then(foreign_routers(20).collect()), 20.0),
        ("A, None, B", told_then(vec![a, b]), 2.0),
        ("A, None, own", told_then(vec![a, OWN]), 1.0),
        ("own, None, B", told_then(vec![OWN, b]), 1.0),
        ("A, None, own, None, B", told_then(vec![a, OWN, b]), 2.0),
        (
            "foreign bound before the report, then own",
            vec![Ra(f, 1800), Told, Ra(OWN, 1800)],
            1.0,
        ),
        (
            "foreign bound before the report",
            vec![Ra(f, 1800), Told],
            1.0,
        ),
        (
            "foreign bound before the report, then refreshed",
            vec![Ra(f, 1800), Told, Ra(f, 1800)],
            1.0,
        ),
        (
            "counted beside a binding that expired before the report",
            vec![Ra(a, 10), Ra(f, 1800), Advance(10), Told],
            1.0,
        ),
        (
            "own RA beside a foreign binding, the own candidate gone before the report",
            vec![Ra(f, 60), Ra(OWN, 10), Advance(11), Told],
            1.0,
        ),
        (
            "foreign bound before the report, own RA and a third router beside it",
            vec![Ra(f, 1800), Ra(OWN, 1800), Ra(a, 1800), Told],
            2.0,
        ),
        (
            "two foreign routers named together before the report",
            vec![Ra(a, 1800), Ra(f, 1800), Told],
            1.0,
        ),
        (
            "16 foreign, own, the first gone before the report",
            [
                ra_pairs([0x100]),
                vec![Told],
                ra_pairs(foreign_routers(16).skip(1).chain([OWN])),
            ]
            .concat(),
            15.0,
        ),
    ];
    for (name, steps, expected) in sequences {
        let one_at_a_time = deliver_inbound_conflict_events(&steps, false).await;
        let coalesced = deliver_inbound_conflict_events(&steps, true).await;
        assert_eq!(one_at_a_time.0, Some(expected), "{name}: one at a time");
        assert_eq!(coalesced.0, Some(expected), "{name}: coalesced");
        assert_eq!(coalesced.1, one_at_a_time.1, "{name}");
        assert_eq!(
            coalesced.1,
            [format!(
                "peer fe80::{OWN:x}%swp1 added: peer_address_learned"
            )],
            "{name}: no churn for a dropped address"
        );
    }
}

// ---------------------------------------------------------------------------
// ADR-0137 conditional advertisements on an interface-only neighbor: the
// export gate is keyed by endpoint, so it is installed for each binding
// before its peer exists and retired with the binding.
// ---------------------------------------------------------------------------

const CONDITIONAL: &str = "[policy.definitions.backup-routes]\ndefault_action = \"deny\"\n\
    [policy.definitions.transit-a]\ndefault_action = \"permit\"\n\
    [policy.conditional_advertisements.backup]\nadvertise_policy = \"backup-routes\"\n\
    advertise_if = \"absent\"\ncondition_prefixes = [\"0.0.0.0/0\"]\n\
    condition_policy = \"transit-a\"\n";

/// A RIB stand-in for `h`: acknowledges each conditional-advertisement
/// install (or drops the reply while `refuse` is set) and reports the
/// installed set, in order.
async fn conditional_rib(
    h: &mut Harness,
    refuse: Arc<std::sync::atomic::AtomicBool>,
) -> mpsc::UnboundedReceiver<rustbgpd_rib::ConditionalAdvertisementSet> {
    let capture = super::wait_sites::conditional_capture().await;
    let mut rib_rx = std::mem::replace(&mut h.rib_rx, mpsc::channel(1).1);
    let (installed_tx, installed) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Some(update) = rib_rx.recv().await {
            match update {
                RibUpdate::InstallConditionalAdvertisements { set, reply, .. } => {
                    if refuse.load(Ordering::SeqCst) {
                        continue;
                    }
                    let _ = installed_tx.send(set);
                    let _ = reply.send(capture.clone());
                }
                RibUpdate::RestoreConditionalAdvertisements { reply, .. } => {
                    let _ = reply.send(());
                }
                _ => {}
            }
        }
    });
    installed
}

fn attached(set: &rustbgpd_rib::ConditionalAdvertisementSet) -> Vec<IpAddr> {
    set.attachments
        .keys()
        .map(|endpoint| endpoint.addr)
        .collect()
}

/// The binding's gate is installed at its endpoint before the peer exists,
/// survives an unrelated reconcile, moves with a rebind, and is retired when
/// the binding ends.
#[tokio::test]
async fn a_bindings_conditional_advertisement_gate_follows_the_binding() {
    let mut h = harness_with(
        &["swp1"],
        &[("swp1", 7, true)],
        "conditional_advertisements = [\"backup\"]\n",
        CONDITIONAL,
        None,
    );
    let mut installed = conditional_rib(&mut h, Arc::default()).await;

    // Mutation-red: without the bind-time install the learned peer has no
    // gate and advertises unconditionally.
    h.bind("swp1", Some(endpoint(2, 7))).await;
    assert_eq!(
        attached(&installed.try_recv().unwrap()),
        [IpAddr::V6(ll(2))]
    );
    assert!(h.mgr.peers.contains_key(&swp1_key(2)));

    // Mutation-red: a reconcile computed from configuration alone drops it.
    h.mgr.reconcile_conditional_advertisements().await;
    assert_eq!(
        attached(&h.mgr.conditional_advertisements),
        [IpAddr::V6(ll(2))]
    );

    h.bind("swp1", Some(endpoint(3, 7))).await;
    assert_eq!(
        attached(&installed.try_recv().unwrap()),
        [IpAddr::V6(ll(3))]
    );

    // Mutation-red: without the retirement the gate outlives the binding.
    h.links_changed(snapshot(true, &[("swp1", 7, false)]));
    h.reconcile().await;
    assert!(
        h.mgr.conditional_reconcile_pending,
        "retirement asks for it"
    );
    h.mgr.reconcile_conditional_advertisements().await;
    assert!(
        attached(&h.mgr.conditional_advertisements).is_empty(),
        "retired"
    );
    assert!(
        !h.mgr.conditional_advertisements.definitions.is_empty(),
        "the definition, and its settle state, stay installed"
    );
}

/// Two links that learn one address each keep their own gate, keyed by the
/// scoped endpoint, and losing one link retires only its own.
/// Load-bearing proof: keying the gate by the bare address leaves one
/// attachment for both neighbors.
#[tokio::test]
async fn shared_address_bindings_keep_separate_conditional_gates() {
    let mut h = harness_with(
        &["swp1", "swp2"],
        &[("swp1", 7, true), ("swp2", 8, true)],
        "conditional_advertisements = [\"backup\"]\n",
        CONDITIONAL,
        None,
    );
    let mut installed = conditional_rib(&mut h, Arc::default()).await;
    h.bind("swp1", Some(endpoint(2, 7))).await;
    h.bind("swp2", Some(endpoint(2, 8))).await;
    let swp2 = PeerKey::new(IpAddr::V6(ll(2)), Some("swp2".into()), None);
    assert_eq!(h.peers_at(ll(2)), [swp1_key(2), swp2.clone()]);
    let scoped = |set: &rustbgpd_rib::ConditionalAdvertisementSet| {
        let mut keys: Vec<_> = set
            .attachments
            .keys()
            .map(|endpoint| {
                (
                    endpoint.addr,
                    endpoint.interface.as_deref().map(str::to_owned),
                )
            })
            .collect();
        keys.sort();
        keys
    };
    let mut last = None;
    while let Ok(set) = installed.try_recv() {
        last = Some(set);
    }
    assert_eq!(
        scoped(&last.unwrap()),
        [
            (IpAddr::V6(ll(2)), Some("swp1".to_owned())),
            (IpAddr::V6(ll(2)), Some("swp2".to_owned()))
        ]
    );

    h.links_changed(snapshot(true, &[("swp1", 7, false), ("swp2", 8, true)]));
    h.reconcile().await;
    h.mgr.reconcile_conditional_advertisements().await;
    assert_eq!(h.peers_at(ll(2)), [swp2]);
    assert_eq!(
        scoped(&h.mgr.conditional_advertisements),
        [(IpAddr::V6(ll(2)), Some("swp2".to_owned()))]
    );
}

/// The RIB installs a binding's gate but its acknowledgement is lost, so
/// the binding is not admitted; the binding then expires before any retry.
/// The uncertain install is reconciled against the live bindings, so no gate
/// is left naming an endpoint without a peer.
#[tokio::test]
async fn a_lost_gate_acknowledgement_leaves_no_gate_once_the_binding_expires() {
    let mut h = harness_with(
        &["swp1"],
        &[("swp1", 7, true)],
        "conditional_advertisements = [\"backup\"]\n",
        CONDITIONAL,
        None,
    );
    // The RIB's installed set, and whether it acknowledges the next install.
    let held = Arc::new(std::sync::Mutex::new(
        None::<rustbgpd_rib::ConditionalAdvertisementSet>,
    ));
    let drop_ack = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let capture = super::wait_sites::conditional_capture().await;
    let mut rib_rx = std::mem::replace(&mut h.rib_rx, mpsc::channel(1).1);
    let (rib_held, rib_drop) = (Arc::clone(&held), Arc::clone(&drop_ack));
    tokio::spawn(async move {
        while let Some(update) = rib_rx.recv().await {
            if let RibUpdate::InstallConditionalAdvertisements { set, reply, .. } = update {
                *rib_held.lock().unwrap() = Some(set);
                if !rib_drop.swap(false, Ordering::SeqCst) {
                    let _ = reply.send(capture.clone());
                }
            }
        }
    });

    h.bind("swp1", Some(endpoint(2, 7))).await;
    assert!(!h.mgr.peers.contains_key(&swp1_key(2)), "not admitted");
    let installed = held.lock().unwrap().clone().unwrap();
    assert_eq!(
        attached(&installed),
        [IpAddr::V6(ll(2))],
        "the RIB holds the gate"
    );
    h.bind("swp1", None).await;
    // Mutation-red: without the reconcile request the run loop leaves the
    // gate installed at an endpoint with no peer.
    if h.mgr.conditional_reconcile_pending {
        h.mgr.reconcile_conditional_advertisements().await;
    }
    let installed = held.lock().unwrap().clone().unwrap();
    assert!(
        attached(&installed).is_empty(),
        "no gate names the endpoint"
    );
}

/// A binding whose BFD registration fails after its conditional-advertisement
/// gate was installed is not admitted, and that gate is reconciled away: no
/// gate is left naming an endpoint without a peer.
#[tokio::test]
async fn a_failed_bfd_registration_leaves_no_gate_naming_the_endpoint() {
    let (mut h, _bfd) = attach_bfd(
        harness_with(
            &["swp1"],
            &[("swp1", 7, true)],
            "conditional_advertisements = [\"backup\"]\nbfd = { profile = \"fast\" }\n",
            &format!("{CONDITIONAL}[[bfd_profiles]]\nname = \"fast\"\n"),
            None,
        ),
        &[],
    );
    let mut installed = conditional_rib(&mut h, Arc::default()).await;
    // Another membership change holds BFD, so this binding's registration fails.
    h.mgr.bfd_coupling.as_mut().unwrap().reloading = true;

    h.bind("swp1", Some(endpoint(2, 7))).await;
    assert_eq!(
        attached(&installed.try_recv().unwrap()),
        [IpAddr::V6(ll(2))],
        "the gate is installed before BFD"
    );
    assert!(!h.mgr.peers.contains_key(&swp1_key(2)), "not admitted");
    // Mutation-red: without the reconcile request the run loop leaves the
    // gate installed at an endpoint with no peer.
    if h.mgr.conditional_reconcile_pending {
        h.mgr.reconcile_conditional_advertisements().await;
    }
    assert!(
        attached(&h.mgr.conditional_advertisements).is_empty(),
        "no gate names the endpoint"
    );
}

/// Carrier loss retires a gated binding inside the owner loop's unnumbered
/// reconcile, which asks for a conditional reconcile. The same loop step
/// runs it, so the retired gate is gone without waiting for another wakeup.
#[tokio::test]
async fn a_retirement_in_the_loops_reconcile_removes_its_gate_in_the_same_step() {
    let mut h = harness_with(
        &["swp1"],
        &[("swp1", 7, true)],
        "conditional_advertisements = [\"backup\"]\n",
        CONDITIONAL,
        None,
    );
    let mut installed = conditional_rib(&mut h, Arc::default()).await;
    h.bind("swp1", Some(endpoint(2, 7))).await;
    assert_eq!(
        attached(&installed.try_recv().unwrap()),
        [IpAddr::V6(ll(2))]
    );

    h.links_changed(snapshot(true, &[("swp1", 7, false)]));
    // Mutation-red: with the conditional reconcile ahead of the unnumbered
    // one, this step leaves the request for a wakeup that may never come.
    h.mgr.run_due_reconciles().await;
    assert!(!h.mgr.peers.contains_key(&swp1_key(2)), "retired");
    assert!(
        attached(&installed.try_recv().unwrap()).is_empty(),
        "the retired gate is removed in the same step"
    );
}

/// A SIGHUP that detaches the gate and changes a bind-time setting leaves the
/// old session bound until the port reconcile: its gate must stay with it.
#[tokio::test]
async fn a_rebinding_gated_neighbor_keeps_its_gate_until_its_session_is_torn_down() {
    let mut h = harness_with(&["swp1"], &[("swp1", 7, true)], "", CONDITIONAL, None);
    h.mgr.current_config = config_with(&format!(
        "{}{CONDITIONAL}",
        port_stanza(
            "swp1",
            "conditional_advertisements = [\"backup\"]\nroute_server_client = true\nrs_control_communities = false\n"
        ),
    ));
    let mut installed = conditional_rib(&mut h, Arc::default()).await;
    h.bind("swp1", Some(endpoint(2, 7))).await;
    assert_eq!(
        attached(&installed.try_recv().unwrap()),
        [IpAddr::V6(ll(2))]
    );
    let candidate = config_with(&format!(
        "{}{CONDITIONAL}",
        port_stanza(
            "swp1",
            "route_server_client = true\nrs_control_communities = true\n"
        ),
    ));
    let session = h.mgr.peers[&swp1_key(2)].session_id();
    let actions =
        crate::config::plan_reload_peer_actions(&h.mgr.current_config, &candidate).unwrap();
    let outcome = Box::pin(h.mgr.apply_reload_generation(
        candidate,
        actions,
        crate::config::PreparedDatasetGeneration::default(),
    ))
    .await;
    assert!(
        matches!(
            outcome,
            crate::peer_manager::generation::ReloadGenerationOutcome::Applied(_)
        ),
        "{outcome:?}"
    );
    assert_eq!(h.mgr.peers[&swp1_key(2)].session_id(), session);
    assert!(
        !h.mgr.peers[&swp1_key(2)]
            .transport_config
            .rs_control_communities
    );
    // A delayed port reconcile must not let the closing install detach
    // the old session's gate, even after the policy snapshot committed.
    h.mgr.reconcile_conditional_advertisements().await;
    assert_eq!(
        attached(&h.mgr.conditional_advertisements),
        [IpAddr::V6(ll(2))]
    );
    while let Ok(set) = installed.try_recv() {
        assert_eq!(attached(&set), [IpAddr::V6(ll(2))], "gate kept");
    }
    h.mgr.run_due_reconciles().await;
    assert_ne!(h.mgr.peers[&swp1_key(2)].session_id(), session);
    assert!(
        h.mgr.peers[&swp1_key(2)]
            .transport_config
            .rs_control_communities
    );
    assert_eq!(
        attached(&h.mgr.conditional_advertisements),
        Vec::<IpAddr>::new()
    );
}

/// A second reload compares a port that still awaits its rebind with the
/// settings its session runs, not with those of the reload before. Its chain
/// and gate then stay together until the rebind, or change together when the
/// second reload returns to the running settings.
#[tokio::test]
async fn a_second_reload_keeps_a_waiting_ports_chain_and_gate_together() {
    let config = |chain: &str, control: bool, gate: &str| {
        config_with(&format!(
            "{}{CONDITIONAL}",
            port_stanza(
                "swp1",
                &format!(
                    "export_policy_chain = [\"{chain}\"]\nroute_server_client = true\n\
                     rs_control_communities = {control}\n\
                     conditional_advertisements = [{gate}]\n"
                ),
            ),
        ))
    };
    for returns in [false, true] {
        let mut h = harness_with(&["swp1"], &[("swp1", 7, true)], "", CONDITIONAL, None);
        h.mgr.current_config = config("backup-routes", false, "");
        let _installed = conditional_rib(&mut h, Arc::default()).await;
        h.bind("swp1", Some(endpoint(2, 7))).await;
        let session = h.mgr.peers[&swp1_key(2)].session_id();
        let denied = h.mgr.peers[&swp1_key(2)].export_policy.clone();
        for candidate in [
            config("backup-routes", true, "\"backup\""),
            config("transit-a", !returns, "\"backup\""),
        ] {
            let actions =
                crate::config::plan_reload_peer_actions(&h.mgr.current_config, &candidate).unwrap();
            let outcome = Box::pin(h.mgr.apply_reload_generation(
                candidate,
                actions,
                crate::config::PreparedDatasetGeneration::default(),
            ))
            .await;
            assert!(
                matches!(
                    outcome,
                    crate::peer_manager::generation::ReloadGenerationOutcome::Applied(_)
                ),
                "{outcome:?}"
            );
        }
        let peer = &h.mgr.peers[&swp1_key(2)];
        assert_eq!(peer.session_id(), session, "the rebind still waits");
        assert_eq!(peer.export_policy != denied, returns, "chain");
        assert_eq!(
            !attached(&h.mgr.conditional_advertisements).is_empty(),
            returns,
            "gate"
        );
        h.mgr.run_due_reconciles().await;
        let peer = &h.mgr.peers[&swp1_key(2)];
        assert_eq!(peer.session_id() == session, returns, "rebound");
        assert_ne!(peer.export_policy, denied);
        assert_eq!(
            attached(&h.mgr.conditional_advertisements),
            [IpAddr::V6(ll(2))]
        );
    }
}

/// A SIGHUP that removes a bound, gated interface-only neighbor keeps its
/// gate installed until the port reconcile tears the session down, then
/// prunes it. Dropping the gate at the generation's config swap would let
/// the RIB export what the gate suppresses to a session still registered.
#[tokio::test]
async fn a_removed_gated_neighbor_keeps_its_gate_until_its_session_is_torn_down() {
    let mut h = harness_with(
        &["swp1", "swp2"],
        &[("swp1", 7, true), ("swp2", 8, true)],
        "",
        CONDITIONAL,
        None,
    );
    let mut candidate = config_with(&format!(
        "{}{}{CONDITIONAL}",
        port_stanza("swp1", "conditional_advertisements = [\"backup\"]\n"),
        port_stanza("swp2", ""),
    ));
    std::mem::swap(&mut h.mgr.current_config, &mut candidate);
    let mut installed = conditional_rib(&mut h, Arc::default()).await;
    h.bind("swp1", Some(endpoint(2, 7))).await;
    assert_eq!(
        attached(&installed.try_recv().unwrap()),
        [IpAddr::V6(ll(2))]
    );

    let removed = config_with(&format!("{}{CONDITIONAL}", port_stanza("swp2", "")));
    let actions = crate::config::plan_reload_peer_actions(&h.mgr.current_config, &removed).unwrap();
    let outcome = Box::pin(h.mgr.apply_reload_generation(
        removed,
        actions,
        crate::config::PreparedDatasetGeneration::default(),
    ))
    .await;
    assert!(
        matches!(
            outcome,
            crate::peer_manager::generation::ReloadGenerationOutcome::Applied(_)
        ),
        "{outcome:?}"
    );
    // Mutation-red: the config swap's install drops the gate while the
    // session is still registered.
    assert!(h.mgr.peers.contains_key(&swp1_key(2)), "not torn down yet");
    while let Ok(set) = installed.try_recv() {
        assert_eq!(attached(&set), [IpAddr::V6(ll(2))], "gate kept");
    }
    assert_eq!(
        attached(&h.mgr.conditional_advertisements),
        [IpAddr::V6(ll(2))]
    );

    // The port reconcile tears the session down, and the gate goes after it.
    h.mgr.run_due_reconciles().await;
    assert!(!h.mgr.peers.contains_key(&swp1_key(2)), "torn down");
    assert!(
        attached(&installed.try_recv().unwrap()).is_empty(),
        "the gate is pruned once the session is gone"
    );
}

/// A reload that replaces a gated static link-local neighbor with an
/// interface-only neighbor on the same interface keeps the static peer's
/// gate until its session is torn down: the new neighbor resolves the same
/// key, but it is a different owner, and the static peer still registered
/// must not lose its gate first.
#[tokio::test]
async fn a_static_neighbor_replaced_by_an_interface_only_one_keeps_its_gate_until_teardown() {
    let static_gated = "[[neighbors]]\naddress = \"fe80::2\"\ninterface = \"swp1\"\n\
        remote_asn = 65002\nfamilies = [\"ipv6_unicast\"]\n\
        conditional_advertisements = [\"backup\"]\n";
    let mut h = harness_with(
        &["swp2"],
        &[("swp1", 7, true), ("swp2", 8, true)],
        "",
        &format!("{CONDITIONAL}{static_gated}"),
        None,
    );
    let mut installed = conditional_rib(&mut h, Arc::default()).await;
    let mut static_peer = make_config(IpAddr::V6(ll(2)), 65002);
    static_peer.interface = Some("swp1".into());
    static_peer.scope_id = Some(7);
    h.mgr.add_peer(static_peer).await.unwrap();
    let static_key = swp1_key(2);
    assert!(h.mgr.peers.contains_key(&static_key));
    // Startup seeds the RIB with the configured set; reconciling stands in.
    h.mgr.reconcile_conditional_advertisements().await;
    assert_eq!(
        attached(&h.mgr.conditional_advertisements),
        [IpAddr::V6(ll(2))]
    );
    while installed.try_recv().is_ok() {}

    let candidate = config_with(&format!(
        "{}{}{CONDITIONAL}",
        port_stanza("swp1", ""),
        port_stanza("swp2", ""),
    ));
    let actions =
        crate::config::plan_reload_peer_actions(&h.mgr.current_config, &candidate).unwrap();
    let outcome = Box::pin(h.mgr.apply_reload_generation(
        candidate,
        actions,
        crate::config::PreparedDatasetGeneration::default(),
    ))
    .await;
    assert!(
        matches!(
            outcome,
            crate::peer_manager::generation::ReloadGenerationOutcome::Applied(_)
        ),
        "{outcome:?}"
    );
    // Mutation-red: treating the interface-only record at the same key as
    // the static peer's owner drops the gate at the config swap.
    while let Ok(set) = installed.try_recv() {
        assert_eq!(attached(&set), [IpAddr::V6(ll(2))], "gate kept");
    }
    assert_eq!(
        attached(&h.mgr.conditional_advertisements),
        [IpAddr::V6(ll(2))],
        "the installed set still gates the static peer"
    );
    assert!(!h.mgr.peers.contains_key(&static_key), "torn down");
    assert!(
        h.mgr.conditional_reconcile_pending,
        "the static peer's deletion asks for the prune"
    );
    h.mgr.reconcile_conditional_advertisements().await;
    assert!(
        attached(&installed.try_recv().unwrap()).is_empty(),
        "pruned after teardown"
    );
}

/// A retirement whose install acknowledgement is lost leaves the RIB's
/// gate unknown. A rebind to the same endpoint must install it again, not
/// trust the cached set and admit an ungated session.
#[tokio::test]
async fn a_lost_retirement_acknowledgement_never_admits_an_ungated_rebind() {
    let mut h = harness_with(
        &["swp1"],
        &[("swp1", 7, true)],
        "conditional_advertisements = [\"backup\"]\n",
        CONDITIONAL,
        None,
    );
    let refuse = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut installed = conditional_rib(&mut h, refuse.clone()).await;
    h.bind("swp1", Some(endpoint(2, 7))).await;
    assert_eq!(
        attached(&installed.try_recv().unwrap()),
        [IpAddr::V6(ll(2))]
    );

    // The retirement's install reaches the RIB, but its acknowledgement is lost.
    refuse.store(true, Ordering::SeqCst);
    h.links_changed(snapshot(true, &[("swp1", 7, false)]));
    h.reconcile().await;
    h.mgr.reconcile_conditional_advertisements().await;
    refuse.store(false, Ordering::SeqCst);

    // Mutation-red: the cached set still names the endpoint, so the rebind
    // skips its install and the session starts ungated.
    h.links_changed(snapshot(true, &[("swp1", 7, true)]));
    h.bind("swp1", Some(endpoint(2, 7))).await;
    assert!(h.mgr.peers.contains_key(&swp1_key(2)));
    assert_eq!(
        installed.try_recv().map(|set| attached(&set)),
        Ok(vec![IpAddr::V6(ll(2))]),
        "the rebind installs the gate again"
    );
}

/// No gate, no peer: when the install is not acknowledged the binding is
/// not admitted, so the learned peer can never advertise ungated.
#[tokio::test(start_paused = true)]
async fn an_unacknowledged_gate_install_admits_no_bound_peer() {
    let mut h = harness_with(
        &["swp1"],
        &[("swp1", 7, true)],
        "conditional_advertisements = [\"backup\"]\n",
        CONDITIONAL,
        None,
    );
    let refuse = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let _installed = conditional_rib(&mut h, refuse).await;
    // Mutation-red: installing after the peer is added admits it ungated.
    h.bind("swp1", Some(endpoint(2, 7))).await;
    assert_eq!(h.peers_at(ll(2)), [], "not admitted");
    assert!(h.mgr.unnumbered_retry_at().is_some(), "retried");
}

/// The binding gate has no settlement owner, so a RIB that accepts the
/// install and never answers costs the run loop `RIB_REPLY_TIMEOUT`, not an
/// unbounded wait. The install may still land, so it is marked uncertain and
/// reconciled.
#[tokio::test(start_paused = true)]
async fn a_binding_gate_install_without_a_reply_gives_up_at_the_reply_timeout() {
    let mut h = harness_with(
        &["swp1"],
        &[("swp1", 7, true)],
        "conditional_advertisements = [\"backup\"]\n",
        CONDITIONAL,
        None,
    );
    let mut rib_rx = std::mem::replace(&mut h.rib_rx, mpsc::channel(1).1);
    let (held_tx, mut held) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Some(update) = rib_rx.recv().await {
            if let RibUpdate::InstallConditionalAdvertisements { reply, .. } = update {
                // Accepted and never answered.
                let _ = held_tx.send(reply);
            }
        }
    });
    let started = tokio::time::Instant::now();
    tokio::time::timeout(Duration::from_mins(1), h.bind("swp1", Some(endpoint(2, 7))))
        .await
        .expect("the binding gate bounds its reply wait");
    assert_eq!(started.elapsed(), crate::peer_manager::RIB_REPLY_TIMEOUT);
    assert!(held.try_recv().is_ok(), "the install was dispatched");
    assert_eq!(h.peers_at(ll(2)), [], "not admitted");
    assert!(h.mgr.conditional_install_uncertain);
    assert!(h.mgr.conditional_reconcile_pending);
}

/// A compensated mutation after a lost retirement acknowledgement restores
/// the RIB to its capture and the cache to the stale set, which still names
/// the endpoint. The doubt comes back with it, so a same-endpoint rebind
/// installs the gate instead of trusting that cache.
#[tokio::test]
async fn a_compensated_restore_keeps_a_lost_acknowledgements_doubt() {
    let mut h = harness_with(
        &["swp1"],
        &[("swp1", 7, true)],
        "conditional_advertisements = [\"backup\"]\n",
        CONDITIONAL,
        None,
    );
    let refuse = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut installed = conditional_rib(&mut h, refuse.clone()).await;
    h.bind("swp1", Some(endpoint(2, 7))).await;
    installed.try_recv().unwrap();

    // The retirement's install loses its acknowledgement.
    refuse.store(true, Ordering::SeqCst);
    h.links_changed(snapshot(true, &[("swp1", 7, false)]));
    h.reconcile().await;
    h.mgr.reconcile_conditional_advertisements().await;
    refuse.store(false, Ordering::SeqCst);

    // A later mutation installs, then is compensated back.
    let set = h
        .mgr
        .conditional_set(&h.mgr.current_config.clone())
        .unwrap();
    let prior = h
        .mgr
        .install_conditional_advertisements(
            set,
            &[],
            crate::peer_manager::conditional::ConditionalReplyWait::Owned,
        )
        .await
        .unwrap()
        .expect("an uncertain install is always sent");
    installed.try_recv().unwrap();
    h.mgr
        .restore_conditional_advertisements(prior)
        .await
        .unwrap();
    assert_eq!(
        attached(&h.mgr.conditional_advertisements),
        [IpAddr::V6(ll(2))]
    );

    // Mutation-red: clearing the doubt on restore skips this install.
    h.links_changed(snapshot(true, &[("swp1", 7, true)]));
    h.bind("swp1", Some(endpoint(2, 7))).await;
    assert!(h.mgr.peers.contains_key(&swp1_key(2)));
    assert_eq!(
        installed.try_recv().map(|set| attached(&set)),
        Ok(vec![IpAddr::V6(ll(2))]),
        "the rebind installs the gate again"
    );
}

/// One SIGHUP generation to `candidate`, through the real executor, then
/// the owner loop's port reconcile.
async fn sighup(h: &mut Harness, candidate: crate::config::Config) {
    let actions =
        crate::config::plan_reload_peer_actions(&h.mgr.current_config, &candidate).unwrap();
    let outcome = Box::pin(h.mgr.apply_reload_generation(
        candidate,
        actions,
        crate::config::PreparedDatasetGeneration::default(),
    ))
    .await;
    assert!(
        matches!(
            outcome,
            crate::peer_manager::generation::ReloadGenerationOutcome::Applied(_)
        ),
        "{outcome:?}"
    );
    h.reconcile().await;
}

/// SIGHUP enables BFD on a bound interface-only neighbor, moves it to
/// another profile, toggles strict mode and disables it. Each generation
/// creates, updates, holds, releases and finally removes the single-hop
/// session for the binding's `fe80::2%7`, and the BGP session is kept
/// throughout: BFD membership is not a bind-time setting. Strict mode
/// (ADR-0067) withholds BGP while BFD is not Up and releases it when strict
/// is turned off.
#[tokio::test]
async fn sighup_bfd_edits_on_a_bound_interface_only_neighbor_keep_its_session() {
    let profiles = "[[bfd_profiles]]\nname = \"fast\"\n\
                    [[bfd_profiles]]\nname = \"slow\"\nmultiplier = 5\n";
    let (mut h, mut bfd) = attach_bfd(
        harness_with(&["swp1"], &[("swp1", 7, true)], "", profiles, None),
        &[],
    );
    h.bind("swp1", Some(endpoint(2, 7))).await;
    assert!(bfd.applied.try_recv().is_err(), "no BFD configured yet");
    let key = swp1_key(2);
    let peer = IpAddr::V6(ll(2));
    let session = h.session(&key);
    let with_bfd = |h: &Harness, bfd: Option<&str>| {
        let mut candidate = h.mgr.current_config.clone();
        let mut neighbor = candidate
            .neighbors
            .interface_only_on("swp1")
            .unwrap()
            .clone();
        neighbor.bfd = bfd.map(|bfd| toml::from_str::<crate::config::BfdConfig>(bfd).unwrap());
        candidate
            .neighbors
            .set_interface_only("swp1", Some(neighbor));
        candidate
    };
    let detect_mult =
        |h: &Harness| h.mgr.bfd_coupling.as_ref().unwrap().configured[&peer].detect_mult;

    // Mutation-red: a bind-time BFD setting rebinds the neighbor instead.
    let enabled = with_bfd(&h, Some("profile = \"fast\""));
    sighup(&mut h, enabled).await;
    assert_eq!(
        BfdSide::sessions(&bfd.next_applied()),
        [(peer, Some(7))],
        "created"
    );
    assert_eq!(h.session(&key), session, "kept on enable");
    assert!(!h.mgr.bfd_withholding(&peer));
    let created = bfd_revision(&h, ll(2));

    let moved = with_bfd(&h, Some("profile = \"slow\""));
    sighup(&mut h, moved).await;
    assert_eq!(BfdSide::sessions(&bfd.next_applied()), [(peer, Some(7))]);
    assert_eq!(detect_mult(&h), 5, "updated to the new profile");
    assert_ne!(bfd_revision(&h, ll(2)), created, "a replaced session");
    assert_eq!(h.session(&key), session, "kept on a profile change");

    let strict = with_bfd(&h, Some("profile = \"slow\"\nstrict = true"));
    sighup(&mut h, strict).await;
    bfd.next_applied();
    assert!(
        h.mgr.bfd_withholding(&peer),
        "strict holds BGP until BFD is Up"
    );
    assert_eq!(h.session(&key), session, "kept when strict is enabled");

    let relaxed = with_bfd(&h, Some("profile = \"slow\""));
    sighup(&mut h, relaxed).await;
    bfd.next_applied();
    assert!(!h.mgr.bfd_withholding(&peer), "released when strict is off");
    assert_eq!(h.session(&key), session, "kept when strict is disabled");

    let disabled = with_bfd(&h, None);
    sighup(&mut h, disabled).await;
    assert_eq!(BfdSide::sessions(&bfd.next_applied()), [], "removed");
    assert!(!h.mgr.bfd_coupling.as_ref().unwrap().bound.contains(&peer));
    assert_eq!(h.session(&key), session, "kept on disable");
}

/// Full SIGHUP (`reload::reload_config_with_tcp_ao`) on a bound
/// interface-only neighbor routes through `classify_sighup_reload`
/// (`bfd_members = true`) into the live `PeerManager` generation path,
/// starting the bound BFD session on add and stopping it on remove.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one ordered end-to-end BFD bind/reload scenario"
)]
async fn sighup_reload_config_starts_and_stops_bound_interface_only_bfd_end_to_end() {
    let profiles = "[[bfd_profiles]]\nname = \"fast\"\n";
    let (mut h, mut bfd) = attach_bfd(
        harness_with(&["swp1"], &[("swp1", 7, true)], "", profiles, None),
        &[],
    );
    h.bind("swp1", Some(endpoint(2, 7))).await;
    assert!(bfd.applied.try_recv().is_err(), "no BFD configured yet");

    let peer = IpAddr::V6(ll(2));
    let baseline = h.mgr.current_config.clone();
    let (internal_tx, internal_rx) = mpsc::channel(16);
    h.mgr.internal_rx = Some(internal_rx);
    let Harness {
        mgr,
        tx,
        commands: _commands,
        links: _links,
        rib_rx: _rib_rx,
        retention_queries: _retention_queries,
    } = h;
    let actor = tokio::spawn(mgr.run());

    let candidate_with = |base: &crate::config::Config,
                          bfd_cfg: Option<crate::config::BfdConfig>| {
        let mut next = base.clone();
        let mut swp1 = next.neighbors.interface_only_on("swp1").unwrap().clone();
        swp1.bfd = bfd_cfg;
        next.neighbors.set_interface_only("swp1", Some(swp1));
        next
    };

    // Add BFD through the real SIGHUP entrypoint: BFD session starts.
    let desired_add = candidate_with(
        &baseline,
        Some(crate::config::BfdConfig {
            profile: "fast".to_string(),
            enabled: true,
            strict: false,
            multihop: false,
        }),
    );
    let after_add = match crate::reload::reload_config_with_tcp_ao(
        crate::reload::SighupReloadPlan {
            running_cluster_id: None,
            baseline_runtime: baseline.clone(),
            desired: crate::config::AcceptedConfigSnapshot::from_config_for_test(desired_add),
            honor_redrive: crate::reload::HonorRedrive::default(),
        },
        None,
        None,
        &tx,
        Some(&internal_tx),
        None,
        None,
        None,
        None,
        None,
    )
    .await
    {
        crate::reload::SighupReloadOutcome::Acknowledged(authority) => authority,
        crate::reload::SighupReloadOutcome::CleanNoEffect(error) => {
            panic!("SIGHUP adding interface-only BFD returned CleanNoEffect: {error}");
        }
        crate::reload::SighupReloadOutcome::RecoveryFenced { error, reason } => {
            panic!("SIGHUP adding interface-only BFD fenced ({reason:?}): {error}");
        }
    };
    assert_eq!(
        BfdSide::sessions(&bfd.next_applied()),
        [(peer, Some(7))],
        "SIGHUP generation must start the bound BFD session"
    );

    // Remove BFD through the real SIGHUP entrypoint: BFD session stops.
    let desired_remove = candidate_with(&after_add.runtime, None);
    let crate::reload::SighupReloadOutcome::Acknowledged(_) =
        crate::reload::reload_config_with_tcp_ao(
            crate::reload::SighupReloadPlan {
                running_cluster_id: None,
                baseline_runtime: after_add.runtime,
                desired: crate::config::AcceptedConfigSnapshot::from_config_for_test(
                    desired_remove,
                ),
                honor_redrive: crate::reload::HonorRedrive::default(),
            },
            None,
            None,
            &tx,
            Some(&internal_tx),
            None,
            None,
            None,
            None,
            None,
        )
        .await
    else {
        panic!("SIGHUP removing interface-only BFD must succeed");
    };
    assert_eq!(
        BfdSide::sessions(&bfd.next_applied()),
        [],
        "SIGHUP generation must stop the bound BFD session"
    );

    tx.send(PeerManagerCommand::Shutdown).await.unwrap();
    actor.await.unwrap();
}

/// Every exported series whose `peer` label is `label`, by family.
fn series_for(h: &Harness, label: &str) -> Vec<String> {
    let mut families: Vec<String> = h
        .mgr
        .metrics
        .registry()
        .gather()
        .into_iter()
        .filter(|family| {
            family.get_metric().iter().any(|metric| {
                metric
                    .get_label()
                    .iter()
                    .any(|pair| pair.name() == "peer" && pair.value() == label)
            })
        })
        .map(|family| family.name().to_owned())
        .collect();
    families.sort();
    families
}

/// Deleting an interface-only neighbor through `DeleteNeighbor` ends every
/// series labelled `peer="interface:<name>"`, including `bgp_unnumbered_*`,
/// for a bound neighbor and for one whose binding was lost, which has no
/// peer to delete. The deletion of the bound one tells the RIB the same
/// label, so its teardown emissions are reaped after them.
#[tokio::test]
async fn an_rpc_delete_reaps_the_neighbors_interface_labelled_series() {
    use rustbgpd_api::peer_types::OwnedNeighborMutation;
    let mut h = harness(&["swp1", "swp2"], &[("swp1", 7, true), ("swp2", 8, true)]);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    h.bind("swp2", Some(endpoint(3, 8))).await;
    // swp2 is then unbound: its identity series stay with the neighbor.
    h.links_changed(snapshot(true, &[("swp1", 7, true), ("swp2", 8, false)]));
    h.reconcile().await;
    h.mgr.handle_discovery_event(DiscoveryEvent::Conflict {
        interface: "swp1".into(),
        bound: ll(2),
        other: ll(9),
        count: 1,
    });
    for label in ["interface:swp1", "interface:swp2"] {
        assert!(
            series_for(&h, label)
                .iter()
                .any(|family| family == "bgp_peer_admin_enabled"),
            "{label} exported before the delete: {:?}",
            series_for(&h, label)
        );
    }
    assert!(
        series_for(&h, "interface:swp1")
            .iter()
            .any(|family| family.starts_with("bgp_unnumbered_"))
    );
    while h.rib_rx.try_recv().is_ok() {}

    for interface in ["swp1", "swp2"] {
        let outcome = h
            .owned_neighbor(OwnedNeighborMutation::DeleteInterfaceOnly(interface.into()))
            .await;
        assert!(
            matches!(
                outcome,
                rustbgpd_api::peer_types::OwnedNeighborMutationOutcome::Success
            ),
            "{outcome:?}"
        );
    }
    h.reconcile().await;
    // Mutation-red: without the reap both neighbors' series survive.
    assert_eq!(series_for(&h, "interface:swp1"), Vec::<String>::new());
    assert_eq!(series_for(&h, "interface:swp2"), Vec::<String>::new());
    let reaped_in_rib: Vec<_> = std::iter::from_fn(|| h.rib_rx.try_recv().ok())
        .filter_map(|update| match update {
            RibUpdate::PeerDeleted {
                label, keep_series, ..
            } => Some((label.map(|label| label.to_string()), keep_series)),
            _ => None,
        })
        .collect();
    assert_eq!(
        reaped_in_rib,
        [
            (Some("interface:swp1".to_string()), false),
            (Some("interface:swp2".to_string()), false)
        ],
        "the RIB reaps each neighbor's series under its interface label"
    );
}

/// `SetNeighborPeerGroup` and `ClearNeighborPeerGroup` select an
/// interface-only neighbor by interface: the member rebinds into and out of
/// the group on the reconcile, and the other neighbor keeps its session.
#[tokio::test]
async fn a_membership_rpc_moves_an_interface_only_neighbor_between_groups() {
    use rustbgpd_api::peer_types::{OwnedCatalogMutation, OwnedCatalogMutationOutcome};
    let config = config_with(&format!(
        "[peer_groups.fabric]\nhold_time = 30\n{}{}",
        port_stanza("swp1", ""),
        port_stanza("swp2", "")
    ));
    let mut h = harness(&[], &[("swp1", 7, true), ("swp2", 8, true)]);
    h.reload(config).await;
    h.bind("swp1", Some(endpoint(2, 7))).await;
    h.bind("swp2", Some(endpoint(3, 8))).await;
    let swp2 = PeerKey::new(IpAddr::V6(ll(3)), Some("swp2".into()), None);
    let swp1_session = h.session(&swp1_key(2));
    let selector = IpAddr::V6(Ipv6Addr::UNSPECIFIED);
    for (mutation, hold) in [
        (
            OwnedCatalogMutation::SetNeighborPeerGroup {
                address: selector,
                interface: Some("swp2".into()),
                peer_group: "fabric".into(),
            },
            Some(30),
        ),
        (
            OwnedCatalogMutation::ClearNeighborPeerGroup {
                address: selector,
                interface: Some("swp2".into()),
            },
            Some(90),
        ),
    ] {
        let session = h.session(&swp2);
        let (reply, outcome) = oneshot::channel();
        let _ = Box::pin(
            h.mgr
                .dispatch_command(PeerManagerCommand::OwnedCatalogMutation { mutation, reply }),
        )
        .await;
        let outcome = outcome.await.unwrap();
        assert!(
            matches!(outcome, OwnedCatalogMutationOutcome::Success),
            "{outcome:?}"
        );
        h.reconcile().await;
        assert_ne!(h.session(&swp2), session, "swp2 rebound");
        assert_eq!(h.mgr.peers[&swp2].hold_time, hold);
        assert_eq!(h.session(&swp1_key(2)), swp1_session, "swp1 kept");
    }
}

/// Interface-only neighbors that share a learned address may differ in GTSM
/// and `log_level`: the listener's learned selector is keyed by address and
/// arrival interface, and the level directive by the interface label. Both
/// links bind, only `swp1`'s endpoint gets a selector, and a reload that
/// moves GTSM to the other link passes the live preflight.
#[tokio::test]
async fn interface_only_neighbors_with_differing_gtsm_share_a_learned_address() {
    type Selectors = Arc<
        std::sync::Mutex<
            Vec<(
                String,
                Option<rustbgpd_transport::LearnedTtlSecuritySelector>,
            )>,
        >,
    >;
    let selectors: Selectors = Arc::default();
    let update: LearnedGtsmUpdate = {
        let selectors = Arc::clone(&selectors);
        Arc::new(move |request| {
            if let ListenerGtsmRequest::Selector {
                interface,
                selector,
            } = request
            {
                selectors.lock().unwrap().push((interface, selector));
            }
            Box::pin(async { LearnedGtsmOutcome::Applied })
        })
    };
    let mut h = harness_with(
        &[],
        &[("swp1", 7, true), ("swp2", 8, true)],
        "",
        "",
        Some(update),
    );
    let stanzas = |swp1: &str, swp2: &str| {
        config_with(&format!(
            "{}{}",
            port_stanza("swp1", swp1),
            port_stanza("swp2", swp2)
        ))
    };
    h.reload(stanzas("ttl_security = true\nlog_level = \"debug\"\n", ""))
        .await;
    h.bind("swp1", Some(endpoint(2, 7))).await;
    h.bind("swp2", Some(endpoint(2, 8))).await;
    let swp2 = PeerKey::new(IpAddr::V6(ll(2)), Some("swp2".into()), None);
    // Mutation-red: with the address-keyed refusal, swp2 is refused with
    // `shared_address_feature`.
    assert_eq!(h.peers_at(ll(2)), [swp1_key(2), swp2.clone()]);
    assert_eq!(
        selectors.lock().unwrap().as_slice(),
        [(
            "swp1".to_owned(),
            Some(rustbgpd_transport::LearnedTtlSecuritySelector {
                address: ll(2),
                ifindex: 7,
                hops: std::num::NonZeroU8::MIN,
            })
        )],
        "only swp1's endpoint is enforced"
    );
    let hops = |key: &PeerKey| h.mgr.peers[key].transport_config.ttl_security_hops;
    assert_eq!(hops(&swp1_key(2)), Some(std::num::NonZeroU8::MIN));
    assert_eq!(hops(&swp2), None);

    let candidate = stanzas("", "ttl_security = true\n");
    h.mgr
        .preflight_reload_generation(&candidate, std::sync::Weak::new())
        .unwrap();
}

/// A static neighbor's GTSM selector and log directive match the bare
/// address, so a static neighbor with GTSM beside an interface-only one at
/// the same learned address is still refused, at runtime add and when the
/// learned address arrives second.
#[tokio::test]
async fn a_static_gtsm_neighbor_still_refuses_a_shared_learned_address() {
    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    h.mgr.current_config.neighbors.push(
        toml::from_str::<crate::config::Neighbor>(
            "address = \"fe80::2\"\ninterface = \"eth9\"\nremote_asn = 65002\n\
                 ttl_security = true\n",
        )
        .unwrap(),
    );
    let mut static_peer = make_config(IpAddr::V6(ll(2)), 65002);
    static_peer.interface = Some("eth9".into());
    static_peer.scope_id = Some(9);
    let error = h.mgr.add_peer(static_peer).await.unwrap_err();
    assert!(error.to_string().contains("ttl_security"), "{error}");
    assert_eq!(h.peers_at(ll(2)), [swp1_key(2)]);

    let mut h = harness_with(
        &["swp1"],
        &[("swp1", 7, true)],
        "",
        "[[neighbors]]\naddress = \"fe80::2\"\ninterface = \"eth9\"\nremote_asn = 65002\n\
         ttl_security = true\n",
        None,
    );
    h.bind("swp1", Some(endpoint(2, 7))).await;
    assert_eq!(h.peers_at(ll(2)), [], "the learned address is refused");
}

/// Moving a bound interface-only neighbor into a BFD peer group is refused
/// before any effect by the BFD-membership gate (`RestartRequired`, matching
/// addressed neighbors) on both membership RPC paths.
#[tokio::test]
async fn a_membership_rpc_that_would_split_a_shared_address_is_refused() {
    use rustbgpd_api::peer_types::{
        CatalogMutationError, OwnedCatalogMutation, OwnedCatalogMutationOutcome,
    };
    let config = config_with(&format!(
        "[[bfd_profiles]]\nname = \"fast\"\n\
         [peer_groups.bfd]\nbfd = {{ profile = \"fast\" }}\n{}{}",
        port_stanza("swp1", ""),
        port_stanza("swp2", "")
    ));
    let mut h = harness(&[], &[("swp1", 7, true), ("swp2", 8, true)]);
    h.reload(config).await;
    h.bind("swp1", Some(endpoint(2, 7))).await;
    h.bind("swp2", Some(endpoint(2, 8))).await;
    let swp2 = PeerKey::new(IpAddr::V6(ll(2)), Some("swp2".into()), None);
    assert_eq!(h.peers_at(ll(2)), [swp1_key(2), swp2.clone()]);
    let sessions = (h.session(&swp1_key(2)), h.session(&swp2));
    let before = h.mgr.current_config.clone();

    let (reply, outcome) = oneshot::channel();
    let _ = Box::pin(
        h.mgr
            .dispatch_command(PeerManagerCommand::OwnedCatalogMutation {
                mutation: OwnedCatalogMutation::SetNeighborPeerGroup {
                    address: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                    interface: Some("swp2".into()),
                    peer_group: "bfd".into(),
                },
                reply,
            }),
    )
    .await;
    let outcome = outcome.await.unwrap();
    let OwnedCatalogMutationOutcome::RejectedNoEffect(CatalogMutationError::RestartRequired(
        message,
    )) = &outcome
    else {
        panic!("expected RestartRequired, got {outcome:?}");
    };
    assert!(message.contains("BFD"), "{message}");
    assert_eq!(h.mgr.current_config, before, "nothing changed");

    // The legacy path refuses it the same way.
    let error = Box::pin(h.mgr.apply_peer_group_change(
        rustbgpd_api::peer_types::ConfigEvent::SetNeighborPeerGroup {
            address: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            interface: Some("swp2".into()),
            peer_group: "bfd".into(),
            ack: None,
        },
        vec![swp2.clone()],
    ))
    .await
    .unwrap_err();
    assert!(
        matches!(&error, CatalogMutationError::RestartRequired(msg) if msg.contains("BFD")),
        "{error:?}"
    );
    assert_eq!(h.mgr.current_config, before);

    h.reconcile().await;
    assert_eq!(h.peers_at(ll(2)), [swp1_key(2), swp2.clone()], "both kept");
    assert_eq!(
        (h.session(&swp1_key(2)), h.session(&swp2)),
        sessions,
        "neither session was replaced"
    );
}

/// Load-bearing proof for `validate_live_shared_addresses` on membership RPCs:
/// a static neighbor and a bound interface-only neighbor share `fe80::2`, and
/// moving `swp1` into a `ttl_security` group bypasses both `Config::validate`
/// and the BFD-membership gate, hitting `FailedPrecondition` before any effect
/// on both membership RPC paths.
#[tokio::test]
async fn a_non_bfd_membership_rpc_that_would_split_a_shared_address_is_refused() {
    use rustbgpd_api::peer_types::{
        CatalogMutationError, OwnedCatalogMutation, OwnedCatalogMutationOutcome,
    };
    let mut mixed = harness_with(
        &["swp1"],
        &[("swp1", 7, true)],
        "",
        &format!("[peer_groups.gtsm]\nttl_security = true\n{STATIC_PLAIN_NEIGHBOR}"),
        None,
    );
    let mut static_peer = make_config(IpAddr::V6(ll(2)), 65002);
    static_peer.interface = Some("eth9".into());
    static_peer.scope_id = Some(9);
    mixed.mgr.add_peer(static_peer).await.unwrap();
    mixed.bind("swp1", Some(endpoint(2, 7))).await;
    let mixed_before = mixed.mgr.current_config.clone();
    let swp1_session = mixed.session(&swp1_key(2));

    let (reply, outcome) = oneshot::channel();
    let _ = Box::pin(
        mixed
            .mgr
            .dispatch_command(PeerManagerCommand::OwnedCatalogMutation {
                mutation: OwnedCatalogMutation::SetNeighborPeerGroup {
                    address: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                    interface: Some("swp1".into()),
                    peer_group: "gtsm".into(),
                },
                reply,
            }),
    )
    .await;
    let outcome = outcome.await.unwrap();
    let OwnedCatalogMutationOutcome::RejectedNoEffect(CatalogMutationError::FailedPrecondition(
        message,
    )) = &outcome
    else {
        panic!("expected FailedPrecondition, got {outcome:?}");
    };
    assert!(message.contains("ttl_security"), "{message}");
    assert_eq!(mixed.mgr.current_config, mixed_before, "nothing changed");

    let error = Box::pin(mixed.mgr.apply_peer_group_change(
        rustbgpd_api::peer_types::ConfigEvent::SetNeighborPeerGroup {
            address: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            interface: Some("swp1".into()),
            peer_group: "gtsm".into(),
            ack: None,
        },
        vec![swp1_key(2)],
    ))
    .await
    .unwrap_err();
    assert!(
        matches!(&error, CatalogMutationError::FailedPrecondition(msg) if msg.contains("ttl_security")),
        "{error:?}"
    );
    assert_eq!(mixed.mgr.current_config, mixed_before);
    mixed.reconcile().await;
    assert_eq!(mixed.session(&swp1_key(2)), swp1_session, "session kept");
}

/// A group edit that changes a session knob and the export chain: a member
/// that overrides the knob keeps its bind-time settings, so it is not
/// rebound, and takes the new chain live on both peer-group paths, keeping
/// its session.
#[tokio::test]
async fn a_combined_group_edit_applies_the_policy_to_a_member_that_does_not_rebind() {
    use rustbgpd_api::peer_types::{OwnedCatalogMutation, OwnedCatalogMutationOutcome};
    let config = config_with(&format!(
        "[policy.definitions.alt]\ndefault_action = \"permit\"\n\
         [peer_groups.fabric]\nhold_time = 30\n{}",
        port_stanza("swp1", "peer_group = \"fabric\"\nhold_time = 60\n")
    ));
    let mut h = harness(&[], &[("swp1", 7, true)]);
    h.reload(config).await;
    h.bind("swp1", Some(endpoint(2, 7))).await;
    let key = swp1_key(2);
    let session = h.session(&key);
    assert!(h.mgr.peers[&key].export_policy.is_none());
    let mut definition =
        crate::policy_admin::config_peer_group_to_api(&h.mgr.current_config.peer_groups["fabric"]);
    definition.hold_time = Some(45);
    definition.export_policy_chain = vec!["alt".to_string()];

    // Mutation-red: without the live delta the member keeps no chain.
    let (reply, outcome) = oneshot::channel();
    let _ = Box::pin(
        h.mgr
            .dispatch_command(PeerManagerCommand::OwnedCatalogMutation {
                mutation: OwnedCatalogMutation::SetPeerGroup {
                    name: "fabric".to_string(),
                    definition: Box::new(definition.clone()),
                },
                reply,
            }),
    )
    .await;
    let outcome = outcome.await.unwrap();
    assert!(
        matches!(outcome, OwnedCatalogMutationOutcome::Success),
        "{outcome:?}"
    );
    h.reconcile().await;
    assert_eq!(h.session(&key), session, "not rebound");
    assert!(
        h.mgr.peers[&key].export_policy.is_some(),
        "new chain installed"
    );

    // Back to no chain, with another knob.
    definition.hold_time = Some(50);
    definition.export_policy_chain = Vec::new();
    let (reply, outcome) = oneshot::channel();
    let _ = Box::pin(
        h.mgr
            .dispatch_command(PeerManagerCommand::OwnedCatalogMutation {
                mutation: OwnedCatalogMutation::SetPeerGroup {
                    name: "fabric".to_string(),
                    definition: Box::new(definition),
                },
                reply,
            }),
    )
    .await;
    let outcome = outcome.await.unwrap();
    assert!(
        matches!(outcome, OwnedCatalogMutationOutcome::Success),
        "{outcome:?}"
    );
    h.reconcile().await;
    assert_eq!(h.session(&key), session, "not rebound");
    assert!(h.mgr.peers[&key].export_policy.is_none(), "chain removed");
}

/// The live chain of a member that does not rebind fails and so does its
/// restore: the group edit is ambiguous, so settlement keeps mutations
/// fenced, and the candidate config is not adopted.
#[tokio::test]
async fn a_failed_member_policy_restore_reports_the_group_edit_ambiguous() {
    use rustbgpd_api::peer_types::{OwnedCatalogMutation, OwnedCatalogMutationOutcome};
    let config = config_with(&format!(
        "[policy.definitions.alt]\ndefault_action = \"permit\"\n\
         [peer_groups.fabric]\nhold_time = 30\n{}",
        port_stanza("swp1", "peer_group = \"fabric\"\nhold_time = 60\n")
    ));
    let mut h = harness(&[], &[("swp1", 7, true)]);
    h.reload(config).await;
    h.bind("swp1", Some(endpoint(2, 7))).await;
    let key = swp1_key(2);
    let session = h.session(&key);
    // The session can take neither the new chain nor the restore.
    let _ = h
        .mgr
        .peers
        .replace_handle(&key, closed_peer_handle(), session);
    let mut definition =
        crate::policy_admin::config_peer_group_to_api(&h.mgr.current_config.peer_groups["fabric"]);
    definition.hold_time = Some(45);
    definition.export_policy_chain = vec!["alt".to_string()];
    let (reply, outcome) = oneshot::channel();
    let _ = Box::pin(
        h.mgr
            .dispatch_command(PeerManagerCommand::OwnedCatalogMutation {
                mutation: OwnedCatalogMutation::SetPeerGroup {
                    name: "fabric".to_string(),
                    definition: Box::new(definition),
                },
                reply,
            }),
    )
    .await;
    // Mutation-red: flattening the failure reports it compensated.
    let outcome = outcome.await.unwrap();
    let OwnedCatalogMutationOutcome::CompensationAmbiguous(error) = &outcome else {
        panic!("an unrestored member must fence: {outcome:?}");
    };
    assert_eq!(
        error.to_string(),
        rustbgpd_api::runtime_config_settlement::RuntimeConfigPolicyFailureCode::RollbackSessionRejected
            .as_str()
    );
    assert_eq!(
        h.mgr.current_config.peer_groups["fabric"].hold_time,
        Some(30),
        "the candidate is not adopted"
    );
}

/// A hot group edit (a limit and the export chain) gives a member that
/// overrides the limit its new chain live; a static member's hot apply then
/// fails, and the interface-only member gets its prior chain back.
#[tokio::test]
async fn a_failed_hot_group_edit_restores_the_member_policy() {
    use rustbgpd_api::peer_types::{OwnedCatalogMutation, OwnedCatalogMutationOutcome};
    let config = config_with(&format!(
        "[policy.definitions.alt]\ndefault_action = \"permit\"\n\
         [peer_groups.fabric]\nmax_prefixes = 10\n\
         [[neighbors]]\naddress = \"192.0.2.7\"\nremote_asn = 65002\npeer_group = \"fabric\"\n{}",
        port_stanza("swp1", "peer_group = \"fabric\"\nmax_prefixes = 50\n")
    ));
    let mut h = harness(&[], &[("swp1", 7, true)]);
    h.reload(config).await;
    let static_peer = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7));
    insert_test_managed_peer(&mut h.mgr, static_peer, closed_peer_handle(), false);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    let key = swp1_key(2);
    assert!(h.mgr.peers[&key].export_policy.is_none());
    let mut definition =
        crate::policy_admin::config_peer_group_to_api(&h.mgr.current_config.peer_groups["fabric"]);
    definition.max_prefixes = Some(20);
    definition.export_policy_chain = vec!["alt".to_string()];
    let (reply, outcome) = oneshot::channel();
    let _ = Box::pin(
        h.mgr
            .dispatch_command(PeerManagerCommand::OwnedCatalogMutation {
                mutation: OwnedCatalogMutation::SetPeerGroup {
                    name: "fabric".to_string(),
                    definition: Box::new(definition),
                },
                reply,
            }),
    )
    .await;
    let outcome = outcome.await.unwrap();
    assert!(
        matches!(
            outcome,
            OwnedCatalogMutationOutcome::CompensationAmbiguous(_)
        ),
        "{outcome:?}"
    );
    // Mutation-red: discarding the priors leaves the member on the
    // uncommitted chain.
    assert!(
        h.mgr.peers[&key].export_policy.is_none(),
        "member chain restored"
    );
    assert_eq!(
        h.mgr.current_config.peer_groups["fabric"].max_prefixes,
        Some(10)
    );
}

/// A combined group edit reshapes the static members and gives a member that
/// overrides the session knob its new chain live. The static reshape is
/// ambiguous (the second member fails, the first's restore fails): the edit
/// stays ambiguous and the interface-only member still gets its prior chain.
#[tokio::test]
async fn an_ambiguous_static_reshape_restores_the_member_policy() {
    use rustbgpd_api::peer_types::{OwnedCatalogMutation, OwnedCatalogMutationOutcome};
    let config = config_with(&format!(
        "[policy.definitions.alt]\ndefault_action = \"permit\"\n\
         [peer_groups.fabric]\nhold_time = 30\n\
         [[neighbors]]\naddress = \"192.0.2.7\"\nremote_asn = 65002\npeer_group = \"fabric\"\n\
         [[neighbors]]\naddress = \"192.0.2.8\"\nremote_asn = 65002\npeer_group = \"fabric\"\n{}",
        port_stanza("swp1", "peer_group = \"fabric\"\nhold_time = 60\n")
    ));
    let mut h = harness(&[], &[("swp1", 7, true)]);
    h.reload(config.clone()).await;
    for resolved in config.resolved_neighbors().unwrap() {
        h.mgr
            .add_peer(PeerManager::peer_manager_config_from_resolved(
                resolved, false,
            ))
            .await
            .unwrap();
    }
    let first = key(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)));
    let second = key(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 8)));
    h.mgr.inject_reconfigure_failures.insert(second, 0);
    h.mgr.inject_reconfigure_failures.insert(first, 1);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    let member = swp1_key(2);
    assert!(h.mgr.peers[&member].export_policy.is_none());
    let mut definition =
        crate::policy_admin::config_peer_group_to_api(&h.mgr.current_config.peer_groups["fabric"]);
    definition.hold_time = Some(45);
    definition.export_policy_chain = vec!["alt".to_string()];
    let (reply, outcome) = oneshot::channel();
    let _ = Box::pin(
        h.mgr
            .dispatch_command(PeerManagerCommand::OwnedCatalogMutation {
                mutation: OwnedCatalogMutation::SetPeerGroup {
                    name: "fabric".to_string(),
                    definition: Box::new(definition),
                },
                reply,
            }),
    )
    .await;
    let outcome = outcome.await.unwrap();
    assert!(
        matches!(
            outcome,
            OwnedCatalogMutationOutcome::CompensationAmbiguous(_)
        ),
        "{outcome:?}"
    );
    // Mutation-red: returning on the ambiguous reshape leaves the member
    // on the uncommitted chain.
    assert!(
        h.mgr.peers[&member].export_policy.is_none(),
        "member chain restored"
    );
    assert_eq!(
        h.mgr.current_config.peer_groups["fabric"].hold_time,
        Some(30)
    );
}

/// Deleting a bound BFD neighbor removes its binding's registration before
/// the address is released, so nothing at that address inherits the session
/// or a strict hold.
#[tokio::test]
async fn deleting_a_bound_bfd_neighbor_removes_its_registration() {
    let (mut h, mut bfd) = bfd_harness(&["swp1"], &[("swp1", 7, true)], true);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    bfd.next_applied();
    let peer = IpAddr::V6(ll(2));
    assert!(h.mgr.bfd_withholding(&peer), "strict, held until Up");
    let outcome = h
        .owned_neighbor(
            rustbgpd_api::peer_types::OwnedNeighborMutation::DeleteInterfaceOnly("swp1".into()),
        )
        .await;
    assert!(
        matches!(
            outcome,
            rustbgpd_api::peer_types::OwnedNeighborMutationOutcome::Success
        ),
        "{outcome:?}"
    );
    h.reconcile().await;
    // Mutation-red: the deletion only disables it; the registration stays.
    let coupling = h.mgr.bfd_coupling.as_ref().unwrap();
    assert!(
        !coupling.configured.contains_key(&peer),
        "registration removed"
    );
    assert!(!coupling.bound.contains(&peer));
    assert!(!h.mgr.bfd_withholding(&peer), "no strict hold left");
    let mut last = None;
    while let Ok(applied) = bfd.applied.try_recv() {
        last = Some(applied);
    }
    assert_eq!(
        BfdSide::sessions(&last.expect("the removal was acknowledged")),
        []
    );
}

/// A bind whose BFD acknowledgement times out leaves its registration with
/// no peer. Deleting the neighbor then removes it, through an acknowledged
/// change, so the deleted neighbor's session stops.
/// Load-bearing proof: cleaning up only a bound peer's registration leaves
/// this one installed.
#[tokio::test(start_paused = true)]
async fn deleting_a_neighbor_removes_the_registration_of_a_timed_out_bind() {
    let (mut h, mut bfd) = bfd_harness(&["swp1"], &[("swp1", 7, true)], false);
    let peer = IpAddr::V6(ll(2));
    bfd.unanswered.store(true, Ordering::SeqCst);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    assert!(h.mgr.peers.is_empty(), "the bind failed on the timeout");
    let coupling = h.mgr.bfd_coupling.as_ref().unwrap();
    assert!(coupling.configured.contains_key(&peer), "registration left");
    assert!(coupling.bound.contains(&peer));
    assert!(bfd.applied.try_recv().is_err(), "never acknowledged");

    let outcome = h
        .owned_neighbor(
            rustbgpd_api::peer_types::OwnedNeighborMutation::DeleteInterfaceOnly("swp1".into()),
        )
        .await;
    assert!(
        matches!(
            outcome,
            rustbgpd_api::peer_types::OwnedNeighborMutationOutcome::Success
        ),
        "{outcome:?}"
    );
    h.reconcile().await;
    let coupling = h.mgr.bfd_coupling.as_ref().unwrap();
    assert!(
        !coupling.configured.contains_key(&peer),
        "registration removed"
    );
    assert!(!coupling.bound.contains(&peer));
    assert!(
        h.mgr.unbound_interface_only_infos().is_empty(),
        "port removed"
    );
    let mut last = None;
    while let Ok(applied) = bfd.applied.try_recv() {
        last = Some(applied);
    }
    assert_eq!(
        BfdSide::sessions(&last.expect("the removal was acknowledged")),
        []
    );
}

#[tokio::test(start_paused = true)]
async fn unfinished_strict_bfd_binding_refuses_a_static_bfd_add_until_cleanup() {
    use rustbgpd_api::peer_types::RemoteAsnMode;
    let (mut h, bfd) = attach_bfd(
        harness_with(
            &["swp1"],
            &[("swp1", 7, true)],
            "peer_group = \"fabric\"\n",
            "[[bfd_profiles]]\nname = \"fast\"\n[peer_groups.fabric]\nbfd = { profile = \"fast\", strict = true }\n",
            None,
        ),
        &[],
    );
    let peer = IpAddr::V6(ll(2));
    bfd.unanswered.store(true, Ordering::SeqCst);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    h.bind("swp1", None).await;
    assert!(h.mgr.bfd_coupling.as_ref().unwrap().configured[&peer].strict);
    let mut create = interface_only_create("lo", RemoteAsnMode::Numeric);
    create.address = Some(peer);
    create.remote_asn = 65002;
    create.peer_group = Some("fabric".into());
    let before = h.mgr.current_config.clone();
    let error = h.mgr.runtime_create_peer(create.clone()).await.unwrap_err();
    assert!(error.to_string().contains("BFD"), "{error}");
    assert_eq!(h.mgr.current_config, before);
    assert_eq!(h.peers_at(ll(2)), [] as [PeerKey; 0]);

    tokio::time::sleep_until(h.mgr.unnumbered_retry_at().unwrap()).await;
    h.mgr.unnumbered_retry_due();
    h.reconcile().await;
    h.mgr.runtime_create_peer(create).await.unwrap();
    assert_eq!(
        h.peers_at(ll(2)),
        [PeerKey::new(peer, Some("lo".into()), None)]
    );
    assert!(h.mgr.bfd_withholding(&peer));
    assert_eq!(
        h.mgr.bfd_coupling.as_ref().unwrap().configured[&peer].peer_interface,
        "lo"
    );
}

/// A BFD registration whose actor acknowledgement times out after it was
/// committed is removed on the unnumbered retry once its endpoint is gone.
/// While the orphan is still live, the original registration's Down event
/// carries its current revision; it belongs to `swp1`, so a later `swp2`
/// (without BFD) that binds the same link-local address must be neither held
/// nor stopped. Load-bearing proof: resolving the event by address alone,
/// or leaving the timed-out registration unowned, stops `swp2`'s session and
/// leaves the orphan installed.
#[tokio::test(start_paused = true)]
async fn a_timed_out_bfd_registration_is_removed_by_retry_and_its_event_cannot_hold_another_interface()
 {
    let extra = "[[bfd_profiles]]\nname = \"fast\"\n\
        [[neighbors]]\ninterface = \"swp1\"\nremote_asn = \"external\"\n\
        families = [\"ipv6_unicast\"]\nbfd = { profile = \"fast\" }\n\
        [[neighbors]]\ninterface = \"swp2\"\nremote_asn = \"external\"\n\
        families = [\"ipv6_unicast\"]\n";
    let links = &[("swp1", 7, true), ("swp2", 8, true)];
    let (mut h, mut bfd) = attach_bfd(harness_with(&[], links, "", extra, None), &[]);
    let peer = IpAddr::V6(ll(2));

    // The actor installs the registration before the reply times out.
    bfd.unanswered.store(true, Ordering::SeqCst);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    assert!(
        !h.mgr.peers.contains_key(&swp1_key(2)),
        "the bind failed on the timeout"
    );
    let coupling = h.mgr.bfd_coupling.as_ref().unwrap();
    assert!(
        coupling.configured.contains_key(&peer),
        "orphan registration left"
    );
    assert!(coupling.bound.contains(&peer));
    assert_eq!(
        coupling.configured[&peer].peer_interface, "swp1",
        "the registration names its interface"
    );
    assert!(bfd.applied.try_recv().is_err(), "never acknowledged");

    let delayed = bfd.delayed.try_recv().expect("registration applied");
    assert_eq!(BfdSide::sessions(&delayed.installed), [(peer, Some(7))]);
    assert_eq!(
        delayed.states[0].revision,
        coupling.configured[&peer].revision
    );

    // The endpoint goes away before any cleanup, and the orphan stays live
    // until the retry reconciles the port.
    h.bind("swp1", None).await;
    assert!(
        h.mgr
            .bfd_coupling
            .as_ref()
            .unwrap()
            .configured
            .contains_key(&peer),
        "orphan still registered while the retry is pending"
    );

    // Another interface binds the same link-local address without BFD.
    h.bind("swp2", Some(endpoint(2, 8))).await;
    let swp2 = PeerKey::new(peer, Some("swp2".into()), None);
    assert!(h.mgr.peers.contains_key(&swp2), "swp2 bound the address");
    let (tx, mut rx) = mpsc::channel::<PeerCommand>(8);
    h.replace_session(
        &swp2,
        PeerHandle::from_parts(tx, tokio::spawn(std::future::pending())),
    );
    let swp2_session = h.session(&swp2);

    // The original registration's genuine Down carries its own current
    // revision while the orphan is still configured. It names swp1, so it
    // must not resolve to swp2's peer at the same link-local address.
    let orphan_revision = bfd_revision(&h, ll(2));
    assert_eq!(
        h.mgr.bfd_coupling.as_ref().unwrap().configured[&peer].revision,
        orphan_revision
    );
    h.mgr
        .handle_bfd_state_change(crate::bfd_runtime::BfdStateChange {
            scope_permit: None,
            revision: orphan_revision,
            peer,
            state: rustbgpd_bfd::SessionState::Down,
            diagnostic: rustbgpd_bfd::Diagnostic::ControlDetectionTimeExpired,
            remote_admin_down: false,
            previous: Some(rustbgpd_bfd::SessionState::Up),
        })
        .await;
    assert!(rx.try_recv().is_err(), "swp2's session is not stopped");
    assert!(!h.mgr.bfd_withholding(&peer), "swp2 is not held");
    assert!(h.mgr.peers[&swp2].enabled, "swp2 remains enabled");
    assert_eq!(h.session(&swp2), swp2_session);

    // The retry removes the orphan through an acknowledged change.
    let retry = h.mgr.unnumbered_retry_at().expect("cleanup retry armed");
    tokio::time::sleep_until(retry).await;
    h.mgr.unnumbered_retry_due();
    h.reconcile().await;
    let coupling = h.mgr.bfd_coupling.as_ref().unwrap();
    assert!(
        !coupling.configured.contains_key(&peer),
        "orphan registration removed"
    );
    assert!(!coupling.bound.contains(&peer));
    assert!(
        h.mgr.bound_bfd_registration_on("swp1").is_none(),
        "no cleanup ownership left"
    );
    let acknowledged = bfd.applied.try_recv().expect("removal acknowledged");
    assert_eq!(BfdSide::sessions(&acknowledged), []);
    assert!(
        delayed.reply.send(delayed.states).is_err(),
        "the old caller has gone"
    );
    assert!(!h.mgr.bfd_withholding(&peer));
    assert!(h.mgr.peers.contains_key(&swp2), "swp2 survives the retry");
}

/// A binding lost before the delete left a `PeerDeleted { keep_series }`
/// queued for the RIB. The removal queues a final deletion behind it under
/// the interface label, so nothing that one emits outlives the neighbor.
#[tokio::test]
async fn an_unbound_neighbors_removal_queues_a_final_rib_deletion() {
    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    while h.rib_rx.try_recv().is_ok() {}
    h.links_changed(snapshot(true, &[("swp1", 7, false)]));
    h.reconcile().await;
    // The RIB has not processed the retirement yet: the delete runs behind it.
    let outcome = h
        .owned_neighbor(
            rustbgpd_api::peer_types::OwnedNeighborMutation::DeleteInterfaceOnly("swp1".into()),
        )
        .await;
    assert!(
        matches!(
            outcome,
            rustbgpd_api::peer_types::OwnedNeighborMutationOutcome::Success
        ),
        "{outcome:?}"
    );
    h.reconcile().await;
    let queued: Vec<_> = std::iter::from_fn(|| h.rib_rx.try_recv().ok())
        .filter_map(|update| match update {
            RibUpdate::PeerDeleted {
                label, keep_series, ..
            } => Some(format!(
                "deleted({}, keep={keep_series})",
                label.as_deref().unwrap_or("-")
            )),
            RibUpdate::ReleasePeer { .. } => Some("released".to_string()),
            _ => None,
        })
        .collect();
    // Mutation-red: without the final deletion the retirement's kept
    // series are the last word.
    assert_eq!(
        queued,
        [
            "deleted(interface:swp1, keep=true)",
            "deleted(interface:swp1, keep=false)",
            "released"
        ]
    );
}

/// A discovery conflict queued before the neighbor's deletion arrives
/// after it, while another neighbor's port keeps discovery running: it is
/// ignored and recreates no series for the deleted neighbor.
#[tokio::test]
async fn a_late_conflict_for_a_deleted_neighbor_recreates_no_series() {
    let mut h = harness(&["swp1", "swp2"], &[("swp1", 7, true), ("swp2", 8, true)]);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    h.bind("swp2", Some(endpoint(3, 8))).await;
    let outcome = h
        .owned_neighbor(
            rustbgpd_api::peer_types::OwnedNeighborMutation::DeleteInterfaceOnly("swp1".into()),
        )
        .await;
    assert!(
        matches!(
            outcome,
            rustbgpd_api::peer_types::OwnedNeighborMutationOutcome::Success
        ),
        "{outcome:?}"
    );
    h.reconcile().await;
    h.mgr.handle_discovery_event(DiscoveryEvent::Conflict {
        interface: "swp1".into(),
        bound: ll(2),
        other: ll(9),
        count: 1,
    });
    // Mutation-red: counting it recreates `ra_conflicts{peer="interface:swp1"}`.
    assert_eq!(series_for(&h, "interface:swp1"), Vec::<String>::new());
    h.mgr.handle_discovery_event(DiscoveryEvent::Conflict {
        interface: "swp2".into(),
        bound: ll(3),
        other: ll(9),
        count: 1,
    });
    assert_eq!(
        sample(
            &h,
            "bgp_unnumbered_ra_conflicts_total",
            &[("peer", "interface:swp2")]
        ),
        Some(1.0),
        "the remaining neighbor is still counted"
    );
}

#[tokio::test]
async fn deleting_a_never_bound_neighbor_retires_its_startup_eor_grace() {
    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    assert!(
        h.mgr.peers.is_empty() && h.mgr.rib_peers.is_empty(),
        "neighbor never allocated a peer handle"
    );
    h.rib_sent();
    h.reload(config_with("")).await;
    assert!(
        h.rib_sent().iter().any(|update| matches!(
            update,
            RibUpdate::RetireEorGraceInterface { interface } if interface.as_ref() == "swp1"
        )),
        "deletion retires the interface target even before a peer handle exists"
    );
}

#[expect(
    clippy::too_many_lines,
    reason = "bound, unbound and re-added BFD cleanup scenarios share one ordered sequence"
)]
async fn bfd_removal_timeout(initially_bound: bool, readd: bool) {
    let (mut h, mut bfd) = bfd_harness(&["swp1"], &[("swp1", 7, true)], true);
    if !initially_bound {
        bfd.unanswered.store(true, Ordering::SeqCst);
    }
    h.bind("swp1", Some(endpoint(2, 7))).await;
    if initially_bound {
        bfd.next_applied();
    }
    assert_eq!(h.mgr.peers.contains_key(&swp1_key(2)), initially_bound);
    let queued = learned_at(3, port_of(&h.mgr, "swp1"));
    let original = h.mgr.current_config.clone();
    let peer = IpAddr::V6(ll(2));
    bfd.unanswered.store(true, Ordering::SeqCst);
    h.rib_sent();
    let mut removed = original.clone();
    removed.neighbors.set_interface_only("swp1", None);
    h.reload(removed).await;
    let coupling = h.mgr.bfd_coupling.as_ref().unwrap();
    assert!(
        !coupling.configured.contains_key(&peer) && !coupling.bound.contains(&peer),
        "local membership still commits before the acknowledgement"
    );
    assert!(
        h.mgr.unnumbered.is_some(),
        "port owns the uncertain removal"
    );
    assert!(
        h.mgr.peers.is_empty(),
        "failed cleanup cannot rebind in the same turn"
    );
    assert!(
        bfd.applied.try_recv().is_err(),
        "the first removal was not acknowledged"
    );
    assert!(
        h.rib_sent().iter().any(|update| matches!(update,
            RibUpdate::RetireEorGraceInterface { interface } if interface.as_ref() == "swp1"
        )),
        "startup grace is retired before uncertain BFD cleanup completes"
    );
    let retry = h
        .mgr
        .unnumbered_retry_at()
        .expect("existing backoff is armed");
    if readd {
        h.drain();
        h.reload(original).await;
        let instance = port_of(&h.mgr, "swp1");
        assert_eq!(
            h.drain(),
            [
                Command::Start("swp1".into(), instance),
                Command::Link(LinkEvent {
                    name: "swp1".into(),
                    ifindex: 7,
                    state: LinkState::Up,
                }),
            ],
            "discovery must reopen even when the index did not change"
        );
    } else {
        tokio::time::sleep_until(retry).await;
        h.mgr.unnumbered_retry_due();
        h.reconcile().await;
    }
    let acknowledged = bfd
        .applied
        .try_recv()
        .expect("removal retry was acknowledged");
    assert_eq!(
        BfdSide::sessions(&acknowledged),
        [],
        "acknowledged set excludes the retired session"
    );
    if readd {
        assert!(h.mgr.peers.is_empty(), "the old binding survived cleanup");
        h.mgr.handle_discovery_event(queued);
        h.reconcile().await;
        assert!(h.mgr.peers.is_empty(), "a queued binding survived cleanup");
        let returning = IpAddr::V6(ll(3));
        h.bind("swp1", Some(endpoint(3, 7))).await;
        assert_eq!(
            BfdSide::sessions(&bfd.next_applied()),
            [(returning, Some(7))],
            "new binding follows acknowledged cleanup"
        );
        assert!(h.mgr.peers.contains_key(&swp1_key(3)));
        if initially_bound {
            assert_eq!(
                sample(
                    &h,
                    "bgp_unnumbered_address_changes_total",
                    &[("peer", "interface:swp1")]
                )
                .unwrap_or(0.0),
                0.0,
                "a re-added neighbor's first address is not a change"
            );
        }
    } else {
        assert!(
            h.mgr.unnumbered.is_none(),
            "port released only after actor acknowledgement"
        );
        assert!(h.mgr.unbound_interface_only_infos().is_empty());
    }
}

#[tokio::test(start_paused = true)]
async fn bound_bfd_removal_ack_timeout_keeps_cleanup_ownership() {
    Box::pin(bfd_removal_timeout(true, false)).await;
}

#[tokio::test(start_paused = true)]
async fn unbound_bfd_removal_ack_timeout_keeps_cleanup_ownership() {
    Box::pin(bfd_removal_timeout(false, false)).await;
}

#[tokio::test(start_paused = true)]
async fn a_readded_interface_settles_uncertain_bfd_removal_before_binding() {
    for initially_bound in [true, false] {
        Box::pin(bfd_removal_timeout(initially_bound, true)).await;
    }
}

async fn retirement_bfd_removal_timeout(rebind: bool) {
    let (mut h, mut bfd) = bfd_harness(&["swp1"], &[("swp1", 7, true)], true);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    bfd.next_applied();
    bfd.unanswered.store(true, Ordering::SeqCst);
    if rebind {
        h.bind("swp1", Some(endpoint(3, 7))).await;
    } else {
        h.links_changed(snapshot(true, &[("swp1", 7, false)]));
        h.reconcile().await;
    }
    assert!(
        h.mgr
            .current_config
            .neighbors
            .interface_only_on("swp1")
            .is_some(),
        "the configured neighbor remains"
    );
    assert!(
        h.mgr.peers.is_empty(),
        "uncertain retirement cannot start a replacement"
    );
    assert!(
        h.mgr.unnumbered_retry_at().is_some(),
        "cleanup retry remains owned"
    );
    assert!(h.mgr.bfd_coupling.as_ref().unwrap().configured.is_empty());
    assert!(
        bfd.applied.try_recv().is_err(),
        "the first removal was not acknowledged"
    );
    let retry = h
        .mgr
        .unnumbered_retry_at()
        .expect("existing backoff is armed");
    tokio::time::sleep_until(retry).await;
    h.mgr.unnumbered_retry_due();
    h.reconcile().await;
    let acknowledged = bfd
        .applied
        .try_recv()
        .expect("retirement removal retry was acknowledged");
    assert_eq!(BfdSide::sessions(&acknowledged), []);
    if rebind {
        assert_eq!(
            BfdSide::sessions(&bfd.next_applied()),
            [(IpAddr::V6(ll(3)), Some(7))]
        );
        assert!(h.mgr.peers.contains_key(&swp1_key(3)));
    } else {
        assert!(
            h.mgr.peers.is_empty(),
            "carrier remains down without a rebind"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_carrier_loss_retries_uncertain_bfd_removal_without_a_rebind() {
    retirement_bfd_removal_timeout(false).await;
}

#[tokio::test(start_paused = true)]
async fn a_timed_out_bfd_removal_blocks_endpoint_rebinding_until_ack() {
    retirement_bfd_removal_timeout(true).await;
}

#[tokio::test(start_paused = true)]
async fn a_bfd_removal_admission_timeout_retries_the_current_roster() {
    let (mut h, mut bfd) = bfd_harness(&["swp1"], &[("swp1", 7, true)], true);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    let prior = bfd.next_applied();
    let retired = IpAddr::V6(ll(2));
    let (reload_tx, mut reload_rx) = mpsc::channel(1);
    h.mgr = h.mgr.with_bfd_reload(reload_tx.clone());
    let (reply, _old_reply) = oneshot::channel();
    reload_tx
        .try_send(crate::bfd_runtime::BfdReloadCommand {
            prepared: None,
            desired: prior,
            reply,
        })
        .unwrap_or_else(|_| panic!("the actor mailbox starts empty"));
    let mut removed = h.mgr.current_config.clone();
    removed.neighbors.set_interface_only("swp1", None);
    h.reload(removed).await;
    assert!(
        h.mgr.unnumbered.is_some(),
        "unadmitted removal keeps its owner"
    );
    assert!(
        !h.mgr
            .bfd_coupling
            .as_ref()
            .unwrap()
            .configured
            .contains_key(&retired)
    );
    let queued = reload_rx.try_recv().unwrap();
    assert!(
        queued
            .desired
            .sessions
            .iter()
            .any(|params| params.peer == retired),
        "the timed-out removal never entered the full actor mailbox"
    );
    drop(queued);

    let other: IpAddr = "192.0.2.9".parse().unwrap();
    h.mgr
        .bfd_coupling
        .as_mut()
        .unwrap()
        .configured
        .insert(other, session_params(other, None));
    h.mgr.set_bfd_peer_disabled(other, true);
    let (observed, receipt) = oneshot::channel();
    let actor = tokio::spawn(async move {
        let command = reload_rx.recv().await.unwrap();
        assert!(!command.desired.sessions.iter().any(|params| params.enabled));
        let _ = observed.send(command.desired);
        command.reply.send(vec![]).unwrap();
    });
    let retry = h
        .mgr
        .unnumbered_retry_at()
        .expect("existing backoff is armed");
    tokio::time::sleep_until(retry).await;
    h.mgr.unnumbered_retry_due();
    h.reconcile().await;
    let current = tokio::time::timeout(Duration::from_secs(1), receipt)
        .await
        .expect("current removal roster acknowledgement arrived")
        .expect("current removal roster was acknowledged");
    assert_eq!(current.sessions.len(), 1);
    assert_eq!(
        current.sessions[0].peer, other,
        "retry preserves current membership"
    );
    assert!(
        !current.sessions[0].enabled,
        "retry preserves the current admin overlay"
    );
    assert!(
        h.mgr.unnumbered.is_none(),
        "owner retires after exact acknowledgement"
    );
    actor.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_deleted_neighbor_drops_held_state_while_bfd_cleanup_is_pending() {
    let (mut h, mut bfd) = bfd_harness(&["swp1"], &[("swp1", 7, true)], true);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    bfd.next_applied();
    let key = swp1_key(2);
    let session = h.mgr.peers[&key].session_id();
    h.mgr
        .install_max_prefix_latch(key.clone(), session, "old shutdown".into(), Some(60));
    let managed = h.mgr.peers.get_mut(&key).unwrap();
    managed.enabled = false;
    managed.advertise_graceful_shutdown = true;
    managed.transport_config.neighbor_counters.record_flap();
    let original = h.mgr.current_config.clone();
    bfd.unanswered.store(true, Ordering::SeqCst);
    h.links_changed(snapshot(true, &[("swp1", 7, false)]));
    h.reconcile().await;
    let old = h
        .mgr
        .list_peers()
        .await
        .into_iter()
        .find(|info| info.interface.as_deref() == Some("swp1"))
        .unwrap();
    assert!(
        !old.enabled && old.last_error == "old shutdown",
        "ordinary retirement retains the old neighbor's state"
    );

    bfd.unanswered.store(true, Ordering::SeqCst);
    let mut removed = original.clone();
    removed.neighbors.set_interface_only("swp1", None);
    h.reload(removed).await;
    assert!(
        h.mgr.unnumbered.is_some(),
        "cleanup ownership remains until acknowledgement"
    );
    // An all-peers set while only cleanup owns the port: no neighbor is
    // configured there to hold it.
    h.mgr.set_graceful_shutdown(None, true).await.unwrap();
    h.links_changed(snapshot(true, &[("swp1", 7, true)]));
    h.reload(original).await;
    assert!(h.mgr.peers.is_empty(), "wait for discovery after re-add");
    h.bind("swp1", Some(endpoint(2, 7))).await;
    let managed = &h.mgr.peers[&key];
    assert!(
        managed.enabled,
        "new stanza does not inherit the operator disable"
    );
    assert!(
        !h.mgr.max_prefix_latches.contains_key(&key),
        "new stanza does not inherit the old max-prefix latch"
    );
    assert!(
        !managed.advertise_graceful_shutdown,
        "new stanza does not inherit the old intent or a set made while it was deleted"
    );
    assert_eq!(
        managed.transport_config.neighbor_counters.flaps(),
        0,
        "new stanza starts fresh lifetime counters"
    );
    assert_eq!(
        BfdSide::sessions(&bfd.next_applied()),
        [],
        "old cleanup was acknowledged first"
    );
    assert_eq!(
        BfdSide::sessions(&bfd.next_applied()),
        [(IpAddr::V6(ll(2)), Some(7))]
    );
}

#[tokio::test(start_paused = true)]
async fn inbound_learning_waits_for_uncertain_bfd_removal_acknowledgement() {
    let (mut h, mut bfd) = bfd_harness(&["swp1"], &[("swp1", 7, true)], true);
    assert_eq!(
        h.mgr.learn_inbound_endpoint("swp1", ll(2), 7).await,
        Some(swp1_key(2))
    );
    bfd.next_applied();
    bfd.unanswered.store(true, Ordering::SeqCst);
    assert!(
        h.mgr
            .learn_inbound_endpoint("swp1", ll(3), 7)
            .await
            .is_none(),
        "new endpoint waits for the old removal acknowledgement"
    );
    assert!(h.mgr.peers.is_empty());
    assert!(h.mgr.bfd_coupling.as_ref().unwrap().configured.is_empty());
    assert!(bfd.applied.try_recv().is_err());
    assert!(
        h.mgr
            .learn_inbound_endpoint("swp1", ll(4), 7)
            .await
            .is_none(),
        "an inbound arrival during pending cleanup is refused before BFD registration"
    );
    assert!(h.mgr.bfd_coupling.as_ref().unwrap().configured.is_empty());
    let retry = h
        .mgr
        .unnumbered_retry_at()
        .expect("existing backoff is armed");
    tokio::time::sleep_until(retry).await;
    h.mgr.unnumbered_retry_due();
    h.reconcile().await;
    assert_eq!(
        BfdSide::sessions(&bfd.next_applied()),
        [],
        "old cleanup acknowledged"
    );
    assert_eq!(
        h.mgr.learn_inbound_endpoint("swp1", ll(3), 7).await,
        Some(swp1_key(3))
    );
    assert_eq!(
        BfdSide::sessions(&bfd.next_applied()),
        [(IpAddr::V6(ll(3)), Some(7))]
    );
}

/// Binding changes queued while the owner is behind arrive as the latest
/// one only, so the owner, reconciling between events, never adds and
/// removes a peer for an address discovery has already dropped. Delivered
/// one at a time, the same changes do churn that address.
#[tokio::test]
async fn queued_binding_changes_do_not_churn_dropped_addresses() {
    async fn peer_events(deliver: Vec<DiscoveryEvent>) -> Vec<String> {
        let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
        h.bind("swp1", Some(endpoint(2, 7))).await;
        for event in deliver {
            h.mgr.handle_discovery_event(event);
            h.reconcile().await;
        }
        query_session_event_history(
            &h.mgr,
            None,
            [
                SessionLifecycleEventType::PeerAdded,
                SessionLifecycleEventType::PeerRemoved,
            ]
            .into_iter()
            .collect(),
            0,
        )
        .await
        .iter()
        .map(|event| format!("{:?} {}", event.event_type, event.reason))
        .collect()
    }
    let change = |previous: Option<u16>, current: Option<u16>| DiscoveryEvent::BindingChanged {
        port: 1,
        interface: "swp1".into(),
        previous: previous.map(|last| endpoint(last, 7)),
        current: current.map(|last| endpoint(last, 7)),
    };
    let seq = vec![
        change(Some(2), None),
        change(None, Some(9)),
        change(Some(9), None),
        change(None, Some(10)),
    ];
    let (tx, mut rx) = crate::ra_discovery::event_channel();
    for event in seq.clone() {
        tx.send(event);
    }
    drop(tx);
    let mut queued = Vec::new();
    while let Some(event) = rx.recv().await {
        queued.push(event);
    }
    assert_eq!(queued, [change(None, Some(10))]);
    let dropped = ll(9).to_string();
    let coalesced = peer_events(queued).await;
    assert!(
        !coalesced.iter().any(|event| event.contains(&dropped)),
        "{coalesced:?}"
    );
    let one_at_a_time = peer_events(seq).await;
    assert!(
        one_at_a_time.iter().any(|event| event.contains(&dropped)),
        "the control churns the dropped address: {one_at_a_time:?}"
    );
}

/// A removal whose BFD cleanup keeps failing is retried, and each retry
/// repeats its End-of-RIB grace retirement. Behind a full RIB mailbox that
/// retirement is queued once, not once per retry.
#[tokio::test(start_paused = true)]
async fn bfd_cleanup_retries_behind_a_full_mailbox_queue_one_grace_retirement() {
    let (mut h, mut bfd) = bfd_harness(&["swp1"], &[("swp1", 7, true)], true);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    bfd.next_applied();
    let mut removed = h.mgr.current_config.clone();
    removed.neighbors.set_interface_only("swp1", None);
    bfd.unanswered.store(true, Ordering::SeqCst);
    h.reload(removed).await;
    assert!(h.mgr.peers.is_empty(), "the session ended");
    let (rib_tx, _rib_rx) = mpsc::channel(1);
    h.mgr.rib_tx = rib_tx.clone();
    rib_tx
        .try_send(RibUpdate::ReleasePeer {
            peer: PeerId::UNASSIGNED,
        })
        .unwrap();
    for _ in 0..3 {
        // The BFD actor leaves each removal unanswered once.
        bfd.unanswered.store(true, Ordering::SeqCst);
        let retry = h
            .mgr
            .unnumbered_retry_at()
            .expect("the BFD cleanup is retried");
        tokio::time::sleep_until(retry).await;
        h.mgr.unnumbered_retry_due();
        tokio::time::timeout(Duration::from_secs(60), h.reconcile())
            .await
            .expect("a retry does not wait for mailbox room");
    }
    let retirements = h
        .mgr
        .deferred_rib
        .queue
        .iter()
        .filter(|(_, update)| matches!(update, RibUpdate::RetireEorGraceInterface { .. }))
        .count();
    assert_eq!(retirements, 1);
}

/// A bound interface-only neighbor loses carrier: its endpoint is retired,
/// it keeps its RIB handle, and nothing is deferred.
async fn unbound_with_a_kept_handle() -> Harness {
    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    h.links_changed(snapshot(true, &[("swp1", 7, false)]));
    h.reconcile().await;
    h.links_changed(snapshot(true, &[("swp1", 7, true)]));
    h.reconcile().await;
    assert!(h.mgr.peers.is_empty(), "the endpoint is retired");
    assert!(h.mgr.deferred_rib.queue.is_empty());
    h
}

/// Re-binding a neighbor that keeps its RIB handle sends `RebindPeer`. With
/// nothing deferred and the RIB mailbox full and not draining, an RA for a
/// new address is retried on the reconcile timer instead of waiting in the
/// actor for room, and it binds once the RIB drains.
#[tokio::test(start_paused = true)]
async fn a_rebind_into_a_full_mailbox_is_retried_instead_of_waiting() {
    let mut h = unbound_with_a_kept_handle().await;
    let (rib_tx, mut rib_rx) = mpsc::channel(1);
    h.mgr.rib_tx = rib_tx.clone();
    rib_tx
        .try_send(RibUpdate::ReleasePeer {
            peer: PeerId::UNASSIGNED,
        })
        .unwrap();
    tokio::time::timeout(
        Duration::from_secs(60),
        h.bind("swp1", Some(endpoint(3, 7))),
    )
    .await
    .expect("the rebind does not wait for mailbox room");
    assert!(
        !h.mgr.peers.contains_key(&swp1_key(3)),
        "the bind is deferred"
    );
    assert!(
        h.mgr.deferred_rib.queue.is_empty(),
        "nothing is queued for it"
    );
    let retry = h.mgr.unnumbered_retry_at().expect("the bind is retried");

    tokio::spawn(async move { while rib_rx.recv().await.is_some() {} });
    tokio::time::sleep_until(retry).await;
    h.mgr.unnumbered_retry_due();
    h.reconcile().await;
    assert!(h.mgr.peers.contains_key(&swp1_key(3)), "bound once drained");
}

/// Deferred cleanup under another label does not hold back a re-bind of a
/// neighbor that keeps its RIB handle: nothing of this neighbor's is behind
/// it, and the mailbox has room for its `RebindPeer`.
#[tokio::test]
async fn unrelated_deferred_cleanup_does_not_hold_back_a_rebind() {
    let mut h = unbound_with_a_kept_handle().await;
    let (rib_tx, mut rib_rx) = mpsc::channel(2);
    h.mgr.rib_tx = rib_tx.clone();
    for _ in 0..2 {
        rib_tx
            .try_send(RibUpdate::ReleasePeer {
                peer: PeerId::UNASSIGNED,
            })
            .unwrap();
    }
    h.mgr.reap_deleted_peer_metric_series_for_key(&PeerKey::new(
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9)),
        None,
        None,
    ));
    assert_eq!(h.mgr.deferred_rib.queue.len(), 2);
    rib_rx.try_recv().unwrap();
    tokio::time::timeout(Duration::from_secs(5), h.bind("swp1", Some(endpoint(3, 7))))
        .await
        .expect("the rebind does not wait");
    assert!(h.mgr.peers.contains_key(&swp1_key(3)), "bound at once");
    assert_eq!(
        h.mgr.deferred_rib.queue.len(),
        2,
        "the unrelated cleanup still waits"
    );
}

/// An interface-only neighbor removed behind a full RIB mailbox and added
/// back holds no RIB handle, but its old cleanup is still queued under the
/// interface's label. An RA binds it only once that cleanup is admitted:
/// until then the bind is retried on the reconcile timer, never waited for.
#[tokio::test(start_paused = true)]
async fn an_ra_bind_of_a_readded_interface_waits_out_its_old_cleanup_on_the_timer() {
    // A second neighbor keeps discovery running across the removal.
    let mut h = harness(&["swp1", "swp2"], &[("swp1", 7, true), ("swp2", 8, true)]);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    let original = h.mgr.current_config.clone();
    let (rib_tx, mut rib_rx) = mpsc::channel(1);
    h.mgr.rib_tx = rib_tx.clone();
    rib_tx
        .try_send(RibUpdate::ReleasePeer {
            peer: PeerId::UNASSIGNED,
        })
        .unwrap();
    let mut removed = original.clone();
    removed.neighbors.set_interface_only("swp1", None);
    tokio::time::timeout(Duration::from_secs(60), h.reload(removed))
        .await
        .expect("the removal does not wait for mailbox room");
    assert!(h.mgr.peers.is_empty());
    assert!(
        h.mgr
            .deferred_rib
            .reaps(&rustbgpd_telemetry::interface_peer_label("swp1")),
        "the removal's cleanup is queued under the interface's label"
    );
    tokio::time::timeout(Duration::from_secs(60), h.reload(original))
        .await
        .expect("the re-add does not wait");
    tokio::time::timeout(
        Duration::from_secs(60),
        h.bind("swp1", Some(endpoint(2, 7))),
    )
    .await
    .expect("the bind does not wait for the old cleanup");
    assert!(h.mgr.peers.is_empty(), "the bind is deferred");
    let retry = h.mgr.unnumbered_retry_at().expect("the bind is retried");

    tokio::spawn(async move { while rib_rx.recv().await.is_some() {} });
    h.mgr
        .flush_deferred_rib_updates(super::OperatorReadAdmission::Served)
        .await
        .unwrap();
    tokio::time::sleep_until(retry).await;
    h.mgr.unnumbered_retry_due();
    h.reconcile().await;
    assert!(
        h.mgr.peers.contains_key(&swp1_key(2)),
        "bound once the cleanup drained"
    );
}

/// The RIB sender a [`mailbox_filling_harness`] listener fills, once set.
type MailboxFill = Arc<std::sync::Mutex<Option<mpsc::Sender<RibUpdate>>>>;

/// A strict-free BFD, GTSM interface-only harness whose listener fills the
/// RIB mailbox when it installs the next learned selector, once `fill` holds
/// a sender: the mailbox fills while a bind awaits its GTSM step, after the
/// bind's own capacity check saw room. The counter is the number of learned
/// selectors the listener was asked to install.
fn mailbox_filling_harness() -> (Harness, BfdSide, MailboxFill, Arc<AtomicU32>) {
    let fill: MailboxFill = Arc::default();
    let selectors = Arc::new(AtomicU32::new(0));
    let update: LearnedGtsmUpdate = {
        let fill = Arc::clone(&fill);
        let selectors = Arc::clone(&selectors);
        Arc::new(move |request| {
            if let ListenerGtsmRequest::Selector {
                selector: Some(_), ..
            } = request
            {
                selectors.fetch_add(1, Ordering::SeqCst);
                if let Some(rib_tx) = fill.lock().unwrap().take() {
                    while rib_tx
                        .try_send(RibUpdate::ReleasePeer {
                            peer: PeerId::UNASSIGNED,
                        })
                        .is_ok()
                    {}
                }
            }
            Box::pin(async { LearnedGtsmOutcome::Applied })
        })
    };
    let h = harness_with(
        &["swp1"],
        &[("swp1", 7, true)],
        "ttl_security = true\nbfd = { profile = \"fast\", strict = false }\n",
        "[[bfd_profiles]]\nname = \"fast\"\n",
        Some(update),
    );
    let (h, bfd) = attach_bfd(h, &[]);
    (h, bfd, fill, selectors)
}

/// Sessions fill the RIB mailbox concurrently, so it can be full between
/// the caller's capacity check and the bind's `RebindPeer`. The bind then
/// applies nothing: no GTSM selector, no BFD session, and the retired
/// endpoint's state (a disable and its max-prefix latch) stays held. Once
/// the RIB drains, the next bind carries the held state.
/// Load-bearing proof: sending `RebindPeer` after the GTSM and BFD steps
/// installs the selector and registers, then removes, the BFD session.
#[tokio::test(start_paused = true)]
async fn a_rebind_into_a_mailbox_filled_after_its_check_applies_nothing() {
    let (mut h, mut bfd, _fill, selectors) = mailbox_filling_harness();
    h.bind("swp1", Some(endpoint(2, 7))).await;
    bfd.next_applied();
    let old = swp1_key(2);
    let session = h.mgr.peers[&old].session_id();
    h.mgr
        .install_max_prefix_latch(old.clone(), session, "max-prefix".into(), Some(60));
    h.mgr.peers.get_mut(&old).unwrap().enabled = false;
    let deadline = h.mgr.max_prefix_latches[&old].deadline;
    h.links_changed(snapshot(true, &[("swp1", 7, false)]));
    h.reconcile().await;
    assert_eq!(BfdSide::sessions(&bfd.next_applied()), []);
    h.links_changed(snapshot(true, &[("swp1", 7, true)]));
    h.reconcile().await;
    let installed = selectors.load(Ordering::SeqCst);

    let (rib_tx, _full_rx) = mpsc::channel(1);
    h.mgr.rib_tx = rib_tx.clone();
    rib_tx
        .try_send(RibUpdate::ReleasePeer {
            peer: PeerId::UNASSIGNED,
        })
        .unwrap();
    let bound = tokio::time::timeout(
        Duration::from_secs(60),
        h.mgr.bind_port("swp1", endpoint(3, 7)),
    )
    .await
    .expect("the rebind does not wait for mailbox room");
    assert_eq!(
        bound.unwrap(),
        crate::peer_manager::unnumbered::BindPortOutcome::RibFull,
        "no room for its RebindPeer"
    );
    assert!(
        h.mgr.deferred_rib.queue.is_empty(),
        "nothing is queued for it"
    );
    let new = swp1_key(3);
    assert_eq!(
        selectors.load(Ordering::SeqCst),
        installed,
        "no GTSM selector is installed"
    );
    assert!(
        bfd.applied.try_recv().is_err(),
        "no BFD session is registered"
    );
    assert!(!h.mgr.peers.contains_key(&new), "not bound");
    assert!(!h.mgr.rib_peers.contains_key(&new), "no RIB slot");
    assert!(!h.mgr.max_prefix_latches.contains_key(&new), "no latch");
    let rows = h.mgr.list_peers().await;
    let unbound = rows
        .iter()
        .find(|info| info.interface.as_deref() == Some("swp1"))
        .expect("the unbound row");
    assert!(!unbound.enabled, "the disable stays held");
    assert!(
        unbound.max_prefix_restart_remaining_millis.is_some(),
        "the latch stays held"
    );

    // The RIB drains.
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    h.mgr.rib_tx = rib_tx;
    h.bind("swp1", Some(endpoint(3, 7))).await;
    assert!(!h.mgr.peers[&new].enabled, "bound with the held disable");
    assert_eq!(
        h.mgr.max_prefix_latches[&new].deadline, deadline,
        "and the held latch"
    );
    assert_eq!(selectors.load(Ordering::SeqCst), installed + 1);
}

/// An inbound connection that learns a new address sends its neighbor's
/// `RebindPeer` before any other bind step, so a mailbox that fills during
/// the bind's GTSM step no longer undoes the bind: the learned peer is added
/// and nothing is dropped as `rib_cleanup_pending`.
/// Load-bearing proof: sending `RebindPeer` after the GTSM step finds the
/// mailbox full and refuses the connection.
#[tokio::test]
async fn inbound_learning_whose_mailbox_fills_after_its_rebind_still_binds() {
    let (mut h, mut bfd, fill, _selectors) = mailbox_filling_harness();
    let _client = inbound(&mut h, 2, 7).await;
    bfd.next_applied();
    h.replace_session(
        &swp1_key(2),
        fake_peer_handle(
            IpAddr::V6(ll(2)),
            SessionState::Active,
            None,
            Arc::new(FakePeerCounters::default()),
        ),
    );
    // Room for what the retirement sends and the bind's `RebindPeer`; the
    // GTSM step then fills the rest.
    let (rib_tx, _rib_rx) = mpsc::channel(8);
    h.mgr.rib_tx = rib_tx.clone();
    *fill.lock().unwrap() = Some(rib_tx);
    let _client = tokio::time::timeout(Duration::from_secs(5), inbound(&mut h, 3, 7))
        .await
        .expect("bound without waiting for mailbox room");
    assert!(
        fill.lock().unwrap().is_none(),
        "the bind reached its GTSM step"
    );
    assert!(h.mgr.peers.contains_key(&swp1_key(3)), "bound");
    assert!(h.mgr.rib_peers.contains_key(&swp1_key(3)));
    assert_eq!(dropped(&h, "rib_cleanup_pending"), 0.0);
    assert_eq!(dropped(&h, "unconfigured"), 0.0);
}

/// A crashed session task of an interface-only neighbor goes down like any
/// session that falls to Idle: discovery hears that the binding's session
/// failed, and the port no longer counts it as established.
/// Red proof: replacing the crashed primary without noting the idle session
/// reports nothing.
#[tokio::test]
async fn a_crashed_session_task_reports_the_binding_down_to_discovery() {
    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    let key = swp1_key(2);
    h.mgr
        .note_unnumbered_session_state(&key, SessionState::OpenConfirm, SessionState::Established);
    h.drain();

    let crash = super::session_crash::install_crashing_primary(&mut h.mgr, &key);
    super::session_crash::crash_primary(&mut h.mgr, crash).await;

    assert_eq!(h.drain(), [Command::SessionFailed("swp1".into())]);
}

struct GtsmActorFixture {
    mgr: PeerManager,
    tx: mpsc::Sender<PeerManagerCommand>,
    rib_rx: mpsc::Receiver<RibUpdate>,
    readiness_tx: mpsc::Sender<PeerManagerReadinessQuery>,
    send_event: Box<dyn FnMut(DiscoveryEvent) + Send>,
    links_tx: watch::Sender<Arc<LinkSnapshot>>,
    _commands: mpsc::UnboundedReceiver<Command>,
}

fn gtsm_actor_fixture() -> GtsmActorFixture {
    let (tx, rx) = mpsc::channel(16);
    let (rib_tx, rib_rx) = mpsc::channel(64);
    let (readiness_tx, readiness_rx) = mpsc::channel(4);
    let config: crate::config::Config = toml::from_str(
        "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n\
         [global.telemetry]\nlog_format = \"json\"\n\
         [[neighbors]]\ninterface = \"swp1\"\nremote_asn = \"external\"\n\
         families = [\"ipv6_unicast\"]\nttl_security = true\n",
    )
    .unwrap();
    let mut mgr = PeerManager::new(
        rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    );
    mgr.current_config = config;
    let (links_tx, links_rx) = watch::channel(snapshot(true, &[("swp1", 7, true)]));
    let (discovery, commands) = RaDiscovery::recording();
    let (events_tx, events_rx) = crate::ra_discovery::event_channel();
    let mgr = mgr
        .with_readiness_queries(readiness_rx)
        .with_link_failover(links_rx)
        .with_unnumbered(Unnumbered::new(discovery, events_rx));
    GtsmActorFixture {
        mgr,
        tx,
        rib_rx,
        readiness_tx,
        send_event: Box::new(move |event| events_tx.send(event)),
        links_tx,
        _commands: commands,
    }
}

async fn wait_for_swp1_bound(tx: &mpsc::Sender<PeerManagerCommand>, expected: Ipv6Addr) {
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let (list_tx, list_rx) = oneshot::channel();
            tx.send(PeerManagerCommand::ListPeers { reply: list_tx })
                .await
                .expect("send ListPeers");
            let peers = list_rx.await.expect("list peers");
            if peers.iter().any(|peer| {
                peer.address == IpAddr::V6(expected) && peer.interface.as_deref() == Some("swp1")
            }) {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("swp1 bound on async listener");
}

struct ListenerAcceptTracker {
    accepted: Arc<std::sync::atomic::AtomicUsize>,
    notify: Arc<tokio::sync::Notify>,
}

impl ListenerAcceptTracker {
    fn new() -> (
        Self,
        Arc<std::sync::atomic::AtomicUsize>,
        Arc<tokio::sync::Notify>,
    ) {
        let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let notify = Arc::new(tokio::sync::Notify::new());
        (
            Self {
                accepted: Arc::clone(&accepted),
                notify: Arc::clone(&notify),
            },
            accepted,
            notify,
        )
    }
}

struct MessageMatches(&'static str, bool);

impl tracing::field::Visit for MessageMatches {
    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        if field.name() == "message" && value == self.0 {
            self.1 = true;
        }
    }

    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" && format!("{value:?}") == self.0 {
            self.1 = true;
        }
    }
}

impl tracing::Subscriber for ListenerAcceptTracker {
    fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        let mut visitor = MessageMatches("inbound TCP connection", false);
        event.record(&mut visitor);
        if visitor.1 {
            self.accepted
                .fetch_add(1, std::sync::atomic::Ordering::Release);
            self.notify.notify_waiters();
        }
    }

    fn enter(&self, _span: &tracing::span::Id) {}

    fn exit(&self, _span: &tracing::span::Id) {}
}

async fn wait_for_listener_accepts(
    accepted: &std::sync::atomic::AtomicUsize,
    notify: &tokio::sync::Notify,
    target: usize,
) {
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let notified = notify.notified();
            if accepted.load(std::sync::atomic::Ordering::Acquire) >= target {
                return;
            }
            notified.await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "timed out waiting for listener accept #{target} (saw {})",
            accepted.load(std::sync::atomic::Ordering::Acquire)
        )
    });
}

async fn drain_expected_inbound(
    peer_mgr_rx: &mut mpsc::Receiver<PeerManagerCommand>,
    expected: &[(&str, SocketAddr)],
) {
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(2), peer_mgr_rx.recv())
            .await
            .expect("receive filler command"),
        Some(PeerManagerCommand::ListPeers { .. })
    ));
    for &(label, expected_addr) in expected {
        match tokio::time::timeout(Duration::from_secs(2), peer_mgr_rx.recv())
            .await
            .unwrap_or_else(|_| panic!("timed out draining {label}"))
        {
            Some(PeerManagerCommand::AcceptInbound { peer_addr, .. }) => {
                assert_eq!(
                    peer_addr, expected_addr,
                    "drained connection mismatch for {label}"
                );
            }
            Some(_) => panic!("expected AcceptInbound for {label}, got another command"),
            None => panic!("expected AcceptInbound for {label}, channel closed"),
        }
    }
}

/// Steady-state channel cycle probe (`PeerManager <-> BgpListener <->
/// bgp_forwarder`): with `peer_mgr_tx` full, the forwarder parked on
/// `peer_mgr_tx.send().await`, `accept_tx` full, and an additional accepted
/// connection parked in `BgpListener`'s `pending_conn`, a live GTSM selector
/// update driven through `PeerManager::run()` still completes immediately
/// because `BgpListener::run_loop` serves `rotation_rx` ahead of `accept_tx`
/// backpressure (`#4316`) and `PeerManager` dispatches GTSM off-actor.
#[tokio::test]
async fn steady_state_listener_gtsm_update_completes_under_full_accept_and_forwarder_channels() {
    let (accept_tx, mut accept_rx) = mpsc::channel(1);
    let listener = rustbgpd_transport::BgpListener::bind(
        SocketAddr::from((Ipv6Addr::LOCALHOST, 0)),
        accept_tx.clone(),
    )
    .await
    .expect("bind loopback IPv6 listener");
    let addr = listener.local_addr().expect("listener local addr");
    let control = listener.tcp_ao_rotation_handle();
    let (tracker, accepted_count, accepted_notify) = ListenerAcceptTracker::new();
    let _guard = crate::test_support::capture_logs(tracker);
    let listener_task = tokio::spawn(listener.run());

    let (peer_mgr_tx, mut peer_mgr_rx) = mpsc::channel::<PeerManagerCommand>(1);
    let (fill_reply, _fill_rx) = oneshot::channel();
    peer_mgr_tx
        .try_send(PeerManagerCommand::ListPeers { reply: fill_reply })
        .expect("fill peer_mgr_tx");
    let (forwarder_parked_tx, forwarder_parked_rx) = oneshot::channel();
    let forwarder_tx = peer_mgr_tx.clone();
    let forwarder_task = tokio::spawn(async move {
        let mut parked_tx = Some(forwarder_parked_tx);
        while let Some(conn) = accept_rx.recv().await {
            if let Some(tx) = parked_tx.take() {
                let _ = tx.send(());
            }
            let _ = forwarder_tx
                .send(PeerManagerCommand::AcceptInbound {
                    stream: conn.stream,
                    peer_addr: conn.peer_addr,
                    tcp_ao_info: conn.tcp_ao_info,
                    tcp_ao_generation: conn.tcp_ao_generation,
                    vrf: None,
                })
                .await;
        }
    });

    // c1 blocks the forwarder on `peer_mgr_tx`; c2 fills `accept_tx` (cap 1);
    // c3 is accepted by `BgpListener` while `accept_tx` is already full and
    // must wait in `pending_conn` until the pipeline drains.
    let c1 = TcpStream::connect(addr).await.expect("connect c1");
    let c1_addr = c1.local_addr().expect("c1 local addr");
    forwarder_parked_rx.await.expect("forwarder parked on c1");
    wait_for_listener_accepts(&accepted_count, &accepted_notify, 1).await;

    let c2 = TcpStream::connect(addr).await.expect("connect c2");
    let c2_addr = c2.local_addr().expect("c2 local addr");
    wait_for_listener_accepts(&accepted_count, &accepted_notify, 2).await;
    tokio::time::timeout(Duration::from_secs(2), async {
        while accept_tx.capacity() > 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("c2 must fill accept_tx");

    let c3 = TcpStream::connect(addr).await.expect("connect c3");
    let c3_addr = c3.local_addr().expect("c3 local addr");
    wait_for_listener_accepts(&accepted_count, &accepted_notify, 3).await;
    assert_eq!(accept_tx.capacity(), 0, "accept_tx must remain full");

    let mut f = gtsm_actor_fixture();
    f.mgr = f.mgr.with_listener_gtsm(Some(control));
    let mgr_task = tokio::spawn(f.mgr.run());

    (f.send_event)(DiscoveryEvent::BindingChanged {
        port: 1,
        interface: "swp1".into(),
        previous: None,
        current: Some(endpoint(2, 7)),
    });
    wait_for_swp1_bound(&f.tx, ll(2)).await;
    assert_eq!(
        accept_tx.capacity(),
        0,
        "accept_tx must stay full across the GTSM update"
    );
    let mut probe = [0u8; 1];
    assert_eq!(
        c3.try_read(&mut probe)
            .expect_err("c3 must stay open while waiting")
            .kind(),
        std::io::ErrorKind::WouldBlock,
        "c3 must still be parked in pending_conn, not dropped"
    );

    // Drain the blocked pipeline and prove c3 was waiting in `pending_conn`
    // and is delivered only after c1 and c2 vacate `accept_tx`.
    drain_expected_inbound(
        &mut peer_mgr_rx,
        &[("c1", c1_addr), ("c2", c2_addr), ("c3", c3_addr)],
    )
    .await;

    let _ = f.tx.send(PeerManagerCommand::Shutdown).await;
    let _ = tokio::time::timeout(Duration::from_secs(2), mgr_task).await;
    drop((c1, c2, c3));
    forwarder_task.abort();
    listener_task.abort();
}

fn observed_listener_gtsm_update(
    control: rustbgpd_transport::TcpAoListenerHandle,
) -> (
    LearnedGtsmUpdate,
    mpsc::UnboundedReceiver<ListenerGtsmRequest>,
) {
    let (dispatched_tx, dispatched_rx) = mpsc::unbounded_channel();
    let update: LearnedGtsmUpdate = Arc::new(move |request| {
        let control = control.clone();
        let dispatched_tx = dispatched_tx.clone();
        Box::pin(async move {
            use rustbgpd_transport::listener::ReloadDispatch;
            let _ = dispatched_tx.send(request.clone());
            let dispatch = match request {
                ListenerGtsmRequest::Selector {
                    interface,
                    selector,
                } => control.set_learned_ttl_security(interface, selector).await,
                ListenerGtsmRequest::RaiseOutboundV6 => control.raise_gtsm_outbound_v6().await,
            };
            match dispatch {
                ReloadDispatch::Replied(Ok(())) => LearnedGtsmOutcome::Applied,
                ReloadDispatch::Replied(Err(error)) | ReloadDispatch::NotAccepted(error) => {
                    LearnedGtsmOutcome::Failed(error.to_string())
                }
                ReloadDispatch::AcknowledgementLost => LearnedGtsmOutcome::Unconfirmed,
            }
        })
    });
    (update, dispatched_rx)
}

/// Deterministic bare-wait proof: while a listener GTSM update has not replied
/// yet (unstarted `BgpListener`), `set_learned_gtsm`, `raise_gtsm_outbound_v6`,
/// and `remove_stale_gtsm_selectors` must defer off-actor without blocking
/// `PeerManager` or starving `/readyz` for the 5 s listener control timeout.
/// Also pins that the peer does NOT bind before the listener confirms the
/// selector.
#[tokio::test(start_paused = true)]
async fn gtsm_listener_update_does_not_starve_readiness() {
    let (accept_tx, _accept_rx) = mpsc::channel(1);
    let listener = rustbgpd_transport::BgpListener::bind(
        SocketAddr::from((Ipv6Addr::LOCALHOST, 0)),
        accept_tx,
    )
    .await
    .expect("bind loopback IPv6 listener");
    let control = listener.tcp_ao_rotation_handle();
    let _hold_listener = listener;
    let (update, mut dispatched_rx) = observed_listener_gtsm_update(control);

    let mut f = gtsm_actor_fixture();
    f.mgr = f.mgr.with_gtsm_update(update);
    let mgr_task = tokio::spawn(f.mgr.run());

    (f.send_event)(DiscoveryEvent::BindingChanged {
        port: 1,
        interface: "swp1".into(),
        previous: None,
        current: Some(endpoint(2, 7)),
    });
    let dispatched = tokio::time::timeout(Duration::from_secs(2), dispatched_rx.recv())
        .await
        .expect("selector update dispatched")
        .expect("dispatch channel open");
    assert!(
        matches!(
            dispatched,
            ListenerGtsmRequest::Selector {
                selector: Some(_),
                ..
            }
        ),
        "expected selector install dispatch, got {dispatched:?}"
    );

    let (ready_reply_tx, ready_reply_rx) = oneshot::channel();
    f.readiness_tx
        .try_send(PeerManagerReadinessQuery::Ping {
            reply: ready_reply_tx,
        })
        .expect("queue readiness probe");
    tokio::time::timeout(Duration::from_millis(50), ready_reply_rx)
        .await
        .expect(
            "readiness probe must be answered within 50 ms while listener GTSM update is pending",
        )
        .expect("readiness probe ok");

    // Security invariant: the peer must not be bound before the listener
    // confirms the GTSM selector.
    let (list_tx, list_rx) = oneshot::channel();
    f.tx.send(PeerManagerCommand::ListPeers { reply: list_tx })
        .await
        .expect("send ListPeers");
    let peers = list_rx.await.expect("list peers");
    assert!(
        peers.iter().all(|peer| peer.address != IpAddr::V6(ll(2))),
        "GTSM peer must remain unbound until listener confirms selector"
    );

    let _ = f.tx.send(PeerManagerCommand::Shutdown).await;
    let _ = tokio::time::timeout(Duration::from_secs(2), mgr_task).await;
}

/// Async listener rebind ordering proof: when a bound GTSM neighbor's learned
/// address changes while `BgpListener::run()` is running on another task, the
/// old selector removal completes strictly before the new selector install,
/// and the neighbor rebinds cleanly without blocking the actor.
#[tokio::test]
async fn async_listener_rebind_orders_gtsm_selector_removal_before_replacement() {
    let (accept_tx, _accept_rx) = mpsc::channel(4);
    let listener = rustbgpd_transport::BgpListener::bind(
        SocketAddr::from((Ipv6Addr::LOCALHOST, 0)),
        accept_tx,
    )
    .await
    .expect("bind loopback IPv6 listener");
    let control = listener.tcp_ao_rotation_handle();
    let listener_task = tokio::spawn(listener.run());

    let log: Arc<std::sync::Mutex<Vec<ListenerGtsmRequest>>> = Arc::default();
    let observed = Arc::clone(&log);
    let update: LearnedGtsmUpdate = Arc::new(move |request| {
        observed.lock().unwrap().push(request.clone());
        let control = control.clone();
        Box::pin(async move {
            use rustbgpd_transport::listener::ReloadDispatch;
            let dispatch = match request {
                ListenerGtsmRequest::Selector {
                    interface,
                    selector,
                } => control.set_learned_ttl_security(interface, selector).await,
                ListenerGtsmRequest::RaiseOutboundV6 => control.raise_gtsm_outbound_v6().await,
            };
            match dispatch {
                ReloadDispatch::Replied(Ok(())) => LearnedGtsmOutcome::Applied,
                ReloadDispatch::Replied(Err(error)) | ReloadDispatch::NotAccepted(error) => {
                    LearnedGtsmOutcome::Failed(error.to_string())
                }
                ReloadDispatch::AcknowledgementLost => LearnedGtsmOutcome::Unconfirmed,
            }
        })
    });

    let mut f = gtsm_actor_fixture();
    f.mgr = f.mgr.with_gtsm_update(update);
    let mgr_task = tokio::spawn(f.mgr.run());

    (f.send_event)(DiscoveryEvent::BindingChanged {
        port: 1,
        interface: "swp1".into(),
        previous: None,
        current: Some(endpoint(2, 7)),
    });
    wait_for_swp1_bound(&f.tx, ll(2)).await;

    (f.send_event)(DiscoveryEvent::BindingChanged {
        port: 1,
        interface: "swp1".into(),
        previous: Some(endpoint(2, 7)),
        current: Some(endpoint(3, 7)),
    });
    wait_for_swp1_bound(&f.tx, ll(3)).await;

    let requests: Vec<Option<Ipv6Addr>> = log
        .lock()
        .unwrap()
        .iter()
        .filter_map(|req| match req {
            ListenerGtsmRequest::Selector { selector, .. } => Some(selector.map(|sel| sel.address)),
            ListenerGtsmRequest::RaiseOutboundV6 => None,
        })
        .collect();
    assert_eq!(
        requests,
        vec![Some(ll(2)), None, Some(ll(3))],
        "rebind must remove the old selector strictly before installing the replacement"
    );

    let _ = f.tx.send(PeerManagerCommand::Shutdown).await;
    let _ = tokio::time::timeout(Duration::from_secs(2), mgr_task).await;
    listener_task.abort();
}

/// Deterministic startup-cycle proof (`main.rs` binds `BgpListener`, spawns
/// `PeerManager::run()` with `with_listener_gtsm` and `with_unnumbered`, then
/// awaits `AddConfiguredPeers` before spawning `listener.run()`): an RA
/// arriving for a GTSM interface-only neighbor before `AddConfiguredPeers`
/// returns must not deadlock startup for the 5 s listener control timeout.
#[tokio::test(start_paused = true)]
async fn startup_ra_for_gtsm_neighbor_does_not_deadlock_add_configured_peers_before_listener_starts()
 {
    let (accept_tx, _accept_rx) = mpsc::channel(1);
    let listener = rustbgpd_transport::BgpListener::bind(
        SocketAddr::from((Ipv6Addr::LOCALHOST, 0)),
        accept_tx,
    )
    .await
    .expect("bind loopback IPv6 listener");
    let control = listener.tcp_ao_rotation_handle();
    let (update, mut dispatched_rx) = observed_listener_gtsm_update(control);
    let (settled_tx, mut settled_rx) = mpsc::unbounded_channel();

    let mut f = gtsm_actor_fixture();
    f.mgr = f
        .mgr
        .with_gtsm_update(update)
        .with_gtsm_settled_notifier(settled_tx);
    let mut rib_rx = f.rib_rx;
    let rib_task = tokio::spawn(async move {
        while let Some(update) = rib_rx.recv().await {
            if let RibUpdate::PublishDampeningOwners { reply, .. } = update {
                let _ = reply.send(Ok(()));
            }
        }
    });

    (f.send_event)(DiscoveryEvent::BindingChanged {
        port: 1,
        interface: "swp1".into(),
        previous: None,
        current: Some(endpoint(2, 7)),
    });

    let mgr_task = tokio::spawn(f.mgr.run());
    let dispatched = tokio::time::timeout(Duration::from_secs(2), dispatched_rx.recv())
        .await
        .expect("selector update dispatched before AddConfiguredPeers")
        .expect("dispatch channel open");
    assert!(
        matches!(
            dispatched,
            ListenerGtsmRequest::Selector {
                selector: Some(_),
                ..
            }
        ),
        "expected selector install dispatch, got {dispatched:?}"
    );

    let static_peer = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
    let (reply_tx, reply_rx) = oneshot::channel();
    f.tx.send(PeerManagerCommand::AddConfiguredPeers {
        configs: vec![make_config(static_peer, 65002)],
        reply: reply_tx,
    })
    .await
    .expect("send AddConfiguredPeers");

    let add_result = tokio::time::timeout(Duration::from_millis(200), reply_rx)
        .await
        .expect("AddConfiguredPeers must not deadlock waiting for unstarted listener");
    add_result
        .expect("AddConfiguredPeers reply channel open")
        .expect("AddConfiguredPeers succeeded");

    let (list_tx, list_rx) = oneshot::channel();
    f.tx.send(PeerManagerCommand::ListPeers { reply: list_tx })
        .await
        .expect("send ListPeers after AddConfiguredPeers");
    let peers = list_rx.await.expect("list peers");
    assert!(
        peers.iter().any(|peer| peer.address == static_peer),
        "startup static peer must be registered while GTSM selector is pending"
    );
    assert!(
        peers.iter().all(|peer| peer.address != IpAddr::V6(ll(2))),
        "GTSM peer must remain unbound until listener starts"
    );

    let (ready_tx, ready_rx) = oneshot::channel();
    f.readiness_tx
        .send(PeerManagerReadinessQuery::Ping { reply: ready_tx })
        .await
        .expect("send readiness");
    tokio::time::timeout(Duration::from_millis(100), ready_rx)
        .await
        .expect("readiness answered")
        .expect("readiness ok");

    // Once `main.rs` spawns `listener.run()`, the deferred GTSM binding settles.
    let listener_task = tokio::spawn(listener.run());
    let (_, outcome) = tokio::time::timeout(Duration::from_secs(2), settled_rx.recv())
        .await
        .expect("deferred selector update settled on actor once listener started")
        .expect("settled channel open");
    assert_eq!(outcome, LearnedGtsmOutcome::Applied);
    wait_for_swp1_bound(&f.tx, ll(2)).await;

    let _ = f.tx.send(PeerManagerCommand::Shutdown).await;
    let _ = tokio::time::timeout(Duration::from_secs(2), mgr_task).await;
    listener_task.abort();
    rib_task.abort();
}

/// Deleting multiple GTSM interface-only neighbors while the listener is not
/// answering must dispatch all stale-selector removals off-actor without
/// blocking for `N * 5 s` or starving `/readyz`, and must settle once the
/// listener runs.
#[tokio::test(start_paused = true)]
async fn deleting_multiple_gtsm_neighbors_with_unstarted_listener_does_not_block_actor() {
    let (accept_tx, _accept_rx) = mpsc::channel(1);
    let listener = rustbgpd_transport::BgpListener::bind(
        SocketAddr::from((Ipv6Addr::LOCALHOST, 0)),
        accept_tx,
    )
    .await
    .expect("bind loopback IPv6 listener");
    let control = listener.tcp_ao_rotation_handle();

    let (readiness_tx, readiness_rx) = mpsc::channel(4);
    let mut h = harness_with(
        &["swp1", "swp2", "swp3"],
        &[("swp1", 7, true), ("swp2", 8, true), ("swp3", 9, true)],
        "ttl_security = true\n",
        "",
        None,
    );
    // Start with immediately-ready stub so all three selectors are installed,
    // then switch to the unstarted real listener before deleting all three.
    h.mgr = h
        .mgr
        .with_gtsm_update(Arc::new(|_| {
            Box::pin(async { LearnedGtsmOutcome::Applied })
        }))
        .with_readiness_queries(readiness_rx);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    h.bind("swp2", Some(endpoint(3, 8))).await;
    h.bind("swp3", Some(endpoint(4, 9))).await;
    h.mgr = h.mgr.with_listener_gtsm(Some(control));

    // Delete all three neighbors while `BgpListener::run()` has not started:
    // previously this stalled for 3 * 5 s = 15 s bare on the actor.
    let started = tokio::time::Instant::now();
    h.reload(config_with("")).await;
    assert!(
        started.elapsed() < Duration::from_millis(50),
        "stale GTSM selector cleanup must not block the actor (elapsed {:?})",
        started.elapsed()
    );
    let _hold_readiness = readiness_tx;
    let _hold_listener = listener;
}

/// Regression: an interface-only GTSM neighbor learned solely from an inbound
/// connection (no RA, `desired == None`) must bind on the retry connection
/// once the off-actor listener selector install completes — reconciling with
/// `desired == None` must not immediately delete the just-confirmed selector.
#[tokio::test]
async fn inbound_only_gtsm_neighbor_binds_on_second_connection_after_async_selector_install() {
    let (accept_tx, _accept_rx) = mpsc::channel(4);
    let listener = rustbgpd_transport::BgpListener::bind(
        SocketAddr::from((Ipv6Addr::LOCALHOST, 0)),
        accept_tx,
    )
    .await
    .expect("bind loopback IPv6 listener");
    let control = listener.tcp_ao_rotation_handle();
    let listener_task = tokio::spawn(listener.run());

    let (update, _dispatched_rx) = observed_listener_gtsm_update(control);
    let (settled_tx, mut settled_rx) = mpsc::unbounded_channel();

    let mut f = gtsm_actor_fixture();
    f.mgr = f
        .mgr
        .with_gtsm_update(update)
        .with_gtsm_settled_notifier(settled_tx);
    let mgr_task = tokio::spawn(f.mgr.run());

    let send_inbound = |tx: mpsc::Sender<PeerManagerCommand>| async move {
        let srv = tokio::net::TcpListener::bind((Ipv6Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr = srv.local_addr().unwrap();
        let (client, accepted) = tokio::join!(TcpStream::connect(addr), srv.accept());
        let (client_stream, server) = (client.unwrap(), accepted.unwrap().0);
        let source = SocketAddr::V6(std::net::SocketAddrV6::new(ll(2), 50179, 0, 7));
        tx.send(PeerManagerCommand::AcceptInbound {
            stream: server,
            peer_addr: source,
            tcp_ao_info: None,
            tcp_ao_generation: None,
            vrf: None,
        })
        .await
        .expect("send AcceptInbound");
        client_stream
    };

    // First inbound connection triggers off-actor selector install (no RA).
    // Wait until `finish_gtsm_completion` settles the result on the actor;
    // the run loop runs `reconcile_unnumbered()` (with `bound == None,
    // desired == None`) before serving the next command.
    let _c1 = send_inbound(f.tx.clone()).await;
    let (req, outcome) = tokio::time::timeout(Duration::from_secs(2), settled_rx.recv())
        .await
        .expect("selector install settled on actor")
        .expect("settled event");
    assert!(
        matches!(
            req,
            ListenerGtsmRequest::Selector {
                selector: Some(_),
                ..
            }
        ),
        "expected selector install, got {req:?}"
    );
    assert_eq!(outcome, LearnedGtsmOutcome::Applied);

    // Confirm the post-settlement reconcile left `swp1` unbound without
    // clearing its confirmed selector.
    let (list_tx, list_rx) = oneshot::channel();
    f.tx.send(PeerManagerCommand::ListPeers { reply: list_tx })
        .await
        .expect("post-settlement ListPeers");
    assert!(
        list_rx
            .await
            .expect("list peers")
            .iter()
            .all(|peer| peer.address != IpAddr::V6(ll(2))),
        "no peer bound yet before second inbound connection"
    );

    // Second inbound connection must find the confirmed selector and bind.
    let _c2 = send_inbound(f.tx.clone()).await;
    wait_for_swp1_bound(&f.tx, ll(2)).await;

    let _ = f.tx.send(PeerManagerCommand::Shutdown).await;
    let _ = tokio::time::timeout(Duration::from_secs(2), mgr_task).await;
    listener_task.abort();
}

/// Regression: if a spawned off-actor GTSM update task panics, its slot must
/// settle into the normal retry path (`Unconfirmed`) instead of remaining in
/// `gtsm_in_flight` forever.
#[tokio::test(start_paused = true)]
async fn panicking_gtsm_update_clears_slot_and_retries() {
    let attempts = Arc::new(AtomicU32::new(0));
    let (dispatched_tx, mut dispatched_rx) = mpsc::unbounded_channel();
    let update: LearnedGtsmUpdate = {
        let attempts = Arc::clone(&attempts);
        Arc::new(move |request| {
            let ListenerGtsmRequest::Selector { .. } = request else {
                return Box::pin(async { LearnedGtsmOutcome::Applied });
            };
            let attempt = attempts.fetch_add(1, Ordering::SeqCst);
            let dispatched_tx = dispatched_tx.clone();
            Box::pin(async move {
                // Yield once so `dispatch_gtsm_request` spawns this future
                // off-actor into `gtsm_in_flight`.
                tokio::task::yield_now().await;
                let _ = dispatched_tx.send(attempt);
                assert!(attempt > 0, "injected panic in spawned GTSM update task");
                LearnedGtsmOutcome::Applied
            })
        })
    };

    let mut f = gtsm_actor_fixture();
    f.mgr = f.mgr.with_gtsm_update(update);
    let mgr_task = tokio::spawn(f.mgr.run());

    (f.send_event)(DiscoveryEvent::BindingChanged {
        port: 1,
        interface: "swp1".into(),
        previous: None,
        current: Some(endpoint(2, 7)),
    });

    let first = tokio::time::timeout(Duration::from_secs(2), dispatched_rx.recv())
        .await
        .expect("first off-actor attempt dispatched")
        .expect("dispatch channel open");
    assert_eq!(first, 0);

    // Paused time auto-advances past `RECONCILE_RETRY` (1 s): without the
    // completion drop guard the slot stays stuck in `gtsm_in_flight` and no
    // retry runs.
    let second = tokio::time::timeout(Duration::from_secs(3), dispatched_rx.recv())
        .await
        .expect("retry attempt dispatched after panic settled slot")
        .expect("dispatch channel open");
    assert_eq!(second, 1);

    wait_for_swp1_bound(&f.tx, ll(2)).await;
    assert_eq!(attempts.load(Ordering::SeqCst), 2);

    let _ = f.tx.send(PeerManagerCommand::Shutdown).await;
    let _ = tokio::time::timeout(Duration::from_secs(2), mgr_task).await;
}

/// Regression: if an unbound GTSM port with a confirmed inbound selector is
/// recreated as Up -> Up with a new ifindex, reconciliation must clear the
/// old-ifindex selector so a recycled index cannot apply GTSM to an unrelated
/// peer.
#[tokio::test]
async fn unbound_recreated_interface_clears_stale_gtsm_selector() {
    let (accept_tx, _accept_rx) = mpsc::channel(4);
    let listener = rustbgpd_transport::BgpListener::bind(
        SocketAddr::from((Ipv6Addr::LOCALHOST, 0)),
        accept_tx,
    )
    .await
    .expect("bind loopback IPv6 listener");
    let control = listener.tcp_ao_rotation_handle();
    let listener_task = tokio::spawn(listener.run());

    let (update, _dispatched_rx) = observed_listener_gtsm_update(control);
    let (settled_tx, mut settled_rx) = mpsc::unbounded_channel();

    let mut f = gtsm_actor_fixture();
    f.mgr = f
        .mgr
        .with_gtsm_update(update)
        .with_gtsm_settled_notifier(settled_tx);
    let mgr_task = tokio::spawn(f.mgr.run());

    let srv = tokio::net::TcpListener::bind((Ipv6Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let addr = srv.local_addr().unwrap();
    let (client, accepted) = tokio::join!(TcpStream::connect(addr), srv.accept());
    let (_client_stream, server) = (client.unwrap(), accepted.unwrap().0);
    f.tx.send(PeerManagerCommand::AcceptInbound {
        stream: server,
        peer_addr: SocketAddr::V6(std::net::SocketAddrV6::new(ll(2), 50179, 0, 7)),
        tcp_ao_info: None,
        tcp_ao_generation: None,
        vrf: None,
    })
    .await
    .expect("send AcceptInbound");

    let (req, outcome) = tokio::time::timeout(Duration::from_secs(2), settled_rx.recv())
        .await
        .expect("selector install settled on actor")
        .expect("settled event");
    assert!(matches!(
        req,
        ListenerGtsmRequest::Selector {
            selector: Some(sel),
            ..
        } if sel.ifindex == 7
    ));
    assert_eq!(outcome, LearnedGtsmOutcome::Applied);

    // Recreate `swp1` directly as Up on a new ifindex (9) with no Down edge.
    f.links_tx
        .send(snapshot(true, &[("swp1", 9, true)]))
        .expect("publish recreated link snapshot");

    let (cleared_req, cleared_outcome) =
        tokio::time::timeout(Duration::from_secs(2), settled_rx.recv())
            .await
            .expect("stale selector cleared after Up -> Up recreation")
            .expect("settled event");
    assert_eq!(
        cleared_req,
        ListenerGtsmRequest::Selector {
            interface: "swp1".into(),
            selector: None,
        }
    );
    assert_eq!(cleared_outcome, LearnedGtsmOutcome::Applied);

    let _ = f.tx.send(PeerManagerCommand::Shutdown).await;
    let _ = tokio::time::timeout(Duration::from_secs(2), mgr_task).await;
    listener_task.abort();
}

/// After a failed live undo the gates stay as installed until fail-stop. An
/// inbound connection that binds another port must not reinstall the set.
#[tokio::test]
async fn a_fenced_manager_binds_no_inbound_neighbor() {
    let mut h = harness_with(
        &["swp1", "swp2"],
        &[("swp1", 7, true), ("swp2", 8, true)],
        "conditional_advertisements = [\"backup\"]\n",
        CONDITIONAL,
        None,
    );
    let _installed = conditional_rib(&mut h, Arc::default()).await;
    h.bind("swp1", Some(endpoint(2, 7))).await;
    let mut candidate = h.mgr.current_config.clone();
    for gate in candidate.policy.conditional_advertisements.values_mut() {
        gate.condition_prefixes[0].prefix = "198.18.0.0/15".into();
    }
    let token = h
        .mgr
        .stage_transaction_config(candidate, crate::peer_manager::TransactionConfigScope::Full)
        .await
        .unwrap();
    let paired = h.mgr.conditional_advertisements.clone();
    assert!(paired.definitions.iter().any(|d| d.retiring));
    h.mgr
        .restore_transaction_config(token.after_live_restore(false))
        .await
        .unwrap();
    assert!(h.mgr.conditional_reconcile_fenced);
    let _client = inbound(&mut h, 9, 8).await;
    assert_eq!(h.peers_at(ll(9)), []);
    assert_eq!(h.mgr.conditional_advertisements, paired);
}

/// Two edits that both land while the BFD actor has not confirmed the retired
/// session count like two edits of any other unbound neighbor.
#[tokio::test(start_paused = true)]
async fn admin_down_set_again_during_bfd_cleanup_stays_down() {
    for stalled in [false, true] {
        let (mut h, bfd) = bfd_harness(&["swp1"], &[("swp1", 7, true)], true);
        let up = h.mgr.current_config.clone();
        let mut down = up.clone();
        let mut neighbor = down.neighbors.interface_only_on("swp1").unwrap().clone();
        neighbor.admin_down = Some(true);
        down.neighbors.set_interface_only("swp1", Some(neighbor));
        h.reload(down.clone()).await;
        h.bind("swp1", Some(endpoint(2, 7))).await;
        h.mgr.enable_peer(swp1_key(2)).await.unwrap();
        bfd.unanswered.store(stalled, Ordering::SeqCst);
        h.links_changed(snapshot(true, &[("swp1", 7, false)]));
        h.reconcile().await;
        for edit in [&up, &down] {
            bfd.unanswered.store(stalled, Ordering::SeqCst);
            h.reload(edit.clone()).await;
        }
        bfd.unanswered.store(false, Ordering::SeqCst);
        if let Some(retry) = h.mgr.unnumbered_retry_at() {
            tokio::time::sleep_until(retry).await;
            h.mgr.unnumbered_retry_due();
        }
        h.links_changed(snapshot(true, &[("swp1", 7, true)]));
        h.bind("swp1", Some(endpoint(3, 7))).await;
        let enabled = h.mgr.peers[&swp1_key(3)].enabled;
        assert!(!enabled, "configured down, stalled {stalled}");
    }
}

#[tokio::test]
async fn the_running_interface_only_set_is_published_on_every_port_change() {
    let mut h = harness(&[], &[("swp1", 7, true)]);
    let (running, rx) = watch::channel(Arc::new(Vec::new()));
    h.mgr = h.mgr.with_running_interface_only(running);
    h.reload(config_with(&port_stanza("swp1", ""))).await;
    assert_eq!(
        rx.borrow().as_slice(),
        h.mgr.current_config.neighbors.interface_only()
    );
    assert_eq!(rx.borrow()[0].hold_time, None);
    h.reload(config_with(&port_stanza("swp1", "hold_time = 45\n")))
        .await;
    assert_eq!(
        rx.borrow().as_slice(),
        h.mgr.current_config.neighbors.interface_only()
    );
    assert_eq!(rx.borrow()[0].hold_time, Some(45));
    h.reload(config_with("")).await;
    assert!(rx.borrow().is_empty(), "removal publishes an empty set");
}

#[tokio::test]
async fn adding_an_interface_only_neighbor_to_a_gtsm_group_asks_for_a_restart() {
    use rustbgpd_api::peer_types::{PeerLifecycleError, RemoteAsnMode};
    let mut h = harness(&[], &[("swp1", 7, true)]);
    h.reload(config_with("[peer_groups.gtsm]\nttl_security = true\n"))
        .await;
    let mut with_gtsm = interface_only_create("swp1", RemoteAsnMode::External);
    with_gtsm.peer_group = Some("gtsm".into());
    let before = h.mgr.current_config.clone();
    let error = h.mgr.add_interface_only_neighbor(with_gtsm).unwrap_err();
    assert!(
        matches!(&error, PeerLifecycleError::RestartRequired(message) if message.contains("interface-only neighbor on swp1")
            && message.contains("ttl_security")),
        "{error:?}"
    );
    assert_eq!(h.mgr.current_config, before, "nothing changed");
}

type PendingGtsmRequests =
    mpsc::UnboundedReceiver<(ListenerGtsmRequest, oneshot::Sender<LearnedGtsmOutcome>)>;

/// A GTSM neighbor whose listener updates stay pending until the test answers.
fn pending_gtsm_harness() -> (Harness, PendingGtsmRequests) {
    let (requests_tx, requests_rx) = mpsc::unbounded_channel();
    let update: LearnedGtsmUpdate = Arc::new(move |request| {
        let requests_tx = requests_tx.clone();
        Box::pin(async move {
            let (outcome_tx, outcome_rx) = oneshot::channel();
            let _ = requests_tx.send((request, outcome_tx));
            outcome_rx.await.unwrap_or(LearnedGtsmOutcome::Unconfirmed)
        })
    });
    let h = harness_with(
        &["swp1"],
        &[("swp1", 7, true)],
        "ttl_security = true\n",
        "",
        Some(update),
    );
    (h, requests_rx)
}

fn gtsm_request(
    requests: &mut PendingGtsmRequests,
) -> (ListenerGtsmRequest, oneshot::Sender<LearnedGtsmOutcome>) {
    requests.try_recv().expect("listener update dispatched")
}

async fn settle_gtsm_completion(
    h: &mut Harness,
    outcome: LearnedGtsmOutcome,
    sender: oneshot::Sender<LearnedGtsmOutcome>,
) {
    sender.send(outcome).unwrap();
    let completion = PeerManager::receive_gtsm_completion(&mut h.mgr.unnumbered_runtime).await;
    h.mgr.finish_gtsm_completion(completion);
}

#[tokio::test]
async fn gtsm_outbound_raise_failure_and_unconfirmed_retry_until_applied() {
    let (mut h, mut requests) = pending_gtsm_harness();
    let config = h.mgr.current_config.clone();
    h.reload(config).await;
    let (request, sender) = gtsm_request(&mut requests);
    assert!(
        matches!(request, ListenerGtsmRequest::RaiseOutboundV6),
        "{request:?}"
    );
    // A second config pass while the raise is in flight does not duplicate it.
    let config = h.mgr.current_config.clone();
    h.reload(config).await;
    assert!(requests.try_recv().is_err(), "in-flight raise is deferred");
    settle_gtsm_completion(&mut h, LearnedGtsmOutcome::Failed("failed".into()), sender).await;
    assert!(
        h.mgr.unnumbered_retry_at().is_some(),
        "failed raise retries"
    );

    h.mgr.unnumbered_retry_due();
    h.reconcile().await;
    let (request, sender) = gtsm_request(&mut requests);
    assert!(
        matches!(request, ListenerGtsmRequest::RaiseOutboundV6),
        "{request:?}"
    );
    settle_gtsm_completion(&mut h, LearnedGtsmOutcome::Unconfirmed, sender).await;
    assert!(
        h.mgr.unnumbered_retry_at().is_some(),
        "unconfirmed raise retries"
    );

    h.mgr.unnumbered_retry_due();
    h.reconcile().await;
    let (request, sender) = gtsm_request(&mut requests);
    assert!(
        matches!(request, ListenerGtsmRequest::RaiseOutboundV6),
        "{request:?}"
    );
    settle_gtsm_completion(&mut h, LearnedGtsmOutcome::Applied, sender).await;
    h.mgr.unnumbered_retry_due();
    h.reconcile().await;
    assert!(
        requests.try_recv().is_err(),
        "an applied raise is not repeated"
    );
}

#[tokio::test]
async fn gtsm_selector_completion_failure_retries_before_binding() {
    let (mut h, mut requests) = pending_gtsm_harness();
    h.bind("swp1", Some(endpoint(2, 7))).await;
    let (request, sender) = gtsm_request(&mut requests);
    assert!(
        matches!(
            request,
            ListenerGtsmRequest::Selector {
                selector: Some(_),
                ..
            }
        ),
        "{request:?}"
    );
    settle_gtsm_completion(&mut h, LearnedGtsmOutcome::Failed("failed".into()), sender).await;
    assert!(
        h.peers_at(ll(2)).is_empty(),
        "failed selector leaves it unbound"
    );
    assert!(
        h.mgr.unnumbered_retry_at().is_some(),
        "failed selector retries"
    );

    h.bind("swp1", Some(endpoint(2, 7))).await;
    let (request, sender) = gtsm_request(&mut requests);
    assert!(
        matches!(
            request,
            ListenerGtsmRequest::Selector {
                selector: Some(_),
                ..
            }
        ),
        "{request:?}"
    );
    settle_gtsm_completion(&mut h, LearnedGtsmOutcome::Applied, sender).await;
    h.reconcile().await;
    assert_eq!(h.peers_at(ll(2)), [swp1_key(2)], "applied selector binds");
}

#[tokio::test]
async fn gtsm_deleted_neighbor_completion_outcomes_clean_up_the_selector() {
    use rustbgpd_api::peer_types::{OwnedNeighborMutation, OwnedNeighborMutationOutcome};
    let (mut h, mut requests) = pending_gtsm_harness();
    h.bind("swp1", Some(endpoint(2, 7))).await;
    let (request, sender) = gtsm_request(&mut requests);
    assert!(
        matches!(
            request,
            ListenerGtsmRequest::Selector {
                selector: Some(_),
                ..
            }
        ),
        "{request:?}"
    );
    assert!(matches!(
        h.owned_neighbor(OwnedNeighborMutation::DeleteInterfaceOnly("swp1".into()))
            .await,
        OwnedNeighborMutationOutcome::Success
    ));
    h.reconcile().await;
    assert_eq!(h.peers_at(ll(2)).len(), 0);

    // The install completed after the neighbor left: the confirmed selector is
    // removed on the next reconcile instead of lingering at the listener.
    settle_gtsm_completion(&mut h, LearnedGtsmOutcome::Applied, sender).await;
    h.reconcile().await;
    let (request, sender) = gtsm_request(&mut requests);
    assert!(
        matches!(
            request,
            ListenerGtsmRequest::Selector { selector: None, .. }
        ),
        "{request:?}"
    );

    // A failed removal keeps the selector and retries on the spawn timer.
    settle_gtsm_completion(&mut h, LearnedGtsmOutcome::Failed("failed".into()), sender).await;
    assert!(
        h.mgr.unnumbered_retry_at().is_some(),
        "failed removal retries"
    );
    h.mgr.unnumbered_retry_due();
    h.reconcile().await;
    let (request, sender) = gtsm_request(&mut requests);
    assert!(
        matches!(
            request,
            ListenerGtsmRequest::Selector { selector: None, .. }
        ),
        "{request:?}"
    );

    // An unconfirmed removal keeps retrying too.
    settle_gtsm_completion(&mut h, LearnedGtsmOutcome::Unconfirmed, sender).await;
    assert!(
        h.mgr.unnumbered_retry_at().is_some(),
        "unconfirmed removal retries"
    );
    h.mgr.unnumbered_retry_due();
    h.reconcile().await;
    let (request, sender) = gtsm_request(&mut requests);
    assert!(
        matches!(
            request,
            ListenerGtsmRequest::Selector { selector: None, .. }
        ),
        "{request:?}"
    );

    settle_gtsm_completion(&mut h, LearnedGtsmOutcome::Applied, sender).await;
    h.mgr.unnumbered_retry_due();
    h.reconcile().await;
    assert!(
        requests.try_recv().is_err(),
        "removed selector is not sent again"
    );
}

/// An address change reads an unreported Established session, reports its
/// address to discovery, and keeps the peer until the session leaves
/// Established.
#[tokio::test]
async fn an_unreported_establishment_keeps_an_address_change_until_it_goes_down() {
    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    let key = swp1_key(2);
    h.replace_session(
        &key,
        fake_peer_handle(
            IpAddr::V6(ll(2)),
            SessionState::Established,
            None,
            Arc::new(FakePeerCounters::default()),
        ),
    );
    h.drain();
    h.bind("swp1", Some(endpoint(3, 7))).await;
    assert!(h.mgr.peers.contains_key(&key), "Established kept");
    assert!(!h.mgr.peers.contains_key(&swp1_key(3)));
    assert_eq!(
        h.drain(),
        [Command::SessionEstablished("swp1".into(), ll(2))]
    );
    h.mgr
        .note_unnumbered_session_state(&key, SessionState::Established, SessionState::Idle);
    h.replace_session(
        &key,
        fake_peer_handle(
            IpAddr::V6(ll(2)),
            SessionState::Idle,
            None,
            Arc::new(FakePeerCounters::default()),
        ),
    );
    h.reconcile().await;
    assert!(h.mgr.peers.contains_key(&swp1_key(3)), "rebound down");
    assert!(!h.mgr.peers.contains_key(&key));
}

/// A failed rebind restores the carried latch, crash record and RIB identity,
/// so the retry still binds the neighbor disabled under its incident state.
#[tokio::test]
async fn a_failed_rebind_restores_carried_latch_crashes_and_rib_identity() {
    let mut h = harness(&["swp1"], &[("swp1", 7, true)]);
    h.bind("swp1", Some(endpoint(2, 7))).await;
    let key = swp1_key(2);
    let session = h.session(&key);
    let carried = h.mgr.rib_peer_of(&key);
    h.mgr
        .install_max_prefix_latch(key.clone(), session, "max-prefix".into(), Some(60));
    h.mgr.peers.get_mut(&key).unwrap().enabled = false;
    h.mgr
        .test_record_session_crashes(&key, super::session_crash::SESSION_CRASH_LATCH);
    h.links_changed(snapshot(true, &[("swp1", 7, false)]));
    h.reconcile().await;
    assert!(!h.mgr.peers.contains_key(&key), "retired");
    assert!(h.mgr.held_latch("swp1").is_some());
    assert!(h.mgr.unnumbered_holds(carried));

    insert_test_managed_peer_for_key(&mut h.mgr, &key, 65002, closed_peer_handle(), false);
    let existing = h.mgr.peers[&key].session_id();
    while h.rib_rx.try_recv().is_ok() {}
    h.links_changed(snapshot(true, &[("swp1", 7, true)]));
    h.bind("swp1", Some(endpoint(2, 7))).await;
    assert_eq!(h.mgr.peers[&key].session_id(), existing);
    assert!(!h.mgr.max_prefix_latches.contains_key(&key));
    assert!(!h.mgr.session_crash_latched(&key));
    assert!(
        h.mgr.unnumbered_holds(carried),
        "the carried RIB identity is kept for the retry"
    );
    assert!(h.mgr.unnumbered_retry_at().is_some(), "failed bind retried");

    h.mgr.delete_peer(key.clone(), false).await.unwrap();
    while h.rib_rx.try_recv().is_ok() {}
    h.mgr.unnumbered_retry_due();
    h.reconcile().await;
    assert!(!h.mgr.peers[&key].enabled, "carried latch restored");
    assert!(h.mgr.max_prefix_latches.contains_key(&key));
    assert!(
        h.mgr.session_crash_latched(&key),
        "carried crashes restored"
    );
}

#[tokio::test]
async fn old_discovery_binding_cannot_attach_to_a_readded_port() {
    let mut h = harness(&["swp1", "swp2"], &[("swp1", 7, true), ("swp2", 8, true)]);
    let (discovery, mut commands) = RaDiscovery::recording();
    let (tx, rx) = crate::ra_discovery::event_channel();
    h.mgr = h.mgr.with_unnumbered(Unnumbered::new(discovery, rx));
    let started: Vec<_> = std::iter::from_fn(|| commands.try_recv().ok()).collect();
    let swp1_port = started
        .iter()
        .find_map(|command| match command {
            Command::Start(name, port) if name == "swp1" => Some(*port),
            _ => None,
        })
        .expect("swp1 started");
    let swp2_port = started
        .iter()
        .find_map(|command| match command {
            Command::Start(name, port) if name == "swp2" => Some(*port),
            _ => None,
        })
        .expect("swp2 started");
    let original = h.mgr.current_config.clone();
    let mut removed = original.clone();
    removed.neighbors.set_interface_only("swp1", None);
    tx.send(learned_at(2, swp1_port));
    h.reload(removed).await;
    h.reload(original).await;
    let sent: Vec<_> = std::iter::from_fn(|| commands.try_recv().ok()).collect();
    assert!(sent.contains(&Command::Stop("swp1".into())));
    let fresh_port = sent
        .iter()
        .rev()
        .find_map(|command| match command {
            Command::Start(name, port) if name == "swp1" => Some(*port),
            _ => None,
        })
        .expect("swp1 restarted");
    assert_ne!(fresh_port, swp1_port);
    // The unaffected port provides a FIFO barrier, not a timer.
    tx.send(DiscoveryEvent::BindingChanged {
        port: swp2_port,
        interface: "swp2".into(),
        previous: None,
        current: Some(endpoint(4, 8)),
    });
    for _ in 0..2 {
        let event = PeerManager::receive_discovery_event(&mut h.mgr.unnumbered)
            .await
            .unwrap();
        h.mgr.handle_discovery_event(event);
        h.reconcile().await;
        if !h.peers_at(ll(4)).is_empty() {
            break;
        }
    }
    assert_eq!(h.peers_at(ll(4)).len(), 1);
    assert!(!h.mgr.peers.contains_key(&swp1_key(2)));
    tx.send(learned_at(3, fresh_port));
    let fresh = PeerManager::receive_discovery_event(&mut h.mgr.unnumbered)
        .await
        .unwrap();
    h.mgr.handle_discovery_event(fresh);
    h.reconcile().await;
    assert!(h.mgr.peers.contains_key(&swp1_key(3)));
}
