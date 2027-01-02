use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use rustbgpd_api::peer_types::PeerKey;
use rustbgpd_fsm::SessionState;
use rustbgpd_telemetry::reason_labels::InboundConnectionDropReason;
use rustbgpd_transport::handle::ImportLimits;
use rustbgpd_transport::{
    PeerHandle, PeerSessionState, SessionIdentity, StateQueryOutcome, TcpAoInfoSnapshot,
    TcpAoRotationGeneration,
};
use tokio::net::TcpStream;
use tracing::{info, warn};

use super::ManagedPeerState;
use super::connection_log::connection_log;
use super::generation::retain_installed_policy;
use super::{
    ManagedPeer, PEER_LIFECYCLE_COMMAND_TIMEOUT, PEER_POLICY_UPDATE_TIMEOUT, PEER_QUERY_TIMEOUT,
    PeerManager, PendingInbound, TcpAoDesiredInventory,
};

impl ManagedPeerState {
    /// A retained dynamic session takes group reshapes only on reconnect.
    /// Compare against the running transport, not the last adopted catalog.
    pub(super) fn dynamic_policy_deferred(
        &self,
        candidate: &crate::config::Config,
        applies_hot_knobs: bool,
    ) -> bool {
        self.dynamic_session_change(candidate, applies_hot_knobs)
            == Some(crate::config::ReloadPeerActionKind::Replace)
    }

    /// How the session settings of `candidate` differ from those this dynamic
    /// session runs. A missing group counts as a replacement.
    pub(super) fn dynamic_session_change(
        &self,
        candidate: &crate::config::Config,
        applies_hot_knobs: bool,
    ) -> Option<crate::config::ReloadPeerActionKind> {
        if !self.is_dynamic {
            return None;
        }
        let running = &self.transport_config;
        let Some(mut fresh) = self.peer_group.as_deref().and_then(|group| {
            candidate.dynamic_member_transport(running.remote_addr.ip(), self.remote_asn, group)
        }) else {
            return Some(crate::config::ReloadPeerActionKind::Replace);
        };
        self.retain_dynamic_identity(&mut fresh);
        // The manager supplies these independently of group resolution.
        fresh.peer_interface.clone_from(&running.peer_interface);
        fresh.vrf.clone_from(&running.vrf);
        fresh.peer_group.clone_from(&running.peer_group);
        fresh.cluster_id = running.cluster_id;
        fresh.bmp_rib_out = running.bmp_rib_out;
        fresh.bmp_rib_in_pre = running.bmp_rib_in_pre;
        fresh.bmp_rib_in_post = running.bmp_rib_in_post;
        crate::config::transport_session_change(fresh, running, applies_hot_knobs)
    }

    fn retain_dynamic_identity(&self, fresh: &mut rustbgpd_transport::TransportConfig) {
        let running = &self.transport_config;
        // Learned from the OPEN, or installed beside the group's settings.
        fresh.peer.remote_asn = running.peer.remote_asn;
        fresh.peer.remote_asn_external = running.peer.remote_asn_external;
        fresh
            .accepted_dynamic_range
            .clone_from(&running.accepted_dynamic_range);
        fresh
            .dampening_admission
            .clone_from(&running.dampening_admission);
        fresh.tcp_ao.clone_from(&running.tcp_ao);
        fresh
            .local_forwarding_state
            .clone_from(&running.local_forwarding_state);
    }
}

/// Verify that an accepted inbound TCP stream arrived on the neighbor's
/// expected local IP address (canonicalized to avoid IPv4-mapped IPv6 drift).
/// Fails closed if the kernel cannot report the socket's local address.
fn stream_matches_local_address(
    stream: &TcpStream,
    expected: IpAddr,
) -> Result<(), Option<IpAddr>> {
    match stream
        .local_addr()
        .ok()
        .map(|addr| addr.ip().to_canonical())
    {
        Some(actual) if actual == expected.to_canonical() => Ok(()),
        other => Err(other),
    }
}

/// The first NOTIFICATION error still permits immediate inbound recovery.
const INBOUND_HOLD_NOTIFICATION_STREAK: u32 = 2;

/// RFC 4271 §8.2.2 refuses incoming connections in Idle. Like BIRD's error
/// delay, hold repeated errors in both directions so inbound reconnects
/// cannot bypass damping. BIRD excludes every received Cease; we count
/// prefix limits, resource exhaustion and unknown causes as errors.
pub(super) fn notification_backoff_holds_inbound(state: &PeerSessionState) -> bool {
    state.fsm_state == SessionState::Idle
        && state.reconnect_in_secs > 0
        && state.notification_idle_failures >= INBOUND_HOLD_NOTIFICATION_STREAK
}

/// The Established session negotiated ordinary or long-lived Graceful Restart
/// for at least one family and the local helper is on. RFC 4724 §5 then treats
/// a new connection from the peer as the end of this one.
fn graceful_restart_negotiated(state: &PeerSessionState) -> bool {
    state
        .negotiated_session
        .as_ref()
        .is_some_and(|negotiated| negotiated.restart_negotiated)
}

/// How a claimed candidate's primary ends before the candidate replaces it.
#[derive(Clone, Copy)]
enum PrimaryRetirement {
    /// The primary lost to the promoted inbound connection: Cease/7
    /// (RFC 4271 §6.8) if it reached `OpenSent`/`OpenConfirm` (including if
    /// its outbound dial connected during candidate sync/claim), silent if it
    /// has no connection (`Idle`/`Connect`/`Active`), and never Cease/2.
    CollisionDump,
    /// The peer restarted: close the Graceful Restart session as a
    /// transport failure (RFC 4724 §4.2).
    GracefulRestart,
}

fn accepted_selected_owner(
    managed: &ManagedPeerState,
) -> rustbgpd_transport::listener::TcpAoSelectedOwner {
    if let Some(range) = managed.accepted_dynamic_range.as_ref() {
        rustbgpd_transport::listener::TcpAoSelectedOwner {
            owner: rustbgpd_transport::TcpAoListenerOwnerKind::Dynamic,
            peer: range.addr,
            prefix_len: range.prefix_len,
        }
    } else {
        rustbgpd_transport::listener::TcpAoSelectedOwner {
            owner: rustbgpd_transport::TcpAoListenerOwnerKind::Static,
            peer: managed.transport_config.remote_addr.ip(),
            prefix_len: if managed.transport_config.remote_addr.is_ipv4() {
                32
            } else {
                128
            },
        }
    }
}

fn reconcile_selected_owner_metadata(
    keyring: &mut rustbgpd_transport::TcpAoKeyring,
    selected_owner: rustbgpd_transport::listener::TcpAoSelectedOwner,
    accepted: &TcpAoInfoSnapshot,
) -> Result<(), &'static str> {
    let metadata = keyring
        .0
        .iter()
        .map(|key| {
            let mut matches = accepted.keys.iter().filter(|state| {
                state.peer == selected_owner.peer
                    && state.prefix_len == selected_owner.prefix_len
                    && state.send_id == key.send_id
                    && state.recv_id == key.recv_id
                    && state.algorithm == key.algorithm
            });
            let Some(state) = matches.next() else {
                return if key.deprecated {
                    Ok(None)
                } else {
                    Err("accepted socket is missing a non-deprecated selected-owner key")
                };
            };
            if matches.next().is_some() {
                return Err("accepted socket has duplicate selected-owner keys");
            }
            Ok(Some((state.preferred, state.deprecated)))
        })
        .collect::<Result<Vec<_>, _>>()?;

    let mut metadata = metadata.into_iter();
    keyring.0.retain_mut(|key| {
        let Some((preferred, deprecated)) = metadata
            .next()
            .expect("metadata was built from this exact keyring")
        else {
            return false;
        };
        key.preferred = preferred;
        key.deprecated = deprecated;
        true
    });
    Ok(())
}

fn tcp_ao_accept_generation_valid(
    protected: bool,
    accepted: Option<TcpAoRotationGeneration>,
    rotation: &rustbgpd_transport::TcpAoRotationStatus,
) -> bool {
    match (protected, accepted) {
        (false, None) => true,
        (true, Some(generation)) => match rotation.phase {
            rustbgpd_transport::TcpAoRotationPhase::AddOnly
            | rustbgpd_transport::TcpAoRotationPhase::Selecting
            | rustbgpd_transport::TcpAoRotationPhase::AwaitingPeer
            | rustbgpd_transport::TcpAoRotationPhase::Deleting => {
                (rotation.desired == rotation.applied && generation == rotation.applied)
                    || (rotation
                        .applied
                        .next()
                        .is_some_and(|desired| desired == rotation.desired)
                        && (generation == rotation.applied || generation == rotation.desired))
            }
            rustbgpd_transport::TcpAoRotationPhase::Idle
            | rustbgpd_transport::TcpAoRotationPhase::AddOnlyFailed
            | rustbgpd_transport::TcpAoRotationPhase::SelectionFailed
            | rustbgpd_transport::TcpAoRotationPhase::DeleteFailed => {
                generation == rotation.applied
            }
        },
        _ => false,
    }
}

fn deletion_accept_keyring(
    peer: &PeerKey,
    is_dynamic: bool,
    accepted_generation: TcpAoRotationGeneration,
    rotation: &rustbgpd_transport::TcpAoRotationStatus,
    retained: Option<&TcpAoDesiredInventory>,
) -> Result<Option<rustbgpd_transport::TcpAoKeyring>, &'static str> {
    if rotation.phase != rustbgpd_transport::TcpAoRotationPhase::Deleting
        || accepted_generation != rotation.desired
    {
        return Ok(None);
    }
    let retained = retained.ok_or(
        "desired-generation TCP-AO deletion accept lacks its retained immutable inventory",
    )?;
    if retained.generation != accepted_generation
        || retained.operation != rustbgpd_transport::TcpAoRotationOperation::Delete
    {
        return Err(
            "desired-generation TCP-AO deletion accept does not match the retained immutable inventory",
        );
    }
    super::rotation::target_for_peer(
        peer,
        is_dynamic,
        &retained.listener_keys,
        &retained.static_keyrings,
        accepted_generation,
    )
    .active_keyring
    .map(Some)
    .ok_or("desired-generation TCP-AO deletion accept lacks its selected-owner keyring")
}

impl PeerManager {
    fn deletion_accept_keyring(
        &self,
        peer: &PeerKey,
        is_dynamic: bool,
        accepted_generation: TcpAoRotationGeneration,
    ) -> Result<Option<rustbgpd_transport::TcpAoKeyring>, &'static str> {
        deletion_accept_keyring(
            peer,
            is_dynamic,
            accepted_generation,
            &self.tcp_ao_rotation,
            self.tcp_ao_desired_inventory.as_ref(),
        )
    }
}

impl PeerManager {
    /// Whether the range that accepted a dynamic member still selects it for
    /// a collision or RFC 4724 §4.2 reconnect, outside a staged config
    /// transaction. Static and interface-only neighbors are always admitted
    /// here (their admission gates run separately). Resolves no
    /// configuration, so an accept checks it ahead of the accept rate.
    fn dynamic_takeover_in_range(
        &self,
        peer_key: &PeerKey,
        tcp_ao_protected: Option<bool>,
    ) -> bool {
        let Some(managed) = self.peers.get(peer_key) else {
            return false;
        };
        if !managed.is_dynamic {
            return true;
        }
        if self.config_snapshot_staged {
            return false;
        }
        let Some(range) = self.match_dynamic_range(peer_key.address) else {
            return false;
        };
        managed.accepted_dynamic_range.as_ref() == Some(&range.accepted_attribution())
            && (range.remote_asn == 0 || range.remote_asn == managed.remote_asn)
            && managed.tcp_ao_protected == range.tcp_ao.is_some()
            && tcp_ao_protected.is_none_or(|protected| protected == managed.tcp_ao_protected)
    }

    /// Whether a dynamic member's reconnect may become its session:
    /// [`Self::dynamic_takeover_in_range`], and, since the new session starts
    /// from the member's running settings and policies, a fresh accept must
    /// resolve to the same ones, and to the same ADR-0112 class, which lasts
    /// only as long as its session. Otherwise the old session ends on its
    /// own and the next accept takes the current ones. Compiles the group's
    /// policies, so an accept runs it last, after the accept rate; it runs
    /// again at the reconnect's promotion, for an edit made in between.
    pub(super) fn dynamic_takeover_admitted(&self, peer_key: &PeerKey) -> bool {
        if !self.dynamic_takeover_in_range(peer_key, None) {
            return false;
        }
        let Some(managed) = self.peers.get(peer_key).filter(|m| m.is_dynamic) else {
            return true;
        };
        let Some(resolved) = self.resolve_next_accept(peer_key, managed) else {
            return false;
        };
        if resolved.rfc8212_external != managed.rfc8212_external {
            return false;
        }
        let running = &managed.transport_config;
        let mut resolved = Self::peer_manager_config_from_resolved(resolved, false);
        let mut fresh = self.build_transport_config(&resolved);
        if fresh.peer.remote_asn_external
            && (managed.remote_asn == fresh.peer.local_asn
                || managed.remote_asn == fresh.peer.global_asn)
        {
            return false;
        }
        managed.retain_dynamic_identity(&mut fresh);
        // A reload that changes no behavior keeps the installed chains.
        let (import, export) = (&managed.import_policy, &managed.export_policy);
        retain_installed_policy(import.as_ref(), &mut resolved.import_policy);
        retain_installed_policy(export.as_ref(), &mut resolved.export_policy);
        fresh == *running && resolved.import_policy == *import && resolved.export_policy == *export
    }

    /// What a new connection from the dynamic member `peer_key` resolves to
    /// under the current configuration, its class included.
    pub(super) fn resolve_next_accept(
        &self,
        peer_key: &PeerKey,
        managed: &ManagedPeerState,
    ) -> Option<crate::config::ResolvedNeighbor> {
        let range = self.match_dynamic_range(peer_key.address)?;
        let group = self.current_config.peer_groups.get(&range.peer_group)?;
        self.current_config
            .resolve_dynamic_neighbor(
                peer_key.address,
                range.remote_asn,
                &managed.description,
                group,
                &range.peer_group,
                false,
            )
            .ok()
    }

    /// Take one ADR-0120 accept token for a source a dynamic range matched,
    /// before any session is spawned for it. `false` when it is over its
    /// rate and the connection is dropped.
    fn admit_dynamic_accept(&mut self, peer_ip: std::net::IpAddr) -> bool {
        let Some(admission) = self.inbound_admission.as_mut() else {
            return true;
        };
        if admission.admit(peer_ip) {
            return true;
        }
        let suppressed = admission.should_log();
        self.metrics
            .record_inbound_connection_drop(InboundConnectionDropReason::RateLimited);
        if let Some(suppressed) = suppressed {
            warn!(
                peer = %peer_ip,
                suppressed,
                "inbound accept rate exceeded for source aggregate, dropping connection"
            );
        }
        false
    }

    pub(super) async fn accept_inbound(
        &mut self,
        stream: TcpStream,
        peer_addr: SocketAddr,
        tcp_ao_info: Option<TcpAoInfoSnapshot>,
        tcp_ao_generation: Option<TcpAoRotationGeneration>,
        vrf: Option<Arc<str>>,
    ) {
        self.drain_ready_session_notifications(None).await;
        self.handle_inbound_in(stream, peer_addr, tcp_ao_info, tcp_ao_generation, vrf)
            .await;
    }

    /// [`Self::handle_inbound_in`] the global table.
    #[cfg(test)]
    pub(super) async fn handle_inbound(
        &mut self,
        stream: TcpStream,
        peer_addr: SocketAddr,
        tcp_ao_info: Option<TcpAoInfoSnapshot>,
        tcp_ao_generation: Option<TcpAoRotationGeneration>,
    ) {
        self.handle_inbound_in(stream, peer_addr, tcp_ao_info, tcp_ao_generation, None)
            .await;
    }

    #[expect(
        clippy::too_many_lines,
        reason = "the refusals and the candidate's configuration keep the order of their checks"
    )]
    pub(super) async fn spawn_pending_inbound(
        &mut self,
        peer_key: PeerKey,
        stream: TcpStream,
        tcp_ao_info: Option<TcpAoInfoSnapshot>,
        tcp_ao_generation: TcpAoRotationGeneration,
        restart_reconnect: bool,
    ) -> bool {
        let peer_addr = peer_key.address;
        // A new collision socket is a new accept. Refuse it before
        // disturbing a connection admitted while the range was present.
        if !restart_reconnect
            && !self.dynamic_takeover_in_range(&peer_key, Some(tcp_ao_info.is_some()))
        {
            return false;
        }
        self.close_silent_candidate(&peer_key).await;
        if self
            .peers
            .get(&peer_key)
            .is_some_and(|m| m.pending_inbound.is_some())
        {
            connection_log!(
                self,
                &peer_key,
                info,
                peer = %peer_key.log_name(),
                "dropping extra inbound connection while collision candidate is pending"
            );
            return false;
        }

        // Closing a silent candidate also handles this neighbor's waiting
        // notices, one of which can remove or disable it.
        let Some(managed) = self.peers.get(&peer_key).filter(|m| m.enabled) else {
            connection_log!(
                self,
                &peer_key,
                info,
                peer = %peer_key.log_name(),
                "peer was removed or disabled while its silent connection was closed, dropping connection"
            );
            return false;
        };
        let mut transport_config =
            self.session_transport(&peer_key, managed.transport_config.clone());
        transport_config.quiet_connection = self.connection_log.quiet(&peer_key);
        // Beside a retained reconnect, a candidate is judged by its own OPEN.
        // A restart reconnect replaces an Established session whose AS, RIB
        // slot, and counter block are already fixed.
        let candidate_identity = (!restart_reconnect)
            .then(|| self.retained_dynamic_candidate_identity(&peer_key))
            .flatten();
        if let Some((slot, counters)) = candidate_identity.as_ref() {
            transport_config.rib_peer = slot.clone();
            transport_config.neighbor_counters = counters.clone();
        }
        let is_dynamic = managed.is_dynamic;
        let import_policy = managed.import_policy.clone();
        let export_policy = managed.export_policy.clone();
        let advertise_graceful_shutdown = managed.advertise_graceful_shutdown;
        let tcp_ao_selected_owner = tcp_ao_info
            .as_ref()
            .map(|_| accepted_selected_owner(managed));
        if tcp_ao_info.is_some() {
            match self.deletion_accept_keyring(&peer_key, is_dynamic, tcp_ao_generation) {
                Ok(Some(keyring)) => transport_config.tcp_ao = Some(keyring),
                Ok(None) => {}
                Err(error) => {
                    connection_log!(
                        self,
                        &peer_key,
                        warn,
                        peer = %peer_key.log_name(),
                        error,
                        "rejecting desired-generation TCP-AO collision candidate without an exact deletion projection"
                    );
                    return false;
                }
            }
        }
        // A candidate beside a retained reconnect resolves its own identity.
        if self.refuse_inbound_behind_deferred_cleanup(&peer_key, candidate_identity.is_some()) {
            return false;
        }
        let session_id = self.allocate_session_id();
        let handle = PeerHandle::spawn_inbound_at_tcp_ao_generation(
            transport_config,
            self.metrics.clone(),
            self.rib_for(&peer_key),
            import_policy,
            export_policy,
            stream,
            Some(self.session_notify_tx.clone()),
            Some(self.session_notification_event_tx.clone()),
            Some(self.session_lifecycle_tx.clone()),
            self.session_bmp_tx(&peer_key),
            self.validation_rx.clone(),
            advertise_graceful_shutdown,
            SessionIdentity::inbound_candidate(session_id),
            tcp_ao_info,
            tcp_ao_selected_owner,
            tcp_ao_generation,
            self.fleet_ingest.clone(),
        );

        if let Err(e) = handle.start_timeout(PEER_LIFECYCLE_COMMAND_TIMEOUT).await {
            connection_log!(
                self,
                &peer_key,
                warn,
                peer = %peer_key.log_name(),
                error = %e,
                "failed to start inbound collision candidate"
            );
            let _ = self
                .shutdown_handle_bounded(peer_addr, "inbound candidate start failure", handle)
                .await;
            return false;
        }

        let Some(managed) = self.peers.get_mut(&peer_key) else {
            let _ = self
                .shutdown_handle_bounded(peer_addr, "inbound candidate missing peer", handle)
                .await;
            return false;
        };
        debug_assert!(
            managed.pending_inbound.is_none(),
            "PeerManager is a single-task actor; starting a candidate must not reenter handlers"
        );
        if managed.pending_inbound.is_some() {
            connection_log!(
                self,
                &peer_key,
                info,
                peer = %peer_key.log_name(),
                "collision candidate appeared while starting another, dropping newer inbound"
            );
            let _ = self
                .shutdown_handle_bounded(peer_addr, "inbound candidate duplicate", handle)
                .await;
            return false;
        }
        managed.pending_inbound = Some(PendingInbound {
            recovery_reset: None,
            restart_reconnect,
            handle,
            session_id,
        });
        self.register_session(session_id, &peer_key);
        if let Some((slot, counters)) = candidate_identity {
            self.note_retained_dynamic_candidate(&peer_key, session_id, slot, counters);
        }
        true
    }

    /// Close `peer_key`'s candidate if the neighbor never sent its OPEN on it,
    /// or if it has ended and its notice is still queued: it is Idle, or its
    /// task is gone.
    /// A neighbor that connects again has given up such a connection, and if
    /// it vanished, nothing else ends it before the initial hold time. Without
    /// an answer in time the candidate stays.
    async fn close_silent_candidate(&mut self, peer_key: &PeerKey) {
        let Some(pending) = self
            .peers
            .get(peer_key)
            .and_then(|managed| managed.pending_inbound.as_ref())
        else {
            return;
        };
        let replace = match pending.handle.query_state_outcome(PEER_QUERY_TIMEOUT).await {
            StateQueryOutcome::State(state) => {
                matches!(state.fsm_state, SessionState::OpenSent | SessionState::Idle)
            }
            StateQueryOutcome::SessionGone => true,
            StateQueryOutcome::TimedOut => false,
        };
        if replace {
            connection_log!(
                self,
                peer_key,
                info,
                peer = %peer_key.log_name(),
                "neighbor connected again, closing its older connection without an OPEN"
            );
            self.drop_collision_candidate(peer_key, "silent collision candidate")
                .await;
        }
    }

    /// The arrival matched by the interface's current index: adopt it, so
    /// the accepted session, its next-hop provenance and later dials use the
    /// index this connection actually arrived on.
    pub(super) fn adopt_inbound_link_local_scope(&mut self, key: &PeerKey, peer_addr: SocketAddr) {
        if let SocketAddr::V6(v6) = peer_addr
            && let Some(managed) = self.peers.get_mut(key)
        {
            managed.transport_config.set_link_local_scope(v6.scope_id());
        }
    }

    /// The neighbor at `peer_addr` in the table of `vrf`.
    pub(super) fn inbound_peer_key(
        &self,
        peer_addr: SocketAddr,
        vrf: Option<&Arc<str>>,
    ) -> Option<PeerKey> {
        let ip = peer_addr.ip();
        if let SocketAddr::V6(v6) = peer_addr
            && v6.ip().segments()[0] & 0xffc0 == 0xfe80
        {
            // Match the arrival scope against each interface's *current*
            // index, resolved by name, so a recreated interface (same name,
            // new index) is followed; a name that resolves to nothing now
            // matches no arrival.
            return self
                .peers
                .iter()
                .find(|(key, managed)| {
                    key.address == ip
                        && key.vrf.as_ref() == vrf
                        && match managed.transport_config.link_local_interface() {
                            Some(name) => {
                                managed.transport_config.link_state.resolve_interface(name)
                                    == Some(v6.scope_id())
                            }
                            None => managed.transport_config.peer_scope_id == Some(v6.scope_id()),
                        }
                })
                .map(|(key, _)| key.clone());
        }
        let key = PeerKey::new(ip, None, vrf.cloned());
        self.peers.contains_key(&key).then_some(key)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "the inbound candidate regression keeps all collision and fencing assertions together"
    )]
    pub(super) async fn handle_inbound_in(
        &mut self,
        stream: TcpStream,
        peer_addr: SocketAddr,
        tcp_ao_info: Option<TcpAoInfoSnapshot>,
        tcp_ao_generation: Option<TcpAoRotationGeneration>,
        vrf: Option<Arc<str>>,
    ) {
        let peer_ip = peer_addr.ip();
        let mut peer_key = self.inbound_peer_key(peer_addr, vrf.as_ref());
        if !tcp_ao_accept_generation_valid(
            tcp_ao_info.is_some(),
            tcp_ao_generation,
            &self.tcp_ao_rotation,
        ) {
            let source = peer_key
                .clone()
                .unwrap_or_else(|| PeerKey::new(peer_ip, None, vrf));
            self.connection_log.accept(&source);
            if tcp_ao_info.is_some() {
                connection_log!(
                    self,
                    &source,
                    warn,
                    peer = %peer_ip,
                    accepted_generation = tcp_ao_generation.map(TcpAoRotationGeneration::as_u64),
                    desired_generation = self.tcp_ao_rotation.desired.as_u64(),
                    applied_generation = self.tcp_ao_rotation.applied.as_u64(),
                    phase = ?self.tcp_ao_rotation.phase,
                    "rejecting protected inbound connection outside the valid TCP-AO generation fence"
                );
            } else {
                connection_log!(
                    self,
                    &source,
                    warn,
                    peer = %peer_ip,
                    "rejecting inbound connection with inconsistent TCP-AO generation metadata"
                );
            }
            return;
        }
        // Learned neighbors and dynamic ranges are in the global table.
        if let (None, Some(vrf)) = (&peer_key, &vrf) {
            self.metrics
                .record_inbound_connection_drop(InboundConnectionDropReason::Unconfigured);
            if let Some(suppressed) = self.unknown_peer_log.should_log() {
                warn!(
                    peer = %peer_ip,
                    %vrf,
                    suppressed,
                    "dropping inbound connection from an address that is no neighbor of this VRF"
                );
            }
            return;
        }
        let accepted_generation = tcp_ao_generation.unwrap_or(self.tcp_ao_generation);
        if let Some(key) = &peer_key
            && let SocketAddr::V6(v6) = peer_addr
            && v6.ip().is_unicast_link_local()
        {
            let config = &self.peers[key].transport_config;
            // The snapshot can move ahead of link reconciliation. The owner
            // needs the learned index to retire the session on the old port.
            if config.interface_only && config.peer_scope_id != Some(v6.scope_id()) {
                self.connection_log.accept(key);
                self.metrics
                    .record_inbound_connection_drop(InboundConnectionDropReason::Unconfigured);
                connection_log!(
                    self,
                    key,
                    info,
                    %peer_addr,
                    "dropping inbound connection on a different port from the learned neighbor"
                );
                return;
            }
            if !config.link_state.bfd_permits_scope(v6.scope_id()) {
                self.connection_log.accept(key);
                connection_log!(
                    self,
                    key,
                    info,
                    %peer_addr,
                    "BFD — dropping inbound connection on an unapproved scope"
                );
                return;
            }
            self.adopt_inbound_link_local_scope(key, peer_addr);
        }
        // An unmatched source can only become a peer by dynamic acceptance or
        // interface-only learning, and both build it from `current_config`,
        // which is provisional while a transaction snapshot is staged: a
        // rollback would not undo the peer's installed policies.
        // After a failed undo, learning must not replace the frozen gates
        // with a set derived from a snapshot the live chains may not match.
        if peer_key.is_none() && (self.config_snapshot_staged || self.conditional_reconcile_fenced)
        {
            if let Some(suppressed) = self.unmatched_fenced_log.should_log() {
                warn!(
                    peer = %peer_ip,
                    suppressed,
                    "dropping unmatched inbound connection while config is staged or fenced"
                );
            }
            return;
        }
        // ADR-0142 secondary discovery: an unmatched link-local arrival on an
        // interface-only neighbor's interface is matched by its arrival
        // scope, never by address, and binds that neighbor. The bound peer
        // then passes the same gates as any configured peer below.
        if peer_key.is_none()
            && let SocketAddr::V6(v6) = peer_addr
            && v6.ip().segments()[0] & 0xffc0 == 0xfe80
            && let Some(interface) = self.interface_only_port_at(v6.scope_id())
        {
            // Boxed: a cold path that would otherwise enlarge every
            // inbound future by the binding's state.
            let Some(key) =
                Box::pin(self.learn_inbound_endpoint(&interface, *v6.ip(), v6.scope_id())).await
            else {
                return;
            };
            peer_key = Some(key);
        }
        // If peer is not statically configured, try dynamic range matching.
        if peer_key.is_none() {
            // A link-local inbound that did not match a configured scoped peer
            // must not fall through to dynamic acceptance: dynamic peers are
            // keyed by bare address (`PeerKey::new(ip, None, None)`), so accepting a
            // `fe80::` source here would create an unscoped link-local peer and
            // re-introduce the RFC 4007 ambiguity that scoped static peers exist
            // to remove. v1 requires link-local peers to be statically
            // configured with an interface (ADR-0069).
            if let SocketAddr::V6(v6) = peer_addr
                && v6.ip().segments()[0] & 0xffc0 == 0xfe80
            {
                self.metrics
                    .record_inbound_connection_drop(InboundConnectionDropReason::Unconfigured);
                if let Some(suppressed) = self.link_local_unmatched_log.should_log() {
                    warn!(
                        peer = %peer_ip,
                        port = v6.port(),
                        scope_id = v6.scope_id(),
                        suppressed,
                        "inbound IPv6 link-local connection did not match a configured scoped neighbor; dynamic acceptance of link-local peers is not supported, dropping"
                    );
                }
                return;
            }
            // ADR-0120: per-source accept-rate limit, after the
            // unconfigured-source classification but before any
            // session-spawn work. Static neighbors never reach this
            // arm, so a flapping configured peer is exempt by path.
            let dynamic_peer_key = PeerKey::new(peer_ip, None, None);
            if self.match_dynamic_range(peer_ip).is_some() {
                if !self.admit_dynamic_accept(peer_ip) {
                    return;
                }
                self.connection_log.accept(&dynamic_peer_key);
            }
            // Check dynamic peer limit; a retained identity already counts,
            // and one kept only while it may hold our routes gives way once
            // the accept passes its other checks.
            let retained = self.retained_dynamic.contains_key(&dynamic_peer_key);
            let at_limit =
                !retained && self.dynamic_peer_count >= self.dynamic_neighbor_limit as usize;
            if let Some(range) = self.match_dynamic_range(peer_ip) {
                // Look up the peer group to build the config and check any
                // group-inherited local_address before consuming dynamic slots.
                let Some(group) = self.current_config.peer_groups.get(&range.peer_group) else {
                    connection_log!(
                        self,
                        &dynamic_peer_key,
                        warn,
                        peer = %peer_ip,
                        peer_group = %range.peer_group,
                        "dynamic neighbor peer_group not found, dropping"
                    );
                    return;
                };

                let expected_local = group
                    .local_address
                    .as_deref()
                    .and_then(|raw| raw.parse::<IpAddr>().ok())
                    .or_else(|| self.current_config.active_source_for(peer_ip));
                if let Some(expected_local) = expected_local
                    && let Err(actual_local) = stream_matches_local_address(&stream, expected_local)
                {
                    self.metrics
                        .record_inbound_connection_drop(InboundConnectionDropReason::Unconfigured);
                    connection_log!(
                        self,
                        &dynamic_peer_key,
                        warn,
                        peer = %peer_ip,
                        peer_group = %range.peer_group,
                        expected_local = %expected_local,
                        actual_local = ?actual_local,
                        "dropping dynamic inbound connection: arrived on wrong local address"
                    );
                    return;
                }

                if at_limit && !self.has_evictable_retained_dynamic() {
                    self.metrics
                        .record_inbound_connection_drop(InboundConnectionDropReason::DynamicLimit);
                    if let Some(suppressed) = self.dynamic_limit_log.should_log() {
                        warn!(
                            peer = %peer_ip,
                            limit = self.dynamic_neighbor_limit,
                            suppressed,
                            "dynamic neighbor limit reached, dropping inbound connection"
                        );
                    }
                    return;
                }

                let remote_asn = range.remote_asn;
                let description = range
                    .description
                    .clone()
                    .unwrap_or_else(|| format!("dynamic:{}", range.peer_group));
                let peer_group_name = range.peer_group.clone();
                let accepted_dynamic_range = range.accepted_attribution();
                let mut accepted_tcp_ao_keyring = range.tcp_ao.clone();

                // Resolve the dynamic neighbor config from the peer group
                // `remote_asn` here is the range's configured value, so an
                // accept-any range still carries its `0` sentinel and
                // classifies external without a pin (ADR-0112).
                let resolved = match self.current_config.resolve_dynamic_neighbor(
                    peer_ip,
                    remote_asn,
                    &description,
                    group,
                    &peer_group_name,
                    false,
                ) {
                    Ok(r) => r,
                    Err(e) => {
                        connection_log!(
                            self,
                            &dynamic_peer_key,
                            warn,
                            peer = %peer_ip,
                            error = %e,
                            "failed to resolve dynamic neighbor config, dropping"
                        );
                        return;
                    }
                };

                // Before any effect: a range that runs BFD registers the
                // session's BFD session without waiting on the BFD actor, or
                // the connection is refused here and the peer retries.
                let bfd = match self.dynamic_bfd_admission(&accepted_dynamic_range, peer_ip) {
                    Ok(bfd) => bfd,
                    Err(error) => {
                        self.metrics.record_inbound_connection_drop(
                            InboundConnectionDropReason::BfdUnavailable,
                        );
                        connection_log!(
                            self,
                            &dynamic_peer_key,
                            warn,
                            peer = %peer_ip,
                            %error,
                            "dynamic neighbor BFD session cannot be registered, dropping"
                        );
                        return;
                    }
                };
                let rfc8212_external = resolved.rfc8212_external;
                let cfg = Self::peer_manager_config_from_resolved(resolved, false);
                let mut transport = self.build_transport_config(&cfg);
                // A reconnect to a retained neighbor counts afresh until its
                // OPEN shows the same AS.
                transport.neighbor_counters = if retained {
                    rustbgpd_transport::NeighborCounters::default()
                } else {
                    self.neighbor_counters_for(&dynamic_peer_key)
                };
                // A dynamic neighbor gets its RIB identity only once its
                // OPEN validates: the session allocates it on first use. A
                // retained identity resumes, with what the RIB holds for it.
                transport.rib_peer = self
                    .retained_dynamic_reconnect_slot(&dynamic_peer_key)
                    .unwrap_or_else(rustbgpd_transport::RibPeerSlot::allocate_after_open);
                transport.accepted_dynamic_range = Some(accepted_dynamic_range.clone());
                transport.dampening_admission = match self
                    .configured_owner_admission_for_dynamic(&accepted_dynamic_range, remote_asn)
                {
                    Ok(admission) => admission,
                    Err(error) => {
                        connection_log!(
                            self,
                            &dynamic_peer_key,
                            warn,
                            peer = %peer_ip,
                            %error,
                            "dynamic configured-owner capture failed"
                        );
                        return;
                    }
                };
                let import_policy = cfg.import_policy.clone();
                let export_policy = cfg.export_policy.clone();
                let advertise_graceful_shutdown = self
                    .dead_lettered_pending
                    .get(&peer_ip)
                    .is_some_and(|pending| {
                        pending.graceful_shutdown
                            && pending.applies_to(
                                Some(&accepted_dynamic_range),
                                remote_asn,
                                self.undoing_trial().is_some(),
                            )
                    });
                let tcp_ao_protected = tcp_ao_info.is_some();
                if tcp_ao_protected != accepted_tcp_ao_keyring.is_some() {
                    connection_log!(
                        self,
                        &dynamic_peer_key,
                        warn,
                        peer = %peer_ip,
                        "dynamic inbound TCP-AO socket protection differs from its explicit selected-owner keyring, dropping"
                    );
                    return;
                }
                if tcp_ao_protected {
                    match self.deletion_accept_keyring(&dynamic_peer_key, true, accepted_generation)
                    {
                        Ok(Some(keyring)) => accepted_tcp_ao_keyring = Some(keyring),
                        Ok(None) => {}
                        Err(error) => {
                            connection_log!(
                                self,
                                &dynamic_peer_key,
                                warn,
                                peer = %peer_ip,
                                error,
                                "rejecting desired-generation dynamic TCP-AO accept without an exact deletion projection"
                            );
                            return;
                        }
                    }
                }
                let tcp_ao_selected_owner =
                    tcp_ao_protected.then_some(rustbgpd_transport::listener::TcpAoSelectedOwner {
                        owner: rustbgpd_transport::TcpAoListenerOwnerKind::Dynamic,
                        peer: accepted_dynamic_range.addr,
                        prefix_len: accepted_dynamic_range.prefix_len,
                    });
                if tcp_ao_protected {
                    let (Some(keyring), Some(selected_owner), Some(accepted)) = (
                        accepted_tcp_ao_keyring.as_mut(),
                        tcp_ao_selected_owner,
                        tcp_ao_info.as_ref(),
                    ) else {
                        connection_log!(
                            self,
                            &dynamic_peer_key,
                            warn,
                            peer = %peer_ip,
                            "protected dynamic TCP-AO accept lacks selected-owner metadata, dropping"
                        );
                        return;
                    };
                    if let Err(error) =
                        reconcile_selected_owner_metadata(keyring, selected_owner, accepted)
                    {
                        connection_log!(
                            self,
                            &dynamic_peer_key,
                            warn,
                            peer = %peer_ip,
                            error,
                            "failed to reconcile protected dynamic TCP-AO accept, dropping"
                        );
                        return;
                    }
                }
                // `resolve_dynamic_neighbor` intentionally derives session
                // policy from the peer group and has no per-host TCP-AO field.
                // Seed the exact most-specific direct owner's keyring before
                // cloning this transport into PeerSession and retaining it on
                // ManagedPeer. This makes fresh-start selection authoritative
                // without falling back to the accepted socket's owner union.
                transport.tcp_ao = accepted_tcp_ao_keyring;
                transport.local_forwarding_state =
                    Some(rustbgpd_transport::ForwardingStateSource::Live(
                        self.local_forwarding_state.clone(),
                    ));

                // Before an eviction, which would queue another deletion. A
                // retained neighbor's reconnect resumes its identity, so only
                // a cleanup under its own label refuses it.
                if self.refuse_inbound_behind_deferred_cleanup(&dynamic_peer_key, !retained) {
                    return;
                }
                if at_limit && !self.evict_retained_dynamic_for_slot() {
                    self.metrics
                        .record_inbound_connection_drop(InboundConnectionDropReason::DynamicLimit);
                    return;
                }
                // An eviction behind a full mailbox defers the evicted
                // identity's cleanup: the new identity waits for it too.
                if at_limit && self.refuse_inbound_behind_deferred_cleanup(&dynamic_peer_key, true)
                {
                    return;
                }
                let session_id = self.allocate_session_id();
                // A retained neighbor's last session was retired when it
                // went idle. Only this session's copy names it: the managed
                // configuration is compared across reloads.
                let mut session_transport =
                    self.session_transport(&dynamic_peer_key, transport.clone());
                session_transport.quiet_connection = self.connection_log.quiet(&dynamic_peer_key);
                session_transport.supersedes_session = self
                    .retained_dynamic
                    .get(&dynamic_peer_key)
                    .and_then(|retained| retained.last_session);
                let handle = PeerHandle::spawn_inbound_at_tcp_ao_generation(
                    session_transport,
                    self.metrics.clone(),
                    self.rib_for(&dynamic_peer_key),
                    import_policy.clone(),
                    export_policy.clone(),
                    stream,
                    Some(self.session_notify_tx.clone()),
                    Some(self.session_notification_event_tx.clone()),
                    Some(self.session_lifecycle_tx.clone()),
                    self.bmp_tx.clone(),
                    self.validation_rx.clone(),
                    advertise_graceful_shutdown,
                    SessionIdentity::primary(session_id),
                    tcp_ao_info,
                    tcp_ao_selected_owner,
                    accepted_generation,
                    self.fleet_ingest.clone(),
                );
                if let Some(retained) = self.retained_dynamic.get(&dynamic_peer_key) {
                    let (registration, retired_id) = &retained.retired;
                    handle.inherit_rib_registration(registration, *retired_id);
                }

                let limits = ImportLimits::from(&transport);
                let Ok(handle) = self
                    .provision_new_peer_session(
                        &dynamic_peer_key,
                        true,
                        true,
                        handle,
                        "dynamic peer start failure",
                        &limits,
                    )
                    .await
                else {
                    return;
                };

                let managed = ManagedPeer::new(
                    handle,
                    session_id,
                    ManagedPeerState {
                        admin_down: None,
                        policy_known_down: false,
                        import_install_unknown: false,
                        export_install_unknown: false,
                        remote_asn,
                        description,
                        peer_group: Some(peer_group_name),
                        configured_local_address: cfg.local_address,
                        configured_local_asn: cfg.local_asn,
                        configured_local_asn_mode: cfg.local_asn_mode,
                        enabled: true,
                        operator_disabled: false,
                        hold_time: cfg.hold_time,
                        max_prefixes: cfg.max_prefixes,
                        max_prefix_restart_seconds: cfg.max_prefix_restart_seconds,
                        transport_config: transport,
                        import_policy,
                        export_policy,
                        pending_inbound: None,
                        is_dynamic: true,
                        rfc8212_external,
                        tcp_ao_protected,
                        tcp_ao_rotation: if tcp_ao_protected {
                            self.tcp_ao_rotation.clone()
                        } else {
                            rustbgpd_transport::TcpAoRotationStatus {
                                desired: accepted_generation,
                                applied: accepted_generation,
                                phase: rustbgpd_transport::TcpAoRotationPhase::Idle,
                                last_error: None,
                            }
                        },
                        accepted_dynamic_range: Some(accepted_dynamic_range),
                        next_dynamic_range: None,
                        pending_refresh: false,
                        pending_export_apply: false,
                        advertise_graceful_shutdown,
                    },
                );
                let peer_key = dynamic_peer_key;
                self.peers.insert(peer_key.clone(), managed);
                // A disabled static neighbor deleted at this address in the
                // same transaction doesn't count as this member's state.
                self.end_trial_disable(&peer_key);
                // Its session exists now; it ends with it (`release_dynamic_bfd`).
                if let Some(bfd) = bfd {
                    self.register_dynamic_bfd(bfd);
                }
                self.retain_neighbor_counters(&peer_key);
                self.register_session(session_id, &peer_key);
                self.sync_owned_session_metrics(&peer_key).await;
                self.publish_peer_info_metric(&peer_key);
                // A retained neighbor never left the managed set: it keeps its
                // slot and announces no second addition.
                let resumed = self.retained_dynamic_reconnected(&peer_key);
                if !resumed {
                    self.dynamic_peer_count += 1;
                    self.refresh_dynamic_neighbor_capacity_metrics();
                }
                // ADR-0112: the accepted child carries the range's pinned
                // external classification and its resolved chains.
                self.refresh_rfc8212_policy_metrics(&peer_key);

                if !resumed {
                    self.publish_peer_added_event(&peer_key);
                }

                // Restore any dead-lettered hot-apply / Route Refresh
                // intent left behind by a prior dynamic-peer auto-
                // removal at this address. Carries the retry across
                // the brief drop-and-recreate window so a transient
                // TCP flap doesn't silently lose a SetPolicy edit.
                self.restore_dead_lettered_pending(peer_ip);

                // Report which range accepted the peer by borrowing the stored
                // attribution (no clone). This read also keeps the field live;
                // the transaction executor is its other consumer.
                if let Some(accepted) = self
                    .peers
                    .get(&peer_key)
                    .and_then(|managed| managed.accepted_dynamic_range.as_ref())
                {
                    connection_log!(
                        self,
                        &peer_key,
                        info,
                        peer = %peer_ip,
                        accepted_prefix = %format_args!("{}/{}", accepted.addr, accepted.prefix_len),
                        accepted_peer_group = %accepted.peer_group,
                        "accepted dynamic neighbor from configured range"
                    );
                }
                return;
            }

            // No dynamic range match either — drop with hint. A connection
            // from this host's own address is mostly a probe such as
            // `rbgp doctor`, so it gets no command to add a neighbor.
            let from_this_host = stream
                .local_addr()
                .is_ok_and(|local| local.ip().to_canonical() == peer_ip.to_canonical());
            self.metrics
                .record_inbound_connection_drop(InboundConnectionDropReason::Unconfigured);
            if from_this_host {
                if let Some(suppressed) = self.own_host_log.should_log() {
                    info!(
                        peer = %peer_ip,
                        suppressed,
                        "connection from this host dropped: a local probe, or a local BGP \
                         speaker that is not configured"
                    );
                }
            } else if let Some(suppressed) = self.unknown_peer_log.should_log() {
                warn!(
                    peer = %peer_ip,
                    hint = %format_args!(
                        "check the remote router's BGP source address first; \
                         if {peer_ip} is the intended neighbor: \
                         rbgp neighbor {peer_ip} add --remote-asn <REMOTE_ASN>"
                    ),
                    suppressed,
                    "inbound connection from unknown peer, dropping"
                );
            }
            return;
        }

        // ADR-0067 step 4 — BFD withholding must cover the passive path too. The
        // active-open lifecycle (`add_peer` / `enable_peer`) withholds `start()`
        // while BFD does not permit BGP, but every inbound sub-case below
        // (`replace_with_inbound`, collision candidates) starts a session
        // directly. Without this gate a peer whose BGP is currently held by BFD
        // could accept an inbound connection and establish BGP anyway. This
        // covers both holds: a strict peer withheld pending BFD-up, and a
        // (strict or non-strict) peer torn down by a BFD-down — in both cases
        // BFD does not currently permit BGP, so we must not re-establish it over
        // a presumed-dead path. Gate on the *current* held state (not the
        // add-time decision) so an established, BFD-up peer still accepts inbound
        // normally; the hold's eventual release starts the session via the
        // normal up→start path.
        let Some(peer_key) = peer_key else {
            let source = PeerKey::new(peer_ip, None, None);
            self.connection_log.accept(&source);
            connection_log!(
                self,
                &source,
                warn,
                peer = %peer_ip,
                "inbound peer lookup missing before BFD gate, dropping"
            );
            return;
        };
        self.connection_log.accept(&peer_key);
        if let Some(expected_local) = self
            .peers
            .get(&peer_key)
            .and_then(|managed| managed.transport_config.local_address)
            && let Err(actual_local) = stream_matches_local_address(&stream, expected_local)
        {
            self.metrics
                .record_inbound_connection_drop(InboundConnectionDropReason::Unconfigured);
            connection_log!(
                self,
                &peer_key,
                warn,
                peer = %peer_key.log_name(),
                expected_local = %expected_local,
                actual_local = ?actual_local,
                "dropping inbound connection: arrived on wrong local address"
            );
            return;
        }
        // ADR-0142 GTSM: an interface-only neighbor's connection may have been
        // accepted under another selector than its peer's: before the listener
        // had one (an inbound learning, or a SYN queued across the binding), or
        // under one a reload has since turned off. Its receive minimum is set
        // from the peer here, before the connection reaches the session.
        if let Some(managed) = self
            .peers
            .get(&peer_key)
            .filter(|_| self.unnumbered_owner_of(&peer_key).is_some())
        {
            let socket = socket2::SockRef::from(&stream);
            let applied = match managed.transport_config.ttl_security_hops {
                Some(hops) => rustbgpd_transport::set_gtsm(&socket, peer_addr, hops),
                // Only an IPv6 socket can carry the learned minimum.
                None if stream.local_addr().is_ok_and(|local| local.is_ipv6()) => {
                    rustbgpd_transport::clear_gtsm_v6(&socket)
                }
                None => Ok(()),
            };
            if let Err(error) = applied {
                connection_log!(
                    self,
                    &peer_key,
                    warn,
                    peer = %peer_key,
                    %error,
                    "rejecting inbound connection: GTSM TTL policy could not be installed"
                );
                return;
            }
        }
        let remote_addr = peer_addr;
        let peer_addr = peer_key.address;
        if self.bfd_withholding(&peer_key) {
            connection_log!(
                self,
                &peer_key,
                info,
                peer = %peer_key.log_name(),
                "BFD — dropping inbound connection while BGP is held"
            );
            return;
        }

        let Some(managed) = self.peers.get(&peer_key) else {
            return;
        };

        if !managed.enabled {
            connection_log!(
                self,
                &peer_key,
                info,
                peer = %peer_key.log_name(),
                "inbound connection for disabled peer, dropping"
            );
            return;
        }
        // Only a positive RFC 4271 collision verdict can skip the query.
        // A negotiated GR reconnect still needs the RFC 4724 takeover path.
        // Publication can lag a close by one scheduling turn, so a simultaneous
        // newcomer may have to retry: RFC 4271 §6.8 favors the Established session.
        if managed.handle().established_without_graceful_restart() {
            connection_log!(
                self,
                &peer_key,
                info,
                peer = %peer_key.log_name(),
                "inbound connection for established peer, dropping"
            );
            return;
        }
        let queried_session_id = managed.session_id();

        // Bounded so an inbound TCP arriving during a TCP-back-pressure
        // wedge on the existing session can't park the peer-manager actor
        // mid-collision-resolution. The outcome keeps a dead session task
        // separate from a query that merely missed the deadline:
        //
        // - SessionGone: the session task has exited, so there is nothing
        //   to collide with. Treat it as `Idle` and take the "accept
        //   immediately" arm — equivalent to the no-session-yet path.
        // - TimedOut: the task may still be alive. The documented cause of
        //   a missed deadline is precisely a TCP-back-pressure wedge, and a
        //   wedged session may be Established — RFC 4271 §6.8 requires the
        //   NEW connection to lose a collision against an Established
        //   session, so treating a timeout as `Idle` would convert a
        //   transient stall into a session reset. Drop the inbound instead:
        //   if the existing session is genuinely wedged-dead, hold-timer
        //   expiry tears it down and the remote's retry then lands in the
        //   genuine `Idle` arm. Losing one inbound attempt is cheap;
        //   tearing down an Established session on a transient stall is
        //   not.
        let current_state = match managed
            .handle()
            .query_state_outcome(PEER_QUERY_TIMEOUT)
            .await
        {
            StateQueryOutcome::State(state) => Some(state),
            StateQueryOutcome::SessionGone => None,
            StateQueryOutcome::TimedOut => {
                self.metrics.record_inbound_connection_drop(
                    InboundConnectionDropReason::SessionStateUnknown,
                );
                connection_log!(
                    self,
                    &peer_key,
                    info,
                    peer = %peer_key.log_name(),
                    "session state query timed out during inbound handling; keeping the existing session and dropping the inbound connection (remote will retry)"
                );
                return;
            }
        };
        let fsm_state = current_state
            .as_ref()
            .map_or(SessionState::Idle, |s| s.fsm_state);

        match fsm_state {
            SessionState::Idle => {
                // MaxPrefixExceeded is sent before the session drives itself
                // to Idle, but it crosses a different manager channel than
                // AcceptInbound. Drain that lossless lane after the bounded
                // state query, then re-check both ownership and admin state:
                // otherwise an inbound reconnect can replace the breached
                // generation in the narrow query/notification race.
                self.drain_ready_session_notifications(Some(&peer_key))
                    .await;
                if !self.peers.contains_key(&peer_key) {
                    // That notice retired a dynamic member, as the drain
                    // ahead of this accept would have: the connection is a
                    // new accept.
                    return Box::pin(self.handle_inbound_in(
                        stream,
                        remote_addr,
                        tcp_ao_info,
                        tcp_ao_generation,
                        vrf,
                    ))
                    .await;
                }
                if !self.peers.get(&peer_key).is_some_and(|managed| {
                    managed.enabled && managed.session_id() == queried_session_id
                }) {
                    connection_log!(
                        self,
                        &peer_key,
                        info,
                        peer = %peer_key.log_name(),
                        "peer ownership or admin state changed during inbound Idle query; dropping connection"
                    );
                    return;
                }
                if let Some(state) = current_state
                    .as_ref()
                    .filter(|state| notification_backoff_holds_inbound(state))
                {
                    self.record_notification_backoff_drop(peer_addr, state, "inbound connection");
                    return;
                }
                // Accept immediately — no collision possible. The replacement
                // keeps the NOTIFICATION streak so the backoff still escalates.
                self.replace_with_inbound(
                    peer_key.clone(),
                    stream,
                    tcp_ao_info,
                    accepted_generation,
                    current_state
                        .as_ref()
                        .map_or(0, |state| state.notification_idle_failures),
                )
                .await;
            }
            SessionState::Established
                if current_state
                    .as_ref()
                    .is_some_and(graceful_restart_negotiated)
                    && self.dynamic_takeover_in_range(&peer_key, Some(tcp_ao_info.is_some())) =>
            {
                // RFC 4724 §4.2: a restarting peer may reconnect before this
                // side sees the old connection fail. The candidate reads the
                // OPEN off this actor; its verdict decides whether the old
                // session is closed as a graceful-restart loss. For a dynamic
                // member this is another dynamic accept, also beside a pending
                // candidate, which it may replace. Refused here, the
                // connection closes before our OPEN: a NOTIFICATION could
                // make the peer back off.
                if self.peers.get(&peer_key).is_some_and(|m| m.is_dynamic) {
                    // The candidate shares the session's identity, so it is
                    // bound to the AS of the session's OPEN, also when that
                    // notice still waits here.
                    if let Some(asn) = current_state.as_ref().and_then(|state| state.peer_asn) {
                        self.learn_remote_asn(&peer_key, asn);
                    }
                    if !self.admit_dynamic_accept(peer_ip) {
                        return;
                    }
                    if !self.dynamic_takeover_admitted(&peer_key) {
                        connection_log!(
                            self,
                            &peer_key,
                            info,
                            peer = %peer_key.log_name(),
                            "inbound connection for established peer whose settings changed, dropping"
                        );
                        return;
                    }
                }
                connection_log!(
                    self,
                    &peer_key,
                    info,
                    peer = %peer_key.log_name(),
                    "inbound connection for established graceful-restart peer, reading its OPEN"
                );
                self.spawn_pending_inbound(
                    peer_key.clone(),
                    stream,
                    tcp_ao_info,
                    accepted_generation,
                    true,
                )
                .await;
            }
            SessionState::Established => {
                // Already established — drop inbound (no collision)
                connection_log!(
                    self,
                    &peer_key,
                    info,
                    peer = %peer_key.log_name(),
                    "inbound connection for established peer, dropping"
                );
            }
            SessionState::Connect | SessionState::Active | SessionState::OpenSent => {
                // Start a live inbound candidate. Parking the raw socket here
                // deadlocks simultaneous active-open: both outbound sessions
                // wait for OPEN while both accepted inbound sockets sit inert.
                connection_log!(
                    self,
                    &peer_key,
                    info,
                    peer = %peer_key.log_name(),
                    state = fsm_state.as_str(),
                    "starting inbound collision candidate"
                );
                self.spawn_pending_inbound(
                    peer_key.clone(),
                    stream,
                    tcp_ao_info,
                    accepted_generation,
                    false,
                )
                .await;
            }
            SessionState::OpenConfirm => {
                // We already have the negotiated identity; start a live inbound
                // candidate and resolve immediately without consulting config's
                // dynamic-neighbor ASN wildcard. If the neighbor opened both
                // connections, this decides nothing before the candidate's OPEN.
                let remote_identity =
                    current_state.and_then(|state| state.remote_router_id.zip(state.peer_asn));
                let started = self
                    .spawn_pending_inbound(
                        peer_key.clone(),
                        stream,
                        tcp_ao_info,
                        accepted_generation,
                        false,
                    )
                    .await;
                if let Some((router_id, peer_asn)) = remote_identity {
                    if started {
                        super::boxed(|| {
                            self.resolve_collision(peer_key, router_id, peer_asn, false, false)
                        })
                        .await;
                    }
                } else {
                    // Shouldn't happen; the live candidate can still notify
                    // us once it receives the peer OPEN.
                    connection_log!(
                        self,
                        &peer_key,
                        warn,
                        peer = %peer_key.log_name(),
                        "OpenConfirm but no negotiated peer identity, waiting for inbound candidate notification"
                    );
                }
            }
        }
    }

    /// Resolve an inbound candidate that has received the peer's OPEN
    /// against the configured (primary) session.
    ///
    /// RFC 4271 §6.8: "a connection collision cannot be detected with
    /// connections that are in Idle, Connect, or Active states", and a
    /// collision with an Established connection closes the new one. The
    /// identifier comparison therefore applies only while the primary is in
    /// `OpenSent` or `OpenConfirm`. The primary's state is read here, when the
    /// OPEN arrives, because it can change after the inbound was accepted.
    ///
    /// The comparison keeps the connection that one of the speakers opened, so
    /// it needs one from each side. When the neighbor opened the primary's
    /// connection too, the candidate replaces it with its own OPEN
    /// (`candidate_open`), whatever the identifiers: the neighbor has most
    /// likely lost the older one. The primary's OPEN then decides nothing.
    ///
    /// The same applies to a connection that we opened once our OPEN there has
    /// gone unanswered for 5 s (`PeerSessionState::open_unanswered`): §6.8
    /// requires the comparison with `OpenConfirm` only, and nothing shows that
    /// the neighbor still has that connection.
    ///
    /// RFC 4724 §4.2 makes one exception: when the primary negotiated
    /// Graceful Restart and `graceful_restart` says the OPEN carries the
    /// capability and is the candidate's own, from a connection accepted
    /// while the primary was already Established, the primary is closed as a
    /// transport failure and the candidate retained. A candidate accepted
    /// before the primary established keeps the rule above, as in FRR.
    pub(super) async fn resolve_collision(
        &mut self,
        peer_key: PeerKey,
        remote_router_id: Ipv4Addr,
        peer_asn: u32,
        candidate_open: bool,
        graceful_restart: bool,
    ) {
        let Some((primary_state, primary_notification_failures)) = self
            .resolve_by_primary_state(&peer_key, candidate_open, graceful_restart)
            .await
        else {
            return;
        };

        let local_id = u32::from(self.router_id);
        let remote_id = u32::from(remote_router_id);
        let equal_router_ids = local_id == remote_id;
        let session_local_asn = self
            .peers
            .get(&peer_key)
            .map_or(self.local_asn, |m| m.transport_config.peer.local_asn);
        let collision_order = match local_id.cmp(&remote_id) {
            // RFC 6286 section 2.3: with equal eBGP identifiers, preserve the
            // connection initiated by the speaker with the larger AS number.
            std::cmp::Ordering::Equal => session_local_asn.cmp(&peer_asn),
            ordering => ordering,
        };

        match collision_order {
            std::cmp::Ordering::Greater => {
                // We win — keep existing session, drop inbound
                connection_log!(
                    self,
                    &peer_key,
                    info,
                    peer = %peer_key.log_name(),
                    local_id = %self.router_id,
                    remote_id = %remote_router_id,
                    local_asn = session_local_asn,
                    peer_asn,
                    equal_router_ids,
                    primary_state = primary_state.as_str(),
                    rule = "identifier_comparison",
                    "collision: local wins, dropping inbound"
                );
                self.drop_collision_candidate(&peer_key, "local-wins collision loser")
                    .await;
            }
            std::cmp::Ordering::Less => {
                // Remote wins — dump existing, accept inbound
                connection_log!(
                    self,
                    &peer_key,
                    info,
                    peer = %peer_key.log_name(),
                    local_id = %self.router_id,
                    remote_id = %remote_router_id,
                    local_asn = session_local_asn,
                    peer_asn,
                    equal_router_ids,
                    primary_state = primary_state.as_str(),
                    rule = "identifier_comparison",
                    "collision: remote wins, replacing with inbound"
                );
                if let Some(promoted) = self
                    .claim_pending_inbound(&peer_key, PrimaryRetirement::CollisionDump)
                    .await
                {
                    self.finish_inbound_promotion(
                        &peer_key,
                        promoted,
                        PrimaryRetirement::CollisionDump,
                        "remote-wins collision loser",
                        primary_notification_failures,
                    )
                    .await;
                }
            }
            std::cmp::Ordering::Equal => {
                // Equal iBGP identifiers are rejected during OPEN negotiation.
                // If inconsistent metadata reaches here, do not promote it.
                connection_log!(
                    self,
                    &peer_key,
                    warn,
                    peer = %peer_key.log_name(),
                    router_id = %self.router_id,
                    local_asn = session_local_asn,
                    peer_asn,
                    primary_state = primary_state.as_str(),
                    rule = "identifier_comparison",
                    "collision: equal router-id and AS, dropping inbound"
                );
                self.drop_collision_candidate(&peer_key, "equal-identity collision loser")
                    .await;
            }
        }
    }

    fn can_take_over_established_primary(
        &self,
        peer_key: &PeerKey,
        graceful_restart: bool,
        primary: Option<&PeerSessionState>,
    ) -> bool {
        graceful_restart
            && primary.is_some_and(graceful_restart_negotiated)
            && self.peers.get(peer_key).is_some_and(|m| m.enabled)
            && self.dynamic_takeover_admitted(peer_key)
            && !self.bfd_withholding(peer_key)
    }

    /// Apply the rules that do not compare identifiers. Returns the
    /// primary's state and NOTIFICATION streak when it is `OpenSent` or
    /// `OpenConfirm` on a connection that we opened and the caller must
    /// compare; otherwise the candidate has been promoted or dropped, or waits
    /// for its own OPEN.
    #[expect(
        clippy::too_many_lines,
        reason = "one arm for each state of the primary keeps the rules comparable"
    )]
    async fn resolve_by_primary_state(
        &mut self,
        peer_key: &PeerKey,
        candidate_open: bool,
        graceful_restart: bool,
    ) -> Option<(SessionState, u32)> {
        let managed = self.peers.get(peer_key)?;

        let primary = match managed
            .handle()
            .query_state_outcome(PEER_QUERY_TIMEOUT)
            .await
        {
            StateQueryOutcome::State(state) => Some(state),
            // The primary task has exited: it has no connection either.
            StateQueryOutcome::SessionGone => None,
            StateQueryOutcome::TimedOut => {
                // As on accept: a wedged primary may be Established, so a
                // missed deadline must not tear it down. The remote retries.
                self.metrics.record_inbound_connection_drop(
                    InboundConnectionDropReason::SessionStateUnknown,
                );
                connection_log!(
                    self,
                    peer_key,
                    info,
                    peer = %peer_key.log_name(),
                    primary_state = "unknown",
                    rule = "primary_state_unknown",
                    "collision: primary state query timed out, dropping inbound"
                );
                self.drop_collision_candidate(peer_key, "unknown-primary collision loser")
                    .await;
                return None;
            }
        };

        let primary_state = primary
            .as_ref()
            .map_or(SessionState::Idle, |state| state.fsm_state);
        match primary_state {
            SessionState::Idle | SessionState::Connect | SessionState::Active => {
                let enabled = self.peers.get(peer_key).is_some_and(|m| m.enabled);
                if enabled && !self.bfd_withholding(peer_key) {
                    if !primary
                        .as_ref()
                        .is_some_and(notification_backoff_holds_inbound)
                    {
                        connection_log!(
                            self,
                            peer_key,
                            info,
                            peer = %peer_key.log_name(),
                            primary_state = primary_state.as_str(),
                            rule = "no_primary_connection",
                            "collision: no primary connection, promoting inbound"
                        );
                    }
                    // The primary had no connection when queried, but its
                    // outbound dial can still connect during candidate sync
                    // and claim. Retiring it with `PrimaryRetirement::CollisionDump`
                    // stays silent if it is still in Idle/Connect/Active and
                    // sends Cease 6/7 (never Administrative Shutdown 6/2) if it
                    // reached OpenSent/OpenConfirm in between.
                    self.promote_pending_inbound_unless_backoff(peer_key, primary.as_ref())
                        .await;
                } else {
                    connection_log!(
                        self,
                        peer_key,
                        info,
                        peer = %peer_key.log_name(),
                        primary_state = primary_state.as_str(),
                        rule = "no_primary_connection",
                        "collision: no primary connection but BGP is held, dropping inbound"
                    );
                    self.drop_collision_candidate(peer_key, "held-peer collision candidate")
                        .await;
                }
                None
            }
            SessionState::Established
                if self.can_take_over_established_primary(
                    peer_key,
                    graceful_restart,
                    primary.as_ref(),
                ) =>
            {
                let failures = primary.map_or(0, |state| state.notification_idle_failures);
                connection_log!(
                    self,
                    peer_key,
                    info,
                    peer = %peer_key.log_name(),
                    primary_state = primary_state.as_str(),
                    rule = "graceful_restart_reconnect",
                    "collision: graceful-restart peer reconnected, closing the established primary"
                );
                if let Some(promoted) = self
                    .claim_pending_inbound(peer_key, PrimaryRetirement::GracefulRestart)
                    .await
                {
                    let retirement = PrimaryRetirement::GracefulRestart;
                    let ctx = "graceful-restart reconnect old primary";
                    self.finish_inbound_promotion(peer_key, promoted, retirement, ctx, failures)
                        .await;
                }
                None
            }
            SessionState::Established => {
                connection_log!(
                    self,
                    peer_key,
                    info,
                    peer = %peer_key.log_name(),
                    primary_state = primary_state.as_str(),
                    rule = "primary_established",
                    "collision: primary established, dropping inbound"
                );
                self.drop_collision_candidate(peer_key, "established-primary collision loser")
                    .await;
                None
            }
            SessionState::OpenSent | SessionState::OpenConfirm
                if primary
                    .as_ref()
                    .is_some_and(|state| state.connection_accepted || state.open_unanswered) =>
            {
                if candidate_open {
                    connection_log!(
                        self,
                        peer_key,
                        info,
                        peer = %peer_key.log_name(),
                        primary_state = primary_state.as_str(),
                        rule = "newer_neighbor_connection",
                        "collision: the neighbor opened the older connection too or never answered on it, promoting the newer one"
                    );
                    self.promote_pending_inbound(
                        peer_key,
                        primary.map_or(0, |state| state.notification_idle_failures),
                    )
                    .await;
                }
                None
            }
            SessionState::OpenSent | SessionState::OpenConfirm => Some((
                primary_state,
                primary.map_or(0, |state| state.notification_idle_failures),
            )),
        }
    }

    /// Count and (throttled) log an inbound connection held by the neighbor's
    /// escalated NOTIFICATION reconnect wait.
    pub(super) fn record_notification_backoff_drop(
        &mut self,
        peer: std::net::IpAddr,
        primary: &PeerSessionState,
        connection: &'static str,
    ) {
        self.metrics
            .record_inbound_connection_drop(InboundConnectionDropReason::NotificationBackoff);
        if let Some(suppressed) = self.notification_backoff_log.should_log() {
            info!(
                peer = %peer,
                connection,
                notification_failures = primary.notification_idle_failures,
                reconnect_in_secs = primary.reconnect_in_secs,
                suppressed,
                "dropping inbound connection while the neighbor waits out its NOTIFICATION reconnect backoff"
            );
        }
    }

    /// Promote the pending candidate over a primary that has no connection,
    /// carrying the primary's NOTIFICATION streak. While the primary waits out
    /// an escalated NOTIFICATION reconnect wait the candidate is dropped
    /// instead, as is a dynamic member's restart reconnect that its range or
    /// settings no longer admit. Returns whether it was promoted.
    pub(super) async fn promote_pending_inbound_unless_backoff(
        &mut self,
        peer_key: &PeerKey,
        primary: Option<&PeerSessionState>,
    ) -> bool {
        if let Some(state) = primary.filter(|state| notification_backoff_holds_inbound(state)) {
            if let Some(pending) = self
                .peers
                .get_mut(peer_key)
                .and_then(|m| m.pending_inbound.take())
            {
                self.record_notification_backoff_drop(
                    peer_key.address,
                    state,
                    "collision candidate",
                );
                let _ = self
                    .quiesce_retiring_session(
                        peer_key,
                        pending.session_id,
                        pending.handle,
                        "notification-backoff pending inbound",
                        true,
                    )
                    .await;
            }
            return false;
        }
        if self.restart_reconnect_pending(peer_key) && !self.dynamic_takeover_admitted(peer_key) {
            connection_log!(
                self,
                peer_key,
                info,
                peer = %peer_key,
                "the member's range or settings changed while its reconnect was pending; dropping the reconnect"
            );
            self.drop_collision_candidate(peer_key, "unadmitted restart reconnect")
                .await;
            return false;
        }
        self.promote_pending_inbound(
            peer_key,
            primary.map_or(0, |state| state.notification_idle_failures),
        )
        .await
    }

    /// Whether `peer_key`'s candidate was accepted to replace its Established
    /// Graceful Restart session.
    pub(super) fn restart_reconnect_pending(&self, peer_key: &PeerKey) -> bool {
        self.peers
            .get(peer_key)
            .and_then(|managed| managed.pending_inbound.as_ref())
            .is_some_and(|pending| pending.restart_reconnect)
    }

    /// Close the pending inbound candidate with Cease 6/7.
    async fn drop_collision_candidate(&mut self, peer_key: &PeerKey, context: &'static str) {
        if let Some(pending) = self
            .peers
            .get_mut(peer_key)
            .and_then(|m| m.pending_inbound.take())
        {
            self.quiesce_retiring_session(
                peer_key,
                pending.session_id,
                pending.handle,
                context,
                true,
            )
            .await;
        }
    }

    pub(super) fn promote_pending_inbound_handle(
        &mut self,
        peer_key: &PeerKey,
    ) -> Option<(PeerHandle, u64, u64)> {
        let pending = self.peers.get_mut(peer_key)?.pending_inbound.take()?;
        let new_session_id = pending.session_id;
        // One publication: the roster names the candidate's session together
        // with its RIB identity.
        let batch = self.peers.begin_batch();
        self.promote_retained_dynamic_candidate(peer_key, new_session_id);
        let replaced = self
            .peers
            .replace_handle(peer_key, pending.handle, new_session_id);
        self.peers.end_batch(batch);
        let (old_handle, old_session_id) = replaced?;
        if let Some((_, slot)) = self.peers.recovery_session_mut(peer_key, new_session_id) {
            *slot = pending.recovery_reset;
        }
        self.register_session(new_session_id, peer_key);
        Some((old_handle, old_session_id, new_session_id))
    }

    /// A candidate that fell to Idle after reporting its OPEN (collision
    /// verdict timeout, peer NOTIFICATION, TCP loss) has already queued
    /// `BackToIdle` behind that report. Consume it before transferring
    /// ownership, so a dead candidate is dropped rather than installed as
    /// primary in place of a retired live one.
    async fn drain_before_candidate_promotion(&mut self, peer_key: &PeerKey) {
        Box::pin(self.drain_ready_session_notifications(Some(peer_key))).await;
    }

    /// Reserve the pending candidate before any ownership changes, then
    /// install it as primary. The drain is not an ownership fence: the
    /// candidate can still fall to Idle after it (its verdict timer, a peer
    /// NOTIFICATION, TCP loss). The candidate's own reply settles that, so a
    /// candidate that is Idle, exited, or unconfirmed is dropped and the
    /// primary is never retired for it. Returns what
    /// [`Self::finish_inbound_promotion`] takes.
    ///
    /// The candidate is synced from the managed peer BEFORE the claim. Its
    /// session handles commands in order, so the claim reply is the last word
    /// on whether it is still viable: a hold or verdict timer that expires
    /// during the sync marks it lost, the claim answers `false`, and the
    /// primary is kept. Claiming first would let a candidate that died during
    /// the sync be promoted over a viable primary.
    async fn claim_pending_inbound(
        &mut self,
        peer_key: &PeerKey,
        retirement: PrimaryRetirement,
    ) -> Option<(PeerHandle, u64, u64)> {
        self.drain_before_candidate_promotion(peer_key).await;
        let claim = match self.sync_promotion_candidate(peer_key).await {
            Ok(()) => {
                self.peers
                    .get(peer_key)?
                    .pending_inbound
                    .as_ref()?
                    .handle
                    .claim_collision_promotion_timeout(PEER_LIFECYCLE_COMMAND_TIMEOUT)
                    .await
            }
            Err(error) => {
                connection_log!(
                    self,
                    peer_key,
                    warn,
                    peer = %peer_key.log_name(),
                    %error,
                    "collision candidate did not accept the current session settings; keeping the primary"
                );
                Err(error)
            }
        };
        let collision_dump = match claim {
            Ok(true)
                if self
                    .retire_primary_for_promotion(peer_key, retirement)
                    .await =>
            {
                let promoted = self.promote_pending_inbound_handle(peer_key)?;
                self.transfer_restored_primary(peer_key, promoted.1, promoted.2);
                return Some(promoted);
            }
            // RFC 4271 §6.8: the primary established while this collision
            // was resolved, so it wins and the claimed candidate is closed.
            Ok(true) => true,
            Ok(false) => {
                connection_log!(
                    self,
                    peer_key,
                    info,
                    peer = %peer_key.log_name(),
                    "collision candidate fell to Idle before promotion; keeping the primary"
                );
                false
            }
            // A timed-out command may still be handled later, so a live
            // candidate is closed as a collision loser.
            Err(error) => {
                connection_log!(
                    self,
                    peer_key,
                    warn,
                    peer = %peer_key.log_name(),
                    %error,
                    "collision candidate did not confirm promotion; keeping the primary"
                );
                true
            }
        };
        let pending = self.peers.get_mut(peer_key)?.pending_inbound.take()?;
        let _ = self
            .quiesce_retiring_session(
                peer_key,
                pending.session_id,
                pending.handle,
                "unclaimed collision candidate",
                collision_dump,
            )
            .await;
        None
    }

    /// End the primary before its claimed candidate replaces it, unless it is
    /// Established: the primary's state was read when the candidate's OPEN
    /// arrived, and its peer's KEEPALIVE can land during the claim. The
    /// session decides in one actor turn, sending Cease/7 for a
    /// [`PrimaryRetirement::CollisionDump`], so an Established primary is
    /// never dumped. [`PrimaryRetirement::GracefulRestart`] inverts the
    /// check: only an Established Graceful Restart primary is closed. `true`
    /// when the primary is gone; `false` keeps it, including when it did not
    /// answer, since a wedged primary may be Established. A timed-out command
    /// is withdrawn ([`rustbgpd_transport::CommandTicket`]), so a primary that
    /// reads it later keeps running instead of leaving the peer without one.
    async fn retire_primary_for_promotion(
        &mut self,
        peer_key: &PeerKey,
        retirement: PrimaryRetirement,
    ) -> bool {
        let Some(primary) = self.peers.get(peer_key) else {
            return false;
        };
        let session_id = primary.session_id();
        let commands = primary.handle().commands_sender();
        // Its teardown notifications belong to a retiring session, as they
        // would after the handle swap.
        self.retiring_sessions.insert(session_id, peer_key.clone());
        let retired = match retirement {
            PrimaryRetirement::CollisionDump => {
                self.await_session_sweep(PeerHandle::collision_dump_unless_established_with(
                    commands,
                    PEER_LIFECYCLE_COMMAND_TIMEOUT,
                ))
                .await
            }
            PrimaryRetirement::GracefulRestart => {
                self.await_session_sweep(PeerHandle::close_for_graceful_restart_with(
                    commands,
                    PEER_LIFECYCLE_COMMAND_TIMEOUT,
                ))
                .await
            }
        };
        match retired {
            Ok(true)
            | Err(
                rustbgpd_transport::PeerCommandError::SessionExited
                | rustbgpd_transport::PeerCommandError::ReplyDropped,
            ) => true,
            Ok(false) if matches!(retirement, PrimaryRetirement::GracefulRestart) => {
                connection_log!(
                    self,
                    peer_key,
                    info,
                    peer = %peer_key.log_name(),
                    rule = "graceful_restart_reconnect",
                    "collision: primary no longer an established graceful-restart session, dropping inbound"
                );
                self.retiring_sessions.remove(&session_id);
                false
            }
            Ok(false) => {
                connection_log!(
                    self,
                    peer_key,
                    info,
                    peer = %peer_key.log_name(),
                    primary_state = "established",
                    rule = "primary_established",
                    "collision: primary established before promotion, dropping inbound"
                );
                self.retiring_sessions.remove(&session_id);
                false
            }
            Err(error) => {
                connection_log!(
                    self,
                    peer_key,
                    warn,
                    peer = %peer_key.log_name(),
                    %error,
                    "collision: primary did not confirm it can be replaced; keeping the primary"
                );
                self.retiring_sessions.remove(&session_id);
                false
            }
        }
    }

    /// The candidate copied the managed policies and session knobs when it
    /// was spawned. A later edit (SIGHUP generation, gRPC policy or knob
    /// change, peer-group reshape, honor toggle, dataset) reached only the
    /// primary. Reassert the current managed state on the candidate before it
    /// is claimed and promoted: it holds its KEEPALIVE until activation, so
    /// these commands precede its `PeerUp` and its first export already uses
    /// the current chain. Promotion is the one place a candidate becomes
    /// the session, so this one sync covers every mutation path.
    async fn sync_promotion_candidate(
        &self,
        peer_key: &PeerKey,
    ) -> Result<(), rustbgpd_transport::PeerCommandError> {
        let Some(managed) = self.peers.get(peer_key) else {
            return Ok(());
        };
        let Some(pending) = managed.pending_inbound.as_ref() else {
            return Ok(());
        };
        let handle = &pending.handle;
        let config = &managed.transport_config;
        handle
            .update_import_policy_timeout(
                managed.import_policy.clone(),
                // The chain the manager already runs for this neighbor.
                rustbgpd_transport::ImportPolicyInstall::Restore,
                PEER_POLICY_UPDATE_TIMEOUT,
            )
            .await?;
        handle
            .update_export_policy_timeout(managed.export_policy.clone(), PEER_POLICY_UPDATE_TIMEOUT)
            .await?;
        handle
            .update_graceful_shutdown_timeout(
                managed.advertise_graceful_shutdown,
                PEER_POLICY_UPDATE_TIMEOUT,
            )
            .await?;
        handle
            .update_runtime_config_timeout(
                config.max_prefixes,
                config.max_prefixes_ipv4,
                config.max_prefixes_ipv6,
                config.max_prefixes_received_ipv4,
                config.max_prefixes_received_ipv6,
                config.max_prefixes_family,
                config.max_prefix_action,
                config.max_prefix_warning_percent,
                config.gr_stale_routes_time,
                config.gr_peer_restart_time_max,
                config.local_ipv6_nexthop,
                config.remove_private_as,
                config.retain_pre_policy,
                // The knobs the manager already runs for this neighbor.
                false,
                PEER_POLICY_UPDATE_TIMEOUT,
            )
            .await
            .map(|_| ())
    }

    pub(super) async fn promote_pending_inbound(
        &mut self,
        peer_key: &PeerKey,
        primary_notification_failures: u32,
    ) -> bool {
        let Some(promoted) = self
            .claim_pending_inbound(peer_key, PrimaryRetirement::CollisionDump)
            .await
        else {
            return false;
        };
        self.finish_inbound_promotion(
            peer_key,
            promoted,
            PrimaryRetirement::CollisionDump,
            "promote pending inbound old primary",
            primary_notification_failures,
        )
        .await;
        true
    }

    /// Retire the old primary returned by [`Self::promote_pending_inbound_handle`]
    /// as `(old_handle, old_session_id, new_session_id)`, then activate the
    /// promoted session with the old primary's NOTIFICATION streak. The claim
    /// already ended the old primary's session (with Cease/7 for a collision
    /// loser); this joins its task.
    async fn finish_inbound_promotion(
        &mut self,
        peer_key: &PeerKey,
        (old_handle, old_session_id, new_session_id): (PeerHandle, u64, u64),
        retirement: PrimaryRetirement,
        context: &'static str,
        primary_notification_failures: u32,
    ) {
        let retained_connection = old_handle.retained_connection_state();
        let import_claim_predates_change = old_handle.import_claim_predates_change();
        let registration = old_handle.rib_registration_state();
        let end_retention = old_handle.session_end_retention_state();
        self.retiring_sessions
            .insert(old_session_id, peer_key.clone());
        let _ = self
            .shutdown_handle_bounded(peer_key.address, context, old_handle)
            .await;
        let end_retention = end_retention.get();
        // A primary that left Established by itself, before the promotion
        // could close it, reported its end too.
        if matches!(retirement, PrimaryRetirement::GracefulRestart) || end_retention.established {
            // Carry the retired dynamic primary's reported retention before
            // draining notifications: if the promoted candidate already went
            // idle while the old session closed, its BackToIdle resumes this
            // record instead of deleting the member and its stale routes.
            self.retain_dynamic_after_graceful_takeover(
                peer_key,
                old_session_id,
                new_session_id,
                &registration,
                end_retention,
                import_claim_predates_change,
            );
        }
        if let Some(managed) = self.peers.get(peer_key)
            && managed.session_id() == new_session_id
        {
            managed
                .handle()
                .inherit_retained_connection(&retained_connection);
            managed
                .handle()
                .inherit_rib_registration(&registration, old_session_id);
            managed
                .handle()
                .rib_registration_state()
                .commit_collision_promotion();
        }
        Box::pin(self.drain_ready_session_notifications(Some(peer_key))).await;
        self.retiring_sessions.remove(&old_session_id);
        self.unregister_session(old_session_id);
        self.activate_promoted_max_prefix_metrics(
            peer_key,
            new_session_id,
            primary_notification_failures,
        )
        .await;
    }

    async fn activate_promoted_max_prefix_metrics(
        &self,
        peer_key: &PeerKey,
        expected_session_id: u64,
        primary_notification_failures: u32,
    ) {
        let Some(managed) = self.peers.get(peer_key) else {
            return;
        };
        if managed.session_id() != expected_session_id {
            connection_log!(
                self,
                peer_key,
                warn,
                peer = %peer_key.log_name(),
                expected_session_id,
                current_session_id = managed.session_id(),
                "skipping stale max-prefix metric ownership transfer"
            );
            return;
        }
        if let Err(error) = managed
            .handle()
            .activate_max_prefix_metrics_timeout(
                primary_notification_failures,
                PEER_LIFECYCLE_COMMAND_TIMEOUT,
            )
            .await
        {
            // Missing gauges are safer than allowing a collision loser to
            // publish or reap the winner's shared peer label.
            connection_log!(
                self,
                peer_key,
                warn,
                peer = %peer_key.log_name(),
                session_id = expected_session_id,
                %error,
                "failed to activate promoted session max-prefix metrics"
            );
        }
    }

    /// End a primary that was read as Idle, unless its own dial has established
    /// since: RFC 4271 §6.8 keeps that session, and `true` is returned. One that
    /// does not answer in time may be Established, so it is kept too, as in
    /// [`Self::retire_primary_for_promotion`].
    async fn keep_primary_established_since_idle(&mut self, peer_key: &PeerKey) -> bool {
        let Some(primary) = self.peers.get(peer_key) else {
            return false;
        };
        let commands = primary.handle().commands_sender();
        let dumped = self
            .await_session_sweep(PeerHandle::collision_dump_unless_established_with(
                commands,
                PEER_LIFECYCLE_COMMAND_TIMEOUT,
            ))
            .await;
        match dumped {
            Ok(false) => {
                connection_log!(
                    self,
                    peer_key,
                    info,
                    peer = %peer_key.log_name(),
                    "primary established before its replacement, dropping inbound"
                );
                true
            }
            Ok(true)
            | Err(
                rustbgpd_transport::PeerCommandError::SessionExited
                | rustbgpd_transport::PeerCommandError::ReplyDropped,
            ) => false,
            Err(error) => {
                connection_log!(
                    self,
                    peer_key,
                    warn,
                    peer = %peer_key.log_name(),
                    %error,
                    "primary did not confirm it can be replaced, dropping inbound"
                );
                true
            }
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one replacement, from its last refusal to the start of the new session"
    )]
    pub(super) async fn replace_with_inbound(
        &mut self,
        peer_key: PeerKey,
        stream: TcpStream,
        tcp_ao_info: Option<TcpAoInfoSnapshot>,
        tcp_ao_generation: TcpAoRotationGeneration,
        notification_idle_failures: u32,
    ) {
        if self.refuse_inbound_behind_deferred_cleanup(&peer_key, false) {
            return;
        }
        let session_id = self.allocate_session_id();
        let projected_keyring = if tcp_ao_info.is_some() {
            let Some(is_dynamic) = self.peers.get(&peer_key).map(|managed| managed.is_dynamic)
            else {
                return;
            };
            match self.deletion_accept_keyring(&peer_key, is_dynamic, tcp_ao_generation) {
                Ok(projected) => projected,
                Err(error) => {
                    connection_log!(
                        self,
                        &peer_key,
                        warn,
                        peer = %peer_key.log_name(),
                        error,
                        "rejecting desired-generation TCP-AO replacement without an exact deletion projection"
                    );
                    return;
                }
            }
        } else {
            None
        };
        if Box::pin(self.keep_primary_established_since_idle(&peer_key)).await {
            return;
        }
        let replacement = {
            let Some(managed) = self.peers.get(&peer_key) else {
                return;
            };

            // Replay the operator-driven RFC 8326 toggle on the new
            // session so a flap or collision-replace doesn't silently
            // drop the GShut state mid-maintenance.
            let advertise_graceful_shutdown = managed.advertise_graceful_shutdown;
            let tcp_ao_selected_owner = tcp_ao_info
                .as_ref()
                .map(|_| accepted_selected_owner(managed));
            let mut transport_config =
                self.session_transport(&peer_key, managed.transport_config.clone());
            // Inherit the old primary's final registration after joining it below.
            transport_config.supersedes_session = None;
            transport_config.quiet_connection = self.connection_log.quiet(&peer_key);
            if let Some(keyring) = projected_keyring {
                transport_config.tcp_ao = Some(keyring);
            }
            PeerHandle::spawn_inbound_at_tcp_ao_generation(
                transport_config,
                self.metrics.clone(),
                self.rib_for(&peer_key),
                managed.import_policy.clone(),
                managed.export_policy.clone(),
                stream,
                Some(self.session_notify_tx.clone()),
                Some(self.session_notification_event_tx.clone()),
                Some(self.session_lifecycle_tx.clone()),
                self.session_bmp_tx(&peer_key),
                self.validation_rx.clone(),
                advertise_graceful_shutdown,
                SessionIdentity::primary(session_id),
                tcp_ao_info,
                tcp_ao_selected_owner,
                tcp_ao_generation,
                self.fleet_ingest.clone(),
            )
        };
        let Some((old_handle, old_session_id)) =
            self.peers
                .replace_handle(&peer_key, replacement, session_id)
        else {
            return;
        };
        self.register_session(session_id, &peer_key);
        #[cfg(test)]
        self.hold_retirement_for_test().await;

        // Capture through shutdown: its final SessionDown may change retention.
        let retained_connection = old_handle.retained_connection_state();
        let registration = old_handle.rib_registration_state();
        // Retire the old primary as a collision loser so if its outbound dial
        // connected before teardown it receives Cease/7 rather than Cease/2,
        // while staying silent if it never left Idle/Connect/Active.
        let _ = self
            .quiesce_retiring_session(
                &peer_key,
                old_session_id,
                old_handle,
                "replace with inbound old primary",
                true,
            )
            .await;

        // Start the new inbound session — trigger TcpConnectionConfirmed
        let Some(managed) = self.peers.get(&peer_key) else {
            return;
        };
        // No manager link-check dispatch runs during the awaited replacement;
        // install the stopped actor's provenance before starting its successor.
        if managed.session_id() == session_id {
            managed
                .handle()
                .inherit_retained_connection(&retained_connection);
            managed
                .handle()
                .inherit_rib_registration(&registration, old_session_id);
        }
        if !managed.enabled {
            connection_log!(
                self,
                &peer_key,
                info,
                peer = %peer_key.log_name(),
                "inbound replacement remains stopped by terminal peer latch"
            );
            return;
        }
        if let Err(e) = managed
            .handle()
            .start_inbound_timeout(notification_idle_failures, PEER_LIFECYCLE_COMMAND_TIMEOUT)
            .await
        {
            connection_log!(
                self,
                &peer_key,
                warn,
                peer = %peer_key.log_name(),
                error = %e,
                "failed to start inbound session"
            );
        } else {
            connection_log!(
                self,
                &peer_key,
                info,
                peer = %peer_key.log_name(),
                "inbound session started"
            );
        }
    }
}

#[cfg(test)]
mod generation_tests {
    use super::*;

    fn ao_key(
        secret: &str,
        send_id: u8,
        recv_id: u8,
        preferred: bool,
        deprecated: bool,
    ) -> rustbgpd_transport::TcpAoConfig {
        rustbgpd_transport::TcpAoConfig {
            key: secret.into(),
            send_id,
            recv_id,
            algorithm: rustbgpd_transport::TcpAoAlgorithm::HmacSha256,
            preferred,
            deprecated,
        }
    }

    fn accepted_snapshot(
        owner: rustbgpd_transport::listener::TcpAoSelectedOwner,
        keyring: &rustbgpd_transport::TcpAoKeyring,
    ) -> TcpAoInfoSnapshot {
        let selected = keyring.selected().unwrap();
        TcpAoInfoSnapshot {
            has_current_key: true,
            has_rnext_key: true,
            ao_required: true,
            accept_icmps: false,
            current_key: selected.send_id,
            rnext_key: selected.recv_id,
            pkt_good: 1,
            pkt_bad: 0,
            pkt_key_not_found: 0,
            pkt_ao_required: 0,
            pkt_dropped_icmp: 0,
            keys: keyring
                .iter()
                .map(|key| rustbgpd_transport::TcpAoKeyState {
                    peer: owner.peer,
                    prefix_len: owner.prefix_len,
                    send_id: key.send_id,
                    recv_id: key.recv_id,
                    algorithm: key.algorithm,
                    is_current: key.send_id == selected.send_id,
                    is_rnext: key.recv_id == selected.recv_id,
                    preferred: key.preferred,
                    deprecated: key.deprecated,
                    vrf_ifindex: None,
                    pkt_good: 1,
                    pkt_bad: 0,
                })
                .collect(),
        }
    }

    #[test]
    fn desired_generation_accept_projects_retained_deletion_inventory_before_peer_apply() {
        let one = TcpAoRotationGeneration::STARTUP;
        let two = TcpAoRotationGeneration::new(2).unwrap();
        let peer = PeerKey::new("192.0.2.9".parse().unwrap(), None, None);
        let survivor = ao_key("successor", 2, 12, true, false);
        let desired = rustbgpd_transport::TcpAoKeyring(vec![survivor]);
        let dynamic_owner = rustbgpd_transport::TcpAoListenerKey {
            owner: rustbgpd_transport::TcpAoListenerOwnerKind::Dynamic,
            peer: "192.0.2.0".parse().unwrap(),
            prefix_len: 24,
            config: desired.clone(),
        };
        let retained = TcpAoDesiredInventory {
            generation: two,
            operation: rustbgpd_transport::TcpAoRotationOperation::Delete,
            listener_keys: vec![dynamic_owner],
            static_keyrings: vec![(peer.clone(), desired.clone())],
        };
        let deleting = rustbgpd_transport::TcpAoRotationStatus {
            desired: two,
            applied: one,
            phase: rustbgpd_transport::TcpAoRotationPhase::Deleting,
            last_error: None,
        };

        let dynamic = deletion_accept_keyring(&peer, true, two, &deleting, Some(&retained))
            .unwrap()
            .unwrap();
        let static_ring = deletion_accept_keyring(&peer, false, two, &deleting, Some(&retained))
            .unwrap()
            .unwrap();
        assert_eq!(dynamic, desired);
        assert_eq!(static_ring, desired);
        assert!(
            deletion_accept_keyring(&peer, true, one, &deleting, Some(&retained))
                .unwrap()
                .is_none()
        );
        assert!(deletion_accept_keyring(&peer, true, two, &deleting, None).is_err());
    }

    #[test]
    fn post_apply_dynamic_accept_prunes_only_absent_deprecated_key_from_old_config() {
        let two = TcpAoRotationGeneration::new(2).unwrap();
        let peer = PeerKey::new("192.0.2.9".parse().unwrap(), None, None);
        let owner = rustbgpd_transport::listener::TcpAoSelectedOwner {
            owner: rustbgpd_transport::TcpAoListenerOwnerKind::Dynamic,
            peer: "192.0.2.0".parse().unwrap(),
            prefix_len: 24,
        };
        let retired = ao_key("retired", 1, 11, false, true);
        let survivor = ao_key("successor", 2, 12, true, false);
        let desired = rustbgpd_transport::TcpAoKeyring(vec![survivor.clone()]);
        let accepted = accepted_snapshot(owner, &desired);
        let idle = rustbgpd_transport::TcpAoRotationStatus {
            desired: two,
            applied: two,
            phase: rustbgpd_transport::TcpAoRotationPhase::Idle,
            last_error: None,
        };
        assert!(
            deletion_accept_keyring(&peer, true, two, &idle, None)
                .unwrap()
                .is_none()
        );

        let mut stale_config = rustbgpd_transport::TcpAoKeyring(vec![retired.clone(), survivor]);
        reconcile_selected_owner_metadata(&mut stale_config, owner, &accepted).unwrap();
        assert_eq!(stale_config, desired);

        let mut unsafe_config = rustbgpd_transport::TcpAoKeyring(vec![
            rustbgpd_transport::TcpAoConfig {
                deprecated: false,
                ..retired
            },
            desired.0[0].clone(),
        ]);
        assert!(reconcile_selected_owner_metadata(&mut unsafe_config, owner, &accepted).is_err());
        assert_eq!(unsafe_config.0.len(), 2);
    }

    #[test]
    fn deletion_projection_is_wired_to_all_protected_inbound_spawn_paths() {
        let source = include_str!("inbound.rs");
        let needle = concat!("match self.", "deletion_accept_keyring");
        assert_eq!(
            source.matches(needle).count(),
            3,
            "pending collision, fresh dynamic, and replacement accepts must all project the retained deletion inventory"
        );
    }

    #[test]
    fn protected_accept_requires_exact_applied_generation() {
        let one = TcpAoRotationGeneration::STARTUP;
        let two = TcpAoRotationGeneration::new(2).unwrap();
        let idle = rustbgpd_transport::TcpAoRotationStatus {
            desired: two,
            applied: two,
            phase: rustbgpd_transport::TcpAoRotationPhase::Idle,
            last_error: None,
        };
        assert!(tcp_ao_accept_generation_valid(true, Some(two), &idle));
        assert!(!tcp_ao_accept_generation_valid(true, Some(one), &idle));
        assert!(!tcp_ao_accept_generation_valid(true, None, &idle));
        assert!(tcp_ao_accept_generation_valid(false, None, &idle));
        assert!(!tcp_ao_accept_generation_valid(false, Some(two), &idle));

        let applying = rustbgpd_transport::TcpAoRotationStatus {
            phase: rustbgpd_transport::TcpAoRotationPhase::AddOnly,
            ..idle.clone()
        };
        assert!(tcp_ao_accept_generation_valid(true, Some(two), &applying));
        assert!(!tcp_ao_accept_generation_valid(true, Some(one), &applying));

        let applying = rustbgpd_transport::TcpAoRotationStatus {
            desired: two,
            applied: one,
            phase: rustbgpd_transport::TcpAoRotationPhase::AddOnly,
            last_error: None,
        };
        assert!(tcp_ao_accept_generation_valid(true, Some(one), &applying));
        assert!(tcp_ao_accept_generation_valid(true, Some(two), &applying));
        assert!(!tcp_ao_accept_generation_valid(
            true,
            TcpAoRotationGeneration::new(3),
            &applying
        ));

        let failed = rustbgpd_transport::TcpAoRotationStatus {
            desired: two,
            applied: one,
            phase: rustbgpd_transport::TcpAoRotationPhase::AddOnlyFailed,
            last_error: Some("listener apply failed".to_string()),
        };
        assert!(tcp_ao_accept_generation_valid(true, Some(one), &failed));
        assert!(!tcp_ao_accept_generation_valid(true, Some(two), &failed));

        for phase in [
            rustbgpd_transport::TcpAoRotationPhase::Selecting,
            rustbgpd_transport::TcpAoRotationPhase::AwaitingPeer,
        ] {
            let recovered = rustbgpd_transport::TcpAoRotationStatus {
                phase,
                ..idle.clone()
            };
            assert!(tcp_ao_accept_generation_valid(true, Some(two), &recovered));
            assert!(!tcp_ao_accept_generation_valid(true, Some(one), &recovered));
            let selecting = rustbgpd_transport::TcpAoRotationStatus {
                desired: two,
                applied: one,
                phase,
                last_error: None,
            };
            assert!(tcp_ao_accept_generation_valid(true, Some(one), &selecting));
            assert!(tcp_ao_accept_generation_valid(true, Some(two), &selecting));
        }
        let selection_failed = rustbgpd_transport::TcpAoRotationStatus {
            desired: two,
            applied: one,
            phase: rustbgpd_transport::TcpAoRotationPhase::SelectionFailed,
            last_error: Some("observation failed".to_string()),
        };
        assert!(tcp_ao_accept_generation_valid(
            true,
            Some(one),
            &selection_failed
        ));
        assert!(!tcp_ao_accept_generation_valid(
            true,
            Some(two),
            &selection_failed
        ));

        let deleting = rustbgpd_transport::TcpAoRotationStatus {
            desired: two,
            applied: one,
            phase: rustbgpd_transport::TcpAoRotationPhase::Deleting,
            last_error: None,
        };
        assert!(tcp_ao_accept_generation_valid(true, Some(one), &deleting));
        assert!(tcp_ao_accept_generation_valid(true, Some(two), &deleting));
        let delete_failed = rustbgpd_transport::TcpAoRotationStatus {
            phase: rustbgpd_transport::TcpAoRotationPhase::DeleteFailed,
            last_error: Some("deletion failed".to_string()),
            ..deleting
        };
        assert!(tcp_ao_accept_generation_valid(
            true,
            Some(one),
            &delete_failed
        ));
        assert!(!tcp_ao_accept_generation_valid(
            true,
            Some(two),
            &delete_failed
        ));
    }
}
