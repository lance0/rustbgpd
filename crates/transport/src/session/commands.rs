use std::time::Duration;

use rustbgpd_wire::Capability;
use tokio::io::AsyncReadExt;

use super::{
    Afi, ControlFlow, Event, MaxPrefixScope, Message, NotificationCode, PATH_CAP_FAMILIES,
    PeerCommand, PeerSession, PeerSessionState, RibUpdate, RouteRefreshMessage, Safi,
    SessionNotificationDirection, SessionState, cease_subcode, debug, info, warn,
};
use crate::config::PrefixLimitFamily;
use crate::handle::{
    FinalStop, ImportLimits, ImportPolicyInstall, MaxPrefixState, PeerCommandError, RefreshAnswer,
    WarmCheckpointSessionState,
};

struct TcpAoSessionAddOnlyPlan {
    connected_peer: std::net::IpAddr,
    owners: Vec<crate::TcpAoRotationOwner>,
    desired_metadata: Vec<super::TcpAoKeyMetadata>,
}

struct TcpAoSessionSelectionPlan {
    connected_peer: std::net::IpAddr,
    owners: Vec<crate::TcpAoRotationOwner>,
    selected_owner: crate::listener::TcpAoSelectedOwner,
    staged_active_keyring: Option<crate::TcpAoKeyring>,
    staged_metadata: Vec<super::TcpAoKeyMetadata>,
    final_metadata: Vec<super::TcpAoKeyMetadata>,
    selection_changed: bool,
}

struct TcpAoSessionDeletePlan {
    connected_peer: std::net::IpAddr,
    current_owners: Vec<crate::TcpAoRotationOwner>,
    desired_owners: Vec<crate::TcpAoRotationOwner>,
    desired_active_keyring: Option<crate::TcpAoKeyring>,
    desired_metadata: Vec<super::TcpAoKeyMetadata>,
    already_applied: bool,
    deletion_changed: bool,
}

fn tcp_ao_owner_views(
    owners: &[crate::TcpAoRotationOwner],
) -> Vec<crate::socket_opts::TcpAoMktOwner<'_>> {
    owners
        .iter()
        .map(|owner| crate::socket_opts::TcpAoMktOwner {
            owner: owner.owner,
            peer: owner.peer,
            prefix_len: owner.prefix_len,
            keyring: &owner.keyring,
        })
        .collect()
}

fn current_tcp_ao_owner_keyrings(
    owners: &[crate::TcpAoRotationOwner],
    current: &[super::TcpAoKeyMetadata],
) -> Result<Vec<crate::TcpAoRotationOwner>, PeerCommandError> {
    let mut matched = vec![false; current.len()];
    let mut current_owners = Vec::new();
    for owner in owners {
        let configs = owner
            .keyring
            .iter()
            .filter(|config| {
                let desired_matches = current
                    .iter()
                    .enumerate()
                    .filter(|(index, metadata)| {
                        !matched[*index]
                            && metadata.peer == owner.peer
                            && metadata.prefix_len == owner.prefix_len
                            && metadata.send_id == config.send_id
                            && metadata.recv_id == config.recv_id
                            && metadata.algorithm == config.algorithm
                    })
                    .map(|(index, _)| index)
                    .collect::<Vec<_>>();
                if desired_matches.len() == 1 {
                    matched[desired_matches[0]] = true;
                    true
                } else {
                    false
                }
            })
            .cloned()
            .collect::<Vec<_>>();
        if !configs.is_empty() {
            current_owners.push(crate::TcpAoRotationOwner {
                owner: owner.owner,
                peer: owner.peer,
                prefix_len: owner.prefix_len,
                keyring: crate::TcpAoKeyring(configs),
            });
        }
    }
    if matched.iter().any(|matched| !matched) {
        return Err(PeerCommandError::CommandFailed(
            "TCP-AO current session inventory is not uniquely represented by the desired owner union"
                .to_string(),
        ));
    }
    Ok(current_owners)
}

fn tcp_ao_key_core_eq(left: &crate::TcpAoConfig, right: &crate::TcpAoConfig) -> bool {
    left.key == right.key
        && left.send_id == right.send_id
        && left.recv_id == right.recv_id
        && left.algorithm == right.algorithm
}

fn metadata_for_owners(owners: &[crate::TcpAoRotationOwner]) -> Vec<super::TcpAoKeyMetadata> {
    owners
        .iter()
        .flat_map(|owner| {
            owner.keyring.iter().map(|key| super::TcpAoKeyMetadata {
                peer: owner.peer,
                prefix_len: owner.prefix_len,
                send_id: key.send_id,
                recv_id: key.recv_id,
                algorithm: key.algorithm,
                preferred: key.preferred,
                deprecated: key.deprecated,
            })
        })
        .collect()
}

fn tcp_ao_deletion_survivors(
    current: &crate::TcpAoKeyring,
    desired: &crate::TcpAoKeyring,
) -> Result<Vec<usize>, PeerCommandError> {
    if desired.0.is_empty() || desired.0.len() > current.0.len() {
        return Err(PeerCommandError::CommandFailed(
            "TCP-AO deletion requires a nonempty survivor keyring".to_string(),
        ));
    }
    let mut survivors = Vec::with_capacity(desired.0.len());
    let mut search_from = 0;
    for desired_key in &desired.0 {
        let matches = current
            .0
            .iter()
            .enumerate()
            .skip(search_from)
            .filter(|(_, current_key)| *current_key == desired_key)
            .map(|(index, _)| index)
            .collect::<Vec<_>>();
        if matches.len() != 1 {
            return Err(PeerCommandError::CommandFailed(
                "TCP-AO deletion reorders, redefines, duplicates, or adds an MKT".to_string(),
            ));
        }
        survivors.push(matches[0]);
        search_from = matches[0] + 1;
    }
    if current.selected() != desired.selected() {
        return Err(PeerCommandError::CommandFailed(
            "TCP-AO deletion may not remove or change the selected MKT".to_string(),
        ));
    }
    if current
        .0
        .iter()
        .enumerate()
        .any(|(index, key)| !survivors.contains(&index) && !key.deprecated)
    {
        return Err(PeerCommandError::CommandFailed(
            "TCP-AO deletion may remove only deprecated MKTs".to_string(),
        ));
    }
    Ok(survivors)
}

pub(super) use rustbgpd_rib::requests_route_refresh;

fn sorted_family_limits<T>(
    limits: impl Iterator<Item = ((Afi, Safi), T)>,
) -> Vec<((Afi, Safi), T)> {
    let mut limits: Vec<_> = limits.collect();
    limits.sort_by_key(|((afi, safi), _)| (*afi as u16, *safi as u8));
    limits
}

impl PeerSession {
    /// Returns whether this put routes under `"shutdown"`, by changing the action
    /// or by counting kept ones: the path limit then has to be enforced too.
    fn install_import_limits(&mut self, limits: ImportLimits, with_policy: bool) -> bool {
        let prior = ImportLimits::from(&self.config);
        if prior == limits {
            return false;
        }
        let mut counts_more = prior.max_prefix_action != limits.max_prefix_action;
        let received_was_tracked = [
            (Afi::Ipv4, self.config.max_prefixes_received_ipv4.is_some()),
            (Afi::Ipv6, self.config.max_prefixes_received_ipv6.is_some()),
        ];
        if self.max_prefix_metric_lease.active {
            for family in PrefixLimitFamily::ALL {
                if limits.max_prefixes_family.get(family).is_none()
                    && self.config.max_prefixes_family.get(family).is_some()
                {
                    self.metrics.remove_max_prefix_capacity(
                        &self.peer_label,
                        family.label(),
                        "accepted",
                    );
                }
            }
        }
        // An independent limit edit ends only the allowances it changes.
        // Snapshot the old bounds only while an allowance is outstanding.
        let previous = (!with_policy && self.import_allowance.is_some())
            .then(|| MaxPrefixScope::ALL.map(|scope| self.max_prefix_scope_usage(scope).1));
        let path_cap = self.path_cap();
        // Both standalone edits and limits paired with an import policy
        // reach this point after refusal checks and before enforcement.
        self.metrics.sync_max_prefix_exceeded_bounds(
            &self.peer_label,
            limits.configured_max_prefix_bounds(),
        );
        limits.apply(&mut self.config);
        if self.path_cap() > path_cap {
            if let Some(store) = self.validation_retention.as_mut() {
                store.walk_capped();
            }
            self.request_withheld_paths();
        }
        if with_policy {
            self.allow_import_replay_excess();
        } else if prior.max_prefix_action != limits.max_prefix_action {
            self.set_inherited_excess(super::PrefixBounds::default());
        } else if let Some(bounds) = previous {
            self.reduce_import_replay_excess(Some(&bounds));
        }
        self.hold_limits_for_queued_replay();
        for (afi, was_tracked) in received_was_tracked {
            let tracked = match afi {
                Afi::Ipv4 => limits.max_prefixes_received_ipv4.is_some(),
                _ => limits.max_prefixes_received_ipv6.is_some(),
            };
            if was_tracked && !tracked {
                self.drop_received_tracking(afi);
            } else if !was_tracked && tracked {
                self.count_kept_rejects(afi);
                counts_more = true;
                self.request_family_reannouncement(
                    (afi, Safi::Unicast),
                    "received-prefix bound enabled",
                );
            }
        }
        counts_more && limits.max_prefix_action == crate::config::MaxPrefixAction::Shutdown
    }

    /// The path limit went up. Ask for each family that was over it, unless its
    /// withheld paths are kept. Paths `"warning"` let in are not told apart.
    fn request_withheld_paths(&mut self) {
        for (family, over) in PATH_CAP_FAMILIES
            .into_iter()
            .zip(self.path_receive_limit_logged)
        {
            let kept = family.1 == Safi::Unicast
                && self
                    .validation_retention
                    .as_ref()
                    .is_some_and(|store| store.holds_family(family.0));
            if over && !kept {
                self.request_family_reannouncement(family, "Add-Path receive limit raised");
            }
        }
    }

    /// The existing reconnect timer owns accepted starts until the previous
    /// epoch's held RIB messages are admitted; a later stop cancels it.
    async fn start_after_rib_admission(&mut self) {
        self.reconnect_timer = None;
        if self.fsm.state() == SessionState::Idle && !self.rib_backlog.is_empty() {
            self.reconnect_timer = Some(Box::pin(tokio::time::sleep(std::time::Duration::ZERO)));
        } else {
            self.drive_fsm(Event::ManualStart).await;
        }
    }

    /// A reset never leaves the peer's routes retained. In Idle there is no
    /// session to tear down, but routes an earlier close left retained under
    /// GR/LLGR are purged before the restart; every other state reaches
    /// `SessionDown` through the FSM.
    async fn administrative_reset(&mut self, reason: Option<bytes::Bytes>) {
        if self.fsm.state() == SessionState::Idle {
            info!(peer = %self.peer_label, "administrative reset requested while idle");
            self.purge_retained_routes();
            self.clear_reconnect_streak();
            if !self.stop_requested {
                self.start_after_rib_admission().await;
            }
        } else {
            info!(peer = %self.peer_label, "administrative reset requested");
            self.drive_fsm(Event::AdministrativeReset { reason }).await;
        }
    }

    /// Purge the routes an earlier close left retained under GR/LLGR.
    fn purge_retained_routes(&mut self) {
        if let Some(retained) = self.gr_retained_connection.get() {
            self.gr_retained_connection.set(None);
            let _ = self.send_to_rib(RibUpdate::PeerDown {
                peer: self.rib_peer(),
                session_id: retained.session_id,
            });
        }
    }

    /// A changed install on an Established session owes a replay on this
    /// connection for every family the peer can actually be asked about.
    fn record_import_refresh_debt(&mut self) {
        if let Some(allowance) = &mut self.import_allowance {
            allowance.stops = false;
        }
        self.gr_retained_connection.arm_import_replay_debt(
            self.negotiated_families()
                .iter()
                .copied()
                .filter(|family| requests_route_refresh(*family)),
        );
    }

    /// Purge the routes an earlier close left retained, as an owner-checked
    /// late end. Unlike [`Self::purge_retained_routes`], this survives the
    /// actor's later cancellation and is discarded by the RIB unless the
    /// named session still owns retention, so it cannot end another session's
    /// rows if a replacement has registered by the time it is handled.
    fn purge_retained_routes_owner_checked(&mut self) -> Result<(), PeerCommandError> {
        let Some(retained) = self.gr_retained_connection.get() else {
            return Ok(());
        };
        self.send_to_rib(super::inbound::late_session_end(RibUpdate::PeerDown {
            peer: self.rib_peer(),
            session_id: retained.session_id,
        }))
        .map_err(|()| PeerCommandError::CommandFailed("RIB channel closed".to_owned()))?;
        self.gr_retained_connection.set(None);
        Ok(())
    }

    /// Final shutdown of this actor. A replacement that re-adds the peer
    /// first ends GR/LLGR retention an earlier connection left behind,
    /// before any FSM stop for this connection can replace the cell with
    /// retention this stop itself creates, and reports that enqueue before
    /// it starts the stop. The owner-checked end reaches the RIB in order
    /// even when the stop is right behind it and the mailbox is full: it is
    /// held in this session's hand-off and delivered late.
    async fn shutdown_actor(
        &mut self,
        purge_earlier_retention: bool,
        reason: Option<bytes::Bytes>,
        hard_reset: bool,
        purged: Option<tokio::sync::oneshot::Sender<()>>,
    ) {
        self.stop_requested = true;
        self.reconnect_timer = None;
        // Publish only after admission to the actor's ordered RIB queue, before the FSM stop.
        if let Some(purged) = purged
            && (!purge_earlier_retention || self.purge_retained_routes_owner_checked().is_ok())
        {
            let _ = purged.send(());
        }
        connection_log!(
            self,
            info,
            peer = %self.peer_label,
            purge_earlier_retention,
            hard_reset,
            "shutdown requested"
        );
        self.hard_reset_teardown = hard_reset;
        // In OpenSent and OpenConfirm, `ManualStop` sends Cease (wrapped in
        // a Hard Reset under the N bit when `hard_reset` is set) before TCP
        // closes, without waiting on an outbound route drain that cannot exist
        // before Established. In Established (or on a hard-reset replacement)
        // the existing drain + `ManualStop` path runs. In Idle, Connect, and
        // Active, nothing is sent before TCP closes.
        let drain = hard_reset || self.fsm.state() == SessionState::Established;
        if drain && self.drain_outbound_before_close().await {
            self.finish_drain_teardown().await;
        } else if drain
            || matches!(
                self.fsm.state(),
                SessionState::OpenSent | SessionState::OpenConfirm
            )
        {
            let replacement = (purge_earlier_retention && !hard_reset)
                .then_some(cease_subcode::OTHER_CONFIGURATION_CHANGE);
            self.drive_manual_stop(reason, replacement).await;
        }
        self.hard_reset_teardown = false;
        self.close_tcp();
        self.timers.stop_all();
    }

    /// How a prepared restart closes this session: the one decision behind
    /// the stop itself and the report before it. Without a NOTIFICATION only
    /// where that keeps our routes at the peer (a Graceful Restart helper
    /// that did not negotiate RFC 8538) and we do not forward for it: kernel
    /// state, EVPN tunnels and local SIDs included, goes away with the daemon,
    /// so kept routes would lead traffic here to be dropped. What we forward
    /// for is read now, from the source of our OPEN's forwarding bits: a family
    /// that closes this way also has its bit set after the restart, and the
    /// helper keeps the routes until End-of-RIB (RFC 4724 section 4.2).
    pub(super) fn prepared_restart_close(
        &self,
        negotiated: &rustbgpd_fsm::NegotiatedSession,
    ) -> crate::PreparedRestartClose {
        let families = &negotiated.negotiated_families;
        let kernel = self
            .config
            .local_forwarding_state
            .as_ref()
            .map(crate::config::ForwardingStateSource::kernel_families)
            .unwrap_or_default();
        let kernel_routes = families.iter().any(|family| kernel.contains(family));
        let close = |without_notification, keeps_routes_for, reason| crate::PreparedRestartClose {
            without_notification,
            keeps_routes_for,
            reason,
            kernel_routes,
        };
        let Some(keeps) = self.helper_known_to_keep_ours_for(negotiated) else {
            return close(false, Duration::ZERO, "no graceful restart");
        };
        if negotiated.peer_notification_gr {
            return close(false, keeps, "notification graceful restart");
        }
        let refused = if kernel_routes {
            "routes installed in the kernel"
        } else if self.config.interface_only {
            "interface-only neighbor"
        } else if self.config.accepted_dynamic_range.is_some() {
            "dynamic neighbor"
        } else {
            return close(true, keeps, "graceful restart");
        };
        close(false, Duration::ZERO, refused)
    }

    /// Stop for a prepared restart; see [`Self::prepared_restart_close`].
    async fn shutdown_for_restart(&mut self) {
        let without_notification = self.fsm.state() == SessionState::Established
            && self
                .negotiated
                .as_ref()
                .is_some_and(|neg| self.prepared_restart_close(neg).without_notification);
        if !without_notification {
            return self.shutdown_actor(false, None, false, None).await;
        }
        self.stop_requested = true;
        self.reconnect_timer = None;
        let started = tokio::time::Instant::now();
        if self.drain_outbound_before_close().await {
            // The drain raised a Cease/8, so this close already has one.
            self.finish_drain_teardown().await;
        } else {
            self.close_without_notification(started).await;
        }
        self.close_tcp();
        self.timers.stop_all();
    }

    /// Send what is queued, end our side with a FIN, and read until the peer
    /// ends its side: unread input would turn the close into a reset, and a
    /// reset can discard our last updates at the peer. All of it stays inside
    /// the limit of an ordinary close.
    async fn close_without_notification(&mut self, started: tokio::time::Instant) {
        let drained = self.pending_outbound.is_none()
            && self.pending_replay.is_none()
            && self.outbound_rx.is_empty();
        let read_half = self.read_half.take();
        let writer = self.writer_join.take();
        // With its senders gone and no NOTIFICATION queued, the writer sends
        // its whole queue and then the FIN.
        self.close_tcp();
        let flush = async {
            match writer {
                Some(writer) => matches!(writer.await, Ok(Ok(()))),
                None => false,
            }
        };
        // Whether the peer ended its side in time. A finished flush only says
        // that our kernel took the data. The peer's FIN does not prove that it
        // read all of it either, so the log says what was seen, no more.
        let discard_input = async {
            let Some(mut read_half) = read_half else {
                return false;
            };
            let mut input = vec![0_u8; 16 * 1024];
            let until_peer_closes = async {
                loop {
                    match read_half.read(&mut input).await {
                        Ok(0) => break true,
                        Ok(_) => {}
                        Err(_) => break false,
                    }
                }
            };
            tokio::time::timeout_at(
                started + super::writer::CLOSE_WRITE_LIMIT,
                until_peer_closes,
            )
            .await
            .unwrap_or(false)
        };
        // Both at once: a peer blocked on its own writes may not read ours.
        let (flushed, peer_closed) = tokio::join!(flush, discard_input);
        if drained && flushed && peer_closed {
            info!(peer = %self.peer_label, "closed without a NOTIFICATION for the prepared restart: all queued updates were handed to the kernel, and the neighbor closed its side");
        } else {
            warn!(peer = %self.peer_label, "closed without a NOTIFICATION for the prepared restart, but not all queued updates were handed to the kernel, or the neighbor did not close its side in time; it may keep changed routes until it has this daemon's routes again");
        }
        self.latch_local_no_notification();
        self.record_transport_cause("closed for a prepared restart".to_owned());
        self.drive_fsm(Event::TcpConnectionFails).await;
    }

    /// Keep the FSM's `ManualStop` action order. RFC 9003 communication belongs
    /// only on Administrative Shutdown, never on a configuration Cease.
    async fn drive_manual_stop(&mut self, reason: Option<bytes::Bytes>, config_cease: Option<u8>) {
        let notification = config_cease.map(|subcode| {
            rustbgpd_wire::NotificationMessage::new(
                NotificationCode::Cease,
                subcode,
                bytes::Bytes::new(),
            )
        });
        self.drive_fsm_with_notification(Event::ManualStop { reason }, notification)
            .await;
    }

    /// `ManualStop`. A final stop (`hard_reset`: a disable or a deletion)
    /// never leaves the peer's routes retained: under the N bit its Cease,
    /// or a Cease/8 its drain raises, goes out as a Hard Reset (RFC 8538
    /// §5.1), and routes an earlier close left retained are purged. A stop
    /// for a peer expected back sends a plain Cease, so both sides may retain.
    async fn manual_stop(
        &mut self,
        reason: Option<bytes::Bytes>,
        hard_reset: bool,
        config_cease: Option<u8>,
    ) {
        self.stop_requested = true;
        self.reconnect_timer = None;
        if hard_reset {
            self.purge_retained_routes();
        }
        self.hard_reset_teardown = hard_reset;
        if self.drain_outbound_before_close().await {
            self.finish_drain_teardown().await;
        } else {
            self.drive_manual_stop(reason, config_cease).await;
        }
        self.hard_reset_teardown = false;
    }

    /// Run a `SendRouteRefresh` command, see
    /// [`Self::answer_route_refresh`]. `only_if_owed` comes first: a connection
    /// that started under the installed import chain owes nothing, also if it
    /// could not be asked.
    pub(super) fn answer_refresh_command(
        &mut self,
        afi: Afi,
        safi: Safi,
        replay_retained: bool,
        only_if_owed: bool,
    ) -> Result<RefreshAnswer, PeerCommandError> {
        if only_if_owed
            && self.fsm.state() == SessionState::Established
            && !self
                .gr_retained_connection
                .import_replay_owed(|family| family == (afi, safi))
        {
            return Ok(RefreshAnswer::NothingToSend);
        }
        self.answer_route_refresh(afi, safi, replay_retained)
    }

    /// Ask for one family again. Synchronous and independent of
    /// outbound state: the request goes on the writer's priority channel and
    /// changes nothing an outbound encode or replay reads, so owned work
    /// answers it inline when it reaches the head of the held commands.
    /// `replay_retained` lets kept input that covers the family stand in for
    /// the peer; the run loop replays it.
    pub(super) fn answer_route_refresh(
        &mut self,
        afi: Afi,
        safi: Safi,
        replay_retained: bool,
    ) -> Result<RefreshAnswer, PeerCommandError> {
        if self.fsm.state() != SessionState::Established {
            return Err(PeerCommandError::NotEstablished);
        }
        if replay_retained && self.config.retain_pre_policy {
            // Ahead of the capability: kept input can change the policy of a
            // peer without it, which then has nothing in this family.
            if !self.negotiated_families().contains(&(afi, safi)) {
                return Err(PeerCommandError::FamilyNotNegotiated { afi, safi });
            }
            if self.replay_retained_family((afi, safi)) {
                return Ok(RefreshAnswer::KeptRoutes);
            }
        }
        // A family that is never requested needs no capability.
        if requests_route_refresh((afi, safi))
            && !self
                .negotiated
                .as_ref()
                .is_some_and(|n| n.peer_route_refresh)
        {
            return Err(PeerCommandError::RouteRefreshUnsupported);
        }
        if !self.negotiated_families().contains(&(afi, safi)) {
            return Err(PeerCommandError::FamilyNotNegotiated { afi, safi });
        }
        self.send_route_refresh(afi, safi)
            .map_err(PeerCommandError::SendFailed)?;
        if safi == Safi::Unicast {
            self.import_replay_left_to_peer(afi);
        }
        Ok(if requests_route_refresh((afi, safi)) {
            RefreshAnswer::Requested
        } else {
            RefreshAnswer::NothingToSend
        })
    }

    /// Do what [`crate::PeerHandle::owed_import_refresh`] asks for.
    /// `every_family` as in [`crate::handle::OwedImportRefresh::ask`].
    pub(super) fn settle_owed_import_refresh(&mut self, every_family: bool) {
        if self.fsm.state() != SessionState::Established {
            return;
        }
        // The slot does not say what changed. A change without a list
        // re-evaluates every kept route under both validation tables.
        // A pending policy refresh below still covers every family.
        let answer = if self.config.local_revalidation || self.config.retain_pre_policy {
            self.revalidate_import(&crate::ValidationDelta::Rpki(None))
        } else {
            crate::ImportRevalidation::Incomplete
        };
        let families = match answer {
            crate::ImportRevalidation::Local { refresh_families } => {
                info!(
                    peer = %self.peer_label,
                    "checking the kept routes again after a change this session was too busy to take"
                );
                if every_family {
                    self.negotiated_families().to_vec()
                } else {
                    refresh_families
                }
            }
            _ => self.negotiated_families().to_vec(),
        };
        for (afi, safi) in families {
            match self.answer_route_refresh(afi, safi, true) {
                Ok(RefreshAnswer::KeptRoutes) => info!(
                    peer = %self.peer_label,
                    ?afi,
                    ?safi,
                    "checking the kept routes again after a change this session was too busy to take"
                ),
                Ok(RefreshAnswer::Requested) => info!(
                    peer = %self.peer_label,
                    ?afi,
                    ?safi,
                    "requested an inbound refresh after a change this session was too busy to take"
                ),
                Ok(RefreshAnswer::NothingToSend) => info!(
                    peer = %self.peer_label,
                    ?afi,
                    ?safi,
                    "nothing to send after a change this session was too busy to take"
                ),
                Err(error) => warn!(
                    peer = %self.peer_label,
                    ?afi,
                    ?safi,
                    %error,
                    "could not refresh received routes after a change this session was too busy to take"
                ),
            }
        }
    }

    /// Enqueue one plain ROUTE-REFRESH for a negotiated family.
    /// A request while one for the family is still queued is not queued
    /// again: the queued request reaches the peer after whatever prompted
    /// both, so at most one per family is queued. Only a live writer's claim
    /// counts: once the writer is gone the request fails as before.
    ///
    /// A family [`requests_route_refresh`] excludes is never requested: an
    /// inbound soft reset has nothing to replay and succeeds without a
    /// message. Admission alone settles no import replay obligation.
    pub(super) fn send_route_refresh(&mut self, afi: Afi, safi: Safi) -> Result<(), String> {
        if requests_route_refresh((afi, safi)) {
            // The completed write starts the basic peer's observation window;
            // enhanced peers use their ordered refresh boundaries instead.
            let receipt = self.route_refresh_receipt(afi, safi);
            self.enqueue_normal_refresh(afi, safi, receipt)?;
        } else {
            debug!(peer = %self.peer_label, ?afi, ?safi, "ROUTE-REFRESH not sent: received VPN FlowSpec is discarded");
        }
        Ok(())
    }

    /// The write receipt this connection's Normal request must carry: only a
    /// basic peer with a live replay claim for the family has a five-minute
    /// window to start. Enhanced peers use ordered refresh boundaries instead,
    /// and a family with no debt needs no proof.
    pub(super) fn route_refresh_receipt(
        &self,
        afi: Afi,
        safi: Safi,
    ) -> Option<super::writer::RefreshReceipt> {
        self.negotiated
            .as_ref()
            .filter(|negotiated| {
                negotiated.peer_route_refresh && !negotiated.peer_enhanced_route_refresh
            })
            .and_then(|_| self.gr_retained_connection.basic_refresh_receipt(afi, safi))
    }

    /// Queue one plain ROUTE-REFRESH on the priority channel, adopting
    /// `receipt` as the write proof its family waits for. A request already
    /// queued for the family keeps its place and takes the newest receipt
    /// instead of writing a second frame; the log and counter record only a
    /// newly admitted physical request, while a coalesced one still settles
    /// its caller's row.
    pub(super) fn enqueue_normal_refresh(
        &mut self,
        afi: Afi,
        safi: Safi,
        receipt: Option<super::writer::RefreshReceipt>,
    ) -> Result<(), String> {
        let family = (afi as u16, safi as u8);
        let observe_updates = receipt.is_some();
        let writer_open = self
            .writer_priority_tx
            .as_ref()
            .is_some_and(|tx| !tx.is_closed());
        let pending = self.writer_refresh_pending.clone().filter(|_| writer_open);
        if pending
            .as_ref()
            .is_some_and(|pending| !pending.claim(family, receipt))
        {
            debug!(peer = %self.peer_label, ?afi, ?safi, "ROUTE-REFRESH already queued");
        } else {
            let msg = Message::RouteRefresh(RouteRefreshMessage::new(afi, safi));
            if let Err(error) = self.enqueue_priority(&msg) {
                if let Some(pending) = pending {
                    pending.release(family);
                }
                return Err(error.to_string());
            }
            info!(peer = %self.peer_label, ?afi, ?safi, "sent ROUTE-REFRESH");
            self.metrics
                .record_message_sent(&self.peer_label, "route_refresh");
        }
        self.observing_basic_refresh |= observe_updates;
        Ok(())
    }

    /// Ask an Established peer to replay one family after enabling a
    /// received-prefix bound or ending a Block episode. Without route-refresh
    /// support, tell the operator that reannouncement or reset is required.
    pub(super) fn request_family_reannouncement(
        &mut self,
        family: (Afi, Safi),
        reason: &'static str,
    ) {
        if self.fsm.state() != SessionState::Established {
            return;
        }
        let (afi, safi) = family;
        let refresh_capable = self
            .negotiated
            .as_ref()
            .is_some_and(|n| n.peer_route_refresh)
            && self.negotiated_families().contains(&family);
        let outcome = if refresh_capable {
            self.send_route_refresh(afi, safi)
        } else {
            Err("peer did not negotiate route refresh for the family".to_owned())
        };
        if let Err(error) = outcome {
            warn!(
                peer = %self.peer_label,
                ?afi,
                ?safi,
                %error,
                reason,
                "route refresh unavailable after max-prefix state change; peer \
                 reannouncement or session reset is required"
            );
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "selection validation keeps exact owner, inventory, and staged-metadata checks together"
    )]
    fn prepare_tcp_ao_selection(
        &self,
        desired: &crate::config::TcpAoSessionSelection,
    ) -> Result<TcpAoSessionSelectionPlan, PeerCommandError> {
        if !self.tcp_ao_protected {
            return Err(PeerCommandError::CommandFailed(
                "refusing TCP-AO selection on an unprotected session".to_string(),
            ));
        }
        if self.connect_task.is_some() {
            return Err(PeerCommandError::CommandFailed(
                "TCP-AO selection cannot advance while an older selection connect attempt is in flight; retry the identical generation"
                    .to_string(),
            ));
        }
        if self.tcp_ao_generation.next() != Some(desired.generation)
            && self.tcp_ao_generation != desired.generation
        {
            return Err(PeerCommandError::CommandFailed(
                "TCP-AO selection generation is not the immediate applied successor".to_string(),
            ));
        }
        if self
            .tcp_ao_pending_selection
            .as_ref()
            .is_some_and(|retained| retained != desired)
        {
            return Err(PeerCommandError::CommandFailed(
                "TCP-AO selection retry changed its immutable session candidate".to_string(),
            ));
        }

        let connected_peer = self.config.remote_addr.ip();
        let connected_prefix = if connected_peer.is_ipv4() { 32 } else { 128 };
        let (owners, selected_owner) = if self.tcp_ao_accept_only_session {
            let selected_owner = desired.accepted_selected_owner.ok_or_else(|| {
                PeerCommandError::CommandFailed(
                    "accepted TCP-AO selection lacks an explicit selected owner".to_string(),
                )
            })?;
            if self.tcp_ao_stream_was_accepted && self.tcp_ao_selected_owner != Some(selected_owner)
            {
                return Err(PeerCommandError::CommandFailed(
                    "accepted TCP-AO selection changed the explicit selected owner".to_string(),
                ));
            }
            (desired.accepted_owners.to_vec(), selected_owner)
        } else {
            let keyring = desired.active_keyring.clone().ok_or_else(|| {
                PeerCommandError::CommandFailed(
                    "active TCP-AO selection lacks its exact static keyring".to_string(),
                )
            })?;
            (
                vec![crate::TcpAoRotationOwner {
                    owner: crate::TcpAoListenerOwnerKind::Static,
                    peer: connected_peer,
                    prefix_len: connected_prefix,
                    keyring,
                }],
                crate::listener::TcpAoSelectedOwner {
                    owner: crate::TcpAoListenerOwnerKind::Static,
                    peer: connected_peer,
                    prefix_len: connected_prefix,
                },
            )
        };
        let selected_matches = owners
            .iter()
            .filter(|owner| {
                owner.owner == selected_owner.owner
                    && owner.peer == selected_owner.peer
                    && owner.prefix_len == selected_owner.prefix_len
            })
            .count();
        if selected_matches != 1 {
            return Err(PeerCommandError::CommandFailed(
                "TCP-AO explicit selected owner is not unique in the complete owner union"
                    .to_string(),
            ));
        }
        let desired_selected_key = owners
            .iter()
            .find(|owner| {
                owner.owner == selected_owner.owner
                    && owner.peer == selected_owner.peer
                    && owner.prefix_len == selected_owner.prefix_len
            })
            .and_then(|owner| owner.keyring.selected())
            .expect("unique selected owner was validated");
        let current_selected_key = self
            .config
            .tcp_ao
            .as_ref()
            .and_then(crate::TcpAoKeyring::selected)
            .ok_or_else(|| {
                PeerCommandError::CommandFailed(
                    "TCP-AO session lacks its current selected-owner keyring".to_string(),
                )
            })?;
        let selection_changed = !tcp_ao_key_core_eq(current_selected_key, desired_selected_key);

        let final_metadata = metadata_for_owners(&owners);
        if self.read_half.is_some() && final_metadata.len() != self.tcp_ao_key_metadata.len() {
            return Err(PeerCommandError::CommandFailed(
                "TCP-AO selection may not add or remove an installed MKT".to_string(),
            ));
        }
        let mut staged_metadata = final_metadata.clone();
        for staged in &mut staged_metadata {
            let matches = self
                .tcp_ao_key_metadata
                .iter()
                .filter(|current| {
                    current.peer == staged.peer
                        && current.prefix_len == staged.prefix_len
                        && current.send_id == staged.send_id
                        && current.recv_id == staged.recv_id
                        && current.algorithm == staged.algorithm
                })
                .collect::<Vec<_>>();
            if self.read_half.is_some() && matches.len() != 1 {
                return Err(PeerCommandError::CommandFailed(
                    "TCP-AO selection inventory is not an exact unchanged owner union".to_string(),
                ));
            }
            if let Some(current) = matches.first() {
                if current.deprecated && !staged.deprecated {
                    return Err(PeerCommandError::CommandFailed(
                        "TCP-AO selection may not undeprecate an MKT".to_string(),
                    ));
                }
                // Deprecation is the final metadata-only substep. Selection
                // stages only preferred metadata until peer use is observed.
                staged.deprecated = current.deprecated;
            }
        }

        let staged_active_keyring = match desired.active_keyring.as_ref() {
            Some(desired_ring) => {
                let current_ring = self.config.tcp_ao.as_ref().ok_or_else(|| {
                    PeerCommandError::CommandFailed(
                        "active TCP-AO selection lacks its current exact keyring".to_string(),
                    )
                })?;
                if current_ring.0.len() != desired_ring.0.len()
                    || !current_ring
                        .0
                        .iter()
                        .zip(&desired_ring.0)
                        .all(|(current, desired)| tcp_ao_key_core_eq(current, desired))
                {
                    return Err(PeerCommandError::CommandFailed(
                        "active TCP-AO selection may not add, remove, reorder, or redefine an MKT"
                            .to_string(),
                    ));
                }
                let mut staged = desired_ring.clone();
                for (key, current) in staged.0.iter_mut().zip(&current_ring.0) {
                    if current.deprecated && !key.deprecated {
                        return Err(PeerCommandError::CommandFailed(
                            "TCP-AO selection may not undeprecate an MKT".to_string(),
                        ));
                    }
                    key.deprecated = current.deprecated;
                }
                Some(staged)
            }
            None => None,
        };

        Ok(TcpAoSessionSelectionPlan {
            connected_peer,
            owners,
            selected_owner,
            staged_active_keyring,
            staged_metadata,
            final_metadata,
            selection_changed,
        })
    }

    /// A TCP-AO key mutation that failed after it started leaves the socket's
    /// key inventory unknown, so its connection (or a connect attempt still
    /// using the old inventory) is discarded as a local transport failure
    /// before the command is answered. Without either there is nothing to
    /// fail, and the FSM is left alone; a writer still flushing a connection
    /// that was already closed is stopped, so nothing more is sent on it.
    async fn discard_connection_after_tcp_ao_mutation(&mut self) {
        if self.read_half.is_none() && self.connect_task.is_none() {
            if let Some(join) = self.writer_join.take() {
                join.abort();
                let exit = join.await;
                if matches!(
                    self.fsm.state(),
                    SessionState::Established | SessionState::OpenSent | SessionState::OpenConfirm
                ) {
                    // A local hard teardown is waiting for this exit to end
                    // the session; deliver it as the run loop would have,
                    // without treating the deliberate abort as unexpected.
                    self.handle_writer_exit_after_abort(exit).await;
                } else {
                    self.pending_outbound_teardown_cause = None;
                    self.local_notification_teardown = false;
                }
            }
            return;
        }
        self.fail_connection_locally("TCP-AO key mutation failed; connection discarded".to_owned())
            .await;
    }

    fn preflight_tcp_ao_selection(
        &self,
        desired: &crate::config::TcpAoSessionSelection,
    ) -> Result<(), PeerCommandError> {
        let plan = self.prepare_tcp_ao_selection(desired)?;
        let Some(stream) = self.read_half.as_ref() else {
            return Ok(());
        };
        let owners = tcp_ao_owner_views(&plan.owners);
        crate::socket_opts::preflight_tcp_ao_rnext(
            stream.as_ref(),
            &owners,
            plan.selected_owner,
            plan.connected_peer,
        )
        .map(drop)
        .map_err(|error| {
            PeerCommandError::CommandFailed(format!(
                "failed to preflight exact TCP-AO selection inventory: {error}"
            ))
        })
    }

    async fn apply_tcp_ao_selection(
        &mut self,
        desired: crate::config::TcpAoSessionSelection,
    ) -> Result<(), PeerCommandError> {
        #[cfg(test)]
        if let Some(override_fn) = self.tcp_ao_apply_selection_override.take() {
            return self
                .apply_tcp_ao_selection_with(desired, |_, _, _, _| override_fn())
                .await;
        }
        self.apply_tcp_ao_selection_with(
            desired,
            |stream, owners, selected_owner, connected_peer| {
                let preflight = crate::socket_opts::preflight_tcp_ao_rnext(
                    stream,
                    owners,
                    selected_owner,
                    connected_peer,
                )
                .map_err(|error| {
                    PeerCommandError::CommandFailed(format!(
                        "failed to preflight exact TCP-AO selection inventory: {error}"
                    ))
                })?;
                crate::socket_opts::apply_tcp_ao_rnext(
                    stream,
                    &preflight,
                    selected_owner,
                    connected_peer,
                )
                .map_err(|error| {
                    let mutation_started = error.mutation_started();
                    let message = format!(
                        "failed to select TCP-AO successor RNext: {}",
                        error.into_inner()
                    );
                    if mutation_started {
                        PeerCommandError::TcpAoMutationFailed(message)
                    } else {
                        PeerCommandError::CommandFailed(message)
                    }
                })
            },
        )
        .await
    }

    pub(super) async fn apply_tcp_ao_selection_with<F>(
        &mut self,
        desired: crate::config::TcpAoSessionSelection,
        select_connected: F,
    ) -> Result<(), PeerCommandError>
    where
        F: FnOnce(
            &tokio::net::TcpStream,
            &[crate::socket_opts::TcpAoMktOwner<'_>],
            crate::listener::TcpAoSelectedOwner,
            std::net::IpAddr,
        ) -> Result<crate::socket_opts::TcpAoRnextApplied, PeerCommandError>,
    {
        let plan = self.prepare_tcp_ao_selection(&desired)?;
        if self.tcp_ao_pending_selection.as_ref() == Some(&desired)
            && (self.read_half.is_none() || self.tcp_ao_successor_baseline.is_some())
        {
            return Ok(());
        }
        if let Some(stream) = self.read_half.as_ref() {
            let owners = tcp_ao_owner_views(&plan.owners);
            let applied = select_connected(
                stream.as_ref(),
                &owners,
                plan.selected_owner,
                plan.connected_peer,
            );
            match applied {
                Ok(applied) => {
                    self.tcp_ao_info = Some(applied.snapshot);
                    // Identical retries on the original socket returned above.
                    // A replacement installed the staged key before SYN, or
                    // the listener selected it before handing us this child.
                    // Sampling now would erase failures since that selection.
                    let already_selected = self.tcp_ao_pending_selection.is_some()
                        || (self.tcp_ao_stream_was_accepted
                            && self.tcp_ao_generation == desired.generation);
                    self.tcp_ao_successor_baseline = Some(if already_selected {
                        crate::socket_opts::TcpAoSuccessorBaseline::default()
                    } else {
                        applied.successor_baseline
                    });
                }
                Err(error @ PeerCommandError::TcpAoMutationFailed(_)) => {
                    self.discard_connection_after_tcp_ao_mutation().await;
                    return Err(error);
                }
                Err(error) => return Err(error),
            }
        } else {
            self.tcp_ao_successor_baseline = None;
        }
        self.tcp_ao_key_metadata = plan.staged_metadata;
        if plan.staged_active_keyring.is_some() {
            self.config.tcp_ao = plan.staged_active_keyring;
        }
        self.tcp_ao_pending_selection = Some(desired);
        self.tcp_ao_selection_observed = false;
        Ok(())
    }

    fn observe_tcp_ao_selection(
        &mut self,
        desired: &crate::config::TcpAoSessionSelection,
    ) -> Result<(), PeerCommandError> {
        self.observe_tcp_ao_selection_with(desired, crate::socket_opts::observe_tcp_ao_successor)
    }

    pub(super) fn observe_tcp_ao_selection_with(
        &mut self,
        desired: &crate::config::TcpAoSessionSelection,
        observe: impl FnOnce(
            &tokio::net::TcpStream,
            &[crate::socket_opts::TcpAoMktOwner<'_>],
            crate::listener::TcpAoSelectedOwner,
            std::net::IpAddr,
            crate::socket_opts::TcpAoSuccessorBaseline,
        ) -> Result<
            crate::TcpAoInfoSnapshot,
            crate::socket_opts::TcpAoSuccessorObservationError,
        >,
    ) -> Result<(), PeerCommandError> {
        if self.tcp_ao_pending_selection.as_ref() != Some(desired) {
            return Err(PeerCommandError::CommandFailed(
                "TCP-AO successor observation lacks its identical retained selection".to_string(),
            ));
        }
        let plan = self.prepare_tcp_ao_selection(desired)?;
        let Some(stream) = self.read_half.as_ref() else {
            return Err(PeerCommandError::TcpAoAwaitingPeer(
                "TCP-AO successor observation is awaiting a protected connected socket".to_string(),
            ));
        };
        let owners = tcp_ao_owner_views(&plan.owners);
        match observe(
            stream.as_ref(),
            &owners,
            plan.selected_owner,
            plan.connected_peer,
            self.tcp_ao_successor_baseline.ok_or_else(|| {
                PeerCommandError::TcpAoAwaitingPeer(
                    "TCP-AO successor observation is awaiting a generation-relative baseline"
                        .to_string(),
                )
            })?,
        ) {
            Ok(snapshot) => {
                self.tcp_ao_info = Some(snapshot);
                self.tcp_ao_selection_observed = true;
                Ok(())
            }
            Err(crate::socket_opts::TcpAoSuccessorObservationError::AwaitingPeer(error)) => {
                Err(PeerCommandError::TcpAoAwaitingPeer(error))
            }
            Err(crate::socket_opts::TcpAoSuccessorObservationError::Failed(error)) => {
                Err(PeerCommandError::CommandFailed(format!(
                    "failed TCP-AO successor observation: {error}"
                )))
            }
        }
    }

    fn commit_tcp_ao_selection(
        &mut self,
        desired: &crate::config::TcpAoSessionSelection,
    ) -> Result<(), PeerCommandError> {
        let observed_selection = self.tcp_ao_pending_selection.as_ref() == Some(desired)
            && self.tcp_ao_selection_observed;
        let plan = self.prepare_tcp_ao_selection(desired)?;
        if (!observed_selection && self.tcp_ao_pending_selection.is_some())
            || (self.tcp_ao_pending_selection.is_none() && plan.selection_changed)
        {
            return Err(PeerCommandError::CommandFailed(
                "TCP-AO selection metadata commit lacks cohort observation proof".to_string(),
            ));
        }
        self.tcp_ao_key_metadata = plan.final_metadata;
        if desired.active_keyring.is_some() {
            self.config.tcp_ao.clone_from(&desired.active_keyring);
        }
        self.tcp_ao_generation = desired.generation;
        self.tcp_ao_pending_selection = None;
        self.tcp_ao_successor_baseline = None;
        self.tcp_ao_selection_observed = false;
        Ok(())
    }

    #[expect(
        clippy::too_many_lines,
        reason = "deletion validation keeps the exact generation, owner union, survivor, and selected-owner proof together"
    )]
    fn prepare_tcp_ao_delete(
        &self,
        deletion: &crate::TcpAoSessionDeletion,
    ) -> Result<TcpAoSessionDeletePlan, PeerCommandError> {
        if !self.tcp_ao_protected {
            return Err(PeerCommandError::CommandFailed(
                "refusing TCP-AO deletion on an unprotected session".to_string(),
            ));
        }
        if self.connect_task.is_some() {
            return Err(PeerCommandError::CommandFailed(
                "TCP-AO deletion cannot advance while an older-inventory connect attempt is in flight; retry the identical generation"
                    .to_string(),
            ));
        }
        if self.tcp_ao_pending_selection.is_some() {
            return Err(PeerCommandError::CommandFailed(
                "TCP-AO deletion cannot overlap an uncommitted successor selection".to_string(),
            ));
        }
        if deletion.current.generation.next() != Some(deletion.generation)
            || deletion.desired.generation != deletion.generation
            || (self.tcp_ao_generation != deletion.current.generation
                && self.tcp_ao_generation != deletion.generation)
        {
            return Err(PeerCommandError::CommandFailed(
                "TCP-AO deletion generation is not the immediate applied successor".to_string(),
            ));
        }

        let connected_peer = self.config.remote_addr.ip();
        let connected_prefix = if connected_peer.is_ipv4() { 32 } else { 128 };
        let owner_for_active = |keyring: Option<&crate::TcpAoKeyring>| {
            keyring
                .cloned()
                .map(|keyring| {
                    vec![crate::TcpAoRotationOwner {
                        owner: crate::TcpAoListenerOwnerKind::Static,
                        peer: connected_peer,
                        prefix_len: connected_prefix,
                        keyring,
                    }]
                })
                .unwrap_or_default()
        };
        let (current_owners, desired_owners) = if self.tcp_ao_stream_was_accepted {
            (
                deletion.current.accepted_owners.to_vec(),
                deletion.desired.accepted_owners.to_vec(),
            )
        } else {
            (
                owner_for_active(deletion.current.active_keyring.as_ref()),
                owner_for_active(deletion.desired.active_keyring.as_ref()),
            )
        };
        if current_owners.len() != desired_owners.len() || current_owners.is_empty() {
            return Err(PeerCommandError::CommandFailed(
                "TCP-AO deletion may not add or remove a protected owner".to_string(),
            ));
        }
        let mut removed = false;
        for current_owner in &current_owners {
            let matching = desired_owners
                .iter()
                .filter(|desired_owner| {
                    desired_owner.owner == current_owner.owner
                        && desired_owner.peer == current_owner.peer
                        && desired_owner.prefix_len == current_owner.prefix_len
                })
                .collect::<Vec<_>>();
            if matching.len() != 1 {
                return Err(PeerCommandError::CommandFailed(
                    "TCP-AO deletion changed or duplicated an owner identity".to_string(),
                ));
            }
            let survivors =
                tcp_ao_deletion_survivors(&current_owner.keyring, &matching[0].keyring)?;
            removed |= survivors.len() != current_owner.keyring.0.len();
        }
        let current_metadata = metadata_for_owners(&current_owners);
        let desired_metadata = metadata_for_owners(&desired_owners);
        if desired_metadata.len() > crate::TCP_AO_MAX_INSPECT_KEYS {
            return Err(PeerCommandError::CommandFailed(
                "TCP-AO deletion survivor inventory exceeds inspection capacity".to_string(),
            ));
        }
        let already_applied = self.tcp_ao_generation == deletion.generation;
        if self.read_half.is_some()
            && self.tcp_ao_key_metadata
                != if already_applied {
                    desired_metadata.clone()
                } else {
                    current_metadata
                }
        {
            return Err(PeerCommandError::CommandFailed(
                "TCP-AO session metadata does not equal the deletion generation inventory"
                    .to_string(),
            ));
        }
        if self.tcp_ao_stream_was_accepted {
            let selected = self.tcp_ao_selected_owner.ok_or_else(|| {
                PeerCommandError::CommandFailed(
                    "accepted TCP-AO deletion lacks its selected-owner identity".to_string(),
                )
            })?;
            if desired_owners
                .iter()
                .filter(|owner| {
                    owner.owner == selected.owner
                        && owner.peer == selected.peer
                        && owner.prefix_len == selected.prefix_len
                })
                .count()
                != 1
            {
                return Err(PeerCommandError::CommandFailed(
                    "TCP-AO deletion changed the accepted socket's selected owner".to_string(),
                ));
            }
        }

        Ok(TcpAoSessionDeletePlan {
            connected_peer,
            current_owners,
            desired_owners,
            desired_active_keyring: deletion.desired.active_keyring.clone(),
            desired_metadata,
            already_applied,
            deletion_changed: removed,
        })
    }

    fn preflight_tcp_ao_delete(
        &self,
        deletion: &crate::TcpAoSessionDeletion,
    ) -> Result<(), PeerCommandError> {
        let plan = self.prepare_tcp_ao_delete(deletion)?;
        let Some(stream) = self.read_half.as_ref() else {
            return Ok(());
        };
        let desired = tcp_ao_owner_views(&plan.desired_owners);
        if plan.already_applied || !plan.deletion_changed {
            return crate::socket_opts::preflight_tcp_ao_add_only(
                stream.as_ref(),
                &desired,
                &desired,
                Some(plan.connected_peer),
            )
            .map(drop)
            .map_err(|error| {
                PeerCommandError::CommandFailed(format!(
                    "failed to revalidate applied TCP-AO deletion inventory: {error}"
                ))
            });
        }
        let current = tcp_ao_owner_views(&plan.current_owners);
        crate::socket_opts::preflight_tcp_ao_delete(
            stream.as_ref(),
            &current,
            &desired,
            Some(plan.connected_peer),
        )
        .map(drop)
        .map_err(|error| {
            PeerCommandError::CommandFailed(format!(
                "failed to preflight exact TCP-AO deletion inventory: {error}"
            ))
        })
    }

    pub(super) async fn apply_tcp_ao_delete(
        &mut self,
        deletion: &crate::TcpAoSessionDeletion,
    ) -> Result<(), PeerCommandError> {
        self.apply_tcp_ao_delete_with(deletion, |stream, current, desired, connected_peer| {
            crate::socket_opts::preflight_tcp_ao_delete(
                stream,
                current,
                desired,
                Some(connected_peer),
            )
            .map_err(|error| {
                PeerCommandError::CommandFailed(format!(
                    "failed to preflight exact TCP-AO deletion inventory: {error}"
                ))
            })
            .and_then(|preflight| {
                crate::socket_opts::apply_tcp_ao_delete(stream, preflight, desired).map_err(
                    |error| {
                        let mutation_started = error.mutation_started();
                        let message = format!(
                            "failed to apply exact TCP-AO deletion inventory: {}",
                            error.into_inner()
                        );
                        if mutation_started {
                            PeerCommandError::TcpAoMutationFailed(message)
                        } else {
                            PeerCommandError::CommandFailed(message)
                        }
                    },
                )
            })
        })
        .await
    }

    pub(super) async fn apply_tcp_ao_delete_with<F>(
        &mut self,
        deletion: &crate::TcpAoSessionDeletion,
        mutate_connected: F,
    ) -> Result<(), PeerCommandError>
    where
        F: FnOnce(
            &tokio::net::TcpStream,
            &[crate::socket_opts::TcpAoMktOwner<'_>],
            &[crate::socket_opts::TcpAoMktOwner<'_>],
            std::net::IpAddr,
        ) -> Result<Option<crate::TcpAoInfoSnapshot>, PeerCommandError>,
    {
        let plan = self.prepare_tcp_ao_delete(deletion)?;
        if plan.already_applied {
            return self.preflight_tcp_ao_delete(deletion);
        }
        if !plan.deletion_changed {
            self.preflight_tcp_ao_delete(deletion)?;
            self.config.tcp_ao = plan.desired_active_keyring;
            self.tcp_ao_generation = deletion.generation;
            return Ok(());
        }
        if let Some(stream) = self.read_half.as_ref() {
            let current = tcp_ao_owner_views(&plan.current_owners);
            let desired = tcp_ao_owner_views(&plan.desired_owners);
            let result = mutate_connected(stream.as_ref(), &current, &desired, plan.connected_peer);
            match result {
                Ok(Some(snapshot)) => self.tcp_ao_info = Some(snapshot),
                Ok(None) => {
                    self.discard_connection_after_tcp_ao_mutation().await;
                    return Err(PeerCommandError::TcpAoMutationFailed(
                        "connected TCP-AO deletion returned no socket snapshot".to_string(),
                    ));
                }
                Err(error @ PeerCommandError::TcpAoMutationFailed(_)) => {
                    self.discard_connection_after_tcp_ao_mutation().await;
                    return Err(error);
                }
                Err(error) => return Err(error),
            }
        }
        self.tcp_ao_key_metadata = plan.desired_metadata;
        self.config.tcp_ao = plan.desired_active_keyring;
        self.tcp_ao_generation = deletion.generation;
        Ok(())
    }

    fn prepare_tcp_ao_add_only(
        &self,
        desired: &crate::TcpAoSessionGeneration,
    ) -> Result<Option<TcpAoSessionAddOnlyPlan>, PeerCommandError> {
        if desired.generation == self.tcp_ao_generation {
            return Ok(None);
        }
        if self.tcp_ao_generation.next() != Some(desired.generation) {
            return Err(PeerCommandError::CommandFailed(
                "TCP-AO session generation is not the immediate applied successor".to_string(),
            ));
        }
        if !self.tcp_ao_protected {
            return Err(PeerCommandError::CommandFailed(
                "refusing TCP-AO generation on an unprotected session".to_string(),
            ));
        }
        if self.connect_task.is_some() {
            // The task owns a clone of the pre-generation TransportConfig and
            // may already have installed that exact keyring on its socket. Do
            // not advance metadata/config underneath it: let the attempt
            // finish, then retry the same immutable generation against the
            // resulting socket (or the next disconnected attempt).
            return Err(PeerCommandError::CommandFailed(
                "TCP-AO generation cannot advance while an older-inventory connect attempt is in flight; retry the generation"
                    .to_string(),
            ));
        }
        if !self.tcp_ao_stream_was_accepted {
            let target = desired.active_keyring.as_ref().ok_or_else(|| {
                PeerCommandError::CommandFailed(
                    "protected active-open session is missing its desired TCP-AO keyring"
                        .to_string(),
                )
            })?;
            let current = self.config.tcp_ao.as_ref().ok_or_else(|| {
                PeerCommandError::CommandFailed(
                    "protected active-open session lacks its current TCP-AO keyring".to_string(),
                )
            })?;
            if !target.0.starts_with(&current.0) || target.selected() != current.selected() {
                return Err(PeerCommandError::CommandFailed(
                    "TCP-AO active-open generation is not an add-only keyring successor"
                        .to_string(),
                ));
            }
        }

        let connected_peer = self.config.remote_addr.ip();
        let connected_prefix = if connected_peer.is_ipv4() { 32 } else { 128 };
        let owners = if self.tcp_ao_stream_was_accepted {
            desired.accepted_owners.to_vec()
        } else {
            desired
                .active_keyring
                .as_ref()
                .map(|keyring| {
                    vec![crate::TcpAoRotationOwner {
                        owner: crate::TcpAoListenerOwnerKind::Static,
                        peer: connected_peer,
                        prefix_len: connected_prefix,
                        keyring: keyring.clone(),
                    }]
                })
                .unwrap_or_default()
        };
        let desired_metadata = owners
            .iter()
            .flat_map(|owner| {
                owner.keyring.iter().map(|key| super::TcpAoKeyMetadata {
                    peer: owner.peer,
                    prefix_len: owner.prefix_len,
                    send_id: key.send_id,
                    recv_id: key.recv_id,
                    algorithm: key.algorithm,
                    preferred: key.preferred,
                    deprecated: key.deprecated,
                })
            })
            .collect::<Vec<_>>();
        if desired_metadata.len() > crate::TCP_AO_MAX_INSPECT_KEYS {
            return Err(PeerCommandError::CommandFailed(
                "TCP-AO session generation exceeds inspection capacity".to_string(),
            ));
        }
        let metadata_contains = |candidate: &super::TcpAoKeyMetadata| {
            desired_metadata.iter().any(|desired| {
                desired.peer == candidate.peer
                    && desired.prefix_len == candidate.prefix_len
                    && desired.send_id == candidate.send_id
                    && desired.recv_id == candidate.recv_id
                    && desired.algorithm == candidate.algorithm
            })
        };
        if self.read_half.is_some()
            && self
                .tcp_ao_key_metadata
                .iter()
                .any(|current| !metadata_contains(current))
        {
            return Err(PeerCommandError::CommandFailed(
                "TCP-AO add-only generation would remove or redefine an installed MKT".to_string(),
            ));
        }

        Ok(Some(TcpAoSessionAddOnlyPlan {
            connected_peer,
            owners,
            desired_metadata,
        }))
    }

    fn preflight_tcp_ao_add_only(
        &self,
        desired: &crate::TcpAoSessionGeneration,
    ) -> Result<(), PeerCommandError> {
        if desired.generation == self.tcp_ao_generation {
            let Some(stream) = self.read_half.as_ref() else {
                return Ok(());
            };
            let connected_peer = self.config.remote_addr.ip();
            let owners = if self.tcp_ao_stream_was_accepted {
                desired.accepted_owners.to_vec()
            } else {
                desired
                    .active_keyring
                    .as_ref()
                    .map(|keyring| {
                        vec![crate::TcpAoRotationOwner {
                            owner: crate::TcpAoListenerOwnerKind::Static,
                            peer: connected_peer,
                            prefix_len: if connected_peer.is_ipv4() { 32 } else { 128 },
                            keyring: keyring.clone(),
                        }]
                    })
                    .unwrap_or_default()
            };
            let current_owners = current_tcp_ao_owner_keyrings(&owners, &self.tcp_ao_key_metadata)?;
            let current = tcp_ao_owner_views(&current_owners);
            let desired = tcp_ao_owner_views(&owners);
            return crate::socket_opts::preflight_tcp_ao_add_only(
                stream.as_ref(),
                &current,
                &desired,
                Some(connected_peer),
            )
            .map(drop)
            .map_err(|error| {
                PeerCommandError::CommandFailed(format!(
                    "failed to revalidate committed TCP-AO session inventory: {error}"
                ))
            });
        }
        let Some(plan) = self.prepare_tcp_ao_add_only(desired)? else {
            return Ok(());
        };
        let Some(stream) = self.read_half.as_ref() else {
            return Ok(());
        };
        let current_owners =
            current_tcp_ao_owner_keyrings(&plan.owners, &self.tcp_ao_key_metadata)?;
        let current = tcp_ao_owner_views(&current_owners);
        let desired = tcp_ao_owner_views(&plan.owners);
        crate::socket_opts::preflight_tcp_ao_add_only(
            stream.as_ref(),
            &current,
            &desired,
            Some(plan.connected_peer),
        )
        .map(drop)
        .map_err(|error| {
            PeerCommandError::CommandFailed(format!(
                "failed to preflight complete TCP-AO session inventory: {error}"
            ))
        })
    }

    pub(super) async fn apply_tcp_ao_add_only(
        &mut self,
        desired: crate::TcpAoSessionGeneration,
    ) -> Result<(), PeerCommandError> {
        self.apply_tcp_ao_add_only_with(desired, |stream, current, desired, connected_peer| {
            crate::socket_opts::preflight_tcp_ao_add_only(
                stream,
                current,
                desired,
                Some(connected_peer),
            )
            .map_err(|error| {
                PeerCommandError::CommandFailed(format!(
                    "failed to preflight complete TCP-AO session inventory: {error}"
                ))
            })
            .and_then(|preflight| {
                crate::socket_opts::apply_tcp_ao_add_only(
                    stream,
                    preflight,
                    desired,
                    Some(connected_peer),
                )
                .map_err(|error| {
                    let mutation_started = error.mutation_started();
                    let message = format!(
                        "failed to apply complete TCP-AO session inventory: {}",
                        error.into_inner()
                    );
                    if mutation_started {
                        PeerCommandError::TcpAoMutationFailed(message)
                    } else {
                        PeerCommandError::CommandFailed(message)
                    }
                })
            })
        })
        .await
    }

    pub(super) async fn apply_tcp_ao_add_only_with<F>(
        &mut self,
        desired: crate::TcpAoSessionGeneration,
        mutate_connected: F,
    ) -> Result<(), PeerCommandError>
    where
        F: FnOnce(
            &tokio::net::TcpStream,
            &[crate::socket_opts::TcpAoMktOwner<'_>],
            &[crate::socket_opts::TcpAoMktOwner<'_>],
            std::net::IpAddr,
        ) -> Result<Option<crate::TcpAoInfoSnapshot>, PeerCommandError>,
    {
        let Some(plan) = self.prepare_tcp_ao_add_only(&desired)? else {
            return Ok(());
        };
        let TcpAoSessionAddOnlyPlan {
            connected_peer,
            owners,
            desired_metadata,
        } = plan;

        if let Some(stream) = self.read_half.as_ref() {
            let current_owners = current_tcp_ao_owner_keyrings(&owners, &self.tcp_ao_key_metadata)?;
            let current = tcp_ao_owner_views(&current_owners);
            let desired_views = tcp_ao_owner_views(&owners);
            let apply = mutate_connected(stream.as_ref(), &current, &desired_views, connected_peer);
            match apply {
                Ok(Some(snapshot)) => self.tcp_ao_info = Some(snapshot),
                Ok(None) => {
                    self.discard_connection_after_tcp_ao_mutation().await;
                    return Err(PeerCommandError::TcpAoMutationFailed(
                        "connected TCP-AO apply returned no socket snapshot".to_string(),
                    ));
                }
                Err(error @ PeerCommandError::TcpAoMutationFailed(_)) => {
                    self.discard_connection_after_tcp_ao_mutation().await;
                    return Err(error);
                }
                Err(error) => return Err(error),
            }
            self.tcp_ao_key_metadata = desired_metadata;
        }

        self.config.tcp_ao = desired.active_keyring;
        self.tcp_ao_generation = desired.generation;
        Ok(())
    }

    #[expect(
        clippy::too_many_lines,
        reason = "session state is one synchronous operator snapshot of existing fields"
    )]
    pub(super) fn answer_state_query(
        &mut self,
        reply: tokio::sync::oneshot::Sender<PeerSessionState>,
    ) {
        if reply.is_closed() {
            return;
        }
        // TCP_AO_INFO is cumulative for this socket. Its in-actor
        // getsockopt is a bounded, nonblocking kernel-memory read, so
        // refresh at the query boundary for current operator health.
        self.refresh_tcp_ao_info();
        let uptime_secs = self.established_at.map_or(0, |t| t.elapsed().as_secs());
        // Prefer FSM's negotiated (available at OpenConfirm) over
        // self.negotiated (set later at SessionEstablished). This is
        // critical for collision detection: handle_inbound() reads
        // remote_router_id via QueryState when the session is in
        // OpenConfirm.
        let neg = self.fsm.negotiated().or(self.negotiated.as_deref());
        let (messages_received, messages_sent) = self.metrics.peer_message_totals(&self.peer_label);
        // Every NeighborState counter is daemon-lifetime per neighbor: a
        // replacement session (inbound reconnect, collision promotion,
        // recovery respawn) shares the neighbor's counter block instead of
        // starting from fresh actor state.
        let totals = &self.config.neighbor_counters;
        let prefix_count = self.known_prefix_count();
        let prefix_count_ipv4 = self.known_unicast_v4;
        let prefix_count_ipv6 = self.known_unicast_v6;
        let negotiated_session = (self.fsm.state() == SessionState::Established)
            .then(|| {
                let negotiated = neg?;
                let mut families = negotiated.negotiated_families.clone();
                families.sort_by_key(|(afi, safi)| (*afi as u16, *safi as u8));
                let mut add_path_receive_families = self.add_path_receive_families.clone();
                add_path_receive_families.sort_by_key(|(afi, safi)| (*afi as u16, *safi as u8));
                let graceful_restart = negotiated.peer_gr_capable.then(|| {
                    let mut peer_families = negotiated
                        .peer_gr_families
                        .iter()
                        .map(|family| (family.afi, family.safi))
                        .collect::<Vec<_>>();
                    peer_families.sort_by_key(|(afi, safi)| (*afi as u16, *safi as u8));
                    crate::NegotiatedGracefulRestartState {
                        peer_families,
                        peer_restart_time: negotiated.peer_restart_time,
                        effective_retention_time: self.config.peer.graceful_restart.then(|| {
                            negotiated
                                .peer_restart_time
                                .min(self.config.gr_peer_restart_time_max)
                        }),
                    }
                });
                Some(crate::NegotiatedSessionState {
                    restart_negotiated: self.restart_negotiated(negotiated),
                    prepared_restart: self.prepared_restart_close(negotiated),
                    bmp_peer_up_pending: self.bmp_peer_up_pending(),
                    ipv6_unicast_withheld: self.ipv6_unicast_withheld,
                    local_address: self.export_encoder.snapshot().local_addr(),
                    import_next_hop_self: self.pre_policy_next_hop_self(),
                    hold_time: negotiated.hold_time,
                    keepalive_interval: negotiated.keepalive_interval,
                    remote_router_id: negotiated.peer_router_id,
                    four_octet_as: negotiated.four_octet_as,
                    families,
                    add_path_receive_families,
                    peer_route_refresh: negotiated.peer_route_refresh,
                    import_replay_available: self.import_replay_available(),
                    import_replay_awaits_end_of_rib: self.import_replay_awaits_end_of_rib(),
                    import_data_replay_available: self.import_data_replay_available(),
                    peer_enhanced_route_refresh: negotiated.peer_enhanced_route_refresh,
                    peer_extended_message: negotiated.peer_extended_message,
                    outbound_max_message_bytes: self.outbound_max_message_len(),
                    notification_graceful_restart: negotiated.peer_notification_gr,
                    graceful_restart,
                })
            })
            .flatten();
        let state = PeerSessionState {
            fsm_state: self.fsm.state(),
            connection_accepted: self.connection_accepted,
            open_unanswered: self.open_unanswered(),
            peer_ip: self.peer_ip,
            peer_asn: neg.map(|n| n.peer_asn),
            prefix_count,
            rejected_routes_retained: self.rejected_routes.len(),
            policy_reject_counts: (self.reject_retention_enabled
                && self.rejected_routes.evictions_since_reset() == 0)
                .then(|| {
                    let (ipv4_unicast, ipv6_unicast) = self.rejected_routes.policy_reject_counts();
                    crate::PolicyRejectCounts {
                        ipv4_unicast,
                        ipv6_unicast,
                    }
                }),
            pre_policy_route_counts: self.pre_policy_route_counts(),
            max_prefix: MaxPrefixState {
                scopes: MaxPrefixScope::ALL
                    .into_iter()
                    .filter_map(|scope| {
                        let (usage, limit) = self.max_prefix_scope_usage(scope);
                        let limit = limit?;
                        Some(crate::handle::MaxPrefixScopeState {
                            family: scope.family_label(),
                            stage: scope.stage(),
                            usage,
                            limit,
                            headroom: limit
                                .saturating_sub(u32::try_from(usage).unwrap_or(u32::MAX)),
                            blocking: self.max_prefix_scope_blocking(scope),
                        })
                    })
                    .collect(),
                action: self.config.max_prefix_action,
                prefix_count_ipv4,
                prefix_count_ipv6,
            },
            four_octet_as: neg.map(|n| n.four_octet_as),
            remote_router_id: neg.map(|n| n.peer_router_id),
            negotiated_session,
            local_role: neg.and_then(|n| n.local_role),
            remote_role: neg.and_then(|n| n.remote_role),
            role_negotiated: neg.is_some_and(|n| n.role_negotiated),
            peer_paths_limits: neg
                .map(|n| {
                    sorted_family_limits(
                        n.peer_paths_limits
                            .iter()
                            .map(|(family, limit)| (*family, *limit)),
                    )
                })
                .unwrap_or_default(),
            effective_add_path_send_limits: neg
                .map(|n| {
                    sorted_family_limits(
                        n.effective_add_path_send_limits
                            .iter()
                            .map(|(family, limit)| (*family, *limit)),
                    )
                })
                .unwrap_or_default(),
            updates_received: totals.updates_received(),
            updates_sent: totals.updates_sent(),
            notifications_received: totals.notifications_received(),
            notifications_sent: totals.notifications_sent(),
            messages_received,
            messages_sent,
            otc_routes_blocked: totals.otc_routes_blocked(),
            import_policy_routes_permitted: totals.import_policy_routes_permitted(),
            import_policy_routes_denied: totals.import_policy_routes_denied(),
            flap_count: totals.flaps(),
            uptime_secs,
            last_error: self.last_error.clone(),
            last_error_unix_ms: self.last_error_unix_ms,
            tcp_ao_info: self.tcp_ao_info.clone().map(Box::new),
            tcp_ao_protected: self.tcp_ao_protected,
            slow_peer: self.slow_peer,
            notification_idle_failures: self.notification_idle_failures,
            reconnect_in_secs: self.reconnect_timer.as_ref().map_or(0, |timer| {
                let remaining = timer
                    .deadline()
                    .saturating_duration_since(tokio::time::Instant::now());
                remaining
                    .as_secs()
                    .saturating_add(u64::from(remaining.subsec_nanos() > 0))
            }),
        };
        let _ = reply.send(state);
    }

    /// Answer one import-policy explanation from the cached snapshot. The
    /// caller reply keeps its cancellation, generation and error semantics
    /// regardless of whether the ordinary dispatcher or a bounded checkpoint
    /// serves it.
    pub(super) fn answer_explain_import_policy(
        &mut self,
        afi: Afi,
        safi: Safi,
        prefix: rustbgpd_wire::Prefix,
        path_id: Option<u32>,
        reply: tokio::sync::oneshot::Sender<
            Result<
                super::import_decision_cache::ImportExplainReply,
                super::import_decision_cache::AllPathMatchLimitExceeded,
            >,
        >,
    ) {
        use super::import_decision_cache::{ImportDecisionKey, ResolvedMatch};
        let generation = self.import_policy_generation;
        let mut matches = match path_id {
            Some(path_id) => {
                let key = ImportDecisionKey {
                    afi,
                    safi,
                    prefix,
                    path_id,
                };
                vec![ResolvedMatch {
                    trace_superseded_by_dataset: false,
                    path_id,
                    result: self.import_decision_cache.lookup(&key, generation),
                    statements: Vec::new(),
                }]
            }
            None => match self
                .import_decision_cache
                .lookup_all_paths(afi, safi, &prefix, generation)
            {
                Ok(matches) => matches,
                Err(error) => {
                    let _ = reply.send(Err(error));
                    return;
                }
            },
        };
        // Statement-level attribution, re-derived on demand from the
        // cached pre-policy context against the session's import
        // chain. Explain-only work on the command path — the inbound
        // UPDATE hot path is untouched.
        // Typed family from the explain key's AFI/SAFI — the
        // same pair the cached decision was recorded under
        // (LAN-295).
        let family = rustbgpd_policy::RouteFamily::from_afi_safi(afi, safi);
        for m in &mut matches {
            self.fill_statement_trace(prefix, family, m);
        }
        let _ = reply.send(Ok(super::import_decision_cache::ImportExplainReply {
            established: self.fsm.state() == SessionState::Established,
            current_generation: generation,
            cache_enabled: self.import_explain_enabled,
            cache_size: self.import_decision_cache.capacity(),
            evictions_since_reset: self.import_decision_cache.evictions_since_reset(),
            matches,
        }));
    }

    /// LAN-472: read-only retention snapshot. Bounded by the configured cap,
    /// so the clone stays diagnostic-sized; the inbound UPDATE hot path is
    /// untouched.
    pub(super) fn answer_list_rejected_routes(
        &mut self,
        after: Option<&crate::ImportDecisionKey>,
        page_size: Option<usize>,
        reply: tokio::sync::oneshot::Sender<super::rejected_routes::RejectedRoutesReply>,
    ) {
        let (entries, has_more, total_count) = self.rejected_routes.snapshot_page(after, page_size);
        let _ = reply.send(super::rejected_routes::RejectedRoutesReply {
            store_instance: self.rejected_routes.instance,
            enabled: self.reject_retention_enabled,
            capacity: self.rejected_routes.capacity(),
            evictions_since_reset: self.rejected_routes.evictions_since_reset(),
            entries,
            has_more,
            total_count,
        });
    }

    pub(super) fn answer_import_policy_term_hits(
        &self,
        reply: tokio::sync::oneshot::Sender<Option<crate::handle::ImportPolicyTermHits>>,
    ) {
        if reply.is_closed() {
            return;
        }
        // Read-only snapshot of the live counters (ADR-0096
        // Decision 3.3). No counter moves; a session without an
        // installed import chain has nothing to report.
        let snapshot =
            self.import_policy
                .as_ref()
                .map(|chain| crate::handle::ImportPolicyTermHits {
                    generation: self.import_policy_generation,
                    evals: chain.hit_counters().evals(),
                    eval_errors: chain.hit_counters().eval_errors(),
                    last_error: chain
                        .hit_counters()
                        .last_error()
                        .map(|error| error.to_string()),
                    terms: chain.term_hit_rows(),
                });
        let _ = reply.send(snapshot);
    }

    fn refresh_tcp_ao_info(&mut self) {
        self.refresh_tcp_ao_info_with(crate::socket_opts::get_tcp_ao_info);
    }

    pub(super) fn refresh_tcp_ao_info_with<F>(&mut self, inspect: F)
    where
        F: FnOnce(&tokio::net::TcpStream) -> std::io::Result<crate::TcpAoInfoSnapshot>,
    {
        if !self.tcp_ao_protected {
            self.tcp_ao_info = None;
            return;
        }
        let Some(read_half) = self.read_half.as_ref() else {
            self.tcp_ao_info = None;
            return;
        };
        match inspect(read_half.as_ref()) {
            Ok(mut snapshot) => {
                if self.tcp_ao_key_metadata.is_empty() {
                    self.tcp_ao_key_metadata =
                        super::tcp_ao_key_metadata(&self.config, None, self.tcp_ao_selected_owner);
                }
                let connected_peer = self.config.remote_addr.ip();
                let connected_prefix_len = if connected_peer.is_ipv4() { 32 } else { 128 };
                for key in &mut snapshot.keys {
                    if let Some(metadata) = self.tcp_ao_key_metadata.iter().find(|metadata| {
                        let selector_matches = (metadata.peer == key.peer
                            && metadata.prefix_len == key.prefix_len)
                            || (key.peer == connected_peer
                                && key.prefix_len == connected_prefix_len);
                        selector_matches
                            && metadata.send_id == key.send_id
                            && metadata.recv_id == key.recv_id
                            && metadata.algorithm == key.algorithm
                    }) {
                        // Linux may normalize every listener selector inherited
                        // by an accepted child to the connected host prefix.
                        // IDs are disjoint across covering owners, so restore
                        // the validated owner selector as well as the redacted
                        // declaration flags on every live refresh.
                        key.peer = metadata.peer;
                        key.prefix_len = metadata.prefix_len;
                        key.preferred = metadata.preferred;
                        key.deprecated = metadata.deprecated;
                    }
                }
                self.tcp_ao_info = Some(snapshot);
            }
            Err(error) => {
                if self.tcp_ao_info.is_some() {
                    warn!(
                        peer = %self.peer_label,
                        %error,
                        "live TCP-AO inspection became unavailable"
                    );
                } else {
                    debug!(
                        peer = %self.peer_label,
                        %error,
                        "live TCP-AO inspection unavailable"
                    );
                }
                // Never fall back to a connection-time snapshot: a stale
                // healthy value would be more dangerous than UNAVAILABLE.
                self.tcp_ao_info = None;
            }
        }
    }

    /// Map external commands to FSM events. One shared control head answers
    /// an eligible command or an abandoned read first; everything else goes to
    /// the remaining dispatcher.
    pub(super) async fn handle_command(&mut self, cmd: PeerCommand) -> ControlFlow<()> {
        let Some(cmd) = self.serve_control_head(cmd) else {
            return ControlFlow::Continue(());
        };
        self.handle_remaining_command(cmd).await
    }

    /// Dispatch a command the control head returned unconsumed.
    #[expect(
        clippy::too_many_lines,
        reason = "command dispatch centralizes all external peer-session control paths"
    )]
    pub(super) async fn handle_remaining_command(&mut self, cmd: PeerCommand) -> ControlFlow<()> {
        if self.holds_for_rib() {
            // A conditional retirement that keeps the session changes
            // nothing, so it is answered below as usual.
            let state = self.fsm.state();
            let kept = match cmd {
                PeerCommand::CloseForGracefulRestart { .. } => {
                    !self.graceful_restart_close_applies()
                }
                PeerCommand::ShutdownUnlessConnected { .. } => matches!(
                    state,
                    SessionState::Established | SessionState::OpenSent | SessionState::OpenConfirm
                ),
                _ => state == SessionState::Established,
            };
            // Input held only for the fleet-wide ingest bound is ordinary
            // pacing while many peers send at once, not an overloaded RIB:
            // a reload's policy and runtime-config changes still apply. Any
            // RIB message they produce queues behind the held input.
            //
            // An export policy is never refused: it changes nothing about the
            // held input, and its report waits behind that input. Of the
            // rest, only a change can be refused. An import restore, or a
            // runtime-config step that completes an edit whose policy step
            // this session already took, has no prior state to leave in
            // place. All apply and answer without waiting for room in the RIB.
            let fleet_paced = self.held_for_fleet_only();
            match cmd {
                PeerCommand::UpdateImportPolicy {
                    install: ImportPolicyInstall::Change,
                    ticket,
                    reply,
                    ..
                }
                | PeerCommand::UpdateGracefulShutdown { ticket, reply, .. }
                    if !fleet_paced =>
                {
                    // Claim synchronously before replying so a caller whose
                    // deadline passed after this refusal receives the refusal
                    // without waiting on anything asynchronous.
                    if ticket.claim() {
                        let _ = reply.send(Err(PeerCommandError::PendingRibAdmission));
                    }
                    return ControlFlow::Continue(());
                }
                PeerCommand::ApplyTcpAoAddOnly { reply, .. }
                | PeerCommand::PreflightTcpAoAddOnly { reply, .. }
                | PeerCommand::PreflightTcpAoSelection { reply, .. }
                | PeerCommand::ApplyTcpAoSelection { reply, .. }
                | PeerCommand::ObserveTcpAoSelection { reply, .. }
                | PeerCommand::CommitTcpAoSelection { reply, .. }
                | PeerCommand::PreflightTcpAoDelete { reply, .. }
                | PeerCommand::ApplyTcpAoDelete { reply, .. } => {
                    let _ = reply.send(Err(PeerCommandError::PendingRibAdmission));
                    return ControlFlow::Continue(());
                }
                PeerCommand::UpdateRuntimeConfig {
                    refusable: true,
                    ticket,
                    reply,
                    ..
                } if !fleet_paced => {
                    if ticket.claim() {
                        let _ = reply.send(Err(PeerCommandError::PendingRibAdmission));
                    }
                    return ControlFlow::Continue(());
                }
                PeerCommand::ShutdownUnlessEstablished { reply, ticket }
                | PeerCommand::ShutdownUnlessConnected { reply, ticket }
                | PeerCommand::CloseForGracefulRestart { reply, ticket }
                    if !kept =>
                {
                    // A refusal keeps the live actor owned by its caller;
                    // dropping the reply would falsely report retirement.
                    if ticket.claim() {
                        let _ = reply.send(Err(PeerCommandError::PendingRibAdmission));
                    }
                    return ControlFlow::Continue(());
                }
                // Reads, bounded refresh/revalidation scheduling, promotion,
                // and terminal commands retain their actual acknowledgements.
                // So does a conditional collision dump: its caller replaces
                // this session at once, and one that kept running could
                // redial and establish before that.
                _ => {}
            }
        }
        match cmd {
            PeerCommand::Start => {
                // RFC 4271 §8.2.2 ignores a start event outside Idle: a
                // running session keeps its NOTIFICATION backoff streak.
                if self.fsm.state() == SessionState::Idle {
                    self.stop_requested = false;
                    self.clear_reconnect_streak();
                    self.start_after_rib_admission().await;
                } else if self.fsm.state() == SessionState::Established {
                    // BFD permits the next dial again. Do not restart this one.
                    self.stop_requested = false;
                }
                ControlFlow::Continue(())
            }
            PeerCommand::StartInbound {
                notification_idle_failures,
            } => {
                self.stop_requested = false;
                self.notification_idle_failures = notification_idle_failures;
                self.start_after_rib_admission().await;
                ControlFlow::Continue(())
            }
            PeerCommand::Stop { reason } => {
                let (text, subcode) = match reason {
                    FinalStop::Disable(text) => (text, None),
                    FinalStop::PeerDeconfigured => (None, Some(cease_subcode::PEER_DECONFIGURED)),
                };
                self.manual_stop(text, true, subcode).await;
                ControlFlow::Continue(())
            }
            PeerCommand::StopForReconnect { reason } => {
                self.manual_stop(reason, false, None).await;
                ControlFlow::Continue(())
            }
            PeerCommand::BfdWithhold | PeerCommand::BfdDown => {
                self.stop_requested = true;
                self.reconnect_timer = None;
                if matches!(cmd, PeerCommand::BfdWithhold) {
                    if self.fsm.state() != SessionState::Established {
                        self.preserve_retained_on_bfd_withhold = true;
                        self.drive_fsm(Event::BfdDown).await;
                        self.preserve_retained_on_bfd_withhold = false;
                    }
                    return ControlFlow::Continue(());
                }
                // Before OPEN the FSM stops silently, without a SessionDown
                // action. End only the previous session's retained routes.
                if matches!(
                    self.fsm.state(),
                    SessionState::Idle | SessionState::Connect | SessionState::Active
                ) && let Err(error) = self.purge_retained_routes_owner_checked()
                {
                    warn!(peer = %self.peer_label, %error, "BFD Down could not enqueue retained-route withdrawal");
                }
                self.drive_fsm(Event::BfdDown).await;
                ControlFlow::Continue(())
            }
            PeerCommand::CheckLinks => {
                self.handle_check_links().await;
                ControlFlow::Continue(())
            }
            // The guard claims the ticket. A caller whose wait ended has
            // withdrawn it, so a late command does nothing; once claimed, the
            // arms below decide and reply in this turn.
            PeerCommand::ShutdownUnlessEstablished { ticket, .. }
            | PeerCommand::ShutdownUnlessConnected { ticket, .. }
            | PeerCommand::CollisionDumpUnlessEstablished { ticket, .. }
            | PeerCommand::CloseForGracefulRestart { ticket, .. }
                if !ticket.claim() =>
            {
                info!(peer = %self.peer_label, "conditional retirement withdrawn by its caller; ignoring it");
                ControlFlow::Continue(())
            }
            PeerCommand::ShutdownUnlessEstablished { reply, .. }
            | PeerCommand::ShutdownUnlessConnected { reply, .. }
                if self.fsm.state() == SessionState::Established =>
            {
                let _ = reply.send(Ok(false));
                ControlFlow::Continue(())
            }
            PeerCommand::ShutdownUnlessConnected { reply, .. }
                if matches!(
                    self.fsm.state(),
                    SessionState::OpenSent | SessionState::OpenConfirm
                ) =>
            {
                let _ = reply.send(Ok(false));
                ControlFlow::Continue(())
            }
            PeerCommand::ShutdownUnlessEstablished { reply, .. }
            | PeerCommand::ShutdownUnlessConnected { reply, .. } => {
                // Shutdown's own path for a session that is not Established,
                // decided in this turn: nothing further is read, so the
                // session cannot reach Established after the check.
                self.stop_requested = true;
                self.reconnect_timer = None;
                info!(peer = %self.peer_label, "shutdown requested while not Established");
                if matches!(
                    self.fsm.state(),
                    SessionState::OpenSent | SessionState::OpenConfirm
                ) {
                    self.drive_fsm(Event::ManualStop { reason: None }).await;
                }
                self.close_tcp();
                self.timers.stop_all();
                let _ = reply.send(Ok(true));
                ControlFlow::Break(())
            }
            PeerCommand::Shutdown => {
                self.shutdown_actor(false, None, false, None).await;
                ControlFlow::Break(())
            }
            PeerCommand::ShutdownForRestart => {
                self.shutdown_for_restart().await;
                ControlFlow::Break(())
            }
            PeerCommand::ShutdownForReplacement {
                reason,
                hard_reset,
                purged,
            } => {
                self.shutdown_actor(true, reason, hard_reset, Some(purged))
                    .await;
                ControlFlow::Break(())
            }
            PeerCommand::PurgeReset => {
                self.stop_requested = true;
                self.reconnect_timer = None;
                self.local_notification_teardown = false;
                info!(peer = %self.peer_label, "purge reset requested");
                let reason = rustbgpd_wire::notification::encode_shutdown_communication(
                    "inbound route configuration changed",
                );
                self.drive_fsm(Event::AdministrativeReset {
                    reason: Some(reason),
                })
                .await;
                self.close_tcp();
                self.timers.stop_all();
                ControlFlow::Break(())
            }
            PeerCommand::ResetEvpnRecoverySession { request, reply } => {
                if self.fsm.state() != SessionState::Established
                    || request.peer != self.rib_peer()
                    || request.session_id != self.session_identity.id
                    || request.outbound.is_closed()
                    || !request.outbound.same_channel(&self.outbound_tx)
                {
                    let _ = reply.send(rustbgpd_rib::EvpnRecoveryResetOutcome::Rejected);
                    return ControlFlow::Continue(());
                }
                self.metrics
                    .record_evpn_recovery_provenance_exhausted(request.cause);
                warn!(peer = %self.peer_label, session_id = request.session_id,
                    reason = "recovery_provenance_exhausted", cause = request.cause.as_str(),
                    limiting_peer = ?request.limiting_peer,
                    attempted_peer_bytes = request.attempted_peer_bytes,
                    attempted_daemon_bytes = request.attempted_daemon_bytes,
                    peer_limit_bytes = request.peer_limit_bytes,
                    daemon_limit_bytes = request.daemon_limit_bytes,
                    "EVPN recovery provenance admission refused; resetting captured session");
                let reason = rustbgpd_wire::notification::encode_shutdown_communication(
                    "recovery_provenance_exhausted",
                );
                // Automated reset: keep and escalate the NOTIFICATION
                // reconnect backoff streak (RFC 4271 §8.1.2) rather than
                // clearing it like an operator bounce.
                self.local_notification_teardown = true;
                self.drive_fsm(Event::AdministrativeReset {
                    reason: Some(reason),
                })
                .await;
                let _ = reply.send(rustbgpd_rib::EvpnRecoveryResetOutcome::Executed);
                ControlFlow::Continue(())
            }
            PeerCommand::AdministrativeReset { reason } => {
                // Operator bounce: Cease/Administrative Reset (RFC 4486
                // subcode 4) through the FSM, which closes TCP and arms the
                // ordinary reconnect timer on the Idle transition because
                // `stop_requested` is deliberately left alone.
                self.hard_reset_teardown = true;
                let drain_raised_cease = self.drain_outbound_before_close().await;
                self.hard_reset_teardown = false;
                // Operator reset always clears any pending local-NOTIFICATION
                // teardown latch (including a Cease/8 raised before or during
                // close drain) and resets the backoff streak.
                self.local_notification_teardown = false;
                if drain_raised_cease {
                    self.clear_reconnect_streak();
                    self.finish_drain_teardown().await;
                } else {
                    self.administrative_reset(reason).await;
                }
                ControlFlow::Continue(())
            }
            PeerCommand::QueryState { reply } => {
                self.answer_state_query(reply);
                ControlFlow::Continue(())
            }
            PeerCommand::ConfirmDownImport { reply } => {
                // A read from the manager could overtake a held UPDATE or End.
                // Wait for inherited delivery, not for our own PeerUp: the
                // predecessor ID outlives its End. The RIB checks for any
                // remaining registration, staged context or retained rows.
                let session_id = self.session_identity.id;
                if self.fsm.state() != SessionState::Established
                    && self.rib_backlog.is_empty()
                    && self.rib_reserve.is_none()
                    && self.established.registration().pending_tail().is_none()
                {
                    let _ = self
                        .rib_tx
                        .try_send(RibUpdate::ConfirmImportRollbackTeardown {
                            peer: self.rib_peer(),
                            session_id,
                            reply,
                        });
                }
                ControlFlow::Continue(())
            }
            PeerCommand::QueryWarmCheckpointState { reply } => {
                let neg = self.fsm.negotiated().or(self.negotiated.as_deref());
                let mut negotiated_families = neg
                    .map(|negotiated| negotiated.negotiated_families.clone())
                    .unwrap_or_default();
                negotiated_families.sort_by_key(|(afi, safi)| (*afi as u16, *safi as u8));
                let mut peer_gr_families = neg
                    .map(|negotiated| {
                        negotiated
                            .peer_gr_families
                            .iter()
                            .map(|family| (family.afi, family.safi))
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                peer_gr_families.sort_by_key(|(afi, safi)| (*afi as u16, *safi as u8));
                let add_path_receive_families = neg
                    .map(|negotiated| negotiated.add_path_receive_args().1)
                    .unwrap_or_default();
                let state = WarmCheckpointSessionState {
                    fsm_state: self.fsm.state(),
                    peer_asn: neg.map(|negotiated| negotiated.peer_asn),
                    peer_router_id: neg.map(|negotiated| negotiated.peer_router_id),
                    negotiated_families,
                    peer_gr_families,
                    peer_gr_capable: neg.is_some_and(|negotiated| negotiated.peer_gr_capable),
                    peer_gr_restart_time: neg.map_or(0, |negotiated| negotiated.peer_restart_time),
                    add_path_receive_families,
                };
                let _ = reply.send(state);
                ControlFlow::Continue(())
            }
            // The replay waits for a RIB slot of its own and does not advance
            // what is held, nor a waiting BMP switch. Either may already have
            // reserved the next one.
            PeerCommand::ReplayOutbound { reply }
                if !self.rib_backlog.is_empty() || self.pending_bmp_context.is_some() =>
            {
                let _ = reply.send(Err(PeerCommandError::ReplayUnavailable(
                    "outbound replay requires pending RIB admission to finish; retry".into(),
                )));
                ControlFlow::Continue(())
            }
            PeerCommand::ReplayOutbound { reply } => {
                self.start_outbound_replay(reply).await;
                ControlFlow::Continue(())
            }
            PeerCommand::SetBmpViews { tx, filter, reply } => {
                self.set_bmp_views(tx, filter, reply);
                ControlFlow::Continue(())
            }
            PeerCommand::SendRouteRefresh { ticket, .. } if !ticket.claim() => {
                info!(
                    peer = %self.peer_label,
                    "route-refresh command withdrawn by its caller; ignoring it"
                );
                ControlFlow::Continue(())
            }
            PeerCommand::SendRouteRefresh {
                afi,
                safi,
                replay_retained,
                only_if_owed,
                reply,
                ..
            } => {
                let answer = self.answer_refresh_command(afi, safi, replay_retained, only_if_owed);
                let _ = reply.send(answer);
                ControlFlow::Continue(())
            }
            PeerCommand::RevalidateImport { delta, reply } => {
                // Queue only; the run loop replays in bounded chunks.
                let _ = reply.send(self.revalidate_import(&delta));
                ControlFlow::Continue(())
            }
            PeerCommand::UpdateImportPolicy { ticket, .. }
            | PeerCommand::UpdateExportPolicy { ticket, .. }
                if !ticket.claim() =>
            {
                info!(
                    peer = %self.peer_label,
                    "policy update withdrawn by its caller; ignoring it"
                );
                ControlFlow::Continue(())
            }
            PeerCommand::UpdateImportPolicy {
                policy,
                limits,
                install,
                reply,
                ..
            } => {
                let mut policy = policy.map(|policy| *policy);
                let changes_chain = policy != self.import_policy;
                if let (Some(next), Some(installed)) = (&mut policy, &self.import_policy) {
                    next.continue_counters(installed);
                }
                if install.refused(
                    self.fsm.state() == SessionState::Established,
                    self.import_replay_available(),
                    changes_chain,
                ) {
                    let _ = reply.send(Err(if self.import_replay_awaits_end_of_rib() {
                        PeerCommandError::AwaitingEndOfRib
                    } else {
                        PeerCommandError::RouteRefreshUnsupported
                    }));
                    return ControlFlow::Continue(());
                }
                if changes_chain {
                    if self.fsm.state() == SessionState::Established {
                        self.record_import_refresh_debt();
                        self.restart_retained_replay();
                        if install == ImportPolicyInstall::Restore {
                            // Restore is final, not another provisional edit.
                            // Start every family over, including any still owed
                            // by an older commit. A request is not a replay.
                            let _ = self.gr_retained_connection.commit_import_claim();
                        }
                    } else if install == ImportPolicyInstall::Change {
                        self.gr_retained_connection.bind_import_purge();
                    } else if self.gr_retained_connection.restore_requires_purge() {
                        if let Err(error) = self.purge_retained_routes_owner_checked() {
                            let _ = reply.send(Err(error));
                            return ControlFlow::Continue(());
                        }
                        info!(peer = %self.peer_label, "queued withdrawal of retained routes on import policy rollback");
                    }
                }
                self.install_import_policy(policy);
                let limited = limits.is_some();
                // No await (or UPDATE) between these two publications.
                let stops =
                    limits.is_some_and(|limits| self.install_import_limits(*limits, changes_chain));
                if changes_chain && self.fsm.state() == SessionState::Established {
                    if self.holds_import_limits() {
                        // Evaluating the kept routes for the last change can
                        // end before the peer has sent its routes for this one.
                        // If nothing is owed by then, this ends with it.
                        self.allow_import_replay_excess();
                    }
                    self.hold_limits_for_queued_replay();
                }
                if limited {
                    let _ = reply.send(Ok(()));
                    // No timer checks the aggregate once the allowance expired.
                    let expired = self.import_allowance.as_ref().is_some_and(|a| a.expired);
                    if !self.enforce_max_prefix_limits(expired).await && stops {
                        self.enforce_path_limit_now(changes_chain).await;
                    }
                } else {
                    let _ = reply.send(Ok(()));
                }
                ControlFlow::Continue(())
            }
            PeerCommand::EndRetainedThrough {
                peer,
                through,
                reply,
            } => {
                if self.session_identity.id == through
                    && self.rib_peer() == peer
                    && self.fsm.state() != SessionState::Established
                {
                    let _ = self.send_to_rib(RibUpdate::EndRetainedThrough {
                        peer,
                        through,
                        before_redial: None,
                        reply,
                    });
                }
                ControlFlow::Continue(())
            }
            PeerCommand::PurgeImportRetention { reply } => {
                // A later change bound while down covers the whole retention,
                // including any earlier, unconfirmed selective withdrawal.
                let result = if self.gr_retained_connection.bound_import_purge() {
                    self.purge_retained_routes_owner_checked().map(|()| None)
                } else if let Some((through, before_redial)) = self.gr_retained_connection.redial()
                {
                    let (reply, receipt) = tokio::sync::oneshot::channel();
                    let _ = self.send_to_rib(RibUpdate::EndRetainedThrough {
                        peer: self.rib_peer(),
                        through,
                        before_redial,
                        reply,
                    });
                    Ok(Some(receipt))
                } else {
                    Ok(None)
                };
                let _ = reply.send(result);
                ControlFlow::Continue(())
            }
            PeerCommand::ExplainImportPolicy {
                afi,
                safi,
                prefix,
                path_id,
                reply,
            } => {
                self.answer_explain_import_policy(afi, safi, prefix, path_id, reply);
                ControlFlow::Continue(())
            }
            PeerCommand::ListRejectedRoutes {
                after,
                page_size,
                reply,
            } => {
                self.answer_list_rejected_routes(after.as_ref(), page_size, reply);
                ControlFlow::Continue(())
            }
            PeerCommand::ListPrePolicyRoutes {
                afi,
                after,
                page_size,
                reply,
            } => {
                self.answer_pre_policy_routes(afi, after.as_ref(), page_size, reply);
                ControlFlow::Continue(())
            }
            PeerCommand::BmpPrePolicyPage { request } => {
                self.answer_bmp_pre_policy_page(*request);
                ControlFlow::Continue(())
            }
            PeerCommand::QueryImportPolicyTermHits { reply } => {
                self.answer_import_policy_term_hits(reply);
                ControlFlow::Continue(())
            }
            PeerCommand::UpdateExportPolicy { policy, reply, .. } => {
                // Answered at once, with or without room in the RIB: the
                // peer manager owns the outbound commit, and its own command
                // also records the policy for a session that has still to
                // register. A RIB that is gone restores the previous policy
                // and fails the update.
                let previous = std::mem::replace(&mut self.export_policy, policy.map(|p| *p));
                let reported = self.report_export_policy();
                if reported.is_err() {
                    self.export_policy = previous;
                }
                let _ = reply.send(reported.map_err(|()| {
                    PeerCommandError::CommandFailed(
                        "RIB channel closed while updating export policy".to_string(),
                    )
                }));
                ControlFlow::Continue(())
            }
            PeerCommand::UpdateRuntimeConfig { ticket, .. } if !ticket.claim() => {
                info!(
                    peer = %self.peer_label,
                    "runtime config update withdrawn by its caller; ignoring it"
                );
                ControlFlow::Continue(())
            }
            PeerCommand::UpdateRuntimeConfig { config, reply, .. } => {
                let crate::handle::PeerRuntimeConfigUpdate {
                    max_prefixes,
                    max_prefixes_ipv4,
                    max_prefixes_ipv6,
                    max_prefixes_received_ipv4,
                    max_prefixes_received_ipv6,
                    max_prefixes_family,
                    max_prefix_action,
                    max_prefix_warning_percent,
                    gr_stale_routes_time,
                    gr_peer_restart_time_max,
                    local_ipv6_nexthop,
                    remove_private_as,
                    retain_pre_policy,
                } = *config;
                // LAN-341 hot-apply: these knobs are read from
                // `self.config` on every evaluation (see the command's
                // doc) — no FSM event, no TCP impact. A lowered
                // `max_prefixes` trips on the next received UPDATE,
                // matching the reload matrix's documented semantics.
                // For export-affecting knobs, the peer manager refreshes
                // outbound routes after this swap, except when this command
                // queues the IPv6 unlock's own resync and no other export
                // knob changed.
                let stops = self.install_import_limits(
                    ImportLimits {
                        max_prefixes,
                        max_prefixes_ipv4,
                        max_prefixes_ipv6,
                        max_prefixes_received_ipv4,
                        max_prefixes_received_ipv6,
                        max_prefixes_family,
                        max_prefix_action,
                        max_prefix_warning_percent,
                    },
                    false,
                );
                self.set_retain_pre_policy(retain_pre_policy);
                self.config.gr_stale_routes_time = gr_stale_routes_time;
                self.config.gr_peer_restart_time_max = gr_peer_restart_time_max;
                let previous_local_ipv6_nexthop = self.config.local_ipv6_nexthop;
                let previous_remove_private_as = self.config.remove_private_as;
                self.config.local_ipv6_nexthop = local_ipv6_nexthop;
                self.config.remove_private_as = remove_private_as;
                // An eBGP session that withheld IPv6 unicast at establishment
                // for lack of a next hop exports it as soon as one is
                // configured. Answered at once, with or without room in the
                // RIB: the unlock waits in this session's ordered backlog and
                // no peer-manager confirmation can overtake it. The reverse
                // change keeps the family; its routes are then refused one at
                // a time.
                if let Some(neg) = self.negotiated.clone()
                    && self.ipv6_unicast_withheld
                    && !self.withholds_ipv6_unicast_export(&neg)
                {
                    if self.rib_tx.is_closed() {
                        self.config.local_ipv6_nexthop = previous_local_ipv6_nexthop;
                        self.config.remove_private_as = previous_remove_private_as;
                        let _ = reply.send(Err(PeerCommandError::CommandFailed(
                            "RIB channel closed while unlocking IPv6 unicast".to_string(),
                        )));
                    } else {
                        // Publish before queuing so an immediate admission sees
                        // the new next hop on the RIB's first encode.
                        let profile = self.publish_export_profile();
                        // On IPv4 transport the existing IPv4 advertisements
                        // keep their socket next hop. Scoped sessions can
                        // switch from a link-local to the new global address.
                        let ipv4_next_hop_changes = !profile.prefers_ipv4_self()
                            && neg
                                .negotiated_families
                                .contains(&(Afi::Ipv4, Safi::Unicast))
                            && neg
                                .extended_nexthop_families
                                .get(&(Afi::Ipv4, Safi::Unicast))
                                == Some(&Afi::Ipv6);
                        let family = (Afi::Ipv6, Safi::Unicast);
                        let queued =
                            self.send_to_rib_ahead_of_held_routes(RibUpdate::PeerFamilySendable {
                                peer: self.rib_peer(),
                                session_id: self.session_identity.id,
                                family,
                                add_path_send_limit: neg
                                    .effective_add_path_send_limits
                                    .get(&family)
                                    .copied()
                                    .filter(|_| self.config.peer.add_path_send),
                            });
                        if queued.is_ok() {
                            self.ipv6_unicast_withheld = false;
                            info!(
                                peer = %self.peer_label,
                                family = "ipv6_unicast",
                                "local_ipv6_nexthop now provides an IPv6 next hop: exporting IPv6 unicast"
                            );
                            let ipv6_unlock_only = !ipv4_next_hop_changes;
                            info!(peer = %self.peer_label, "hot-applied runtime config knobs");
                            let _ = reply.send(Ok(ipv6_unlock_only));
                        } else {
                            self.config.local_ipv6_nexthop = previous_local_ipv6_nexthop;
                            self.config.remove_private_as = previous_remove_private_as;
                            self.publish_export_profile();
                            let _ = reply.send(Err(PeerCommandError::CommandFailed(
                                "RIB channel closed while unlocking IPv6 unicast".to_string(),
                            )));
                        }
                    }
                } else {
                    self.publish_export_profile();
                    info!(peer = %self.peer_label, "hot-applied runtime config knobs");
                    let _ = reply.send(Ok(false));
                }
                // ADR-0108: a per-family limit lowered below the family's
                // current unique-prefix count enforces immediately, not on
                // the next UPDATE — a quiet peer must not keep a table that
                // the operator just bounded below it. The aggregate keeps
                // its historical next-UPDATE semantics (excluded here via
                // `include_aggregate = false`).
                if !self.enforce_max_prefix_limits(false).await && stops {
                    self.enforce_path_limit_now(false).await;
                }
                ControlFlow::Continue(())
            }
            PeerCommand::ApplyTcpAoAddOnly { desired, reply } => {
                let generation = desired.generation.as_u64();
                let result = self.apply_tcp_ao_add_only(*desired).await;
                if result.is_ok() {
                    info!(peer = %self.peer_label, generation, "applied TCP-AO add-only generation");
                }
                let _ = reply.send(result);
                ControlFlow::Continue(())
            }
            PeerCommand::PreflightTcpAoAddOnly { desired, reply } => {
                let result = self.preflight_tcp_ao_add_only(desired.as_ref());
                let _ = reply.send(result);
                ControlFlow::Continue(())
            }
            PeerCommand::PreflightTcpAoSelection { desired, reply } => {
                let result = self.preflight_tcp_ao_selection(desired.as_ref());
                let _ = reply.send(result);
                ControlFlow::Continue(())
            }
            PeerCommand::ApplyTcpAoSelection { desired, reply } => {
                let generation = desired.generation.as_u64();
                let result = self.apply_tcp_ao_selection(*desired).await;
                if result.is_ok() {
                    info!(peer = %self.peer_label, generation, "selected TCP-AO successor RNext");
                }
                let _ = reply.send(result);
                ControlFlow::Continue(())
            }
            PeerCommand::ObserveTcpAoSelection { desired, reply } => {
                let result = self.observe_tcp_ao_selection(desired.as_ref());
                let _ = reply.send(result);
                ControlFlow::Continue(())
            }
            PeerCommand::CommitTcpAoSelection { desired, reply } => {
                let generation = desired.generation.as_u64();
                let result = self.commit_tcp_ao_selection(desired.as_ref());
                if result.is_ok() {
                    info!(peer = %self.peer_label, generation, "committed TCP-AO selection metadata");
                }
                let _ = reply.send(result);
                ControlFlow::Continue(())
            }
            PeerCommand::PreflightTcpAoDelete { desired, reply } => {
                let result = self.preflight_tcp_ao_delete(desired.as_ref());
                let _ = reply.send(result);
                ControlFlow::Continue(())
            }
            PeerCommand::ApplyTcpAoDelete { desired, reply } => {
                let generation = desired.generation.as_u64();
                let result = self.apply_tcp_ao_delete(desired.as_ref()).await;
                if result.is_ok() {
                    info!(peer = %self.peer_label, generation, "applied TCP-AO deletion generation");
                }
                let _ = reply.send(result);
                ControlFlow::Continue(())
            }
            PeerCommand::ResetTcpAoAfterFailedMutation {
                desired_generation,
                reply,
            } => {
                warn!(
                    peer = %self.peer_label,
                    generation = desired_generation.as_u64(),
                    "discarding TCP stream after partial TCP-AO generation mutation"
                );
                self.discard_connection_after_tcp_ao_mutation().await;
                let _ = reply.send(());
                ControlFlow::Continue(())
            }
            PeerCommand::UpdateGracefulShutdown { ticket, .. } if !ticket.claim() => {
                info!(
                    peer = %self.peer_label,
                    "graceful-shutdown update withdrawn by its caller; ignoring it"
                );
                ControlFlow::Continue(())
            }
            PeerCommand::UpdateGracefulShutdown { enabled, reply, .. } => {
                // Idempotent: re-setting to the same value is a no-op.
                // The ticket was claimed synchronously in the guard above and
                // no `.await` lies between claim and reply, so a caller whose
                // deadline passed after the claim receives this reply promptly
                // and still queues `RefreshPeerOutbound`.
                self.advertise_graceful_shutdown = enabled;
                self.publish_export_profile();
                info!(
                    peer = %self.peer_label,
                    enabled,
                    "RFC 8326 graceful-shutdown advertise toggled"
                );
                let _ = reply.send(Ok(()));
                ControlFlow::Continue(())
            }
            PeerCommand::ActivateMaxPrefixMetrics {
                notification_idle_failures,
                reply,
            } => {
                self.notification_idle_failures = self
                    .notification_idle_failures
                    .max(notification_idle_failures);
                // The legacy command name predates current-session truth.
                // Collision promotion activates every metric lease owned only
                // by the active primary, not just max-prefix capacity.
                self.max_prefix_metric_lease.active = true;
                self.session_telemetry_metric_lease
                    .activate(self.fsm.state());
                self.sync_max_prefix_capacity_metrics();
                self.sync_owned_retained_routes();
                // Promotion is also the collision verdict for a candidate.
                self.release_collision_hold().await;
                let _ = reply.send(());
                ControlFlow::Continue(())
            }
            PeerCommand::ClaimCollisionPromotion { reply } => {
                let _ = reply.send(self.claim_collision_promotion());
                ControlFlow::Continue(())
            }
            PeerCommand::CollisionDumpUnlessEstablished { reply, .. }
                if self.fsm.state() == SessionState::Established =>
            {
                let _ = reply.send(Ok(false));
                ControlFlow::Continue(())
            }
            PeerCommand::CollisionDumpUnlessEstablished { reply, .. } => {
                let _ = reply.send(Ok(true));
                self.collision_dump()
            }
            PeerCommand::CollisionDump => self.collision_dump(),
            PeerCommand::CloseForGracefulRestart { reply, .. }
                if !self.graceful_restart_close_applies() =>
            {
                let _ = reply.send(Ok(false));
                ControlFlow::Continue(())
            }
            PeerCommand::CloseForGracefulRestart { reply, .. } => {
                // RFC 4724 §4.2: "the previous TCP session MUST be closed,
                // and the new one retained", with no NOTIFICATION. The
                // transport failure retains the routes, as a lost
                // connection would.
                info!(peer = %self.peer_label, "peer reconnected while Established; closing the old connection as a graceful-restart transport failure");
                // Decided: reply before the awaited close, so a caller whose
                // deadline passes during it still learns this session is
                // ending. The caller joins the task before the handover.
                let _ = reply.send(Ok(true));
                self.stop_requested = true;
                self.reconnect_timer = None;
                self.fail_connection_locally(
                    "peer opened a new connection while this one was Established (RFC 4724 §4.2)"
                        .to_owned(),
                )
                .await;
                self.close_tcp();
                self.timers.stop_all();
                ControlFlow::Break(())
            }
        }
    }

    /// The peer negotiated ordinary or long-lived Graceful Restart for at
    /// least one family, and the local helper is on. A new connection from the
    /// peer then ends an Established session (RFC 4724 §5). RFC 9494 §4.1 lets
    /// a peer skip the ordinary phase by listing no family for it, and §4.2
    /// still retains its routes. Whether it does here is the RIB's own rule.
    pub(super) fn restart_negotiated(&self, negotiated: &rustbgpd_fsm::NegotiatedSession) -> bool {
        self.config.peer.graceful_restart
            && (negotiated.peer_gr_capable
                || !rustbgpd_rib::update::retention_phases(
                    0,
                    Vec::new(),
                    &negotiated.peer_llgr_families,
                    self.config.llgr_stale_time,
                )
                .1
                .is_empty())
    }

    /// The longest that the peer, as our helper, may hold our routes after a
    /// close that lets it: the restart time we advertised, then the Long-Lived
    /// Stale Time we advertised when the LLGR capability was exchanged (RFC
    /// 4724 §4.2, RFC 9494 §4.2). The stale times that it lists are for its own
    /// routes, and BIRD and `GoBGP` do not apply them to ours. Any GR
    /// capability makes it a helper, listed families or not (RFC 4724 §3).
    pub(super) fn helper_keeps_ours_for(
        &self,
        negotiated: &rustbgpd_fsm::NegotiatedSession,
    ) -> Option<Duration> {
        let has = |wanted: fn(&Capability) -> bool| negotiated.peer_capabilities.iter().any(wanted);
        (self.config.peer.graceful_restart
            && has(|capability| matches!(capability, Capability::GracefulRestart { .. })))
        .then(|| {
            let llgr = has(|c| matches!(c, Capability::LongLivedGracefulRestart(_)));
            let stale = if llgr { self.config.llgr_stale_time } else { 0 };
            Duration::from_secs(u64::from(self.config.peer.gr_restart_time) + u64::from(stale))
        })
    }

    /// The part of [`Self::helper_keeps_ours_for`] to count on, for the
    /// family that goes first. FRR caps our Long-Lived Stale Time at the one it
    /// lists for the family, 0 unless configured (RFC 9494 §4.2 lets local
    /// configuration bound it). An empty list is a helper only and names no
    /// limit. The peer's own limits on the restart time are not in its OPEN.
    fn helper_known_to_keep_ours_for(
        &self,
        negotiated: &rustbgpd_fsm::NegotiatedSession,
    ) -> Option<Duration> {
        let longest = self.helper_keeps_ours_for(negotiated)?;
        let listed = negotiated
            .peer_capabilities
            .iter()
            .rev()
            .find_map(|c| match c {
                Capability::LongLivedGracefulRestart(listed) => Some(listed),
                _ => None,
            });
        let Some(listed) = listed.filter(|listed| !listed.is_empty()) else {
            return Some(longest);
        };
        let families = negotiated.negotiated_families.iter();
        let stale = families
            .map(|&family| rustbgpd_rib::update::peer_stale_time(listed, family).unwrap_or(0))
            .min()
            .unwrap_or(0);
        let restart = Duration::from_secs(self.config.peer.gr_restart_time.into());
        Some(longest.min(restart + Duration::from_secs(stale.into())))
    }

    /// The session is Established and its [`Self::restart_negotiated`] holds,
    /// so a transport failure now retains its routes. The `SessionDown` check
    /// stays the authority.
    pub(super) fn graceful_restart_close_applies(&self) -> bool {
        self.fsm.state() == SessionState::Established
            && !self.received_hard_reset
            && !self.sent_hard_reset
            && self
                .negotiated
                .as_ref()
                .is_some_and(|negotiated| self.restart_negotiated(negotiated))
    }

    /// Send Cease/7 (Connection Collision Resolution) if a BGP connection is
    /// open (`OpenSent`, `OpenConfirm`, or `Established`) and tear down.
    /// Sessions without a connection (`Idle`, `Connect`, `Active`) close
    /// silently without sending or counting a NOTIFICATION.
    fn collision_dump(&mut self) -> ControlFlow<()> {
        self.stop_requested = true;
        self.reconnect_timer = None;
        if matches!(
            self.fsm.state(),
            SessionState::OpenSent | SessionState::OpenConfirm | SessionState::Established
        ) {
            let notif = rustbgpd_wire::NotificationMessage::new(
                NotificationCode::Cease,
                cease_subcode::CONNECTION_COLLISION_RESOLUTION,
                bytes::Bytes::new(),
            );
            self.log_notification(SessionNotificationDirection::Sent, &notif, None);
            self.session_telemetry_metric_lease.latch_down_reason(
                rustbgpd_telemetry::reason_labels::SessionDownReason::LocalNotification,
            );
            let msg = Message::Notification(notif);
            if self.enqueue_priority(&msg).is_ok() {
                self.record_queued_notification(&msg, None);
            }
        }
        // Clean up RIB if Established
        if self.fsm.state() == SessionState::Established {
            self.session_telemetry_metric_lease.record_down();
            let _ = self.send_to_rib(RibUpdate::PeerDown {
                peer: self.rib_peer(),
                session_id: self.session_identity.id,
            });
        }
        self.close_tcp();
        self.timers.stop_all();
        ControlFlow::Break(())
    }

    /// Re-derive the statement-level trace for one resolved explain
    /// match (ADR-0073 statement-level enrichment).
    ///
    /// A current-generation `Hit` proves the chain is still installed,
    /// not that its datasets are unchanged. Only trace `Permit` / `Deny`
    /// when all slots still have their original generations. `Withdrawn`
    /// tombstones no longer have the inputs needed for a trace.
    ///
    /// The cached context is an owned copy of the fields produced by the same
    /// extractor the inbound hot path uses (`PolicyAttrSummary::from_route_attrs`)
    /// plus the stored evaluation-time next-hop, so the trace cannot drift from
    /// the live evaluation's view of the route. As a final belt-and-braces gate,
    /// a trace whose terminal action disagrees with the recorded outcome is
    /// dropped rather than rendered — an explain surface must never contradict
    /// its own headline answer.
    fn fill_statement_trace(
        &self,
        prefix: rustbgpd_wire::Prefix,
        family: Option<rustbgpd_policy::RouteFamily>,
        resolved: &mut super::import_decision_cache::ResolvedMatch,
    ) {
        use super::import_decision_cache::{CachedOutcome, LookupResult};
        use super::inbound::dataset_generations;
        use rustbgpd_policy::{PolicyAction, RouteContext, RouteType, explain_chain_statements};

        let LookupResult::Hit(decision) = &resolved.result else {
            return;
        };
        let expected_action = match decision.outcome {
            CachedOutcome::Permit => PolicyAction::Permit,
            CachedOutcome::Deny => PolicyAction::Deny,
            CachedOutcome::Withdrawn => return,
        };

        let cached = &decision.policy_context;
        let datasets_changed = || {
            !dataset_generations(self.import_policy.as_ref())
                .eq(cached.dataset_generations.iter().copied())
        };
        if datasets_changed() {
            resolved.trace_superseded_by_dataset = true;
            return;
        }
        // Rendered from the cached typed `AS_PATH` with the same
        // formatter the inbound extractor uses, so the string the
        // re-derivation matches against is byte-identical to the one
        // the live evaluation saw — without the cache carrying a
        // second copy of it per entry.
        let as_path_str = cached
            .as_path
            .as_ref()
            .map_or_else(String::new, rustbgpd_wire::AsPath::to_aspath_string);
        // Session-identity fields mirror the inbound eval sites: the
        // peer's negotiated ASN and eBGP/iBGP classification are
        // properties of the established session and cannot have
        // changed since the decision was recorded on it.
        let is_ebgp = self
            .negotiated
            .as_ref()
            .is_some_and(|n| n.peer_asn != self.config.peer.local_asn);
        let ctx = RouteContext {
            prefix: Some(prefix),
            next_hop: decision.next_hop,
            extended_communities: &cached.extended_communities,
            communities: &cached.communities,
            large_communities: &cached.large_communities,
            as_path_str: &as_path_str,
            as_path: cached.as_path.as_ref(),
            as_path_len: cached.as_path_len,
            origin_asn: cached.origin_asn,
            validation_state: decision.rpki,
            aspa_state: decision.aspa,
            peer_address: Some(self.peer_ip),
            peer_asn: self.negotiated.as_ref().map(|n| n.peer_asn),
            peer_group: self.config.peer_group.as_deref(),
            route_type: Some(if is_ebgp {
                RouteType::External
            } else {
                RouteType::Internal
            }),
            family,
            evpn_route_type: None,
            local_pref: cached.local_pref,
            med: cached.med,
        };
        let trace = explain_chain_statements(self.import_policy.as_ref(), &ctx);
        // The trace walk pins independently. A swap after the first
        // check also invalidates a trace that reached the same action.
        if datasets_changed() {
            resolved.trace_superseded_by_dataset = true;
        } else if trace.action == expected_action {
            resolved.statements = trace.steps;
        } else {
            debug_assert_eq!(trace.action, expected_action, "explain trace diverged");
        }
    }
}
