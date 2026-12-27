use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::Arc;

use rustbgpd_api::peer_types::{
    ConfigEvent, POLICY_EVENT_HISTORY_CAPACITY, PeerKey, PolicyEvent,
    SESSION_EVENT_HISTORY_CAPACITY, SessionEvent, SessionEventHistory, SessionLifecycleEvent,
    SessionLifecycleEventType, SessionNotificationEvent, SessionNotificationEventType,
};
use rustbgpd_fsm::SessionState;
use rustbgpd_rib::event::unix_time_ms_now;
use rustbgpd_transport::{
    SessionNotificationDirection as TransportNotificationDirection,
    SessionNotificationEvent as TransportNotificationEvent,
};
use tokio::sync::oneshot;

use super::PeerManager;

impl PeerManager {
    pub(super) fn session_event_timestamp() -> i64 {
        unix_time_ms_now()
    }

    pub(super) fn session_role_label(role: rustbgpd_transport::SessionRole) -> &'static str {
        match role {
            rustbgpd_transport::SessionRole::Primary => "primary",
            rustbgpd_transport::SessionRole::InboundCandidate => "inbound_candidate",
        }
    }

    pub(super) fn publish_session_event(&mut self, event: SessionEvent) {
        if let SessionEvent::Lifecycle(lifecycle) = &event {
            if self.session_event_history.len() >= SESSION_EVENT_HISTORY_CAPACITY {
                // Pre-Established retry churn is the cheapest history to lose:
                // evict the oldest such row before any transition, so a
                // flapping or down peer cannot push out another peer's
                // Established or Lost record.
                let victim = self
                    .session_event_history
                    .iter()
                    .position(|e| e.event_type == SessionLifecycleEventType::StateChanged)
                    .unwrap_or(0);
                self.session_event_history.remove(victim);
                self.session_event_evicted_total += 1;
                self.metrics.record_session_event_history_evicted();
            }
            self.session_event_history.push_back(lifecycle.clone());
        }
        let _ = self.session_events_tx.send(Arc::new(event));
    }

    pub(super) fn publish_lifecycle_event(&mut self, event: SessionLifecycleEvent) {
        self.publish_session_event(SessionEvent::Lifecycle(event));
    }

    pub(super) fn publish_policy_event(&mut self, event: PolicyEvent) {
        if self.policy_event_history.len() >= POLICY_EVENT_HISTORY_CAPACITY {
            self.policy_event_history.pop_front();
        }
        let event = Arc::new(event);
        self.policy_event_history.push_back(Arc::clone(&event));
        let _ = self.policy_events_tx.send(event);
    }

    pub(super) fn policy_event_details(
        event: &ConfigEvent,
    ) -> (&'static str, &'static str, String, Option<PeerKey>) {
        let neighbor = |operation: &'static str,
                        target_type: &'static str,
                        address: &IpAddr,
                        interface: &Option<String>| {
            // ADR-0142: the unspecified address names the interface-only
            // neighbor on `interface`, which has no peer key of its own.
            if let Some(name) = interface.as_ref().filter(|_| address.is_unspecified()) {
                return (operation, target_type, format!("interface {name}"), None);
            }
            let peer = PeerKey::new(*address, interface.clone());
            (operation, target_type, address.to_string(), Some(peer))
        };
        match event {
            ConfigEvent::SetPolicy { name, .. } => ("set", "policy", name.clone(), None),
            ConfigEvent::DeletePolicy { name, .. } => ("delete", "policy", name.clone(), None),
            ConfigEvent::SetNeighborSet { name, .. } => ("set", "neighbor_set", name.clone(), None),
            ConfigEvent::DeleteNeighborSet { name, .. } => {
                ("delete", "neighbor_set", name.clone(), None)
            }
            ConfigEvent::SetGlobalImportChain { .. } => {
                ("set", "global_import_chain", "global".to_string(), None)
            }
            ConfigEvent::SetGlobalExportChain { .. } => {
                ("set", "global_export_chain", "global".to_string(), None)
            }
            ConfigEvent::ClearGlobalImportChain { .. } => {
                ("clear", "global_import_chain", "global".to_string(), None)
            }
            ConfigEvent::ClearGlobalExportChain { .. } => {
                ("clear", "global_export_chain", "global".to_string(), None)
            }
            ConfigEvent::SetNeighborImportChain {
                address, interface, ..
            } => neighbor("set", "neighbor_import_chain", address, interface),
            ConfigEvent::SetNeighborExportChain {
                address, interface, ..
            } => neighbor("set", "neighbor_export_chain", address, interface),
            ConfigEvent::ClearNeighborImportChain {
                address, interface, ..
            } => neighbor("clear", "neighbor_import_chain", address, interface),
            ConfigEvent::ClearNeighborExportChain {
                address, interface, ..
            } => neighbor("clear", "neighbor_export_chain", address, interface),
            ConfigEvent::SetPeerGroup { name, .. } => ("set", "peer_group", name.clone(), None),
            ConfigEvent::DeletePeerGroup { name, .. } => {
                ("delete", "peer_group", name.clone(), None)
            }
            ConfigEvent::SetNeighborPeerGroup {
                address, interface, ..
            } => neighbor("set", "neighbor_peer_group", address, interface),
            ConfigEvent::ClearNeighborPeerGroup {
                address, interface, ..
            } => neighbor("clear", "neighbor_peer_group", address, interface),
            ConfigEvent::DynamicNeighborAdded { prefix, .. } => {
                ("add", "dynamic_neighbor", prefix.clone(), None)
            }
            ConfigEvent::DynamicNeighborDeleted { prefix, .. } => {
                ("delete", "dynamic_neighbor", prefix.clone(), None)
            }
            ConfigEvent::NeighborAdded { .. }
            | ConfigEvent::PresenceAwareNeighborAdded { .. }
            | ConfigEvent::NeighborDeleted { .. }
            | ConfigEvent::InterfaceOnlyNeighborDeleted { .. } => {
                ("change", "neighbor", String::new(), None)
            }
            ConfigEvent::FibTablesReplaced { .. } => {
                ("replace", "fib_tables", "fib_tables".to_string(), None)
            }
            ConfigEvent::ConfigTransactionCommitted { .. } => (
                "commit",
                "config_transaction",
                "config_transaction".to_string(),
                None,
            ),
        }
    }

    pub(super) fn publish_policy_config_event(
        &mut self,
        event: &ConfigEvent,
        affected_peer_count: usize,
    ) {
        let (operation, target_type, target, peer) = Self::policy_event_details(event);
        if target_type == "neighbor" {
            return;
        }
        // Scoped label so link-local peers correlate with lifecycle events.
        let peer_label = peer
            .as_ref()
            .filter(|key| self.peers.contains_key(key))
            .map(PeerKey::label);
        let peer = peer.map(|key| key.address);
        let reason = format!("policy {operation} {target_type} {target}");
        self.publish_policy_event(PolicyEvent {
            operation,
            target_type,
            target,
            peer,
            peer_label,
            affected_peer_count,
            timestamp_unix_ms: Self::session_event_timestamp(),
            reason,
        });
    }

    pub(super) fn publish_peer_lifecycle_event(
        &mut self,
        peer: &PeerKey,
        event_type: SessionLifecycleEventType,
        reason: String,
    ) {
        self.publish_lifecycle_event(SessionLifecycleEvent {
            event_type,
            peer: peer.address,
            peer_label: Some(peer.label()),
            timestamp_unix_ms: Self::session_event_timestamp(),
            old_state: None,
            new_state: None,
            session_role: None,
            reason,
        });
    }

    pub(super) fn publish_peer_added_event(&mut self, peer: &PeerKey) {
        self.publish_lifecycle_event(SessionLifecycleEvent {
            event_type: SessionLifecycleEventType::PeerAdded,
            peer: peer.address,
            peer_label: Some(peer.label()),
            timestamp_unix_ms: Self::session_event_timestamp(),
            old_state: None,
            new_state: Some(SessionState::Idle),
            session_role: None,
            reason: match self.unnumbered_presence_reason(peer) {
                Some(reason) => format!("peer {peer} added: {reason}"),
                None => format!("peer {peer} added"),
            },
        });
    }

    pub(super) fn publish_state_lifecycle_event(
        &mut self,
        peer: &PeerKey,
        role: rustbgpd_transport::SessionRole,
        old: Option<SessionState>,
        new: SessionState,
        teardown_cause: Option<&str>,
    ) {
        let peer_label = peer.label();
        let (event_type, reason) = match (old, new) {
            (None, _) => (
                SessionLifecycleEventType::StateChanged,
                format!("session promoted for peer {peer_label}: {}", new.as_str()),
            ),
            (Some(_), SessionState::Established) => (
                SessionLifecycleEventType::Established,
                format!("session established for peer {peer_label}"),
            ),
            (Some(old @ SessionState::Established), _) => {
                let mut reason = format!(
                    "session lost for peer {peer_label}: {} -> {}",
                    old.as_str(),
                    new.as_str()
                );
                if let Some(cause) = teardown_cause {
                    reason.push_str("; ");
                    reason.push_str(cause);
                }
                (SessionLifecycleEventType::Lost, reason)
            }
            (Some(old), _) => (
                SessionLifecycleEventType::StateChanged,
                format!(
                    "session state changed for peer {peer_label}: {} -> {}",
                    old.as_str(),
                    new.as_str()
                ),
            ),
        };
        self.publish_lifecycle_event(SessionLifecycleEvent {
            event_type,
            peer: peer.address,
            peer_label: Some(peer_label),
            timestamp_unix_ms: Self::session_event_timestamp(),
            old_state: old,
            new_state: Some(new),
            session_role: Some(Self::session_role_label(role).to_string()),
            reason,
        });
    }

    /// Publish the loss of an Established session whose task ended without
    /// reporting it, naming why the task ended. The transitions it did report
    /// are published first, so each loss appears once and in order.
    pub(super) fn publish_unreported_loss(&mut self, session_id: u64, cause: &str) {
        self.drain_ready_session_lifecycle_notifications();
        if self.established_sessions.remove(&session_id)
            && let Some(peer) = self.peer_key_for_session(session_id)
        {
            self.publish_state_lifecycle_event(
                &peer,
                rustbgpd_transport::SessionRole::Primary,
                Some(SessionState::Established),
                SessionState::Idle,
                Some(cause),
            );
        }
    }

    pub(super) fn publish_notification_event(&mut self, event: TransportNotificationEvent) {
        let event_type = match event.direction {
            TransportNotificationDirection::Sent => SessionNotificationEventType::Sent,
            TransportNotificationDirection::Received => SessionNotificationEventType::Received,
        };
        let direction = match event.direction {
            TransportNotificationDirection::Sent => "sent",
            TransportNotificationDirection::Received => "received",
        };
        // The source can have retired before this queue drains. Its address
        // may even belong to a different neighbor on another interface.
        let rendered_peer =
            rustbgpd_telemetry::scoped_peer_label(event.peer_addr, event.peer_interface.as_deref());
        let mut reason = format!(
            "BGP NOTIFICATION {direction} for peer {rendered_peer}: {}/{} ({})",
            event.code, event.subcode, event.description
        );
        if let Some(cause) = event.failure_cause {
            use std::fmt::Write as _;
            let _ = write!(reason, "; transport failure: {cause}");
        }
        self.publish_session_event(SessionEvent::Notification(SessionNotificationEvent {
            event_type,
            peer: event.peer_addr,
            peer_label: Some(rendered_peer),
            timestamp_unix_ms: Self::session_event_timestamp(),
            code: event.code,
            subcode: event.subcode,
            description: event.description,
            session_role: Some(Self::session_role_label(event.role).to_string()),
            shutdown_reason: event.shutdown_reason,
            reason,
        }));
    }

    pub(super) fn handle_query_session_event_history(
        &self,
        peer: Option<&PeerKey>,
        event_types: &BTreeSet<SessionLifecycleEventType>,
        limit: usize,
        reply: oneshot::Sender<SessionEventHistory>,
    ) {
        let limit = if limit == 0 {
            SESSION_EVENT_HISTORY_CAPACITY
        } else {
            limit.min(SESSION_EVENT_HISTORY_CAPACITY)
        };

        let mut events: Vec<SessionLifecycleEvent> = self
            .session_event_history
            .iter()
            .rev()
            .filter(|event| {
                peer.is_none_or(|peer| peer.names_event(event.peer, event.peer_label.as_deref()))
            })
            .filter(|event| event_types.is_empty() || event_types.contains(&event.event_type))
            .take(limit)
            .cloned()
            .collect();
        events.reverse();
        let _ = reply.send(SessionEventHistory {
            events,
            evicted_total: self.session_event_evicted_total,
            oldest_retained_unix_ms: self
                .session_event_history
                .front()
                .map_or(0, |event| event.timestamp_unix_ms),
        });
    }

    pub(super) fn handle_query_policy_event_history(
        &self,
        peer: Option<&PeerKey>,
        limit: usize,
        reply: oneshot::Sender<Vec<PolicyEvent>>,
    ) {
        let limit = if limit == 0 {
            POLICY_EVENT_HISTORY_CAPACITY
        } else {
            limit.min(POLICY_EVENT_HISTORY_CAPACITY)
        };

        let mut events: Vec<PolicyEvent> = self
            .policy_event_history
            .iter()
            .rev()
            .filter(|event| {
                peer.is_none_or(|peer| {
                    event.peer.is_some_and(|address| {
                        peer.names_event(address, event.peer_label.as_deref())
                    })
                })
            })
            .take(limit)
            .map(|event| event.as_ref().clone())
            .collect();
        events.reverse();
        let _ = reply.send(events);
    }
}
