//! Recorded UPDATEs run through a session's own import path.
//!
//! This is a harness, not a second implementation: it builds the same
//! [`PeerSession`] the daemon runs, establishes its FSM with an OPEN the
//! neighbor entry would accept, appends each recorded message to the read
//! buffer, and reads the outcome from the session's own route accounting.
//! No socket is opened and nothing outlives the harness. Every check, and
//! every check added later, therefore applies here without a change.

use super::inbound::InboundWarningClass;
use super::{
    Action, Afi, BgpMetrics, Capability, Event, Ipv4Addr, PeerCommand, PeerSession, PolicyChain,
    RibUpdate, Safi, Session, SessionIdentity, SessionState, mpsc,
};
use crate::{ImportDecisionKey, RejectedRouteEntry, TransportConfig};
use rustbgpd_wire::BgpRole;
use rustbgpd_wire::constants::AS_TRANS;
use rustbgpd_wire::notification::description;

const UNICAST: [(Afi, Safi); 2] = [(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
/// More messages than one unicast UPDATE or session start hands the RIB.
const RIB_CHANNEL: usize = 1024;

/// What one recorded UPDATE did to the session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OfflineUpdate {
    /// The import path judged it.
    Processed,
    /// This neighbor entry would not establish a session with the peer.
    Refused(String),
    /// The UPDATE would end the session, which drops its routes.
    Reset(String),
}

/// One neighbor's import path without a connection. Dropping it needs the
/// Tokio runtime it was used in.
pub struct OfflineImport {
    config: TransportConfig,
    import_policy: Option<PolicyChain>,
    metrics: BgpMetrics,
    live: Option<Live>,
    ignored_family_updates: u64,
    paths_withheld: bool,
    session_ends: u64,
    /// What the session handed the RIB, for the comparison with a live one.
    #[cfg(test)]
    pub(super) to_rib: Vec<RibUpdate>,
}

struct Live {
    session: Box<PeerSession>,
    rib_rx: mpsc::Receiver<RibUpdate>,
    // Closing the command channel would look like the peer manager's exit.
    _commands: mpsc::Sender<PeerCommand>,
    peer_asn: u32,
    four_octet_as: bool,
}

impl OfflineImport {
    /// `None` when the neighbor has no unicast family to check. Prefix limits
    /// and state that outlives a session are switched off. Every rejection is
    /// kept: the caller bounds the routes it holds after each UPDATE.
    #[must_use]
    pub fn new(
        mut config: TransportConfig,
        import_policy: Option<PolicyChain>,
        metrics: BgpMetrics,
    ) -> Option<Self> {
        let families = config.peer.effective_families();
        config.peer.families = families
            .into_iter()
            .filter(|family| UNICAST.contains(family))
            .collect();
        if config.peer.families.is_empty() {
            return None;
        }
        config
            .peer
            .required_families
            .retain(|family| UNICAST.contains(family));
        config.max_prefixes = None;
        config.max_prefixes_ipv4 = None;
        config.max_prefixes_ipv6 = None;
        config.max_prefixes_received_ipv4 = None;
        config.max_prefixes_received_ipv6 = None;
        config.max_prefixes_family = crate::FamilyPrefixLimits::default();
        config.dampening_admission = None;
        config.explain_enabled = false;
        config.local_revalidation = false;
        config.retain_pre_policy = false;
        config.reject_retention_enabled = true;
        config.reject_retention_capacity = usize::MAX;
        Some(Self {
            config,
            import_policy,
            metrics,
            live: None,
            ignored_family_updates: 0,
            paths_withheld: false,
            session_ends: 0,
            #[cfg(test)]
            to_rib: Vec::new(),
        })
    }

    /// Process one complete recorded UPDATE. `add_path` says whether its NLRI
    /// carry path IDs, as the recording states per message.
    ///
    /// # Panics
    ///
    /// If the session leaves part of the message unprocessed, which would
    /// make the result silently incomplete.
    pub async fn update(
        &mut self,
        peer_asn: u32,
        four_octet_as: bool,
        add_path: bool,
        message: &[u8],
    ) -> OfflineUpdate {
        // The peer's AS and the AS number width are fixed for a session's
        // lifetime. A change means the file holds another session.
        if (self.live.as_ref())
            .is_none_or(|live| (live.peer_asn, live.four_octet_as) != (peer_asn, four_octet_as))
        {
            self.end_session();
            match self.establish(peer_asn, four_octet_as).await {
                Ok(live) => self.live = Some(live),
                Err(reason) => return OfflineUpdate::Refused(reason),
            }
        }
        let live = self.live.as_mut().expect("established above");
        let session = &mut live.session;
        session.add_path_receive_families.clear();
        if add_path {
            session.add_path_receive_families.extend(UNICAST);
        }
        session.read_buf.buf.extend_from_slice(message);
        Box::pin(session.process_read_buffer()).await;
        while let Ok(update) = live.rib_rx.try_recv() {
            #[cfg(test)]
            self.to_rib.push(update);
            #[cfg(not(test))]
            drop(update);
        }
        self.ignored_family_updates += [
            InboundWarningClass::UnnegotiatedMpReach,
            InboundWarningClass::UnnegotiatedIpv4Body,
        ]
        .into_iter()
        .map(|class| std::mem::take(&mut session.inbound_warning_updates[class as usize]))
        .sum::<u64>();
        self.paths_withheld |= session.unicast_announcement_withheld;
        if session.fsm.state() != SessionState::Established {
            let reason = std::mem::take(&mut session.last_error);
            self.live = None;
            return OfflineUpdate::Reset(reason);
        }
        assert!(
            session.read_buf.buf.is_empty() && session.rib_backlog.is_empty(),
            "a recorded UPDATE was left unprocessed"
        );
        OfflineUpdate::Processed
    }

    /// The recorded session ended: its routes are gone.
    pub fn end_session(&mut self) {
        self.session_ends += u64::from(self.live.take().is_some());
    }

    /// Recorded sessions that ended, not counting [`OfflineUpdate::Reset`].
    #[must_use]
    pub fn session_ends(&self) -> u64 {
        self.session_ends
    }

    /// Prefixes and path IDs the current session accepted.
    #[must_use]
    pub fn accepted(&self) -> usize {
        self.live.as_ref().map_or(0, |live| {
            live.session.known_plain_prefixes.len() + live.session.known_paths.len()
        })
    }

    /// Prefixes and path IDs the current session rejected.
    #[must_use]
    pub fn rejected(&self) -> usize {
        (self.live.as_ref()).map_or(0, |live| live.session.rejected_routes.len())
    }

    #[cfg(test)]
    pub(super) fn reject_capacity(&self) -> usize {
        self.live
            .as_ref()
            .map_or(0, |live| live.session.rejected_routes.capacity())
    }

    /// The rejections, in family and prefix order.
    #[must_use]
    pub fn rejections(&self) -> Vec<(ImportDecisionKey, RejectedRouteEntry)> {
        self.live.as_ref().map_or_else(Vec::new, |live| {
            live.session.rejected_routes.snapshot_page(None, None).0
        })
    }

    /// Announcements ignored because the neighbor does not configure their
    /// family, over all sessions.
    #[must_use]
    pub fn ignored_family_updates(&self) -> u64 {
        self.ignored_family_updates
    }

    /// Some paths exceeded the Add-Path limit per prefix and are in neither
    /// count.
    #[must_use]
    pub fn paths_withheld(&self) -> bool {
        self.paths_withheld
    }

    /// A session as the run loop leaves it after the OPEN exchange. The
    /// member's OPEN mirrors ours, with its recorded AS and the matching role.
    async fn establish(&self, peer_asn: u32, four_octet_as: bool) -> Result<Live, String> {
        let mut fsm = Session::new(self.config.peer.clone());
        fsm.handle_event(Event::ManualStart);
        let ours = fsm.handle_event(Event::TcpConnectionConfirmed);
        let mut open = ours
            .into_iter()
            .find_map(|action| match action {
                Action::SendOpen(open) => Some(open),
                _ => None,
            })
            .ok_or("the session did not start")?;
        open.my_as = u16::try_from(peer_asn).unwrap_or(AS_TRANS);
        let router_id = Ipv4Addr::new(192, 0, 2, 1);
        open.bgp_identifier = if open.bgp_identifier == router_id {
            Ipv4Addr::new(192, 0, 2, 2)
        } else {
            router_id
        };
        open.capabilities.retain_mut(|capability| match capability {
            Capability::FourOctetAs { asn } => {
                *asn = peer_asn;
                four_octet_as
            }
            Capability::Role { role } => {
                *role = match *role {
                    BgpRole::Provider => BgpRole::Customer,
                    BgpRole::Customer => BgpRole::Provider,
                    BgpRole::RouteServer => BgpRole::RouteServerClient,
                    BgpRole::RouteServerClient => BgpRole::RouteServer,
                    symmetric => symmetric,
                };
                true
            }
            _ => true,
        });
        let mut actions = fsm.handle_event(Event::OpenReceived(open));
        if let Some(refusal) = actions.iter().find_map(|action| match action {
            Action::SendNotification(refusal) => Some(refusal),
            _ => None,
        }) {
            return Err(description(refusal.code, refusal.subcode).to_owned());
        }
        actions = fsm.handle_event(Event::KeepaliveReceived);
        actions.retain(|action| matches!(action, Action::SessionEstablished(_)));

        let (commands_tx, commands_rx) = mpsc::channel(1);
        let (rib_tx, rib_rx) = mpsc::channel(RIB_CHANNEL);
        let mut session = Box::new(PeerSession::new_with_transport(
            self.config.clone(),
            self.metrics.clone(),
            commands_rx,
            rib_tx,
            self.import_policy.clone(),
            None,
            None,
            None,
            None,
            None,
            None,
            false,
            SessionIdentity::default(),
            crate::TcpAoRotationGeneration::STARTUP,
            None,
        ));
        session.fsm = fsm;
        // Only the run loop reopens a gate the budget has closed.
        session.ingest_budget = None;
        Box::pin(session.execute_actions(actions)).await;
        // Sending our OPEN raises the limit on a live session.
        session
            .read_buf
            .set_max_message_len(rustbgpd_wire::EXTENDED_MAX_MESSAGE_LEN);
        Ok(Live {
            session,
            rib_rx,
            _commands: commands_tx,
            peer_asn,
            four_octet_as,
        })
    }
}
