//! Recorded UPDATEs run through a session's own import path.
//!
//! This is a harness, not a second implementation: it builds the same
//! [`PeerSession`] the daemon runs, establishes its FSM with an OPEN the
//! neighbor entry would accept, appends each recorded message to the read
//! buffer, and reads the outcome from the session's own route accounting.
//! No socket is opened and nothing outlives the harness. Every check, and
//! every check added later, therefore applies here without a change.

use super::inbound::{mp_reach_announced_count, raw_mp_reach_encodes_nlri};
use super::{
    Action, Afi, BgpMetrics, Capability, Event, HashMap, HashSet, Ipv4Addr, PATH_CAP_FAMILIES,
    PathAttribute, PeerCommand, PeerSession, PolicyChain, Prefix, RibUpdate, Safi, Session,
    SessionIdentity, SessionState, mpsc, prefix_afi,
};
use crate::{ImportDecisionKey, RejectedRouteEntry, TransportConfig};
use rustbgpd_wire::constants::{AS_TRANS, HEADER_LEN};
use rustbgpd_wire::notification::description;
use rustbgpd_wire::{BgpRole, OpenMessage, RouteRefreshSubtype, UpdateMessage};

const UNICAST: [(Afi, Safi); 2] = [(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
/// More messages than one unicast UPDATE or session start hands the RIB.
const RIB_CHANNEL: usize = 1024;

/// What one recorded message did to the session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OfflineUpdate {
    /// The session processed it.
    Processed,
    /// This neighbor entry would not establish a session with the peer.
    Refused(String),
    /// The message would end the session, which drops its routes.
    Reset(String),
}

/// One neighbor's import path without a connection. Dropping it needs the
/// Tokio runtime it was used in.
pub struct OfflineImport {
    config: TransportConfig,
    import_policy: Option<PolicyChain>,
    metrics: BgpMetrics,
    live: Option<Live>,
    /// The AS number and graceful restart capabilities of a recorded OPEN, for
    /// the session that its first UPDATE establishes.
    open: Option<PendingOpen>,
    ignored_routes: u64,
    misplaced_routes: u64,
    session_ends: u64,
    /// What the session handed the RIB, for the comparison with a live one.
    #[cfg(test)]
    pub(super) to_rib: Vec<RibUpdate>,
}

struct PendingOpen {
    asn: u32,
    capabilities: Vec<Capability>,
    /// A refresh marker can establish the message width before any UPDATE.
    marker_width: Option<bool>,
}

struct Live {
    session: Box<PeerSession>,
    rib_rx: mpsc::Receiver<RibUpdate>,
    // Closing the command channel would look like the peer manager's exit.
    _commands: mpsc::Sender<PeerCommand>,
    peer_asn: u32,
    four_octet_as: bool,
    /// Whether the NLRI of a unicast family carry path IDs, once seen.
    add_path: HashMap<Afi, bool>,
    /// The recording has this session's OPEN.
    open_recorded: bool,
    /// Families with a refresh begun before any recorded End-of-RIB.
    early_refresh: HashSet<(Afi, Safi)>,
    /// Routes such a refresh removed, although the session may ignore it.
    uncertain_removals: usize,
}

impl Live {
    fn matches_peer(&self, peer_asn: u32, four_octet_as: bool) -> bool {
        self.peer_asn == peer_asn && self.four_octet_as == four_octet_as
    }
}

/// The unicast routes one UPDATE names, decoded apart from the session to
/// check where the session put them.
#[derive(Default)]
struct NamedRoutes {
    announced: HashSet<(Prefix, u32)>,
    withdrawn: Vec<(Prefix, u32)>,
    /// Announcements of families the session does not have.
    ignored: usize,
}

impl NamedRoutes {
    /// `None` when the UPDATE does not decode, which resets the session.
    fn decode(
        message: &[u8],
        four_octet_as: bool,
        is_ibgp: bool,
        add_path: bool,
        families: &[(Afi, Safi)],
    ) -> Option<Self> {
        let mut body = message.get(HEADER_LEN..)?;
        let len = body.len();
        let update = UpdateMessage::decode(&mut body, len).ok()?;
        let add_path_families: &[_] = if add_path { &PATH_CAP_FAMILIES } else { &[] };
        let (revised, _) = update
            .parse_revised_observed_with_error_context(
                four_octet_as,
                is_ibgp,
                add_path,
                add_path_families,
            )
            .ok()?;
        let parsed = revised.update;
        let mut named = Self::default();
        if families.contains(&(Afi::Ipv4, Safi::Unicast)) {
            named.announced.extend(
                (parsed.announced.iter()).map(|entry| (Prefix::V4(entry.prefix), entry.path_id)),
            );
            named.withdrawn.extend(
                (parsed.withdrawn.iter()).map(|entry| (Prefix::V4(entry.prefix), entry.path_id)),
            );
        } else {
            named.ignored += parsed.announced.len();
        }
        for attribute in &parsed.attributes {
            match attribute {
                PathAttribute::MpReachNlri(mp) if families.contains(&(mp.afi, mp.safi)) => {
                    let routes = mp.announced.iter();
                    (named.announced).extend(routes.map(|entry| (entry.prefix, entry.path_id)));
                }
                // The decoder drops NLRI types it does not know.
                PathAttribute::MpReachNlri(mp) => {
                    named.ignored += mp_reach_announced_count(mp).max(usize::from(
                        raw_mp_reach_encodes_nlri(&update.path_attributes),
                    ));
                }
                PathAttribute::MpUnreachNlri(mp) if families.contains(&(mp.afi, mp.safi)) => {
                    let routes = mp.withdrawn.iter();
                    (named.withdrawn).extend(routes.map(|entry| (entry.prefix, entry.path_id)));
                }
                _ => {}
            }
        }
        Some(named)
    }

    /// Routes that are not where the UPDATE puts them: an announced one in
    /// exactly one of the two sets, one only withdrawn in neither.
    fn misplaced(&self, session: &PeerSession) -> usize {
        let sets = |&(prefix, path_id): &(Prefix, u32)| {
            let accepted = if session.receives_add_path_for_prefix(prefix) {
                session.known_paths.contains(&(prefix, path_id))
            } else {
                session.known_plain_prefixes.contains(&prefix)
            };
            let rejected = session.rejected_routes.contains(&ImportDecisionKey {
                afi: prefix_afi(prefix),
                safi: Safi::Unicast,
                prefix,
                path_id,
            });
            usize::from(accepted) + usize::from(rejected)
        };
        let announced = self.announced.iter().filter(|route| sets(route) != 1);
        let withdrawn = (self.withdrawn.iter())
            .filter(|route| !self.announced.contains(route) && sets(route) != 0);
        announced.count() + withdrawn.count()
    }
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
        // The mirrored OPEN must not claim graceful restart: a session ignores
        // a refresh from such a peer before End-of-RIB, and the recording may
        // begin after it. A recorded OPEN says what applies.
        config.peer.graceful_restart = false;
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
            open: None,
            ignored_routes: 0,
            misplaced_routes: 0,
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
        let named = NamedRoutes::decode(
            message,
            four_octet_as,
            peer_asn == self.config.peer.local_asn,
            add_path,
            &self.config.peer.families,
        );
        let families: HashSet<Afi> = (named.iter())
            .flat_map(|named| named.announced.iter().chain(&named.withdrawn))
            .map(|(prefix, _)| prefix_afi(*prefix))
            .collect();
        // The peer's AS, the AS number width and each family's path IDs are
        // fixed for a session's lifetime. A change means the file holds
        // another session.
        if (self.live.as_ref()).is_none_or(|live| {
            !live.matches_peer(peer_asn, four_octet_as)
                || (families.iter()).any(|afi| live.add_path.get(afi) == Some(&!add_path))
        }) {
            let open = self
                .take_open(peer_asn, four_octet_as)
                .map(|open| open.capabilities);
            self.end_session();
            match self.establish(peer_asn, four_octet_as, open).await {
                Ok(live) => self.live = Some(live),
                Err(reason) => return OfflineUpdate::Refused(reason),
            }
        }
        let live = self.live.as_mut().expect("established above");
        (live.add_path).extend(families.into_iter().map(|afi| (afi, add_path)));
        // A family without routes in this UPDATE keeps its encoding.
        live.session.add_path_receive_families = PATH_CAP_FAMILIES
            .into_iter()
            .filter(|(afi, safi)| {
                (live.add_path.get(afi))
                    .filter(|_| *safi == Safi::Unicast && named.is_some())
                    .copied()
                    .unwrap_or(add_path)
            })
            .collect();
        let outcome = self.process(message).await;
        if let (Some(live), Some(named)) = (&self.live, named) {
            self.ignored_routes += named.ignored as u64;
            self.misplaced_routes += named.misplaced(&live.session) as u64;
        }
        outcome
    }

    /// Process a recorded begin or end marker of an enhanced route refresh.
    /// The AS number and its width identify the session, but a marker says
    /// nothing about path IDs. Before the first UPDATE there is nothing to remove.
    ///
    /// # Panics
    ///
    /// As [`Self::update`].
    pub async fn refresh_marker(
        &mut self,
        peer_asn: u32,
        four_octet_as: bool,
        message: &[u8],
    ) -> OfflineUpdate {
        if (self.live.as_ref()).is_some_and(|live| !live.matches_peer(peer_asn, four_octet_as)) {
            self.end_session();
        }
        self.open = self.take_open(peer_asn, four_octet_as).map(|mut open| {
            open.marker_width = Some(four_octet_as);
            open
        });
        let held = self.accepted() + self.rejected();
        let outcome = self.process(message).await;
        let removed = held.saturating_sub(self.accepted() + self.rejected());
        if let Some(live) = self.live.as_mut()
            && !live.open_recorded
            && let Some(&[afi_high, afi_low, subtype, safi]) = message.get(HEADER_LEN..)
            && let Some(afi) = Afi::from_u16(u16::from_be_bytes([afi_high, afi_low]))
            && let Some(safi) = Safi::from_u8(safi)
        {
            let family = (afi, safi);
            // RFC 7313 section 4: without the OPEN, only an End-of-RIB shows
            // that the session takes the refresh whatever the peer offered.
            let early = live.early_refresh.remove(&family);
            match RouteRefreshSubtype::from_u8(subtype) {
                RouteRefreshSubtype::BoRR
                    if !live.session.received_eor_families.contains(&family) =>
                {
                    live.early_refresh.insert(family);
                }
                RouteRefreshSubtype::EoRR if early => live.uncertain_removals += removed,
                _ => {}
            }
        }
        outcome
    }

    /// A recorded OPEN ends an earlier session. Whether the peer offers
    /// graceful restart holds for the session that follows.
    pub fn open(&mut self, message: &[u8]) {
        self.end_session();
        let mut body = message.get(HEADER_LEN..).unwrap_or_default();
        let len = body.len();
        self.open = OpenMessage::decode(&mut body, len).ok().map(|open| {
            let asn = open.four_byte_as();
            let recorded = (open.capabilities.into_iter())
                .filter(|capability| matches!(capability, Capability::GracefulRestart { .. }))
                .collect();
            PendingOpen {
                asn,
                capabilities: recorded,
                marker_width: None,
            }
        });
    }

    /// The recorded OPEN that waits for its session, unless a message of
    /// another AS follows it. The OPEN's own AS number counts: its record can
    /// have `AS_TRANS`, or 0 if the recorder learns the number from the OPEN.
    fn take_open(&mut self, peer_asn: u32, four_octet_as: bool) -> Option<PendingOpen> {
        self.open.take().filter(|open| {
            open.marker_width.is_none_or(|width| width == four_octet_as)
                && (open.asn == peer_asn
                    || (open.asn > u32::from(u16::MAX) && peer_asn == u32::from(AS_TRANS)))
        })
    }

    /// Run one message through the current session, if there is one.
    async fn process(&mut self, message: &[u8]) -> OfflineUpdate {
        let Some(live) = self.live.as_mut() else {
            return OfflineUpdate::Processed;
        };
        let session = &mut live.session;
        session.read_buf.buf.extend_from_slice(message);
        Box::pin(session.process_read_buffer()).await;
        while let Ok(update) = live.rib_rx.try_recv() {
            #[cfg(test)]
            self.to_rib.push(update);
            #[cfg(not(test))]
            drop(update);
        }
        if session.fsm.state() != SessionState::Established {
            let reason = std::mem::take(&mut session.last_error);
            self.live = None;
            return OfflineUpdate::Reset(reason);
        }
        assert!(
            session.read_buf.buf.is_empty() && session.rib_backlog.is_empty(),
            "a recorded message was left unprocessed"
        );
        OfflineUpdate::Processed
    }

    /// The recorded session ended: its routes are gone.
    pub fn end_session(&mut self) {
        self.open = None;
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

    /// Announced routes of families the neighbor entry or this check does not
    /// have, over all sessions and UPDATEs.
    #[must_use]
    pub fn ignored_routes(&self) -> u64 {
        self.ignored_routes
    }

    /// Routes that did not end up where their UPDATE puts them, over all
    /// sessions and UPDATEs: announced but not in exactly one of the counts,
    /// or withdrawn but still in one. The Add-Path limit per prefix is a known
    /// cause; any other is a gap in this check.
    #[must_use]
    pub fn misplaced_routes(&self) -> u64 {
        self.misplaced_routes
    }

    /// A route refresh began and did not end, so the counts can include
    /// routes the peer no longer has.
    #[must_use]
    pub fn refresh_open(&self) -> bool {
        self.live.as_ref().is_some_and(|live| {
            (UNICAST.into_iter()).any(|family| live.session.refresh_accounting_has_window(family))
        })
    }

    /// Routes of the current session that a refresh removed, although the
    /// session ignores that refresh if the peer uses graceful restart and had
    /// not sent End-of-RIB. The recording shows neither.
    #[must_use]
    pub fn uncertain_removals(&self) -> usize {
        self.live.as_ref().map_or(0, |live| live.uncertain_removals)
    }

    /// A session as the run loop leaves it after the OPEN exchange. The
    /// member's OPEN mirrors ours, with its recorded AS, the matching role and
    /// the graceful restart capabilities of its recorded OPEN, if any.
    async fn establish(
        &self,
        peer_asn: u32,
        four_octet_as: bool,
        recorded: Option<Vec<Capability>>,
    ) -> Result<Live, String> {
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
        let open_recorded = recorded.is_some();
        open.capabilities.extend(recorded.into_iter().flatten());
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
        session.frozen_clock = Some(tokio::time::Instant::now());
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
            add_path: HashMap::new(),
            open_recorded,
            early_refresh: HashSet::new(),
            uncertain_removals: 0,
        })
    }
}
