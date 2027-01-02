use crate::PeerId;
use crate::update::Rfc1997Export;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use rustbgpd_policy::PolicyChain;
use rustbgpd_telemetry::metrics::StaleSessionMessageKind;
use rustbgpd_wire::{Afi, EvpnRouteKey, Prefix, Safi};
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TrySendError;
use tracing::{debug, info, warn};

use super::distribution::OutboundCommitBatch;
use super::eor_hold::{EorHold, EorTrigger};
use super::graceful_restart::EndOfRibSweep;
use super::helpers::{LOCAL_PEER, prefix_family};
use super::initial_member_replay::{PacedFallbackCause, PacedJob};
use super::{
    ExactExportKey, ExemptKey, LiveSessionRecord, MAX_LIVE_SESSIONS_PER_PEER,
    PeerSelectionDeferralContext, PolicyFilteredRouteKey, RibManager,
};
use crate::adj_rib_in::AdjRibIn;
use crate::adj_rib_out::AdjRibOut;
use crate::attr_set::AttrSet;
use crate::route::{FlowSpecKey, FlowSpecRouteKey};
use crate::update::OutboundRouteUpdate;

mod held_policy_collision;

/// How a session-down event (`PeerDown` / `PeerGracefulRestart`) relates
/// to the peer's registration state — the dispatch result of
/// [`RibManager::classify_session_teardown`]. Covers every interleaving
/// of `{PeerUp(winner), PeerUp(loser), PeerDown(loser)}` in the RFC 4271
/// §6.8 collision window.
pub(super) enum SessionTeardownDisposition {
    /// No registered or live session for the peer — keep the pre-stamping
    /// accept-all behavior.
    NoRegistration,
    /// The stamped id is not the current session: a teardown from a
    /// superseded (or already-dropped) session. Discarded whole; if the
    /// session was still tracked as live it has been pruned.
    DiscardStale,
    /// The ACTIVE session went down but another live session for the same
    /// address remains — fail the registration over to it instead of
    /// tearing the peer down.
    FailOver,
    /// The active session went down and no other live session remains —
    /// run the normal full teardown.
    TeardownActive,
}

#[derive(Clone, Copy, Debug)]
enum ActiveSessionRegistration {
    PeerUp,
    CollisionFailback,
}

/// How the current session handles one family's stale helper keys.
#[derive(Clone, Copy)]
enum HelperWithdrawal {
    Retire,
    WaitForReconnect,
    Send { add_path: bool },
}

/// The source owner fences a successor until its last incumbent withdrawal.
pub(super) enum AfterDeparture {
    Expiry,
    Deleted {
        label: Option<Arc<str>>,
        keep_series: bool,
    },
    Rebind(crate::PeerEndpoint),
    /// The source's routes stay, stale.
    Retention,
    /// The source is connected, and one family's stale routes ended.
    EndOfRib(EndOfRibSweep),
    /// The source reconnected without having preserved one family.
    EndedByOpen(EndOfRibSweep),
    Replacement,
    Failback,
}

impl AfterDeparture {
    pub(super) fn finish(self, manager: &mut RibManager, peer: PeerId) {
        match self {
            Self::Expiry => {}
            Self::Deleted { label, keep_series } => {
                manager.finish_peer_deleted(peer, label, keep_series);
            }
            Self::Rebind(endpoint) => manager.finish_rebind_peer(peer, endpoint),
            Self::Retention => manager.finish_paged_retention(peer),
            Self::EndOfRib(sweep) => manager.finish_paged_end_of_rib(peer, sweep),
            Self::EndedByOpen(sweep) => {
                manager.finish_paged_end_of_rib(peer, sweep);
                manager.register_peer_up(peer);
            }
            Self::Replacement => manager.register_peer_up(peer),
            Self::Failback => {
                manager.register_active_session(peer, ActiveSessionRegistration::CollisionFailback);
                manager.request_inbound_refresh(peer);
            }
        }
    }
}

/// Session registration fields of a `RibUpdate::PeerUp`, passed by name to
/// [`RibManager::handle_peer_up`] so same-typed flags and family lists
/// cannot be transposed at a call site. Field meanings follow
/// `RibUpdate::PeerUp`.
#[expect(
    clippy::struct_excessive_bools,
    reason = "mirrors the independent PeerUp registration booleans"
)]
pub(super) struct PeerUpRegistration {
    pub(super) session_id: u64,
    pub(super) supersedes: Option<std::num::NonZeroU64>,
    pub(super) peer_asn: u32,
    pub(super) peer_router_id: Ipv4Addr,
    pub(super) outbound_tx: mpsc::Sender<OutboundRouteUpdate>,
    pub(super) export_policy: Option<PolicyChain>,
    pub(super) sendable_families: Vec<(Afi, Safi)>,
    pub(super) is_ebgp: bool,
    pub(super) route_reflector_client: bool,
    pub(super) sole_neighbor: bool,
    pub(super) orr_vantage: Option<IpAddr>,
    pub(super) per_client_best: bool,
    pub(super) interpret_rfc1997: bool,
    pub(super) add_path_send_families: Vec<((Afi, Safi), u32)>,
    pub(super) negotiated_orf_recv: Vec<(Afi, Safi)>,
    pub(super) negotiated_llgr_families: Vec<(Afi, Safi)>,
}

/// Most registrations, leader included, one deferred-registration turn
/// completes together. The cohort runs as one synchronous actor turn, so
/// this bounds how long a mass rejoin holds survivors' queued mutations
/// (LAN-475): one shared replay and exact-export probe pass, plus this many
/// per-member commits. A member's commit reuses the cohort's probe and OTC
/// proof and touches only its own residue, so it carries no table-sized
/// scan of its own.
pub(super) const MAX_JOIN_COHORT: usize = 64;

/// Most queued registrations one turn's cohort admission examines; the rest
/// stay queued in order. Bounds admission's own work when the queue head
/// holds joiners that cannot share the leader's replay.
pub(super) const MAX_JOIN_COHORT_EXAMINED: usize = 256;

/// The shared unicast replay of one join or refresh cohort: a plain group
/// table inventory, with the encode cell and
/// exact-export probe cache every member's commit reuses. Each member's
/// envelope excludes its own source in transport (ADR-0109).
pub(super) struct GroupReplay {
    pub(super) gid: usize,
    pub(super) announce: Arc<Vec<crate::route::Route>>,
    pub(super) next_hop_override: Arc<Vec<Option<rustbgpd_policy::NextHopAction>>>,
    pub(super) encode: Arc<crate::update::SharedGroupEncode>,
    pub(super) probe_cache: super::distribution::SharedUnicastProbeCache,
    only_source: Option<PeerId>,
}

impl GroupReplay {
    /// Empty and entirely own-sourced inventories keep the ordinary path.
    pub(super) fn has_routes_for(&self, peer: PeerId) -> bool {
        !self.announce.is_empty() && self.only_source != Some(peer)
    }
}

/// One control-tag inventory answers every RS ASN admitted to this replay.
/// Both the source and post-policy tags must leave the member's rows intact.
pub(super) fn group_replay_rs_inert(
    group: &super::update_groups::GroupRibOut,
    rs_asn: Option<u32>,
    tags: &mut Option<super::distribution::rs_control::ControlTagInventory>,
    checkpoint: &mut impl FnMut(),
) -> bool {
    rs_asn.is_none_or(|rs_asn| {
        !tags
            .get_or_insert_with(|| {
                let mut tags = super::distribution::rs_control::ControlTagInventory::default();
                for route in group.table.iter() {
                    checkpoint();
                    let (communities, large_communities) =
                        group.source_control((route.prefix, route.path_id));
                    tags.record(communities, large_communities);
                    tags.record(route.communities(), route.large_communities());
                }
                tags
            })
            .tagged(rs_asn)
    })
}

/// Position in the release's retirement of helper keys, including owners
/// that have disconnected since their rows were admitted.
#[derive(Clone, Copy)]
pub(super) enum ReleaseHelperRetirement {
    Carries(Option<PeerId>),
    Ledgers(Option<PeerId>),
}

fn retire_helper_keys(
    keys: &mut std::collections::BTreeSet<ExemptKey>,
    budget: &mut usize,
) -> bool {
    let rows = keys.len().min(*budget);
    for _ in 0..rows {
        keys.pop_first();
    }
    *budget -= rows;
    keys.is_empty()
}

/// Insert `keys` until `set` holds [`super::HELPER_STALE_EXEMPT_LIMIT`]
/// keys; a key already present costs nothing.
pub(super) fn insert_bounded(
    set: &mut std::collections::BTreeSet<ExemptKey>,
    keys: impl IntoIterator<Item = impl Into<ExemptKey>>,
    checkpoint: &mut impl FnMut(),
) {
    for key in keys {
        checkpoint();
        if set.len() >= super::HELPER_STALE_EXEMPT_LIMIT {
            break;
        }
        set.insert(key.into());
    }
}

/// The families `keys` cover, one lookup each: a family's keys are
/// contiguous.
pub(super) fn carried_families(
    keys: &std::collections::BTreeSet<ExemptKey>,
) -> impl Iterator<Item = (Afi, Safi)> + '_ {
    let last = keys.last().map(ExemptKey::family);
    std::iter::successors(keys.first().map(ExemptKey::family), move |&family| {
        if Some(family) == last {
            return None;
        }
        keys.range(ExemptKey::past(family)..)
            .next()
            .map(ExemptKey::family)
    })
}

/// Every path of `prefix`.
pub(super) fn prefix_keys(prefix: Prefix) -> std::ops::RangeInclusive<ExemptKey> {
    ExemptKey::Unicast(prefix, 0)..=ExemptKey::Unicast(prefix, u32::MAX)
}

/// Whether any carried key's prefix is in `changed`, walking the smaller
/// side. Keys that `counts` refuses must follow those it accepts.
fn touches_changed(
    keys: &std::collections::BTreeSet<ExemptKey>,
    changed: &HashSet<Prefix>,
    counts: impl Fn(&ExemptKey) -> bool,
) -> bool {
    if changed.len() < keys.len() {
        changed
            .iter()
            .any(|&prefix| keys.range(prefix_keys(prefix)).next().is_some_and(&counts))
    } else {
        keys.iter()
            .take_while(|key| counts(key))
            .any(|key| names_changed(key, changed))
    }
}

impl super::HelperStaleExempt {
    /// Whether the current scan is past `key`, or none is open. An open one
    /// still reaches the keys after its cursor and sees their latest state.
    fn scanned(&self, key: &ExemptKey) -> bool {
        self.after.as_ref().is_none_or(|after| key <= after)
    }

    /// Whether a change of `changed` needs another scan.
    pub(super) fn passed_change(&self, changed: &HashSet<Prefix>) -> bool {
        touches_changed(&self.keys, changed, |key| self.scanned(key))
    }
}

fn names_changed(key: &ExemptKey, changed: &HashSet<Prefix>) -> bool {
    matches!(key, ExemptKey::Unicast(prefix, _) if changed.contains(prefix))
}

/// The carried keys whose prefix is in `changed`, walking the smaller side.
fn changed_keys(
    keys: &std::collections::BTreeSet<ExemptKey>,
    changed: &HashSet<Prefix>,
    limit: usize,
) -> Vec<ExemptKey> {
    if changed.len() < keys.len() {
        changed
            .iter()
            .flat_map(|&prefix| keys.range(prefix_keys(prefix)))
            .take(limit)
            .cloned()
            .collect()
    } else {
        keys.iter()
            .filter(|key| names_changed(key, changed))
            .take(limit)
            .cloned()
            .collect()
    }
}

impl RibManager {
    /// Session-down teardown, dispatched on session identity (see
    /// [`SessionTeardownDisposition`]): a stale teardown from a
    /// superseded session is discarded WHOLE — not just outbound
    /// deregistration but also the Adj-RIB-In clear, GR/LLGR aborts, and
    /// every other per-peer teardown, all of which would otherwise
    /// destroy the surviving session's state. A `PeerDown` of the active
    /// session while ANOTHER live session remains (the symmetric
    /// collision interleaving: the loser's `PeerUp` replaced the winner's
    /// registration before the loser went down) fails the registration
    /// over to the survivor instead of tearing the peer down.
    pub(super) fn handle_peer_down(
        &mut self,
        peer: PeerId,
        session_id: u64,
    ) -> SessionTeardownDisposition {
        if self.superseded_session.get(&peer) == Some(&session_id)
            && self.late_session_end_is_stale(peer, session_id, false)
        {
            return SessionTeardownDisposition::DiscardStale;
        }
        let disposition = self.classify_session_teardown(peer, session_id, "PeerDown");
        match disposition {
            SessionTeardownDisposition::DiscardStale => {}
            SessionTeardownDisposition::FailOver => {
                self.fail_over_registration(peer, session_id, "PeerDown");
            }
            SessionTeardownDisposition::NoRegistration
            | SessionTeardownDisposition::TeardownActive => {
                // No session survives. Teardown aborts retention before the
                // first page, even if the returning writer never sent EoR.
                self.peer_down_teardown_inner(peer, true);
            }
        }
        if !matches!(disposition, SessionTeardownDisposition::DiscardStale) {
            self.settle_selection_sessions();
        }
        disposition
    }

    /// Whether a late session end must be discarded: one delivered by a
    /// dropped session's hand-off ([`crate::RibUpdate::LateSessionEnd`]),
    /// or any end from the session the peer's replacement superseded
    /// ([`crate::RibUpdate::PeerUp::supersedes`]). `retains` is true for a
    /// restart end. Such an end can arrive after the peer manager retired
    /// the session, after a later session ended, and after the neighbor
    /// was deleted, so with no session registered for the peer the end is
    /// no longer authoritative. A restart end is discarded: the session has
    /// no routes left to retain. A `PeerDown` has work left only when its own
    /// session's restart end created the peer's retention, which it then
    /// purges; otherwise whatever removed the registration already tore the
    /// session down, and running the teardown again would only republish
    /// series for a peer that may be gone. Only the context the session
    /// staged is dropped. A discard is counted when the retention belongs
    /// to another session, and otherwise not, so nothing appears under a
    /// deleted peer's label. With a session registered, the ordinary
    /// session-identity dispatch decides. Session id 0 names an emitter
    /// without identity and is never late.
    pub(super) fn late_session_end_is_stale(
        &mut self,
        peer: PeerId,
        session_id: u64,
        retains: bool,
    ) -> bool {
        if session_id == 0 || self.current_session_id(peer).is_some() {
            return false;
        }
        let owner = self
            .retention_owner
            .get(&peer)
            .copied()
            .filter(|_| self.in_graceful_restart(peer));
        if !retains && owner == Some(session_id) {
            return false;
        }
        self.drop_staged_session_context(peer, session_id);
        if !retains && owner.is_some_and(|owner| owner != 0) {
            info!(
                %peer,
                stale_session_id = session_id,
                "discarding a late PeerDown — the retained routes belong to another session"
            );
            self.metrics
                .record_rib_stale_peer_down_ignored(&peer.label());
        } else {
            debug!(%peer, session_id, retains, "discarding a late session end from a session that is not registered");
        }
        true
    }

    /// Forget what `session_id` staged for a registration it will not make.
    fn drop_staged_session_context(&mut self, peer: PeerId, session_id: u64) {
        self.pending_peer_export_context.remove(&(peer, session_id));
        self.pending_peer_withheld_families
            .remove(&(peer, session_id));
        self.pending_peer_rs_control.remove(&(peer, session_id));
        self.pending_peer_export_encoders
            .remove(&(peer, session_id));
        self.pending_peer_export_counters
            .remove(&(peer, session_id));
        self.pending_peer_gr_context.remove(&(peer, session_id));
        self.pending_peer_source_context.remove(&(peer, session_id));
        self.pending_peer_bmp_in_post_context
            .remove(&(peer, session_id));
        self.pending_peer_policy_context.remove(&(peer, session_id));
        self.drop_evpn_feed_receipts(peer, Some(session_id));
    }

    /// The session-identity dispatch shared by `handle_peer_down` and
    /// `handle_peer_graceful_restart`. Prunes the stamped session from
    /// `live_sessions` (it is down, whatever else happens) and classifies
    /// the event against the active registration. Discards are logged at
    /// INFO + counted in `bgp_rib_stale_peer_down_ignored_total`; a
    /// teardown for a peer with neither registration nor a live session
    /// keeps the pre-stamping accept-all behavior and is never discarded.
    pub(super) fn classify_session_teardown(
        &mut self,
        peer: PeerId,
        session_id: u64,
        event: &str,
    ) -> SessionTeardownDisposition {
        // Another transport may have staged its registration between this
        // session's final input and teardown. Only remove the ending session's
        // pending metadata; its replacement still needs the accepted context.
        self.drop_staged_session_context(peer, session_id);
        self.retire_parked_policy_writer(peer, session_id);
        let Some(registered) = self.current_session_id(peer) else {
            if let Some(selection) = self.selection_deferral.as_mut() {
                selection.session_down(peer, session_id, &self.metrics);
            }
            self.retire_displaced_policy_writer(peer);
            self.live_sessions.remove(&peer);
            return SessionTeardownDisposition::NoRegistration;
        };
        if registered != session_id {
            // Not the active session. If it was still tracked as live
            // (its PeerUp was superseded by a later registration), prune
            // it — this PeerDown is the collision loser finally going
            // down — then discard the teardown whole.
            if let Some(sessions) = self.live_sessions.get_mut(&peer) {
                sessions.retain(|s| s.session_id != session_id);
            }
            info!(
                %peer,
                event,
                stale_session_id = session_id,
                registered_session_id = registered,
                "discarding stale session teardown from a superseded session — \
                 the current session's state is untouched"
            );
            self.metrics
                .record_rib_stale_peer_down_ignored(&peer.label());
            return SessionTeardownDisposition::DiscardStale;
        }
        // The active session went down. Prune it; if another live session
        // remains the registration fails over to it.
        self.carry_helper_stale_exempt(peer, session_id);
        self.bmp_in_post_peers.remove(&peer);
        if let Some(selection) = self.selection_deferral.as_mut() {
            selection.session_down(peer, session_id, &self.metrics);
        }
        let survivor_remains = {
            let sessions = self.live_sessions.entry(peer).or_default();
            sessions.retain(|s| s.session_id != session_id);
            !sessions.is_empty()
        };
        if survivor_remains {
            SessionTeardownDisposition::FailOver
        } else {
            self.live_sessions.remove(&peer);
            self.eor_source_down(peer);
            SessionTeardownDisposition::TeardownActive
        }
    }

    /// Registration is authoritative; a deferred session already owns ingress.
    pub(super) fn current_session_id(&self, peer: PeerId) -> Option<u64> {
        self.outbound_session_ids.get(&peer).copied().or_else(|| {
            self.live_sessions
                .get(&peer)
                .and_then(|sessions| sessions.last())
                .map(|record| record.session_id)
        })
    }

    /// Session-identity gate for the data-plane-affecting messages a
    /// session emits while Established (`RoutesReceived`, `EndOfRib`,
    /// `BeginRouteRefresh`/`EndRouteRefresh`, `RouteRefreshRequest`,
    /// `PeerOrfUpdate`). Returns `true` when the message must be
    /// discarded: no registered or deferred live session owns the peer, or
    /// the stamped id is not that session — a message from a superseded session
    /// (RFC 4271 §6.8 collision window) queued behind the replacement's
    /// `PeerUp`. Without the gate, such a message would mutate the
    /// REPLACEMENT session's state: stale routes landing in its
    /// Adj-RIB-In, a stale `EoR` prematurely completing its GR sweep, a
    /// stale `EoRR` closing its enhanced-refresh window early, or stale
    /// ORF entries installed as its outbound filter. Registration context
    /// uses session-stamped staging instead of this data-message gate.
    ///
    /// Before outbound registration completes, the newest live record already
    /// owns inbound state. A peer with neither registration nor a live
    /// session cannot change inbound state, including routes retained under
    /// Graceful Restart (RFC 4724): an End-of-RIB or refresh marker from a
    /// session that never registered must not complete their sweep before
    /// the restarted session re-advertises them. Staged OPEN context
    /// remains separate from this gate.
    ///
    /// Superseded-session discards are logged at INFO; unregistered-session
    /// discards at DEBUG. Both are counted in
    /// `bgp_rib_stale_session_message_ignored_total{peer,kind}`.
    /// `kind` is bounded: `routes`, `bgpls`, `vpn`, `labeled`, `rtc`,
    /// `eor`, `refresh`, `orf`, `slow_peer`, `family_sendable`.
    pub(super) fn stale_session_message(
        &self,
        peer: PeerId,
        session_id: u64,
        event: &'static str,
        kind: StaleSessionMessageKind,
    ) -> bool {
        let Some(registered) = self.current_session_id(peer) else {
            debug!(
                %peer,
                event,
                session_id,
                "discarding a message from an unregistered session"
            );
            self.metrics
                .record_rib_stale_session_message_ignored(&peer.label(), kind);
            return true;
        };
        if registered == session_id {
            return false;
        }
        info!(
            %peer,
            event,
            stale_session_id = session_id,
            registered_session_id = registered,
            "discarding stale session message from a superseded session — \
             the current session's state is untouched"
        );
        self.metrics
            .record_rib_stale_session_message_ignored(&peer.label(), kind);
        true
    }

    /// Hand the outbound registration to the most recent surviving live
    /// session after the active session's down event (the symmetric
    /// collision interleaving `PeerUp(winner)` → `PeerUp(loser)` →
    /// `PeerDown(loser)`, where the loser's `PeerUp` had replaced the
    /// winner's registration).
    ///
    /// Outbound: per-session state attributed to the dead active session
    /// is reset exactly like the replacement-`PeerUp` reset (GR/LLGR
    /// stale retention stays put — deadline-bounded as on a plain GR
    /// reconnect), then the survivor is re-registered and re-sent the
    /// initial table dump.
    ///
    /// Inbound: the survivor's Adj-RIB-In cannot be restored locally —
    /// the replacement reset already destroyed it, and while superseded
    /// the survivor's stamped `RoutesReceived` were discarded by the
    /// session-identity gate. Recovery is delegated to
    /// the peer: a ROUTE-REFRESH request (RFC 2918) is enqueued through
    /// the survivor's outbound channel for its negotiated families. The
    /// session task enforces the negotiated capability; if the peer never
    /// negotiated Route Refresh, inbound state stays empty until the
    /// peer's natural re-advertisement (its next own route change) — that
    /// staleness window is logged by the session task.
    ///
    /// Limit: not replay-exact if the survivor was ever Established (the
    /// successor's withdrawals are missing); unreachable today because
    /// `fsm.rs::expire_collision_verdict_wait` releases only after
    /// `inbound.rs::finish_inbound_promotion` calls
    /// `commit_collision_promotion`. In `rustbgpd-transport`,
    /// `session::tests::collision_hold`'s
    /// `claimed_uncommitted_candidate_closes_on_verdict_timeout` test fails
    /// if `promotion_committed()` is removed.
    pub(super) fn fail_over_registration(&mut self, peer: PeerId, down_id: u64, event: &str) {
        let Some(survivor_session_id) = self
            .live_sessions
            .get(&peer)
            .and_then(|sessions| sessions.last())
            .map(|record| record.session_id)
        else {
            debug_assert!(false, "registration failback without a live survivor");
            return;
        };
        warn!(
            %peer,
            event,
            down_session_id = down_id,
            survivor_session_id,
            "active session went down with another live session present — \
             failing the outbound registration over to the survivor"
        );
        self.metrics
            .record_rib_outbound_registration_failover(&peer.label());
        // Deferred registration may still bind the waiter to this survivor.
        // Clearing its inbound table requires fresh replay proof as well.
        if let Some(selection) = self.selection_deferral.as_mut() {
            selection.session_down(peer, survivor_session_id, &self.metrics);
        }
        self.fib_restart_session(peer, None);
        // Same reset shape as the replacement-PeerUp: the dead session's
        // received routes go, GR/LLGR-retained routes stay (deadline-
        // bounded, swept on End-of-RIB or expiry).
        let mut private = None;
        if !self.in_graceful_restart(peer) {
            private = self.clear_replaced_input(peer);
        }
        self.start_registration_wait(peer);
        if !self.clear_replaced_output(peer, private, AfterDeparture::Failback) {
            self.register_active_session(peer, ActiveSessionRegistration::CollisionFailback);
            self.request_inbound_refresh(peer);
        }
    }

    /// Ask the active session's peer to re-advertise its routes
    /// (ROUTE-REFRESH request, RFC 2918) for the session's negotiated
    /// families — the inbound half of a registration failover. The
    /// manager only raises the flag; the family set is chosen by the
    /// session task from its authoritative negotiated set, because the
    /// manager's live-session record holds only the *sendable* (outbound)
    /// subset and a family negotiated for receive but pruned from it must
    /// still be refreshed. A full outbound channel defers one generation-
    /// scoped request into the existing bounded resync cadence; a closed
    /// channel is terminal.
    pub(super) fn request_inbound_refresh(&mut self, peer: PeerId) {
        let Some(record) = self
            .live_sessions
            .get(&peer)
            .and_then(|sessions| sessions.last())
        else {
            return;
        };
        let session_id = record.session_id;
        let update = OutboundRouteUpdate {
            request_refresh_all_negotiated: true,
            ..OutboundRouteUpdate::default()
        };
        match crate::outbound_credit::send_marker(&record.outbound_tx, update) {
            Ok(()) => {
                self.pending_inbound_refresh.remove(&peer);
            }
            Err(TrySendError::Full(())) => {
                self.pending_inbound_refresh.insert(peer, session_id);
                warn!(
                    %peer,
                    session_id,
                    "outbound channel full — deferring collision-failback inbound \
                     ROUTE-REFRESH request to the bounded resync timer"
                );
            }
            Err(TrySendError::Closed(())) => {
                self.pending_inbound_refresh.remove(&peer);
                warn!(
                    %peer,
                    session_id,
                    "outbound channel closed — collision-failback inbound \
                     ROUTE-REFRESH request cannot be delivered"
                );
                self.metrics.record_outbound_route_drop(&peer.label());
            }
        }
        if self.pending_inbound_refresh.is_empty() {
            self.pending_inbound_refresh_cursor = None;
        }
    }

    /// Retry one bounded ring slice of deferred collision-failback refreshes.
    /// Full channels retain the coalesced bit for the ordinary retry interval;
    /// closed or superseded sessions retire it without spinning.
    pub(super) fn retry_pending_inbound_refresh_bounded(&mut self) {
        let ring: Vec<PeerId> = {
            let after = self.pending_inbound_refresh.keys().filter(|peer| {
                match self.pending_inbound_refresh_cursor {
                    Some(cursor) => **peer > cursor,
                    None => true,
                }
            });
            let wrapped = self.pending_inbound_refresh.keys().filter(|peer| {
                self.pending_inbound_refresh_cursor
                    .is_some_and(|cursor| **peer <= cursor)
            });
            after
                .chain(wrapped)
                .take(super::RESYNC_PEERS_PER_TICK)
                .copied()
                .collect()
        };
        if let Some(&last) = ring.last() {
            self.pending_inbound_refresh_cursor = Some(last);
        }

        for peer in ring {
            let Some(&session_id) = self.pending_inbound_refresh.get(&peer) else {
                continue;
            };
            let sender = self
                .live_sessions
                .get(&peer)
                .and_then(|sessions| sessions.last())
                .filter(|record| record.session_id == session_id)
                .map(|record| record.outbound_tx.clone());
            let Some(sender) = sender else {
                debug!(
                    %peer,
                    session_id,
                    "retiring deferred inbound ROUTE-REFRESH for a superseded or departed session"
                );
                self.pending_inbound_refresh.remove(&peer);
                continue;
            };
            let update = OutboundRouteUpdate {
                request_refresh_all_negotiated: true,
                ..OutboundRouteUpdate::default()
            };
            match crate::outbound_credit::send_marker(&sender, update) {
                Ok(()) => {
                    self.pending_inbound_refresh.remove(&peer);
                    debug!(
                        %peer,
                        session_id,
                        "delivered deferred collision-failback inbound ROUTE-REFRESH request"
                    );
                }
                Err(TrySendError::Full(())) => {}
                Err(TrySendError::Closed(())) => {
                    self.pending_inbound_refresh.remove(&peer);
                    warn!(
                        %peer,
                        session_id,
                        "outbound channel closed while retrying collision-failback \
                         inbound ROUTE-REFRESH request"
                    );
                    self.metrics.record_outbound_route_drop(&peer.label());
                }
            }
        }

        if self.pending_inbound_refresh.is_empty() {
            self.pending_inbound_refresh_cursor = None;
        }
    }

    /// The unconditional `PeerDown` teardown body. Callers that bypass
    /// the session-identity gate are authoritative non-session events:
    /// peer deletion (config removed the neighbor) and GR/LLGR retention
    /// expiry (the peer never came back).
    pub(super) fn peer_down_teardown(&mut self, peer: PeerId) {
        self.peer_down_teardown_inner(peer, false);
    }

    pub(super) fn peer_down_teardown_inner(&mut self, peer: PeerId, pace_departure: bool) {
        // Full teardown drops every live-session record with the
        // registration — any session event arriving for the address
        // afterwards is classified against an empty state (accept-all
        // for teardowns, fresh registration for PeerUp). Pending registration
        // contexts belong to their stamped sessions: ordinary teardown and
        // GR expiry must preserve a replacement staged before its PeerUp.
        self.drop_evpn_feed_receipts(peer, None);
        self.retire_displaced_policy_writer(peer);
        self.live_sessions.remove(&peer);
        self.fib_restart_session(peer, None);
        let mut private = super::private_departure::PrivateTables::default();
        if pace_departure {
            if let Some(history) = self.policy_filtered_routes.remove(&peer) {
                private.add_denials(history);
            }
        } else {
            self.clear_policy_filtered_routes_for_peer(peer);
        }
        let successor = self.label_successor(peer);
        self.abort_retention(peer, successor);
        // A superseded handle's own GR state may already be gone (its timer
        // expired while its deletion waited): the label shows the
        // successor's, whatever this handle held.
        if let Some(successor) = successor {
            self.metrics
                .set_gr_active(&successor.label(), self.in_graceful_restart(successor));
            self.publish_gr_stale_routes(successor);
        }

        let had_input = self.ribs.contains_key(&peer);
        self.clear_peer_adj_rib_in_inner(peer, successor, pace_departure);
        self.clear_outbound_peer_state_inner(
            peer,
            pace_departure.then_some(&mut private),
            pace_departure,
        );
        if pace_departure {
            self.attach_private_departure(peer, private, had_input);
            if had_input
                && self
                    .source_departure
                    .as_ref()
                    .is_none_or(|work| work.source != peer)
            {
                super::slice_timing::source_departure_finished(peer);
            }
        }
        self.peer_asn.remove(&peer);
        self.set_peer_group(peer, None);
        self.peer_bgp_id.remove(&peer);
        self.peer_is_rr_client.remove(&peer);
    }

    /// End `peer`'s GR and LLGR retention state and series. The caller
    /// removes the routes.
    fn abort_retention(&mut self, peer: PeerId, successor: Option<PeerId>) {
        self.retention_owner.remove(&peer);
        self.forget_stale_suppliers(peer);
        self.llgr_expired_before_sync.remove(&peer);
        // The parameters outlive GR→LLGR promotion and both waiter maps; a
        // later session must not be promoted with them.
        self.llgr_peer_config.remove(&peer);
        if self.gr_peers.remove(&peer).is_some() {
            self.gr_stale_deadlines.remove(&peer);
            self.gr_stale_timers.remove(&peer);
            info!(%peer, "graceful restart retention ended without End-of-RIB");
            self.clear_gr_gauges(peer, successor);
        }

        if self.llgr_peers.remove(&peer).is_some() {
            info!(%peer, "LLGR retention ended without End-of-RIB");
            self.clear_gr_gauges(peer, successor);
        }
        // Per-family LLGR deadlines can outlive both maps above (they
        // survive re-establishment while routes remain LLGR-stale); a full
        // teardown ends retention outright, and with it the retention
        // series those deadlines kept active.
        if self.llgr_stale_deadlines.remove_peer(peer) {
            self.clear_gr_gauges(peer, successor);
        }
    }

    /// An installed predecessor is still a receiver of the synchronous
    /// reset (it can learn an alternate). Detached departure excludes its
    /// source, so only an unregistered predecessor can use that owner.
    pub(super) fn can_detach_reset_input(&self, peer: PeerId) -> bool {
        peer.is_live()
            && !peer.is_superseded()
            && !self.outbound_peers.contains_key(&peer)
            && self.ribs.get(&peer).is_some_and(|rib| {
                self.needs_paged_departure(rib) && self.detached_input_refusal(rib).is_none()
            })
    }

    /// Whether a detached `rib` is more than one page of work.
    fn needs_paged_departure(&self, rib: &AdjRibIn) -> bool {
        rib.needs_paged_unicast_retirement(self.retention_page_rows())
            || rib.evpn_slot_count() > self.evpn_departure_page_rows()
            || rib.vpn_slot_count() > self.vpn_departure_page_rows()
    }

    fn clear_replaced_input(
        &mut self,
        peer: PeerId,
    ) -> Option<super::private_departure::PrivateTables> {
        let pace = self.can_detach_reset_input(peer);
        let mut private = pace.then(super::private_departure::PrivateTables::default);
        if let Some(tables) = &mut private {
            if let Some(history) = self.policy_filtered_routes.remove(&peer) {
                tables.add_denials(history);
            }
        } else {
            self.clear_policy_filtered_routes_for_peer(peer);
        }
        self.clear_peer_adj_rib_in_inner(peer, self.label_successor(peer), pace);
        private
    }

    fn clear_replaced_output(
        &mut self,
        peer: PeerId,
        mut private: Option<super::private_departure::PrivateTables>,
        after: AfterDeparture,
    ) -> bool {
        self.clear_outbound_peer_state_inner(peer, private.as_mut(), false);
        if let Some(private) = private {
            self.attach_private_departure(peer, private, true);
            self.source_departure
                .as_mut()
                .expect("detached reset input")
                .after = Some(after);
            true
        } else {
            false
        }
    }

    /// Why no job can re-select or remove the routes of `rib` in pages.
    ///
    /// A page reads, for each of its prefixes, the paths of all sources and
    /// whether the family's selection is held. While the job lives, the actor
    /// runs no release step and no timer, and it admits only UPDATEs of other
    /// sources that share no prefix with the job. The release of a family, an
    /// End-of-RIB, a changed limit or policy, a session end, a refresh and an
    /// injected route wait for the last page. So no page sees another hold
    /// than the first one did, and a release goes on from the finished table.
    ///
    /// Pages can therefore run beside a family that is being released. They
    /// can also run beside a unicast family whose selection is held, if the
    /// Loc-RIB has no route of it. The source's own routes of that family go
    /// through the same pages, which select and send nothing for them. That
    /// includes the source that the family waited for last: its hold goes on
    /// until the pages are done ([`Self::settle_selection_sessions`]). A family
    /// that is selected but waits for a refresh is not held in this sense, and
    /// one that waits for its first neighbor may not be held yet.
    pub(super) fn detached_input_refusal(&self, rib: &AdjRibIn) -> Option<PacedFallbackCause> {
        let refusal = self.input_pages_refusal(rib);
        if refusal != Some(PacedFallbackCause::SlotBusy)
            && let Some(state) = &self.selection_deferral
            && !state.unreleased_families().all(|family| {
                let index = match family {
                    (Afi::Ipv4, Safi::Unicast) => 0,
                    (Afi::Ipv6, Safi::Unicast) => 1,
                    _ => return false,
                };
                state.selection_deferred(family) && self.loc_rib.family_lens().unicast[index] == 0
            })
        {
            return Some(PacedFallbackCause::SelectionRelease);
        }
        refusal
    }

    /// [`Self::detached_input_refusal`] for a table that stays in place. Its
    /// pages cover unicast only.
    pub(super) fn retained_input_refusal(&self, rib: &AdjRibIn) -> Option<PacedFallbackCause> {
        self.detached_input_refusal(rib).or_else(|| {
            (!rib.only_unicast_retirement()).then_some(PacedFallbackCause::IneligibleShape)
        })
    }

    /// Why no job can go through `rib` in pages, whether or not a selection
    /// hold is pending or active.
    pub(super) fn input_pages_refusal(&self, rib: &AdjRibIn) -> Option<PacedFallbackCause> {
        if self.source_departure.is_some() {
            Some(PacedFallbackCause::SlotBusy)
        } else if !rib.only_paged_families(super::ROUTES_RECEIVED_CHUNK_SIZE)
            || self.conditional_advertisements.any_defined()
            || self.flowspec_validation_enabled()
        {
            Some(PacedFallbackCause::IneligibleShape)
        } else {
            None
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "peer teardown keeps recomputation and exact-identity consumers before the detached retirement and following attribute GC"
    )]
    fn clear_peer_adj_rib_in_inner(
        &mut self,
        peer: PeerId,
        successor: Option<PeerId>,
        pace_departure: bool,
    ) {
        // The discarded routes no longer back any session's End-of-RIB; only
        // a later marker on the replayed feed may report it synced again.
        for record in self.live_sessions.get_mut(&peer).into_iter().flatten() {
            record.evpn_end_of_rib = false;
        }
        #[cfg(feature = "bench-internals")]
        if let Some(probe) = &self.departure_probe {
            probe.source_detaching(peer);
        }
        self.unicast_prefix_peers.retire_peer(peer);
        let Some(rib) = self.ribs.remove(&peer) else {
            return;
        };
        // The label's gauges show its successor's routes, if it has one.
        let published = successor
            .and_then(|successor| self.ribs.get(&successor))
            .map_or(([0, 0], 0, [0, 0]), |successor| {
                (
                    successor.unicast_lens(),
                    successor.evpn_len(),
                    successor.flowspec_lens(),
                )
            });
        let (unicast, evpn, flowspec) = published;
        crate::manager::helpers::set_rib_prefixes(
            &self.metrics,
            &peer.label(),
            crate::manager::helpers::UNICAST_FAMILIES,
            unicast,
        );
        self.metrics.set_rib_prefixes(
            &peer.label(),
            "l2vpn_evpn",
            crate::manager::helpers::gauge_val(evpn),
        );
        crate::manager::helpers::set_rib_prefixes(
            &self.metrics,
            &peer.label(),
            crate::manager::helpers::FLOWSPEC_FAMILIES,
            flowspec,
        );
        // Conditional advertisement and FlowSpec validation need the atomic
        // teardown: they read several prefixes together, and a page-by-page
        // view can show them a state that never existed as a whole.
        let input_refused = if pace_departure && self.needs_paged_departure(&rib) {
            let cause = self.detached_input_refusal(&rib);
            if let Some(cause) = cause {
                self.note_paced_fallback(PacedJob::SourceDeparture, cause, peer);
                true
            } else {
                self.start_detached_source_departure(peer, rib);
                return;
            }
        } else {
            false
        };
        self.with_peer_teardown_readiness(|manager| {
            let readiness = manager.replacement_readiness.clone();
            #[cfg(test)]
            let observer = manager.replacement_readiness_test_hook.clone();
            let checkpoint = |stage| {
                // This observer also runs without an owner so the regression
                // reaches the real collection boundary on the unfixed path.
                #[cfg(test)]
                if let Some(observer) = &observer {
                    observer(stage);
                }
                #[cfg(not(test))]
                let _ = stage;
                super::replacement_readiness_checkpoint_at(
                    &readiness,
                    "peer_down_key_collection",
                    false,
                );
            };
            let mut affected: HashSet<Prefix> = rib
                .iter_slots()
                .inspect(|_| checkpoint("peer_down_collect_unicast"))
                .flatten()
                .map(|r| r.prefix)
                .collect();
            let count = rib.len();
            let mut fs_affected: HashSet<crate::route::FlowSpecKey> = rib
                .iter_flowspec()
                .inspect(|_| checkpoint("peer_down_collect_flowspec"))
                .map(crate::route::FlowSpecRoute::selection_key)
                .collect();
            let mut evpn_affected: HashSet<EvpnRouteKey> = rib
                .iter_evpn()
                .inspect(|_| checkpoint("peer_down_collect_evpn"))
                .map(crate::route::EvpnRibRoute::key)
                .collect();
            let mut bgpls_affected: HashSet<crate::route::BgpLsRouteKey> = rib
                .iter_bgpls()
                .inspect(|_| checkpoint("peer_down_collect_bgpls"))
                .map(crate::route::BgpLsRibRoute::key)
                .collect();
            let mut vpn_affected: HashSet<crate::route::VpnRibRouteKey> = rib
                .iter_vpn_slots()
                .inspect(|_| checkpoint("peer_down_collect_vpn"))
                .flatten()
                .map(crate::route::VpnRibRoute::key)
                .collect();
            let mut labeled_affected: HashSet<crate::route::LabeledRibRouteKey> = rib
                .iter_labeled_slots()
                .inspect(|_| checkpoint("peer_down_collect_labeled"))
                .flatten()
                .map(crate::route::LabeledRibRoute::key)
                .collect();
            let mut rtc_affected: HashSet<crate::route::RtcRibRouteKey> = rib
                .iter_rtc()
                .inspect(|_| checkpoint("peer_down_collect_rtc"))
                .map(crate::route::RtcRibRoute::key)
                .collect();
            debug!(%peer, cleared = count, "peer adj-rib-in cleared");
            let mut changed = manager.recompute_best(&affected);
            #[cfg(feature = "bench-internals")]
            if let Some(probe) = &manager.departure_probe {
                probe.selection_finished(false);
            }
            let keys = affected.len() + fs_affected.len();
            let fanout_refusal = manager.departure_fanout_refusal(keys, pace_departure);
            let mut counted = input_refused;
            if !input_refused {
                // The detached input and its receiver delivery belong to this one teardown.
                let unpaged = fs_affected.len() + labeled_affected.len() + rtc_affected.len();
                let input = evpn_affected.len() + vpn_affected.len() + unpaged != 0;
                let cause = if (input && !pace_departure)
                    || !bgpls_affected.is_empty()
                    || unpaged > super::ROUTES_RECEIVED_CHUNK_SIZE
                {
                    Some(PacedFallbackCause::IneligibleShape)
                } else if keys != 0 {
                    fanout_refusal
                } else {
                    // At most one page of EVPN and one of VPN routes.
                    input.then_some(PacedFallbackCause::SmallDeparture)
                };
                if let Some(cause) = cause {
                    manager.note_paced_fallback(PacedJob::SourceDeparture, cause, peer);
                    counted = true;
                }
            }
            if fanout_refusal.is_none() {
                manager.start_source_departure(
                    peer,
                    std::mem::take(&mut affected),
                    std::mem::take(&mut changed),
                    &fs_affected,
                );
                if counted && let Some(work) = manager.source_departure.as_mut() {
                    work.refusals.uncounted = false;
                }
            } else {
                manager.distribute_changes(&changed, &affected);
                if !fs_affected.is_empty() {
                    manager.recompute_and_distribute_flowspec(&fs_affected);
                }
            }
            if !evpn_affected.is_empty() {
                manager.recompute_and_distribute_evpn(&evpn_affected);
            }
            // A departed peer's BGP-LS routes must fall back to the next-best
            // remaining candidate or be removed from the Loc-RIB (and withdrawn
            // downstream by the distribution step). Without this the entries
            // would strand in `loc_rib.bgpls_routes` until process restart and
            // surface through `ListBgpLsRibRoutes` as if still live.
            if !bgpls_affected.is_empty() {
                manager.recompute_bgpls_keys(&bgpls_affected);
            }
            // Same fallback/withdraw obligation for the departed peer's
            // VPNv4/VPNv6 routes — same stranding hazard as BGP-LS above.
            if !vpn_affected.is_empty() {
                manager.recompute_vpn_keys(&vpn_affected);
            }
            // Same fallback/withdraw obligation for the departed peer's
            // labeled-unicast routes.
            if !labeled_affected.is_empty() {
                manager.recompute_labeled_keys(&labeled_affected);
            }
            // And for the departed peer's RT-Constrain routes.
            if !rtc_affected.is_empty() {
                manager.recompute_rtc_keys(&rtc_affected);
            }
            // The retirement checkpoints each key; vacant slots of the
            // unicast, VPN and labeled slabs checkpoint here.
            let vacancy = || {
                super::replacement_readiness_checkpoint_at(
                    &readiness,
                    "exact_rejection_retirement",
                    false,
                );
            };
            // Until the matching outbound page has compared its old state, a
            // rejected-only identity still suppresses a wire withdrawal.
            // The departure therefore ends its own families' refusals.
            let delivered = fanout_refusal.is_some() || manager.source_departure.is_none();
            manager.retire_exact_export_rejections(
                delivered
                    .then(|| {
                        rib.iter_slots()
                            .inspect(|slot| {
                                if slot.is_none() {
                                    vacancy();
                                }
                            })
                            .flatten()
                            .map(|route| ExactExportKey::Unicast(route.prefix, route.path_id))
                            .chain(
                                rib.iter_flowspec()
                                    .map(|route| ExactExportKey::FlowSpec(route.selection_key())),
                            )
                    })
                    .into_iter()
                    .flatten()
                    .chain(
                        rib.iter_evpn()
                            .map(|route| ExactExportKey::Evpn(route.key())),
                    )
                    .chain(
                        rib.iter_bgpls()
                            .map(|route| ExactExportKey::BgpLs(route.key())),
                    )
                    .chain(
                        rib.iter_vpn_slots()
                            .inspect(|slot| {
                                if slot.is_none() {
                                    vacancy();
                                }
                            })
                            .flatten()
                            .map(|route| ExactExportKey::Vpn(route.key())),
                    )
                    .chain(
                        rib.iter_labeled_slots()
                            .inspect(|slot| {
                                if slot.is_none() {
                                    vacancy();
                                }
                            })
                            .flatten()
                            .map(|route| ExactExportKey::Labeled(route.key())),
                    )
                    .chain(rib.iter_rtc().map(|route| ExactExportKey::Rtc(route.key()))),
            );
            let mut retire = || {
                super::replacement_readiness_checkpoint_at(
                    &readiness,
                    "peer_down_affected_retirement",
                    false,
                );
            };
            super::retire_hash_set(&mut changed, &mut retire);
            super::retire_hash_set(&mut affected, &mut retire);
            super::retire_hash_set(&mut fs_affected, &mut retire);
            super::retire_hash_set(&mut evpn_affected, &mut retire);
            super::retire_hash_set(&mut bgpls_affected, &mut retire);
            super::retire_hash_set(&mut vpn_affected, &mut retire);
            super::retire_hash_set(&mut labeled_affected, &mut retire);
            super::retire_hash_set(&mut rtc_affected, &mut retire);
        });
        // Retire the detached inputs now. A paced departure's staged outputs
        // still own attribute Arcs until its last delivery page completes.
        #[cfg(feature = "bench-internals")]
        let retirement = super::bench_support::retirement_begin(|| {
            (
                rib.len()
                    + rib.vpn_len()
                    + rib.evpn_len()
                    + rib.flowspec_len()
                    + rib.bgpls_len()
                    + rib.labeled_len()
                    + rib.rtc_len(),
                0,
            )
        });
        super::with_executor_handoff(|| {
            self.with_replacement_readiness(|manager| {
                let readiness = manager.replacement_readiness.clone();
                #[cfg(test)]
                let observer = manager.replacement_readiness_test_hook.clone();
                #[cfg(test)]
                if let Some(observer) = &observer {
                    observer("peer_adj_in_retirement_before");
                }
                rib.retire_with(&mut crate::adj_rib_out::ClassifiedCheckpoint(|progress| {
                    super::replacement_readiness_cleanup_checkpoint(
                        &readiness,
                        "peer_adj_in_retirement",
                        progress,
                    );
                }));
                #[cfg(test)]
                if let Some(observer) = &observer {
                    observer("peer_adj_in_retirement_after");
                }
                #[cfg(feature = "bench-internals")]
                super::bench_support::retirement_end(1, retirement);
                if manager.source_departure.is_none() {
                    manager.finish_peer_attribute_gc();
                }
            });
        });
    }

    /// Reclaim dead interned sets after the peer's last export stage retires.
    pub(super) fn finish_peer_attribute_gc(&mut self) {
        let readiness = self.replacement_readiness.clone();
        #[cfg(test)]
        let observer = self.replacement_readiness_test_hook.clone();
        #[cfg(test)]
        if let Some(observer) = &observer {
            observer("peer_attribute_gc_before");
        }
        self.gc_attr_intern_with_checkpoint(&mut crate::adj_rib_out::ClassifiedCheckpoint(
            |progress| {
                super::replacement_readiness_cleanup_checkpoint(
                    &readiness,
                    "peer_attribute_gc",
                    progress,
                );
            },
        ));
        #[cfg(test)]
        if let Some(observer) = &observer {
            observer("peer_attribute_gc_after");
        }
    }

    /// Handle a peer *deletion* (the neighbor was removed from the
    /// configuration — not a session flap, which keeps its series).
    ///
    /// The delete path queues this after the session's own `PeerDown`,
    /// so the per-peer teardown above (zeroed gauges, cleared maps) has
    /// already run when this arrives; re-running it here is a cheap
    /// no-op safety net for a peer that was deleted while never
    /// established. Afterwards, remove the deleted peer's metric label
    /// sets entirely — gauges frozen at their last value would
    /// otherwise keep advertising a peer that no longer exists — unless a
    /// newer identity now uses the label ([`PeerId::supersede`]).
    ///
    /// Deletion is a config decision, not a session event, so it runs the
    /// teardown unconditionally — the session-identity gate in
    /// `handle_peer_down` does not apply.
    pub(super) fn handle_peer_deleted(
        &mut self,
        peer: PeerId,
        label: Option<Arc<str>>,
        keep_series: bool,
    ) {
        let pace = self.can_detach_reset_input(peer);
        self.peer_down_teardown_inner(peer, pace);
        if pace {
            self.source_departure
                .as_mut()
                .expect("detached deletion")
                .after = Some(AfterDeparture::Deleted { label, keep_series });
        } else {
            self.finish_peer_deleted(peer, label, keep_series);
        }
    }

    fn finish_peer_deleted(&mut self, peer: PeerId, label: Option<Arc<str>>, keep_series: bool) {
        self.forget_idle_outbound_credit();
        // An interface-only neighbor's retired endpoint keeps its handle
        // (`keep_series`): a rebind to a new endpoint forgets the carry,
        // and a return to the same endpoint is the same speaker's. A
        // superseded handle is released next and returns to nobody.
        if !keep_series || peer.is_superseded() {
            self.forget_helper_stale_exempt(peer);
        }
        self.eor_grace_peer_deleted(peer, keep_series);
        self.eor_source_deleted(peer, keep_series);
        self.pending_peer_export_context.remove_peer(peer);
        self.pending_peer_withheld_families.remove_peer(peer);
        self.pending_peer_rs_control.remove_peer(peer);
        self.pending_peer_export_encoders.remove_peer(peer);
        self.pending_peer_export_counters.remove_peer(peer);
        self.pending_peer_gr_context.remove_peer(peer);
        self.pending_peer_source_context.remove_peer(peer);
        self.pending_peer_bmp_in_post_context.remove_peer(peer);
        self.bmp_in_post_peers.remove(&peer);
        self.pending_peer_policy_context.remove_peer(peer);
        // Deletion also removes the peer from the startup selection-deferral
        // roster: no future session can satisfy its waiters, and leaving them
        // in a blocking state would freeze the family until timer expiry even
        // after every remaining waiter satisfies. Runs after the teardown so
        // any resulting release recomputes against the cleared Adj-RIB-In.
        let transitions = self
            .selection_deferral
            .as_mut()
            .map_or_else(Vec::new, |selection| {
                selection.peer_deleted(peer, keep_series && !peer.is_superseded(), &self.metrics)
            });
        self.apply_selection_deferral_transitions(transitions, "peer deleted from configuration");
        // Only the families the RIB writes: the peer manager reaped the rest
        // when it deleted the neighbor, and a neighbor re-added at the
        // address may already emit them. A superseded handle keeps the
        // label's series, but while no successor reaches the RIB the RIB's
        // ones are only this handle's.
        if !keep_series || (peer.is_superseded() && self.label_successor(peer).is_none()) {
            self.metrics.reap_rib_peer_series(
                &label.map_or_else(|| peer.label(), |label| label.to_string()),
            );
        }
        self.peer_metric_series.remove(&peer);
    }

    /// The tracked peer that now publishes under `peer`'s label, once a newer
    /// identity superseded it ([`PeerId::supersede`]): a tearing-down handle
    /// leaves the label's gauges at that peer's values instead of zero.
    // Scans every tracked peer, but only for a superseded handle
    // (a replaced retained speaker or a re-add racing its predecessor's
    // cleanup); a label index if those ever become frequent.
    fn label_successor(&self, peer: PeerId) -> Option<PeerId> {
        if !peer.is_superseded() {
            return None;
        }
        let label = peer.label();
        // A successor that entered GR before its first UPDATE holds only
        // retention, no Adj-RIB-In or live session.
        let retention = self.gr_retention_peers();
        self.live_sessions
            .keys()
            .chain(self.ribs.keys())
            .chain(retention.iter())
            .copied()
            .find(|&other| other != peer && other.label() == label && !other.is_superseded())
    }

    /// Whether `peer` holds Graceful Restart or LLGR retention, whose gauges
    /// it publishes itself.
    pub(super) fn in_graceful_restart(&self, peer: PeerId) -> bool {
        self.gr_peers.contains_key(&peer)
            || self.llgr_peers.contains_key(&peer)
            || !self.llgr_stale_deadlines.for_peer(peer).is_empty()
    }

    /// End `peer`'s Graceful Restart gauges, unless a successor holds the
    /// label: the teardown publishes the successor's instead.
    fn clear_gr_gauges(&self, peer: PeerId, successor: Option<PeerId>) {
        if successor.is_some() {
            return;
        }
        let peer_label = peer.label();
        self.metrics.set_gr_active(&peer_label, false);
        self.metrics.set_gr_stale_routes(&peer_label, 0);
    }

    /// Move a live neighbor to a new endpoint. Whatever its previous
    /// endpoint's sessions left in the RIB (routes retained for Graceful
    /// Restart or LLGR, registrations) is torn down first, as a session down
    /// before the new endpoint's session comes up: a retained route keeps
    /// resolving to the endpoint it was learned on until it is gone, and the
    /// handle resolves to the new endpoint only afterwards.
    pub(super) fn handle_rebind_peer(&mut self, peer: PeerId, endpoint: crate::PeerEndpoint) {
        let Some(previous) = peer.endpoint().filter(|_| peer.is_live()) else {
            debug!(%peer, "ignoring a rebind for a deleted neighbor's handle");
            return;
        };
        if previous == endpoint {
            return;
        }
        info!(
            %peer,
            previous = %previous,
            next = %endpoint,
            "neighbor endpoint changed: purging state retained from the previous endpoint"
        );
        // Idempotent, and it covers every family's retained routes.
        let pace = self.can_detach_reset_input(peer);
        self.peer_down_teardown_inner(peer, pace);
        if pace {
            self.source_departure
                .as_mut()
                .expect("detached rebind")
                .after = Some(AfterDeparture::Rebind(endpoint));
        } else {
            self.finish_rebind_peer(peer, endpoint);
        }
    }

    fn finish_rebind_peer(&mut self, peer: PeerId, endpoint: crate::PeerEndpoint) {
        self.forget_helper_stale_exempt(peer);
        // The label may follow the endpoint: the next `PeerUp` binds again.
        self.peer_metric_series.remove(&peer);
        // Live: checked above, and only this actor releases handles.
        let _ = peer.rebind(endpoint);
    }

    /// RFC 4724 §4.2: a peer with which we exchanged Graceful Restart
    /// capabilities keeps our routes stale after a clean session end and
    /// drops them only at our End-of-RIB. Mark the peer for its next
    /// session's End-of-RIB, and record the exempt keys the ending session
    /// may hold, so the next session can withdraw deleted ones while a
    /// selection hold defers that End-of-RIB. The RIB does not see how the
    /// session ended, so a NOTIFICATION end counts too.
    fn carry_helper_stale_exempt(&mut self, peer: PeerId, session_id: u64) {
        let queued = self.hold_exempt_withdrawn.remove(&peer).unwrap_or_default();
        let helper = self
            .live_sessions
            .get(&peer)
            .and_then(|sessions| {
                sessions
                    .iter()
                    .find(|record| record.session_id == session_id)
            })
            .and_then(|record| record.gr_context.as_ref())
            .is_some_and(|context| context.peer_gr_helper);
        if helper {
            self.peer_may_hold_stale.insert(peer);
        } else {
            self.peer_may_hold_stale.remove(&peer);
            self.retire_helper_set(queued);
            return;
        }
        // Carry while our next End-of-RIB toward the peer may be held: by a
        // selection hold, armed now or later, by its replay grace window, or
        // by the wait for returning route sources.
        if !self.helper_stale_may_hold(peer) {
            self.retire_helper_set(queued);
            return;
        }
        self.with_peer_teardown_readiness(|manager| {
            manager.carry_helper_stale_exempt_owned(peer, queued);
        });
    }

    /// The exempt rows the session holds or may still hold: its table's,
    /// then those withdrawn or replaced (`queued`), whose changes may not
    /// have reached the peer. At the limit the table's go first: a queued
    /// one may be long gone from the peer. The flush withdraws none whose
    /// key still has a desired row, so an over-carried key never removes a
    /// row the helper rightly keeps.
    fn carry_helper_stale_exempt_owned(
        &mut self,
        peer: PeerId,
        mut queued: std::collections::BTreeSet<ExemptKey>,
    ) {
        let readiness = self.replacement_readiness.clone();
        let checkpoint = || {
            super::replacement_readiness_checkpoint_at(&readiness, "helper_stale_carry", false);
        };
        // Every client with a session has its own record, a grouped one too. It
        // names the exempt rows that this client was sent. The group's table
        // also names those that a control community hides from it.
        let own_record = self.adj_ribs_out.get(&peer);
        // Every provenance entry is visited, ordinary ones included.
        let exempt = own_record
            .into_iter()
            .flat_map(crate::adj_rib_out::AdjRibOut::local_export_sources)
            .inspect(|_| checkpoint())
            .filter(|(_, source)| source.deferral_exempt)
            .map(|(key, _)| *key);
        let mut live = std::collections::BTreeSet::new();
        insert_bounded(&mut live, exempt, &mut || {});
        for route in own_record
            .into_iter()
            .flat_map(crate::adj_rib_out::AdjRibOut::iter_flowspec)
        {
            checkpoint();
            if route.peer == LOCAL_PEER {
                insert_bounded(&mut live, [route.selection_key()], &mut || {});
            } else if !queued.is_empty() || self.helper_stale_exempt.contains_key(&peer) {
                // The helper may have read the learned rule, or still hold
                // the injection. Protect the former only while it survives.
                let key = ExemptKey::from(route.selection_key());
                if queued.remove(&key) {
                    queued.insert(key.with_replacement(true));
                } else if let Some(earlier) = self.helper_stale_exempt.get_mut(&peer)
                    && earlier.keys.remove(&key)
                {
                    earlier.keys.insert(key.with_replacement(true));
                }
            }
        }
        let Some(ended) = self.outbound_peers.get(&peer).map(mpsc::Sender::downgrade) else {
            self.retire_helper_set(live);
            self.retire_helper_set(queued);
            return;
        };
        // An earlier session's carry also moves to this session when it
        // advertised no exempt route, so its end does not spend the carry.
        if !live.is_empty() || !queued.is_empty() || self.helper_stale_exempt.contains_key(&peer) {
            let carried =
                self.helper_stale_exempt
                    .entry(peer)
                    .or_insert_with(|| super::HelperStaleExempt {
                        ended: ended.clone(),
                        keys: std::collections::BTreeSet::new(),
                        after: None,
                        settled: false,
                        release_changed: [false; 2],
                        orf_blocked: Vec::new(),
                        gate_blocked: Vec::new(),
                    });
            carried.ended = ended;
            carried.after = None;
            carried.settled = false;
            carried.orf_blocked.clear();
            carried.gate_blocked.clear();
            // The last session's disposition supersedes any earlier one.
            // A match consumes one slot even across repeated flaps.
            for key in live.into_iter().chain(queued) {
                checkpoint();
                if let ExemptKey::FlowSpec(_, _, replaced) = &key {
                    carried
                        .keys
                        .remove(&key.clone().with_replacement(!replaced));
                }
                if carried.keys.len() < super::HELPER_STALE_EXEMPT_LIMIT {
                    carried.keys.insert(key);
                }
            }
        }
    }

    /// Keep an exempt key withdrawn or replaced, up to the limit,
    /// checkpointing under the caller's `stage`.
    pub(super) fn record_hold_exempt_withdrawn(
        &mut self,
        peer: PeerId,
        keys: impl IntoIterator<Item = impl Into<ExemptKey>>,
        stage: &'static str,
    ) {
        if self.replacement_summary_groups.is_none() {
            let readiness = &self.replacement_readiness;
            let ledger = self.hold_exempt_withdrawn.entry(peer).or_default();
            insert_bounded(ledger, keys, &mut || {
                super::replacement_readiness_checkpoint_at(readiness, stage, false);
            });
            if ledger.is_empty() {
                self.hold_exempt_withdrawn.remove(&peer);
            }
            return;
        }
        let mut ledger = self.hold_exempt_withdrawn.remove(&peer).unwrap_or_default();
        insert_bounded(&mut ledger, keys, &mut || {
            self.replacement_checkpoint_at(stage, false);
        });
        if !ledger.is_empty() {
            self.hold_exempt_withdrawn.insert(peer, ledger);
        }
    }

    /// A released handle names no neighbor: what its last session may hold
    /// of ours is forgotten with it. A deletion has done so already unless
    /// it kept the series for a neighbor living on under another handle.
    pub(super) fn handle_release_peer(&mut self, peer: PeerId) {
        self.forget_helper_stale_exempt(peer);
        self.retention_owner.remove(&peer);
        self.forget_stale_suppliers(peer);
        self.llgr_expired_before_sync.remove(&peer);
        self.superseded_session.remove(&peer);
        if !peer.release() {
            debug!(%peer, "release of a handle that was not live");
        }
    }

    /// A deleted or rebound neighbor's next session is a different peer's.
    fn forget_helper_stale_exempt(&mut self, peer: PeerId) {
        self.peer_may_hold_stale.remove(&peer);
        if let Some(carried) = self.helper_stale_exempt.remove(&peer) {
            self.retire_helper_set(carried.keys);
        }
        self.retire_peer_hold_ledger(peer);
    }

    fn retire_peer_hold_ledger(&mut self, peer: PeerId) {
        if let Some(ledger) = self.hold_exempt_withdrawn.remove(&peer) {
            self.retire_helper_set(ledger);
        }
    }

    /// Whether the prefix still has a candidate route this peer could be
    /// sent, selected or held back by the hold. A GR helper's stale row
    /// there may be the right one, so the flush leaves it for our
    /// End-of-RIB. The peer's own routes never count: split horizon never
    /// sends a route back to its source.
    fn desires_unicast_prefix(&self, peer: PeerId, prefix: Prefix) -> bool {
        // Selection can freeze a pre-hold winner in the Loc-RIB even
        // after its source has withdrawn the last candidate.
        self.unicast_prefix_peers.peers(&prefix).any(|source| {
            source != peer
                && self
                    .ribs
                    .get(&source)
                    .is_some_and(|rib| rib.iter_prefix(&prefix).next().is_some())
        })
    }

    /// Whether this peer can withdraw `family`'s carried keys now: no ORF
    /// gate still holds its initial table.
    fn helper_stale_family_flushable(&self, peer: PeerId, family: (Afi, Safi)) -> bool {
        !self
            .peer_orf_pending
            .get(&peer)
            .is_some_and(|gated| gated.contains(&family))
    }

    /// Current writer admission, not desired export. An unknown key stays
    /// in the helper carry: neither retirement nor withdrawal is justified.
    fn advertises_unicast_key(&self, peer: PeerId, prefix: Prefix, path_id: u32) -> Option<bool> {
        if self.held_admission_proof_refused(peer) {
            return self.refusal_unicast_key_admitted(peer, prefix, path_id);
        }
        Some(match self.grouped_member_of(peer) {
            Some(gid) => self.pending_group_admitted.get(&peer).map_or_else(
                || {
                    self.group_ribs.get(&gid).is_some_and(|group| {
                        self.grouped_member_unicast_entry(group, peer, &prefix, path_id)
                            .is_some()
                    })
                },
                |admitted| admitted.contains(&ExactExportKey::Unicast(prefix, path_id)),
            ),
            None => self
                .adj_ribs_out
                .get(&peer)
                .is_some_and(|rib| rib.get(&prefix, path_id).is_some()),
        })
    }

    /// [`Self::advertises_unicast_key`] for either kind of exempt row.
    fn advertises_exempt_row(&self, peer: PeerId, row: &ExemptKey) -> Option<bool> {
        match row {
            ExemptKey::Unicast(prefix, path_id) => {
                self.advertises_unicast_key(peer, *prefix, *path_id)
            }
            ExemptKey::FlowSpec(..) => Some(
                self.adj_ribs_out
                    .get(&peer)
                    .zip(row.flowspec())
                    .is_some_and(|(out, key)| out.get_flowspec(&key).is_some()),
            ),
        }
    }

    /// A row whose prefix or rule this peer still gets waits for it. A
    /// learned rule counts only if the old session advertised it and it
    /// remains selected: a received candidate waiting for release never
    /// protects a rule that was withdrawn outright. Neither does a rule
    /// that this peer may not have.
    fn desires_exempt_row(&self, peer: PeerId, row: &ExemptKey) -> bool {
        match row {
            ExemptKey::Unicast(prefix, _) => self.desires_unicast_prefix(peer, *prefix),
            ExemptKey::FlowSpec(_, _, replaced) => row.flowspec().is_some_and(|key| {
                let learned = replaced.then(|| self.loc_rib.get_flowspec(&key)).flatten();
                self.ribs
                    .get(&LOCAL_PEER)
                    .and_then(|rib| {
                        rib.get_flowspec(&FlowSpecRouteKey {
                            afi: key.afi,
                            rd: key.rd,
                            rule: key.rule,
                            path_id: 0,
                        })
                    })
                    .or(learned)
                    .is_some_and(|rule| self.explain_flowspec_export(peer, rule).is_ok())
            }),
        }
    }

    /// A local deletion (including expiry) or the loss of a selected
    /// replacement can unblock a settled carry.
    pub(super) fn recheck_helper_stale_flowspec(&mut self, changed: &HashSet<FlowSpecKey>) {
        let checkpoint =
            || super::replacement_readiness_checkpoint(&self.replacement_readiness, false);
        for carried in self.helper_stale_exempt.values_mut() {
            checkpoint();
            if !carried.settled || !matches!(carried.keys.last(), Some(ExemptKey::FlowSpec(..))) {
                continue;
            }
            // A large departure need not copy its rules for a small carry.
            let touched = if carried.keys.len() <= changed.len() {
                carried
                    .keys
                    .iter()
                    .rev()
                    .inspect(|_| checkpoint())
                    .map_while(|row| row.flowspec().map(|key| (row, key)))
                    .any(|(row, key)| carried.scanned(row) && changed.contains(&key))
            } else {
                changed.iter().any(|key| {
                    checkpoint();
                    let row = ExemptKey::from(key.clone());
                    [row.clone(), row.with_replacement(true)]
                        .iter()
                        .any(|row| carried.scanned(row) && carried.keys.contains(row))
                })
            };
            if touched {
                carried.settled = false;
            }
        }
    }

    /// Send a GR helper's stale-exempt withdrawals as an ordinary private
    /// envelope, chunked like a pass. Returns `false` when a full writer or
    /// spent credit refused it; it never marks the peer dirty. A closed
    /// channel counts as sent: the session is ending.
    fn send_helper_stale_withdrawals(&mut self, peer: PeerId, update: OutboundRouteUpdate) -> bool {
        let sender = self.outbound_peers[&peer].clone();
        let admitted = self
            .admit_ordinary_credit(peer, || true)
            .and_then(|credit| match sender.try_reserve() {
                Ok(permit) => Ok(Some((permit, credit))),
                Err(TrySendError::Full(())) => {
                    Err(super::distribution::OutboundCommitFailure::WriterUnavailable)
                }
                Err(TrySendError::Closed(())) => Ok(None),
            });
        match admitted {
            Ok(Some((permit, Some(credit)))) => {
                super::distribution::enqueue_charged_outbound_update(
                    &sender,
                    permit,
                    update,
                    &credit,
                    self.private_families(peer),
                );
                true
            }
            Ok(Some((permit, None))) => {
                permit.send(update);
                true
            }
            Ok(None) => true,
            Err(failure) => {
                if failure == super::outbound_credit::CREDIT_REFUSAL {
                    let _ = self.outbound_commit_failed(peer, failure);
                }
                false
            }
        }
    }

    /// The scan has already limited the page to one envelope. Only retire
    /// its keys on admission; a refusal leaves them for the next tick.
    fn send_helper_stale_page(
        &mut self,
        peer: PeerId,
        snapshot: &Arc<dyn crate::update::ExactExportSnapshot>,
        rows: std::collections::BTreeMap<ExemptKey, Vec<ExemptKey>>,
        done: &mut Vec<ExemptKey>,
    ) -> bool {
        if rows.is_empty() {
            return true;
        }
        debug_assert!(rows.len() <= crate::outbound_credit::CHUNK_ROWS);
        let mut update = OutboundRouteUpdate {
            exact_export_snapshot: Some(Arc::clone(snapshot)),
            ..OutboundRouteUpdate::default()
        };
        for row in rows.keys() {
            match row {
                ExemptKey::Unicast(prefix, path_id) => update.withdraw.push((*prefix, *path_id)),
                ExemptKey::FlowSpec(..) => update.flowspec_withdraw.extend(row.flowspec()),
            }
        }
        if !self.send_helper_stale_withdrawals(peer, update) {
            return false;
        }
        // A flap can lose even an admitted page. Keep its keys for the next carry.
        let start = done.len();
        done.extend(rows.into_values().flatten());
        self.record_hold_exempt_withdrawn(
            peer,
            done[start..]
                .iter()
                .cloned()
                .map(|key| key.with_replacement(false)),
            "helper_stale_ledger",
        );
        true
    }

    /// Credit preflight for a helper flush toward `peer`: spent ordinary
    /// credit would refuse the withdrawals, so count the refusal, walk
    /// nothing and keep the whole set, re-checked once credit is back,
    /// without marking the peer dirty. While closing, withdrawals need
    /// capacity alone.
    fn helper_stale_flush_refused(&mut self, peer: PeerId, changed: &HashSet<Prefix>) -> bool {
        if self.outbound_credit_exhausted(peer) {
            self.refuse_outbound_for_credit(peer);
        } else if !self.outbound_channel_full(peer) || self.outbound_channel_gone(peer) {
            return false;
        }
        self.flush_departure_helper_stale(peer, changed);
        true
    }

    /// Record one receiver's changed carry in a single-family release batch.
    /// A large Add-Path carry is probed by prefix and rechecked on the helper
    /// retry lane when the family seals.
    pub(super) fn note_release_helper_stale_change(
        &mut self,
        peer: PeerId,
        changed: &HashSet<Prefix>,
    ) {
        if let Some(carried) = self.helper_stale_exempt.get_mut(&peer)
            && let Some(prefix) = changed.iter().next()
        {
            let family = usize::from(matches!(prefix, Prefix::V6(_)));
            if !carried.release_changed[family] && touches_changed(&carried.keys, changed, |_| true)
            {
                carried.release_changed[family] = true;
            }
        }
    }

    /// Withdraw the carried stale exempt keys a caught-up session does not
    /// advertise while our End-of-RIB for their family is held. Its live
    /// exempt rows are already on the wire, so no prefix loses its last
    /// exempt row early; a key the peer no longer holds makes the withdrawal
    /// a no-op. End-of-RIB is never brought forward; once it is sent it
    /// purges whatever stale rows remain.
    pub(super) fn flush_helper_stale_exempt(&mut self, changed: &HashSet<Prefix>) {
        self.flush_helper_stale_exempt_to(changed, None);
    }

    /// [`Self::flush_helper_stale_exempt`] for the receivers of a pass
    /// restricted to `targets`: any other receiver's carry waits for the pass
    /// that brings it the change.
    pub(super) fn flush_helper_stale_exempt_to(
        &mut self,
        changed: &HashSet<Prefix>,
        targets: Option<&HashSet<PeerId>>,
    ) {
        if self.helper_stale_exempt.is_empty() {
            self.helper_retry_after = None;
            return;
        }
        self.retire_helper_stale_exempt();
        let mut ready = self.helper_stale_exempt_ready(changed);
        if let Some(targets) = targets {
            ready.retain(|peer| targets.contains(peer));
        }
        if let Some(last) = self.helper_retry_after {
            let start = ready.partition_point(|&peer| peer <= last);
            ready.rotate_left(start);
            if targets.is_none() && self.helper_rows_left != Some(0) {
                self.helper_retry_after = None;
            }
        }
        self.flush_ready_helper_stale_exempt(&ready, changed);
    }

    /// Leave the carry for the helper retry. Looking up a changed prefix
    /// never enumerates the other paths that an Add-Path session retained.
    pub(super) fn flush_departure_helper_stale(&mut self, peer: PeerId, changed: &HashSet<Prefix>) {
        if let Some(carried) = self.helper_stale_exempt.get_mut(&peer)
            && carried.settled
            && carried.passed_change(changed)
        {
            carried.settled = false;
        }
    }

    /// A selection marker feed changes only this receiver's admission state.
    /// Its resync can unblock stale withdrawals before the release continues.
    pub(super) fn flush_peer_helper_stale_exempt(&mut self, peer: PeerId) {
        if !self.helper_stale_exempt.is_empty() && self.helper_stale_flush_candidate(peer) {
            self.flush_ready_helper_stale_exempt(&[peer], &HashSet::new());
        }
    }

    fn helper_withdrawal_mode(
        &self,
        peer: PeerId,
        family: (Afi, Safi),
        snapshot: &dyn crate::update::ExactExportSnapshot,
    ) -> HelperWithdrawal {
        if self.helper_stale_family_retired(peer, family) {
            return HelperWithdrawal::Retire;
        }
        // PeerUp lists Add-Path limits for announcements only. Withholding
        // IPv6 for lack of a next hop does not change MP_UNREACH encoding.
        if let Some((_, reason)) = self
            .registered_withheld_families(peer)
            .iter()
            .find(|(withheld, _)| *withheld == family)
        {
            // Scoped IPv4 without Extended Next Hop has no withdrawal
            // encoding. Keep the key until another session or its marker.
            if *reason == crate::ExactExportErrorCode::Ipv4RequiresExtendedNextHop {
                return HelperWithdrawal::WaitForReconnect;
            }
            return HelperWithdrawal::Send {
                add_path: snapshot.withheld_family_add_path(family),
            };
        }
        HelperWithdrawal::Send {
            add_path: self
                .peer_add_path_send_families
                .get(&peer)
                .is_some_and(|families| families.contains(&family)),
        }
    }

    fn flush_ready_helper_stale_exempt(&mut self, peers: &[PeerId], changed: &HashSet<Prefix>) {
        let mut left = self
            .helper_rows_left
            .unwrap_or(crate::outbound_credit::CHUNK_ROWS);
        for &peer in peers {
            // Even after the page fills, a changed prefix must invalidate
            // any settled proof that the remainder of this pass skips.
            if left == 0 || self.source_departure.is_some() {
                if changed.is_empty() {
                    break;
                }
                self.flush_departure_helper_stale(peer, changed);
                continue;
            }
            if self.helper_stale_flush_refused(peer, changed) {
                continue;
            }
            let carried = &self.helper_stale_exempt[&peer];
            let mut rescan = self.helper_stale_needs_rescan(peer, carried);
            let mut candidates = Vec::new();
            if !rescan {
                candidates = changed_keys(&carried.keys, changed, left + 1);
                // A wide delta (including many paths at one prefix) uses
                // the same ordered walk rather than saving a change list.
                rescan = candidates.len() > left;
            }
            let first = rescan && carried.after.is_none();
            let mut after = None;
            if rescan {
                use std::ops::Bound::{Excluded, Unbounded};
                candidates.clear();
                let start = carried.after.as_ref().map_or(Unbounded, Excluded);
                candidates.extend(carried.keys.range((start, Unbounded)).take(left).cloned());
                if candidates.last() != carried.keys.last() {
                    after = candidates.last().cloned();
                }
            }
            if candidates.is_empty() {
                continue;
            }
            let invalidated =
                !first && rescan && (!carried.settled || carried.passed_change(changed));
            left -= candidates.len();
            if left == 0 {
                self.helper_retry_after = Some(peer);
            }
            self.flush_helper_page(peer, candidates, first, after, invalidated);
        }
        if self.helper_rows_left.is_some() {
            self.helper_rows_left = Some(left);
        }
    }

    fn flush_helper_page(
        &mut self,
        peer: PeerId,
        candidates: Vec<ExemptKey>,
        first: bool,
        after: Option<ExemptKey>,
        invalidated: bool,
    ) {
        self.note_outbound_staging(peer);
        let carried = &self.helper_stale_exempt[&peer];
        let (mut orf_blocked, mut gate_blocked) = if first {
            (Vec::new(), Vec::new())
        } else {
            (carried.orf_blocked.clone(), carried.gate_blocked.clone())
        };
        let snapshot = self.peer_export_encoders[&peer].snapshot();
        // Each wire row with the carried keys it withdraws: without
        // Add-Path, every path of a prefix is its one row.
        let mut withdraw = std::collections::BTreeMap::<ExemptKey, Vec<ExemptKey>>::new();
        let mut done = Vec::new();
        let mut retired = Vec::new();
        let mut refreshed = Vec::new();
        let mut modes = Vec::new();
        for key in candidates {
            self.replacement_checkpoint_at("helper_stale_exempt", false);
            let family = key.family();
            let mode = if let Some(&(_, mode)) = modes.iter().find(|(seen, _)| *seen == family) {
                mode
            } else {
                let mode = self.helper_withdrawal_mode(peer, family, snapshot.as_ref());
                modes.push((family, mode));
                mode
            };
            let row = match (mode, &key) {
                (HelperWithdrawal::Retire, _) => {
                    // Our End-of-RIB went out, but a queued one can be lost
                    // with this session. Keep the key for the next helper
                    // session while a hold can still withhold that marker.
                    if self.helper_stale_family_may_hold(peer, family) {
                        retired.push(key.clone().with_replacement(false));
                    }
                    done.push(key);
                    continue;
                }
                (HelperWithdrawal::WaitForReconnect, _) => continue,
                (HelperWithdrawal::Send { add_path: false }, ExemptKey::Unicast(prefix, _)) => {
                    ExemptKey::Unicast(*prefix, 0)
                }
                _ => key.clone(),
            };
            let Some(advertised) = self.advertises_exempt_row(peer, &row) else {
                continue;
            };
            if advertised {
                // Admission can itself be lost in another flap.
                refreshed.push(key.clone().with_replacement(false));
                done.push(key);
            } else if !self.eor_withheld(peer, family) {
                // Only the selection, RTC, grace and route-source holds
                // withhold the marker. An End-of-RIB owed behind an ORF table, a
                // resync or a refused send is neither withheld nor
                // sent: its keys wait here, and
                // `helper_stale_needs_rescan` re-walks them once a
                // hold covers the family or it retires.
                if !gate_blocked.contains(&family) {
                    gate_blocked.push(family);
                }
            } else if !self.helper_stale_family_flushable(peer, family) {
                if !orf_blocked.contains(&family) {
                    orf_blocked.push(family);
                }
            } else if !self.desires_exempt_row(peer, &row) {
                withdraw.entry(row).or_default().push(key);
            }
        }
        if !refreshed.is_empty() {
            self.record_hold_exempt_withdrawn(peer, refreshed, "helper_stale_ledger");
        }
        if !retired.is_empty() {
            self.record_hold_exempt_withdrawn(peer, retired, "helper_stale_ledger");
        }
        let refused = !self.send_helper_stale_page(peer, &snapshot, withdraw, &mut done);
        let carried = self
            .helper_stale_exempt
            .get_mut(&peer)
            .expect("scanned carry");
        for key in &done {
            carried.keys.remove(key);
        }
        if carried.keys.is_empty() {
            self.helper_stale_exempt.remove(&peer);
        } else if refused {
            carried.settled = false;
        } else {
            carried.after = after;
            carried.settled = !invalidated;
            if first {
                carried.release_changed = [false; 2];
            }
            carried.orf_blocked = orf_blocked;
            carried.gate_blocked = gate_blocked;
        }
    }

    /// The carried sets this flush can run. A settled set relies on each
    /// flush seeing its changed prefixes, so one it cannot run (its session
    /// is not caught up, or has no encoder yet) whose prefixes changed is
    /// re-walked once it runs.
    fn helper_stale_exempt_ready(&mut self, changed: &HashSet<Prefix>) -> Vec<PeerId> {
        let mut ready = Vec::new();
        let mut skipped_touched = Vec::new();
        for (&peer, carried) in &self.helper_stale_exempt {
            if self.helper_stale_flush_candidate(peer) {
                ready.push(peer);
            } else if carried.settled && carried.passed_change(changed) {
                skipped_touched.push(peer);
            }
        }
        for peer in skipped_touched {
            if let Some(carried) = self.helper_stale_exempt.get_mut(&peer) {
                carried.settled = false;
            }
        }
        ready
    }

    fn helper_stale_flush_candidate(&self, peer: PeerId) -> bool {
        #[cfg(test)]
        super::slice_timing::checkpoint(Some("helper_stale_candidate"));
        self.helper_stale_exempt_runnable(peer)
    }

    /// Whether our End-of-RIB toward `peer` may still be held for some
    /// family: a selection gate is unreleased, a replay grace window covers
    /// the peer, a route source is awaited, or `FlowSpec` validation or a
    /// condition can hold it. None of them, and no carry or ledger is kept
    /// for it.
    pub(super) fn helper_stale_may_hold(&self, peer: PeerId) -> bool {
        self.selection_deferral
            .as_ref()
            .is_some_and(super::selection_deferral::SelectionDeferral::may_hold)
            || [Afi::Ipv4, Afi::Ipv6]
                .into_iter()
                .any(|afi| self.release_marker_pending(peer, (afi, Safi::Unicast)))
            || self.eor_grace_covers(peer, None)
            || self.eor_sources_awaited(None)
            || self.flowspec_validation_window_open()
            || self.conditions_may_hold(peer, super::eor_hold::UNICAST[0])
    }

    /// [`Self::helper_stale_may_hold`] for any peer of a shared group. Peers
    /// with conditions are never in one.
    pub(super) fn helper_stale_may_hold_any(&self) -> bool {
        self.restart_work_open() || self.flowspec_validation_window_open()
    }

    /// Whether a planned restart is still at work, whoever is connected.
    pub(super) fn restart_work_open(&self) -> bool {
        self.selection_deferral
            .as_ref()
            .is_some_and(super::selection_deferral::SelectionDeferral::may_hold)
            || self.release_markers_active()
            || self.eor_grace_open()
            || self.eor_sources_awaited(None)
    }

    /// [`Self::helper_stale_may_hold`] for one family.
    fn helper_stale_family_may_hold(&self, peer: PeerId, family: (Afi, Safi)) -> bool {
        self.selection_deferral
            .as_ref()
            .is_some_and(|selection| selection.may_hold_family(family))
            || self.release_marker_pending(peer, family)
            || self.eor_grace_covers(peer, Some(family))
            || self.eor_sources_awaited(Some(family))
            || self.conditions_may_hold(peer, family)
            || self
                .flowspec_validation_unicast_family(family)
                .is_some_and(|unicast| {
                    self.flowspec_validation_window_open()
                        || self
                            .selection_deferral
                            .as_ref()
                            .is_some_and(|selection| selection.may_hold_family(unicast))
                })
    }

    /// A hold source went away (a selection family released, or a grace
    /// window ended or was removed): retire what it may have freed.
    pub(super) fn request_helper_stale_retire(&mut self) {
        self.helper_stale_hold_ends = self.helper_stale_hold_ends.saturating_add(1);
        self.retire_helper_stale_exempt();
    }

    /// A terminal unicast release or the last awaited route source can free
    /// unrelated carriers and ledgers. Page both owner indexes and their keys.
    pub(super) fn schedule_release_helper_retirement(&mut self) {
        if (!self.helper_stale_exempt.is_empty() || !self.hold_exempt_withdrawn.is_empty())
            && !self.release_markers_active()
            && !self
                .selection_deferral
                .as_ref()
                .is_some_and(super::selection_deferral::SelectionDeferral::may_hold)
        {
            // A second window can end behind either cursor. Revisit the
            // owners, but never replenish this turn's allowance.
            self.release_helper_retirement = Some(ReleaseHelperRetirement::Carries(None));
            self.with_peer_teardown_readiness(Self::advance_release_helper_retirement);
        }
    }

    pub(super) fn release_helper_retirement_pending(&self) -> bool {
        self.release_helper_retirement.is_some() || !self.helper_retired.is_empty()
    }

    /// Free a record its owner left behind: now what this turn's allowance
    /// still covers, the rest in the retirement lane.
    pub(super) fn retire_helper_set(&mut self, mut keys: std::collections::BTreeSet<ExemptKey>) {
        let mut budget = self
            .helper_rows_left
            .unwrap_or(crate::outbound_credit::CHUNK_ROWS);
        if !retire_helper_keys(&mut keys, &mut budget) {
            self.helper_retired.push(keys);
        }
        if self.helper_rows_left.is_some() {
            self.helper_rows_left = Some(budget);
        }
    }

    /// Whether a returned helper's record waits for a recheck it can take.
    pub(super) fn helper_recheck_due(&self) -> bool {
        self.helper_stale_exempt.iter().any(|(&peer, carried)| {
            self.replacement_checkpoint(false);
            self.helper_stale_needs_rescan(peer, carried) && self.helper_stale_exempt_runnable(peer)
        })
    }

    /// The last page ran out before the rechecks did. The rotation cursor
    /// alone can outlive them: a page can end exactly at the last key.
    pub(super) fn helper_page_due(&self) -> bool {
        self.helper_retry_after.is_some() && self.helper_recheck_due()
    }

    pub(super) fn advance_release_helper_retirement(&mut self) {
        use std::ops::Bound::{Excluded, Unbounded};
        let mut budget = self
            .helper_rows_left
            .unwrap_or(crate::outbound_credit::CHUNK_ROWS);
        while budget > 0 {
            if let Some(keys) = self.helper_retired.last_mut() {
                if !retire_helper_keys(keys, &mut budget) {
                    break;
                }
                self.helper_retired.pop();
                continue;
            }
            budget -= 1; // the owner lookup, even when a grace window keeps it
            self.replacement_checkpoint_at("helper_stale_retire", false);
            match self.release_helper_retirement {
                Some(ReleaseHelperRetirement::Carries(after)) => {
                    let next = self
                        .helper_stale_exempt
                        .range((after.map_or(Unbounded, Excluded), Unbounded))
                        .next()
                        .map(|(&peer, _)| peer);
                    let Some(peer) = next else {
                        self.release_helper_retirement =
                            Some(ReleaseHelperRetirement::Ledgers(None));
                        continue;
                    };
                    if !self.helper_stale_may_hold(peer) {
                        let carried = self
                            .helper_stale_exempt
                            .get_mut(&peer)
                            .expect("owner found above");
                        if !retire_helper_keys(&mut carried.keys, &mut budget) {
                            break;
                        }
                        self.helper_stale_exempt.remove(&peer);
                        self.replacement_checkpoint_at("helper_stale_retire", false);
                    }
                    self.release_helper_retirement =
                        Some(ReleaseHelperRetirement::Carries(Some(peer)));
                }
                Some(ReleaseHelperRetirement::Ledgers(after)) => {
                    let next = self
                        .hold_exempt_withdrawn
                        .range((after.map_or(Unbounded, Excluded), Unbounded))
                        .next()
                        .map(|(&peer, _)| peer);
                    let Some(peer) = next else {
                        self.release_helper_retirement = None;
                        break;
                    };
                    if !self.helper_stale_may_hold(peer) {
                        let ledger = self
                            .hold_exempt_withdrawn
                            .get_mut(&peer)
                            .expect("owner found above");
                        if !retire_helper_keys(ledger, &mut budget) {
                            break;
                        }
                        self.hold_exempt_withdrawn.remove(&peer);
                        self.replacement_checkpoint_at("helper_stale_retire", false);
                    }
                    self.release_helper_retirement =
                        Some(ReleaseHelperRetirement::Ledgers(Some(peer)));
                }
                None => break,
            }
        }
        if self.helper_rows_left.is_some() {
            self.helper_rows_left = Some(budget);
        }
    }

    /// A batch of grace windows or a selection transition ended. The
    /// existing release lane owns any remainder, even for a dormant gate.
    pub(super) fn retire_helper_stale_exempt(&mut self) {
        if std::mem::take(&mut self.helper_stale_hold_ends) != 0 {
            self.schedule_release_helper_retirement();
        }
    }

    /// A later session than the carry's is registered.
    fn helper_stale_session_replaced(&self, peer: PeerId) -> bool {
        self.outbound_peers.get(&peer).is_some_and(|current| {
            self.helper_stale_exempt.get(&peer).is_some_and(|carried| {
                !carried
                    .ended
                    .upgrade()
                    .is_some_and(|ended| ended.same_channel(current))
            })
        })
    }

    /// [`Self::helper_stale_session_replaced`], and the later session is
    /// clean and past its initial registration.
    fn helper_stale_exempt_current(&self, peer: PeerId) -> bool {
        self.helper_stale_session_replaced(peer)
            && !self.dirty_peers.contains(&peer)
            && !self.pending_initial_registrations.contains(&peer)
    }

    /// The later session did not negotiate `family`, so the helper drops its
    /// stale rows itself (RFC 4724 §4.2). A negotiated family this session
    /// withholds from export keeps its keys even if it cannot withdraw them.
    fn helper_stale_family_absent(&self, peer: PeerId, family: (Afi, Safi)) -> bool {
        self.helper_stale_session_replaced(peer)
            && self
                .peer_sendable_families
                .get(&peer)
                .is_some_and(|sendable| !sendable.contains(&family))
            && !self
                .registered_withheld_families(peer)
                .iter()
                .any(|(withheld, _)| *withheld == family)
    }

    /// A settled set must be walked again: an ORF gate one of its keys
    /// waited on has opened, or a family whose gate could still arm has
    /// armed or no longer needs its keys.
    pub(super) fn helper_stale_needs_rescan(
        &self,
        peer: PeerId,
        carried: &super::HelperStaleExempt,
    ) -> bool {
        carried.after.is_some() || !carried.settled
            || (carried.release_changed[0] && !self.unicast_release_in_progress(Afi::Ipv4))
            || (carried.release_changed[1] && !self.unicast_release_in_progress(Afi::Ipv6))
            || carried.orf_blocked.iter().any(|family| {
                !self
                    .peer_orf_pending
                    .get(&peer)
                    .is_some_and(|gated| gated.contains(family))
            })
            || carried.gate_blocked.iter().any(|&family| {
                self.eor_withheld(peer, family) || self.helper_stale_family_retired(peer, family)
            })
            // A family whose End-of-RIB went out retires its keys, waiting
            // ones included.
            || carried_families(&carried.keys)
                .any(|family| self.helper_stale_family_retired(peer, family))
    }

    /// No held End-of-RIB can need `family`'s carried keys at `peer` any
    /// more: no selection gate, grace window or awaited route source can
    /// hold it, the current session did not negotiate the family, or it is
    /// not held and the current session has sent it, which purges the rows
    /// the helper kept.
    fn helper_stale_family_retired(&self, peer: PeerId, family: (Afi, Safi)) -> bool {
        !self.helper_stale_family_may_hold(peer, family)
            || self.helper_stale_family_absent(peer, family)
            || (!self.eor_withheld(peer, family)
                && self.helper_stale_exempt_current(peer)
                && !self
                    .peer_orf_pending
                    .get(&peer)
                    .is_some_and(|gated| gated.contains(&family))
                && !self.eor.owes(peer, family))
    }

    /// A later session is registered and has sent every row the hold lets
    /// it send, its live exempt rows included, so it can take the
    /// withdrawals now. A dirty session that is partially caught up has done
    /// so; an ORF-gated one has not sent its initial table yet. A session
    /// without an exact export encoder fails closed: no withdrawal can carry
    /// its export snapshot, so it never runs (and never arms the timer).
    pub(super) fn helper_stale_exempt_runnable(&self, peer: PeerId) -> bool {
        if self.release_helper_retirement_pending() && !self.helper_stale_may_hold(peer) {
            return false;
        }
        if !self.peer_export_encoders.contains_key(&peer) {
            return false;
        }
        self.helper_stale_session_replaced(peer)
            && (!self.dirty_peers.contains(&peer) || self.selection_partial_caught_up(peer))
            && !self.pending_initial_registrations.contains(&peer)
            && self.helper_stale_exempt.get(&peer).is_some_and(|carried| {
                carried_families(&carried.keys)
                    .any(|family| self.helper_stale_family_flushable(peer, family))
            })
    }

    /// Clear the per-session outbound state shared by the `PeerDown` and
    /// graceful-restart teardown paths. Keeping ONE list prevents the two
    /// cleanup sites from drifting — the GR path historically missed maps
    /// added later (the ORF filter/gate leak). Peer-identity maps
    /// (`peer_asn`/`peer_group`/`peer_bgp_id`) and the retained route-source
    /// classification (`peer_is_rr_client`) stay out: GR keeps them for stale
    /// routes and the returning peer; terminal `PeerDown` removes them.
    pub(super) fn clear_outbound_peer_state(&mut self, peer: PeerId) {
        let mut private = super::private_departure::PrivateTables::default();
        self.clear_outbound_peer_state_inner(peer, Some(&mut private), true);
        // GR retains the source's input; only its output is being retired.
        self.attach_private_departure(peer, private, false);
    }

    #[expect(
        clippy::too_many_lines,
        reason = "outbound teardown keeps per-registration cleanup and detached table retirement in their existing ownership order"
    )]
    fn clear_outbound_peer_state_inner(
        &mut self,
        peer: PeerId,
        mut private: Option<&mut super::private_departure::PrivateTables>,
        detach_client: bool,
    ) {
        self.abort_initial_member_replay(peer);
        self.forget_peer_frozen_group_locals(peer);
        // A superseded handle's outbound series under the shared label are
        // its successor's: Adj-RIB-Out sizes, prefix capacity, update group
        // and refresh state are left as the successor last published them.
        let keeps_label = self.label_successor(peer).is_none();
        self.invalidate_evpn_feed_completion(peer);
        self.retire_evpn_recovery(peer);
        // A still-live writer with a parked proof keeps its family obligations,
        // but a new or genuinely ended session cannot inherit them.
        if let Some(id) = self.outbound_session_ids.get(&peer).copied()
            && let Some(record) = self.newest_live_session_mut(peer, id)
            && record.suspended_policy_duties.is_none()
        {
            record.held_policy_page = [None; 2];
        }
        let was_registered = self.outbound_peers.remove(&peer).is_some();
        // Ordinary and GR session ends can detach the registered receiver.
        // A replacement or failover installs another writer in this turn.
        let client = detach_client && was_registered;
        self.outbound_session_ids.remove(&peer);
        self.untrack_release_peer(peer);
        // Owed keys belong to the ended session; a new one's initial table
        // owns its state.
        self.drop_peer_owing(peer);
        self.pending_inbound_refresh.remove(&peer);
        if self.pending_inbound_refresh.is_empty() {
            self.pending_inbound_refresh_cursor = None;
        }
        // INFO, not debug: an outbound deregistration is the event that
        // historically wedged a still-Established session's advertisement
        // path (stale collision-loser `PeerDown` after the winner's
        // `PeerUp` — now discarded upstream by the session-identity gate
        // in `handle_peer_down`), so it stays visible at default log
        // level for attribution.
        info!(%peer, was_registered, "peer outbound registration cleared");
        self.metrics.set_rib_outbound_registered_peers(
            i64::try_from(self.outbound_peers.len()).unwrap_or(i64::MAX),
        );
        // Any family's removed committed rows end an advertised-view walk.
        if let Some(mut rib) = self.adj_ribs_out.remove(&peer) {
            if !rib.is_empty_all_families() {
                self.advance_advertised_pages();
            }
            if let Some(tables) = private.as_deref_mut() {
                tables.add_outbound(rib);
            } else {
                #[cfg(feature = "bench-internals")]
                let retirement = super::bench_support::retirement_begin(|| {
                    (
                        rib.len()
                            + rib.vpn_len()
                            + rib.evpn_len()
                            + rib.flowspec_len()
                            + rib.bgpls_len()
                            + rib.labeled_len()
                            + rib.rtc_len(),
                        0,
                    )
                });
                // No policy transition is pending: ingest owner (with the
                // executor handoff).
                self.with_ingest_readiness(|manager| {
                    #[cfg(test)]
                    let observer = manager.replacement_readiness_test_hook.clone();
                    #[cfg(test)]
                    if let Some(observer) = &observer {
                        observer("peer_adj_out_retirement_before");
                    }
                    rib.retire_with(&mut crate::adj_rib_out::ClassifiedCheckpoint(|progress| {
                        super::replacement_readiness_cleanup_checkpoint(
                            &manager.replacement_readiness,
                            "peer_adj_out_retirement",
                            progress,
                        );
                    }));
                    drop(rib);
                    #[cfg(feature = "bench-internals")]
                    super::bench_support::retirement_end(2, retirement);
                    #[cfg(test)]
                    if let Some(observer) = &observer {
                        observer("peer_adj_out_retirement_after");
                    }
                    manager.replacement_checkpoint(true);
                });
            }
        }
        // The gauge reports the size of the table removed on the line
        // above, so it is zeroed here rather than at the `PeerDown` call
        // site: the graceful-restart down path empties the same table and
        // must not leave the series advertising prefixes for an
        // Adj-RIB-Out that no longer exists. RFC 4724 retention is an
        // Adj-RIB-*In* property — `bgp_rib_prefixes`, `bgp_gr_active_peers`
        // and `bgp_gr_stale_routes` carry the "expected back" signal for
        // the hold window; this series carries what we would actually
        // re-advertise, which is nothing until the peer returns.
        let peer_label = peer.label();
        if keeps_label {
            for &(family, _, _) in rustbgpd_wire::CONFIGURED_FAMILIES {
                self.metrics
                    .set_adj_rib_out_prefixes(&peer_label, family, 0);
            }
        }
        // Outbound prefix admission is per-registration (ADR-0113): the
        // admitted set and its blocking latch describe what the departing
        // session was advertising. A reconnect starts empty and admits its
        // initial feed up to the cap, so stale accounting can neither
        // consume a new generation's capacity nor clear its episode.
        self.outbound_prefix_limits.remove(&peer);
        self.outbound_limit_control.reap_peer(peer);
        if keeps_label {
            self.metrics.reap_outbound_prefix_capacity(&peer_label);
        }
        self.export_chains.remove(&peer);
        if self.peer_sendable_families.remove(&peer).is_some() {
            self.outbound_roster_generation = self.outbound_roster_generation.wrapping_add(1);
        }
        self.peer_advertised_llgr_families.remove(&peer);
        self.peer_is_ebgp.remove(&peer);
        self.peer_local_roles.remove(&peer);
        self.peer_export_encoders.remove(&peer);
        self.clear_group_rejections(peer);
        if let Some(keys) = self.peer_unexportable.remove(&peer) {
            if let Some(tables) = private.as_deref_mut().filter(|_| client) {
                tables.add_rejections(peer, keys);
            } else if self.unicast_release.rejections.len() != 0 {
                for key in &keys {
                    self.unicast_release.rejections.record(peer, key, false);
                }
            }
        }
        // RFC 9234 denies every OTC route toward a provider, peer or route
        // server, so these hold an entry per blocked prefix: up to a full
        // table learned from another provider. Both paged retirement and
        // the synchronous handoff to a replacement writer serve readiness.
        let otc_blocked = self.peer_otc_blocked.remove(&peer);
        let pending_otc_blocked = self.pending_otc_blocked.remove(&peer);
        if let Some(tables) = private.as_deref_mut().filter(|_| client) {
            tables.add_otc(otc_blocked, pending_otc_blocked);
        } else if otc_blocked.is_some() || pending_otc_blocked.is_some() {
            self.with_ingest_readiness(|manager| {
                let mut checkpoint = || {
                    super::counted_checkpoint(
                        &manager.replacement_readiness,
                        super::OTC_BLOCKED_RELEASE,
                        false,
                    );
                };
                if let Some(mut blocked) = otc_blocked {
                    while blocked.pop_last().is_some() {
                        checkpoint();
                    }
                }
                if let Some(mut pending) = pending_otc_blocked {
                    crate::adj_rib_out::release_hash_map(&mut pending, &mut checkpoint);
                }
            });
        }
        // A route denied to the ended session can leave before the next one.
        // Its denial would then stay for good, hide the next one, and refuse
        // every clean policy move of the peer's group. The record can also still
        // lack what the last reload changed.
        if let Some(tables) = private.as_deref_mut() {
            if let Some(history) = self.policy_filtered_routes.remove(&peer) {
                tables.add_denials(history);
            }
        } else {
            self.clear_policy_filtered_routes_for_peer(peer);
        }
        self.unbind_orr_vantage(peer);
        self.peer_add_path_send_limits.remove(&peer);
        self.peer_add_path_send_families.remove(&peer);
        self.peer_per_client_best.remove(&peer);
        self.peer_interpret_rfc1997.remove(&peer);
        self.peer_rs_control.remove(&peer);
        // ORF state is per-session (RFC 5291): a surviving §6 gate can never
        // be lifted by a reconnecting session that didn't negotiate ORF
        // (suppressing the family's flood indefinitely), and a surviving
        // filter keeps constraining churn the new session never asked to
        // filter. `handle_peer_up` re-arms the gate from the new session's
        // `negotiated_orf_recv`.
        self.peer_orf_filters.remove(&peer);
        self.peer_orf_pending.remove(&peer);
        // Slow-peer isolation is per-session too (LAN-470): the flag is
        // a property of the departed session's wedged writer, and the
        // transport's detector starts fresh on the replacement session.
        self.cancel_slow_handoff(peer);
        self.slow_isolated_peers.remove(&peer);
        // RT-Constrain membership is per-session too (RFC 4684 filters
        // derive from the session's Adj-RIB-In): `handle_peer_up` re-creates
        // it when the new session negotiates the family — empty-strict
        // normally, or re-derived from the GR-preserved (stale) RTC routes
        // on a graceful-restart re-establish. Routed through the single
        // Φ-write function (design risk 1); no corrective emit — the
        // registration is being torn down.
        self.set_rt_membership(peer, None);
        // The owed End-of-RIB markers are per-session too, with the ORF
        // table and RFC 4684 §6 holds they carry: a new session re-derives
        // them on `PeerUp`.
        self.selection_deferred_refresh.retain(|_, peers| {
            peers.remove(&peer);
            !peers.is_empty()
        });
        self.forget_eor(peer);
        self.orf_eor_hold.remove(&peer);
        self.orf_eor_cap_passed.remove(&peer);
        self.dirty_peers.remove(&peer);
        self.dirty_since.remove(&peer);
        self.held_policy_since.remove(&peer);
        // A forced resync is owed to the session whose channel it could not
        // reach; the next registration's initial table already sends it all.
        self.force_outbound_peers.remove(&peer);
        // Purge the peer's queued route batches. This upholds the
        // "peer rib must exist before chunk processing" expectation in
        // the distribution chunk handlers: `enqueue_routes_received`
        // creates the Adj-RIB-In if absent, and the only removal path
        // (`clear_peer_adj_rib_in`) is followed by this purge in every
        // caller, so a queued chunk can never outlive its rib.
        self.pending_route_batches.retain(|prb| prb.peer() != peer);
        // Drop the RIB's reference to the session's export-policy totals
        // alongside the rest of the per-peer state, so the map stays bounded
        // as peers come and go. The totals themselves belong to the neighbor
        // and survive the session; the next registration brings the handle
        // back.
        self.export_policy_counters.remove(&peer);
        if let Some(mut baseline) = self.pending_regroup_baseline.remove(&peer) {
            if let Some(tables) = private.as_deref_mut() {
                tables.add_baseline(baseline);
            } else {
                #[cfg(feature = "bench-internals")]
                let retirement = super::bench_support::retirement_begin(|| {
                    (baseline.unicast.len() + baseline.vpn.len(), 0)
                });
                // No policy transition is pending: ingest owner (with the
                // executor handoff).
                self.with_ingest_readiness(|manager| {
                    #[cfg(test)]
                    let observer = manager.replacement_readiness_test_hook.clone();
                    #[cfg(test)]
                    if let Some(observer) = &observer {
                        observer("peer_regroup_retirement_before");
                    }
                    baseline.retire_with(&mut crate::adj_rib_out::ClassifiedCheckpoint(
                        |progress| {
                            super::replacement_readiness_cleanup_checkpoint(
                                &manager.replacement_readiness,
                                "peer_regroup_retirement",
                                progress,
                            );
                        },
                    ));
                    drop(baseline);
                    #[cfg(feature = "bench-internals")]
                    super::bench_support::retirement_end(3, retirement);
                    #[cfg(test)]
                    if let Some(observer) = &observer {
                        observer("peer_regroup_retirement_after");
                    }
                    manager.replacement_checkpoint(true);
                });
            }
        }
        self.pending_extra_withdraws.remove(&peer);
        // The last member's leave retires the group table, so it takes the
        // readiness lane (with the executor handoff).
        self.with_ingest_readiness(|manager| {
            manager.release_group_admitted_keys(peer);
            manager.remove_update_group_member(peer, private.filter(|_| client));
        });
        if keeps_label {
            self.metrics.remove_peer_update_group(&peer_label);
        }
        self.retire_peer_hold_ledger(peer);
        // The extra-withdraw drop above mutates residue even for a peer
        // whose membership removal doesn't touch a group.
        self.refresh_group_residue_gauge();
        // Zero the per-family refresh gauges while `refresh_in_progress`
        // still lists the families; the map-driven clear below drops them.
        if keeps_label {
            self.clear_peer_refresh_metrics(peer);
        }
        self.clear_peer_refresh_state(peer);
    }

    #[expect(
        clippy::too_many_lines,
        reason = "PeerUp keeps connection ownership transfer in one pass"
    )]
    pub(super) fn handle_peer_up(&mut self, peer: PeerId, registration: PeerUpRegistration) {
        let PeerUpRegistration {
            session_id,
            supersedes,
            peer_asn,
            peer_router_id,
            outbound_tx,
            export_policy,
            sendable_families,
            is_ebgp,
            route_reflector_client,
            sole_neighbor,
            orr_vantage,
            per_client_best,
            interpret_rfc1997,
            add_path_send_families,
            negotiated_orf_recv,
            negotiated_llgr_families,
        } = registration;
        // After `CloseOutbound` a session registers as if it had already
        // ended; its own end follows.
        let outbound_tx = self.outbound_closed.clone().unwrap_or(outbound_tx);
        // A retired session cannot come up again: the peer manager ended
        // its task before starting the replacement that named it.
        if session_id != 0 && self.superseded_session.get(&peer) == Some(&session_id) {
            info!(
                %peer,
                stale_session_id = session_id,
                "discarding a peer up from a session its replacement superseded"
            );
            self.drop_staged_session_context(peer, session_id);
            return;
        }
        self.bmp_in_post_peers.remove(&peer);
        self.bind_peer_series(peer);
        let supersedes = supersedes
            .map(std::num::NonZeroU64::get)
            .filter(|&old| old != session_id);
        self.retire_replaced_policy_slot(peer, session_id, supersedes);
        // Two live sessions for one peer address can overlap during the
        // RFC 4271 §6.8 collision window. A `PeerUp` that finds a
        // still-registered sender is a NEW session taking over from a
        // session that was never torn down here: treat it as a session
        // reset — clear the predecessor's Adj-RIB-In/Out and outbound
        // state before re-registering so nothing from the superseded
        // session lingers. The superseded session stays in
        // `live_sessions`: it may well still be Established (which of the
        // two collision sessions survives is decided by BGP-ID
        // comparison, not event order), so its record is kept for a
        // possible registration failover; its own `PeerDown`, whenever it
        // lands, prunes it (and is otherwise discarded as stale). GR/LLGR
        // retention is the exception to the reset. A named, still-registered
        // session that this one supersedes has ended, but its end may still
        // be queued behind this `PeerUp` and will be discarded, so the
        // consecutive-restart mark is applied here: routes already GR-stale
        // are deleted unless their family has a Long-Lived Stale Time, its
        // routes become stale, and this session's End-of-RIB or
        // the stale timer removes what it does not re-announce. Only an
        // unnamed collision during retention leaves the routes untouched.
        // Before teardown can forget the old sender, distinguish a new
        // writer from a same-channel PeerUp (including legacy ID zero).
        let fresh_zero_receipt = self.selection_deferred_any()
            && !self
                .outbound_peers
                .get(&peer)
                .is_some_and(|old| old.same_channel(&outbound_tx))
            && !self.live_sessions.get(&peer).is_some_and(|sessions| {
                sessions
                    .iter()
                    .any(|record| record.outbound_tx.same_channel(&outbound_tx))
            });
        let mut register_after_departure = false;
        if self.outbound_peers.contains_key(&peer)
            || self.pending_initial_registrations.contains(&peer)
        {
            let mut private = None;
            if let Some(previous_session_id) = self.outbound_session_ids.get(&peer).copied()
                && let Some(selection) = self.selection_deferral.as_mut()
            {
                selection.session_down(peer, previous_session_id, &self.metrics);
            }
            let retires_registered =
                supersedes.is_some() && supersedes == self.current_session_id(peer);
            if retires_registered {
                info!(
                    %peer,
                    session_id,
                    "peer up replaced the retired session it supersedes — \
                     resetting that session's state"
                );
            } else {
                warn!(
                    %peer,
                    session_id,
                    "peer up replaced a still-registered outbound sender — concurrent \
                     sessions for this peer (collision window); resetting the prior \
                     session's state and keeping it live for failover; its PeerDown \
                     will be matched by session id"
                );
            }
            self.metrics
                .record_rib_outbound_registration_replaced(&peer.label());
            // The replaced session may have ended cleanly at a GR helper; its
            // own teardown arrives later and is discarded as superseded. It
            // may still wait in `pending_initial_registrations`, before any
            // outbound session id is installed.
            if let Some(previous_session_id) = self.current_session_id(peer) {
                self.carry_helper_stale_exempt(peer, previous_session_id);
            }
            let mut retired_context = self
                .live_sessions
                .get(&peer)
                .filter(|_| retires_registered)
                .and_then(|sessions| {
                    sessions
                        .iter()
                        .find(|record| Some(record.session_id) == supersedes)
                })
                .and_then(|record| record.gr_context.clone());
            // The decision its own end applies, which may arrive later and
            // be discarded. With nothing to retain that end is a `PeerDown`.
            let phases = retired_context.as_mut().map(|context| {
                self.reset_retention_phases(
                    peer,
                    context.peer_restart_time,
                    (context.peer_gr_families.iter())
                        .map(|f| (f.afi, f.safi))
                        .collect(),
                    &mut context.peer_llgr_families,
                    context.local_llgr_stale_time,
                )
            });
            // Without a staged OPEN the waiters themselves are the fallback
            // retention list. The same original deadline applies.
            if retires_registered
                && phases.is_none()
                && let Some(expired) = self.llgr_expired_before_sync.remove(&peer)
                && let Some(awaiting) = self.gr_peers.get_mut(&peer)
            {
                awaiting.retain(|family| !expired.contains(family));
                if awaiting.is_empty() && !self.llgr_peers.contains_key(&peer) {
                    self.abort_retention(peer, self.label_successor(peer));
                }
            }
            if phases
                .as_ref()
                .is_some_and(|(gr, llgr_only)| gr.is_empty() && llgr_only.is_empty())
            {
                self.abort_retention(peer, self.label_successor(peer));
            }
            if !self.in_graceful_restart(peer) {
                private = self.clear_replaced_input(peer);
            } else if retires_registered {
                // RFC 4724 §4.2 consecutive restart; the mark keeps
                // LLGR-stale routes, and GR-stale ones of families with LLGR
                // (RFC 9494 §4.2). Deduplicated: a family marked twice would
                // be deleted.
                // The retired session's OPEN decides what is retained, as at
                // its own end: a family it completed is absent from the EoR
                // waiters, and one it no longer retains can still be there.
                let stale_routes_time = self
                    .gr_stale_timers
                    .get(&peer)
                    .map(|timer| timer.seconds)
                    .or_else(|| {
                        self.llgr_peer_config
                            .get(&peer)
                            .map(|config| config.stale_routes_time)
                    })
                    .unwrap_or(360);
                let (gr, llgr_only, llgr_config) =
                    if let (Some(context), Some((gr, llgr_only))) = (retired_context, phases) {
                        let config = super::helpers::LlgrPeerConfig {
                            peer_llgr_capable: !context.peer_llgr_families.is_empty(),
                            peer_llgr_families: context.peer_llgr_families,
                            local_llgr_stale_time: context.local_llgr_stale_time,
                            stale_routes_time,
                        };
                        (gr, llgr_only, config)
                    } else {
                        // Without a staged OPEN, keep what is still retained.
                        let mut gr: HashSet<(Afi, Safi)> =
                            self.gr_peers.get(&peer).cloned().unwrap_or_default();
                        gr.extend(self.llgr_peers.get(&peer).into_iter().flatten());
                        gr.extend(
                            self.llgr_stale_deadlines
                                .for_peer(peer)
                                .iter()
                                .map(|&((_, afi, safi), _)| (afi, safi)),
                        );
                        let config = self.llgr_peer_config.get(&peer).cloned().unwrap_or(
                            super::helpers::LlgrPeerConfig {
                                peer_llgr_capable: false,
                                peer_llgr_families: Vec::new(),
                                local_llgr_stale_time: 0,
                                stale_routes_time,
                            },
                        );
                        (gr.into_iter().collect(), Vec::new(), config)
                    };
                let retained: Vec<(Afi, Safi)> = gr.iter().chain(&llgr_only).copied().collect();
                let inherit =
                    supersedes.and_then(|retired| self.record_retiring_supplier(peer, retired));
                // The registration that follows needs the finished tables.
                let refused = self
                    .needs_paged_retention(peer)
                    .then_some(PacedFallbackCause::IneligibleShape);
                // PeerUp carries no terminal cause. N alone cannot establish a graceful end.
                let keep_gr_stale = llgr_config.kept_across_restarts(&retained);
                let original_rows = self.with_selection_readiness(|manager| {
                    manager.mark_gr_retention_with_readiness(
                        peer,
                        &retained,
                        &llgr_only,
                        &keep_gr_stale,
                        inherit,
                        false,
                    )
                });
                self.settle_ended_session_retention(
                    peer,
                    gr,
                    &llgr_only,
                    llgr_config,
                    stale_routes_time,
                );
                self.prune_stale_suppliers(peer);
                self.finish_unpaged_retention(peer, refused, original_rows);
            }
            // Transport recreates the outbound channel whenever a session
            // ends, so one connection never registers twice.
            debug_assert!(
                self.outbound_session_ids.get(&peer) != Some(&session_id)
                    || !self
                        .outbound_peers
                        .get(&peer)
                        .is_some_and(|previous| previous.same_channel(&outbound_tx)),
                "same-channel PeerUp replay for {peer} session {session_id}"
            );
            self.park_displaced_policy_writer(peer, session_id, supersedes, &outbound_tx);
            if let Some(previous) = self.live_sessions.get_mut(&peer).and_then(|s| s.last_mut())
                && previous.session_id != session_id
                && Some(previous.session_id) != supersedes
                && !previous.negotiated_orf_recv.is_empty()
                && !previous.outbound_tx.is_closed()
            {
                // The initial dump restores the view. Keep a requested refresh
                // response with its connection until a sender can answer it.
                let pending = self.pending_refresh.remove(&peer);
                for &family in &previous.negotiated_orf_recv {
                    if self
                        .selection_deferred_refresh
                        .get(&family)
                        .is_some_and(|peers| peers.contains(&peer))
                        || pending
                            .as_ref()
                            .is_some_and(|families| families.contains(&family))
                    {
                        previous.registration_orf_refresh[usize::from(family.0 == Afi::Ipv6)] =
                            true;
                    }
                }
                previous.suspended_orf = Some(Box::new(super::SuspendedOrf {
                    filters: self.peer_orf_filters.remove(&peer),
                    gated: self.peer_orf_pending.remove(&peer),
                    eor_deadline: self.orf_eor_hold.remove(&peer),
                    eor_cap_passed: self.orf_eor_cap_passed.remove(&peer),
                }));
            }
            register_after_departure =
                self.clear_replaced_output(peer, private, AfterDeparture::Replacement);
        }
        // The session this one names is already retired by the peer
        // manager, unlike a collision's other side: drop its record now, so
        // this session's own end is never failed over to it. Any other
        // live session (an unresolved collision candidate) stays. What the
        // retired session still delivers is discarded: its messages by the
        // session-identity gate, its end as a late one.
        if let Some(retired) = supersedes {
            self.drop_staged_session_context(peer, retired);
            if let Some(sessions) = self.live_sessions.get_mut(&peer) {
                sessions.retain(|record| record.session_id != retired);
            }
            self.superseded_session.insert(peer, retired);
        }

        let local_role = self
            .pending_peer_export_context
            .remove(&(peer, session_id))
            .flatten();
        let rs_control_asn = self
            .pending_peer_rs_control
            .remove(&(peer, session_id))
            .flatten();
        let exact_export_encoder = self
            .pending_peer_export_encoders
            .remove(&(peer, session_id));
        let export_policy_counters = self
            .pending_peer_export_counters
            .remove(&(peer, session_id))
            .unwrap_or_default();

        let previous_session = self.live_sessions.get(&peer).and_then(|sessions| {
            sessions
                .iter()
                .find(|record| record.session_id == session_id)
        });
        let source_context = self
            .pending_peer_source_context
            .remove(&(peer, session_id))
            .or_else(|| previous_session.and_then(|record| record.source_context.clone()));
        let route_server_client = source_context
            .as_ref()
            .is_some_and(|context| context.route_server_client);
        // Interned once per registration, so event and disposition reads
        // never touch the global context table.
        let peer_scope = source_context
            .as_ref()
            .and_then(|context| context.peer_interface.as_deref())
            .map_or(crate::route::AspaContextId::DEFAULT, |interface| {
                crate::route::AspaContextId::intern_scoped(
                    rustbgpd_wire::AspaValidationContext::default(),
                    Some(interface),
                )
            });
        let record = LiveSessionRecord {
            session_id,
            export_refusals: previous_session
                .filter(|record| record.outbound_tx.same_channel(&outbound_tx))
                .map_or_else(Vec::new, |record| record.export_refusals.clone()),
            registration_wait_since: None,
            registration_policy_fallback: false,
            registration_overflows: 0,
            source_context,
            bmp_in_post_context: self
                .pending_peer_bmp_in_post_context
                .remove(&(peer, session_id)),
            peer_scope,
            peer_group: self
                .pending_peer_policy_context
                .remove(&(peer, session_id))
                .or_else(|| previous_session.map(|record| record.peer_group.clone()))
                .flatten(),
            outbound_tx,
            peer_asn,
            peer_router_id,
            // Resolve the embedding fallback once. Later accepted `None`
            // policies must remain permit-all when this record is promoted.
            export_policy: export_policy.or_else(|| self.export_chains.global().cloned()),
            withheld_families: self
                .pending_peer_withheld_families
                .remove(&(peer, session_id))
                .unwrap_or_default()
                .into_iter()
                .filter(|(family, _)| !sendable_families.contains(family))
                .collect(),
            sendable_families,
            is_ebgp,
            route_reflector_client,
            sole_neighbor,
            local_role,
            orr_vantage,
            per_client_best,
            interpret_rfc1997: Rfc1997Export::new(interpret_rfc1997, route_server_client),
            rs_control_asn,
            add_path_send_families: add_path_send_families.iter().map(|(f, _)| *f).collect(),
            add_path_send_limits: add_path_send_families.into_iter().collect(),
            negotiated_orf_recv,
            suspended_orf: None,
            registration_orf_refresh: [false; 2],
            negotiated_llgr_families,
            orf_warn_counts: std::collections::HashMap::new(),
            gr_context: self.pending_peer_gr_context.remove(&(peer, session_id)),
            exact_export_encoder,
            evpn_end_of_rib: false,
            evpn_recovery_reset: None,
            evpn_recovery_reset_receipt: None,
            evpn_recovery_reset_retry_reported: false,
            evpn_feed_completion: None,
            evpn_admitted_count: 0,
            group_recovery_fallback: None,
            selection_initial_pending: false,
            release_missing_admitted: [false; 2],
            held_policy_page: [None; 2],
            held_policy_resync_due: false,
            suspended_policy_duties: None,
            selection_partial_pending: [false; 4],
            selection_initial_admitted: [0; 8],
            selection_partial_caught_up: false,
            selection_initial_admitted_valid: fresh_zero_receipt,
            export_policy_counters,
        };
        self.drop_evpn_feed_receipts(peer, Some(session_id));
        let sessions = self.live_sessions.entry(peer).or_default();
        // Same id = the same session re-announcing itself (legacy id-0
        // emitters collapse every session to one id): replace in place so
        // the map never holds two records for one session.
        sessions.retain(|s| s.session_id != session_id);
        sessions.push(record);
        if sessions.len() > MAX_LIVE_SESSIONS_PER_PEER {
            let dropped = sessions.remove(0);
            self.evpn_feed_receipt_count -= usize::from(dropped.evpn_feed_completion.is_some());
            warn!(
                %peer,
                dropped_session_id = dropped.session_id,
                "live-session bound exceeded — dropping the oldest record; its \
                 eventual PeerDown will be discarded as stale"
            );
        }

        self.fib_restart_session(peer, Some(session_id));
        self.start_registration_wait(peer);
        if !register_after_departure {
            self.register_peer_up(peer);
        }
    }

    /// Register the newest session once the routes that its OPEN ends are gone.
    fn register_peer_up(&mut self, peer: PeerId) {
        if !self.page_routes_open_ends(peer) {
            self.register_active_session(peer, ActiveSessionRegistration::PeerUp);
        }
    }

    /// Remove in pages the stale routes that the new session's OPEN ends (see
    /// `register_active_session`): the whole table like that of a departed
    /// source, or one unicast family after the other like at its End-of-RIB.
    /// The session's updates and its end wait for the last page, which comes
    /// back here. Returns false if nothing is left or the registration removes
    /// it in its turn.
    fn page_routes_open_ends(&mut self, peer: PeerId) -> bool {
        let Some((rib, context)) = self.ribs.get(&peer).zip(
            (self.live_sessions.get(&peer))
                .and_then(|sessions| sessions.last())
                .and_then(|record| record.gr_context.as_ref()),
        ) else {
            return false;
        };
        #[cfg(test)]
        if self.full_restart_entry {
            return false;
        }
        if !self.needs_paged_departure(rib) {
            return false;
        }
        let mut ended = 0;
        let mut unicast = None;
        for (family, counts) in rib.stale_route_counts() {
            let gr = counts.stale != 0 && !context.keeps_gr_stale(family);
            let llgr = counts.llgr_stale != 0 && !context.keeps_llgr_stale(family);
            ended += u64::from(gr) * counts.stale + u64::from(llgr) * counts.llgr_stale;
            if (gr || llgr) && family.1 == Safi::Unicast {
                // A clear bit also ends a deadline that no route has. Left to
                // the registration, that would walk all export refusals.
                let llgr = llgr || !context.keeps_llgr_stale(family);
                unicast = Some(EndOfRibSweep {
                    family,
                    gr,
                    llgr,
                    expiry: false,
                });
            }
        }
        if ended == 0 {
            return false;
        }
        let stored: usize = rib.family_table_lengths().into_iter().sum();
        if usize::try_from(ended) == Ok(stored)
            && !self.preserves_a_phase(peer, context)
            && self.can_detach_reset_input(peer)
        {
            info!(%peer, routes = ended, "peer did not preserve any retained family — removing its stale routes");
            self.abort_retention(peer, self.label_successor(peer));
            let private = (self.clear_replaced_input(peer)).expect("can detach");
            self.attach_private_departure(peer, private, true);
            self.source_departure
                .as_mut()
                .expect("detached reset input")
                .after = Some(AfterDeparture::Replacement);
            return true;
        }
        let refusal = self.retained_input_refusal(rib);
        let (Some(sweep), None) = (unicast, refusal) else {
            let cause = refusal.unwrap_or(PacedFallbackCause::IneligibleShape);
            self.note_paced_fallback(PacedJob::SourceDeparture, cause, peer);
            return false;
        };
        let EndOfRibSweep {
            family, gr, llgr, ..
        } = sweep;
        info!(%peer, ?family, gr, llgr, "peer did not preserve a retained family — removing its stale routes");
        self.stamp_received_write(peer);
        self.start_paged_end_of_rib(peer, sweep);
        self.source_departure
            .as_mut()
            .expect("paged stale routes")
            .after = Some(AfterDeparture::EndedByOpen(sweep));
        true
    }

    /// Whether the OPEN of `context` keeps the wait or the original LLST of a
    /// family, even one without routes.
    fn preserves_a_phase(&self, peer: PeerId, context: &PeerSelectionDeferralContext) -> bool {
        let gr = self.gr_peers.get(&peer).into_iter().flatten();
        let llgr = self.llgr_peers.get(&peer).into_iter().flatten().copied();
        let deadlines = self.llgr_stale_deadlines.for_peer(peer);
        gr.copied().any(|family| context.keeps_gr_stale(family))
            || llgr
                .chain(deadlines.iter().map(|&((_, afi, safi), _)| (afi, safi)))
                .any(|family| context.keeps_llgr_stale(family))
    }

    /// The newest live session, when `session_id` names it.
    pub(super) fn newest_live_session_mut(
        &mut self,
        peer: PeerId,
        session_id: u64,
    ) -> Option<&mut LiveSessionRecord> {
        self.live_sessions
            .get_mut(&peer)
            .and_then(|sessions| sessions.last_mut())
            .filter(|record| record.session_id == session_id)
    }

    /// Start the wait when the successor owns the session, not after the
    /// predecessor's final withdrawal. A waiting survivor keeps its stamp.
    fn start_registration_wait(&mut self, peer: PeerId) {
        let now = tokio::time::Instant::now();
        self.live_sessions
            .get_mut(&peer)
            .and_then(|sessions| sessions.last_mut())
            .expect("registration starts with a live session")
            .registration_wait_since
            .get_or_insert(now);
        self.registration_wait_sample_at
            .get_or_insert(now + super::REGISTRATION_WAIT_SAMPLE_INTERVAL);
    }

    /// A retained iBGP source can change roles without changing a single
    /// winner. Restage its keys before a join can reuse the old verdicts:
    /// filtering the replay alone cannot recover a newly permitted route.
    fn restage_reflected_source(&mut self, source: PeerId) {
        if self
            .ribs
            .get(&source)
            .is_none_or(|rib| rib.family_table_lengths() == [0; 7])
        {
            return;
        }

        self.note_first_group_source_role();
        // Both flags are group keys: this covers whole groups. Select tables
        // independently of live receivers so a prepared destination cannot
        // later replay the old role, even if its last prospective member left.
        let targets: HashSet<_> = self
            .outbound_peers
            .keys()
            .inspect(|_| self.replacement_checkpoint(false))
            .copied()
            .filter(|peer| !self.peer_is_ebgp[peer] && !self.peer_is_rr_client[peer])
            .collect();
        let groups: HashSet<_> = self
            .group_ribs
            .iter()
            .inspect(|_| self.replacement_checkpoint(false))
            .filter_map(|(&gid, group)| (!group.is_ebgp && !group.is_rr_client).then_some(gid))
            .collect();
        if !targets.is_empty() || !groups.is_empty() {
            self.restage_export_groups_and_resync(targets, groups);
        }
    }

    /// Register the most recent live session (the last `live_sessions`
    /// entry) as the peer's active outbound registration and send it the
    /// initial table dump. Shared by `handle_peer_up` and collision failback;
    /// the caller has already cleared any prior registration's state and the
    /// registration origin controls only the startup selection-deferral
    /// classification.
    #[expect(
        clippy::too_many_lines,
        reason = "session classification (GR, LLGR, RTC, selection deferral) stays in one auditable pass"
    )]
    fn register_active_session(&mut self, peer: PeerId, registration: ActiveSessionRegistration) {
        let Some(record) = self
            .live_sessions
            .get_mut(&peer)
            .and_then(|sessions| sessions.last_mut())
        else {
            debug_assert!(false, "register_active_session with no live session");
            return;
        };
        let suspended_orf = record.suspended_orf.take();
        let session_id = record.session_id;
        let peer_asn = record.peer_asn;
        let bmp_in_post = record.bmp_in_post_context.clone();
        let peer_router_id = record.peer_router_id;
        let peer_group = record.peer_group.clone();
        let sendable_families = record.sendable_families.clone();
        let negotiated_orf_recv = record.negotiated_orf_recv.clone();
        let gr_context = record.gr_context.clone();
        // RFC 4724 §§3–4.2: our startup rosters cover the families we
        // advertise in GR. A helper owes us its whole negotiated table,
        // including families withheld from export to it. Its own GR tuples
        // govern stale retention below, not completion of that table.
        let eor_families = if gr_context.as_ref().is_some_and(|open| open.peer_gr_helper)
            && (self.eor_sources.is_some()
                || self
                    .selection_deferral
                    .as_ref()
                    .is_some_and(super::selection_deferral::SelectionDeferral::may_hold))
        {
            record
                .sendable_families
                .iter()
                .copied()
                .chain(record.withheld_families.iter().map(|&(family, _)| family))
                .collect()
        } else {
            HashSet::new()
        };
        let is_ebgp = record.is_ebgp;
        let route_reflector_client = record.route_reflector_client;
        let local_role = record.local_role;
        let per_client_best = record.per_client_best;
        let interpret_rfc1997 = record.interpret_rfc1997;
        // Before the initial export evaluation: this session's export
        // results count toward its neighbor's totals.
        self.export_policy_counters
            .insert(peer, record.export_policy_counters.clone());
        self.fib_restart_session(peer, Some(session_id));

        let asn_changed = self.peer_asn.insert(peer, peer_asn) != Some(peer_asn);
        // Install the active session's identity before deferred registration,
        // inherited outbound maxima, and the initial export evaluation. The
        // setter's conditional-policy reobservation sees the current ASN too.
        self.set_peer_group(peer, peer_group);
        if asn_changed {
            // ADR-0137: a `condition_policy` reads the source peer's ASN,
            // and GR-retained candidates outlive the session that set it.
            let _ = self.reobserve_conditional_advertisement_source(peer);
        }
        self.peer_bgp_id.insert(peer, peer_router_id);
        // Session-semantic flags install IMMEDIATELY, not with the deferred
        // outbound registration: inbound processing (RFC 9234 role checks,
        // RR reflection's source classification, community interpretation,
        // per-client-best candidate handling) consults them for routes that
        // can arrive before a deferred outbound registration completes
        // (LAN-475). Insert/remove for the optional knobs: a replacement
        // session that dropped one must not inherit it.
        self.peer_is_ebgp.insert(peer, is_ebgp);
        let previous_client = self.peer_is_rr_client.insert(peer, route_reflector_client);
        self.peer_local_roles.insert(peer, local_role);
        if per_client_best {
            self.peer_per_client_best.insert(peer);
        } else {
            self.peer_per_client_best.remove(&peer);
        }
        self.peer_interpret_rfc1997.insert(peer, interpret_rfc1997);

        if let Some(suspended) = suspended_orf {
            if let Some(filters) = suspended.filters {
                self.peer_orf_filters.insert(peer, filters);
            }
            if let Some(gated) = suspended.gated {
                self.peer_orf_pending.insert(peer, gated);
            }
            if suspended.eor_cap_passed
                || suspended
                    .eor_deadline
                    .is_some_and(|deadline| deadline <= tokio::time::Instant::now())
            {
                self.orf_eor_cap_passed.insert(peer);
            } else if let Some(deadline) = suspended.eor_deadline {
                self.orf_eor_hold.insert(peer, deadline);
            }
        } else if !negotiated_orf_recv.is_empty() {
            // RFC 5291 §6: the new session opens its family gates via refresh.
            self.peer_orf_pending
                .insert(peer, negotiated_orf_recv.into_iter().collect());
            // Until the planned-restart window ends, a helper can also hold
            // routes from the previous process. Marked once, not asked again:
            // the window may end before the refresh or the initial dump.
            if gr_context
                .as_ref()
                .is_some_and(|open| open.peer_gr_helper && !open.peer_restart_state)
                && self
                    .selection_deferral
                    .as_ref()
                    .is_some_and(|state| tokio::time::Instant::now() < state.restart_deadline())
            {
                self.peer_may_hold_stale.insert(peer);
            }
            if self.peer_may_hold_stale.contains(&peer) {
                self.orf_eor_hold
                    .insert(peer, tokio::time::Instant::now() + super::ORF_EOR_HOLD_CAP);
            }
        }

        // The planned-restart grace window holds End-of-RIB only toward a
        // session whose peer retains our routes (RFC 4724 §4.2). Without the
        // staged OPEN context the session is treated as not a helper.
        self.eor_grace_classify_session(
            peer,
            gr_context
                .as_ref()
                .is_some_and(|context| context.peer_gr_helper),
            gr_context
                .as_ref()
                .is_some_and(|context| context.peer_restart_state),
        );

        // RFC 4724 §4.2 / RFC 9494 §4.2: a family whose stale routes are
        // retained but that the new OPEN omits or lists with a clear
        // Forwarding State bit (the GR capability for a GR-phase family, the
        // LLGR capability and its F bit for an LLGR-phase one) has its stale
        // routes removed now, not at End-of-RIB or a timer. The check needs
        // the staged OPEN context; without it nothing is removed. A large
        // table is gone already (`page_routes_open_ends`).
        // Export eligibility is peer-wide. Only the OPEN tuples decide
        // which of this peer's own stale families survive re-establishment.
        let keeps_llgr =
            |family| (gr_context.as_ref()).is_some_and(|context| context.keeps_llgr_stale(family));
        let (gr_ended, llgr_ended): (Vec<_>, Vec<_>) = gr_context
            .as_ref()
            .map(|context| {
                let gr_ended = self
                    .gr_peers
                    .get(&peer)
                    .into_iter()
                    .flatten()
                    .filter(|family| !context.keeps_gr_stale(**family))
                    .copied()
                    .collect();
                let llgr_ended = self
                    .llgr_peers
                    .get(&peer)
                    .into_iter()
                    .flatten()
                    .filter(|family| !keeps_llgr(**family))
                    .copied()
                    .collect();
                (gr_ended, llgr_ended)
            })
            .unwrap_or_default();

        if self.gr_peers.contains_key(&peer) {
            if let Some(srt) = self
                .gr_stale_timers
                .get(&peer)
                .map(|timer| timer.seconds)
                .or_else(|| {
                    self.llgr_peer_config
                        .get(&peer)
                        .map(|config| config.stale_routes_time)
                })
            {
                self.arm_gr_timer(peer, srt, srt);
            }
            // Partial GR: families absent from the GR capability entered
            // LLGR at session down while the rest were still in GR. All of
            // them now wait for End-of-RIB together.
            if let Some(llgr_families) = self.llgr_peers.remove(&peer)
                && let Some(awaiting) = self.gr_peers.get_mut(&peer)
            {
                awaiting.extend(llgr_families);
            }
            info!(%peer, "peer re-established during GR — waiting for End-of-RIB");
        } else if self.llgr_peers.contains_key(&peer)
            && let Some(llgr_families) = self.llgr_peers.remove(&peer)
        {
            // The per-family LLGR deadlines are deliberately NOT cleared:
            // routes stay LLGR-stale until End-of-RIB, and RFC 9494 bounds
            // total retention by the ORIGINAL Long-Lived Stale Time — if a
            // deadline fires before this session's End-of-RIB (or the peer
            // flaps again), the family's unrefreshed routes are purged on
            // the original schedule. End-of-RIB removes the deadline once
            // the family is refreshed.
            let srt = self
                .llgr_peer_config
                .get(&peer)
                .map_or(360, |c| c.stale_routes_time);
            self.gr_peers.insert(peer, llgr_families);
            self.arm_gr_timer(peer, srt, srt);
            info!(%peer, stale_routes_time = srt, "peer re-established during LLGR — waiting for End-of-RIB");
        }
        for &(afi, safi) in &gr_ended {
            if keeps_llgr((afi, safi)) {
                info!(%peer, ?afi, ?safi, "peer did not preserve a retained family for GR but did for LLGR — removing only its GR-stale routes");
                self.remove_unrefreshed_gr_family_keeping_llgr(peer, afi, safi);
            } else {
                info!(%peer, ?afi, ?safi, "peer did not preserve a retained family (omitted from its GR/LLGR capability or forwarding bit clear) — removing its stale routes");
                self.remove_unrefreshed_stale_family(peer, afi, safi);
            }
        }
        for &(afi, safi) in &llgr_ended {
            if gr_ended.contains(&(afi, safi)) {
                continue;
            }
            info!(%peer, ?afi, ?safi, "peer did not preserve a retained family (omitted from its GR/LLGR capability or forwarding bit clear) — removing its stale routes");
            self.remove_unrefreshed_stale_family(peer, afi, safi);
        }
        if gr_context.is_some() {
            self.remove_unlisted_llgr_paths(peer, keeps_llgr);
        }
        if self.cluster_id.is_some()
            && previous_client.is_some_and(|old| old != route_reflector_client)
        {
            self.with_ingest_readiness(|manager| manager.restage_reflected_source(peer));
        }
        // The dying session's LLGR parameters must not drive a promotion
        // after re-establishment: if End-of-RIB is late and the GR timer
        // expires, `sweep_gr_stale` promotes by what the NEW OPEN and the
        // new session's local config allow (families, Long-Lived Stale
        // Times, or no LLGR at all). Without the staged context nothing is
        // changed, as for the capability check above.
        if let Some(context) = &gr_context
            && self.gr_peers.contains_key(&peer)
        {
            let stale_routes_time = self
                .gr_stale_timers
                .get(&peer)
                .map_or(360, |timer| timer.seconds);
            // Kept even when LLGR is off: `stale_routes_time` is still
            // needed if this session is replaced after the GR wait ends.
            self.llgr_peer_config.insert(
                peer,
                super::helpers::LlgrPeerConfig {
                    peer_llgr_capable: !context.peer_llgr_families.is_empty(),
                    peer_llgr_families: context.peer_llgr_families.clone(),
                    local_llgr_stale_time: context.local_llgr_stale_time,
                    stale_routes_time,
                },
            );
        }

        // RFC 4684 decision: lazily self-originate the default (wildcard)
        // RTC NLRI the first time an RTC-capable peer comes up — rustbgpd
        // has no VRFs, so its own RT interest is "everything"; without
        // advertising that, RTC-filtering peers (e.g. GoBGP PEs) would
        // suppress their VPN routes toward us. Runs BEFORE the outbound
        // registration below so the recompute doesn't race the initial
        // dump: this peer receives the default exactly once, in
        // `send_initial_table`.
        if sendable_families.contains(&crate::route::RtcRibRouteKey::afi_safi()) {
            self.ensure_default_rtc_originated();
            // RFC 4684 strict rule: a peer that negotiated SAFI 132 starts
            // with an EMPTY membership — no VPN routes are advertised
            // (initial dump included) until its RT interest arrives.
            //
            // A GR/LLGR re-establish is the exception: the previous
            // session's RTC routes were preserved as stale in the
            // Adj-RIB-In (RFC 4724 helper retention), so the returning
            // peer's membership is re-derived from them — VPN routes flow
            // in the initial dump immediately instead of stalling until
            // the peer re-advertises its interest. Interest the peer does
            // NOT re-advertise is swept at End-of-RIB (or timer expiry),
            // which shrinks the membership and withdraws the uncovered
            // VPN routes.
            let membership = if self.in_graceful_restart(peer) {
                self.rtc_membership_from_rib(peer)
            } else {
                super::RtcMembership::default()
            };
            // RFC 4684 §6: with no interest known yet, the VPN/EVPN initial
            // update is not complete until the peer's RT membership is, so
            // their EoR waits for its RT-Constrain EoR (bounded by the
            // cap). A peer acting as GR helper for this session would
            // otherwise sweep the VPN routes it kept from us (RFC 4724
            // §4.2) before we re-send them. A membership re-derived from
            // retained routes is already known: no hold.
            //
            // A peer whose OPEN sets the Restart State bit is exempt. RFC
            // 4724 §4.1 has it defer route selection until it has every
            // peer's EoR, and with it its own RTC routes and RTC EoR
            // (GoBGP skips its RTC deferral for a restarting peer for this
            // reason). Holding our VPN EoR would only stall it to the cap
            // and then trigger the same sweep. Without the staged OPEN
            // context the peer is treated as not restarting.
            let peer_restarting = gr_context
                .as_ref()
                .is_some_and(|context| context.peer_restart_state);
            // A new session's hold never inherits an earlier EoR.
            let rtc_gated_negotiated = sendable_families
                .iter()
                .any(|&family| Self::rtc_gated_family(family));
            if rtc_gated_negotiated
                && !peer_restarting
                && membership == super::RtcMembership::default()
            {
                self.hold_eor_for_rt_membership(
                    peer,
                    tokio::time::Instant::now() + super::RTC_EOR_HOLD_CAP,
                );
            } else {
                self.release_eor_hold(peer, EorHold::RtMembership, EorTrigger::Release);
            }
            // Single Φ-write function (design risk 1); pre-registration,
            // so no corrective emit — the initial dump replays under Φ.
            self.set_rt_membership(peer, Some(membership));
        } else {
            // A replacement session that dropped the family must not
            // inherit its predecessor's filter (not-negotiated ⇒ unfiltered).
            self.set_rt_membership(peer, None);
            self.release_eor_hold(peer, EorHold::RtMembership, EorTrigger::Release);
        }

        // Classify only the startup-frozen waiter already present for this
        // peer. This runs before outbound registration, so a completed normal
        // gate releases existing peers first, while collision failback can
        // stage the current table for this peer's normal initial dump below
        // without emitting the held convergence marker.
        let previously_deferred = self.deferred_selection_families();
        let transitions = match registration {
            ActiveSessionRegistration::PeerUp => {
                if let Some(gr_context) = &gr_context {
                    self.selection_deferral
                        .as_mut()
                        .map_or_else(Vec::new, |selection| {
                            selection.classify_session(
                                peer,
                                session_id,
                                gr_context.peer_restart_state,
                                &eor_families,
                                &self.metrics,
                            )
                        })
                } else {
                    if let Some(selection) = self.selection_deferral.as_mut() {
                        selection.unclassified_session(peer, session_id, &self.metrics);
                    }
                    Vec::new()
                }
            }
            ActiveSessionRegistration::CollisionFailback => {
                // Same fail-closed contract as the ordinary arm: without the
                // staged OPEN context the survivor cannot be proven GR- and
                // enhanced-refresh-capable for any family, so its waiters
                // stay `AwaitingSession` (timer-bound).
                let waiting = gr_context.as_ref().and_then(|gr_context| {
                    self.selection_deferral.as_mut().and_then(|selection| {
                        selection.await_collision_failback_refresh(
                            peer,
                            session_id,
                            gr_context.peer_restart_state,
                            &eor_families,
                            gr_context.enhanced_refresh == super::EnhancedRefresh::Bidirectional,
                            &self.metrics,
                        )
                    })
                });
                if let Some(transitions) = &waiting {
                    info!(
                        %peer,
                        session_id,
                        transition_count = transitions.len(),
                        "exact collision-failback survivor classified against the RFC 4724 roster (enhanced-refresh waiters hold convergence until EoRR)"
                    );
                } else if let Some(selection) = self.selection_deferral.as_mut() {
                    selection.unclassified_session(peer, session_id, &self.metrics);
                }
                waiting.unwrap_or_default()
            }
        };
        self.apply_selection_deferral_transitions(
            transitions,
            "all ordinary selection waiters satisfied or excluded",
        );
        self.reselect_newly_deferred_local(&previously_deferred);
        if let Some(open) = &gr_context {
            self.eor_source_up(
                peer,
                open,
                &eor_families,
                matches!(registration, ActiveSessionRegistration::CollisionFailback),
            );
        }
        self.publish_fib_restart();

        // Routes that this registration removed are not in the table that BMP
        // asks for next, so only later changes are reported.
        if self.bmp_in_post_wanted()
            && let Some(context) = bmp_in_post
        {
            // A superseded peer can still reap this label between staging
            // and PeerUp. Seed once this session owns the live registration.
            self.metrics.seed_bmp_rib_source_drops(&peer.label());
            self.bmp_in_post_peers.insert(peer, context);
        }

        // LAN-475: the initial table dump is a full O(table) staged pass on
        // the single-threaded RIB actor. A mass reconnect (e.g. tens of
        // route-server members re-establishing after a flap) queues one
        // `PeerUp` per session, and completing every dump inline serializes
        // N full-table passes ahead of the imports already queued behind the
        // burst — survivors then see the re-announcements only after the
        // last dump finishes. When the actor has queued work AND the dump
        // is actually expensive (large table), defer the outbound
        // registration to the run loop, which advances one registration at
        // a time between drained mutation batches. A quiet actor, or a
        // small table whose dump costs microseconds, completes inline
        // exactly as before — registration-timing semantics only change
        // where deferring buys real latency back.
        self.retire_abandoned_destination_prestage();
        let actor_busy =
            self.primary_backlog() > 0 || !self.pending_initial_registrations.is_empty();
        let dump_expensive = self.loc_rib.len() >= self.initial_dump_defer_min_routes;
        let cold_group = self.defer_first_group_registration(peer);
        if (actor_busy && dump_expensive)
            || cold_group
            || self.registration_waits_for_first_group(peer)
            || self.registration_waits_for_optional_destination(peer)
            || self.registration_waits_for_replay_slot(peer)
        {
            if !self.pending_initial_registrations.contains(&peer) {
                debug!(
                    %peer,
                    session_id,
                    "deferring outbound registration behind queued actor work"
                );
                self.pending_initial_registrations.push_back(peer);
            }
        } else {
            self.complete_outbound_registration(peer);
        }
    }

    /// Install the active session's outbound registration and send its
    /// initial table dump. The second half of `register_active_session`,
    /// either inline (quiet actor) or deferred to the run loop (LAN-475);
    /// re-reads the live-session record so a deferred completion always
    /// registers the CURRENT session's negotiated state.
    pub(super) fn complete_outbound_registration(&mut self, peer: PeerId) {
        if self.install_initial_replay(peer).is_some() {
            self.send_initial_table(peer);
        }
    }

    /// `Some` when an inline dump remains, with whether it must run alone
    /// because replay admission refused this member.
    fn install_initial_replay(&mut self, peer: PeerId) -> Option<bool> {
        let eligible = self.eligible_initial_member_replay(peer);
        let unpaced = if eligible {
            None
        } else {
            self.unpaced_initial_table_cause(peer, false)
        };
        if !self.install_outbound_registration(peer) {
            return None;
        }
        let pace = eligible
            && (self.loc_rib.len() >= self.initial_member_replay_min_routes()
                || self
                    .grouped_member_of(peer)
                    .is_some_and(|gid| self.sparse_replay_group(gid)));
        if pace && self.start_initial_member_replay(peer) {
            return None;
        }
        // The unicast routes of an eligible private client follow in pages.
        // The turn still sends its other families.
        if !self.start_first_table(peer) {
            self.note_unpaced_initial_table(peer, unpaced);
        }
        Some(pace)
    }

    /// Everything [`Self::complete_outbound_registration`] does before the
    /// initial table: install the CURRENT live session's outbound state and
    /// update-group membership. Returns whether this registration needs a fresh
    /// dump; the exact surviving writer already owns its paged reconciliation.
    ///
    /// The first member of a group builds the group table from the whole
    /// Loc-RIB here, and a reconnect releases its predecessor's EVPN
    /// recovery ledger, so the install takes the readiness lane (with the
    /// executor handoff). Inside a cohort's owner this adds nothing.
    fn install_outbound_registration(&mut self, peer: PeerId) -> bool {
        self.with_ingest_readiness(|manager| manager.install_registration_state(peer))
    }

    fn install_registration_state(&mut self, peer: PeerId) -> bool {
        let Some(record) = self
            .live_sessions
            .get_mut(&peer)
            .and_then(|sessions| sessions.last_mut())
        else {
            debug_assert!(false, "complete_outbound_registration with no live session");
            return false;
        };
        // This session's registration wait ends here.
        record.registration_wait_since = None;
        record.registration_policy_fallback = false;
        record.registration_overflows = 0;
        let orf_refresh = std::mem::take(&mut record.registration_orf_refresh);
        let parked = record.suspended_policy_duties.is_some();
        let session_id = record.session_id;
        let outbound_tx = record.outbound_tx.clone();
        let export_policy = record.export_policy.clone();
        let sendable_families = record.sendable_families.clone();
        let orr_vantage = record.orr_vantage;
        let rs_control_asn = record.rs_control_asn;
        let add_path_send_families = record.add_path_send_families.clone();
        let add_path_send_limits = record.add_path_send_limits.clone();
        let negotiated_llgr_families = record.negotiated_llgr_families.clone();
        let exact_export_encoder = record.exact_export_encoder.clone();
        #[cfg(test)]
        let exact_export_encoder =
            exact_export_encoder.or_else(|| Some(super::permissive_test_exact_export_encoder()));

        debug!(%peer, "peer up — registering for outbound updates");
        if self
            .outbound_session_ids
            .get(&peer)
            .is_some_and(|previous| *previous != session_id)
            || self
                .outbound_peers
                .get(&peer)
                .is_some_and(|previous| !previous.same_channel(&outbound_tx))
        {
            // Actor IDs can be reused on reconnect. Retire the predecessor's
            // charged owner while its channel/session maps still identify it.
            self.abort_initial_member_replay(peer);
            self.retire_evpn_recovery(peer);
            self.forget_peer_frozen_group_locals(peer);
        }
        self.initialize_outbound_registration_gauges(peer);
        self.outbound_peers.insert(peer, outbound_tx);
        self.register_outbound_credit(peer);
        // A registration starts from its initial table: nothing owed to an
        // earlier session carries over, even under a reused session id.
        self.drop_peer_owing(peer);
        self.outbound_session_ids.insert(peer, session_id);
        self.track_release_peer(peer);
        if !parked {
            self.resume_registration_unicast_refresh(peer, orf_refresh);
        }
        self.metrics.set_rib_outbound_registered_peers(
            i64::try_from(self.outbound_peers.len()).unwrap_or(i64::MAX),
        );
        self.export_chains.insert(peer, export_policy);
        self.peer_sendable_families.insert(peer, sendable_families);
        self.outbound_roster_generation = self.outbound_roster_generation.wrapping_add(1);
        self.peer_advertised_llgr_families
            .insert(peer, negotiated_llgr_families);
        // (peer_is_ebgp / peer_is_rr_client / peer_local_roles /
        // peer_per_client_best / peer_interpret_rfc1997 install in
        // `register_active_session` — inbound semantics must not wait for
        // a deferred outbound registration.)
        if let Some(encoder) = exact_export_encoder {
            self.peer_export_encoders.insert(peer, encoder);
        } else {
            // Registration remains alive so inbound routing and operator
            // state stay available, but the precommit gate below has no
            // authority to claim any announcement is wire-exportable.
            warn!(%peer, session_id, "peer registered without an exact export encoder — outbound announcements fail closed");
            self.peer_export_encoders.remove(&peer);
        }
        if let Some(vantage) = orr_vantage {
            self.bind_orr_vantage(peer, vantage);
        }
        self.peer_add_path_send_families
            .insert(peer, add_path_send_families);
        // Before `recompute_update_group` and the initial table, so both use
        // this session's exact limits.
        self.peer_add_path_send_limits
            .insert(peer, add_path_send_limits);
        // Per-registration knob (like `per_client_best`, installed in the
        // immediate half) — installed before `recompute_update_group`
        // below reads it (an enabled session is disqualified from
        // grouping) and before `send_initial_table` stages the first
        // Adj-RIB-Out.
        if let Some(rs_asn) = rs_control_asn {
            self.peer_rs_control.insert(peer, rs_asn);
        } else {
            self.peer_rs_control.remove(&peer);
        }
        // Shadow-mode update-group fingerprint (slice 1): record this
        // registration's group membership / ungrouped reason. Runs after
        // every fingerprint input map above is populated; distribution
        // (including the initial dump below) does not read it.
        // Initial replay is produced after the new registration owns its
        // fresh/retained proof, rather than retaining payload across deferral.
        let _ = self.recompute_update_group(peer);
        let resumed = parked && self.resume_parked_policy_writer(peer, session_id);
        if parked {
            self.resume_registration_unicast_refresh(peer, orf_refresh);
        }
        // ADR-0113: resolve this generation's effective outbound maxima
        // before the initial dump, so a reconnecting limited peer admits its
        // feed up to the cap rather than flooding and only then discovering
        // it is over one. `recompute_update_group` above decided whether the
        // bounded member set or the private prefix index is authoritative.
        self.install_registration_outbound_limits(peer);
        if !resumed && self.grouped_member_of(peer).is_some() {
            self.seed_fresh_registration_proof(peer);
        }
        self.register_evpn_recovery(peer, true);
        if self.evpn_grouped_member_of(peer).is_none()
            && self
                .evpn_recovery_handle(peer)
                .is_some_and(|handle| !self.evpn_recovery.is_dormant(handle))
        {
            // A live owner without an owning group hands its admitted keys
            // to the private projection.
            self.begin_private_evpn_handoff(peer);
        }
        !resumed
    }

    /// An actually fresh session has admitted nothing, even if other peers
    /// already populated its destination group. Never seed a surviving writer.
    fn seed_fresh_registration_proof(&mut self, peer: PeerId) {
        let readiness = self.replacement_readiness.clone();
        if let Err(error) =
            self.pending_group_admitted
                .insert_empty_with_checkpoint(peer, &mut |force| {
                    super::replacement_readiness_checkpoint(&readiness, force);
                })
        {
            self.record_group_recovery_refusal(peer, error, false);
        }
        self.refresh_group_recovery_gauges();
    }

    /// Seed metric series, keeping the held UC/VPN admitted counts of a
    /// re-activated record that already carries them.
    /// Bind `peer`'s metric series if it has no binding yet. A binding lives
    /// from the peer's first `PeerUp` (or outbound registration, whichever
    /// the RIB handles first) until its `PeerDeleted` or an endpoint rebind,
    /// so it covers the Adj-RIB-In of an import-only or retained peer as
    /// well as an outbound registration.
    fn bind_peer_series(
        &mut self,
        peer: PeerId,
    ) -> Arc<rustbgpd_telemetry::metrics::RibPeerSeries> {
        Arc::clone(
            self.peer_metric_series
                .entry(peer)
                .or_insert_with(|| Arc::new(self.metrics.rib_peer_series(peer.label()))),
        )
    }

    /// `peer`'s metric binding ([`Self::bind_peer_series`]), or a fresh
    /// unbound one for a peer without one, which resolves its label and
    /// children as the unbound `BgpMetrics` methods do.
    pub(in crate::manager) fn peer_series(
        &self,
        peer: PeerId,
    ) -> Arc<rustbgpd_telemetry::metrics::RibPeerSeries> {
        self.peer_metric_series.get(&peer).map_or_else(
            || Arc::new(self.metrics.rib_peer_series(peer.label())),
            Arc::clone,
        )
    }

    /// Bind the registration's metric series ([`Self::bind_peer_series`]) and
    /// publish its initial values.
    fn initialize_outbound_registration_gauges(&mut self, peer: PeerId) {
        let series = self.bind_peer_series(peer);
        let unicast = crate::manager::helpers::UNICAST_FAMILIES;
        let received = self.ribs.get(&peer).map_or([0, 0], AdjRibIn::unicast_lens);
        crate::manager::helpers::set_bound_rib_prefixes(&series, unicast, received);
        // Selective steady-state refresh relies on every family series already
        // existing. Eager zeroes also keep scrape shape stable for a peer that
        // never advertises one of the negotiated families.
        let retained = self
            .live_sessions
            .get(&peer)
            .and_then(|records| records.last())
            .filter(|record| {
                record.selection_initial_admitted_valid
                    && (record.suspended_policy_duties.is_some()
                        || record
                            .selection_partial_pending
                            .into_iter()
                            .any(|held| held))
            })
            .map(|record| record.selection_initial_admitted);
        for &(family, afi, safi) in rustbgpd_wire::CONFIGURED_FAMILIES {
            let slot = match (afi, safi) {
                (Afi::Ipv4, Safi::Unicast) => Some(0),
                (Afi::Ipv6, Safi::Unicast) => Some(1),
                (Afi::Ipv4, Safi::MplsVpn) => Some(2),
                (Afi::Ipv6, Safi::MplsVpn) => Some(3),
                _ => None,
            };
            let count = retained.zip(slot).map_or(0, |(counts, slot)| counts[slot]);
            series.set_adj_rib_out_prefixes(family, super::helpers::gauge_val(count));
        }
    }

    /// Insert the local default RT-Constrain NLRI into the `LOCAL_PEER`
    /// Adj-RIB-In (lazy + idempotent) and run the RTC recompute so it flows
    /// to any already-established RTC peers. No config knob by design.
    ///
    /// Intentionally never withdrawn (LAN-190 §B). The default lives in the
    /// synthetic `LOCAL_PEER` Adj-RIB-In, which no session teardown touches
    /// (`clear_peer_adj_rib_in` only removes the departed *peer's* RIB), so
    /// it survives the last RTC peer going down as a local, inert entry and
    /// is re-advertised for free when an RTC peer returns. This is correct,
    /// not a leak: adding a withdraw would only churn the RIB with nothing
    /// downstream to receive it.
    fn ensure_default_rtc_originated(&mut self) {
        use rustbgpd_wire::{AsPath, Origin, PathAttribute, RtcNlri};

        use super::helpers::LOCAL_PEER;
        use crate::adj_rib_in::AdjRibIn;
        use crate::route::{RouteOrigin, RtcRibRoute, RtcRibRouteKey};

        let key = RtcRibRouteKey {
            nlri: RtcNlri::DEFAULT,
            path_id: 0,
        };
        if self
            .ribs
            .get(&LOCAL_PEER)
            .is_some_and(|rib| rib.get_rtc(&key).is_some())
        {
            return;
        }
        let route = RtcRibRoute {
            nlri: RtcNlri::DEFAULT,
            next_hop: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            peer: LOCAL_PEER,
            // AS_PATH is well-known mandatory even when empty (local
            // origination over iBGP): RFC 7606 peers treat-as-withdraw an
            // UPDATE without it, which starves the RR of VPN routes (M75
            // finding). Matches every other local originator.
            attributes: AttrSet::new(vec![
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::AsPath(AsPath { segments: vec![] }),
            ]),
            received_at: std::time::Instant::now(),
            origin_type: RouteOrigin::Local,
            peer_router_id: Ipv4Addr::UNSPECIFIED,
            is_stale: false,
            is_llgr_stale: false,
            path_id: 0,
        };
        self.ribs
            .entry(LOCAL_PEER)
            .or_insert_with(|| AdjRibIn::new(LOCAL_PEER))
            .insert_rtc(route);
        info!("originated default RT-Constrain NLRI (local wildcard RT interest, RFC 4684)");
        let mut affected = HashSet::new();
        affected.insert(key);
        self.recompute_rtc_keys(&affected);
    }

    pub(super) fn handle_set_peer_policy_context(
        &mut self,
        peer: PeerId,
        peer_group: Option<String>,
    ) {
        self.set_peer_group(peer, peer_group);
    }

    /// Negotiated families the registered session withholds from export,
    /// with the session's reason for each.
    pub(super) fn registered_withheld_families(
        &self,
        peer: PeerId,
    ) -> &[crate::update::WithheldFamily] {
        self.outbound_session_ids
            .get(&peer)
            .and_then(|session_id| {
                self.live_sessions
                    .get(&peer)?
                    .iter()
                    .find(|r| r.session_id == *session_id)
            })
            .map_or(&[], |record| record.withheld_families.as_slice())
    }

    /// Send the full Loc-RIB to a newly established peer (initial table dump).
    ///
    /// `AdjRibOut` is only populated after a successful channel send. On
    /// failure the peer is marked dirty so `distribute_changes()` will
    /// retry a full resync via the resync timer.
    /// Initial export only reads inbound/selected routes, so the readiness
    /// count stays exact while outbound state changes. Standalone exports fence
    /// general and summary queries; nested owners retain their context/age.
    pub(super) fn send_initial_table(&mut self, peer: PeerId) {
        super::with_executor_handoff(|| {
            self.with_replacement_readiness(|manager| {
                manager.send_initial_table_with_readiness(peer, None);
            });
        });
    }

    /// Register the leader and start its paced initial replay when eligible.
    /// For a synchronous replay, queued compatible members share one export
    /// probe and encode cell. Each commits its own updates and End-of-RIB.
    /// A paceable leader the replay refused sends only its own table: the
    /// queued joiners keep their own turns and their own chance to pace.
    /// Live replays holding every slot make it wait in the queue instead
    /// ([`Self::registration_waits_for_replay_slot`]).
    pub(super) fn complete_deferred_registration(&mut self, leader: PeerId) {
        self.set_registration_slot_wait(false);
        self.note_replay_slot_wait(leader, None);
        let Some(alone) = self.install_initial_replay(leader) else {
            return;
        };
        super::with_executor_handoff(|| {
            self.with_replacement_readiness(|manager| {
                let members = if alone {
                    Vec::new()
                } else {
                    manager.take_join_cohort(leader)
                };
                if members.is_empty() {
                    manager.send_initial_table_with_readiness(leader, None);
                } else {
                    manager.send_cohort_initial_tables(leader, members);
                }
            });
        });
    }

    /// Remove and return the queued joiners that share `leader`'s initial
    /// replay, preserving the queue order of everyone left behind. Empty
    /// unless `leader` is a member of a plain (single-best) group whose
    /// table it replays unmodified.
    ///
    /// A joiner qualifies when its pending registration is still current
    /// (the advance seam's own re-check), its live session carries the
    /// leader's update-group inputs with no grouping disqualifier, and
    /// RFC 7947 control leaves every table row untouched toward it: the
    /// group table holds no control-form community for its RS ASN, on the
    /// source or the post-policy route (the LAN-474 emit-filter
    /// predicate). Membership is re-checked after each joiner installs.
    /// A joiner that can take the paced replay never joins: it pages its own
    /// table, or past the replay cap or proof budget waits for a slot. One
    /// whose paced replay would be refused anyway shares the leader's turn.
    ///
    /// At most [`MAX_JOIN_COHORT`] registrations complete, leader included.
    /// One turn's admission work is bounded: at most one control-tag pass
    /// over the group table, whatever the number of distinct RS ASNs, and
    /// at most [`MAX_JOIN_COHORT_EXAMINED`] queued entries checked against
    /// the leader's profile. Every other entry is moved back to the queue
    /// unexamined, so the requeue itself is linear in the queue length.
    fn take_join_cohort(&mut self, leader: PeerId) -> Vec<PeerId> {
        if self.pending_initial_registrations.is_empty() {
            return Vec::new();
        }
        let readiness = self.replacement_readiness.clone();
        let mut checkpoint = || {
            super::replacement_readiness_checkpoint_at(&readiness, "initial_group_replay", false);
        };
        let Some(gid) = self.grouped_member_of(leader) else {
            return Vec::new();
        };
        let Some(group) = self
            .group_ribs
            .get(&gid)
            .filter(|group| !group.per_client_best)
        else {
            return Vec::new();
        };
        let Some(profile) = self
            .live_sessions
            .get(&leader)
            .and_then(|sessions| sessions.last())
        else {
            return Vec::new();
        };
        // One table pass answers every RS ASN in the queue (built on first
        // need: most turns have no rs-control joiner).
        let mut tags = None;
        let mut rs_inert =
            |rs_asn: Option<u32>| group_replay_rs_inert(group, rs_asn, &mut tags, &mut checkpoint);
        if !rs_inert(profile.rs_control_asn) {
            return Vec::new();
        }
        // Compatible joiners land in this same group. A small dense group
        // cannot page, so it needs no registry lookup for each joiner.
        let can_page = self.loc_rib.len() >= self.initial_member_replay_min_routes()
            || self.sparse_replay_group(gid);
        let queued = std::mem::take(&mut self.pending_initial_registrations);
        let mut members = Vec::new();
        for (examined, peer) in queued.into_iter().enumerate() {
            // The leader is the cohort's first registration, so at most
            // `MAX_JOIN_COHORT - 1` members join it.
            let joins = examined < MAX_JOIN_COHORT_EXAMINED
                && members.len() < MAX_JOIN_COHORT - 1
                && !self.registration_waits_for_optional_destination(peer)
                && self
                    .live_sessions
                    .get(&peer)
                    .and_then(|sessions| sessions.last())
                    .is_some_and(|record| {
                        self.outbound_session_ids.get(&peer) != Some(&record.session_id)
                            && record.suspended_policy_duties.is_none()
                            && record.export_policy == profile.export_policy
                            && record.sendable_families == profile.sendable_families
                            && record.is_ebgp == profile.is_ebgp
                            && record.route_reflector_client == profile.route_reflector_client
                            && record.local_role == profile.local_role
                            && record.interpret_rfc1997 == profile.interpret_rfc1997
                            && record.negotiated_llgr_families == profile.negotiated_llgr_families
                            && !record.sole_neighbor
                            && record.orr_vantage.is_none()
                            && !record.per_client_best
                            && record.add_path_send_families.is_empty()
                            && record.negotiated_orf_recv.is_empty()
                            && rs_inert(record.rs_control_asn)
                    })
                && !self.slow_isolated_peers.contains(&peer)
                && !self.peer_orf_filters.contains_key(&peer)
                && !self.peer_has_conditional_advertisements(peer)
                && (!can_page || self.paced_replay_room(peer).is_none());
            if joins {
                members.push(peer);
            } else {
                self.pending_initial_registrations.push_back(peer);
            }
        }
        #[cfg(test)]
        {
            self.join_cohort_tag_scans += usize::from(tags.is_some());
        }
        members
    }

    /// Register each cohort member and send every member its initial table
    /// from one shared replay of the leader's group table.
    fn send_cohort_initial_tables(&mut self, leader: PeerId, members: Vec<PeerId>) {
        let gid = self
            .grouped_member_of(leader)
            .expect("cohort leader is grouped");
        let mut cohort = vec![leader];
        let mut regrouped = Vec::new();
        for peer in members {
            // The cohort took only joiners that cannot pace.
            let unpaced =
                self.unpaced_initial_table_cause(peer, self.eligible_initial_member_replay(peer));
            if !self.install_outbound_registration(peer) {
                continue;
            }
            self.note_unpaced_initial_table(peer, unpaced);
            // The admission profile predicts membership; the installed
            // registration decides it. A joiner that lands elsewhere still
            // gets its table in this turn, on the ordinary path.
            if self.grouped_member_of(peer) == Some(gid) {
                cohort.push(peer);
            } else {
                regrouped.push(peer);
            }
        }
        let mut replay = self.build_group_replay(gid, None);
        // A member that sourced every replayed row would get an envelope
        // carrying nothing after exclusion; the ordinary path sends it
        // none, so keep it there.
        let (sharing, solo): (Vec<_>, Vec<_>) = cohort
            .into_iter()
            .partition(|peer| replay.has_routes_for(*peer));
        debug!(
            %leader,
            group = gid,
            members = sharing.len(),
            routes = replay.announce.len(),
            "completing deferred registrations from one shared group replay"
        );
        for peer in sharing {
            self.send_initial_table_with_readiness(peer, Some(&mut replay));
        }
        drop(replay);
        for peer in solo.into_iter().chain(regrouped) {
            self.send_initial_table_with_readiness(peer, None);
        }
    }

    /// Build one plain-group inventory for a join (including injected unicast) or
    /// a refresh (one already released family). No member state is committed.
    pub(super) fn build_group_replay(
        &self,
        gid: usize,
        family: Option<(Afi, Safi)>,
    ) -> GroupReplay {
        let group = self.group_ribs.get(&gid).expect("cohort group exists");
        let label = if family.is_some() {
            "refresh"
        } else {
            "initial_group_replay"
        };
        let mut announce = Vec::new();
        let mut next_hop_override = Vec::new();
        let mut only_source = None;
        let mut unicast_deferral_exemptions = crate::fast_hash::FastMap::default();
        for route in group.table.iter() {
            super::replacement_readiness_checkpoint_at(&self.replacement_readiness, label, false);
            let route_family = prefix_family(&route.prefix);
            if family.is_some_and(|family| family != route_family)
                || (self.initial_selection_deferred(route_family)
                    && !self
                        .unicast_export_deferral_exempt(route, &mut unicast_deferral_exemptions))
            {
                continue;
            }
            if announce.is_empty() {
                only_source = Some(route.peer);
            } else if only_source != Some(route.peer) {
                only_source = None;
            }
            announce.push(route.clone());
            next_hop_override.push(group.nh_override((route.prefix, route.path_id)));
        }
        GroupReplay {
            gid,
            announce: announce.into(),
            next_hop_override: next_hop_override.into(),
            encode: Arc::new(crate::update::SharedGroupEncode::default()),
            probe_cache: super::distribution::SharedUnicastProbeCache::default(),
            only_source,
        }
    }

    /// The prefix inventory of a grouped join or unicast route-refresh
    /// response. A grouped member replays the group table instead of
    /// staging per prefix, so the inventory only scopes the group residue
    /// queries and this peer's own OTC and policy-filtered reconciliation.
    /// Every prefix those can touch is a group residue prefix or a key of
    /// the peer's own residue maps, so the scope is that set restricted to
    /// prefixes the full inventory holds: present in the Loc-RIB or in some
    /// Adj-RIB-In (via the announcer index, which never under-counts). This
    /// avoids walking the Loc-RIB and every Adj-RIB-In on each replay.
    pub(super) fn grouped_join_prefix_scope(
        &self,
        peer: PeerId,
        group: &super::update_groups::GroupRibOut,
        checkpoint: &mut impl FnMut(),
    ) -> HashSet<Prefix> {
        let in_inventory = |prefix: &Prefix| {
            self.loc_rib.get(prefix).is_some()
                || self.unicast_prefix_peers.peers(prefix).any(|source| {
                    self.ribs
                        .get(&source)
                        .is_some_and(|rib| rib.iter_prefix(prefix).next().is_some())
                })
        };
        group
            .residue_prefixes()
            .chain(
                self.peer_otc_blocked
                    .get(&peer)
                    .into_iter()
                    .flat_map(|blocked| blocked.keys().copied()),
            )
            .chain(
                self.pending_otc_blocked
                    .get(&peer)
                    .into_iter()
                    .flat_map(|pending| pending.keys().map(|(prefix, _)| *prefix)),
            )
            .chain(
                self.policy_filtered_routes
                    .get(&peer)
                    .into_iter()
                    .flat_map(|prefixes| prefixes.keys().copied()),
            )
            .inspect(|_| checkpoint())
            .filter(|prefix| in_inventory(prefix))
            .collect()
    }

    /// Borrowed group entries a joining member replays: the resolved
    /// `adv(m)` slot of every eligible staged key, including local injections
    /// in a selection-deferred family,
    /// whose source control does not suppress it toward this member. The
    /// vector grows with the retained set; selection deferral or
    /// route-server suppression can leave a small replay from a full table,
    /// so reserving the table size would make a filtered join pay for every
    /// staged route.
    pub(super) fn grouped_join_replay<'a>(
        &self,
        group: &'a super::update_groups::GroupRibOut,
        peer: PeerId,
        rs_control: Option<(u32, u32)>,
        mut checkpoint: impl FnMut(),
    ) -> Vec<super::update_groups::AdvEntry<'a>> {
        let mut replay = Vec::new();
        let mut unicast_deferral_exemptions = crate::fast_hash::FastMap::default();
        #[cfg(test)]
        let before = crate::test_support::VISITED_SLAB_SLOTS.get();
        for staged in group.table.iter() {
            checkpoint();
            // adv(m) resolves the slot ([`GroupRibOut::adv_entry`],
            // ADR-0126 Decision 4): the staged winner for a
            // non-source member, the lane runner-up for the
            // winner's own source, nothing when the lane is empty.
            // The rs-control decision and the nh residue come from
            // the RESOLVED entry.
            let Some(entry) = group.adv_entry_for(peer, &staged.prefix, staged.path_id, rs_control)
            else {
                continue;
            };
            if self.initial_selection_deferred(prefix_family(&entry.route.prefix))
                && !self
                    .unicast_export_deferral_exempt(entry.route, &mut unicast_deferral_exemptions)
            {
                continue;
            }
            replay.push(entry);
        }
        #[cfg(test)]
        super::slice_timing::record_work(
            "initial_member_replay_visits",
            crate::test_support::VISITED_SLAB_SLOTS.get() - before,
        );
        replay
    }

    #[expect(
        clippy::too_many_lines,
        reason = "initial dump stages every family queue before one Adj-RIB-Out commit"
    )]
    fn send_initial_table_with_readiness(
        &mut self,
        peer: PeerId,
        cohort: Option<&mut GroupReplay>,
    ) {
        #[cfg(test)]
        super::slice_timing::record_work("initial_table_turns", 1);
        let readiness = self.replacement_readiness.clone();
        let checkpoint_at = |stage| {
            super::replacement_readiness_checkpoint_at(&readiness, stage, false);
        };
        let mut checkpoint = || checkpoint_at("initial_export");
        let mut unicast = super::distribution::UnicastDistributionResult::default();
        let mut fs_announce = Vec::new();
        let mut fs_withdraw = Vec::new();
        let mut evpn_announce = Vec::new();
        let mut evpn_withdraw = Vec::new();
        let mut bgpls_announce = Vec::new();
        let mut bgpls_withdraw = Vec::new();
        let mut vpn_announce = Vec::new();
        let mut vpn_withdraw = Vec::new();
        let mut labeled_announce = Vec::new();
        let mut labeled_withdraw = Vec::new();
        let mut rtc_announce = Vec::new();
        let mut rtc_withdraw = Vec::new();
        let mut current_policy_filtered_routes: HashSet<PolicyFilteredRouteKey> = HashSet::new();
        let export_pol = self
            .export_policy_for(peer)
            .map(rustbgpd_policy::PolicyChain::share);
        let negotiated_sendable = self.peer_sendable_families.get(&peer).cloned();
        let sendable = negotiated_sendable.as_ref().map(|families| {
            families
                .iter()
                .copied()
                // Deferred unicast and FlowSpec select only injected routes;
                // their initial UPDATEs pass while End-of-RIB stays held.
                .filter(|family| {
                    matches!(family.1, Safi::Unicast | Safi::FlowSpec | Safi::FlowSpecVpn)
                        || !self.selection_deferred(*family)
                })
                .collect::<Vec<_>>()
        });
        let llgr = self.peer_advertised_llgr_families.get(&peer).cloned();
        let rtc_filter = self.rtc_export_filter(peer, negotiated_sendable.as_ref());
        let no_interest = rtc_filter
            .as_ref()
            .is_some_and(super::RtcMembership::is_empty);
        let skip_private = no_interest || self.start_private_vpn_tables(peer);
        let paged_labeled = self.start_private_labeled_tables(peer);
        // RFC 5291 §6 initial-advertisement gate: suppress route advertisement
        // for families still awaiting the peer's first ROUTE-REFRESH. For a
        // non-GR peer the EoR is still emitted (an honest "empty table so
        // far"); for a GR restarter the EoR is deferred until the gated flood
        // is sent (see the `eor_families` carve-out below). The filtered flood
        // follows once the gate is lifted.
        let orf_gated = self
            .peer_orf_pending
            .get(&peer)
            .cloned()
            .unwrap_or_default();
        // Register the table owner before preparing any other family's feed:
        // an EVPN refusal can return early with the whole initial dump deferred.
        let late_release_join = self.track_late_release_join(peer);
        if late_release_join
            && let Some(session) = self.outbound_session_ids.get(&peer).copied()
            && let Some(record) = self.newest_live_session_mut(peer, session)
        {
            record.selection_initial_pending = true;
        }
        // Record selection-held initial markers so release does not repeat an
        // EoR already sent by a session that joined while the roster was dormant.
        for family in negotiated_sendable.iter().flatten().copied() {
            if self.selection_peer_convergence_held(peer, family) {
                self.owe_eor(peer, family);
                if orf_gated.contains(&family) {
                    self.defer_orf_initial_eor(peer, family);
                }
            }
        }
        let target_is_ebgp = self.peer_is_ebgp.get(&peer).copied().unwrap_or(true);
        let interpret_rfc1997 = self.rfc1997_export(peer);
        let rs_control_asn = self.peer_rs_control.get(&peer).copied();
        let target_is_rr_client = self.peer_is_rr_client.get(&peer).copied().unwrap_or(false);
        let target_peer_asn = self.peer_asn.get(&peer).copied();
        // Owned so no `&self` borrow spans the join-counters call below.
        let target_peer_group = self.peer_group.get(&peer).cloned();
        let cluster_id = self.cluster_id;
        let peer_add_path_send_limits = self
            .peer_add_path_send_limits
            .get(&peer)
            .cloned()
            .unwrap_or_default();
        let peer_add_path_send_families = self
            .peer_add_path_send_families
            .get(&peer)
            .cloned()
            .unwrap_or_default();
        let target_peer_label = peer.label();
        let metrics = self.metrics.clone();

        let owned_evpn = self.evpn_grouped_member_of(peer);
        // An earlier session's whole-table operation still live (a flap or
        // collision with its envelopes queued) defers this one: no owned
        // feed is built, the dump is refused below with every initial
        // marker owed, and the fresh recovery proof is kept for the resync.
        // A missing producer is the invariant failure handled next.
        let behind_live_operation = owned_evpn.is_some() && self.outbound_operation_live(peer);
        let owned_evpn_feed = owned_evpn
            .filter(|_| !behind_live_operation)
            .and_then(|gid| self.prepare_complete_evpn_feed(peer, gid, None, false));
        let private_evpn_recovery = (owned_evpn.is_none()
            && self.has_private_evpn_handoff(peer)
            && !self.selection_deferred((Afi::L2Vpn, Safi::Evpn)))
        .then(|| self.evpn_recovery_handle(peer))
        .flatten();
        let private_evpn_feed =
            private_evpn_recovery.and_then(|_| self.private_evpn_feed_seal(peer));
        let evpn_coverage_required = owned_evpn.is_some()
            || self.has_private_evpn_handoff(peer)
            || self.evpn_recovery_reset_pending(peer);
        if (owned_evpn.is_some()
            && !behind_live_operation
            && owned_evpn_feed.is_none()
            && !self.selection_deferred((Afi::L2Vpn, Safi::Evpn)))
            || (private_evpn_recovery.is_some() && private_evpn_feed.is_none())
        {
            // A missing owned producer is not an empty private inventory.
            self.owe_eor(peer, (Afi::L2Vpn, Safi::Evpn));
            if let Some(handle) = self.evpn_recovery_handle(peer) {
                self.evpn_recovery.fail_admission(handle);
            }
            self.mark_outbound_dirty_inner(peer, false);
            self.retry_evpn_recovery_reset(peer);
            super::retire_policy_filtered_routes_with_readiness(
                &mut current_policy_filtered_routes,
                &readiness,
            );
            return;
        }
        let member_of = self.grouped_member_of(peer);
        if member_of.is_some() {
            // Fresh registration retains its empty seed; an existing-session
            // replay retains the actual current advertised baseline instead.
            self.capture_group_admitted_keys_for_send(peer);
        }
        let all_prefixes: HashSet<Prefix> =
            if let Some(group) = member_of.and_then(|gid| self.group_ribs.get(&gid)) {
                self.grouped_join_prefix_scope(peer, group, &mut || {
                    checkpoint_at("initial_inventory");
                })
            } else if self.loc_rib.first_table_open(peer) {
                HashSet::new()
            } else {
                let mut all_prefixes: HashSet<Prefix> = self
                    .loc_rib
                    .iter()
                    .inspect(|_| checkpoint_at("initial_inventory"))
                    .map(|r| r.prefix)
                    .collect();
                for rib in self.ribs.values() {
                    all_prefixes.extend(
                        rib.iter_slots()
                            .inspect(|_| checkpoint_at("initial_inventory"))
                            .flatten()
                            .map(|r| r.prefix),
                    );
                }
                all_prefixes
            };
        let otc_prefixes: HashSet<Prefix> = all_prefixes
            .iter()
            .inspect(|_| checkpoint_at("initial_inventory"))
            .filter(|prefix| {
                let family = prefix_family(prefix);
                !orf_gated.contains(&family)
                    && sendable
                        .as_ref()
                        .is_some_and(|families| families.contains(&family))
            })
            .copied()
            .collect();

        // Stage against an empty outbound view so initial dump always
        // re-sends the full current table for this peer.
        let initial_view = AdjRibOut::new(peer);

        // Pass-scoped export memo: routes sharing an inbound attribute
        // set share the post-modification attributes across this dump.
        let mut export_memo = super::distribution::ExportMemo::default();

        // A grouped member's initial unicast dump is a replay of the
        // group table's derived view for it — the export tail already
        // ran when the table was built (design §4: join pays no
        // per-prefix staging walk). The loop below is the ungrouped
        // path; grouped peers skip it (empty staging set).
        let mut vpn_group_replayed = false;
        let mut grouped_otc_blocked = Vec::new();
        let mut grouped_unicast = None;
        let held_unicast =
            [Afi::Ipv4, Afi::Ipv6].map(|afi| self.initial_selection_deferred((afi, Safi::Unicast)));
        if let Some(group) = member_of.and_then(|gid| self.group_ribs.get(&gid)) {
            // LAN-474: per-target divergence at the replay seam — a
            // table entry whose captured SOURCE communities tag it may
            // be suppressed toward this member or rewritten (prepend
            // from the source, scrub post-policy) for it; untagged
            // entries replay as-is.
            let rs_control = rs_control_asn.zip(target_peer_asn);
            grouped_unicast = Some(if let Some(shared) = cohort.as_deref() {
                // Cohort member: the group table's shared replay, with this
                // member's own-source rows left to transport's exclusion.
                // Admission proved the rs-control rewrite and suppression
                // inert for every row, and the group plain (no lane).
                debug_assert_eq!(member_of, Some(shared.gid));
                (
                    std::sync::Arc::clone(&shared.announce),
                    std::sync::Arc::clone(&shared.next_hop_override),
                )
            } else {
                let replay = self.grouped_join_replay(group, peer, rs_control, || {
                    checkpoint_at("initial_group_replay");
                });
                // Keep borrowed entries until filtering is complete, then
                // clone each row once into an owned vector. Wrapping the
                // vector in an Arc preserves its buffer without another
                // route-shell copy.
                let announce: std::sync::Arc<Vec<_>> = replay
                    .iter()
                    .map(|entry| {
                        checkpoint_at("initial_group_replay");
                        let (_, source_large_communities) =
                            group.source_control_for_route(entry.route, entry.source_attrs);
                        let mut route = entry.route.clone();
                        super::distribution::rs_control::rs_control_route_rewrite(
                            &mut route,
                            source_large_communities,
                            rs_control,
                        );
                        route
                    })
                    .collect::<Vec<_>>()
                    .into();
                let next_hop_override: std::sync::Arc<Vec<_>> = replay
                    .iter()
                    .map(|entry| {
                        checkpoint_at("initial_group_replay");
                        entry.nh.cloned()
                    })
                    .collect::<Vec<_>>()
                    .into();
                (announce, next_hop_override)
            });
            // VPN join replay: table minus own-sourced, filtered by the
            // joining member's Φ (the RFC 4684 gate the per-peer dump
            // would have applied; strict-empty membership replays
            // nothing). Export tail already paid when the table was
            // staged.
            if group.stages_vpn() {
                vpn_group_replayed = true;
                for route in group.table.iter_vpn() {
                    checkpoint_at("initial_group_replay");
                    if route.peer == peer
                        || self.selection_deferred(route.afi_safi())
                        || !super::update_groups::rt_passes(
                            rtc_filter.as_ref(),
                            group.vpn_rt_ecs(route),
                        )
                    {
                        continue;
                    }
                    vpn_announce.push(route.clone());
                }
            }
            grouped_otc_blocked = group.otc_blocked_for_member_with_checkpoint(
                peer,
                self.rs_control_context(peer),
                Some(&otc_prefixes),
                &mut checkpoint,
            );
        }
        if let Some(gid) = member_of {
            // Export counters for the join, reconstructed from the
            // group's staged residue (per-peer initial-dump parity).
            self.apply_group_replay_counters(peer, gid, None, held_unicast);
        }
        let empty_prefixes: HashSet<Prefix> = HashSet::new();
        let staging_prefixes = if member_of.is_none() {
            &all_prefixes
        } else {
            &empty_prefixes
        };
        // RFC 9107 ORR: a late-joining peer bound to a resolved vantage
        // gets the per-vantage best in its initial dump (the SPF was
        // seeded at PeerUp); an unresolved vantage falls back to the
        // standard single-best. Resolved after the group-join counter
        // replay above (which needs `&mut self`; ORR peers are never
        // grouped, so ordering is free).
        let orr_ctx = self
            .peer_orr_vantage
            .get(&peer)
            .and_then(|vantage| self.orr.spf.get(vantage))
            .map(|spf| (&self.orr.topology, spf));
        let per_client_best = self.peer_per_client_best.contains(&peer);
        // ADR-0137: the initial dump goes through the same gate.
        let conditional = self.conditional_gate(peer, false, export_pol.as_ref());
        let loc_rib = &self.loc_rib;
        let mut export_tally = crate::update::NeighborPolicyStats::default();
        let policy_stats = &mut export_tally;
        let orf_filters = self.peer_orf_filters.get(&peer);
        for prefix in staging_prefixes {
            checkpoint_at("initial_ungrouped_staging");
            let family = prefix_family(prefix);
            if orf_gated.contains(&family) {
                continue;
            }
            let orf_filter = orf_filters.and_then(|filters| filters.get(&family));
            let prefix_send_max = if peer_add_path_send_families.contains(&family) {
                peer_add_path_send_limits.get(&family).copied().unwrap_or(0)
            } else {
                0
            };
            if prefix_send_max > 0 {
                Self::distribute_multipath_prefix_with_checkpoint(
                    &self.ribs,
                    &self.unicast_prefix_peers,
                    self.loc_rib.validation_ranking(),
                    &initial_view,
                    self.adj_ribs_out.get(&peer).unwrap_or(&initial_view),
                    self.peer_export_encoders.get(&peer).map(AsRef::as_ref),
                    self.peer_local_roles.get(&peer).copied().flatten(),
                    &self.peer_is_rr_client,
                    prefix,
                    self.initial_selection_deferred(family),
                    peer,
                    target_peer_asn,
                    target_peer_group.as_deref(),
                    prefix_send_max,
                    false,
                    target_is_ebgp,
                    interpret_rfc1997,
                    rs_control_asn,
                    target_is_rr_client,
                    cluster_id,
                    sendable.as_ref(),
                    llgr.as_ref(),
                    export_pol.as_ref(),
                    orf_filter,
                    conditional.as_ref(),
                    orr_ctx,
                    &mut export_memo,
                    &metrics,
                    policy_stats,
                    &target_peer_label,
                    &mut unicast,
                    false, // initial dump — equality check is correct
                    &mut checkpoint,
                );
                super::extend_policy_filtered_routes_with_readiness(
                    &mut current_policy_filtered_routes,
                    unicast.policy_filtered.drain(..),
                    &readiness,
                );
            } else if per_client_best {
                // RFC 7947 §2.3.2 per-client best-path: the first
                // export-policy-permitted candidate from the per-target
                // candidate set, staged at path_id 0 (single-best
                // shape). Add-Path families took the multipath arm
                // above — a negotiated capability outranks the
                // fallback. ORR cannot coexist: the vantage requires an
                // iBGP route-reflector-client while per_client_best
                // requires an eBGP route-server client
                // (validation-enforced).
                debug_assert!(orr_ctx.is_none(), "ORR vantage on a per-client-best peer");
                Self::distribute_multipath_prefix_with_checkpoint(
                    &self.ribs,
                    &self.unicast_prefix_peers,
                    self.loc_rib.validation_ranking(),
                    &initial_view,
                    self.adj_ribs_out.get(&peer).unwrap_or(&initial_view),
                    self.peer_export_encoders.get(&peer).map(AsRef::as_ref),
                    self.peer_local_roles.get(&peer).copied().flatten(),
                    &self.peer_is_rr_client,
                    prefix,
                    self.initial_selection_deferred(family),
                    peer,
                    target_peer_asn,
                    target_peer_group.as_deref(),
                    1,
                    true,
                    target_is_ebgp,
                    interpret_rfc1997,
                    rs_control_asn,
                    target_is_rr_client,
                    cluster_id,
                    sendable.as_ref(),
                    llgr.as_ref(),
                    export_pol.as_ref(),
                    orf_filter,
                    conditional.as_ref(),
                    None,
                    &mut export_memo,
                    &metrics,
                    policy_stats,
                    &target_peer_label,
                    &mut unicast,
                    false, // initial dump — equality check is correct
                    &mut checkpoint,
                );
                super::extend_policy_filtered_routes_with_readiness(
                    &mut current_policy_filtered_routes,
                    unicast.policy_filtered.drain(..),
                    &readiness,
                );
            } else if let Some((orr_topology, orr_spf)) = orr_ctx {
                // ORR peer with a resolved vantage: per-vantage best.
                Self::distribute_orr_best_prefix_with_checkpoint(
                    &self.ribs,
                    &self.unicast_prefix_peers,
                    self.loc_rib.validation_ranking(),
                    &initial_view,
                    &self.peer_is_rr_client,
                    orr_topology,
                    orr_spf,
                    prefix,
                    self.initial_selection_deferred(family),
                    peer,
                    target_peer_asn,
                    target_peer_group.as_deref(),
                    target_is_ebgp,
                    interpret_rfc1997,
                    rs_control_asn,
                    target_is_rr_client,
                    cluster_id,
                    sendable.as_ref(),
                    llgr.as_ref(),
                    export_pol.as_ref(),
                    orf_filter,
                    conditional.as_ref(),
                    &mut export_memo,
                    &metrics,
                    policy_stats,
                    &target_peer_label,
                    &mut unicast,
                    false, // initial dump — equality check is correct
                    &mut checkpoint,
                );
                super::extend_policy_filtered_routes_with_readiness(
                    &mut current_policy_filtered_routes,
                    unicast.policy_filtered.drain(..),
                    &readiness,
                );
            } else {
                let mut target = super::distribution::ExportTarget::Peer {
                    peer,
                    peer_asn: target_peer_asn,
                    peer_group: target_peer_group.as_deref(),
                    metrics: &metrics,
                    policy_stats: &mut *policy_stats,
                    peer_label: &target_peer_label,
                };
                Self::distribute_single_best_prefix_with_checkpoint(
                    loc_rib,
                    &initial_view,
                    &self.peer_is_rr_client,
                    prefix,
                    self.initial_selection_deferred(family),
                    &mut target,
                    target_is_ebgp,
                    interpret_rfc1997,
                    rs_control_asn,
                    target_is_rr_client,
                    cluster_id,
                    sendable.as_ref(),
                    llgr.as_ref(),
                    export_pol.as_ref(),
                    orf_filter,
                    conditional.as_ref(),
                    &mut export_memo,
                    &mut unicast,
                    false, // initial dump — equality check is correct
                    &mut checkpoint,
                );
                super::extend_policy_filtered_routes_with_readiness(
                    &mut current_policy_filtered_routes,
                    unicast.policy_filtered.drain(..),
                    &readiness,
                );
            }
        }

        // Read only the tables of families this session is sent. Staging would
        // drop every row of another one, and this view holds none to withdraw.
        let sends = |wanted: fn(Safi) -> bool| {
            sendable
                .as_ref()
                .is_some_and(|families| families.iter().any(|family| wanted(family.1)))
        };
        let all_flowspec_rules: HashSet<crate::route::FlowSpecKey> =
            sends(|safi| matches!(safi, Safi::FlowSpec | Safi::FlowSpecVpn))
                .then(|| self.loc_rib.iter_flowspec())
                .into_iter()
                .flatten()
                .inspect(|_| checkpoint_at("initial_inventory"))
                .map(crate::route::FlowSpecRoute::selection_key)
                .collect();
        if !all_flowspec_rules.is_empty() {
            Self::stage_flowspec_rules_with_checkpoint(
                loc_rib,
                &initial_view,
                &self.peer_is_rr_client,
                &all_flowspec_rules,
                peer,
                target_peer_asn,
                target_peer_group.as_deref(),
                target_is_ebgp,
                interpret_rfc1997,
                target_is_rr_client,
                cluster_id,
                sendable.as_ref(),
                llgr.as_ref(),
                export_pol.as_ref(),
                &metrics,
                policy_stats,
                &target_peer_label,
                &mut fs_announce,
                &mut fs_withdraw,
                &mut export_memo,
                None,
                &mut checkpoint,
            );
            fs_announce.retain(|route| {
                checkpoint();
                route.peer == super::helpers::LOCAL_PEER
                    || !self
                        .selection_deferral
                        .as_ref()
                        .is_some_and(|selection| selection.selection_deferred(route.family()))
            });
        }

        let mut evpn_complete_feed = None;
        // EVPN initial dump — without this, peers that join after the
        // fabric has converged see an EoR with zero EVPN routes and
        // operate with no EVPN reachability until unrelated RIB churn
        // forces redistribution. Mirrors the FlowSpec staging block.
        let mut all_evpn_keys: HashSet<rustbgpd_wire::EvpnRouteKey> = (!skip_private
            && sends(|safi| safi == Safi::Evpn))
        .then(|| self.loc_rib.iter_evpn())
        .into_iter()
        .flatten()
        .inspect(|_| checkpoint_at("initial_inventory"))
        .map(crate::route::EvpnRibRoute::key)
        .collect();
        if let Some(handle) = private_evpn_recovery
            && let Ok(Some(proof)) = self.evpn_recovery.proof(handle)
        {
            all_evpn_keys.extend(proof.iter_with_checkpoint(|force| {
                super::replacement_readiness_checkpoint(&readiness, force);
            }));
        }
        if let Some(feed) = owned_evpn_feed {
            evpn_announce = feed.announce;
            evpn_withdraw = feed.withdraw;
            evpn_complete_feed = Some(feed.seal);
        } else if owned_evpn.is_none() && !all_evpn_keys.is_empty() {
            Self::stage_evpn_routes_with_checkpoint(
                loc_rib,
                &initial_view,
                &self.peer_is_rr_client,
                &all_evpn_keys,
                &mut crate::manager::distribution::ExportTarget::Peer {
                    peer,
                    peer_asn: target_peer_asn,
                    peer_group: target_peer_group.as_deref(),
                    metrics: &metrics,
                    policy_stats,
                    peer_label: &target_peer_label,
                },
                target_is_ebgp,
                interpret_rfc1997,
                target_is_rr_client,
                cluster_id,
                sendable.as_ref(),
                llgr.as_ref(),
                export_pol.as_ref(),
                rtc_filter.as_ref(),
                &mut evpn_announce,
                &mut evpn_withdraw,
                false, // initial dump — equality check is correct
                Some((&mut self.attr_intern, &mut self.export_admission)),
                &mut checkpoint,
            );
            if let Some(handle) = private_evpn_recovery
                && let Ok(Some(proof)) = self.evpn_recovery.proof(handle)
            {
                Self::append_private_evpn_proof_withdrawals(
                    proof,
                    &initial_view,
                    &mut evpn_announce,
                    &mut evpn_withdraw,
                    &mut |force| {
                        super::replacement_readiness_checkpoint(&readiness, force);
                    },
                );
            }
        }
        if evpn_complete_feed.is_none() {
            evpn_complete_feed = private_evpn_feed;
        }

        let all_bgpls_keys: HashSet<crate::route::BgpLsRouteKey> =
            sends(|safi| matches!(safi, Safi::BgpLs | Safi::BgpLsVpn))
                .then(|| self.loc_rib.iter_bgpls())
                .into_iter()
                .flatten()
                .inspect(|_| checkpoint_at("initial_inventory"))
                .map(crate::route::BgpLsRibRoute::key)
                .collect();
        if !all_bgpls_keys.is_empty() {
            Self::stage_bgpls_routes_with_checkpoint(
                loc_rib,
                &initial_view,
                &self.peer_is_rr_client,
                &all_bgpls_keys,
                peer,
                target_peer_asn,
                target_peer_group.as_deref(),
                target_is_ebgp,
                interpret_rfc1997,
                target_is_rr_client,
                cluster_id,
                sendable.as_ref(),
                llgr.as_ref(),
                export_pol.as_ref(),
                &metrics,
                policy_stats,
                &target_peer_label,
                &mut bgpls_announce,
                &mut bgpls_withdraw,
                false, // initial dump — equality check is correct
                &mut self.export_intern,
                None,
                &mut checkpoint,
            );
        }

        // VPNv4/VPNv6 initial dump — a peer that joins after the VPN table
        // has converged must still receive it before EoR. Mirrors the BGP-LS
        // staging block. For an Add-Path-send peer the staged top-N draws
        // from every Adj-RIB-In identity, not just the Loc-RIB bests.
        let mut all_l3vpn_keys: HashSet<rustbgpd_wire::VpnRouteKey> =
            (!skip_private && !vpn_group_replayed && sends(|safi| safi == Safi::MplsVpn))
                .then(|| self.loc_rib.iter_vpn())
                .into_iter()
                .flatten()
                .inspect(|_| checkpoint_at("initial_inventory"))
                .map(|route| route.nlri.key())
                .collect();
        let vpn_v4_add_path =
            self.add_path_send_max_for_family(peer, (Afi::Ipv4, Safi::MplsVpn)) > 0;
        let vpn_v6_add_path =
            self.add_path_send_max_for_family(peer, (Afi::Ipv6, Safi::MplsVpn)) > 0;
        #[cfg(test)]
        let mut vpn_inventory_keys = 0usize;
        if !no_interest && (vpn_v4_add_path || vpn_v6_add_path) {
            for rib in self.ribs.values() {
                all_l3vpn_keys.extend(
                    rib.iter_vpn_slots()
                        .inspect(|_| checkpoint_at("initial_inventory"))
                        .flatten()
                        .filter(|route| match route.afi_safi() {
                            (Afi::Ipv4, Safi::MplsVpn) => vpn_v4_add_path,
                            (Afi::Ipv6, Safi::MplsVpn) => vpn_v6_add_path,
                            _ => false,
                        })
                        .map(|route| {
                            #[cfg(test)]
                            {
                                vpn_inventory_keys += 1;
                            }
                            route.nlri.key()
                        }),
                );
            }
        }
        #[cfg(test)]
        if vpn_inventory_keys > 0 {
            super::slice_timing::record_work("initial_vpn_inventory_keys", vpn_inventory_keys);
        }
        // Skipped when the VPN dump was replayed from the group table
        // above (VPN-staging group member — design §4: join pays no
        // per-key staging walk).
        let vpn_labeled_context = super::VpnLabeledStagingContext {
            loc_rib,
            ribs: super::StagingRibs::new(&self.ribs),
            rib_out: &initial_view,
            peer_is_rr_client: &self.peer_is_rr_client,
            target_is_ebgp,
            interpret_rfc1997,
            target_is_rr_client,
            cluster_id,
            sendable: sendable.as_ref(),
            llgr: llgr.as_ref(),
            orr_ctx,
            add_path_send_limits: self.peer_add_path_send_limits.get(&peer),
            add_path_send_families: &peer_add_path_send_families,
            export_pol: export_pol.as_ref(),
            force: false, // initial dump — equality check is correct
        };
        if !all_l3vpn_keys.is_empty() && !vpn_group_replayed {
            let mut target = super::distribution::ExportTarget::Peer {
                peer,
                peer_asn: target_peer_asn,
                peer_group: target_peer_group.as_deref(),
                metrics: &metrics,
                policy_stats: &mut *policy_stats,
                peer_label: &target_peer_label,
            };
            Self::stage_vpn_routes_with_checkpoint(
                &vpn_labeled_context,
                &all_l3vpn_keys,
                &mut target,
                rtc_filter.as_ref(),
                &mut vpn_announce,
                &mut vpn_withdraw,
                None,
                Some(&mut self.export_intern),
                &mut checkpoint,
            );
        }

        // Labeled-unicast initial dump — a peer that joins after the labeled
        // table has converged must still receive it before EoR. Mirrors the
        // VPN staging block. For an Add-Path-send peer the staged top-N
        // draws from every Adj-RIB-In identity, not just the Loc-RIB bests.
        let mut all_labeled_keys: HashSet<rustbgpd_wire::Prefix> = (!paged_labeled
            && sends(|safi| safi == Safi::LabeledUnicast))
        .then(|| self.loc_rib.iter_labeled())
        .into_iter()
        .flatten()
        .inspect(|_| checkpoint_at("initial_inventory"))
        .map(|route| route.nlri.key())
        .collect();
        let labeled_v4_add_path =
            self.add_path_send_max_for_family(peer, (Afi::Ipv4, Safi::LabeledUnicast)) > 0;
        let labeled_v6_add_path =
            self.add_path_send_max_for_family(peer, (Afi::Ipv6, Safi::LabeledUnicast)) > 0;
        #[cfg(test)]
        let mut labeled_inventory_keys = 0usize;
        if labeled_v4_add_path || labeled_v6_add_path {
            for rib in self.ribs.values() {
                all_labeled_keys.extend(
                    rib.iter_labeled_slots()
                        .inspect(|_| checkpoint_at("initial_inventory"))
                        .flatten()
                        .filter(|route| match route.afi_safi() {
                            (Afi::Ipv4, Safi::LabeledUnicast) => labeled_v4_add_path,
                            (Afi::Ipv6, Safi::LabeledUnicast) => labeled_v6_add_path,
                            _ => false,
                        })
                        .map(|route| {
                            #[cfg(test)]
                            {
                                labeled_inventory_keys += 1;
                            }
                            route.nlri.key()
                        }),
                );
            }
        }
        #[cfg(test)]
        if labeled_inventory_keys > 0 {
            super::slice_timing::record_work(
                "initial_labeled_inventory_keys",
                labeled_inventory_keys,
            );
        }
        if !all_labeled_keys.is_empty() {
            let mut target = super::distribution::ExportTarget::Peer {
                peer,
                peer_asn: target_peer_asn,
                peer_group: target_peer_group.as_deref(),
                metrics: &metrics,
                policy_stats: &mut *policy_stats,
                peer_label: &target_peer_label,
            };
            Self::stage_labeled_routes_with_checkpoint(
                &vpn_labeled_context,
                &all_labeled_keys,
                &mut target,
                &mut labeled_announce,
                &mut labeled_withdraw,
                None,
                Some(&mut self.export_intern),
                &mut checkpoint,
            );
        }

        // RT-Constrain initial dump — a peer that joins after RTC state has
        // converged (incl. the locally-originated default) must receive it
        // before EoR. Mirrors the VPN staging block.
        let all_rtc_keys: HashSet<crate::route::RtcRibRouteKey> =
            sends(|safi| safi == Safi::RtConstrain)
                .then(|| self.loc_rib.iter_rtc())
                .into_iter()
                .flatten()
                .inspect(|_| checkpoint_at("initial_inventory"))
                .map(crate::route::RtcRibRoute::key)
                .collect();
        if !all_rtc_keys.is_empty() {
            Self::stage_rtc_routes_with_checkpoint(
                loc_rib,
                &initial_view,
                &self.peer_is_rr_client,
                &all_rtc_keys,
                peer,
                target_peer_asn,
                target_peer_group.as_deref(),
                target_is_ebgp,
                interpret_rfc1997,
                target_is_rr_client,
                cluster_id,
                sendable.as_ref(),
                llgr.as_ref(),
                export_pol.as_ref(),
                &metrics,
                policy_stats,
                &target_peer_label,
                &mut rtc_announce,
                &mut rtc_withdraw,
                false, // initial dump — equality check is correct
                &mut self.export_intern,
                None,
                &mut checkpoint,
            );
        }

        crate::manager::add_export_tally(&mut self.export_policy_counters, peer, export_tally);

        // Determine EoR families from this peer's sendable families, plus an
        // empty EoR for each negotiated family the session withholds: we
        // will send nothing there, and a restarting peer must not wait out
        // its RFC 4724 §4.1 selection deferral for it. Both go through the
        // same GR/ORF and convergence holds below.
        // Empty/new groups omit no preselected row. Retaining their proof
        // would charge each ordinary replay against every later local add.
        let mut unicast_deferral_exemptions = crate::fast_hash::FastMap::default();
        let omitted_unicast = member_of
            .and_then(|gid| self.group_ribs.get(&gid))
            .is_some_and(|group| {
                group.table.iter().inspect(|_| checkpoint()).any(|staged| {
                    let Some(entry) = group.adv_entry_post_backstop_for(
                        peer,
                        &staged.prefix,
                        staged.path_id,
                        rs_control_asn.zip(target_peer_asn),
                    ) else {
                        return false;
                    };
                    let family = prefix_family(&entry.route.prefix);
                    self.selection_deferred(family)
                        && !self.unicast_export_deferral_exempt(
                            entry.route,
                            &mut unicast_deferral_exemptions,
                        )
                })
            });
        let omitted_vpn = self
            .vpn_grouped_member_of(peer)
            .and_then(|gid| self.group_ribs.get(&gid))
            .is_some_and(|group| {
                let filter = self.member_rt_filter(peer);
                group
                    .table
                    .iter_vpn()
                    .inspect(|_| checkpoint())
                    .any(|route| {
                        self.selection_deferred(route.afi_safi())
                            && route.peer != peer
                            && (!group.rtc_negotiated()
                                || super::update_groups::rt_passes(
                                    filter.as_ref(),
                                    group.vpn_rt_ecs(route),
                                ))
                    })
            });
        let selection_initial_pending = late_release_join || omitted_unicast || omitted_vpn;
        // Only the actual held/refused grouped registration keeps the
        // fresh channel's exact zero; any other start is unknown until the
        // retained proof seeds real counts.
        let refused_group_seed =
            member_of.is_some() && self.group_recovery_fallback(peer).is_some();
        if let Some(session_id) = self.outbound_session_ids.get(&peer).copied()
            && let Some(record) = self.newest_live_session_mut(peer, session_id)
        {
            record.selection_initial_pending = selection_initial_pending;
            if !record
                .selection_partial_pending
                .into_iter()
                .any(|held| held)
            {
                record.selection_initial_admitted_valid &=
                    refused_group_seed && record.selection_initial_admitted == [0; 8];
                record.selection_initial_admitted = [0; 8];
            }
        }
        if self.retain_initial_group_admitted(peer) {
            self.seed_initial_group_admitted_counts(peer);
        }
        if self.private_unicast_admission_incomplete(peer) {
            self.mark_selection_partial_recovery(peer);
        }
        let mut eor_families: Vec<_> = sendable
            .iter()
            .flatten()
            .copied()
            .filter(|family| !self.selection_deferred(*family))
            .collect();
        eor_families.extend(
            self.registered_withheld_families(peer)
                .iter()
                .map(|(family, _)| *family),
        );
        // RFC 4724: a GR RESTARTER takes our EoR as "this peer's initial
        // update is complete", proceeds with route selection, and sweeps the
        // stale routes it retained from our previous session. For an
        // ORF-gated family that EoR would arrive BEFORE the gated flood
        // (which waits on the peer's first ROUTE-REFRESH, RFC 5291 §6) —
        // sweeping everything we are about to re-announce, a self-inflicted
        // blackhole window. Withhold those families' EoR; it is emitted once
        // the gate lifts and the gated flood is sent
        // (`send_route_refresh_response` / `handle_peer_orf_update`). A GR
        // helper still holding our routes stale from the previous session
        // sweeps them at this EoR the same way (RFC 4724 §4.2), so its EoR
        // waits too, up to `ORF_EOR_HOLD_CAP`. Other ORF peers keep the
        // immediate EoR — a client that never sends ROUTE-REFRESH must still
        // see EoR. This runs after `handle_peer_up`'s LLGR arm has moved a
        // peer re-establishing during LLGR back into `gr_peers`, so that
        // restarter is covered too.
        if !orf_gated.is_empty() && self.orf_initial_eor_follows_table(peer) {
            let deferred: HashSet<(rustbgpd_wire::Afi, rustbgpd_wire::Safi)> = eor_families
                .iter()
                .copied()
                .filter(|family| orf_gated.contains(family))
                .collect();
            if !deferred.is_empty() {
                eor_families.retain(|family| !deferred.contains(family));
                for family in deferred {
                    self.defer_orf_initial_eor(peer, family);
                }
            }
        }

        // Collision failback may stage the current Loc-RIB before the
        // survivor has replayed its Adj-RIB-In. Send those staged routes, but
        // keep the family EoR queued until an associated peer EoRR (or the
        // original Selection_Deferral_Timer) proves convergence.
        // The RFC 4684 §6 RT-membership hold queues VPN/EVPN EoR the same
        // way, until the peer's RT-Constrain EoR or the cap, and so does
        // the planned-restart grace window.
        let convergence_held: HashSet<_> = eor_families
            .iter()
            .copied()
            .filter(|family| self.eor_withheld(peer, *family))
            .collect();
        if !convergence_held.is_empty() {
            eor_families.retain(|family| !convergence_held.contains(family));
            for family in convergence_held {
                self.owe_eor(peer, family);
            }
        }

        if member_of.is_some() {
            self.reconcile_peer_otc_blocked(peer, &otc_prefixes, grouped_otc_blocked);
        }

        let (announce, next_hop_override) = grouped_unicast
            .unwrap_or_else(|| (unicast.announce.into(), unicast.next_hop_override.into()));
        let has_outbound_diff = !announce.is_empty()
            || !unicast.pcb_otc_blocked.is_empty()
            || evpn_complete_feed.is_some()
            || !unicast.withdraw.is_empty()
            || !fs_announce.is_empty()
            || !fs_withdraw.is_empty()
            || !evpn_announce.is_empty()
            || !evpn_withdraw.is_empty()
            || !bgpls_announce.is_empty()
            || !bgpls_withdraw.is_empty()
            || !vpn_announce.is_empty()
            || !vpn_withdraw.is_empty()
            || !labeled_announce.is_empty()
            || !labeled_withdraw.is_empty()
            || !rtc_announce.is_empty()
            || !rtc_withdraw.is_empty()
            || self.pending_otc_blocked.contains_key(&peer);
        // A cohort's group is plain: its staging already applied the
        // group-uniform RFC 9234 egress gate to every row, exactly as the
        // live pass's shared emission records (`!per_client_best`).
        let unicast_otc_prechecked = cohort.is_some();
        let announce_source_exclusion = cohort.is_some().then_some(peer);
        let shared_group_encode = cohort
            .as_deref()
            .map(|shared| std::sync::Arc::clone(&shared.encode));
        let shared_unicast_precommit = cohort.map(|shared| {
            super::distribution::SharedUnicastPrecommit {
                group_id: shared.gid,
                probe_cache: &mut shared.probe_cache,
                // A join has no prior advertised state to withdraw from.
                lazy_group_prior: Some(super::distribution::LazyCleanGroupPrior {
                    peer,
                    deltas: &[],
                }),
                paced_job: super::initial_member_replay::PacedJob::InitialReplay,
            }
        });
        if let Some(seal) = evpn_complete_feed.as_mut() {
            // Held or separately queued initial EoR still covers this feed.
            if sendable
                .as_ref()
                .is_some_and(|families| families.contains(&(Afi::L2Vpn, Safi::Evpn)))
            {
                seal.required_markers |=
                    Self::evpn_admitted_marker_bits(&[(Afi::L2Vpn, Safi::Evpn)], &[]);
            }
        }
        // The dump and its End-of-RIB are one whole-table operation; an
        // empty table sends the End-of-RIB as a marker alone.
        let mut operation = None;
        let admitted = if behind_live_operation {
            Err(super::outbound_credit::CREDIT_REFUSAL)
        } else if has_outbound_diff {
            self.begin_outbound_operation(peer, 1 + usize::from(!eor_families.is_empty()))
                .map(|admitted| operation.insert(admitted).slot())
        } else {
            Ok(None)
        };
        let batch = has_outbound_diff.then(|| OutboundCommitBatch {
            local_sources: unicast.local_sources,
            otc_blocked: unicast.pcb_otc_blocked,
            force_unicast_replay: true,
            unicast_otc_prechecked,
            announce_source_exclusion,
            shared_group_encode,
            exact_export_snapshot: unicast.exact_export_snapshot,
            withdraw: unicast.withdraw,
            flowspec_announce: fs_announce,
            flowspec_withdraw: fs_withdraw,
            evpn_announce: evpn_announce.into(),
            evpn_withdraw,
            evpn_complete_feed,
            bgpls_announce,
            bgpls_withdraw,
            vpn_announce: vpn_announce.into(),
            vpn_withdraw,
            labeled_announce,
            labeled_withdraw,
            rtc_announce,
            rtc_withdraw,
            ..OutboundCommitBatch::with_unicast_and_sources(
                announce,
                next_hop_override,
                unicast.received_source_path_ids,
            )
        });
        let sent = match (admitted, batch) {
            (Err(failure), batch) => {
                // A refused dump's staged table retires at checkpoints, as a
                // refused send's does.
                if let Some(mut batch) = batch {
                    batch.retire_with(
                        &mut checkpoint,
                        #[cfg(test)]
                        None,
                    );
                }
                self.outbound_commit_failed(peer, failure)
            }
            (Ok(slot), Some(batch)) => self
                .try_send_and_commit_outbound_update_with_group_prior_and_otc_scope(
                    peer,
                    OutboundCommitBatch { slot, ..batch },
                    crate::fast_hash::FastSet::default(),
                    shared_unicast_precommit,
                    member_of.is_none().then_some(&otc_prefixes),
                    None,
                    None,
                ),
            (Ok(_), None) => Ok(false),
        };
        export_memo.retire_with(&mut checkpoint);
        if let Err(failure) = sent {
            if failure == super::outbound_credit::CREDIT_REFUSAL {
                debug!(%peer, reason = failure.as_str(), "initial dump deferred behind a live whole-table update — marking dirty");
            } else {
                warn!(%peer, reason = failure.as_str(), "initial dump not sent — marking dirty");
            }
            for f in &eor_families {
                self.owe_eor(peer, *f);
            }
            self.mark_outbound_dirty(peer);
            super::retire_policy_filtered_routes_with_readiness(
                &mut current_policy_filtered_routes,
                &readiness,
            );
            return;
        }
        self.update_policy_filtered_routes_for_prefixes(
            peer,
            &all_prefixes,
            &current_policy_filtered_routes,
        );
        super::retire_policy_filtered_routes_with_readiness(
            &mut current_policy_filtered_routes,
            &readiness,
        );
        let owned_evpn_covered = !evpn_coverage_required || self.evpn_feed_is_current(peer);
        if !self.dirty_peers.contains(&peer)
            && !self.retain_initial_group_admitted(peer)
            && owned_evpn_covered
            && self.finish_evpn_recovery(peer)
        {
            self.release_group_admitted_keys(peer);
        }

        // The markers of the families this table covers follow it, in its
        // operation. One that a hold kept out above stays owed, and so does
        // the EVPN one while the table left its coverage open.
        if !eor_families.is_empty() {
            for family in eor_families {
                self.owe_eor(peer, family);
            }
            self.settle_eor(
                peer,
                EorTrigger::InitialTable {
                    operation: operation.as_mut(),
                    evpn_covered: owned_evpn_covered,
                },
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manager::{LiveSessionRecord, SuspendedOrf};
    use crate::test_support::peer_v4;
    use rustbgpd_telemetry::BgpMetrics;
    use std::collections::{HashMap, HashSet};
    use std::time::Duration;

    const V4: (Afi, Safi) = (Afi::Ipv4, Safi::Unicast);
    const PEER: PeerId = peer_v4(Ipv4Addr::new(10, 0, 0, 1));

    fn manager() -> RibManager {
        let (_tx, rx) = mpsc::channel(8);
        let (_query_tx, query_rx) = mpsc::channel(8);
        RibManager::new(rx, query_rx, None, None, BgpMetrics::new())
    }

    /// The session of `PEER` that became the newest again.
    fn returned_session() -> LiveSessionRecord {
        let (tx, _rx) = mpsc::channel(64);
        let mut record = LiveSessionRecord::test_record(65000, tx);
        record.sendable_families = vec![V4];
        record
    }

    /// Validated `FlowSpec` rules wait while unicast selection of the same
    /// address family is held.
    #[test]
    fn a_unicast_hold_also_holds_validated_flowspec() {
        let mut manager = manager()
            .with_flowspec_validation(65000)
            .with_selection_deferral(crate::manager::SelectionDeferralConfig {
                timeout: Duration::from_secs(60),
                waiters: vec![crate::manager::SelectionDeferralWaiterConfig {
                    peer: peer_v4(Ipv4Addr::new(10, 0, 0, 2)).into(),
                    families: vec![V4],
                }],
            });
        manager.planned_restart_deadline = None;
        assert!(manager.helper_stale_family_may_hold(PEER, (Afi::Ipv4, Safi::FlowSpec)));
        assert!(!manager.helper_stale_family_may_hold(PEER, (Afi::Ipv6, Safi::FlowSpec)));
    }

    /// A session that becomes the newest again has back its prefix filters,
    /// its wait for one and the End-of-RIB deadline of that wait.
    #[test]
    fn a_returned_session_has_its_prefix_filter_state_back() {
        let mut manager = manager();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        let mut record = returned_session();
        record.negotiated_orf_recv = vec![V4];
        record.suspended_orf = Some(Box::new(SuspendedOrf {
            filters: Some(HashMap::from([(V4, crate::orf::OrfFilterSet::default())])),
            gated: Some(HashSet::from([V4])),
            eor_deadline: Some(deadline),
            eor_cap_passed: false,
        }));
        manager.live_sessions.insert(PEER, vec![record]);
        manager.register_active_session(PEER, ActiveSessionRegistration::PeerUp);
        assert!(manager.peer_orf_filters.contains_key(&PEER));
        assert!(manager.peer_orf_pending.contains_key(&PEER));
        assert_eq!(manager.orf_eor_hold.get(&PEER), Some(&deadline));
    }

    /// A peer that returns from a graceful restart gets its own configured
    /// time to resend its routes.
    #[test]
    fn a_returned_peer_gets_its_configured_stale_routes_time() {
        let mut manager = manager();
        manager.live_sessions.insert(PEER, vec![returned_session()]);
        manager.gr_peers.insert(PEER, HashSet::from([V4]));
        let config = crate::manager::helpers::LlgrPeerConfig {
            peer_llgr_capable: false,
            peer_llgr_families: Vec::new(),
            local_llgr_stale_time: 0,
            stale_routes_time: 42,
        };
        manager.llgr_peer_config.insert(PEER, config);
        manager.register_active_session(PEER, ActiveSessionRegistration::PeerUp);
        assert_eq!(manager.gr_stale_timers[&PEER].seconds, 42);
    }
}
