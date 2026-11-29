//! Keep config intents and session ends in admission order without buffering
//! any primary route updates. The pending writer's old policy remains
//! authoritative.
use super::{PeerId, RibManager, RibUpdate};
use rustbgpd_telemetry::metrics::RibActorTurnKind;

// Each intent can carry a whole policy batch. Keep this window small even
// when the route-ingest mailbox has thousands of slots.
const MAX_DEFERRED_INTENTS: usize = 8;

#[cfg(feature = "bench-internals")]
thread_local! {
    static SOURCE_POLICY_DEFERRALS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Policy commands admitted on this thread while a committed source still owns
/// the retirement slot. Receiver tests use this to verify an actual overlap.
#[cfg(feature = "bench-internals")]
#[must_use]
pub fn source_retirement_policy_deferrals() -> usize {
    SOURCE_POLICY_DEFERRALS.with(std::cell::Cell::get)
}

pub(super) enum Intake {
    Apply,
    Retain,
    Hold,
}

#[derive(Default)]
pub(super) enum HeldHead {
    #[default]
    Open,
    /// The primary envelope is already in the parked FIFO.
    Primary,
    General(Box<RibUpdate>),
}

impl HeldHead {
    pub(super) fn general(&self) -> Option<&RibUpdate> {
        match self {
            Self::General(head) => Some(head),
            Self::Open | Self::Primary => None,
        }
    }

    fn take_general(&mut self) -> Option<RibUpdate> {
        match std::mem::take(self) {
            Self::General(head) => Some(*head),
            other => {
                *self = other;
                None
            }
        }
    }
}

fn operation(mut message: &RibUpdate) -> &RibUpdate {
    loop {
        match message {
            RibUpdate::SessionRoutes { routes, .. } => message = routes,
            #[cfg(feature = "bench-internals")]
            RibUpdate::BenchVpnAdmissionWithCredit { update, .. } => message = update,
            _ => return message,
        }
    }
}

fn session_end(message: &RibUpdate) -> bool {
    matches!(
        message,
        RibUpdate::PeerDown { .. }
            | RibUpdate::PeerGracefulRestart { .. }
            | RibUpdate::LateSessionEnd(_)
    )
}

fn ordered_peer(next: &RibUpdate) -> Option<PeerId> {
    match next {
        RibUpdate::PeerDeleted { peer, .. }
        | RibUpdate::ReleasePeer { peer }
        | RibUpdate::RebindPeer { peer, .. }
        | RibUpdate::RefreshPeerOutbound { peer, .. }
        | RibUpdate::ReplayPeerOutbound { peer, .. }
        | RibUpdate::ConfirmPeerOutbound { peer, .. } => Some(*peer),
        _ => next.session_peer(),
    }
}

fn plain_route_input(message: &RibUpdate) -> bool {
    match message {
        RibUpdate::WireRoutesReceived(batch) => {
            batch.flowspec_announced.is_empty() && batch.flowspec_withdrawn.is_empty()
        }
        RibUpdate::RoutesReceived {
            flowspec_announced,
            flowspec_withdrawn,
            ..
        } => flowspec_announced.is_empty() && flowspec_withdrawn.is_empty(),
        RibUpdate::VpnRoutesReceived { .. } | RibUpdate::LabeledRoutesReceived { .. } => true,
        _ => false,
    }
}

impl RibManager {
    pub(super) fn session_end_retained(&self) -> bool {
        self.first_group_deferred_intents.iter().any(session_end)
    }

    /// Give the pending owner every turn so that a retained session end
    /// replays next. Without an owner the replay is already due at the next
    /// turn and nothing would clear the seal.
    pub(super) fn seal_behind_retained_session_end(&mut self) -> bool {
        let seal = self.session_end_retained()
            && (self.first_group_pending_writer().is_some()
                || self.optional_retirement_orders_intake());
        if seal {
            self.seal_first_group_commit_frontier();
        }
        seal
    }

    /// Intake for the primary FIFO. Only unicast, labeled, VPN and EVPN route
    /// input from other peers' sessions passes a retained session end.
    /// Everything else holds the head, as it did behind a held end: reads and
    /// commands can be teardown barriers, an End-of-RIB can release a
    /// selection deferral the teardown would re-arm, and a `FlowSpec` rule
    /// can be validated against the ended session's unicast route.
    pub(super) fn first_group_primary_intake(&self, message: &RibUpdate) -> Intake {
        let intake = self.first_group_intake(message);
        if !self.session_end_retained() || self.first_group_replay_due() {
            return intake;
        }
        let next = operation(message);
        let passes = match intake {
            Intake::Apply => plain_route_input(next),
            // Policy commands and session ends replay in admission order. A
            // family unlock or slow-state clear changes what later route
            // input exports, so it keeps the FIFO behind it.
            Intake::Retain => next.actor_turn_kind() != RibActorTurnKind::PeerState,
            Intake::Hold => true,
        };
        if passes { intake } else { Intake::Hold }
    }

    fn first_group_intent_has_room(&self) -> bool {
        self.first_group_deferred_intents.len() < self.rx.max_capacity().min(MAX_DEFERRED_INTENTS)
    }

    pub(super) fn retain_first_group_intent(&mut self, intent: RibUpdate) {
        debug_assert!(self.first_group_intent_has_room());
        #[cfg(feature = "bench-internals")]
        if self.transition_source_retiring().is_some()
            && operation(&intent).actor_turn_kind() == RibActorTurnKind::OutboundPolicy
        {
            SOURCE_POLICY_DEFERRALS.with(|count| count.set(count.get() + 1));
        }
        self.first_group_deferred_intents.push_back(intent);
    }

    /// A committed source is unreachable. Until a policy command needs its slot,
    /// no input depends on its remaining pages. Retained session ends from an
    /// earlier owner can still replay before a later policy command.
    pub(super) fn source_retirement_holds_policy(&self) -> bool {
        self.transition_source_retiring().is_some()
            && self
                .first_group_deferred_intents
                .front()
                .or(self.first_group_held_head.general())
                .is_some_and(|head| {
                    operation(head).actor_turn_kind() == RibActorTurnKind::OutboundPolicy
                })
    }

    /// Keep later general-lane work in its mailbox until an observed, parked
    /// primary head has been charged. This outlives the source and its eight
    /// retained intents: otherwise replay can pop a later general head first.
    pub(super) fn hold_first_group_primary_head(&mut self) {
        if self.source_retirement_holds_policy() && self.first_group_held_head.general().is_none() {
            self.first_group_held_head = HeldHead::Primary;
        }
        self.seal_first_group_commit_frontier();
    }

    pub(super) fn can_receive_first_group_general(&self) -> bool {
        matches!(self.first_group_held_head, HeldHead::Open) && !self.first_group_replay_due()
    }

    pub(super) fn source_retirement_barrier(&self) -> bool {
        self.first_group_held_head.general().is_some()
            || self.first_group_deferred_intents.iter().any(|intent| {
                !matches!(
                    operation(intent),
                    RibUpdate::PrepareExportPolicyDestination { .. }
                )
            })
    }

    /// Any retained intent or held general head with no pending writer and
    /// no optional retirement. A due replay precedes new primary work, and
    /// no cold build starts on a busy turn until it has run.
    pub(super) fn first_group_replay_due(&self) -> bool {
        (!self.first_group_deferred_intents.is_empty()
            || self.first_group_held_head.general().is_some())
            && self.first_group_pending_writer().is_none()
            && !self.optional_retirement_orders_intake()
            && !self.source_retirement_holds_policy()
    }

    /// The actor serves these before accepting new primary work, honoring its
    /// ordinary transition and delivery fences. Their admission was charged
    /// when received, including for an intent coexisting with a commit cutoff.
    pub(super) fn take_first_group_deferred_intent(&mut self) -> Option<RibUpdate> {
        if !self.first_group_replay_due() || !self.pending_route_batches.is_empty() {
            return None;
        }
        self.first_group_deferred_intents
            .pop_front()
            .or_else(|| self.first_group_held_head.take_general())
    }

    /// Shared by both lanes. The general lane has no order against the
    /// primary FIFO, so its reads are not held behind a retained session end.
    /// A hold leaves the complete original envelope at head.
    pub(super) fn first_group_intake(&self, message: &RibUpdate) -> Intake {
        let writer = self.first_group_pending_writer().map(operation);
        let retiring_optional = self.optional_retirement_orders_intake();
        let next = operation(message);
        let room = self.first_group_intent_has_room();
        if self.transition_source_retiring().is_some() {
            if self.first_group_held_head.general().is_some()
                || self.first_group_commit_remaining == Some(0)
            {
                return Intake::Hold;
            }
            if next.actor_turn_kind() == RibActorTurnKind::OutboundPolicy {
                return if room { Intake::Retain } else { Intake::Hold };
            }
            if self.source_retirement_holds_policy()
                && (self.source_retirement_barrier()
                    || !(plain_route_input(next)
                        || next.actor_turn_kind() == RibActorTurnKind::Query
                        || self.other_session_can_pass_prepares(next)))
            {
                return Intake::Hold;
            }
            return Intake::Apply;
        }
        if writer.is_none() && !retiring_optional {
            return Intake::Apply;
        }
        // A held general head was admitted after the retained intents. A
        // replayed intent can own another preparation before that head runs.
        // Keep newer admissions behind it across both preparations.
        if self.first_group_held_head.general().is_some() {
            return Intake::Hold;
        }
        let kind = next.actor_turn_kind();
        if self.accepted_reload_build() {
            return self.reload_route_intake(next);
        }
        // A late writer may rebuild the evicted table. Keep its original
        // request and reply until the last allocation releases the slot.
        if kind == RibActorTurnKind::OutboundPolicy
            || (retiring_optional
                && matches!(
                    next,
                    RibUpdate::PeerSlowState { slow: false, .. }
                        | RibUpdate::PeerFamilySendable { .. }
                ))
        {
            return if room { Intake::Retain } else { Intake::Hold };
        }
        // A session end is one small message that only has to follow the
        // writer and its own peer's earlier input. Holding it at the FIFO head
        // would make every other peer's routes wait for the rest of the build.
        // Retained, it replays in admission order after the writer commits,
        // and the peer check below keeps that peer's later messages behind it.
        let behind_writer = if room && session_end(next) {
            Intake::Retain
        } else {
            Intake::Hold
        };
        let peer = ordered_peer(next);
        // Even a route receipt/EoR from this session follows its older
        // family activation or slow-state change. Other routes can enter the
        // normal old-policy distribution pass before commit.
        if let Some(peer) = peer
            && (writer.and_then(RibUpdate::session_peer) == Some(peer)
                || self
                    .first_group_deferred_intents
                    .iter()
                    .any(|intent| intent.session_peer() == Some(peer)))
        {
            return behind_writer;
        }
        if matches!(
            kind,
            RibActorTurnKind::Routes | RibActorTurnKind::EndOfRib | RibActorTurnKind::Query
        ) {
            return Intake::Apply;
        }
        if matches!(
            next,
            RibUpdate::BeginClose | RibUpdate::RetireEorGraceInterface { .. }
        ) {
            return Intake::Hold;
        }
        if let Some(peer) = peer
            && (writer
                .is_some_and(|writer| self.first_group_writer_affects_peer(writer, peer, next))
                || self.first_group_deferred_intents.iter().any(|intent| {
                    self.first_group_writer_affects_peer(operation(intent), peer, next)
                })
                || self
                    .first_group_build
                    .as_ref()
                    .is_some_and(|job| self.mutation_targets_first_group(next, job.gid)))
        {
            return behind_writer;
        }
        Intake::Apply
    }

    // A queued Prepare resolves its target's current group at replay. A different
    // session's lifecycle, refresh or EoR can change the live table before then.
    fn other_session_can_pass_prepares(&self, next: &RibUpdate) -> bool {
        // Non-plain route inputs keep the existing selection/validation barrier.
        // Rebind changes the endpoint against which an export policy can match.
        next.actor_turn_kind() != RibActorTurnKind::Routes
            && !matches!(next, RibUpdate::RebindPeer { .. })
            && ordered_peer(next).is_some_and(|peer| {
                self.first_group_deferred_intents.iter().all(|intent| {
                    !self.first_group_writer_affects_peer(operation(intent), peer, next)
                })
            })
    }

    fn reload_route_intake(&self, next: &RibUpdate) -> Intake {
        let peer = match next {
            RibUpdate::WireRoutesReceived(batch)
                if batch.evpn_announced.is_empty() && batch.evpn_withdrawn.is_empty() =>
            {
                batch.peer
            }
            RibUpdate::RoutesReceived {
                peer,
                evpn_announced,
                evpn_withdrawn,
                ..
            } if evpn_announced.is_empty() && evpn_withdrawn.is_empty() => *peer,
            _ => return Intake::Hold,
        };
        // A replayed reload can leave previously admitted commands behind it.
        // Only another session's teardown can be passed by ordinary unicast.
        // An older policy or family change can affect any source's exports.
        let can_pass = plain_route_input(next)
            && self.first_group_deferred_intents.iter().all(|intent| {
                session_end(intent) && intent.session_peer().is_some_and(|ended| ended != peer)
            });
        if can_pass {
            Intake::Apply
        } else {
            Intake::Hold
        }
    }

    fn first_group_writer_affects_peer(
        &self,
        writer: &RibUpdate,
        peer: PeerId,
        next: &RibUpdate,
    ) -> bool {
        let attached = |attachments: &std::collections::BTreeMap<
            crate::PeerEndpoint,
            Vec<std::sync::Arc<str>>,
        >| {
            self.peer_has_conditional_advertisements(peer)
                || peer
                    .endpoint()
                    .is_some_and(|endpoint| attachments.contains_key(&endpoint))
                || matches!(next, RibUpdate::RebindPeer { .. })
        };
        match writer {
            RibUpdate::ReplacePeerExportPolicy { peer: target, .. }
            | RibUpdate::PrepareExportPolicyDestination { peer: target, .. }
            | RibUpdate::DiscardPreparedExportPolicyDestination { peer: target, .. } => {
                *target == peer
            }
            RibUpdate::ReplacePeerExportPolicies { replacements, .. }
            | RibUpdate::ReplacePeerExportPoliciesAuthoritatively { replacements, .. }
            | RibUpdate::ApplyPacedExportPolicies { replacements, .. }
            | RibUpdate::RestorePeerExportPoliciesAuthoritatively { replacements, .. }
            | RibUpdate::RestorePacedExportPolicies { replacements, .. } => {
                replacements.iter().any(|r| r.peer == peer)
            }
            RibUpdate::ReevaluatePeerExportPolicies { peers, .. } => peers.contains(&peer),
            RibUpdate::InstallConditionalAdvertisements { set, .. } => attached(&set.attachments),
            RibUpdate::RestoreConditionalAdvertisements { capture, .. } => {
                attached(&capture.attachments)
            }
            RibUpdate::ReobserveConditionalAdvertisements { .. }
            | RibUpdate::PrepareOutboundPrefixLimits { .. }
            | RibUpdate::ApplyOutboundPrefixLimits { .. } => true,
            _ => writer.session_peer() == Some(peer),
        }
    }

    pub(super) fn first_group_allows_lookahead(&mut self) -> bool {
        if self.first_group_replay_due() {
            return false;
        }
        if self
            .parked
            .head()
            .is_some_and(|head| matches!(self.first_group_primary_intake(head), Intake::Hold))
        {
            self.hold_first_group_primary_head();
            return false;
        }
        true
    }
}
