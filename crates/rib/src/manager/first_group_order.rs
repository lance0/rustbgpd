//! Keep config intents and session ends in admission order without buffering
//! any primary route updates. The pending writer's old policy remains
//! authoritative.
use super::intake::{Input, operation, resend, session_end, waits_beside_fifo};
use super::{PeerId, RibManager, RibUpdate};
use rustbgpd_telemetry::metrics::RibActorTurnKind;
use rustbgpd_wire::{Afi, Safi};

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

fn ordered_peer(next: &RibUpdate) -> Option<PeerId> {
    match next {
        RibUpdate::PeerDeleted { peer, .. }
        | RibUpdate::ReleasePeer { peer }
        | RibUpdate::RebindPeer { peer, .. }
        | RibUpdate::RefreshPeerOutbound { peer, .. }
        | RibUpdate::OperatorRefreshOutbound { peer, .. }
        | RibUpdate::ReplayPeerOutbound { peer, .. } => Some(*peer),
        _ => next.session_peer(),
    }
}

/// The final primary intake decision after the writer's affects check:
/// peer-scoped state and independent global mutations apply; every other
/// message holds. Exhaustive so a new variant must be classified here.
#[expect(
    clippy::too_many_lines,
    reason = "one exhaustive arm per RibUpdate variant keeps intake scope compile-checked"
)]
fn applies_before_writer(next: &RibUpdate) -> bool {
    match next {
        RibUpdate::SessionRoutes { routes, .. } => routes.session_peer().is_some(),
        RibUpdate::LateSessionEnd(end) => end.session_peer().is_some(),
        #[cfg(feature = "bench-internals")]
        RibUpdate::BenchVpnAdmissionWithCredit { .. } => false,
        RibUpdate::PublishDampeningOwners { .. }
        | RibUpdate::PrepareDampeningEnable { .. }
        | RibUpdate::CompleteDampeningEnable { .. }
        | RibUpdate::WireRoutesReceived(..)
        | RibUpdate::RoutesReceived { .. }
        | RibUpdate::BgpLsRoutesReceived { .. }
        | RibUpdate::VpnRoutesReceived { .. }
        | RibUpdate::LabeledRoutesReceived { .. }
        | RibUpdate::RtcRoutesReceived { .. }
        | RibUpdate::PeerDown { .. }
        | RibUpdate::PeerDeleted { .. }
        | RibUpdate::ReleasePeer { .. }
        | RibUpdate::RebindPeer { .. }
        | RibUpdate::PeerUp { .. }
        | RibUpdate::PeerFamilySendable { .. }
        | RibUpdate::PeerOrfUpdate { .. }
        | RibUpdate::PeerSlowState { .. }
        | RibUpdate::SetPeerSessionExportPolicy { .. }
        | RibUpdate::SetPeerSourceContext { .. }
        | RibUpdate::SetPeerBmpRibInPostContext { .. }
        | RibUpdate::SetLiveBmpContext { .. }
        | RibUpdate::SetBmpSources { .. }
        | RibUpdate::SetPeerPolicyContext { .. }
        | RibUpdate::SetPeerExportPolicyCounters { .. }
        | RibUpdate::SetPeerExportContext { .. }
        | RibUpdate::SetPeerWithheldFamilies { .. }
        | RibUpdate::SetPeerRsControl { .. }
        | RibUpdate::SetPeerExportEncoder { .. }
        | RibUpdate::SetPeerGracefulRestartContext { .. }
        | RibUpdate::SetPeerEnhancedRouteRefresh { .. }
        | RibUpdate::InjectRoute { .. }
        | RibUpdate::WithdrawInjected { .. }
        | RibUpdate::InjectLeasedRoute { .. }
        | RibUpdate::ExpireInjectionLeases { .. }
        | RibUpdate::UpdateConfiguredRoutes { .. }
        | RibUpdate::MarkReplayComplete { .. }
        | RibUpdate::EndOfRib { .. }
        | RibUpdate::PeerGracefulRestart { .. }
        | RibUpdate::ReplayPeerOutbound { .. }
        | RibUpdate::RefreshPeerOutbound { .. }
        | RibUpdate::OperatorRefreshOutbound { .. }
        | RibUpdate::RouteRefreshRequest { .. }
        | RibUpdate::BeginRouteRefresh { .. }
        | RibUpdate::EndRouteRefresh { .. }
        | RibUpdate::RouteRefreshTimeout { .. }
        | RibUpdate::NextHopSnapshot { .. }
        | RibUpdate::ValidationTables { .. }
        | RibUpdate::InjectFlowSpec { .. }
        | RibUpdate::WithdrawFlowSpec { .. }
        | RibUpdate::InjectLeasedFlowSpec { .. }
        | RibUpdate::InjectGuardedFlowSpec { .. }
        | RibUpdate::WithdrawGuardedFlowSpec { .. }
        | RibUpdate::InjectVpn { .. }
        | RibUpdate::WithdrawVpn { .. }
        | RibUpdate::InjectEvpn { .. }
        | RibUpdate::WithdrawEvpn { .. } => true,
        RibUpdate::CaptureRetainedRedial { .. }
        | RibUpdate::EndRetainedThrough { .. }
        | RibUpdate::RetireEorGraceInterface { .. }
        | RibUpdate::BeginClose { .. }
        | RibUpdate::CloseOutbound
        | RibUpdate::QueryRoutesPage { .. }
        | RibUpdate::QueryBestRoutes { .. }
        | RibUpdate::QueryBestRoutesPage { .. }
        | RibUpdate::QueryFibInstallCandidates { .. }
        | RibUpdate::QueryFibInstallCandidatesPage { .. }
        | RibUpdate::QueryDataplaneVersions { .. }
        | RibUpdate::QueryPeerGroupsVersioned { .. }
        | RibUpdate::QueryBestRoutesExact { .. }
        | RibUpdate::QueryFibInstallCandidatesExact { .. }
        | RibUpdate::QueryInstalledExportChain { .. }
        | RibUpdate::QueryPeerGroups { .. }
        | RibUpdate::ExplainBestPath { .. }
        | RibUpdate::LookupBestPath { .. }
        | RibUpdate::ExplainAdvertisedRoute { .. }
        | RibUpdate::QueryLocalRouteExport { .. }
        | RibUpdate::QueryLocalFlowSpecExport { .. }
        | RibUpdate::QueryLeasedKeys { .. }
        | RibUpdate::SubscribeRouteEvents { .. }
        | RibUpdate::SubscribeFibCandidateChanges { .. }
        | RibUpdate::SubscribeVpnChanges { .. }
        | RibUpdate::QueryRouteEventHistory { .. }
        | RibUpdate::SubscribeEvpnRouteEvents { .. }
        | RibUpdate::QueryEvpnRouteEventHistory { .. }
        | RibUpdate::QueryLocRibCount { .. }
        | RibUpdate::QueryBmpPeerStats { .. }
        | RibUpdate::QueryAdvertisedCount { .. }
        | RibUpdate::QueryPeerRetainedStale { .. }
        | RibUpdate::QueryPeerRetention { .. }
        | RibUpdate::ConfirmImportRollbackTeardown { .. }
        | RibUpdate::QueryPeerRetentions { .. }
        | RibUpdate::QueryPeerUpdateGroup { .. }
        | RibUpdate::QueryPeerOutboundState { .. }
        | RibUpdate::QueryNeighborRibSnapshots { .. }
        | RibUpdate::QueryOutboundConvergence { .. }
        | RibUpdate::QueryRestartRecovery { .. }
        | RibUpdate::QueryUpdateGroupSnapshot { .. }
        | RibUpdate::PrepareOutboundPrefixLimits { .. }
        | RibUpdate::StageOutboundPrefixLimits { .. }
        | RibUpdate::ApplyOutboundPrefixLimits { .. }
        | RibUpdate::RestoreOutboundPrefixLimits { .. }
        | RibUpdate::ForgetOutboundPrefixLimit { .. }
        | RibUpdate::ReplacePeerExportPolicy { .. }
        | RibUpdate::ReplacePeerExportPolicies { .. }
        | RibUpdate::ReplacePeerExportPoliciesAuthoritatively { .. }
        | RibUpdate::ApplyPacedExportPolicies { .. }
        | RibUpdate::RestorePeerExportPolicies { .. }
        | RibUpdate::RestorePeerExportPoliciesAuthoritatively { .. }
        | RibUpdate::RestorePacedExportPolicies { .. }
        | RibUpdate::PrepareExportPolicyDestination { .. }
        | RibUpdate::DiscardPreparedExportPolicyDestination { .. }
        | RibUpdate::ReevaluatePeerExportPolicies { .. }
        | RibUpdate::SetExportReloadHolds { .. }
        | RibUpdate::InstallConditionalAdvertisements { .. }
        | RibUpdate::RestoreConditionalAdvertisements { .. }
        | RibUpdate::ReobserveConditionalAdvertisements { .. }
        | RibUpdate::QueryFlowSpecRoutes { .. }
        | RibUpdate::QueryAdvertisedFlowSpecRoutes { .. }
        | RibUpdate::QueryReceivedFlowSpecRoutes { .. }
        | RibUpdate::QueryFlowSpecRoutesPage { .. }
        | RibUpdate::QueryReceivedFlowSpecRoutesPage { .. }
        | RibUpdate::ExplainEvpnRoute { .. }
        | RibUpdate::ExplainVpnBestPath { .. }
        | RibUpdate::QueryEvpnRemoteMacs { .. }
        | RibUpdate::QueryEvpnRoutes { .. }
        | RibUpdate::QueryEvpnSessionsSynced { .. }
        | RibUpdate::QueryEvpnEsSnapshot { .. }
        | RibUpdate::QueryEvpnRoutesPage { .. }
        | RibUpdate::QueryEvpnDataplaneRoutes { .. }
        | RibUpdate::QueryVpnRoutesPage { .. }
        | RibUpdate::QueryVpnBest { .. }
        | RibUpdate::QueryVpnBestPage { .. }
        | RibUpdate::QueryLabeledRoutesPage { .. }
        | RibUpdate::QueryBgpLsRoutesPage { .. }
        | RibUpdate::QueryRtcRoutesPage { .. }
        | RibUpdate::QueryOrrTopologyNodesPage { .. }
        | RibUpdate::QueryOrrTopologyLinksPage { .. }
        | RibUpdate::QueryOrrStatus { .. }
        | RibUpdate::QueryConditionalAdvertisements { .. }
        | RibUpdate::QueryMrtSnapshotChunk { .. }
        | RibUpdate::QueryWarmMrtSnapshot { .. }
        | RibUpdate::QueryBmpLocRibDump { .. }
        | RibUpdate::QueryBmpInPostDump { .. }
        | RibUpdate::QueryBmpLocRibStats { .. } => false,
        #[cfg(test)]
        RibUpdate::TestQueryVpnAdvertised { .. }
        | RibUpdate::TestQueryPeerOutboundDirty { .. }
        | RibUpdate::TestQueryPeerOutboundOwed { .. }
        | RibUpdate::TestQueryPolicyTransitionStats { .. }
        | RibUpdate::TestQueryUncommittedPolicyTransitionGroups { .. } => false,
        #[cfg(any(test, feature = "bench-internals"))]
        RibUpdate::TestQueryOutboundHealth { .. } => false,
        #[cfg(feature = "history-pages")]
        RibUpdate::HistoryVpnScanPending { .. } => false,
    }
}

impl RibManager {
    pub(super) fn session_end_retained(&self) -> bool {
        self.first_group_deferred_intents.iter().any(session_end)
    }

    /// A session end or a resend request waits for the pending writer, so
    /// sustained input must not postpone the commit.
    pub(super) fn input_waits_beside_fifo(&self) -> bool {
        self.first_group_deferred_intents
            .iter()
            .any(waits_beside_fifo)
    }

    /// Give the pending owner every turn so that a waiting session end or
    /// resend request replays next. Without an owner the replay is already
    /// due at the next turn and nothing would clear the seal.
    pub(super) fn seal_behind_waiting_input(&mut self) -> bool {
        let seal = self.input_waits_beside_fifo()
            && (self.first_group_pending_writer().is_some()
                || self.optional_retirement_orders_intake());
        if seal {
            self.seal_first_group_commit_frontier();
        }
        seal
    }

    /// Intake for the primary FIFO. From other peers' sessions, unicast,
    /// labeled, VPN and EVPN route input passes a retained session end, and
    /// so does a unicast End-of-RIB while no selection deferral may hold.
    /// Another session end or a resend request waits behind it in the window.
    /// Everything else holds the head, as it did behind a held end: reads and
    /// commands can be teardown barriers, an End-of-RIB can release a
    /// selection deferral the teardown would re-arm, and a `FlowSpec` rule
    /// can be validated against the ended session's unicast route.
    #[cfg(test)]
    pub(super) fn first_group_primary_intake(&self, message: &RibUpdate) -> Intake {
        self.primary_intake_for(&Input::new(message))
    }

    pub(super) fn primary_intake_for(&self, input: &Input<'_>) -> Intake {
        let next = input.op;
        let mut intake = self.intake_for(input);
        // The peer manager asks here to learn that the RIB has handled an
        // earlier family unlock of the same peer, so this read replays after
        // it. The API asks on the general lane and waits for neither.
        if matches!(intake, Intake::Apply)
            && let RibUpdate::QueryInstalledExportChain { peer, .. } = next
            && self.holds_earlier_input_of(*peer)
        {
            intake = if self.first_group_intent_has_room() {
                Intake::Retain
            } else {
                Intake::Hold
            };
        }
        if !self.session_end_retained() || self.first_group_replay_due() {
            return intake;
        }
        let passes = match intake {
            Intake::Apply => {
                input.routes().passes_retained_end() || self.marker_passes_retained_end(next)
            }
            // Policy commands and session ends replay in admission order. A
            // family unlock or slow-state clear changes what later route
            // input exports, so it keeps the FIFO behind it.
            Intake::Retain => next.actor_turn_kind() != RibActorTurnKind::PeerState,
            Intake::Hold => true,
        };
        if passes {
            intake
        } else if waits_beside_fifo(next) && self.first_group_intent_has_room() {
            Intake::Retain
        } else {
            Intake::Hold
        }
    }

    /// A unicast End-of-RIB sweeps only its own peer's stale routes, as if
    /// that peer had withdrawn them. A selection deferral is what makes it
    /// matter to other sessions: the teardown can re-arm one. It cannot
    /// lengthen the wait for returning route sources (`eor_sources`), and an
    /// ended source that still owes its End-of-RIB stays in that wait.
    fn marker_passes_retained_end(&self, next: &RibUpdate) -> bool {
        matches!(
            next,
            RibUpdate::EndOfRib {
                afi: Afi::Ipv4 | Afi::Ipv6,
                safi: Safi::Unicast,
                ..
            }
        ) && !self
            .selection_deferral
            .as_ref()
            .is_some_and(super::selection_deferral::SelectionDeferral::may_hold)
    }

    /// The pending writer or a retained intent came from `peer`'s session
    /// and must run before its later input. A resend request does not: its
    /// answer also covers what arrived after it.
    fn holds_earlier_input_of(&self, peer: PeerId) -> bool {
        self.first_group_pending_writer()
            .map(operation)
            .into_iter()
            .chain(&self.first_group_deferred_intents)
            .any(|earlier| earlier.session_peer() == Some(peer) && !resend(earlier))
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
        // Nothing holds a resend request any more, so give it back its place
        // at the FIFO head, with any session end behind it. There, queued
        // refreshes share one table walk and small UPDATEs can pass them.
        // A due timer has already counted these admissions: replay them here.
        if matches!(self.first_group_held_head, HeldHead::Open)
            && !self.expiry_cutoffs.armed()
            && self
                .first_group_deferred_intents
                .front()
                .is_some_and(resend)
            && self
                .first_group_deferred_intents
                .iter()
                .all(waits_beside_fifo)
        {
            while let Some(message) = self.first_group_deferred_intents.pop_back() {
                self.parked.put(message);
            }
            return None;
        }
        // What a replayed command waited for is done. A cutoff set for that
        // wait has no owner left that would clear it.
        self.clear_first_group_commit_frontier();
        self.first_group_deferred_intents
            .pop_front()
            .or_else(|| self.first_group_held_head.take_general())
    }

    /// Shared by both lanes. The general lane has no order against the
    /// primary FIFO, so its reads are not held behind a retained session end.
    /// A hold leaves the complete original envelope at head.
    pub(super) fn first_group_intake(&self, message: &RibUpdate) -> Intake {
        self.intake_for(&Input::new(message))
    }

    fn intake_for(&self, input: &Input<'_>) -> Intake {
        let next = input.op;
        let writer = self.first_group_pending_writer().map(operation);
        let retiring_optional = self.optional_retirement_orders_intake();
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
                    || !(input.routes().passes_retained_end()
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
            return self.reload_route_intake(input);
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
        // A session end or a resend request is one small message that only has
        // to follow the writer and its own peer's earlier input. Holding it at
        // the FIFO head would make every other peer's routes wait for the rest
        // of the build. Retained, it runs in admission order after the writer
        // commits, and the peer checks below keep that peer's later messages
        // behind it. Routes and End-of-RIB may still pass a resend request.
        let behind_writer = if room && waits_beside_fifo(next) {
            Intake::Retain
        } else {
            Intake::Hold
        };
        let peer = ordered_peer(next);
        // Even a route receipt/EoR from this session follows its older
        // family activation or slow-state change. Other routes can enter the
        // normal old-policy distribution pass before commit.
        if peer.is_some_and(|peer| self.holds_earlier_input_of(peer)) {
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
            RibUpdate::BeginClose { .. }
                | RibUpdate::CloseOutbound
                | RibUpdate::RetireEorGraceInterface { .. }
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
        // Peer-scoped state has already passed the writer and destination checks.
        // A new, unclassified mutation cannot borrow that proof.
        if applies_before_writer(next) {
            Intake::Apply
        } else {
            Intake::Hold
        }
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

    fn reload_route_intake(&self, input: &Input<'_>) -> Intake {
        let next = input.op;
        if !input.routes().admits_unicast() {
            return if waits_beside_fifo(next) && self.first_group_intent_has_room() {
                Intake::Retain
            } else {
                Intake::Hold
            };
        }
        let peer = next
            .session_peer()
            .expect("unicast receipt has a sending session");
        // A replayed reload can leave previously admitted commands behind it.
        // Only another session's teardown and a resend request can be passed
        // by ordinary unicast.
        // An older policy or family change can affect any source's exports.
        let can_pass = self.first_group_deferred_intents.iter().all(|intent| {
            resend(intent)
                || (session_end(intent) && intent.session_peer().is_some_and(|ended| ended != peer))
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
            | RibUpdate::RestorePeerExportPolicies { replacements, .. }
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
            | RibUpdate::StageOutboundPrefixLimits { .. }
            | RibUpdate::ApplyOutboundPrefixLimits { .. }
            | RibUpdate::RestoreOutboundPrefixLimits { .. }
            | RibUpdate::ForgetOutboundPrefixLimit { .. } => true,
            _ => ordered_peer(writer) == Some(peer),
        }
    }

    pub(super) fn first_group_allows_lookahead(&mut self) -> bool {
        if self.first_group_replay_due() {
            return false;
        }
        if self.parked.classified_head().is_some_and(|(head, shape)| {
            matches!(
                self.primary_intake_for(&Input::parked(head, shape)),
                Intake::Hold
            )
        }) {
            self.hold_first_group_primary_head();
            return false;
        }
        true
    }

    /// Whether the parked head runs now instead of waiting beside the FIFO.
    /// A caller that takes the head itself has to ask: the lookahead check
    /// lets a message through that intake would retain.
    pub(super) fn parked_head_applies(&self) -> bool {
        self.parked.classified_head().is_some_and(|(head, shape)| {
            matches!(
                self.primary_intake_for(&Input::parked(head, shape)),
                Intake::Apply
            )
        })
    }
}
