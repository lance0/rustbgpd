//! Local MAC origination state machine — RFC 7432 §15.1.
//!
//! Gate 7b shipped the *receive* side of the EVPN dataplane: remote
//! Type 2 routes flow through the RIB, project into a [`crate::RemoteMacTable`]
//! (per `crate::projection`), and the kernel learns them as
//! `extern_learn` FDB entries. Gate 7b+1 closes the loop on the
//! *originate* side: when the kernel learns a new local MAC on a bridge
//! port, the daemon must emit a BGP EVPN Type 2 route advertising that
//! MAC behind this VTEP. RFC 7432 §15.1 governs how the MAC Mobility
//! extended community sequence number evolves under contention.
//!
//! # What lives here
//!
//! [`LocalMacOriginator`] is a **pure deterministic state machine** with
//! one instance per [`crate::EvpnInstance`]. It knows nothing about
//! tokio, netlink, the RIB, or path attribute encoding. Callers feed it
//! three classes of events and it returns a [`Vec<OriginationAction>`]
//! the daemon translates into `RibUpdate::InjectEvpn` /
//! `RibUpdate::WithdrawEvpn`.
//!
//! Living in `crates/evpn` keeps the sequencer portable for component testing
//! and isolated from the netlink-only `crates/evpn-linux`; this does not imply
//! non-Linux daemon support (ADR-0054 §1).
//!
//! # Inputs
//!
//! - [`LocalMacOriginator::on_local_learned`] — kernel reported a MAC
//!   on a bridge port belonging to this instance. `current_remote` is
//!   the daemon's snapshot of the best-path *non-self* remote Type 2
//!   for `(VNI, MAC)`; the daemon is responsible for filtering out
//!   self-originated routes before passing the view in.
//! - [`LocalMacOriginator::on_local_aged`] — kernel aged or deleted a
//!   previously-learned local MAC.
//! - [`LocalMacOriginator::on_remote_changed`] — RIB best-path for some
//!   `(VNI, MAC)` we already track changed (a new remote announced or
//!   withdrew). Called by the daemon's RIB-event subscription per
//!   ADR-0054 §6's level-triggered model.
//!
//! # Sequence rules (RFC 7432 §15.1)
//!
//! The sequence number is the contention-resolution mechanism:
//!
//! 1. **First advertisement, no remote ever observed.** seq=0,
//!    [`OriginationAction::Inject::mobility_seq`] is `None` so the
//!    daemon omits the MAC Mobility extended community on the wire
//!    (RFC 7432 §7.7 — absent extcomm is semantically seq=0).
//! 2. **First advertisement, contender at seq=R.** seq=R+1, emitted
//!    with the extcomm. Routes lacking the extcomm count as R=0
//!    per §15.1.
//! 3. **Already advertising at seq=N, a contender wins.** RFC 7432 §15:
//!    a PE receiving a different-segment route "with a higher sequence
//!    number than that which it had previously advertised withdraws its
//!    MAC/IP Advertisement route", and on an equal sequence the PE whose
//!    IP is not the lowest "will withdraw the route". Remote events never
//!    raise the sequence: only a PE detecting the MAC locally does (rules
//!    2 and 4), so two PEs cannot ratchet each other. The withdrawn entry
//!    stays *yielded*; it is advertised again at its retained sequence
//!    when no contender beats it, because the kernel reports no fresh
//!    learn while its local FDB entry persists. A sticky (static, §15.2)
//!    advertisement is not subject to moves and never yields.
//! 4. **Local-port move on a previously-advertised MAC.** Bump to
//!    `N + 1` to signal the move to peers — keeps wire-side semantics
//!    consistent with FRR/Junos local-move handling.
//! 5. **Idempotent re-Learn** (same MAC, same port, same sticky flag,
//!    same observed remote-seq history) returns an empty action vec.
//!    Prevents kernel-flap from producing UPDATE storms.
//! 6. **`on_local_aged`** emits exactly one `Withdraw` if we currently
//!    advertise the MAC, then drops `originated_key`. The state entry
//!    is **kept** so a subsequent re-Learn preserves the seq ratchet.
//!
//! # Sequence saturation at `u32::MAX`
//!
//! RFC 7432 does not define what happens when an increment would
//! exceed `u32::MAX`. Emitting a wrapped 0 would lose every §15
//! comparison and re-trigger a bump on every subsequent remote event —
//! a permanent flap. Policy: **every sequence increment saturates at
//! `u32::MAX`**. A received `u32::MAX` is unbeatable-by-increment; we
//! originate at `u32::MAX` too and the RFC 7432 §7.7 lowest-VTEP-IP
//! tiebreaker (implemented in [`crate::projection`]) becomes the
//! standing resolution: [`LocalMacOriginator::on_remote_changed`] withdraws
//! the loser of a MAX-vs-MAX tie, so it is quiet, not a churn loop.
//! [`crate::origination_macip`] follows the same policy.
//!
//! # Sticky bit (RFC 7432 §15.4)
//!
//! [`OriginationAction::Inject::sticky`] is plumbed through but the
//! operator-facing static-MAC config schema is deferred to a follow-up
//! ADR. Phase A keeps the field wire-correct so tests can exercise it;
//! the daemon driver in Phase C always passes `sticky = false` until
//! that schema lands.
//!
//! # Withdraw key
//!
//! Each state entry remembers the `EvpnRouteKey` of the route we last
//! sent, so withdraws are byte-for-byte the same NLRI the peer
//! installed. Reconstruction would be brittle if instance config flips
//! mid-flight (the same MAC under a re-keyed RD would fail to withdraw).

use std::collections::BTreeMap;
use std::net::IpAddr;

use rustbgpd_wire::{
    EthernetSegmentIdentifier, EthernetTagId, EvpnRouteKey, MacAddress, RouteDistinguisher,
};
use tracing::warn;

use crate::EvpnInstanceId;

/// What the daemon hands the originator describing the RIB's current
/// best-path *non-self* remote Type 2 for some `(VNI, MAC)`.
///
/// The daemon must filter out self-originated routes (next-hop ==
/// `instance.local_vtep_ip`) and same-segment peer routes
/// ([`is_same_segment_peer`]) before passing this in, so the state
/// machine never sees its own re-Inject or an Ethernet Segment peer's
/// peer-sync advertisement as a contender.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteMacView {
    /// MAC the remote view is for.
    pub mac: MacAddress,
    /// MAC Mobility extended community sequence (RFC 7432 §7.7) on the
    /// remote route, if any. `None` is treated as seq=0 per §15.1.
    pub mobility_sequence: Option<u32>,
    /// Sticky bit on the remote route's MAC Mobility extcomm.
    pub sticky: bool,
    /// Remote VTEP next-hop: the PE IP for the RFC 7432 §15
    /// equal-sequence lowest-IP contest.
    pub next_hop: IpAddr,
    /// Ethernet Segment Identifier on the remote route
    /// (`EthernetSegmentIdentifier::ZERO` for a single-homed origin).
    /// Carried so the segment the contender sits on is visible; the
    /// state machine does not consult it.
    pub esi: EthernetSegmentIdentifier,
}

/// Whether a Type 2 route carrying `remote_esi` was advertised by a PE
/// attached to the local Ethernet Segment `local_esi`.
///
/// RFC 7432 §15 and RFC 9721 §6.4/§6.5: a MAC or MAC/IP advertised by
/// another PE on the same Ethernet Segment is a peer-sync route, not a
/// mobility event. Its sequence may be adopted exactly, but must not
/// trigger a mobility increment or count as a duplicate-MAC move. The zero ESI means
/// single-homed on either side and never identifies a shared segment.
#[must_use]
pub fn is_same_segment_peer(
    remote_esi: EthernetSegmentIdentifier,
    local_esi: EthernetSegmentIdentifier,
) -> bool {
    remote_esi == local_esi && !remote_esi.is_zero()
}

/// RFC 7432 §15 contest between our advertisement and a different-segment
/// contender: does the contender win, so that we must withdraw?
///
/// A sticky (static) advertisement of ours is not subject to MAC moves
/// (§15.2) and never loses. Otherwise a remote sticky advertisement beats
/// any non-sticky local entry regardless of sequence or PE IP (§15.2).
/// When neither is sticky, the higher sequence wins, and on an equal
/// sequence the lower PE IP wins (the remote's next hop against our
/// `local_vtep_ip`).
pub(crate) fn remote_contender_wins(
    our_seq: u32,
    our_sticky: bool,
    remote_sticky: bool,
    remote_seq: Option<u32>,
    remote_next_hop: IpAddr,
    local_vtep_ip: IpAddr,
) -> bool {
    if our_sticky {
        return false;
    }
    if remote_sticky {
        return true;
    }
    let remote_seq = remote_seq.unwrap_or(0);
    remote_seq > our_seq || (remote_seq == our_seq && remote_next_hop < local_vtep_ip)
}

/// The contender an entry withdrew to (or deferred origination to), kept so
/// the contest can be decided again when our own state changes without a new
/// contender view (for example a same-segment peer sequence adopted after the
/// withdrawal).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum YieldedTo {
    /// Yielded to a remote sticky (static) advertisement (RFC 7432 §15.2).
    Sticky,
    /// Yielded to a non-sticky mobility contender (RFC 7432 §15.1).
    Mobility {
        remote_seq: Option<u32>,
        remote_next_hop: IpAddr,
        local_vtep_ip: IpAddr,
    },
}

impl YieldedTo {
    pub(crate) const fn from_remote(
        remote_sticky: bool,
        remote_seq: Option<u32>,
        remote_next_hop: IpAddr,
        local_vtep_ip: IpAddr,
    ) -> Self {
        if remote_sticky {
            Self::Sticky
        } else {
            Self::Mobility {
                remote_seq,
                remote_next_hop,
                local_vtep_ip,
            }
        }
    }

    /// Does this contender still win against `our_seq` and `our_sticky`?
    pub(crate) fn still_wins(self, our_seq: u32, our_sticky: bool) -> bool {
        match self {
            Self::Sticky => !our_sticky,
            Self::Mobility {
                remote_seq,
                remote_next_hop,
                local_vtep_ip,
            } => remote_contender_wins(
                our_seq,
                our_sticky,
                false,
                remote_seq,
                remote_next_hop,
                local_vtep_ip,
            ),
        }
    }
}

/// Action the daemon-side adapter must execute against the RIB.
///
/// The state machine produces these as pure values — translation to
/// `RibUpdate::InjectEvpn` / `RibUpdate::WithdrawEvpn` happens in the
/// daemon binary where path attribute construction is allowed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OriginationAction {
    /// Originate (or re-originate) a Type 2 MAC advertisement.
    Inject {
        /// Local MAC being advertised.
        mac: MacAddress,
        /// MAC Mobility sequence to emit.
        ///
        /// `None` means no extended community at all (RFC 7432 §7.7 —
        /// first advertisement with no contender has no extcomm).
        /// `Some(n)` means emit the extcomm with sequence `n`.
        mobility_seq: Option<u32>,
        /// Sticky bit (RFC 7432 §15.4) — defer-flag in Gate 7b+1, but
        /// plumbed for ADR-following completeness.
        sticky: bool,
        /// NLRI key. The daemon constructs the full path attribute
        /// vector from instance config and this key.
        key: EvpnRouteKey,
    },
    /// Withdraw a previously-Inject'd MAC advertisement.
    Withdraw {
        /// MAC being withdrawn (carried for telemetry; the key is
        /// authoritative).
        mac: MacAddress,
        /// Exact key the daemon previously injected.
        key: EvpnRouteKey,
    },
}

/// Per-MAC state the originator keeps.
///
/// `our_seq` ratchets monotonically per MAC across the entry's
/// lifetime. The entry is kept after withdraw so a future re-Learn
/// can re-use the ratchet — never starts back at zero once contended.
#[derive(Debug, Clone, PartialEq, Eq)]
struct LocalMacOriginationState {
    /// Last-observed bridge-port ifindex for this MAC.
    ifindex: u32,
    /// Sequence we advertised (or would advertise) for this MAC.
    our_seq: u32,
    /// Highest remote sequence we have ever observed for this MAC.
    /// `None` = no remote contender has ever appeared.
    last_seen_remote_seq: Option<u32>,
    /// Sticky bit currently in force.
    sticky: bool,
    /// Key of the route we currently have outstanding. `Some` ⇒ we are
    /// advertising; `None` ⇒ withdrawn (or never advertised).
    originated_key: Option<EvpnRouteKey>,
    /// The contender we withdrew to (RFC 7432 §15) while the MAC stays
    /// local. Cleared by a local age, a drain or a re-advertisement.
    yielded_to: Option<YieldedTo>,
}

impl LocalMacOriginationState {
    /// Should the rendered Inject carry a MAC Mobility extcomm?
    ///
    /// RFC 7432 §15.1 + §7.7: emit the extcomm whenever:
    ///
    /// 1. A remote contender has ever been observed, OR
    /// 2. `sticky == true` (sticky bit lives in the extcomm), OR
    /// 3. `our_seq > 0` (we've already advanced the ratchet — e.g.
    ///    via a local-port move — and need peers to see the bumped
    ///    seq so a subsequent stale-remote-seq=0 doesn't appear to
    ///    win against us on their side).
    ///
    /// Without case (3), a local-port move that bumped `our_seq` from
    /// 0 → 1 would still emit "no extcomm" on the wire, leaving peers
    /// with the old absent-extcomm semantics (seq=0). A later stale
    /// remote at seq=0 would tie with our hidden seq=1; neither
    /// `on_remote_changed` (because `remote_seq < our_seq`) nor a fresh
    /// re-Learn would correct the wire-visible state.
    fn rendered_seq(&self) -> Option<u32> {
        if self.last_seen_remote_seq.is_some() || self.sticky || self.our_seq > 0 {
            Some(self.our_seq)
        } else {
            None
        }
    }
}

/// Per-instance origination engine. One per `EvpnInstance`.
#[derive(Debug)]
pub struct LocalMacOriginator {
    instance_id: EvpnInstanceId,
    rd: RouteDistinguisher,
    ethernet_tag: EthernetTagId,
    by_mac: BTreeMap<MacAddress, LocalMacOriginationState>,
}

impl LocalMacOriginator {
    /// Build a fresh originator scoped to one EVPN instance, under
    /// Ethernet Tag `0`.
    #[must_use]
    pub fn new(instance_id: EvpnInstanceId, rd: RouteDistinguisher) -> Self {
        Self {
            instance_id,
            rd,
            ethernet_tag: EthernetTagId(0),
            by_mac: BTreeMap::new(),
        }
    }

    /// Build a fresh originator for `instance`, keyed by its RD and its
    /// Ethernet Tag (non-zero for a VLAN-aware bundle member, ADR-0092).
    #[must_use]
    pub fn for_instance(instance: &crate::EvpnInstance) -> Self {
        Self {
            ethernet_tag: instance.ethernet_tag,
            ..Self::new(instance.id, instance.rd)
        }
    }

    /// VNI this originator owns.
    #[must_use]
    pub fn instance_id(&self) -> EvpnInstanceId {
        self.instance_id
    }

    /// Current count of locally-tracked MACs (advertising + withdrawn).
    #[must_use]
    pub fn len(&self) -> usize {
        self.by_mac.len()
    }

    /// `true` if this originator has no MACs.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_mac.is_empty()
    }

    /// Number of MACs currently advertising (`originated_key` is `Some`).
    #[must_use]
    pub fn advertised_count(&self) -> usize {
        self.by_mac
            .values()
            .filter(|s| s.originated_key.is_some())
            .count()
    }

    /// Retained local sequence, including history after withdrawal.
    #[must_use]
    pub fn sequence_for_mac(&self, mac: MacAddress) -> Option<u32> {
        self.by_mac.get(&mac).map(|state| state.our_seq)
    }

    /// Adopt a same-segment peer's sequence without treating it as a move.
    /// Unknown MACs remain unknown; withdrawn entries retain the floor without
    /// re-advertising, except an entry that yielded to a contender the
    /// adopted sequence now beats (RFC 7432 §15). The local sticky bit and
    /// remote contention history stay intact.
    pub fn adopt_peer_sequence(
        &mut self,
        mac: MacAddress,
        sequence: u32,
    ) -> Vec<OriginationAction> {
        let fresh_key = self.key(mac);
        let Some(state) = self.by_mac.get_mut(&mac) else {
            return Vec::new();
        };
        if state.our_seq >= sequence {
            return Vec::new();
        }
        state.our_seq = sequence;
        let key = match (state.originated_key, state.yielded_to) {
            (Some(key), _) => key,
            (None, Some(contender)) if !contender.still_wins(state.our_seq, state.sticky) => {
                state.yielded_to = None;
                state.originated_key = Some(fresh_key);
                fresh_key
            }
            (None, _) => return Vec::new(),
        };
        vec![OriginationAction::Inject {
            mac,
            mobility_seq: state.rendered_seq(),
            sticky: state.sticky,
            key,
        }]
    }

    /// Build the wire-shaped key for `mac`.
    ///
    /// Gate 7b+1 originates the IP-less Type 2 ("MAC-only") shape —
    /// `ip = None` — because the kernel-side observation channel
    /// (`RTNLGRP_NEIGH AF_BRIDGE`) does not surface host IPs. `ARP`/`ND`
    /// suppression learning is deferred.
    fn key(&self, mac: MacAddress) -> EvpnRouteKey {
        EvpnRouteKey::MacIp {
            rd: self.rd,
            ethernet_tag: self.ethernet_tag,
            mac,
            ip: None,
        }
    }

    /// Drain the current set of (advertising) state into a snapshot the
    /// daemon can replay on shutdown to issue a final withdraw burst.
    ///
    /// Caller decides whether the originator is being torn down or just
    /// flushed — this method does NOT clear state.
    pub fn outstanding_keys(&self) -> impl Iterator<Item = (MacAddress, EvpnRouteKey)> + '_ {
        self.by_mac
            .iter()
            .filter_map(|(&mac, s)| s.originated_key.map(|k| (mac, k)))
    }

    /// Clear all state and return the Withdraw actions that drain the
    /// currently-advertised set. Used by the daemon's coordinated
    /// shutdown drain and by ES drain, VNI removal and redefinition.
    ///
    /// Every entry also loses its yielded mark, including entries already
    /// withdrawn: a drained MAC must come back only through the caller's
    /// replay, not because a contender it yielded to went away.
    pub fn drain_to_withdraws(&mut self) -> Vec<OriginationAction> {
        let mut out = Vec::with_capacity(self.advertised_count());
        for (mac, state) in &mut self.by_mac {
            state.yielded_to = None;
            if let Some(key) = state.originated_key.take() {
                out.push(OriginationAction::Withdraw { mac: *mac, key });
            }
        }
        out
    }

    fn yield_to_remote_sticky(
        &mut self,
        mac: MacAddress,
        ifindex: u32,
        prior: Option<LocalMacOriginationState>,
        new_last_seen: Option<u32>,
        remote_next_hop: IpAddr,
    ) -> Vec<OriginationAction> {
        warn!(
            vni = self.instance_id.as_u32(),
            mac = %mac,
            ifindex,
            remote_next_hop = %remote_next_hop,
            "local MAC learned against a remote sticky EVPN advertisement (RFC 7432 §15.2); suppressing non-sticky origination"
        );
        let prior_seq = prior.as_ref().map_or(0u32, |s| s.our_seq);
        let withdraw_key = prior.and_then(|s| s.originated_key);
        self.by_mac.insert(
            mac,
            LocalMacOriginationState {
                ifindex,
                our_seq: prior_seq,
                last_seen_remote_seq: new_last_seen,
                sticky: false,
                originated_key: None,
                yielded_to: Some(YieldedTo::Sticky),
            },
        );
        withdraw_key
            .map(|old_key| vec![OriginationAction::Withdraw { mac, key: old_key }])
            .unwrap_or_default()
    }

    /// React to a kernel learn event for a local MAC.
    pub fn on_local_learned(
        &mut self,
        mac: MacAddress,
        ifindex: u32,
        sticky: bool,
        current_remote: Option<&RemoteMacView>,
    ) -> Vec<OriginationAction> {
        let key = self.key(mac);
        let prior = self.by_mac.get(&mac).cloned();

        // Step 1: integrate the remote view into last_seen_remote_seq.
        // RFC 7432 §15.1: route lacking MAC Mobility extcomm counts as
        // seq=0 for the purposes of this comparison.
        let prior_last_seen = prior.as_ref().and_then(|s| s.last_seen_remote_seq);
        let observed_now = current_remote.map(|v| v.mobility_sequence.unwrap_or(0));
        let new_last_seen = match (prior_last_seen, observed_now) {
            (None, None) => None,
            (Some(p), None) => Some(p),
            (None, Some(c)) => Some(c),
            (Some(p), Some(c)) => Some(p.max(c)),
        };

        // Step 2: figure out what seq we should advertise.
        let was_advertising = prior.as_ref().is_some_and(|s| s.originated_key.is_some());
        let prior_seq = prior.as_ref().map_or(0u32, |s| s.our_seq);
        let port_changed = prior.as_ref().is_some_and(|s| s.ifindex != ifindex);
        let sticky_changed = prior.as_ref().is_some_and(|s| s.sticky != sticky);

        // The "first advertisement ever" check is `prior.is_none()` —
        // a stricter condition than `!was_advertising`, because a MAC
        // that was previously advertised, then Aged, must preserve its
        // sequence ratchet on re-Learn (otherwise a peer that still
        // remembers our prior seq could win the contention).
        // All increments saturate at u32::MAX — see "Sequence
        // saturation at `u32::MAX`" in the module docs. Never wrap
        // to 0 (a wrapped 0 loses every comparison and flaps forever).
        let is_first_ever = prior.is_none();

        // Nothing local changed: a replay or same-port notification is
        // not a newly detected move (RFC 7432 §15). An advertising entry
        // keeps its sequence, even while it holds an equal-sequence tie or
        // after a re-advertisement at its retained sequence below the
        // highest contender seen; a yielded entry stays withdrawn rather
        // than outbid the contender. Only the remote history is updated.
        if prior
            .as_ref()
            .is_some_and(|s| s.yielded_to.is_some() || s.originated_key.is_some())
            && !port_changed
            && !sticky_changed
        {
            if let Some(entry) = self.by_mac.get_mut(&mac) {
                entry.last_seen_remote_seq = new_last_seen;
            }
            return Vec::new();
        }

        // RFC 7432 §15.2: a remote sticky MAC is static and not subject to
        // MAC moves. A non-sticky local learn must alert the operator and must
        // not originate a competing non-sticky route at remote_seq + 1. Keep
        // the entry yielded to the sticky contender so that if the remote
        // sticky route later withdraws while the MAC is still local, we can
        // advertise cleanly.
        if !sticky && let Some(remote) = current_remote.filter(|v| v.sticky) {
            return self.yield_to_remote_sticky(
                mac,
                ifindex,
                prior,
                new_last_seen,
                remote.next_hop,
            );
        }

        let new_seq = match new_last_seen {
            None => {
                // No contender ever observed for this MAC.
                if is_first_ever {
                    0
                } else if was_advertising && (port_changed || sticky_changed) {
                    prior_seq.saturating_add(1)
                } else {
                    // Idempotent re-Learn or re-Learn after Aged with
                    // unchanged identity — preserve ratchet.
                    prior_seq
                }
            }
            Some(remote_seq) => {
                // A contender has been observed at some point.
                if is_first_ever {
                    remote_seq.saturating_add(1)
                } else if !was_advertising {
                    // Re-Learn after Aged with contention history —
                    // bump above contender AND above our prior seq.
                    remote_seq.max(prior_seq).saturating_add(1)
                } else if remote_seq >= prior_seq {
                    remote_seq.saturating_add(1)
                } else if port_changed || sticky_changed {
                    prior_seq.saturating_add(1)
                } else {
                    prior_seq
                }
            }
        };

        // RFC 7432 §15: a local move bumps a yielded entry above the
        // contender it yielded to. At the u32::MAX ceiling the bump
        // saturates, and a lower-IP contender still wins the tie. Record
        // the new port and sequence but stay withdrawn; the yield is
        // re-decided when the contender changes or leaves.
        if let Some(contender) = prior.as_ref().and_then(|s| s.yielded_to)
            && contender.still_wins(new_seq, sticky)
        {
            if let Some(entry) = self.by_mac.get_mut(&mac) {
                entry.ifindex = ifindex;
                entry.our_seq = new_seq;
                entry.last_seen_remote_seq = new_last_seen;
                entry.sticky = sticky;
            }
            return Vec::new();
        }

        // Step 3: idempotence — same observed state, no-op.
        if was_advertising
            && !port_changed
            && !sticky_changed
            && prior_seq == new_seq
            && prior_last_seen == new_last_seen
        {
            return Vec::new();
        }

        // Step 4: commit and emit.
        let new_state = LocalMacOriginationState {
            ifindex,
            our_seq: new_seq,
            last_seen_remote_seq: new_last_seen,
            sticky,
            originated_key: Some(key),
            yielded_to: None,
        };
        let mobility_seq = new_state.rendered_seq();
        self.by_mac.insert(mac, new_state);

        vec![OriginationAction::Inject {
            mac,
            mobility_seq,
            sticky,
            key,
        }]
    }

    /// React to a kernel age/delete event for a local MAC.
    pub fn on_local_aged(&mut self, mac: MacAddress) -> Vec<OriginationAction> {
        let Some(entry) = self.by_mac.get_mut(&mac) else {
            return Vec::new();
        };
        // The MAC left: a yielded entry must not come back when the
        // contender goes away.
        entry.yielded_to = None;
        let Some(key) = entry.originated_key.take() else {
            return Vec::new();
        };
        // Keep the rest of the state — `our_seq` and
        // `last_seen_remote_seq` survive so re-Learn ratchets correctly.
        vec![OriginationAction::Withdraw { mac, key }]
    }

    /// React to a RIB best-path change for a tracked MAC.
    ///
    /// `local_vtep_ip` is this PE's address for the RFC 7432 §15
    /// equal-sequence lowest-IP contest. A winning contender makes us
    /// withdraw; nothing here raises the sequence (see rule 3 in the
    /// module docs).
    pub fn on_remote_changed(
        &mut self,
        mac: MacAddress,
        view: Option<&RemoteMacView>,
        local_vtep_ip: IpAddr,
    ) -> Vec<OriginationAction> {
        let fresh_key = self.key(mac);
        let Some(entry) = self.by_mac.get_mut(&mac) else {
            // We don't track this MAC — nothing to defend.
            return Vec::new();
        };

        // Update last_seen_remote_seq from whatever the RIB shows now.
        if let Some(v) = view {
            let observed = v.mobility_sequence.unwrap_or(0);
            entry.last_seen_remote_seq = Some(match entry.last_seen_remote_seq {
                Some(p) => p.max(observed),
                None => observed,
            });
        }

        let contender_wins = view.is_some_and(|v| {
            remote_contender_wins(
                entry.our_seq,
                entry.sticky,
                v.sticky,
                v.mobility_sequence,
                v.next_hop,
                local_vtep_ip,
            )
        });

        let Some(key) = entry.originated_key else {
            // Withdrawn. If we yielded and no contender beats us any more,
            // the MAC is still local: advertise it again at its retained
            // sequence.
            if entry.yielded_to.is_none() {
                return Vec::new();
            }
            if let Some(v) = view.filter(|_| contender_wins) {
                entry.yielded_to = Some(YieldedTo::from_remote(
                    v.sticky,
                    v.mobility_sequence,
                    v.next_hop,
                    local_vtep_ip,
                ));
                return Vec::new();
            }
            entry.yielded_to = None;
            entry.originated_key = Some(fresh_key);
            return vec![OriginationAction::Inject {
                mac,
                mobility_seq: entry.rendered_seq(),
                sticky: entry.sticky,
                key: fresh_key,
            }];
        };

        let Some(v) = view.filter(|_| contender_wins) else {
            return Vec::new();
        };
        if v.sticky && !entry.sticky {
            warn!(
                vni = self.instance_id.as_u32(),
                mac = %mac,
                ifindex = entry.ifindex,
                remote_next_hop = %v.next_hop,
                "remote sticky EVPN advertisement conflicts with locally learned MAC (RFC 7432 §15.2); withdrawing non-sticky origination"
            );
        }
        entry.originated_key = None;
        entry.yielded_to = Some(YieldedTo::from_remote(
            v.sticky,
            v.mobility_sequence,
            v.next_hop,
            local_vtep_ip,
        ));
        vec![OriginationAction::Withdraw { mac, key }]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vni(n: u32) -> EvpnInstanceId {
        EvpnInstanceId::new(n).unwrap()
    }

    fn rd(asn: u16, val: u32) -> RouteDistinguisher {
        let mut bytes = [0u8; 8];
        bytes[2..4].copy_from_slice(&asn.to_be_bytes());
        bytes[4..8].copy_from_slice(&val.to_be_bytes());
        RouteDistinguisher::new(bytes)
    }

    fn mac(b: u8) -> MacAddress {
        MacAddress::new([b; 6])
    }

    /// This PE's VTEP. Test contenders sit at 10.0.0.99, so we hold the
    /// lower PE IP on an equal sequence (RFC 7432 §15).
    fn local_ip() -> IpAddr {
        "10.0.0.1".parse().unwrap()
    }

    fn fresh() -> LocalMacOriginator {
        LocalMacOriginator::new(vni(100), rd(65000, 100))
    }

    fn remote(seq: Option<u32>) -> RemoteMacView {
        RemoteMacView {
            mac: mac(0xAA),
            mobility_sequence: seq,
            sticky: false,
            next_hop: "10.0.0.99".parse().unwrap(),
            esi: EthernetSegmentIdentifier::ZERO,
        }
    }

    fn esi(seed: u8) -> EthernetSegmentIdentifier {
        let mut bytes = [0u8; 10];
        bytes[0] = 0x03;
        bytes[9] = seed;
        EthernetSegmentIdentifier::new(bytes)
    }

    #[test]
    fn peer_sequence_adoption_preserves_ownership_sticky_and_history() {
        let mut o = fresh();
        assert_eq!(o.adopt_peer_sequence(mac(0xAA), 3).len(), 0);
        assert_eq!(o.sequence_for_mac(mac(0xAA)), None);
        o.on_local_learned(mac(0xAA), 7, true, None);
        let actions = o.adopt_peer_sequence(mac(0xAA), 3);
        assert_eq!(actions.len(), 1);
        assert_inject(&actions[0], Some(3), true);
        assert_eq!(o.adopt_peer_sequence(mac(0xAA), 3).len(), 0);
        assert_eq!(o.adopt_peer_sequence(mac(0xAA), 2).len(), 0);
        assert_eq!(o.by_mac[&mac(0xAA)].last_seen_remote_seq, None);
        o.on_local_aged(mac(0xAA));
        assert_eq!(o.adopt_peer_sequence(mac(0xAA), u32::MAX).len(), 0);
        assert_eq!(o.sequence_for_mac(mac(0xAA)), Some(u32::MAX));
        assert_eq!(o.advertised_count(), 0);
        let actions = o.on_local_learned(mac(0xAA), 7, true, None);
        assert_inject(&actions[0], Some(u32::MAX), true);
    }

    #[test]
    fn same_segment_peer_requires_equal_non_zero_esi() {
        assert!(is_same_segment_peer(esi(1), esi(1)));
        assert!(!is_same_segment_peer(esi(1), esi(2)));
        assert!(!is_same_segment_peer(
            EthernetSegmentIdentifier::ZERO,
            EthernetSegmentIdentifier::ZERO
        ));
        assert!(!is_same_segment_peer(
            EthernetSegmentIdentifier::ZERO,
            esi(1)
        ));
        assert!(!is_same_segment_peer(
            esi(1),
            EthernetSegmentIdentifier::ZERO
        ));
    }

    fn assert_inject(action: &OriginationAction, expected_seq: Option<u32>, expected_sticky: bool) {
        match action {
            OriginationAction::Inject {
                mobility_seq,
                sticky,
                ..
            } => {
                assert_eq!(*mobility_seq, expected_seq, "mobility_seq mismatch");
                assert_eq!(*sticky, expected_sticky, "sticky mismatch");
            }
            OriginationAction::Withdraw { .. } => {
                panic!("expected Inject, got Withdraw: {action:?}")
            }
        }
    }

    #[test]
    fn first_learned_no_remote_emits_seq_zero_no_extcomm() {
        let mut o = fresh();
        let actions = o.on_local_learned(mac(0xAA), 10, false, None);
        assert_eq!(actions.len(), 1);
        assert_inject(&actions[0], None, false);
    }

    #[test]
    fn first_learned_with_remote_at_five_emits_seq_six_with_extcomm() {
        let mut o = fresh();
        let v = remote(Some(5));
        let actions = o.on_local_learned(mac(0xAA), 10, false, Some(&v));
        assert_eq!(actions.len(), 1);
        assert_inject(&actions[0], Some(6), false);
    }

    #[test]
    fn first_learned_with_remote_no_extcomm_treats_as_seq_zero_emits_one() {
        // RFC 7432 §15.1: route lacking MAC Mobility extcomm is seq=0
        // for comparison — local advertisement bumps to 1.
        let mut o = fresh();
        let v = remote(None);
        let actions = o.on_local_learned(mac(0xAA), 10, false, Some(&v));
        assert_eq!(actions.len(), 1);
        assert_inject(&actions[0], Some(1), false);
    }

    #[test]
    fn idempotent_relearn_returns_no_actions() {
        let mut o = fresh();
        let _ = o.on_local_learned(mac(0xAA), 10, false, None);
        let actions = o.on_local_learned(mac(0xAA), 10, false, None);
        assert!(actions.is_empty(), "got {actions:?}");
    }

    #[test]
    fn aged_after_learned_emits_one_withdraw_with_stored_key() {
        let mut o = fresh();
        let learned = o.on_local_learned(mac(0xAA), 10, false, None);
        let inject_key = match &learned[0] {
            OriginationAction::Inject { key, .. } => *key,
            OriginationAction::Withdraw { .. } => panic!("learned step emitted Withdraw"),
        };
        let aged = o.on_local_aged(mac(0xAA));
        assert_eq!(aged.len(), 1);
        match &aged[0] {
            OriginationAction::Withdraw { key, mac: m } => {
                assert_eq!(*key, inject_key);
                assert_eq!(*m, mac(0xAA));
            }
            OriginationAction::Inject { .. } => panic!("aged step emitted Inject"),
        }
    }

    #[test]
    fn aged_for_unknown_mac_returns_no_actions_no_panic() {
        let mut o = fresh();
        let actions = o.on_local_aged(mac(0xBB));
        assert_eq!(actions.len(), 0);
    }

    // RFC 7432 §15: on an equal sequence the lowest PE IP wins, and the
    // originator that loses "will withdraw the route".
    #[test]
    fn equal_sequence_contest_is_decided_by_lowest_pe_ip() {
        let mut o = fresh();
        // Advertise at seq=6 against remote at 5.
        let _ = o.on_local_learned(mac(0xAA), 10, false, Some(&remote(Some(5))));

        // Remote (10.0.0.99) catches up to 6: we hold the lower IP.
        let actions = o.on_remote_changed(mac(0xAA), Some(&remote(Some(6))), local_ip());
        assert!(actions.is_empty(), "got {actions:?}");

        // A lower-IP PE at 6 wins the tie: withdraw, no bump.
        let lower = RemoteMacView {
            next_hop: "9.9.9.9".parse().unwrap(),
            ..remote(Some(6))
        };
        let actions = o.on_remote_changed(mac(0xAA), Some(&lower), local_ip());
        assert!(matches!(actions[..], [OriginationAction::Withdraw { .. }]));
        assert_eq!(o.sequence_for_mac(mac(0xAA)), Some(6));
    }

    // RFC 7432 §15: a different-segment route with a higher sequence makes
    // us withdraw; only a locally detected move raises the sequence.
    #[test]
    fn higher_remote_sequence_withdraws_and_local_move_bumps_above_it() {
        let mut o = fresh();
        let _ = o.on_local_learned(mac(0xAA), 10, false, None);
        let actions = o.on_remote_changed(mac(0xAA), Some(&remote(Some(100))), local_ip());
        assert!(matches!(actions[..], [OriginationAction::Withdraw { .. }]));
        assert_eq!(o.sequence_for_mac(mac(0xAA)), Some(0));
        assert_eq!(o.advertised_count(), 0);

        // Repeated views and a same-port replay are not moves.
        let v = remote(Some(100));
        assert_eq!(
            o.on_remote_changed(mac(0xAA), Some(&v), local_ip()),
            Vec::new()
        );
        assert_eq!(
            o.on_local_learned(mac(0xAA), 10, false, Some(&v)),
            Vec::new()
        );

        // The kernel learns the MAC on another port: a genuine local move.
        let actions = o.on_local_learned(mac(0xAA), 11, false, Some(&v));
        assert_eq!(actions.len(), 1);
        assert_inject(&actions[0], Some(101), false);
    }

    #[test]
    fn yielded_mac_is_advertised_again_when_contender_leaves() {
        let mut o = fresh();
        let _ = o.on_local_learned(mac(0xAA), 10, false, None);
        let _ = o.on_remote_changed(mac(0xAA), Some(&remote(Some(3))), local_ip());

        // A weaker contender replaces it: we win again at our sequence.
        let actions = o.on_remote_changed(mac(0xAA), None, local_ip());
        assert_eq!(actions.len(), 1);
        assert_inject(&actions[0], Some(0), false);
        assert_eq!(o.advertised_count(), 1);

        // After a local age the yielded state is gone: no comeback.
        let _ = o.on_remote_changed(mac(0xAA), Some(&remote(Some(4))), local_ip());
        assert_eq!(o.on_local_aged(mac(0xAA)), Vec::new());
        assert_eq!(o.on_remote_changed(mac(0xAA), None, local_ip()), Vec::new());
        assert_eq!(o.advertised_count(), 0);
    }

    // A drain withdraws for an administrative reason; a MAC that had
    // yielded must not come back on its own while drained.
    #[test]
    fn drain_clears_yield_so_contender_departure_does_not_re_advertise() {
        let mut o = fresh();
        let _ = o.on_local_learned(mac(0xAA), 10, false, None);
        let _ = o.on_remote_changed(mac(0xAA), Some(&remote(Some(5))), local_ip());
        assert_eq!(o.drain_to_withdraws(), Vec::new());
        assert_eq!(o.on_remote_changed(mac(0xAA), None, local_ip()), Vec::new());
        assert_eq!(o.advertised_count(), 0);
    }

    // A same-segment sequence adopted after a yield is re-evaluated against
    // the contender we yielded to, with no new contender view.
    #[test]
    fn adopted_sequence_that_beats_the_contender_re_advertises() {
        let mut o = fresh();
        let _ = o.on_local_learned(mac(0xAA), 10, false, None);
        let _ = o.on_remote_changed(mac(0xAA), Some(&remote(Some(5))), local_ip());
        assert_eq!(o.adopt_peer_sequence(mac(0xAA), 3), Vec::new());
        let actions = o.adopt_peer_sequence(mac(0xAA), 10);
        assert_eq!(actions.len(), 1);
        assert_inject(&actions[0], Some(10), false);
        assert_eq!(o.advertised_count(), 1);
    }

    // RFC 7432 §15: only a locally detected move raises the sequence. A
    // same-port replay while we hold an equal-sequence tie, or after a
    // re-advertisement at the retained sequence, is not one.
    #[test]
    fn same_port_replay_while_advertising_never_bumps() {
        let mut o = fresh();
        let _ = o.on_local_learned(mac(0xAA), 10, false, Some(&remote(Some(5))));
        let tie = remote(Some(6));
        assert_eq!(
            o.on_remote_changed(mac(0xAA), Some(&tie), local_ip()),
            Vec::new()
        );
        assert_eq!(
            o.on_local_learned(mac(0xAA), 10, false, Some(&tie)),
            Vec::new()
        );
        assert_eq!(o.sequence_for_mac(mac(0xAA)), Some(6));

        let mut o = fresh();
        let _ = o.on_local_learned(mac(0xAA), 10, false, None);
        let _ = o.on_remote_changed(mac(0xAA), Some(&remote(Some(3))), local_ip());
        let comeback = o.on_remote_changed(mac(0xAA), None, local_ip());
        assert_eq!(comeback.len(), 1);
        assert_eq!(o.on_local_learned(mac(0xAA), 10, false, None), Vec::new());
        assert_eq!(o.sequence_for_mac(mac(0xAA)), Some(0));
    }

    // RFC 7432 §15 at the u32::MAX ceiling: yielded to a lower-IP PE at
    // u32::MAX, a local port move saturates at the same sequence and the
    // contender still wins the lowest-IP tie. The route must stay
    // withdrawn; the new port is still recorded.
    #[test]
    fn port_move_that_still_loses_at_max_stays_withdrawn() {
        let mut o = fresh();
        let _ = o.on_local_learned(mac(0xAA), 10, false, None);
        let lower_at_max = RemoteMacView {
            next_hop: "9.9.9.9".parse().unwrap(),
            ..remote(Some(u32::MAX))
        };
        let actions = o.on_remote_changed(mac(0xAA), Some(&lower_at_max), local_ip());
        assert!(matches!(actions[..], [OriginationAction::Withdraw { .. }]));

        assert_eq!(
            o.on_local_learned(mac(0xAA), 11, false, Some(&lower_at_max)),
            Vec::new()
        );
        assert_eq!(o.advertised_count(), 0);
        assert_eq!(o.sequence_for_mac(mac(0xAA)), Some(u32::MAX));
        // The move was recorded: a learn back on port 11 is not a move.
        assert_eq!(
            o.on_local_learned(mac(0xAA), 11, false, Some(&lower_at_max)),
            Vec::new()
        );
        // The yield still stands: the contender leaving brings it back.
        assert_eq!(o.on_remote_changed(mac(0xAA), None, local_ip()).len(), 1);
    }

    // RFC 7432 §15.2: a static (sticky) MAC is not subject to MAC moves.
    #[test]
    fn sticky_advertisement_never_yields() {
        let mut o = fresh();
        let _ = o.on_local_learned(mac(0xAA), 10, true, None);
        let actions = o.on_remote_changed(mac(0xAA), Some(&remote(Some(9))), local_ip());
        assert!(actions.is_empty(), "got {actions:?}");
        assert_eq!(o.advertised_count(), 1);
        assert_eq!(o.sequence_for_mac(mac(0xAA)), Some(0));
    }

    #[test]
    fn non_sticky_local_learn_against_remote_sticky_does_not_originate_and_recovers_when_sticky_leaves()
     {
        let mut o = fresh();
        let mut sticky_remote = remote(Some(0));
        sticky_remote.sticky = true;

        // Fresh non-sticky local learn against a remote sticky view must not
        // originate at remote_seq + 1.
        let actions = o.on_local_learned(mac(0xAA), 10, false, Some(&sticky_remote));
        assert!(actions.is_empty(), "got {actions:?}");
        assert_eq!(o.advertised_count(), 0);
        assert_eq!(o.sequence_for_mac(mac(0xAA)), Some(0));

        // Even a local port move stays suppressed while yielded to sticky.
        let moved = o.on_local_learned(mac(0xAA), 11, false, Some(&sticky_remote));
        assert!(moved.is_empty(), "got {moved:?}");
        assert_eq!(o.advertised_count(), 0);

        // Once the remote sticky advertisement withdraws while the MAC is
        // still local, origination resumes cleanly.
        let resumed = o.on_remote_changed(mac(0xAA), None, local_ip());
        assert_eq!(resumed.len(), 1);
        assert_inject(&resumed[0], Some(0), false);
        assert_eq!(o.advertised_count(), 1);
    }

    #[test]
    fn non_sticky_originator_withdraws_when_remote_sticky_arrives_at_lower_seq() {
        let mut o = fresh();
        // Local non-sticky already at seq 5.
        let _ = o.on_local_learned(mac(0xAA), 10, false, Some(&remote(Some(4))));
        assert_eq!(o.sequence_for_mac(mac(0xAA)), Some(5));

        let mut sticky_remote = remote(Some(0));
        sticky_remote.sticky = true;
        sticky_remote.next_hop = "10.0.0.99".parse().unwrap();
        let actions = o.on_remote_changed(mac(0xAA), Some(&sticky_remote), local_ip());
        assert!(matches!(actions[..], [OriginationAction::Withdraw { .. }]));
        assert_eq!(o.advertised_count(), 0);

        // Local age while yielded prevents re-advertisement when sticky leaves.
        assert_eq!(o.on_local_aged(mac(0xAA)), Vec::new());
        assert_eq!(o.on_remote_changed(mac(0xAA), None, local_ip()), Vec::new());
    }

    // --- u32::MAX boundary (sequence saturation policy) ---

    #[test]
    fn first_learned_outbids_remote_at_max_minus_one_with_max() {
        let mut o = fresh();
        let v = remote(Some(u32::MAX - 1));
        let actions = o.on_local_learned(mac(0xAA), 10, false, Some(&v));
        assert_eq!(actions.len(), 1);
        assert_inject(&actions[0], Some(u32::MAX), false);
    }

    #[test]
    fn first_learned_with_remote_at_max_saturates_never_wraps_to_zero() {
        let mut o = fresh();
        let v = remote(Some(u32::MAX));
        let actions = o.on_local_learned(mac(0xAA), 10, false, Some(&v));
        assert_eq!(actions.len(), 1);
        // Unbeatable-by-increment: originate at u32::MAX too and let
        // the §7.7 lowest-VTEP-IP tiebreak stand. A wrapped 0 would
        // lose every comparison and flap forever.
        assert_inject(&actions[0], Some(u32::MAX), false);
    }

    /// The route a PE currently advertises for `mac(0xAA)`, as the other
    /// PE's best-path view of it. `None` once it is withdrawn.
    fn advertised_view(
        current: Option<RemoteMacView>,
        actions: &[OriginationAction],
        next_hop: &str,
    ) -> Option<RemoteMacView> {
        actions.iter().fold(current, |_, action| match action {
            OriginationAction::Inject { mobility_seq, .. } => Some(RemoteMacView {
                mobility_sequence: *mobility_seq,
                next_hop: next_hop.parse().unwrap(),
                ..remote(None)
            }),
            OriginationAction::Withdraw { .. } => None,
        })
    }

    // RFC 7432 §15: the sequence is raised only by a PE "detecting a locally
    // attached MAC address" previously advertised by another PE; a PE that
    // receives a higher sequence, or loses the equal-sequence lowest-IP
    // contest, withdraws. §15.1 exists so that the sequence is not
    // incremented "to infinity". Two PEs with the same MAC learned locally
    // must settle after one exchange, with the sequence bounded.
    #[test]
    fn two_pe_contention_converges_without_sequence_ratchet() {
        let (a_ip, b_ip) = ("10.0.0.1", "10.0.0.2");
        let mut a = fresh();
        let mut b = fresh();
        let a_actions = a.on_local_learned(mac(0xAA), 10, false, None);
        let mut a_view = advertised_view(None, &a_actions, a_ip);
        let b_actions = b.on_local_learned(mac(0xAA), 20, false, a_view.as_ref());
        let mut b_view = advertised_view(None, &b_actions, b_ip);

        let mut quiet_round = None;
        for round in 0..64 {
            let a_actions = a.on_remote_changed(mac(0xAA), b_view.as_ref(), a_ip.parse().unwrap());
            let b_actions = b.on_remote_changed(mac(0xAA), a_view.as_ref(), b_ip.parse().unwrap());
            if a_actions.is_empty() && b_actions.is_empty() {
                quiet_round = Some(round);
                break;
            }
            a_view = advertised_view(a_view, &a_actions, a_ip);
            b_view = advertised_view(b_view, &b_actions, b_ip);
        }
        let max_seq = a
            .sequence_for_mac(mac(0xAA))
            .max(b.sequence_for_mac(mac(0xAA)))
            .unwrap();
        assert!(
            quiet_round.is_some_and(|round| round <= 2),
            "contention did not converge: rounds={quiet_round:?}, max seq={max_seq}"
        );
        assert!(max_seq <= 1, "sequence ratcheted to {max_seq}");
        // B detected the move locally (seq 1); A received the higher
        // sequence and withdrew.
        assert!(a_view.is_none(), "A must withdraw: {a_view:?}");
        assert_eq!(b_view.and_then(|v| v.mobility_sequence), Some(1));
    }

    #[test]
    fn remote_at_max_minus_one_withdraws_then_local_move_saturates_at_max() {
        let mut o = fresh();
        let _ = o.on_local_learned(mac(0xAA), 10, false, None);
        let v = remote(Some(u32::MAX - 1));
        let actions = o.on_remote_changed(mac(0xAA), Some(&v), local_ip());
        assert!(matches!(actions[..], [OriginationAction::Withdraw { .. }]));
        let actions = o.on_local_learned(mac(0xAA), 11, false, Some(&v));
        assert_eq!(actions.len(), 1);
        assert_inject(&actions[0], Some(u32::MAX), false);
    }

    #[test]
    fn remote_at_max_against_our_max_is_a_quiet_standing_tie() {
        let mut o = fresh();
        // Outbid MAX-1 → we advertise u32::MAX.
        let v = remote(Some(u32::MAX - 1));
        let _ = o.on_local_learned(mac(0xAA), 10, false, Some(&v));

        // Remote catches up to MAX. An increment can't outbid it —
        // no wrapped-0 emission, no same-seq re-Inject churn.
        let vmax = remote(Some(u32::MAX));
        let actions = o.on_remote_changed(mac(0xAA), Some(&vmax), local_ip());
        assert!(actions.is_empty(), "got {actions:?}");
        // Repeat events stay quiet too — no flap loop.
        let actions = o.on_remote_changed(mac(0xAA), Some(&vmax), local_ip());
        assert!(actions.is_empty(), "got {actions:?}");
    }

    #[test]
    fn local_port_move_at_max_saturates_never_wraps_to_zero() {
        let mut o = fresh();
        // Outbid MAX-2 → our_seq = MAX-1.
        let v = remote(Some(u32::MAX - 2));
        let _ = o.on_local_learned(mac(0xAA), 10, false, Some(&v));
        // Port move bumps MAX-1 → MAX.
        let a1 = o.on_local_learned(mac(0xAA), 11, false, None);
        assert_eq!(a1.len(), 1);
        assert_inject(&a1[0], Some(u32::MAX), false);
        // Another move at the ceiling: saturate, don't wrap.
        let a2 = o.on_local_learned(mac(0xAA), 12, false, None);
        assert_eq!(a2.len(), 1);
        assert_inject(&a2[0], Some(u32::MAX), false);
    }

    #[test]
    fn relearn_after_aged_with_contender_at_max_saturates() {
        let mut o = fresh();
        let v = remote(Some(u32::MAX));
        let _ = o.on_local_learned(mac(0xAA), 10, false, Some(&v));
        let _ = o.on_local_aged(mac(0xAA));
        // Re-Learn after Aged with contention history at the ceiling:
        // ratchet is preserved at u32::MAX, never wrapped.
        let actions = o.on_local_learned(mac(0xAA), 10, false, None);
        assert_eq!(actions.len(), 1);
        assert_inject(&actions[0], Some(u32::MAX), false);
    }

    #[test]
    fn sticky_pass_through_emits_extcomm_even_without_remote() {
        let mut o = fresh();
        let actions = o.on_local_learned(mac(0xAA), 10, /* sticky */ true, None);
        assert_eq!(actions.len(), 1);
        // Sticky forces the extcomm even at seq=0 (sticky bit lives in
        // the extcomm so we MUST emit it).
        assert_inject(&actions[0], Some(0), true);
    }

    #[test]
    fn aged_then_relearned_re_inject_clears_withdrawn_state() {
        let mut o = fresh();
        let _ = o.on_local_learned(mac(0xAA), 10, false, None);
        let _ = o.on_local_aged(mac(0xAA));
        let actions = o.on_local_learned(mac(0xAA), 10, false, None);
        // After Aged then re-Learn with no remote: seq is preserved
        // (still 0, no contender ever seen) and we emit a fresh Inject.
        assert_eq!(actions.len(), 1);
        assert_inject(&actions[0], None, false);
        assert_eq!(o.advertised_count(), 1);
    }

    #[test]
    fn local_port_move_bumps_seq_and_emits_extcomm() {
        let mut o = fresh();
        // Initial learn on port 10.
        let _ = o.on_local_learned(mac(0xAA), 10, false, None);
        // Same MAC on port 11 — local move.
        let actions = o.on_local_learned(mac(0xAA), 11, false, None);
        assert_eq!(actions.len(), 1);
        // The bump from seq=0 → seq=1 must wake up the MAC Mobility
        // extcomm on the wire — otherwise peers still see absent-
        // extcomm semantics (seq=0) and a later stale remote at seq=0
        // would tie with our hidden seq=1, leaving neither side able
        // to win cleanly. Defensive bump per FRR/Junos practice.
        assert_inject(&actions[0], Some(1), false);
    }

    #[test]
    fn remote_changed_for_untracked_mac_no_action() {
        let mut o = fresh();
        let v = remote(Some(7));
        let actions = o.on_remote_changed(mac(0xCC), Some(&v), local_ip());
        assert_eq!(actions.len(), 0);
    }

    #[test]
    fn remote_lower_than_ours_is_ignored() {
        let mut o = fresh();
        // Advertise at 10 against remote at 9.
        let v9 = remote(Some(9));
        let _ = o.on_local_learned(mac(0xAA), 10, false, Some(&v9));

        // Remote drops to 5 — we already win, no bump.
        let v5 = remote(Some(5));
        let actions = o.on_remote_changed(mac(0xAA), Some(&v5), local_ip());
        assert_eq!(actions.len(), 0);
    }

    #[test]
    fn drain_to_withdraws_emits_one_per_advertising_mac() {
        let mut o = fresh();
        let _ = o.on_local_learned(mac(0xAA), 10, false, None);
        let _ = o.on_local_learned(mac(0xBB), 11, false, None);
        let _ = o.on_local_learned(mac(0xCC), 12, false, None);
        // Pre-aged one — drain should NOT emit a second Withdraw for it.
        let _ = o.on_local_aged(mac(0xBB));

        let actions = o.drain_to_withdraws();
        assert_eq!(actions.len(), 2);
        assert!(matches!(actions[0], OriginationAction::Withdraw { .. }));
        assert!(matches!(actions[1], OriginationAction::Withdraw { .. }));
        assert_eq!(o.advertised_count(), 0);
    }

    #[test]
    fn ifindex_and_state_consistent_after_burst() {
        let mut o = fresh();

        // Three MACs, one with mobility, one with port move.
        let _ = o.on_local_learned(mac(0xAA), 10, false, None);
        let v = remote(Some(7));
        let _ = o.on_local_learned(mac(0xBB), 20, false, Some(&v));
        let _ = o.on_local_learned(mac(0xCC), 30, true, None);

        // Local move on AA.
        let _ = o.on_local_learned(mac(0xAA), 11, false, None);
        // Remote outbids BB.
        let v9 = remote(Some(9));
        let _ = o.on_remote_changed(mac(0xBB), Some(&v9), local_ip());
        // Aged on CC.
        let _ = o.on_local_aged(mac(0xCC));

        assert_eq!(o.len(), 3);
        assert_eq!(o.advertised_count(), 1); // AA up; BB yielded; CC aged

        let aa = o.by_mac.get(&mac(0xAA)).unwrap();
        assert_eq!(aa.our_seq, 1); // bumped from 0 on local move
        assert_eq!(aa.ifindex, 11);

        let bb = o.by_mac.get(&mac(0xBB)).unwrap();
        assert_eq!(bb.our_seq, 8); // 7 + 1 on learn; the remote 9 wins
        assert_eq!(bb.last_seen_remote_seq, Some(9));
        assert!(bb.yielded_to.is_some() && bb.originated_key.is_none());

        let cc = o.by_mac.get(&mac(0xCC)).unwrap();
        assert!(cc.originated_key.is_none());
        assert!(cc.sticky);
    }

    enum InvariantOp {
        Learn {
            mac: MacAddress,
            ifindex: u32,
            sticky: bool,
            remote_seq: Option<u32>,
        },
        Aged {
            mac: MacAddress,
        },
        RemoteChanged {
            mac: MacAddress,
            remote_seq: Option<u32>,
        },
    }

    /// Monotonic invariant: across any sequence of operations, each
    /// MAC's `our_seq` only ever increases.
    #[test]
    fn our_seq_monotonically_increases() {
        use InvariantOp as Op;
        use std::collections::HashMap;

        let mut o = fresh();
        let mut last_seen: HashMap<MacAddress, u32> = HashMap::new();

        let macs = [mac(0x01), mac(0x02), mac(0x03)];

        // Sequence of ops chosen to exercise all three handlers.
        let ops = [
            Op::Learn {
                mac: mac(0x01),
                ifindex: 10,
                sticky: false,
                remote_seq: None,
            },
            Op::Learn {
                mac: mac(0x02),
                ifindex: 20,
                sticky: false,
                remote_seq: Some(3),
            },
            Op::RemoteChanged {
                mac: mac(0x02),
                remote_seq: Some(50),
            },
            Op::Learn {
                mac: mac(0x01),
                ifindex: 11,
                sticky: true,
                remote_seq: None,
            },
            Op::Aged { mac: mac(0x01) },
            Op::Learn {
                mac: mac(0x01),
                ifindex: 12,
                sticky: false,
                remote_seq: None,
            },
            Op::Learn {
                mac: mac(0x03),
                ifindex: 30,
                sticky: false,
                remote_seq: None,
            },
        ];

        for op in &ops {
            match op {
                Op::Learn {
                    mac,
                    ifindex,
                    sticky,
                    remote_seq,
                } => {
                    let v = remote_seq.map(|s| RemoteMacView {
                        mac: *mac,
                        mobility_sequence: Some(s),
                        sticky: false,
                        next_hop: "10.0.0.99".parse().unwrap(),
                        esi: EthernetSegmentIdentifier::ZERO,
                    });
                    o.on_local_learned(*mac, *ifindex, *sticky, v.as_ref());
                }
                Op::Aged { mac } => {
                    o.on_local_aged(*mac);
                }
                Op::RemoteChanged { mac, remote_seq } => {
                    let v = remote_seq.map(|s| RemoteMacView {
                        mac: *mac,
                        mobility_sequence: Some(s),
                        sticky: false,
                        next_hop: "10.0.0.99".parse().unwrap(),
                        esi: EthernetSegmentIdentifier::ZERO,
                    });
                    o.on_remote_changed(*mac, v.as_ref(), local_ip());
                }
            }
            for m in &macs {
                if let Some(s) = o.by_mac.get(m) {
                    let prev = last_seen.get(m).copied().unwrap_or(0);
                    assert!(
                        s.our_seq >= prev,
                        "MAC {m:?}: our_seq went {prev} → {} (regression)",
                        s.our_seq
                    );
                    last_seen.insert(*m, s.our_seq);
                }
            }
        }
    }

    /// Whenever `originated_key.is_some()`, the most recent action for
    /// that MAC was an Inject (not a Withdraw or no-op).
    #[test]
    fn originated_key_tracks_last_emitted_action() {
        let mut o = fresh();

        // Sequence: Learn → key Some, Aged → key None, Re-Learn → key Some.
        let l1 = o.on_local_learned(mac(0xAA), 10, false, None);
        assert!(matches!(l1[0], OriginationAction::Inject { .. }));
        assert!(o.by_mac.get(&mac(0xAA)).unwrap().originated_key.is_some());

        let w = o.on_local_aged(mac(0xAA));
        assert!(matches!(w[0], OriginationAction::Withdraw { .. }));
        assert!(o.by_mac.get(&mac(0xAA)).unwrap().originated_key.is_none());

        let l2 = o.on_local_learned(mac(0xAA), 10, false, None);
        assert!(matches!(l2[0], OriginationAction::Inject { .. }));
        assert!(o.by_mac.get(&mac(0xAA)).unwrap().originated_key.is_some());
    }
}
