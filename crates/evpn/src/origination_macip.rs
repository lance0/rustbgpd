//! MAC+IP Type 2 origination state machine — Gate 7b+2.
//!
//! Parallel to [`crate::origination::LocalMacOriginator`] but keyed on
//! `(MAC, IP)` rather than `MAC` alone. RFC 7432 §7.2 permits a Type 2
//! NLRI to carry an IP alongside the MAC; RFC 9135 §4.4 explicitly
//! permits MAC-only and MAC+IP advertisements for the same MAC to
//! coexist on the wire (remote VTEPs use MAC-only for L2 forwarding
//! and MAC+IP for ARP/ND suppression).
//!
//! Why a separate state machine rather than extending
//! [`crate::origination::LocalMacOriginator`]:
//!
//! - **Independent advertisements, independent ratchets** — this is an
//!   *implementation decision*, taken because RFC 9135 §4.4 treats
//!   MAC-only and MAC+IP as independent advertisements. Letting them
//!   share a sequence ratchet would couple two RFC-distinct chains to
//!   each other and would make a remote contender on the MAC+IP route
//!   bump our MAC-only sequence (and vice versa) without justification.
//!   We do **not** claim RFC 7432 §15.1 is keyed by full NLRI; we
//!   claim only that the chains are kept independent because the
//!   advertisements are independent. For a locally owned MAC, the daemon
//!   synchronizes existing children to the highest retained or eligible
//!   same-segment peer sequence through [`LocalMacIpOriginator::adopt_peer_sequence`].
//!   This exact adoption does not count as a mobility increment.
//! - **No local-port move axis** — the `ifindex`-bump that
//!   [`crate::origination::LocalMacOriginator`] uses for local moves doesn't apply here.
//!   Bridge-resident IP bindings don't carry a port; an IP migrating
//!   to a new MAC surfaces as `IpRemoved(old_mac, ip)` followed by
//!   `IpAdded(new_mac, ip)` — natural withdraw-then-inject without
//!   the originator special-casing it. The observation layer
//!   establishes that ordering: the kernel replaces a neighbour
//!   row's link-layer address in place with one `RTM_NEWNEIGH` and
//!   no delete, and the Linux notify loop delivers that as
//!   `IpRemoved` for the displaced MAC followed by `IpAdded` for the
//!   new one (asserted by the network-namespace test in
//!   `rustbgpd-evpn-linux`).
//! - **MAC-aged cascade** — when the kernel ages a MAC, every
//!   `(MAC, *)` IP route must be withdrawn alongside the MAC-only
//!   route. [`LocalMacIpOriginator::on_local_mac_aged`] is that hook;
//!   without it the daemon would have to maintain its own reverse
//!   `MAC -> Vec<IP>` index and duplicate originator state.
//!
//! ## Local-move cascade (RFC 9721 §5.1 and §6.2)
//!
//! When the kernel moves a MAC to another local bridge port, the
//! corresponding `(MAC, *)` MAC+IP routes re-emit at a bumped
//! sequence. RFC 9721 §5.1 treats every local MAC-IP route as a child
//! of the local MAC route, §6.2 requires all children to inherit the
//! recomputed sequence, and §5.2 accepts the cost of re-advertising
//! every child. [`LocalMacIpOriginator::on_local_mac_moved`] is that
//! hook: every advertising `(MAC, *)` entry re-emits at
//! `max(own, last_seen_remote) + 1`. The per-`(MAC, IP)` ratchets stay
//! independent (there is no shared parent attribute), so the cascade
//! is a bump-all rather than an inheritance; the daemon owns the
//! bridge-port comparison and the call.
//!
//! ## Sticky bit
//!
//! Same **input shape** as [`crate::origination::LocalMacOriginator`]
//! — the daemon decides per MAC (via ADR-0056 `sticky_macs`) and
//! passes the same `sticky` to both originators. The **behavior**
//! deliberately diverges: a sticky-bit change re-emits at the same
//! sequence with the bit updated, *not* at `prior_seq + 1`.
//! `LocalMacOriginator` bumps on `sticky_changed` because for
//! MAC-only routes a sticky flip is a meaningful L2 mobility
//! signal. For MAC+IP, sticky is closer to an ARP/ND-suppression
//! hint than to mobility, so a flip without an actual binding
//! change shouldn't ratchet up. ADR-0056 makes `sticky_macs`
//! restart-required so the divergence is moot in practice today;
//! it's documented for the future hot-apply path.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ops::RangeInclusive;

use rustbgpd_wire::{
    EthernetSegmentIdentifier, EthernetTagId, EvpnRouteKey, MacAddress, RouteDistinguisher,
};

use crate::EvpnInstanceId;
use crate::origination::OriginationAction;
use crate::origination::YieldedTo;

/// Composite key — `(MAC, IP)` — used as the per-instance map key.
/// A small newtype so `BTreeMap` lookups in the daemon don't risk
/// argument-order mistakes once slice 3 starts correlating multiple
/// maps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MacIpKey {
    /// MAC half of the binding.
    pub mac: MacAddress,
    /// IP half of the binding.
    pub ip: IpAddr,
}

impl MacIpKey {
    /// Build a `(MAC, IP)` key.
    #[must_use]
    pub const fn new(mac: MacAddress, ip: IpAddr) -> Self {
        Self { mac, ip }
    }
}

// MacIpKey orders by MAC, then IpAddr (IPv4 before IPv6).
fn mac_ip_range(mac: MacAddress) -> RangeInclusive<MacIpKey> {
    MacIpKey::new(mac, IpAddr::V4(Ipv4Addr::UNSPECIFIED))
        ..=MacIpKey::new(mac, IpAddr::V6(Ipv6Addr::from(u128::MAX)))
}

/// What the daemon hands the MAC+IP originator describing the RIB's
/// current best-path *non-self* remote Type 2 for some
/// `(VNI, MAC, IP)`.
///
/// Mirrors [`crate::origination::RemoteMacView`] one-for-one; the
/// only structural difference is the additional `ip` field. Daemon
/// applies the same self-NH filter (drop routes whose next-hop is
/// our own `local_vtep_ip`) and the same same-segment filter
/// ([`crate::origination::is_same_segment_peer`]) before passing this
/// in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteMacIpView {
    /// MAC half of the contender route.
    pub mac: MacAddress,
    /// IP half of the contender route.
    pub ip: IpAddr,
    /// MAC Mobility extended community sequence (RFC 7432 §7.7) on
    /// the remote route, if any. `None` is treated as seq=0 per §15.1.
    pub mobility_sequence: Option<u32>,
    /// Sticky bit on the remote route's MAC Mobility extcomm.
    pub sticky: bool,
    /// Remote VTEP next-hop: the PE IP for the RFC 7432 §15
    /// equal-sequence lowest-IP contest.
    pub next_hop: IpAddr,
    /// Ethernet Segment Identifier on the remote route
    /// (`EthernetSegmentIdentifier::ZERO` for a single-homed origin).
    /// Carried for visibility; the state machine does not consult it.
    pub esi: EthernetSegmentIdentifier,
}

/// Per-`(MAC, IP)` state the originator keeps.
///
/// `our_seq` ratchets monotonically across the entry's lifetime —
/// even after withdraw — so a future re-Learn never starts back at
/// zero once contended.
#[derive(Debug, Clone, PartialEq, Eq)]
struct LocalMacIpOriginationState {
    /// Sequence we advertised (or would advertise) for this `(MAC, IP)`.
    our_seq: u32,
    /// Highest remote sequence we have ever observed for this
    /// `(MAC, IP)`. `None` = no remote contender has ever appeared.
    last_seen_remote_seq: Option<u32>,
    /// Sticky bit currently in force.
    sticky: bool,
    /// Key of the route we currently have outstanding. `Some` ⇒ we
    /// are advertising; `None` ⇒ withdrawn (or never advertised).
    originated_key: Option<EvpnRouteKey>,
    /// The contender we withdrew to (RFC 7432 §15) while the binding stays
    /// local. Cleared by a local age, a drain or a re-advertisement.
    yielded_to: Option<YieldedTo>,
}

impl LocalMacIpOriginationState {
    /// Should the rendered Inject carry a MAC Mobility extcomm? Same
    /// rule as [`crate::origination::LocalMacOriginator`]: emit whenever a remote
    /// contender has been observed, sticky is set, or `our_seq > 0`.
    /// See `crate::origination::LocalMacOriginationState::rendered_seq`
    /// for the rationale on the `our_seq > 0` case.
    fn rendered_seq(&self) -> Option<u32> {
        crate::origination::advertised_sequence(
            self.sticky,
            self.last_seen_remote_seq.is_some(),
            self.our_seq,
        )
    }
}

/// Per-instance MAC+IP origination engine. One per
/// [`crate::EvpnInstance`], paired with the existing
/// [`crate::origination::LocalMacOriginator`].
#[derive(Debug)]
pub struct LocalMacIpOriginator {
    instance_id: EvpnInstanceId,
    rd: RouteDistinguisher,
    ethernet_tag: EthernetTagId,
    by_key: BTreeMap<MacIpKey, LocalMacIpOriginationState>,
    #[cfg(test)]
    lookup_entries_visited: std::sync::atomic::AtomicUsize,
}

impl LocalMacIpOriginator {
    /// Build a fresh originator scoped to one EVPN instance, under
    /// Ethernet Tag `0`.
    #[must_use]
    pub fn new(instance_id: EvpnInstanceId, rd: RouteDistinguisher) -> Self {
        Self {
            instance_id,
            rd,
            ethernet_tag: EthernetTagId(0),
            by_key: BTreeMap::new(),
            #[cfg(test)]
            lookup_entries_visited: std::sync::atomic::AtomicUsize::new(0),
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

    /// Current count of locally-tracked `(MAC, IP)` pairs
    /// (advertising + withdrawn).
    #[must_use]
    pub fn len(&self) -> usize {
        self.by_key.len()
    }

    /// `true` if this originator has no `(MAC, IP)` entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_key.is_empty()
    }

    /// Number of `(MAC, IP)` pairs currently advertising
    /// (`originated_key` is `Some`).
    #[must_use]
    pub fn advertised_count(&self) -> usize {
        self.by_key
            .values()
            .filter(|s| s.originated_key.is_some())
            .count()
    }

    /// Highest retained local sequence for this MAC, including withdrawn bindings.
    #[must_use]
    pub fn sequence_for_mac(&self, mac: MacAddress) -> Option<u32> {
        self.by_key
            .range(mac_ip_range(mac))
            .map(|(_, state)| state.our_seq)
            .max()
    }

    /// Adopt a same-segment sequence floor for this MAC's existing bindings.
    /// Only advertising bindings re-emit; no new binding or local ownership is
    /// created, and each binding retains its local sticky bit and contention history.
    pub fn adopt_peer_sequence(
        &mut self,
        mac: MacAddress,
        sequence: u32,
    ) -> Vec<OriginationAction> {
        let mut actions = Vec::new();
        let (rd, ethernet_tag) = (self.rd, self.ethernet_tag);
        for (k, state) in self.by_key.range_mut(mac_ip_range(mac)) {
            if state.our_seq >= sequence {
                continue;
            }
            state.our_seq = sequence;
            let key = match (state.originated_key, state.yielded_to) {
                (Some(key), _) => key,
                // RFC 7432 §15: the adopted sequence now beats the
                // contender this binding yielded to.
                (None, Some(contender)) if !contender.still_wins(state.our_seq, state.sticky) => {
                    let key = EvpnRouteKey::MacIp {
                        rd,
                        ethernet_tag,
                        mac,
                        ip: Some(k.ip),
                    };
                    state.yielded_to = None;
                    state.originated_key = Some(key);
                    key
                }
                (None, _) => continue,
            };
            actions.push(OriginationAction::Inject {
                mac,
                mobility_seq: state.rendered_seq(),
                sticky: state.sticky,
                key,
            });
        }
        actions
    }

    /// Build the wire-shaped key for `(mac, ip)`.
    fn key(&self, mac: MacAddress, ip: IpAddr) -> EvpnRouteKey {
        EvpnRouteKey::MacIp {
            rd: self.rd,
            ethernet_tag: self.ethernet_tag,
            mac,
            ip: Some(ip),
        }
    }

    /// Currently-advertised `(MAC, IP)` route keys for `mac`, using a range
    /// lookup over the MAC-ordered key space.
    pub fn outstanding_keys_for_mac(
        &self,
        mac: MacAddress,
    ) -> impl Iterator<Item = EvpnRouteKey> + '_ {
        self.by_key.range(mac_ip_range(mac)).filter_map(|(_, s)| {
            #[cfg(test)]
            self.lookup_entries_visited
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            s.originated_key
        })
    }

    /// Snapshot of the currently-advertised set, suitable for the
    /// daemon's coordinated-shutdown drain.
    pub fn outstanding_keys(&self) -> impl Iterator<Item = (MacIpKey, EvpnRouteKey)> + '_ {
        self.by_key
            .iter()
            .filter_map(|(&k, s)| s.originated_key.map(|key| (k, key)))
    }

    /// Clear advertising state and return Withdraw actions for every
    /// currently-advertised `(MAC, IP)`. Every entry also loses its yielded
    /// mark; see [`crate::origination::LocalMacOriginator::drain_to_withdraws`].
    pub fn drain_to_withdraws(&mut self) -> Vec<OriginationAction> {
        let mut out = Vec::with_capacity(self.advertised_count());
        for (k, state) in &mut self.by_key {
            state.yielded_to = None;
            if let Some(key) = state.originated_key.take() {
                out.push(OriginationAction::Withdraw { mac: k.mac, key });
            }
        }
        out
    }

    /// React to a kernel ARP/ND learn for an `(IP, MAC)` binding.
    ///
    /// Mirrors `LocalMacOriginator::on_local_learned` one for one,
    /// minus the `ifindex` axis. Same RFC §15.1 sequence rules,
    /// scoped to the per-`(MAC, IP)` ratchet.
    pub fn on_local_ip_learned(
        &mut self,
        mac: MacAddress,
        ip: IpAddr,
        sticky: bool,
        current_remote: Option<&RemoteMacIpView>,
    ) -> Vec<OriginationAction> {
        let composite = MacIpKey::new(mac, ip);
        let key = self.key(mac, ip);
        let prior = self.by_key.get(&composite).cloned();

        // Step 1: integrate the remote view into last_seen_remote_seq.
        let prior_last_seen = prior.as_ref().and_then(|s| s.last_seen_remote_seq);
        let observed_now = current_remote.map(|v| v.mobility_sequence.unwrap_or(0));
        let new_last_seen = match (prior_last_seen, observed_now) {
            (None, None) => None,
            (Some(p), None) => Some(p),
            (None, Some(c)) => Some(c),
            (Some(p), Some(c)) => Some(p.max(c)),
        };

        // Step 2: figure out what seq we should advertise.
        //
        // Divergence from `LocalMacOriginator`: we **do not** bump
        // `our_seq` on a sticky-bit change. MAC-only's logic bumps
        // sticky_changed alongside port_changed because both
        // represent meaningful L2 state changes (the MAC moved, the
        // operator changed pinning). For MAC+IP, sticky is closer to
        // an ARP/ND-suppression hint than to a mobility signal —
        // a sticky flip without an actual binding change shouldn't
        // ratchet up. Re-emit the route with the bit updated at the
        // same sequence; peers replace the stored attribute set.
        let was_advertising = prior.as_ref().is_some_and(|s| s.originated_key.is_some());
        let prior_seq = prior.as_ref().map_or(0u32, |s| s.our_seq);
        let sticky_changed = prior.as_ref().is_some_and(|s| s.sticky != sticky);

        // First-ever advertisement check is `prior.is_none()` — a
        // (MAC, IP) that was previously advertised then withdrawn
        // must preserve its ratchet, otherwise a peer that still
        // remembers our prior seq could win contention on re-Learn.
        // All increments saturate at u32::MAX — same policy as
        // MAC-only, see "Sequence saturation at `u32::MAX`" in
        // `crate::origination`'s module docs. Never wrap to 0.
        let is_first_ever = prior.is_none();

        // A replay or a repeated binding notification is not a newly
        // detected move (RFC 7432 §15). An advertising binding keeps its
        // sequence, even while it holds an equal-sequence tie or after a
        // re-advertisement at its retained sequence; a yielded binding
        // stays withdrawn. A local port move re-advertises through
        // `on_local_mac_moved`.
        if prior
            .as_ref()
            .is_some_and(|s| s.yielded_to.is_some() || s.originated_key.is_some())
            && !sticky_changed
        {
            if let Some(entry) = self.by_key.get_mut(&composite) {
                entry.last_seen_remote_seq = new_last_seen;
            }
            return Vec::new();
        }

        let new_seq = match new_last_seen {
            None => {
                if is_first_ever {
                    0
                } else {
                    // Idempotent re-Learn, sticky flip, or re-Learn
                    // after Aged with no contention history —
                    // preserve ratchet.
                    prior_seq
                }
            }
            Some(remote_seq) => {
                if is_first_ever {
                    remote_seq.saturating_add(1)
                } else if !was_advertising {
                    // Re-Learn after Aged with contention history —
                    // bump above contender AND above our prior seq.
                    // Mirrors MAC-only: a peer that still remembers
                    // our prior advertisement sees a fresh higher
                    // number rather than a tie.
                    remote_seq.max(prior_seq).saturating_add(1)
                } else if remote_seq >= prior_seq {
                    remote_seq.saturating_add(1)
                } else {
                    prior_seq
                }
            }
        };

        // Step 3: idempotence — same observed state, no-op.
        if was_advertising
            && !sticky_changed
            && prior_seq == new_seq
            && prior_last_seen == new_last_seen
        {
            return Vec::new();
        }

        // Step 4: commit and emit.
        let new_state = LocalMacIpOriginationState {
            our_seq: new_seq,
            last_seen_remote_seq: new_last_seen,
            sticky,
            originated_key: Some(key),
            yielded_to: None,
        };
        let mobility_seq = new_state.rendered_seq();
        self.by_key.insert(composite, new_state);

        vec![OriginationAction::Inject {
            mac,
            mobility_seq,
            sticky,
            key,
        }]
    }

    /// React to a kernel ARP/ND age/delete for one `(IP, MAC)`
    /// binding. Withdraws only the matching entry; other IPs for the
    /// same MAC and the MAC-only route are unaffected.
    pub fn on_local_ip_aged(&mut self, mac: MacAddress, ip: IpAddr) -> Vec<OriginationAction> {
        let composite = MacIpKey::new(mac, ip);
        let Some(entry) = self.by_key.get_mut(&composite) else {
            return Vec::new();
        };
        entry.yielded_to = None;
        let Some(key) = entry.originated_key.take() else {
            return Vec::new();
        };
        // Keep `our_seq` and `last_seen_remote_seq` so a future
        // re-Learn ratchets correctly.
        vec![OriginationAction::Withdraw { mac, key }]
    }

    /// Cascade hook: the kernel aged the MAC itself. Withdraw every
    /// `(MAC, *)` MAC+IP route in one shot. Without this hook the
    /// daemon would have to keep its own reverse `MAC -> Vec<IP>`
    /// index and duplicate originator state.
    ///
    /// Each per-IP entry retains its sequence ratchet — the MAC
    /// could re-appear later with the same IPs, and we don't want
    /// the contention history to reset.
    pub fn on_local_mac_aged(&mut self, mac: MacAddress) -> Vec<OriginationAction> {
        let mut out = Vec::new();
        for (_k, state) in self.by_key.range_mut(mac_ip_range(mac)) {
            #[cfg(test)]
            self.lookup_entries_visited
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            state.yielded_to = None;
            if let Some(key) = state.originated_key.take() {
                out.push(OriginationAction::Withdraw { mac, key });
            }
        }
        out
    }

    /// Cascade hook: the kernel moved the MAC to another local bridge
    /// port. RFC 9721 §5.1 makes every `(MAC, IP)` route a child of the
    /// local MAC route and §6.2 requires each child to inherit the
    /// recomputed sequence, so every advertising `(MAC, *)` entry
    /// re-emits at `max(own, last_seen_remote) + 1` (saturating at
    /// `u32::MAX`). A child withdrawn because a contender won (RFC 7432
    /// §15) re-advertises too: the move is a locally detected mobility
    /// event. Other withdrawn entries keep their ratchet untouched; a MAC
    /// with nothing advertising is a no-op.
    ///
    /// `mac_contender_seq` is the highest sequence any different-segment
    /// PE advertises for the MAC itself, MAC-only routes included. RFC
    /// 7432 §15 counts mobility per MAC, and a bare-MAC contender never
    /// appears in a per-`(MAC, IP)` view, so the bump must clear it too.
    pub fn on_local_mac_moved(
        &mut self,
        mac: MacAddress,
        mac_contender_seq: Option<u32>,
    ) -> Vec<OriginationAction> {
        let mut out = Vec::new();
        let (rd, ethernet_tag) = (self.rd, self.ethernet_tag);
        for (k, state) in self.by_key.range_mut(mac_ip_range(mac)) {
            #[cfg(test)]
            self.lookup_entries_visited
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if state.originated_key.is_none() && state.yielded_to.is_none() {
                continue;
            }
            let contender = state.last_seen_remote_seq.max(mac_contender_seq);
            state.our_seq = contender
                .map_or(state.our_seq, |remote| remote.max(state.our_seq))
                .saturating_add(1);
            let key = match (state.originated_key, state.yielded_to) {
                (Some(key), _) => key,
                // At the u32::MAX ceiling the bump saturates and a
                // lower-IP contender still wins: stay withdrawn.
                (None, Some(contender)) if contender.still_wins(state.our_seq, state.sticky) => {
                    continue;
                }
                (None, _) => {
                    let key = EvpnRouteKey::MacIp {
                        rd,
                        ethernet_tag,
                        mac,
                        ip: Some(k.ip),
                    };
                    state.yielded_to = None;
                    state.originated_key = Some(key);
                    key
                }
            };
            out.push(OriginationAction::Inject {
                mac,
                mobility_seq: state.rendered_seq(),
                sticky: state.sticky,
                key,
            });
        }
        out
    }

    /// React to a RIB best-path change for a tracked `(MAC, IP)`.
    /// Same RFC 7432 §15 rule as
    /// [`crate::origination::LocalMacOriginator::on_remote_changed`]: a
    /// winning contender makes us withdraw, nothing here raises the
    /// sequence, and a yielded binding comes back at its retained
    /// sequence once no contender beats it.
    pub fn on_remote_ip_changed(
        &mut self,
        mac: MacAddress,
        ip: IpAddr,
        view: Option<&RemoteMacIpView>,
        local_vtep_ip: IpAddr,
    ) -> Vec<OriginationAction> {
        let composite = MacIpKey::new(mac, ip);
        let fresh_key = self.key(mac, ip);
        let Some(entry) = self.by_key.get_mut(&composite) else {
            // We don't track this (MAC, IP) — nothing to defend.
            return Vec::new();
        };

        // Update last_seen_remote_seq from whatever the RIB shows
        // now. A `None` view (remote contender gone) leaves the
        // last-seen value as-is — the ratchet survives.
        if let Some(v) = view {
            let observed = v.mobility_sequence.unwrap_or(0);
            entry.last_seen_remote_seq = Some(match entry.last_seen_remote_seq {
                Some(p) => p.max(observed),
                None => observed,
            });
        }

        let contender_wins = view.is_some_and(|v| {
            crate::origination::remote_contender_wins(
                entry.our_seq,
                entry.sticky,
                v.mobility_sequence,
                v.next_hop,
                local_vtep_ip,
            )
        });

        let Some(key) = entry.originated_key else {
            if entry.yielded_to.is_none() {
                return Vec::new();
            }
            if let Some(v) = view.filter(|_| contender_wins) {
                entry.yielded_to = Some(YieldedTo::new(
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
        entry.originated_key = None;
        entry.yielded_to = Some(YieldedTo::new(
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

    fn ipa(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    /// This PE's VTEP. Test contenders sit at 10.0.0.99, so we hold the
    /// lower PE IP on an equal sequence (RFC 7432 §15).
    fn local_ip() -> IpAddr {
        "10.0.0.1".parse().unwrap()
    }

    fn fresh() -> LocalMacIpOriginator {
        LocalMacIpOriginator::new(vni(100), rd(65000, 100))
    }

    fn remote(seq: Option<u32>) -> RemoteMacIpView {
        RemoteMacIpView {
            mac: mac(0xAA),
            ip: ipa("192.0.2.10"),
            mobility_sequence: seq,
            sticky: false,
            next_hop: ipa("10.0.0.99"),
            esi: EthernetSegmentIdentifier::ZERO,
        }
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

    fn assert_withdraw(action: &OriginationAction) {
        assert!(
            matches!(action, OriginationAction::Withdraw { .. }),
            "expected Withdraw, got {action:?}"
        );
    }

    #[test]
    fn peer_sequence_adoption_updates_existing_children_without_resurrection() {
        for (v4, v6) in [
            ("0.0.0.0", "::"),
            ("255.255.255.255", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
        ] {
            let mut o = fresh();
            assert_eq!(o.adopt_peer_sequence(mac(0xAA), 3).len(), 0);
            assert_eq!(o.sequence_for_mac(mac(0xAA)), None);
            let (v4, v6) = (ipa(v4), ipa(v6));
            o.on_local_ip_learned(mac(0xAA), v4, false, None);
            o.on_local_ip_learned(mac(0xAA), v6, true, None);
            for other_mac in [mac(0x99), mac(0xBB)] {
                o.on_local_ip_learned(other_mac, v4, false, Some(&remote(Some(19))));
            }
            assert_eq!(o.sequence_for_mac(mac(0xAA)), Some(0));
            let actions = o.adopt_peer_sequence(mac(0xAA), 3);
            assert_eq!(actions.len(), 2);
            assert_inject(&actions[0], Some(3), false);
            assert_inject(&actions[1], Some(0), true);
            assert_eq!(o.adopt_peer_sequence(mac(0xAA), 3).len(), 0);
            assert_eq!(o.adopt_peer_sequence(mac(0xAA), 2).len(), 0);
            o.on_local_ip_aged(mac(0xAA), v4);
            let actions = o.adopt_peer_sequence(mac(0xAA), u32::MAX);
            assert_eq!(actions.len(), 1);
            assert_inject(&actions[0], Some(0), true);
            assert_eq!(o.sequence_for_mac(mac(0xAA)), Some(u32::MAX));
            for other_mac in [mac(0x99), mac(0xBB)] {
                assert_eq!(o.sequence_for_mac(other_mac), Some(20));
            }
            assert_eq!(o.advertised_count(), 3);
            let actions = o.on_local_ip_learned(mac(0xAA), v4, false, None);
            assert_inject(&actions[0], Some(u32::MAX), false);
        }
    }

    // --- on_local_ip_learned ---

    #[test]
    fn first_learn_no_remote_emits_seq_zero_no_extcomm() {
        let mut o = fresh();
        let actions = o.on_local_ip_learned(mac(0xAA), ipa("192.0.2.10"), false, None);
        assert_eq!(actions.len(), 1);
        // First advertisement, no contender ever seen → no MAC
        // Mobility extcomm at all (RFC 7432 §7.7 absent-extcomm =
        // semantically seq=0).
        assert_inject(&actions[0], None, false);
    }

    #[test]
    fn first_learn_with_remote_seq_3_emits_seq_4_extcomm() {
        let mut o = fresh();
        let actions =
            o.on_local_ip_learned(mac(0xAA), ipa("192.0.2.10"), false, Some(&remote(Some(3))));
        assert_eq!(actions.len(), 1);
        assert_inject(&actions[0], Some(4), false);
    }

    #[test]
    fn first_learn_with_remote_no_extcomm_treats_as_seq_0() {
        // Remote present but no MAC Mobility extcomm — RFC §15.1
        // counts that as seq=0 for tiebreak. So we emit seq=1.
        let mut o = fresh();
        let actions =
            o.on_local_ip_learned(mac(0xAA), ipa("192.0.2.10"), false, Some(&remote(None)));
        assert_eq!(actions.len(), 1);
        assert_inject(&actions[0], Some(1), false);
    }

    #[test]
    fn idempotent_relearn_returns_empty() {
        let mut o = fresh();
        let _ = o.on_local_ip_learned(mac(0xAA), ipa("192.0.2.10"), false, None);
        let actions = o.on_local_ip_learned(mac(0xAA), ipa("192.0.2.10"), false, None);
        assert!(
            actions.is_empty(),
            "idempotent re-learn must return empty: {actions:?}"
        );
    }

    #[test]
    fn sticky_binding_advertises_zero_despite_contention_and_moves() {
        let mut o = fresh();
        let peer = remote(Some(7));
        let learned = o.on_local_ip_learned(peer.mac, peer.ip, true, Some(&peer));
        assert_inject(&learned[0], Some(0), true);
        let moved = o.on_local_mac_moved(peer.mac, Some(9));
        assert_inject(&moved[0], Some(0), true);
    }

    #[test]
    fn sticky_change_re_emits_at_same_seq_with_updated_bit() {
        // Re-learn with the same (mac, ip) but sticky toggled.
        // ADR-0056 makes sticky_macs restart-required so this won't
        // happen in practice, but the state machine handles it for
        // symmetry with LocalMacOriginator.
        let mut o = fresh();
        let _ = o.on_local_ip_learned(mac(0xAA), ipa("192.0.2.10"), false, None);
        let actions = o.on_local_ip_learned(mac(0xAA), ipa("192.0.2.10"), true, None);
        assert_eq!(actions.len(), 1);
        // No remote contender → seq stays at 0; sticky now true →
        // extcomm is emitted (rendered_seq enables it for sticky=true).
        assert_inject(&actions[0], Some(0), true);

        // Unpinning must not lower the adopted sequence to a stale
        // contender's sequence plus one.
        o.adopt_peer_sequence(mac(0xAA), 9);
        let peer = remote(Some(3));
        let actions = o.on_local_ip_learned(peer.mac, peer.ip, false, Some(&peer));
        assert_inject(&actions[0], Some(9), false);
    }

    // --- u32::MAX boundary (sequence saturation policy) ---

    #[test]
    fn first_learn_outbids_remote_at_max_minus_one_with_max() {
        let mut o = fresh();
        let actions = o.on_local_ip_learned(
            mac(0xAA),
            ipa("192.0.2.10"),
            false,
            Some(&remote(Some(u32::MAX - 1))),
        );
        assert_eq!(actions.len(), 1);
        assert_inject(&actions[0], Some(u32::MAX), false);
    }

    #[test]
    fn first_learn_with_remote_at_max_saturates_never_wraps_to_zero() {
        let mut o = fresh();
        let actions = o.on_local_ip_learned(
            mac(0xAA),
            ipa("192.0.2.10"),
            false,
            Some(&remote(Some(u32::MAX))),
        );
        assert_eq!(actions.len(), 1);
        // Unbeatable-by-increment: originate at u32::MAX too and let
        // the §7.7 lowest-VTEP-IP tiebreak stand. A wrapped 0 would
        // lose every comparison and flap forever.
        assert_inject(&actions[0], Some(u32::MAX), false);
    }

    #[test]
    fn remote_at_max_minus_one_withdraws_then_local_move_saturates_at_max() {
        let mut o = fresh();
        let _ = o.on_local_ip_learned(mac(0xAA), ipa("192.0.2.10"), false, None);
        let actions = o.on_remote_ip_changed(
            mac(0xAA),
            ipa("192.0.2.10"),
            Some(&remote(Some(u32::MAX - 1))),
            local_ip(),
        );
        assert!(matches!(actions[..], [OriginationAction::Withdraw { .. }]));
        let actions = o.on_local_mac_moved(mac(0xAA), None);
        assert_eq!(actions.len(), 1);
        assert_inject(&actions[0], Some(u32::MAX), false);
    }

    #[test]
    fn remote_at_max_against_our_max_is_a_quiet_standing_tie() {
        let mut o = fresh();
        // Outbid MAX-1 → we advertise u32::MAX.
        let _ = o.on_local_ip_learned(
            mac(0xAA),
            ipa("192.0.2.10"),
            false,
            Some(&remote(Some(u32::MAX - 1))),
        );

        // Remote catches up to MAX. An increment can't outbid it —
        // no wrapped-0 emission, no same-seq re-Inject churn.
        let vmax = remote(Some(u32::MAX));
        let actions = o.on_remote_ip_changed(mac(0xAA), ipa("192.0.2.10"), Some(&vmax), local_ip());
        assert!(actions.is_empty(), "got {actions:?}");
        // Repeat events stay quiet too — no flap loop.
        let actions = o.on_remote_ip_changed(mac(0xAA), ipa("192.0.2.10"), Some(&vmax), local_ip());
        assert!(actions.is_empty(), "got {actions:?}");
    }

    #[test]
    fn relearn_after_aged_with_contender_at_max_saturates() {
        let mut o = fresh();
        let _ = o.on_local_ip_learned(
            mac(0xAA),
            ipa("192.0.2.10"),
            false,
            Some(&remote(Some(u32::MAX))),
        );
        let _ = o.on_local_ip_aged(mac(0xAA), ipa("192.0.2.10"));
        // Re-Learn after Aged with contention history at the ceiling:
        // ratchet is preserved at u32::MAX, never wrapped.
        let actions = o.on_local_ip_learned(mac(0xAA), ipa("192.0.2.10"), false, None);
        assert_eq!(actions.len(), 1);
        assert_inject(&actions[0], Some(u32::MAX), false);
    }

    // --- on_local_ip_aged ---

    #[test]
    fn ip_aged_emits_withdraw_for_advertised_entry() {
        let mut o = fresh();
        let _ = o.on_local_ip_learned(mac(0xAA), ipa("192.0.2.10"), false, None);
        let actions = o.on_local_ip_aged(mac(0xAA), ipa("192.0.2.10"));
        assert_eq!(actions.len(), 1);
        assert_withdraw(&actions[0]);
    }

    #[test]
    fn ip_aged_unknown_entry_is_no_op() {
        let mut o = fresh();
        let actions = o.on_local_ip_aged(mac(0xAA), ipa("192.0.2.10"));
        assert_eq!(actions.len(), 0);
    }

    #[test]
    fn ip_aged_then_relearned_preserves_ratchet() {
        // Load-bearing assertion: the ratchet does NOT reset to 0
        // after age. Specific behavior matches MAC-only's
        // `!was_advertising` branch — a re-Learn with contention
        // history bumps to `(remote+1).max(prior+1)` so a peer
        // that still remembers our prior seq sees a fresh higher
        // number rather than a tie.
        let mut o = fresh();
        let _ = o.on_local_ip_learned(mac(0xAA), ipa("192.0.2.10"), false, Some(&remote(Some(7))));
        // We injected at seq=8 above. Age + re-learn with no
        // contender on the wire (but contention history retained).
        let _ = o.on_local_ip_aged(mac(0xAA), ipa("192.0.2.10"));
        let actions = o.on_local_ip_learned(mac(0xAA), ipa("192.0.2.10"), false, None);
        assert_eq!(actions.len(), 1);
        // (last_seen=7) + 1 = 8, max (prior=8) + 1 = 9.
        assert_inject(&actions[0], Some(9), false);
    }

    // --- on_local_mac_aged (cascade) ---

    #[test]
    fn mac_aged_cascades_withdraws_for_all_ips() {
        let mut o = fresh();
        let _ = o.on_local_ip_learned(mac(0xAA), ipa("192.0.2.10"), false, None);
        let _ = o.on_local_ip_learned(mac(0xAA), ipa("192.0.2.11"), false, None);
        let _ = o.on_local_ip_learned(mac(0xAA), ipa("2001:db8::1"), false, None);
        // Different MAC — must NOT be cascaded.
        let _ = o.on_local_ip_learned(mac(0xBB), ipa("192.0.2.20"), false, None);

        let actions = o.on_local_mac_aged(mac(0xAA));
        assert_eq!(actions.len(), 3, "expected 3 cascade withdraws");
        for a in &actions {
            assert_withdraw(a);
        }
        // The (BB, 192.0.2.20) entry must still be advertising.
        assert_eq!(o.advertised_count(), 1);
    }

    #[test]
    fn mac_aged_then_ip_relearn_preserves_ratchet() {
        // Cascade Withdraw must preserve our_seq so a later re-Learn
        // doesn't reset to 0 with a peer still remembering our seq.
        // Same `(remote+1).max(prior+1)` rule as the per-IP age
        // path — we inject at seq=9 (last_seen=7 + 1 = 8, prior=8
        // + 1 = 9, max = 9).
        let mut o = fresh();
        let _ = o.on_local_ip_learned(mac(0xAA), ipa("192.0.2.10"), false, Some(&remote(Some(7))));
        let _ = o.on_local_mac_aged(mac(0xAA));
        let actions = o.on_local_ip_learned(mac(0xAA), ipa("192.0.2.10"), false, None);
        assert_eq!(actions.len(), 1);
        assert_inject(&actions[0], Some(9), false);
    }

    #[test]
    fn mac_aged_with_no_entries_is_no_op() {
        let mut o = fresh();
        assert_eq!(o.on_local_mac_aged(mac(0xAA)).len(), 0);
    }

    // --- on_local_mac_moved (RFC 9721 §5.1 / §6.2 cascade) ---

    #[test]
    fn mac_moved_bumps_every_advertising_ip_of_that_mac() {
        let mut o = fresh();
        // Uncontended entry at seq=0 (no extcomm on the wire yet).
        let _ = o.on_local_ip_learned(mac(0xAA), ipa("192.0.2.10"), false, None);
        // Contended entry: remote at 5 → we advertise 6.
        let _ = o.on_local_ip_learned(mac(0xAA), ipa("192.0.2.11"), false, Some(&remote(Some(5))));
        // Withdrawn entry for the same MAC — must not re-emit.
        let _ = o.on_local_ip_learned(mac(0xAA), ipa("2001:db8::1"), false, None);
        let _ = o.on_local_ip_aged(mac(0xAA), ipa("2001:db8::1"));
        // Different MAC — must not be cascaded.
        let _ = o.on_local_ip_learned(mac(0xBB), ipa("192.0.2.20"), false, None);

        let actions = o.on_local_mac_moved(mac(0xAA), None);
        assert_eq!(
            actions.len(),
            2,
            "one re-Inject per advertising IP: {actions:?}"
        );
        // BTreeMap order: 192.0.2.10 then 192.0.2.11.
        assert_inject(&actions[0], Some(1), false);
        assert_inject(&actions[1], Some(7), false);

        // The withdrawn (AA, 2001:db8::1) ratchet is untouched: a
        // re-Learn with no contention history is still seq=0.
        let relearn = o.on_local_ip_learned(mac(0xAA), ipa("2001:db8::1"), false, None);
        assert_eq!(relearn.len(), 1);
        assert_inject(&relearn[0], None, false);
        // (BB, 192.0.2.20) is still at seq=0: idempotent re-Learn.
        assert_eq!(
            o.on_local_ip_learned(mac(0xBB), ipa("192.0.2.20"), false, None)
                .len(),
            0
        );
    }

    #[test]
    fn mac_moved_with_nothing_advertising_is_no_op() {
        let mut o = fresh();
        assert_eq!(o.on_local_mac_moved(mac(0xAA), None).len(), 0);

        // Tracked but withdrawn: still a no-op, ratchet untouched.
        let _ = o.on_local_ip_learned(mac(0xAA), ipa("192.0.2.10"), false, None);
        let _ = o.on_local_mac_aged(mac(0xAA));
        assert_eq!(o.on_local_mac_moved(mac(0xAA), None).len(), 0);
        let relearn = o.on_local_ip_learned(mac(0xAA), ipa("192.0.2.10"), false, None);
        assert_eq!(relearn.len(), 1);
        assert_inject(&relearn[0], None, false);
    }

    #[test]
    fn mac_moved_then_aged_then_relearn_preserves_ratchet() {
        // Same preservation rule as the per-IP and MAC-aged paths: the
        // bumped sequence survives the withdraw, and the re-Learn with
        // contention history lands at max(remote, prior) + 1.
        let mut o = fresh();
        // remote=7 → we advertise 8.
        let _ = o.on_local_ip_learned(mac(0xAA), ipa("192.0.2.10"), false, Some(&remote(Some(7))));
        let moved = o.on_local_mac_moved(mac(0xAA), None);
        assert_eq!(moved.len(), 1);
        assert_inject(&moved[0], Some(9), false);

        let _ = o.on_local_mac_aged(mac(0xAA));
        let actions = o.on_local_ip_learned(mac(0xAA), ipa("192.0.2.10"), false, None);
        assert_eq!(actions.len(), 1);
        // max(last_seen=7, prior=9) + 1 = 10.
        assert_inject(&actions[0], Some(10), false);
    }

    #[test]
    fn mac_moved_at_max_saturates_never_wraps_to_zero() {
        let mut o = fresh();
        let _ = o.on_local_ip_learned(
            mac(0xAA),
            ipa("192.0.2.10"),
            false,
            Some(&remote(Some(u32::MAX))),
        );
        // Re-emit at the ceiling, never at a wrapped 0. Same policy as
        // the MAC-only port-move bump.
        let actions = o.on_local_mac_moved(mac(0xAA), None);
        assert_eq!(actions.len(), 1);
        assert_inject(&actions[0], Some(u32::MAX), false);
        let actions = o.on_local_mac_moved(mac(0xAA), None);
        assert_eq!(actions.len(), 1);
        assert_inject(&actions[0], Some(u32::MAX), false);
    }

    // --- on_remote_ip_changed ---

    // RFC 7432 §15: a higher different-segment sequence makes us withdraw,
    // a repeated binding notification is not a move, and the binding comes
    // back at its retained sequence once the contender leaves.
    #[test]
    fn remote_changed_higher_seq_withdraws_our_advertisement() {
        let mut o = fresh();
        let ip = ipa("192.0.2.10");
        let _ = o.on_local_ip_learned(mac(0xAA), ip, false, None);
        let v = remote(Some(5));
        let actions = o.on_remote_ip_changed(mac(0xAA), ip, Some(&v), local_ip());
        assert!(matches!(actions[..], [OriginationAction::Withdraw { .. }]));
        assert_eq!(
            o.on_local_ip_learned(mac(0xAA), ip, false, Some(&v)),
            Vec::new()
        );
        assert_eq!(o.advertised_count(), 0);

        let actions = o.on_remote_ip_changed(mac(0xAA), ip, None, local_ip());
        assert_eq!(actions.len(), 1);
        assert_inject(&actions[0], Some(0), false);
    }

    #[test]
    fn drain_clears_yield_so_contender_departure_does_not_re_advertise() {
        let mut o = fresh();
        let ip = ipa("192.0.2.10");
        let _ = o.on_local_ip_learned(mac(0xAA), ip, false, None);
        let _ = o.on_remote_ip_changed(mac(0xAA), ip, Some(&remote(Some(5))), local_ip());
        assert_eq!(o.drain_to_withdraws(), Vec::new());
        assert_eq!(
            o.on_remote_ip_changed(mac(0xAA), ip, None, local_ip()),
            Vec::new()
        );
        assert_eq!(o.advertised_count(), 0);
    }

    #[test]
    fn adopted_sequence_that_beats_the_contender_re_advertises() {
        let mut o = fresh();
        let ip = ipa("192.0.2.10");
        let _ = o.on_local_ip_learned(mac(0xAA), ip, false, None);
        let _ = o.on_remote_ip_changed(mac(0xAA), ip, Some(&remote(Some(5))), local_ip());
        assert_eq!(o.adopt_peer_sequence(mac(0xAA), 3), Vec::new());
        let actions = o.adopt_peer_sequence(mac(0xAA), 10);
        assert_eq!(actions.len(), 1);
        assert_inject(&actions[0], Some(10), false);
        assert_eq!(o.advertised_count(), 1);
    }

    #[test]
    fn repeated_binding_notification_while_advertising_never_bumps() {
        let mut o = fresh();
        let ip = ipa("192.0.2.10");
        let _ = o.on_local_ip_learned(mac(0xAA), ip, false, Some(&remote(Some(5))));
        let tie = remote(Some(6));
        assert_eq!(
            o.on_remote_ip_changed(mac(0xAA), ip, Some(&tie), local_ip()),
            Vec::new()
        );
        assert_eq!(
            o.on_local_ip_learned(mac(0xAA), ip, false, Some(&tie)),
            Vec::new()
        );

        let mut o = fresh();
        let _ = o.on_local_ip_learned(mac(0xAA), ip, false, None);
        let _ = o.on_remote_ip_changed(mac(0xAA), ip, Some(&remote(Some(3))), local_ip());
        assert_eq!(
            o.on_remote_ip_changed(mac(0xAA), ip, None, local_ip())
                .len(),
            1
        );
        assert_eq!(
            o.on_local_ip_learned(mac(0xAA), ip, false, None),
            Vec::new()
        );
    }

    #[test]
    fn port_move_cascade_that_still_loses_at_max_stays_withdrawn() {
        let mut o = fresh();
        let ip = ipa("192.0.2.10");
        let _ = o.on_local_ip_learned(mac(0xAA), ip, false, None);
        let lower_at_max = RemoteMacIpView {
            next_hop: ipa("9.9.9.9"),
            ..remote(Some(u32::MAX))
        };
        let actions = o.on_remote_ip_changed(mac(0xAA), ip, Some(&lower_at_max), local_ip());
        assert!(matches!(actions[..], [OriginationAction::Withdraw { .. }]));

        assert_eq!(o.on_local_mac_moved(mac(0xAA), None), Vec::new());
        assert_eq!(o.advertised_count(), 0);
        assert_eq!(
            o.on_remote_ip_changed(mac(0xAA), ip, None, local_ip())
                .len(),
            1
        );
    }

    // RFC 7432 §15: mobility is per MAC. A bare-MAC contender at 7 is not in
    // any (MAC, IP) view, but a local move must still bump above it.
    #[test]
    fn local_move_bumps_above_a_mac_only_contender() {
        let mut o = fresh();
        let ip = ipa("192.0.2.10");
        let _ = o.on_local_ip_learned(mac(0xAA), ip, false, None);
        let actions = o.on_local_mac_moved(mac(0xAA), Some(7));
        assert_eq!(actions.len(), 1);
        assert_inject(&actions[0], Some(8), false);
    }

    #[test]
    fn equal_sequence_contest_is_decided_by_lowest_pe_ip() {
        let mut o = fresh();
        let ip = ipa("192.0.2.10");
        let _ = o.on_local_ip_learned(mac(0xAA), ip, false, Some(&remote(Some(5))));
        assert_eq!(
            o.on_remote_ip_changed(mac(0xAA), ip, Some(&remote(Some(6))), local_ip()),
            Vec::new()
        );
        let lower = RemoteMacIpView {
            next_hop: ipa("9.9.9.9"),
            ..remote(Some(6))
        };
        let actions = o.on_remote_ip_changed(mac(0xAA), ip, Some(&lower), local_ip());
        assert!(matches!(actions[..], [OriginationAction::Withdraw { .. }]));
    }

    #[test]
    fn remote_changed_lower_seq_after_our_higher_is_no_op() {
        // We advertise at seq=10, remote at seq=3 (stale) → no bump.
        let mut o = fresh();
        let _ = o.on_local_ip_learned(mac(0xAA), ipa("192.0.2.10"), false, Some(&remote(Some(9))));
        // We're now at seq=10. A lower-seq update shouldn't bump us.
        let actions = o.on_remote_ip_changed(
            mac(0xAA),
            ipa("192.0.2.10"),
            Some(&remote(Some(3))),
            local_ip(),
        );
        assert!(
            actions.is_empty(),
            "lower-seq remote must not bump our ratchet: {actions:?}"
        );
    }

    #[test]
    fn remote_disappeared_while_local_advertising_is_no_op() {
        // We advertise; remote contender goes away (view = None).
        // Our ratchet survives (so a future re-appearance can't bump
        // us back) but no Inject is needed — we're already winning.
        let mut o = fresh();
        let _ = o.on_local_ip_learned(mac(0xAA), ipa("192.0.2.10"), false, Some(&remote(Some(5))));
        let actions = o.on_remote_ip_changed(mac(0xAA), ipa("192.0.2.10"), None, local_ip());
        assert!(
            actions.is_empty(),
            "remote-disappeared must not re-emit: {actions:?}"
        );
    }

    #[test]
    fn remote_disappeared_then_lower_seq_remote_returns_is_no_op() {
        // We advertised at seq=6 (after seeing remote=5).
        // Remote goes away. Now a different remote announces seq=4.
        // Stale; no bump.
        let mut o = fresh();
        let _ = o.on_local_ip_learned(mac(0xAA), ipa("192.0.2.10"), false, Some(&remote(Some(5))));
        let _ = o.on_remote_ip_changed(mac(0xAA), ipa("192.0.2.10"), None, local_ip());
        let actions = o.on_remote_ip_changed(
            mac(0xAA),
            ipa("192.0.2.10"),
            Some(&remote(Some(4))),
            local_ip(),
        );
        assert!(
            actions.is_empty(),
            "lower-seq comeback after disappearance must not bump: {actions:?}"
        );
    }

    #[test]
    fn remote_changed_for_untracked_macip_is_no_op() {
        let mut o = fresh();
        let actions = o.on_remote_ip_changed(
            mac(0xCC),
            ipa("192.0.2.99"),
            Some(&remote(Some(5))),
            local_ip(),
        );
        assert_eq!(actions.len(), 0);
    }

    // --- drain_to_withdraws + outstanding_keys ---

    #[test]
    fn drain_emits_withdraw_for_each_advertised_entry() {
        let mut o = fresh();
        let _ = o.on_local_ip_learned(mac(0xAA), ipa("192.0.2.10"), false, None);
        let _ = o.on_local_ip_learned(mac(0xBB), ipa("2001:db8::1"), false, None);
        let actions = o.drain_to_withdraws();
        assert_eq!(actions.len(), 2);
        assert_eq!(o.advertised_count(), 0);
    }

    #[test]
    fn outstanding_keys_excludes_withdrawn_entries() {
        let mut o = fresh();
        let _ = o.on_local_ip_learned(mac(0xAA), ipa("192.0.2.10"), false, None);
        let _ = o.on_local_ip_learned(mac(0xBB), ipa("192.0.2.20"), false, None);
        let _ = o.on_local_ip_aged(mac(0xAA), ipa("192.0.2.10"));
        let outstanding: Vec<_> = o.outstanding_keys().collect();
        assert_eq!(outstanding.len(), 1);
        assert_eq!(outstanding[0].0.mac, mac(0xBB));
    }

    // --- ratchet independence between (MAC, IP) entries ---

    #[test]
    fn ratchet_is_independent_per_macip() {
        // Two (MAC, IP) entries for the same MAC. Bumping one must
        // not affect the other's sequence.
        let mut o = fresh();
        let _ = o.on_local_ip_learned(mac(0xAA), ipa("192.0.2.10"), false, None);
        let _ = o.on_local_ip_learned(mac(0xAA), ipa("192.0.2.11"), false, None);

        let actions = o.on_remote_ip_changed(
            mac(0xAA),
            ipa("192.0.2.10"),
            Some(&RemoteMacIpView {
                mac: mac(0xAA),
                ip: ipa("192.0.2.10"),
                mobility_sequence: Some(5),
                sticky: false,
                next_hop: ipa("10.0.0.99"),
                esi: EthernetSegmentIdentifier::ZERO,
            }),
            local_ip(),
        );
        // First key yields to the higher sequence.
        assert!(matches!(actions[..], [OriginationAction::Withdraw { .. }]));
        assert_eq!(o.advertised_count(), 1);

        // Second key has no contender, so a re-learn must still
        // return empty (idempotent — sequence unchanged).
        let unchanged = o.on_local_ip_learned(mac(0xAA), ipa("192.0.2.11"), false, None);
        assert!(
            unchanged.is_empty(),
            "second (MAC, IP) ratchet must be untouched"
        );
    }

    #[test]
    fn local_mac_age_and_move_work_per_host_stays_flat_from_1000_to_10000_hosts() {
        use std::sync::atomic::Ordering;

        let make_mac = |i: usize| {
            let n = u64::try_from(i + 1).unwrap();
            MacAddress::new([
                0x02,
                0x00,
                ((n >> 24) & 0xff) as u8,
                ((n >> 16) & 0xff) as u8,
                ((n >> 8) & 0xff) as u8,
                (n & 0xff) as u8,
            ])
        };
        let make_v4 = |i: usize| {
            let n = u32::try_from(i + 1).unwrap();
            IpAddr::V4(Ipv4Addr::new(
                10,
                ((n >> 16) & 0xff) as u8,
                ((n >> 8) & 0xff) as u8,
                (n & 0xff) as u8,
            ))
        };
        let make_v6 = |i: usize| {
            let n = u128::try_from(i + 1).unwrap();
            IpAddr::V6(Ipv6Addr::from(
                0x2001_0db8_0000_0000_0000_0000_0000_0000u128 | n,
            ))
        };

        let measure = |host_count: usize| -> usize {
            let mut o = fresh();
            for i in 0..host_count {
                let m = make_mac(i);
                let _ = o.on_local_ip_learned(m, make_v4(i), false, None);
                let _ = o.on_local_ip_learned(m, make_v6(i), false, None);
            }
            o.lookup_entries_visited.store(0, Ordering::Relaxed);
            let sample = 10;
            for k in 0..sample {
                let idx = (k * host_count) / sample;
                let m = make_mac(idx);
                let keys: Vec<_> = o.outstanding_keys_for_mac(m).collect();
                assert_eq!(keys.len(), 2);
                let moved = o.on_local_mac_moved(m, None);
                assert_eq!(moved.len(), 2);
                let aged = o.on_local_mac_aged(m);
                assert_eq!(aged.len(), 2);
            }
            o.lookup_entries_visited.load(Ordering::Relaxed) / sample
        };

        let per_host_1000 = measure(1_000);
        let per_host_10000 = measure(10_000);
        assert_eq!(
            per_host_1000, per_host_10000,
            "per-host entries visited must stay flat from 1,000 ({per_host_1000}) to 10,000 ({per_host_10000}) hosts"
        );
        assert_eq!(
            per_host_1000, 6,
            "expected 2 entries visited each on lookup, move, and age per 2-IP host, got {per_host_1000}"
        );
    }

    #[test]
    fn mac_ip_range_bounds_isolate_neighbor_and_extreme_macs_across_ipv4_and_ipv6() {
        let mut o = fresh();
        let lowest = MacAddress::new([0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
        let lowest_next = MacAddress::new([0x00, 0x00, 0x00, 0x00, 0x00, 0x01]);
        let mid_prev = MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0xfe]);
        let mid = MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0xff]);
        let mid_next = MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x01, 0x00]);
        let highest_prev = MacAddress::new([0xff, 0xff, 0xff, 0xff, 0xff, 0xfe]);
        let highest = MacAddress::new([0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);
        let all_macs = [
            lowest,
            lowest_next,
            mid_prev,
            mid,
            mid_next,
            highest_prev,
            highest,
        ];
        let extreme_ips = [
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            IpAddr::V4(Ipv4Addr::BROADCAST),
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            IpAddr::V6("2001:db8::1".parse().unwrap()),
            IpAddr::V6(Ipv6Addr::from(u128::MAX)),
        ];

        for m in all_macs {
            for ip in extreme_ips {
                let _ = o.on_local_ip_learned(m, ip, false, None);
            }
        }

        // Verify lookup, move, and age on lowest, interior carry boundary, and highest MAC
        // never touch or return any neighboring MAC's keys.
        for target in [lowest, mid, highest] {
            let expected: Vec<_> = o
                .outstanding_keys()
                .filter_map(|(k, key)| (k.mac == target).then_some(key))
                .collect();
            let got: Vec<_> = o.outstanding_keys_for_mac(target).collect();
            assert_eq!(got, expected, "lookup mismatch for {target}");
            assert_eq!(got.len(), extreme_ips.len());

            let moved = o.on_local_mac_moved(target, None);
            assert_eq!(moved.len(), extreme_ips.len());
            assert!(
                moved
                    .iter()
                    .all(|a| matches!(a, OriginationAction::Inject { mac, .. } if *mac == target))
            );

            let aged = o.on_local_mac_aged(target);
            assert_eq!(aged.len(), extreme_ips.len());
            assert!(
                aged.iter().all(
                    |a| matches!(a, OriginationAction::Withdraw { mac, .. } if *mac == target)
                )
            );
            assert!(o.outstanding_keys_for_mac(target).next().is_none());
        }

        // All four untouched neighbors must still have every IP advertising at seq 0.
        for untouched in [lowest_next, mid_prev, mid_next, highest_prev] {
            assert_eq!(
                o.outstanding_keys_for_mac(untouched).count(),
                extreme_ips.len(),
                "neighbor {untouched} must remain untouched"
            );
            assert_eq!(o.sequence_for_mac(untouched), Some(0));
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "differential oracle compares range lookup against inline full-scan loops across five event types"
    )]
    fn range_lookup_matches_full_scan_oracle_across_random_sequences() {
        let macs = [
            MacAddress::new([0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
            MacAddress::new([0x00, 0x00, 0x00, 0x00, 0x00, 0x01]),
            MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0xfe]),
            MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0xff]),
            MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x01, 0x00]),
            MacAddress::new([0xff, 0xff, 0xff, 0xff, 0xff, 0xfe]),
            MacAddress::new([0xff, 0xff, 0xff, 0xff, 0xff, 0xff]),
        ];
        let ips = [
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::BROADCAST),
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            IpAddr::V6("2001:db8::1".parse().unwrap()),
            IpAddr::V6(Ipv6Addr::from(u128::MAX)),
        ];

        for seed in [1_u64, 7, 42, 1337, 99_991] {
            let mut rng = seed;
            let mut next_u64 = || {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                rng
            };
            let mut o = fresh();
            let mut o_ref = fresh();

            for step in 0..400 {
                let m = macs[usize::try_from(next_u64() % (macs.len() as u64)).unwrap()];
                let ip = ips[usize::try_from(next_u64() % (ips.len() as u64)).unwrap()];
                match next_u64() % 5 {
                    0 => {
                        let got = o.on_local_ip_learned(m, ip, false, None);
                        let expected = o_ref.on_local_ip_learned(m, ip, false, None);
                        assert_eq!(got, expected, "seed={seed} step={step} learn mismatch");
                    }
                    1 => {
                        let got = o.on_local_ip_aged(m, ip);
                        let expected = o_ref.on_local_ip_aged(m, ip);
                        assert_eq!(got, expected, "seed={seed} step={step} ip-age mismatch");
                    }
                    2 => {
                        // Reference full-scan implementation of on_local_mac_aged.
                        let mut expected = Vec::new();
                        for (k, state) in &mut o_ref.by_key {
                            if k.mac != m {
                                continue;
                            }
                            state.yielded_to = None;
                            if let Some(key) = state.originated_key.take() {
                                expected.push(OriginationAction::Withdraw { mac: m, key });
                            }
                        }
                        let got = o.on_local_mac_aged(m);
                        assert_eq!(
                            got, expected,
                            "seed={seed} step={step} age mismatch for {m}"
                        );
                    }
                    3 => {
                        // Reference full-scan implementation of on_local_mac_moved.
                        let contender_seq = if next_u64().is_multiple_of(3) {
                            Some(u32::try_from(step % 5).unwrap())
                        } else {
                            None
                        };
                        let mut expected = Vec::new();
                        let (rd, ethernet_tag) = (o_ref.rd, o_ref.ethernet_tag);
                        for (k, state) in &mut o_ref.by_key {
                            if k.mac != m {
                                continue;
                            }
                            if state.originated_key.is_none() && state.yielded_to.is_none() {
                                continue;
                            }
                            let contender = state.last_seen_remote_seq.max(contender_seq);
                            state.our_seq = contender
                                .map_or(state.our_seq, |remote| remote.max(state.our_seq))
                                .saturating_add(1);
                            let key = match (state.originated_key, state.yielded_to) {
                                (Some(key), _) => key,
                                (None, Some(contender))
                                    if contender.still_wins(state.our_seq, state.sticky) =>
                                {
                                    continue;
                                }
                                (None, _) => {
                                    let key = EvpnRouteKey::MacIp {
                                        rd,
                                        ethernet_tag,
                                        mac: m,
                                        ip: Some(k.ip),
                                    };
                                    state.yielded_to = None;
                                    state.originated_key = Some(key);
                                    key
                                }
                            };
                            expected.push(OriginationAction::Inject {
                                mac: m,
                                mobility_seq: state.rendered_seq(),
                                sticky: state.sticky,
                                key,
                            });
                        }
                        let got = o.on_local_mac_moved(m, contender_seq);
                        assert_eq!(
                            got, expected,
                            "seed={seed} step={step} move mismatch for {m}"
                        );
                    }
                    _ => {
                        let view = if next_u64().is_multiple_of(2) {
                            Some(RemoteMacIpView {
                                mac: m,
                                ip,
                                mobility_sequence: Some(u32::try_from(step + 10).unwrap()),
                                sticky: false,
                                next_hop: ipa("10.0.0.99"),
                                esi: EthernetSegmentIdentifier::ZERO,
                            })
                        } else {
                            None
                        };
                        let got = o.on_remote_ip_changed(m, ip, view.as_ref(), local_ip());
                        let expected = o_ref.on_remote_ip_changed(m, ip, view.as_ref(), local_ip());
                        assert_eq!(got, expected, "seed={seed} step={step} remote mismatch");
                    }
                }

                assert_eq!(
                    o.by_key, o_ref.by_key,
                    "seed={seed} step={step} state diverged"
                );
                for &check_mac in &macs {
                    let full_scan: Vec<_> = o_ref
                        .outstanding_keys()
                        .filter_map(|(k, key)| (k.mac == check_mac).then_some(key))
                        .collect();
                    let range_lookup: Vec<_> = o.outstanding_keys_for_mac(check_mac).collect();
                    assert_eq!(
                        range_lookup, full_scan,
                        "seed={seed} step={step} lookup mismatch for {check_mac}"
                    );
                }
            }
        }
    }
}
