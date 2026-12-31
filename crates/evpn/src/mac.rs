//! Remote-MAC table and local-MAC observation types — Gate 7b dataplane domain.
//!
//! ADR-0054 §2 requires the dataplane crate to consume *portable domain
//! objects* describing remote-MAC intent, not raw `rustbgpd_wire::EvpnRoute`
//! values. This module is that domain surface.
//!
//! [`RemoteMacTable`] is the **complete** desired set of remote MACs the
//! dataplane should program for this VTEP. The dataplane crate computes
//! create/update/delete by diffing the table against its kernel snapshot
//! and previously-applied state — there is no delta stream.
//!
//! [`LocalMacObservation`] flows the other direction: the Linux dataplane
//! emits learn/age events for MACs it sees on bridge ports, and the
//! domain layer decides whether they cause Type 2 origination, withdrawal,
//! or hold-down. Gate 7b only carries the observation type; consumption
//! is a follow-up.
//!
//! ## Mobility key choice
//!
//! Keys are `(EvpnInstanceId, MacAddress)`. RFC 7432 §15 distinguishes
//! MAC moves *within* an EVI by mobility-sequence comparison; the table
//! keeps a single best-path entry per `(VNI, MAC)`. ADR-0089's first
//! VLAN-aware bridge slice keeps that EVPN key because the VNI still
//! identifies the broadcast domain and Ethernet Tag ID remains `0`; the
//! local bridge VLAN belongs to the Linux attribution layer. True
//! VLAN-aware bundle support with non-zero Ethernet Tags would be a
//! separate route-identity expansion.
//!
//! ## Why a builder
//!
//! [`RemoteMacTableBuilder`] returns `Err(DuplicateMac)` on collision
//! rather than silently overwriting. The daemon-side projection from
//! RIB best-paths is the only caller; surfacing collisions as a typed
//! error forces the projection to resolve mobility races deterministically
//! before the dataplane sees inconsistent intent.
//!
//! ## Reference
//!
//! - ADR-0054 §2 (Dataplane input is a coalescing snapshot channel)
//! - ADR-0054 §5 (Local MACs observed; remote MACs programmed)
//! - RFC 7432 §15 (MAC mobility procedures)

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

pub use rustbgpd_wire::MacAddress;
use rustbgpd_wire::{EthernetSegmentIdentifier, EthernetTagId};

use crate::EvpnInstanceId;

/// How a remote-MAC entry came to be in the table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RemoteMacSource {
    /// Selected by the RIB as the best-path EVPN Type 2 route.
    EvpnRibBestPath,
}

/// One remote-MAC desired-state entry.
///
/// `mobility_sequence` echoes RFC 7432 §15's MAC Mobility extended
/// community when present on the originating route; the dataplane
/// records it on apply so a later snapshot whose sequence is *lower*
/// can be detected as a stale race and corrected against the kernel.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RemoteMacEntry {
    /// Remote VTEP IP — the destination of the VXLAN-encapped frames
    /// the kernel will forward to.
    pub remote_vtep_ip: IpAddr,
    /// MAC mobility sequence number (RFC 7432 §15) if the originating
    /// route carried a `MAC Mobility` extended community.
    pub mobility_sequence: Option<u32>,
    /// Aliasing alternative VTEP IPs for this MAC (RFC 7432 §14).
    /// Populated by the projection layer when the originating Type 2
    /// route carries a non-zero ESI and other peers have advertised
    /// EAD-per-EVI routes for the same `(ESI, EthernetTag)` — those
    /// peers' next-hops appear here so the dataplane can ECMP / fail
    /// over without waiting for the primary's `MP_UNREACH_NLRI`.
    /// Empty for single-homed routes (ESI == ZERO) and for
    /// multi-homed routes with no aliasing alternatives observed.
    /// `remote_vtep_ip` is **never** included here — the primary
    /// stays in the dedicated field and `alias_vtep_ips` carries
    /// only the *additional* VTEPs.
    pub alias_vtep_ips: Vec<IpAddr>,
    /// Aliasing group key — `Some((ESI, EthernetTag))` when the
    /// originating Type 2 carries a non-zero ESI **and** either at
    /// least one all-active alias VTEP has been observed for that
    /// segment (RFC 7432 §14 aliasing, ADR-0059) or the segment is
    /// single-active with a derived backup PE (RFC 7432 §8.4
    /// backup-path, ADR-0083). `None` for single-homed routes
    /// (ESI == ZERO), for multi-homed routes whose EAD-per-EVI peers
    /// haven't been observed yet, and for single-active segments with
    /// no eligible backup. The L2 dataplane uses this to key one FDB
    /// nexthop group per Ethernet Segment instance so multiple MACs
    /// behind the same segment share one kernel resource.
    ///
    /// Invariant: `alias_group_key.is_some()` ⇔ (`alias_vtep_ips` is
    /// non-empty) ∨ (`single_active_backup_vtep_ip.is_some()`). The
    /// all-active shape keeps the original "empty alias list ⇔ key is
    /// `None`" rule; the single-active shape carries the key with an
    /// empty alias list (the group has exactly one member — the
    /// active PE) plus the backup intent.
    ///
    /// See ADR-0059 §4 / ADR-0083 decision 1 for the portable-intent
    /// extension rationale.
    pub alias_group_key: Option<(EthernetSegmentIdentifier, EthernetTagId)>,
    /// ADR-0083 single-active backup-path intent. `Some(backup)` when
    /// the originating `(next-hop, ESI)` pair folds single-active and
    /// the `(ESI, EthernetTag)` eligible set contains at least one
    /// PE other than the primary — `backup` is the numerically lowest
    /// such VTEP IP (decision 2). The dataplane then programs this
    /// MAC as an `NDA_NH_ID` row behind a **one-member** FDB nexthop
    /// group (member = `remote_vtep_ip`) and pre-creates the backup
    /// PE's per-VTEP fdb nexthop object so a future membership swap
    /// (slice 3) allocates nothing. The backup is *never* a group
    /// member — single-active means exactly one egress forwards.
    /// `None` for single-homed, all-active, and single-active-without-
    /// backup entries (the last keeps today's single-dst row —
    /// decision 1's no-backup fallback).
    pub single_active_backup_vtep_ip: Option<IpAddr>,
    /// How this entry came to be desired.
    pub source: RemoteMacSource,
}

/// Complete desired-state table of remote MACs for this VTEP.
///
/// Snapshot semantics: the dataplane treats the table as authoritative
/// and reconciles the kernel toward it. There is no notion of "this
/// entry is new" or "this entry is being withdrawn" — that's the
/// dataplane's diff output, not table state.
///
/// `BTreeMap` is deliberate: ordered iteration produces deterministic
/// diff output and makes property tests reproducible. The cost of the
/// `BTreeMap` over a `HashMap` is negligible at expected operator scale.
///
/// The table also carries each instance's ingress-replication flood list:
/// the remote VTEPs whose received Type 3 IMET routes passed local import.
/// The dataplane programs one all-zero-MAC append row per remote VTEP on
/// the instance's VXLAN port, so BUM traffic is head-end replicated.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RemoteMacTable {
    entries: BTreeMap<(EvpnInstanceId, MacAddress), RemoteMacEntry>,
    flood_vteps: BTreeMap<EvpnInstanceId, BTreeSet<IpAddr>>,
    peer_sync_fdb: BTreeMap<(EvpnInstanceId, MacAddress), String>,
}

impl RemoteMacTable {
    /// Empty table.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Start a fresh builder.
    #[must_use]
    pub fn builder() -> RemoteMacTableBuilder {
        RemoteMacTableBuilder::default()
    }

    /// Number of `(VNI, MAC)` entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// `true` if no remote MACs are programmed for any instance.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Look up a single entry.
    #[must_use]
    pub fn get(&self, vni: EvpnInstanceId, mac: MacAddress) -> Option<&RemoteMacEntry> {
        self.entries.get(&(vni, mac))
    }

    /// Iterate entries in deterministic `(VNI, MAC)` ascending order.
    pub fn iter(&self) -> impl Iterator<Item = (&(EvpnInstanceId, MacAddress), &RemoteMacEntry)> {
        self.entries.iter()
    }

    /// Set a peer-learned MAC's local Ethernet Segment forwarding port.
    /// Replaces remote forwarding for the selected MAC without conferring
    /// local origination ownership.
    pub fn set_peer_sync_fdb(&mut self, vni: EvpnInstanceId, mac: MacAddress, interface: String) {
        self.entries.remove(&(vni, mac));
        self.peer_sync_fdb.insert((vni, mac), interface);
    }

    /// Peer-learned MACs forwarded through a bound local Ethernet Segment.
    #[must_use]
    pub fn peer_sync_fdb(&self) -> &BTreeMap<(EvpnInstanceId, MacAddress), String> {
        &self.peer_sync_fdb
    }

    /// Replace the ingress-replication flood lists. Instances with an
    /// empty set are dropped so equality does not depend on them.
    #[must_use]
    pub fn with_flood_vteps(
        mut self,
        mut flood_vteps: BTreeMap<EvpnInstanceId, BTreeSet<IpAddr>>,
    ) -> Self {
        flood_vteps.retain(|_, vteps| !vteps.is_empty());
        self.flood_vteps = flood_vteps;
        self
    }

    /// Remote VTEPs in one instance's ingress-replication flood list.
    #[must_use]
    pub fn flood_vteps(&self, vni: EvpnInstanceId) -> Option<&BTreeSet<IpAddr>> {
        self.flood_vteps.get(&vni)
    }

    /// Iterate every instance's flood list in ascending VNI order.
    pub fn iter_flood_vteps(&self) -> impl Iterator<Item = (EvpnInstanceId, &BTreeSet<IpAddr>)> {
        self.flood_vteps.iter().map(|(&vni, vteps)| (vni, vteps))
    }

    /// Iterate entries scoped to one EVPN instance.
    pub fn iter_instance(
        &self,
        vni: EvpnInstanceId,
    ) -> impl Iterator<Item = (MacAddress, &RemoteMacEntry)> {
        self.entries
            .iter()
            .filter_map(move |(&(v, m), e)| (v == vni).then_some((m, e)))
    }
}

/// Building block for [`RemoteMacTable`]. Rejects duplicate `(VNI, MAC)`
/// at insert time so the projection caller surfaces mobility races
/// rather than silently dropping one of two competing best paths.
#[derive(Debug, Default)]
pub struct RemoteMacTableBuilder {
    entries: BTreeMap<(EvpnInstanceId, MacAddress), RemoteMacEntry>,
}

impl RemoteMacTableBuilder {
    /// Insert a new `(VNI, MAC)` → entry mapping.
    ///
    /// # Errors
    /// Returns [`RemoteMacTableBuilderError::DuplicateMac`] when the
    /// `(VNI, MAC)` pair is already present.
    pub fn insert(
        &mut self,
        vni: EvpnInstanceId,
        mac: MacAddress,
        entry: RemoteMacEntry,
    ) -> Result<(), RemoteMacTableBuilderError> {
        if self.entries.contains_key(&(vni, mac)) {
            return Err(RemoteMacTableBuilderError::DuplicateMac { vni, mac });
        }
        self.entries.insert((vni, mac), entry);
        Ok(())
    }

    /// Finalize and consume the builder.
    #[must_use]
    pub fn build(self) -> RemoteMacTable {
        RemoteMacTable {
            entries: self.entries,
            flood_vteps: BTreeMap::new(),
            peer_sync_fdb: BTreeMap::new(),
        }
    }
}

/// Errors produced by [`RemoteMacTableBuilder::insert`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RemoteMacTableBuilderError {
    /// Two routes resolved to the same `(VNI, MAC)` during a single
    /// projection pass — the projection must pick a winner before
    /// handing the table to the dataplane.
    #[error("duplicate remote MAC {mac} in VNI {vni}")]
    DuplicateMac {
        /// VNI the collision occurred in.
        vni: EvpnInstanceId,
        /// Conflicting MAC.
        mac: MacAddress,
    },
}

/// Upward-flowing event from the Linux dataplane describing local
/// kernel state changes that may turn into Type 2 originations.
///
/// Two flavors share the channel because they originate from the
/// same `RTNLGRP_NEIGH` subscription, just on different families:
///
/// - **MAC observations** (`Learned` / `Aged`) come from `AF_BRIDGE`
///   FDB notifications — kernel learning a MAC on a non-VXLAN bridge
///   port. These drive **MAC-only** Type 2 origination per Gate
///   7b+1.
/// - **IP observations** (`IpAdded` / `IpRemoved`) come from
///   `AF_INET` / `AF_INET6` neighbour notifications on the bridge
///   ifindex itself — kernel observing an `(IP, MAC)` binding via
///   ARP / ND. These pair with a known MAC to produce **MAC+IP**
///   Type 2 origination per Gate 7b+2 (RFC 7432 §7.2; RFC 9135 §4.4
///   permits MAC-only and MAC+IP routes for the same MAC to coexist).
///
/// The classifier in `crates/evpn-linux::linux::notify` is the single
/// place that maps raw `RTM_NEWNEIGH` / `RTM_DELNEIGH` messages to
/// these typed variants; the daemon-side originator decides what to
/// do with each.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalMacObservation {
    /// Kernel learned a new local MAC on a bridge port belonging to
    /// the named EVPN instance.
    Learned {
        /// VNI of the learning instance.
        vni: EvpnInstanceId,
        /// Newly-learned MAC.
        mac: MacAddress,
        /// Bridge-port ifindex the kernel saw the MAC on.
        ifindex: u32,
    },
    /// Previously-observed local MAC aged out or was deleted by the
    /// operator.
    Aged {
        /// VNI of the instance the MAC was last observed in.
        vni: EvpnInstanceId,
        /// MAC that disappeared.
        mac: MacAddress,
    },
    /// Kernel learned an `(IP, MAC)` binding for a host on this
    /// bridge — the result of ARP (IPv4) or ND (IPv6) snooping when
    /// the bridge has `neigh_suppress on`. Pairs with a `Learned`
    /// MAC observation to drive a MAC+IP Type 2 origination.
    IpAdded {
        /// VNI of the bridge whose neighbour table the binding
        /// appeared in.
        vni: EvpnInstanceId,
        /// MAC half of the binding.
        mac: MacAddress,
        /// IP half of the binding (IPv4 or IPv6).
        ip: IpAddr,
    },
    /// Previously-observed `(IP, MAC)` binding aged out, failed revalidation,
    /// or was deleted. Triggers withdrawal of the MAC+IP Type 2 origination
    /// while leaving the MAC-only origination (if any) intact —
    /// per RFC 9135 §4.4 they're independent advertisements.
    ///
    /// `mac` is `None` when the kernel omitted `NDA_LLADDR` (for example on
    /// `NUD_FAILED` or `RTM_DELNEIGH` of a failed entry); the originator
    /// resolves the owning MAC from its own live/pending IP state.
    IpRemoved {
        /// VNI of the bridge whose neighbour table the binding was
        /// in.
        vni: EvpnInstanceId,
        /// MAC half of the binding that disappeared, if present on the event.
        mac: Option<MacAddress>,
        /// IP half of the binding that disappeared.
        ip: IpAddr,
    },
    /// An FDB row for this MAC was observed on the EVPN-owned VXLAN
    /// port of the named instance.
    ///
    /// The bridge FDB holds at most one row per `(bridge, MAC, VLAN)`,
    /// so a row on the VXLAN port means the kernel does **not** hold
    /// the MAC on any local AC port. When a remote Type 2 is
    /// programmed over a kernel-learned local row, the kernel performs
    /// an **in-place port move**: one `RTM_NEWNEIGH` with the new
    /// (VXLAN) ifindex and **no** `RTM_DELNEIGH` for the old local
    /// row. Without this variant that move is invisible to the
    /// originator — its local-MAC cache keeps claiming a MAC the
    /// kernel no longer holds locally, and an ADR-0084 undrain
    /// replays a stale Type 2 (the M66 incident).
    ///
    /// Most messages with this shape are *not* moves — every
    /// remote-MAC programming (ours or a foreign controller's)
    /// echoes one. The classifier cannot tell the difference; the
    /// originator can: it acts only when it currently claims the MAC
    /// as local, and ignores the rest (ADR-0054 foreign-state
    /// discipline — rows for MACs we never claimed are not local
    /// state changes).
    ObservedOnVxlanPort {
        /// VNI whose VXLAN port the row appeared on.
        vni: EvpnInstanceId,
        /// MAC the row is for.
        mac: MacAddress,
    },
}

impl LocalMacObservation {
    /// Instance used to classify this observation.
    #[must_use]
    pub const fn vni(&self) -> EvpnInstanceId {
        match *self {
            Self::Learned { vni, .. }
            | Self::Aged { vni, .. }
            | Self::IpAdded { vni, .. }
            | Self::IpRemoved { vni, .. }
            | Self::ObservedOnVxlanPort { vni, .. } => vni,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vni(n: u32) -> EvpnInstanceId {
        EvpnInstanceId::new(n).expect("test VNI")
    }

    fn mac(byte: u8) -> MacAddress {
        MacAddress::new([byte, byte, byte, byte, byte, byte])
    }

    fn entry(remote: &str) -> RemoteMacEntry {
        RemoteMacEntry {
            remote_vtep_ip: remote.parse().unwrap(),
            mobility_sequence: None,
            alias_vtep_ips: Vec::new(),
            alias_group_key: None,
            single_active_backup_vtep_ip: None,
            source: RemoteMacSource::EvpnRibBestPath,
        }
    }

    #[test]
    fn builder_rejects_duplicate_vni_mac() {
        let mut b = RemoteMacTable::builder();
        b.insert(vni(100), mac(1), entry("10.0.0.2")).unwrap();
        let err = b.insert(vni(100), mac(1), entry("10.0.0.3")).unwrap_err();
        assert_eq!(
            err,
            RemoteMacTableBuilderError::DuplicateMac {
                vni: vni(100),
                mac: mac(1),
            }
        );
    }

    #[test]
    fn builder_accepts_same_mac_in_different_vnis() {
        let mut b = RemoteMacTable::builder();
        b.insert(vni(100), mac(1), entry("10.0.0.2")).unwrap();
        b.insert(vni(200), mac(1), entry("10.0.0.3")).unwrap();
        assert_eq!(b.build().len(), 2);
    }

    #[test]
    fn iteration_is_deterministic_vni_ascending() {
        let mut b = RemoteMacTable::builder();
        b.insert(vni(300), mac(3), entry("10.0.0.4")).unwrap();
        b.insert(vni(100), mac(1), entry("10.0.0.2")).unwrap();
        b.insert(vni(200), mac(2), entry("10.0.0.3")).unwrap();
        let table = b.build();
        let order: Vec<u32> = table.iter().map(|((v, _), _)| v.as_u32()).collect();
        assert_eq!(order, vec![100, 200, 300]);
    }

    #[test]
    fn iter_instance_filters_to_one_vni() {
        let mut b = RemoteMacTable::builder();
        b.insert(vni(100), mac(1), entry("10.0.0.2")).unwrap();
        b.insert(vni(100), mac(2), entry("10.0.0.3")).unwrap();
        b.insert(vni(200), mac(1), entry("10.0.0.4")).unwrap();
        let table = b.build();
        let macs: Vec<u8> = table
            .iter_instance(vni(100))
            .map(|(m, _)| m.octets()[0])
            .collect();
        assert_eq!(macs, vec![1, 2]);
    }

    #[test]
    fn get_returns_inserted_entry() {
        let mut b = RemoteMacTable::builder();
        b.insert(vni(100), mac(1), entry("10.0.0.2")).unwrap();
        let table = b.build();
        let got = table.get(vni(100), mac(1)).unwrap();
        assert_eq!(got.remote_vtep_ip.to_string(), "10.0.0.2");
        assert!(table.get(vni(100), mac(2)).is_none());
    }

    #[test]
    fn empty_table_predicates() {
        let table = RemoteMacTable::new();
        assert!(table.is_empty());
        assert_eq!(table.len(), 0);
    }

    #[test]
    fn local_mac_observation_variants_carry_expected_fields() {
        let learned = LocalMacObservation::Learned {
            vni: vni(100),
            mac: mac(7),
            ifindex: 42,
        };
        let aged = LocalMacObservation::Aged {
            vni: vni(100),
            mac: mac(7),
        };
        assert_ne!(learned, aged);
    }
}
