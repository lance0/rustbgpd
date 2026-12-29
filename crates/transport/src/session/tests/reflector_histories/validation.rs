//! Route-reflector unicast validation paths and their RPKI reference.
//!
//! All but the IPv6-only late joiner negotiate these IPv4 unicast paths.
//! All peers are iBGP, so ASPA is `Unknown` for every path. The fixed VRP
//! table makes some paths `Valid` and others `Invalid` for the same prefix.
//! With `rank_by_validation` off the ordinary BGP order picks the winning
//! source; with it on the validation state moves the winning path. The
//! reference reads only the fixture origins and VRP list, never the daemon's
//! validation tables or selection code.

use super::*;
use rustbgpd_policy::{Policy, PolicyAction, PolicyChain};
use rustbgpd_rib::RibUpdate;
use rustbgpd_rpki::{RpkiTableUpdate, ValidationTableUpdate, VrpEntry, VrpTable};
use rustbgpd_wire::{
    AsPath, AsPathSegment, Ipv4Prefix, Origin, PathAttribute, Prefix, UpdateMessage,
};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use tokio::sync::Semaphore;

/// Fixture kind for IPv4 unicast validation paths. Other kinds are 0..=10.
pub(super) const KIND: u8 = 11;

/// One /24 per RD slot.
pub(super) fn prefix(rd: u8) -> Prefix {
    Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 18, rd, 0), 24))
}

/// The origin AS in the path of a validation route from `source`.
pub(super) fn origin(source: u8) -> u32 {
    65_100 + u32::from(source)
}

/// Version 2 carries the higher LOCAL_PREF; version 1 carries the default.
pub(super) fn local_pref(version: u8) -> u32 {
    if version == 2 { 200 } else { 100 }
}

/// The independent table: slot 1 authorizes source 7's origin, slot 2
/// authorizes source 2's origin, and slot 3 has no covering VRP at all.
fn covering_vrp(rd: u8) -> Option<u32> {
    match rd {
        1 => Some(origin(7)),
        2 => Some(origin(2)),
        _ => None,
    }
}

/// RPKI rank of a validation route, lower preferred: Valid 0, NotFound 1,
/// Invalid 2. All sources of `(rd, source)` share one prefix; only the
/// origin differs.
fn rpki_rank(rd: u8, source: u8) -> u8 {
    match covering_vrp(rd) {
        None => 1,
        Some(origin_asn) if origin_asn == origin(source) => 0,
        Some(_) => 2,
    }
}

/// Reference rank used by the reflector model for a validation path.
pub(super) fn preference(rd: u8, source: u8, version: u8, ranking: ValidationRanking) -> (u8, u8) {
    let rpki = if ranking == ValidationRanking::On {
        rpki_rank(rd, source)
    } else {
        0
    };
    // Only version 2 carries LOCAL_PREF 200. All iBGP paths tie on ASPA.
    (rpki, u8::from(version != 2))
}

/// Peer 3 negotiates Add-Path send. This history models single-best rows,
/// so its export policy hides the validation fixture; the dedicated RIB
/// tests cover Add-Path selection with the same setting.
pub(super) fn add_path_denied_policy() -> PolicyChain {
    let entries = (1..=3)
        .map(|rd| retention_statement(Some(prefix(rd)), PolicyAction::Deny))
        .collect();
    PolicyChain::new(vec![Policy {
        entries,
        default_action: PolicyAction::Permit,
    }])
}

/// The VRP list published to the RIB under test.
pub(super) fn vrps() -> Vec<VrpEntry> {
    [(1, origin(7)), (2, origin(2))]
        .into_iter()
        .map(|(rd, origin_asn)| VrpEntry {
            prefix: IpAddr::V4(Ipv4Addr::new(198, 18, rd, 0)),
            prefix_len: 24,
            max_len: 24,
            origin_asn,
        })
        .collect()
}

/// Attributes of a validation announcement before reflection.
fn incoming_attributes(source: u8, version: u8) -> Vec<PathAttribute> {
    let mut attrs = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![origin(source)])],
        }),
        PathAttribute::LocalPref(local_pref(version)),
        PathAttribute::Communities(vec![0xfc00_0000 + u32::from(version)]),
    ];
    if source == 7 {
        attrs.push(PathAttribute::OriginatorId(addr(91)));
        attrs.push(PathAttribute::ClusterList(vec![addr(90)]));
    }
    attrs
}

/// Build the input UPDATE for any history path. Validation kind 11 uses its
/// own origin and LOCAL_PREF; other kinds keep the existing announcements.
pub(super) fn update(kind: u8, rd: u8, source: u8, version: u8) -> UpdateMessage {
    let mp = fixtures::reach(kind, rd, source, version);
    if kind != KIND {
        return announce(mp, source, version);
    }
    nonunicast_update(incoming_attributes(source, version), mp, None, false)
}

/// Reflected attributes of a validation path toward `id`, including the
/// tags the history's import, export, drain and stale stages add.
pub(super) fn attributes(
    source: u8,
    id: u8,
    stale: bool,
    mut tags: Vec<u32>,
    version: u8,
) -> Vec<PathAttribute> {
    let legacy = stale && matches!(id, 5 | 6);
    if stale {
        tags.push(rustbgpd_wire::COMMUNITY_LLGR_STALE);
    }
    if legacy {
        tags.push(rustbgpd_wire::COMMUNITY_NO_EXPORT);
    }
    let mut attrs = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![origin(source)])],
        }),
        PathAttribute::LocalPref(if legacy { 0 } else { local_pref(version) }),
    ];
    if !tags.is_empty() {
        attrs.push(PathAttribute::Communities(tags));
    }
    if source != 0 {
        // RFC 4456 sections 8 and 9: do not replace a carried originator.
        let mut clusters = vec![CLUSTER];
        if source == 7 {
            clusters.push(addr(90));
        }
        attrs.push(PathAttribute::OriginatorId(if source == 7 {
            addr(91)
        } else {
            addr(source)
        }));
        attrs.push(PathAttribute::ClusterList(clusters));
    }
    attrs
}

impl World {
    /// Install the fixed VRP table and wait for its walk to finish.
    pub(super) async fn load_validation_tables(&self) {
        let table = Arc::new(VrpTable::new(vrps()));
        let update = ValidationTableUpdate::new(Some(RpkiTableUpdate::new(table, None)), None);
        let admission = Arc::new(Semaphore::new(1));
        let permit = admission
            .clone()
            .try_acquire_owned()
            .expect("fresh admission permit");
        self.tx
            .send(RibUpdate::ValidationTables {
                update,
                admission: Some(permit),
            })
            .await
            .expect("RIB manager accepts validation tables");
        let _finished = admission
            .acquire()
            .await
            .expect("admission semaphore stays open until the walk ends");
    }
}
