//! rustbgpd-rpki — RPKI origin validation and ASPA path verification
//!
//! VRP table management, ASPA table management, RTR protocol (RFC 8210)
//! client, and multi-cache aggregation for RPKI origin validation (RFC 6811)
//! and ASPA path verification (draft-ietf-sidrops-aspa-verification-34).
//!
//! # Components
//!
//! - [`VrpTable`] — immutable, prefix-length-indexed VRP table with origin validation
//! - [`VrpEntry`] — a single Validated ROA Payload
//! - [`AspaTable`] — immutable ASPA lookup table
//! - [`AspaRecord`] — a single ASPA record (customer → providers)
//! - [`aspa_verify`] — ASPA path verification algorithms
//! - [`rtr_codec`] — encode/decode RTR protocol PDUs
//! - [`rtr_client`] — async per-cache-server connection manager
//! - [`vrp_manager`] — multi-cache merge and snapshot distribution
//!
//! # RTR protocol support
//!
//! The RTR client implements a deliberately scoped subset of RFC 8210 and
//! draft-ietf-sidrops-8210bis-32:
//!
//! - **Versions** — v2 (8210bis) is preferred for ASPA support, with
//!   automatic fallback to v1 (RFC 8210) on explicit rejection (error
//!   code 4), or when the cache disconnects, answers at a lower version,
//!   or leaves the query unanswered until the transaction deadline before
//!   it accepts v2. Every PDU in a session must carry the negotiated
//!   version; a mismatch ends the session.
//! - **Epoch model** — `(protocol version, session ID, serial)` is
//!   tracked as ONE per-cache epoch, advanced only as a unit at a
//!   validated End of Data. Incremental data is applied only when the
//!   response identity (Cache Response and End of Data session IDs, RFC
//!   1982 serial progression) matches the held epoch; any mismatch forces
//!   a full resynchronization via Reset Query — never a splice. An
//!   incremental update that is refused for its content is followed by a
//!   Reset Query too, since the cache would send the same update again.
//! - **Data retention** — validated VRPs and ASPAs are retained through
//!   disconnect, reconnect, version fallback, and Cache Reset. They are
//!   dropped when a full replacement completes, when the expire
//!   interval passes without a fresh End of Data, or at once after a
//!   corrupt Prefix PDU, a conflicting session ID in an unsolicited or
//!   duplicate response, or a fatal Error Report from the cache. A changed
//!   session ID in the answer to a Serial Query, or Error Report code 0, keeps
//!   the held data until a Reset Query replaces it or it expires.
//! - **ASPA (v2)** — 8210bis replacement semantics: an announce replaces
//!   the customer ASN's entire provider set; a withdraw (empty provider
//!   set on the wire) removes the customer ASN.
//! - **Transaction bounds** — each transaction is bounded by a wall-clock
//!   deadline and record/byte budgets, so a broken or malicious cache
//!   cannot wedge the client or exhaust memory.
//! - **Transport** — connections use TCP with keepalives. An embedding
//!   daemon can open them through its own dialer
//!   ([`RtrClient::with_dialer`]) to install TCP MD5 or TCP-AO before
//!   connect. RTR over TLS or SSH is not implemented.
//! - **Decoded and ignored** — Router Key PDUs (`BGPsec`, type 9, RFC 8210
//!   §5.10) are decoded with their framing checked, then ignored: `BGPsec`
//!   path validation is not implemented. A malformed Router Key is a decode
//!   error like any other PDU.

#![deny(unsafe_code)]
#![deny(clippy::all)]
#![warn(clippy::pedantic)]
#![warn(missing_docs)]

/// ASPA records and customer/provider lookup.
pub mod aspa;
pub mod aspa_verify;
mod record_drop;
pub mod rtr_client;
pub mod rtr_codec;
pub mod vrp;
pub mod vrp_manager;

use std::sync::Arc;

pub use aspa::{AspaRecord, AspaTable};
pub use aspa_verify::{AspaInvalidHop, AspaVerificationResult};
pub use rtr_client::{
    DEFAULT_MAX_CACHE_RECORDS, DEFAULT_MAX_TOTAL_RECORDS, EXPIRE_MAX_SECS as RTR_EXPIRE_MAX_SECS,
    RecordBudget, RecordLimitKind, RtrClient, RtrClientConfig,
};
pub use vrp::{
    CoveringVrp, CoveringVrps, MAX_COVERING_VRPS, VRP_LIST_SCAN_BUDGET, VrpEntry, VrpListMatch,
    VrpListPage, VrpTable,
};
pub use vrp_manager::{
    AcceptedCacheState, AspaTableUpdate, CacheInventoryAttachment, CacheList, CacheQueryError,
    CacheQueryHandle, CacheState, CacheUpdateHandle, RpkiTableUpdate, ValidationTableUpdate,
    VrpManager,
};

/// Resolve the RFC 6811 §2 route origin ASN for RPKI origin validation.
///
/// Per RFC 6811 §2:
/// - If the rightmost non-empty `AS_PATH` segment is an `AS_SEQUENCE`, the
///   origin AS is its final ASN.
/// - If the rightmost non-empty segment is an `AS_SET`, the origin AS is
///   `NONE` (`None`), which evaluates to `Invalid` when any covering VRP
///   exists and `NotFound` otherwise.
/// - If the `AS_PATH` is absent or empty, returns `own_as`. Pass
///   `Some(local_asn)` for iBGP-learned and locally originated routes so they
///   validate against the speaker's own AS per RFC 6811 §2, and `None` for
///   eBGP routes (where an empty path is a protocol violation and must not
///   validate as our own AS, yielding origin `NONE`).
/// - RFC 6811 §2 also specifies that when the final segment is
///   `AS_CONFED_SEQUENCE` or `AS_CONFED_SET`, the origin AS is the local
///   speaker's AS; `rustbgpd-wire` refuses confederation segments at decode
///   today and does not represent them in [`rustbgpd_wire::AsPathSegment`].
///
/// Use this helper strictly as RPKI validation input; do not substitute
/// `own_as` into `RouteContext::origin_asn` or policy `origin-as` matching.
#[must_use]
pub fn rpki_origin(path: Option<&rustbgpd_wire::AsPath>, own_as: Option<u32>) -> Option<u32> {
    use rustbgpd_wire::AsPathSegment;
    let Some(path) = path else {
        return own_as;
    };
    let rightmost = path.segments.iter().rev().find(|seg| match seg {
        AsPathSegment::AsSequence(asns) | AsPathSegment::AsSet(asns) => !asns.is_empty(),
    });
    match rightmost {
        None => own_as,
        Some(AsPathSegment::AsSequence(asns)) => asns.last().copied(),
        Some(AsPathSegment::AsSet(_)) => None,
    }
}

/// Snapshot of RPKI validation tables, broadcast to transport sessions
/// via `tokio::sync::watch` for import-time route validation.
///
/// Each session holds a `watch::Receiver<ValidationSnapshot>` and borrows
/// the current snapshot when evaluating import policy.  The RIB manager
/// keeps its own copy as the authoritative backstop.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct ValidationSnapshot {
    /// Current VRP table for origin validation (RFC 6811); `None` means no
    /// table is loaded.
    pub vrp_table: Option<Arc<VrpTable>>,
    /// Current ASPA table for path verification; `None` means no table is
    /// loaded.
    pub aspa_table: Option<Arc<AspaTable>>,
}

impl ValidationSnapshot {
    /// Construct a `ValidationSnapshot` from optional VRP and ASPA tables.
    #[must_use]
    pub const fn new(vrp_table: Option<Arc<VrpTable>>, aspa_table: Option<Arc<AspaTable>>) -> Self {
        Self {
            vrp_table,
            aspa_table,
        }
    }
    /// Validate a route's origin against the VRP table (RFC 6811).
    ///
    /// Compute `origin_asn` with [`rpki_origin`] rather than
    /// `AsPath::origin_asn`. Returns `NotFound` if no VRP table is loaded.
    /// When `origin_asn` is `None` (RFC 6811 §2 origin `NONE`, e.g., an
    /// `AS_SET`-final path or an empty eBGP path), returns `Invalid` if any
    /// covering VRP exists and `NotFound` otherwise.
    #[must_use]
    pub fn validate_rpki(
        &self,
        prefix: &rustbgpd_wire::Prefix,
        origin_asn: Option<u32>,
    ) -> rustbgpd_wire::RpkiValidation {
        match &self.vrp_table {
            Some(table) => table.validate_origin(prefix, origin_asn),
            None => rustbgpd_wire::RpkiValidation::NotFound,
        }
    }

    /// Validate a route's `AS_PATH` against the ASPA table.
    ///
    /// Per `draft-ietf-sidrops-aspa-verification-34` §6.2, ASPA
    /// verification is applied only to `{AFI 1 (IPv4), SAFI 1 (Unicast)}`
    /// and `{AFI 2 (IPv6), SAFI 1 (Unicast)}`. For any other family this
    /// returns `Unknown` immediately without consulting the table — the
    /// §6.2 gate prevents EVPN, `FlowSpec`, multicast, MPLS-VPN, and other
    /// non-unicast families from silently inheriting an ASPA verdict
    /// computed from an unrelated AS path.
    ///
    /// Returns `Unknown` if no ASPA table is loaded or no `AS_PATH` is
    /// present. A present but empty `AS_PATH` is `Invalid`.
    #[must_use]
    pub fn validate_aspa(
        &self,
        as_path: Option<&rustbgpd_wire::AsPath>,
        family: (rustbgpd_wire::Afi, rustbgpd_wire::Safi),
        context: rustbgpd_wire::AspaValidationContext,
    ) -> rustbgpd_wire::AspaValidation {
        self.validate_aspa_detailed(as_path, family, context).state
    }

    /// Detailed form of [`Self::validate_aspa`] for bounded diagnostics.
    ///
    /// Returns the same verdict as [`Self::validate_aspa`], plus the first
    /// proven `NotProviderPlus` hop when an `Invalid` verdict comes from one.
    #[must_use]
    pub fn validate_aspa_detailed(
        &self,
        as_path: Option<&rustbgpd_wire::AsPath>,
        family: (rustbgpd_wire::Afi, rustbgpd_wire::Safi),
        context: rustbgpd_wire::AspaValidationContext,
    ) -> AspaVerificationResult {
        use rustbgpd_wire::{Afi, AspaValidation, Safi};
        // §6.2 family gate.
        if !matches!(family, (Afi::Ipv4 | Afi::Ipv6, Safi::Unicast)) {
            return AspaVerificationResult::state(AspaValidation::Unknown);
        }
        match (&self.aspa_table, as_path) {
            (Some(table), Some(path)) => aspa_verify::verify_detailed(path, table, context),
            _ => AspaVerificationResult::state(AspaValidation::Unknown),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustbgpd_wire::{Afi, AsPath, AsPathSegment, AspaValidation, AspaValidationContext, Safi};

    fn snap_with_table() -> ValidationSnapshot {
        ValidationSnapshot {
            vrp_table: None,
            aspa_table: Some(Arc::new(AspaTable::new(vec![AspaRecord {
                customer_asn: 1,
                provider_asns: vec![2],
            }]))),
        }
    }

    fn ipv4_unicast_path() -> AsPath {
        // Compresses to [2, 1]: neighbor=2, origin=1; 1 attests 2 as provider.
        AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![2, 1])],
        }
    }

    #[test]
    fn validate_aspa_runs_for_ipv4_unicast() {
        let snap = snap_with_table();
        let path = ipv4_unicast_path();
        assert_eq!(
            snap.validate_aspa(
                Some(&path),
                (Afi::Ipv4, Safi::Unicast),
                AspaValidationContext::default(),
            ),
            AspaValidation::Valid,
        );
    }

    #[test]
    fn validate_aspa_runs_for_ipv6_unicast() {
        let snap = snap_with_table();
        let path = ipv4_unicast_path();
        assert_eq!(
            snap.validate_aspa(
                Some(&path),
                (Afi::Ipv6, Safi::Unicast),
                AspaValidationContext::default(),
            ),
            AspaValidation::Valid,
        );
    }

    #[test]
    fn validate_aspa_returns_unknown_for_evpn() {
        // §6.2: AFI L2VPN / SAFI EVPN is out of scope; gate returns Unknown
        // regardless of how the AS_PATH would otherwise validate.
        let snap = snap_with_table();
        let path = ipv4_unicast_path();
        assert_eq!(
            snap.validate_aspa(
                Some(&path),
                (Afi::L2Vpn, Safi::Evpn),
                AspaValidationContext::default(),
            ),
            AspaValidation::Unknown,
        );
    }

    #[test]
    fn validate_aspa_returns_unknown_for_flowspec() {
        let snap = snap_with_table();
        let path = ipv4_unicast_path();
        assert_eq!(
            snap.validate_aspa(
                Some(&path),
                (Afi::Ipv4, Safi::FlowSpec),
                AspaValidationContext::default(),
            ),
            AspaValidation::Unknown,
        );
    }

    #[test]
    fn validate_aspa_returns_unknown_for_ipv6_flowspec() {
        let snap = snap_with_table();
        let path = ipv4_unicast_path();
        assert_eq!(
            snap.validate_aspa(
                Some(&path),
                (Afi::Ipv6, Safi::FlowSpec),
                AspaValidationContext::default(),
            ),
            AspaValidation::Unknown,
        );
    }

    #[test]
    fn validate_aspa_returns_unknown_for_multicast_safi() {
        let snap = snap_with_table();
        let path = ipv4_unicast_path();
        assert_eq!(
            snap.validate_aspa(
                Some(&path),
                (Afi::Ipv4, Safi::Multicast),
                AspaValidationContext::default(),
            ),
            AspaValidation::Unknown,
        );
    }

    #[test]
    fn validate_aspa_returns_unknown_when_no_table() {
        let snap = ValidationSnapshot {
            vrp_table: None,
            aspa_table: None,
        };
        let path = ipv4_unicast_path();
        assert_eq!(
            snap.validate_aspa(
                Some(&path),
                (Afi::Ipv4, Safi::Unicast),
                AspaValidationContext::default(),
            ),
            AspaValidation::Unknown,
        );
    }

    #[test]
    fn aspa_snapshot_boundaries_by_receiving_role() {
        use rustbgpd_wire::AspaValidation::{Invalid, Unknown, Valid};
        use rustbgpd_wire::BgpRole::{Customer, Peer, Provider, RouteServer, RouteServerClient};

        let absent = ValidationSnapshot::default();
        // A completed RTR v1 transfer initializes an empty ASPA table.
        let empty = ValidationSnapshot::new(None, Some(Arc::new(AspaTable::new(vec![]))));
        let loaded = snap_with_table();
        let direct = AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![2, 2])],
        };
        let split = AsPath {
            segments: vec![
                AsPathSegment::AsSequence(vec![2]),
                AsPathSegment::AsSequence(vec![2, 1]),
            ],
        };
        let no_providers = ValidationSnapshot::new(
            None,
            Some(Arc::new(AspaTable::new(vec![AspaRecord {
                customer_asn: 1,
                provider_asns: vec![0],
            }]))),
        );

        for (snapshot, path, role, neighbor, expected) in [
            (&absent, &direct, RouteServer, 2, Unknown),
            (&empty, &direct, RouteServer, 2, Valid),
            (&empty, &split, RouteServer, 2, Unknown),
            (&empty, &split, Customer, 2, Valid),
            // A prepend across segment boundaries is still one hop.
            (&loaded, &split, Peer, 2, Valid),
            (&loaded, &split, Provider, 2, Valid),
            (&loaded, &split, RouteServer, 3, Invalid),
            (&loaded, &split, RouteServerClient, 3, Valid),
            // A transparent server exempts only the first-AS check.
            (&no_providers, &split, RouteServerClient, 3, Invalid),
            (&no_providers, &split, RouteServer, 2, Invalid),
            (&no_providers, &split, Peer, 2, Invalid),
            (&no_providers, &split, Customer, 2, Valid),
        ] {
            let context = aspa_verify::validation_context(neighbor, Some(role));
            assert_eq!(
                snapshot.validate_aspa(Some(path), (Afi::Ipv4, Safi::Unicast), context),
                expected,
                "{role:?} neighbor={neighbor} path={path:?} snapshot={snapshot:?}"
            );
        }
    }

    #[test]
    fn validate_aspa_returns_unknown_when_no_path() {
        let snap = snap_with_table();
        assert_eq!(
            snap.validate_aspa(
                None,
                (Afi::Ipv4, Safi::Unicast),
                AspaValidationContext::default(),
            ),
            AspaValidation::Unknown,
        );
    }

    #[test]
    fn rpki_origin_follows_rfc6811_section_2() {
        const OWN_AS: u32 = 65001;

        assert_eq!(rpki_origin(None, Some(OWN_AS)), Some(OWN_AS));
        assert_eq!(rpki_origin(None, None), None);
        assert_eq!(
            rpki_origin(Some(&AsPath { segments: vec![] }), Some(OWN_AS)),
            Some(OWN_AS)
        );
        assert_eq!(rpki_origin(Some(&AsPath { segments: vec![] }), None), None);
        assert_eq!(
            rpki_origin(
                Some(&AsPath {
                    segments: vec![AsPathSegment::AsSequence(vec![])],
                }),
                Some(OWN_AS)
            ),
            Some(OWN_AS)
        );
        assert_eq!(
            rpki_origin(
                Some(&AsPath {
                    segments: vec![AsPathSegment::AsSequence(vec![65002, 65003])],
                }),
                Some(OWN_AS)
            ),
            Some(65003)
        );
        assert_eq!(
            rpki_origin(
                Some(&AsPath {
                    segments: vec![AsPathSegment::AsSequence(vec![65002, 65003])],
                }),
                None
            ),
            Some(65003)
        );
        assert_eq!(
            rpki_origin(
                Some(&AsPath {
                    segments: vec![
                        AsPathSegment::AsSet(vec![65004, 65005]),
                        AsPathSegment::AsSequence(vec![65002]),
                    ],
                }),
                Some(OWN_AS)
            ),
            Some(65002)
        );
        // RFC 6811 §2: final segment AS_SET yields origin NONE (not OWN_AS,
        // and not the preceding AS_SEQUENCE's last ASN).
        assert_eq!(
            rpki_origin(
                Some(&AsPath {
                    segments: vec![AsPathSegment::AsSet(vec![65001, 65002])],
                }),
                Some(OWN_AS)
            ),
            None
        );
        assert_eq!(
            rpki_origin(
                Some(&AsPath {
                    segments: vec![
                        AsPathSegment::AsSequence(vec![65001]),
                        AsPathSegment::AsSet(vec![65002, 65003]),
                    ],
                }),
                Some(OWN_AS)
            ),
            None
        );
        // Trailing empty segments do not hide a non-empty origin segment.
        assert_eq!(
            rpki_origin(
                Some(&AsPath {
                    segments: vec![
                        AsPathSegment::AsSequence(vec![65002]),
                        AsPathSegment::AsSet(vec![65004]),
                        AsPathSegment::AsSequence(vec![]),
                    ],
                }),
                Some(OWN_AS)
            ),
            None
        );
        assert_eq!(
            rpki_origin(
                Some(&AsPath {
                    segments: vec![
                        AsPathSegment::AsSequence(vec![]),
                        AsPathSegment::AsSequence(vec![65002, 65003]),
                    ],
                }),
                Some(OWN_AS)
            ),
            Some(65003)
        );
    }

    #[test]
    fn validate_rpki_origin_none_is_invalid_when_covered_and_not_found_when_uncovered() {
        use rustbgpd_wire::{Ipv4Prefix, Prefix, RpkiValidation};
        use std::net::{IpAddr, Ipv4Addr};

        let covered = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24));
        let uncovered = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24));
        let table = Arc::new(VrpTable::new(vec![VrpEntry {
            prefix: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 0)),
            prefix_len: 24,
            max_len: 24,
            origin_asn: 65001,
        }]));
        let snap = ValidationSnapshot {
            vrp_table: Some(table),
            aspa_table: None,
        };
        assert_eq!(snap.validate_rpki(&covered, None), RpkiValidation::Invalid);
        assert_eq!(
            snap.validate_rpki(&uncovered, None),
            RpkiValidation::NotFound
        );
    }
}
