use crate::attribute::{AsPath, AsPathSegment, PathAttribute, attr_error_data};
use crate::capability::Safi;
use crate::constants::{attr_flags, attr_type};
use crate::notification::update_subcode;
use std::net::IpAddr;
/// RFC 7606 §2 error-handling approach for a malformed UPDATE, ordered from
/// the weakest action to the strongest. The `Ord` derive implements the
/// §3 (h) rule directly: when multiple attribute errors exist, the approach
/// with the strongest action wins — `max()` over the dispositions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ErrorDisposition {
    /// Discard the malformed attribute and keep processing the UPDATE.
    /// Only for attributes with no effect on route selection (RFC 7606 §2).
    AttributeDiscard,
    /// Treat the UPDATE as though all contained routes had been withdrawn;
    /// the session stays Established (RFC 7606 §2).
    TreatAsWithdraw,
    /// NOTIFICATION + session reset — the RFC 4271 §6.3 behavior, retained
    /// only where the NLRI cannot be trusted (RFC 7606 §3 (j), §5).
    SessionReset,
}
impl ErrorDisposition {
    /// Stable label for logs.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AttributeDiscard => "attribute-discard",
            Self::TreatAsWithdraw => "treat-as-withdraw",
            Self::SessionReset => "session-reset",
        }
    }
}
/// RFC 7606 §7 per-attribute disposition for a malformed path attribute.
///
/// `is_ibgp` selects the internal-neighbor branch for `LOCAL_PREF`,
/// `ORIGINATOR_ID`, and `CLUSTER_LIST` (§7.5, §7.9, §7.10): from an external
/// neighbor they are attribute-discard; from an internal neighbor a
/// malformation is treat-as-withdraw.
///
/// `MP_REACH_NLRI` / `MP_UNREACH_NLRI` stay session-reset (§7.11: the NLRI
/// cannot be reliably located). `ATOMIC_AGGREGATE` and `AGGREGATOR` use
/// attribute-discard for their RFC 7606 §7.6/§7.7 length errors; the BGP-LS
/// Attribute uses attribute-discard for contained TLV-framing errors
/// (RFC 9552 §8.2.2). `AS4_PATH` and `AS4_AGGREGATOR` are attribute-discard
/// (RFC 6793 §6), as are `BFD_DISCRIMINATOR`, `NHC`, `PREFIX_SID`, and
/// `BIER`. Optional/Transitive class conflicts are upgraded separately to
/// treat-as-withdraw per RFC 7606 §3(c); Partial-only `ORIGINATOR_ID` /
/// `CLUSTER_LIST` errors retain the neighbor-specific disposition above.
/// Everything else — including `AS_PATH` (§7.2) — is treat-as-withdraw.
#[must_use]
pub fn malformed_attr_disposition(type_code: u8, is_ibgp: bool) -> ErrorDisposition {
    match type_code {
        attr_type::MP_REACH_NLRI | attr_type::MP_UNREACH_NLRI => ErrorDisposition::SessionReset,
        attr_type::ATOMIC_AGGREGATE
        | attr_type::AGGREGATOR
        | attr_type::AS4_PATH
        | attr_type::AS4_AGGREGATOR
        | attr_type::BGP_LS
        | attr_type::BFD_DISCRIMINATOR
        | attr_type::NHC
        | attr_type::PREFIX_SID
        | attr_type::BIER => ErrorDisposition::AttributeDiscard,
        attr_type::LOCAL_PREF | attr_type::ORIGINATOR_ID | attr_type::CLUSTER_LIST if !is_ibgp => {
            ErrorDisposition::AttributeDiscard
        }
        _ => ErrorDisposition::TreatAsWithdraw,
    }
}
/// Error produced by UPDATE attribute validation.
///
/// Contains the NOTIFICATION subcode and data bytes per RFC 4271 §6.3, plus
/// the RFC 7606 disposition a revised-error-handling caller should apply.
/// Legacy callers that ignore `disposition` keep the RFC 4271 behavior
/// (every validation error is a session reset).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateError {
    /// NOTIFICATION subcode for this validation error.
    pub subcode: u8,
    /// Raw bytes for the NOTIFICATION data field.
    pub data: Vec<u8>,
    /// RFC 7606 disposition for this error.
    pub disposition: ErrorDisposition,
}
/// A semantic UPDATE validation error with its offending attribute type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateValidationError {
    /// Original validation error, including unchanged NOTIFICATION data.
    pub error: UpdateError,
    /// Attribute type responsible for the error.
    pub type_code: u8,
}

/// Context-dependent UPDATE validation knobs.
///
/// Non-exhaustive: start from `UpdateValidationOptions::default()` (strict
/// validation) and set the relaxations the session context supports.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct UpdateValidationOptions {
    /// Permit an IPv6 link-local primary next-hop only for IPv4 unicast
    /// `MP_REACH_NLRI` whose companion link-local next hop carries the same
    /// address. This is intentionally opt-in: ordinary IPv6 next-hop
    /// validation remains strict, and callers must have already established the
    /// session scope/interface needed to resolve the link-local address.
    pub allow_ipv4_link_local_mp_reach_next_hop: bool,
    /// Permit a scoped link-local-only unicast next hop after bilateral
    /// capability 77 negotiation. IPv4 also requires Extended Next Hop and
    /// `allow_ipv4_link_local_mp_reach_next_hop` to be set.
    pub link_local_next_hop: bool,
    /// Permit `::` followed by a link-local address in the 32-octet unicast
    /// form (RFC 2545 §3) or the 48-octet `VPNv6` form (RFC 4659 §3.2.1.1).
    /// Set this only on a scoped link-local session, which supplies the
    /// interface for the link-local address. IPv4 unicast also requires
    /// `allow_ipv4_link_local_mp_reach_next_hop`. A bare `::`, or `::` with a
    /// non-link-local second half, stays invalid.
    pub allow_scoped_unspecified_link_local_next_hop: bool,
}
/// Well-known attribute type codes that MUST be present when NLRI is advertised.
const MANDATORY_ATTRS: &[u8] = &[attr_type::ORIGIN, attr_type::AS_PATH];
/// Validate the semantic correctness of a set of path attributes.
///
/// This is separate from decode (which is structural — "can I read these bytes?").
/// Validation checks whether the attribute set is RFC-compliant for this UPDATE.
///
/// `has_nlri` — true if the UPDATE carries announced prefixes (body or MP).
/// `has_body_nlri` — true if the UPDATE carries IPv4 NLRI in the body fields.
/// `is_ebgp` — true if the session is external BGP.
///
/// Checks duplicate attribute types, unrecognized well-known attributes,
/// mandatory attributes when NLRI is present, `NEXT_HOP` and `MP_REACH_NLRI`
/// next hops, and empty `AS_PATH` segments. `FlowSpec` next hops (SAFI 133 and
/// 134) are not checked, because RFC 8955 §4 tells receivers to ignore them.
///
/// # Errors
///
/// Returns an `UpdateError` with the subcode, NOTIFICATION data, and RFC 7606
/// disposition for the first error found.
pub fn validate_update_attributes(
    attrs: &[PathAttribute],
    has_nlri: bool,
    has_body_nlri: bool,
    is_ebgp: bool,
) -> Result<(), UpdateError> {
    validate_update_attributes_with_options(
        attrs,
        has_nlri,
        has_body_nlri,
        is_ebgp,
        UpdateValidationOptions::default(),
    )
}
/// Validate UPDATE attributes with context-dependent validation options.
///
/// Use [`validate_update_attributes`] unless the caller has session context
/// that legitimately relaxes one of the default checks.
///
/// # Errors
///
/// Returns an `UpdateError` with the appropriate subcode and data.
pub fn validate_update_attributes_with_options(
    attrs: &[PathAttribute],
    has_nlri: bool,
    has_body_nlri: bool,
    is_ebgp: bool,
    options: UpdateValidationOptions,
) -> Result<(), UpdateError> {
    validate_update_attributes_with_context(attrs, has_nlri, has_body_nlri, is_ebgp, options)
        .map_err(|context| context.error)
}

/// Validate UPDATE attributes while retaining the offending attribute type.
///
/// # Errors
///
/// Returns the same validation error as [`validate_update_attributes_with_options`]
/// together with its attribute type.
pub fn validate_update_attributes_with_context(
    attrs: &[PathAttribute],
    has_nlri: bool,
    has_body_nlri: bool,
    is_ebgp: bool,
    options: UpdateValidationOptions,
) -> Result<(), UpdateValidationError> {
    let present = check_duplicate_types(attrs)?;
    check_unrecognized_wellknown(attrs)?;
    if has_nlri {
        check_mandatory_present(&present, has_body_nlri, is_ebgp)?;
    }
    for attr in attrs {
        match attr {
            PathAttribute::NextHop(addr) => check_next_hop(*addr),
            PathAttribute::AsPath(path) => check_as_path(path),
            // RFC 8955 §4: for FlowSpec (SAFI 133, and 134 per §8), the NEXT_HOP
            // attribute value is "irrelevant" and is recommended
            // to be 0 when advertising. The on-wire NH-Len for
            // FlowSpec is 0 and the decoder fills `mp.next_hop`
            // with 0.0.0.0; running the standard NEXT_HOP validator
            // (which rejects 0.0.0.0) on a FlowSpec MP_REACH causes
            // us to send NOTIFICATION 3/8 and tear the session
            // against any RFC-compliant peer. Skip validation for
            // FlowSpec; the rule contents travel in
            // `flowspec_announced`, not next_hop.
            PathAttribute::MpReachNlri(mp)
                if !matches!(mp.safi, Safi::FlowSpec | Safi::FlowSpecVpn) =>
            {
                let allow_link_local_primary = options.allow_ipv4_link_local_mp_reach_next_hop
                    && mp.afi == crate::capability::Afi::Ipv4
                    && mp.safi == Safi::Unicast;
                let negotiated_link_local = options.link_local_next_hop
                    && matches!(
                        mp.afi,
                        crate::capability::Afi::Ipv4 | crate::capability::Afi::Ipv6
                    )
                    && mp.safi == Safi::Unicast
                    && (mp.afi != crate::capability::Afi::Ipv4 || allow_link_local_primary);
                let unspecified_with_link_local = options
                    .allow_scoped_unspecified_link_local_next_hop
                    && (allow_link_local_primary
                        || (mp.afi == crate::capability::Afi::Ipv6
                            && matches!(mp.safi, Safi::Unicast | Safi::MplsVpn)));
                check_mp_reach_next_hop(
                    mp.next_hop,
                    mp.link_local_next_hop,
                    allow_link_local_primary,
                    negotiated_link_local,
                    unspecified_with_link_local,
                )
            }
            _ => Ok(()),
        }
        .map_err(|error| UpdateValidationError {
            error,
            type_code: attr.type_code(),
        })?;
    }
    Ok(())
}
/// (3,1) Duplicate attribute type codes.
fn check_duplicate_types(attrs: &[PathAttribute]) -> Result<[bool; 256], UpdateValidationError> {
    let mut present = [false; 256];
    for attr in attrs {
        let tc = attr.type_code();
        if present[usize::from(tc)] {
            return Err(UpdateValidationError {
                type_code: tc,
                error: UpdateError {
                    subcode: update_subcode::MALFORMED_ATTRIBUTE_LIST,
                    data: vec![],
                    disposition: ErrorDisposition::SessionReset,
                },
            });
        }
        present[usize::from(tc)] = true;
    }
    Ok(present)
}
/// (3,2) Unrecognized well-known attribute: Optional=0 and type code unknown.
fn check_unrecognized_wellknown(attrs: &[PathAttribute]) -> Result<(), UpdateValidationError> {
    for attr in attrs {
        if let PathAttribute::Unknown(raw) = attr {
            // If Optional bit is NOT set, it claims to be well-known
            if (raw.flags & attr_flags::OPTIONAL) == 0 {
                return Err(UpdateValidationError {
                    type_code: raw.type_code,
                    error: UpdateError {
                        subcode: update_subcode::UNRECOGNIZED_WELLKNOWN,
                        data: attr_error_data(raw.flags, raw.type_code, &raw.data),
                        disposition: ErrorDisposition::TreatAsWithdraw,
                    },
                });
            }
        }
    }
    Ok(())
}
/// (3,3) Missing mandatory well-known attributes.
///
/// `has_body_nlri` — true if the UPDATE carries IPv4 NLRI in the body fields.
/// When only `MP_REACH_NLRI` is present (no body NLRI), `NEXT_HOP` is carried
/// inside the MP attribute (RFC 4760 §3) and not required as a separate attribute.
/// Mixed UPDATEs (body NLRI + `MP_REACH_NLRI`) still require body `NEXT_HOP`.
fn check_mandatory_present(
    present: &[bool; 256],
    has_body_nlri: bool,
    is_ebgp: bool,
) -> Result<(), UpdateValidationError> {
    for &tc in MANDATORY_ATTRS {
        if !present[usize::from(tc)] {
            return Err(UpdateValidationError {
                type_code: tc,
                error: UpdateError {
                    subcode: update_subcode::MISSING_WELLKNOWN,
                    data: vec![tc],
                    disposition: ErrorDisposition::TreatAsWithdraw,
                },
            });
        }
    }
    // NEXT_HOP mandatory for eBGP when body NLRI is present. When only MP_REACH
    // carries NLRI, the next-hop is inside the MP attribute (RFC 4760 §3).
    if is_ebgp && has_body_nlri && !present[usize::from(attr_type::NEXT_HOP)] {
        return Err(UpdateValidationError {
            type_code: attr_type::NEXT_HOP,
            error: UpdateError {
                subcode: update_subcode::MISSING_WELLKNOWN,
                data: vec![attr_type::NEXT_HOP],
                disposition: ErrorDisposition::TreatAsWithdraw,
            },
        });
    }
    Ok(())
}
/// (3,8) Invalid `NEXT_HOP` address.
fn check_next_hop(addr: std::net::Ipv4Addr) -> Result<(), UpdateError> {
    let octets = addr.octets();
    // 0.0.0.0
    if addr.is_unspecified() {
        return Err(UpdateError {
            subcode: update_subcode::INVALID_NEXT_HOP,
            data: octets.to_vec(),
            disposition: ErrorDisposition::TreatAsWithdraw,
        });
    }
    // 127.0.0.0/8
    if addr.is_loopback() {
        return Err(UpdateError {
            subcode: update_subcode::INVALID_NEXT_HOP,
            data: octets.to_vec(),
            disposition: ErrorDisposition::TreatAsWithdraw,
        });
    }
    // 224.0.0.0/4 (multicast)
    if addr.is_multicast() {
        return Err(UpdateError {
            subcode: update_subcode::INVALID_NEXT_HOP,
            data: octets.to_vec(),
            disposition: ErrorDisposition::TreatAsWithdraw,
        });
    }
    // 255.255.255.255
    if addr.is_broadcast() {
        return Err(UpdateError {
            subcode: update_subcode::INVALID_NEXT_HOP,
            data: octets.to_vec(),
            disposition: ErrorDisposition::TreatAsWithdraw,
        });
    }
    Ok(())
}
/// Validate `MP_REACH_NLRI` next-hop address(es).
///
/// `addr` is the global next-hop (always present in any non-FlowSpec
/// `MP_REACH`). `link_local` is the optional second-16-byte
/// component of the 32-octet IPv6 or 48-octet RD-prefixed VPN
/// next hop (RFC 2545 §3, RFC 4659 §3.2.1.1). When present,
/// it MUST be in `fe80::/10`; otherwise the peer is sending a
/// malformed `MP_REACH` and we reject with subcode 8 rather than
/// accepting a non-link-local second segment into the receive path
/// where downstream consumers may treat it as if it were
/// link-local.
fn check_mp_reach_next_hop(
    addr: IpAddr,
    link_local: Option<std::net::Ipv6Addr>,
    allow_link_local_primary: bool,
    negotiated_link_local: bool,
    unspecified_with_link_local: bool,
) -> Result<(), UpdateError> {
    match addr {
        IpAddr::V4(v4) => check_next_hop(v4)?,
        IpAddr::V6(v6) => {
            let valid = if negotiated_link_local && is_ipv6_link_local(&v6) {
                true
            } else if allow_link_local_primary && is_ipv6_link_local(&v6) {
                link_local.is_some_and(|ll| ll == v6)
            } else if unspecified_with_link_local && v6.is_unspecified() {
                // The second half is checked for fe80::/10 below.
                link_local.is_some()
            } else {
                is_valid_ipv6_nexthop(&v6)
            };
            if !valid {
                return Err(UpdateError {
                    subcode: update_subcode::INVALID_NEXT_HOP,
                    data: v6.octets().to_vec(),
                    disposition: ErrorDisposition::TreatAsWithdraw,
                });
            }
        }
    }
    if let Some(ll) = link_local
        && !is_ipv6_link_local(&ll)
    {
        return Err(UpdateError {
            subcode: update_subcode::INVALID_NEXT_HOP,
            data: ll.octets().to_vec(),
            disposition: ErrorDisposition::TreatAsWithdraw,
        });
    }
    Ok(())
}
/// Check if an IPv6 address is link-local (`fe80::/10`).
fn is_ipv6_link_local(addr: &std::net::Ipv6Addr) -> bool {
    (addr.segments()[0] & 0xffc0) == 0xfe80
}
/// Returns `true` if `addr` is a valid IPv4 next-hop for BGP advertisements.
///
/// Reuses the receiver's `NEXT_HOP` validation, rejecting unspecified,
/// loopback, multicast, and broadcast addresses.
#[must_use]
pub fn is_valid_ipv4_nexthop(addr: &std::net::Ipv4Addr) -> bool {
    check_next_hop(*addr).is_ok()
}
/// Returns `true` if `addr` is a valid IPv6 next-hop for BGP advertisements.
///
/// Rejects unspecified (`::`), loopback (`::1`), multicast (`ff00::/8`),
/// and link-local (`fe80::/10`) addresses.
#[must_use]
pub fn is_valid_ipv6_nexthop(addr: &std::net::Ipv6Addr) -> bool {
    !addr.is_unspecified()
        && !addr.is_loopback()
        && !addr.is_multicast()
        && !is_ipv6_link_local(addr)
}
/// (3,11) Malformed `AS_PATH`. The decoder already refuses empty segments;
/// this covers paths a caller built itself.
fn check_as_path(path: &AsPath) -> Result<(), UpdateError> {
    for segment in &path.segments {
        let asns = match segment {
            AsPathSegment::AsSet(asns) | AsPathSegment::AsSequence(asns) => asns,
        };
        if asns.is_empty() {
            return Err(UpdateError {
                subcode: update_subcode::MALFORMED_AS_PATH,
                data: vec![],
                disposition: ErrorDisposition::TreatAsWithdraw,
            });
        }
    }
    Ok(())
}

/// Enforce an operational ceiling on received `AS_PATH` elements.
///
/// Every sequence occurrence is counted, including prepends, and every
/// `AS_SET` member counts individually. `0` disables the ceiling. Call this
/// after [`validate_update_attributes`] or
/// [`validate_update_attributes_with_options`] so ordinary RFC validation
/// takes precedence.
///
/// # Errors
///
/// Returns malformed-AS_PATH with treat-as-withdraw when the path exceeds
/// `max_as_path_length`.
pub fn validate_as_path_ceiling(
    attrs: &[PathAttribute],
    max_as_path_length: u16,
) -> Result<(), UpdateError> {
    if max_as_path_length == 0 {
        return Ok(());
    }
    let limit = usize::from(max_as_path_length);
    let exceeds_limit = attrs.iter().any(|attr| match attr {
        PathAttribute::AsPath(path) => path.asns().nth(limit).is_some(),
        _ => false,
    });
    if exceeds_limit {
        return Err(UpdateError {
            subcode: update_subcode::MALFORMED_AS_PATH,
            data: vec![],
            disposition: ErrorDisposition::TreatAsWithdraw,
        });
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::attribute::{Origin, RawAttribute};
    use bytes::Bytes;
    use std::net::Ipv4Addr;
    fn basic_attrs(next_hop: Ipv4Addr) -> Vec<PathAttribute> {
        vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65001])],
            }),
            PathAttribute::NextHop(next_hop),
        ]
    }
    #[test]
    fn valid_ebgp_update() {
        let attrs = basic_attrs(Ipv4Addr::new(10, 0, 0, 1));
        assert!(validate_update_attributes(&attrs, true, true, true).is_ok());
    }
    #[test]
    fn valid_ibgp_update_no_next_hop() {
        // iBGP doesn't require NEXT_HOP (it's optional based on the peer)
        let attrs = vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65001])],
            }),
        ];
        assert!(validate_update_attributes(&attrs, true, true, false).is_ok());
    }
    #[test]
    fn withdrawal_only_no_attrs_ok() {
        // No NLRI → no mandatory attributes required
        assert!(validate_update_attributes(&[], false, false, true).is_ok());
    }
    #[test]
    fn validation_context_attributes_duplicate_missing_and_next_hop_errors() {
        for (attrs, has_nlri, type_code) in [
            (
                vec![
                    PathAttribute::Origin(Origin::Igp),
                    PathAttribute::Origin(Origin::Igp),
                ],
                false,
                1,
            ),
            (vec![], true, 1),
            (
                vec![PathAttribute::NextHop(Ipv4Addr::UNSPECIFIED)],
                false,
                3,
            ),
        ] {
            let options = UpdateValidationOptions::default();
            let legacy =
                validate_update_attributes_with_options(&attrs, has_nlri, has_nlri, true, options)
                    .unwrap_err();
            let context =
                validate_update_attributes_with_context(&attrs, has_nlri, has_nlri, true, options)
                    .unwrap_err();
            assert_eq!(context.type_code, type_code);
            assert_eq!(context.error, legacy);
        }
    }

    #[test]
    fn reject_duplicate_type() {
        let attrs = vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::Origin(Origin::Egp),
        ];
        let err = validate_update_attributes(&attrs, false, false, true).unwrap_err();
        assert_eq!(err.subcode, update_subcode::MALFORMED_ATTRIBUTE_LIST);
    }
    #[test]
    fn duplicate_scan_returns_full_non_dropping_presence_table() {
        assert_eq!(std::mem::size_of::<[bool; 256]>(), 256);
        assert!(!std::mem::needs_drop::<[bool; 256]>());
        let attrs = [
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::Unknown(RawAttribute {
                flags: attr_flags::OPTIONAL,
                type_code: u8::MAX,
                data: Bytes::new(),
            }),
        ];
        let present = check_duplicate_types(&attrs).unwrap();
        assert!(present[usize::from(attr_type::ORIGIN)]);
        assert!(present[usize::from(u8::MAX)]);
        assert_eq!(
            present.into_iter().filter(|is_present| *is_present).count(),
            2
        );
    }
    #[test]
    fn duplicate_error_precedes_other_attribute_errors() {
        let attrs = [
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::Origin(Origin::Egp),
            PathAttribute::Unknown(RawAttribute {
                flags: attr_flags::TRANSITIVE,
                type_code: 99,
                data: Bytes::from_static(&[1, 2, 3]),
            }),
            PathAttribute::NextHop(Ipv4Addr::UNSPECIFIED),
        ];
        let err = validate_update_attributes(&attrs, true, true, true).unwrap_err();
        assert_eq!(err.subcode, update_subcode::MALFORMED_ATTRIBUTE_LIST);
        assert_eq!(err.data.len(), 0);
        assert_eq!(err.disposition, ErrorDisposition::SessionReset);
    }
    #[test]
    fn reject_missing_origin() {
        let attrs = vec![
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65001])],
            }),
            PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 1)),
        ];
        let err = validate_update_attributes(&attrs, true, true, true).unwrap_err();
        assert_eq!(err.subcode, update_subcode::MISSING_WELLKNOWN);
    }
    #[test]
    fn reject_missing_as_path() {
        let attrs = vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 1)),
        ];
        let err = validate_update_attributes(&attrs, true, true, true).unwrap_err();
        assert_eq!(err.subcode, update_subcode::MISSING_WELLKNOWN);
    }
    #[test]
    fn reject_missing_next_hop_ebgp() {
        let attrs = vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65001])],
            }),
        ];
        let err = validate_update_attributes(&attrs, true, true, true).unwrap_err();
        assert_eq!(err.subcode, update_subcode::MISSING_WELLKNOWN);
        assert_eq!(err.data, vec![attr_type::NEXT_HOP]);
    }
    #[test]
    fn reject_next_hop_unspecified() {
        let attrs = basic_attrs(Ipv4Addr::UNSPECIFIED);
        let err = validate_update_attributes(&attrs, true, true, true).unwrap_err();
        assert_eq!(err.subcode, update_subcode::INVALID_NEXT_HOP);
    }
    #[test]
    fn reject_next_hop_loopback() {
        let attrs = basic_attrs(Ipv4Addr::LOCALHOST);
        let err = validate_update_attributes(&attrs, true, true, true).unwrap_err();
        assert_eq!(err.subcode, update_subcode::INVALID_NEXT_HOP);
    }
    #[test]
    fn reject_next_hop_multicast() {
        let attrs = basic_attrs(Ipv4Addr::new(224, 0, 0, 1));
        let err = validate_update_attributes(&attrs, true, true, true).unwrap_err();
        assert_eq!(err.subcode, update_subcode::INVALID_NEXT_HOP);
    }
    #[test]
    fn reject_next_hop_broadcast() {
        let attrs = basic_attrs(Ipv4Addr::BROADCAST);
        let err = validate_update_attributes(&attrs, true, true, true).unwrap_err();
        assert_eq!(err.subcode, update_subcode::INVALID_NEXT_HOP);
    }
    #[test]
    fn reject_empty_as_path_segment() {
        let attrs = vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![])],
            }),
            PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 1)),
        ];
        let err = validate_update_attributes(&attrs, true, true, true).unwrap_err();
        assert_eq!(err.subcode, update_subcode::MALFORMED_AS_PATH);
    }
    #[test]
    fn reject_unrecognized_wellknown() {
        let attrs = vec![PathAttribute::Unknown(RawAttribute {
            flags: attr_flags::TRANSITIVE, // Optional=0 → claims well-known
            type_code: 99,
            data: Bytes::from_static(&[1, 2, 3]),
        })];
        let err = validate_update_attributes(&attrs, false, false, true).unwrap_err();
        assert_eq!(err.subcode, update_subcode::UNRECOGNIZED_WELLKNOWN);
    }
    /// RFC 4271 §5.1.6: a zero-length `ATOMIC_AGGREGATE` (type 6, flags
    /// 0x40) is a well-known discretionary attribute, not an unrecognized
    /// well-known one — the UPDATE must validate, not treat-as-withdraw
    /// with subcode 2.
    #[test]
    fn zero_length_atomic_aggregate_is_not_unrecognized_wellknown() {
        let mut buf = vec![
            0x40, 0x01, 0x01, 0x00, // ORIGIN IGP
            0x40, 0x02, 0x06, 0x02, 0x01, 0x00, 0x00, 0xFD, 0xE9, // AS_PATH [65001]
            0x40, 0x03, 0x04, 0x0A, 0x00, 0x00, 0x01, // NEXT_HOP 10.0.0.1
        ];
        buf.extend_from_slice(&[attr_flags::TRANSITIVE, attr_type::ATOMIC_AGGREGATE, 0x00]);
        let decoded =
            crate::attribute::decode_path_attributes_revised(&buf, true, false, &[]).unwrap();
        assert!(decoded.malformed.is_empty(), "{:?}", decoded.malformed);
        assert_eq!(decoded.attributes.len(), 4);
        let verdict = validate_update_attributes(&decoded.attributes, true, true, true);
        assert!(
            verdict.is_ok(),
            "zero-length ATOMIC_AGGREGATE must not be treat-as-withdrawn: {verdict:?}"
        );
    }
    #[test]
    fn optional_unknown_attribute_ok() {
        let attrs = vec![PathAttribute::Unknown(RawAttribute {
            flags: attr_flags::OPTIONAL | attr_flags::TRANSITIVE,
            type_code: 99,
            data: Bytes::from_static(&[1, 2, 3]),
        })];
        assert!(validate_update_attributes(&attrs, false, false, true).is_ok());
    }
    // --- MP_REACH_NLRI validation tests ---
    #[test]
    fn mp_reach_nlri_no_body_next_hop_required_for_ebgp() {
        use crate::attribute::MpReachNlri;
        use crate::capability::{Afi, Safi};
        use crate::nlri::{Ipv6Prefix, NlriEntry, Prefix};
        // eBGP UPDATE with MP_REACH_NLRI only (no body NLRI): NEXT_HOP not required
        let attrs = vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65001])],
            }),
            PathAttribute::MpReachNlri(Box::new(MpReachNlri {
                afi: Afi::Ipv6,
                safi: Safi::Unicast,
                next_hop: std::net::IpAddr::V6("2001:db8::1".parse().unwrap()),
                link_local_next_hop: None,
                announced: vec![NlriEntry {
                    path_id: 0,
                    prefix: Prefix::V6(Ipv6Prefix::new("2001:db8::".parse().unwrap(), 32)),
                }],
                flowspec_announced: vec![],
                evpn_announced: vec![],
                bgpls_announced: vec![],
                labeled_announced: vec![],
                vpn_announced: vec![],
                rtc_announced: vec![],
                vpn_flowspec_announced: vec![],
            })),
        ];
        // has_nlri=true, has_body_nlri=false (only MP NLRI), is_ebgp=true
        assert!(validate_update_attributes(&attrs, true, false, true).is_ok());
    }
    #[test]
    fn mixed_update_requires_body_next_hop_for_ebgp() {
        use crate::attribute::MpReachNlri;
        use crate::capability::{Afi, Safi};
        use crate::nlri::{Ipv6Prefix, NlriEntry, Prefix};
        // eBGP UPDATE with BOTH body NLRI and MP_REACH_NLRI but no NEXT_HOP attr
        let attrs = vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65001])],
            }),
            PathAttribute::MpReachNlri(Box::new(MpReachNlri {
                afi: Afi::Ipv6,
                safi: Safi::Unicast,
                next_hop: std::net::IpAddr::V6("2001:db8::1".parse().unwrap()),
                link_local_next_hop: None,
                announced: vec![NlriEntry {
                    path_id: 0,
                    prefix: Prefix::V6(Ipv6Prefix::new("2001:db8::".parse().unwrap(), 32)),
                }],
                flowspec_announced: vec![],
                evpn_announced: vec![],
                bgpls_announced: vec![],
                labeled_announced: vec![],
                vpn_announced: vec![],
                rtc_announced: vec![],
                vpn_flowspec_announced: vec![],
            })),
        ];
        // has_nlri=true, has_body_nlri=true (body IPv4 NLRI present), is_ebgp=true
        // → should require NEXT_HOP for the body NLRI
        let err = validate_update_attributes(&attrs, true, true, true).unwrap_err();
        assert_eq!(err.subcode, update_subcode::MISSING_WELLKNOWN);
        assert_eq!(err.data, vec![attr_type::NEXT_HOP]);
    }
    #[test]
    fn mp_reach_nlri_reject_unspecified_v6_next_hop() {
        use crate::attribute::MpReachNlri;
        use crate::capability::{Afi, Safi};
        let attrs = vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65001])],
            }),
            PathAttribute::MpReachNlri(Box::new(MpReachNlri {
                afi: Afi::Ipv6,
                safi: Safi::Unicast,
                next_hop: std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
                link_local_next_hop: None,
                announced: vec![],
                flowspec_announced: vec![],
                evpn_announced: vec![],
                bgpls_announced: vec![],
                labeled_announced: vec![],
                vpn_announced: vec![],
                rtc_announced: vec![],
                vpn_flowspec_announced: vec![],
            })),
        ];
        let err = validate_update_attributes(&attrs, true, false, true).unwrap_err();
        assert_eq!(err.subcode, update_subcode::INVALID_NEXT_HOP);
    }
    #[test]
    fn mp_reach_nlri_reject_link_local_v6_next_hop() {
        use crate::attribute::MpReachNlri;
        use crate::capability::{Afi, Safi};
        let attrs = vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65001])],
            }),
            PathAttribute::MpReachNlri(Box::new(MpReachNlri {
                afi: Afi::Ipv6,
                safi: Safi::Unicast,
                next_hop: std::net::IpAddr::V6("fe80::1".parse().unwrap()),
                link_local_next_hop: None,
                announced: vec![],
                flowspec_announced: vec![],
                evpn_announced: vec![],
                bgpls_announced: vec![],
                labeled_announced: vec![],
                vpn_announced: vec![],
                rtc_announced: vec![],
                vpn_flowspec_announced: vec![],
            })),
        ];
        let err = validate_update_attributes(&attrs, true, false, true).unwrap_err();
        assert_eq!(err.subcode, update_subcode::INVALID_NEXT_HOP);
    }
    #[test]
    fn mp_reach_nlri_allows_link_local_primary_only_for_opted_in_ipv4() {
        use crate::attribute::MpReachNlri;
        use crate::capability::{Afi, Safi};
        let attrs = vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65001])],
            }),
            PathAttribute::MpReachNlri(Box::new(MpReachNlri {
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
                next_hop: std::net::IpAddr::V6("fe80::1".parse().unwrap()),
                link_local_next_hop: Some("fe80::1".parse().unwrap()),
                announced: vec![],
                flowspec_announced: vec![],
                evpn_announced: vec![],
                bgpls_announced: vec![],
                labeled_announced: vec![],
                vpn_announced: vec![],
                rtc_announced: vec![],
                vpn_flowspec_announced: vec![],
            })),
        ];
        assert!(validate_update_attributes(&attrs, true, false, true).is_err());
        assert!(
            validate_update_attributes_with_options(
                &attrs,
                true,
                false,
                true,
                UpdateValidationOptions {
                    allow_ipv4_link_local_mp_reach_next_hop: true,
                    ..Default::default()
                },
            )
            .is_ok()
        );
        let mut attrs_without_companion = attrs.clone();
        if let PathAttribute::MpReachNlri(mp) = &mut attrs_without_companion[2] {
            mp.link_local_next_hop = None;
        }
        assert!(
            validate_update_attributes_with_options(
                &attrs_without_companion,
                true,
                false,
                true,
                UpdateValidationOptions {
                    allow_ipv4_link_local_mp_reach_next_hop: true,
                    ..Default::default()
                },
            )
            .is_err()
        );
    }
    #[test]
    fn unspecified_global_with_link_local_requires_scoped_opt_in() {
        use crate::attribute::MpReachNlri;
        use crate::capability::Afi;
        let attrs = |afi, safi, next_hop: &str, link_local: Option<&str>| {
            vec![
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::AsPath(AsPath {
                    segments: vec![AsPathSegment::AsSequence(vec![65001])],
                }),
                PathAttribute::MpReachNlri(Box::new(MpReachNlri {
                    afi,
                    safi,
                    next_hop: next_hop.parse().unwrap(),
                    link_local_next_hop: link_local.map(|ll| ll.parse().unwrap()),
                    announced: vec![],
                    flowspec_announced: vec![],
                    evpn_announced: vec![],
                    bgpls_announced: vec![],
                    labeled_announced: vec![],
                    vpn_announced: vec![],
                    rtc_announced: vec![],
                    vpn_flowspec_announced: vec![],
                })),
            ]
        };
        let scoped = |enhe| UpdateValidationOptions {
            allow_scoped_unspecified_link_local_next_hop: true,
            allow_ipv4_link_local_mp_reach_next_hop: enhe,
            ..Default::default()
        };
        let check = |attrs: &[PathAttribute], options| {
            validate_update_attributes_with_options(attrs, true, false, true, options)
        };
        // BIRD's default 32-octet form on a scoped session.
        let ipv6 = attrs(Afi::Ipv6, Safi::Unicast, "::", Some("fe80::2"));
        assert!(check(&ipv6, scoped(false)).is_ok());
        let ipv4 = attrs(Afi::Ipv4, Safi::Unicast, "::", Some("fe80::2"));
        assert!(check(&ipv4, scoped(true)).is_ok());
        // RFC 4659 §3.2.1.1: VPNv6 has two RD-prefixed addresses.
        let vpn6 = attrs(Afi::Ipv6, Safi::MplsVpn, "::", Some("fe80::2"));
        assert!(check(&vpn6, scoped(false)).is_ok());
        let rejected = [
            (vpn6, UpdateValidationOptions::default()),
            (attrs(Afi::Ipv6, Safi::MplsVpn, "::", None), scoped(false)),
            (
                attrs(Afi::Ipv6, Safi::MplsVpn, "::", Some("2001:db8::2")),
                scoped(false),
            ),
            (
                attrs(Afi::Ipv4, Safi::MplsVpn, "::", Some("fe80::2")),
                scoped(true),
            ),
            (ipv6.clone(), UpdateValidationOptions::default()),
            (ipv4, scoped(false)),
            (
                attrs(Afi::Ipv6, Safi::LabeledUnicast, "::", Some("fe80::2")),
                scoped(false),
            ),
            (attrs(Afi::Ipv6, Safi::Unicast, "::", None), scoped(true)),
            (
                attrs(Afi::Ipv6, Safi::Unicast, "::", Some("2001:db8::2")),
                scoped(true),
            ),
            (
                attrs(Afi::Ipv6, Safi::Unicast, "::", Some("::")),
                scoped(true),
            ),
            // A bare link-local still needs capability 77.
            (
                attrs(Afi::Ipv6, Safi::Unicast, "fe80::2", None),
                scoped(true),
            ),
        ];
        for (attrs, options) in rejected {
            let error = check(&attrs, options).unwrap_err();
            assert_eq!(error.subcode, update_subcode::INVALID_NEXT_HOP);
            assert_eq!(error.disposition, ErrorDisposition::TreatAsWithdraw);
        }
    }
    #[test]
    fn negotiated_link_local_ipv4_requires_extended_next_hop_context() {
        use crate::attribute::MpReachNlri;
        use crate::capability::Afi;
        for afi in [Afi::Ipv4, Afi::Ipv6] {
            let attrs = vec![
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::AsPath(AsPath {
                    segments: vec![AsPathSegment::AsSequence(vec![65001])],
                }),
                PathAttribute::MpReachNlri(Box::new(MpReachNlri {
                    afi,
                    safi: Safi::Unicast,
                    next_hop: "fe80::1".parse().unwrap(),
                    link_local_next_hop: None,
                    announced: vec![],
                    flowspec_announced: vec![],
                    evpn_announced: vec![],
                    bgpls_announced: vec![],
                    labeled_announced: vec![],
                    vpn_announced: vec![],
                    rtc_announced: vec![],
                    vpn_flowspec_announced: vec![],
                })),
            ];
            for enhe in [false, true] {
                let result = validate_update_attributes_with_options(
                    &attrs,
                    true,
                    false,
                    true,
                    UpdateValidationOptions {
                        link_local_next_hop: true,
                        allow_ipv4_link_local_mp_reach_next_hop: enhe,
                        ..Default::default()
                    },
                );
                assert_eq!(result.is_ok(), afi == Afi::Ipv6 || enhe);
                if let Err(error) = result {
                    assert_eq!(error.disposition, ErrorDisposition::TreatAsWithdraw);
                }
            }
        }
    }
    #[test]
    fn mp_reach_nlri_reject_loopback_v6_next_hop() {
        use crate::attribute::MpReachNlri;
        use crate::capability::{Afi, Safi};
        let attrs = vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65001])],
            }),
            PathAttribute::MpReachNlri(Box::new(MpReachNlri {
                afi: Afi::Ipv6,
                safi: Safi::Unicast,
                next_hop: std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
                link_local_next_hop: None,
                announced: vec![],
                flowspec_announced: vec![],
                evpn_announced: vec![],
                bgpls_announced: vec![],
                labeled_announced: vec![],
                vpn_announced: vec![],
                rtc_announced: vec![],
                vpn_flowspec_announced: vec![],
            })),
        ];
        let err = validate_update_attributes(&attrs, true, false, true).unwrap_err();
        assert_eq!(err.subcode, update_subcode::INVALID_NEXT_HOP);
    }
    #[test]
    fn advertised_ipv4_next_hop_requires_a_usable_address() {
        assert!(is_valid_ipv4_nexthop(&Ipv4Addr::new(192, 0, 2, 1)));
        for addr in [
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::new(224, 0, 0, 1),
            Ipv4Addr::BROADCAST,
        ] {
            assert!(!is_valid_ipv4_nexthop(&addr), "{addr}");
        }
    }

    #[test]
    fn is_valid_ipv6_nexthop_accepts_global() {
        assert!(super::is_valid_ipv6_nexthop(
            &"2001:db8::1".parse().unwrap()
        ));
    }
    #[test]
    fn is_valid_ipv6_nexthop_rejects_unspecified() {
        assert!(!super::is_valid_ipv6_nexthop(
            &std::net::Ipv6Addr::UNSPECIFIED
        ));
    }
    #[test]
    fn is_valid_ipv6_nexthop_rejects_loopback() {
        assert!(!super::is_valid_ipv6_nexthop(
            &std::net::Ipv6Addr::LOCALHOST
        ));
    }
    #[test]
    fn is_valid_ipv6_nexthop_rejects_link_local() {
        assert!(!super::is_valid_ipv6_nexthop(&"fe80::1".parse().unwrap()));
    }
    #[test]
    fn is_valid_ipv6_nexthop_rejects_multicast() {
        assert!(!super::is_valid_ipv6_nexthop(&"ff02::1".parse().unwrap()));
    }
    #[test]
    fn mp_reach_nlri_reject_multicast_v6_next_hop() {
        use crate::attribute::MpReachNlri;
        use crate::capability::{Afi, Safi};
        let attrs = vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65001])],
            }),
            PathAttribute::MpReachNlri(Box::new(MpReachNlri {
                afi: Afi::Ipv6,
                safi: Safi::Unicast,
                // ff02::1 is multicast
                next_hop: std::net::IpAddr::V6("ff02::1".parse().unwrap()),
                link_local_next_hop: None,
                announced: vec![],
                flowspec_announced: vec![],
                evpn_announced: vec![],
                bgpls_announced: vec![],
                labeled_announced: vec![],
                vpn_announced: vec![],
                rtc_announced: vec![],
                vpn_flowspec_announced: vec![],
            })),
        ];
        let err = validate_update_attributes(&attrs, true, false, true).unwrap_err();
        assert_eq!(err.subcode, update_subcode::INVALID_NEXT_HOP);
    }
    /// Regression: an `MP_REACH` for `FlowSpec` (SAFI 133) with
    /// the recommended-by-RFC-8955-§4 next-hop value of 0.0.0.0
    /// must NOT trip `NEXT_HOP` validation. Before the `FlowSpec`
    /// guard, validate ran the standard `check_next_hop` against
    /// every `MP_REACH` next-hop and rejected 0.0.0.0 with subcode
    /// 8 (Invalid `NEXT_HOP`), causing rustbgpd to send
    /// `NOTIFICATION` 3/8 and tear the session against any
    /// RFC-compliant `FlowSpec` peer (FRR, `GoBGP`). M22 was
    /// masking this with long display-path waits that hid the
    /// resulting flap-and-recover cycle.
    #[test]
    fn mp_reach_flowspec_unspecified_next_hop_is_valid() {
        use crate::attribute::MpReachNlri;
        use crate::capability::{Afi, Safi};
        // RFC 8955 §8: VPN FlowSpec (SAFI 134) uses the same NH-Len 0 form.
        for safi in [Safi::FlowSpec, Safi::FlowSpecVpn] {
            let attrs = vec![
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::AsPath(AsPath {
                    segments: vec![AsPathSegment::AsSequence(vec![65001])],
                }),
                PathAttribute::MpReachNlri(Box::new(MpReachNlri {
                    afi: Afi::Ipv4,
                    safi,
                    // RFC 8955 §4 recommends 0.0.0.0 for FlowSpec
                    // advertisements; on the wire NH-Len is 0 and the
                    // decoder defaults this to 0.0.0.0.
                    next_hop: std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                    link_local_next_hop: None,
                    announced: vec![],
                    flowspec_announced: vec![],
                    evpn_announced: vec![],
                    bgpls_announced: vec![],
                    labeled_announced: vec![],
                    vpn_announced: vec![],
                    rtc_announced: vec![],
                    vpn_flowspec_announced: vec![],
                })),
            ];
            // Empty announced + empty body — FlowSpec EoR-equivalent
            // shape FRR sends post-handshake. Must pass validation.
            assert!(
                validate_update_attributes(&attrs, false, false, true).is_ok(),
                "{safi:?} MP_REACH with 0.0.0.0 next-hop must pass — RFC 8955 §4 \
                 specifies the next-hop value is irrelevant for FlowSpec and \
                 recommends 0. The pre-fix path tore sessions against every \
                 RFC-compliant FlowSpec peer."
            );
        }
    }
    /// Audit follow-up: an IPv6 `MP_REACH` with NH-Len=32 (the
    /// global-and-link-local form, RFC 4760 §3 / RFC 2545 §3)
    /// where the second 16 bytes are NOT in `fe80::/10` is a
    /// malformed advertisement. The pre-audit validator only
    /// inspected `mp.next_hop` and silently accepted any value at
    /// `mp.link_local_next_hop`, letting a non-link-local second
    /// segment land in the receive path where downstream consumers
    /// may treat it as if it were link-local. Reject with subcode
    /// 8 (Invalid `NEXT_HOP`).
    #[test]
    fn mp_reach_ipv6_invalid_link_local_segment_rejected() {
        use crate::attribute::MpReachNlri;
        use crate::capability::{Afi, Safi};
        let attrs = vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65001])],
            }),
            PathAttribute::MpReachNlri(Box::new(MpReachNlri {
                afi: Afi::Ipv6,
                safi: Safi::Unicast,
                next_hop: std::net::IpAddr::V6("2001:db8::1".parse().unwrap()),
                // Second 16 bytes purport to be link-local but are a
                // global address. Should be rejected.
                link_local_next_hop: Some("2001:db8::2".parse().unwrap()),
                announced: vec![],
                flowspec_announced: vec![],
                evpn_announced: vec![],
                bgpls_announced: vec![],
                labeled_announced: vec![],
                vpn_announced: vec![],
                rtc_announced: vec![],
                vpn_flowspec_announced: vec![],
            })),
        ];
        let err = validate_update_attributes(&attrs, false, false, true).unwrap_err();
        assert_eq!(err.subcode, update_subcode::INVALID_NEXT_HOP);
    }
    /// Audit follow-up complement to the above: a properly-formed
    /// 32-byte next-hop (global + actual link-local) must pass.
    /// Pins that the new validation didn't over-reject the legal form.
    #[test]
    fn mp_reach_ipv6_global_plus_link_local_accepted() {
        use crate::attribute::MpReachNlri;
        use crate::capability::{Afi, Safi};
        let attrs = vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65001])],
            }),
            PathAttribute::MpReachNlri(Box::new(MpReachNlri {
                afi: Afi::Ipv6,
                safi: Safi::Unicast,
                next_hop: std::net::IpAddr::V6("2001:db8::1".parse().unwrap()),
                link_local_next_hop: Some("fe80::1".parse().unwrap()),
                announced: vec![],
                flowspec_announced: vec![],
                evpn_announced: vec![],
                bgpls_announced: vec![],
                labeled_announced: vec![],
                vpn_announced: vec![],
                rtc_announced: vec![],
                vpn_flowspec_announced: vec![],
            })),
        ];
        assert!(validate_update_attributes(&attrs, false, false, true).is_ok());
    }

    // --- RFC 7606 dispositions ---
    /// Load-bearing RFC 6793 disposition proof: removing either type 17/18
    /// mapping below changes its exact result from attribute-discard to the
    /// default treat-as-withdraw verdict.
    #[test]
    fn dispositions_follow_rfc7606_section7() {
        use ErrorDisposition::{AttributeDiscard, SessionReset, TreatAsWithdraw};
        // §7.11: MP attributes stay session reset.
        assert_eq!(
            malformed_attr_disposition(attr_type::MP_REACH_NLRI, true),
            SessionReset
        );
        assert_eq!(
            malformed_attr_disposition(attr_type::MP_UNREACH_NLRI, false),
            SessionReset
        );
        // §7.6 / §7.7: aggregation attributes are attribute-discard.
        assert_eq!(
            malformed_attr_disposition(attr_type::AGGREGATOR, true),
            AttributeDiscard
        );
        assert_eq!(
            malformed_attr_disposition(attr_type::ATOMIC_AGGREGATE, false),
            AttributeDiscard
        );
        // RFC 6793 §6 retains attribute-discard for malformed migration
        // compatibility attributes.
        assert_eq!(
            malformed_attr_disposition(attr_type::AS4_PATH, false),
            AttributeDiscard
        );
        assert_eq!(
            malformed_attr_disposition(attr_type::AS4_AGGREGATOR, true),
            AttributeDiscard
        );
        // §7.5 / §7.9 / §7.10: discard from external, withdraw from internal.
        assert_eq!(
            malformed_attr_disposition(attr_type::LOCAL_PREF, true),
            TreatAsWithdraw
        );
        assert_eq!(
            malformed_attr_disposition(attr_type::LOCAL_PREF, false),
            AttributeDiscard
        );
        assert_eq!(
            malformed_attr_disposition(attr_type::ORIGINATOR_ID, false),
            AttributeDiscard
        );
        assert_eq!(
            malformed_attr_disposition(attr_type::CLUSTER_LIST, true),
            TreatAsWithdraw
        );
        // §7.2 / §7.4 / §7.8: everything else — including AS_PATH — is
        // treat-as-withdraw, not session reset.
        assert_eq!(
            malformed_attr_disposition(attr_type::AS_PATH, false),
            TreatAsWithdraw
        );
        assert_eq!(
            malformed_attr_disposition(attr_type::MULTI_EXIT_DISC, false),
            TreatAsWithdraw
        );
        // §3 (h): strongest action wins — the derive order IS the ladder.
        assert!(SessionReset > TreatAsWithdraw);
        assert!(TreatAsWithdraw > AttributeDiscard);
    }
    #[test]
    fn malformed_attr_disposition_covers_every_type_code() {
        use ErrorDisposition::{AttributeDiscard, SessionReset, TreatAsWithdraw};
        for code in 0..=u8::MAX {
            let expected_external = match code {
                attr_type::MP_REACH_NLRI | attr_type::MP_UNREACH_NLRI => SessionReset,
                attr_type::ATOMIC_AGGREGATE
                | attr_type::AGGREGATOR
                | attr_type::AS4_PATH
                | attr_type::AS4_AGGREGATOR
                | attr_type::BGP_LS
                | attr_type::BFD_DISCRIMINATOR
                | attr_type::NHC
                | attr_type::PREFIX_SID
                | attr_type::BIER
                | attr_type::LOCAL_PREF
                | attr_type::ORIGINATOR_ID
                | attr_type::CLUSTER_LIST => AttributeDiscard,
                _ => TreatAsWithdraw,
            };
            assert_eq!(
                malformed_attr_disposition(code, false),
                expected_external,
                "external code {code}"
            );
            let expected_internal = match code {
                attr_type::LOCAL_PREF | attr_type::ORIGINATOR_ID | attr_type::CLUSTER_LIST => {
                    TreatAsWithdraw
                }
                _ => expected_external,
            };
            let disposition = malformed_attr_disposition(code, true);
            assert_eq!(disposition, expected_internal, "internal code {code}");
            assert_ne!(disposition.as_str(), "");
        }
    }
    #[test]
    fn validation_errors_carry_rfc7606_dispositions() {
        // Missing mandatory well-known attribute (§3 (d)) → treat-as-withdraw.
        let attrs = vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 1)),
        ];
        let err = validate_update_attributes(&attrs, true, true, true).unwrap_err();
        assert_eq!(err.disposition, ErrorDisposition::TreatAsWithdraw);
        // Malformed AS_PATH (§7.2) → treat-as-withdraw.
        let attrs = vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![])],
            }),
            PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 1)),
        ];
        let err = validate_update_attributes(&attrs, true, true, true).unwrap_err();
        assert_eq!(err.disposition, ErrorDisposition::TreatAsWithdraw);
        // Duplicate attribute at the validation layer stays session reset:
        // the revised decode already deduplicated per §3 (g), so reaching
        // this check means the caller bypassed it.
        let attrs = vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::Origin(Origin::Egp),
        ];
        let err = validate_update_attributes(&attrs, false, false, true).unwrap_err();
        assert_eq!(err.disposition, ErrorDisposition::SessionReset);
    }
    fn as_path_attrs(segments: Vec<AsPathSegment>) -> Vec<PathAttribute> {
        vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath { segments }),
            PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 1)),
        ]
    }
    #[test]
    fn as_path_ceiling_accepts_at_limit_and_withdraws_one_over() {
        let at_limit = as_path_attrs(vec![AsPathSegment::AsSequence(vec![65001; 3])]);
        assert!(validate_as_path_ceiling(&at_limit, 3).is_ok());
        let one_over = as_path_attrs(vec![AsPathSegment::AsSequence(vec![65001; 4])]);
        let err = validate_as_path_ceiling(&one_over, 3).unwrap_err();
        assert_eq!(err.subcode, update_subcode::MALFORMED_AS_PATH);
        assert_eq!(err.disposition, ErrorDisposition::TreatAsWithdraw);
        assert!(err.data.is_empty(), "the diagnostic never carries the path");
    }
    #[test]
    fn as_path_ceiling_zero_disables_and_ordinary_validation_is_unchanged() {
        let long = as_path_attrs(vec![AsPathSegment::AsSequence(vec![65001; 2000])]);
        assert!(validate_as_path_ceiling(&long, 0).is_ok());
        assert!(validate_update_attributes(&long, true, true, true).is_ok());
    }
    #[test]
    fn as_path_ceiling_counts_prepends_and_set_members() {
        // Two prepended sequence members plus two set members are four wire
        // elements even though RFC 4271 section 9.1.2.2 scores the set as one
        // hop for best-path selection.
        let attrs = as_path_attrs(vec![
            AsPathSegment::AsSequence(vec![65001, 65001]),
            AsPathSegment::AsSet(vec![65002, 65003]),
        ]);
        assert!(validate_as_path_ceiling(&attrs, 4).is_ok());
        let err = validate_as_path_ceiling(&attrs, 3).unwrap_err();
        assert_eq!(err.subcode, update_subcode::MALFORMED_AS_PATH);
        assert_eq!(err.disposition, ErrorDisposition::TreatAsWithdraw);
    }
}
