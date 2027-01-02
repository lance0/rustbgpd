use super::import_decision_cache::{
    CachedDecision, CachedPolicyContext, EMPTY_MODIFICATIONS, ImportDecisionKey,
};
use super::rejected_routes::{RejectedRouteEntry, policy_reject_detail};
use super::validation_retention::{
    EvaluatedRoute, RetainedKey, RetainedReach, RetainedTimes, RetainedVerdict, ValidationRetention,
};
use super::{
    Afi, AsPath, BgpLsFamily, BgpLsRibRoute, BgpLsRouteKey, BgpRole, Event, EvpnRibRoute,
    EvpnRoute, EvpnRouteKey, FlowSpecKey, FlowSpecRoute, Instant, IpAddr, Ipv4Addr,
    LabeledRibRoute, LabeledRibRouteKey, LazyLocalAddr, NextHopScope, NotificationCode,
    NotificationMessage, PathAttribute, PeerSession, Prefix, RibUpdate, Route, RtcRibRoute,
    RtcRibRouteKey, Safi, VpnRibRoute, VpnRibRouteKey, debug, info, is_ipv6_link_local,
    resolve_import_nexthop, warn,
};
use rustbgpd_policy::{
    NextHopAction, PolicyAction, PolicyEvaluation, RouteContext, RouteFamily, RouteModifications,
    RouteType,
};
use rustbgpd_rib::AttrSet;
use rustbgpd_rib::route::ReceivedAt;
use rustbgpd_telemetry::reason_labels::{
    ImportRejectReason, MalformedUpdateDisposition, MalformedUpdateReason,
    NextHopOwnershipBlockReason, OtcBlockReason, RrLoopReason,
};
use rustbgpd_wire::{AspaValidationContext, ErrorDisposition, ParsedUpdate};
use std::sync::Arc;
use std::time::SystemTime;

/// Independent schedules for peer-repeatable inbound warnings. Each
/// strict-peer next-hop ownership reason has its own schedule, so a flood
/// of one reason cannot hide the first rejection for another.
#[derive(Clone, Copy)]
pub(super) enum InboundWarningClass {
    AttributeDiscard,
    MalformedWithdrawal,
    UnnegotiatedMpReach,
    ScopedIpv4Body,
    UnnegotiatedIpv4Body,
    SelfNextHop,
    MulticastDestination,
    ForeignNextHop,
    UnverifiedLinkLocalCompanion,
    UnscopedLinkLocal,
    OtcPolicy,
    OriginValidationState,
    RefreshUnknownFamily,
    RefreshUnnegotiatedFamily,
    BorrNotNegotiated,
    EorrNotNegotiated,
    BorrBeforeEor,
    RefreshUnknownSubtype,
    /// Must stay the last variant: `COUNT` derives from it.
    OrfNotNegotiated,
}

/// The markers whose lines [`PeerSession::marker_log_due`] throttles.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum MarkerLog {
    RefreshReceived,
    BorrReceived,
    EorrReceived,
    EorReceived,
    EorSent,
}

impl InboundWarningClass {
    pub(super) const COUNT: usize = Self::OrfNotNegotiated as usize + 1;

    fn next_hop_ownership(reason: NextHopOwnershipBlockReason) -> Self {
        match reason {
            NextHopOwnershipBlockReason::ForeignNextHop => Self::ForeignNextHop,
            NextHopOwnershipBlockReason::UnverifiedLinkLocalCompanion => {
                Self::UnverifiedLinkLocalCompanion
            }
            NextHopOwnershipBlockReason::UnscopedLinkLocal => Self::UnscopedLinkLocal,
        }
    }
}

/// Canonical `bgp_update_malformed_total` label for a wire-crate
/// RFC 7606 disposition.
fn malformed_disposition_label(disposition: ErrorDisposition) -> MalformedUpdateDisposition {
    match disposition {
        ErrorDisposition::AttributeDiscard => MalformedUpdateDisposition::AttributeDiscard,
        ErrorDisposition::TreatAsWithdraw => MalformedUpdateDisposition::TreatAsWithdraw,
        ErrorDisposition::SessionReset => MalformedUpdateDisposition::SessionReset,
    }
}
/// Classify the typed protocol error; diagnostic text never becomes a label.
fn malformed_decode_reason(error: &rustbgpd_wire::DecodeError) -> MalformedUpdateReason {
    use rustbgpd_wire::DecodeError;
    match error {
        DecodeError::UpdateAttributeError { subcode, .. } => malformed_subcode_reason(*subcode),
        DecodeError::ProhibitedAsSet { .. } => MalformedUpdateReason::AsSetProhibited,
        DecodeError::MalformedSrv6ServiceTlv { .. } => MalformedUpdateReason::Srv6ServiceTlv,
        DecodeError::InvalidNetworkField { .. } => MalformedUpdateReason::InvalidNetwork,
        DecodeError::UpdateLengthMismatch { .. } | DecodeError::TruncatedAttributeHeader => {
            MalformedUpdateReason::AttributeList
        }
        _ => MalformedUpdateReason::Other,
    }
}

/// How often `asn` appears in the path, `AS_SET` members included.
fn occurrences(as_path: &rustbgpd_wire::AsPath, asn: u32) -> usize {
    (as_path.segments.iter())
        .map(|segment| match segment {
            rustbgpd_wire::AsPathSegment::AsSequence(asns)
            | rustbgpd_wire::AsPathSegment::AsSet(asns) => {
                asns.iter().filter(|&&member| member == asn).count()
            }
        })
        .sum()
}

/// The first path attribute of `type_code` exactly as received (flags,
/// type, length and value), for NOTIFICATION data. `None` if the framing
/// ends first, which the decoder has already rejected for MP attributes.
fn raw_path_attribute(mut attrs: &[u8], type_code: u8) -> Option<&[u8]> {
    while attrs.len() >= 3 {
        let extended = attrs[0] & rustbgpd_wire::constants::attr_flags::EXTENDED_LENGTH != 0;
        let (header_len, value_len) = if extended {
            (
                4,
                usize::from(u16::from_be_bytes([attrs[2], *attrs.get(3)?])),
            )
        } else {
            (3, usize::from(attrs[2]))
        };
        let attr = attrs.get(..header_len + value_len)?;
        if attr[1] == type_code {
            return Some(attr);
        }
        attrs = &attrs[attr.len()..];
    }
    None
}

/// Prepend `local_asn` to `AS_PATH` inside `route_attrs` for
/// `local_asn_mode = "prepend-both"`, returning the original wire `AS_PATH`
/// (if present) so RPKI/ASPA validation and `Route.received_as_path` retain
/// the un-prepended neighbor path.
pub fn prepend_local_asn_to_route_attrs(
    route_attrs: &mut Vec<PathAttribute>,
    local_asn: u32,
) -> Option<AsPath> {
    for attr in route_attrs.iter_mut() {
        if let PathAttribute::AsPath(as_path) = attr {
            let wire_path = as_path.clone();
            match as_path.segments.first_mut() {
                Some(rustbgpd_wire::AsPathSegment::AsSequence(asns)) if asns.len() < 255 => {
                    asns.insert(0, local_asn);
                }
                _ => {
                    as_path
                        .segments
                        .insert(0, rustbgpd_wire::AsPathSegment::AsSequence(vec![local_asn]));
                }
            }
            return Some(wire_path);
        }
    }
    route_attrs.push(PathAttribute::AsPath(AsPath {
        segments: vec![rustbgpd_wire::AsPathSegment::AsSequence(vec![local_asn])],
    }));
    None
}

/// First ASN of the two-octet `AS_PATH` as received, before `AS4_PATH` is
/// merged in. `None` if it is empty or does not start with an `AS_SEQUENCE`
/// that has members.
fn raw_as_path_first_as_2byte(raw_attrs: &[u8]) -> Option<u32> {
    use rustbgpd_wire::constants::{as_path_segment, attr_flags, attr_type};
    let attr = raw_path_attribute(raw_attrs, attr_type::AS_PATH)?;
    let header = if attr[0] & attr_flags::EXTENDED_LENGTH != 0 {
        4
    } else {
        3
    };
    match &attr[header..] {
        [as_path_segment::AS_SEQUENCE, 1..=u8::MAX, high, low, ..] => {
            Some(u32::from(u16::from_be_bytes([*high, *low])))
        }
        _ => None,
    }
}

fn malformed_subcode_reason(subcode: u8) -> MalformedUpdateReason {
    use rustbgpd_wire::notification::update_subcode;
    match subcode {
        update_subcode::MALFORMED_ATTRIBUTE_LIST => MalformedUpdateReason::AttributeList,
        update_subcode::UNRECOGNIZED_WELLKNOWN => MalformedUpdateReason::UnrecognizedWellKnown,
        update_subcode::MISSING_WELLKNOWN => MalformedUpdateReason::MissingWellKnown,
        update_subcode::ATTRIBUTE_FLAGS_ERROR => MalformedUpdateReason::AttributeFlags,
        update_subcode::ATTRIBUTE_LENGTH_ERROR => MalformedUpdateReason::AttributeLength,
        update_subcode::INVALID_ORIGIN => MalformedUpdateReason::InvalidOrigin,
        update_subcode::INVALID_NEXT_HOP => MalformedUpdateReason::InvalidNextHop,
        update_subcode::OPTIONAL_ATTRIBUTE_ERROR => MalformedUpdateReason::OptionalAttribute,
        update_subcode::INVALID_NETWORK_FIELD => MalformedUpdateReason::InvalidNetwork,
        update_subcode::MALFORMED_AS_PATH => MalformedUpdateReason::MalformedAsPath,
        _ => MalformedUpdateReason::Other,
    }
}

fn record_malformed_update(
    metrics: &rustbgpd_telemetry::BgpMetrics,
    peer: &str,
    causes: &[(Option<u8>, MalformedUpdateReason)],
    disposition: MalformedUpdateDisposition,
) {
    metrics.record_update_malformed(peer, disposition);
    for &(type_code, reason) in causes {
        metrics.record_update_malformed_cause(peer, type_code, reason, disposition);
    }
}

/// Increment `bgp_policy_routes_total{peer, policy, direction=import,
/// action}` for one import-side chain evaluation. Policy uses the configured
/// denying member, the shared nonempty-chain Permit label, or `"inline"` for
/// an anonymous denial or empty chain; cardinality stays bounded by config.
fn record_import_policy_eval(
    metrics: &rustbgpd_telemetry::BgpMetrics,
    peer_label: &str,
    evaluation: &PolicyEvaluation,
    permitted: &mut u64,
    denied: &mut u64,
) {
    let policy = evaluation.matched_policy.as_deref().unwrap_or("inline");
    let action = match evaluation.action {
        PolicyAction::Permit => {
            *permitted = permitted.saturating_add(1);
            "permit"
        }
        PolicyAction::Deny => {
            *denied = denied.saturating_add(1);
            "deny"
        }
    };
    metrics.record_policy_routes(peer_label, policy, "import", action);
    // LAN-301: a fail-closed deny also counts on the eval-error
    // aggregate (direction × closed error kind). Error path only.
    if let Some(error) = &evaluation.eval_error {
        metrics.record_policy_eval_error("import", error.kind.label());
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OtcState {
    Absent,
    Present(u32),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OtcIngressAction {
    None,
    Add(u32),
    DropUnicastAnnouncements(OtcBlockReason),
}

fn should_warn_rejected_route_eviction(count: u64) -> bool {
    count == 1 || count.is_power_of_two()
}
fn otc_state(attrs: &[PathAttribute]) -> OtcState {
    let mut found = OtcState::Absent;
    for attr in attrs {
        if let Some(asn) = attr.only_to_customer() {
            found = OtcState::Present(asn);
        }
    }
    found
}

/// RFC 4271 §4.3 and RFC 7911 §5: a replacement keeps its slot, even if
/// the same IPv4 body also withdraws that exact (prefix, path ID). RFC 4760
/// §3 leaves overlap involving MP attributes undefined.
fn remove_reannounced_withdrawals(parsed: &mut ParsedUpdate) {
    let announced = &parsed.announced;
    let withdrawn = &mut parsed.withdrawn;
    if announced.len() == 1 || withdrawn.len() == 1 {
        withdrawn.retain(|key| !announced.contains(key));
    } else {
        // Bound the work for two large lists without reordering either.
        let keys: std::collections::HashSet<_> = announced.iter().collect();
        withdrawn.retain(|key| !keys.contains(key));
    }
}

// A covering aggregate (e.g. 224.0.0.0/3) is not wholly multicast.
fn multicast_destination(prefix: Prefix) -> bool {
    match prefix {
        Prefix::V4(p) => p.len >= 4 && p.addr.is_multicast(),
        Prefix::V6(p) => p.len >= 8 && p.addr.is_multicast(),
    }
}

/// Announced NLRI of every family one `MP_REACH_NLRI` carries.
pub(super) fn mp_reach_announced_count(mp: &rustbgpd_wire::MpReachNlri) -> usize {
    mp.announced.len()
        + mp.flowspec_announced.len()
        + mp.evpn_announced.len()
        + mp.bgpls_announced.len()
        + mp.vpn_announced.len()
        + mp.labeled_announced.len()
        + mp.rtc_announced.len()
        + mp.vpn_flowspec_announced.len()
}

fn bgpls_family_from_safi(safi: Safi) -> Option<BgpLsFamily> {
    match safi {
        Safi::BgpLs => Some(BgpLsFamily::LinkState),
        Safi::BgpLsVpn => Some(BgpLsFamily::LinkStateVpn),
        _ => None,
    }
}

/// Non-unicast keys with IP next hops. A self hop and a whole-UPDATE
/// rejection must withdraw exactly the same identities for these families.
#[derive(Default)]
struct RejectedMp {
    evpn: Vec<EvpnRouteKey>,
    bgpls: Vec<BgpLsRouteKey>,
    vpn: Vec<VpnRibRouteKey>,
    labeled: Vec<LabeledRibRouteKey>,
    rtc: Vec<RtcRibRouteKey>,
}

impl RejectedMp {
    fn reject(&mut self, mp: &rustbgpd_wire::MpReachNlri) {
        self.evpn
            .extend(mp.evpn_announced.iter().map(EvpnRoute::key));
        if let Some(family) = bgpls_family_from_safi(mp.safi) {
            self.bgpls
                .extend(mp.bgpls_announced.iter().map(|n| BgpLsRouteKey {
                    family,
                    nlri: n.key(),
                    path_id: 0,
                }));
        }
        self.vpn
            .extend(mp.vpn_announced.iter().map(|e| VpnRibRouteKey {
                nlri_key: e.nlri.key(),
                path_id: e.path_id,
            }));
        self.labeled
            .extend(mp.labeled_announced.iter().map(|e| LabeledRibRouteKey {
                prefix: e.nlri.key(),
                path_id: e.path_id,
            }));
        self.rtc.extend(
            mp.rtc_announced
                .iter()
                .map(|&nlri| RtcRibRouteKey { nlri, path_id: 0 }),
        );
    }
}

/// The inner IP prefix of a VPN NLRI as an ordinary [`Prefix`], for honest
/// import-policy prefix matching (ADR-0077) — unlike BGP-LS, a VPN route has
/// a real prefix.
fn vpn_inner_prefix(prefix: &rustbgpd_wire::VpnPrefix) -> Prefix {
    match *prefix {
        rustbgpd_wire::VpnPrefix::V4 { addr, len } => {
            Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(addr, len))
        }
        rustbgpd_wire::VpnPrefix::V6 { addr, len } => {
            Prefix::V6(rustbgpd_wire::Ipv6Prefix::new(addr, len))
        }
    }
}
fn otc_ingress_action(
    local_role: Option<BgpRole>,
    remote_asn: Option<u32>,
    attrs: &[PathAttribute],
) -> OtcIngressAction {
    let Some(local_role) = local_role else {
        return OtcIngressAction::None;
    };
    match otc_state(attrs) {
        OtcState::Present(_) if matches!(local_role, BgpRole::Provider | BgpRole::RouteServer) => {
            OtcIngressAction::DropUnicastAnnouncements(OtcBlockReason::IngressFromCustomerRsclient)
        }
        OtcState::Present(asn) if remote_asn.is_some_and(|remote| asn != remote) => {
            let reason = match local_role {
                BgpRole::Peer => OtcBlockReason::IngressPeerMismatch,
                // draft-ietf-idr-otc-rs-verification-02 §3: a transparent
                // server's ASN comes from the session, not AS_PATH.
                BgpRole::RouteServerClient => OtcBlockReason::IngressRsMismatch,
                _ => return OtcIngressAction::None,
            };
            OtcIngressAction::DropUnicastAnnouncements(reason)
        }
        OtcState::Absent
            if matches!(
                local_role,
                BgpRole::Customer | BgpRole::Peer | BgpRole::RouteServerClient
            ) =>
        {
            remote_asn.map_or(OtcIngressAction::None, OtcIngressAction::Add)
        }
        _ => OtcIngressAction::None,
    }
}
/// ADR-0107 strict-peer `NEXT_HOP` ownership check for one decoded wire
/// next-hop identity (RFC 7948 §4.8).
///
/// - On a session with an IPv4 or global/ULA IPv6 address, the primary next
///   hop (classic IPv4, IPv6 global, RFC 8950 IPv4-over-IPv6) must equal the
///   session address exactly. A link-local companion beside it (RFC 2545 §3)
///   is not judged: the caller removes it from an accepted route with
///   [`clear_unicast_link_local_companions`], so it cannot reach another
///   member.
/// - On a link-local session a companion could still be used and is
///   unverifiable, so the pair is rejected.
/// - A link-local primary is an identity only together with an interface
///   scope; without a scoped link-local session it fails closed regardless
///   of value.
///
/// Communities are invisible here by construction: a BLACKHOLE tag
/// cannot bypass the ownership gate (ADR-0107 §5).
fn strict_peer_next_hop_violation(
    session_addr: IpAddr,
    session_is_scoped_link_local: bool,
    next_hop: IpAddr,
    link_local_companion: Option<std::net::Ipv6Addr>,
) -> Option<NextHopOwnershipBlockReason> {
    if link_local_companion.is_some()
        && matches!(session_addr, IpAddr::V6(v6) if is_ipv6_link_local(&v6))
    {
        return Some(NextHopOwnershipBlockReason::UnverifiedLinkLocalCompanion);
    }
    if let IpAddr::V6(v6) = next_hop
        && is_ipv6_link_local(&v6)
        && !session_is_scoped_link_local
    {
        return Some(NextHopOwnershipBlockReason::UnscopedLinkLocal);
    }
    (next_hop != session_addr).then_some(NextHopOwnershipBlockReason::ForeignNextHop)
}
/// Drop the link-local companions of an UPDATE that passed the strict-peer
/// check. The check proves only the primary next hop, so nothing after it may
/// store, compare, retain or export the companion.
fn clear_unicast_link_local_companions(attributes: &mut [PathAttribute]) {
    for attr in attributes {
        if let PathAttribute::MpReachNlri(mp) = attr
            && mp.safi == Safi::Unicast
        {
            mp.link_local_next_hop = None;
        }
    }
}
/// Hex rendering of the ENTIRE malformed UPDATE for the RFC 7606 §6
/// debug dump. Never truncated: the message came off the wire, so its
/// size is protocol-bounded (4096 bytes, or 65535 with Extended
/// Messages). Re-encodes the decoded sections — a byte-for-byte
/// reconstruction, since the header is fixed-form and the sections are
/// verbatim copies of the received body.
pub(crate) fn full_update_hex(update: &rustbgpd_wire::UpdateMessage) -> String {
    use std::fmt::Write as _;
    let mut wire = bytes::BytesMut::with_capacity(update.encoded_len());
    // A received message always fits the Extended-Messages bound, so
    // this cannot fail; an empty dump beats a panic on an error path.
    if update.encode_with_limit(&mut wire, u16::MAX).is_err() {
        return String::new();
    }
    let mut out = String::with_capacity(wire.len() * 2);
    for byte in &wire {
        let _ = write!(out, "{byte:02x}");
    }
    out
}
/// Canonical family label for log fields, from the shared configuration
/// vocabulary; an AFI/SAFI pair outside it falls back to its Debug form.
fn log_family_label(afi: Afi, safi: Safi) -> String {
    rustbgpd_wire::family_label(afi, safi)
        .map_or_else(|| format!("{afi:?}_{safi:?}").to_lowercase(), str::to_owned)
}
fn with_path_id(path_id: u32, rendered: String) -> String {
    if path_id == 0 {
        rendered
    } else {
        format!("{rendered} path-id {path_id}")
    }
}
/// Every announced NLRI one `MP_REACH_NLRI` carries, rendered for logs in
/// the order [`mp_reach_announced_count`] counts them.
fn mp_reach_rendered(mp: &rustbgpd_wire::MpReachNlri) -> impl Iterator<Item = String> + '_ {
    mp.announced
        .iter()
        .map(|e| with_path_id(e.path_id, e.prefix.to_string()))
        .chain(mp.flowspec_announced.iter().map(ToString::to_string))
        .chain(mp.evpn_announced.iter().map(|r| format!("{r:?}")))
        .chain(mp.bgpls_announced.iter().map(|r| format!("{r:?}")))
        .chain(
            mp.vpn_announced
                .iter()
                .map(|e| with_path_id(e.path_id, format!("{:?}", e.nlri))),
        )
        .chain(
            mp.labeled_announced
                .iter()
                .map(|e| with_path_id(e.path_id, format!("{:?}", e.nlri))),
        )
        .chain(mp.rtc_announced.iter().map(ToString::to_string))
        .chain(mp.vpn_flowspec_announced.iter().map(ToString::to_string))
}
/// Announcements rendered into the treat-as-withdraw warning; the
/// per-family counts and the RFC 7606 §6 debug dump cover the rest.
pub(crate) const TREAT_AS_WITHDRAW_PREFIX_SAMPLE: usize = 8;
/// Operator-facing fields of the treat-as-withdraw warning: what the
/// malformed UPDATE announced, per family, and with which next hops.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct TreatAsWithdrawSummary {
    /// Announced NLRI across the IPv4 body and every `MP_REACH_NLRI`.
    pub(crate) announced: usize,
    /// Nonzero per-family announced counts, e.g. `ipv6_unicast=1`.
    pub(crate) families: String,
    /// Next hops of the announcing sections, or `none`.
    pub(crate) next_hop: String,
    /// `MP_REACH_NLRI` link-local companion next hop, when carried.
    pub(crate) link_local_next_hop: Option<std::net::Ipv6Addr>,
    /// The first [`TREAT_AS_WITHDRAW_PREFIX_SAMPLE`] announcements.
    pub(crate) prefixes: Vec<String>,
}
/// WARNs a malformed UPDATE raises before its final action is known. They
/// log with its summary, under that action's gate.
#[derive(Default)]
struct DeferredMalformedWarns {
    /// Unicast announcements a malformed OTC attribute rejected.
    otc_rejected: usize,
    /// The validator's finding: attribute type, subcode and disposition.
    validation: Option<(u8, u8, ErrorDisposition)>,
}

/// Summarize the announcements a treat-as-withdraw UPDATE carried.
pub(crate) fn treat_as_withdraw_summary(parsed: &ParsedUpdate) -> TreatAsWithdrawSummary {
    // Per-family counts in first-seen order; the IPv4 body and an IPv4
    // unicast MP_REACH_NLRI share one label.
    let mut families: Vec<(String, usize)> = Vec::new();
    let mut add_family = |label: String, count: usize| {
        if let Some((_, total)) = families.iter_mut().find(|(seen, _)| *seen == label) {
            *total += count;
        } else {
            families.push((label, count));
        }
    };
    let mut next_hops: Vec<String> = Vec::new();
    let mut link_local_next_hop = None;
    let mut prefixes: Vec<String> = parsed
        .announced
        .iter()
        .take(TREAT_AS_WITHDRAW_PREFIX_SAMPLE)
        .map(|e| with_path_id(e.path_id, e.prefix.to_string()))
        .collect();
    let mut announced = parsed.announced.len();
    if announced > 0 {
        add_family(log_family_label(Afi::Ipv4, Safi::Unicast), announced);
        if let Some(next_hop) = parsed.attributes.iter().find_map(|a| match a {
            PathAttribute::NextHop(next_hop) => Some(next_hop.to_string()),
            _ => None,
        }) {
            next_hops.push(next_hop);
        }
    }
    for attr in &parsed.attributes {
        let PathAttribute::MpReachNlri(mp) = attr else {
            continue;
        };
        let count = mp_reach_announced_count(mp);
        if count == 0 {
            continue;
        }
        announced += count;
        add_family(log_family_label(mp.afi, mp.safi), count);
        // FlowSpec carries no next hop (NH-Len 0).
        if !matches!(mp.safi, Safi::FlowSpec | Safi::FlowSpecVpn) {
            next_hops.push(mp.next_hop.to_string());
            link_local_next_hop = link_local_next_hop.or(mp.link_local_next_hop);
        }
        let room = TREAT_AS_WITHDRAW_PREFIX_SAMPLE.saturating_sub(prefixes.len());
        prefixes.extend(mp_reach_rendered(mp).take(room));
    }
    next_hops.dedup();
    TreatAsWithdrawSummary {
        announced,
        families: families
            .iter()
            .map(|(label, count)| format!("{label}={count}"))
            .collect::<Vec<_>>()
            .join(", "),
        next_hop: if next_hops.is_empty() {
            "none".to_owned()
        } else {
            next_hops.join(", ")
        },
        link_local_next_hop,
        prefixes,
    }
}
/// Enumerate every NLRI the revised parse recovered from a malformed
/// UPDATE — body IPv4 and each MP family, announcements and
/// withdrawals, with Add-Path path IDs where present — per the
/// RFC 7606 §6 guidance to list the NLRI involved. Renders only what
/// the parse already produced: an MP attribute that was itself
/// malformed is absent here and covered by the full-message hex.
pub(crate) fn involved_nlri(parsed: &ParsedUpdate) -> String {
    fn section(out: &mut String, label: &str, items: &[String]) {
        if items.is_empty() {
            return;
        }
        if !out.is_empty() {
            out.push_str("; ");
        }
        out.push_str(label);
        out.push_str("=[");
        out.push_str(&items.join(", "));
        out.push(']');
    }
    let mut out = String::new();
    section(
        &mut out,
        "ipv4_unicast_announced",
        &parsed
            .announced
            .iter()
            .map(|e| with_path_id(e.path_id, e.prefix.to_string()))
            .collect::<Vec<_>>(),
    );
    section(
        &mut out,
        "ipv4_unicast_withdrawn",
        &parsed
            .withdrawn
            .iter()
            .map(|e| with_path_id(e.path_id, e.prefix.to_string()))
            .collect::<Vec<_>>(),
    );
    for attr in &parsed.attributes {
        let (direction, afi, safi, items) = match attr {
            PathAttribute::MpReachNlri(mp) => (
                "announced",
                mp.afi,
                mp.safi,
                mp_reach_rendered(mp).collect::<Vec<_>>(),
            ),
            PathAttribute::MpUnreachNlri(mp) => (
                "withdrawn",
                mp.afi,
                mp.safi,
                mp.withdrawn
                    .iter()
                    .map(|e| with_path_id(e.path_id, e.prefix.to_string()))
                    .chain(mp.flowspec_withdrawn.iter().map(ToString::to_string))
                    .chain(mp.evpn_withdrawn.iter().map(|r| format!("{r:?}")))
                    .chain(mp.bgpls_withdrawn.iter().map(|r| format!("{r:?}")))
                    .chain(
                        mp.vpn_withdrawn
                            .iter()
                            .map(|e| with_path_id(e.path_id, format!("{:?}", e.nlri))),
                    )
                    .chain(
                        mp.labeled_withdrawn
                            .iter()
                            .map(|e| with_path_id(e.path_id, format!("{:?}", e.nlri))),
                    )
                    .chain(mp.rtc_withdrawn.iter().map(ToString::to_string))
                    .chain(mp.vpn_flowspec_withdrawn.iter().map(ToString::to_string))
                    .collect::<Vec<_>>(),
            ),
            _ => continue,
        };
        let family = log_family_label(afi, safi);
        section(&mut out, &format!("{family}_{direction}"), &items);
    }
    if out.is_empty() {
        out.push_str("none");
    }
    out
}
/// Policy-context fields extracted from a route's path attributes in a
/// single pass over the attribute vector. This replaces what used to be
/// eight independent `find_map` / `iter` scans of the same vector on the
/// inbound UPDATE hot path.
///
/// Each field keeps first-match-wins semantics, mirroring the previous
/// `find_map` short-circuit (BGP permits at most one of each well-known
/// attribute; a duplicate is ignored rather than overwriting an earlier
/// occurrence). The four `AS_PATH`-derived surfaces (`as_path`,
/// `as_path_str`, `as_path_len`, `origin_asn`) all come from the same
/// first `AS_PATH` attribute.
/// `pub(super)` (not private): the explain command handler in
/// `super::commands` reuses this exact extraction to rebuild the
/// evaluation-time `RouteContext` from a cached decision's pre-policy
/// attributes — sharing the extractor (instead of duplicating it) is
/// what guarantees the re-derived statement trace sees the same
/// context fields the live evaluation saw. Visibility-only change;
/// the hot path is untouched.
pub(super) struct PolicyAttrSummary<'a> {
    pub(super) extended_communities: &'a [rustbgpd_wire::ExtendedCommunity],
    pub(super) communities: &'a [u32],
    pub(super) large_communities: &'a [rustbgpd_wire::LargeCommunity],
    as_path: Option<&'a AsPath>,
    pub(super) as_path_str: String,
    pub(super) as_path_len: usize,
    origin_asn: Option<u32>,
    pub(super) local_pref: Option<u32>,
    pub(super) med: Option<u32>,
}
impl<'a> PolicyAttrSummary<'a> {
    /// `needs_as_path_string` gates the `as_path_str` build (String +
    /// per-ASN `to_string` + join): callers pass the session's cached
    /// `import_needs_as_path_string` so an import chain with no
    /// `AS_PATH` regex terms (or no chain at all) never pays for it —
    /// the same `requires_as_path_string` gate the export-side RIB
    /// distribution modules apply. When `false`, `as_path_str` is
    /// empty; `as_path_len` / `origin_asn` are still extracted (cheap,
    /// and RPKI/ASPA need them regardless of policy).
    pub(super) fn from_route_attrs(attrs: &'a [PathAttribute], needs_as_path_string: bool) -> Self {
        let mut extended_communities: Option<&'a [rustbgpd_wire::ExtendedCommunity]> = None;
        let mut communities: Option<&'a [u32]> = None;
        let mut large_communities: Option<&'a [rustbgpd_wire::LargeCommunity]> = None;
        let mut as_path: Option<&'a AsPath> = None;
        let mut local_pref: Option<u32> = None;
        let mut med: Option<u32> = None;
        // First-match-wins guards preserve the prior `find_map` behavior:
        // once a field is set, a later attribute of the same type fails
        // its guard and falls through to `_` rather than overwriting it.
        // Tracking the slices as `Option<&[T]>` keeps presence
        // unambiguous — a duplicate *empty* community must not blank out
        // an earlier populated one (an `is_empty()` sentinel would).
        for attr in attrs {
            if extended_communities.is_none()
                && let Some(values) = attr.extended_communities()
            {
                extended_communities = Some(values);
                continue;
            }
            if communities.is_none()
                && let Some(values) = attr.communities()
            {
                communities = Some(values);
                continue;
            }
            if large_communities.is_none()
                && let Some(values) = attr.large_communities()
            {
                large_communities = Some(values);
                continue;
            }
            match attr {
                PathAttribute::AsPath(p) if as_path.is_none() => as_path = Some(p),
                PathAttribute::LocalPref(v) if local_pref.is_none() => local_pref = Some(*v),
                PathAttribute::Med(v) if med.is_none() => med = Some(*v),
                _ => {}
            }
        }
        Self {
            extended_communities: extended_communities.unwrap_or_default(),
            communities: communities.unwrap_or_default(),
            large_communities: large_communities.unwrap_or_default(),
            as_path,
            as_path_str: if needs_as_path_string {
                as_path.map(AsPath::to_aspath_string).unwrap_or_default()
            } else {
                String::new()
            },
            as_path_len: as_path.map_or(0, AsPath::len),
            origin_asn: as_path.and_then(AsPath::origin_asn),
            local_pref,
            med,
        }
    }
    fn to_cached_context(
        &self,
        chain: Option<&rustbgpd_policy::PolicyChain>,
    ) -> CachedPolicyContext {
        CachedPolicyContext {
            // Capture before evaluation. A swap during this UPDATE may
            // conservatively suppress a later trace, never misattribute it.
            dataset_generations: dataset_generations(chain).collect(),
            extended_communities: self.extended_communities.to_vec(),
            communities: self.communities.to_vec(),
            large_communities: self.large_communities.to_vec(),
            as_path: self.as_path.cloned(),
            as_path_len: self.as_path_len,
            origin_asn: self.origin_asn,
            local_pref: self.local_pref,
            med: self.med,
        }
    }
}

pub(super) fn dataset_generations(
    chain: Option<&rustbgpd_policy::PolicyChain>,
) -> impl Iterator<Item = u64> + '_ {
    chain
        .into_iter()
        .flat_map(|chain| chain.compiled().referenced_datasets())
        .map(|slot| slot.handle.pin().generation)
}

/// RFC 7606 §7.9/§7.10: a well-formed `ORIGINATOR_ID` or `CLUSTER_LIST`
/// received from an external neighbor is discarded. The decoder has already
/// removed the length and Partial-only error cases (attribute discard); a wrong
/// Optional/Transitive flag class is treat-as-withdraw (§3 (c)) and never
/// reaches this filter.
fn external_neighbor_discard(is_ebgp: bool, type_code: u8) -> bool {
    use rustbgpd_wire::constants::attr_type::{CLUSTER_LIST, ORIGINATOR_ID};
    is_ebgp && matches!(type_code, ORIGINATOR_ID | CLUSTER_LIST)
}

pub(super) fn is_origin_validation_state(community: rustbgpd_wire::ExtendedCommunity) -> bool {
    community.as_u64() >> 48 == 0x4300
}

fn strip_origin_validation_state(attr: PathAttribute) -> Option<PathAttribute> {
    match attr {
        PathAttribute::ExtendedCommunities(mut values) => {
            values.retain(|community| !is_origin_validation_state(*community));
            (!values.is_empty()).then_some(PathAttribute::ExtendedCommunities(values))
        }
        PathAttribute::ExtendedCommunitiesPartial(mut values) => {
            values.retain(|community| !is_origin_validation_state(*community));
            (!values.is_empty()).then_some(PathAttribute::ExtendedCommunitiesPartial(values))
        }
        attr => Some(attr),
    }
}

/// RFC 8097 §2: of the Origin Validation State communities keep one, with
/// the greatest defined state, and discard undefined states (above 2). An
/// attribute emptied by this is removed. Returns the greatest undefined
/// state discarded. Works in place and allocates nothing.
fn normalize_origin_validation_state(attributes: &mut Vec<PathAttribute>) -> Option<u8> {
    // §2: the Reserved octets are ignored.
    let state = |community: &rustbgpd_wire::ExtendedCommunity| {
        is_origin_validation_state(*community).then(|| community.as_u64().to_be_bytes()[7])
    };
    let mut undefined = None;
    attributes.retain_mut(|attr| {
        let Some(values) = attr.extended_communities_mut() else {
            return true;
        };
        let Some(greatest) = values.iter().filter_map(state).max() else {
            return true;
        };
        undefined = undefined.max((greatest > 2).then_some(greatest));
        let mut keep = values.iter().filter_map(state).filter(|s| *s <= 2).max();
        values.retain(|community| {
            state(community).is_none_or(|state| keep.take_if(|keep| *keep == state).is_some())
        });
        !values.is_empty()
    });
    undefined
}
#[cfg(test)]
thread_local! {
    static ROUTE_ATTR_BUNDLE_CONSTRUCTIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(super) fn reset_route_attr_bundle_constructions() {
    ROUTE_ATTR_BUNDLE_CONSTRUCTIONS.with(|count| count.set(0));
}

#[cfg(test)]
pub(super) fn route_attr_bundle_constructions() -> usize {
    ROUTE_ATTR_BUNDLE_CONSTRUCTIONS.with(std::cell::Cell::get)
}

#[cfg(test)]
fn record_route_attr_bundle_construction() {
    ROUTE_ATTR_BUNDLE_CONSTRUCTIONS.with(|count| count.set(count.get() + 1));
}

/// The canonical per-family attribute sets for one inbound UPDATE, each
/// behind an `Arc` so the accepted-route loops can SHARE them instead of
/// deep-cloning the attribute vector per NLRI.
///
/// Three variants, built lazily on first use from the (MP-filtered)
/// `route_attrs`:
/// - `unicast` — body IPv4: keeps the body `NEXT_HOP`, carries the OTC
///   attribute when ingress policy adds one;
/// - `mp` — `FlowSpec` / EVPN: body `NEXT_HOP` stripped (IPv4-specific; it
///   must not contaminate non-IPv4 routes in mixed UPDATEs), no OTC;
/// - `mp_unicast` — MP unicast (e.g. IPv6): `NEXT_HOP` stripped, OTC kept.
///
/// Exported only so the (off-by-default) `bench-internals` feature can
/// exercise the type; the enclosing `session` module is `pub(crate)`, so
/// nothing here is reachable in a normal build.
pub struct RouteAttrBundle<'a> {
    base: &'a [PathAttribute],
    otc_add: Option<u32>,
    build: fn(Vec<PathAttribute>) -> Arc<AttrSet>,
    unicast: Option<Arc<AttrSet>>,
    mp: Option<Arc<AttrSet>>,
    mp_unicast: Option<Arc<AttrSet>>,
}
impl<'a> RouteAttrBundle<'a> {
    /// Prepare a lazy bundle over the MP-filtered base attributes.
    /// `otc_add` is `Some(asn)` when ingress OTC handling appends an
    /// `ONLY_TO_CUSTOMER` attribute (unicast families only).
    ///
    /// Borrows `base` (it stays alive for the policy-summary borrows in
    /// `process_update`) and builds each variant only when first requested.
    #[must_use]
    pub fn new(base: &'a [PathAttribute], otc_add: Option<u32>) -> Self {
        Self {
            base,
            otc_add,
            build: AttrSet::new,
            unicast: None,
            mp: None,
            mp_unicast: None,
        }
    }

    /// The attributes came from a route-server client.
    #[must_use]
    pub fn received_from_route_server_client(mut self) -> Self {
        self.build = AttrSet::from_route_server_client;
        self
    }

    /// Return the IPv4 body-unicast attribute set (`NEXT_HOP` + optional OTC).
    #[must_use]
    pub fn unicast(&mut self) -> &Arc<AttrSet> {
        self.unicast.get_or_insert_with(|| {
            let mut unicast =
                Vec::with_capacity(self.base.len() + usize::from(self.otc_add.is_some()));
            unicast.extend_from_slice(self.base);
            if let Some(asn) = self.otc_add {
                unicast.push(PathAttribute::OnlyToCustomer(asn));
            }
            #[cfg(test)]
            record_route_attr_bundle_construction();
            (self.build)(unicast)
        })
    }

    /// Return the non-unicast MP attribute set (`NEXT_HOP` stripped, no OTC).
    #[must_use]
    pub fn mp(&mut self) -> &Arc<AttrSet> {
        self.mp.get_or_insert_with(|| {
            let mp: Vec<PathAttribute> = self
                .base
                .iter()
                .filter(|a| !matches!(a, PathAttribute::NextHop(_)))
                .cloned()
                .collect();
            #[cfg(test)]
            record_route_attr_bundle_construction();
            (self.build)(mp)
        })
    }

    /// Return the MP unicast attribute set (`NEXT_HOP` stripped + optional OTC).
    #[must_use]
    pub fn mp_unicast(&mut self) -> &Arc<AttrSet> {
        self.mp_unicast.get_or_insert_with(|| {
            let mut mp_unicast =
                Vec::with_capacity(self.base.len() + usize::from(self.otc_add.is_some()));
            mp_unicast.extend(
                self.base
                    .iter()
                    .filter(|a| !matches!(a, PathAttribute::NextHop(_)))
                    .cloned(),
            );
            if let Some(asn) = self.otc_add {
                mp_unicast.push(PathAttribute::OnlyToCustomer(asn));
            }
            #[cfg(test)]
            record_route_attr_bundle_construction();
            (self.build)(mp_unicast)
        })
    }
}
/// Produce the stored attribute set for one accepted route, sharing the
/// canonical `Arc` when policy made no modifications (the common case)
/// and deep-cloning + applying only when it did. Mirrors the outbound
/// distribution `CoW` pattern (`crates/rib/src/manager/distribution.rs`).
///
/// When `mods` is empty, `apply_modifications` is skipped entirely — its
/// next-hop action derives solely from `mods.set_next_hop`, so the result
/// is `None`, which `resolve_import_nexthop` already handles.
// Tiny hot-path wrapper called once per accepted NLRI — inline it so the
// no-mods fast path is a branch + `Arc` bump with no call overhead (and so
// the cross-crate microbench measures it faithfully).
#[inline]
#[must_use]
pub fn materialize_attrs(
    canonical: &Arc<AttrSet>,
    mods: &RouteModifications,
) -> (Arc<AttrSet>, Option<NextHopAction>) {
    if mods.is_empty() {
        (Arc::clone(canonical), None)
    } else {
        let mut owned = Arc::clone(canonical);
        let nh = AttrSet::apply_import_modifications(&mut owned, mods);
        (owned, nh)
    }
}
/// Distinct modified attribute sets one UPDATE may memoize. The shipped
/// RPKI-preference chain produces at most two; a chain that yields more
/// distinct modifications per UPDATE computes each further outcome per
/// route and shares equal results through a per-UPDATE intern table.
const IMPORT_ATTR_MEMO_SLOTS: usize = 8;

/// Per-UPDATE memo for [`materialize_attrs`]: every accepted NLRI of one
/// UPDATE shares one canonical attribute `Arc` per variant, and
/// `apply_modifications` is pure in `(canonical, modifications)`, so routes
/// with equal modifications can share one modified `Arc` instead of each
/// deep-cloning. Keys on canonical `Arc` identity plus modification
/// equality; entries pin the canonical `Arc` so the identity stays unique.
#[derive(Default)]
pub struct ImportAttrMemo {
    entries: Vec<ImportAttrMemoEntry>,
    received_as_path: Option<Arc<Option<rustbgpd_wire::AsPath>>>,
    /// [`Self::align_next_hop`] results, bounded like `entries`: source set,
    /// resolved next hop, aligned set. Entries pin the source `Arc`.
    aligned: Vec<(Arc<AttrSet>, IpAddr, Arc<AttrSet>)>,
    /// Content-keyed sharing for outcomes past the fixed slots, so one
    /// UPDATE retains one set per distinct outcome however many routes carry
    /// it. Created on the first overflow.
    overflow: Option<rustbgpd_rib::AttrInternTable>,
}

/// Canonical source, modifications, and the resulting attributes and
/// next-hop action.
type ImportAttrMemoEntry = (
    Arc<AttrSet>,
    RouteModifications,
    Arc<AttrSet>,
    Option<NextHopAction>,
);

impl ImportAttrMemo {
    /// Preserve validation provenance only when import actually changes `AS_PATH`.
    /// All changed body/MP unicast NLRI share one original path per UPDATE;
    /// attribute interning and outbound equality remain about wire attributes.
    fn received_path_override(
        &mut self,
        received: Option<&rustbgpd_wire::AsPath>,
        modified: &AttrSet,
        mods: &RouteModifications,
        inbound_local_asn_prepended: bool,
    ) -> Option<Arc<Option<rustbgpd_wire::AsPath>>> {
        // Policy prepend and `local_asn_mode = "prepend-both"` are the only
        // inbound transforms that can change `AS_PATH` before RIB storage.
        if mods.as_path_prepend.is_empty() && !inbound_local_asn_prepended {
            return None;
        }
        let stored = modified.iter().find_map(|attr| match attr {
            PathAttribute::AsPath(path) => Some(path),
            _ => None,
        });
        if stored == received {
            return None;
        }
        Some(Arc::clone(
            self.received_as_path
                .get_or_insert_with(|| Arc::new(received.cloned())),
        ))
    }

    /// Make a body IPv4 route's stored `NEXT_HOP` agree with its resolved
    /// next hop. Import policy writes a specific IPv4 next hop into the
    /// attribute itself, but `next-hop self` and an IPv6 next hop are only
    /// resolved by the session; passthrough exports (iBGP, route-server
    /// clients) send the stored attribute, so it must not keep the received
    /// address. An IPv6 next hop drops the attribute, as MP storage does.
    /// NLRI of one UPDATE with the same import outcome share the aligned set.
    fn align_next_hop(&mut self, attrs: Arc<AttrSet>, next_hop: IpAddr) -> Arc<AttrSet> {
        let stale = attrs
            .iter()
            .any(|attr| matches!(attr, PathAttribute::NextHop(stored) if IpAddr::V4(*stored) != next_hop));
        if !stale {
            return attrs;
        }
        if let Some((_, _, aligned)) = self.aligned.iter().find(|(source, aligned_for, _)| {
            Arc::ptr_eq(source, &attrs) && *aligned_for == next_hop
        }) {
            return Arc::clone(aligned);
        }
        let mut aligned = Arc::clone(&attrs);
        AttrSet::edit(&mut aligned, |owned| match next_hop {
            IpAddr::V4(next_hop) => {
                for attr in owned {
                    if let PathAttribute::NextHop(stored) = attr {
                        *stored = next_hop;
                    }
                }
            }
            IpAddr::V6(_) => owned.retain(|attr| !matches!(attr, PathAttribute::NextHop(_))),
        });
        if self.aligned.len() < IMPORT_ATTR_MEMO_SLOTS {
            self.aligned.push((attrs, next_hop, Arc::clone(&aligned)));
        } else {
            self.share_overflow(&mut aligned);
        }
        aligned
    }

    /// Share `attrs` with an equal overflow outcome of this UPDATE.
    fn share_overflow(&mut self, attrs: &mut Arc<AttrSet>) {
        self.overflow
            .get_or_insert_with(rustbgpd_rib::AttrInternTable::new)
            .intern(attrs);
    }

    /// [`materialize_attrs`], sharing the result across equal modifications
    /// of the same canonical variant.
    pub fn materialize(
        &mut self,
        canonical: &Arc<AttrSet>,
        mods: &RouteModifications,
    ) -> (Arc<AttrSet>, Option<NextHopAction>) {
        if mods.is_empty() {
            return (Arc::clone(canonical), None);
        }
        if let Some((_, _, attrs, nh)) = self.entries.iter().find(|(source, memo_mods, _, _)| {
            Arc::ptr_eq(source, canonical) && memo_mods.same_as(mods)
        }) {
            return (Arc::clone(attrs), nh.clone());
        }
        let (mut attrs, nh) = materialize_attrs(canonical, mods);
        if self.entries.len() < IMPORT_ATTR_MEMO_SLOTS {
            self.entries.push((
                Arc::clone(canonical),
                mods.clone(),
                Arc::clone(&attrs),
                nh.clone(),
            ));
        } else {
            self.share_overflow(&mut attrs);
        }
        (attrs, nh)
    }
}

impl PeerSession {
    /// The complete frame failed before `parse_revised` could see it.
    pub(super) fn record_update_length_reset(&self, error: &rustbgpd_wire::DecodeError) {
        record_malformed_update(
            &self.metrics,
            &self.peer_label,
            &[(None, malformed_decode_reason(error))],
            MalformedUpdateDisposition::SessionReset,
        );
    }

    fn record_recoverable_nlri_discards(
        &mut self,
        evpn_discarded: rustbgpd_wire::EvpnNlriDiscardObservations,
        bgpls_discarded: u32,
    ) {
        for (route_type, discarded) in evpn_discarded {
            self.record_evpn_discard(route_type, discarded);
        }
        if bgpls_discarded > 0 {
            debug!(
                peer = %self.peer_label,
                family = "bgp_ls",
                discarded = bgpls_discarded,
                "discarded malformed BGP-LS NLRIs with noncanonical descriptors"
            );
            self.metrics
                .record_bgpls_nlri_discarded(&self.peer_label, u64::from(bgpls_discarded));
        }
    }

    /// Keep every discard observable without warning on every UPDATE.
    pub(super) fn record_evpn_discard(&mut self, route_type: u8, discarded: u32) {
        self.metrics.record_evpn_nlri_discarded_by_type(
            &self.peer_label,
            route_type,
            u64::from(discarded),
        );
        let warned = &mut self.evpn_discard_warned[usize::from(route_type)];
        if !*warned {
            *warned = true;
            warn!(
                peer = %self.peer_label,
                family = "evpn",
                route_type,
                discarded,
                "discarded unrecognized or unsupported EVPN NLRIs; further discards counted in bgp_evpn_nlri_discarded_by_type_total"
            );
        }
        debug!(
            peer = %self.peer_label,
            family = "evpn",
            route_type,
            discarded,
            "discarded unrecognized or unsupported EVPN NLRIs"
        );
    }

    /// Count each warning class separately without gating its metrics.
    pub(super) fn inbound_warning_due(&mut self, class: InboundWarningClass) -> (bool, u64) {
        let count = &mut self.inbound_warning_updates[class as usize];
        *count = count.saturating_add(1);
        (count.is_power_of_two(), *count)
    }

    /// Whether the line for this marker may be logged now, with the number
    /// suppressed since the last one. Metrics count every message.
    pub(super) fn marker_log_due(
        &mut self,
        afi: Afi,
        safi: Safi,
        marker: MarkerLog,
    ) -> Option<u64> {
        self.marker_logs
            .entry((afi, safi, marker))
            .or_default()
            .should_log()
    }

    /// Count a malformed UPDATE under its applied disposition and say
    /// whether its WARNs are due: the first and then power-of-two such
    /// UPDATEs per TCP connection. Attribute-discard and stronger actions
    /// count separately, so a stream of discards cannot push a withdrawal's
    /// WARN out. A peer can repeat a malformed UPDATE at will, so the UPDATE
    /// count must not set the WARN volume; metrics count every one. A
    /// session reset always logs: the reconnect bounds it.
    fn malformed_update_warn_due(&mut self, applied: ErrorDisposition) -> (bool, u64) {
        let class = if applied == ErrorDisposition::AttributeDiscard {
            InboundWarningClass::AttributeDiscard
        } else {
            InboundWarningClass::MalformedWithdrawal
        };
        let (warn, count) = self.inbound_warning_due(class);
        (applied == ErrorDisposition::SessionReset || warn, count)
    }

    /// Log a malformed UPDATE's deferred WARNs and its summary once its
    /// final action, `applied`, is known. Returns whether they were due and
    /// the UPDATE's count, for the action's own WARN.
    fn log_malformed_update(
        &mut self,
        applied: ErrorDisposition,
        deferred: &DeferredMalformedWarns,
        malformed: &[rustbgpd_wire::MalformedAttribute],
        coalesced_duplicates: u32,
    ) -> (bool, u64) {
        let (warn, malformed_updates) = self.malformed_update_warn_due(applied);
        if warn {
            if deferred.otc_rejected != 0 {
                warn!(
                    peer = %self.peer_label,
                    reason = OtcBlockReason::MalformedLength.as_str(),
                    rejected = deferred.otc_rejected,
                    malformed_updates,
                    "OTC rule rejected unicast announcements"
                );
            }
            if let Some((type_code, subcode, disposition)) = deferred.validation {
                warn!(
                    peer = %self.peer_label,
                    attr_type = type_code,
                    subcode,
                    disposition = disposition.as_str(),
                    max_as_path_length = self.config.max_as_path_length,
                    malformed_updates,
                    "UPDATE validation error"
                );
            }
        }
        self.log_malformed_attributes(
            malformed,
            coalesced_duplicates,
            applied.as_str(),
            warn,
            malformed_updates,
        );
        (warn, malformed_updates)
    }

    /// One WARN per malformed UPDATE when `warn` is due; DEBUG keeps every
    /// record. One UPDATE can carry hundreds of malformed records, so they
    /// share that WARN. `bgp_update_malformed_total` counts every UPDATE.
    ///
    /// Called once the UPDATE's final action is known: `applied` is that
    /// action, which validation, ASPA, or the RFC 7606 §5.2 escalation may
    /// have made stronger than the decoder's own `decoder_disposition`.
    fn log_malformed_attributes(
        &self,
        malformed: &[rustbgpd_wire::MalformedAttribute],
        coalesced_duplicates: u32,
        applied: &'static str,
        warn: bool,
        malformed_updates: u64,
    ) {
        let Some(decoder_disposition) = malformed.iter().map(|m| m.disposition).max() else {
            return;
        };
        // Name the decoder cause behind the strongest decoder disposition,
        // e.g. the AS_SET behind a treat-as-withdraw rather than an earlier
        // discard.
        let Some(cause) = malformed
            .iter()
            .find(|m| m.disposition == decoder_disposition)
        else {
            return;
        };
        if warn {
            warn!(
                peer = %self.peer_label,
                malformed_updates,
                malformed_attributes = malformed.len(),
                coalesced_duplicates,
                disposition = applied,
                decoder_disposition = decoder_disposition.as_str(),
                attr_type = cause.type_code,
                error = %cause.error,
                "malformed path attributes (RFC 7606 revised error handling); disposition is the action applied to the UPDATE, the cause shown is the decoder's strongest, all causes at DEBUG"
            );
        }
        for m in malformed {
            debug!(
                peer = %self.peer_label,
                attr_type = m.type_code,
                disposition = m.disposition.as_str(),
                error = %m.error,
                "malformed path attribute (RFC 7606 revised error handling)"
            );
        }
    }

    /// Preserve the established OTC ingress diagnostic surfaces for a
    /// decision that rejects one or more unicast announcements.
    fn observe_otc_ingress_block(&mut self, parsed: &ParsedUpdate, reason: OtcBlockReason) {
        let rejected = self.record_otc_ingress_block(parsed, reason);
        if rejected == 0 {
            return;
        }
        let (warn, warning_updates) = self.inbound_warning_due(InboundWarningClass::OtcPolicy);
        if warn {
            warn!(
                peer = %self.peer_label,
                reason = reason.as_str(),
                rejected,
                warning_updates,
                "OTC rule rejected unicast announcements"
            );
        }
    }

    /// Count an OTC ingress block without logging it; returns the number of
    /// unicast announcements it rejected.
    fn record_otc_ingress_block(&mut self, parsed: &ParsedUpdate, reason: OtcBlockReason) -> usize {
        let rejected = self.eligible_unicast_announcement_iter(parsed).count();
        if rejected != 0 {
            self.record_otc_routes_blocked(reason, rejected as u64);
        }
        rejected
    }

    /// Whether `(Ipv4, Unicast)` was negotiated on this session (including
    /// implicit IPv4 unicast for a capability-less legacy peer).
    fn ipv4_unicast_negotiated(&self) -> bool {
        self.negotiated_families()
            .contains(&(Afi::Ipv4, Safi::Unicast))
    }

    /// Whether classic IPv4 body NLRI / withdrawals are eligible on this
    /// session: `(Ipv4, Unicast)` must be negotiated and RFC 8950 scoped
    /// link-local sessions must use `MP_REACH_NLRI` / `MP_UNREACH_NLRI`.
    fn ipv4_body_eligible(&self) -> bool {
        !self.is_scoped_link_local_peer() && self.ipv4_unicast_negotiated()
    }

    /// Iterate over the unicast announcement identities accepted from this
    /// UPDATE's wire surfaces before policy or safety checks.
    fn eligible_unicast_announcement_iter<'a>(
        &'a self,
        parsed: &'a ParsedUpdate,
    ) -> impl Iterator<Item = (Prefix, u32)> + 'a {
        let body_eligible = self.ipv4_body_eligible();
        let negotiated_families = self.negotiated_families();
        let body = parsed
            .announced
            .iter()
            .filter(move |_| body_eligible)
            .map(|entry| (Prefix::V4(entry.prefix), entry.path_id));
        let mp = parsed
            .attributes
            .iter()
            .filter_map(|attr| match attr {
                PathAttribute::MpReachNlri(mp) => Some(mp),
                _ => None,
            })
            .filter(move |mp| {
                let family = (mp.afi, mp.safi);
                mp.safi == Safi::Unicast
                    && matches!(mp.afi, Afi::Ipv4 | Afi::Ipv6)
                    && negotiated_families.contains(&family)
                    && !self.is_unnegotiated_ipv4_mp_ipv6_next_hop(mp)
            })
            .flat_map(|mp| {
                mp.announced
                    .iter()
                    .map(|entry| (entry.prefix, entry.path_id))
            });
        body.chain(mp)
    }

    /// Return unicast announcement identities that this session would accept
    /// from the UPDATE's wire surfaces before policy or safety checks.
    fn eligible_unicast_announcements(&self, parsed: &ParsedUpdate) -> Vec<(Prefix, u32)> {
        self.eligible_unicast_announcement_iter(parsed).collect()
    }

    /// ADR-0107 strict-peer pre-policy gate: return the first announced
    /// unicast wire form whose complete next-hop identity does not belong
    /// to this session, as `(reason, next_hop, link_local_companion)`.
    ///
    /// Only forms the import loops below would accept are inspected —
    /// the same gates as [`Self::eligible_unicast_announcements`]
    /// (negotiated family, IPv4-MP IPv6 next hop only with Extended Next
    /// Hop, no body NLRI on a
    /// scoped link-local session). For body announcements, validation
    /// already required the wire `NEXT_HOP` passed as `body_next_hop`.
    /// Runs before import policy can
    /// rewrite anything, so a policy rewrite can never launder an
    /// unauthorized wire value (ADR-0107 §3).
    fn next_hop_ownership_violation(
        &self,
        parsed: &ParsedUpdate,
        body_next_hop: IpAddr,
    ) -> Option<(
        NextHopOwnershipBlockReason,
        IpAddr,
        Option<std::net::Ipv6Addr>,
    )> {
        let scoped = self.is_scoped_link_local_peer();
        if !parsed.announced.is_empty()
            && self.ipv4_body_eligible()
            && let Some(reason) =
                strict_peer_next_hop_violation(self.peer_ip, scoped, body_next_hop, None)
        {
            return Some((reason, body_next_hop, None));
        }
        for attr in &parsed.attributes {
            let PathAttribute::MpReachNlri(mp) = attr else {
                continue;
            };
            let family = (mp.afi, mp.safi);
            if mp.announced.is_empty()
                || mp.safi != Safi::Unicast
                || !matches!(mp.afi, Afi::Ipv4 | Afi::Ipv6)
                || !self.negotiated_families().contains(&family)
                || self.is_unnegotiated_ipv4_mp_ipv6_next_hop(mp)
            {
                continue;
            }
            if let Some(reason) = strict_peer_next_hop_violation(
                self.peer_ip,
                scoped,
                mp.next_hop,
                mp.link_local_next_hop,
            ) {
                return Some((reason, mp.next_hop, mp.link_local_next_hop));
            }
        }
        None
    }

    /// LAN-472: retain one rejected unicast identity in the bounded
    /// per-session store. AFI derives from the prefix; SAFI is unicast —
    /// retention covers the unicast member-support surface only,
    /// matching the v1 `ExplainImportPolicy` scope.
    fn retain_rejected_route(&mut self, prefix: Prefix, path_id: u32, entry: RejectedRouteEntry) {
        let afi = match prefix {
            Prefix::V4(_) => Afi::Ipv4,
            Prefix::V6(_) => Afi::Ipv6,
        };
        let key = ImportDecisionKey {
            afi,
            safi: Safi::Unicast,
            prefix,
            path_id,
        };
        self.refresh_accounting_replay_retained(&key);
        let eviction = self.rejected_routes.insert(key, entry);
        if let Some(evictions_since_reset) = eviction {
            self.metrics
                .record_rejected_route_eviction(&self.peer_label);
            if should_warn_rejected_route_eviction(evictions_since_reset) {
                warn!(
                    peer = %self.peer_label,
                    evictions_since_reset,
                    capacity = self.rejected_routes.capacity(),
                    "rejected-route retention evicted an older entry"
                );
            }
        }
    }

    /// Build a retention entry for a pre-policy gate rejection from the
    /// parsed UPDATE's attributes (LAN-472). Called only after a reject
    /// actually occurred, so the AS-path string build and community
    /// clones cost nothing on the clean hot path. Validation states are
    /// left at their defaults: the gate fired before (and independently
    /// of) RPKI/ASPA evaluation.
    fn gate_reject_entry(
        parsed: &ParsedUpdate,
        reason: ImportRejectReason,
        detail: Option<&str>,
        next_hop: Option<IpAddr>,
    ) -> RejectedRouteEntry {
        let mut as_path = String::new();
        let mut communities: Vec<u32> = Vec::new();
        let mut large_communities: Vec<rustbgpd_wire::LargeCommunity> = Vec::new();
        for attr in &parsed.attributes {
            if communities.is_empty()
                && let Some(values) = attr.communities()
            {
                communities.extend_from_slice(values);
                continue;
            }
            if large_communities.is_empty()
                && let Some(values) = attr.large_communities()
            {
                large_communities.extend_from_slice(values);
                continue;
            }
            match attr {
                PathAttribute::AsPath(p) if as_path.is_empty() => {
                    as_path = p.to_aspath_string();
                }
                _ => {}
            }
        }
        let mut entry = RejectedRouteEntry {
            reason,
            detail: detail.map(str::to_owned),
            next_hop,
            as_path,
            communities,
            communities_dropped: 0,
            large_communities,
            large_communities_dropped: 0,
            rpki: None,
            aspa: None,
            aspa_invalid_hop: None,
            rejected_at: SystemTime::now(),
        };
        // Bound before the caller clones it across every rejected
        // identity, so the clones are ≤ the per-entry budget too.
        entry.enforce_bounds();
        entry
    }

    /// Build the bounded prototype shared by one UPDATE's retained rejects.
    #[allow(clippy::unused_self, reason = "test-only build counter uses self")]
    fn build_rejected_route_prototype(
        &self,
        (as_path, communities, large_communities): (
            Option<&AsPath>,
            &[u32],
            &[rustbgpd_wire::LargeCommunity],
        ),
    ) -> RejectedRouteEntry {
        #[cfg(test)]
        self.rejected_route_prototype_builds
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut prototype = RejectedRouteEntry {
            reason: ImportRejectReason::PolicyReject,
            detail: None,
            next_hop: None,
            as_path: as_path.map(AsPath::to_aspath_string).unwrap_or_default(),
            communities: communities.to_vec(),
            communities_dropped: 0,
            large_communities: large_communities.to_vec(),
            large_communities_dropped: 0,
            rpki: None,
            aspa: None,
            aspa_invalid_hop: None,
            rejected_at: SystemTime::now(),
        };
        prototype.enforce_bounds();
        prototype
    }

    /// Deliver a `RoutesReceived` batch to the RIB manager: hold, never
    /// drop (ADR-0078). A batch that finds the channel full is held by
    /// [`Self::send_to_rib`] and counted; the session then stops reading
    /// its socket until the run loop has delivered it, so the kernel
    /// receive window paces the sender. Outbound, timers and terminal
    /// commands stay serviced meanwhile.
    ///
    /// `Err` means the RIB actor is unavailable — the caller should
    /// abandon the rest of its turn.
    pub(super) fn deliver_routes_to_rib(&mut self, update: RibUpdate) -> Result<(), ()> {
        // An oversized batch takes the fleet bound in chunks, each charged
        // its own rows and waiting its own turn, in session order behind the
        // chunks before it. Once one waits, the rest are held behind it, so
        // nothing later from this session passes them. Every chunk of a
        // message that actually splits is marked, so the RIB distributes
        // admitted chunks in shared passes; a message returned whole (one
        // oversized prefix group, or a family that is never split) is not.
        match self.fleet_ingest.chunk_rows() {
            Some(chunk_rows) if update.route_rows().is_some_and(|rows| rows > chunk_rows) => {
                let chunks = update.into_row_chunks(chunk_rows);
                let split = chunks.len() > 1;
                for chunk in chunks {
                    self.deliver_route_message(chunk, split)?;
                }
                Ok(())
            }
            _ => self.deliver_route_message(update, false),
        }
    }

    /// Charge one route message to the session's budget and send it;
    /// `split_chunk` marks a chunk of a split UPDATE.
    fn deliver_route_message(&mut self, update: RibUpdate, split_chunk: bool) -> Result<(), ()> {
        // Every route-bearing message of every family, and every ORF update,
        // passes here, so none goes around the ingest budget.
        let update = match &self.ingest_budget {
            Some(budget) => {
                let mut update = update.metered(budget);
                if let RibUpdate::SessionRoutes { permit, .. } = &mut update
                    && split_chunk
                {
                    permit.set_split_chunk();
                }
                // The one place the gate closes: where the budget is charged.
                self.ingest_gate_closed |= budget.gate_closed(false);
                update
            }
            None => update,
        };
        let parked = !self.rib_backlog.is_empty();
        let delivered = self.send_to_rib(update);
        if !parked && !self.rib_backlog.is_empty() {
            let cause = if self.fleet_acquire.is_some() {
                rustbgpd_telemetry::reason_labels::InboundRibBackpressureCause::FleetBudget
            } else {
                rustbgpd_telemetry::reason_labels::InboundRibBackpressureCause::ChannelFull
            };
            self.metrics
                .record_inbound_rib_backpressure(&self.peer_label, cause);
        }
        delivered
    }

    /// Hand one message to the RIB manager in session order, without
    /// waiting. When the channel is full, or messages are already held, it
    /// joins `rib_backlog`; the run loop delivers the backlog in order and
    /// meanwhile reads no further peer input. `Err` means the RIB manager
    /// is gone.
    pub(super) fn send_to_rib(&mut self, update: RibUpdate) -> Result<(), ()> {
        self.send_to_rib_then(update, OnRibAdmission::Nothing)
    }

    // One ordinary FIFO admission, not a priority read. While it waits for
    // room the session stays parked, just as for its other held messages.
    pub(super) fn enqueue_rollback_read(&mut self, request: Option<RibUpdate>) {
        self.rollback_read = None;
        if let Some(request) = request {
            let _ = self.send_to_rib(request);
        }
    }

    /// [`Self::send_to_rib`], applying `then` to transport-local state once
    /// the RIB has admitted `update`, so that state never leads the RIB.
    pub(super) fn send_to_rib_then(
        &mut self,
        update: RibUpdate,
        then: OnRibAdmission,
    ) -> Result<(), ()> {
        // Every `PeerUp` and session end this session emits passes here, so
        // the open epoch is tracked where no emitter can miss it. A purge of
        // routes retained from an earlier connection names that session.
        let event = match &update {
            RibUpdate::LateSessionEnd(end) => end.as_ref(),
            other => other,
        };
        match event {
            RibUpdate::PeerUp { peer, .. } if !matches!(&update, RibUpdate::LateSessionEnd(_)) => {
                self.established.rollback().replace(None);
                self.rollback_read = None;
                self.rib_epoch = Some(*peer);
            }
            RibUpdate::PeerDown { peer, session_id }
            | RibUpdate::PeerGracefulRestart {
                peer, session_id, ..
            } if *session_id == self.session_identity.id => {
                // The wrapper changes RIB ownership checks, not which local
                // epoch ends. Its confirmation joins the FIFO behind `update`.
                if self.rib_epoch == Some(*peer) {
                    self.rollback_read = self.established.rollback().end(*peer, *session_id);
                }
                self.rib_epoch = None;
                if self.ingest_budget.is_some() {
                    self.ingest_budget = Some(rustbgpd_rib::ingest_budget::IngestBudget::new());
                }
            }
            _ => {}
        }
        if !self.rib_backlog.is_empty() {
            self.rib_backlog.push_back((update, then));
            return Ok(());
        }
        let mut update = update;
        if !self.take_fleet_rows(&mut update) {
            debug!(
                peer = %self.peer_label,
                "fleet-wide RIB ingest bound reached; input parks until the RIB finishes queued routes"
            );
            self.rib_backlog.push_back((update, then));
            return Ok(());
        }
        match self.rib_tx.try_send(update) {
            Ok(()) => {
                self.on_rib_admission(then);
                Ok(())
            }
            Err(tokio::sync::mpsc::error::TrySendError::Full(update)) => {
                debug!(
                    peer = %self.peer_label,
                    "RIB channel full; input parks until the RIB drains (TCP backpressure)"
                );
                self.rib_backlog.push_back((update, then));
                self.rib_reserve = Some(tokio_util::sync::PollSender::new(self.rib_tx.clone()));
                Ok(())
            }
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => Err(()),
        }
    }

    /// Input is held only for the fleet-wide ingest bound: the backlog head
    /// waits for fleet rows, or a `PeerUp` for the replaced session's late
    /// delivery, and the RIB channel has room. That is ordinary
    /// pacing while many peers send at once, not the full-channel overload
    /// of ADR-0078, so hold expiries follow the ingest gate's rule and a
    /// reload's policy changes still apply.
    pub(super) fn held_for_fleet_only(&self) -> bool {
        self.fleet_acquire.is_some() && self.rib_tx.capacity() > 0
    }

    /// Send a message about what this peer is sent (its export policy, a
    /// family becoming sendable) ahead of held input when everything held
    /// is this session's own inbound route input; anything else held (a
    /// `PeerUp` carrying the old policy, a session end, a refresh marker,
    /// session context) keeps the message in order behind it.
    ///
    /// The held routes are never sent back to this peer, but they can change
    /// the best path for a prefix the command re-exports to it. Going ahead
    /// then gives this peer the transient that its input still unread in the
    /// socket (behind its own budget) already produces: the competing path is
    /// sent under the new policy, or in the unlocked family's table before
    /// its End-of-RIB, and withdrawn once the held route is applied. The
    /// peer's final Adj-RIB-Out is the same as in strict order.
    /// `tests/held_route_overtake.rs` compares all three orders.
    pub(super) fn send_to_rib_ahead_of_held_routes(&mut self, update: RibUpdate) -> Result<(), ()> {
        if self.rib_backlog.is_empty() || !self.holds_only_routes() {
            return self.send_to_rib_then(update, OnRibAdmission::Nothing);
        }
        match self.rib_tx.try_send(update) {
            Ok(()) => Ok(()),
            Err(tokio::sync::mpsc::error::TrySendError::Full(update)) => {
                self.send_to_rib_then(update, OnRibAdmission::Nothing)
            }
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => Err(()),
        }
    }

    /// Whether nothing waits for the RIB but this session's own route input.
    pub(super) fn holds_only_routes(&self) -> bool {
        self.rib_backlog.iter().all(|(held, _)| {
            matches!(
                held.unmetered(),
                RibUpdate::RoutesReceived { .. } | RibUpdate::WireRoutesReceived(_)
            )
        })
    }

    /// Whether anything other than this session's own outbound control updates
    /// (export-policy report or IPv6 family unlock) waits for the RIB. Neither
    /// represents backed-up inbound traffic or session lifecycle, so waiting
    /// with them is no overload and does not refuse follow-up edits (such as
    /// undoing an IPv6 next-hop change while the RIB queue is still full).
    pub(super) fn holds_for_rib(&self) -> bool {
        self.rib_backlog.iter().any(|(held, _)| {
            !matches!(
                held,
                RibUpdate::SetPeerSessionExportPolicy { .. } | RibUpdate::PeerFamilySendable { .. }
            )
        })
    }

    /// Tell the RIB which export policy this session now holds. A message
    /// still held that names the policy (a `PeerUp`, or an earlier report)
    /// takes the new one in its place, so however many updates arrive over a
    /// full mailbox, at most one report waits. `Err` means the RIB manager is
    /// gone.
    pub(super) fn report_export_policy(&mut self) -> Result<(), ()> {
        if self.rib_tx.is_closed() {
            return Err(());
        }
        let mut reported = false;
        for (held, _) in &mut self.rib_backlog {
            if let RibUpdate::PeerUp { export_policy, .. }
            | RibUpdate::SetPeerSessionExportPolicy { export_policy, .. } = held
            {
                export_policy.clone_from(&self.export_policy);
                reported = true;
            }
        }
        if reported {
            return Ok(());
        }
        self.send_to_rib_ahead_of_held_routes(RibUpdate::SetPeerSessionExportPolicy {
            peer: self.rib_peer(),
            session_id: self.session_identity.id,
            export_policy: self.export_policy.clone(),
        })
    }

    /// Give `update` the fleet rows it needs before it may be sent, without
    /// waiting. `false` means it must wait: the caller holds it at the head
    /// of `rib_backlog`, and the acquisition is armed in arrival order for
    /// the run loop.
    fn take_fleet_rows(&mut self, update: &mut RibUpdate) -> bool {
        if let Some(tail) = self.predecessor_tail(update) {
            self.fleet_acquire.get_or_insert(tail);
            return false;
        }
        let rows = self.fleet_ingest.rows_needed(update);
        if rows == 0 {
            // A message that needs no rows never waits. Any acquisition
            // armed for this position belongs to no other message: drop it
            // rather than let a later, larger one reuse its count.
            self.fleet_acquire = None;
            return true;
        }
        if self.fleet_acquire.is_some() {
            // Keep this head's place in the fleet FIFO and its own epoch's
            // free-place wait across run-loop turns.
            return false;
        }
        match self.fleet_ingest.admit_or_queue(update, rows) {
            None => true,
            Some(acquire) => {
                self.fleet_acquire = Some(acquire);
                false
            }
        }
    }

    /// The armed acquisition completed: hand its rows to the held head.
    pub(super) fn admit_fleet_head(
        &mut self,
        acquired: Result<tokio::sync::OwnedSemaphorePermit, tokio::sync::AcquireError>,
    ) {
        self.fleet_acquire = None;
        if let (Ok(held), Some((head, _))) = (acquired, self.rib_backlog.front_mut()) {
            rustbgpd_rib::ingest_budget::FleetIngest::attach(head, held);
            // The fleet hold ended: hold expiries behind it start counting
            // again, as when the ingest gate reopens.
            if !self.ingest_gate_closed {
                self.gate_hold_admissions = 0;
            }
        }
    }

    /// Wait for the fleet rows the backlog head needs, keeping the armed
    /// acquisition's place if there is one.
    async fn await_fleet_head(&mut self) {
        let Some((head, _)) = self.rib_backlog.front() else {
            return;
        };
        if let Some(tail) = self.predecessor_tail(head) {
            self.fleet_acquire.get_or_insert(tail);
        } else {
            let rows = self.fleet_ingest.rows_needed(head);
            if rows == 0 {
                self.fleet_acquire = None;
                return;
            }
            if self.fleet_acquire.is_none() {
                self.fleet_acquire = Some(self.fleet_ingest.acquire_for(head, rows));
            }
        }
        // Awaited in place, so a flush cancelled here keeps its place in
        // the fleet's queue.
        let acquired = poll_fleet_acquire(&mut self.fleet_acquire).await;
        self.admit_fleet_head(acquired);
    }

    /// A `PeerUp` and the registration context staged ahead of it wait, as
    /// for fleet rows, while the session it replaces
    /// still delivers its held messages from its own hand-off: admitted
    /// first, it would reset that session's state before its end arrived,
    /// clearing routes graceful restart retains, and the end would then be
    /// discarded as superseded.
    ///
    /// A late session end waits the same way. An inherited retained-route
    /// owner is ended by such an end; admitted before the predecessor's
    /// `PeerGracefulRestart`, the end would find no owner, be discarded, and
    /// the restart would then retain rows no later end can name. When the
    /// session exits with the end still held, its hand-off carries this
    /// acquisition and delivers the end only after the predecessor, mailbox
    /// full or not.
    fn predecessor_tail(
        &self,
        update: &RibUpdate,
    ) -> Option<rustbgpd_rib::ingest_budget::FleetAcquire> {
        // The registration context staged ahead of the `PeerUp` waits with
        // it, so an abort while waiting discards the whole registration.
        let fenced = match update {
            RibUpdate::PeerUp { .. } => true,
            RibUpdate::LateSessionEnd(end) => matches!(
                end.as_ref(),
                RibUpdate::PeerDown { .. } | RibUpdate::PeerGracefulRestart { .. }
            ),
            update => is_registration_context(update),
        };
        if !fenced {
            return None;
        }
        let tail = self.established.registration().pending_tail()?;
        Some(Box::pin(tail.acquire_owned()))
    }

    fn on_rib_admission(&mut self, then: OnRibAdmission) {
        match then {
            OnRibAdmission::Nothing => {}
            OnRibAdmission::Registered(registration) => {
                self.established.publish_registered();
                self.gr_retained_connection.registered();
                if self.rib_epoch == Some(registration.peer)
                    && registration.matches_writer(&self.outbound_tx)
                {
                    self.established.rollback().replace(Some(registration));
                }
            }
            OnRibAdmission::BeginRefreshAccounting(afi, safi) => {
                self.begin_refresh_accounting(afi, safi);
            }
            OnRibAdmission::EndRefreshAccounting(afi, safi) => {
                self.end_refresh_accounting(afi, safi);
            }
        }
    }

    /// Deliver every held message, waiting for channel capacity, before the
    /// session task ends.
    pub(super) async fn flush_rib_backlog(&mut self) {
        // Nothing polls this reservation any more, but it would still take the
        // next free place.
        self.cancel_bmp_context();
        // The head goes through the queued reservation, keeping its place
        // among waiting senders. Cancel-safe for every message: each stays
        // in the backlog until its slot is reserved, so a task cancelled
        // mid-flush still holds whatever was not admitted.
        while !self.rib_backlog.is_empty() {
            self.await_fleet_head().await;
            let reserve = self
                .rib_reserve
                .get_or_insert_with(|| tokio_util::sync::PollSender::new(self.rib_tx.clone()));
            let Some((head, _)) = self.rib_backlog.front_mut() else {
                break;
            };
            let reserved = reserve_for_head(reserve, head).await.is_ok();
            let Some((update, then)) = self.rib_backlog.pop_front() else {
                break;
            };
            if abandoned_rollback_read(&update) {
                reserve.abort_send();
                continue;
            }
            if reserved && reserve.send_item(update).is_ok() {
                self.on_rib_admission(then);
            } else {
                self.drop_rib_backlog();
            }
        }
        // An unused reservation would hold capacity later sends wait for.
        self.rib_reserve = None;
    }

    /// A session dropped with RIB-bound messages still held, or inside an
    /// Established epoch it never closed, would otherwise leave the RIB
    /// serving that session's routes and counting it live with nothing left
    /// to retire it: its task was cancelled (a bounded shutdown that ran out
    /// its deadline behind a full RIB channel, a transport-safety abort), or
    /// its command channel closed. Their delivery moves to its own task: the
    /// held messages in session order, the head through its queued
    /// reservation, then a `PeerDown` for the open epoch. Session ends are
    /// sent as `LateSessionEnd`: the RIB discards one that arrives after a
    /// replacement registered, or that would start or end retention the
    /// session no longer owns.
    /// An import rollback armed for this exact connection can request one
    /// further read from this FIFO owner after the entire tail. Dropping the
    /// transaction cancels that wait; otherwise delivery ends as before.
    ///
    /// Until the held messages are sent, a replacement that inherits this
    /// session's registration holds its `PeerUp`
    /// (see [`Self::predecessor_tail`]).
    ///
    /// A `PeerUp` still held was never admitted, so the RIB never saw that
    /// epoch. The `PeerUp` is dropped with the registration context staged
    /// ahead of it and everything behind it: delivered late, it would replace
    /// a successor's registration and reset the routes the successor
    /// installed. Every session end still queued for the session is kept in
    /// order; if none carries this session's id, its own `PeerDown` is
    /// appended. The RIB removes only that id's staged context, except that a
    /// restart end for a session that still owns retained routes keeps them. A
    /// newer session's settings stay as they are.
    pub(super) fn hand_off_rib_backlog(&mut self) {
        if let Some((peer_up, peer)) =
            self.rib_backlog
                .iter()
                .enumerate()
                .find_map(|(index, (update, _))| match update {
                    RibUpdate::PeerUp { peer, .. } => Some((index, *peer)),
                    _ => None,
                })
        {
            let mut unseen = peer_up;
            while unseen > 0 && is_registration_context(&self.rib_backlog[unseen - 1].0) {
                unseen -= 1;
            }
            // A session keeps its id across a reconnect, so every session end
            // still queued behind the held `PeerUp` matters: a restart end
            // keeps its retained routes, and an owner purge removes them.
            // Keep each end in order; if this session's own id is absent, add
            // its end so its staged context is cleared.
            let mut kept_own_end = false;
            let own_id = self.session_identity.id;
            let drained: Vec<RibUpdate> = self
                .rib_backlog
                .drain(unseen..)
                .map(|(update, _)| update)
                .collect();
            for update in drained {
                let Some(id) = session_end_id(&update) else {
                    continue;
                };
                kept_own_end |= id == own_id;
                self.queue_session_end(peer, update, id, own_id);
            }
            if !kept_own_end {
                self.rib_backlog.push_back((
                    late_session_end(RibUpdate::PeerDown {
                        peer,
                        session_id: own_id,
                    }),
                    OnRibAdmission::Nothing,
                ));
            }
            self.established.rollback().replace(None);
            self.rollback_read = None;
            self.rib_epoch = None;
        }
        if let Some(peer) = self.rib_epoch.take() {
            self.rollback_read = self
                .established
                .rollback()
                .end(peer, self.session_identity.id);
            let _ = self.send_to_rib(late_session_end(RibUpdate::PeerDown {
                peer,
                session_id: self.session_identity.id,
            }));
        }
        let rollback_read = self.rollback_read.take();
        if self.rib_backlog.is_empty() && rollback_read.is_none() {
            return;
        }
        let backlog = std::mem::take(&mut self.rib_backlog);
        let mut reserve = self
            .rib_reserve
            .take()
            .unwrap_or_else(|| tokio_util::sync::PollSender::new(self.rib_tx.clone()));
        let fleet = self.fleet_ingest.clone();
        // Armed for the first held message only; no later one reuses it.
        let mut armed = self.fleet_acquire.take();
        // Published before the task ends, so the manager's replacement,
        // started after the join, inherits it.
        let tail = (!backlog.is_empty()).then(|| self.established.registration().hold_tail());
        tokio::spawn(async move {
            for (update, _) in backlog {
                // A queued retention purge may follow an inherited restart end.
                // It costs no fleet rows, so the row acquisition below cannot
                // carry its predecessor fence after this actor exits.
                if matches!(update, RibUpdate::LateSessionEnd(_))
                    && let Some(tail) = &tail
                {
                    drop(armed.take());
                    tail.wait_prior().await;
                }
                let mut update = late_session_end(update);
                let rows = fleet.rows_needed(&update);
                let own = armed.take();
                if rows > 0 {
                    let acquire = own.unwrap_or_else(|| fleet.acquire_for(&update, rows));
                    if let Ok(held) = acquire.await {
                        rustbgpd_rib::ingest_budget::FleetIngest::attach(&mut update, held);
                    }
                }
                let reserved = reserve_for_head(&mut reserve, &mut update).await.is_ok();
                if abandoned_rollback_read(&update) {
                    reserve.abort_send();
                    continue;
                }
                if !reserved || reserve.send_item(update).is_err() {
                    return;
                }
            }
            // A successor need not wait for the rollback read.
            if let Some(tail) = tail {
                tail.release().await;
            }
            if let Some(read) = rollback_read {
                read.finish(&mut reserve).await;
            }
        });
    }

    /// Queue one end still behind the held `PeerUp`. An own `PeerDown` is a
    /// purge of the retained routes; the RIB never saw this session's `PeerUp`,
    /// so also name the predecessor that may own them. A graceful-restart end
    /// keeps those routes and names nobody.
    fn queue_session_end(
        &mut self,
        peer: rustbgpd_rib::PeerId,
        update: RibUpdate,
        id: u64,
        own_id: u64,
    ) {
        let purge = is_peer_down_end(&update);
        let predecessor = (purge && id == own_id)
            .then(|| self.established.supersedes())
            .flatten();
        self.rib_backlog
            .push_back((late_session_end(update), OnRibAdmission::Nothing));
        if let Some(session_id) = predecessor {
            self.rib_backlog.push_back((
                late_session_end(RibUpdate::PeerDown { peer, session_id }),
                OnRibAdmission::Nothing,
            ));
        }
    }

    /// The RIB manager is gone: like a failed blocking send, the message just
    /// taken from the head, every held one and their local effects are
    /// abandoned.
    fn drop_rib_backlog(&mut self) {
        warn!(
            peer = %self.peer_label,
            held = self.rib_backlog.len() + 1,
            "RIB manager unavailable; held RIB-bound messages dropped"
        );
        self.rib_reserve = None;
        self.fleet_acquire = None;
        self.rib_backlog.clear();
    }

    /// Run-loop step for a reservation: send the head of the backlog, then
    /// whatever else the channel takes now. Once the backlog is empty, the
    /// peer input parked behind it resumes in order.
    pub(super) async fn advance_rib_backlog(&mut self, reserved: Result<(), ()>) {
        let mut reserved = reserved.is_ok();
        while let Some((mut update, then)) = self.rib_backlog.pop_front() {
            if abandoned_rollback_read(&update) {
                self.rib_reserve = None;
                reserved = false;
                continue;
            }
            if !self.take_fleet_rows(&mut update) {
                // Wait for fleet rows first; an unused channel reservation
                // would hold room other sessions can use meanwhile.
                self.rib_backlog.push_front((update, then));
                self.rib_reserve = None;
                return;
            }
            let sent = if std::mem::take(&mut reserved) {
                self.rib_reserve
                    .as_mut()
                    .map_or(Err(()), |reserve| reserve.send_item(update).map_err(|_| ()))
            } else {
                match self.rib_tx.try_send(update) {
                    Ok(()) => Ok(()),
                    Err(tokio::sync::mpsc::error::TrySendError::Full(update)) => {
                        // Wait for the next reservation.
                        self.rib_backlog.push_front((update, then));
                        self.rib_reserve.get_or_insert_with(|| {
                            tokio_util::sync::PollSender::new(self.rib_tx.clone())
                        });
                        return;
                    }
                    Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => Err(()),
                }
            };
            if sent.is_err() {
                self.drop_rib_backlog();
                break;
            }
            self.on_rib_admission(then);
        }
        self.rib_reserve = None;
        if self.read_buf.has_complete_frame() {
            self.process_read_buffer().await;
        }
    }

    /// The one place the ingest gate reopens, run at the top of every run
    /// loop turn: once the RIB has returned the budget to its resume mark
    /// (or the session end replaced the budget), process the input buffered
    /// behind the gate, in stream order. [`Self::deliver_routes_to_rib`]
    /// closes the gate; every other reader sees the stored gate, so none can
    /// observe the budget's return and leave complete frames buffered until
    /// the peer's next byte. Input also held behind a full channel is
    /// processed once that backlog is delivered.
    ///
    /// The budget never holds anything already read: only reading and
    /// processing further peer PDUs stop, so a message of any size is
    /// admitted while the gate is open, and End-of-RIB, refresh markers and
    /// session ends are sent in stream order without waiting for budget.
    pub(super) async fn reopen_ingest_gate(&mut self) {
        if !self.ingest_gate_closed
            || self
                .ingest_budget
                .as_ref()
                .is_some_and(|budget| budget.gate_closed(true))
        {
            return;
        }
        self.ingest_gate_closed = false;
        self.gate_hold_admissions = 0;
        if self.read_buf.has_complete_frame() {
            self.process_read_buffer().await;
        }
    }

    /// Keep classification in the same admitted primary-lane batch. Ordinary
    /// production has no installed history consumer and preserves its variant.
    fn deliver_wire_routes_to_rib(
        &mut self,
        batch: RibUpdate,
        original_unicast_withdrawals: usize,
        record_wire_history: bool,
    ) -> Result<(), ()> {
        let batch = if record_wire_history {
            RibUpdate::WireRoutesReceived(rustbgpd_rib::update::WireRoutesReceived::new(
                batch,
                original_unicast_withdrawals,
            ))
        } else {
            batch
        };
        self.deliver_routes_to_rib(batch)
    }

    /// Maximum message length we may SEND to this peer: 65535 if the PEER
    /// advertised Extended Messages, otherwise 4096 (RFC 8654 §2 — the
    /// peer's capability governs our outbound sizes). The inbound limit is
    /// governed by OUR advertised capability and lives on the framing
    /// buffer (see the `SessionEstablished` arm in fsm.rs).
    pub(super) fn outbound_max_message_len(&self) -> u16 {
        if self
            .negotiated
            .as_ref()
            .is_some_and(|n| n.peer_extended_message)
        {
            rustbgpd_wire::EXTENDED_MAX_MESSAGE_LEN
        } else {
            rustbgpd_wire::MAX_MESSAGE_LEN
        }
    }
    /// Check whether a prefix's address family is among the negotiated families.
    pub(super) fn is_family_negotiated(&self, prefix: &Prefix) -> bool {
        let family = match prefix {
            Prefix::V4(_) => (Afi::Ipv4, Safi::Unicast),
            Prefix::V6(_) => (Afi::Ipv6, Safi::Unicast),
        };
        self.negotiated_families().contains(&family)
    }
    pub(super) fn use_extended_nexthop_ipv4(&self) -> bool {
        self.negotiated.as_ref().is_some_and(|n| {
            n.extended_nexthop_families
                .get(&(Afi::Ipv4, Safi::Unicast))
                .is_some_and(|afi| *afi == Afi::Ipv6)
        })
    }
    /// An IPv4-unicast or labeled-IPv4 `MP_REACH_NLRI` for a negotiated
    /// family whose 16/32-octet (IPv6) next hop needs RFC 8950 Extended Next
    /// Hop for that family (`<1,1,2>` or `<1,4,2>`), which this session did
    /// not negotiate. A 4-octet IPv4 next hop is plain RFC 4760 / RFC 8277
    /// and needs only the family (RFC 8950 §4).
    fn is_unnegotiated_ipv4_mp_ipv6_next_hop(&self, mp: &rustbgpd_wire::MpReachNlri) -> bool {
        let family = (mp.afi, mp.safi);
        mp.afi == Afi::Ipv4
            && matches!(mp.safi, Safi::Unicast | Safi::LabeledUnicast)
            && mp.next_hop.is_ipv6()
            && self.negotiated_families().contains(&family)
            && !self
                .negotiated
                .as_ref()
                .is_some_and(|n| n.extended_nexthop_families.get(&family) == Some(&Afi::Ipv6))
    }
    /// RFC 7606 §7.11: without negotiated Extended Next Hop, a 16/32-octet
    /// next hop is not the length expected for IPv4 unicast or labeled IPv4
    /// (RFC 8950 §4), so
    /// the `MP_REACH_NLRI` is malformed and the session resets (AFI/SAFI
    /// disable is not implemented). Same NOTIFICATION as the decoder's other
    /// `MP_REACH_NLRI` next-hop failures: UPDATE Message Error / Optional Attribute
    /// Error with the attribute as received.
    fn check_ipv4_mp_next_hop_length(
        &self,
        attrs: &[PathAttribute],
        raw_attrs: &[u8],
    ) -> Result<
        (),
        (
            rustbgpd_wire::validate::UpdateError,
            u8,
            MalformedUpdateReason,
        ),
    > {
        if !attrs.iter().any(|attr| {
            matches!(attr, PathAttribute::MpReachNlri(mp)
                if self.is_unnegotiated_ipv4_mp_ipv6_next_hop(mp))
        }) {
            return Ok(());
        }
        let mp_reach = rustbgpd_wire::constants::attr_type::MP_REACH_NLRI;
        Err((
            rustbgpd_wire::validate::UpdateError {
                subcode: rustbgpd_wire::notification::update_subcode::OPTIONAL_ATTRIBUTE_ERROR,
                data: raw_path_attribute(raw_attrs, mp_reach)
                    .map(<[u8]>::to_vec)
                    .unwrap_or_default(),
                disposition: ErrorDisposition::SessionReset,
            },
            mp_reach,
            MalformedUpdateReason::OptionalAttribute,
        ))
    }
    /// RFC 2545 §3 32-octet unicast next hops on a scoped link-local
    /// session, after validation and before ASPA, policy and the RIB. The
    /// unspecified-plus-link-local form (BIRD's default) becomes the
    /// link-local alone on every scoped session, so `::` never reaches
    /// selection or export. With capability 77 the draft also prefers the
    /// second slot of a link-local-plus-link-local pair. The receiving
    /// interface scope is attached at import.
    fn normalize_scoped_link_local_next_hops(&self, parsed: &mut ParsedUpdate) {
        if !self.is_scoped_link_local_peer() {
            return;
        }
        let negotiated = self
            .negotiated
            .as_ref()
            .is_some_and(|n| n.link_local_next_hop);
        for attr in &mut parsed.attributes {
            if let PathAttribute::MpReachNlri(mp) = attr
                && mp.safi == Safi::Unicast
                && matches!(mp.afi, Afi::Ipv4 | Afi::Ipv6)
                && let IpAddr::V6(primary) = mp.next_hop
                && (primary.is_unspecified() || (negotiated && is_ipv6_link_local(&primary)))
                && let Some(link_local) = mp.link_local_next_hop
                && is_ipv6_link_local(&link_local)
            {
                mp.next_hop = IpAddr::V6(link_local);
                mp.link_local_next_hop = None;
            }
        }
    }
    pub(super) fn is_scoped_link_local_peer(&self) -> bool {
        matches!(self.peer_ip, IpAddr::V6(v6) if is_ipv6_link_local(&v6))
            && self.config.peer_interface.is_some()
            && self.config.peer_scope_id.is_some()
    }

    /// The next hop of routes in an UPDATE's body.
    pub(super) fn body_next_hop(attributes: &[PathAttribute]) -> IpAddr {
        attributes
            .iter()
            .find_map(|a| {
                if let PathAttribute::NextHop(nh) = a {
                    Some(IpAddr::V4(*nh))
                } else {
                    None
                }
            })
            // Only an UPDATE without body NLRI lacks it here: validation
            // treats body NLRI without NEXT_HOP as withdrawn.
            .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED))
    }

    /// Whether a received attribute is discarded before policy and the RIB.
    fn discards_attribute(&self, is_ebgp: bool, type_code: u8) -> bool {
        external_neighbor_discard(is_ebgp, type_code)
            || self
                .config
                .discard_path_attributes
                .binary_search(&type_code)
                .is_ok()
    }

    /// What import policy and the RIB see of a received attribute, or `None`
    /// when they do not see it. The reasons are where `process_update`
    /// normalizes.
    pub(super) fn policy_attribute(
        &self,
        is_ebgp: bool,
        attr: &PathAttribute,
    ) -> Option<PathAttribute> {
        if matches!(
            attr,
            PathAttribute::MpReachNlri(_) | PathAttribute::MpUnreachNlri(_)
        ) || is_ebgp && matches!(attr, PathAttribute::LocalPref(_))
            || self.discards_attribute(is_ebgp, attr.type_code())
        {
            return None;
        }
        if is_ebgp
            && !self.config.route_server_client
            && !self.config.accept_origin_validation_state
        {
            strip_origin_validation_state(attr.clone())
        } else {
            Some(attr.clone())
        }
    }

    /// The receiving interface for a link-local primary next hop or a
    /// link-local companion; export forwards a companion only on that link.
    pub(super) fn link_local_next_hop_scope(
        &self,
        next_hop: IpAddr,
        link_local_next_hop: Option<std::net::Ipv6Addr>,
    ) -> Option<Box<NextHopScope>> {
        let link_local = matches!(next_hop, IpAddr::V6(v6) if is_ipv6_link_local(&v6))
            || link_local_next_hop.is_some();
        link_local
            .then(|| self.link_local_next_hop_scope.clone().map(Box::new))
            .flatten()
    }
    pub(super) fn aspa_validation_context(&self) -> AspaValidationContext {
        let mut context = rustbgpd_rpki::aspa_verify::validation_context(
            self.negotiated
                .as_ref()
                .map_or(self.config.peer.remote_asn, |n| n.peer_asn),
            self.config.peer.local_role,
        );
        // AS_TRANS in the OPEN of a peer without the 4-octet AS capability
        // stands for an ASN we never learn.
        if self.negotiated.as_ref().is_some_and(|n| {
            !n.four_octet_as && n.peer_asn == u32::from(rustbgpd_wire::constants::AS_TRANS)
        }) {
            context.neighbor_asn = None;
        }
        context
    }
    /// The interned id of [`Self::aspa_validation_context`] plus the
    /// configured interface of a scoped neighbor, which the id records as
    /// the routes' source provenance. Its inputs are fixed for an
    /// established session but change across reconnects, so the id is
    /// re-interned only when the context differs from the cached one; the
    /// interface is fixed for the session's lifetime, and the cache starts
    /// interned with it.
    pub(super) fn aspa_context_id(&mut self) -> rustbgpd_rib::route::AspaContextId {
        let context = self.aspa_validation_context();
        if self.aspa_context_id.0 != context {
            self.aspa_context_id = (
                context,
                rustbgpd_rib::route::AspaContextId::intern_scoped(
                    context,
                    self.config.peer_interface.as_deref(),
                ),
            );
        }
        self.aspa_context_id.1
    }
    /// Return the received and negotiated ASNs when an IPv4/IPv6-unicast
    /// UPDATE from an eBGP peer fails the first-AS check. A session on which
    /// this speaker is the RS client remains exempt.
    ///
    /// The check reads the effective path, after `AS4_PATH` is merged in. Only
    /// a peer known as `AS_TRANS` cannot match there: its received `AS_PATH`
    /// must start with `AS_TRANS` instead. A local replay (`raw_attrs` is
    /// `None`) has passed that check already.
    pub(super) fn aspa_first_as_mismatch(
        &self,
        is_ebgp: bool,
        has_unicast_announcements: bool,
        attrs: &[PathAttribute],
        raw_attrs: Option<&[u8]>,
    ) -> Option<(Option<u32>, u32)> {
        if !is_ebgp || !has_unicast_announcements {
            return None;
        }
        let context = self.aspa_validation_context();
        if context.first_as_check_exempt {
            return None;
        }
        let Some(neighbor_asn) = context.neighbor_asn else {
            let as_trans = u32::from(rustbgpd_wire::constants::AS_TRANS);
            let received_first_as = raw_as_path_first_as_2byte(raw_attrs?);
            return (received_first_as != Some(as_trans)).then_some((received_first_as, as_trans));
        };
        let path = attrs.iter().find_map(|attr| match attr {
            PathAttribute::AsPath(path) => Some(path),
            _ => None,
        })?;
        if path
            .segments
            .iter()
            .any(|segment| matches!(segment, rustbgpd_wire::AsPathSegment::AsSet(_)))
        {
            return None;
        }
        let received_first_as = path.segments.iter().find_map(|segment| match segment {
            rustbgpd_wire::AsPathSegment::AsSequence(asns) => asns.first().copied(),
            rustbgpd_wire::AsPathSegment::AsSet(_) => None,
        });
        (received_first_as != Some(neighbor_asn)).then_some((received_first_as, neighbor_asn))
    }

    /// The RIB, not this TCP session, owns routes retained from the old
    /// connection. Its `PeerUp` keeps the GR/LLGR families listed with their
    /// forwarding bit until End-of-RIB. The bit is not read here: a yes for a
    /// family that the RIB no longer holds costs nothing but a needless
    /// withdrawal. A retained connection can reconnect with the R-bit clear.
    /// With Graceful Restart off here nothing is retained, so the peer's R-bit
    /// alone means nothing.
    /// Shared with the disconnect decision: a family this session accepted
    /// nothing in can still hold the previous connection's rows.
    pub(super) fn rib_may_retain(&self, family: (Afi, Safi)) -> bool {
        !self.received_eor_families.contains(&family)
            && self.negotiated.as_ref().is_some_and(|n| {
                (self.inherited_stale_replay
                    || self.config.peer.graceful_restart && n.peer_restart_state)
                    && (n.peer_gr_families.iter().any(|f| (f.afi, f.safi) == family)
                        || n.peer_llgr_families
                            .iter()
                            .any(|f| (f.afi, f.safi) == family))
            })
    }

    /// Once a replay key needs deduplication, keep tracking later keys too:
    /// another unknown ID can overlap a known one or an explicit withdrawal.
    pub(super) fn withdrawal_batch<K: Clone + Eq + std::hash::Hash>(
        withdrawn: &mut Vec<K>,
    ) -> impl FnMut(K, bool) + '_ {
        let mut seen: Option<std::collections::HashSet<K>> = None;
        move |key, known| {
            if (!known || seen.is_some())
                && !withdrawn.is_empty()
                && !seen
                    .get_or_insert_with(|| withdrawn.iter().cloned().collect())
                    .insert(key.clone())
            {
                return;
            }
            withdrawn.push(key);
        }
    }

    // Path admission runs before either rejection path. Blocked IDs no longer
    // appear in the input vectors, but the cap records each exact attempt.
    fn withdraw_capped_unicast(
        &mut self,
        withdrawn: &mut Vec<(Prefix, u32)>,
        admission: &super::PathReceiveAdmission,
    ) {
        let blocked = admission.exceeded.iter().filter_map(|path| match path.key {
            super::PathCapKey::Prefix(prefix) if path.action != super::MaxPrefixAction::Warning => {
                Some((prefix, path.path_id))
            }
            _ => None,
        });
        self.withdraw_rejected(
            withdrawn,
            blocked,
            |&(prefix, _)| (super::prefix_afi(prefix), Safi::Unicast),
            |_, _| false,
        );
    }

    /// Preserve the explicit withdrawals at the head of the batch. Normally
    /// removing the live key also deduplicates it. Only an untracked key in
    /// an open replay window needs a batch-local overlap check.
    fn withdraw_rejected<K: Clone + Eq + std::hash::Hash>(
        &mut self,
        withdrawn: &mut Vec<K>,
        rejected: impl IntoIterator<Item = K>,
        family: impl Fn(&K) -> (Afi, Safi),
        mut forget: impl FnMut(&mut Self, &K) -> bool,
    ) {
        let mut append = Self::withdrawal_batch(withdrawn);
        for key in rejected {
            let known = forget(self, &key);
            if known || self.rib_may_retain(family(&key)) {
                append(key, known);
            }
        }
    }

    /// Take the routes of a local replay that the peer has yet to re-send in an
    /// open refresh out of the batch. Returns those import policy refused.
    fn take_awaited(
        &self,
        announced: &mut Vec<Route>,
        evaluated: &mut Vec<EvaluatedRoute>,
    ) -> Vec<(RetainedKey, Option<RetainedVerdict>)> {
        let mut refused = Vec::new();
        let Some(store) = &self.validation_retention else {
            return refused;
        };
        announced.retain(|route| !store.awaits_refresh(&(route.prefix, route.path_id)));
        evaluated.retain(|(key, retain)| {
            let awaited = store.awaits_refresh(key);
            let verdict = (*retain).map(|(_, verdict)| verdict);
            if awaited && verdict != Some(RetainedVerdict::Accepted) {
                refused.push((*key, verdict));
            }
            !awaited
        });
        refused
    }

    /// Withdraw even a withheld key: the RIB can still have its stale route
    /// during replay. Only retention needs to know whether any were withheld.
    fn withdraw_rejected_unicast(
        &mut self,
        withdrawn: &mut Vec<(Prefix, u32)>,
        rejected: impl IntoIterator<Item = (Prefix, u32)>,
    ) -> bool {
        let mut withheld = false;
        self.withdraw_rejected(
            withdrawn,
            rejected,
            |&(prefix, _)| (super::prefix_afi(prefix), Safi::Unicast),
            |session, &(prefix, id)| {
                if !session.remember_rejected_path(prefix, id) {
                    withheld = true;
                    // An earlier denial may predate a live received limit.
                    if !session.rejected_routes.is_empty() {
                        session.rejected_routes.remove(&ImportDecisionKey {
                            afi: super::prefix_afi(prefix),
                            safi: Safi::Unicast,
                            prefix,
                            path_id: id,
                        });
                    }
                }
                session.forget_known_path(prefix, id)
            },
        );
        withheld
    }

    /// After received-limit admission, a tracked prefix has a rejected
    /// identity exactly when it took a slot. No separate per-UPDATE set.
    fn admitted_reject(&self, prefix: Prefix) -> bool {
        !self.tracks_received(prefix) || self.has_rejected_identity(prefix)
    }

    /// RFC 7606 treat-as-withdraw primitive: drop every announcement carried
    /// in the UPDATE, withdraw any previously accepted route those
    /// announcements replace, process the explicit withdrawals normally
    /// (unicast, `FlowSpec`, EVPN, BGP-LS, L3VPN, labeled-unicast, and RTC —
    /// no family may accumulate stale state downstream), and leave the
    /// session Established. Shared by the AS_PATH-loop, reflection-loop,
    /// and RFC 7606 malformed-attribute paths.
    #[expect(
        clippy::too_many_lines,
        reason = "one withdraw-conversion pass per address family over the same sequence"
    )]
    async fn treat_update_as_withdraw(
        &mut self,
        parsed: &ParsedUpdate,
        reject_reason: ImportRejectReason,
        reject_detail: Option<&str>,
        record_wire_history: bool,
    ) {
        let mut rejected_unicast = self.eligible_unicast_announcements(parsed);
        let mut loop_withdrawn: Vec<(Prefix, u32)> = if self.ipv4_body_eligible() {
            parsed
                .withdrawn
                .iter()
                .map(|e| (Prefix::V4(e.prefix), e.path_id))
                .collect()
        } else {
            Vec::new()
        };
        let mut loop_fs_withdrawn: Vec<FlowSpecKey> = Vec::new();
        let mut loop_fs_rejected: Vec<FlowSpecKey> = Vec::new();
        let mut loop_evpn_withdrawn: Vec<EvpnRouteKey> = Vec::new();
        let mut rejected_mp = RejectedMp::default();
        let mut loop_bgpls_withdrawn: Vec<BgpLsRouteKey> = Vec::new();
        let mut loop_l3vpn_withdrawn: Vec<VpnRibRouteKey> = Vec::new();
        let mut loop_labeled_withdrawn: Vec<LabeledRibRouteKey> = Vec::new();
        let mut loop_rtc_withdrawn: Vec<RtcRibRouteKey> = Vec::new();
        for attr in &parsed.attributes {
            if let PathAttribute::MpUnreachNlri(mp) = attr {
                let family = (mp.afi, mp.safi);
                if self.negotiated_families().contains(&family) {
                    loop_withdrawn.extend(mp.withdrawn.iter().map(|e| (e.prefix, e.path_id)));
                    loop_fs_withdrawn.extend(mp.flowspec_withdrawn.iter().cloned().map(|rule| {
                        FlowSpecKey {
                            afi: mp.afi,
                            rd: None,
                            rule,
                        }
                    }));
                    loop_evpn_withdrawn.extend(mp.evpn_withdrawn.iter().map(EvpnRoute::key));
                    if let Some(bgpls_family) = bgpls_family_from_safi(mp.safi) {
                        loop_bgpls_withdrawn.extend(mp.bgpls_withdrawn.iter().map(|nlri| {
                            BgpLsRouteKey {
                                family: bgpls_family,
                                nlri: nlri.key(),
                                path_id: 0,
                            }
                        }));
                    }
                    if mp.safi == Safi::MplsVpn {
                        loop_l3vpn_withdrawn.extend(mp.vpn_withdrawn.iter().map(|entry| {
                            VpnRibRouteKey {
                                nlri_key: entry.nlri.key(),
                                path_id: entry.path_id,
                            }
                        }));
                    }
                    if mp.safi == Safi::LabeledUnicast {
                        loop_labeled_withdrawn.extend(mp.labeled_withdrawn.iter().map(|entry| {
                            LabeledRibRouteKey {
                                prefix: entry.nlri.key(),
                                path_id: entry.path_id,
                            }
                        }));
                    }
                    if mp.safi == Safi::RtConstrain {
                        loop_rtc_withdrawn.extend(mp.rtc_withdrawn.iter().map(|nlri| {
                            RtcRibRouteKey {
                                nlri: *nlri,
                                path_id: 0,
                            }
                        }));
                    }
                }
            }
            if let PathAttribute::MpReachNlri(mp) = attr
                && self.negotiated_families().contains(&(mp.afi, mp.safi))
            {
                loop_fs_rejected.extend(mp.flowspec_announced.iter().cloned().map(|rule| {
                    FlowSpecKey {
                        afi: mp.afi,
                        rd: None,
                        rule,
                    }
                }));
                rejected_mp.reject(mp);
            }
        }
        let original_unicast_withdrawals = loop_withdrawn.len();
        let forget: Vec<RetainedKey> = loop_withdrawn
            .iter()
            .chain(&rejected_unicast)
            .copied()
            .collect();
        self.update_validation_retention(
            forget,
            Vec::new(),
            None,
            |_| ReceivedAt::now(),
            || unreachable!(),
        );
        for &(prefix, path_id) in &loop_withdrawn {
            self.forget_known_path(prefix, path_id);
            self.forget_rejected_path(prefix, path_id);
        }
        let mut path_admission =
            self.path_receive_admission(rejected_unicast.iter().map(|&(prefix, _)| prefix));
        if let Some(admission) = path_admission.as_mut() {
            rejected_unicast
                .retain(|&(prefix, path_id)| admission.permits(self, prefix, path_id, false));
        }
        let withheld =
            self.withdraw_rejected_unicast(&mut loop_withdrawn, rejected_unicast.iter().copied());
        if self.import_explain_enabled {
            for &(prefix, path_id) in &loop_withdrawn {
                let afi = match prefix {
                    Prefix::V4(_) => Afi::Ipv4,
                    Prefix::V6(_) => Afi::Ipv6,
                };
                self.import_decision_cache
                    .mark_withdrawn(&ImportDecisionKey {
                        afi,
                        safi: Safi::Unicast,
                        prefix,
                        path_id,
                    });
            }
        }
        // LAN-472: the retention store follows the same conversion.
        // Explicit withdrawals (and replaced identities) clear any
        // retained reject first, then every admitted unicast announcement
        // is retained under the shared gate reason —
        // same-identity overlap nets to the reject, the current truth.
        if self.reject_retention_enabled {
            if !self.rejected_routes.is_empty() {
                for &(prefix, path_id) in &loop_withdrawn {
                    let afi = match prefix {
                        Prefix::V4(_) => Afi::Ipv4,
                        Prefix::V6(_) => Afi::Ipv6,
                    };
                    self.rejected_routes.remove(&ImportDecisionKey {
                        afi,
                        safi: Safi::Unicast,
                        prefix,
                        path_id,
                    });
                }
            }
            if withheld {
                rejected_unicast.retain(|&(prefix, _)| self.admitted_reject(prefix));
            }
            if !rejected_unicast.is_empty() {
                let entry = Self::gate_reject_entry(parsed, reject_reason, reject_detail, None);
                for &(prefix, path_id) in &rejected_unicast {
                    self.retain_rejected_route(prefix, path_id, entry.clone());
                }
            }
            self.metrics
                .set_rejected_routes_retained(&self.peer_label, self.rejected_routes.len());
        }
        // The room a removed path leaves is for a kept path of its prefix.
        self.offer_siblings(loop_withdrawn.iter().map(|&(prefix, _)| prefix));
        for rule in &loop_fs_withdrawn {
            self.forget_flowspec(rule);
        }
        self.withdraw_rejected(
            &mut loop_fs_withdrawn,
            loop_fs_rejected,
            FlowSpecKey::family,
            Self::forget_flowspec,
        );
        for key in &loop_evpn_withdrawn {
            self.known_evpn.remove(key);
        }
        self.withdraw_rejected(
            &mut loop_evpn_withdrawn,
            rejected_mp.evpn,
            |_| (Afi::L2Vpn, Safi::Evpn),
            |s, k| s.known_evpn.remove(k),
        );
        for key in &loop_bgpls_withdrawn {
            self.forget_bgpls(key);
        }
        self.withdraw_rejected(
            &mut loop_bgpls_withdrawn,
            rejected_mp.bgpls,
            |k| k.family.to_afi_safi(),
            Self::forget_bgpls,
        );
        for key in &loop_l3vpn_withdrawn {
            self.forget_vpn(key);
        }
        self.withdraw_rejected(
            &mut loop_l3vpn_withdrawn,
            rejected_mp.vpn,
            VpnRibRouteKey::afi_safi,
            Self::forget_vpn,
        );
        for key in &loop_labeled_withdrawn {
            self.forget_labeled(key);
        }
        self.withdraw_rejected(
            &mut loop_labeled_withdrawn,
            rejected_mp.labeled,
            LabeledRibRouteKey::afi_safi,
            Self::forget_labeled,
        );
        for key in &loop_rtc_withdrawn {
            self.known_rtc.remove(key);
        }
        self.withdraw_rejected(
            &mut loop_rtc_withdrawn,
            rejected_mp.rtc,
            |_| (Afi::Ipv4, Safi::RtConstrain),
            |s, k| s.known_rtc.remove(k),
        );
        // This RFC 7606/loop-rejection path only removes accepted routes, but
        // every rejected announcement still counts toward a configured
        // pre-policy received bound, so enforce (which also publishes the
        // gauges) after the complete accounting transaction and before the
        // first awaited RIB delivery so actor state and gauges cannot diverge
        // on backpressure or channel failure.
        if let Some(admission) = path_admission {
            self.withdraw_capped_unicast(&mut loop_withdrawn, &admission);
            self.record_path_receive_attempts(&admission.exceeded);
            if self.enforce_path_receive_limits(admission.exceeded).await {
                return;
            }
        }
        if self.enforce_max_prefix_limits(true).await {
            return;
        }
        if !loop_withdrawn.is_empty()
            || !loop_fs_withdrawn.is_empty()
            || !loop_evpn_withdrawn.is_empty()
        {
            let refresh_delta = self.capture_routes_refresh_delta(
                &[],
                &loop_withdrawn,
                &[],
                &loop_fs_withdrawn,
                &[],
                &loop_evpn_withdrawn,
            );
            if self
                .deliver_wire_routes_to_rib(
                    RibUpdate::RoutesReceived {
                        peer: self.rib_peer(),
                        session_id: self.session_identity.id,
                        announced: vec![],
                        withdrawn: loop_withdrawn,
                        flowspec_announced: vec![],
                        flowspec_withdrawn: loop_fs_withdrawn,
                        evpn_announced: vec![],
                        evpn_withdrawn: loop_evpn_withdrawn,
                        validated_with: None,
                    },
                    original_unicast_withdrawals,
                    record_wire_history,
                )
                .is_err()
            {
                return;
            }
            if let Some(delta) = refresh_delta {
                self.apply_refresh_accounting_delta(delta);
            }
        }
        if !loop_bgpls_withdrawn.is_empty() {
            let refresh_delta = self.capture_bgpls_refresh_delta(&[], &loop_bgpls_withdrawn);
            if self
                .deliver_routes_to_rib(RibUpdate::BgpLsRoutesReceived {
                    peer: self.rib_peer(),
                    session_id: self.session_identity.id,
                    announced: vec![],
                    withdrawn: loop_bgpls_withdrawn,
                })
                .is_err()
            {
                return;
            }
            if let Some(delta) = refresh_delta {
                self.apply_refresh_accounting_delta(delta);
            }
        }
        if !loop_l3vpn_withdrawn.is_empty() {
            let refresh_delta = self.capture_vpn_refresh_delta(&[], &loop_l3vpn_withdrawn);
            if self
                .deliver_routes_to_rib(RibUpdate::VpnRoutesReceived {
                    peer: self.rib_peer(),
                    session_id: self.session_identity.id,
                    announced: vec![],
                    withdrawn: loop_l3vpn_withdrawn,
                })
                .is_err()
            {
                return;
            }
            if let Some(delta) = refresh_delta {
                self.apply_refresh_accounting_delta(delta);
            }
        }
        if !loop_labeled_withdrawn.is_empty() {
            let refresh_delta = self.capture_labeled_refresh_delta(&[], &loop_labeled_withdrawn);
            if self
                .deliver_routes_to_rib(RibUpdate::LabeledRoutesReceived {
                    peer: self.rib_peer(),
                    session_id: self.session_identity.id,
                    announced: vec![],
                    withdrawn: loop_labeled_withdrawn,
                })
                .is_err()
            {
                return;
            }
            if let Some(delta) = refresh_delta {
                self.apply_refresh_accounting_delta(delta);
            }
        }
        if !loop_rtc_withdrawn.is_empty() {
            let refresh_delta = self.capture_rtc_refresh_delta(&[], &loop_rtc_withdrawn);
            if self
                .deliver_routes_to_rib(RibUpdate::RtcRoutesReceived {
                    peer: self.rib_peer(),
                    session_id: self.session_identity.id,
                    announced: vec![],
                    withdrawn: loop_rtc_withdrawn,
                })
                .is_err()
            {
                return;
            }
            if let Some(delta) = refresh_delta {
                self.apply_refresh_accounting_delta(delta);
            }
        }
        self.drive_fsm(Event::UpdateReceived).await;
    }
    /// Fatal decoding yields no parse. Each classic field has independent
    /// framing, as does a complete MP attribute other than the failed one.
    /// Never guess a boundary inside malformed data.
    fn recover_nlri_for_dump(
        &self,
        update: &rustbgpd_wire::UpdateMessage,
        failed: Option<u8>,
    ) -> String {
        use rustbgpd_wire::constants::attr_type;
        let add_path = self
            .add_path_receive_families
            .contains(&(Afi::Ipv4, Safi::Unicast));
        let decode = |bytes: &[u8]| {
            if add_path {
                rustbgpd_wire::nlri::decode_nlri_addpath(bytes).unwrap_or_default()
            } else {
                rustbgpd_wire::nlri::decode_nlri(bytes)
                    .unwrap_or_default()
                    .into_iter()
                    .map(|prefix| rustbgpd_wire::Ipv4NlriEntry { path_id: 0, prefix })
                    .collect()
            }
        };
        let mut attributes = Vec::new();
        for code in [attr_type::MP_REACH_NLRI, attr_type::MP_UNREACH_NLRI] {
            if failed != Some(code)
                && let Some(raw) = raw_path_attribute(&update.path_attributes, code)
                && let Ok(decoded) = rustbgpd_wire::attribute::decode_path_attributes(
                    raw,
                    self.negotiated.as_ref().is_some_and(|n| n.four_octet_as),
                    &self.add_path_receive_families,
                )
            {
                attributes.extend(decoded);
            }
        }
        let mut parsed = ParsedUpdate::default();
        parsed.withdrawn = decode(&update.withdrawn_routes);
        parsed.attributes = attributes;
        parsed.announced = decode(&update.nlri);
        involved_nlri(&parsed)
    }

    /// RFC 7606 §6 debugging facility: capture the entire malformed
    /// UPDATE message and list the NLRI involved, for offline analysis.
    /// DEBUG-only by design: a hostile peer can trigger this once per
    /// UPDATE, so it must never land at info/warn where it would spam
    /// operators. The full-message hex is protocol-bounded (4096 bytes,
    /// or 65535 with Extended Messages), so it needs no artificial cap.
    /// The `tracing` macro skips all rendering when DEBUG is disabled.
    fn debug_dump_malformed_update(
        &self,
        update: &rustbgpd_wire::UpdateMessage,
        nlri: impl FnOnce() -> String,
    ) {
        debug!(
            peer = %self.peer_label,
            nlri_involved = %nlri(),
            update_message_hex = %full_update_hex(update),
            "malformed UPDATE captured in full (RFC 7606 §6 debugging facility)"
        );
    }
    /// Parse an UPDATE message, validate attributes, apply import policy,
    /// enforce max-prefix limit, send routes to RIB, and feed the
    /// appropriate event to the FSM.
    pub(super) fn process_update(
        &mut self,
        update: rustbgpd_wire::UpdateMessage,
    ) -> impl std::future::Future<Output = ()> + '_ {
        // Pin at acceptance, before processing or delivery can await. A later
        // owner publication cannot make already accepted input chargeable.
        let record_wire_history =
            self.config
                .dampening_admission
                .as_ref()
                .is_some_and(|admission| {
                    admission.owner.records_wire_history() && admission.is_published()
                });
        self.process_accepted_update(update, record_wire_history)
    }

    /// RFC 9324: run retained input through the same path as a peer UPDATE,
    /// without wire-only effects (decode, history, hold-timer feed).
    pub(super) async fn process_local_replay(
        &mut self,
        parsed: ParsedUpdate,
        received_at: &RetainedTimes,
    ) {
        let revised = rustbgpd_wire::RevisedParsedUpdate::new(parsed, Vec::new(), 0);
        Box::pin(self.process_decoded_update(None, revised, Vec::new(), false, Some(received_at)))
            .await;
    }

    async fn process_accepted_update(
        &mut self,
        update: rustbgpd_wire::UpdateMessage,
        record_wire_history: bool,
    ) {
        let four_octet_as = self.negotiated.as_ref().is_some_and(|n| n.four_octet_as);
        // Check if Add-Path receive is negotiated for IPv4 unicast (body NLRI)
        let add_path_ipv4 = self
            .add_path_receive_families
            .contains(&(Afi::Ipv4, Safi::Unicast));
        // 1. Structural decode — RFC 7606 revised error handling: recoverable
        // per-attribute malformations are collected alongside the parse
        // instead of aborting it. `Err` stays reserved for session-reset-class
        // problems (RFC 7606 §3 (j), §5.3): syntactically incorrect NLRI /
        // Withdrawn Routes fields, or a malformed or duplicated
        // MP_REACH_NLRI / MP_UNREACH_NLRI whose NLRI cannot be located.
        let is_ebgp = self
            .negotiated
            .as_ref()
            .is_some_and(|n| n.peer_asn != self.config.peer.local_asn);
        let (revised, evpn_discarded) = match update.parse_revised_observed_with_error_context(
            four_octet_as,
            !is_ebgp,
            add_path_ipv4,
            &self.add_path_receive_families,
        ) {
            Ok(r) => r,
            Err(e) => {
                warn!(peer = %self.peer_label, error = %e, "UPDATE decode error");
                self.debug_dump_malformed_update(&update, || {
                    self.recover_nlri_for_dump(&update, e.type_code)
                });
                // parse_revised reserves Err for session-reset-class
                // malformations (RFC 7606 §3 (j), §5.3).
                record_malformed_update(
                    &self.metrics,
                    &self.peer_label,
                    &[(e.type_code, malformed_decode_reason(&e.error))],
                    MalformedUpdateDisposition::SessionReset,
                );
                self.drive_fsm(Event::DecodeError(e.error)).await;
                return;
            }
        };
        self.process_decoded_update(
            Some(&update),
            revised,
            evpn_discarded,
            record_wire_history,
            None,
        )
        .await;
    }

    #[expect(
        clippy::too_many_lines,
        reason = "UPDATE handling keeps validation, import policy, RIB enqueue, and FSM side effects ordered"
    )]
    pub(super) async fn process_decoded_update(
        &mut self,
        update: Option<&rustbgpd_wire::UpdateMessage>,
        revised: rustbgpd_wire::RevisedParsedUpdate,
        evpn_discarded: rustbgpd_wire::EvpnNlriDiscardObservations,
        record_wire_history: bool,
        replay_received_at: Option<&RetainedTimes>,
    ) {
        // `None` = RFC 9324 local replay: no hold-timer feed from this input.
        let from_wire = update.is_some();
        let is_ebgp = self
            .negotiated
            .as_ref()
            .is_some_and(|n| n.peer_asn != self.config.peer.local_asn);
        let mut import_policy_routes_permitted = 0_u64;
        let mut import_policy_routes_denied = 0_u64;
        let malformed = revised.malformed;
        let mut causes: Vec<_> = malformed
            .iter()
            .map(|m| {
                (
                    if matches!(
                        m.error,
                        rustbgpd_wire::DecodeError::TruncatedAttributeHeader
                    ) {
                        None
                    } else {
                        Some(m.type_code)
                    },
                    malformed_decode_reason(&m.error),
                )
            })
            .collect();
        let mut parsed = revised.update;
        // Only wire UPDATEs count, including family-specific withdrawals and
        // End-of-RIB. Neither policy acceptance nor a local replay is evidence
        // about whether this peer answered on this connection.
        if self.observing_basic_refresh
            && let Some(wire) = update
        {
            self.observing_basic_refresh =
                self.gr_retained_connection
                    .observe_basic_update(|afi, safi| {
                        ((afi, safi) == (Afi::Ipv4, Safi::Unicast)
                            && (!wire.nlri.is_empty()
                                || !wire.withdrawn_routes.is_empty()
                                || wire.path_attributes.is_empty()))
                            || parsed.attributes.iter().any(|attr| match attr {
                                PathAttribute::MpReachNlri(mp) => (mp.afi, mp.safi) == (afi, safi),
                                PathAttribute::MpUnreachNlri(mp) => {
                                    (mp.afi, mp.safi) == (afi, safi)
                                }
                                _ => false,
                            })
                    });
        }
        let coalesced_duplicates = revised.coalesced_duplicates;
        if !malformed.is_empty()
            && let Some(update) = update
        {
            self.debug_dump_malformed_update(update, || involved_nlri(&parsed));
        }
        // Keep the established OTC-specific diagnostic in addition to the
        // generic RFC 7606 malformed-update disposition. The codec omits the
        // bad attribute, so derive this solely from its revised metadata;
        // critically, this happens before and independently of BGP Roles.
        let malformed_otc_length =
            malformed.iter().any(|malformed| {
                malformed.type_code == rustbgpd_wire::constants::attr_type::ONLY_TO_CUSTOMER
                    && match &malformed.error {
                        rustbgpd_wire::DecodeError::UpdateAttributeError { subcode, .. } => *subcode
                            == rustbgpd_wire::notification::update_subcode::ATTRIBUTE_LENGTH_ERROR,
                        rustbgpd_wire::DecodeError::MalformedField { .. } => true,
                        _ => false,
                    }
            });
        // Its WARN waits for the UPDATE's final action and that action's gate.
        let mut deferred = DeferredMalformedWarns::default();
        if malformed_otc_length {
            deferred.otc_rejected =
                self.record_otc_ingress_block(&parsed, OtcBlockReason::MalformedLength);
        }
        // RFC 7606 §3 (h): when multiple attribute errors exist, the approach
        // with the strongest action wins.
        let mut disposition = malformed.iter().map(|m| m.disposition).max();
        // 2. Semantic validation. Two distinct MP_REACH_NLRI facts feed
        // two different consumers and must not be conflated: the
        // attribute validator keys mandatory-attribute rules off
        // attribute PRESENCE (an UPDATE that carries an MP_REACH at all
        // must carry ORIGIN / AS_PATH), while the RFC 7606 §5.2
        // reachability gate below needs NLRI CONTENT — an MP_REACH that
        // encodes zero NLRI provides no reachable NLRI, and its mere
        // presence must not shield a treat-as-withdraw-class error from
        // the mandated session reset (treat-as-withdraw would withdraw
        // nothing).
        let has_mp_reach_attr = parsed
            .attributes
            .iter()
            .any(|a| matches!(a, PathAttribute::MpReachNlri(_)));
        let has_body_nlri = !parsed.announced.is_empty();
        let has_nlri = has_body_nlri || has_mp_reach_attr;
        let mut validation_options = rustbgpd_wire::UpdateValidationOptions::default();
        validation_options.allow_ipv4_link_local_mp_reach_next_hop =
            self.is_scoped_link_local_peer() && self.use_extended_nexthop_ipv4();
        validation_options.link_local_next_hop = self.is_scoped_link_local_peer()
            && self
                .negotiated
                .as_ref()
                .is_some_and(|n| n.link_local_next_hop);
        validation_options.allow_scoped_unspecified_link_local_next_hop =
            self.is_scoped_link_local_peer();
        let mut validation_payload: Option<(u8, Vec<u8>)> = None;
        // The session-reset next-hop length check runs first so a weaker
        // validation error cannot mask it (RFC 7606 §3 (h)).
        let validation = self
            .check_ipv4_mp_next_hop_length(
                &parsed.attributes,
                update.map_or(&[][..], |update| &update.path_attributes[..]),
            )
            .and_then(|()| {
                rustbgpd_wire::validate::validate_update_attributes_with_context(
                    &parsed.attributes,
                    has_nlri,
                    has_body_nlri,
                    validation_options,
                )
                .map_err(|context| {
                    let reason = malformed_subcode_reason(context.error.subcode);
                    let mut error = context.error;
                    if error.subcode
                        == rustbgpd_wire::notification::update_subcode::INVALID_NEXT_HOP
                        && let Some(raw) = update.and_then(|update| {
                            raw_path_attribute(&update.path_attributes, context.type_code)
                        })
                    {
                        error.data = raw.to_vec();
                    }
                    (error, context.type_code, reason)
                })
            })
            .and_then(|()| {
                rustbgpd_wire::validate::validate_as_path_ceiling(
                    &parsed.attributes,
                    self.config.max_as_path_length,
                )
                .map_err(|error| {
                    (
                        error,
                        rustbgpd_wire::constants::attr_type::AS_PATH,
                        MalformedUpdateReason::AsPathLimit,
                    )
                })
            });
        if let Err((update_err, type_code, reason)) = validation {
            // A decoder-removed mandatory attribute already has its primary
            // cause. Do not label the resulting absence as a second independent
            // failure; retain the validator's protocol disposition below.
            // The summary WARN already names a decoder cause that removed
            // this attribute; do not report the same cause twice.
            if reason != MalformedUpdateReason::MissingWellKnown
                || !malformed.iter().any(|m| m.type_code == type_code)
            {
                causes.push((Some(type_code), reason));
                deferred.validation = Some((type_code, update_err.subcode, update_err.disposition));
            }
            if let Some(update) = update {
                self.debug_dump_malformed_update(update, || involved_nlri(&parsed));
            }
            if update_err.disposition == ErrorDisposition::SessionReset {
                self.log_malformed_update(
                    ErrorDisposition::SessionReset,
                    &deferred,
                    &malformed,
                    coalesced_duplicates,
                );
                record_malformed_update(
                    &self.metrics,
                    &self.peer_label,
                    &causes,
                    MalformedUpdateDisposition::SessionReset,
                );
                let notif = NotificationMessage::new(
                    NotificationCode::UpdateMessage,
                    update_err.subcode,
                    bytes::Bytes::from(update_err.data),
                );
                self.drive_fsm(Event::UpdateValidationError(notif)).await;
                return;
            }
            disposition = disposition.max(Some(update_err.disposition));
            validation_payload = Some((update_err.subcode, update_err.data));
        }
        // Normalize once, after wire diagnostics but before either import or
        // treat-as-withdraw can count an explicit withdrawal.
        if has_body_nlri && !parsed.withdrawn.is_empty() {
            remove_reannounced_withdrawals(&mut parsed);
        }
        // Apply the strongest RFC 7606 disposition. Attribute-discard needs no
        // action here — the offending attributes were already omitted from
        // `parsed.attributes` and the UPDATE proceeds without them (§2).
        // Treat-as-withdraw removes every route the UPDATE carries while the
        // session stays Established.
        if disposition >= Some(ErrorDisposition::TreatAsWithdraw) {
            // Judge NLRI content from the raw attribute only when needed here:
            // the decoder may drop every NLRI it carried (RFC 7606 §5.4
            // unsupported EVPN types, RFC 9135 §9.1.1 zero-length-MAC Type 2),
            // and NLRI that was encoded and parsed still makes treat-as-withdraw
            // the right action. A local replay has no raw form and nothing
            // dropped: its MP_REACH carries exactly the retained NLRI.
            let mp_reach_carries_nlri = update.map_or_else(
                || {
                    parsed.attributes.iter().any(|a| match a {
                        PathAttribute::MpReachNlri(mp) => mp_reach_announced_count(mp) != 0,
                        _ => false,
                    })
                },
                rustbgpd_wire::UpdateMessage::mp_reach_encodes_nlri,
            );
            // RFC 7606 §5.2: an UPDATE with path attributes but no reachable
            // NLRI encoded gives no confidence that its NLRI was parsed
            // successfully; for any error stronger than attribute-discard the
            // session-reset approach MUST be used instead. "Encoded" means
            // actual NLRI content — an MP_REACH_NLRI attribute carrying zero
            // NLRI counts as no reachable NLRI.
            if parsed.announced.is_empty() && !mp_reach_carries_nlri {
                warn!(
                    peer = %self.peer_label,
                    "treat-as-withdraw with no reachable NLRI — session reset (RFC 7606 §5.2)"
                );
                self.log_malformed_update(
                    ErrorDisposition::SessionReset,
                    &deferred,
                    &malformed,
                    coalesced_duplicates,
                );
                record_malformed_update(
                    &self.metrics,
                    &self.peer_label,
                    &causes,
                    MalformedUpdateDisposition::SessionReset,
                );
                if let Some(m) = malformed
                    .iter()
                    .find(|m| m.disposition == ErrorDisposition::TreatAsWithdraw)
                {
                    self.drive_fsm(Event::DecodeError(m.error.clone())).await;
                } else {
                    let (subcode, data) = validation_payload.unwrap_or((
                        rustbgpd_wire::notification::update_subcode::MALFORMED_ATTRIBUTE_LIST,
                        Vec::new(),
                    ));
                    let notif = NotificationMessage::new(
                        NotificationCode::UpdateMessage,
                        subcode,
                        bytes::Bytes::from(data),
                    );
                    self.drive_fsm(Event::UpdateValidationError(notif)).await;
                }
                return;
            }
            self.record_recoverable_nlri_discards(evpn_discarded, parsed.bgpls_nlri_discarded);
            let (warn, malformed_updates) = self.log_malformed_update(
                ErrorDisposition::TreatAsWithdraw,
                &deferred,
                &malformed,
                coalesced_duplicates,
            );
            if warn {
                let summary = treat_as_withdraw_summary(&parsed);
                warn!(
                    peer = %self.peer_label,
                    announced = summary.announced,
                    families = %summary.families,
                    next_hop = %summary.next_hop,
                    link_local_next_hop = ?summary.link_local_next_hop,
                    prefixes = ?summary.prefixes,
                    malformed_updates,
                    "treat-as-withdraw — withdrawing the routes carried in the malformed UPDATE"
                );
            }
            record_malformed_update(
                &self.metrics,
                &self.peer_label,
                &causes,
                MalformedUpdateDisposition::TreatAsWithdraw,
            );
            self.treat_update_as_withdraw(
                &parsed,
                ImportRejectReason::TreatAsWithdraw,
                None,
                record_wire_history,
            )
            .await;
            return;
        }
        self.record_recoverable_nlri_discards(evpn_discarded, parsed.bgpls_nlri_discarded);
        self.normalize_scoped_link_local_next_hops(&mut parsed);
        // draft-ietf-sidrops-aspa-verification-34 §5.1: rustbgpd applies the
        // RFC 4271 §6.3 first-AS check before ASPA verification and treats a
        // mismatch with the negotiated eBGP neighbor AS as withdraw (RFC 7606). For
        // an RFC 6793 OLD peer, `parse_revised` has already reconstructed the
        // effective path before this check; only a peer known as AS_TRANS is
        // compared with the received AS_PATH. Section 6.2 scopes ASPA
        // verification to IPv4/IPv6 unicast. Apply this before policy/ASPA
        // state so the disposition cannot depend on an operator policy or
        // cache snapshot.
        let has_unicast_announcements = (self.ipv4_body_eligible() && !parsed.announced.is_empty())
            || parsed.attributes.iter().any(|attr| {
                matches!(
                    attr,
                    PathAttribute::MpReachNlri(mp)
                        if matches!(mp.afi, Afi::Ipv4 | Afi::Ipv6)
                            && mp.safi == Safi::Unicast
                            && self.negotiated_families().contains(&(mp.afi, mp.safi))
                            && !mp.announced.is_empty()
                )
            });
        if let Some((received_first_as, neighbor_asn)) = self.aspa_first_as_mismatch(
            is_ebgp,
            has_unicast_announcements,
            &parsed.attributes,
            update.map(|u| u.path_attributes.as_ref()),
        ) {
            let (warn, malformed_updates) = self.log_malformed_update(
                ErrorDisposition::TreatAsWithdraw,
                &deferred,
                &malformed,
                coalesced_duplicates,
            );
            if warn {
                warn!(
                    peer = %self.peer_label,
                    received_first_as = ?received_first_as,
                    neighbor_asn,
                    malformed_updates,
                    "ASPA first-AS precondition failed; treating UPDATE as withdraw"
                );
            }
            causes.push((
                Some(rustbgpd_wire::constants::attr_type::AS_PATH),
                MalformedUpdateReason::AspaFirstAsMismatch,
            ));
            record_malformed_update(
                &self.metrics,
                &self.peer_label,
                &causes,
                MalformedUpdateDisposition::TreatAsWithdraw,
            );
            self.treat_update_as_withdraw(
                &parsed,
                ImportRejectReason::TreatAsWithdraw,
                Some("aspa_first_as_mismatch"),
                record_wire_history,
            )
            .await;
            return;
        }
        // AS_PATH loop detection (RFC 4271 §9.1.2): discard all
        // announcements if our local ASN appears in the AS_PATH more often
        // than `allow_own_as` permits (default: not at all). Each of our ASNs
        // has its own count. Withdrawals are still processed normally.
        let own_as_limit = usize::from(self.config.session_options.allow_own_as.unwrap_or(0));
        let as_path_loop = parsed.attributes.iter().any(|a| {
            if let PathAttribute::AsPath(as_path) = a {
                occurrences(as_path, self.config.peer.local_asn) > own_as_limit
                    || (self.config.peer.global_asn != 0
                        && self.config.peer.global_asn != self.config.peer.local_asn
                        && occurrences(as_path, self.config.peer.global_asn) > own_as_limit)
            } else {
                false
            }
        });
        // Route reflector loop detection (RFC 4456 §8):
        // - ORIGINATOR_ID matching our own router-id → loop
        // - Our cluster_id already in CLUSTER_LIST → loop
        //
        // ORIGINATOR_ID must be checked even when we are not operating as an
        // RR ourselves: a non-RR speaker can still receive reflected routes
        // from some other RR in the AS.
        //
        // Internal neighbors only. RFC 7606 §7.9/§7.10 discard both
        // attributes when they arrive from an external neighbor (the
        // normalization below), so they must not decide anything first:
        // otherwise an external peer's route is dropped as a reflection loop
        // merely because it carries our router ID or cluster ID. The check is
        // gated rather than moved after the normalization because for an
        // internal neighbor it deliberately sees the wire attributes even when
        // the operator's `discard_path_attributes` lists them.
        let originator_loop = !is_ebgp
            && parsed.attributes.iter().any(|a| {
                matches!(a, PathAttribute::OriginatorId(id) if *id == self.config.peer.local_router_id)
            });
        let cluster_loop = !is_ebgp
            && self.config.cluster_id.is_some_and(|cluster_id| {
                parsed.attributes.iter().any(
                    |a| matches!(a, PathAttribute::ClusterList(ids) if ids.contains(&cluster_id)),
                )
            });
        // RFC 4271 §6.3 / RFC 4760 §3. The body and MP_REACH can
        // have different next hops. Reject only the affected announcements.
        let body_next_hop = Self::body_next_hop(&parsed.attributes);
        let is_local = |hop: IpAddr| {
            if hop.is_unspecified() {
                return false;
            }
            match self.connection {
                Some(connection) => {
                    let local = connection.local.ip().to_canonical();
                    local != connection.remote.ip().to_canonical()
                        && (hop.to_canonical() == local
                            || Some(hop) == self.config.local_address
                            || Some(hop) == self.config.local_ipv6_nexthop.map(IpAddr::V6))
                }
                None => {
                    hop.to_canonical() != self.peer_ip.to_canonical()
                        && (Some(hop) == self.config.local_address
                            || Some(hop) == self.config.local_ipv6_nexthop.map(IpAddr::V6))
                }
            }
        };
        let self_body = has_body_nlri && self.ipv4_body_eligible() && is_local(body_next_hop);
        let self_mp = if has_mp_reach_attr {
            parsed.attributes.iter().find_map(|attr| {
                let PathAttribute::MpReachNlri(mp) = attr else {
                    return None;
                };
                if !self.negotiated_families().contains(&(mp.afi, mp.safi))
                    || mp_reach_announced_count(mp) == 0
                {
                    return None;
                }
                [Some(mp.next_hop), mp.link_local_next_hop.map(IpAddr::V6)]
                    .into_iter()
                    .flatten()
                    .find(|&hop| is_local(hop))
            })
        } else {
            None
        };
        // A reflector may return our own route with our own next hop. The loop
        // checks below withdraw it; that is not a malformed UPDATE.
        if from_wire
            && !(as_path_loop || originator_loop || cluster_loop)
            && let Some(next_hop) = self_mp.or(self_body.then_some(body_next_hop))
        {
            use rustbgpd_wire::constants::attr_type;
            if self.inbound_warning_due(InboundWarningClass::SelfNextHop).1 == 1 {
                warn!(peer = %self.peer_label, %next_hop, "local next hop; treating affected routes as withdrawn");
            }
            if self_body {
                causes.push((
                    Some(attr_type::NEXT_HOP),
                    MalformedUpdateReason::InvalidNextHop,
                ));
            }
            if self_mp.is_some() {
                causes.push((
                    Some(attr_type::MP_REACH_NLRI),
                    MalformedUpdateReason::InvalidNextHop,
                ));
            }
            disposition = Some(ErrorDisposition::TreatAsWithdraw);
        }
        if let Some(applied) = disposition {
            if !malformed.is_empty() || deferred.validation.is_some() {
                self.log_malformed_update(applied, &deferred, &malformed, coalesced_duplicates);
            }
            record_malformed_update(
                &self.metrics,
                &self.peer_label,
                &causes,
                malformed_disposition_label(applied),
            );
        }
        // 3. End-of-RIB detection (RFC 4724 §2), as the decoder found it in
        // the received bytes. A local replay is never a marker. RFC 8950 keeps
        // the IPv4 unicast marker on the classic empty UPDATE, also where a
        // scoped link-local session carries its routes in MP attributes.
        if from_wire
            && let Some((afi, safi)) = parsed.end_of_rib_family()
            && self.negotiated_families().contains(&(afi, safi))
        {
            if let Some(suppressed) = self.marker_log_due(afi, safi, MarkerLog::EorReceived) {
                if (afi, safi) == (Afi::Ipv4, Safi::Unicast) {
                    info!(peer = %self.peer_label, family = "ipv4_unicast", suppressed, "received End-of-RIB");
                } else {
                    info!(
                        peer = %self.peer_label,
                        afi = ?afi,
                        safi = ?safi,
                        suppressed,
                        "received End-of-RIB"
                    );
                }
            }
            self.received_eor_families.insert((afi, safi));
            let _ = self.send_to_rib(RibUpdate::EndOfRib {
                peer: self.rib_peer(),
                session_id: self.session_identity.id,
                afi,
                safi,
            });
            self.drive_fsm(Event::UpdateReceived).await;
            return;
        }
        // Nothing to apply: a marker for IPv4 unicast when it was not
        // negotiated, or attributes that the decoder ignored. A received one
        // still restarts the hold timer.
        if parsed.announced.is_empty()
            && parsed.withdrawn.is_empty()
            && parsed.attributes.is_empty()
            && malformed.is_empty()
        {
            if from_wire {
                self.drive_fsm(Event::UpdateReceived).await;
            }
            return;
        }
        // 4. Build routes from body NLRI (IPv4) and MP-BGP NLRI
        let now = Instant::now();
        let route_origin = if is_ebgp {
            rustbgpd_rib::RouteOrigin::Ebgp
        } else {
            rustbgpd_rib::RouteOrigin::Ibgp
        };
        let policy_route_type = Some(match route_origin {
            rustbgpd_rib::RouteOrigin::Local => RouteType::Local,
            rustbgpd_rib::RouteOrigin::Ibgp => RouteType::Internal,
            rustbgpd_rib::RouteOrigin::Ebgp => RouteType::External,
        });
        let policy_peer_asn = self.negotiated.as_ref().map(|n| n.peer_asn);
        let otc_action = otc_ingress_action(
            self.config.peer.local_role,
            policy_peer_asn,
            &parsed.attributes,
        );
        let otc_drop_unicast_announcements =
            matches!(otc_action, OtcIngressAction::DropUnicastAnnouncements(_));
        let mut otc_rejected_unicast = if otc_drop_unicast_announcements {
            self.eligible_unicast_announcements(&parsed)
        } else {
            Vec::new()
        };
        if let OtcIngressAction::DropUnicastAnnouncements(reason) = otc_action {
            self.observe_otc_ingress_block(&parsed, reason);
        }
        // ADR-0107: route-server strict-peer NEXT_HOP ownership. Inspects
        // the immutable decoded wire next-hop before import policy can
        // rewrite it (RFC 7948 §4.8). Skipped when OTC already dropped
        // this UPDATE's unicast announcements — the treat-as-withdraw
        // identity sets would be identical.
        let next_hop_ownership_rejection =
            if self.config.next_hop_ownership_strict_peer && !otc_drop_unicast_announcements {
                self.next_hop_ownership_violation(&parsed, body_next_hop)
            } else {
                None
            };
        let ownership_drop_unicast_announcements = next_hop_ownership_rejection.is_some();
        if self.config.next_hop_ownership_strict_peer && !ownership_drop_unicast_announcements {
            clear_unicast_link_local_companions(&mut parsed.attributes);
        }
        let mut ownership_rejected_unicast = if ownership_drop_unicast_announcements {
            self.eligible_unicast_announcements(&parsed)
        } else {
            Vec::new()
        };
        if let Some((reason, next_hop, link_local)) = next_hop_ownership_rejection {
            if !ownership_rejected_unicast.is_empty() {
                self.record_next_hop_ownership_blocked(
                    reason,
                    ownership_rejected_unicast.len() as u64,
                );
            }
            let (warn, warning_updates) =
                self.inbound_warning_due(InboundWarningClass::next_hop_ownership(reason));
            if warn {
                warn!(
                    peer = %self.peer_label,
                    reason = reason.as_str(),
                    next_hop = %next_hop,
                    link_local_next_hop = ?link_local,
                    rejected = ownership_rejected_unicast.len(),
                    prefixes = ?ownership_rejected_unicast,
                    warning_updates,
                    "strict-peer next-hop ownership rejected unicast announcements \
                     (ADR-0107); withdrawals still processed"
                );
            }
        }
        if as_path_loop {
            // Count every discarded announcement: eligible body NLRI plus
            // negotiated MP_REACH_NLRI families.
            let negotiated = self.negotiated_families();
            let rejected_count = if self.ipv4_body_eligible() {
                parsed.announced.len()
            } else {
                0
            } + parsed
                .attributes
                .iter()
                .filter_map(|a| match a {
                    PathAttribute::MpReachNlri(mp) if negotiated.contains(&(mp.afi, mp.safi)) => {
                        Some(mp_reach_announced_count(mp))
                    }
                    _ => None,
                })
                .sum::<usize>();
            debug!(
                peer = %self.peer_label,
                local_asn = self.config.peer.local_asn,
                rejected = rejected_count,
                "AS_PATH loop detected — discarding announcements"
            );
            self.metrics
                .record_as_path_loop_detected(&self.peer_label, rejected_count as u64);
            // Still process withdrawals (body + MP_UNREACH with negotiated-family check).
            // Covers unicast, FlowSpec, EVPN, and BGP-LS — the AS_PATH-loop branch must
            // not silently drop withdrawals for any family, or stale non-unicast state
            // accumulates downstream until the next session reset / refresh.
            self.treat_update_as_withdraw(
                &parsed,
                ImportRejectReason::AsPathLoop,
                None,
                record_wire_history,
            )
            .await;
            return;
        }
        if originator_loop || cluster_loop {
            let reason = if originator_loop {
                RrLoopReason::OriginatorId
            } else {
                RrLoopReason::ClusterList
            };
            debug!(
                peer = %self.peer_label,
                reason = reason.as_str(),
                "Route reflector loop detected — discarding announcements"
            );
            self.metrics.record_rr_loop_detected(&self.peer_label);
            // Still process withdrawals (same pattern as AS_PATH loop).
            // Covers unicast, FlowSpec, EVPN, and BGP-LS — the reflected-loop
            // detection must not silently drop withdrawals for any family,
            // or stale state accumulates downstream.
            self.treat_update_as_withdraw(
                &parsed,
                ImportRejectReason::RrLoop,
                Some(reason.as_str()),
                record_wire_history,
            )
            .await;
            return;
        }
        // ADR-0146: received VPN FlowSpec (AFI 1/2 / SAFI 134) is decoded so
        // framing and malformed input are exact, then discarded before the
        // Adj-RIB-In: no later stage reads its NLRI vectors. Counted only
        // here, once every UPDATE-level gate (RFC 7606 disposition,
        // validation, loop detection) has let the UPDATE through, so a reset
        // or treat-as-withdraw UPDATE is not also reported as discarded.
        if self
            .negotiated_families()
            .iter()
            .any(|(_, safi)| *safi == Safi::FlowSpecVpn)
        {
            for attr in &parsed.attributes {
                let (afi, safi, discarded) = match attr {
                    PathAttribute::MpReachNlri(mp) => {
                        (mp.afi, mp.safi, mp.vpn_flowspec_announced.len())
                    }
                    PathAttribute::MpUnreachNlri(mp) => {
                        (mp.afi, mp.safi, mp.vpn_flowspec_withdrawn.len())
                    }
                    _ => continue,
                };
                if discarded > 0 && self.negotiated_families().contains(&(afi, safi)) {
                    debug!(
                        peer = %self.peer_label,
                        family = rustbgpd_wire::family_label(afi, safi),
                        discarded,
                        "discarded received VPN FlowSpec NLRIs; only local origination is supported"
                    );
                    self.metrics.record_vpn_flowspec_nlri_discarded(
                        &self.peer_label,
                        u64::try_from(discarded).unwrap_or(u64::MAX),
                    );
                }
            }
        }
        // Normalize the attributes that policy and the RIB are allowed to
        // observe. MP_REACH/MP_UNREACH are per-UPDATE framing, not per-route
        // attributes. RFC 4271 §5.1.5 also requires a LOCAL_PREF received
        // from an external peer to be ignored (rustbgpd has no confederation
        // exception), so strip it before policy context, explain caching, and
        // every family-specific stored-route path. Import policy may still add
        // a locally configured LOCAL_PREF via `materialize_attrs` below.
        //
        // RFC 7606 §7.9/§7.10: ORIGINATOR_ID and CLUSTER_LIST received from an
        // external neighbor SHALL be discarded (attribute discard). The decoder
        // only removes the length and Partial-only error cases, so a
        // well-formed one survives to this point; a wrong Optional/Transitive
        // flag class already returned above as treat-as-withdraw (§3 (c)).
        // Both feed best-path selection, so they are removed here, in
        // the one attribute set every family path below is built from
        // (`RouteAttrBundle`), and counted with the configured discards. An
        // attribute that is also in `discard_path_attributes` counts once.
        //
        // The pre-policy BMP tap deliberately retains the original wire
        // attribute: `process_read_buffer` emits its byte-exact raw UPDATE
        // before calling `process_update`, matching RFC 7854's unprocessed
        // Adj-RIB-In view.
        let retention_active = self
            .validation_retention
            .as_ref()
            .is_some_and(ValidationRetention::retains_input);
        let inputs_before = self.inputs_before_first_route(&parsed);
        let drop_origin_validation_state = is_ebgp
            && !self.config.route_server_client
            && !self.config.accept_origin_validation_state;
        // A route server passes its clients' communities on unmodified
        // (RFC 7947 §2.2.4).
        if !self.config.route_server_client
            && !drop_origin_validation_state
            && let Some(state) = normalize_origin_validation_state(&mut parsed.attributes)
        {
            let (warn, warning_updates) =
                self.inbound_warning_due(InboundWarningClass::OriginValidationState);
            if warn {
                warn!(
                    peer = %self.peer_label,
                    state,
                    warning_updates,
                    "discarded undefined RFC 8097 origin validation state; routes kept"
                );
            }
        }
        let mut discarded_type_codes = std::collections::BTreeMap::<u8, u64>::new();
        let mut route_attrs = Vec::with_capacity(parsed.attributes.len());
        let mut mp_attrs = Vec::new();
        // When validation retention is off (the common path), move non-MP
        // attributes directly out of the owned parse into `route_attrs` and
        // move MP attributes into `mp_attrs`. Validation retention needs the
        // pre-discard / pre-eBGP-LocalPref attribute list for later replay, so
        // it retains `parsed.attributes` and clones into `route_attrs`.
        let retained_source: Vec<PathAttribute> = if retention_active {
            for attr in &parsed.attributes {
                if self.discards_attribute(is_ebgp, attr.type_code()) {
                    *discarded_type_codes.entry(attr.type_code()).or_default() += 1;
                }
                route_attrs.extend(self.policy_attribute(is_ebgp, attr));
            }
            parsed.attributes
        } else {
            for attr in parsed.attributes {
                let discarded = self.discards_attribute(is_ebgp, attr.type_code());
                if discarded {
                    *discarded_type_codes.entry(attr.type_code()).or_default() += 1;
                }
                if matches!(
                    attr,
                    PathAttribute::MpReachNlri(_) | PathAttribute::MpUnreachNlri(_)
                ) {
                    mp_attrs.push(attr);
                    continue;
                }
                if discarded || (is_ebgp && matches!(attr, PathAttribute::LocalPref(_))) {
                    continue;
                }
                if drop_origin_validation_state {
                    route_attrs.extend(strip_origin_validation_state(attr));
                } else {
                    route_attrs.push(attr);
                }
            }
            Vec::new()
        };
        // A local replay re-normalizes retained input; its discards were
        // counted when the UPDATE was received.
        for (type_code, removed_occurrences) in
            discarded_type_codes.into_iter().filter(|_| from_wire)
        {
            self.metrics.record_path_attribute_discarded(
                &self.peer_label,
                type_code,
                removed_occurrences,
            );
            debug!(
                peer = %self.peer_label,
                type_code,
                removed_occurrences,
                external_neighbor_rule = external_neighbor_discard(is_ebgp, type_code),
                "discarded inbound path attribute"
            );
        }
        // Canonical per-family attribute sets, each behind an `Arc` so the
        // accepted-route loops below can share them (one `Arc` bump per
        // NLRI) instead of deep-cloning per route when policy makes no
        // modifications. See `RouteAttrBundle` / `materialize_attrs`.
        // `local_asn_mode = "prepend-both"` prepends the session's `local_asn`
        // after wire checks (first-AS, loop, OTC, max-length) and after
        // `retained_source` captures the raw wire attributes for pre-policy
        // inspection and replay, so import policy and RIB storage see
        // `[local_asn, ...]` while RPKI/ASPA validation and
        // `Route.received_as_path` keep the original wire path.
        let inbound_local_asn_prepend = self.inbound_local_asn_prepend(is_ebgp);
        let inbound_local_asn_prepended = inbound_local_asn_prepend.is_some();
        let wire_as_path_owned = inbound_local_asn_prepend
            .map(|local_asn| prepend_local_asn_to_route_attrs(&mut route_attrs, local_asn));
        let otc_add = match otc_action {
            OtcIngressAction::Add(asn) => Some(asn),
            _ => None,
        };
        let mut attr_bundle = RouteAttrBundle::new(&route_attrs, otc_add);
        if self.config.route_server_client {
            attr_bundle = attr_bundle.received_from_route_server_client();
        }
        let mut import_attr_memo = ImportAttrMemo::default();
        // Single pass over the (MP-filtered) attribute vector pulls every
        // policy-context field the RouteContext sites read — replacing
        // what used to be eight independent attribute scans. Built from
        // `route_attrs`, NOT `unicast_route_attrs`: the OTC attribute is
        // appended to the unicast clone only and must not leak into the
        // policy summary (matches pre-refactor behavior). `parsed_as_path`
        // / `origin_asn` feed ASPA (per-family) and RPKI (per-prefix)
        // validation below.
        let explain_enabled = self.import_explain_enabled;
        let explain_evictions_before = self.import_decision_cache.evictions_since_reset();
        let policy_summary =
            PolicyAttrSummary::from_route_attrs(&route_attrs, self.import_needs_as_path_string);
        let cached_policy_context = explain_enabled
            .then(|| Arc::new(policy_summary.to_cached_context(self.import_policy.as_ref())));
        // A scrub can remove every received community. Keep just the last
        // result across body and MP decisions, never across UPDATEs.
        let mut previous: Option<Arc<RouteModifications>> = None;
        let mut cached_modifications = |mods: &RouteModifications| {
            if mods.is_empty() {
                previous = None;
                return Arc::clone(&EMPTY_MODIFICATIONS);
            }
            if let Some(last) = &previous
                && last.same_as(mods)
            {
                return Arc::clone(last);
            }
            Arc::clone(previous.insert(Arc::new(mods.clone())))
        };
        let PolicyAttrSummary {
            extended_communities: update_ecs,
            communities: update_communities,
            large_communities: update_large_communities,
            as_path_str: aspath_str,
            as_path_len: aspath_len,
            as_path: parsed_as_path,
            origin_asn,
            local_pref: policy_local_pref,
            med: policy_med,
        } = policy_summary;
        // RFC 6811 §2 origin AS for RPKI validation only: an absent or empty
        // AS_PATH from an iBGP peer validates against this session's local
        // ASN; an empty eBGP path or an AS_SET-final path has origin NONE.
        // `RouteContext.origin_asn` keeps the wire-derived `origin_asn`
        // unchanged.
        let validation_as_path = match wire_as_path_owned.as_ref() {
            Some(wire) => wire.as_ref(),
            None => parsed_as_path,
        };
        let rpki_origin_asn = rustbgpd_rpki::rpki_origin(
            validation_as_path,
            (!is_ebgp).then_some(self.config.peer.local_asn),
        );
        // Borrow the current RPKI/ASPA validation snapshot for import policy.
        // Cloning is cheap (two Arc::clone). Falls back to NotFound/Unknown
        // when no RPKI is configured.
        let validation = self.validation_rx.as_ref().map(|rx| rx.borrow().clone());
        #[cfg(test)]
        if let Some(then) = self.after_validation_read.take() {
            then();
        }
        // Compute ASPA state once per UPDATE for the IPv4-unicast body NLRI
        // surface. Other families compute their own state inside the
        // MP_REACH_NLRI handling below — draft-ietf-sidrops-aspa-
        // verification-34 §6.2 limits validation to IPv4/IPv6 unicast,
        // and `ValidationSnapshot::validate_aspa` returns `Unknown` for
        // every other family.
        //
        // Sections 5.5 and 5.6 require the most recent AS in `AS_PATH`
        // to equal the negotiated neighbor ASN, with a transparent-route-
        // server-client exception. The context carries the neighbor ASN
        // unless the peer is known only as AS_TRANS; a configured role selects
        // verification direction, not whether the first-AS precondition
        // applies.
        let aspa_context = self.aspa_validation_context();
        let aspa_context_id = self.aspa_context_id();
        let now_received_at = ReceivedAt::from_instant(now);
        let receive_stamp = |prefix: Prefix, path_id: u32| {
            replay_received_at
                .and_then(|times| times.get(&(prefix, path_id)).copied())
                .unwrap_or(now_received_at)
        };
        // Section 6.2 excludes iBGP. Import policy and the RIB both see
        // Unknown on these sessions.
        let validate_aspa = |family| {
            if !is_ebgp {
                return rustbgpd_rpki::AspaVerificationResult {
                    state: rustbgpd_wire::AspaValidation::Unknown,
                    invalid_hop: None,
                };
            }
            validation.as_ref().map_or(
                rustbgpd_rpki::AspaVerificationResult {
                    state: rustbgpd_wire::AspaValidation::Unknown,
                    invalid_hop: None,
                },
                |v| v.validate_aspa_detailed(validation_as_path, family, aspa_context),
            )
        };
        let body_aspa = validate_aspa((Afi::Ipv4, Safi::Unicast));
        let body_aspa_state = body_aspa.state;
        let ipv4_body_eligible = self.ipv4_body_eligible();
        if !ipv4_body_eligible && (!parsed.announced.is_empty() || !parsed.withdrawn.is_empty()) {
            if self.is_scoped_link_local_peer() {
                let (warn, warning_updates) =
                    self.inbound_warning_due(InboundWarningClass::ScopedIpv4Body);
                if warn {
                    warn!(
                        peer = %self.peer_label,
                        warning_updates,
                        "Ignoring IPv4 body NLRI from scoped link-local peer; RFC 8950 requires MP_REACH_NLRI"
                    );
                }
            } else {
                let (warn, warning_updates) =
                    self.inbound_warning_due(InboundWarningClass::UnnegotiatedIpv4Body);
                if warn {
                    warn!(
                        peer = %self.peer_label,
                        warning_updates,
                        "Ignoring IPv4 body NLRI for non-negotiated IPv4 unicast family"
                    );
                }
            }
        }
        // Body NLRI routes (IPv4). `import_decisions` collects every
        // evaluation — permit and deny — for the ADR-0073 explain cache.
        // The closure only borrows `self` immutably, so we accumulate
        // here and drain into `self.import_decision_cache` (a `&mut`
        // borrow) after the `.collect()` completes.
        //
        // A disabled cache skips both the UPDATE snapshot and the
        // per-decision modification lookup.
        let mut import_decisions: Vec<(ImportDecisionKey, CachedDecision)> = Vec::new();
        // LAN-472: policy denies retained for the looking-glass reject
        // surface, accumulated here (body-NLRI closure borrows `self`
        // immutably) and drained into the bounded store after the
        // explicit-withdrawal removal pass below. Entry construction
        // happens only on an actual deny, so the clean permit path pays
        // nothing.
        let retention_enabled = self.reject_retention_enabled;
        // One bounded attribute summary per UPDATE for policy denies (the
        // prepared path after `prepend-both`) and a separate wire-path
        // summary for pre-policy gates (OTC, invalid next hop/multicast,
        // next-hop ownership). Both initialize lazily on first reject.
        let reject_proto_attrs = (parsed_as_path, update_communities, update_large_communities);
        let mut reject_proto: Option<RejectedRouteEntry> = None;
        let gate_reject_proto_attrs = (
            validation_as_path,
            update_communities,
            update_large_communities,
        );
        let mut gate_reject_proto: Option<RejectedRouteEntry> = None;
        let mut rejected_retained: Vec<(Prefix, u32, RejectedRouteEntry)> = Vec::new();
        // RFC 9324: every unicast identity this UPDATE evaluates, with the
        // retained entry for validation-dependent ones (`None` = forget).
        let mut retention_evaluated: Vec<EvaluatedRoute> = Vec::new();
        // A denied announcement replaces any prior accepted path under the
        // same wire identity; retire it after explicit withdrawals below.
        let mut denied_unicast: Vec<(Prefix, u32)> = Vec::new();
        // With the next hop, and whether that hop is the reason.
        let mut invalid_unicast: Vec<((Prefix, u32), IpAddr, bool)> = Vec::new();
        let mut multicast = None;
        let mut import_local_addr = LazyLocalAddr::default();
        let extended_nexthop_ipv4 = self.use_extended_nexthop_ipv4();
        let mut announced: Vec<Route> = if !ipv4_body_eligible
            || otc_drop_unicast_announcements
            || ownership_drop_unicast_announcements
        {
            Vec::new()
        } else {
            parsed
                .announced
                .iter()
                .filter_map(|entry| {
                    let prefix = Prefix::V4(entry.prefix);
                    if self_body || multicast_destination(prefix) {
                        if !self_body {
                            multicast.get_or_insert(prefix);
                        }
                        invalid_unicast.push(((prefix, entry.path_id), body_next_hop, self_body));
                        return None;
                    }
                    let rpki_state = validation
                        .as_ref()
                        .map_or(rustbgpd_wire::RpkiValidation::NotFound, |v| {
                            v.validate_rpki(&prefix, rpki_origin_asn)
                        });
                    let ctx = RouteContext {
                        prefix: Some(prefix),
                        next_hop: Some(body_next_hop),
                        extended_communities: update_ecs,
                        communities: update_communities,
                        large_communities: update_large_communities,
                        as_path_str: &aspath_str,
                        as_path: parsed_as_path,
                        as_path_len: aspath_len,
                        origin_asn,
                        validation_state: rpki_state,
                        aspa_state: body_aspa_state,
                        peer_address: Some(self.peer_ip),
                        peer_asn: policy_peer_asn,
                        peer_group: self.config.peer_group.as_deref(),
                        route_type: policy_route_type,
                        family: Some(RouteFamily::Ipv4Unicast),
                        evpn_route_type: None,
                        local_pref: policy_local_pref,
                        med: policy_med,
                    };
                    let (result, evaluation, reject_term) = if retention_enabled {
                        rustbgpd_policy::evaluate_chain_with_reject_term(
                            self.import_policy.as_ref(),
                            &ctx,
                        )
                    } else {
                        let (result, evaluation) = rustbgpd_policy::evaluate_chain_with_attribution(
                            self.import_policy.as_ref(),
                            &ctx,
                        );
                        (result, evaluation, None)
                    };
                    record_import_policy_eval(
                        &self.metrics,
                        &self.peer_label,
                        &evaluation,
                        &mut import_policy_routes_permitted,
                        &mut import_policy_routes_denied,
                    );
                    // Record before the permit gate so explain includes denies.
                    if let Some(policy_context) = cached_policy_context.as_ref() {
                        import_decisions.push((
                            ImportDecisionKey {
                                afi: Afi::Ipv4,
                                safi: Safi::Unicast,
                                prefix,
                                path_id: entry.path_id,
                            },
                            CachedDecision {
                                outcome: result.action.into(),
                                matched_policy: evaluation.matched_policy.clone(),
                                rpki: rpki_state,
                                aspa: body_aspa_state,
                                policy_context: Arc::clone(policy_context),
                                next_hop: Some(body_next_hop),
                                modifications: cached_modifications(&result.modifications),
                                evaluated_at: SystemTime::now(),
                                policy_generation: self.import_policy_generation,
                            },
                        ));
                    }
                    if result.action != rustbgpd_policy::PolicyAction::Permit {
                        if retention_enabled {
                            let proto = reject_proto.get_or_insert_with(|| {
                                self.build_rejected_route_prototype(reject_proto_attrs)
                            });
                            let mut reject_entry = proto.clone();
                            reject_entry.detail = policy_reject_detail(
                                evaluation.matched_policy.as_deref(),
                                reject_term.as_deref(),
                            );
                            reject_entry.next_hop = Some(body_next_hop);
                            reject_entry.rpki = Some(rpki_state);
                            reject_entry.aspa = Some(body_aspa_state);
                            reject_entry.aspa_invalid_hop = body_aspa.invalid_hop;
                            rejected_retained.push((prefix, entry.path_id, reject_entry));
                        }
                        if retention_active {
                            let verdict = self.denied_verdict(&ctx);
                            retention_evaluated.push((
                                (prefix, entry.path_id),
                                verdict.map(|verdict| (RetainedReach::Body, verdict)),
                            ));
                        }
                        denied_unicast.push((prefix, entry.path_id));
                        return None;
                    }
                    if retention_active {
                        retention_evaluated.push((
                            (prefix, entry.path_id),
                            Some((RetainedReach::Body, RetainedVerdict::Accepted)),
                        ));
                    }
                    let (attrs, nh_action) =
                        import_attr_memo.materialize(attr_bundle.unicast(), &result.modifications);
                    let next_hop = resolve_import_nexthop(
                        nh_action.as_ref(),
                        body_next_hop,
                        prefix,
                        self.read_half.as_ref(),
                        &mut import_local_addr,
                        extended_nexthop_ipv4,
                        &self.config,
                    );
                    // Without a next-hop action the stored NEXT_HOP is the
                    // received one, so only a rewrite can leave it stale.
                    let attrs = if nh_action.is_some() {
                        import_attr_memo.align_next_hop(attrs, next_hop)
                    } else {
                        attrs
                    };
                    Some(Route {
                        prefix,
                        next_hop,
                        link_local_next_hop: None,
                        next_hop_scope: self.link_local_next_hop_scope(next_hop, None),
                        peer: self.rib_peer(),
                        received_as_path: import_attr_memo.received_path_override(
                            validation_as_path,
                            &attrs,
                            &result.modifications,
                            inbound_local_asn_prepended,
                        ),
                        attributes: attrs,
                        received_at: receive_stamp(prefix, entry.path_id),
                        origin_type: route_origin,
                        peer_router_id: self
                            .negotiated
                            .as_ref()
                            .map_or(Ipv4Addr::UNSPECIFIED, |n| n.peer_router_id),
                        is_stale: false,
                        status: rustbgpd_rib::route::PathStatus::default(),
                        path_id: entry.path_id,
                        validation_state: rpki_state,
                        aspa_state: body_aspa_state,
                        aspa_context: aspa_context_id,
                    })
                })
                .collect()
        };
        // Drain the collected import decisions into the per-session
        // explain cache (ADR-0073). Now that the `.collect()` above has
        // released its immutable borrow of `self`, the `&mut
        // self.import_decision_cache` borrow is free.
        for (key, decision) in import_decisions {
            self.import_decision_cache.insert(key, decision);
        }
        // Body withdrawn routes (IPv4) — carry path_id for Add-Path peers
        let mut withdrawn: Vec<(Prefix, u32)> = if ipv4_body_eligible {
            parsed
                .withdrawn
                .iter()
                .map(|e| (Prefix::V4(e.prefix), e.path_id))
                .collect()
        } else {
            Vec::new()
        };
        let body_withdrawals = withdrawn.len();
        // MP-BGP NLRI from attributes. The MP families read the
        // body-NEXT_HOP-stripped variants from `attr_bundle` (`mp` for
        // FlowSpec / EVPN, `mp_unicast` for unicast) — each is stripped
        // once, when it is first read.
        let mut flowspec_announced: Vec<FlowSpecRoute> = Vec::new();
        let mut flowspec_withdrawn: Vec<FlowSpecKey> = Vec::new();
        let mut denied_flowspec: Vec<FlowSpecKey> = Vec::new();
        let mut evpn_announced: Vec<EvpnRibRoute> = Vec::new();
        let mut evpn_withdrawn: Vec<EvpnRouteKey> = Vec::new();
        let mut denied_mp = RejectedMp::default();
        let mut bgpls_announced: Vec<BgpLsRibRoute> = Vec::new();
        let mut bgpls_withdrawn: Vec<BgpLsRouteKey> = Vec::new();
        let mut vpn_announced: Vec<VpnRibRoute> = Vec::new();
        let mut vpn_withdrawn: Vec<VpnRibRouteKey> = Vec::new();
        let mut labeled_announced: Vec<LabeledRibRoute> = Vec::new();
        let mut labeled_withdrawn: Vec<LabeledRibRouteKey> = Vec::new();
        let mut rtc_announced: Vec<RtcRibRoute> = Vec::new();
        let mut rtc_withdrawn: Vec<RtcRibRouteKey> = Vec::new();
        let mp_iter = if retention_active {
            retained_source.as_slice()
        } else {
            mp_attrs.as_slice()
        };
        for attr in mp_iter {
            match attr {
                PathAttribute::MpReachNlri(mp) => {
                    let family = (mp.afi, mp.safi);
                    if !self.negotiated_families().contains(&family) {
                        let (warn, warning_updates) =
                            self.inbound_warning_due(InboundWarningClass::UnnegotiatedMpReach);
                        if warn {
                            warn!(
                                peer = %self.peer_label,
                                afi = ?mp.afi,
                                safi = ?mp.safi,
                                warning_updates,
                                "Ignoring MP_REACH_NLRI for non-negotiated family"
                            );
                        }
                        continue;
                    }
                    if let Some(hop) = self_mp {
                        if !otc_drop_unicast_announcements && !ownership_drop_unicast_announcements
                        {
                            invalid_unicast.extend(
                                mp.announced
                                    .iter()
                                    .map(|e| ((e.prefix, e.path_id), hop, true)),
                            );
                        }
                        denied_mp.reject(mp);
                        continue;
                    }
                    // ASPA state for this MP_REACH family. Per §6.2,
                    // `ValidationSnapshot::validate_aspa` returns `Unknown` for
                    // anything outside IPv4/IPv6 unicast — so FlowSpec and
                    // EVPN announcements below propagate `Unknown` even when
                    // an ASPA table is loaded, without any extra branching.
                    let mp_aspa = validate_aspa(family);
                    let mp_aspa_state = mp_aspa.state;
                    if mp.safi == Safi::FlowSpec {
                        // FlowSpec announced routes — no next-hop (NH len = 0)
                        for rule in &mp.flowspec_announced {
                            // Apply import policy using the destination prefix
                            // component (if present) for prefix matching.
                            let dest_prefix = rule.destination_prefix();
                            let ctx = RouteContext {
                                prefix: dest_prefix,
                                next_hop: None,
                                extended_communities: update_ecs,
                                communities: update_communities,
                                large_communities: update_large_communities,
                                as_path_str: &aspath_str,
                                as_path: parsed_as_path,
                                as_path_len: aspath_len,
                                origin_asn,
                                validation_state: validation
                                    .as_ref()
                                    .zip(dest_prefix.as_ref())
                                    .map_or(
                                        rustbgpd_wire::RpkiValidation::NotFound,
                                        |(v, prefix)| v.validate_rpki(prefix, rpki_origin_asn),
                                    ),
                                aspa_state: mp_aspa_state,
                                peer_address: Some(self.peer_ip),
                                peer_asn: policy_peer_asn,
                                peer_group: self.config.peer_group.as_deref(),
                                route_type: policy_route_type,
                                // Typed family from the MP_REACH AFI/SAFI (LAN-295).
                                family: RouteFamily::from_afi_safi(mp.afi, mp.safi),
                                evpn_route_type: None,
                                local_pref: policy_local_pref,
                                med: policy_med,
                            };
                            let (result, evaluation) =
                                rustbgpd_policy::evaluate_chain_with_attribution(
                                    self.import_policy.as_ref(),
                                    &ctx,
                                );
                            record_import_policy_eval(
                                &self.metrics,
                                &self.peer_label,
                                &evaluation,
                                &mut import_policy_routes_permitted,
                                &mut import_policy_routes_denied,
                            );
                            if result.action == rustbgpd_policy::PolicyAction::Permit {
                                // Every rule of this UPDATE that policy leaves
                                // unmodified shares the canonical `mp` set; equal
                                // modifications share one modified set. FlowSpec
                                // has no next hop, so the policy action is unused.
                                let (attrs, _) = import_attr_memo
                                    .materialize(attr_bundle.mp(), &result.modifications);
                                flowspec_announced.push(FlowSpecRoute {
                                    rule: rule.clone(),
                                    afi: mp.afi,
                                    rd: None,
                                    peer: self.rib_peer(),
                                    received_as_path: import_attr_memo.received_path_override(
                                        validation_as_path,
                                        &attrs,
                                        &result.modifications,
                                        inbound_local_asn_prepended,
                                    ),
                                    attributes: attrs,
                                    received_at: now,
                                    origin_type: route_origin,
                                    peer_router_id: self
                                        .negotiated
                                        .as_ref()
                                        .map_or(Ipv4Addr::UNSPECIFIED, |n| n.peer_router_id),
                                    is_stale: false,
                                    is_llgr_stale: false,
                                    path_id: 0,
                                });
                            } else {
                                denied_flowspec.push(FlowSpecKey {
                                    afi: mp.afi,
                                    rd: None,
                                    rule: rule.clone(),
                                });
                            }
                        }
                        continue;
                    }
                    if mp.safi == Safi::Evpn {
                        // EVPN Types 1-4 are prefixless for policy purposes;
                        // Type 5 carries a real IP prefix (RFC 9136).
                        for route in &mp.evpn_announced {
                            let policy_prefix = match route {
                                rustbgpd_wire::EvpnRoute::IpPrefix(t5) => match t5.prefix {
                                    rustbgpd_wire::EvpnIpPrefixValue::V4(p) => Some(Prefix::V4(p)),
                                    rustbgpd_wire::EvpnIpPrefixValue::V6(p) => Some(Prefix::V6(p)),
                                },
                                _ => None,
                            };
                            let ctx = RouteContext {
                                prefix: policy_prefix,
                                next_hop: Some(mp.next_hop),
                                extended_communities: update_ecs,
                                communities: update_communities,
                                large_communities: update_large_communities,
                                as_path_str: &aspath_str,
                                as_path: parsed_as_path,
                                as_path_len: aspath_len,
                                origin_asn,
                                validation_state: rustbgpd_wire::RpkiValidation::NotFound,
                                aspa_state: mp_aspa_state,
                                peer_address: Some(self.peer_ip),
                                peer_asn: policy_peer_asn,
                                peer_group: self.config.peer_group.as_deref(),
                                route_type: policy_route_type,
                                // Typed family from the MP_REACH AFI/SAFI (LAN-295).
                                family: RouteFamily::from_afi_safi(mp.afi, mp.safi),
                                evpn_route_type: Some(route.route_type()),
                                local_pref: policy_local_pref,
                                med: policy_med,
                            };
                            let (result, evaluation) =
                                rustbgpd_policy::evaluate_chain_with_attribution(
                                    self.import_policy.as_ref(),
                                    &ctx,
                                );
                            record_import_policy_eval(
                                &self.metrics,
                                &self.peer_label,
                                &evaluation,
                                &mut import_policy_routes_permitted,
                                &mut import_policy_routes_denied,
                            );
                            if result.action == rustbgpd_policy::PolicyAction::Permit {
                                // EVPN uses mp.next_hop, not the policy nh_action.
                                let (attrs, _) = import_attr_memo
                                    .materialize(attr_bundle.mp(), &result.modifications);
                                evpn_announced.push(EvpnRibRoute {
                                    route: route.clone(),
                                    next_hop: mp.next_hop,
                                    link_local_next_hop: mp.link_local_next_hop,
                                    peer: self.rib_peer(),
                                    attributes: attrs,
                                    received_at: now,
                                    origin_type: route_origin,
                                    peer_router_id: self
                                        .negotiated
                                        .as_ref()
                                        .map_or(Ipv4Addr::UNSPECIFIED, |n| n.peer_router_id),
                                    is_stale: false,
                                    is_llgr_stale: false,
                                });
                            } else {
                                denied_mp.evpn.push(route.key());
                            }
                        }
                        continue;
                    }
                    if let Some(bgpls_family) = bgpls_family_from_safi(mp.safi) {
                        // BGP-LS announced routes — opaque topology objects,
                        // not unicast prefixes. Prefix predicates therefore do
                        // not match; AS_PATH/community/RT predicates still
                        // operate on the real path attributes.
                        for nlri in &mp.bgpls_announced {
                            let ctx = RouteContext {
                                prefix: None,
                                next_hop: Some(mp.next_hop),
                                extended_communities: update_ecs,
                                communities: update_communities,
                                large_communities: update_large_communities,
                                as_path_str: &aspath_str,
                                as_path: parsed_as_path,
                                as_path_len: aspath_len,
                                origin_asn,
                                validation_state: rustbgpd_wire::RpkiValidation::NotFound,
                                aspa_state: mp_aspa_state,
                                peer_address: Some(self.peer_ip),
                                peer_asn: policy_peer_asn,
                                peer_group: self.config.peer_group.as_deref(),
                                route_type: policy_route_type,
                                // Typed family from the MP_REACH AFI/SAFI (LAN-295).
                                family: RouteFamily::from_afi_safi(mp.afi, mp.safi),
                                evpn_route_type: None,
                                local_pref: policy_local_pref,
                                med: policy_med,
                            };
                            let (result, evaluation) =
                                rustbgpd_policy::evaluate_chain_with_attribution(
                                    self.import_policy.as_ref(),
                                    &ctx,
                                );
                            record_import_policy_eval(
                                &self.metrics,
                                &self.peer_label,
                                &evaluation,
                                &mut import_policy_routes_permitted,
                                &mut import_policy_routes_denied,
                            );
                            if result.action == rustbgpd_policy::PolicyAction::Permit {
                                let (attrs, _) = import_attr_memo
                                    .materialize(attr_bundle.mp(), &result.modifications);
                                bgpls_announced.push(BgpLsRibRoute {
                                    family: bgpls_family,
                                    nlri: nlri.clone(),
                                    next_hop: mp.next_hop,
                                    peer: self.rib_peer(),
                                    attributes: attrs,
                                    received_at: now,
                                    origin_type: route_origin,
                                    peer_router_id: self
                                        .negotiated
                                        .as_ref()
                                        .map_or(Ipv4Addr::UNSPECIFIED, |n| n.peer_router_id),
                                    is_stale: false,
                                    is_llgr_stale: false,
                                    path_id: 0,
                                });
                            } else {
                                denied_mp.bgpls.push(BgpLsRouteKey {
                                    family: bgpls_family,
                                    nlri: nlri.key(),
                                    path_id: 0,
                                });
                            }
                        }
                        continue;
                    }
                    if mp.safi == Safi::MplsVpn {
                        // VPNv4/VPNv6 announced routes (RFC 4364 / RFC 4659).
                        // Unlike BGP-LS, the policy context carries the real
                        // inner prefix (ADR-0077 honest policy context).
                        for entry in &mp.vpn_announced {
                            let ctx = RouteContext {
                                prefix: Some(vpn_inner_prefix(&entry.nlri.prefix)),
                                next_hop: Some(mp.next_hop),
                                extended_communities: update_ecs,
                                communities: update_communities,
                                large_communities: update_large_communities,
                                as_path_str: &aspath_str,
                                as_path: parsed_as_path,
                                as_path_len: aspath_len,
                                origin_asn,
                                validation_state: rustbgpd_wire::RpkiValidation::NotFound,
                                aspa_state: mp_aspa_state,
                                peer_address: Some(self.peer_ip),
                                peer_asn: policy_peer_asn,
                                peer_group: self.config.peer_group.as_deref(),
                                route_type: policy_route_type,
                                // Typed family from the MP_REACH AFI/SAFI (LAN-295).
                                family: RouteFamily::from_afi_safi(mp.afi, mp.safi),
                                evpn_route_type: None,
                                local_pref: policy_local_pref,
                                med: policy_med,
                            };
                            let (result, evaluation) =
                                rustbgpd_policy::evaluate_chain_with_attribution(
                                    self.import_policy.as_ref(),
                                    &ctx,
                                );
                            record_import_policy_eval(
                                &self.metrics,
                                &self.peer_label,
                                &evaluation,
                                &mut import_policy_routes_permitted,
                                &mut import_policy_routes_denied,
                            );
                            if result.action == rustbgpd_policy::PolicyAction::Permit {
                                let (attrs, _) = import_attr_memo
                                    .materialize(attr_bundle.mp(), &result.modifications);
                                vpn_announced.push(VpnRibRoute {
                                    nlri: entry.nlri.clone(),
                                    next_hop: mp.next_hop,
                                    // Keep the two-address link-local half
                                    // with its receiving interface; export
                                    // re-emits it only on that link.
                                    link_local_next_hop: mp.link_local_next_hop,
                                    next_hop_scope: self.link_local_next_hop_scope(
                                        mp.next_hop,
                                        mp.link_local_next_hop,
                                    ),
                                    peer: self.rib_peer(),
                                    attributes: attrs,
                                    received_at: now,
                                    origin_type: route_origin,
                                    peer_router_id: self
                                        .negotiated
                                        .as_ref()
                                        .map_or(Ipv4Addr::UNSPECIFIED, |n| n.peer_router_id),
                                    is_stale: false,
                                    status: rustbgpd_rib::route::PathStatus::default(),
                                    path_id: entry.path_id,
                                });
                            } else {
                                denied_mp.vpn.push(VpnRibRouteKey {
                                    nlri_key: entry.nlri.key(),
                                    path_id: entry.path_id,
                                });
                            }
                        }
                        continue;
                    }
                    if mp.safi == Safi::LabeledUnicast {
                        // Labeled-unicast announced routes (RFC 8277). The
                        // policy context carries the real prefix — a labeled
                        // route IS an IP prefix (ADR-0077 honest policy
                        // context).
                        for entry in &mp.labeled_announced {
                            let ctx = RouteContext {
                                prefix: Some(entry.nlri.prefix),
                                next_hop: Some(mp.next_hop),
                                extended_communities: update_ecs,
                                communities: update_communities,
                                large_communities: update_large_communities,
                                as_path_str: &aspath_str,
                                as_path: parsed_as_path,
                                as_path_len: aspath_len,
                                origin_asn,
                                validation_state: rustbgpd_wire::RpkiValidation::NotFound,
                                aspa_state: mp_aspa_state,
                                peer_address: Some(self.peer_ip),
                                peer_asn: policy_peer_asn,
                                peer_group: self.config.peer_group.as_deref(),
                                route_type: policy_route_type,
                                // Typed family from the MP_REACH AFI/SAFI (LAN-295).
                                family: RouteFamily::from_afi_safi(mp.afi, mp.safi),
                                evpn_route_type: None,
                                local_pref: policy_local_pref,
                                med: policy_med,
                            };
                            let (result, evaluation) =
                                rustbgpd_policy::evaluate_chain_with_attribution(
                                    self.import_policy.as_ref(),
                                    &ctx,
                                );
                            record_import_policy_eval(
                                &self.metrics,
                                &self.peer_label,
                                &evaluation,
                                &mut import_policy_routes_permitted,
                                &mut import_policy_routes_denied,
                            );
                            if result.action == rustbgpd_policy::PolicyAction::Permit {
                                let (attrs, _) = import_attr_memo
                                    .materialize(attr_bundle.mp(), &result.modifications);
                                labeled_announced.push(LabeledRibRoute {
                                    nlri: entry.nlri.clone(),
                                    next_hop: mp.next_hop,
                                    // Keep the two-address link-local half
                                    // with its receiving interface; export
                                    // re-emits it only on that link.
                                    link_local_next_hop: mp.link_local_next_hop,
                                    next_hop_scope: self.link_local_next_hop_scope(
                                        mp.next_hop,
                                        mp.link_local_next_hop,
                                    ),
                                    peer: self.rib_peer(),
                                    attributes: attrs,
                                    received_at: now,
                                    origin_type: route_origin,
                                    peer_router_id: self
                                        .negotiated
                                        .as_ref()
                                        .map_or(Ipv4Addr::UNSPECIFIED, |n| n.peer_router_id),
                                    is_stale: false,
                                    is_llgr_stale: false,
                                    path_id: entry.path_id,
                                });
                            } else {
                                denied_mp.labeled.push(LabeledRibRouteKey {
                                    prefix: entry.nlri.key(),
                                    path_id: entry.path_id,
                                });
                            }
                        }
                        continue;
                    }
                    if mp.safi == Safi::RtConstrain {
                        // RT-Constrain announced routes (RFC 4684). Like
                        // BGP-LS, the policy context carries no prefix — an
                        // RT membership NLRI has no IP prefix to match on.
                        for nlri in &mp.rtc_announced {
                            let ctx = RouteContext {
                                prefix: None,
                                next_hop: Some(mp.next_hop),
                                extended_communities: update_ecs,
                                communities: update_communities,
                                large_communities: update_large_communities,
                                as_path_str: &aspath_str,
                                as_path: parsed_as_path,
                                as_path_len: aspath_len,
                                origin_asn,
                                validation_state: rustbgpd_wire::RpkiValidation::NotFound,
                                aspa_state: mp_aspa_state,
                                peer_address: Some(self.peer_ip),
                                peer_asn: policy_peer_asn,
                                peer_group: self.config.peer_group.as_deref(),
                                route_type: policy_route_type,
                                // Typed family from the MP_REACH AFI/SAFI (LAN-295).
                                family: RouteFamily::from_afi_safi(mp.afi, mp.safi),
                                evpn_route_type: None,
                                local_pref: policy_local_pref,
                                med: policy_med,
                            };
                            let (result, evaluation) =
                                rustbgpd_policy::evaluate_chain_with_attribution(
                                    self.import_policy.as_ref(),
                                    &ctx,
                                );
                            record_import_policy_eval(
                                &self.metrics,
                                &self.peer_label,
                                &evaluation,
                                &mut import_policy_routes_permitted,
                                &mut import_policy_routes_denied,
                            );
                            if result.action == rustbgpd_policy::PolicyAction::Permit {
                                let (attrs, _) = import_attr_memo
                                    .materialize(attr_bundle.mp(), &result.modifications);
                                rtc_announced.push(RtcRibRoute {
                                    nlri: *nlri,
                                    next_hop: mp.next_hop,
                                    peer: self.rib_peer(),
                                    attributes: attrs,
                                    received_at: now,
                                    origin_type: route_origin,
                                    peer_router_id: self
                                        .negotiated
                                        .as_ref()
                                        .map_or(Ipv4Addr::UNSPECIFIED, |n| n.peer_router_id),
                                    is_stale: false,
                                    is_llgr_stale: false,
                                    path_id: 0,
                                });
                            } else {
                                denied_mp.rtc.push(RtcRibRouteKey {
                                    nlri: *nlri,
                                    path_id: 0,
                                });
                            }
                        }
                        continue;
                    }
                    if otc_drop_unicast_announcements || ownership_drop_unicast_announcements {
                        continue;
                    }
                    // Unicast routes
                    for entry in &mp.announced {
                        if multicast_destination(entry.prefix) {
                            multicast.get_or_insert(entry.prefix);
                            invalid_unicast.push((
                                (entry.prefix, entry.path_id),
                                mp.next_hop,
                                false,
                            ));
                            continue;
                        }
                        let mp_rpki_state = validation
                            .as_ref()
                            .map_or(rustbgpd_wire::RpkiValidation::NotFound, |v| {
                                v.validate_rpki(&entry.prefix, rpki_origin_asn)
                            });
                        let ctx = RouteContext {
                            prefix: Some(entry.prefix),
                            next_hop: Some(mp.next_hop),
                            extended_communities: update_ecs,
                            communities: update_communities,
                            large_communities: update_large_communities,
                            as_path_str: &aspath_str,
                            as_path: parsed_as_path,
                            as_path_len: aspath_len,
                            origin_asn,
                            validation_state: mp_rpki_state,
                            aspa_state: mp_aspa_state,
                            peer_address: Some(self.peer_ip),
                            peer_asn: policy_peer_asn,
                            peer_group: self.config.peer_group.as_deref(),
                            route_type: policy_route_type,
                            // Typed family from the MP_REACH AFI/SAFI (LAN-295).
                            family: RouteFamily::from_afi_safi(mp.afi, mp.safi),
                            evpn_route_type: None,
                            local_pref: policy_local_pref,
                            med: policy_med,
                        };
                        let (result, evaluation, reject_term) = if retention_enabled {
                            rustbgpd_policy::evaluate_chain_with_reject_term(
                                self.import_policy.as_ref(),
                                &ctx,
                            )
                        } else {
                            let (result, evaluation) =
                                rustbgpd_policy::evaluate_chain_with_attribution(
                                    self.import_policy.as_ref(),
                                    &ctx,
                                );
                            (result, evaluation, None)
                        };
                        record_import_policy_eval(
                            &self.metrics,
                            &self.peer_label,
                            &evaluation,
                            &mut import_policy_routes_permitted,
                            &mut import_policy_routes_denied,
                        );
                        // MP unicast shares the UPDATE snapshot with the
                        // body but records its own family and next hop.
                        if let Some(policy_context) = cached_policy_context.as_ref() {
                            self.import_decision_cache.insert(
                                ImportDecisionKey {
                                    afi: mp.afi,
                                    safi: mp.safi,
                                    prefix: entry.prefix,
                                    path_id: entry.path_id,
                                },
                                CachedDecision {
                                    outcome: result.action.into(),
                                    matched_policy: evaluation.matched_policy.clone(),
                                    rpki: mp_rpki_state,
                                    aspa: mp_aspa_state,
                                    policy_context: Arc::clone(policy_context),
                                    next_hop: Some(mp.next_hop),
                                    modifications: cached_modifications(&result.modifications),
                                    evaluated_at: SystemTime::now(),
                                    policy_generation: self.import_policy_generation,
                                },
                            );
                        }
                        let mp_reach = RetainedReach::Mp {
                            afi: mp.afi,
                            next_hop: mp.next_hop,
                            link_local_next_hop: mp.link_local_next_hop,
                        };
                        if result.action == rustbgpd_policy::PolicyAction::Permit {
                            if retention_active {
                                retention_evaluated.push((
                                    (entry.prefix, entry.path_id),
                                    Some((mp_reach, RetainedVerdict::Accepted)),
                                ));
                            }
                            let (attrs, nh_action) = import_attr_memo
                                .materialize(attr_bundle.mp_unicast(), &result.modifications);
                            let next_hop = resolve_import_nexthop(
                                nh_action.as_ref(),
                                mp.next_hop,
                                entry.prefix,
                                self.read_half.as_ref(),
                                &mut import_local_addr,
                                extended_nexthop_ipv4,
                                &self.config,
                            );
                            let link_local_next_hop = if next_hop == mp.next_hop {
                                mp.link_local_next_hop
                            } else {
                                None
                            };
                            announced.push(Route {
                                prefix: entry.prefix,
                                next_hop,
                                link_local_next_hop,
                                next_hop_scope: self
                                    .link_local_next_hop_scope(next_hop, link_local_next_hop),
                                peer: self.rib_peer(),
                                received_as_path: import_attr_memo.received_path_override(
                                    validation_as_path,
                                    &attrs,
                                    &result.modifications,
                                    inbound_local_asn_prepended,
                                ),
                                attributes: attrs,
                                received_at: receive_stamp(entry.prefix, entry.path_id),
                                origin_type: route_origin,
                                peer_router_id: self
                                    .negotiated
                                    .as_ref()
                                    .map_or(Ipv4Addr::UNSPECIFIED, |n| n.peer_router_id),
                                is_stale: false,
                                status: rustbgpd_rib::route::PathStatus::default(),
                                path_id: entry.path_id,
                                validation_state: mp_rpki_state,
                                aspa_state: mp_aspa_state,
                                aspa_context: aspa_context_id,
                            });
                        } else {
                            if retention_enabled {
                                let proto = reject_proto.get_or_insert_with(|| {
                                    self.build_rejected_route_prototype(reject_proto_attrs)
                                });
                                let mut reject_entry = proto.clone();
                                reject_entry.detail = policy_reject_detail(
                                    evaluation.matched_policy.as_deref(),
                                    reject_term.as_deref(),
                                );
                                reject_entry.next_hop = Some(mp.next_hop);
                                reject_entry.rpki = Some(mp_rpki_state);
                                reject_entry.aspa = Some(mp_aspa_state);
                                reject_entry.aspa_invalid_hop = mp_aspa.invalid_hop;
                                rejected_retained.push((entry.prefix, entry.path_id, reject_entry));
                            }
                            if retention_active {
                                let verdict = self.denied_verdict(&ctx);
                                retention_evaluated.push((
                                    (entry.prefix, entry.path_id),
                                    verdict.map(|verdict| (mp_reach, verdict)),
                                ));
                            }
                            denied_unicast.push((entry.prefix, entry.path_id));
                        }
                    }
                }
                PathAttribute::MpUnreachNlri(mp) => {
                    let family = (mp.afi, mp.safi);
                    if !self.negotiated_families().contains(&family) {
                        continue;
                    }
                    withdrawn.extend(mp.withdrawn.iter().map(|e| (e.prefix, e.path_id)));
                    flowspec_withdrawn.extend(mp.flowspec_withdrawn.iter().cloned().map(|rule| {
                        FlowSpecKey {
                            afi: mp.afi,
                            rd: None,
                            rule,
                        }
                    }));
                    evpn_withdrawn.extend(mp.evpn_withdrawn.iter().map(EvpnRoute::key));
                    if let Some(bgpls_family) = bgpls_family_from_safi(mp.safi) {
                        bgpls_withdrawn.extend(mp.bgpls_withdrawn.iter().map(|nlri| {
                            BgpLsRouteKey {
                                family: bgpls_family,
                                nlri: nlri.key(),
                                path_id: 0,
                            }
                        }));
                    }
                    if mp.safi == Safi::MplsVpn {
                        vpn_withdrawn.extend(mp.vpn_withdrawn.iter().map(|entry| VpnRibRouteKey {
                            nlri_key: entry.nlri.key(),
                            path_id: entry.path_id,
                        }));
                    }
                    if mp.safi == Safi::LabeledUnicast {
                        labeled_withdrawn.extend(mp.labeled_withdrawn.iter().map(|entry| {
                            LabeledRibRouteKey {
                                prefix: entry.nlri.key(),
                                path_id: entry.path_id,
                            }
                        }));
                    }
                    if mp.safi == Safi::RtConstrain {
                        rtc_withdrawn.extend(mp.rtc_withdrawn.iter().map(|nlri| RtcRibRouteKey {
                            nlri: *nlri,
                            path_id: 0,
                        }));
                    }
                }
                _ => {}
            }
        }
        if let Some(prefix) = multicast
            && from_wire
            && let (true, warning_updates) =
                self.inbound_warning_due(InboundWarningClass::MulticastDestination)
        {
            warn!(peer = %self.peer_label, %prefix, warning_updates,
                "ignoring multicast destination in unicast NLRI");
        }
        // The peer sends these again itself. Until then only a refusal counts.
        let awaited = if replay_received_at.is_some() {
            self.take_awaited(&mut announced, &mut retention_evaluated)
        } else {
            Vec::new()
        };
        let original_unicast_withdrawals = withdrawn.len();
        // Both body and MP decisions are now cached. Resolve overlap before
        // admission can trim the evaluated paths: explain describes policy.
        if explain_enabled {
            // Nothing between the snapshot above and here resets the cache.
            let evictions = self
                .import_decision_cache
                .evictions_since_reset()
                .saturating_sub(explain_evictions_before);
            if evictions > 0 {
                self.metrics
                    .record_import_explain_cache_evictions(&self.peer_label, evictions);
            }
            if !withdrawn.is_empty() {
                // Only MP NLRI can still overlap. Keep the policy verdict
                // for those keys without indexing body-only updates again.
                let evaluated =
                    (has_mp_reach_attr || withdrawn.len() > body_withdrawals).then(|| {
                        #[cfg(test)]
                        {
                            self.explain_overlap_builds += 1;
                        }
                        announced
                            .iter()
                            .map(|route| (route.prefix, route.path_id))
                            .chain(denied_unicast.iter().copied())
                            .collect::<std::collections::HashSet<_>>()
                    });
                for &(prefix, path_id) in &withdrawn {
                    if evaluated
                        .as_ref()
                        .is_none_or(|keys| !keys.contains(&(prefix, path_id)))
                    {
                        self.import_decision_cache
                            .mark_withdrawn(&ImportDecisionKey {
                                afi: super::prefix_afi(prefix),
                                safi: Safi::Unicast,
                                prefix,
                                path_id,
                            });
                    }
                }
            }
        }
        // 4. Max-prefix enforcement — ordinary unicast uses the compact
        //    prefix set; negotiated Add-Path receive families retain exact
        //    identities plus per-prefix refcounts. Counts unicast unique
        //    prefixes + FlowSpec rules + EVPN keys so a peer can't bypass the
        //    cap by flooding a non-unicast family.
        for &(prefix, path_id) in &withdrawn {
            self.forget_known_path(prefix, path_id);
            self.forget_rejected_path(prefix, path_id);
        }
        // RFC 9324: explicit withdrawals and pre-policy safety rejections
        // forget retained input. Taken before Add-Path admission: a rejection
        // the path cap withholds still replaced what the peer announced, even
        // when the received limit is full.
        let retention_forget: Vec<RetainedKey> = if retention_active {
            withdrawn
                .iter()
                .chain(&otc_rejected_unicast)
                .chain(&ownership_rejected_unicast)
                .chain(invalid_unicast.iter().map(|(key, ..)| key))
                .copied()
                .collect()
        } else {
            Vec::new()
        };
        let mut new_attempts = Vec::new();
        let mut path_admission = self.path_receive_admission(
            otc_rejected_unicast
                .iter()
                .chain(&ownership_rejected_unicast)
                .chain(invalid_unicast.iter().map(|(key, ..)| key))
                .chain(&denied_unicast)
                .map(|&(prefix, _)| prefix)
                .chain(announced.iter().map(|route| route.prefix)),
        );
        if let Some(admission) = path_admission.as_mut() {
            otc_rejected_unicast
                .retain(|&(prefix, path_id)| admission.permits(self, prefix, path_id, false));
            ownership_rejected_unicast
                .retain(|&(prefix, path_id)| admission.permits(self, prefix, path_id, false));
            invalid_unicast
                .retain(|&((prefix, path_id), ..)| admission.permits(self, prefix, path_id, false));
            denied_unicast
                .retain(|&(prefix, path_id)| admission.permits(self, prefix, path_id, false));
            announced.retain(|route| admission.permits(self, route.prefix, route.path_id, true));
            rejected_retained
                .retain(|(prefix, path_id, _)| admission.retained(self, *prefix, *path_id));
            // One that waits already is no new attempt when it is evaluated again.
            let exceeded = admission.exceeded.iter();
            new_attempts.extend(
                exceeded
                    .filter(|path| from_wire || !self.waits_over_path_limit(path))
                    .copied(),
            );
        }
        // LAN-472: an explicit withdrawal clears any retained reject for
        // the identity — the peer no longer announces it, so "why isn't
        // it accepted?" is moot. Runs before the reject inserts below,
        // so a same-UPDATE withdraw+reject nets to the reject (the
        // current truth). `withdrawn` holds only explicit withdrawals at
        // this point; the rejected identities are appended after.
        if self.reject_retention_enabled && !self.rejected_routes.is_empty() {
            for &(prefix, path_id) in &withdrawn {
                let afi = match prefix {
                    Prefix::V4(_) => Afi::Ipv4,
                    Prefix::V6(_) => Afi::Ipv6,
                };
                self.rejected_routes.remove(&ImportDecisionKey {
                    afi,
                    safi: Safi::Unicast,
                    prefix,
                    path_id,
                });
            }
        }
        // Only safety rejections mark withdrawn decisions. Import-policy
        // denies keep their own decision.
        let explicit = withdrawn.len();
        let gate_withheld = self.withdraw_rejected_unicast(
            &mut withdrawn,
            otc_rejected_unicast
                .iter()
                .chain(&ownership_rejected_unicast)
                .chain(invalid_unicast.iter().map(|(key, ..)| key))
                .copied(),
        );
        if explain_enabled {
            for &(prefix, path_id) in &withdrawn[explicit..] {
                self.import_decision_cache
                    .mark_withdrawn(&ImportDecisionKey {
                        afi: super::prefix_afi(prefix),
                        safi: Safi::Unicast,
                        prefix,
                        path_id,
                    });
            }
        }
        if self.withdraw_rejected_unicast(&mut withdrawn, denied_unicast.iter().copied()) {
            rejected_retained.retain(|&(prefix, _, _)| self.admitted_reject(prefix));
            if retention_active {
                denied_unicast.retain(|&(prefix, _)| self.admitted_reject(prefix));
            }
        }
        // LAN-472: retain the pre-policy safety rejections under their
        // gate reason. One shared entry per gate, derived from the
        // bounded per-UPDATE prototype — the attribute summary is
        // identical across the rejected identities, so each identity
        // clones the ≤ 512 B prototype instead of re-deriving it.
        if retention_enabled {
            if gate_withheld {
                otc_rejected_unicast.retain(|&(prefix, _)| self.admitted_reject(prefix));
                ownership_rejected_unicast.retain(|&(prefix, _)| self.admitted_reject(prefix));
                invalid_unicast.retain(|&((prefix, _), ..)| self.admitted_reject(prefix));
            }
            if !invalid_unicast.is_empty() {
                let proto = gate_reject_proto.get_or_insert_with(|| {
                    self.build_rejected_route_prototype(gate_reject_proto_attrs)
                });
                let mut entry = proto.clone();
                entry.reason = ImportRejectReason::TreatAsWithdraw;
                for &((prefix, path_id), next_hop, local_hop) in &invalid_unicast {
                    let detail = if local_hop {
                        "local_next_hop"
                    } else {
                        "multicast_destination"
                    };
                    entry.detail = Some(detail.to_owned());
                    entry.next_hop = Some(next_hop);
                    self.retain_rejected_route(prefix, path_id, entry.clone());
                }
            }
            if let OtcIngressAction::DropUnicastAnnouncements(otc_reason) = otc_action
                && !otc_rejected_unicast.is_empty()
            {
                let proto = gate_reject_proto.get_or_insert_with(|| {
                    self.build_rejected_route_prototype(gate_reject_proto_attrs)
                });
                let mut entry = proto.clone();
                entry.reason = ImportRejectReason::OtcRouteLeak;
                entry.detail = Some(otc_reason.as_str().to_owned());
                for &(prefix, path_id) in &otc_rejected_unicast {
                    self.retain_rejected_route(prefix, path_id, entry.clone());
                }
            }
            if let Some((ownership_reason, violating_next_hop, _)) = next_hop_ownership_rejection
                && !ownership_rejected_unicast.is_empty()
            {
                let proto = gate_reject_proto.get_or_insert_with(|| {
                    self.build_rejected_route_prototype(gate_reject_proto_attrs)
                });
                let mut entry = proto.clone();
                entry.reason = ImportRejectReason::NextHopOwnership;
                entry.detail = Some(ownership_reason.as_str().to_owned());
                entry.next_hop = Some(violating_next_hop);
                for &(prefix, path_id) in &ownership_rejected_unicast {
                    self.retain_rejected_route(prefix, path_id, entry.clone());
                }
            }
        }
        // Retain the policy denies (body + MP unicast), clear any stale
        // reject for identities accepted this UPDATE, then refresh the
        // gauge once. Empty when retention is disabled. Runs before
        // `Block`: a policy-accepted identity that `Block` then withholds
        // is no longer a policy reject.
        for (prefix, path_id, entry) in rejected_retained {
            self.retain_rejected_route(prefix, path_id, entry);
        }
        if self.reject_retention_enabled {
            if !self.rejected_routes.is_empty() {
                for route in &announced {
                    let afi = match route.prefix {
                        Prefix::V4(_) => Afi::Ipv4,
                        Prefix::V6(_) => Afi::Ipv6,
                    };
                    self.rejected_routes.remove(&ImportDecisionKey {
                        afi,
                        safi: Safi::Unicast,
                        prefix: route.prefix,
                        path_id: route.path_id,
                    });
                }
            }
            self.metrics
                .set_rejected_routes_retained(&self.peer_label, self.rejected_routes.len());
        }
        // `Block`: withhold net-new prefixes beyond a full bound before
        // they are accounted or delivered; withdrawals above already freed
        // their slots.
        if let Some(admission) = &path_admission {
            self.withdraw_capped_unicast(&mut withdrawn, admission);
        }
        let limit_withheld = self.block_over_limit_announcements(&mut announced, &mut withdrawn);
        // RFC 9324: evaluated identities are retained or forgotten by their
        // import outcome, but only past Add-Path admission and `Block`: a
        // withheld identity is not in the Adj-RIB-In, so it is forgotten,
        // unless `retain_pre_policy` keeps it for when the limit has room.
        // Same-UPDATE re-announcement wins over the forgets.
        if retention_active {
            let admitted: std::collections::HashSet<RetainedKey> = announced
                .iter()
                .map(|route| (route.prefix, route.path_id))
                .chain(denied_unicast)
                .collect();
            let exceeded = path_admission.iter().flat_map(|a| &a.exceeded);
            let capped: std::collections::HashSet<RetainedKey> = exceeded
                .filter_map(|path| match path.key {
                    super::PathCapKey::Prefix(prefix) => Some((prefix, path.path_id)),
                    super::PathCapKey::Vpn(_) => None,
                })
                .filter(|&key| self.keeps_capped(key))
                .collect();
            for (key, retain) in &mut retention_evaluated {
                if !admitted.contains(key) {
                    let verdict = if limit_withheld.contains(key) {
                        Some(RetainedVerdict::Withheld)
                    } else {
                        capped.contains(key).then_some(RetainedVerdict::Capped)
                    };
                    *retain = retain.and_then(|(reach, _)| Some((reach, verdict?)));
                }
            }
            // Local replay only replaces live rows. Charging each synthetic
            // attribute group would multiply a replay turn by a sweep page.
            if replay_received_at.is_none()
                && let Some(store) = self.validation_retention.as_mut()
            {
                store.sweep_before_update(&retention_evaluated);
            }
            self.update_validation_retention(
                retention_forget,
                retention_evaluated,
                inputs_before.as_ref(),
                |key| receive_stamp(key.0, key.1),
                || {
                    // The decoded vectors carry spare capacity, which would be held
                    // for as long as the route is. A clone allocates exactly.
                    let mut kept = retained_source;
                    kept.retain(|attr| {
                        !matches!(
                            attr,
                            PathAttribute::MpReachNlri(_) | PathAttribute::MpUnreachNlri(_)
                        )
                    });
                    AttrSet::new(kept.clone())
                },
            );
        }
        for (key, verdict) in awaited {
            if let Some(store) = self.validation_retention.as_mut()
                && let Err(overflow) = store.refuse_awaited(&key, verdict)
            {
                self.note_retention_overflow(super::prefix_afi(key.0), &overflow);
            }
            self.refresh_accounting_await_rejected(key.0, key.1);
        }
        // An accepted identity retires its rejected sibling so the
        // pre-policy received count stays one slot per prefix.
        for route in &announced {
            self.forget_rejected_path(route.prefix, route.path_id);
            self.remember_known_path(route.prefix, route.path_id);
        }
        if replay_received_at.is_none() {
            let withdrawn = withdrawn.iter().map(|&(prefix, _)| prefix);
            self.offer_siblings(withdrawn.chain(announced.iter().map(|route| route.prefix)));
        }
        for key in &flowspec_withdrawn {
            self.forget_flowspec(key);
        }
        self.withdraw_rejected(
            &mut flowspec_withdrawn,
            denied_flowspec,
            FlowSpecKey::family,
            Self::forget_flowspec,
        );
        self.block_over_limit_flowspec(&mut flowspec_announced, &mut flowspec_withdrawn);
        for route in &flowspec_announced {
            self.remember_flowspec(route.selection_key());
        }
        for key in &evpn_withdrawn {
            self.known_evpn.remove(key);
        }
        self.withdraw_rejected(
            &mut evpn_withdrawn,
            denied_mp.evpn,
            |_| (Afi::L2Vpn, Safi::Evpn),
            |s, k| s.known_evpn.remove(k),
        );
        self.block_over_limit_evpn(&mut evpn_announced, &mut evpn_withdrawn);
        for route in &evpn_announced {
            self.known_evpn.insert(route.key());
        }
        for key in &bgpls_withdrawn {
            self.forget_bgpls(key);
        }
        self.withdraw_rejected(
            &mut bgpls_withdrawn,
            denied_mp.bgpls,
            |k| k.family.to_afi_safi(),
            Self::forget_bgpls,
        );
        self.block_over_limit_bgpls(&mut bgpls_announced, &mut bgpls_withdrawn);
        for route in &bgpls_announced {
            self.known_bgpls[route.family as usize].insert(route.key());
        }
        for key in &vpn_withdrawn {
            self.forget_vpn(key);
        }
        self.withdraw_rejected(
            &mut vpn_withdrawn,
            denied_mp.vpn,
            VpnRibRouteKey::afi_safi,
            Self::forget_vpn,
        );
        let mut vpn_labeled_exceeded = Vec::new();
        self.withhold_excess_vpn_paths(
            &mut vpn_announced,
            &mut vpn_labeled_exceeded,
            &mut vpn_withdrawn,
        );
        self.block_over_limit_vpn(&mut vpn_announced, &mut vpn_withdrawn);
        for route in &vpn_announced {
            // Keyed by (RD+prefix, path_id): under VPN Add-Path each received
            // path counts toward the aggregate max-prefix separately.
            // Deliberately stricter than unicast's unique-prefix refcount —
            // over-counting tears the session down earlier, never lets a peer
            // bypass the cap. The per-family bound collapses Add-Path paths.
            self.remember_vpn(route.key());
        }
        for key in &labeled_withdrawn {
            self.forget_labeled(key);
        }
        self.withdraw_rejected(
            &mut labeled_withdrawn,
            denied_mp.labeled,
            LabeledRibRouteKey::afi_safi,
            Self::forget_labeled,
        );
        self.withhold_excess_labeled_paths(
            &mut labeled_announced,
            &mut vpn_labeled_exceeded,
            &mut labeled_withdrawn,
        );
        self.block_over_limit_labeled(&mut labeled_announced, &mut labeled_withdrawn);
        for route in &labeled_announced {
            // Keyed by (prefix, path_id): under labeled Add-Path each
            // received path counts toward the aggregate max-prefix
            // separately — the same deliberately-strict accounting as the
            // VPN sibling. The per-family bound collapses Add-Path paths.
            self.remember_labeled(route.key());
        }
        for key in &rtc_withdrawn {
            self.known_rtc.remove(key);
        }
        self.withdraw_rejected(
            &mut rtc_withdrawn,
            denied_mp.rtc,
            |_| (Afi::Ipv4, Safi::RtConstrain),
            |s, k| s.known_rtc.remove(k),
        );
        self.block_over_limit_rtc(&mut rtc_announced, &mut rtc_withdrawn);
        for route in &rtc_announced {
            self.known_rtc.insert(route.key());
        }
        self.config.neighbor_counters.record_import_policy_routes(
            import_policy_routes_permitted,
            import_policy_routes_denied,
        );
        // One the peer is asked for counts when it is sent.
        if from_wire || !self.asks_for_lost_paths() {
            self.record_path_receive_attempts(&new_attempts);
        }
        let mut exceeded_paths = path_admission.map_or_else(Vec::new, |a| a.exceeded);
        if !exceeded_paths.is_empty() && self.capped_during_replay(from_wire) {
            // Only a path that is kept can be judged later.
            exceeded_paths.retain(|path| !self.waits_over_path_limit(path));
            if !from_wire {
                self.ask_for_lost_paths(&mut exceeded_paths);
            }
        }
        self.record_path_receive_attempts(&vpn_labeled_exceeded);
        exceeded_paths.append(&mut vpn_labeled_exceeded);
        if !exceeded_paths.is_empty() && self.enforce_path_receive_limits(exceeded_paths).await {
            return;
        }
        if self.enforce_max_prefix_limits(true).await {
            return;
        }
        if !announced.is_empty()
            || !withdrawn.is_empty()
            || !flowspec_announced.is_empty()
            || !flowspec_withdrawn.is_empty()
            || !evpn_announced.is_empty()
            || !evpn_withdrawn.is_empty()
        {
            let refresh_delta = self.capture_routes_refresh_delta(
                &announced,
                &withdrawn,
                &flowspec_announced,
                &flowspec_withdrawn,
                &evpn_announced,
                &evpn_withdrawn,
            );
            if self
                .deliver_wire_routes_to_rib(
                    RibUpdate::RoutesReceived {
                        peer: self.rib_peer(),
                        session_id: self.session_identity.id,
                        announced,
                        withdrawn,
                        flowspec_announced,
                        flowspec_withdrawn,
                        evpn_announced,
                        evpn_withdrawn,
                        validated_with: validation
                            .as_ref()
                            .map(rustbgpd_rib::update::ValidationProvenance::from),
                    },
                    original_unicast_withdrawals,
                    record_wire_history,
                )
                .is_err()
            {
                return;
            }
            if let Some(delta) = refresh_delta {
                self.apply_refresh_accounting_delta(delta);
            }
        }
        if !bgpls_announced.is_empty() || !bgpls_withdrawn.is_empty() {
            let refresh_delta =
                self.capture_bgpls_refresh_delta(&bgpls_announced, &bgpls_withdrawn);
            if self
                .deliver_routes_to_rib(RibUpdate::BgpLsRoutesReceived {
                    peer: self.rib_peer(),
                    session_id: self.session_identity.id,
                    announced: bgpls_announced,
                    withdrawn: bgpls_withdrawn,
                })
                .is_err()
            {
                return;
            }
            if let Some(delta) = refresh_delta {
                self.apply_refresh_accounting_delta(delta);
            }
        }
        if !vpn_announced.is_empty() || !vpn_withdrawn.is_empty() {
            let refresh_delta = self.capture_vpn_refresh_delta(&vpn_announced, &vpn_withdrawn);
            if self
                .deliver_routes_to_rib(RibUpdate::VpnRoutesReceived {
                    peer: self.rib_peer(),
                    session_id: self.session_identity.id,
                    announced: vpn_announced,
                    withdrawn: vpn_withdrawn,
                })
                .is_err()
            {
                return;
            }
            if let Some(delta) = refresh_delta {
                self.apply_refresh_accounting_delta(delta);
            }
        }
        if !labeled_announced.is_empty() || !labeled_withdrawn.is_empty() {
            let refresh_delta =
                self.capture_labeled_refresh_delta(&labeled_announced, &labeled_withdrawn);
            if self
                .deliver_routes_to_rib(RibUpdate::LabeledRoutesReceived {
                    peer: self.rib_peer(),
                    session_id: self.session_identity.id,
                    announced: labeled_announced,
                    withdrawn: labeled_withdrawn,
                })
                .is_err()
            {
                return;
            }
            if let Some(delta) = refresh_delta {
                self.apply_refresh_accounting_delta(delta);
            }
        }
        if !rtc_announced.is_empty() || !rtc_withdrawn.is_empty() {
            let refresh_delta = self.capture_rtc_refresh_delta(&rtc_announced, &rtc_withdrawn);
            if self
                .deliver_routes_to_rib(RibUpdate::RtcRoutesReceived {
                    peer: self.rib_peer(),
                    session_id: self.session_identity.id,
                    announced: rtc_announced,
                    withdrawn: rtc_withdrawn,
                })
                .is_err()
            {
                return;
            }
            if let Some(delta) = refresh_delta {
                self.apply_refresh_accounting_delta(delta);
            }
        }
        // 5. Tell FSM about the update (restarts hold timer)
        if from_wire {
            self.drive_fsm(Event::UpdateReceived).await;
        }
    }
}

/// Transport-local state a held RIB-bound message changes once the RIB has
/// admitted it, as it did right after the blocking send it replaces.
pub(super) enum OnRibAdmission {
    Nothing,
    /// The session's `PeerUp`: the RIB now knows this session.
    Registered(rustbgpd_rib::update::ExportRegistration),
    /// A peer `BoRR`: open the local refresh window when the RIB opens its own.
    BeginRefreshAccounting(rustbgpd_wire::Afi, rustbgpd_wire::Safi),
    /// A peer `EoRR` or a local refresh timeout: close and sweep the window.
    EndRefreshAccounting(rustbgpd_wire::Afi, rustbgpd_wire::Safi),
}

/// Whether an update is a plain peer-down end, looking through the late wrapper.
fn is_peer_down_end(update: &RibUpdate) -> bool {
    match update {
        RibUpdate::PeerDown { .. } => true,
        RibUpdate::LateSessionEnd(end) => matches!(end.as_ref(), RibUpdate::PeerDown { .. }),
        _ => false,
    }
}

/// The session id an end update names, looking through the late wrapper.
pub(crate) fn session_end_id(update: &RibUpdate) -> Option<u64> {
    match update {
        RibUpdate::PeerDown { session_id, .. }
        | RibUpdate::PeerGracefulRestart { session_id, .. } => Some(*session_id),
        RibUpdate::LateSessionEnd(end) => match end.as_ref() {
            RibUpdate::PeerDown { session_id, .. }
            | RibUpdate::PeerGracefulRestart { session_id, .. } => Some(*session_id),
            _ => None,
        },
        _ => None,
    }
}

/// Mark a session end the hand-off delivers as late, so the RIB does not
/// treat it as authoritative once the session is no longer registered.
/// Everything else is delivered as it was held.
pub(crate) fn late_session_end(update: RibUpdate) -> RibUpdate {
    match update {
        RibUpdate::PeerDown { .. } | RibUpdate::PeerGracefulRestart { .. } => {
            RibUpdate::LateSessionEnd(Box::new(update))
        }
        update => update,
    }
}

/// A session's late delivery as successors see it: `held` until its last
/// message is sent, and until the inherited gate `behind` it opens.
pub(crate) struct HeldTail {
    pub(crate) held: Option<tokio::sync::OwnedSemaphorePermit>,
    pub(crate) behind: Option<Arc<tokio::sync::Semaphore>>,
}

impl HeldTail {
    /// Wait for the predecessor whose delivery this gate chains behind.
    /// A send that must land after that delivery uses this before sending;
    /// [`Self::release`] uses it too before opening the successor's gate.
    pub(crate) async fn wait_prior(&self) {
        if let Some(behind) = &self.behind {
            let _ = behind.acquire().await;
        }
    }

    /// Open the gate once every delivery it covers has ended.
    pub(crate) async fn release(self) {
        self.wait_prior().await;
        drop(self.held);
    }
}

/// The context a session stages for the RIB right before its `PeerUp`.
fn is_registration_context(update: &RibUpdate) -> bool {
    matches!(
        update,
        RibUpdate::SetPeerExportContext { .. }
            | RibUpdate::SetPeerRsControl { .. }
            | RibUpdate::SetPeerExportEncoder { .. }
            | RibUpdate::SetPeerExportPolicyCounters { .. }
            | RibUpdate::SetPeerGracefulRestartContext { .. }
            | RibUpdate::SetPeerEnhancedRouteRefresh { .. }
            | RibUpdate::SetPeerPolicyContext { .. }
            | RibUpdate::SetPeerSourceContext { .. }
            | RibUpdate::SetPeerBmpRibInPostContext { .. }
            | RibUpdate::SetPeerWithheldFamilies { .. }
    )
}

/// Wait for returned ingest budget; never completes without a budget.
/// Cancel-safe: a wake-up that arrives while no one waits is kept. A wake-up
/// may be stale; the run loop re-checks the budget at the top of its turn.
pub(super) async fn ingest_budget_resumed(
    budget: Option<&rustbgpd_rib::ingest_budget::IngestBudget>,
) {
    match budget {
        Some(budget) => budget.resumed().await,
        None => std::future::pending().await,
    }
}

/// Poll the backlog head's fleet acquisition. Cancel-safe: the acquisition
/// keeps its place in the fleet's queue of waiting sessions when this future
/// drops.
pub(super) async fn poll_fleet_acquire(
    acquire: &mut Option<rustbgpd_rib::ingest_budget::FleetAcquire>,
) -> Result<tokio::sync::OwnedSemaphorePermit, tokio::sync::AcquireError> {
    match acquire {
        Some(acquire) => acquire.as_mut().await,
        None => std::future::pending().await,
    }
}

fn abandoned_rollback_read(update: &RibUpdate) -> bool {
    matches!(update, RibUpdate::ConfirmImportRollbackTeardown { reply, .. } if reply.is_closed())
}

/// The read is the only FIFO item whose owner can abandon it. Wake the
/// drain on that cancellation even when the RIB never frees another slot.
/// A route or lifecycle message always waits for its original reservation.
async fn reserve_for_head(
    reserve: &mut tokio_util::sync::PollSender<RibUpdate>,
    head: &mut RibUpdate,
) -> Result<(), ()> {
    std::future::poll_fn(|cx| {
        if let RibUpdate::ConfirmImportRollbackTeardown { reply, .. } = head
            && reply.poll_closed(cx).is_ready()
        {
            return std::task::Poll::Ready(Err(()));
        }
        reserve.poll_reserve(cx).map_err(|_| ())
    })
    .await
}

/// Poll the backlog's reservation. Cancel-safe: the reservation keeps its
/// place in the channel's queue of waiting senders when this future drops.
pub(super) async fn poll_rib_reserve(
    reserve: &mut Option<tokio_util::sync::PollSender<RibUpdate>>,
    head: Option<&mut (RibUpdate, OnRibAdmission)>,
) -> Result<(), ()> {
    match (reserve, head) {
        (Some(reserve), Some((head, _))) => reserve_for_head(reserve, head).await,
        _ => std::future::pending().await,
    }
}

#[cfg(test)]
mod policy_attr_summary_tests {
    use super::*;
    use rustbgpd_wire::{AsPathSegment, ExtendedCommunity, LargeCommunity};
    fn as_path(asns: Vec<u32>) -> AsPath {
        AsPath {
            segments: vec![AsPathSegment::AsSequence(asns)],
        }
    }
    #[test]
    fn empty_attrs_use_defaults() {
        let attrs: Vec<PathAttribute> = Vec::new();
        let s = PolicyAttrSummary::from_route_attrs(&attrs, true);
        assert_eq!(s.extended_communities.len(), 0);
        assert_eq!(s.communities.len(), 0);
        assert_eq!(s.large_communities.len(), 0);
        assert!(s.as_path.is_none());
        assert_eq!(s.as_path_str, "");
        assert_eq!(s.as_path_len, 0);
        assert_eq!(s.origin_asn, None);
        assert_eq!(s.local_pref, None);
        assert_eq!(s.med, None);
    }
    #[test]
    fn extracts_each_field_in_one_pass() {
        let attrs = vec![
            PathAttribute::Communities(vec![100, 200]),
            PathAttribute::ExtendedCommunities(vec![ExtendedCommunity::new(1)]),
            PathAttribute::LargeCommunities(vec![LargeCommunity::new(65001, 1, 2)]),
            PathAttribute::AsPath(as_path(vec![65001, 65002])),
            PathAttribute::LocalPref(150),
            PathAttribute::Med(42),
        ];
        let s = PolicyAttrSummary::from_route_attrs(&attrs, true);
        assert_eq!(s.communities, [100u32, 200].as_slice());
        assert_eq!(s.extended_communities.len(), 1);
        assert_eq!(s.large_communities.len(), 1);
        assert!(s.as_path.is_some());
        // The four AS_PATH-derived surfaces agree because they come from
        // the same first AS_PATH attribute.
        assert_eq!(s.as_path_str, "65001 65002");
        assert_eq!(s.as_path_len, 2);
        assert_eq!(s.origin_asn, Some(65002));
        assert_eq!(s.local_pref, Some(150));
        assert_eq!(s.med, Some(42));
    }

    #[test]
    fn partial_community_variants_feed_identical_policy_inputs() {
        let attrs = vec![
            PathAttribute::CommunitiesPartial(vec![100, 200]),
            PathAttribute::ExtendedCommunitiesPartial(vec![ExtendedCommunity::new(1)]),
            PathAttribute::LargeCommunitiesPartial(vec![LargeCommunity::new(65001, 1, 2)]),
        ];
        let s = PolicyAttrSummary::from_route_attrs(&attrs, true);
        assert_eq!(s.communities, [100u32, 200]);
        assert_eq!(s.extended_communities, [ExtendedCommunity::new(1)]);
        assert_eq!(s.large_communities, [LargeCommunity::new(65001, 1, 2)]);
    }
    /// The load-bearing guard for the `find_map` → single-pass change:
    /// first match wins for every attribute type, and a *later empty*
    /// community attribute must not blank out an earlier populated one
    /// (an `is_empty()` presence sentinel would have regressed this).
    #[test]
    fn first_match_wins_and_ignores_later_duplicates() {
        let attrs = vec![
            PathAttribute::Communities(vec![100, 200]),
            PathAttribute::Communities(Vec::new()), // later empty — must be ignored
            PathAttribute::AsPath(as_path(vec![65001])),
            PathAttribute::AsPath(as_path(vec![65002, 65003])), // later — must be ignored
            PathAttribute::LocalPref(100),
            PathAttribute::LocalPref(200), // later — must be ignored
            PathAttribute::Med(5),
            PathAttribute::Med(9), // later — must be ignored
        ];
        let s = PolicyAttrSummary::from_route_attrs(&attrs, true);
        assert_eq!(
            s.communities,
            [100u32, 200].as_slice(),
            "first populated community must survive a later empty one"
        );
        assert_eq!(s.as_path_str, "65001", "first AS_PATH wins");
        assert_eq!(s.as_path_len, 1);
        assert_eq!(s.origin_asn, Some(65001));
        assert_eq!(s.local_pref, Some(100), "first LOCAL_PREF wins");
        assert_eq!(s.med, Some(5), "first MED wins");
    }
}
#[cfg(test)]
mod route_attr_bundle_tests {
    use super::*;
    use rustbgpd_wire::{AsPath, AsPathSegment, Origin};
    fn base_attrs() -> Vec<PathAttribute> {
        vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65001])],
            }),
            PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
            PathAttribute::Communities(vec![100]),
        ]
    }
    fn has_next_hop(attrs: &[PathAttribute]) -> bool {
        attrs.iter().any(|a| matches!(a, PathAttribute::NextHop(_)))
    }
    fn has_otc(attrs: &[PathAttribute]) -> bool {
        attrs.iter().any(|a| {
            matches!(
                a,
                PathAttribute::OnlyToCustomer(_) | PathAttribute::OnlyToCustomerPartial(_)
            )
        })
    }
    #[test]
    fn bundle_variant_shapes_with_otc() {
        let base = base_attrs();
        let mut bundle = RouteAttrBundle::new(&base, Some(65002));
        // unicast: keeps body NEXT_HOP + carries OTC.
        assert!(has_next_hop(bundle.unicast()));
        assert!(has_otc(bundle.unicast()));
        // mp (FlowSpec/EVPN): NEXT_HOP stripped, NO OTC.
        assert!(!has_next_hop(bundle.mp()));
        assert!(!has_otc(bundle.mp()));
        // mp_unicast: NEXT_HOP stripped, OTC kept.
        assert!(!has_next_hop(bundle.mp_unicast()));
        assert!(has_otc(bundle.mp_unicast()));
    }
    #[test]
    fn bundle_variant_shapes_without_otc() {
        let base = base_attrs();
        let mut bundle = RouteAttrBundle::new(&base, None);
        assert!(has_next_hop(bundle.unicast()) && !has_otc(bundle.unicast()));
        assert!(!has_next_hop(bundle.mp()) && !has_otc(bundle.mp()));
        assert!(!has_next_hop(bundle.mp_unicast()) && !has_otc(bundle.mp_unicast()));
    }
    #[test]
    fn received_path_provenance_allocates_only_for_an_actual_path_change() {
        let original = rustbgpd_wire::AsPath {
            segments: vec![rustbgpd_wire::AsPathSegment::AsSequence(vec![65002, 65003])],
        };
        let canonical = AttrSet::new(vec![PathAttribute::AsPath(original.clone())]);
        let mut memo = ImportAttrMemo::default();
        for mods in [
            RouteModifications::default(),
            RouteModifications {
                set_local_pref: Some(200),
                ..RouteModifications::default()
            },
            RouteModifications {
                as_path_prepend: vec![rustbgpd_policy::AsPathPrepend::asn(65001, 0)],
                ..RouteModifications::default()
            },
        ] {
            let (attrs, _) = memo.materialize(&canonical, &mods);
            assert!(
                memo.received_path_override(Some(&original), &attrs, &mods, false)
                    .is_none()
            );
            assert!(memo.received_as_path.is_none());
        }
        let mods = RouteModifications {
            as_path_prepend: vec![rustbgpd_policy::AsPathPrepend::asn(65001, 1)],
            ..RouteModifications::default()
        };
        let (attrs, _) = memo.materialize(&canonical, &mods);
        let first = memo
            .received_path_override(Some(&original), &attrs, &mods, false)
            .unwrap();
        let second = memo
            .received_path_override(Some(&original), &attrs, &mods, false)
            .unwrap();
        assert!(Arc::ptr_eq(&first, &second));
        assert_eq!(first.as_ref(), &Some(original));

        let mut absent_memo = ImportAttrMemo::default();
        let (attrs, _) = absent_memo.materialize(&AttrSet::new(vec![]), &mods);
        let absent = absent_memo
            .received_path_override(None, &attrs, &mods, false)
            .unwrap();
        assert!(
            absent.is_none(),
            "missing received attribute must not fall back to the prepended path"
        );
    }

    #[test]
    fn materialize_shares_arc_when_no_modifications() {
        let base = base_attrs();
        let mut bundle = RouteAttrBundle::new(&base, None);
        let mods = RouteModifications::default();
        let canonical = Arc::clone(bundle.unicast());
        let (attrs, nh) = materialize_attrs(&canonical, &mods);
        assert!(
            Arc::ptr_eq(&attrs, &canonical),
            "no-mods path must share the canonical Arc, not deep-clone"
        );
        assert!(nh.is_none(), "nh_action derives from set_next_hop only");
    }
    #[test]
    fn materialize_clones_and_applies_when_modified() {
        let base = base_attrs();
        let mut bundle = RouteAttrBundle::new(&base, None);
        let mods = RouteModifications {
            set_local_pref: Some(200),
            ..RouteModifications::default()
        };
        let canonical = Arc::clone(bundle.unicast());
        let (attrs, nh) = materialize_attrs(&canonical, &mods);
        assert!(
            !Arc::ptr_eq(&attrs, &canonical),
            "modified path must own a fresh Arc"
        );
        assert!(
            attrs
                .iter()
                .any(|a| matches!(a, PathAttribute::LocalPref(200))),
            "set_local_pref modification must be applied"
        );
        assert!(nh.is_none(), "no set_next_hop → no nh_action");
    }
}
#[cfg(test)]
mod next_hop_ownership_tests {
    use super::{
        NextHopOwnershipBlockReason, should_warn_rejected_route_eviction,
        strict_peer_next_hop_violation,
    };
    use std::net::{IpAddr, Ipv6Addr};

    const V4_PEER: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 10));
    const V6_PEER: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2));
    const LL_PEER: IpAddr = IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2));

    #[test]
    fn own_addresses_conform() {
        // Classic IPv4, IPv6 global, RFC 8950 IPv4-over-IPv6 (the wire
        // AFI never reaches the identity check — ownership is a pure
        // address comparison), and a scoped link-local session.
        assert_eq!(
            strict_peer_next_hop_violation(V4_PEER, false, V4_PEER, None),
            None
        );
        assert_eq!(
            strict_peer_next_hop_violation(V6_PEER, false, V6_PEER, None),
            None
        );
        assert_eq!(
            strict_peer_next_hop_violation(LL_PEER, true, LL_PEER, None),
            None
        );
    }

    #[test]
    fn foreign_addresses_are_rejected() {
        let other_v4: IpAddr = "192.0.2.99".parse().unwrap();
        let other_v6: IpAddr = "2001:db8::99".parse().unwrap();
        let other_ll: IpAddr = "fe80::99".parse().unwrap();
        for (session, nh, scoped) in [
            (V4_PEER, other_v4, false),
            (V6_PEER, other_v6, false),
            // RFC 8950 session announcing a v4 next-hop it cannot own.
            (V6_PEER, other_v4, false),
            // Same fe80:: space, different host, same interface scope.
            (LL_PEER, other_ll, true),
        ] {
            assert_eq!(
                strict_peer_next_hop_violation(session, scoped, nh, None),
                Some(NextHopOwnershipBlockReason::ForeignNextHop),
                "session {session} must reject foreign next-hop {nh}"
            );
        }
    }

    #[test]
    fn a_companion_never_decides_on_a_global_session() {
        // RFC 2545 §3: a directly connected member sends its global address
        // and a link-local companion. Only the global one is judged; the
        // companion is removed from the accepted route.
        let foreign: IpAddr = "2001:db8::99".parse().unwrap();
        for companion in ["fe80::2", "fe80::99"].map(|ll| ll.parse().unwrap()) {
            assert_eq!(
                strict_peer_next_hop_violation(V6_PEER, false, V6_PEER, Some(companion)),
                None
            );
            for (session, next_hop) in [(V6_PEER, foreign), (V4_PEER, V6_PEER)] {
                assert_eq!(
                    strict_peer_next_hop_violation(session, false, next_hop, Some(companion)),
                    Some(NextHopOwnershipBlockReason::ForeignNextHop),
                    "session {session} must reject foreign next-hop {next_hop}"
                );
            }
        }
    }

    #[test]
    fn a_companion_on_a_link_local_session_fails_closed() {
        // Export forwards a companion between sessions on one interface, so
        // here it stays unverifiable, scope resolved or not, even when one
        // component is the session's own address.
        let companion: Ipv6Addr = "fe80::2".parse().unwrap();
        for scoped in [true, false] {
            for next_hop in [V6_PEER, LL_PEER] {
                assert_eq!(
                    strict_peer_next_hop_violation(LL_PEER, scoped, next_hop, Some(companion)),
                    Some(NextHopOwnershipBlockReason::UnverifiedLinkLocalCompanion),
                    "{next_hop} with a companion, scoped {scoped}"
                );
            }
        }
    }

    #[test]
    fn link_local_without_session_scope_fails_closed() {
        // A link-local identity is address + interface scope; a session
        // without a scoped link-local identity has no scope to map it
        // to — rejected regardless of the address value.
        assert_eq!(
            strict_peer_next_hop_violation(V6_PEER, false, LL_PEER, None),
            Some(NextHopOwnershipBlockReason::UnscopedLinkLocal)
        );
        assert_eq!(
            strict_peer_next_hop_violation(V4_PEER, false, LL_PEER, None),
            Some(NextHopOwnershipBlockReason::UnscopedLinkLocal)
        );
    }

    #[test]
    fn rejected_route_eviction_warnings_are_exponentially_bounded() {
        let warned: Vec<_> = (1..=9)
            .filter(|count| should_warn_rejected_route_eviction(*count))
            .collect();
        assert_eq!(warned, [1, 2, 4, 8]);
        assert!(!should_warn_rejected_route_eviction(0));
    }
}

#[cfg(test)]
mod inbound_row_tests {
    use super::*;
    use crate::config::TransportConfig;
    use rustbgpd_fsm::PeerConfig;
    use rustbgpd_rib::ingest_budget::{FLEET_BYPASS_ROWS, FleetIngest};
    use rustbgpd_telemetry::BgpMetrics;
    use rustbgpd_wire::Ipv4Prefix;
    use std::sync::Arc;

    fn test_session(peer_asn: u32) -> (PeerSession, tokio::sync::mpsc::Receiver<RibUpdate>) {
        let mut peer_config = PeerConfig::new(65001, peer_asn, Ipv4Addr::new(10, 0, 0, 1));
        peer_config.families = vec![(Afi::Ipv4, Safi::Unicast)];
        let config = TransportConfig::new(peer_config, "10.0.0.2:179".parse().unwrap());
        let (_cmd_tx, cmd_rx) = tokio::sync::mpsc::channel(8);
        let (rib_tx, rib_rx) = tokio::sync::mpsc::channel(64);
        let session = PeerSession::new(
            config,
            BgpMetrics::new(),
            cmd_rx,
            rib_tx,
            None,
            None,
            None,
            None,
            None,
            false,
        );
        (session, rib_rx)
    }

    fn routes_received(session: &PeerSession, session_id: u64) -> RibUpdate {
        RibUpdate::RoutesReceived {
            peer: session.rib_peer(),
            session_id,
            announced: vec![],
            withdrawn: vec![(
                Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24)),
                0,
            )],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        }
    }

    #[derive(Clone, Default)]
    struct EventCapture(Arc<std::sync::Mutex<Vec<std::collections::BTreeMap<String, String>>>>);

    impl tracing::Subscriber for EventCapture {
        fn register_callsite(
            &self,
            _metadata: &'static tracing::Metadata<'static>,
        ) -> tracing::subscriber::Interest {
            tracing::subscriber::Interest::sometimes()
        }

        fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
            true
        }

        fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }

        fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

        fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

        fn event(&self, event: &tracing::Event<'_>) {
            struct Visitor(std::collections::BTreeMap<String, String>);
            impl tracing::field::Visit for Visitor {
                fn record_debug(
                    &mut self,
                    field: &tracing::field::Field,
                    value: &dyn std::fmt::Debug,
                ) {
                    self.0
                        .insert(field.name().to_string(), format!("{value:?}"));
                }

                fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
                    self.0.insert(field.name().to_string(), value.to_string());
                }

                fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
                    self.0.insert(field.name().to_string(), value.to_string());
                }

                fn record_bool(&mut self, field: &tracing::field::Field, value: bool) {
                    self.0.insert(field.name().to_string(), value.to_string());
                }
            }
            let mut visitor = Visitor(std::collections::BTreeMap::new());
            event.record(&mut visitor);
            self.0.lock().unwrap().push(visitor.0);
        }

        fn enter(&self, _span: &tracing::span::Id) {}
        fn exit(&self, _span: &tracing::span::Id) {}
    }

    fn capture_logs<T>(
        action: impl FnOnce() -> T,
    ) -> (T, Vec<std::collections::BTreeMap<String, String>>) {
        let capture = EventCapture::default();
        let result = tracing::subscriber::with_default(capture.clone(), || {
            tracing::callsite::rebuild_interest_cache();
            action()
        });
        let events = Arc::try_unwrap(capture.0).unwrap().into_inner().unwrap();
        (result, events)
    }

    fn assert_log_contains(events: &[std::collections::BTreeMap<String, String>], needle: &str) {
        assert!(
            events
                .iter()
                .any(|event| event.values().any(|value| value.contains(needle))),
            "missing log containing {needle}: {events:?}"
        );
    }

    #[tokio::test]
    async fn held_route_keeps_its_armed_fleet_acquisition() {
        let (mut session, _rx) = test_session(65002);
        let fleet = FleetIngest::with_rows(16);
        let held = fleet.acquire(16).await.unwrap();
        session.set_fleet_ingest(fleet.clone());
        session.ingest_budget = Some(rustbgpd_rib::ingest_budget::IngestBudget::new());
        let permit = session
            .ingest_budget
            .as_ref()
            .unwrap()
            .charge(FLEET_BYPASS_ROWS + 1);
        let mut update = RibUpdate::SessionRoutes {
            permit,
            routes: Box::new(routes_received(&session, 0)),
        };
        assert!(!session.take_fleet_rows(&mut update));
        let other_permit = session
            .ingest_budget
            .as_ref()
            .unwrap()
            .charge(FLEET_BYPASS_ROWS + 1);
        let mut other_update = RibUpdate::SessionRoutes {
            permit: other_permit,
            routes: Box::new(routes_received(&session, 0)),
        };
        let rows = fleet.rows_needed(&other_update);
        assert_eq!(rows, 16);
        let _competitor = fleet
            .admit_or_queue(&mut other_update, rows)
            .expect("queued behind the armed head");
        drop(held);
        assert!(!session.take_fleet_rows(&mut update));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(
            matches!(
                Future::poll(session.fleet_acquire.as_mut().unwrap().as_mut(), &mut cx),
                std::task::Poll::Ready(Ok(_))
            ),
            "the armed acquisition must keep its place ahead of the competitor"
        );
    }

    #[tokio::test]
    async fn parking_on_fleet_or_full_channel_logs_its_reason() {
        let (mut session, _rx) = test_session(65002);
        let fleet = FleetIngest::with_rows(16);
        let _held = fleet.acquire(16).await.unwrap();
        session.set_fleet_ingest(fleet);
        session.ingest_budget = Some(rustbgpd_rib::ingest_budget::IngestBudget::new());
        let permit = session
            .ingest_budget
            .as_ref()
            .unwrap()
            .charge(FLEET_BYPASS_ROWS + 1);
        let update = RibUpdate::SessionRoutes {
            permit,
            routes: Box::new(routes_received(&session, 0)),
        };
        let (result, events) = capture_logs(|| session.send_to_rib(update));
        assert!(result.is_ok());
        assert_eq!(session.rib_backlog.len(), 1);
        assert_log_contains(&events, "fleet-wide RIB ingest bound reached");

        let (mut session, _rx) = test_session(65002);
        let peer = session.rib_peer();
        for _ in 0..64 {
            session
                .rib_tx
                .try_send(RibUpdate::PeerDown {
                    peer,
                    session_id: 0,
                })
                .unwrap();
        }
        let (result, events) = capture_logs(|| {
            session.send_to_rib(RibUpdate::PeerDown {
                peer,
                session_id: 1,
            })
        });
        assert!(result.is_ok());
        assert_eq!(session.rib_backlog.len(), 1);
        assert_log_contains(&events, "RIB channel full");
    }
}
