use std::collections::HashSet;
use std::fmt;
use std::hash::Hash;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, OnceLock};

use regex::Regex;
use rustbgpd_wire::{
    Afi, AsPath, AsPathSegment, AspaValidation, ExtendedCommunity, LargeCommunity, PathAttribute,
    Prefix, RpkiValidation, Safi,
};

use crate::eval::PolicyHitCounters;
use crate::ir::{CompiledChain, TermAction};
use crate::sets::{NeighborSet, SetStore};

/// Implicit `LOCAL_PREF` used when a route arrives without the
/// attribute (e.g. eBGP-received with no `LOCAL_PREF` on the wire).
/// RFC 4271 §5.1.5 makes 100 the default for best-path purposes;
/// `match_local_pref_ge` / `match_local_pref_le` use the same
/// value so policy reads identically against routes regardless of
/// whether `LOCAL_PREF` is on the wire. `FRR` / `BIRD` / `GoBGP`
/// follow the same convention.
pub(crate) const IMPLICIT_LOCAL_PREF: u32 = 100;

/// Implicit `MED` used when a route arrives without the attribute.
/// RFC 4271 §5.1.4 specifies 0.
pub(crate) const IMPLICIT_MED: u32 = 0;

const EXACT_LIST_SET_THRESHOLD: usize = 32;

/// Action taken when a prefix matches a policy entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyAction {
    /// Allow the route to pass.
    Permit,
    /// Reject the route.
    Deny,
}

/// The result of evaluating a policy: an action plus any route modifications.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyResult {
    /// Whether the route is permitted or denied.
    pub action: PolicyAction,
    /// Attribute modifications to apply (empty when denied).
    pub modifications: RouteModifications,
}

impl PolicyResult {
    /// Create a `Permit` result with no modifications.
    #[must_use]
    pub fn permit() -> Self {
        Self {
            action: PolicyAction::Permit,
            modifications: RouteModifications::default(),
        }
    }

    /// Create a `Deny` result with no modifications.
    #[must_use]
    pub fn deny() -> Self {
        Self {
            action: PolicyAction::Deny,
            modifications: RouteModifications::default(),
        }
    }
}

/// Borrowed route data used for policy evaluation.
#[derive(Debug, Clone, Copy)]
pub struct RouteContext<'a> {
    /// The route's NLRI prefix, when the address family carries one.
    ///
    /// Prefix predicates do not match prefixless routes such as BGP-LS
    /// topology NLRIs or `FlowSpec` rules without a destination-prefix
    /// component.
    pub prefix: Option<Prefix>,
    /// The route's resolved next-hop, if any.
    pub next_hop: Option<IpAddr>,
    /// Extended communities attached to the route.
    pub extended_communities: &'a [ExtendedCommunity],
    /// Standard communities (RFC 1997) as raw u32 values.
    pub communities: &'a [u32],
    /// Large communities (RFC 8092) attached to the route.
    pub large_communities: &'a [LargeCommunity],
    /// String representation of the `AS_PATH` for regex matching.
    pub as_path_str: &'a str,
    /// The typed `AS_PATH`, backing `for asn in route.as-path`
    /// iteration (LAN-303) — wire order, prepend duplicates and
    /// `AS_SET` members included ([`AsPath::asns`]). A free reference:
    /// construction sites with the typed path in hand should always
    /// pass it (no gating analysis needed, unlike the rendered
    /// string). `None` — a site without a typed path, or a route with
    /// no `AS_PATH` attribute — iterates zero times, exactly like an
    /// empty path.
    pub as_path: Option<&'a AsPath>,
    /// Number of ASNs in the `AS_PATH` (RFC 4271 length rules).
    pub as_path_len: usize,
    /// The route's origin AS: the last ASN in the rightmost non-empty
    /// `AS_SEQUENCE` ([`AsPath::origin_asn`]). `None` when the path has
    /// no usable sequence (empty or `AS_SET`-only paths) — origin-as
    /// predicates then match neither `==` nor `!=` nor `in`. Computed
    /// where the typed `AS_PATH` is already in hand (never reparsed per
    /// evaluation).
    pub origin_asn: Option<u32>,
    /// RPKI origin validation state (RFC 6811).
    pub validation_state: RpkiValidation,
    /// ASPA path verification state.
    pub aspa_state: AspaValidation,
    /// Evaluation peer IP address.
    pub peer_address: Option<IpAddr>,
    /// Evaluation peer remote ASN.
    pub peer_asn: Option<u32>,
    /// Evaluation peer-group name.
    pub peer_group: Option<&'a str>,
    /// Route source type.
    pub route_type: Option<RouteType>,
    /// The typed AFI/SAFI route family under evaluation (LAN-295).
    ///
    /// Populated from the construction site's typed family knowledge
    /// (the distribution table, the `MP_REACH` AFI/SAFI, the RIB key) —
    /// NEVER inferred from prefix shape (the ADR-0077 honest-context
    /// rule). `None` only where no typed family exists (e.g. a test
    /// fixture that states no `family`); family predicates then match
    /// neither `==` nor `!=`.
    pub family: Option<RouteFamily>,
    /// EVPN route type (RFC 7432 §7) when the route is an EVPN NLRI:
    /// 1=EAD per-ES/per-EVI, 2=MAC/IP, 3=IMET, 4=ES, 5=IP Prefix
    /// (RFC 9136). `None` for non-EVPN routes — `match_evpn_route_type`
    /// never matches non-EVPN traffic.
    pub evpn_route_type: Option<u8>,
    /// Explicit `LOCAL_PREF` attribute value.
    pub local_pref: Option<u32>,
    /// Explicit MED attribute value.
    pub med: Option<u32>,
}

/// The closed set of AFI/SAFI route families rustbgpd evaluates policy
/// for (LAN-295) — the typed value behind `.rpol` `route.family`
/// predicates. Language spellings are given per variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RouteFamily {
    /// AFI 1 / SAFI 1 — `ipv4-unicast`.
    Ipv4Unicast,
    /// AFI 2 / SAFI 1 — `ipv6-unicast`.
    Ipv6Unicast,
    /// AFI 1 / SAFI 4 (RFC 8277) — `ipv4-labeled-unicast`.
    Ipv4LabeledUnicast,
    /// AFI 2 / SAFI 4 (RFC 8277) — `ipv6-labeled-unicast`.
    Ipv6LabeledUnicast,
    /// AFI 1 / SAFI 128 (RFC 4364) — `vpnv4`.
    Vpnv4,
    /// AFI 2 / SAFI 128 (RFC 4659) — `vpnv6`.
    Vpnv6,
    /// AFI 1 / SAFI 133 (RFC 8955) — `ipv4-flowspec`.
    Ipv4Flowspec,
    /// AFI 2 / SAFI 133 (RFC 8956) — `ipv6-flowspec`.
    Ipv6Flowspec,
    /// AFI 1 / SAFI 134 (RFC 8955) — `vpnv4-flowspec`.
    Vpnv4Flowspec,
    /// AFI 2 / SAFI 134 (RFC 8956) — `vpnv6-flowspec`.
    Vpnv6Flowspec,
    /// AFI 25 / SAFI 70 (RFC 7432) — `evpn`.
    Evpn,
    /// AFI 1 / SAFI 132 (RFC 4684 Route Target Constrain) — `rtc`.
    RtConstrain,
    /// AFI 16388 / SAFI 71 (RFC 9552) — `bgp-ls`.
    BgpLs,
    /// AFI 16388 / SAFI 72 (RFC 9552) — `bgp-ls-vpn`.
    BgpLsVpn,
}

impl RouteFamily {
    /// The `.rpol` language spelling (also the explain rendering).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            RouteFamily::Ipv4Unicast => "ipv4-unicast",
            RouteFamily::Ipv6Unicast => "ipv6-unicast",
            RouteFamily::Ipv4LabeledUnicast => "ipv4-labeled-unicast",
            RouteFamily::Ipv6LabeledUnicast => "ipv6-labeled-unicast",
            RouteFamily::Vpnv4 => "vpnv4",
            RouteFamily::Vpnv6 => "vpnv6",
            RouteFamily::Ipv4Flowspec => "ipv4-flowspec",
            RouteFamily::Ipv6Flowspec => "ipv6-flowspec",
            RouteFamily::Vpnv4Flowspec => "vpnv4-flowspec",
            RouteFamily::Vpnv6Flowspec => "vpnv6-flowspec",
            RouteFamily::Evpn => "evpn",
            RouteFamily::RtConstrain => "rtc",
            RouteFamily::BgpLs => "bgp-ls",
            RouteFamily::BgpLsVpn => "bgp-ls-vpn",
        }
    }

    /// Labeled unicast (RFC 8277), L3VPN (RFC 4364/4659) and EVPN
    /// (RFC 7432 §7, RFC 8365 §5.1.3) families: their NLRI carry labels or
    /// VNIs bound at the advertising next hop.
    #[must_use]
    pub fn carries_labels(self) -> bool {
        matches!(
            self,
            Self::Ipv4LabeledUnicast
                | Self::Ipv6LabeledUnicast
                | Self::Vpnv4
                | Self::Vpnv6
                | Self::Evpn
        )
    }

    /// How export `set_next_hop` behaves for this family, shared between
    /// policy evaluation/explain (`NextHopAction::applies_to`) and config
    /// validation.
    #[must_use]
    pub fn export_next_hop_support(self) -> ExportNextHopSupport {
        match self {
            family if family.carries_labels() => ExportNextHopSupport::Refused,
            Self::RtConstrain | Self::BgpLs | Self::BgpLsVpn => ExportNextHopSupport::ExplicitOnly,
            _ => ExportNextHopSupport::Allowed,
        }
    }

    /// Map a wire AFI/SAFI pair to the policy family. `None` for pairs
    /// rustbgpd never evaluates policy for (e.g. multicast).
    #[must_use]
    pub fn from_afi_safi(afi: Afi, safi: Safi) -> Option<Self> {
        match (afi, safi) {
            (Afi::Ipv4, Safi::Unicast) => Some(Self::Ipv4Unicast),
            (Afi::Ipv6, Safi::Unicast) => Some(Self::Ipv6Unicast),
            (Afi::Ipv4, Safi::LabeledUnicast) => Some(Self::Ipv4LabeledUnicast),
            (Afi::Ipv6, Safi::LabeledUnicast) => Some(Self::Ipv6LabeledUnicast),
            (Afi::Ipv4, Safi::MplsVpn) => Some(Self::Vpnv4),
            (Afi::Ipv6, Safi::MplsVpn) => Some(Self::Vpnv6),
            (Afi::Ipv4, Safi::FlowSpec) => Some(Self::Ipv4Flowspec),
            (Afi::Ipv6, Safi::FlowSpec) => Some(Self::Ipv6Flowspec),
            (Afi::Ipv4, Safi::FlowSpecVpn) => Some(Self::Vpnv4Flowspec),
            (Afi::Ipv6, Safi::FlowSpecVpn) => Some(Self::Vpnv6Flowspec),
            (Afi::L2Vpn, Safi::Evpn) => Some(Self::Evpn),
            (Afi::Ipv4, Safi::RtConstrain) => Some(Self::RtConstrain),
            (Afi::BgpLs, Safi::BgpLs) => Some(Self::BgpLs),
            (Afi::BgpLs, Safi::BgpLsVpn) => Some(Self::BgpLsVpn),
            _ => None,
        }
    }
}

/// Route source class for policy matching.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteType {
    /// Locally originated route.
    Local,
    /// Learned from an iBGP peer.
    Internal,
    /// Learned from an eBGP peer.
    External,
}

/// The members of a named neighbor set, as configured. A policy statement holds
/// them as a [`NeighborSet`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct NeighborSetMatch {
    /// Exact peer-address matches.
    pub addresses: Vec<IpAddr>,
    /// Peer remote ASNs that match.
    pub remote_asns: Vec<u32>,
    /// Peer-group names that match.
    pub peer_groups: Vec<String>,
}

/// What to do with the next-hop attribute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NextHopAction {
    /// Rewrite next-hop to the local address ("self").
    Self_,
    /// Rewrite next-hop to a specific address.
    Specific(IpAddr),
}

impl NextHopAction {
    /// Refuse an operator-supplied `set next-hop` address that can never be
    /// a usable BGP next hop: unspecified (`0.0.0.0`, `::`) or multicast.
    /// Link-local addresses stay accepted (RFC 2545 §3 link-local next hops,
    /// RFC 3927 IPv4 link-local peerings). Every policy frontend (TOML,
    /// `.rpol`) calls this before building [`Self::Specific`].
    ///
    /// # Errors
    ///
    /// Returns why `addr` is refused.
    pub fn check_specific(addr: IpAddr) -> Result<(), &'static str> {
        if addr.is_unspecified() {
            Err("an unspecified address is not a usable next hop")
        } else if addr.is_multicast() {
            Err("a multicast address is never a valid BGP next hop")
        } else {
            Ok(())
        }
    }
}

/// Computed `AS_PATH` prepend operand (LAN-296): `.rpol`
/// `prepend as self|peer|origin|path-first <count>`.
///
/// # Decision note — direction-aware computed prepend operands
///
/// **Operand definitions.** `self` is the local speaker's ASN — the
/// daemon's configured `[global] asn`, carried on the compiled chain
/// ([`CompiledChain::local_asn`](crate::ir::CompiledChain)) because it
/// is attach-time constant, not per-route data (rustbgpd has no
/// per-session local-as override today; if one ever lands, `self`
/// moves to the per-evaluation context and follows the session's
/// effective local AS). `peer` is the evaluation peer's ASN
/// (`RouteContext::peer_asn`). `origin` is the route's origin AS —
/// the last ASN of the rightmost non-empty `AS_SEQUENCE`
/// (`AsPath::origin_asn`, already carried as
/// `RouteContext::origin_asn` since LAN-249; never recomputed here).
///
/// **Direction legality.** `self` and `origin` are legal on import
/// and export. `peer` is **import-only**: on export it would prepend
/// the *receiving* peer's own ASN, which the receiver rejects as an
/// own-AS loop (RFC 4271 §9.1.2) unless it runs allowas-in — there is
/// no documented legitimate use. This mirrors FRR, whose
/// `set as-path prepend last-as N` (prepend the neighbor's AS) is the
/// inbound traffic-engineering idiom; BIRD's `bgp_path.prepend()`
/// takes only explicit ASN values and has no peer-derived operand at
/// all. Enforcement is at **attachment time** (config chain resolve —
/// `resolve_chain` in `src/config/parse.rs` — which every install
/// path routes through: initial load, SIGHUP reload, rpol overlay,
/// config transactions), via
/// [`CompiledChain::peer_prepend_action`](crate::ir::CompiledChain):
/// a chain using `prepend as peer` is rejected when bound as an
/// export chain, never discovered per-route at runtime.
///
/// **Update-group eligibility.** `PeerAs` reads peer identity, so it
/// counts toward
/// [`CompiledChain::requires_peer_context`](crate::ir::CompiledChain::requires_peer_context)
/// (defense in depth behind the attach-time rejection); `LocalAs` and
/// `OriginAs` are route/chain-context-only and never disqualify a
/// peer from update-group sharing.
///
/// **Failure semantics.** A computed operand resolves during
/// evaluation, when the owning term's action executes. An
/// unresolvable operand — absent origin (empty or `AS_SET`-only
/// path), unknown peer ASN, a chain without `local_asn`, or a zero
/// context value (AS 0 is prohibited on the wire, RFC 7607) — fails
/// the route **closed**: the chain evaluates to `Deny`, staged
/// modifications are discarded, and ASN 0 is never prepended. This
/// follows ADR-0103 Decision 4's uniform-Deny error disposition; when
/// the LAN-299 evaluation-error rails land (error counters, trace
/// error events), this failure migrates onto them. Explain traces
/// render the failing operand and reason in the deciding term's line.
///
/// **Source compatibility.** The fixed-AS form
/// (`prepend as 65001 3`, including parameter references) lowers to a
/// [`PrependAsn::Asn`] action; a policy parameter named `origin` keeps
/// its parameter meaning (the operand reading applies only where no such
/// parameter is in scope).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrependAs {
    /// `prepend as self` — the local speaker's ASN (from the compiled
    /// chain's attach-time `local_asn`).
    LocalAs,
    /// `prepend as peer` — the evaluation peer's ASN. Import-only;
    /// peer-dependent for update-group fingerprinting.
    PeerAs,
    /// `prepend as origin` — the route's origin AS
    /// (`RouteContext::origin_asn`).
    OriginAs,
    /// `prepend as path-first` — the first ASN of the leading,
    /// non-empty `AS_SEQUENCE` in the typed route `AS_PATH`.
    PathFirst,
}

impl PrependAs {
    /// The `.rpol` source spelling (also the explain rendering).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            PrependAs::LocalAs => "self",
            PrependAs::PeerAs => "peer",
            PrependAs::OriginAs => "origin",
            PrependAs::PathFirst => "path-first",
        }
    }

    /// Resolve the operand to a concrete ASN, or `None` when the
    /// needed context value is unknown (the fail-closed case). A zero
    /// value counts as unknown — ASN 0 must never reach the wire
    /// (RFC 7607).
    #[must_use]
    pub fn resolve(self, local_asn: Option<u32>, ctx: &RouteContext<'_>) -> Option<u32> {
        match self {
            PrependAs::LocalAs => local_asn,
            PrependAs::PeerAs => ctx.peer_asn,
            PrependAs::OriginAs => ctx.origin_asn,
            PrependAs::PathFirst => match ctx.as_path?.segments.first()? {
                AsPathSegment::AsSequence(asns) => asns.first().copied(),
                AsPathSegment::AsSet(_) => None,
            },
        }
        .filter(|&asn| asn != 0)
    }

    /// [`resolve`](Self::resolve) against the path as it stands once the
    /// prepends staged before this one have run, in statement order and
    /// across chain members: `leftmost` is the ASN the latest of them
    /// placed first, `earliest` the one the first of them placed. So
    /// `path-first` reads the latest prepend, and `origin` of a route that
    /// arrived without one (no `AS_SEQUENCE` ASN: an empty path, or only an
    /// `AS_SET`) reads the first, as [`AsPath::origin_asn`] would on the
    /// prepended path, whose leading `AS_SEQUENCE` is then the rightmost.
    #[must_use]
    pub fn resolve_after(
        self,
        local_asn: Option<u32>,
        ctx: &RouteContext<'_>,
        leftmost: Option<u32>,
        earliest: Option<u32>,
    ) -> Option<u32> {
        match self {
            PrependAs::PathFirst if leftmost.is_some() => leftmost,
            PrependAs::OriginAs if ctx.origin_asn.is_none() => earliest,
            _ => return self.resolve(local_asn, ctx),
        }
        .filter(|&asn| asn != 0)
    }
}

/// The most ASNs one evaluation prepends to a route's `AS_PATH`: one wire
/// `AS_SEQUENCE` segment's worth. `.rpol` enforces it statically: per
/// policy at compile time, the largest total of the prepends along any
/// path to an `accept` (loops counted once per iteration), and across the
/// chain when the chain attaches; evaluation fails the route closed above
/// it as defence in depth.
pub const MAX_PREPEND_ASNS: usize = 255;

/// The ASN one prepend action places: a fixed ASN, or a computed operand
/// the evaluator resolves per route (LAN-296, see [`PrependAs`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrependAsn {
    /// A fixed ASN: a literal, a parameter, or a resolved operand.
    Asn(u32),
    /// A computed operand, before the evaluator resolves it.
    Computed(PrependAs),
}

/// One prepend action: `count` copies of `asn`, placed in front of the
/// `AS_PATH` as it stands when the action runs, so a later action's ASNs
/// land to the left of an earlier one's (IOS-XR RPL `prepend as-path`
/// order).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AsPathPrepend {
    /// The ASN to prepend.
    pub asn: PrependAsn,
    /// How many copies (1–255).
    pub count: u8,
}

impl AsPathPrepend {
    /// `count` copies of the fixed `asn`.
    #[must_use]
    pub fn asn(asn: u32, count: u8) -> Self {
        Self {
            asn: PrependAsn::Asn(asn),
            count,
        }
    }
}

/// Route attribute modifications to apply after a policy match.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RouteModifications {
    /// Override `LOCAL_PREF` to this value.
    pub set_local_pref: Option<u32>,
    /// Override `MED` to this value.
    pub set_med: Option<u32>,
    /// Override the `NEXT_HOP` attribute.
    pub set_next_hop: Option<NextHopAction>,
    /// Standard communities (RFC 1997) to add.
    pub communities_add: Vec<u32>,
    /// Standard communities (RFC 1997) to remove.
    pub communities_remove: Vec<u32>,
    /// Extended communities to add.
    pub extended_communities_add: Vec<ExtendedCommunity>,
    /// Extended communities to remove.
    pub extended_communities_remove: Vec<ExtendedCommunity>,
    /// Large communities (RFC 8092) to add.
    pub large_communities_add: Vec<LargeCommunity>,
    /// Large communities (RFC 8092) to remove.
    pub large_communities_remove: Vec<LargeCommunity>,
    /// Prepend actions in the order they run; merges append, so prepends
    /// accumulate across terms and chain members, each later one to the
    /// left. Computed operands ([`PrependAsn::Computed`], LAN-296) appear
    /// only in frontend-produced modifications: the evaluator resolves
    /// each to a fixed ASN at term execution (or fails the route closed),
    /// so **evaluation results and everything downstream of them —
    /// [`apply_modifications`], the export memo, API explain surfaces —
    /// only ever see [`PrependAsn::Asn`].**
    /// [`prepended_asns`](Self::prepended_asns) expands the actions into
    /// the sequence placed in front of the path.
    pub as_path_prepend: Vec<AsPathPrepend>,
    /// Computed `LOCAL_PREF` value (LAN-299, `.rpol`
    /// `set local-pref <expr>` where the expression reads route/peer
    /// fields). Shares one logical "set local-pref" slot with
    /// [`set_local_pref`](Self::set_local_pref) — at most one of the
    /// pair is `Some` in frontend-produced modifications, and merges
    /// treat them as one scalar. The evaluator resolves it into the
    /// literal field at term execution (an evaluation error fails the
    /// route closed, ADR-0103 Decision 4), so evaluation results and
    /// everything downstream only ever see the literal field —
    /// exactly the [`PrependAsn::Computed`] discipline. `Arc`: modifications clone on the evaluation path
    /// and the expression tree is immutable compile-time data.
    pub set_local_pref_computed: Option<Arc<crate::ir::ValueExpr>>,
    /// Computed `MED` value (LAN-299) — see
    /// [`set_local_pref_computed`](Self::set_local_pref_computed).
    pub set_med_computed: Option<Arc<crate::ir::ValueExpr>>,
}

/// Whether export `set_next_hop` is allowed, restricted to explicit IP
/// addresses, or refused for a [`RouteFamily`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportNextHopSupport {
    /// Both `"self"` and an explicit IP address are accepted at config load
    /// (unicast applies them; `FlowSpec` carries no wire next hop and ignores
    /// `set_next_hop` per ADR-0035).
    Allowed,
    /// An explicit IP address is honored, while `"self"` is not resolved on
    /// export and is refused (`rtc`, `linkstate`, `linkstate_vpn`).
    ExplicitOnly,
    /// Neither `"self"` nor an explicit IP address is allowed because the
    /// family's labels or VNIs are bound to the advertising next hop
    /// (labeled unicast, L3VPN, EVPN).
    Refused,
}

impl NextHopAction {
    /// Whether this action applies to the evaluated route. Evaluation, its
    /// merges and explain all use this one rule; an inapplicable action is
    /// skipped as if absent.
    ///
    /// No action applies to a labeled-unicast, L3VPN or EVPN route: its
    /// received labels or VNIs are valid only at the received next hop
    /// (RFC 8277 §3.2.2, RFC 7432 §7, RFC 8365 §5.1.3), and rustbgpd allocates
    /// no labels. Config validation refuses such an export binding
    /// ([`set_next_hop_reaching`]); this keeps a binding that bypassed
    /// validation from rewriting either.
    ///
    /// `self` does not apply to RTC or BGP-LS routes, whose export path
    /// resolves only explicit IP overrides (`Specific`). Config validation
    /// refuses `set_next_hop = "self"` on those families
    /// ([`set_next_hop_self_reaching`]).
    ///
    /// No action applies to a `FlowSpec` route (`ipv4-flowspec`,
    /// `ipv6-flowspec`, `vpnv4-flowspec`, `vpnv6-flowspec`): `MP_REACH_NLRI`
    /// carries next-hop length 0 (RFC 8955/8956), so evaluation, explain,
    /// import, and export all omit `set next-hop`. Config validation still
    /// classifies `FlowSpec` as [`ExportNextHopSupport::Allowed`] so shared
    /// policies carrying `set next-hop` can bind to `FlowSpec` peers.
    ///
    /// An IPv4 address does not apply to an IPv6 unicast route, whose
    /// `MP_REACH_NLRI` next hop must be IPv6 (RFC 2545 §3), as with FRR's
    /// `set ip next-hop`. An IPv6 address on an IPv4 route applies (RFC 8950).
    ///
    /// [`set_next_hop_reaching`]: PolicyChain::set_next_hop_reaching
    /// [`set_next_hop_self_reaching`]: PolicyChain::set_next_hop_self_reaching
    pub(crate) fn applies_to(&self, ctx: &RouteContext<'_>) -> bool {
        match ctx.family.map(RouteFamily::export_next_hop_support) {
            Some(ExportNextHopSupport::Refused) => false,
            Some(ExportNextHopSupport::ExplicitOnly) => !matches!(self, Self::Self_),
            _ => match ctx.family {
                Some(
                    RouteFamily::Ipv4Flowspec
                    | RouteFamily::Ipv6Flowspec
                    | RouteFamily::Vpnv4Flowspec
                    | RouteFamily::Vpnv6Flowspec,
                ) => false,
                Some(RouteFamily::Ipv6Unicast) => !matches!(self, Self::Specific(IpAddr::V4(_))),
                _ => true,
            },
        }
    }
}

impl RouteModifications {
    /// [`merge_from`](Self::merge_from) for an evaluation of `ctx`: a
    /// next-hop action that does not apply to the route
    /// ([`NextHopAction::applies_to`]) is skipped, so it neither sets nor
    /// overrides an earlier, applicable one.
    pub(crate) fn merge_applicable(&mut self, mut other: Self, ctx: &RouteContext<'_>) {
        if other
            .set_next_hop
            .as_ref()
            .is_some_and(|action| !action.applies_to(ctx))
        {
            other.set_next_hop = None;
        }
        self.merge_from(other);
    }

    /// The ASNs the prepend actions place in front of the `AS_PATH`,
    /// leftmost first: the last action's copies, then the one before.
    /// A computed operand contributes nothing; the evaluator resolves
    /// every one before modifications leave it.
    #[must_use]
    pub fn prepended_asns(&self) -> Vec<u32> {
        self.as_path_prepend
            .iter()
            .rev()
            .flat_map(|prepend| match prepend.asn {
                PrependAsn::Asn(asn) => std::iter::repeat_n(asn, usize::from(prepend.count)),
                PrependAsn::Computed(_) => std::iter::repeat_n(0, 0),
            })
            .collect()
    }

    /// How many ASNs the prepend actions place, computed operands
    /// included.
    #[must_use]
    pub fn prepend_len(&self) -> usize {
        self.as_path_prepend
            .iter()
            .map(|prepend| usize::from(prepend.count))
            .sum()
    }

    /// Returns `true` if no modifications are configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.set_local_pref.is_none()
            && self.set_med.is_none()
            && self.set_local_pref_computed.is_none()
            && self.set_med_computed.is_none()
            && self.set_next_hop.is_none()
            && self.as_path_prepend.is_empty()
            && self.communities_add.is_empty()
            && self.communities_remove.is_empty()
            && self.extended_communities_add.is_empty()
            && self.extended_communities_remove.is_empty()
            && self.large_communities_add.is_empty()
            && self.large_communities_remove.is_empty()
    }

    /// Equality, as `==`, without byte-comparing empty lists: `==` on two
    /// empty `Vec`s still calls `memcmp` on their dangling pointers, which
    /// measured about 70 ns per list on a Zen 4 host, more than the deep
    /// clone a per-route memo lookup is meant to avoid. The destructuring
    /// is exhaustive, so a new field fails to compile until it is compared
    /// here.
    #[must_use]
    pub fn same_as(&self, other: &Self) -> bool {
        fn same_list<T: PartialEq>(a: &[T], b: &[T]) -> bool {
            a.len() == b.len() && (a.is_empty() || a == b)
        }
        let Self {
            set_local_pref,
            set_med,
            set_next_hop,
            communities_add,
            communities_remove,
            extended_communities_add,
            extended_communities_remove,
            large_communities_add,
            large_communities_remove,
            as_path_prepend,
            set_local_pref_computed,
            set_med_computed,
        } = self;
        *set_local_pref == other.set_local_pref
            && *set_med == other.set_med
            && *set_next_hop == other.set_next_hop
            && same_list(communities_add, &other.communities_add)
            && same_list(communities_remove, &other.communities_remove)
            && same_list(extended_communities_add, &other.extended_communities_add)
            && same_list(
                extended_communities_remove,
                &other.extended_communities_remove,
            )
            && same_list(large_communities_add, &other.large_communities_add)
            && same_list(large_communities_remove, &other.large_communities_remove)
            && same_list(as_path_prepend, &other.as_path_prepend)
            && *set_local_pref_computed == other.set_local_pref_computed
            && *set_med_computed == other.set_med_computed
    }

    /// Merge another set of modifications into this one.
    ///
    /// Scalar fields (`set_local_pref`, `set_med`, `set_next_hop`):
    /// `other` wins if `Some`. Prepends accumulate: `other`'s actions run
    /// after this one's, so their ASNs land to the left.
    /// List fields (community add/remove): merged with later policy winning
    /// on conflicts. A later remove cancels an earlier add of the same
    /// logical value, and a later add cancels an earlier remove.
    pub fn merge_from(&mut self, other: RouteModifications) {
        // Literal and computed set-values share one logical slot each
        // (LAN-299), like the prepend pair below: a later set of
        // either form replaces an earlier one of either form.
        if other.set_local_pref.is_some() || other.set_local_pref_computed.is_some() {
            self.set_local_pref = other.set_local_pref;
            self.set_local_pref_computed = other.set_local_pref_computed;
        }
        if other.set_med.is_some() || other.set_med_computed.is_some() {
            self.set_med = other.set_med;
            self.set_med_computed = other.set_med_computed;
        }
        if other.set_next_hop.is_some() {
            self.set_next_hop = other.set_next_hop;
        }
        // The first prepending merge moves the list instead of copying it.
        if self.as_path_prepend.is_empty() {
            self.as_path_prepend = other.as_path_prepend;
        } else {
            self.as_path_prepend.extend(other.as_path_prepend);
        }
        merge_exact_list(
            &mut self.communities_add,
            &mut self.communities_remove,
            other.communities_add,
            other.communities_remove,
        );
        merge_equivalent_list(
            &mut self.extended_communities_add,
            &mut self.extended_communities_remove,
            other.extended_communities_add,
            other.extended_communities_remove,
            ext_community_identity,
        );
        merge_exact_list(
            &mut self.large_communities_add,
            &mut self.large_communities_remove,
            other.large_communities_add,
            other.large_communities_remove,
        );
    }
}

/// The standard communities an honor tail reads: the received ones plus
/// the `staged` adds. Staged removes are not subtracted, so an operator
/// remove cannot hide a received marker from the tail. `None` (read the
/// received slice as is) unless the adds carry the tail's `marker` and the
/// received communities lack it, so a route tagged with other communities
/// allocates nothing. A tail of another shape (`marker` `None`) takes the
/// union whenever anything is staged. The live walk, the dry run and
/// explain share this, so they cannot disagree.
pub(crate) fn honor_tail_communities(
    received: &[u32],
    staged: Option<&RouteModifications>,
    marker: Option<u32>,
) -> Option<Vec<u32>> {
    let added = &staged?.communities_add;
    let changes_match = match marker {
        Some(marker) => added.contains(&marker) && !received.contains(&marker),
        None => !added.is_empty(),
    };
    changes_match.then(|| [received, added.as_slice()].concat())
}

/// The one standard community an honor tail matches: its single
/// statement's single `match_community` criterion. `None` for any other
/// shape.
pub(crate) fn honor_marker(policy: &Policy) -> Option<u32> {
    match policy.entries.as_slice() {
        [statement] => match statement.match_community.as_slice() {
            [CommunityMatch::Standard { value }] => Some(*value),
            _ => None,
        },
        _ => None,
    }
}

/// Merge add/remove lists where equality is exact and later policy wins.
fn merge_exact_list<T: Clone + Eq + Hash>(
    current_add: &mut Vec<T>,
    current_remove: &mut Vec<T>,
    new_add: Vec<T>,
    new_remove: Vec<T>,
) {
    retain_without(current_add, &new_remove);
    retain_without(current_remove, &new_add);
    current_add.extend(new_add);
    current_remove.extend(new_remove);
}

fn retain_without<T: Clone + Eq + Hash>(items: &mut Vec<T>, remove: &[T]) {
    if items.is_empty() || remove.is_empty() {
        return;
    }
    if use_exact_list_set(items.len(), remove.len()) {
        let remove_set: HashSet<T> = remove.iter().cloned().collect();
        items.retain(|existing| !remove_set.contains(existing));
    } else {
        items.retain(|existing| !remove.contains(existing));
    }
}

fn use_exact_list_set(left_len: usize, right_len: usize) -> bool {
    left_len > 4 && right_len > 4 && left_len.saturating_mul(right_len) > EXACT_LIST_SET_THRESHOLD
}

/// Merge add/remove lists where values have a logical identity and later
/// policy wins. Identities are hashed, so merging a strip-all's per-value
/// removals stays linear.
fn merge_equivalent_list<T: Copy, K: Eq + Hash>(
    current_add: &mut Vec<T>,
    current_remove: &mut Vec<T>,
    new_add: Vec<T>,
    new_remove: Vec<T>,
    identity: impl Fn(T) -> K,
) {
    let cancel = |current: &mut Vec<T>, new: &[T]| {
        if current.is_empty() || new.is_empty() {
            return;
        }
        let keys: HashSet<K> = new.iter().map(|item| identity(*item)).collect();
        current.retain(|existing| !keys.contains(&identity(*existing)));
    };
    cancel(current_add, &new_remove);
    cancel(current_remove, &new_add);
    current_add.extend(new_add);
    current_remove.extend(new_remove);
}

/// The well-known route extended-community subtype to encode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteExtendedCommunityKind {
    /// Route Target (subtype `0x02`).
    Target,
    /// Route Origin (subtype `0x03`).
    Origin,
}

/// The typed global administrator of a route extended community.
///
/// Keeping the administrator kind explicit matters because a dotted IPv4
/// address and a numeric ASN can have the same `u32` value but require
/// different RFC 4360 wire encodings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteExtendedCommunityAdmin {
    /// An Autonomous System number.
    Asn(u32),
    /// An IPv4-address administrator.
    Ipv4(Ipv4Addr),
}

/// Encode a transitive Route Target or Route Origin extended community.
///
/// RFC 4360 uses the two-octet-AS form (type `0x00`) for ASNs through 65535
/// and the IPv4-specific form (type `0x01`) for dotted IPv4 administrators.
/// RFC 5668 adds the four-octet-AS form (type `0x02`). The two latter forms
/// have a two-octet local administrator; the two-octet-AS form has four.
///
/// # Errors
///
/// Returns an actionable error when the local administrator cannot fit the
/// selected wire format.
pub fn encode_route_extended_community(
    kind: RouteExtendedCommunityKind,
    admin: RouteExtendedCommunityAdmin,
    local: u32,
) -> Result<ExtendedCommunity, String> {
    let (label, subtype) = match kind {
        RouteExtendedCommunityKind::Target => ("RT", 0x02),
        RouteExtendedCommunityKind::Origin => ("RO", 0x03),
    };

    let raw = match admin {
        RouteExtendedCommunityAdmin::Asn(asn) => {
            if let Ok(global) = u16::try_from(asn) {
                let global = global.to_be_bytes();
                let local = local.to_be_bytes();
                u64::from_be_bytes([
                    0x00, subtype, global[0], global[1], local[0], local[1], local[2], local[3],
                ])
            } else {
                let local = u16::try_from(local).map_err(|_| {
                    format!(
                        "{label} extended community local administrator {local} exceeds 65535 for 4-octet ASN {asn}"
                    )
                })?;
                let global = asn.to_be_bytes();
                let local = local.to_be_bytes();
                u64::from_be_bytes([
                    0x02, subtype, global[0], global[1], global[2], global[3], local[0], local[1],
                ])
            }
        }
        RouteExtendedCommunityAdmin::Ipv4(address) => {
            let local = u16::try_from(local).map_err(|_| {
                format!(
                    "{label} extended community local administrator {local} exceeds 65535 for IPv4 global administrator {address}"
                )
            })?;
            let global = address.octets();
            let local = local.to_be_bytes();
            u64::from_be_bytes([
                0x01, subtype, global[0], global[1], global[2], global[3], local[0], local[1],
            ])
        }
    };

    Ok(ExtendedCommunity::new(raw))
}

/// A match criterion for community values (standard, extended, or large).
///
/// Extended community matching is encoding-agnostic: a 2-octet AS RT,
/// 4-octet AS RT, and IPv4-specific RT with the same decoded
/// `(global, local)` all match the same `CommunityMatch::RouteTarget`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommunityMatch {
    /// Match Route Target (sub-type 0x02) — extended community.
    RouteTarget {
        /// Global administrator (ASN).
        global: u32,
        /// Local administrator (assigned number).
        local: u32,
    },
    /// Match Route Origin (sub-type 0x03) — extended community.
    RouteOrigin {
        /// Global administrator (ASN).
        global: u32,
        /// Local administrator (assigned number).
        local: u32,
    },
    /// Match a standard community (RFC 1997) — raw u32 value.
    Standard {
        /// Community value (high 16 bits = ASN, low 16 bits = local).
        value: u32,
    },
    /// Match a large community (RFC 8092).
    LargeCommunity {
        /// Global administrator (4-byte ASN).
        global_admin: u32,
        /// First local data part.
        local_data1: u32,
        /// Second local data part.
        local_data2: u32,
    },
    /// Match an extended community by its exact raw 8-byte value.
    /// Used by well-known non-RT/RO extended communities such as the
    /// RFC 8097 origin-validation states (`OV_VALID` / `OV_NOT_FOUND` /
    /// `OV_INVALID`); unlike RT/RO matching there is no
    /// encoding-agnostic decode — the wire value *is* the identity.
    ExactExt(u64),
}

impl CommunityMatch {
    /// Check whether a single [`ExtendedCommunity`] matches this criterion.
    #[must_use]
    pub fn matches_ec(&self, ec: &ExtendedCommunity) -> bool {
        match self {
            CommunityMatch::RouteTarget { global, local } => {
                ec.route_target() == Some((*global, *local))
            }
            CommunityMatch::RouteOrigin { global, local } => {
                ec.route_origin() == Some((*global, *local))
            }
            CommunityMatch::ExactExt(raw) => ec.as_u64() == *raw,
            CommunityMatch::Standard { .. } | CommunityMatch::LargeCommunity { .. } => false,
        }
    }

    /// Check whether a single standard community (u32) matches this criterion.
    #[must_use]
    pub fn matches_standard(&self, community: u32) -> bool {
        match self {
            CommunityMatch::Standard { value } => *value == community,
            _ => false,
        }
    }

    /// Check whether a single [`LargeCommunity`] matches this criterion.
    #[must_use]
    pub fn matches_large(&self, lc: &rustbgpd_wire::LargeCommunity) -> bool {
        match self {
            CommunityMatch::LargeCommunity {
                global_admin,
                local_data1,
                local_data2,
            } => {
                lc.global_admin == *global_admin
                    && lc.local_data1 == *local_data1
                    && lc.local_data2 == *local_data2
            }
            _ => false,
        }
    }

    #[inline]
    pub(crate) fn matches_route_communities(&self, ctx: &RouteContext<'_>) -> bool {
        match self {
            CommunityMatch::RouteTarget { .. }
            | CommunityMatch::RouteOrigin { .. }
            | CommunityMatch::ExactExt(_) => ctx
                .extended_communities
                .iter()
                .any(|ec| self.matches_ec(ec)),
            CommunityMatch::Standard { value } => ctx.communities.contains(value),
            CommunityMatch::LargeCommunity { .. } => ctx
                .large_communities
                .iter()
                .any(|lc| self.matches_large(lc)),
        }
    }
}

/// Parse a community match string.
///
/// Supported formats:
/// - Extended community: `"RT:65001:100"` or `"RO:192.0.2.1:200"`
/// - Standard community: `"65001:100"` (`{ASN}:{value}`, both u16)
/// - Large community: `"LC:65001:100:200"` (`LC:{global}:{local1}:{local2}`)
/// - Well-known names: `"NO_EXPORT"`, `"NO_ADVERTISE"`, `"NO_EXPORT_SUBCONFED"`,
///   `"BLACKHOLE"` (RFC 7999 §5, `0xFFFF_029A`), `"GRACEFUL_SHUTDOWN"`
///   (RFC 8326 §3, `0xFFFF_0000`)
/// - Well-known extended-community names: `"OV_VALID"`, `"OV_NOT_FOUND"`,
///   `"OV_INVALID"` (RFC 8097 origin-validation state, type `0x43`
///   sub-type `0x00`)
///
/// # Errors
///
/// Returns an error if the string cannot be parsed as any of the above formats.
pub fn parse_community_match(s: &str) -> Result<CommunityMatch, String> {
    if let Some(value) = well_known_community_value(s) {
        return Ok(CommunityMatch::Standard { value });
    }
    if let Some(ec) = well_known_ext_community_value(s) {
        return Ok(CommunityMatch::ExactExt(ec.as_u64()));
    }

    // Check for LC: prefix first (4 parts with LC: prefix)
    if let Some(rest) = s.strip_prefix("LC:") {
        let parts: Vec<&str> = rest.splitn(3, ':').collect();
        if parts.len() != 3 {
            return Err(format!(
                "invalid large community {s:?}: expected LC:global:local1:local2"
            ));
        }
        let global_admin: u32 = parts[0]
            .parse()
            .map_err(|_| format!("invalid global_admin {:?} in large community", parts[0]))?;
        let local_data1: u32 = parts[1]
            .parse()
            .map_err(|_| format!("invalid local_data1 {:?} in large community", parts[1]))?;
        let local_data2: u32 = parts[2]
            .parse()
            .map_err(|_| format!("invalid local_data2 {:?} in large community", parts[2]))?;
        return Ok(CommunityMatch::LargeCommunity {
            global_admin,
            local_data1,
            local_data2,
        });
    }

    // Use splitn(3, ':') so that IPv4 addresses (containing dots, not colons)
    // work correctly: "RT:192.0.2.1:100" → ["RT", "192.0.2.1", "100"]
    let parts: Vec<&str> = s.splitn(3, ':').collect();

    match parts.len() {
        // Standard community: "ASN:VALUE" (both u16)
        2 => {
            let asn: u16 = parts[0].parse().map_err(|_| {
                format!(
                    "invalid ASN {:?} in standard community: expected u16",
                    parts[0]
                )
            })?;
            let val: u16 = parts[1].parse().map_err(|_| {
                format!(
                    "invalid value {:?} in standard community: expected u16",
                    parts[1]
                )
            })?;
            Ok(CommunityMatch::Standard {
                value: (u32::from(asn) << 16) | u32::from(val),
            })
        }
        // Extended community: "TYPE:GLOBAL:LOCAL"
        3 => {
            let (global, narrow_local_admin): (u32, Option<&str>) =
                if let Ok(asn) = parts[1].parse::<u32>() {
                    (asn, (asn > u32::from(u16::MAX)).then_some("4-octet ASN"))
                } else if let Ok(ipv4) = parts[1].parse::<Ipv4Addr>() {
                    (u32::from(ipv4), Some("IPv4 global administrator"))
                } else {
                    return Err(format!(
                        "invalid global admin {:?}: expected ASN (u32) or IPv4 address",
                        parts[1]
                    ));
                };

            let local: u32 = parts[2]
                .parse()
                .map_err(|_| format!("invalid local admin {:?}: expected u32", parts[2]))?;

            if let Some(admin_kind) = narrow_local_admin
                && local > u32::from(u16::MAX)
            {
                return Err(format!(
                    "invalid local admin {local}: exceeds 65535 for {admin_kind} {}",
                    parts[1]
                ));
            }

            match parts[0] {
                "RT" => Ok(CommunityMatch::RouteTarget { global, local }),
                "RO" => Ok(CommunityMatch::RouteOrigin { global, local }),
                other => Err(format!(
                    "unknown community type {other:?}, expected \"RT\" or \"RO\""
                )),
            }
        }
        _ => Err(format!(
            "expected ASN:VALUE, TYPE:GLOBAL:LOCAL, LC:G:L1:L2, or well-known name, got {s:?}"
        )),
    }
}

/// Resolve well-known standard community aliases.
///
/// The same alias surface is used by `parse_community_values` for the policy
/// *set* side (`set_community_add` / `set_community_remove`), so operators can
/// write aliases in either match or set positions without repeating numeric
/// values.
fn well_known_community_value(s: &str) -> Option<u32> {
    match s {
        "NO_EXPORT" => Some(rustbgpd_wire::COMMUNITY_NO_EXPORT),
        "NO_ADVERTISE" => Some(rustbgpd_wire::COMMUNITY_NO_ADVERTISE),
        "NO_EXPORT_SUBCONFED" => Some(rustbgpd_wire::COMMUNITY_NO_EXPORT_SUBCONFED),
        "BLACKHOLE" => Some(rustbgpd_wire::COMMUNITY_BLACKHOLE),
        "GRACEFUL_SHUTDOWN" => Some(rustbgpd_wire::COMMUNITY_GRACEFUL_SHUTDOWN),
        _ => None,
    }
}

/// Resolve well-known extended-community aliases (RFC 8097
/// origin-validation states). Same alias surface as the standard
/// well-knowns: usable in match and set positions in both the TOML and
/// `.rpol` frontends.
fn well_known_ext_community_value(s: &str) -> Option<ExtendedCommunity> {
    match s {
        "OV_VALID" => Some(ExtendedCommunity::ORIGIN_VALIDATION_VALID),
        "OV_NOT_FOUND" => Some(ExtendedCommunity::ORIGIN_VALIDATION_NOT_FOUND),
        "OV_INVALID" => Some(ExtendedCommunity::ORIGIN_VALIDATION_INVALID),
        _ => None,
    }
}

/// Compiled `AS_PATH` regular expression for policy matching.
///
/// Supports Cisco/Quagga-style `_` as a boundary anchor that matches
/// start of string, end of string, or a space.
///
/// A single-ASN boundary pattern (`_<digits>_`, which `.rpol`
/// `route.as-path contains N` lowers to) is matched by a token scan
/// instead of a compiled automaton: one interned pattern costs its
/// string, not a regex, however many distinct ASNs a policy names.
#[derive(Clone)]
pub struct AsPathRegex {
    /// `None` for a `_<digits>_` pattern, matched by [`contains_asn_token`].
    regex: Option<Regex>,
    pattern: String,
}

impl AsPathRegex {
    /// Compile an `AS_PATH` regex pattern.
    ///
    /// The `_` character is expanded to `(?:^| |$|[{}])` before compilation,
    /// matching the Cisco/Quagga convention where `_` denotes an AS boundary.
    /// The `{`/`}` alternatives match `AS_SET` delimiters in the string
    /// representation (e.g. `"65001 {65002 65003}"`).
    ///
    /// # Errors
    ///
    /// Returns an error if the resulting regex is invalid.
    pub fn new(pattern: &str) -> Result<Self, String> {
        let regex = if is_asn_token(pattern) {
            None
        } else {
            let expanded = Self::expand(pattern);
            Some(
                Regex::new(&expanded)
                    .map_err(|e| format!("invalid AS_PATH regex {pattern:?}: {e}"))?,
            )
        };
        Ok(Self {
            regex,
            pattern: pattern.to_string(),
        })
    }

    pub(crate) fn expand(pattern: &str) -> String {
        pattern.replace('_', "(?:^| |$|[{}])")
    }

    /// Check whether an `AS_PATH` string matches this regex.
    #[must_use]
    pub fn is_match(&self, aspath_str: &str) -> bool {
        match &self.regex {
            Some(regex) => regex.is_match(aspath_str),
            // `new` admitted `_<digits>_`: strip the ASCII underscores.
            None => contains_asn_token(aspath_str, &self.pattern[1..self.pattern.len() - 1]),
        }
    }

    /// The pattern as configured (before `_` boundary expansion).
    /// Explain surfaces render this back to the operator.
    #[must_use]
    pub fn pattern(&self) -> &str {
        &self.pattern
    }
}

/// Whether `pattern` is `_<digits>_`: exactly the patterns whose expanded
/// regex, `(?:^| |$|[{}])<digits>(?:^| |$|[{}])`, is equivalent to
/// [`contains_asn_token`].
fn is_asn_token(pattern: &str) -> bool {
    pattern
        .strip_prefix('_')
        .and_then(|rest| rest.strip_suffix('_'))
        .is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
}

/// Whether `digits` occurs in `path` with an `AS_PATH` boundary on each
/// side: the string start or end, a space, or an `AS_SET` brace — the
/// unanchored search the expanded `_<digits>_` regex performs.
fn contains_asn_token(path: &str, digits: &str) -> bool {
    let boundary = |byte: u8| matches!(byte, b' ' | b'{' | b'}');
    let bytes = path.as_bytes();
    // Non-overlapping occurrences suffice: a later occurrence overlapping
    // an earlier one is preceded by a digit, so it has no left boundary.
    path.match_indices(digits).any(|(start, _)| {
        let end = start + digits.len();
        (start == 0 || boundary(bytes[start - 1])) && (end == bytes.len() || boundary(bytes[end]))
    })
}

impl PartialEq for AsPathRegex {
    fn eq(&self, other: &Self) -> bool {
        self.pattern == other.pattern
    }
}

impl Eq for AsPathRegex {}

impl fmt::Debug for AsPathRegex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AsPathRegex")
            .field("pattern", &self.pattern)
            .finish_non_exhaustive()
    }
}

/// A single policy statement (match conditions + action + modifications).
///
/// Entries can match on prefix, next-hop, community, `AS_PATH` regex, or combinations.
/// When multiple conditions are specified, all must be true (AND).
/// Within community matching, any match suffices (OR).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyStatement {
    /// Prefix to match. If `None`, the entry matches any prefix.
    pub prefix: Option<Prefix>,
    /// Minimum prefix length (inclusive).
    pub ge: Option<u8>,
    /// Maximum prefix length (inclusive).
    pub le: Option<u8>,
    /// Action to take when all conditions match.
    pub action: PolicyAction,
    /// Community match criteria (OR within the list).
    pub match_community: Vec<CommunityMatch>,
    /// `AS_PATH` regex match criterion.
    pub match_as_path: Option<AsPathRegex>,
    /// Evaluation peer neighbor-set match criterion.
    pub match_neighbor_set: Option<Arc<NeighborSet>>,
    /// Route source type match criterion.
    pub match_route_type: Option<RouteType>,
    /// EVPN route type (RFC 7432 §7 / RFC 9136) match criterion. Only
    /// matches EVPN NLRIs; non-EVPN routes are filtered out when this
    /// is set. Operators previously had to filter EVPN by RT or
    /// community match; this is the route-type-keyed shortcut.
    pub match_evpn_route_type: Option<u8>,
    /// RPKI validation state match criterion (RFC 6811).
    pub match_rpki_validation: Option<RpkiValidation>,
    /// ASPA path verification state match criterion.
    pub match_aspa_validation: Option<AspaValidation>,
    /// Minimum `AS_PATH` length (inclusive) to match.
    pub match_as_path_length_ge: Option<u32>,
    /// Maximum `AS_PATH` length (inclusive) to match.
    pub match_as_path_length_le: Option<u32>,
    /// Minimum `LOCAL_PREF` attribute value (inclusive) to match.
    pub match_local_pref_ge: Option<u32>,
    /// Maximum `LOCAL_PREF` attribute value (inclusive) to match.
    pub match_local_pref_le: Option<u32>,
    /// Minimum MED attribute value (inclusive) to match.
    pub match_med_ge: Option<u32>,
    /// Maximum MED attribute value (inclusive) to match.
    pub match_med_le: Option<u32>,
    /// Exact next-hop address to match.
    pub match_next_hop: Option<IpAddr>,
    /// Route modifications to apply when this statement matches.
    pub modifications: RouteModifications,
}

/// The first configured condition of a TOML statement that did not match
/// the route. Explain renders the configured value and the route's value
/// from this without re-running the condition checks.
#[derive(Debug, Clone, Copy)]
pub(crate) enum StatementMismatch<'a> {
    RouteType(RouteType),
    EvpnRouteType(u8),
    RpkiValidation(RpkiValidation),
    AspaValidation(AspaValidation),
    AsPathLengthGe(u32),
    AsPathLengthLe(u32),
    LocalPrefGe(u32),
    LocalPrefLe(u32),
    MedGe(u32),
    MedLe(u32),
    NextHop(IpAddr),
    Prefix {
        prefix: Prefix,
        ge: Option<u8>,
        le: Option<u8>,
    },
    NeighborSet(&'a NeighborSet),
    Community(&'a [CommunityMatch]),
    AsPathRegex(&'a str),
}

impl PolicyStatement {
    /// Check whether a route matches this statement.
    fn matches(&self, ctx: &RouteContext<'_>) -> bool {
        self.first_mismatch(ctx).is_none()
    }

    /// The first condition (in evaluation order) that does not match `ctx`,
    /// or `None` when every configured condition matches.
    ///
    /// Explain calls this to report why a tried statement did not match;
    /// [`matches`](Self::matches) is exactly `first_mismatch(ctx).is_none()`,
    /// so the two cannot disagree.
    fn first_mismatch<'a>(&'a self, ctx: &RouteContext<'_>) -> Option<StatementMismatch<'a>> {
        // A statement matches when every configured predicate matches (logical
        // AND). The checks are pure, side-effect-free reads, so evaluation order
        // does not change the result — only the cost. We evaluate cheapest-first
        // so that a cheap failure skips the expensive community scan and
        // AS_PATH regex entirely. Ordering tiers (cheap → expensive): O(1)
        // scalar comparisons, then prefix masking, then the neighbor-set, then
        // the community scan, then the AS_PATH regex last.

        // --- Tier 1: O(1) scalar comparisons (near-free when the field is unset).
        if let Some(route_type) = self.match_route_type
            && ctx.route_type != Some(route_type)
        {
            return Some(StatementMismatch::RouteType(route_type));
        }
        if let Some(expected) = self.match_evpn_route_type
            && ctx.evpn_route_type != Some(expected)
        {
            return Some(StatementMismatch::EvpnRouteType(expected));
        }
        if let Some(expected) = self.match_rpki_validation
            && expected != ctx.validation_state
        {
            return Some(StatementMismatch::RpkiValidation(expected));
        }
        if let Some(expected) = self.match_aspa_validation
            && expected != ctx.aspa_state
        {
            return Some(StatementMismatch::AspaValidation(expected));
        }
        if let Some(v) = self.match_as_path_length_ge
            && ctx.as_path_len < v as usize
        {
            return Some(StatementMismatch::AsPathLengthGe(v));
        }
        if let Some(v) = self.match_as_path_length_le
            && ctx.as_path_len > v as usize
        {
            return Some(StatementMismatch::AsPathLengthLe(v));
        }

        // RFC 4271: when LOCAL_PREF is absent (e.g. an eBGP-received route with
        // no LOCAL_PREF on the wire), the implicit value for best-path purposes
        // is 100. RFC 4271 §5.1.5 doesn't mandate the same default for policy
        // *matching* — it leaves the question implementation-defined — but FRR /
        // BIRD / GoBGP all use the implicit default in their match semantics so
        // an operator's `match local-preference >= 100` works against routes the
        // engine itself treats as having LP=100. Matching that convention here
        // means a single policy reads identically against routes that arrive
        // with an explicit LOCAL_PREF (iBGP) and routes that don't (eBGP) — the
        // previous behavior silently failed to match eBGP routes against any LP
        // threshold.
        let candidate_local_pref = ctx.local_pref.unwrap_or(IMPLICIT_LOCAL_PREF);
        if let Some(v) = self.match_local_pref_ge
            && candidate_local_pref < v
        {
            return Some(StatementMismatch::LocalPrefGe(v));
        }
        if let Some(v) = self.match_local_pref_le
            && candidate_local_pref > v
        {
            return Some(StatementMismatch::LocalPrefLe(v));
        }

        // RFC 4271 §5.1.4: MED defaults to 0 when absent.
        let candidate_med = ctx.med.unwrap_or(IMPLICIT_MED);
        if let Some(v) = self.match_med_ge
            && candidate_med < v
        {
            return Some(StatementMismatch::MedGe(v));
        }
        if let Some(v) = self.match_med_le
            && candidate_med > v
        {
            return Some(StatementMismatch::MedLe(v));
        }

        if let Some(next_hop) = self.match_next_hop
            && ctx.next_hop != Some(next_hop)
        {
            return Some(StatementMismatch::NextHop(next_hop));
        }

        // --- Tier 2: prefix match (O(1) masking; cheap and usually selective).
        if let Some(p) = self.prefix
            && !ctx
                .prefix
                .is_some_and(|candidate| self.matches_prefix(p, candidate))
        {
            return Some(StatementMismatch::Prefix {
                prefix: p,
                ge: self.ge,
                le: self.le,
            });
        }

        // --- Tier 3: neighbor-set (peer address/ASN/group; O(1)-ish for a small
        // configured set).
        if let Some(set) = self.match_neighbor_set.as_ref()
            && !set.matches(ctx.peer_address, ctx.peer_asn, ctx.peer_group)
        {
            return Some(StatementMismatch::NeighborSet(set));
        }

        // --- Tier 4: community scan. Dispatch by criterion type so a standard
        // match never scans extended or large communities, and vice versa.
        if !self.match_community.is_empty() {
            let community_ok = self
                .match_community
                .iter()
                .any(|cm| cm.matches_route_communities(ctx));
            if !community_ok {
                return Some(StatementMismatch::Community(&self.match_community));
            }
        }

        // --- Tier 5: AS_PATH regex (most expensive). Evaluated last.
        if let Some(regex) = self.match_as_path.as_ref()
            && !regex.is_match(ctx.as_path_str)
        {
            return Some(StatementMismatch::AsPathRegex(regex.pattern()));
        }

        None
    }

    fn matches_prefix(&self, entry_prefix: Prefix, candidate: Prefix) -> bool {
        // Single scalar implementation shared with the IR evaluator's
        // `PrefixEq` node and the indexed `PrefixSet`.
        crate::sets::prefix_entry_matches(entry_prefix, self.ge, self.le, candidate)
    }
}

/// An ordered list of policy statements with a default action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    /// Ordered list of statements; first match wins.
    pub entries: Vec<PolicyStatement>,
    /// Action when no statement matches.
    pub default_action: PolicyAction,
}

/// A `Policy` carried alongside its optional configured name.
///
/// The name lives at the chain level — not on `Policy` itself — so the
/// dozens of test-only constructors that build bare `Policy` values
/// (most of `crates/policy/src/engine/tests/`) don't churn. The chain
/// is the only place a policy gets a stable identity, which matches how
/// names enter the system (via `resolve_chain` in `src/config/parse.rs`,
/// which already has the name in hand at the moment it builds each
/// `Policy`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedPolicy {
    /// Configured policy name (`None` for inline / anonymous policies).
    pub name: Option<String>,
    /// The policy itself. For an `.rpol`-backed member (`rpol` is
    /// `Some`) this is an empty placeholder — the chain compiler
    /// splices the pre-compiled body instead of reading `entries`.
    pub policy: Policy,
    /// Pre-compiled `.rpol` body (ADR-0096): a single-policy
    /// [`CompiledChain`] plus the set tables its guards reference,
    /// produced by the config resolver. `None` for TOML policies.
    ///
    /// Participates in `PartialEq`, so chain identity — what the
    /// ADR-0076 planner diffs — is the *compiled content*: two loads
    /// of the same `.rpol` source compare equal, an edited file
    /// compares unequal.
    pub rpol: Option<Arc<CompiledChain>>,
    /// A built-in RFC 7999 / RFC 8326 honor tail appended by the config
    /// resolver ([`honor_tail`](Self::honor_tail)). Its guards read the
    /// received standard communities plus those earlier members staged
    /// to add, so a policy-added `BLACKHOLE` or `GRACEFUL_SHUTDOWN` is
    /// honored like a received one. Every configured policy is `false`
    /// and reads the original route.
    pub honor_tail: bool,
}

impl NamedPolicy {
    /// A built-in honor tail; see [`honor_tail`](Self#structfield.honor_tail).
    #[must_use]
    pub fn honor_tail(policy: Policy) -> Self {
        Self {
            honor_tail: true,
            ..Self::from(policy)
        }
    }

    /// An `.rpol`-backed chain member: `compiled` must be a
    /// single-policy chain from `RpolFile::compile_policy`.
    #[must_use]
    pub fn from_rpol(name: String, compiled: Arc<CompiledChain>) -> Self {
        Self {
            name: Some(name),
            policy: Policy {
                entries: Vec::new(),
                default_action: PolicyAction::Permit,
            },
            rpol: Some(compiled),
            honor_tail: false,
        }
    }
}

impl From<Policy> for NamedPolicy {
    fn from(policy: Policy) -> Self {
        Self {
            name: None,
            policy,
            rpol: None,
            honor_tail: false,
        }
    }
}

// Deref to Policy is a pragmatic shortcut: many existing tests read
// `chain.policies[i].entries` / `.default_action` directly. Keeping
// those working transparently is worth the Deref-on-not-a-smart-pointer
// idiom — the alternative is a mechanical sweep across ~30 test sites
// that adds no signal. The wrapper has exactly one field that matters
// (`policy`), so the deref target is unambiguous.
impl std::ops::Deref for NamedPolicy {
    type Target = Policy;
    fn deref(&self) -> &Self::Target {
        &self.policy
    }
}

/// Per-route policy evaluation outcome with stable decision attribution. Produced by
/// [`PolicyChain::evaluate_with_attribution`] alongside the existing
/// [`PolicyResult`] so the rich path doesn't churn the many sites that
/// match on `PolicyResult` directly.
///
/// `matched_policy` identifies the source of the chain decision:
/// - For a Deny: the policy that issued the Deny (chain stops there).
/// - For a Permit after a nonempty chain: [`CHAIN_DEFAULT_PERMIT_ATTRIBUTION`],
///   because every member permitted and no member rejected the route.
/// - For an empty or absent chain: `None` (operator label `"inline"`).
/// - For a Deny from an inline / anonymous member: `None`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyEvaluation {
    /// The terminal action — `Permit` or `Deny`.
    pub action: PolicyAction,
    /// Configured denying policy or the nonempty-chain Permit sentinel.
    pub matched_policy: Option<Arc<str>>,
    /// Set when the Deny is the fail-closed disposition of an
    /// evaluation error (ADR-0103 Decision 4) rather than a clean
    /// policy verdict — the kind plus the failing policy/term. Always
    /// `None` on a Permit; built on the error path only, so the hot
    /// path never allocates for it.
    pub eval_error: Option<crate::eval::EvalError>,
}

/// Stable attribution for a nonempty chain that completed without rejection.
pub const CHAIN_DEFAULT_PERMIT_ATTRIBUTION: &str = "chain_default_permit";

static CHAIN_DEFAULT_PERMIT_LABEL: OnceLock<Arc<str>> = OnceLock::new();

/// Return the process-shared label used for chain default permits.
#[must_use]
pub fn chain_default_permit_label() -> Arc<str> {
    Arc::clone(
        CHAIN_DEFAULT_PERMIT_LABEL.get_or_init(|| Arc::from(CHAIN_DEFAULT_PERMIT_ATTRIBUTION)),
    )
}

/// An ordered sequence of policies evaluated in chain.
///
/// GoBGP-style semantics: each policy is evaluated in order. If a policy
/// returns `Permit`, its modifications are accumulated and evaluation
/// continues to the next policy. If a policy returns `Deny`, the route
/// is rejected immediately. After all policies, the route is permitted
/// with the accumulated modifications.
#[derive(Default)]
pub struct PolicyChain {
    /// Policies evaluated in order; modifications accumulate across permits.
    pub policies: Vec<NamedPolicy>,
    /// Lazily-compiled IR (ADR-0096), built on first evaluation and
    /// reused for every route thereafter. Deliberately excluded from
    /// `PartialEq`/`Clone`/`Debug`: chain identity is the configured
    /// `policies` (the ADR-0076 planner diffs chains structurally),
    /// and the cache is derived state. Invariant: `policies` must not
    /// be mutated after the first evaluation — config construction
    /// finishes all mutation (including the implicit gshut/blackhole
    /// appends) before a chain ever sees a route. `Arc` so
    /// [`share`](Self::share) handles reuse one compiled IR.
    compiled: OnceLock<Arc<CompiledChain>>,
    /// Live per-term guard-hit counters (ADR-0096 Decision 3.3),
    /// created lazily alongside the compiled IR and bumped by every
    /// [`evaluate_with_attribution`](Self::evaluate_with_attribution).
    /// Installers create them eagerly (ADR-0133 import, ADR-0136 export) so
    /// statistics reads use [`installed_hit_counters`](Self::installed_hit_counters).
    /// Derived state like `compiled` (excluded from
    /// `PartialEq`/`Clone`/`Debug`); a cloned or replaced chain starts
    /// from zero — stats read as "since this chain instance was
    /// installed".
    hits: OnceLock<Arc<PolicyHitCounters>>,
    /// Lazily-computed content fingerprint for update-group planning
    /// identity ([`groupability_fingerprint`](Self::groupability_fingerprint)).
    /// Derived state like `compiled` (excluded from
    /// `PartialEq`/`Clone`/`Debug`); fresh on `Clone`, carried by
    /// [`share`](Self::share).
    fingerprint: OnceLock<Arc<str>>,
}

impl Clone for PolicyChain {
    fn clone(&self) -> Self {
        // The clone gets a fresh cache: cloning is a construction-time
        // operation (config resolve, per-session distribution), and a
        // shared cache would leak stale IR into clones whose
        // `policies` are still being edited.
        Self {
            policies: self.policies.clone(),
            compiled: OnceLock::new(),
            hits: OnceLock::new(),
            fingerprint: OnceLock::new(),
        }
    }
}

impl PartialEq for PolicyChain {
    fn eq(&self, other: &Self) -> bool {
        self.policies == other.policies
    }
}

impl Eq for PolicyChain {}

#[expect(
    clippy::missing_fields_in_debug,
    reason = "the compiled-IR cache is derived state, not chain identity"
)]
impl fmt::Debug for PolicyChain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PolicyChain")
            .field("policies", &self.policies)
            .finish()
    }
}

#[cfg(test)]
thread_local! {
    static FINGERPRINT_BYTES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    /// Chains compiled on this thread, so tests can bound that work.
    #[doc(hidden)]
    pub static CHAIN_COMPILES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Attribution name of the reserved internal chain installed on an RFC 8212
/// eBGP import direction with no explicit operator policy (ADR-0112).
pub const RFC8212_MISSING_IMPORT_POLICY: &str = "rfc8212_missing_import_policy";
/// Attribution name of the reserved internal chain installed on an RFC 8212
/// eBGP export direction with no explicit operator policy (ADR-0112).
pub const RFC8212_MISSING_EXPORT_POLICY: &str = "rfc8212_missing_export_policy";

/// True for either ADR-0112 reserved chain name.
///
/// The names live here, next to [`NamedPolicy::name`], rather than in the
/// daemon's config module: every consumer that reads a chain member's name
/// back out — export explain in the RIB, import explain in the CLI, the
/// neighbor status surface — needs the same identity test, and a duplicated
/// literal in any one of them would be a silent attribution drift. Config
/// validation refuses these two names for operator policies, so a chain
/// member carrying one is always the daemon-supplied reserved deny.
#[must_use]
pub fn is_rfc8212_reserved_policy_name(name: &str) -> bool {
    name == RFC8212_MISSING_IMPORT_POLICY || name == RFC8212_MISSING_EXPORT_POLICY
}

impl PolicyChain {
    /// Process-local content fingerprint for update-group planning identity.
    ///
    /// Equal for content-equal chains (`PartialEq` on `policies`), and
    /// computed by streaming the chain's Debug rendering through a hasher —
    /// never materializing it. That matters at IRR scale, where the rendering
    /// of one member policy is tens of megabytes: `format!("{chain:?}")` as a
    /// planning identity took ~1 s per call and, called once per member per
    /// fenced classification pass, wedged grouped export-policy reloads for
    /// the whole fleet-observation window (LAN-886). Cached per instance
    /// like `compiled` (fresh on `Clone`, carried by [`share`](Self::share)).
    ///
    /// The live snapshot also feeds the config transaction token. Dataset
    /// slots render only their binding identity, never mutable records or
    /// refresh status. The 128-bit digest is process-local, not stable
    /// across releases, and must not be persisted.
    #[must_use]
    pub fn groupability_fingerprint(&self) -> Arc<str> {
        Arc::clone(self.fingerprint.get_or_init(|| {
            use std::hash::Hasher as _;

            struct HashWriter(std::collections::hash_map::DefaultHasher);
            impl fmt::Write for HashWriter {
                fn write_str(&mut self, fragment: &str) -> fmt::Result {
                    #[cfg(test)]
                    FINGERPRINT_BYTES.set(FINGERPRINT_BYTES.get() + fragment.len());
                    self.0.write(fragment.as_bytes());
                    Ok(())
                }
            }

            let mut low = HashWriter(std::collections::hash_map::DefaultHasher::new());
            let mut high = HashWriter(std::collections::hash_map::DefaultHasher::new());
            high.0.write_u8(1);
            for writer in [&mut low, &mut high] {
                // `HashWriter::write_str` is infallible, so this cannot fail.
                let _ = fmt::write(writer, format_args!("{:?}", self.policies));
            }
            Arc::from(format!("{:016x}{:016x}", high.0.finish(), low.0.finish()))
        }))
    }

    /// Stable origin label for update-group planning diagnostics.
    #[must_use]
    pub fn groupability_provenance(&self) -> &'static str {
        if self.policies.iter().any(|policy| policy.rpol.is_some()) {
            "rpol_compiled_ir"
        } else {
            "toml_compiled_ir"
        }
    }

    /// Create a chain from an ordered list of (unnamed) policies. Each
    /// becomes a `NamedPolicy` with `name = None`. Callers that have
    /// names in hand (the config resolver) build `NamedPolicy` values
    /// directly and assign to `policies`.
    #[must_use]
    pub fn new(policies: Vec<Policy>) -> Self {
        Self {
            policies: policies.into_iter().map(NamedPolicy::from).collect(),
            compiled: OnceLock::new(),
            hits: OnceLock::new(),
            fingerprint: OnceLock::new(),
        }
    }

    /// The first member that uses `prepend as self`, as `(policy name, term)`.
    #[must_use]
    pub fn self_prepend_action(&self) -> Option<(Option<&str>, Option<&str>)> {
        self.policies.iter().find_map(|named| {
            let (rpol_policy, term) = named.rpol.as_deref()?.self_prepend_action()?;
            Some((rpol_policy.or(named.name.as_deref()), term))
        })
    }

    /// The first member whose `set_next_hop` can execute for a route of
    /// `family`, as `(policy name, term)`; `None` names an inline policy.
    /// `.rpol` members are analysed per term
    /// ([`CompiledChain::set_next_hop_reaching`]). TOML statements have no
    /// family match, so only an EVPN route-type match excludes one.
    #[must_use]
    pub fn set_next_hop_reaching(&self, family: RouteFamily) -> Option<(Option<&str>, String)> {
        self.set_next_hop_reaching_matching(family, |_| true)
    }

    /// Like [`Self::set_next_hop_reaching`], restricted to
    /// [`NextHopAction::Self_`] (for families such as RTC and BGP-LS that
    /// honor explicit IP overrides but do not resolve `self`).
    #[must_use]
    pub fn set_next_hop_self_reaching(
        &self,
        family: RouteFamily,
    ) -> Option<(Option<&str>, String)> {
        self.set_next_hop_reaching_matching(family, |action| matches!(action, NextHopAction::Self_))
    }

    fn set_next_hop_reaching_matching(
        &self,
        family: RouteFamily,
        matches_action: impl Fn(&NextHopAction) -> bool,
    ) -> Option<(Option<&str>, String)> {
        self.policies.iter().find_map(|named| {
            let term = if let Some(compiled) = named.rpol.as_deref() {
                compiled
                    .set_next_hop_reaching_matching(family, &matches_action)
                    .map(|(_, term)| term.unwrap_or("<unnamed>").to_string())
            } else {
                named
                    .entries
                    .iter()
                    .position(|statement| {
                        statement
                            .modifications
                            .set_next_hop
                            .as_ref()
                            .is_some_and(&matches_action)
                            && (statement.match_evpn_route_type.is_none()
                                || family == RouteFamily::Evpn)
                    })
                    .map(|index| format!("statement {}", index + 1))
            }?;
            Some((named.name.as_deref(), term))
        })
    }

    /// Create a chain from a list of already-named policies.
    #[must_use]
    pub fn from_named(policies: Vec<NamedPolicy>) -> Self {
        Self {
            policies,
            compiled: OnceLock::new(),
            hits: OnceLock::new(),
            fingerprint: OnceLock::new(),
        }
    }

    /// The compiled IR backing this chain (ADR-0096), compiled on
    /// first use. Each chain compiles through its own private
    /// [`SetStore`], so sets dedupe across the chain's policies;
    /// cross-chain sharing arrives when the config resolver compiles
    /// eagerly through one store (a later ADR-0096 slice —
    /// `crate::compile::compile_chain` already takes the store).
    #[must_use]
    pub fn compiled(&self) -> &CompiledChain {
        self.compiled_arc()
    }

    /// A shared handle onto [`compiled`](Self::compiled), for read-only
    /// dry runs that evaluate the installed IR off the owning actor
    /// without its live hit counters.
    #[must_use]
    pub fn compiled_shared(&self) -> Arc<CompiledChain> {
        Arc::clone(self.compiled_arc())
    }

    fn compiled_arc(&self) -> &Arc<CompiledChain> {
        // Behind a pointer so an uncompiled chain stays pointer-sized —
        // chains are embedded in config/session structs (and api event
        // enums) that mostly never evaluate routes themselves.
        self.compiled.get_or_init(|| {
            #[cfg(any(test, feature = "test-support"))]
            CHAIN_COMPILES.set(CHAIN_COMPILES.get() + 1);
            Arc::new(crate::compile::compile_chain(self, &mut SetStore::new()))
        })
    }

    /// A shallow evaluation handle onto an **installed** chain: shares
    /// this chain's compiled IR and live hit counters instead of
    /// resetting them the way [`Clone`] does. For read-only borrow
    /// splitting (the RIB distribution passes clone the installed
    /// chain to release a `&self` borrow): evaluations through the
    /// handle land in the same counters, and the IR compiles once per
    /// install instead of once per pass. Not for chains still under
    /// construction — that is exactly what `Clone`'s fresh-cache
    /// semantics exist for.
    #[must_use]
    pub fn share(&self) -> Self {
        self.with_compiled_ir(OnceLock::from(Arc::clone(self.hit_counters())))
    }

    /// Content equality with a fast path: handles made by [`share`](Self::share)
    /// or [`fork_for_install`](Self::fork_for_install) reuse one compiled IR,
    /// which identifies the same policies. Compiles neither chain.
    #[must_use]
    pub fn same_policies(&self, other: &Self) -> bool {
        self.compiled
            .get()
            .zip(other.compiled.get())
            .is_some_and(|(a, b)| Arc::ptr_eq(a, b))
            || self == other
    }

    /// Keep counting in `installed`'s counters when this chain replaces it
    /// with the same rules, bound to another handle of the same datasets
    /// (ADR-0103 Decision 5.3: a content change resets no counters). Any
    /// other difference leaves this chain's counters alone.
    pub fn continue_counters(&mut self, installed: &Self) {
        let rpol_pairs = installed.policies.iter().zip(&self.policies);
        if !rpol_pairs
            .filter_map(|(old, new)| old.rpol.as_ref().zip(new.rpol.as_ref()))
            .any(|(old, new)| old.datasets != new.datasets)
        {
            return;
        }
        let mut rebound = false;
        let mut policies = installed.policies.clone();
        for (old, new) in policies.iter_mut().zip(&self.policies) {
            if let (Some(old), Some(new)) = (&mut old.rpol, &new.rpol)
                && old.datasets != new.datasets
            {
                let slots = Arc::make_mut(old).datasets.iter_mut();
                for (old, new) in slots.zip(&new.datasets) {
                    if (&old.name, old.kind) == (&new.name, new.kind) {
                        old.handle = Arc::clone(&new.handle);
                        rebound = true;
                    }
                }
            }
        }
        if rebound && policies == self.policies {
            self.hits = OnceLock::from(Arc::clone(installed.hit_counters()));
        }
    }

    /// Reuse a resolved chain's immutable IR for a new installation. Evaluations
    /// through this handle start at zero and cannot affect the source's counters.
    #[must_use]
    pub fn fork_for_install(&self) -> Self {
        self.with_compiled_ir(OnceLock::new())
    }

    fn with_compiled_ir(&self, hits: OnceLock<Arc<PolicyHitCounters>>) -> Self {
        Self {
            policies: self.policies.clone(),
            compiled: OnceLock::from(self.compiled_shared()),
            hits,
            fingerprint: self
                .fingerprint
                .get()
                .map(Arc::clone)
                .map_or_else(OnceLock::new, OnceLock::from),
        }
    }

    /// Whether evaluating this chain needs the rendered `AS_PATH` string.
    ///
    /// True iff some statement carries an `AS_PATH` **regex** criterion
    /// (`match_as_path`) — that is the only consumer of
    /// `RouteContext.as_path_str`. `match_as_path_length_*` uses the cheap
    /// `as_path_len` count instead, so it does not count here. Export callers
    /// use this to skip building the string when no policy needs it; the string
    /// is otherwise allocated per (route × peer) for nothing.
    #[must_use]
    pub fn requires_as_path_string(&self) -> bool {
        self.compiled().requires_as_path_string()
    }

    /// Whether evaluating this chain depends on RPKI origin-validation state.
    ///
    /// Import-policy callers use this to decide whether a later VRP cache
    /// update must trigger Route Refresh for this peer. Chains that do not
    /// match on validation state are unaffected by cache churn and should not
    /// be refreshed.
    #[must_use]
    pub fn requires_rpki_validation(&self) -> bool {
        self.compiled().requires_rpki_validation()
    }

    /// Whether evaluating this chain depends on ASPA path-validation state.
    #[must_use]
    pub fn requires_aspa_validation(&self) -> bool {
        self.compiled().requires_aspa_validation()
    }

    /// Whether evaluating this chain needs the typed `AS_PATH` on the
    /// route context (iteration, path-first prepends or typed subfields).
    /// Advisory: passing the typed path is free where it is in hand;
    /// this exists for sites that would otherwise have to materialize
    /// one.
    #[must_use]
    pub fn requires_as_path_asns(&self) -> bool {
        self.compiled().requires_as_path_asns()
    }

    /// Whether evaluating this chain depends on any external validation cache.
    #[must_use]
    pub fn requires_validation_state(&self) -> bool {
        self.requires_rpki_validation() || self.requires_aspa_validation()
    }

    /// Canonical, redacted V1 identity for durable warm-checkpoint matching.
    ///
    /// The byte framing contains only compiled policy semantics and canonical
    /// set members. It deliberately omits derived hash indexes, hit counters,
    /// source paths, and live dataset contents. Policies that depend on RPKI,
    /// ASPA, or external datasets are not representable in V1 because their
    /// verdicts cannot be reconstructed from the checkpoint alone.
    ///
    /// The framing is versioned and intentionally conservative: a compiler IR
    /// shape change may force a cold boot after an upgrade, which is safer than
    /// treating two potentially different policy programs as identical.
    ///
    /// # Errors
    ///
    /// Returns a static reason when the chain depends on external state.
    pub fn warm_checkpoint_identity_v1(&self) -> Result<Vec<u8>, &'static str> {
        use std::fmt::Write as _;

        // Omit compile-time budget fields derived from `terms` and `asn_sets`
        // (`static_loop_iterations`) so the V1 warm-checkpoint identity stays
        // byte-compatible for unchanged policies.
        struct PolicyIdentity<'a>(&'a crate::ir::CompiledPolicy);
        impl std::fmt::Debug for PolicyIdentity<'_> {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                let crate::ir::CompiledPolicy {
                    name,
                    terms,
                    default_action,
                    source,
                    prepend_bound,
                    static_loop_iterations: _,
                } = self.0;
                f.debug_struct("CompiledPolicy")
                    .field("name", name)
                    .field("terms", terms)
                    .field("default_action", default_action)
                    .field("source", source)
                    .field("prepend_bound", prepend_bound)
                    .finish()
            }
        }

        let compiled = self.compiled();
        if compiled.requires_validation_state() {
            return Err("import policy depends on RPKI or ASPA validation state");
        }
        if !compiled.datasets.is_empty() {
            return Err("import policy depends on an external dataset");
        }

        let mut canonical = String::from("rustbgpd/policy-chain/warm-checkpoint/v1\n");
        let policies: Vec<_> = compiled.policies.iter().map(PolicyIdentity).collect();
        writeln!(canonical, "policies={policies:?}")
            .expect("writing canonical policy identity to String cannot fail");
        for (index, set) in compiled.prefix_sets.iter().enumerate() {
            writeln!(canonical, "prefix-set[{index}]={:?}", set.entries())
                .expect("writing canonical policy identity to String cannot fail");
        }
        for (index, set) in compiled.community_sets.iter().enumerate() {
            writeln!(canonical, "community-set[{index}]={:?}", set.criteria())
                .expect("writing canonical policy identity to String cannot fail");
            if !set.patterns().is_empty() {
                writeln!(
                    canonical,
                    "community-set[{index}].patterns={:?}",
                    set.patterns()
                )
                .expect("writing canonical policy identity to String cannot fail");
            }
        }
        for (index, set) in compiled.asn_sets.iter().enumerate() {
            writeln!(canonical, "asn-set[{index}]={:?}", set.asns())
                .expect("writing canonical policy identity to String cannot fail");
            // Only sets with ranges add a line, so an exact-only set keeps
            // the identity it had before ranges existed.
            if !set.ranges().is_empty() {
                writeln!(canonical, "asn-set[{index}].ranges={:?}", set.ranges())
                    .expect("writing canonical policy identity to String cannot fail");
            }
        }
        for (index, set) in compiled.as_path_sets.iter().enumerate() {
            writeln!(
                canonical,
                "as-path-set[{index}]={:?}:{:?}",
                compiled.as_path_set_names.get(index),
                set.patterns()
            )
            .expect("writing canonical policy identity to String cannot fail");
        }
        for (index, regex) in compiled.as_path_regexes.iter().enumerate() {
            writeln!(canonical, "as-path-regex[{index}]={:?}", regex.pattern())
                .expect("writing canonical policy identity to String cannot fail");
        }
        writeln!(
            canonical,
            "prefix-set-names={:?}",
            compiled.prefix_set_names
        )
        .expect("writing canonical policy identity to String cannot fail");
        writeln!(
            canonical,
            "community-set-names={:?}",
            compiled.community_set_names
        )
        .expect("writing canonical policy identity to String cannot fail");
        writeln!(canonical, "asn-set-names={:?}", compiled.asn_set_names)
            .expect("writing canonical policy identity to String cannot fail");
        writeln!(canonical, "local-asn={:?}", compiled.local_asn)
            .expect("writing canonical policy identity to String cannot fail");
        Ok(canonical.into_bytes())
    }

    /// Whether the resolver installed the built-in receiver rule for this
    /// community. An operator rule matching the same marker does not count.
    #[must_use]
    pub fn honors_community(&self, marker: u32) -> bool {
        self.policies
            .iter()
            .rev()
            .take_while(|named| named.honor_tail)
            .any(|named| honor_marker(&named.policy) == Some(marker))
    }

    /// Whether some compiled guard probes the named external dataset
    /// (LAN-305). Dataset-swap callers use this exactly like the
    /// RPKI/ASPA `requires_*` gates: a content swap refreshes only the
    /// peers whose chains satisfy it.
    #[must_use]
    pub fn references_dataset(&self, name: &str) -> bool {
        self.compiled().references_dataset(name)
    }

    /// Whether evaluating this chain depends on the evaluation peer's
    /// identity (peer address / ASN / peer-group matching, TOML
    /// `match_neighbor_set` or rpol `peer.*` comparisons). Update-group
    /// fingerprinting treats such chains as ungroupable: content-equal
    /// chains can still yield peer-different verdicts.
    #[must_use]
    pub fn requires_peer_context(&self) -> bool {
        self.compiled().requires_peer_context()
    }

    /// Whether this chain reads the peer's group (`peer.group`, or a neighbor
    /// set with groups).
    #[must_use]
    pub fn requires_peer_group(&self) -> bool {
        self.compiled().requires_peer_group()
    }

    /// Whether this chain can change the standard or large communities
    /// consumed by RFC 7947 route-server control.
    ///
    /// The classification walks compiled IR so TOML and `.rpol` chains share
    /// one conservative answer, including actions nested in bounded loops.
    /// Extended-community-only changes are deliberately excluded: RFC 7947
    /// source control does not read that attribute partition.
    #[must_use]
    pub fn modifies_source_control_communities(&self) -> bool {
        let modifies = |term: &crate::ir::Term| match &term.action {
            TermAction::Permit(mods) | TermAction::Done(mods) | TermAction::Continue(mods) => {
                !mods.communities_add.is_empty()
                    || !mods.communities_remove.is_empty()
                    || !mods.large_communities_add.is_empty()
                    || !mods.large_communities_remove.is_empty()
            }
            TermAction::CommunityVar { .. } | TermAction::RemoveLargeCommunityAdmin { .. } => true,
            TermAction::RemoveAllCommunities { attributes } => {
                attributes.standard || attributes.large
            }
            TermAction::RemoveCommunitiesInSet { attribute, .. } => {
                *attribute != crate::ir::CommunityAttribute::Extended
            }
            TermAction::Deny
            | TermAction::Bind { .. }
            | TermAction::ForEach(_)
            | TermAction::Break
            | TermAction::ContinueLoop => false,
        };
        self.compiled()
            .policies
            .iter()
            .flat_map(|policy| &policy.terms)
            .any(|term| term.any_term(&modifies))
    }

    /// Whether this chain can change extended communities (including Route
    /// Targets consumed by RFC 4684 RT-Constrain).
    ///
    /// The classification walks compiled IR so TOML and `.rpol` chains share
    /// one conservative answer, including actions nested in bounded loops.
    #[must_use]
    pub fn modifies_extended_communities(&self) -> bool {
        let modifies = |term: &crate::ir::Term| match &term.action {
            TermAction::Permit(mods) | TermAction::Done(mods) | TermAction::Continue(mods) => {
                !mods.extended_communities_add.is_empty()
                    || !mods.extended_communities_remove.is_empty()
            }
            TermAction::RemoveAllCommunities { attributes } => attributes.extended,
            TermAction::RemoveCommunitiesInSet { attribute, .. } => {
                *attribute == crate::ir::CommunityAttribute::Extended
            }
            TermAction::Deny
            | TermAction::Bind { .. }
            | TermAction::ForEach(_)
            | TermAction::Break
            | TermAction::ContinueLoop
            | TermAction::CommunityVar { .. }
            | TermAction::RemoveLargeCommunityAdmin { .. } => false,
        };
        self.compiled()
            .policies
            .iter()
            .flat_map(|policy| &policy.terms)
            .any(|term| term.any_term(&modifies))
    }

    /// Evaluate a route against this chain of policies. Hit counters
    /// still bump; unlike
    /// [`evaluate_with_attribution`](Self::evaluate_with_attribution)
    /// this never clones a policy name — attribution is telemetry-only
    /// and this is the per-route hot path.
    #[must_use]
    pub fn evaluate(&self, ctx: &RouteContext<'_>) -> PolicyResult {
        self.compiled().evaluate_counting(ctx, self.hit_counters())
    }

    /// Evaluate plus attribution — for telemetry / explain surfaces
    /// that need to label "which policy made this decision."
    ///
    /// Returns the same `PolicyResult` as [`evaluate`](Self::evaluate)
    /// plus a `PolicyEvaluation` carrying the configured denying member,
    /// [`CHAIN_DEFAULT_PERMIT_ATTRIBUTION`] for a nonempty chain that
    /// completed without rejection, or `None` for an inline / anonymous
    /// denial or an empty chain. The action on the `PolicyEvaluation`
    /// matches the `PolicyResult.action`.
    #[must_use]
    pub fn evaluate_with_attribution(
        &self,
        ctx: &RouteContext<'_>,
    ) -> (PolicyResult, PolicyEvaluation) {
        self.compiled()
            .evaluate_with_attribution_counting(ctx, self.hit_counters())
    }

    /// The chain's live per-term hit counters (ADR-0096 Decision 3.3),
    /// shaped like [`compiled`](Self::compiled) and bumped on every
    /// evaluation. `Arc`-shared so a stats reader can snapshot without
    /// borrowing the chain.
    #[must_use]
    pub fn hit_counters(&self) -> &Arc<PolicyHitCounters> {
        self.hits
            .get_or_init(|| Arc::new(PolicyHitCounters::for_chain(self.compiled())))
    }

    /// Give a staged chain a fresh counter instance after excluding evaluations
    /// of superseded inputs. Existing handles retain their original counters.
    /// Returns false if the discarded evaluations cannot be reconstructed.
    #[must_use]
    pub fn exclude_staged_evaluations(&mut self, superseded: &PolicyHitCounters) -> bool {
        let Some(fresh) = self.hit_counters().excluding(superseded, self.compiled()) else {
            return false;
        };
        self.hits = OnceLock::from(Arc::new(fresh));
        true
    }

    /// Fold this chain's staged counts into `target` and adopt `target` as
    /// this chain's counter instance, preserving counter identity across
    /// dataset rebinds and rollbacks when a paged build commits.
    pub fn merge_counters_into(&mut self, target: Arc<PolicyHitCounters>) -> bool {
        if let Some(staged) = self.hits.get()
            && !Arc::ptr_eq(staged, &target)
            && !staged.merge_into(&target)
        {
            return false;
        }
        self.hits = OnceLock::from(target);
        true
    }

    /// The hit counters if this instance already created them, without
    /// compiling or creating anything. Read paths use this so a statistics
    /// read never compiles a chain; installers create the counters with
    /// [`hit_counters`](Self::hit_counters).
    #[must_use]
    pub fn installed_hit_counters(&self) -> Option<&Arc<PolicyHitCounters>> {
        self.hits.get()
    }

    /// Snapshot the per-term hit counters as labeled rows for the
    /// policy-stats surface, in chain walk order.
    #[must_use]
    pub fn term_hit_rows(&self) -> Vec<TermHitRow> {
        self.hit_counters().term_hit_rows()
    }
}

/// One row of the policy-stats surface: a term's live guard-hit count
/// with its naming context (see [`PolicyChain::term_hit_rows`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TermHitRow {
    /// 0-based position of the policy within the chain.
    pub policy_index: usize,
    /// Chain-member name (`None` = inline / anonymous).
    pub policy: Option<String>,
    /// 0-based term index within the policy.
    pub term_index: usize,
    /// `.rpol` term name; `None` for TOML statements.
    pub term: Option<String>,
    /// Times this term's guard matched since chain install.
    pub hits: u64,
}

/// Convenience: evaluate an optional policy chain. Returns `Permit` with no modifications if no chain.
#[must_use]
pub fn evaluate_chain(chain: Option<&PolicyChain>, ctx: &RouteContext<'_>) -> PolicyResult {
    match chain {
        Some(c) => c.evaluate(ctx),
        None => PolicyResult::permit(),
    }
}

/// Convenience: evaluate an optional chain with attribution. Returns
/// `(Permit, no-name)` if there's no chain — the operator-visible
/// "no policy is configured on this peer" case.
#[must_use]
pub fn evaluate_chain_with_attribution(
    chain: Option<&PolicyChain>,
    ctx: &RouteContext<'_>,
) -> (PolicyResult, PolicyEvaluation) {
    match chain {
        Some(c) => c.evaluate_with_attribution(ctx),
        None => (
            PolicyResult::permit(),
            PolicyEvaluation {
                action: PolicyAction::Permit,
                matched_policy: None,
                eval_error: None,
            },
        ),
    }
}

/// Evaluate an optional chain once with ordinary attribution plus the named
/// compiled term that issued a clean Deny. This is the retention-only rich
/// path: permits and default, TOML, or evaluation-error denies carry no term.
#[must_use]
pub fn evaluate_chain_with_reject_term(
    chain: Option<&PolicyChain>,
    ctx: &RouteContext<'_>,
) -> (PolicyResult, PolicyEvaluation, Option<String>) {
    match chain {
        Some(c) => c
            .compiled()
            .evaluate_with_attribution_counting_and_reject_term(ctx, c.hit_counters()),
        None => (
            PolicyResult::permit(),
            PolicyEvaluation {
                action: PolicyAction::Permit,
                matched_policy: None,
                eval_error: None,
            },
            None,
        ),
    }
}

/// Apply route modifications to a mutable attribute list.
///
/// Modifications are applied in a fixed order:
/// 1. `set_local_pref` — replace or add `LocalPref`
/// 2. `set_med` — replace or add `Med`
/// 3. `communities_add/remove` — modify `Communities`
/// 4. `extended_communities_add/remove` — modify `ExtendedCommunities`
/// 5. `large_communities_add/remove` — modify `LargeCommunities`
/// 6. `as_path_prepend` — place [`RouteModifications::prepended_asns`] in
///    front of the first `AS_SEQUENCE`, or in a new one
///
/// Returns `Some(NextHopAction)` if the caller should rewrite the next-hop.
pub fn apply_modifications(
    attrs: &mut Vec<rustbgpd_wire::PathAttribute>,
    mods: &RouteModifications,
) -> Option<NextHopAction> {
    // 1. LOCAL_PREF
    if let Some(lp) = mods.set_local_pref {
        upsert_attr(
            attrs,
            |a| matches!(a, PathAttribute::LocalPref(_)),
            PathAttribute::LocalPref(lp),
        );
    }

    // 2. MED
    if let Some(med) = mods.set_med {
        upsert_attr(
            attrs,
            |a| matches!(a, PathAttribute::Med(_)),
            PathAttribute::Med(med),
        );
    }

    // 3. Standard communities
    apply_community_mods(
        attrs,
        &mods.communities_add,
        &mods.communities_remove,
        |a| {
            a.communities().map(|values| {
                (
                    values.to_vec(),
                    matches!(a, PathAttribute::CommunitiesPartial(_)),
                )
            })
        },
        |values, partial| {
            if partial {
                PathAttribute::CommunitiesPartial(values)
            } else {
                PathAttribute::Communities(values)
            }
        },
    );

    // 4. Extended communities
    apply_extended_community_mods(
        attrs,
        &mods.extended_communities_add,
        &mods.extended_communities_remove,
    );

    // 5. Large communities
    apply_community_mods(
        attrs,
        &mods.large_communities_add,
        &mods.large_communities_remove,
        |a| {
            a.large_communities().map(|values| {
                (
                    values.to_vec(),
                    matches!(a, PathAttribute::LargeCommunitiesPartial(_)),
                )
            })
        },
        |values, partial| {
            if partial {
                PathAttribute::LargeCommunitiesPartial(values)
            } else {
                PathAttribute::LargeCommunities(values)
            }
        },
    );

    // 6. AS_PATH prepend
    // Computed operands (LAN-296) are resolved into the literal field
    // by the evaluator (or fail the route closed) before modifications
    // ever reach an apply site; there is no context here to resolve
    // one against, and silently skipping it would fail open.
    debug_assert!(
        mods.as_path_prepend
            .iter()
            .all(|prepend| matches!(prepend.asn, PrependAsn::Asn(_))),
        "computed prepend operand reached apply_modifications unresolved"
    );
    // Same contract for computed set-values (LAN-299): the evaluator
    // folds them into the literal fields (or denies the route) before
    // modifications reach an apply site.
    debug_assert!(
        mods.set_local_pref_computed.is_none() && mods.set_med_computed.is_none(),
        "computed set-value reached apply_modifications unresolved"
    );
    if !mods.as_path_prepend.is_empty() {
        apply_as_path_prepend(attrs, mods.prepended_asns());
    }

    // 7. Next-hop: for Specific(IPv4), update PathAttribute::NextHop directly
    if let Some(NextHopAction::Specific(IpAddr::V4(v4))) = mods.set_next_hop {
        upsert_attr(
            attrs,
            |a| matches!(a, PathAttribute::NextHop(_)),
            PathAttribute::NextHop(v4),
        );
    }

    mods.set_next_hop.clone()
}

/// Replace or insert a single-valued attribute.
fn upsert_attr(
    attrs: &mut Vec<PathAttribute>,
    predicate: impl Fn(&PathAttribute) -> bool,
    new_attr: PathAttribute,
) {
    if let Some(existing) = attrs.iter_mut().find(|a| predicate(a)) {
        *existing = new_attr;
    } else {
        attrs.push(new_attr);
    }
}

/// Add/remove community-style attributes (standard, extended, large).
///
/// `extract` both matches and extracts in one shot — `Some(items)` for
/// the community kind this call operates on, `None` otherwise — so a
/// matching predicate can never be paired with a non-yielding extractor
/// (the disagreement a separate predicate/extractor pair could panic
/// on).
fn apply_community_mods<T: Clone + Eq + Hash>(
    attrs: &mut Vec<PathAttribute>,
    add: &[T],
    remove: &[T],
    extract: impl Fn(&PathAttribute) -> Option<(Vec<T>, bool)>,
    wrap: impl Fn(Vec<T>, bool) -> PathAttribute,
) {
    if add.is_empty() && remove.is_empty() {
        return;
    }

    let mut items = Vec::new();
    let mut found = false;
    let mut partial = false;
    let mut index = 0;
    while index < attrs.len() {
        if let Some((extracted, extracted_partial)) = extract(&attrs[index]) {
            attrs.remove(index);
            if !found {
                items = extracted;
                partial = extracted_partial;
                found = true;
            }
        } else {
            index += 1;
        }
    }

    apply_exact_community_delta(&mut items, add, remove);
    if !items.is_empty() {
        attrs.push(wrap(items, partial));
    }
}

fn apply_exact_community_delta<T: Clone + Eq + Hash>(items: &mut Vec<T>, add: &[T], remove: &[T]) {
    retain_without(items, remove);
    if add.is_empty() {
        return;
    }

    if use_exact_list_set(items.len(), add.len()) {
        let mut existing: HashSet<T> = items.iter().cloned().collect();
        for item in add {
            if existing.insert(item.clone()) {
                items.push(item.clone());
            }
        }
    } else {
        for item in add {
            if !items.contains(item) {
                items.push(item.clone());
            }
        }
    }
}

/// Add/remove extended communities using logical RT/RO equivalence.
///
/// Route Target and Route Origin communities are treated encoding-agnostically:
/// a 2-octet AS, 4-octet AS, and IPv4-specific RT/RO with the same decoded
/// `(global, local)` pair are considered the same logical value. Non-RT/RO
/// communities still compare by exact raw bytes.
fn apply_extended_community_mods(
    attrs: &mut Vec<PathAttribute>,
    add: &[ExtendedCommunity],
    remove: &[ExtendedCommunity],
) {
    if add.is_empty() && remove.is_empty() {
        return;
    }

    let (mut items, partial): (Vec<ExtendedCommunity>, bool) = attrs
        .iter()
        .find_map(|a| {
            a.extended_communities().map(|values| {
                (
                    values.to_vec(),
                    matches!(a, PathAttribute::ExtendedCommunitiesPartial(_)),
                )
            })
        })
        .unwrap_or_default();

    // Hash the logical identities: a strip-all stages one removal per
    // arrived value, so a pairwise scan here would be quadratic in a
    // peer-controlled count.
    if !remove.is_empty() {
        let removed: HashSet<ExtCommunityIdentity> =
            remove.iter().copied().map(ext_community_identity).collect();
        items.retain(|ec| !removed.contains(&ext_community_identity(*ec)));
    }

    if !add.is_empty() {
        let mut present: HashSet<ExtCommunityIdentity> =
            items.iter().copied().map(ext_community_identity).collect();
        for ec in add {
            if present.insert(ext_community_identity(*ec)) {
                items.push(*ec);
            }
        }
    }

    attrs.retain(|a| a.extended_communities().is_none());
    if !items.is_empty() {
        attrs.push(if partial {
            PathAttribute::ExtendedCommunitiesPartial(items)
        } else {
            PathAttribute::ExtendedCommunities(items)
        });
    }
}

/// The logical identity of an extended community: Route Target and Route
/// Origin values by decoded `(global, local)` pair, so the 2-octet AS,
/// 4-octet AS and IPv4-specific encodings of one value are the same
/// community; everything else by raw value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum ExtCommunityIdentity {
    RouteTarget((u32, u32)),
    RouteOrigin((u32, u32)),
    Raw(u64),
}

#[cfg(test)]
thread_local! {
    /// Identity derivations on this thread, so tests can bound the work an
    /// apply or merge does per community.
    pub(crate) static EXT_IDENTITY_CALLS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

pub(crate) fn ext_community_identity(ec: ExtendedCommunity) -> ExtCommunityIdentity {
    #[cfg(test)]
    EXT_IDENTITY_CALLS.with(|calls| calls.set(calls.get() + 1));
    if let Some(pair) = ec.route_target() {
        ExtCommunityIdentity::RouteTarget(pair)
    } else if let Some(pair) = ec.route_origin() {
        ExtCommunityIdentity::RouteOrigin(pair)
    } else {
        ExtCommunityIdentity::Raw(ec.as_u64())
    }
}

/// Place `prepend` (leftmost first, at most [`MAX_PREPEND_ASNS`]) in front
/// of the `AS_PATH`.
fn apply_as_path_prepend(attrs: &mut Vec<PathAttribute>, prepend: Vec<u32>) {
    debug_assert!(
        prepend.len() <= MAX_PREPEND_ASNS,
        "evaluation caps prepends"
    );
    if let Some(existing) = attrs.iter_mut().find_map(|a| match a {
        PathAttribute::AsPath(p) => Some(p),
        _ => None,
    }) {
        if let Some(AsPathSegment::AsSequence(seq)) = existing.segments.first_mut() {
            if u8::try_from(seq.len() + prepend.len()).is_ok() {
                let mut new_seq = prepend;
                new_seq.extend(seq.iter());
                *seq = new_seq;
            } else {
                // Avoid overflowing the on-wire u8 segment length field. Two
                // adjacent AS_SEQUENCE segments are valid and preserve the
                // effective path ordering.
                existing
                    .segments
                    .insert(0, AsPathSegment::AsSequence(prepend));
            }
        } else {
            existing
                .segments
                .insert(0, AsPathSegment::AsSequence(prepend));
        }
    } else {
        attrs.push(PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(prepend)],
        }));
    }
}

/// Statement-level chain attribution for explain surfaces. Explain-only:
/// the live evaluation path never routes through this module.
pub mod explain;

#[cfg(test)]
mod route_extended_community_encoder_tests {
    use super::*;

    #[test]
    fn narrow_local_administrators_reject_overflow() {
        // Red proof: removing either `u16::try_from(local)` guard from the
        // shared encoder makes its corresponding assertion return `Ok`.
        assert_eq!(
            encode_route_extended_community(
                RouteExtendedCommunityKind::Target,
                RouteExtendedCommunityAdmin::Asn(100_000),
                70_000,
            ),
            Err(
                "RT extended community local administrator 70000 exceeds 65535 for 4-octet ASN 100000"
                    .to_string()
            )
        );
        assert_eq!(
            encode_route_extended_community(
                RouteExtendedCommunityKind::Origin,
                RouteExtendedCommunityAdmin::Ipv4(Ipv4Addr::new(192, 0, 2, 1)),
                70_000,
            ),
            Err(
                "RO extended community local administrator 70000 exceeds 65535 for IPv4 global administrator 192.0.2.1"
                    .to_string()
            )
        );
    }
}

#[cfg(test)]
mod tests;
