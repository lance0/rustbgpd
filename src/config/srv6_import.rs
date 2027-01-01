//! Pure import projection from best VPNv4/VPNv6 routes into resolved VRFs.
//!
//! No I/O and no state: callers pass the current best VPN routes and the
//! resolved VRF bindings, and receive one deterministic winner per
//! `(vrf, prefix)` plus a reason for every RT-matched route whose `SRv6` SID
//! cannot be used.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, Ipv6Addr};

use rustbgpd_evpn::RouteTarget;
use rustbgpd_rib::VpnSidRestoreError;
use rustbgpd_rib::{RouteOrigin, VpnRibRoute, restore_vpn_srv6_sid, vpn_tiebreak};
use rustbgpd_wire::{
    Ipv4Prefix, Ipv6Prefix, PathAttribute, Prefix, VpnPrefix, VpnRouteKey,
    decode_prefix_sid_services,
};

use super::srv6::{ResolvedSrv6, ResolvedVrf};

/// End.DT6, the IPv6 VRF table decapsulation behavior.
pub const END_DT6: u16 = 18;
/// End.DT4, the IPv4 VRF table decapsulation behavior.
pub const END_DT4: u16 = 19;
/// End.DT46, the combined IPv4/IPv6 VRF table decapsulation behavior.
pub const END_DT46: u16 = 20;
/// End.DT6 with NEXT-CSID as advertised by FRR's uSID locator behavior.
pub const END_DT6_NEXT_CSID: u16 = 62;
/// End.DT4 with NEXT-CSID as advertised by FRR's uSID locator behavior.
pub const END_DT4_NEXT_CSID: u16 = 63;
/// End.DT46 with NEXT-CSID as advertised by FRR's uSID locator behavior.
pub const END_DT46_NEXT_CSID: u16 = 64;

/// Map an accepted advertised behavior code to its canonical DT behavior.
#[must_use]
pub fn canonical_dt_behavior(code: u16) -> Option<u16> {
    match code {
        END_DT6 | END_DT6_NEXT_CSID => Some(END_DT6),
        END_DT4 | END_DT4_NEXT_CSID => Some(END_DT4),
        END_DT46 | END_DT46_NEXT_CSID => Some(END_DT46),
        _ => None,
    }
}

/// Why a matched VPN route cannot be imported.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum VpnImportRejectReason {
    /// No Prefix-SID path attribute was present.
    MissingPrefixSid,
    /// The Prefix-SID attribute framing is malformed.
    MalformedPrefixSid(String),
    /// No `SRv6` L3 Service TLV (type 5) was present.
    MissingL3Service,
    /// The L3 Service TLV carries no SID Information sub-TLV.
    MissingSidInformation,
    /// The SID carries no SID Structure sub-sub-TLV.
    MissingSidStructure,
    /// The SID carries more than one SID Structure sub-sub-TLV.
    AmbiguousSidStructure,
    /// The SID or its structure fails RFC 9252 transposition validation.
    InvalidSidStructure,
    /// Function bits are transposed but the NLRI label is missing.
    MissingLabel,
    /// The NLRI label does not fit in 20 bits.
    LabelOutOfRange,
    /// The endpoint behavior is not one of the accepted DT behaviors.
    UnsupportedBehavior(u16),
    /// The accepted behavior does not match the VPN prefix family.
    BehaviorFamilyMismatch { behavior: u16, ipv6: bool },
    /// The SID is inside one of this router's own locators.
    LocalSid,
}

impl fmt::Display for VpnImportRejectReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingPrefixSid => write!(f, "missing Prefix-SID attribute"),
            Self::MalformedPrefixSid(error) => {
                write!(f, "malformed Prefix-SID attribute: {error}")
            }
            Self::MissingL3Service => write!(f, "missing SRv6 L3 Service TLV"),
            Self::MissingSidInformation => write!(f, "missing SRv6 SID Information sub-TLV"),
            Self::MissingSidStructure => write!(f, "missing SID Structure sub-sub-TLV"),
            Self::AmbiguousSidStructure => write!(f, "multiple SID Structure sub-sub-TLVs"),
            Self::InvalidSidStructure => write!(f, "invalid SID Structure or transposition"),
            Self::MissingLabel => write!(f, "missing NLRI label for transposed SID function"),
            Self::LabelOutOfRange => write!(f, "NLRI label exceeds 20 bits"),
            Self::UnsupportedBehavior(behavior) => {
                write!(f, "unsupported endpoint behavior {behavior}")
            }
            Self::BehaviorFamilyMismatch { behavior, ipv6 } => write!(
                f,
                "endpoint behavior {behavior} does not serve {} routes",
                if *ipv6 { "VPNv6" } else { "VPNv4" }
            ),
            Self::LocalSid => write!(f, "SID belongs to this router"),
        }
    }
}

/// One rejected RT-matched VPN route.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct VpnImportRejection {
    /// Receiving Linux VRF table.
    pub table_id: u32,
    /// Resolved VRF name.
    pub vrf: String,
    /// Inner IP prefix of the VPN route.
    pub prefix: Prefix,
    /// VPN route identity (RD + prefix).
    pub route: VpnRouteKey,
    /// Reason the route was rejected.
    pub reason: VpnImportRejectReason,
}

/// One winning VPN route to install into a VRF.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedVrfRoute {
    /// Resolved VRF name.
    pub vrf: String,
    /// Linux route table id of the VRF.
    pub table_id: u32,
    /// Inner IP prefix.
    pub prefix: Prefix,
    /// Winning VPN route identity (RD + prefix).
    pub route: VpnRouteKey,
    /// Advertising BGP next hop.
    pub next_hop: IpAddr,
    /// Reconstructed remote `SRv6` service SID.
    pub sid: Ipv6Addr,
    /// Canonical endpoint behavior (18, 19 or 20).
    pub behavior: u16,
}

/// Result of importing best VPN routes into the resolved VRFs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VpnImportResult {
    /// One winner per `(vrf, prefix)`, sorted by table id then prefix.
    pub routes: Vec<ImportedVrfRoute>,
    /// Matched routes whose SID could not be used, sorted deterministically.
    pub rejections: Vec<VpnImportRejection>,
}

struct Candidate<'a> {
    vrf: &'a ResolvedVrf,
    route: &'a VpnRibRoute,
    prefix: Prefix,
    sid: Ipv6Addr,
    behavior: u16,
}

impl Candidate<'_> {
    fn cmp(&self, other: &Self) -> Ordering {
        vpn_tiebreak(self.route, other.route)
            .then_with(|| self.sid.cmp(&other.sid))
            .then_with(|| self.behavior.cmp(&other.behavior))
            .then_with(|| self.route.nlri.cmp(&other.route.nlri))
            .then_with(|| self.route.next_hop.cmp(&other.route.next_hop))
            .then_with(|| self.route.path_id.cmp(&other.route.path_id))
    }
}

/// Index the configured import targets once. Entries point into the startup
/// plan, not the VPN table. Only route keys survive across projection pages.
pub struct ImportPolicy {
    plan: ResolvedSrv6,
    targets: BTreeMap<RouteTarget, Vec<usize>>,
}

impl ImportPolicy {
    #[must_use]
    pub fn new(plan: ResolvedSrv6) -> Self {
        let mut targets = BTreeMap::<_, Vec<_>>::new();
        for (index, vrf) in plan.vrfs.iter().enumerate() {
            for rt in &vrf.import_route_targets {
                targets.entry(*rt).or_default().push(index);
            }
        }
        Self { plan, targets }
    }

    fn matches(&self, route: &VpnRibRoute) -> impl Iterator<Item = usize> {
        let remote = route.origin_type != RouteOrigin::Local
            && self.plan.source_address.map(IpAddr::V6) != Some(route.next_hop);
        route
            .attributes
            .extended_communities()
            .iter()
            .filter(move |_| remote)
            .filter_map(|ec| RouteTarget::from_extended_community(*ec))
            .filter_map(|rt| self.targets.get(&rt))
            .flatten()
            .copied()
    }

    #[must_use]
    pub fn accepts(&self, route: &VpnRibRoute) -> bool {
        self.matches(route).next().is_some()
    }

    /// Select a winner across RDs for each affected VRF and prefix. The caller
    /// supplies every current best RD for the prefixes in this page only.
    #[must_use]
    pub fn project(&self, routes: &[VpnRibRoute]) -> VpnImportResult {
        let mut winners: BTreeMap<(usize, Prefix), Candidate<'_>> = BTreeMap::new();
        let mut rejections = Vec::new();
        let mut matched = Vec::new();
        for route in routes {
            matched.clear();
            matched.extend(self.matches(route));
            if matched.is_empty() {
                continue;
            }
            matched.sort_unstable();
            matched.dedup();
            let prefix = prefix_of(route.nlri.prefix);
            let decision = import_route_sid(route, &prefix).and_then(|(sid, behavior)| {
                let local = self
                    .plan
                    .locators
                    .iter()
                    .any(|l| Ipv6Prefix::new(sid, l.prefix.len) == l.prefix);
                if local {
                    Err(VpnImportRejectReason::LocalSid)
                } else {
                    Ok((sid, behavior))
                }
            });
            for &index in &matched {
                let vrf = &self.plan.vrfs[index];
                match decision {
                    Ok((sid, behavior)) => {
                        let candidate = Candidate {
                            vrf,
                            route,
                            prefix,
                            sid,
                            behavior,
                        };
                        let key = (index, prefix);
                        match winners.get(&key) {
                            Some(existing) if candidate.cmp(existing).is_lt() => {
                                winners.insert(key, candidate);
                            }
                            Some(_) => {}
                            None => {
                                winners.insert(key, candidate);
                            }
                        }
                    }
                    Err(ref reason) => rejections.push(VpnImportRejection {
                        table_id: vrf.table_id,
                        vrf: vrf.name.clone(),
                        prefix,
                        route: route.nlri.key(),
                        reason: reason.clone(),
                    }),
                }
            }
        }
        let mut imported = Vec::with_capacity(winners.len());
        for (_, candidate) in winners {
            imported.push(ImportedVrfRoute {
                vrf: candidate.vrf.name.clone(),
                table_id: candidate.vrf.table_id,
                prefix: candidate.prefix,
                route: candidate.route.nlri.key(),
                next_hop: candidate.route.next_hop,
                sid: candidate.sid,
                behavior: candidate.behavior,
            });
        }
        imported.sort_by_key(|route| (route.table_id, route.prefix));
        rejections.sort();
        VpnImportResult {
            routes: imported,
            rejections,
        }
    }
}

#[cfg(test)]
pub fn import_vpn_routes(routes: &[VpnRibRoute], resolved: &ResolvedSrv6) -> VpnImportResult {
    ImportPolicy::new(resolved.clone()).project(routes)
}
fn prefix_of(prefix: VpnPrefix) -> Prefix {
    match prefix {
        VpnPrefix::V4 { addr, len } => Prefix::V4(Ipv4Prefix::new(addr, len)),
        VpnPrefix::V6 { addr, len } => Prefix::V6(Ipv6Prefix::new(addr, len)),
    }
}

fn import_route_sid(
    route: &VpnRibRoute,
    prefix: &Prefix,
) -> Result<(Ipv6Addr, u16), VpnImportRejectReason> {
    let raw = route
        .attributes
        .iter()
        .find_map(PathAttribute::prefix_sid)
        .map(|raw| raw.data.as_ref())
        .ok_or(VpnImportRejectReason::MissingPrefixSid)?;
    let services = decode_prefix_sid_services(raw)
        .map_err(|error| VpnImportRejectReason::MalformedPrefixSid(error.to_string()))?;
    let service = services
        .iter()
        .find(|service| service.tlv_type == 5)
        .ok_or(VpnImportRejectReason::MissingL3Service)?;
    let sid = service
        .sids
        .first()
        .ok_or(VpnImportRejectReason::MissingSidInformation)?;
    let advertised = sid.endpoint_behavior;
    let behavior = canonical_dt_behavior(advertised)
        .ok_or(VpnImportRejectReason::UnsupportedBehavior(advertised))?;
    let ipv6 = matches!(prefix, Prefix::V6(_));
    let matches_family = match behavior {
        END_DT6 => ipv6,
        END_DT4 => !ipv6,
        END_DT46 => true,
        _ => false,
    };
    if !matches_family {
        return Err(VpnImportRejectReason::BehaviorFamilyMismatch {
            behavior: advertised,
            ipv6,
        });
    }
    let label = route.nlri.labels.first().map(|entry| entry.label);
    let restored = restore_vpn_srv6_sid(sid, label).map_err(|error| match error {
        VpnSidRestoreError::MissingStructure => VpnImportRejectReason::MissingSidStructure,
        VpnSidRestoreError::AmbiguousStructure => VpnImportRejectReason::AmbiguousSidStructure,
        VpnSidRestoreError::InvalidStructure => VpnImportRejectReason::InvalidSidStructure,
        VpnSidRestoreError::MissingLabel => VpnImportRejectReason::MissingLabel,
        VpnSidRestoreError::LabelOutOfRange => VpnImportRejectReason::LabelOutOfRange,
    })?;
    Ok((restored, behavior))
}
