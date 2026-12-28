//! Optimal Route Reflection topology engine (RFC 9107).
//!
//! Pure data structures and algorithms: BGP-LS routes in, a directed
//! weighted graph out, hand-rolled Dijkstra SPF per vantage, and BGP
//! next-hop cost resolution. The manager holds a cached [`OrrState`]
//! (rebuilt by `RibManager::recompute_orr` at every BGP-LS mutation
//! seam once any `orr_vantage` is configured) and falls back to an
//! on-demand topology build for the bounded topology pages
//! (`RibUpdate::QueryOrrTopologyNodesPage` and `…LinksPage`) when none is.
//!
//! Design points (ADR-0095):
//! - Node identity is the canonical descriptor-byte
//!   `BgpLsNodeKey`; no
//!   router-ID interpretation for graph construction (display only).
//! - The BGP-LS Attribute (path attribute type 29) stays
//!   `PathAttribute::Unknown(RawAttribute)` end-to-end and is parsed
//!   lazily here; typing it in the wire enum would risk the reflection
//!   byte-fidelity M73 pins.
//! - Link cost is the IGP Metric (TLV 1095). A link without it is
//!   unusable and contributes no edge; its endpoints and addresses are
//!   still interned so the nodes stay observable.
//! - An IPv6 SRv6 Locator advertisement (TLV 1162) contributes prefix
//!   reachability only with a valid Prefix Metric (TLV 1155).
//! - Unknown cost to a next-hop is `None` — the caller must treat it as
//!   least preferred (RFC 9107 §3.1).

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::fmt::Write as _;
use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::sync::Mutex;

use ipnet::{Ipv4Net, Ipv6Net};
use lru::LruCache;
use prefix_trie::PrefixMap;
use rustbgpd_wire::{
    BGP_LS_TLV_AUTONOMOUS_SYSTEM, BGP_LS_TLV_BGP_LS_IDENTIFIER, BGP_LS_TLV_IGP_ROUTER_ID,
    BGP_LS_TLV_MULTI_TOPOLOGY_ID, BgpLsNlri, BgpLsNlriType, BgpLsNodeKey, BgpLsTlv, Ipv4Prefix,
    Ipv6Prefix, PathAttribute, Prefix, bgp_ls_attribute_tlvs, decode_bgpls_tlvs, igp_metric,
    prefix_metric,
};

use crate::route::BgpLsRibRoute;

/// BGP-LS Attribute path-attribute type code (RFC 9552 §5.3). The daemon
/// stores it as `PathAttribute::Unknown(RawAttribute)` on purpose; this is
/// the only place that needs the code point.
const BGP_LS_ATTRIBUTE_TYPE_CODE: u8 = 29;

/// RFC 9085 SR-Algorithm Node Attribute TLV.
const BGP_LS_TLV_SR_ALGORITHM: u16 = 1035;
/// RFC 9351 Flexible Algorithm Definition Node Attribute TLV.
const BGP_LS_TLV_FLEX_ALGO_DEFINITION: u16 = 1039;
/// RFC 9351 Flexible Algorithm Prefix Metric Attribute TLV.
const BGP_LS_TLV_FLEX_ALGO_PREFIX_METRIC: u16 = 1044;
/// RFC 9085 Prefix-SID Attribute TLV.
const BGP_LS_TLV_PREFIX_SID: u16 = 1158;
/// RFC 9514 `SRv6` Locator Prefix Attribute TLV.
const BGP_LS_TLV_SRV6_LOCATOR: u16 = 1162;

const PROTOCOL_ISIS_LEVEL_1: u8 = 1;
const PROTOCOL_ISIS_LEVEL_2: u8 = 2;
const PROTOCOL_OSPFV2: u8 = 3;
const PROTOCOL_OSPFV3: u8 = 6;

/// Next-hop cost LRU capacity per [`SpfResult`]. A fresh cache is created
/// per SPF run, so a topology rebuild invalidates it by construction.
const NH_COST_CACHE_CAPACITY: usize = 1024;

/// Index of an interned topology node. Valid only against the
/// [`OrrTopology`] that produced it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NodeIx(u32);

impl NodeIx {
    fn index(self) -> usize {
        self.0 as usize
    }
}

/// A usable directed link (carries an IGP metric).
#[derive(Debug, Clone)]
pub struct OrrLink {
    /// Interned local endpoint.
    pub local: NodeIx,
    /// Interned remote endpoint.
    pub remote: NodeIx,
    /// IGP Metric (TLV 1095).
    pub cost: u32,
    /// Interface + neighbor addresses from the link descriptors
    /// (TLVs 259-262), in interface-then-neighbor order.
    pub addresses: Vec<IpAddr>,
    /// The deduplicated Link NLRI: the identity that separates parallel
    /// links between the same endpoints.
    pub nlri: BgpLsNlri,
}

/// Display-only node descriptor fields parsed from a canonical node key.
///
/// Never used for graph identity — byte equality of the full key is the
/// identity contract; these exist for the CLI/API surface.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NodeDescriptors {
    /// Autonomous System sub-TLV 512.
    pub asn: Option<u32>,
    /// BGP-LS Identifier sub-TLV 513.
    pub bgp_ls_id: Option<u32>,
    /// IGP Router-ID sub-TLV 515, raw bytes (4-8 octets depending on IGP).
    pub router_id: Option<Vec<u8>>,
}

impl NodeDescriptors {
    /// Parse the display descriptors out of a canonical node key
    /// (protocol-id + identifier + descriptor-container sub-TLV bytes).
    /// Malformed containers yield empty descriptors, never an error.
    #[must_use]
    pub fn parse(key: &BgpLsNodeKey) -> Self {
        let container = key.as_bytes().get(9..).unwrap_or_default();
        let Ok(tlvs) = decode_bgpls_tlvs(container) else {
            return Self::default();
        };
        let u32_tlv = |type_code: u16| {
            tlvs.iter()
                .find(|tlv| tlv.type_code == type_code)
                .filter(|tlv| tlv.value.len() == 4)
                .map(|tlv| {
                    u32::from_be_bytes([tlv.value[0], tlv.value[1], tlv.value[2], tlv.value[3]])
                })
        };
        Self {
            asn: u32_tlv(BGP_LS_TLV_AUTONOMOUS_SYSTEM),
            bgp_ls_id: u32_tlv(BGP_LS_TLV_BGP_LS_IDENTIFIER),
            router_id: tlvs
                .iter()
                .find(|tlv| tlv.type_code == BGP_LS_TLV_IGP_ROUTER_ID)
                .map(|tlv| tlv.value.to_vec()),
        }
    }
}

/// The route's BGP-LS Attribute TLVs, parsed lazily from the raw
/// `PathAttribute::Unknown` bytes. Absence is distinct from malformed or
/// duplicate Attribute 29: malformed input must not become an implicit
/// zero-metric topology object.
fn attribute_tlvs(route: &BgpLsRibRoute) -> Result<Option<Vec<BgpLsTlv>>, ()> {
    let mut matching = route.attributes.iter().filter_map(|attr| match attr {
        PathAttribute::Unknown(raw) if raw.type_code == BGP_LS_ATTRIBUTE_TYPE_CODE => Some(raw),
        _ => None,
    });
    let Some(raw) = matching.next() else {
        return Ok(None);
    };
    if matching.next().is_some() {
        return Err(());
    }
    bgp_ls_attribute_tlvs(&raw.data).map(Some).map_err(|_| ())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TopologyScope {
    Default,
    NonDefault,
    Malformed,
}

fn decode_mt_ids(protocol_id: u8, value: &[u8]) -> Result<Vec<u16>, ()> {
    if value.is_empty() || !value.len().is_multiple_of(2) {
        return Err(());
    }
    let (chunks, []) = value.as_chunks::<2>() else {
        unreachable!("MT-ID length was validated")
    };
    chunks
        .iter()
        .map(|raw| {
            let raw = u16::from_be_bytes([raw[0], raw[1]]);
            match protocol_id {
                PROTOCOL_ISIS_LEVEL_1 | PROTOCOL_ISIS_LEVEL_2 => Ok(raw & 0x0fff),
                PROTOCOL_OSPFV2 | PROTOCOL_OSPFV3 if raw <= 127 => Ok(raw),
                _ => Err(()),
            }
        })
        .collect()
}

fn descriptor_topology_scope(nlri: &BgpLsNlri) -> TopologyScope {
    let Ok(Some(tlvs)) = nlri.descriptor_tlvs() else {
        return TopologyScope::Malformed;
    };
    let mut mt = tlvs
        .iter()
        .filter(|tlv| tlv.type_code == BGP_LS_TLV_MULTI_TOPOLOGY_ID);
    let Some(tlv) = mt.next() else {
        return TopologyScope::Default;
    };
    if nlri.nlri_type == BgpLsNlriType::Node {
        // Node MT membership belongs in Attribute 29, never the Node NLRI
        // descriptor. Accepting it here would mix two identity surfaces.
        return TopologyScope::Malformed;
    }
    if mt.next().is_some() || tlv.value.len() != 2 {
        return TopologyScope::Malformed;
    }
    let Some(protocol_id) = nlri.protocol_id() else {
        return TopologyScope::Malformed;
    };
    match decode_mt_ids(protocol_id, &tlv.value) {
        Ok(ids) if ids == [0] => TopologyScope::Default,
        Ok(_) => TopologyScope::NonDefault,
        Err(()) => TopologyScope::Malformed,
    }
}

fn node_topology_scope(protocol_id: u8, attributes: &[BgpLsTlv]) -> TopologyScope {
    let mut mt = attributes
        .iter()
        .filter(|tlv| tlv.type_code == BGP_LS_TLV_MULTI_TOPOLOGY_ID);
    let Some(tlv) = mt.next() else {
        return TopologyScope::Default;
    };
    if mt.next().is_some() {
        return TopologyScope::Malformed;
    }
    match decode_mt_ids(protocol_id, &tlv.value) {
        Ok(ids) if ids.contains(&0) => TopologyScope::Default,
        Ok(_) => TopologyScope::NonDefault,
        Err(()) => TopologyScope::Malformed,
    }
}

fn has_ignored_flex(nlri_type: BgpLsNlriType, attributes: &[BgpLsTlv]) -> bool {
    attributes.iter().any(|tlv| match nlri_type {
        BgpLsNlriType::Node => match tlv.type_code {
            BGP_LS_TLV_FLEX_ALGO_DEFINITION => true,
            BGP_LS_TLV_SR_ALGORITHM => tlv.value.iter().any(|algorithm| *algorithm >= 128),
            _ => false,
        },
        BgpLsNlriType::Ipv4TopologyPrefix | BgpLsNlriType::Ipv6TopologyPrefix => {
            match tlv.type_code {
                BGP_LS_TLV_FLEX_ALGO_PREFIX_METRIC => true,
                BGP_LS_TLV_PREFIX_SID => {
                    matches!(tlv.value.len(), 7 | 8)
                        && tlv.value.get(1).is_some_and(|algorithm| *algorithm >= 128)
                }
                _ => false,
            }
        }
        // Link carries no flex-algo TLVs this check targets; unknown and
        // future NLRI types are excluded before this point.
        _ => false,
    })
}

/// Aggregate classification of BGP-LS inputs considered by one ORR topology
/// build. Counts are per Adj-RIB-In input before NLRI deduplication and
/// saturate instead of wrapping.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OrrInputDiagnostics {
    pub included_default: u64,
    pub excluded_nondefault: u64,
    pub malformed_topology: u64,
    pub malformed_attribute_29: u64,
    /// Subset of `included_default` carrying inert Flex-Algorithm data.
    pub default_with_ignored_flex_algo: u64,
}

impl OrrInputDiagnostics {
    fn record(&mut self, classification: InputClassification) {
        match classification {
            InputClassification::IgnoredUnknown => {}
            InputClassification::IncludedDefault => {
                self.included_default = self.included_default.saturating_add(1);
            }
            InputClassification::ExcludedNonDefault => {
                self.excluded_nondefault = self.excluded_nondefault.saturating_add(1);
            }
            InputClassification::MalformedTopology => {
                self.malformed_topology = self.malformed_topology.saturating_add(1);
            }
            InputClassification::MalformedAttribute29 => {
                self.malformed_attribute_29 = self.malformed_attribute_29.saturating_add(1);
            }
            InputClassification::DefaultWithIgnoredFlexAlgo => {
                self.included_default = self.included_default.saturating_add(1);
                self.default_with_ignored_flex_algo =
                    self.default_with_ignored_flex_algo.saturating_add(1);
            }
        }
    }

    #[must_use]
    pub fn values(self) -> [u64; 5] {
        [
            self.included_default,
            self.excluded_nondefault,
            self.malformed_topology,
            self.malformed_attribute_29,
            self.default_with_ignored_flex_algo,
        ]
    }

    #[must_use]
    pub fn noteworthy(self) -> bool {
        self.excluded_nondefault != 0
            || self.malformed_topology != 0
            || self.malformed_attribute_29 != 0
            || self.default_with_ignored_flex_algo != 0
    }

    #[must_use]
    pub fn summary(self) -> String {
        format!(
            "included_default={} excluded_nondefault={} malformed_topology={} \
             malformed_attribute_29={} default_with_ignored_flex_algo={}",
            self.included_default,
            self.excluded_nondefault,
            self.malformed_topology,
            self.malformed_attribute_29,
            self.default_with_ignored_flex_algo
        )
    }

    fn exclusion_presence(self) -> [bool; 3] {
        [
            self.excluded_nondefault != 0,
            self.malformed_topology != 0,
            self.malformed_attribute_29 != 0,
        ]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InputClassification {
    IgnoredUnknown,
    IncludedDefault,
    ExcludedNonDefault,
    MalformedTopology,
    MalformedAttribute29,
    DefaultWithIgnoredFlexAlgo,
}

impl InputClassification {
    fn included(self) -> bool {
        matches!(
            self,
            Self::IncludedDefault | Self::DefaultWithIgnoredFlexAlgo
        )
    }
}

fn classify_input(
    nlri: &BgpLsNlri,
    attributes: Result<Option<&[BgpLsTlv]>, ()>,
) -> InputClassification {
    // Unknown NLRI are retained for reflection, but they are opaque to ORR.
    // Classify that contract here so every caller gets the same uncounted
    // result instead of relying on a separate guard before classification.
    if !matches!(
        nlri.nlri_type,
        BgpLsNlriType::Node
            | BgpLsNlriType::Link
            | BgpLsNlriType::Ipv4TopologyPrefix
            | BgpLsNlriType::Ipv6TopologyPrefix
    ) {
        return InputClassification::IgnoredUnknown;
    }
    // Descriptor/topology framing takes precedence over Attribute 29. This
    // keeps one stable classification when both independent surfaces are bad.
    let descriptor_scope = descriptor_topology_scope(nlri);
    if descriptor_scope == TopologyScope::Malformed {
        return InputClassification::MalformedTopology;
    }
    let attributes = match attributes {
        Ok(attributes) => attributes.unwrap_or_default(),
        Err(()) => return InputClassification::MalformedAttribute29,
    };

    let scope = match nlri.nlri_type {
        BgpLsNlriType::Node => {
            if attributes
                .iter()
                .any(|tlv| tlv.type_code == BGP_LS_TLV_MULTI_TOPOLOGY_ID)
            {
                let Some(protocol_id) = nlri.protocol_id() else {
                    return InputClassification::MalformedTopology;
                };
                node_topology_scope(protocol_id, attributes)
            } else {
                TopologyScope::Default
            }
        }
        BgpLsNlriType::Link
        | BgpLsNlriType::Ipv4TopologyPrefix
        | BgpLsNlriType::Ipv6TopologyPrefix => {
            if attributes
                .iter()
                .any(|tlv| tlv.type_code == BGP_LS_TLV_MULTI_TOPOLOGY_ID)
            {
                TopologyScope::Malformed
            } else {
                descriptor_scope
            }
        }
        // Unknown and future NLRI types are opaque to ORR; the allow-list
        // guard above already returned `IgnoredUnknown` for them.
        _ => return InputClassification::IgnoredUnknown,
    };
    match scope {
        TopologyScope::NonDefault => InputClassification::ExcludedNonDefault,
        TopologyScope::Malformed => InputClassification::MalformedTopology,
        TopologyScope::Default if has_ignored_flex(nlri.nlri_type, attributes) => {
            InputClassification::DefaultWithIgnoredFlexAlgo
        }
        TopologyScope::Default => InputClassification::IncludedDefault,
    }
}

/// Aggregate log transition for ORR input classifications. Non-zero count
/// changes do not retrigger logs; only entering or clearing noteworthy input
/// does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OrrInputTransition {
    ExclusionsActivated,
    ExclusionsCleared,
    FlexChanged,
    Cleared,
}

#[must_use]
pub(crate) fn input_diagnostics_transition(
    previous: OrrInputDiagnostics,
    current: OrrInputDiagnostics,
) -> Option<OrrInputTransition> {
    let previous_exclusions = previous.exclusion_presence();
    let current_exclusions = current.exclusion_presence();
    let previous_flex = previous.default_with_ignored_flex_algo != 0;
    let current_flex = current.default_with_ignored_flex_algo != 0;
    let exclusion_activated = previous_exclusions
        .iter()
        .zip(current_exclusions)
        .any(|(previous, current)| !previous && current);
    let exclusion_cleared = previous_exclusions
        .iter()
        .zip(current_exclusions)
        .any(|(previous, current)| *previous && !current);
    if exclusion_activated {
        Some(OrrInputTransition::ExclusionsActivated)
    } else if exclusion_cleared {
        if current_exclusions.into_iter().any(|present| present) || current_flex {
            Some(OrrInputTransition::ExclusionsCleared)
        } else {
            Some(OrrInputTransition::Cleared)
        }
    } else if previous_flex != current_flex {
        if current_flex || current_exclusions.iter().any(|present| *present) {
            Some(OrrInputTransition::FlexChanged)
        } else {
            Some(OrrInputTransition::Cleared)
        }
    } else {
        None
    }
}

/// Directed weighted topology graph built from BGP-LS routes.
#[derive(Debug)]
pub struct OrrTopology {
    /// Interned node keys, indexed by [`NodeIx`].
    node_keys: Vec<BgpLsNodeKey>,
    node_ix: HashMap<BgpLsNodeKey, NodeIx>,
    /// Adjacency lists of usable directed edges, indexed by [`NodeIx`].
    adj: Vec<Vec<(NodeIx, u32)>>,
    /// Usable directed links (observability record behind `adj`).
    links: Vec<OrrLink>,
    /// Link interface/neighbor address to node. Interface addresses
    /// (TLVs 259/261) map to the LOCAL node, neighbor addresses
    /// (TLVs 260/262) to the REMOTE node. If multiple nodes claim the
    /// same address (e.g. IS-IS L1 and L2), the lowest node key wins.
    addr_index: HashMap<IpAddr, NodeIx>,
    /// Prefix NLRI reachability: advertising node + prefix metric
    /// (TLV 1155, 0 when absent).
    prefix_v4: PrefixMap<Ipv4Net, Vec<(NodeIx, u32)>>,
    prefix_v6: PrefixMap<Ipv6Net, Vec<(NodeIx, u32)>>,
    /// Advertiser rows across both prefix maps (sizes the lookup signature).
    prefix_entries: usize,
    input_diagnostics: OrrInputDiagnostics,
}

/// Test-only capacity growth of each ORR rebuild destination. Every
/// destination is reserved before it fills, so any growth is rehash or
/// reallocation work inside one checkpoint slice.
#[cfg(test)]
pub(crate) mod rebuild_growth {
    use std::cell::RefCell;
    use std::collections::BTreeMap;

    /// Destination -> `(fills, largest capacity growth of one fill)`.
    pub(crate) type Growth = BTreeMap<&'static str, (usize, usize)>;

    thread_local! {
        static GROWTH: RefCell<Growth> = RefCell::default();
    }

    pub(crate) fn record(destination: &'static str, reserved: usize, filled: usize) {
        GROWTH.with_borrow_mut(|growth| {
            let entry = growth.entry(destination).or_default();
            entry.0 += 1;
            entry.1 = entry.1.max(filled.saturating_sub(reserved));
        });
    }

    pub(crate) fn take() -> Growth {
        GROWTH.take()
    }

    /// Unicast selection's `changed` set: record growth under a readiness
    /// owner; without one, a pass that changed nothing must not have
    /// reserved anything.
    pub(crate) fn record_selection<T>(
        owned: bool,
        reserved: usize,
        changed: &std::collections::HashSet<T>,
    ) {
        record_owned_set("recompute_best_changed", owned, reserved, changed);
    }

    /// A selection set filled from a bounded input: record its growth under
    /// a readiness owner; without one, an empty set must not have reserved
    /// anything.
    pub(crate) fn record_owned_set<T>(
        destination: &'static str,
        owned: bool,
        reserved: usize,
        set: &std::collections::HashSet<T>,
    ) {
        if owned {
            record(destination, reserved, set.capacity());
        } else {
            assert!(
                !set.is_empty() || set.capacity() == 0,
                "{destination}: an unowned pass that kept nothing must not pre-reserve"
            );
        }
    }
}

/// Element-wise slice equality with a checkpoint per compared element.
pub(crate) fn eq_with_checkpoint<T: PartialEq>(
    left: &[T],
    right: &[T],
    checkpoint: &mut impl FnMut(),
) -> bool {
    left.len() == right.len()
        && left.iter().zip(right).all(|(left, right)| {
            checkpoint();
            left == right
        })
}

/// Remove every prefix one at a time, then release the emptied trie.
fn retire_prefix_map<P: prefix_trie::Prefix + Copy, T>(
    mut map: PrefixMap<P, T>,
    checkpoint: &mut impl FnMut(),
) {
    let mut prefixes = Vec::with_capacity(map.len());
    checkpoint();
    for (prefix, _) in &map {
        checkpoint();
        prefixes.push(prefix);
    }
    for prefix in &prefixes {
        checkpoint();
        drop(map.remove(prefix));
    }
    checkpoint();
    drop(prefixes);
    drop(map);
    checkpoint();
}

impl Default for OrrTopology {
    /// The empty topology (no nodes, no links, no prefixes).
    fn default() -> Self {
        Self::build(std::iter::empty())
    }
}

/// Deduped graph element parsed from one NLRI.
enum Element {
    Node,
    Link {
        /// Min IGP metric across peers; `None` = unusable link.
        metric: Option<u32>,
    },
    IpPrefix {
        /// Min prefix metric across peers (absent = 0).
        metric: u32,
    },
}

impl OrrTopology {
    /// Build a topology from BGP-LS routes (typically every peer's
    /// Adj-RIB-In, NOT the Loc-RIB — RFC 9107 wants the union view).
    ///
    /// The same NLRI advertised by multiple peers is one graph element;
    /// when peers disagree on the BGP-LS Attribute, the minimum metric
    /// wins (conservative SPF input). Parallel links (distinct NLRIs
    /// between the same endpoints) are all kept — Dijkstra takes the min
    /// naturally. Nodes materialize from Link NLRI endpoints; Node NLRIs
    /// contribute keys too but are not required.
    pub fn build<'a>(routes: impl Iterator<Item = &'a BgpLsRibRoute>) -> Self {
        Self::build_with_checkpoint(routes, 0, &mut || {})
    }

    /// [`Self::build`] for a readiness-owned rebuild. `inputs` bounds the
    /// routes `routes` yields; every collection is reserved from it or from
    /// exact counts taken before filling, and `checkpoint` runs between
    /// per-input and per-element steps.
    #[expect(
        clippy::too_many_lines,
        reason = "dedup, sizing, interning and adjacency passes share one reservation plan"
    )]
    pub(crate) fn build_with_checkpoint<'a>(
        routes: impl Iterator<Item = &'a BgpLsRibRoute>,
        inputs: usize,
        checkpoint: &mut impl FnMut(),
    ) -> Self {
        // Pass 1: dedup by NLRI across peers, folding metrics to the min,
        // preserving first-seen order for deterministic node indexes.
        let mut order: Vec<(&'a BgpLsNlri, Element)> = Vec::with_capacity(inputs);
        checkpoint();
        let mut seen: HashMap<&'a BgpLsNlri, usize> = HashMap::with_capacity(inputs);
        checkpoint();
        #[cfg(test)]
        let reserved = (order.capacity(), seen.capacity());
        let mut input_diagnostics = OrrInputDiagnostics::default();
        for route in routes {
            checkpoint();
            // Unknown NLRI are opaque to ORR, including their attributes. Do
            // not parse Attribute 29 merely to discard the classification.
            let attribute_tlvs = if matches!(route.nlri.nlri_type, BgpLsNlriType::Unknown(_)) {
                Ok(None)
            } else {
                attribute_tlvs(route)
            };
            let classification_attributes = match &attribute_tlvs {
                Ok(tlvs) => Ok(tlvs.as_deref()),
                Err(()) => Err(()),
            };
            let classification = classify_input(&route.nlri, classification_attributes);
            input_diagnostics.record(classification);
            if !classification.included() {
                continue;
            }
            let Ok(attributes) = attribute_tlvs else {
                continue;
            };
            let attributes = attributes.unwrap_or_default();
            let element = match route.nlri.nlri_type {
                BgpLsNlriType::Node => Element::Node,
                BgpLsNlriType::Link => Element::Link {
                    metric: igp_metric(&attributes),
                },
                BgpLsNlriType::Ipv4TopologyPrefix | BgpLsNlriType::Ipv6TopologyPrefix => {
                    let metric = prefix_metric(&attributes);
                    // RFC 9514 §5.1, corrected by erratum 7737: an IPv6 locator
                    // without a valid Prefix Metric is not reachability.
                    if route.nlri.nlri_type == BgpLsNlriType::Ipv6TopologyPrefix
                        && metric.is_none()
                        && attributes
                            .iter()
                            .any(|tlv| tlv.type_code == BGP_LS_TLV_SRV6_LOCATOR)
                    {
                        continue;
                    }
                    Element::IpPrefix {
                        metric: metric.unwrap_or(0),
                    }
                }
                // Unknown and future NLRI types are not topology elements.
                _ => continue,
            };
            match seen.get(&route.nlri) {
                None => {
                    seen.insert(&route.nlri, order.len());
                    order.push((&route.nlri, element));
                }
                Some(&at) => match (&mut order[at].1, element) {
                    (Element::Link { metric }, Element::Link { metric: other }) => {
                        *metric = match (*metric, other) {
                            (Some(a), Some(b)) => Some(a.min(b)),
                            (a, b) => a.or(b),
                        };
                    }
                    (Element::IpPrefix { metric }, Element::IpPrefix { metric: other }) => {
                        *metric = (*metric).min(other);
                    }
                    _ => {}
                },
            }
        }

        #[cfg(test)]
        {
            rebuild_growth::record("orr_build_order", reserved.0, order.capacity());
            rebuild_growth::record("orr_build_seen", reserved.1, seen.capacity());
        }
        checkpoint();
        drop(seen);
        checkpoint();

        // Size pass 2 from upper bounds: each element interns at most its
        // endpoints, and each link indexes at most its present addresses.
        let (mut nodes, mut links, mut addresses) = (0_usize, 0_usize, 0_usize);
        for (nlri, element) in &order {
            checkpoint();
            match element {
                Element::Node | Element::IpPrefix { .. } => nodes += 1,
                Element::Link { metric } => {
                    nodes += 2;
                    links += usize::from(metric.is_some());
                    addresses += usize::from(nlri.link_ipv4_interface_address().is_some())
                        + usize::from(nlri.link_ipv6_interface_address().is_some())
                        + usize::from(nlri.link_ipv4_neighbor_address().is_some())
                        + usize::from(nlri.link_ipv6_neighbor_address().is_some());
                }
            }
        }

        // Pass 2: intern nodes, index addresses, and record usable links.
        let mut topo = Self {
            node_keys: Vec::with_capacity(nodes),
            node_ix: HashMap::with_capacity(nodes),
            adj: Vec::new(),
            links: Vec::with_capacity(links),
            addr_index: HashMap::with_capacity(addresses),
            prefix_v4: PrefixMap::new(),
            prefix_v6: PrefixMap::new(),
            prefix_entries: 0,
            input_diagnostics,
        };
        checkpoint();
        #[cfg(test)]
        let reserved = (
            topo.node_keys.capacity(),
            topo.node_ix.capacity(),
            topo.links.capacity(),
            topo.addr_index.capacity(),
        );
        for (nlri, element) in order {
            checkpoint();
            match element {
                Element::Node => {
                    if let Some(key) = nlri.local_node_key() {
                        topo.intern(key);
                    }
                }
                Element::Link { metric } => topo.add_link(nlri, metric),
                Element::IpPrefix { metric } => topo.add_prefix(nlri, metric),
            }
        }
        checkpoint();

        // Size each adjacency list from its exact out-degree, then fill in
        // link order (the order per-link pushes used to produce).
        let mut degree: Vec<usize> = Vec::with_capacity(topo.node_keys.len());
        checkpoint();
        #[expect(
            clippy::same_item_push,
            reason = "a filled allocation would initialize every node in one checkpoint slice"
        )]
        for _ in &topo.node_keys {
            checkpoint();
            degree.push(0);
        }
        for link in &topo.links {
            checkpoint();
            degree[link.local.index()] += 1;
        }
        topo.adj = Vec::with_capacity(degree.len());
        checkpoint();
        for &out in &degree {
            checkpoint();
            topo.adj.push(Vec::with_capacity(out));
        }
        checkpoint();
        drop(degree);
        for link in &topo.links {
            checkpoint();
            topo.adj[link.local.index()].push((link.remote, link.cost));
        }
        checkpoint();
        #[cfg(test)]
        {
            rebuild_growth::record("orr_build_node_keys", reserved.0, topo.node_keys.capacity());
            rebuild_growth::record("orr_build_node_ix", reserved.1, topo.node_ix.capacity());
            rebuild_growth::record("orr_build_links", reserved.2, topo.links.capacity());
            rebuild_growth::record(
                "orr_build_addr_index",
                reserved.3,
                topo.addr_index.capacity(),
            );
            rebuild_growth::record(
                "orr_build_adjacency",
                topo.links.len(),
                topo.adj.iter().map(Vec::capacity).sum(),
            );
        }
        topo
    }

    fn intern(&mut self, key: BgpLsNodeKey) -> NodeIx {
        if let Some(&ix) = self.node_ix.get(&key) {
            return ix;
        }
        let ix = NodeIx(u32::try_from(self.node_keys.len()).expect("more than u32::MAX nodes"));
        self.node_keys.push(key.clone());
        self.node_ix.insert(key, ix);
        ix
    }

    fn add_link(&mut self, nlri: &BgpLsNlri, metric: Option<u32>) {
        let (Some(local_key), Some(remote_key)) = (nlri.local_node_key(), nlri.remote_node_key())
        else {
            return;
        };
        let local = self.intern(local_key);
        let remote = self.intern(remote_key);

        // Interface addresses resolve to the local node, neighbor
        // addresses to the remote node — regardless of link usability,
        // so an unmetered link still anchors NH resolution.
        let mut addresses = Vec::new();
        for (addr, node) in [
            (nlri.link_ipv4_interface_address().map(IpAddr::V4), local),
            (nlri.link_ipv6_interface_address().map(IpAddr::V6), local),
            (nlri.link_ipv4_neighbor_address().map(IpAddr::V4), remote),
            (nlri.link_ipv6_neighbor_address().map(IpAddr::V6), remote),
        ] {
            if let Some(addr) = addr {
                addresses.push(addr);
                self.addr_index
                    .entry(addr)
                    .and_modify(|owner| {
                        if self.node_keys[node.index()].as_bytes()
                            < self.node_keys[owner.index()].as_bytes()
                        {
                            *owner = node;
                        }
                    })
                    .or_insert(node);
            }
        }

        if let Some(cost) = metric {
            self.links.push(OrrLink {
                local,
                remote,
                cost,
                addresses,
                nlri: nlri.clone(),
            });
        }
    }

    fn add_prefix(&mut self, nlri: &BgpLsNlri, metric: u32) {
        let (Some(prefix), Some(node_key)) = (nlri.ip_reachability(), nlri.local_node_key()) else {
            return;
        };
        let node = self.intern(node_key);
        self.prefix_entries += 1;
        // The tries expose no reservation, so their node tables and each
        // prefix's advertiser list still grow by amortized reallocation
        // (a copy, never a rehash).
        match prefix {
            Prefix::V4(p) => {
                let net = Ipv4Net::new(p.addr, p.len).expect("ip_reachability validates length");
                self.prefix_v4.entry(net).or_default().push((node, metric));
            }
            Prefix::V6(p) => {
                let net = Ipv6Net::new(p.addr, p.len).expect("ip_reachability validates length");
                self.prefix_v6.entry(net).or_default().push((node, metric));
            }
        }
    }

    /// Number of interned nodes.
    #[must_use]
    pub fn node_count(&self) -> usize {
        self.node_keys.len()
    }

    /// Number of usable directed links.
    #[must_use]
    pub fn link_count(&self) -> usize {
        self.links.len()
    }

    /// Usable directed links.
    #[must_use]
    pub fn links(&self) -> &[OrrLink] {
        &self.links
    }

    /// Aggregate classification of inputs considered by this topology build.
    #[must_use]
    pub fn input_diagnostics(&self) -> OrrInputDiagnostics {
        self.input_diagnostics
    }

    /// Interned node keys, in index order.
    #[must_use]
    pub fn node_keys(&self) -> &[BgpLsNodeKey] {
        &self.node_keys
    }

    /// Display rows for the selected nodes. A node's outgoing usable link
    /// count is its adjacency length: `add_link` pushes one adjacency entry
    /// per usable link record, parallel links included.
    #[must_use]
    pub fn render_nodes<'a>(
        &self,
        keys: impl IntoIterator<Item = &'a BgpLsNodeKey>,
    ) -> Vec<OrrNodeSnapshot> {
        keys.into_iter()
            .map(|key| {
                let desc = NodeDescriptors::parse(key);
                OrrNodeSnapshot {
                    key_hex: hex(key.as_bytes()),
                    asn: desc.asn,
                    bgp_ls_id: desc.bgp_ls_id,
                    router_id_hex: desc.router_id.as_deref().map(hex).unwrap_or_default(),
                    link_count: self.node_ix(key).map_or(0, |ix| {
                        u32::try_from(self.adj[ix.index()].len()).unwrap_or(u32::MAX)
                    }),
                }
            })
            .collect()
    }

    /// Display rows for the selected links.
    #[must_use]
    pub fn render_links<'a>(
        &self,
        links: impl IntoIterator<Item = &'a OrrLink>,
    ) -> Vec<OrrLinkSnapshot> {
        let router_id_hex = |ix: NodeIx| {
            NodeDescriptors::parse(&self.node_keys[ix.index()])
                .router_id
                .as_deref()
                .map(hex)
                .unwrap_or_default()
        };
        links
            .into_iter()
            .map(|link| OrrLinkSnapshot {
                local_key_hex: hex(self.node_keys[link.local.index()].as_bytes()),
                local_router_id_hex: router_id_hex(link.local),
                remote_key_hex: hex(self.node_keys[link.remote.index()].as_bytes()),
                remote_router_id_hex: router_id_hex(link.remote),
                cost: link.cost,
                addresses: link.addresses.iter().map(ToString::to_string).collect(),
                nlri: link.nlri.clone(),
            })
            .collect()
    }

    /// The canonical key of an interned node.
    #[must_use]
    pub fn node_key(&self, node: NodeIx) -> Option<&BgpLsNodeKey> {
        self.node_keys.get(node.index())
    }

    /// Look up an interned node by canonical key.
    #[must_use]
    pub fn node_ix(&self, key: &BgpLsNodeKey) -> Option<NodeIx> {
        self.node_ix.get(key).copied()
    }

    /// Resolve an IP address to a topology node: (a) exact link
    /// interface/neighbor address hit; (b) longest-prefix match over
    /// Prefix NLRIs, picking the advertising node with the lowest prefix
    /// metric. `None` when the address matches no exact link address and
    /// no covering Prefix NLRI (a `0.0.0.0/0` / `::/0` Prefix NLRI, if
    /// advertised, IS a covering LPM match).
    ///
    /// Equal-metric ties break on the lowest canonical node key
    /// ([`BgpLsNodeKey`] bytes), so an ambiguous vantage resolves the
    /// same way across restarts regardless of the advertiser insertion
    /// order (which derives from hasher-dependent Adj-RIB-In iteration).
    #[must_use]
    pub fn resolve_node(&self, ip: IpAddr) -> Option<NodeIx> {
        self.resolve_node_with_checkpoint(ip, &mut || {})
    }

    /// [`Self::resolve_node`] with a checkpoint per covering advertiser.
    pub(crate) fn resolve_node_with_checkpoint(
        &self,
        ip: IpAddr,
        checkpoint: &mut impl FnMut(),
    ) -> Option<NodeIx> {
        if let Some(&ix) = self.addr_index.get(&ip) {
            return Some(ix);
        }
        self.prefix_lpm(ip)?
            .iter()
            .inspect(|_| checkpoint())
            .min_by(|(a_ix, a_metric), (b_ix, b_metric)| {
                a_metric.cmp(b_metric).then_with(|| {
                    self.node_keys[a_ix.index()]
                        .as_bytes()
                        .cmp(self.node_keys[b_ix.index()].as_bytes())
                })
            })
            .map(|&(ix, _)| ix)
    }

    fn prefix_lpm(&self, ip: IpAddr) -> Option<&[(NodeIx, u32)]> {
        match ip {
            IpAddr::V4(addr) => self
                .prefix_v4
                .get_lpm(&Ipv4Net::new(addr, 32).expect("/32 is a valid IPv4 length"))
                .map(|(_, advertisers)| advertisers.as_slice()),
            IpAddr::V6(addr) => self
                .prefix_v6
                .get_lpm(&Ipv6Net::new(addr, 128).expect("/128 is a valid IPv6 length"))
                .map(|(_, advertisers)| advertisers.as_slice()),
        }
    }

    /// Dijkstra shortest-path-first from `source` over usable links.
    /// Distances saturate at `u64::MAX`; unreachable nodes are absent
    /// from the result.
    #[must_use]
    pub fn spf(&self, source: NodeIx) -> SpfResult {
        self.spf_with_checkpoint(source, &mut || {})
    }

    /// [`Self::spf`] with a checkpoint per node initialized, heap pop and
    /// edge relaxed. The heap is reserved for its bound: one push for the
    /// source plus at most one per usable link.
    pub(crate) fn spf_with_checkpoint(
        &self,
        source: NodeIx,
        checkpoint: &mut impl FnMut(),
    ) -> SpfResult {
        let mut dist: Vec<Option<u64>> = Vec::with_capacity(self.node_keys.len());
        checkpoint();
        for _ in &self.node_keys {
            checkpoint();
            dist.push(None);
        }
        let mut heap: BinaryHeap<Reverse<(u64, u32)>> =
            BinaryHeap::with_capacity(self.links.len() + 1);
        checkpoint();
        #[cfg(test)]
        let reserved = (dist.capacity(), heap.capacity());
        if let Some(entry) = dist.get_mut(source.index()) {
            *entry = Some(0);
            heap.push(Reverse((0, source.0)));
        }
        while let Some(Reverse((d, ix))) = heap.pop() {
            checkpoint();
            if dist[ix as usize] != Some(d) {
                continue; // stale heap entry
            }
            for &(next, cost) in &self.adj[ix as usize] {
                checkpoint();
                let nd = d.saturating_add(u64::from(cost));
                if dist[next.index()].is_none_or(|current| nd < current) {
                    dist[next.index()] = Some(nd);
                    heap.push(Reverse((nd, next.0)));
                }
            }
        }
        #[cfg(test)]
        {
            rebuild_growth::record("orr_spf_dist", reserved.0, dist.capacity());
            rebuild_growth::record("orr_spf_heap", reserved.1, heap.capacity());
        }
        checkpoint();
        drop(heap);
        checkpoint();
        SpfResult {
            dist,
            nh_cache: Mutex::new(LruCache::new(
                NonZeroUsize::new(NH_COST_CACHE_CAPACITY).unwrap_or(NonZeroUsize::MIN),
            )),
        }
    }

    /// Canonical per-node distance surface of an SPF run: `(node key
    /// bytes, distance)` for every reachable node, sorted by key. Node
    /// indexes are interning-order-dependent (Adj-RIB-In iteration order
    /// is not stable across rebuilds), so change detection must compare
    /// key-addressed distances, never raw `dist` vectors.
    #[must_use]
    pub fn spf_signature(&self, spf: &SpfResult) -> Vec<(Vec<u8>, u64)> {
        self.spf_signature_with_checkpoint(spf, &mut || {})
    }

    /// [`Self::spf_signature`] with a checkpoint per node and per sort
    /// comparison, reserved for every node so collection never regrows.
    pub(crate) fn spf_signature_with_checkpoint(
        &self,
        spf: &SpfResult,
        checkpoint: &mut impl FnMut(),
    ) -> Vec<(Vec<u8>, u64)> {
        let mut signature: Vec<(Vec<u8>, u64)> = Vec::with_capacity(self.node_keys.len());
        checkpoint();
        #[cfg(test)]
        let reserved = signature.capacity();
        for (i, key) in self.node_keys.iter().enumerate() {
            checkpoint();
            if let Some(dist) = spf.dist.get(i).copied().flatten() {
                signature.push((key.as_bytes().to_vec(), dist));
            }
        }
        #[cfg(test)]
        rebuild_growth::record("orr_spf_signature", reserved, signature.capacity());
        // Keys are unique, so the unstable sort matches the stable order
        // without the stable sort's scratch allocation.
        signature.sort_unstable_by(|left, right| {
            checkpoint();
            left.cmp(right)
        });
        signature
    }

    /// Compare next-hop lookup inputs independently of node interning order.
    /// Node distances alone miss address ownership and prefix reachability
    /// changes, including Prefix Metric replacements.
    pub(crate) fn same_next_hop_lookup_with_checkpoint(
        &self,
        other: &Self,
        checkpoint: &mut impl FnMut(),
    ) -> bool {
        if self.addr_index.len() != other.addr_index.len()
            || !self.addr_index.iter().all(|(address, node)| {
                checkpoint();
                other.addr_index.get(address).is_some_and(|other_node| {
                    self.node_keys[node.index()] == other.node_keys[other_node.index()]
                })
            })
        {
            return false;
        }
        let mine = self.prefix_signature(checkpoint);
        let theirs = other.prefix_signature(checkpoint);
        let same = eq_with_checkpoint(&mine, &theirs, checkpoint);
        // Borrowed rows own nothing; releasing either buffer is one free.
        drop((mine, theirs));
        checkpoint();
        same
    }

    fn prefix_signature(&self, checkpoint: &mut impl FnMut()) -> Vec<(Prefix, &[u8], u32)> {
        let mut prefixes = Vec::with_capacity(self.prefix_entries);
        checkpoint();
        #[cfg(test)]
        let reserved = prefixes.capacity();
        for (net, advertisers) in &self.prefix_v4 {
            let prefix = Prefix::V4(Ipv4Prefix::new(net.addr(), net.prefix_len()));
            for &(node, metric) in advertisers {
                checkpoint();
                prefixes.push((prefix, self.node_keys[node.index()].as_bytes(), metric));
            }
        }
        for (net, advertisers) in &self.prefix_v6 {
            let prefix = Prefix::V6(Ipv6Prefix::new(net.addr(), net.prefix_len()));
            for &(node, metric) in advertisers {
                checkpoint();
                prefixes.push((prefix, self.node_keys[node.index()].as_bytes(), metric));
            }
        }
        #[cfg(test)]
        rebuild_growth::record("orr_prefix_signature", reserved, prefixes.capacity());
        prefixes.sort_unstable_by(|left, right| {
            checkpoint();
            left.cmp(right)
        });
        prefixes.dedup_by(|left, right| {
            checkpoint();
            left == right
        });
        prefixes
    }

    /// Release every owned element between checkpoints.
    pub(crate) fn retire_with(self, checkpoint: &mut impl FnMut()) {
        let Self {
            mut node_keys,
            mut node_ix,
            mut adj,
            mut links,
            mut addr_index,
            prefix_v4,
            prefix_v6,
            prefix_entries: _,
            input_diagnostics: _,
        } = self;
        crate::adj_rib_out::retire_hash_map(&mut node_ix, checkpoint);
        drop(node_ix);
        crate::adj_rib_out::retire_hash_map(&mut addr_index, checkpoint);
        drop(addr_index);
        crate::manager::retire_vec(&mut node_keys, checkpoint);
        crate::manager::retire_vec(&mut adj, checkpoint);
        crate::manager::retire_vec(&mut links, checkpoint);
        retire_prefix_map(prefix_v4, checkpoint);
        retire_prefix_map(prefix_v6, checkpoint);
    }

    /// Whole-topology snapshot, the oracle for the graph tests.
    #[cfg(test)]
    #[must_use]
    pub fn snapshot(&self) -> OrrTopologySnapshot {
        let nodes = self.render_nodes(&self.node_keys);
        let links = self.render_links(&self.links);

        let mut prefixes = Vec::new();
        for (net, advertisers) in &self.prefix_v4 {
            for &(node, metric) in advertisers {
                prefixes.push(OrrPrefixSnapshot {
                    prefix: net.to_string(),
                    node_key_hex: hex(self.node_keys[node.index()].as_bytes()),
                    metric,
                });
            }
        }
        for (net, advertisers) in &self.prefix_v6 {
            for &(node, metric) in advertisers {
                prefixes.push(OrrPrefixSnapshot {
                    prefix: net.to_string(),
                    node_key_hex: hex(self.node_keys[node.index()].as_bytes()),
                    metric,
                });
            }
        }

        OrrTopologySnapshot {
            nodes,
            links,
            prefixes,
        }
    }
}

/// SPF distance map from one vantage node, with a per-run next-hop cost
/// LRU (a rebuild produces a fresh `SpfResult`, so the cache can never go
/// stale against its topology). The cache is a `Mutex` (not `RefCell`)
/// only so the manager holding cached results stays `Sync`; access is
/// single-threaded and uncontended.
#[derive(Debug)]
pub struct SpfResult {
    dist: Vec<Option<u64>>,
    nh_cache: Mutex<LruCache<IpAddr, Option<u64>>>,
}

impl SpfResult {
    /// Distance from the vantage to `node`; `None` when unreachable.
    #[must_use]
    pub fn dist_to(&self, node: NodeIx) -> Option<u64> {
        self.dist.get(node.index()).copied().flatten()
    }

    /// Number of nodes reachable from the vantage (the vantage itself
    /// included).
    #[must_use]
    pub fn reachable_count(&self) -> usize {
        self.dist.iter().filter(|d| d.is_some()).count()
    }

    /// Interior cost from the vantage to a BGP next-hop: (a) exact link
    /// address hit yields the node distance; (b) longest-prefix match
    /// yields the min over advertisers of distance + prefix metric;
    /// (c) `None` — the caller must rank unknown-cost as least preferred.
    ///
    /// A `0.0.0.0/0` / `::/0` Prefix NLRI (an IGP default route carried in
    /// BGP-LS) is a legitimate covering match under (b): a next-hop with
    /// no more-specific match resolves to the default's advertiser at
    /// `distance + default-prefix metric`, exactly as ordinary LPM
    /// dictates. `None` (least-preferred) therefore means "no covering
    /// Prefix NLRI at all", not merely "no host/subnet route".
    ///
    /// `topo` must be the topology this SPF was computed over.
    #[must_use]
    pub fn cost_to(&self, topo: &OrrTopology, nh: IpAddr) -> Option<u64> {
        if let Ok(mut cache) = self.nh_cache.lock()
            && let Some(&cached) = cache.get(&nh)
        {
            return cached;
        }
        let cost = self.compute_cost(topo, nh);
        if let Ok(mut cache) = self.nh_cache.lock() {
            cache.put(nh, cost);
        }
        cost
    }

    fn compute_cost(&self, topo: &OrrTopology, nh: IpAddr) -> Option<u64> {
        if let Some(&ix) = topo.addr_index.get(&nh) {
            // Exact hit wins outright; an unreachable owner is a real
            // unknown-cost answer, not a fall-through to LPM.
            return self.dist_to(ix);
        }
        topo.prefix_lpm(nh)?
            .iter()
            .filter_map(|&(node, metric)| {
                self.dist_to(node)
                    .map(|d| d.saturating_add(u64::from(metric)))
            })
            .min()
    }
}

/// Whole-topology snapshot, the oracle for the graph tests.
#[cfg(test)]
#[derive(Debug, Clone, Default)]
pub struct OrrTopologySnapshot {
    /// Interned nodes in index order.
    pub nodes: Vec<OrrNodeSnapshot>,
    /// Usable directed links.
    pub links: Vec<OrrLinkSnapshot>,
    /// Prefix NLRI reachability entries.
    pub prefixes: Vec<OrrPrefixSnapshot>,
}

/// One topology node, display-ready.
#[derive(Debug, Clone)]
pub struct OrrNodeSnapshot {
    /// Full canonical node key, lowercase hex.
    pub key_hex: String,
    /// AS sub-TLV 512.
    pub asn: Option<u32>,
    /// BGP-LS Identifier sub-TLV 513.
    pub bgp_ls_id: Option<u32>,
    /// IGP Router-ID sub-TLV 515, lowercase hex; empty when absent.
    pub router_id_hex: String,
    /// Outgoing usable links.
    pub link_count: u32,
}

/// One usable directed link, display-ready.
#[derive(Debug, Clone)]
pub struct OrrLinkSnapshot {
    /// Local endpoint canonical key, lowercase hex.
    pub local_key_hex: String,
    /// Local endpoint IGP Router-ID, lowercase hex; empty when absent.
    pub local_router_id_hex: String,
    /// Remote endpoint canonical key, lowercase hex.
    pub remote_key_hex: String,
    /// Remote endpoint IGP Router-ID, lowercase hex; empty when absent.
    pub remote_router_id_hex: String,
    /// IGP Metric (TLV 1095).
    pub cost: u32,
    /// Link interface/neighbor addresses.
    pub addresses: Vec<String>,
    /// The Link NLRI that identifies this link among parallel links.
    pub nlri: BgpLsNlri,
}

/// One Prefix NLRI reachability entry, display-ready.
#[cfg(test)]
#[derive(Debug, Clone)]
pub struct OrrPrefixSnapshot {
    /// Advertised prefix in CIDR form.
    pub prefix: String,
    /// Advertising node canonical key, lowercase hex.
    pub node_key_hex: String,
    /// Prefix Metric (TLV 1155), 0 when absent.
    pub metric: u32,
}

/// Canonical distance signature of one SPF (see
/// [`OrrTopology::spf_signature`]).
pub(crate) type SpfSignature = Vec<(Vec<u8>, u64)>;

/// Cached ORR state held by the RIB manager beside the Loc-RIB: the
/// topology graph plus one SPF (and its canonical distance signature,
/// for change detection) per distinct configured vantage. Rebuilt whole by
/// `RibManager::recompute_orr` at every BGP-LS mutation seam; a client's
/// join or leave adds or drops one vantage's results over the topology held
/// here. Stays empty (zero steady-state cost) while no vantage is
/// configured.
#[derive(Debug, Default)]
pub struct OrrState {
    /// The topology the SPF results below were computed over.
    pub topology: OrrTopology,
    /// SPF result per resolved vantage IP. Unresolved vantages have no
    /// entry (unknown cost ⇒ least preferred, RFC 9107 §3.1).
    pub spf: HashMap<IpAddr, SpfResult>,
    /// Resolution outcome per configured vantage IP (resolved vantages
    /// also have an `spf` entry). Drives the status API and the
    /// resolved↔unresolved transition logging.
    pub resolved: HashMap<IpAddr, bool>,
    /// Canonical distance signature per resolved vantage (see
    /// [`OrrTopology::spf_signature`]); compared across rebuilds to
    /// detect which vantages' SPF surface actually changed.
    pub signatures: HashMap<IpAddr, SpfSignature>,
}

impl OrrState {
    /// True when no vantage state is held (the non-ORR steady state).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.resolved.is_empty() && self.spf.is_empty()
    }

    /// Release the topology, SPF results and signatures between checkpoints.
    pub(crate) fn retire_with(self, checkpoint: &mut impl FnMut()) {
        let Self {
            topology,
            mut spf,
            mut resolved,
            mut signatures,
        } = self;
        topology.retire_with(checkpoint);
        crate::adj_rib_out::retire_hash_map(&mut spf, checkpoint);
        drop(spf);
        crate::adj_rib_out::retire_hash_map(&mut resolved, checkpoint);
        drop(resolved);
        for (_, mut signature) in signatures.drain() {
            crate::manager::retire_vec(&mut signature, checkpoint);
        }
        drop(signatures);
        checkpoint();
    }
}

/// Serializable per-vantage status snapshot for `ListOrrStatus`.
#[derive(Debug, Clone, Default)]
pub struct OrrStatusSnapshot {
    /// One entry per distinct configured vantage IP.
    pub vantages: Vec<OrrVantageStatus>,
    /// Topology node total (the SPF input size).
    pub topology_nodes: u32,
    /// Topology usable-directed-link total.
    pub topology_links: u32,
    /// Default-topology input classification for the cached graph.
    pub input_diagnostics: OrrInputDiagnostics,
}

/// Status of one configured ORR vantage.
#[derive(Debug, Clone)]
pub struct OrrVantageStatus {
    /// The configured vantage IP (RFC 9107 IGP location).
    pub vantage: IpAddr,
    /// Whether the vantage resolved to a topology node.
    pub resolved: bool,
    /// Resolved node's canonical key, lowercase hex; empty when
    /// unresolved.
    pub node_key_hex: String,
    /// Resolved node's AS descriptor (sub-TLV 512).
    pub asn: Option<u32>,
    /// Resolved node's BGP-LS Identifier descriptor (sub-TLV 513).
    pub bgp_ls_id: Option<u32>,
    /// Resolved node's IGP Router-ID descriptor, lowercase hex; empty
    /// when absent or unresolved.
    pub router_id_hex: String,
    /// Nodes reachable from the vantage's SPF (0 when unresolved).
    pub reachable_nodes: u32,
    /// Established RR clients bound to this vantage, ordered by address
    /// and then by interface for peers sharing a link-local address.
    pub peers: Vec<crate::PeerEndpoint>,
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        })
}

/// Canonical BGP-LS topology fixtures shared across the ORR arc's tests
/// (the square topology here is the same shape the M76 interop injects).
#[cfg(test)]
pub(crate) mod fixtures {
    use crate::PeerId;
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::Instant;

    use bytes::Bytes;
    use rustbgpd_wire::{
        BGP_LS_TLV_AUTONOMOUS_SYSTEM, BGP_LS_TLV_IGP_METRIC, BGP_LS_TLV_IGP_ROUTER_ID,
        BGP_LS_TLV_IP_REACHABILITY, BGP_LS_TLV_IPV4_INTERFACE_ADDRESS,
        BGP_LS_TLV_IPV4_NEIGHBOR_ADDRESS, BGP_LS_TLV_IPV6_INTERFACE_ADDRESS,
        BGP_LS_TLV_IPV6_NEIGHBOR_ADDRESS, BGP_LS_TLV_LOCAL_NODE_DESCRIPTORS,
        BGP_LS_TLV_PREFIX_METRIC, BGP_LS_TLV_REMOTE_NODE_DESCRIPTORS, BgpLsNlri, BgpLsNlriType,
        BgpLsNodeKey, BgpLsTlv, PathAttribute, RawAttribute, encode_bgpls_tlvs,
    };

    use super::{BGP_LS_TLV_MULTI_TOPOLOGY_ID, PROTOCOL_ISIS_LEVEL_2};
    use crate::attr_set::AttrSet;
    use crate::route::{BgpLsFamily, BgpLsRibRoute, RouteOrigin};

    fn sub_tlvs(tlvs: &[BgpLsTlv]) -> Bytes {
        let mut bytes = Vec::new();
        encode_bgpls_tlvs(tlvs, &mut bytes).expect("fixture sub-TLVs encode");
        Bytes::from(bytes)
    }

    /// Node descriptors container for fixture node `id`: AS 64512 + a
    /// 6-byte IS-IS system-ID ending in `id`.
    pub(crate) fn node_container(id: u8) -> Bytes {
        sub_tlvs(&[
            BgpLsTlv::new(
                BGP_LS_TLV_AUTONOMOUS_SYSTEM,
                Bytes::from_static(&[0, 0, 0xfc, 0x00]),
            ),
            BgpLsTlv::new(
                BGP_LS_TLV_IGP_ROUTER_ID,
                Bytes::from(vec![0, 0, 0, 0, 0, id]),
            ),
        ])
    }

    pub(crate) fn build_nlri_protocol(
        nlri_type: BgpLsNlriType,
        protocol_id: u8,
        tlvs: &[BgpLsTlv],
    ) -> BgpLsNlri {
        let mut payload = vec![protocol_id];
        payload.extend_from_slice(&0_u64.to_be_bytes()); // identifier
        encode_bgpls_tlvs(tlvs, &mut payload).expect("fixture TLVs encode");
        BgpLsNlri::try_new(nlri_type, None, Bytes::from(payload)).expect("fixture NLRI fits")
    }

    fn build_nlri(nlri_type: BgpLsNlriType, tlvs: &[BgpLsTlv]) -> BgpLsNlri {
        build_nlri_protocol(nlri_type, PROTOCOL_ISIS_LEVEL_2, tlvs)
    }

    /// The canonical key of fixture node `id`.
    pub(crate) fn node_key(id: u8) -> BgpLsNodeKey {
        node_nlri(id)
            .local_node_key()
            .expect("fixture node has a key")
    }

    /// A Node NLRI for fixture node `id`.
    pub(crate) fn node_nlri(id: u8) -> BgpLsNlri {
        build_nlri(
            BgpLsNlriType::Node,
            &[BgpLsTlv::new(
                BGP_LS_TLV_LOCAL_NODE_DESCRIPTORS,
                node_container(id),
            )],
        )
    }

    /// An IPv4 interface-address link descriptor (TLV 259).
    pub(crate) fn v4_interface(addr: Ipv4Addr) -> BgpLsTlv {
        BgpLsTlv::new(
            BGP_LS_TLV_IPV4_INTERFACE_ADDRESS,
            Bytes::from(addr.octets().to_vec()),
        )
    }

    /// An IPv4 neighbor-address link descriptor (TLV 260).
    pub(crate) fn v4_neighbor(addr: Ipv4Addr) -> BgpLsTlv {
        BgpLsTlv::new(
            BGP_LS_TLV_IPV4_NEIGHBOR_ADDRESS,
            Bytes::from(addr.octets().to_vec()),
        )
    }

    /// An IPv6 interface-address link descriptor (TLV 261).
    pub(crate) fn v6_interface(addr: std::net::Ipv6Addr) -> BgpLsTlv {
        BgpLsTlv::new(
            BGP_LS_TLV_IPV6_INTERFACE_ADDRESS,
            Bytes::from(addr.octets().to_vec()),
        )
    }

    /// An IPv6 neighbor-address link descriptor (TLV 262).
    pub(crate) fn v6_neighbor(addr: std::net::Ipv6Addr) -> BgpLsTlv {
        BgpLsTlv::new(
            BGP_LS_TLV_IPV6_NEIGHBOR_ADDRESS,
            Bytes::from(addr.octets().to_vec()),
        )
    }

    /// A BGP-LS Attribute (type 29) carrying the given TLVs, kept as the
    /// raw `PathAttribute::Unknown` shape the daemon stores.
    pub(crate) fn bgp_ls_attribute(tlvs: &[BgpLsTlv]) -> PathAttribute {
        let mut bytes = Vec::new();
        encode_bgpls_tlvs(tlvs, &mut bytes).expect("fixture attribute encodes");
        PathAttribute::Unknown(RawAttribute {
            flags: 0x80, // optional non-transitive
            type_code: 29,
            data: Bytes::from(bytes),
        })
    }

    /// A 3-byte IGP Metric TLV (1095).
    pub(crate) fn igp_metric_tlv(metric: u32) -> BgpLsTlv {
        let be = metric.to_be_bytes();
        BgpLsTlv::new(
            BGP_LS_TLV_IGP_METRIC,
            Bytes::from(vec![be[1], be[2], be[3]]),
        )
    }

    pub(crate) fn rib_route(
        peer: Ipv4Addr,
        nlri: BgpLsNlri,
        attributes: Vec<PathAttribute>,
    ) -> BgpLsRibRoute {
        BgpLsRibRoute {
            family: BgpLsFamily::LinkState,
            nlri,
            next_hop: IpAddr::V4(peer),
            peer: PeerId::from_addr(IpAddr::V4(peer)),
            attributes: AttrSet::new(attributes),
            received_at: Instant::now(),
            origin_type: RouteOrigin::Ibgp,
            peer_router_id: peer,
            is_stale: false,
            is_llgr_stale: false,
            path_id: 0,
        }
    }

    /// Multi-Topology Identifier TLV 263 with the supplied raw 16-bit values.
    pub(crate) fn mt_id_tlv(ids: &[u16]) -> BgpLsTlv {
        BgpLsTlv::new(
            BGP_LS_TLV_MULTI_TOPOLOGY_ID,
            Bytes::from(
                ids.iter()
                    .flat_map(|id| id.to_be_bytes())
                    .collect::<Vec<_>>(),
            ),
        )
    }

    /// A Link NLRI route `local -> remote` with optional IGP metric and
    /// extra link descriptor TLVs (addresses).
    pub(crate) fn link_route(
        peer: Ipv4Addr,
        local: u8,
        remote: u8,
        metric: Option<u32>,
        extra_descriptors: &[BgpLsTlv],
    ) -> BgpLsRibRoute {
        let mut tlvs = vec![
            BgpLsTlv::new(BGP_LS_TLV_LOCAL_NODE_DESCRIPTORS, node_container(local)),
            BgpLsTlv::new(BGP_LS_TLV_REMOTE_NODE_DESCRIPTORS, node_container(remote)),
        ];
        tlvs.extend_from_slice(extra_descriptors);
        let attributes = metric
            .map(|m| vec![bgp_ls_attribute(&[igp_metric_tlv(m)])])
            .unwrap_or_default();
        rib_route(peer, build_nlri(BgpLsNlriType::Link, &tlvs), attributes)
    }

    /// An IPv4 Topology Prefix NLRI route advertised by fixture node
    /// `node`, with an optional Prefix Metric (TLV 1155).
    pub(crate) fn prefix_route(
        peer: Ipv4Addr,
        node: u8,
        prefix: Ipv4Addr,
        prefix_len: u8,
        metric: Option<u32>,
    ) -> BgpLsRibRoute {
        let mut reach = vec![prefix_len];
        reach.extend_from_slice(&prefix.octets()[..usize::from(prefix_len.div_ceil(8))]);
        let tlvs = vec![
            BgpLsTlv::new(BGP_LS_TLV_LOCAL_NODE_DESCRIPTORS, node_container(node)),
            BgpLsTlv::new(BGP_LS_TLV_IP_REACHABILITY, Bytes::from(reach)),
        ];
        let attributes = metric
            .map(|m| {
                vec![bgp_ls_attribute(&[BgpLsTlv::new(
                    BGP_LS_TLV_PREFIX_METRIC,
                    Bytes::from(m.to_be_bytes().to_vec()),
                )])]
            })
            .unwrap_or_default();
        rib_route(
            peer,
            build_nlri(BgpLsNlriType::Ipv4TopologyPrefix, &tlvs),
            attributes,
        )
    }

    /// Fixture node ids for the square topology.
    pub(crate) const A: u8 = 1;
    /// Node B.
    pub(crate) const B: u8 = 2;
    /// Node X.
    pub(crate) const X: u8 = 3;
    /// Node Y.
    pub(crate) const Y: u8 = 4;

    /// THE arc-wide square topology: A→X=1, A→Y=10, B→X=10, B→Y=1.
    /// Interface addresses are 10.0.{local}.{remote} (map to the local
    /// node), neighbor addresses 10.0.{remote}.{local} (map to the remote
    /// node). Same shape as the M76 interop injection.
    pub(crate) fn square_topology(peer: Ipv4Addr) -> Vec<BgpLsRibRoute> {
        [(A, X, 1), (A, Y, 10), (B, X, 10), (B, Y, 1)]
            .into_iter()
            .map(|(local, remote, cost)| {
                link_route(
                    peer,
                    local,
                    remote,
                    Some(cost),
                    &[
                        v4_interface(Ipv4Addr::new(10, 0, local, remote)),
                        v4_neighbor(Ipv4Addr::new(10, 0, remote, local)),
                    ],
                )
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use super::fixtures::*;
    use super::*;
    use bytes::Bytes;
    use rustbgpd_wire::{
        BGP_LS_TLV_IP_REACHABILITY, BGP_LS_TLV_LOCAL_NODE_DESCRIPTORS, BGP_LS_TLV_PREFIX_METRIC,
        BGP_LS_TLV_REMOTE_NODE_DESCRIPTORS, RawAttribute,
    };

    const PEER1: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 1);
    const PEER2: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 2);

    fn square() -> OrrTopology {
        let routes = square_topology(PEER1);
        OrrTopology::build(routes.iter())
    }

    fn ix(topo: &OrrTopology, id: u8) -> NodeIx {
        topo.node_ix(&node_key(id)).expect("fixture node interned")
    }

    fn link_nlri(protocol_id: u8, mt_tlvs: &[BgpLsTlv]) -> BgpLsNlri {
        let mut descriptors = vec![
            BgpLsTlv::new(BGP_LS_TLV_LOCAL_NODE_DESCRIPTORS, node_container(A)),
            BgpLsTlv::new(BGP_LS_TLV_REMOTE_NODE_DESCRIPTORS, node_container(X)),
        ];
        descriptors.extend_from_slice(mt_tlvs);
        build_nlri_protocol(BgpLsNlriType::Link, protocol_id, &descriptors)
    }

    fn node_nlri_with_descriptors(protocol_id: u8, extra: &[BgpLsTlv]) -> BgpLsNlri {
        let mut descriptors = vec![BgpLsTlv::new(
            BGP_LS_TLV_LOCAL_NODE_DESCRIPTORS,
            node_container(A),
        )];
        descriptors.extend_from_slice(extra);
        build_nlri_protocol(BgpLsNlriType::Node, protocol_id, &descriptors)
    }

    fn prefix_nlri(protocol_id: u8, node: u8, mt: Option<BgpLsTlv>) -> BgpLsNlri {
        let mut descriptors = vec![BgpLsTlv::new(
            BGP_LS_TLV_LOCAL_NODE_DESCRIPTORS,
            node_container(node),
        )];
        if let Some(mt) = mt {
            descriptors.push(mt);
        }
        descriptors.push(BgpLsTlv::new(
            BGP_LS_TLV_IP_REACHABILITY,
            Bytes::from_static(&[24, 203, 0, 113]),
        ));
        build_nlri_protocol(BgpLsNlriType::Ipv4TopologyPrefix, protocol_id, &descriptors)
    }

    fn mt_link_route(
        peer: Ipv4Addr,
        local: u8,
        remote: u8,
        metric: u32,
        mt_id: u16,
        extra_descriptors: &[BgpLsTlv],
    ) -> BgpLsRibRoute {
        let mut descriptors = vec![
            BgpLsTlv::new(BGP_LS_TLV_LOCAL_NODE_DESCRIPTORS, node_container(local)),
            BgpLsTlv::new(BGP_LS_TLV_REMOTE_NODE_DESCRIPTORS, node_container(remote)),
        ];
        descriptors.extend_from_slice(extra_descriptors);
        descriptors.push(mt_id_tlv(&[mt_id]));
        rib_route(
            peer,
            build_nlri_protocol(BgpLsNlriType::Link, PROTOCOL_ISIS_LEVEL_2, &descriptors),
            vec![bgp_ls_attribute(&[igp_metric_tlv(metric)])],
        )
    }

    fn mt_prefix_route(
        peer: Ipv4Addr,
        node: u8,
        prefix: Ipv4Addr,
        prefix_len: u8,
        metric: u32,
        mt_id: u16,
    ) -> BgpLsRibRoute {
        let mut reach = vec![prefix_len];
        reach.extend_from_slice(&prefix.octets()[..usize::from(prefix_len.div_ceil(8))]);
        rib_route(
            peer,
            build_nlri_protocol(
                BgpLsNlriType::Ipv4TopologyPrefix,
                PROTOCOL_ISIS_LEVEL_2,
                &[
                    BgpLsTlv::new(BGP_LS_TLV_LOCAL_NODE_DESCRIPTORS, node_container(node)),
                    mt_id_tlv(&[mt_id]),
                    BgpLsTlv::new(BGP_LS_TLV_IP_REACHABILITY, Bytes::from(reach)),
                ],
            ),
            vec![bgp_ls_attribute(&[BgpLsTlv::new(
                BGP_LS_TLV_PREFIX_METRIC,
                Bytes::from(metric.to_be_bytes().to_vec()),
            )])],
        )
    }

    fn malformed_attribute() -> PathAttribute {
        PathAttribute::Unknown(RawAttribute {
            flags: 0x80,
            type_code: BGP_LS_ATTRIBUTE_TYPE_CODE,
            data: Bytes::from_static(&[0x01, 0x07, 0x00]),
        })
    }

    fn classify(nlri: BgpLsNlri, attributes: Vec<PathAttribute>) -> InputClassification {
        let route = rib_route(PEER1, nlri, attributes);
        let attributes = attribute_tlvs(&route);
        let attributes = match &attributes {
            Ok(tlvs) => Ok(tlvs.as_deref()),
            Err(()) => Err(()),
        };
        classify_input(&route.nlri, attributes)
    }

    fn raw_tlv(type_code: u16, value: &[u8]) -> BgpLsTlv {
        BgpLsTlv::new(type_code, Bytes::copy_from_slice(value))
    }

    fn ipv6_prefix_route(peer: Ipv4Addr, attributes: &[BgpLsTlv]) -> BgpLsRibRoute {
        rib_route(
            peer,
            build_nlri_protocol(
                BgpLsNlriType::Ipv6TopologyPrefix,
                PROTOCOL_ISIS_LEVEL_2,
                &[
                    BgpLsTlv::new(BGP_LS_TLV_LOCAL_NODE_DESCRIPTORS, node_container(X)),
                    raw_tlv(
                        BGP_LS_TLV_IP_REACHABILITY,
                        &[48, 0x20, 1, 0x0d, 0xb8, 0xca, 0xfe],
                    ),
                ],
            ),
            vec![bgp_ls_attribute(attributes)],
        )
    }

    fn srv6_locator_tlv() -> BgpLsTlv {
        // RFC 9514 §5.1: flags, algorithm, reserved, locator metric.
        raw_tlv(BGP_LS_TLV_SRV6_LOCATOR, &[0, 0, 0, 0, 0, 0, 0, 7])
    }

    #[test]
    fn unknown_nlri_is_ignored_and_uncounted() {
        let nlri = BgpLsNlri::try_new(
            BgpLsNlriType::Unknown(65_000),
            None,
            Bytes::from_static(&[0xde, 0xad, 0xbe, 0xef]),
        )
        .expect("opaque unknown NLRI is valid");
        assert_eq!(
            classify(nlri.clone(), vec![]),
            InputClassification::IgnoredUnknown
        );

        let route = rib_route(PEER1, nlri, vec![]);
        let topology = OrrTopology::build(std::iter::once(&route));
        assert_eq!(topology.input_diagnostics(), OrrInputDiagnostics::default());
        assert_eq!(topology.node_count(), 0);
        assert_eq!(topology.link_count(), 0);
    }

    #[test]
    fn link_and_prefix_mt_id_classification_is_protocol_strict() {
        assert_eq!(
            classify(link_nlri(99, &[]), vec![]),
            InputClassification::IncludedDefault,
            "absent MT-ID is default without interpreting protocol-id"
        );
        for protocol in [PROTOCOL_ISIS_LEVEL_1, PROTOCOL_ISIS_LEVEL_2] {
            assert_eq!(
                classify(link_nlri(protocol, &[mt_id_tlv(&[0xf000])]), vec![]),
                InputClassification::IncludedDefault,
                "IS-IS reserved bits are ignored"
            );
            assert_eq!(
                classify(link_nlri(protocol, &[mt_id_tlv(&[2])]), vec![]),
                InputClassification::ExcludedNonDefault
            );
        }
        for protocol in [PROTOCOL_OSPFV2, PROTOCOL_OSPFV3] {
            assert_eq!(
                classify(link_nlri(protocol, &[mt_id_tlv(&[0])]), vec![]),
                InputClassification::IncludedDefault
            );
            assert_eq!(
                classify(link_nlri(protocol, &[mt_id_tlv(&[2])]), vec![]),
                InputClassification::ExcludedNonDefault
            );
            assert_eq!(
                classify(link_nlri(protocol, &[mt_id_tlv(&[128])]), vec![]),
                InputClassification::MalformedTopology
            );
        }
        assert_eq!(
            classify(link_nlri(99, &[mt_id_tlv(&[0])]), vec![]),
            InputClassification::MalformedTopology
        );
        assert_eq!(
            classify(
                prefix_nlri(PROTOCOL_ISIS_LEVEL_2, A, Some(mt_id_tlv(&[3]))),
                vec![]
            ),
            InputClassification::ExcludedNonDefault
        );
        assert_eq!(
            classify(prefix_nlri(99, A, None), vec![]),
            InputClassification::IncludedDefault
        );
        assert_eq!(
            classify(
                prefix_nlri(PROTOCOL_ISIS_LEVEL_2, A, Some(mt_id_tlv(&[0]))),
                vec![]
            ),
            InputClassification::IncludedDefault
        );
    }

    #[test]
    fn link_mt_id_shape_and_placement_fail_closed() {
        assert_eq!(
            classify(
                link_nlri(PROTOCOL_ISIS_LEVEL_2, &[mt_id_tlv(&[0]), mt_id_tlv(&[0])]),
                vec![]
            ),
            InputClassification::MalformedTopology
        );
        assert_eq!(
            classify(
                link_nlri(PROTOCOL_ISIS_LEVEL_2, &[mt_id_tlv(&[0, 2])]),
                vec![]
            ),
            InputClassification::MalformedTopology
        );
        assert_eq!(
            classify(
                link_nlri(
                    PROTOCOL_ISIS_LEVEL_2,
                    &[raw_tlv(BGP_LS_TLV_MULTI_TOPOLOGY_ID, &[0])]
                ),
                vec![]
            ),
            InputClassification::MalformedTopology
        );
        for value in [&[][..], &[0, 0, 0][..]] {
            assert_eq!(
                classify(
                    link_nlri(
                        PROTOCOL_ISIS_LEVEL_2,
                        &[raw_tlv(BGP_LS_TLV_MULTI_TOPOLOGY_ID, value)]
                    ),
                    vec![]
                ),
                InputClassification::MalformedTopology
            );
        }
        assert_eq!(
            classify(
                link_nlri(PROTOCOL_ISIS_LEVEL_2, &[]),
                vec![bgp_ls_attribute(&[mt_id_tlv(&[0])])]
            ),
            InputClassification::MalformedTopology,
            "TLV 263 belongs in Link/Prefix descriptors, not Attribute 29"
        );
    }

    #[test]
    fn node_mt_id_uses_only_attribute_29_and_accepts_default_membership() {
        let node = node_nlri_with_descriptors(99, &[]);
        assert_eq!(
            classify(node.clone(), vec![]),
            InputClassification::IncludedDefault,
            "absent Node MT-ID is default without interpreting protocol-id"
        );
        let node = node_nlri_with_descriptors(PROTOCOL_ISIS_LEVEL_2, &[]);
        assert_eq!(
            classify(node.clone(), vec![bgp_ls_attribute(&[mt_id_tlv(&[0, 2])])]),
            InputClassification::IncludedDefault
        );
        assert_eq!(
            classify(node.clone(), vec![bgp_ls_attribute(&[mt_id_tlv(&[2, 3])])]),
            InputClassification::ExcludedNonDefault
        );
        assert_eq!(
            classify(
                node.clone(),
                vec![bgp_ls_attribute(&[mt_id_tlv(&[0]), mt_id_tlv(&[2])])]
            ),
            InputClassification::MalformedTopology
        );
        assert_eq!(
            classify(
                node_nlri_with_descriptors(PROTOCOL_ISIS_LEVEL_2, &[mt_id_tlv(&[0])]),
                vec![]
            ),
            InputClassification::MalformedTopology,
            "Node descriptor MT-ID is invalid placement"
        );
        for malformed in [
            raw_tlv(BGP_LS_TLV_MULTI_TOPOLOGY_ID, &[]),
            raw_tlv(BGP_LS_TLV_MULTI_TOPOLOGY_ID, &[0]),
        ] {
            assert_eq!(
                classify(
                    node.clone(),
                    vec![bgp_ls_attribute(std::slice::from_ref(&malformed))]
                ),
                InputClassification::MalformedTopology
            );
        }
        assert_eq!(
            classify(
                node_nlri_with_descriptors(99, &[]),
                vec![bgp_ls_attribute(&[mt_id_tlv(&[0])])]
            ),
            InputClassification::MalformedTopology,
            "an unknown protocol cannot interpret Node MT membership"
        );
        assert_eq!(
            classify(
                node_nlri_with_descriptors(PROTOCOL_OSPFV2, &[]),
                vec![bgp_ls_attribute(&[mt_id_tlv(&[128])])]
            ),
            InputClassification::MalformedTopology,
            "OSPF Node membership rejects reserved high bits"
        );
    }

    #[test]
    fn malformed_descriptor_precedes_malformed_attribute_29() {
        let mut payload = vec![PROTOCOL_ISIS_LEVEL_2];
        payload.extend_from_slice(&0_u64.to_be_bytes());
        payload.extend_from_slice(&[0x01, 0x00, 0x00]);
        let nlri = BgpLsNlri::try_new(BgpLsNlriType::Link, None, Bytes::from(payload)).unwrap();
        assert_eq!(
            classify(nlri, vec![malformed_attribute()]),
            InputClassification::MalformedTopology
        );
        assert_eq!(
            classify(
                link_nlri(PROTOCOL_ISIS_LEVEL_2, &[]),
                vec![malformed_attribute()]
            ),
            InputClassification::MalformedAttribute29
        );
        let valid_attribute = bgp_ls_attribute(&[]);
        assert_eq!(
            classify(
                link_nlri(PROTOCOL_ISIS_LEVEL_2, &[]),
                vec![valid_attribute.clone(), valid_attribute]
            ),
            InputClassification::MalformedAttribute29,
            "duplicate Attribute 29 is fail-closed"
        );
    }

    #[test]
    fn ignored_flex_is_kind_aware_and_prefix_sid_shape_strict() {
        let node = node_nlri_with_descriptors(PROTOCOL_ISIS_LEVEL_2, &[]);
        assert_eq!(
            classify(
                node.clone(),
                vec![bgp_ls_attribute(&[raw_tlv(
                    BGP_LS_TLV_FLEX_ALGO_DEFINITION,
                    &[128, 0, 0, 0]
                )])]
            ),
            InputClassification::DefaultWithIgnoredFlexAlgo
        );
        assert_eq!(
            classify(
                node.clone(),
                vec![bgp_ls_attribute(&[raw_tlv(
                    BGP_LS_TLV_SR_ALGORITHM,
                    &[0, 1]
                )])]
            ),
            InputClassification::IncludedDefault,
            "standard SR algorithms are not Flex-Algorithm input"
        );
        assert_eq!(
            classify(
                node.clone(),
                vec![bgp_ls_attribute(&[raw_tlv(
                    BGP_LS_TLV_SR_ALGORITHM,
                    &[0, 128]
                )])]
            ),
            InputClassification::DefaultWithIgnoredFlexAlgo
        );
        assert_eq!(
            classify(
                node.clone(),
                vec![bgp_ls_attribute(&[raw_tlv(
                    BGP_LS_TLV_FLEX_ALGO_PREFIX_METRIC,
                    &[128, 0, 0, 0, 0, 0, 0, 1]
                )])]
            ),
            InputClassification::IncludedDefault,
            "FAPM is a Prefix attribute, not a Node Flex signal"
        );

        let prefix = prefix_nlri(PROTOCOL_ISIS_LEVEL_2, A, None);
        assert_eq!(
            classify(
                prefix.clone(),
                vec![bgp_ls_attribute(&[raw_tlv(
                    BGP_LS_TLV_FLEX_ALGO_PREFIX_METRIC,
                    &[128, 0, 0, 0, 0, 0, 0, 1]
                )])]
            ),
            InputClassification::DefaultWithIgnoredFlexAlgo
        );
        for len in [7_usize, 8] {
            let mut value = vec![0; len];
            value[1] = 128;
            assert_eq!(
                classify(
                    prefix.clone(),
                    vec![bgp_ls_attribute(&[raw_tlv(BGP_LS_TLV_PREFIX_SID, &value)])]
                ),
                InputClassification::DefaultWithIgnoredFlexAlgo
            );
        }
        assert_eq!(
            classify(
                prefix.clone(),
                vec![bgp_ls_attribute(&[raw_tlv(
                    BGP_LS_TLV_PREFIX_SID,
                    &[0, 128]
                )])]
            ),
            InputClassification::IncludedDefault,
            "short Prefix-SID values are not interpreted"
        );
        assert_eq!(
            classify(
                link_nlri(PROTOCOL_ISIS_LEVEL_2, &[]),
                vec![bgp_ls_attribute(&[raw_tlv(
                    BGP_LS_TLV_FLEX_ALGO_DEFINITION,
                    &[128, 0, 0, 0]
                )])]
            ),
            InputClassification::IncludedDefault,
            "Link objects do not own FAD/FAPM/SR-Algorithm/Prefix-SID"
        );
    }

    #[test]
    fn diagnostics_are_input_level_saturating_and_flex_is_subset() {
        let nlri = node_nlri_with_descriptors(PROTOCOL_ISIS_LEVEL_2, &[]);
        let attributes = vec![bgp_ls_attribute(&[raw_tlv(
            BGP_LS_TLV_FLEX_ALGO_DEFINITION,
            &[128, 0, 0, 0],
        )])];
        let routes = [
            rib_route(PEER1, nlri.clone(), attributes.clone()),
            rib_route(PEER2, nlri, attributes),
        ];
        let diagnostics = OrrTopology::build(routes.iter()).input_diagnostics();
        assert_eq!(diagnostics.included_default, 2, "counted before dedup");
        assert_eq!(diagnostics.default_with_ignored_flex_algo, 2);

        let mut diagnostics = OrrInputDiagnostics {
            included_default: u64::MAX,
            ..OrrInputDiagnostics::default()
        };
        diagnostics.record(InputClassification::IncludedDefault);
        assert_eq!(diagnostics.included_default, u64::MAX);
    }

    #[test]
    fn diagnostic_transitions_are_presence_based_and_severity_aware() {
        let baseline = OrrInputDiagnostics {
            excluded_nondefault: 2,
            ..OrrInputDiagnostics::default()
        };
        assert_eq!(
            input_diagnostics_transition(
                baseline,
                OrrInputDiagnostics {
                    excluded_nondefault: 9,
                    ..OrrInputDiagnostics::default()
                }
            ),
            None,
            "positive count changes do not retrigger a transition"
        );
        assert_eq!(
            input_diagnostics_transition(
                OrrInputDiagnostics {
                    excluded_nondefault: 1,
                    malformed_topology: 1,
                    ..OrrInputDiagnostics::default()
                },
                OrrInputDiagnostics {
                    excluded_nondefault: 1,
                    ..OrrInputDiagnostics::default()
                }
            ),
            Some(OrrInputTransition::ExclusionsCleared),
            "a partial exclusion recovery is informational"
        );
        assert_eq!(
            input_diagnostics_transition(
                OrrInputDiagnostics {
                    excluded_nondefault: 1,
                    ..OrrInputDiagnostics::default()
                },
                OrrInputDiagnostics {
                    malformed_topology: 1,
                    ..OrrInputDiagnostics::default()
                }
            ),
            Some(OrrInputTransition::ExclusionsActivated),
            "an activation wins when another bucket clears in the same rebuild"
        );
        assert_eq!(
            input_diagnostics_transition(
                OrrInputDiagnostics {
                    excluded_nondefault: 1,
                    ..OrrInputDiagnostics::default()
                },
                OrrInputDiagnostics {
                    excluded_nondefault: 1,
                    default_with_ignored_flex_algo: 1,
                    ..OrrInputDiagnostics::default()
                }
            ),
            Some(OrrInputTransition::FlexChanged),
            "Flex transitions remain informational while exclusions are active"
        );
    }

    #[test]
    fn nondefault_link_cannot_compete_with_default_topology() {
        for excluded_first in [true, false] {
            let excluded = mt_link_route(PEER1, A, X, 1, 2, &[]);
            let default = link_route(PEER2, A, X, Some(50), &[]);
            let routes = if excluded_first {
                vec![excluded, default]
            } else {
                vec![default, excluded]
            };
            let topology = OrrTopology::build(routes.iter());
            assert_eq!(topology.node_count(), 2);
            assert_eq!(topology.link_count(), 1);
            assert_eq!(topology.links()[0].cost, 50);
            assert_eq!(
                topology.spf(ix(&topology, A)).dist_to(ix(&topology, X)),
                Some(50)
            );
            assert_eq!(
                topology.input_diagnostics(),
                OrrInputDiagnostics {
                    included_default: 1,
                    excluded_nondefault: 1,
                    ..OrrInputDiagnostics::default()
                }
            );
        }
    }

    #[test]
    fn nondefault_prefix_cannot_compete_with_default_topology() {
        let mut routes = square_topology(PEER1);
        routes.push(mt_prefix_route(
            PEER1,
            Y,
            Ipv4Addr::new(192, 0, 2, 0),
            24,
            1,
            2,
        ));
        routes.push(prefix_route(
            PEER2,
            X,
            Ipv4Addr::new(192, 0, 2, 0),
            24,
            Some(50),
        ));
        let topology = OrrTopology::build(routes.iter());
        let address = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99));
        assert_eq!(topology.resolve_node(address), Some(ix(&topology, X)));
        assert_eq!(
            topology.spf(ix(&topology, A)).cost_to(&topology, address),
            Some(51),
            "only A-to-X default cost plus the classic default prefix metric applies"
        );
        assert_eq!(topology.input_diagnostics().excluded_nondefault, 1);
    }

    #[test]
    fn exact_address_shared_between_isis_levels_resolves_by_key_not_arrival() {
        let address = Ipv4Addr::new(10, 255, 0, 1);
        let link = |level| rib_route(PEER1, link_nlri(level, &[v4_interface(address)]), vec![]);
        let mut routes = [link(PROTOCOL_ISIS_LEVEL_2), link(PROTOCOL_ISIS_LEVEL_1)];
        let expected = routes[1].nlri.local_node_key().unwrap();
        for _ in 0..2 {
            let topology = OrrTopology::build(routes.iter());
            let owner = topology.resolve_node(IpAddr::V4(address)).unwrap();
            assert_eq!(topology.node_key(owner), Some(&expected));
            routes.reverse();
        }
    }

    #[test]
    fn excluded_link_never_claims_nodes_or_addresses_regardless_of_order() {
        let shared = Ipv4Addr::new(10, 255, 0, 1);
        for excluded_first in [true, false] {
            let excluded = mt_link_route(PEER1, A, X, 1, 2, &[v4_interface(shared)]);
            let default = link_route(PEER2, B, Y, Some(10), &[v4_interface(shared)]);
            let routes = if excluded_first {
                vec![excluded, default]
            } else {
                vec![default, excluded]
            };
            let topology = OrrTopology::build(routes.iter());
            assert_eq!(topology.node_count(), 2);
            assert!(topology.node_ix(&node_key(A)).is_none());
            assert!(topology.node_ix(&node_key(X)).is_none());
            assert_eq!(
                topology.resolve_node(IpAddr::V4(shared)),
                Some(ix(&topology, B))
            );
        }
    }

    #[test]
    fn nondefault_only_input_builds_an_empty_graph() {
        let routes = [
            mt_link_route(
                PEER1,
                A,
                X,
                1,
                2,
                &[v4_interface(Ipv4Addr::new(10, 255, 0, 2))],
            ),
            mt_prefix_route(PEER1, X, Ipv4Addr::new(192, 0, 2, 0), 24, 0, 2),
        ];
        let topology = OrrTopology::build(routes.iter());
        assert_eq!(topology.node_count(), 0);
        assert_eq!(topology.link_count(), 0);
        assert_eq!(
            topology.resolve_node(IpAddr::V4(Ipv4Addr::new(10, 255, 0, 2))),
            None
        );
        assert_eq!(topology.input_diagnostics().excluded_nondefault, 2);
        assert_eq!(
            topology.resolve_node(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
            None
        );
    }

    #[test]
    fn malformed_attribute_29_never_contributes_any_graph_surface() {
        let link = rib_route(
            PEER1,
            link_nlri(
                PROTOCOL_ISIS_LEVEL_2,
                &[v4_interface(Ipv4Addr::new(10, 255, 0, 3))],
            ),
            vec![malformed_attribute()],
        );
        let routes = [
            rib_route(
                PEER1,
                node_nlri_with_descriptors(PROTOCOL_ISIS_LEVEL_2, &[]),
                vec![malformed_attribute()],
            ),
            link,
            rib_route(
                PEER1,
                prefix_nlri(PROTOCOL_ISIS_LEVEL_2, X, None),
                vec![malformed_attribute()],
            ),
        ];
        let topology = OrrTopology::build(routes.iter());
        assert_eq!(topology.node_count(), 0);
        assert_eq!(topology.link_count(), 0);
        assert_eq!(
            topology.resolve_node(IpAddr::V4(Ipv4Addr::new(10, 255, 0, 3))),
            None
        );
        assert_eq!(
            topology.resolve_node(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))),
            None
        );
        assert_eq!(topology.input_diagnostics().malformed_attribute_29, 3);
    }

    #[test]
    fn flex_prefix_metric_is_inert_but_classic_metric_remains_usable() {
        let mut routes = square_topology(PEER1);
        let nlri = prefix_nlri(PROTOCOL_ISIS_LEVEL_2, X, None);
        routes.push(rib_route(
            PEER1,
            nlri,
            vec![bgp_ls_attribute(&[
                BgpLsTlv::new(
                    BGP_LS_TLV_PREFIX_METRIC,
                    Bytes::from(50_u32.to_be_bytes().to_vec()),
                ),
                raw_tlv(
                    BGP_LS_TLV_FLEX_ALGO_PREFIX_METRIC,
                    &[128, 0, 0, 0, 0, 0, 0, 1],
                ),
            ])],
        ));
        let topology = OrrTopology::build(routes.iter());
        let address = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
        assert_eq!(
            topology.spf(ix(&topology, A)).cost_to(&topology, address),
            Some(51)
        );
        assert_eq!(topology.input_diagnostics().included_default, 5);
        assert_eq!(
            topology.input_diagnostics().default_with_ignored_flex_algo,
            1
        );
    }

    #[test]
    fn rfc_rule_orr_ignores_reserved_node_link_and_prefix_flags() {
        // An isolated node makes exclusion observable even if a link could
        // otherwise have supplied its endpoints without any Node NLRI.
        for (node, link, prefix) in [(0, 0, 0), (1, 0, 0), (0, 0x3f, 0), (0, 0, 0x0f)] {
            let flag = |ty, bits| BgpLsTlv::new(ty, Bytes::from(vec![bits]));
            let node = rib_route(
                PEER1,
                node_nlri(B),
                vec![bgp_ls_attribute(&[flag(1024, node)])],
            );
            let mut link_route = link_route(PEER1, A, X, None, &[]);
            link_route.attributes = crate::attr_set::AttrSet::new(vec![bgp_ls_attribute(&[
                flag(1094, link),
                igp_metric_tlv(7),
            ])]);
            let address = Ipv4Addr::new(192, 0, 2, 7);
            let mut reach = prefix_route(PEER1, X, address, 32, None);
            reach.attributes = crate::attr_set::AttrSet::new(vec![bgp_ls_attribute(&[
                flag(1152, prefix),
                BgpLsTlv::new(BGP_LS_TLV_PREFIX_METRIC, Bytes::from_static(&[0, 0, 0, 5])),
            ])]);
            let routes = [node, link_route, reach];
            let topo = OrrTopology::build(routes.iter());
            assert!(topo.node_ix(&node_key(B)).is_some());
            let spf = topo.spf(ix(&topo, A));
            assert_eq!(spf.dist_to(ix(&topo, X)), Some(7));
            assert_eq!(spf.cost_to(&topo, address.into()), Some(12));
        }
    }

    #[test]
    fn topology_builds_nodes_from_link_endpoints_without_node_nlris() {
        let topo = square();
        assert_eq!(topo.node_count(), 4);
        assert_eq!(topo.link_count(), 4);
        for id in [A, B, X, Y] {
            assert!(topo.node_ix(&node_key(id)).is_some(), "node {id} interned");
        }
    }

    #[test]
    fn spf_square_topology_asymmetric_costs() {
        let topo = square();
        let (a, b, x, y) = (ix(&topo, A), ix(&topo, B), ix(&topo, X), ix(&topo, Y));

        let from_a = topo.spf(a);
        assert_eq!(from_a.dist_to(a), Some(0));
        assert_eq!(from_a.dist_to(x), Some(1));
        assert_eq!(from_a.dist_to(y), Some(10));
        assert_eq!(from_a.dist_to(b), None, "no edge reaches B from A");

        let from_b = topo.spf(b);
        assert_eq!(from_b.dist_to(b), Some(0));
        assert_eq!(from_b.dist_to(x), Some(10));
        assert_eq!(from_b.dist_to(y), Some(1));
        assert_eq!(from_b.dist_to(a), None);
    }

    #[test]
    fn next_hop_lookup_comparison_ignores_interning_order_and_excluded_inputs() {
        let mut routes = square_topology(PEER1);
        routes.extend([
            prefix_route(PEER1, X, Ipv4Addr::new(203, 0, 113, 0), 24, Some(5)),
            prefix_route(PEER1, Y, Ipv4Addr::new(203, 0, 113, 0), 24, Some(10)),
        ]);
        let before = OrrTopology::build(routes.iter());
        routes.reverse();
        let reversed = OrrTopology::build(routes.iter());
        assert!(before.same_next_hop_lookup_with_checkpoint(&reversed, &mut || {}));
        assert_ne!(before.node_ix(&node_key(A)), reversed.node_ix(&node_key(A)));

        routes.push(link_route(PEER1, A, X, Some(0), &[mt_id_tlv(&[2])]));
        let excluded = OrrTopology::build(routes.iter());
        assert!(before.same_next_hop_lookup_with_checkpoint(&excluded, &mut || {}));
        assert_eq!(excluded.input_diagnostics().excluded_nondefault, 1);
    }

    #[test]
    fn next_hop_lookup_comparison_includes_ipv6_prefix_metric_advertiser_and_coverage() {
        let address = "2001:db8:1::".parse::<Ipv6Addr>().unwrap();
        let next_hop = "2001:db8:1::99".parse::<IpAddr>().unwrap();
        let prefix = |node, metric, len: u8| {
            let mut reach = vec![len];
            reach.extend_from_slice(&address.octets()[..usize::from(len.div_ceil(8))]);
            let nlri = build_nlri_protocol(
                BgpLsNlriType::Ipv6TopologyPrefix,
                PROTOCOL_ISIS_LEVEL_2,
                &[
                    BgpLsTlv::new(BGP_LS_TLV_LOCAL_NODE_DESCRIPTORS, node_container(node)),
                    BgpLsTlv::new(BGP_LS_TLV_IP_REACHABILITY, Bytes::from(reach)),
                ],
            );
            rib_route(
                PEER1,
                nlri,
                vec![bgp_ls_attribute(&[BgpLsTlv::new(
                    BGP_LS_TLV_PREFIX_METRIC,
                    Bytes::from(u32::to_be_bytes(metric).to_vec()),
                )])],
            )
        };
        let mut routes = square_topology(PEER1);
        routes.push(prefix(X, 5, 64));
        let before = OrrTopology::build(routes.iter());
        let before_spf = before.spf(ix(&before, A));
        assert_eq!(before_spf.cost_to(&before, next_hop), Some(6));
        for (changed_prefix, expected_cost) in [
            (Some(prefix(X, 6, 64)), Some(7)),
            (Some(prefix(Y, 5, 64)), Some(15)),
            (Some(prefix(X, 5, 128)), None),
            (None, None),
        ] {
            let mut changed = square_topology(PEER1);
            changed.extend(changed_prefix);
            let after = OrrTopology::build(changed.iter());
            let after_spf = after.spf(ix(&after, A));
            assert_eq!(
                before.spf_signature(&before_spf),
                after.spf_signature(&after_spf)
            );
            assert!(!before.same_next_hop_lookup_with_checkpoint(&after, &mut || {}));
            assert_eq!(after_spf.cost_to(&after, next_hop), expected_cost);
        }
        routes.reverse();
        assert!(
            before.same_next_hop_lookup_with_checkpoint(
                &OrrTopology::build(routes.iter()),
                &mut || {}
            )
        );
    }

    #[test]
    fn link_without_igp_metric_is_unusable() {
        let routes = [link_route(PEER1, A, X, None, &[])];
        let topo = OrrTopology::build(routes.iter());
        // Endpoints still materialize; the edge does not.
        assert_eq!(topo.node_count(), 2);
        assert_eq!(topo.link_count(), 0);
        let spf = topo.spf(ix(&topo, A));
        assert_eq!(spf.dist_to(ix(&topo, X)), None);
    }

    #[test]
    fn parallel_links_take_min_cost() {
        // Two distinct Link NLRIs (different interface addresses) between
        // the same endpoints; Dijkstra takes the min naturally.
        let routes = [
            link_route(
                PEER1,
                A,
                X,
                Some(5),
                &[v4_interface(Ipv4Addr::new(10, 0, 0, 1))],
            ),
            link_route(
                PEER1,
                A,
                X,
                Some(2),
                &[v4_interface(Ipv4Addr::new(10, 0, 0, 5))],
            ),
        ];
        let topo = OrrTopology::build(routes.iter());
        assert_eq!(topo.node_count(), 2);
        assert_eq!(topo.link_count(), 2, "parallel links are both kept");
        let spf = topo.spf(ix(&topo, A));
        assert_eq!(spf.dist_to(ix(&topo, X)), Some(2));
    }

    #[test]
    fn duplicate_nlri_across_peers_dedups_min_metric() {
        // Identical NLRI from two peers with different attr-29 metrics:
        // one graph element, min metric.
        let routes = [
            link_route(PEER1, A, X, Some(7), &[]),
            link_route(PEER2, A, X, Some(3), &[]),
        ];
        assert_eq!(
            routes[0].nlri, routes[1].nlri,
            "fixture NLRIs are identical"
        );
        let topo = OrrTopology::build(routes.iter());
        assert_eq!(topo.link_count(), 1);
        assert_eq!(topo.links()[0].cost, 3);
        let spf = topo.spf(ix(&topo, A));
        assert_eq!(spf.dist_to(ix(&topo, X)), Some(3));
    }

    #[test]
    fn nh_resolution_exact_link_address() {
        let topo = square();
        let spf = topo.spf(ix(&topo, A));
        // Interface address of A→X maps to A (the local node).
        assert_eq!(
            spf.cost_to(&topo, IpAddr::V4(Ipv4Addr::new(10, 0, A, X))),
            Some(0)
        );
        // Neighbor address of A→X maps to X (the remote node).
        assert_eq!(
            spf.cost_to(&topo, IpAddr::V4(Ipv4Addr::new(10, 0, X, A))),
            Some(1)
        );
        assert_eq!(
            topo.resolve_node(IpAddr::V4(Ipv4Addr::new(10, 0, X, A))),
            Some(ix(&topo, X))
        );
    }

    #[test]
    fn nh_resolution_lpm_prefix_plus_metric() {
        let mut routes = square_topology(PEER1);
        // 192.0.2.0/24 advertised by X (metric 5) and Y (metric 100):
        // from A, min(1 + 5, 10 + 100) = 6.
        routes.push(prefix_route(
            PEER1,
            X,
            Ipv4Addr::new(192, 0, 2, 0),
            24,
            Some(5),
        ));
        routes.push(prefix_route(
            PEER2,
            Y,
            Ipv4Addr::new(192, 0, 2, 0),
            24,
            Some(100),
        ));
        let topo = OrrTopology::build(routes.iter());
        let spf = topo.spf(ix(&topo, A));
        assert_eq!(
            spf.cost_to(&topo, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 77))),
            Some(6)
        );
        // resolve_node picks the advertiser with the min PREFIX metric.
        assert_eq!(
            topo.resolve_node(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 77))),
            Some(ix(&topo, X))
        );
        // Absent TLV 1155 counts as metric 0.
        let mut zero = square_topology(PEER1);
        zero.push(prefix_route(
            PEER1,
            Y,
            Ipv4Addr::new(198, 18, 0, 0),
            15,
            None,
        ));
        let topo = OrrTopology::build(zero.iter());
        let spf = topo.spf(ix(&topo, A));
        assert_eq!(
            spf.cost_to(&topo, IpAddr::V4(Ipv4Addr::new(198, 19, 1, 1))),
            Some(10)
        );
    }

    #[test]
    fn srv6_locator_without_prefix_metric_is_not_reachability() {
        let mut routes = square_topology(PEER1);
        routes.push(ipv6_prefix_route(PEER1, &[srv6_locator_tlv()]));
        let topo = OrrTopology::build(routes.iter());
        let spf = topo.spf(ix(&topo, A));
        let next_hop = "2001:db8:cafe:1::1".parse().unwrap();
        assert_eq!(spf.dist_to(ix(&topo, X)), Some(1));
        assert_eq!(
            spf.cost_to(&topo, next_hop),
            None,
            "a locator-only advertisement is not prefix reachability (erratum 7737)"
        );
        assert_eq!(topo.resolve_node(next_hop), None);
        assert!(topo.snapshot().prefixes.is_empty());
    }

    #[test]
    fn srv6_locator_requires_valid_prefix_metric_but_ordinary_prefix_keeps_zero_default() {
        for locator in [false, true] {
            for (metric, parsed) in [
                (Some(&[0, 0, 1][..]), None),
                (None, None),
                (Some(&[][..]), None),
                (Some(&[1][..]), None),
                (Some(&[0, 0, 0, 1, 0][..]), None),
                (Some(&[0, 0, 0, 0][..]), Some(0)),
                (Some(&[0, 0, 0, 5][..]), Some(5)),
            ] {
                let mut attributes = Vec::new();
                if let Some(metric) = metric {
                    attributes.push(raw_tlv(BGP_LS_TLV_PREFIX_METRIC, metric));
                }
                if locator {
                    attributes.push(srv6_locator_tlv());
                }
                let mut routes = square_topology(PEER1);
                routes.push(ipv6_prefix_route(PEER1, &attributes));
                let topo = OrrTopology::build(routes.iter());
                let expected = if locator && parsed.is_none() {
                    None
                } else {
                    Some(1 + parsed.unwrap_or(0))
                };
                assert_eq!(
                    topo.spf(ix(&topo, A))
                        .cost_to(&topo, "2001:db8:cafe:1::1".parse().unwrap()),
                    expected,
                    "locator={locator}, metric={metric:?}"
                );
            }
        }
    }

    #[test]
    fn ipv4_prefix_ignores_foreign_srv6_locator_tlv() {
        for (metric, expected) in [
            (None, 0),
            (Some(&[][..]), 0),
            (Some(&[1][..]), 0),
            (Some(&[0, 0, 1][..]), 0),
            (Some(&[0, 0, 0, 1, 0][..]), 0),
            (Some(&[0, 0, 0, 0][..]), 0),
            (Some(&[0, 0, 0, 5][..]), 5),
        ] {
            let mut attributes = vec![srv6_locator_tlv()];
            if let Some(metric) = metric {
                attributes.push(raw_tlv(BGP_LS_TLV_PREFIX_METRIC, metric));
            }
            let mut routes = square_topology(PEER1);
            routes.push(rib_route(
                PEER1,
                prefix_nlri(PROTOCOL_ISIS_LEVEL_2, X, None),
                vec![bgp_ls_attribute(&attributes)],
            ));
            let topo = OrrTopology::build(routes.iter());
            let next_hop = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
            assert_eq!(topo.resolve_node(next_hop), Some(ix(&topo, X)));
            assert_eq!(
                topo.spf(ix(&topo, A)).cost_to(&topo, next_hop),
                Some(1 + expected),
                "inapplicable locator TLV must not change IPv4 reachability, metric={metric:?}"
            );
            let snapshot = topo.snapshot();
            assert_eq!(snapshot.prefixes.len(), 1);
            assert_eq!(u64::from(snapshot.prefixes[0].metric), expected);
        }
    }

    #[test]
    fn locator_only_duplicate_does_not_override_reachable_prefix() {
        for malformed_metric in [false, true] {
            for locator_first in [false, true] {
                let mut attributes = vec![srv6_locator_tlv()];
                if malformed_metric {
                    attributes.push(raw_tlv(BGP_LS_TLV_PREFIX_METRIC, &[0, 0, 1]));
                }
                let locator = ipv6_prefix_route(PEER1, &attributes);
                let reachable = ipv6_prefix_route(
                    PEER2,
                    &[
                        srv6_locator_tlv(),
                        raw_tlv(BGP_LS_TLV_PREFIX_METRIC, &[0, 0, 0, 20]),
                    ],
                );
                let mut routes = square_topology(PEER1);
                routes.extend(if locator_first {
                    [locator, reachable]
                } else {
                    [reachable, locator]
                });
                let topo = OrrTopology::build(routes.iter());
                assert_eq!(
                    topo.spf(ix(&topo, A))
                        .cost_to(&topo, "2001:db8:cafe:1::1".parse().unwrap()),
                    Some(21),
                    "the locator-only duplicate cannot lower the valid reachability metric"
                );
                let snapshot = topo.snapshot();
                assert_eq!(snapshot.prefixes.len(), 1);
                assert_eq!(snapshot.prefixes[0].metric, 20);
            }
        }
    }

    #[test]
    fn nh_resolution_unresolvable_is_none() {
        let topo = square();
        let spf = topo.spf(ix(&topo, A));
        let outside = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
        assert_eq!(topo.resolve_node(outside), None);
        assert_eq!(spf.cost_to(&topo, outside), None);
        // Resolvable node, but unreachable from the vantage: still None.
        assert_eq!(
            spf.cost_to(&topo, IpAddr::V4(Ipv4Addr::new(10, 0, B, X))),
            None
        );
    }

    #[test]
    fn resolve_node_breaks_equal_metric_ties_by_lowest_node_key() {
        // X and Y both advertise 192.0.2.0/24 with the SAME prefix
        // metric — an ambiguous vantage. The tie must break on the lower
        // canonical node key, independent of advertiser insertion order
        // (which derives from hasher-dependent Adj-RIB-In iteration).
        // LAN-189 sub-item 1.
        let prefix = Ipv4Addr::new(192, 0, 2, 0);
        let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 77));
        assert!(
            node_key(X).as_bytes() < node_key(Y).as_bytes(),
            "fixture precondition: X's key sorts below Y's"
        );
        let x_first = [
            prefix_route(PEER1, X, prefix, 24, Some(50)),
            prefix_route(PEER2, Y, prefix, 24, Some(50)),
        ];
        let y_first = [
            prefix_route(PEER1, Y, prefix, 24, Some(50)),
            prefix_route(PEER2, X, prefix, 24, Some(50)),
        ];
        let topo_x = OrrTopology::build(x_first.iter());
        let topo_y = OrrTopology::build(y_first.iter());
        assert_eq!(topo_x.resolve_node(ip), Some(ix(&topo_x, X)));
        assert_eq!(
            topo_y.resolve_node(ip),
            Some(ix(&topo_y, X)),
            "equal-metric tie must resolve to the lowest node key regardless of insertion order"
        );
    }

    #[test]
    fn default_prefix_nlri_is_a_covering_lpm_match() {
        // Chosen semantics (LAN-189 sub-item 3): a 0.0.0.0/0 Prefix NLRI
        // (an IGP default carried in BGP-LS) is a legitimate covering LPM
        // match. An otherwise out-of-topology next-hop resolves to the
        // default's advertiser at dist+metric; `None` (least-preferred)
        // means "no covering Prefix NLRI at all", not "no host route".
        let outside = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 200));

        // Baseline: no default route → the NH is genuinely unknown-cost.
        let no_default = square();
        let spf = no_default.spf(ix(&no_default, A));
        assert_eq!(no_default.resolve_node(outside), None);
        assert_eq!(spf.cost_to(&no_default, outside), None);

        // Default originated by X (metric 7): the same NH now resolves to
        // X at dist(A->X)=1 + 7 = 8.
        let mut routes = square_topology(PEER1);
        routes.push(prefix_route(PEER1, X, Ipv4Addr::UNSPECIFIED, 0, Some(7)));
        let topo = OrrTopology::build(routes.iter());
        let spf = topo.spf(ix(&topo, A));
        assert_eq!(topo.resolve_node(outside), Some(ix(&topo, X)));
        assert_eq!(spf.cost_to(&topo, outside), Some(8));
    }

    #[test]
    fn mixed_v4_v6_link_addresses_indexed() {
        let v6_if: Ipv6Addr = "2001:db8::1".parse().expect("fixture address parses");
        let v6_nb: Ipv6Addr = "2001:db8::2".parse().expect("fixture address parses");
        let routes = [link_route(
            PEER1,
            A,
            X,
            Some(4),
            &[
                v4_interface(Ipv4Addr::new(10, 0, 8, 1)),
                v4_neighbor(Ipv4Addr::new(10, 0, 8, 2)),
                v6_interface(v6_if),
                v6_neighbor(v6_nb),
            ],
        )];
        let topo = OrrTopology::build(routes.iter());
        let (a, x) = (ix(&topo, A), ix(&topo, X));
        assert_eq!(
            topo.resolve_node(IpAddr::V4(Ipv4Addr::new(10, 0, 8, 1))),
            Some(a)
        );
        assert_eq!(topo.resolve_node(IpAddr::V6(v6_if)), Some(a));
        assert_eq!(
            topo.resolve_node(IpAddr::V4(Ipv4Addr::new(10, 0, 8, 2))),
            Some(x)
        );
        assert_eq!(topo.resolve_node(IpAddr::V6(v6_nb)), Some(x));
    }

    #[test]
    fn spf_unreachable_nodes_absent_from_result() {
        let topo = square();
        let spf = topo.spf(ix(&topo, A));
        assert_eq!(spf.dist_to(ix(&topo, B)), None);
        // A neighbor address owned by the unreachable node resolves but
        // costs None.
        assert_eq!(
            spf.cost_to(&topo, IpAddr::V4(Ipv4Addr::new(10, 0, A, X))),
            Some(0)
        );
    }

    #[test]
    fn cost_to_lru_returns_consistent_results() {
        let mut routes = square_topology(PEER1);
        routes.push(prefix_route(
            PEER1,
            Y,
            Ipv4Addr::new(192, 0, 2, 0),
            24,
            Some(3),
        ));
        let topo = OrrTopology::build(routes.iter());
        let spf = topo.spf(ix(&topo, A));
        for nh in [
            IpAddr::V4(Ipv4Addr::new(10, 0, X, A)),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)),
        ] {
            let miss = spf.cost_to(&topo, nh); // cold: computed, then cached
            let hit = spf.cost_to(&topo, nh); // warm: served from the LRU
            assert_eq!(
                miss, hit,
                "cache hit must equal the computed result for {nh}"
            );
        }
    }

    #[test]
    fn snapshot_renders_nodes_links_and_prefixes() {
        let mut routes = square_topology(PEER1);
        routes.push(prefix_route(
            PEER1,
            X,
            Ipv4Addr::new(192, 0, 2, 0),
            24,
            Some(5),
        ));
        let topo = OrrTopology::build(routes.iter());
        let snapshot = topo.snapshot();

        assert_eq!(snapshot.nodes.len(), 4);
        assert_eq!(snapshot.links.len(), 4);
        assert_eq!(snapshot.prefixes.len(), 1);

        let a = &snapshot.nodes[0];
        assert_eq!(a.asn, Some(64512));
        assert_eq!(a.router_id_hex, format!("00000000000{A:x}"));
        assert_eq!(a.link_count, 2, "A has two outgoing links");
        assert_eq!(a.key_hex, hex(node_key(A).as_bytes()));

        let ax = &snapshot.links[0];
        assert_eq!(ax.cost, 1);
        assert_eq!(ax.local_router_id_hex, format!("00000000000{A:x}"));
        assert_eq!(ax.remote_router_id_hex, format!("00000000000{X:x}"));
        assert_eq!(
            ax.addresses,
            vec!["10.0.1.3".to_string(), "10.0.3.1".to_string()]
        );

        assert_eq!(snapshot.prefixes[0].prefix, "192.0.2.0/24");
        assert_eq!(snapshot.prefixes[0].metric, 5);
        assert_eq!(
            snapshot.prefixes[0].node_key_hex,
            hex(node_key(X).as_bytes())
        );
    }

    /// Two copies of a link, one without a metric, use the metric.
    #[test]
    fn a_link_copy_without_a_metric_does_not_hide_the_metric() {
        let routes = [
            link_route(PEER1, A, X, None, &[]),
            link_route(PEER1, A, X, Some(5), &[]),
        ];
        let topology = OrrTopology::build(routes.iter());
        assert_eq!(topology.link_count(), 1);
        assert_eq!(topology.links()[0].cost, 5);
    }
}
