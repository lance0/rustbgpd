//! FRR (vtysh running-config style) structural frontend.
//!
//! Line-oriented: `router bgp` opens the BGP block, `address-family`
//! opens a sub-block, `!` is a stanza separator that never ends the BGP
//! block, and `exit` closes one nested block. Policy carriers
//! (route-maps, prefix-lists, community-lists, per-neighbor policy
//! attachments) are reported for `.rpol` hand-translation, never
//! guessed at.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, hash_map};
use std::net::{IpAddr, Ipv4Addr};

use rustbgpd_wire::{Ipv4Prefix, Ipv6Prefix};

use super::{
    BfdAttachment, BfdProfile, BmpCollector, FamilyLimit, FamilySource, GENERIC_GUIDANCE, Group,
    LimitNote, MaxPrefixAction, Model, Neighbor, Network, RPOL_GUIDANCE, RemoteAsn, RpkiCache,
    Skip, host_port,
};

/// Top-level daemon boilerplate with no BGP-structural content.
const BENIGN_TOP: &[&str] = &[
    "Building configuration...",
    "Current configuration:",
    "frr version",
    "hostname",
    "domainname",
    "log ",
    "log\t",
    "service ",
    "line vty",
    "password ",
    "enable password",
    "enable secret",
    "agentx",
    "end",
    "exit",
];

/// Single-line policy-carrier entries: one report per line.
const POLICY_LINE_TOP: &[&str] = &[
    "ip prefix-list",
    "ipv6 prefix-list",
    "access-list",
    "ipv6 access-list",
    "bgp community-list",
    "ip community-list",
    "bgp large-community-list",
    "ip large-community-list",
    "bgp extcommunity-list",
    "ip extcommunity-list",
    "bgp as-path access-list",
    "ip as-path access-list",
];

/// First words of the lines inside a route-map entry.
const ROUTE_MAP_KEYWORDS: &[&str] = &[
    "match",
    "set",
    "call",
    "continue",
    "on-match",
    "description",
    "exit",
];

/// First words of the lines inside FRR's `bfd` block.
const BFD_KEYWORDS: &[&str] = &[
    "profile",
    "peer",
    "detect-multiplier",
    "receive-interval",
    "transmit-interval",
    "shutdown",
    "echo",
    "echo-interval",
    "echo-mode",
    "passive-mode",
    "minimum-ttl",
    "log-session-changes",
    "authentication",
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Af {
    V4,
    V6,
    V4Vpn,
    V6Vpn,
    V4Labeled,
    V6Labeled,
    Evpn,
    Unsupported,
}

impl Af {
    fn family(self) -> Option<&'static str> {
        match self {
            Self::V4 => Some("ipv4_unicast"),
            Self::V6 => Some("ipv6_unicast"),
            Self::V4Vpn => Some("l3vpn_ipv4_unicast"),
            Self::V6Vpn => Some("l3vpn_ipv6_unicast"),
            Self::V4Labeled => Some("ipv4_labeled_unicast"),
            Self::V6Labeled => Some("ipv6_labeled_unicast"),
            Self::Evpn => Some("l2vpn_evpn"),
            Self::Unsupported => None,
        }
    }
}

#[derive(Clone, Copy)]
enum Block {
    Af(Af),
    Nested,
    BmpTarget,
}

#[derive(Default)]
struct BmpTarget {
    line: usize,
    name: String,
    /// A `bmp connect` line was read, usable or not.
    connects: bool,
    /// Address and longest retry delay in seconds.
    collectors: Vec<(String, u64)>,
    /// rustbgpd view and family of each `bmp monitor` line.
    views: Vec<(&'static str, &'static str)>,
    stats_ms: Option<u64>,
}

/// The open block inside `bfd`.
enum BfdBlock {
    Profile(usize),
    /// Reported once by its `peer` line.
    Peer,
}

/// One peer or group's active address families in source order.
#[derive(Clone, Default)]
struct ActiveFamilies {
    explicit: Vec<&'static str>,
    /// IPv4 unicast is active only by FRR's default, and is emitted last.
    implicit_v4: bool,
}

impl ActiveFamilies {
    fn new(default_ipv4: bool) -> Self {
        Self {
            explicit: Vec::new(),
            implicit_v4: default_ipv4,
        }
    }

    fn contains(&self, family: &str) -> bool {
        self.explicit.contains(&family) || (self.implicit_v4 && family == "ipv4_unicast")
    }

    fn activate(&mut self, family: &'static str) {
        if family == "ipv4_unicast" {
            self.implicit_v4 = false;
        }
        if !self.contains(family) {
            self.explicit.push(family);
        }
    }

    fn deactivate(&mut self, family: &'static str) {
        if family == "ipv4_unicast" {
            self.implicit_v4 = false;
        }
        self.explicit.retain(|candidate| *candidate != family);
    }

    fn members(&self) -> Vec<String> {
        self.explicit
            .iter()
            .copied()
            .chain(self.implicit_v4.then_some("ipv4_unicast"))
            .map(str::to_owned)
            .collect()
    }
}

struct ParseState {
    default_ipv4: bool,
    default_hold: u16,
    groups: HashMap<String, ActiveFamilies>,
    peers: HashMap<String, ActiveFamilies>,
    /// Neighbors and groups with their own `route-reflector-client`. A member
    /// is a client if it or its group has the flag: FRR's `no` form on a
    /// member restores the group's setting.
    rr_clients: HashMap<String, HashSet<&'static str>>,
    /// Families that carry a setting which rustbgpd has per neighbor, by
    /// neighbor or group: the FRR keyword, the family and the number given.
    family_options: HashMap<String, HashMap<(&'static str, &'static str), u8>>,
    /// Neighbor keys whose family state was changed by a member-level command
    /// since the last bind.
    touched: HashSet<String>,
    /// Outbound route-maps: the index in `Model::skips`, and the peer or group.
    out_route_maps: Vec<(usize, String)>,
    /// `bgp route-reflector allow-outbound-policy`.
    allow_outbound_policy: bool,
    /// Cleared by `no bgp network import-check`.
    network_import_check: bool,
    /// `neighbor X bfd` by neighbor or group, with the profile if one is named.
    bfd: HashMap<String, Option<String>>,
    /// Profiles with `shutdown`.
    bfd_shutdown: HashSet<String>,
    /// Neighbors and groups with `ebgp-multihop` or `ttl-security`.
    multihop: HashSet<String>,
    bmp_targets: Vec<BmpTarget>,
    /// Polling period, retry interval and expire interval of all caches.
    rpki_intervals: [Option<u64>; 3],
    rpki_preferences: HashSet<String>,
    route_maps: HashMap<String, Vec<RouteMapEntry>>,
    /// Line, text, prefix and route-map of each `network ... route-map`.
    mapped_networks: Vec<(usize, String, String, String)>,
}

/// One sequence number of a route-map.
struct RouteMapEntry {
    line: usize,
    text: String,
    /// What the entry sets; `None` if it can do anything else.
    sets: Option<Network>,
}

impl ParseState {
    fn family_option(&mut self, peer: &str, option: (&'static str, &'static str), value: u8) {
        let set = self.family_options.entry(canonical_peer_key(peer));
        set.or_default().insert(option, value);
    }

    fn is_rr_client(&self, peer: &str, group: Option<&str>, family: &str) -> bool {
        [Some(peer), group]
            .into_iter()
            .flatten()
            .filter_map(|name| self.rr_clients.get(name))
            .any(|families| families.contains(family))
    }
}

#[must_use]
#[expect(
    clippy::too_many_lines,
    reason = "one pass preserves BGP block state and ordered FRR peer activation"
)]
pub fn parse(input: &str) -> Model {
    let mut model = Model::default();
    let mut in_bgp = false;
    let mut blocks: Vec<Block> = Vec::new();
    // True while swallowing the indented body of an already-reported
    // top-level stanza (route-map entries, another routing protocol).
    let mut swallow_top = false;
    // FRR activates IPv4 unicast on newly created peers unless the config
    // says `no bgp default ipv4-unicast` at the time the peer is created.
    let mut state = ParseState {
        default_ipv4: true,
        default_hold: 180,
        groups: HashMap::new(),
        peers: HashMap::new(),
        rr_clients: HashMap::new(),
        family_options: HashMap::new(),
        touched: HashSet::new(),
        out_route_maps: Vec::new(),
        allow_outbound_policy: false,
        network_import_check: true,
        bfd: HashMap::new(),
        bfd_shutdown: HashSet::new(),
        multihop: HashSet::new(),
        bmp_targets: Vec::new(),
        rpki_intervals: [None; 3],
        rpki_preferences: HashSet::new(),
        route_maps: HashMap::new(),
        mapped_networks: Vec::new(),
    };
    let mut in_bfd = false;
    let mut bfd_block: Option<BfdBlock> = None;
    let mut route_map: Option<String> = None;

    for (idx, raw) in input.lines().enumerate() {
        let line = idx + 1;
        let text = raw.trim();
        if text.is_empty() {
            continue;
        }
        if text.starts_with('!') {
            // `!` is a stanza separator at any indentation; it never ends
            // `router bgp`.
            if !in_bgp {
                swallow_top = false;
            }
            continue;
        }

        if in_bgp {
            if text == "exit-address-family" {
                if matches!(blocks.last(), Some(Block::Af(_))) {
                    blocks.pop();
                }
                continue;
            }
            if text == "exit" {
                in_bgp = blocks.pop().is_some();
                continue;
            }
            if text == "end" {
                in_bgp = false;
                blocks.clear();
                continue;
            }
            let indented = raw.starts_with(char::is_whitespace);
            if !indented && !is_bgp_root_command(text) {
                in_bgp = false;
                blocks.clear();
                // Fall through: the current line starts the next top-level stanza.
            } else {
                if matches!(blocks.last(), Some(Block::Nested)) {
                    skip(&mut model, line, text.to_owned(), GENERIC_GUIDANCE);
                    continue;
                }
                if matches!(blocks.last(), Some(Block::BmpTarget)) {
                    if let Some(target) = state.bmp_targets.last_mut() {
                        bmp_line(&mut model, line, text, target);
                    }
                    continue;
                }
                if let Some(rest) = text.strip_prefix("address-family ") {
                    let af = match rest.trim() {
                        "ipv4 unicast" | "ipv4" => Af::V4,
                        "ipv6 unicast" | "ipv6" => Af::V6,
                        "ipv4 vpn" => Af::V4Vpn,
                        "ipv6 vpn" => Af::V6Vpn,
                        "ipv4 labeled-unicast" => Af::V4Labeled,
                        "ipv6 labeled-unicast" => Af::V6Labeled,
                        "l2vpn evpn" => Af::Evpn,
                        other => {
                            skip(
                                &mut model,
                                line,
                                format!("address-family {other}"),
                                "address family outside the structural subset",
                            );
                            Af::Unsupported
                        }
                    };
                    // FRR resolves a sibling address-family command against
                    // the parent BGP node: a new header replaces the open AF.
                    match blocks.last_mut() {
                        Some(Block::Af(existing)) => *existing = af,
                        _ => blocks.push(Block::Af(af)),
                    }
                    continue;
                }
                if matches!(blocks.last(), Some(Block::Af(Af::Unsupported))) {
                    continue; // body of an already-reported address family
                }
                if blocks.is_empty()
                    && let Some(name) = text.strip_prefix("bmp targets ")
                {
                    state.bmp_targets.push(BmpTarget {
                        line,
                        name: name.trim().to_owned(),
                        ..BmpTarget::default()
                    });
                    blocks.push(Block::BmpTarget);
                    continue;
                }
                if blocks.is_empty() && text.starts_with("segment-routing ") {
                    skip(
                        &mut model,
                        line,
                        text.to_owned(),
                        "BGP segment-routing is not read by the importer; configure [srv6], [[srv6_locators]] and [[vrfs]] by hand",
                    );
                    blocks.push(Block::Nested);
                    continue;
                }
                let af = match blocks.last() {
                    Some(Block::Af(af)) => Some(*af),
                    _ => None,
                };
                bgp_line(&mut model, line, text, af.as_ref(), &mut state);
                continue;
            }
        }

        if in_bfd {
            if text == "exit" {
                in_bfd = bfd_block.take().is_some();
                continue;
            }
            // FRR also reads the block without indentation.
            let keyword = text.trim_start_matches("no ").split(' ').next();
            if raw.starts_with(char::is_whitespace)
                || keyword.is_some_and(|word| BFD_KEYWORDS.contains(&word))
            {
                bfd_line(&mut model, line, text, &mut bfd_block, &mut state);
                continue;
            }
            in_bfd = false;
        }

        if let Some(rest) = text.strip_prefix("route-map ") {
            route_map = rest.split_whitespace().next().map(str::to_owned);
            route_map_entry(&mut state, line, text, rest);
            swallow_top = false;
            continue;
        }
        if let Some(name) = &route_map {
            // FRR also reads the entry without indentation.
            let keyword = text.trim_start_matches("no ").split(' ').next();
            if raw.starts_with(char::is_whitespace)
                || keyword.is_some_and(|word| ROUTE_MAP_KEYWORDS.contains(&word))
            {
                let entry = state
                    .route_maps
                    .get_mut(name)
                    .and_then(|map| map.last_mut());
                if text == "exit" {
                    route_map = None;
                } else if let Some(entry) = entry
                    && !text.starts_with("description ")
                {
                    entry.sets = (entry.sets.take()).and_then(|sets| route_map_set(sets, text));
                }
                continue;
            }
            route_map = None;
        }
        if let Some(name) = text.strip_prefix("no route-map ") {
            // Falls through to the report.
            state
                .route_maps
                .remove(name.split(' ').next().unwrap_or(name));
        }
        if let Some(rest) = text.strip_prefix("router bgp ") {
            let mut instance = rest.split_whitespace();
            let asn = instance.next().and_then(|word| word.parse::<u32>().ok());
            if let Some(kind) = instance.next() {
                let guidance = if kind == "vrf" {
                    format!("BGP instance of a VRF, not read. {}", super::VRF_GUIDANCE)
                } else {
                    "BGP view instance: rustbgpd runs one global instance per daemon and has no \
                     views; migrate this session by hand"
                        .to_owned()
                };
                skip(&mut model, line, text.to_owned(), guidance);
                swallow_top = true;
                continue;
            }
            match (asn, model.local_asn) {
                (Some(asn), Some(existing)) if existing == asn => {
                    in_bgp = true;
                    blocks.clear();
                    swallow_top = false;
                }
                (Some(_), Some(_)) => {
                    skip(
                        &mut model,
                        line,
                        text.to_owned(),
                        "additional BGP instance/view: rustbgpd runs one instance per daemon",
                    );
                    swallow_top = true;
                }
                (Some(asn), None) => {
                    model.local_asn = Some(asn);
                    in_bgp = true;
                    blocks.clear();
                    swallow_top = false;
                }
                (None, _) => skip(&mut model, line, text.to_owned(), GENERIC_GUIDANCE),
            }
            continue;
        }

        if swallow_top {
            if raw.starts_with(char::is_whitespace) {
                continue;
            }
            // Adjacent route-map entries need not have a `!` separator.
            swallow_top = false;
        }
        if text == "bfd" {
            in_bfd = true;
            bfd_block = None;
            continue;
        }
        if text == "rpki" {
            continue;
        }
        if text.starts_with("rpki ") {
            rpki_line(&mut model, line, text, &mut state);
            continue;
        }
        if let Some(profile) = text.strip_prefix("frr defaults ") {
            match profile.trim() {
                "traditional" => state.default_hold = 180,
                "datacenter" => {
                    state.default_hold = 9;
                    model.warnings.push(format!(
                        "line {line}: FRR datacenter permits unfiltered eBGP and offers dynamic \
                         and software-version capabilities. rustbgpd keeps ebgp_requires_policy \
                         and omits those capabilities; check OPEN and policy chains"
                    ));
                }
                _ => skip(
                    &mut model,
                    line,
                    text.to_owned(),
                    "unknown FRR profile; check hold_time",
                ),
            }
            continue;
        }
        if BENIGN_TOP.iter().any(|p| text.starts_with(p)) {
            continue;
        }
        if POLICY_LINE_TOP.iter().any(|p| text.starts_with(p)) {
            skip(&mut model, line, text.to_owned(), RPOL_GUIDANCE);
            continue;
        }
        if text.starts_with("ip route") || text.starts_with("ipv6 route") {
            skip(
                &mut model,
                line,
                text.to_owned(),
                "static route: not BGP configuration; not translated",
            );
            continue;
        }
        if text == "segment-routing" || text.starts_with("segment-routing ") {
            skip(
                &mut model,
                line,
                text.to_owned(),
                "top-level segment-routing is not read by the importer; configure [srv6], [[srv6_locators]] and [[vrfs]] by hand",
            );
            swallow_top = true;
            continue;
        }
        if text.starts_with("vrf ") {
            skip(
                &mut model,
                line,
                text.to_owned(),
                "VRF settings are not read. [[vrfs]] uses an existing Linux VRF device; it creates \
                 none and has no static routes",
            );
            swallow_top = true;
            continue;
        }
        if text.starts_with("router ") || text.starts_with("interface ") {
            skip(&mut model, line, text.to_owned(), GENERIC_GUIDANCE);
            swallow_top = true;
            continue;
        }
        skip(&mut model, line, text.to_owned(), GENERIC_GUIDANCE);
    }

    finalize_networks(&mut model, &state, input);
    finalize_families(&mut model, &state);
    finalize_bfd(&mut model, &state);
    finalize_bmp(&mut model, &state);
    finalize_rpki(&mut model, &state);
    note_reflected_route_maps(&mut model, &state);
    let networks = model.networks.len() + model.attributed_networks.len();
    if state.network_import_check && networks > 0 {
        model.warnings.push(
            "networks: FRR announces a `network` prefix only while its routing table has the \
             same prefix; rustbgpd always announces it. Remove a prefix that must follow a route"
                .to_owned(),
        );
    }
    if networks > MAX_NETWORK_PREFIXES {
        model.warnings.push(format!(
            "networks: the source lists {networks} `network` prefixes and rustbgpd accepts at most \
             {MAX_NETWORK_PREFIXES}, so it refuses this config. All are kept in the output: \
             remove or aggregate prefixes"
        ));
    }
    model
}

/// What the daemon accepts in all `[[networks]]` entries together.
const MAX_NETWORK_PREFIXES: usize = 4096;

/// By default FRR applies only the filtering of an outbound route-map to
/// reflected routes, not its attribute changes.
fn note_reflected_route_maps(model: &mut Model, state: &ParseState) {
    if state.allow_outbound_policy || state.rr_clients.is_empty() {
        return;
    }
    let local = model.local_asn.map(RemoteAsn::Number);
    for (index, peer) in &state.out_route_maps {
        let ibgp = model.neighbors.iter().any(|neighbor| {
            let group = model
                .groups
                .iter()
                .find(|group| neighbor.peer_group.as_ref() == Some(&group.name));
            (neighbor.address == *peer || group.is_some_and(|group| group.name == *peer))
                && neighbor
                    .remote_asn
                    .or_else(|| group.and_then(|group| group.remote_asn))
                    == local
        });
        if ibgp {
            RR_ROUTE_MAP.clone_into(&mut model.skips[*index].guidance);
        }
    }
}

fn is_bgp_root_command(text: &str) -> bool {
    // Top-level policy lines starting with `bgp` are not BGP-node commands.
    for policy in [
        "bgp community-list",
        "bgp large-community-list",
        "bgp extcommunity-list",
        "bgp as-path access-list",
    ] {
        if text.starts_with(policy) {
            return false;
        }
    }
    [
        "address-family ",
        "exit-address-family",
        "neighbor ",
        "no neighbor ",
        "bgp ",
        "no bgp ",
        "timers ",
        "maximum-path",
        "bmp ",
        "segment-routing ",
        "redistribute ",
        "network ",
        "aggregate-address ",
        "distance ",
        "table-map ",
        "update-delay ",
        "bestpath ",
        "confederation ",
        "default-metric ",
        "log-neighbor-changes",
        "router-id ",
        "graceful-restart",
    ]
    .iter()
    .any(|prefix| text.starts_with(prefix))
}

fn finalize_groups(
    model: &mut Model,
    state: &ParseState,
    neighbor_active: &HashMap<String, Vec<String>>,
) {
    for group in &mut model.groups {
        group.families = state
            .groups
            .get(&group.name)
            .map(ActiveFamilies::members)
            .unwrap_or_default();
        group.family_source = if group.families.is_empty() {
            FamilySource::Unspecified
        } else {
            FamilySource::Supported
        };
        group.graceful_restart = group.graceful_restart.or(model.frr_gr_mode);
        // A mixed group stays off; each member then reports its own families.
        let client = !group.families.is_empty()
            && group
                .families
                .iter()
                .all(|family| state.is_rr_client(&group.name, None, family));
        group.route_reflector_client = client.then_some(true);
    }
    for idx in 0..model.groups.len() {
        let group_name = model.groups[idx].name.clone();
        let group_families = model.groups[idx].families.clone();
        let omit = model
            .neighbors
            .iter()
            .filter(|neighbor| neighbor.peer_group.as_deref() == Some(group_name.as_str()))
            .any(|neighbor| {
                let member: &[String] = neighbor_active
                    .get(&neighbor.address)
                    .map_or(&[][..], Vec::as_slice);
                group_families
                    .iter()
                    .any(|family| !member.iter().any(|candidate| candidate == family))
            });
        model.groups[idx].omit_families = omit;
    }
}

fn finalize_families(model: &mut Model, state: &ParseState) {
    let mut neighbor_active: HashMap<String, Vec<String>> = HashMap::new();
    for neighbor in &model.neighbors {
        let active = state
            .peers
            .get(&neighbor.address)
            .map(ActiveFamilies::members)
            .unwrap_or_default();
        neighbor_active.insert(neighbor.address.clone(), active);
    }

    finalize_groups(model, state, &neighbor_active);
    let mut warnings = Vec::new();
    warn_labeled_table(&neighbor_active, &mut warnings);
    let local_asn = model.local_asn.map(RemoteAsn::Number);
    for neighbor in &mut model.neighbors {
        let active = neighbor_active
            .remove(&neighbor.address)
            .unwrap_or_default();
        let touched = state.touched.contains(&neighbor.address);
        let group = neighbor
            .peer_group
            .as_ref()
            .and_then(|name| model.groups.iter().find(|group| group.name == *name));
        let emit_families = match group {
            Some(group) if !group.omit_families && !touched && active == group.families => {
                Vec::new()
            }
            _ => active.clone(),
        };
        let remote_asn = neighbor
            .remote_asn
            .or_else(|| group.and_then(|group| group.remote_asn));
        if active.is_empty() && neighbor.address.parse::<IpAddr>().is_ok() && remote_asn.is_some() {
            warnings.push(format!(
                "neighbor {}: source leaves no address family active in FRR, but rustbgpd enables \
                 default families when `families` is omitted — activate the intended families or \
                 remove the neighbor by hand",
                neighbor.address
            ));
        }
        // FRR applies `timers bgp` as the instance default when neither the
        // neighbor nor its peer group carries a hold time. It is independent
        // of source order: the parse pass records it before this post-pass.
        if neighbor.hold_time.is_none() && group.and_then(|group| group.hold_time).is_none() {
            neighbor.hold_time = Some(state.default_hold);
        }
        if group.is_none() {
            neighbor.graceful_restart = neighbor.graceful_restart.or(model.frr_gr_mode);
        }
        resolve_neighbor_rr(neighbor, &active, state, &mut warnings);
        let times = (neighbor.options.allow_own_as)
            .or_else(|| group.and_then(|group| group.options.allow_own_as));
        for option in [
            ("allowas-in", "allow_own_as", times),
            ("as-override", "as_override", Some(1)),
        ] {
            warn_family_option(option, neighbor, &active, state, &mut warnings);
        }
        let labeled = active
            .iter()
            .filter(|family| family.contains("l3vpn") || family.contains("labeled"))
            .map(String::as_str)
            .collect::<Vec<_>>();
        if remote_asn.is_some() && remote_asn != local_asn && !labeled.is_empty() {
            warnings.push(format!(
                "neighbor {}: over eBGP, FRR normally sends its own next hop in {}; rustbgpd \
                 keeps the received one. Check that the peer can reach it",
                neighbor.address,
                labeled.join(", ")
            ));
        }
        neighbor.families = emit_families;
        neighbor.family_source = if active.is_empty() {
            FamilySource::Unspecified
        } else {
            FamilySource::Supported
        };
    }
    model.warnings.extend(warnings);
}

/// FRR stores labeled unicast in the unicast table.
fn warn_labeled_table(active: &HashMap<String, Vec<String>>, warnings: &mut Vec<String>) {
    let used = |family: &str| active.values().flatten().any(|name| name == family);
    for afi in ["ipv4", "ipv6"] {
        if used(&format!("{afi}_unicast")) && used(&format!("{afi}_labeled_unicast")) {
            warnings.push(format!(
                "FRR keeps {afi} unicast and labeled-unicast routes in one table and can send \
                 them to neighbors of either family; rustbgpd keeps the families apart. Check \
                 which neighbors need both"
            ));
        }
    }
}

fn resolve_neighbor_rr(
    neighbor: &mut Neighbor,
    active: &[String],
    state: &ParseState,
    warnings: &mut Vec<String>,
) {
    let group = neighbor.peer_group.as_deref();
    let (yes, no): (Vec<&str>, Vec<&str>) = active
        .iter()
        .map(String::as_str)
        .partition(|family| state.is_rr_client(&neighbor.address, group, family));
    neighbor.route_reflector_client = Some(!yes.is_empty() && no.is_empty());
    if !yes.is_empty() && !no.is_empty() {
        return warnings.push(format!(
            "neighbor {}: route-reflector-client is set for {} but not for {}; rustbgpd has one \
             setting per neighbor, left off. Set route_reflector_client = true if every family \
             may be reflected",
            neighbor.address,
            yes.join(", "),
            no.join(", ")
        ));
    }
    if yes.is_empty() && state.rr_clients.contains_key(&neighbor.address) {
        warnings.push(format!(
            "neighbor {}: route-reflector-client is set only in inactive families and has no effect",
            neighbor.address
        ));
    }
}

/// A setting of some families, or with another number in each, is one setting
/// for all of them in rustbgpd: `applied`.
fn warn_family_option(
    (keyword, key, applied): (&str, &str, Option<u8>),
    neighbor: &Neighbor,
    active: &[String],
    state: &ParseState,
    warnings: &mut Vec<String>,
) {
    // The neighbor comes last: its own number replaces the group's.
    let set: HashMap<&str, u8> = [neighbor.peer_group.as_ref(), Some(&neighbor.address)]
        .into_iter()
        .flatten()
        .filter_map(|name| state.family_options.get(name))
        .flatten()
        .filter_map(|((name, family), value)| (*name == keyword).then_some((*family, *value)))
        .collect();
    let others: Vec<&str> = (active.iter().map(String::as_str))
        .filter(|family| !set.contains_key(family))
        .collect();
    if !set.is_empty() && !others.is_empty() {
        warnings.push(format!(
            "neighbor {}: {keyword} is not set for {}; rustbgpd applies {key} to every family of \
             the neighbor",
            neighbor.address,
            others.join(", ")
        ));
    }
    let limits: Vec<(&str, u8)> = (active.iter())
        .filter_map(|family| set.get_key_value(family.as_str()))
        .map(|(family, value)| (*family, *value))
        .collect();
    if let Some(applied) = applied
        && limits.iter().any(|(_, value)| *value != applied)
    {
        let limits: Vec<String> = (limits.iter())
            .map(|(family, value)| format!("{value} for {family}"))
            .collect();
        warnings.push(format!(
            "neighbor {}: {keyword} is {}; rustbgpd applies {key} = {applied} to every family of \
             the neighbor",
            neighbor.address,
            limits.join(", ")
        ));
    }
}

fn skip(model: &mut Model, line: usize, mut stanza: String, guidance: impl Into<String>) {
    super::redact_secret_line(&mut stanza);
    model.skips.push(Skip {
        line: Some(line),
        stanza,
        guidance: guidance.into(),
    });
}

/// Reflection and graceful restart settings of the instance.
fn reflector_line(
    model: &mut Model,
    state: &mut ParseState,
    line: usize,
    text: &str,
    words: &[&str],
) -> bool {
    match words {
        ["bgp", "cluster-id", id] => model.cluster_id = Some((*id).to_owned()),
        ["no", "bgp", "cluster-id", ..] => model.cluster_id = None,
        // The same as rustbgpd's fixed behavior. The report explains the eBGP gate.
        ["bgp", "client-to-client", "reflection"]
        | ["bgp", "retain", "route-target", "all"]
        | ["bgp", "graceful-restart", "notification"]
        | ["bgp", "log-neighbor-changes"]
        | ["no", "bgp", "ebgp-requires-policy"] => {}
        ["no", "bgp", "client-to-client", "reflection"] => skip(
            model,
            line,
            text.to_owned(),
            "rustbgpd always reflects between clients; to stop it, add a community to client \
             routes in import policy and deny that community in export policy to clients",
        ),
        ["bgp", "route-reflector", "allow-outbound-policy"] => state.allow_outbound_policy = true,
        ["no", "bgp", "route-reflector", "allow-outbound-policy"] => {
            state.allow_outbound_policy = false;
        }
        ["no", "bgp", "retain", "route-target", "all"] => skip(
            model,
            line,
            text.to_owned(),
            "rustbgpd keeps and reflects VPN routes with any route target; restrict them with \
             import policy",
        ),
        ["bgp", "graceful-restart"] => model.frr_gr_mode = Some(true),
        ["bgp", "graceful-restart-disable"] => model.frr_gr_mode = Some(false),
        ["no", "bgp", "graceful-restart" | "graceful-restart-disable"] => model.frr_gr_mode = None,
        ["bgp", "graceful-restart", "restart-time", secs] => match secs.parse() {
            Ok(secs) => model.gr_restart_time = Some(secs),
            Err(_) => return false,
        },
        ["bgp", "graceful-restart", "stalepath-time", secs] => match secs.parse() {
            Ok(secs) => model.gr_stale_routes_time = Some(secs),
            Err(_) => return false,
        },
        _ => return false,
    }
    true
}

/// One line inside `router bgp` (global part or a supported
/// address-family block).
#[expect(
    clippy::too_many_lines,
    reason = "BGP root statements stay together in one dispatch"
)]
fn bgp_line(model: &mut Model, line: usize, text: &str, af: Option<&Af>, state: &mut ParseState) {
    let words: Vec<&str> = text.split_whitespace().collect();

    if let Some(rest) = text.strip_prefix("neighbor ")
        && !matches_rustbgpd(&words)
    {
        neighbor_line(model, line, text, rest, af, state);
        return;
    }
    if reflector_line(model, state, line, text, &words) || matches_rustbgpd(&words) {
        return;
    }
    match words.as_slice() {
        ["bgp", "router-id", id] => {
            model.router_id = Some((*id).to_owned());
            return;
        }
        ["no", "neighbor", peer, "ttl-security", ..] => {
            // A group member goes back to the value of its group.
            entry(model, state, peer, line).options().ttl_security_hops = None;
            state.multihop.remove(&canonical_peer_key(peer));
            return;
        }
        ["no", "neighbor", peer, "activate"] => {
            if let Some(family) = af.and_then(|af| af.family()) {
                deactivate_family(model, state, peer, family, line, text);
                return;
            }
        }
        ["no", "neighbor", peer, "route-reflector-client"] => {
            if let Some(family) = af.copied().unwrap_or(Af::V4).family() {
                if let hash_map::Entry::Occupied(mut flags) =
                    state.rr_clients.entry(canonical_peer_key(peer))
                {
                    flags.get_mut().remove(family);
                    if flags.get().is_empty() {
                        flags.remove();
                    }
                }
                return;
            }
        }
        [
            "no",
            "neighbor",
            peer,
            "graceful-restart" | "graceful-restart-disable",
        ] => {
            entry(model, state, peer, line).graceful_restart(None);
            return;
        }
        ["no", "bgp", "default", "ipv4-unicast"] => {
            state.default_ipv4 = false;
            return;
        }
        ["bgp", "default", "ipv4-unicast"] => {
            state.default_ipv4 = true;
            return;
        }
        ["bgp", "listen", "range", ..] => {
            skip(model, line, text.to_owned(), super::DYNAMIC_GUIDANCE);
            return;
        }
        ["bgp", "bestpath", "as-path", "multipath-relax"] if af.is_none() => {
            model.multipath_relax = true;
            return;
        }
        ["no", "bgp", "bestpath", "as-path", "multipath-relax"] if af.is_none() => {
            model.multipath_relax = false;
            return;
        }
        ["no", "bgp", "network", "import-check"] => {
            state.network_import_check = false;
            return;
        }
        ["network", prefix, rest @ ..] if matches!(rest, [] | ["route-map", _]) => {
            if let Some(prefix) = network_prefix(af.copied().unwrap_or(Af::V4), prefix) {
                // The last line for a prefix counts.
                (state.mapped_networks).retain(|(_, _, listed, _)| *listed != prefix);
                if let [_, name] = rest {
                    model.networks.retain(|listed| *listed != prefix);
                    let mapped = (line, text.to_owned(), prefix, (*name).to_owned());
                    state.mapped_networks.push(mapped);
                } else if !model.networks.contains(&prefix) {
                    model.networks.push(prefix);
                }
                return;
            }
        }
        ["timers", "bgp", keepalive, hold] => {
            if let Ok(hold) = hold.parse::<u16>() {
                warn_keepalive(model, "instance default", keepalive, hold);
                state.default_hold = hold;
                return;
            }
        }
        _ => {}
    }
    if matches!(words.as_slice(), ["network", _, "route-map", ..]) {
        skip(
            model,
            line,
            text.to_owned(),
            "FRR `network ... route-map` applies a route-map when originating; rustbgpd [[networks]] can set communities, LOCAL_PREF, MED and next hop per entry but not arbitrary route-map match/set or the source-table condition; translate static attributes into the entry and conditions into export policy",
        );
        return;
    }
    if matches!(words.as_slice(), ["network", _] | ["redistribute", ..]) {
        skip(
            model,
            line,
            text.to_owned(),
            "FRR redistribution is not translated; announce fixed prefixes with [[networks]] (communities, LOCAL_PREF, MED, next hop), or use `rbgp rib add` / `rbgp rib delete` for changing routes. [[fib_tables]] is the opposite direction (BGP best routes into Linux), and export policy does not originate routes",
        );
        return;
    }
    skip(model, line, text.to_owned(), bgp_guidance(&words));
}

/// A unicast `network` prefix. FRR clears the host bits.
fn network_prefix(af: Af, prefix: &str) -> Option<String> {
    let (address, len) = prefix.split_once('/')?;
    let len: u8 = len.parse().ok()?;
    match (af, address.parse().ok()?) {
        (Af::V4, IpAddr::V4(address)) if len <= 32 => {
            Some(format!("{}/{len}", Ipv4Prefix::new(address, len).addr))
        }
        (Af::V6, IpAddr::V6(address)) if len <= 128 => {
            Some(format!("{}/{len}", Ipv6Prefix::new(address, len).addr))
        }
        _ => None,
    }
}

/// Records `route-map NAME permit|deny SEQ`.
fn route_map_entry(state: &mut ParseState, line: usize, text: &str, rest: &str) {
    let words: Vec<&str> = rest.split_whitespace().collect();
    let permit = matches!(words.as_slice(), [_, "permit", _]);
    let map = (state.route_maps).entry(words.first().map_or_else(String::new, ToString::to_string));
    map.or_default().push(RouteMapEntry {
        line,
        text: text.to_owned(),
        sets: permit.then(Network::default),
    });
}

/// Adds one line of a route-map entry; `None` if `[[networks]]` cannot express it.
fn route_map_set(mut sets: Network, text: &str) -> Option<Network> {
    // `+10` and `-10` change a value and do not set it.
    fn number<T: std::str::FromStr>(word: &str) -> Option<T> {
        word.starts_with(|c: char| c.is_ascii_digit())
            .then(|| word.parse().ok())?
    }
    let words: Vec<&str> = text.split_whitespace().collect();
    let repeated = |prefix: Option<&str>| {
        let kind = |value: &String| ["LC:", "RT:"].into_iter().find(|p| value.starts_with(p));
        sets.communities.iter().any(|value| kind(value) == prefix)
    };
    match words.as_slice() {
        ["set", "origin", "igp"] => {}
        ["set", "metric", value] => sets.med = Some(number(value)?),
        ["set", "local-preference", value] => sets.local_pref = Some(number(value)?),
        ["set", "community", values @ ..] if !repeated(None) => {
            for value in values {
                let known = match value.to_ascii_lowercase().as_str() {
                    "no-export" => "NO_EXPORT",
                    "no-advertise" => "NO_ADVERTISE",
                    "local-as" => "NO_EXPORT_SUBCONFED",
                    "blackhole" => "BLACKHOLE",
                    "graceful-shutdown" => "GRACEFUL_SHUTDOWN",
                    "no-peer" => "65535:65284",
                    _ => {
                        let (asn, local) = value.split_once(':')?;
                        number::<u16>(asn)?;
                        number::<u16>(local)?;
                        value
                    }
                };
                sets.communities.push(known.to_owned());
            }
        }
        ["set", "large-community", values @ ..] if !repeated(Some("LC:")) => {
            for value in values {
                let parts: Vec<u32> = value.split(':').map(number).collect::<Option<_>>()?;
                (parts.len() == 3).then_some(())?;
                sets.communities.push(format!("LC:{value}"));
            }
        }
        ["set", "extcommunity", "rt", values @ ..] if !repeated(Some("RT:")) => {
            for value in values {
                let (admin, local) = value.split_once(':')?;
                let two_octet = number::<u16>(admin).is_some();
                let wide = number::<u32>(admin).is_some() || admin.parse::<Ipv4Addr>().is_ok();
                let fits = u16::try_from(number::<u32>(local)?).is_ok();
                (two_octet || wide && fits).then_some(())?;
                sets.communities.push(format!("RT:{value}"));
            }
        }
        _ => return None,
    }
    Some(sets)
}

/// Resolves `network ... route-map` and reports every route-map with another use.
fn finalize_networks(model: &mut Model, state: &ParseState, input: &str) {
    let mut translated = HashSet::new();
    for (line, text, prefix, name) in &state.mapped_networks {
        if let Some([entry]) = state.route_maps.get(name).map(Vec::as_slice)
            && let Some(sets) = &entry.sets
        {
            model.attributed_networks.push(Network {
                prefix: prefix.clone(),
                ..sets.clone()
            });
            translated.insert(name.as_str());
        } else {
            skip(
                model,
                *line,
                text.clone(),
                "not announced: the importer reads a `network` route-map only if it is one permit \
                 entry that sets fixed communities, MED or LOCAL_PREF. Add the prefix to \
                 [[networks]] with its attributes, and put conditions into export policy",
            );
        }
    }
    // A name in any other line can be a use of the route-map.
    for (index, text) in input.lines().enumerate() {
        let read = (state.mapped_networks.iter()).any(|(line, ..)| *line == index + 1);
        if !read && !text.trim_start().starts_with("route-map ") {
            for word in text.split_whitespace() {
                translated.remove(word);
            }
        }
    }
    for (name, entries) in &state.route_maps {
        if !translated.contains(name.as_str()) {
            for entry in entries {
                skip(model, entry.line, entry.text.clone(), RPOL_GUIDANCE);
            }
        }
    }
}

/// Settings that ask for what rustbgpd always does. No report entry.
fn matches_rustbgpd(words: &[&str]) -> bool {
    matches!(
        words,
        [
            "bgp",
            "always-compare-med" | "enforce-first-as" | "reject-as-sets"
        ] | ["bgp", "bestpath", "compare-routerid"]
            | ["no", "bgp", "graceful-shutdown"]
            | [
                "no",
                "neighbor",
                _,
                "capability",
                "fqdn" | "software-version",
                ..
            ]
            | ["neighbor", _, "advertisement-interval", "0"]
            | ["neighbor", _, "disable-addpath-rx" | "enforce-first-as"]
    )
}

fn bgp_guidance(words: &[&str]) -> &'static str {
    match words {
        ["bgp", "graceful-shutdown"] => GRACEFUL_SHUTDOWN,
        ["bgp", "deterministic-med"] => {
            "rustbgpd compares MED across all neighboring ASes, in any order of arrival"
        }
        ["no", "bgp", "enforce-first-as"] | ["no", "neighbor", _, "enforce-first-as"] => {
            "rustbgpd treats an eBGP route with another first AS as withdrawn; only role = \
             \"route_server_client\", for a session to a route server, turns this check off"
        }
        ["no", "bgp", "reject-as-sets"] => {
            "rustbgpd treats a route with an AS_SET as withdrawn and has no switch to accept it; \
             replace such aggregates with ordinary AS sequences"
        }
        ["distance", ..] => {
            "FRR administrative distance ranks BGP against other protocols in one RIB; rustbgpd is BGP-only and has no distance setting. [[fib_tables]].metric is the Linux kernel metric for installed BGP routes, not route selection"
        }
        ["table-map", ..] => {
            "FRR table-map applies a route-map to attributes of routes sent to the FIB; rustbgpd [[fib_tables]].policy is a .rpol filter that selects BGP best routes to install and cannot rewrite attributes — translate by hand"
        }
        ["default-metric", ..] => {
            "FRR default-metric supplies MED to routes redistributed from other protocols; rustbgpd redistributes nothing into BGP — set med per [[networks]] entry or in policy by hand"
        }
        ["bgp", "bestpath", "med", options @ ..] if options.contains(&"missing-as-worst") => {
            "rustbgpd counts a missing MED as zero; in import policy, set MED 4294967295 on \
             routes without one (`!exists route.med`)"
        }
        _ => GENERIC_GUIDANCE,
    }
}

fn canonical_peer_key(peer: &str) -> String {
    peer.parse::<IpAddr>()
        .map_or_else(|_| peer.to_owned(), |ip| ip.to_string())
}

fn ensure_neighbor(model: &mut Model, state: &mut ParseState, peer: &str, line: usize) -> usize {
    let key = canonical_peer_key(peer);
    if let Some(pos) = model
        .neighbors
        .iter()
        .position(|neighbor| neighbor.address == key)
    {
        return pos;
    }
    let default_ipv4 = state.default_ipv4;
    state
        .peers
        .entry(key.clone())
        .or_insert_with(|| ActiveFamilies::new(default_ipv4));
    model.neighbors.push(Neighbor {
        address: key,
        source_line: line,
        ..Neighbor::default()
    });
    model.neighbors.len() - 1
}

fn ensure_group(model: &mut Model, state: &mut ParseState, name: &str) -> usize {
    if let Some(pos) = model.groups.iter().position(|group| group.name == name) {
        return pos;
    }
    let default_ipv4 = state.default_ipv4;
    state
        .groups
        .entry(name.to_owned())
        .or_insert_with(|| ActiveFamilies::new(default_ipv4));
    model.groups.push(Group {
        name: name.to_owned(),
        ..Group::default()
    });
    model.groups.len() - 1
}

fn group_members(model: &Model, group_name: &str) -> Vec<String> {
    model
        .neighbors
        .iter()
        .filter(|neighbor| neighbor.peer_group.as_deref() == Some(group_name))
        .map(|neighbor| neighbor.address.clone())
        .collect()
}

fn activate_family(
    model: &mut Model,
    state: &mut ParseState,
    peer: &str,
    family: &'static str,
    line: usize,
    text: &str,
) {
    if peer.parse::<IpAddr>().is_ok() {
        let idx = ensure_neighbor(model, state, peer, line);
        let key = model.neighbors[idx].address.clone();
        let peer_state = state
            .peers
            .entry(key.clone())
            .or_insert_with(|| ActiveFamilies::new(state.default_ipv4));
        peer_state.activate(family);
        state.touched.insert(key);
        return;
    }
    if let Some(group_idx) = model.groups.iter().position(|group| group.name == peer) {
        let group_name = model.groups[group_idx].name.clone();
        let already_active = state
            .groups
            .get(&group_name)
            .is_some_and(|state| state.contains(family));
        if already_active {
            return;
        }
        let default_ipv4 = state.default_ipv4;
        let group_state = state
            .groups
            .entry(group_name.clone())
            .or_insert_with(|| ActiveFamilies::new(default_ipv4));
        group_state.activate(family);
        for member in group_members(model, &group_name) {
            let member_state = state
                .peers
                .entry(member)
                .or_insert_with(|| ActiveFamilies::new(default_ipv4));
            if !member_state.contains(family) {
                member_state.activate(family);
            }
        }
        return;
    }
    skip(
        model,
        line,
        text.to_owned(),
        "peer name is neither an imported IP neighbor nor a declared peer group — carry the \
         activation over by hand if needed",
    );
}

fn deactivate_family(
    model: &mut Model,
    state: &mut ParseState,
    peer: &str,
    family: &'static str,
    line: usize,
    text: &str,
) {
    if peer.parse::<IpAddr>().is_ok() {
        let key = canonical_peer_key(peer);
        if let Some(neighbor) = model
            .neighbors
            .iter()
            .find(|neighbor| neighbor.address == key)
        {
            let neighbor_key = neighbor.address.clone();
            let default_ipv4 = state.default_ipv4;
            let peer_state = state
                .peers
                .entry(neighbor_key.clone())
                .or_insert_with(|| ActiveFamilies::new(default_ipv4));
            peer_state.deactivate(family);
            state.touched.insert(neighbor_key);
            return;
        }
        skip(
            model,
            line,
            text.to_owned(),
            "neighbor is not declared; FRR rejects deactivating an undeclared neighbor — \
             declare it first or verify by hand",
        );
        return;
    }
    if let Some(group) = model.groups.iter().find(|group| group.name == peer) {
        let group_name = group.name.clone();
        let already_active = state
            .groups
            .get(&group_name)
            .is_some_and(|state| state.contains(family));
        if !already_active {
            return;
        }
        if let Some(group_state) = state.groups.get_mut(&group_name) {
            group_state.deactivate(family);
        }
        for member in group_members(model, &group_name) {
            if let Some(member_state) = state.peers.get_mut(&member) {
                member_state.deactivate(family);
            }
        }
        return;
    }
    skip(
        model,
        line,
        text.to_owned(),
        "peer name is neither an imported IP neighbor nor a declared peer group — carry the \
         deactivation over by hand if needed",
    );
}

fn bind_peer_group(
    model: &mut Model,
    state: &mut ParseState,
    peer: &str,
    group_name: &str,
    line: usize,
    text: &str,
) {
    let idx = ensure_neighbor(model, state, peer, line);
    let key = model.neighbors[idx].address.clone();
    if model.neighbors[idx].peer_group.as_deref() == Some(group_name) {
        return;
    }
    if let Some(existing) = model.neighbors[idx].peer_group.clone() {
        skip(
            model,
            line,
            text.to_owned(),
            format!(
                "peer already belongs to peer group {existing}; FRR refuses changing peer groups \
                 — keep the original binding or verify by hand"
            ),
        );
        return;
    }
    model.neighbors[idx].peer_group = Some(group_name.to_owned());
    if !model.groups.iter().any(|group| group.name == group_name) {
        return;
    }
    let default_ipv4 = state.default_ipv4;
    let group_state = state
        .groups
        .entry(group_name.to_owned())
        .or_insert_with(|| ActiveFamilies::new(default_ipv4))
        .clone();
    if let Some(member_state) = state.peers.get(&key) {
        let cleared: Vec<String> = member_state
            .members()
            .into_iter()
            .filter(|family| !group_state.contains(family))
            .collect();
        for family in cleared {
            model.warnings.push(format!(
                "neighbor {key}: line {line}: source activates {family} and joins peer group \
                 {group_name} without it; FRR drops {family} on binding — importer follows FRR \
                 state; verify the intended families by hand"
            ));
        }
    }
    state.peers.insert(key.clone(), group_state);
    state.touched.remove(&key);
}

#[expect(
    clippy::too_many_lines,
    reason = "single dispatch table keeps all FRR neighbor attributes together"
)]
fn neighbor_line(
    model: &mut Model,
    line: usize,
    text: &str,
    rest: &str,
    af: Option<&Af>,
    state: &mut ParseState,
) {
    let mut words = rest.split_whitespace();
    let Some(peer) = words.next() else {
        skip(model, line, text.to_owned(), GENERIC_GUIDANCE);
        return;
    };
    let peer = peer.to_owned();
    let attr: Vec<&str> = words.collect();

    // Group declaration comes first in FRR configs; the group name is literal.
    if attr == ["peer-group"] {
        ensure_group(model, state, &peer);
        return;
    }
    if let ["peer-group", group] = attr.as_slice() {
        bind_peer_group(model, state, &peer, group, line, text);
        return;
    }

    if matches!(attr.as_slice(), ["ebgp-multihop", ttl @ ..] if ttl != ["1"])
        || attr.first() == Some(&"ttl-security")
    {
        state.multihop.insert(canonical_peer_key(&peer));
    }

    match attr.as_slice() {
        ["remote-as", value] => match value.parse::<u32>() {
            Ok(asn) => entry(model, state, &peer, line).remote_asn(RemoteAsn::Number(asn)),
            Err(_) if *value == "external" => {
                entry(model, state, &peer, line).remote_asn(RemoteAsn::External);
            }
            Err(_) if *value == "internal" => {
                if let Some(local) = model.local_asn {
                    entry(model, state, &peer, line).remote_asn(RemoteAsn::Number(local));
                } else {
                    skip(model, line, text.to_owned(), GENERIC_GUIDANCE);
                }
            }
            Err(_) => skip(
                model,
                line,
                text.to_owned(),
                "use a decimal remote AS number (not ASDOT), `internal`, or `external`",
            ),
        },
        ["local-as", value, rest @ ..] => {
            let mode = match rest {
                [] => Some("prepend-both"),
                ["no-prepend"] => Some("keep-global"),
                ["no-prepend", "replace-as"] => Some("replace"),
                _ => None,
            };
            if let Some(mode) = mode
                && let Ok(asn) = value.parse::<u32>()
                && asn > 0
            {
                if model.local_asn == Some(asn) {
                    model.warnings.push(format!(
                        "neighbor {peer}: line {line}: local-as {asn} matches router bgp {asn}; omitting redundant local_asn"
                    ));
                } else {
                    entry(model, state, &peer, line).local_asn(asn, mode);
                }
            } else {
                skip(
                    model,
                    line,
                    text.to_owned(),
                    "only `local-as <asn>`, `local-as <asn> no-prepend`, and `local-as <asn> no-prepend replace-as` translate to rustbgpd `local_asn` / `local_asn_mode`; `dual-as` is not supported",
                );
            }
        }
        ["allowas-in", options @ ..] => {
            let times = match options {
                // FRR's count when none is given.
                [] => Some(3),
                [times] => times.parse().ok().filter(|times| (1..=10).contains(times)),
                _ => None,
            };
            let family = af.copied().unwrap_or(Af::V4).family();
            if let (Some(times), Some(family)) = (times, family) {
                let options = entry(model, state, &peer, line).options();
                options.allow_own_as = options.allow_own_as.max(Some(times));
                state.family_option(&peer, ("allowas-in", family), times);
            } else {
                skip(
                    model,
                    line,
                    text.to_owned(),
                    "set allow_own_as = 1 to 10 by hand; to accept only routes that started in \
                     your AS, as `origin` does, also check the path's origin in import policy",
                );
            }
        }
        ["as-override"] if af.copied().unwrap_or(Af::V4).family().is_some() => {
            entry(model, state, &peer, line).options().as_override = Some(true);
            let family = af.copied().unwrap_or(Af::V4).family();
            state.family_option(&peer, ("as-override", family.expect("checked")), 1);
        }
        ["passive"] => entry(model, state, &peer, line).options().passive = Some(true),
        ["port", port] if port.parse::<u16>().is_ok_and(|port| port != 0) => {
            entry(model, state, &peer, line).options().remote_port = port.parse().ok();
        }
        ["description", ..] => {
            let description = attr[1..].join(" ");
            entry(model, state, &peer, line).description(description);
        }
        ["bfd"] => {
            entry(model, state, &peer, line);
            state.bfd.entry(canonical_peer_key(&peer)).or_default();
        }
        ["bfd", "profile", name] => {
            entry(model, state, &peer, line);
            state
                .bfd
                .insert(canonical_peer_key(&peer), Some((*name).to_owned()));
        }
        ["ttl-security", "hops", hops] => {
            let hops = hops.parse().ok().filter(|hops| (1..=254).contains(hops));
            if hops.is_none() {
                skip(
                    model,
                    line,
                    text.to_owned(),
                    "set ttl_security = true and ttl_security_hops by hand; a neighbor that uses \
                     ttl-security too refuses the session without it",
                );
            }
            entry(model, state, &peer, line).options().ttl_security_hops = hops;
        }
        ["bfd", "strict", ..] => skip(
            model,
            line,
            text.to_owned(),
            "set strict = true in the neighbor's bfd table by hand to withhold BGP until BFD is \
             up; it has no hold-time, and unlike FRR it allows BGP while the peer has BFD \
             administratively down",
        ),
        ["bfd", "check-control-plane-failure"] => skip(
            model,
            line,
            text.to_owned(),
            "rustbgpd does not evaluate the BFD control-plane-independent bit; a BFD failure \
             always ends the session",
        ),
        ["bfd", ..] => skip(
            model,
            line,
            text.to_owned(),
            "define a [[bfd_profiles]] entry with these timers and attach it with \
             bfd = { profile = ... } by hand",
        ),
        // FRR's `timers connect <N>` sets the TCP connect-retry timer, not
        // the keepalive/hold pair.
        ["timers", "connect", secs] => {
            let mut options = *entry(model, state, &peer, line).options();
            if options.set_connect_retry_time(secs.parse().ok(), &mut model.warnings) {
                *entry(model, state, &peer, line).options() = options;
            } else {
                skip(model, line, text.to_owned(), GENERIC_GUIDANCE);
            }
        }
        ["timers", "delayopen", ..] => skip(
            model,
            line,
            text.to_owned(),
            "rustbgpd does not support the DelayOpen timer",
        ),
        ["timers", keepalive, hold] => {
            if let Ok(hold_secs) = hold.parse::<u16>() {
                warn_keepalive(model, &format!("neighbor {peer}"), keepalive, hold_secs);
                entry(model, state, &peer, line).hold_time(hold_secs);
            } else {
                skip(model, line, text.to_owned(), GENERIC_GUIDANCE);
            }
        }
        ["password", ..] => entry(model, state, &peer, line).auth(),
        // `shutdown rtt ...` is a conditional shutdown, not an admin state.
        ["shutdown"] => entry(model, state, &peer, line).admin_down(None),
        ["shutdown", "message", message @ ..] if !message.is_empty() => {
            entry(model, state, &peer, line).admin_down(Some(message.join(" ")));
        }
        ["activate"] => {
            if let Some(family) = af.and_then(|af| af.family()) {
                activate_family(model, state, &peer, family, line, text);
            } else {
                skip(model, line, text.to_owned(), GENERIC_GUIDANCE);
            }
        }
        ["update-source", values @ ..] => {
            let address = match entry(model, state, &peer, line) {
                Entry::Group(g) => &mut g.local_address,
                Entry::Neighbor(n) => &mut n.local_address,
            };
            let literal = match values {
                [value] => Some(*value),
                _ => None,
            };
            if !address.set(literal) {
                skip(model, line, text.to_owned(), super::SOURCE_GUIDANCE);
            }
        }
        ["next-hop-self", ..] if !matches!(af, None | Some(Af::V4 | Af::V6)) => skip(
            model,
            line,
            text.to_owned(),
            "rustbgpd cannot change the next hop in this family; clients must reach the one it \
             received",
        ),
        ["next-hop-self", "force"] => skip(
            model,
            line,
            text.to_owned(),
            "review `set next-hop self` in export policy; like `force`, it includes reflected routes",
        ),
        ["next-hop-self", ..] => skip(
            model,
            line,
            text.to_owned(),
            "review `set next-hop self` in export policy; ordinary eBGP already rewrites the next hop, \
             and FRR leaves reflected routes unchanged without `force`",
        ),
        ["route-reflector-client"] => {
            entry(model, state, &peer, line);
            if let Some(family) = af.copied().unwrap_or(Af::V4).family() {
                state
                    .rr_clients
                    .entry(canonical_peer_key(&peer))
                    .or_default()
                    .insert(family);
            }
        }
        ["graceful-restart"] => entry(model, state, &peer, line).graceful_restart(Some(true)),
        ["graceful-restart-disable"] => {
            entry(model, state, &peer, line).graceful_restart(Some(false));
        }
        ["graceful-restart-helper"] => skip(model, line, text.to_owned(), super::HELPER_GUIDANCE),
        ["route-server-client"] => {
            model.route_server = true;
            skip(model, line, text.to_owned(), RS_CLIENT);
        }
        ["local-role", role, "strict-mode"] => {
            let guidance = local_role_guidance(role, true);
            if *role == "rs-server" {
                model.route_server = true;
            }
            skip(
                model,
                line,
                text.to_owned(),
                guidance.as_deref().unwrap_or(GENERIC_GUIDANCE),
            );
        }
        ["local-role", role] => {
            let guidance = local_role_guidance(role, false);
            if *role == "rs-server" {
                model.route_server = true;
            }
            skip(
                model,
                line,
                text.to_owned(),
                guidance.as_deref().unwrap_or(GENERIC_GUIDANCE),
            );
        }
        ["capability", "fqdn" | "software-version", ..] => skip(
            model,
            line,
            text.to_owned(),
            "rustbgpd does not send this capability",
        ),
        ["graceful-shutdown"] => skip(model, line, text.to_owned(), GRACEFUL_SHUTDOWN),
        ["advertisement-interval", ..] => skip(
            model,
            line,
            text.to_owned(),
            "rustbgpd has no advertisement interval; pace changes at the source if a receiver \
             depends on the delay",
        ),
        ["remove-private-AS", options @ ..] => {
            let guidance = match options {
                [] => "set remove_private_as = \"remove\" by hand",
                ["all"] => "set remove_private_as = \"all\" by hand",
                ["all", "replace-AS"] => "set remove_private_as = \"replace\" by hand",
                _ => {
                    "remove_private_as = \"replace\" also changes paths that mix private and \
                     public ASNs; set it by hand if that is acceptable"
                }
            };
            let guidance = format!(
                "{guidance}. It has no effect with route_server_client = true, where FRR does \
                 remove private ASNs"
            );
            skip(model, line, text.to_owned(), guidance);
        }
        ["maximum-prefix-out", limit] if matches!(af, None | Some(Af::V4 | Af::V6)) => {
            let family = if matches!(af, Some(Af::V6)) {
                "ipv6"
            } else {
                "ipv4"
            };
            let guidance = format!(
                "set max_prefixes_out_{family}_unicast = {limit} by hand; like FRR, it withholds \
                 the excess and keeps the session"
            );
            skip(model, line, text.to_owned(), guidance);
        }
        ["addpath-tx-all-paths"] => skip(
            model,
            line,
            text.to_owned(),
            "set send = true in [neighbors.add_path] and leave send_max out",
        ),
        ["addpath-tx-best-selected", count] => {
            let guidance = match count.parse::<u32>() {
                // FRR sends the best path as well as this many others.
                Ok(count) => format!(
                    "set send = true and send_max = {} in [neighbors.add_path]; FRR sends the \
                     best path plus {count}, and send_max counts all of them",
                    count.saturating_add(1)
                ),
                Err(_) => GENERIC_GUIDANCE.to_owned(),
            };
            skip(model, line, text.to_owned(), guidance);
        }
        ["addpath-rx-paths-limit", limit] => skip(
            model,
            line,
            text.to_owned(),
            format!("set receive = true and receive_max = {limit} in [neighbors.add_path]"),
        ),
        ["soft-reconfiguration", "inbound"] => {
            skip(model, line, text.to_owned(), super::RETAIN_GUIDANCE);
        }
        ["maximum-prefix", ..] => {
            apply_maximum_prefix(model, state, line, text, &peer, af, &attr[1..]);
        }
        ["route-map", ..] => {
            if attr.last() == Some(&"out") {
                state
                    .out_route_maps
                    .push((model.skips.len(), canonical_peer_key(&peer)));
            }
            skip(model, line, text.to_owned(), RPOL_GUIDANCE);
        }
        [
            "prefix-list" | "filter-list" | "distribute-list" | "unsuppress-map",
            ..,
        ] => {
            skip(model, line, text.to_owned(), RPOL_GUIDANCE);
        }
        _ => skip(model, line, text.to_owned(), GENERIC_GUIDANCE),
    }
}

fn bfd_line(
    model: &mut Model,
    line: usize,
    text: &str,
    block: &mut Option<BfdBlock>,
    state: &mut ParseState,
) {
    let words: Vec<&str> = text.split_whitespace().collect();
    match words.as_slice() {
        // Until the peer's `exit` the line attaches a profile, it defines none.
        ["profile", _] if matches!(block, Some(BfdBlock::Peer)) => return,
        ["profile", name] => {
            let position = model.bfd_profiles.iter().position(|p| p.name == *name);
            *block = Some(BfdBlock::Profile(position.unwrap_or_else(|| {
                model
                    .bfd_profiles
                    .push(default_bfd_profile((*name).to_owned()));
                model.bfd_profiles.len() - 1
            })));
            return;
        }
        ["peer", ..] => {
            *block = Some(BfdBlock::Peer);
            skip(
                model,
                line,
                text.to_owned(),
                "BFD outside a BGP neighbor is not supported. If this address is a BGP neighbor, \
                 FRR uses the settings below this line for it: copy them to a [[bfd_profiles]] \
                 entry and attach it with bfd = { profile = ... }",
            );
            return;
        }
        _ => {}
    }
    let Some(BfdBlock::Profile(index)) = *block else {
        if block.is_none() {
            skip(model, line, text.to_owned(), GENERIC_GUIDANCE);
        }
        return;
    };
    let profile = &mut model.bfd_profiles[index];
    let (key, value) = match words.as_slice() {
        ["shutdown"] => {
            state.bfd_shutdown.insert(profile.name.clone());
            return;
        }
        ["no", "shutdown"] => {
            state.bfd_shutdown.remove(&profile.name);
            return;
        }
        ["no", "passive-mode" | "echo-mode"] => return,
        [
            key @ ("detect-multiplier" | "receive-interval" | "transmit-interval"),
            value,
        ] => (*key, *value),
        _ => {
            skip(
                model,
                line,
                text.to_owned(),
                "no [[bfd_profiles]] setting: rustbgpd has no BFD echo, passive mode, minimum TTL \
                 or authentication",
            );
            return;
        }
    };
    let value = value.parse::<u32>().unwrap_or_default();
    let accepted = match key {
        "detect-multiplier" => {
            let multiplier = u8::try_from(value).ok().filter(|value| *value >= 2);
            multiplier
                .inspect(|value| profile.multiplier = *value)
                .is_some()
        }
        _ if !(100..=4_294_967).contains(&value) => false,
        "receive-interval" => {
            profile.min_rx_interval = value;
            true
        }
        _ => {
            profile.min_tx_interval = value;
            true
        }
    };
    if !accepted {
        let name = &profile.name;
        model.warnings.push(format!(
            "line {line}: BFD profile {name:?}: `{text}` is outside what rustbgpd accepts \
             (multiplier 2 to 255, intervals 100 to 4294967 ms); emitted with FRR's default \
             instead. Choose a value and check how fast a failure is detected"
        ));
    }
}

fn default_bfd_profile(name: String) -> BfdProfile {
    BfdProfile {
        name,
        min_tx_interval: 300,
        min_rx_interval: 300,
        multiplier: 3,
    }
}

/// The profile for a neighbor whose FRR configuration names none.
fn frr_default_bfd(model: &mut Model) -> String {
    let mut name = "frr-default".to_owned();
    while let Some(profile) = model.bfd_profiles.iter().find(|p| p.name == name) {
        if *profile == default_bfd_profile(name.clone()) {
            return name;
        }
        name.push_str("-2");
    }
    model.bfd_profiles.push(default_bfd_profile(name.clone()));
    name
}

/// Attach BFD to each neighbor. A group's attachment is resolved here and not
/// emitted on the group: FRR lets a member keep the group's profile next to
/// its own plain `bfd`, and picks single-hop or multihop per neighbor.
fn finalize_bfd(model: &mut Model, state: &ParseState) {
    // Each note once, with the neighbors that it applies to.
    let mut notes: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for index in 0..model.neighbors.len() {
        let neighbor = &model.neighbors[index];
        let address = neighbor.address.clone();
        let group_name = neighbor.peer_group.clone();
        let group = group_name
            .as_ref()
            .and_then(|name| model.groups.iter().find(|group| group.name == *name));
        let keys = || [Some(&address), group_name.as_ref()].into_iter().flatten();
        if !keys().any(|key| state.bfd.contains_key(key)) {
            continue;
        }
        let Some(remote) = neighbor
            .remote_asn
            .or_else(|| group.and_then(|group| group.remote_asn))
        else {
            continue; // not emitted
        };
        let internal = [
            model.local_asn,
            neighbor.local_asn,
            group.and_then(|group| group.local_asn),
        ]
        .into_iter()
        .flatten()
        .any(|local| remote == RemoteAsn::Number(local));
        let multihop = !internal && keys().any(|key| state.multihop.contains(key));
        let link_local = address
            .parse::<std::net::Ipv6Addr>()
            .is_ok_and(|address| address.is_unicast_link_local());
        let mut note = |text: String| notes.entry(text).or_default().push(address.clone());

        let named = keys().find_map(|key| state.bfd.get(key)?.clone());
        // Not by the resolved name: the source may define `frr-default` too.
        let shutdown = named
            .as_ref()
            .is_some_and(|name| state.bfd_shutdown.contains(name));
        let profile = match named {
            Some(name) if model.bfd_profiles.iter().any(|p| p.name == name) => name,
            Some(name) => {
                note(format!(
                    "profile {name:?} is not defined in the source. FRR then uses its default \
                     timers; emitted a profile with the same timers"
                ));
                frr_default_bfd(model)
            }
            None => frr_default_bfd(model),
        };
        if shutdown {
            note(format!(
                "profile {profile:?} is shut down in FRR; emitted bfd with enabled = false"
            ));
        } else if internal && !link_local {
            note(format!(
                "not emitted for iBGP. FRR uses single-hop BFD if the neighbor is on a connected \
                 subnet and multihop BFD if not, and the source does not show which. Add \
                 bfd = {{ profile = {profile:?} }} by hand, with multihop = true if the neighbor \
                 is not on a connected subnet"
            ));
            continue;
        } else if multihop && link_local {
            note(
                "not emitted. FRR uses multihop BFD here, which rustbgpd does not have for a \
                 link-local neighbor"
                    .to_owned(),
            );
            continue;
        } else if multihop {
            note(
                "`ebgp-multihop` or `ttl-security` makes FRR use multihop BFD; emitted \
                 multihop = true. Unlike FRR, rustbgpd does not limit the hops that a received \
                 BFD packet took. To send from a loopback address, set [global].listen_addresses"
                    .to_owned(),
            );
        }
        model.neighbors[index].bfd = Some(BfdAttachment {
            profile,
            shutdown,
            multihop: multihop && !shutdown,
        });
    }
    for (text, neighbors) in notes {
        let neighbors = neighbors.join(", ");
        model
            .warnings
            .push(format!("BFD of neighbors {neighbors}: {text}"));
    }
}

fn rpki_line(model: &mut Model, line: usize, text: &str, state: &mut ParseState) {
    let words: Vec<&str> = text.split_whitespace().collect();
    match words.as_slice() {
        [
            "rpki",
            key @ ("polling_period" | "retry_interval" | "expire_interval"),
            value,
        ] => {
            let index = match *key {
                "polling_period" => 0,
                "retry_interval" => 1,
                _ => 2,
            };
            let value = value.parse().ok().filter(|value| *value > 0);
            if value.is_none() {
                skip(model, line, text.to_owned(), super::RPKI_GUIDANCE);
            }
            state.rpki_intervals[index] = value;
        }
        ["rpki", "cache", "tcp", host, port, rest @ ..] => {
            let port = port.parse().ok().filter(|port| *port != 0);
            let Some(address) = port.and_then(|port| host_port(host, port)) else {
                skip(
                    model,
                    line,
                    text.to_owned(),
                    "set [[rpki.cache_servers]].address by hand to an address or host name with \
                     a port number",
                );
                return;
            };
            for option in rest.chunks(2) {
                match option {
                    ["preference", value] => {
                        state.rpki_preferences.insert((*value).to_owned());
                    }
                    ["source", source] => model.warnings.push(format!(
                        "line {line}: RPKI cache {address}: rustbgpd cannot set the source \
                         address ({source} in FRR); check that the cache accepts the address \
                         that the routing table selects"
                    )),
                    _ => skip(model, line, text.to_owned(), super::RPKI_GUIDANCE),
                }
            }
            if !model.rpki_caches.iter().any(|c| c.address == address) {
                model.rpki_caches.push(RpkiCache {
                    address,
                    ..RpkiCache::default()
                });
            }
        }
        ["rpki", "cache", "ssh", ..] => skip(
            model,
            line,
            "rpki cache ssh ...".to_owned(),
            "rustbgpd RTR is plain TCP only (no SSH transport); configure a TCP [[rpki.cache_servers]] entry by hand",
        ),
        _ => skip(model, line, text.to_owned(), super::RPKI_GUIDANCE),
    }
}

fn finalize_rpki(model: &mut Model, state: &ParseState) {
    if model.rpki_caches.is_empty() {
        return;
    }
    if state.rpki_preferences.len() > 1 {
        model.warnings.push(
            "RPKI cache `preference` is not translated: FRR uses the most preferred caches that \
             work, rustbgpd connects to every [[rpki.cache_servers]] entry and uses the records \
             of all"
                .to_owned(),
        );
    }
    for cache in &mut model.rpki_caches {
        *cache = super::rpki_cache(
            &mut model.warnings,
            std::mem::take(&mut cache.address),
            "polling_period",
            state.rpki_intervals,
        );
    }
}

fn bmp_line(model: &mut Model, line: usize, text: &str, target: &mut BmpTarget) {
    let words: Vec<&str> = text.split_whitespace().collect();
    match words.as_slice() {
        ["bmp", "connect", host, "port", port, rest @ ..] => {
            target.connects = true;
            let port = port.parse().ok().filter(|port| *port != 0);
            let (Some(port), Ok(address)) = (port, host.parse::<IpAddr>()) else {
                skip(
                    model,
                    line,
                    text.to_owned(),
                    "[[bmp.collectors]].address takes a numeric address and port, not a host \
                     name; add the collector by hand",
                );
                return;
            };
            let address = std::net::SocketAddr::new(address, port).to_string();
            // FRR's defaults, in milliseconds.
            let (mut min, mut max) = (30_000_u64, 720_000_u64);
            for option in rest.chunks(2) {
                match option {
                    ["min-retry", value] => min = value.parse().unwrap_or(min),
                    ["max-retry", value] => max = value.parse().unwrap_or(max),
                    ["source-interface", _] => model.warnings.push(format!(
                        "line {line}: BMP collector {address}: rustbgpd has no source-interface; \
                         the routing table selects the source address"
                    )),
                    _ => skip(model, line, text.to_owned(), GENERIC_GUIDANCE),
                }
            }
            let reconnect = max.div_ceil(1000).max(1);
            if min != 1000 || max % 1000 != 0 {
                model.warnings.push(format!(
                    "line {line}: BMP collector {address}: FRR waits {min} ms after a failed \
                     connection and at most {max} ms; rustbgpd starts at 1 second and doubles \
                     the wait up to reconnect_interval = {reconnect}"
                ));
            }
            target.collectors.push((address, reconnect));
        }
        ["bmp", "monitor", afi, safi, policy] => {
            let family = match (*afi, *safi) {
                ("ipv4", "unicast") => Af::V4,
                ("ipv6", "unicast") => Af::V6,
                ("ipv4", "vpn") => Af::V4Vpn,
                ("ipv6", "vpn") => Af::V6Vpn,
                ("l2vpn", "evpn") => Af::Evpn,
                _ => Af::Unsupported,
            };
            let view = match *policy {
                "pre-policy" => Some("rib_in_pre"),
                "post-policy" if family != Af::Evpn => Some("rib_in_post"),
                "loc-rib" if family != Af::Evpn => Some("loc_rib"),
                _ => None,
            };
            if let (Some(view), Some(family)) = (view, family.family()) {
                target.views.push((view, family));
            } else {
                skip(
                    model,
                    line,
                    text.to_owned(),
                    "rustbgpd does not send this view of this family: rib_in_post and loc_rib \
                     cover IPv4 and IPv6 unicast and VPN",
                );
            }
        }
        ["bmp", "stats"] => target.stats_ms = Some(60_000),
        ["bmp", "stats", "interval", value] => target.stats_ms = value.parse().ok(),
        ["bmp", "mirror", ..] => skip(
            model,
            line,
            text.to_owned(),
            "BMP route mirroring is not supported; only route-monitoring streams map to [[bmp.collectors]].monitor",
        ),
        ["bmp", "listener", ..] => skip(
            model,
            line,
            text.to_owned(),
            "rustbgpd does not listen for collectors, it connects to them; add each one as \
             [[bmp.collectors]] by hand",
        ),
        _ => skip(
            model,
            line,
            text.to_owned(),
            "FRR BMP target option is not translated; configure [bmp] and [[bmp.collectors]] by hand",
        ),
    }
}

fn finalize_bmp(model: &mut Model, state: &ParseState) {
    const ROUTE_VIEWS: [&str; 4] = [
        "ipv4_unicast",
        "ipv6_unicast",
        "l3vpn_ipv4_unicast",
        "l3vpn_ipv6_unicast",
    ];
    let used: BTreeSet<String> = model
        .neighbors
        .iter()
        .filter_map(|neighbor| state.peers.get(&neighbor.address))
        .flat_map(ActiveFamilies::members)
        .collect();
    for target in &state.bmp_targets {
        let name = &target.name;
        if target.collectors.is_empty() || target.views.is_empty() {
            // An unusable `bmp connect` has its own entry.
            if !target.connects || !target.collectors.is_empty() {
                skip(
                    model,
                    target.line,
                    format!("bmp targets {name}"),
                    "a [[bmp.collectors]] entry needs an address and at least one monitor view \
                     (rib_in_pre, rib_in_post, rib_out_post, loc_rib), and this target lacks one \
                     of them; add the collector by hand",
                );
            }
            continue;
        }
        let mut monitor: Vec<&'static str> = Vec::new();
        for (view, _) in &target.views {
            if !monitor.contains(view) {
                monitor.push(view);
            }
        }
        let mut extra = Vec::new();
        for view in &monitor {
            for family in used.iter().map(String::as_str) {
                let sent = *view == "rib_in_pre" || ROUTE_VIEWS.contains(&family);
                if sent && !target.views.iter().any(|(v, f)| v == view && *f == family) {
                    extra.push(format!("{view} of {family}"));
                }
            }
        }
        if !extra.is_empty() {
            model.warnings.push(format!(
                "bmp targets {name}: a rustbgpd monitor view covers all address families; these \
                 collectors also receive {}",
                extra.join(", ")
            ));
        }
        if target.stats_ms != Some(60_000) {
            let frr = target.stats_ms.map_or_else(
                || "sends none here".to_owned(),
                |interval| format!("sends them every {interval} ms here"),
            );
            model.warnings.push(format!(
                "bmp targets {name}: rustbgpd sends BMP statistics every 60 seconds and has no \
                 setting for it; FRR {frr}"
            ));
        }
        for (address, reconnect_interval) in &target.collectors {
            if let Some(collector) = model
                .bmp_collectors
                .iter_mut()
                .find(|collector| collector.address == *address)
            {
                for view in &monitor {
                    if !collector.monitor.contains(view) {
                        collector.monitor.push(view);
                    }
                }
                model.warnings.push(format!(
                    "bmp targets {name}: collector {address} is also in another target; rustbgpd \
                     accepts it once, emitted with the views of both"
                ));
                continue;
            }
            model.bmp_collectors.push(BmpCollector {
                address: address.clone(),
                monitor: monitor.clone(),
                reconnect_interval: *reconnect_interval,
            });
        }
    }
}

const RS_CLIENT: &str = "set route_server_client = true and rs_control_communities = false before \
    enabling exports; this applies across families and does not negotiate a BGP Role. For routes \
    from a neighbor that is not a client, FRR drops a learned MED and sends its own next hop \
    unless the received one is on the client's subnet; rustbgpd keeps both";
const GRACEFUL_SHUTDOWN: &str = "use `rbgp gshut` (--all or --neighbor) at run time; it adds \
    GRACEFUL_SHUTDOWN but, unlike FRR, does not send LOCAL_PREF 0 to iBGP peers, so set that in \
    export policy";
const RR_ROUTE_MAP: &str = "hand-translate to .rpol; see docs/reference/rpol-language.md. FRR \
    ignores this map's attribute changes on routes reflected between iBGP peers, while rustbgpd \
    applies them; limit those changes to routes with route-type other than internal";

/// FRR's `local-role` spelling to the rustbgpd `role` setting.
fn local_role_guidance(role: &str, strict: bool) -> Option<String> {
    let target = match role {
        "provider" | "customer" | "peer" => role,
        "rs-server" => "route_server",
        "rs-client" => "route_server_client",
        _ => return None,
    };
    Some(if strict {
        format!(
            "set role = \"{target}\" and strict_role = true before enabling exports; otherwise a \
             peer without a Role can establish"
        )
    } else {
        format!(
            "set role = \"{target}\" before enabling exports; keep strict_role = false to allow \
             peers without a Role"
        )
    })
}

/// Translate `neighbor <peer> maximum-prefix <limit> [rest...]` for v4/v6 AFs.
fn apply_maximum_prefix(
    model: &mut Model,
    state: &mut ParseState,
    line: usize,
    text: &str,
    peer: &str,
    af: Option<&Af>,
    options: &[&str],
) {
    let Some((limit, rest)) = options.split_first() else {
        skip(model, line, text.to_owned(), GENERIC_GUIDANCE);
        return;
    };
    // FRR writes the router-level form back under `address-family ipv4
    // unicast`. This selects the counter, not the peer's active families.
    let (None | Some(Af::V4 | Af::V6), Ok(limit)) = (af, limit.parse::<u32>()) else {
        skip(model, line, text.to_owned(), GENERIC_GUIDANCE);
        return;
    };
    let ipv6 = matches!(af, Some(Af::V6));
    let (action, note) = match rest {
        // Bare `maximum-prefix <N>` in FRR inherits `warning-only` from the
        // same address family on a peer group when present, defaulting to
        // shutdown otherwise.
        [] => (None, None),
        ["warning-only"] => (Some(MaxPrefixAction::Warning), None),
        other => {
            let has_warning_only = other.contains(&"warning-only");
            let dropped_vec: Vec<&str> = other
                .iter()
                .copied()
                .filter(|token| !has_warning_only || *token != "warning-only")
                .collect();
            let dropped = if dropped_vec.is_empty() {
                other.join(" ")
            } else {
                dropped_vec.join(" ")
            };
            // `restart` sets a retry interval, not a cancellation of the
            // group's `warning-only` flag. Resolve that flag per family.
            let action = has_warning_only.then_some(MaxPrefixAction::Warning);
            (action, Some(LimitNote::FrrExtraOptions { line, dropped }))
        }
    };
    entry(model, state, peer, line).set_family_limit(
        ipv6,
        FamilyLimit {
            limit,
            line,
            action,
            note,
        },
    );
}

/// Where a `neighbor <peer>` attribute lands: the group of that name if
/// one was declared, else the (created-on-first-use) neighbor entry.
enum Entry<'a> {
    Group(&'a mut Group),
    Neighbor(&'a mut Neighbor),
}

fn entry<'a>(model: &'a mut Model, state: &mut ParseState, peer: &str, line: usize) -> Entry<'a> {
    let is_ip = peer.parse::<IpAddr>().is_ok();
    let key = canonical_peer_key(peer);
    if !is_ip && let Some(pos) = model.groups.iter().position(|group| group.name == peer) {
        return Entry::Group(&mut model.groups[pos]);
    }
    if let Some(pos) = model
        .neighbors
        .iter()
        .position(|neighbor| neighbor.address == key)
    {
        return Entry::Neighbor(&mut model.neighbors[pos]);
    }
    let default_ipv4 = state.default_ipv4;
    state
        .peers
        .entry(key.clone())
        .or_insert_with(|| ActiveFamilies::new(default_ipv4));
    model.neighbors.push(Neighbor {
        address: key,
        source_line: line,
        ..Neighbor::default()
    });
    Entry::Neighbor(model.neighbors.last_mut().expect("just pushed"))
}

impl<'a> Entry<'a> {
    fn options(self) -> &'a mut super::Options {
        match self {
            Entry::Group(g) => &mut g.options,
            Entry::Neighbor(n) => &mut n.options,
        }
    }
    fn remote_asn(self, asn: RemoteAsn) {
        match self {
            Entry::Group(g) => g.remote_asn = Some(asn),
            Entry::Neighbor(n) => n.remote_asn = Some(asn),
        }
    }
    fn description(self, description: String) {
        if let Entry::Neighbor(n) = self {
            n.description = Some(description);
        }
        // Group descriptions have no rustbgpd equivalent; harmless.
    }
    fn local_asn(self, asn: u32, mode: &str) {
        match self {
            Entry::Group(g) => {
                g.local_asn = Some(asn);
                g.local_asn_mode = Some(mode.to_owned());
            }
            Entry::Neighbor(n) => {
                n.local_asn = Some(asn);
                n.local_asn_mode = Some(mode.to_owned());
            }
        }
    }
    fn hold_time(self, hold: u16) {
        match self {
            Entry::Group(g) => g.hold_time = Some(hold),
            Entry::Neighbor(n) => n.hold_time = Some(hold),
        }
    }
    fn graceful_restart(self, enabled: Option<bool>) {
        match self {
            Entry::Group(g) => g.graceful_restart = enabled,
            Entry::Neighbor(n) => n.graceful_restart = enabled,
        }
    }
    fn admin_down(self, reason: Option<String>) {
        let (admin_down, admin_down_reason) = match self {
            Entry::Group(g) => (&mut g.admin_down, &mut g.admin_down_reason),
            Entry::Neighbor(n) => (&mut n.admin_down, &mut n.admin_down_reason),
        };
        *admin_down = Some(true);
        *admin_down_reason = reason;
    }
    fn auth(self) {
        match self {
            Entry::Group(g) => g.auth_present = true,
            Entry::Neighbor(n) => n.auth_present = true,
        }
    }
    fn set_family_limit(self, ipv6: bool, limit: FamilyLimit) {
        let (v4, v6) = match self {
            Entry::Group(g) => (&mut g.ipv4_limit, &mut g.ipv6_limit),
            Entry::Neighbor(n) => (&mut n.ipv4_limit, &mut n.ipv6_limit),
        };
        if ipv6 {
            *v6 = Some(limit);
        } else {
            *v4 = Some(limit);
        }
    }
}

/// rustbgpd derives keepalive as hold/3; note when the source chose a
/// different ratio.
fn warn_keepalive(model: &mut Model, scope: &str, keepalive: &str, hold: u16) {
    match keepalive.parse::<u16>() {
        Ok(keepalive) if u32::from(keepalive) != u32::from(hold) / 3 => {
            model.warnings.push(format!(
                "{scope}: keepalive {keepalive}s is not hold/3 ({hold}/3); rustbgpd always \
                 derives keepalive as hold_time/3"
            ));
        }
        Ok(_) => {}
        Err(_) => model.warnings.push(format!(
            "{scope}: keepalive {keepalive:?} is not a valid number (0..=65535); dropped — \
             rustbgpd derives keepalive as hold_time/3 from the kept hold time {hold}"
        )),
    }
}
