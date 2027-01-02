//! FRR (vtysh running-config style) structural frontend.
//!
//! Line-oriented: `router bgp` opens the BGP block, `address-family`
//! opens a sub-block, `!` is a stanza separator that never ends the BGP
//! block, and `exit` closes one nested block. Policy carriers
//! (route-maps, prefix-lists, community-lists, per-neighbor policy
//! attachments) are reported for `.rpol` hand-translation, never
//! guessed at.

use std::collections::{HashMap, HashSet, hash_map};
use std::net::IpAddr;

use rustbgpd_wire::{Ipv4Prefix, Ipv6Prefix};

use super::{
    FamilyLimit, FamilySource, GENERIC_GUIDANCE, Group, LimitNote, MaxPrefixAction, Model,
    Neighbor, RPOL_GUIDANCE, RemoteAsn, Skip,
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
    };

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
                if blocks.pop().is_some() {
                    continue;
                }
                in_bgp = false;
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
                if blocks.is_empty() && opens_bgp_nested_block(text) {
                    skip(&mut model, line, text.to_owned(), GENERIC_GUIDANCE);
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

        if let Some(rest) = text.strip_prefix("router bgp ") {
            let mut instance = rest.split_whitespace();
            let asn = instance.next().and_then(|word| word.parse::<u32>().ok());
            if instance.next().is_some() {
                skip(
                    &mut model,
                    line,
                    text.to_owned(),
                    "BGP VRF/view instance: rustbgpd runs one global instance per daemon",
                );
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
        if text == "rpki" || text.starts_with("rpki ") {
            skip(&mut model, line, text.to_owned(), super::RPKI_GUIDANCE);
            swallow_top = true; // the indented cache lines belong to this entry
            continue;
        }
        if BENIGN_TOP.iter().any(|p| text.starts_with(p)) {
            continue;
        }
        if POLICY_LINE_TOP.iter().any(|p| text.starts_with(p)) {
            skip(&mut model, line, text.to_owned(), RPOL_GUIDANCE);
            continue;
        }
        if text.starts_with("route-map ") {
            skip(&mut model, line, text.to_owned(), RPOL_GUIDANCE);
            swallow_top = true; // match/set body lines belong to this entry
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
        if text.starts_with("router ") || text.starts_with("vrf ") || text.starts_with("interface ")
        {
            skip(&mut model, line, text.to_owned(), GENERIC_GUIDANCE);
            swallow_top = true;
            continue;
        }
        skip(&mut model, line, text.to_owned(), GENERIC_GUIDANCE);
    }

    finalize_families(&mut model, &state);
    note_reflected_route_maps(&mut model, &state);
    if state.network_import_check && !model.networks.is_empty() {
        model.warnings.push(
            "networks: FRR announces a `network` prefix only while its routing table has the \
             same prefix; rustbgpd always announces it. Remove a prefix that must follow a route"
                .to_owned(),
        );
    }
    if model.networks.len() > MAX_NETWORK_PREFIXES {
        model.warnings.push(format!(
            "networks: the source lists {} `network` prefixes and rustbgpd accepts at most \
             {MAX_NETWORK_PREFIXES}, so it refuses this config. All are kept in the output: \
             remove or aggregate prefixes",
            model.networks.len()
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

fn opens_bgp_nested_block(text: &str) -> bool {
    text.starts_with("bmp targets") || text.starts_with("segment-routing ")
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
        ["network", prefix] => {
            if let Some(prefix) = network_prefix(af.copied().unwrap_or(Af::V4), prefix) {
                if !model.networks.contains(&prefix) {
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
    if matches!(words.first(), Some(&"network" | &"redistribute")) {
        skip(
            model,
            line,
            text.to_owned(),
            "announce fixed prefixes with [[networks]], which can set communities, \
             LOCAL_PREF, MED and next hop; for routes that come and go, use `rbgp rib add` and \
             `rbgp rib delete`. Export policy does not originate routes",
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
