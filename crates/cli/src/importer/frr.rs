//! FRR (vtysh running-config style) structural frontend.
//!
//! Line-oriented: `router bgp` opens the BGP block, `address-family`
//! opens a sub-block, `!` is a stanza separator that never ends the BGP
//! block, and `exit` closes one nested block. Policy carriers
//! (route-maps, prefix-lists, community-lists, per-neighbor policy
//! attachments) are reported for `.rpol` hand-translation, never
//! guessed at.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use super::{
    FamilyLimit, FamilySource, GENERIC_GUIDANCE, Group, LimitNote, MaxPrefixAction, Model,
    Neighbor, RPOL_GUIDANCE, RemoteAsn, Skip,
};

/// Top-level daemon boilerplate with no BGP-structural content.
const BENIGN_TOP: &[&str] = &[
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
    Unsupported,
}

impl Af {
    fn family(self) -> Option<&'static str> {
        match self {
            Self::V4 => Some("ipv4_unicast"),
            Self::V6 => Some("ipv6_unicast"),
            Self::Unsupported => None,
        }
    }
}

#[derive(Clone, Copy)]
enum Block {
    Af(Af),
    Nested,
}

/// Per-group metadata carried into neighbor finalization.
type GroupInfo = (bool, Vec<String>, Option<RemoteAsn>, Option<u16>);

/// One peer or group's active address families and source ordering.
#[derive(Clone, Default)]
struct ActiveFamilies {
    v4: bool,
    v6: bool,
    /// Families activated in source order; an implicit default IPv4 is
    /// emitted last, matching the old default post-pass order.
    order: Vec<&'static str>,
}

impl ActiveFamilies {
    fn new(default_ipv4: bool) -> Self {
        Self {
            v4: default_ipv4,
            v6: false,
            order: Vec::new(),
        }
    }

    fn contains(&self, family: &str) -> bool {
        match family {
            "ipv4_unicast" => self.v4,
            "ipv6_unicast" => self.v6,
            _ => false,
        }
    }

    fn set_raw(&mut self, family: &'static str, active: bool) {
        match family {
            "ipv4_unicast" => self.v4 = active,
            "ipv6_unicast" => self.v6 = active,
            _ => {}
        }
    }

    fn activate(&mut self, family: &'static str, add_order: bool) {
        let was_active = self.contains(family);
        self.set_raw(family, true);
        if (add_order || !was_active) && !self.order.contains(&family) {
            self.order.push(family);
        }
    }

    fn deactivate(&mut self, family: &'static str) {
        self.set_raw(family, false);
        self.order.retain(|candidate| *candidate != family);
    }

    fn members(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .order
            .iter()
            .filter(|family| self.contains(family))
            .map(|family| (*family).to_owned())
            .collect();
        if self.v4 && !out.iter().any(|family| family == "ipv4_unicast") {
            out.push("ipv4_unicast".to_owned());
        }
        if self.v6 && !out.iter().any(|family| family == "ipv6_unicast") {
            out.push("ipv6_unicast".to_owned());
        }
        out
    }
}

struct ParseState {
    default_ipv4: bool,
    default_hold: u16,
    groups: HashMap<String, ActiveFamilies>,
    peers: HashMap<String, ActiveFamilies>,
    /// Neighbor keys whose family state was changed by a member-level command
    /// since the last bind.
    touched: HashSet<String>,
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
        touched: HashSet::new(),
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
                        other => {
                            skip(
                                &mut model,
                                line,
                                format!("address-family {other}"),
                                "address family outside the structural subset (ipv4/ipv6 \
                                 unicast only)",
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

    finalize_families(&mut model, &mut state);
    model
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

fn finalize_families(model: &mut Model, state: &mut ParseState) {
    let mut neighbor_active: HashMap<String, Vec<String>> = HashMap::new();
    for neighbor in &model.neighbors {
        let active = state
            .peers
            .get(&neighbor.address)
            .map(ActiveFamilies::members)
            .unwrap_or_default();
        neighbor_active.insert(neighbor.address.clone(), active);
    }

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

    let group_info: HashMap<String, GroupInfo> = model
        .groups
        .iter()
        .map(|group| {
            (
                group.name.clone(),
                (
                    group.omit_families,
                    group.families.clone(),
                    group.remote_asn,
                    group.hold_time,
                ),
            )
        })
        .collect();
    let mut warnings = Vec::new();
    for neighbor in &mut model.neighbors {
        let active = neighbor_active
            .remove(&neighbor.address)
            .unwrap_or_default();
        let touched = state.touched.contains(&neighbor.address);
        let group = neighbor
            .peer_group
            .as_ref()
            .and_then(|name| group_info.get(name));
        let emit_families = match group {
            Some((false, group_families, _, _)) if !touched && active == *group_families => {
                Vec::new()
            }
            _ => active.clone(),
        };
        if active.is_empty()
            && neighbor.address.parse::<IpAddr>().is_ok()
            && (neighbor.remote_asn.is_some()
                || group
                    .and_then(|(_, _, remote_asn, _)| *remote_asn)
                    .is_some())
        {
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
        if neighbor.hold_time.is_none() && group.and_then(|(_, _, _, hold)| *hold).is_none() {
            neighbor.hold_time = Some(state.default_hold);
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

fn skip(model: &mut Model, line: usize, mut stanza: String, guidance: impl Into<String>) {
    super::redact_secret_line(&mut stanza);
    model.skips.push(Skip {
        line: Some(line),
        stanza,
        guidance: guidance.into(),
    });
}

/// One line inside `router bgp` (global part or a supported
/// address-family block).
fn bgp_line(model: &mut Model, line: usize, text: &str, af: Option<&Af>, state: &mut ParseState) {
    let words: Vec<&str> = text.split_whitespace().collect();

    if let Some(rest) = text.strip_prefix("neighbor ") {
        neighbor_line(model, line, text, rest, af, state);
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
            skip(
                model,
                line,
                text.to_owned(),
                "injected routes do not require a matching kernel route; review origination separately",
            );
            return;
        }
        ["bgp", "cluster-id", ..] => {
            skip(model, line, text.to_owned(), super::RR_GUIDANCE);
            return;
        }
        // Session changes are logged by default. The report explains the eBGP gate.
        ["bgp", "log-neighbor-changes"] | ["no", "bgp", "ebgp-requires-policy"] => return,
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
            "originate routes with `rbgp rib add` or InjectionService; arrange withdrawals \
             separately. Export policy does not originate routes",
        );
        return;
    }
    skip(model, line, text.to_owned(), GENERIC_GUIDANCE);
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
        peer_state.activate(family, true);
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
        group_state.activate(family, true);
        for member in group_members(model, &group_name) {
            let member_state = state
                .peers
                .entry(member)
                .or_insert_with(|| ActiveFamilies::new(default_ipv4));
            member_state.activate(family, false);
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
        let cleared: Vec<&'static str> = match (member_state.v4, group_state.v4) {
            (true, false) => vec!["ipv4_unicast"],
            _ => Vec::new(),
        }
        .into_iter()
        .chain(match (member_state.v6, group_state.v6) {
            (true, false) => vec!["ipv6_unicast"],
            _ => Vec::new(),
        })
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
        ["description", ..] => {
            let description = attr[1..].join(" ");
            entry(model, state, &peer, line).description(description);
        }
        // FRR's `timers connect <N>` sets the TCP connect-retry timer, not
        // the keepalive/hold pair.
        ["timers", "connect", ..] => skip(
            model,
            line,
            text.to_owned(),
            "rustbgpd has no setting for the TCP connect-retry timer; it uses its own backoff",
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
        ["update-source", ..] => skip(
            model,
            line,
            text.to_owned(),
            "no per-peer source binding; [global] listen_addresses also changes inbound listeners",
        ),
        ["next-hop-self", ..] => skip(
            model,
            line,
            text.to_owned(),
            "review `set next-hop self` in export policy; ordinary eBGP already rewrites the next hop",
        ),
        ["route-reflector-client"] => skip(model, line, text.to_owned(), super::RR_GUIDANCE),
        ["route-server-client"] => skip(model, line, text.to_owned(), RS_CLIENT),
        ["local-role", "rs-server", "strict-mode"] => {
            skip(model, line, text.to_owned(), RS_STRICT);
        }
        ["local-role", "rs-server"] => skip(model, line, text.to_owned(), RS_ROLE),
        ["soft-reconfiguration", "inbound"] => {
            skip(model, line, text.to_owned(), super::RETAIN_GUIDANCE);
        }
        ["maximum-prefix", ..] => {
            apply_maximum_prefix(model, state, line, text, &peer, af, &attr[1..]);
        }
        [
            "route-map" | "prefix-list" | "filter-list" | "distribute-list" | "unsuppress-map",
            ..,
        ] => {
            skip(model, line, text.to_owned(), RPOL_GUIDANCE);
        }
        _ => skip(model, line, text.to_owned(), GENERIC_GUIDANCE),
    }
}

const RS_CLIENT: &str = "set route_server_client = true before enabling exports; this applies \
    across families and does not negotiate a BGP Role. FRR relays control communities \
    between clients; set rs_control_communities = false for transparent relay. Unlike FRR, rustbgpd preserves \
    MED and next hop toward clients even for routes from non-clients";
const RS_STRICT: &str = "set role = \"route_server\" and strict_role = true before enabling \
    exports; otherwise a peer without a Role can establish";
const RS_ROLE: &str = "set role = \"route_server\" before enabling exports; keep strict_role \
    = false to allow peers without a Role";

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

impl Entry<'_> {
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
    fn hold_time(self, hold: u16) {
        match self {
            Entry::Group(g) => g.hold_time = Some(hold),
            Entry::Neighbor(n) => n.hold_time = Some(hold),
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
