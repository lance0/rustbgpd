//! FRR (vtysh running-config style) structural frontend.
//!
//! Line-oriented: `router bgp` opens the BGP block, `address-family`
//! opens a sub-block, `!` separates top-level stanzas. Policy carriers
//! (route-maps, prefix-lists, community-lists, per-neighbor policy
//! attachments) are reported for `.rpol` hand-translation, never
//! guessed at.

use std::collections::HashSet;

use super::{
    FamilyLimit, GENERIC_GUIDANCE, Group, LimitNote, MaxPrefixAction, Model, Neighbor,
    RPOL_GUIDANCE, Skip,
};

/// Top-level daemon boilerplate with no BGP-structural content.
const BENIGN_TOP: &[&str] = &[
    "frr version",
    "frr defaults",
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

#[derive(PartialEq)]
enum Af {
    V4,
    V6,
    Unsupported,
}

struct ParseState {
    default_ipv4: bool,
    default_hold: Option<u16>,
    deactivated_v4: HashSet<String>,
    deactivated_v6: HashSet<String>,
}

#[must_use]
#[expect(
    clippy::too_many_lines,
    reason = "one pass preserves stanza state before resolving inherited peer defaults"
)]
pub fn parse(input: &str) -> Model {
    let mut model = Model::default();
    let mut in_bgp = false;
    let mut af: Option<Af> = None;
    // True while swallowing the indented body of an already-reported
    // top-level stanza (route-map entries, another routing protocol).
    let mut swallow_top = false;
    // FRR activates IPv4 unicast on every neighbor unless the config
    // says `no bgp default ipv4-unicast`.
    let mut state = ParseState {
        default_ipv4: true,
        default_hold: None,
        deactivated_v4: HashSet::new(),
        deactivated_v6: HashSet::new(),
    };

    for (idx, raw) in input.lines().enumerate() {
        let line = idx + 1;
        let text = raw.trim();
        if text.is_empty() || text == "!" {
            // vtysh running-config has no explicit `exit` for `router
            // bgp`: the section ends at the next column-0 `!` (inner
            // separators are indented, " !").
            if raw.starts_with('!') {
                in_bgp = false;
                af = None;
                swallow_top = false;
            }
            continue;
        }

        if in_bgp {
            match text {
                "exit-address-family" => {
                    af = None;
                    continue;
                }
                "exit" | "end" => {
                    if af.take().is_none() {
                        in_bgp = false;
                    }
                    continue;
                }
                _ => {}
            }
            if let Some(rest) = text.strip_prefix("address-family ") {
                af = Some(match rest.trim() {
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
                });
                continue;
            }
            if af == Some(Af::Unsupported) {
                continue; // body of an already-reported address family
            }
            bgp_line(&mut model, line, text, af.as_ref(), &mut state);
            continue;
        }

        if let Some(rest) = text.strip_prefix("router bgp ") {
            let mut instance = rest.split_whitespace();
            let asn = instance.next().and_then(|word| word.parse().ok());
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
            if model.local_asn.is_some() {
                skip(
                    &mut model,
                    line,
                    text.to_owned(),
                    "additional BGP instance/view: rustbgpd runs one instance per daemon",
                );
                swallow_top = true;
                continue;
            }
            match asn {
                Some(asn) => {
                    model.local_asn = Some(asn);
                    in_bgp = true;
                }
                None => skip(&mut model, line, text.to_owned(), GENERIC_GUIDANCE),
            }
            continue;
        }

        if swallow_top {
            continue; // body of an already-reported top-level stanza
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

    // Apply explicit deactivations after parsing so `no neighbor ... activate`
    // works regardless of where the neighbor or group is declared.
    for group in &mut model.groups {
        if state.deactivated_v4.contains(&group.name) {
            group.families.retain(|family| family != "ipv4_unicast");
        }
        if state.deactivated_v6.contains(&group.name) {
            group.families.retain(|family| family != "ipv6_unicast");
        }
    }
    for neighbor in &mut model.neighbors {
        if state.deactivated_v4.contains(&neighbor.address) {
            neighbor.families.retain(|family| family != "ipv4_unicast");
            neighbor
                .family_activation_lines
                .retain(|(family, _)| family != "ipv4_unicast");
        }
        if state.deactivated_v6.contains(&neighbor.address) {
            neighbor.families.retain(|family| family != "ipv6_unicast");
            neighbor
                .family_activation_lines
                .retain(|(family, _)| family != "ipv6_unicast");
        }
    }

    // Post-pass: FRR's default IPv4-unicast activation is additive to
    // explicit AF activation and applies to peer groups as well as peers.
    // Also apply the `timers bgp` instance-default hold time to neighbors
    // without their own timers (group timers inherit at daemon level).
    if state.default_ipv4 {
        for group in &mut model.groups {
            if !state.deactivated_v4.contains(&group.name)
                && !group.families.iter().any(|family| family == "ipv4_unicast")
            {
                group.families.push("ipv4_unicast".to_owned());
            }
        }
    }
    let mut family_order_warnings = Vec::new();
    for neighbor in &model.neighbors {
        let Some(group) = neighbor
            .peer_group
            .as_ref()
            .and_then(|name| model.groups.iter().find(|group| &group.name == name))
        else {
            continue;
        };
        let mut explicit = Vec::new();
        for family in &neighbor.families {
            if !explicit.contains(&family) {
                explicit.push(family);
            }
        }
        for family in explicit {
            if !group.families.iter().any(|active| active == family) {
                let activation_line = neighbor
                    .family_activation_lines
                    .iter()
                    .rev()
                    .find(|(name, _)| name == family)
                    .map_or(neighbor.source_line, |(_, line)| *line);
                if neighbor.peer_group_line <= activation_line {
                    continue;
                }
                family_order_warnings.push(format!(
                    "neighbor {}: line {}: source activates {family} and joins peer group {} \
                     without it; FRR command order can disable the family on joining the group \
                     (the running config drops it), while the importer keeps {family} — verify \
                     the intended families by hand",
                    neighbor.address, neighbor.source_line, group.name
                ));
            }
        }
    }
    model.warnings.extend(family_order_warnings);
    let groups = &model.groups;
    for neighbor in &mut model.neighbors {
        let group = neighbor
            .peer_group
            .as_ref()
            .and_then(|name| groups.iter().find(|group| &group.name == name));
        let inherits_families = group.is_some_and(|g| !g.families.is_empty());
        let group_deactivated_v4 = neighbor
            .peer_group
            .as_ref()
            .is_some_and(|name| state.deactivated_v4.contains(name));
        if state.default_ipv4
            && !neighbor
                .families
                .iter()
                .any(|family| family == "ipv4_unicast")
            && (!neighbor.families.is_empty() || !inherits_families)
            && !state.deactivated_v4.contains(&neighbor.address)
            && !group_deactivated_v4
        {
            neighbor.families.push("ipv4_unicast".to_owned());
        }
        if neighbor.hold_time.is_none() && group.and_then(|g| g.hold_time).is_none() {
            neighbor.hold_time = state.default_hold;
        }
        let ipv4_deactivated =
            state.deactivated_v4.contains(&neighbor.address) || group_deactivated_v4;
        if neighbor.families.is_empty()
            && !inherits_families
            && neighbor.address.parse::<std::net::IpAddr>().is_ok()
            && neighbor
                .remote_asn
                .or_else(|| group.and_then(|g| g.remote_asn))
                .is_some()
            && (!state.default_ipv4 || ipv4_deactivated)
        {
            let cause = if state.default_ipv4 {
                "`no neighbor ... activate`"
            } else {
                "`no bgp default ipv4-unicast`"
            };
            model.warnings.push(format!(
                "neighbor {}: {cause} leaves no address family active in FRR, but rustbgpd enables \
                 default families when `families` is omitted — activate the intended families or \
                 remove the neighbor by hand",
                neighbor.address
            ));
        }
    }
    model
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
        ["no", "neighbor", peer, "activate"] => match af {
            Some(Af::V4) => {
                deactivate_family(model, peer, "ipv4_unicast", &mut state.deactivated_v4);
                return;
            }
            Some(Af::V6) => {
                deactivate_family(model, peer, "ipv6_unicast", &mut state.deactivated_v6);
                return;
            }
            _ => {}
        },
        ["no", "bgp", "default", "ipv4-unicast"] => {
            state.default_ipv4 = false;
            return;
        }
        ["bgp", "default", "ipv4-unicast"] => {
            state.default_ipv4 = true;
            return;
        }
        // Behavior-neutral for rustbgpd: it has no eBGP policy gate.
        ["no", "bgp", "ebgp-requires-policy"] => return,
        ["timers", "bgp", keepalive, hold] => {
            if let Ok(hold) = hold.parse::<u16>() {
                warn_keepalive(model, "instance default", keepalive, hold);
                state.default_hold = Some(hold);
                return;
            }
        }
        _ => {}
    }
    if af.is_some() && (words.first() == Some(&"network") || words.first() == Some(&"redistribute"))
    {
        skip(
            model,
            line,
            text.to_owned(),
            "route origination/redistribution: declare the routes on the rustbgpd side \
             by hand (policy or FIB import)",
        );
        return;
    }
    skip(model, line, text.to_owned(), GENERIC_GUIDANCE);
}

fn deactivate_family(
    model: &mut Model,
    peer: &str,
    family: &str,
    deactivated: &mut HashSet<String>,
) {
    deactivated.insert(peer.to_owned());
    for group in &mut model.groups {
        if group.name == peer {
            group.families.retain(|candidate| candidate != family);
        }
    }
    for neighbor in &mut model.neighbors {
        if neighbor.address == peer {
            neighbor.families.retain(|candidate| candidate != family);
            neighbor
                .family_activation_lines
                .retain(|(candidate, _)| candidate != family);
        }
    }
}

/// `neighbor <peer> ...` — `<peer>` is an address or a peer-group name.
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

    // Group declaration comes first in FRR configs, so a bare
    // `neighbor NAME peer-group` line decides which map `NAME` lives in.
    if attr == ["peer-group"] {
        if !model.groups.iter().any(|g| g.name == peer) {
            model.groups.push(Group {
                name: peer,
                ..Group::default()
            });
        }
        return;
    }
    if let ["peer-group", group] = attr.as_slice() {
        entry(model, &peer, line).peer_group(Some((*group).to_owned()), line);
        return;
    }

    match attr.as_slice() {
        ["remote-as", value] => match value.parse::<u32>() {
            Ok(asn) => entry(model, &peer, line).remote_asn(asn),
            Err(_) if *value == "internal" => {
                if let Some(local) = model.local_asn {
                    entry(model, &peer, line).remote_asn(local);
                } else {
                    skip(model, line, text.to_owned(), GENERIC_GUIDANCE);
                }
            }
            Err(_) => skip(
                model,
                line,
                text.to_owned(),
                "`remote-as external` carries no ASN; rustbgpd requires an explicit \
                 remote_asn — fill it in by hand",
            ),
        },
        ["description", ..] => {
            let description = attr[1..].join(" ");
            entry(model, &peer, line).description(description);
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
                entry(model, &peer, line).hold_time(hold_secs);
            } else {
                skip(model, line, text.to_owned(), GENERIC_GUIDANCE);
            }
        }
        ["password", ..] => entry(model, &peer, line).auth(),
        // `shutdown rtt ...` is a conditional shutdown, not an admin state.
        ["shutdown"] => entry(model, &peer, line).admin_down(None),
        ["shutdown", "message", message @ ..] if !message.is_empty() => {
            entry(model, &peer, line).admin_down(Some(message.join(" ")));
        }
        ["activate"] => match af {
            Some(Af::V4) => {
                state.deactivated_v4.remove(&peer);
                entry(model, &peer, line).family("ipv4_unicast", line);
            }
            Some(Af::V6) => {
                state.deactivated_v6.remove(&peer);
                entry(model, &peer, line).family("ipv6_unicast", line);
            }
            _ => skip(model, line, text.to_owned(), GENERIC_GUIDANCE),
        },
        ["maximum-prefix", limit, rest @ ..] => {
            apply_maximum_prefix(model, line, text, &peer, af, limit, rest);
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

/// Translate `neighbor <peer> maximum-prefix <limit> [rest...]` for v4/v6 AFs.
fn apply_maximum_prefix(
    model: &mut Model,
    line: usize,
    text: &str,
    peer: &str,
    af: Option<&Af>,
    limit: &str,
    rest: &[&str],
) {
    let (Some(Af::V4 | Af::V6), Ok(limit)) = (af, limit.parse::<u32>()) else {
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
            let has_restart = other.contains(&"restart");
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
            let action = if has_warning_only {
                Some(MaxPrefixAction::Warning)
            } else if has_restart {
                Some(MaxPrefixAction::Shutdown)
            } else {
                None
            };
            (action, Some(LimitNote::FrrExtraOptions { line, dropped }))
        }
    };
    entry(model, peer, line).set_family_limit(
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

fn entry<'a>(model: &'a mut Model, peer: &str, line: usize) -> Entry<'a> {
    if let Some(pos) = model.groups.iter().position(|g| g.name == peer) {
        return Entry::Group(&mut model.groups[pos]);
    }
    if let Some(pos) = model.neighbors.iter().position(|n| n.address == peer) {
        return Entry::Neighbor(&mut model.neighbors[pos]);
    }
    model.neighbors.push(Neighbor {
        address: peer.to_owned(),
        source_line: line,
        ..Neighbor::default()
    });
    Entry::Neighbor(model.neighbors.last_mut().expect("just pushed"))
}

impl Entry<'_> {
    fn remote_asn(self, asn: u32) {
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
    fn peer_group(self, group: Option<String>, line: usize) {
        if let Entry::Neighbor(n) = self {
            n.peer_group = group;
            n.peer_group_line = line;
        }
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
    fn family(self, family: &str, line: usize) {
        match self {
            Entry::Group(g) => g.families.push(family.to_owned()),
            Entry::Neighbor(n) => {
                n.families.push(family.to_owned());
                if let Some((_, existing)) = n
                    .family_activation_lines
                    .iter_mut()
                    .find(|(name, _)| name == family)
                {
                    *existing = line;
                } else {
                    n.family_activation_lines.push((family.to_owned(), line));
                }
            }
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
