//! Shared property checks for the BIRD, FRR and GoBGP importer targets.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use rustbgpctl::importer::{RemoteAsn, SourceFormat, detect_format, import_source};
use rustbgpd::config::Config;

const MAX_INPUT: usize = 65_536;

const BIRD_BASES: &[&str] = &[
    include_str!("../tests/fixtures/import/bird.conf"),
    include_str!("../tests/fixtures/import/bird3.conf"),
    include_str!("../tests/fixtures/import/bird-includes.conf"),
    include_str!("../../../tests/interop/configs/bird-m83.conf"),
    include_str!("../../../tests/interop/configs/bird-m105-receiver.conf"),
    include_str!("../../../tests/interop/configs/bird-m43-tcp-ao.conf"),
];
const FRR_BASES: &[&str] = &[
    include_str!("../tests/fixtures/import/frr.conf"),
    include_str!("../../../tests/interop/configs/frr-bgpd-m16-llgr.conf"),
    include_str!("../../../tests/interop/configs/frr-bgpd-m10-ipv6.conf"),
    include_str!("../../../tests/interop/configs/frr-bgpd-m22-flowspec.conf"),
    include_str!("../../../tests/interop/configs/frr-bgpd-m115-a.conf"),
];
const GOBGP_BASES: &[&str] = &[
    include_str!("../tests/fixtures/import/gobgp.toml"),
    include_str!("../../../tests/interop/configs/gobgp-m90-member1.toml"),
    include_str!("../../../tests/interop/configs/gobgp-m77-pe.toml"),
    include_str!("../../../tests/interop/configs/gobgp-m118-peer.toml"),
    include_str!("../../../tests/interop/configs/gobgp-m75-sink.toml"),
];

fn format_bases(format: SourceFormat) -> &'static [&'static str] {
    match format {
        SourceFormat::Bird => BIRD_BASES,
        SourceFormat::Frr => FRR_BASES,
        SourceFormat::Gobgp => GOBGP_BASES,
    }
}

fn structured_input(format: SourceFormat, payload: &[u8]) -> String {
    let bases = format_bases(format);
    let base = usize::from(payload.first().copied().unwrap_or(0)) % bases.len();
    let rest = payload.get(1..).unwrap_or(&[]);
    match format {
        SourceFormat::Bird | SourceFormat::Frr => {
            crate::structured::mutate_lines(bases[base], rest, bases)
        }
        SourceFormat::Gobgp => crate::structured::mutate_toml(bases[base], rest, bases),
    }
}

fn expected_exit_code(report: &rustbgpctl::importer::Report) -> i32 {
    if report.warnings.is_empty() && report.skipped.is_empty() {
        0
    } else {
        2
    }
}

fn canonical_ip(raw: &str) -> Option<String> {
    raw.parse::<IpAddr>().ok().map(|ip| ip.to_string())
}

fn canonical_neighbor_ip(raw: &str) -> Option<IpAddr> {
    match raw.parse::<IpAddr>().ok()? {
        IpAddr::V6(ip) => Some(ip.to_ipv4_mapped().map_or(IpAddr::V6(ip), IpAddr::V4)),
        ip => Some(ip),
    }
}

fn report_text(report: &rustbgpctl::importer::Report) -> String {
    let mut text = report.warnings.join("\n");
    for skip in &report.skipped {
        text.push('\n');
        text.push_str(&skip.stanza);
        text.push('\n');
        text.push_str(&skip.guidance);
    }
    text
}

/// Cheap FRR-only check: an explicit `no neighbor <ip> activate` under a
/// supported AF must not leave that family in the emitted neighbor list.
/// Only judge a single global `router bgp <asn>` scope; VRF/view instances
/// and nested BGP blocks are outside what this scanner follows.
fn assert_frr_deactivated_families_absent(source: &str, config_toml: &str) {
    if source.contains("peer-group")
        || source.lines().any(|line| {
            let text = line.trim();
            text.starts_with("bmp ") || text.starts_with("segment-routing ")
        })
    {
        return;
    }
    let mut global_asn: Option<u32> = None;
    for line in source.lines() {
        let text = line.trim();
        if !text.starts_with("router bgp ") {
            continue;
        }
        let words: Vec<&str> = text.split_whitespace().collect();
        if words.len() != 3 {
            return; // VRF/view or additional-instance form
        }
        let Ok(asn) = words[2].parse::<u32>() else {
            return;
        };
        match global_asn {
            None => global_asn = Some(asn),
            Some(existing) if existing == asn => {}
            Some(_) => return,
        }
    }
    if global_asn.is_none() {
        return;
    }
    let mut af: Option<&'static str> = None;
    let mut in_bgp = false;
    let mut known_peers: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut states: std::collections::HashMap<String, (bool, bool)> =
        std::collections::HashMap::new();
    for raw in source.lines() {
        let text = raw.trim();
        if text.starts_with('!') || text.is_empty() {
            continue;
        }
        if !in_bgp {
            if let Some(rest) = text.strip_prefix("router bgp ") {
                let words: Vec<&str> = rest.split_whitespace().collect();
                if words.len() == 1 && words[0].parse::<u32>().ok() == global_asn {
                    in_bgp = true;
                    af = None;
                }
            }
            continue;
        }
        if text == "end" {
            in_bgp = false;
            af = None;
            continue;
        }
        if text == "exit" {
            if af.is_some() {
                af = None;
            } else {
                in_bgp = false;
            }
            continue;
        }
        if let Some(rest) = text.strip_prefix("address-family ") {
            af = match rest.trim() {
                "ipv4 unicast" | "ipv4" => Some("ipv4_unicast"),
                "ipv6 unicast" | "ipv6" => Some("ipv6_unicast"),
                _ => None,
            };
            continue;
        }
        if text == "exit-address-family" {
            af = None;
            continue;
        }
        let words: Vec<&str> = text.split_whitespace().collect();
        match words.as_slice() {
            ["neighbor", peer, "activate"] => {
                let Some(key) = canonical_ip(peer) else {
                    continue;
                };
                known_peers.insert(key.clone());
                if let Some(family) = af {
                    let state = states.entry(key).or_insert((true, true));
                    match family {
                        "ipv4_unicast" => state.0 = true,
                        "ipv6_unicast" => state.1 = true,
                        _ => {}
                    }
                }
            }
            ["neighbor", peer, ..] => {
                if let Some(key) = canonical_ip(peer) {
                    known_peers.insert(key);
                }
            }
            ["no", "neighbor", peer, "activate"] => {
                let Some(key) = canonical_ip(peer) else {
                    continue;
                };
                if !known_peers.contains(&key) {
                    continue;
                }
                let Some(family) = af else { continue };
                let state = states.entry(key).or_insert((true, true));
                match family {
                    "ipv4_unicast" => state.0 = false,
                    "ipv6_unicast" => state.1 = false,
                    _ => {}
                }
            }
            _ => {}
        }
    }
    if states.is_empty() {
        return;
    }
    let Ok(value) = toml::from_str::<toml::Value>(config_toml) else {
        return;
    };
    let Some(neighbors) = value.get("neighbors").and_then(toml::Value::as_array) else {
        return;
    };
    for neighbor in neighbors {
        let Some(address) = neighbor.get("address").and_then(toml::Value::as_str) else {
            continue;
        };
        let Some((v4, v6)) = states.get(address) else {
            continue;
        };
        let Some(families) = neighbor.get("families").and_then(toml::Value::as_array) else {
            continue;
        };
        let has = |family: &str| {
            families
                .iter()
                .any(|candidate| candidate.as_str() == Some(family))
        };
        assert!(
            *v4 || !has("ipv4_unicast"),
            "FRR source deactivated ipv4_unicast for {address}, but emitted families include it: {families:?}"
        );
        assert!(
            *v6 || !has("ipv6_unicast"),
            "FRR source deactivated ipv6_unicast for {address}, but emitted families include it: {families:?}"
        );
    }
}

fn check_model_properties(
    format: SourceFormat,
    input: &str,
    imported: &rustbgpctl::importer::Imported,
    loaded: &Result<Config, String>,
) {
    let model = match format {
        SourceFormat::Bird => rustbgpctl::importer::bird::parse(input),
        SourceFormat::Frr => rustbgpctl::importer::frr::parse(input),
        SourceFormat::Gobgp => match rustbgpctl::importer::gobgp::parse(input) {
            Ok(model) => model,
            Err(_) => return,
        },
    };
    let report = &imported.report;
    let text = report_text(report);
    let mut skip_lines: Vec<Option<usize>> = report.skipped.iter().map(|skip| skip.line).collect();
    for skip in &model.skips {
        if let Some(position) = skip_lines.iter().position(|line| *line == skip.line) {
            skip_lines.remove(position);
        } else {
            panic!(
                "source skipped stanza at line {:?} `{}` is missing from the import report",
                skip.line, skip.stanza
            );
        }
    }
    let Ok(config_value) = toml::from_str::<toml::Value>(&imported.config_toml) else {
        assert_ne!(
            report.exit_code, 0,
            "emitted config_toml is not valid TOML: {}",
            imported.config_toml
        );
        return;
    };
    let neighbors = config_value
        .get("neighbors")
        .and_then(toml::Value::as_array)
        .cloned()
        .unwrap_or_default();
    let emitted_address_counts: BTreeMap<IpAddr, usize> = neighbors
        .iter()
        .filter_map(|neighbor| canonical_neighbor_ip(neighbor.get("address")?.as_str()?))
        .fold(BTreeMap::new(), |mut counts, address| {
            *counts.entry(address).or_default() += 1;
            counts
        });
    let peer_group_names: BTreeSet<&str> = config_value
        .get("peer_groups")
        .and_then(toml::Value::as_table)
        .map(|table| table.keys().map(String::as_str).collect())
        .unwrap_or_default();

    assert_eq!(
        report.neighbor_count,
        neighbors.len(),
        "report neighbor_count differs from emitted neighbors"
    );
    assert_eq!(
        report.peer_group_count,
        peer_group_names.len(),
        "report peer_group_count differs from emitted peer groups"
    );
    let global_asn = config_value
        .get("global")
        .and_then(|global| global.get("asn"))
        .and_then(toml::Value::as_integer);
    assert_eq!(global_asn, Some(i64::from(report.local_asn)));

    let (v4_key, v6_key) = if format == SourceFormat::Gobgp {
        (
            "max_prefixes_received_ipv4_unicast",
            "max_prefixes_received_ipv6_unicast",
        )
    } else {
        ("max_prefixes_ipv4_unicast", "max_prefixes_ipv6_unicast")
    };
    let mut group_auth = 0usize;
    for group in &model.groups {
        assert!(
            peer_group_names.contains(group.name.as_str()),
            "peer group {:?} from source was neither emitted nor reported",
            group.name
        );
        for limit in [group.ipv4_limit.as_ref(), group.ipv6_limit.as_ref()]
            .into_iter()
            .flatten()
        {
            assert!(
                imported
                    .config_toml
                    .contains(&format!("{v4_key} = {}", limit.limit))
                    || imported
                        .config_toml
                        .contains(&format!("{v6_key} = {}", limit.limit))
                    || text.contains(&limit.limit.to_string()),
                "source limit {} on peer group {:?} was dropped without a word",
                limit.limit,
                group.name
            );
        }
        if let Some(hold) = group.hold_time {
            assert!(
                imported
                    .config_toml
                    .contains(&format!("hold_time = {hold}\n"))
                    || text.contains(&format!("hold time {hold}")),
                "source hold time {hold} on peer group {:?} was dropped without a word",
                group.name
            );
        }
        if group.auth_present {
            group_auth += 1;
        }
    }
    let mut raw_address_counts: BTreeMap<IpAddr, usize> = BTreeMap::new();
    for neighbor in &model.neighbors {
        if let Some(address) = canonical_neighbor_ip(&neighbor.address) {
            *raw_address_counts.entry(address).or_default() += 1;
        }
    }
    let neighbor_named = |neighbor: &rustbgpctl::importer::Neighbor| {
        text.contains(&neighbor.address)
            || report.skipped.iter().any(|skip| {
                skip.stanza.starts_with("neighbor ")
                    && (neighbor.source_line == 0 || skip.line == Some(neighbor.source_line))
            })
    };
    let mut raw_auth_neighbors = 0usize;
    for neighbor in &model.neighbors {
        let parsed_address = canonical_neighbor_ip(&neighbor.address);
        let raw_count = parsed_address
            .and_then(|ip| raw_address_counts.get(&ip))
            .copied()
            .unwrap_or(0);
        let emitted_count = parsed_address
            .and_then(|ip| emitted_address_counts.get(&ip))
            .copied()
            .unwrap_or(0);
        if emitted_count == 0 {
            assert!(
                neighbor_named(neighbor),
                "neighbor {} from source was neither emitted nor reported",
                neighbor.address
            );
            continue;
        }
        if neighbor.auth_present {
            raw_auth_neighbors += 1;
        }
        if raw_count > emitted_count {
            continue;
        }
        if raw_count == 1 {
            let emitted = neighbors.iter().find(|emitted| {
                let address = emitted.get("address").and_then(toml::Value::as_str);
                address.and_then(canonical_neighbor_ip) == parsed_address
            });
            let number = |field: &str| emitted?.get(field)?.as_integer();
            match neighbor.remote_asn {
                Some(RemoteAsn::Number(asn)) => {
                    assert_eq!(number("remote_asn"), Some(asn.into()), "{neighbor:?}");
                }
                Some(RemoteAsn::External) => assert_eq!(
                    emitted
                        .and_then(|emitted| emitted.get("remote_asn"))
                        .and_then(toml::Value::as_str),
                    Some("external"),
                    "{neighbor:?}"
                ),
                None => {}
            }
            // The daemon applies the group's value where the neighbor has none.
            let applied = |field: &str| {
                let group = emitted?.get("peer_group").and_then(toml::Value::as_str);
                let group = group.and_then(|name| config_value.get("peer_groups")?.get(name));
                emitted?.get(field).or_else(|| group?.get(field))?.as_bool()
            };
            let group = (model.groups.iter())
                .find(|group| neighbor.peer_group.as_ref() == Some(&group.name));
            for (field, own, inherited, default) in [
                (
                    "route_reflector_client",
                    neighbor.route_reflector_client,
                    group.and_then(|group| group.route_reflector_client),
                    false,
                ),
                (
                    "graceful_restart",
                    neighbor.graceful_restart,
                    group.and_then(|group| group.graceful_restart),
                    true,
                ),
            ] {
                let Some(value) = own.or(inherited) else {
                    continue;
                };
                assert!(
                    applied(field).unwrap_or(default) == value
                        || (report.warnings.iter()).any(|warning| {
                            warning.contains(&neighbor.address) && warning.contains(field)
                        }),
                    "{field} {value} of {neighbor:?} became {:?}",
                    applied(field)
                );
            }
            for (field, value, words) in [
                ("hold_time", neighbor.hold_time.map(u32::from), "hold time "),
                (
                    v4_key,
                    neighbor.ipv4_limit.as_ref().map(|limit| limit.limit),
                    "",
                ),
                (
                    v6_key,
                    neighbor.ipv6_limit.as_ref().map(|limit| limit.limit),
                    "",
                ),
            ] {
                let Some(value) = value else { continue };
                let reported = report.warnings.iter().any(|warning| {
                    warning.contains(&neighbor.address)
                        && warning.contains(&format!("{words}{value}"))
                });
                assert!(
                    number(field) == Some(value.into()) || reported,
                    "{field} {value} of {neighbor:?} became {:?}",
                    number(field)
                );
            }
        }
        for limit in [neighbor.ipv4_limit.as_ref(), neighbor.ipv6_limit.as_ref()]
            .into_iter()
            .flatten()
        {
            assert!(
                imported
                    .config_toml
                    .contains(&format!("{v4_key} = {}", limit.limit))
                    || imported
                        .config_toml
                        .contains(&format!("{v6_key} = {}", limit.limit))
                    || text.contains(&limit.limit.to_string()),
                "source limit {} on neighbor {} was dropped without a word",
                limit.limit,
                neighbor.address
            );
        }
        if let Some(hold) = neighbor.hold_time {
            assert!(
                imported
                    .config_toml
                    .contains(&format!("hold_time = {hold}\n"))
                    || text.contains(&format!("hold time {hold}")),
                "source hold time {hold} on neighbor {} was dropped without a word",
                neighbor.address
            );
        }
    }
    for (address, raw_count) in &raw_address_counts {
        let emitted_count = emitted_address_counts.get(address).copied().unwrap_or(0);
        if *raw_count > emitted_count {
            let rendered = address.to_string();
            let named = model
                .neighbors
                .iter()
                .filter(|neighbor| canonical_neighbor_ip(&neighbor.address) == Some(*address))
                .any(neighbor_named);
            assert!(
                named,
                "{raw_count} source neighbor(s) resolve to {rendered} but only \
                 {emitted_count} were emitted and no skip names the dropped one"
            );
        }
    }
    let auth_markers = imported
        .config_toml
        .matches("configures TCP MD5/auth here")
        .count();
    assert!(
        auth_markers >= group_auth,
        "source peer groups configure MD5/auth but the config carries only {auth_markers} \
         placeholder(s) for {group_auth} group(s)"
    );
    let carried_neighbor_auth = auth_markers - group_auth;
    assert!(
        carried_neighbor_auth <= raw_auth_neighbors,
        "config carries {carried_neighbor_auth} neighbor MD5/auth placeholder(s) but the \
         source has only {raw_auth_neighbors}"
    );
    if carried_neighbor_auth < raw_auth_neighbors {
        let dropped_named = model
            .neighbors
            .iter()
            .filter(|neighbor| neighbor.auth_present)
            .any(neighbor_named)
            || text.contains("TCP MD5/auth");
        assert!(
            dropped_named,
            "{} source neighbor(s) configure MD5/auth but only {carried_neighbor_auth} were \
             emitted and no skip names the dropped one",
            raw_auth_neighbors
        );
    }
    if auth_markers > 0 || raw_auth_neighbors > 0 || group_auth > 0 {
        assert!(
            report.exit_code == 2,
            "MD5/auth was flagged without a review result"
        );
    }
    if report.exit_code == 0 {
        assert!(
            loaded.is_ok(),
            "clean import emitted a config rustbgpd rejects: {:?}",
            loaded.as_ref().err()
        );
    }
}

pub fn exercise(format: SourceFormat, path: &str, data: &[u8]) {
    if data.len() > MAX_INPUT {
        return;
    }
    let generated;
    let input = if let Some(payload) = crate::structured::payload(data) {
        generated = structured_input(format, payload);
        generated.as_str()
    } else {
        let Ok(input) = std::str::from_utf8(data) else {
            return;
        };
        input
    };

    let first = import_source(format, path, input);
    let second = import_source(format, path, input);
    match (first, second) {
        (Ok(first), Ok(second)) => {
            assert_eq!(
                first.config_toml, second.config_toml,
                "importer output changed between identical calls"
            );
            let first_report =
                serde_json::to_string(&first.report).expect("import report serializes");
            let second_report =
                serde_json::to_string(&second.report).expect("import report serializes");
            assert_eq!(
                first_report, second_report,
                "import report changed between identical calls"
            );
            assert_eq!(
                first.report.render_text(),
                second.report.render_text(),
                "rendered import report changed between identical calls"
            );
            let expected_exit = expected_exit_code(&first.report);
            assert_eq!(
                first.report.exit_code, expected_exit,
                "report exit code disagrees with the documented skip/warning rule"
            );
            let loaded =
                Config::load_toml_with_diagnostics(&first.config_toml, "imported-config.toml");
            if let Err(error) = &loaded {
                assert_ne!(
                    expected_exit, 0,
                    "clean import emitted a config rustbgpd rejects: {error}\n{}",
                    first.config_toml
                );
            }
            check_model_properties(format, input, &first, &loaded);
            if format == SourceFormat::Frr && first.report.skipped.is_empty() {
                assert_frr_deactivated_families_absent(input, &first.config_toml);
            }
        }
        (Err(first), Err(second)) => {
            assert_eq!(
                first.to_string(),
                second.to_string(),
                "import refusal changed between identical calls"
            );
            assert_eq!(
                format!("{first:?}"),
                format!("{second:?}"),
                "import refusal variant changed between identical calls"
            );
        }
        (first, second) => panic!(
            "import result changed between identical calls: ok={} vs ok={}",
            first.is_ok(),
            second.is_ok()
        ),
    }

    let detected = detect_format(path, input);
    let detected_again = detect_format(path, input);
    assert_eq!(
        format!("{detected:?}"),
        format!("{detected_again:?}"),
        "format detection changed between identical calls"
    );
}
