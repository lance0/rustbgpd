//! Shared property checks for the BIRD, FRR and GoBGP importer targets.

use std::net::IpAddr;

use rustbgpctl::importer::{SourceFormat, detect_format, import_source};
use rustbgpd::config::Config;

const MAX_INPUT: usize = 65_536;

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

/// Cheap FRR-only check: an explicit `no neighbor <ip> activate` under a
/// supported AF must not leave that family in the emitted neighbor list.
fn assert_frr_deactivated_families_absent(source: &str, config_toml: &str) {
    if source.contains("peer-group") {
        return;
    }
    let mut af: Option<&'static str> = None;
    let mut states: std::collections::HashMap<String, (bool, bool)> =
        std::collections::HashMap::new();
    for raw in source.lines() {
        let text = raw.trim();
        if text.starts_with('!') || text.is_empty() {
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
        if text == "exit-address-family" || text == "exit" {
            af = None;
            continue;
        }
        let Some(family) = af else { continue };
        let words: Vec<&str> = text.split_whitespace().collect();
        let (peer, active) = match words.as_slice() {
            ["neighbor", peer, "activate"] => (*peer, true),
            ["no", "neighbor", peer, "activate"] => (*peer, false),
            _ => continue,
        };
        let Some(key) = canonical_ip(peer) else {
            continue;
        };
        let state = states.entry(key).or_insert((true, true));
        match family {
            "ipv4_unicast" => state.0 = active,
            "ipv6_unicast" => state.1 = active,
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

pub fn exercise(format: SourceFormat, path: &str, data: &[u8]) {
    if data.len() > MAX_INPUT {
        return;
    }
    let Ok(input) = std::str::from_utf8(data) else {
        return;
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
            match Config::load_toml_with_diagnostics(&first.config_toml, "imported-config.toml") {
                Ok(_) => {}
                Err(error) => {
                    assert_ne!(
                        expected_exit, 0,
                        "clean import emitted a config rustbgpd rejects: {error}\n{}",
                        first.config_toml
                    );
                }
            }
            if format == SourceFormat::Frr {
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
