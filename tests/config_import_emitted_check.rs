//! Emitted-config acceptance gate for `rbgp config import`: the
//! config.toml translated from each checked-in fixture (BIRD 2/3, FRR,
//! GoBGP) must pass the real daemon's `rustbgpd --check`, and that check
//! must say out loud that nothing filters those eBGP sessions yet.
//! Golden translations and report content are pinned in
//! `crates/cli/tests/config_import.rs`; this test owns the
//! must-actually-load bar and the last-gate honesty bar.

use rustbgpctl::importer::{SourceFormat, import_source};

const SOURCES: [(SourceFormat, &str, &str); 4] = [
    (
        SourceFormat::Bird,
        "bird.conf",
        include_str!("../crates/cli/tests/fixtures/import/bird.conf"),
    ),
    (
        SourceFormat::Bird,
        "bird3.conf",
        include_str!("../crates/cli/tests/fixtures/import/bird3.conf"),
    ),
    (
        SourceFormat::Frr,
        "frr.conf",
        include_str!("../crates/cli/tests/fixtures/import/frr.conf"),
    ),
    (
        SourceFormat::Gobgp,
        "gobgp.toml",
        include_str!("../crates/cli/tests/fixtures/import/gobgp.toml"),
    ),
];

/// Run the real daemon's `--check` against `config_toml`; returns
/// `(exit_code, stdout, stderr)`.
fn run_check(config_toml: &str) -> (Option<i32>, String, String) {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = dir.path().join("config.toml");
    std::fs::write(&config, config_toml).expect("write config");
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_rustbgpd"))
        .arg("--check")
        .arg(&config)
        // Warnings are framed for a terminal; keep the assertions on text.
        .env("NO_COLOR", "1")
        .output()
        .expect("run rustbgpd --check");
    (
        output.status.code(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[test]
fn emitted_configs_pass_rustbgpd_check() {
    for (format, path, contents) in SOURCES {
        let imported = import_source(format, path, contents)
            .unwrap_or_else(|e| panic!("{path}: import failed: {e}"));
        let (code, stdout, stderr) = run_check(&imported.config_toml);
        assert_eq!(
            code,
            Some(0),
            "rustbgpd --check rejected the config imported from {path}\nstdout:\n{stdout}\nstderr:\n{stderr}\nconfig:\n{}",
            imported.config_toml,
        );
    }
}

#[test]
fn bird_empty_channels_emit_a_daemon_valid_config() {
    let source = "router id 192.0.2.10;\n\
                  protocol bgp edge { local as 64500; neighbor 192.0.2.1 as 64500; \
                  ipv4; ipv6; rr client on; }\n";
    let imported =
        import_source(SourceFormat::Bird, "empty-channels.conf", source).expect("import");
    assert!(
        imported
            .config_toml
            .contains("families = [\"ipv4_unicast\", \"ipv6_unicast\"]")
    );
    assert!(
        imported
            .config_toml
            .contains("route_reflector_client = true")
    );
    assert_eq!(imported.report.exit_code, 0);

    let (code, stdout, stderr) = run_check(&imported.config_toml);
    assert_eq!(
        code,
        Some(0),
        "rustbgpd --check rejected the import\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
}

#[test]
fn frr_reflector_import_passes_rustbgpd_check() {
    let source = "router bgp 65000\n\
                  bgp router-id 10.0.0.1\n\
                  bgp cluster-id 10.0.0.100\n\
                  bgp graceful-restart\n\
                  bgp graceful-restart restart-time 180\n\
                  bgp graceful-restart stalepath-time 420\n\
                  no bgp default ipv4-unicast\n\
                  neighbor RR-CLIENTS peer-group\n\
                  neighbor RR-CLIENTS remote-as internal\n\
                  neighbor 10.0.0.11 peer-group RR-CLIENTS\n\
                  address-family ipv4 unicast\n\
                   neighbor RR-CLIENTS activate\n\
                   neighbor RR-CLIENTS route-reflector-client\n\
                  exit-address-family\n\
                  address-family ipv4 vpn\n\
                   neighbor RR-CLIENTS activate\n\
                   neighbor RR-CLIENTS route-reflector-client\n\
                   bgp retain route-target all\n\
                  exit-address-family\n\
                  address-family l2vpn evpn\n\
                   neighbor RR-CLIENTS activate\n\
                   neighbor RR-CLIENTS route-reflector-client\n\
                  exit-address-family\n";
    let imported =
        import_source(SourceFormat::Frr, "frr-rr.conf", source).expect("reflector import");
    assert_eq!(imported.report.exit_code, 0, "{:?}", imported.report);
    let (code, stdout, stderr) = run_check(&imported.config_toml);
    assert_eq!(
        code,
        Some(0),
        "rustbgpd --check rejected imported FRR RR\nstdout:\n{stdout}\nstderr:\n{stderr}\nconfig:\n{}",
        imported.config_toml
    );
}

/// Imported administrative-down state loads: BIRD `disabled` on a template,
/// FRR `shutdown message` on a neighbor, and `GoBGP` `admin-down`.
#[test]
fn admin_down_imports_emit_a_daemon_valid_config() {
    for (format, path, source) in [
        (
            SourceFormat::Bird,
            "bird-disabled.conf",
            "router id 192.0.2.10;\n\
             template bgp parked { local as 64500; disabled; }\n\
             protocol bgp member from parked { neighbor 192.0.2.1 as 64496; }\n",
        ),
        (
            SourceFormat::Frr,
            "frr-shutdown.conf",
            "router bgp 64500\n bgp router-id 192.0.2.10\n \
             neighbor 192.0.2.1 remote-as 64496\n \
             neighbor 192.0.2.1 shutdown message abuse report\n!\n",
        ),
        (
            SourceFormat::Gobgp,
            "gobgp-admin-down.toml",
            "[global.config]\nas = 64500\nrouter-id = \"192.0.2.10\"\n\
             [[neighbors]]\n[neighbors.config]\nneighbor-address = \"192.0.2.1\"\n\
             peer-as = 64496\nadmin-down = true\n",
        ),
    ] {
        let imported = import_source(format, path, source)
            .unwrap_or_else(|e| panic!("{path}: import failed: {e}"));
        assert!(
            imported.config_toml.contains("admin_down = true"),
            "{path}: {}",
            imported.config_toml
        );
        let (code, stdout, stderr) = run_check(&imported.config_toml);
        assert_eq!(
            code,
            Some(0),
            "{path}: rustbgpd --check rejected the import\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
    }
}

/// Fail-closed exit contract: when the emitted config is one the daemon's
/// `--check` rejects, the import itself must exit nonzero — a clean exit 0
/// alongside a rejected translation would break the ladder's "operator
/// attention is non-zero by construction" promise.
///
/// Load-bearing proof: removing any corresponding `finish` guard makes that
/// case return exit 0 while the real daemon still rejects its output.
#[test]
fn import_exits_nonzero_when_emitted_config_fails_check() {
    for (format, path, source, warning) in [
        (
            SourceFormat::Frr,
            "frr-badrid.conf",
            "router bgp 64500\n bgp router-id 2001:db8::1\n \
             neighbor 192.0.2.1 remote-as 64496\n!\n",
            "router-id",
        ),
        (
            SourceFormat::Gobgp,
            "gobgp-dangling.toml",
            "[global.config]\nas = 64500\nrouter-id = \"192.0.2.10\"\n[[neighbors]]\n\
             [neighbors.config]\nneighbor-address = \"192.0.2.1\"\npeer-as = 64496\n\
             peer-group = \"CORE\"\n",
            "CORE",
        ),
        (
            SourceFormat::Frr,
            "frr-local-as-zero.conf",
            "router bgp 0\n bgp router-id 192.0.2.10\n \
             neighbor 192.0.2.1 remote-as 64496\n!\n",
            "local AS 0",
        ),
        (
            SourceFormat::Frr,
            "frr-remote-as-zero.conf",
            "router bgp 64500\n bgp router-id 192.0.2.10\n \
             neighbor 192.0.2.1 remote-as 0\n!\n",
            "remote AS 0",
        ),
        (
            SourceFormat::Gobgp,
            "gobgp-inherited-remote-as-zero.toml",
            "[global.config]\nas = 64500\nrouter-id = \"192.0.2.10\"\n\
             [[peer-groups]]\n[peer-groups.config]\npeer-group-name = \"ixp\"\n\
             peer-as = 0\n[[neighbors]]\n[neighbors.config]\n\
             neighbor-address = \"192.0.2.1\"\npeer-group = \"ixp\"\n",
            "remote AS 0",
        ),
        (
            SourceFormat::Frr,
            "frr-link-local.conf",
            "router bgp 64500\n bgp router-id 192.0.2.10\n \
             neighbor fe80::1 remote-as 64496\n!\n",
            "link-local",
        ),
        (
            SourceFormat::Bird,
            "bird-duplicate-neighbor.conf",
            "router id 192.0.2.10;\n\
             protocol bgp n1 { local as 64500; \
             neighbor 2001:0db8:0:0:0:0:0:1 as 64496; }\n\
             protocol bgp n2 { local as 64500; neighbor 2001:db8::1 as 64497; }\n",
            "duplicate neighbor",
        ),
        (
            SourceFormat::Gobgp,
            "gobgp-duplicate-neighbor.toml",
            "[global.config]\nas = 64500\nrouter-id = \"192.0.2.10\"\n\
             [[neighbors]]\n[neighbors.config]\n\
             neighbor-address = \"2001:0db8:0:0:0:0:0:1\"\npeer-as = 64496\n\
             [[neighbors]]\n[neighbors.config]\n\
             neighbor-address = \"2001:db8::1\"\npeer-as = 64497\n",
            "duplicate neighbor",
        ),
        (
            SourceFormat::Bird,
            "bird-duplicate-group.conf",
            "router id 192.0.2.10;\n\
             template bgp ixp { local as 64500; }\n\
             template bgp ixp { local as 64500; }\n\
             protocol bgp member from ixp { neighbor 192.0.2.1 as 64496; }\n",
            "duplicate peer group",
        ),
        (
            SourceFormat::Gobgp,
            "gobgp-duplicate-group.toml",
            "[global.config]\nas = 64500\nrouter-id = \"192.0.2.10\"\n\
             [[peer-groups]]\n[peer-groups.config]\npeer-group-name = \"ixp\"\n\
             peer-as = 64496\n[[peer-groups]]\n[peer-groups.config]\n\
             peer-group-name = \"ixp\"\npeer-as = 64497\n[[neighbors]]\n\
             [neighbors.config]\nneighbor-address = \"192.0.2.1\"\n\
             peer-group = \"ixp\"\n",
            "duplicate peer group",
        ),
        (
            SourceFormat::Frr,
            "frr-long-shutdown-message.conf",
            "router bgp 64500\n bgp router-id 192.0.2.10\n \
             neighbor 192.0.2.1 remote-as 64496\n \
             neighbor 192.0.2.1 shutdown message xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\
             xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\n!\n",
            "admin_down_reason",
        ),
    ] {
        let imported = import_source(format, path, source)
            .unwrap_or_else(|e| panic!("{path}: import failed: {e}"));
        let (code, _stdout, stderr) = run_check(&imported.config_toml);
        assert_ne!(
            code,
            Some(0),
            "{path}: precondition — the emitted config must fail --check:\n{stderr}"
        );
        assert_ne!(
            imported.report.exit_code, 0,
            "{path}: import exited 0 while emitting a --check-rejected config:\n{}",
            imported.config_toml
        );
        assert!(
            imported
                .report
                .warnings
                .iter()
                .any(|message| message.contains(warning)),
            "{path}: report did not name {warning:?}: {:?}",
            imported.report.warnings
        );
    }
}

/// FRR parses an address before it looks up the neighbor, so two spellings of
/// one IPv6 address are one neighbor and the later `remote-as` wins.
#[test]
fn frr_spellings_of_one_address_import_as_one_neighbor() {
    let source = "router bgp 64500\n bgp router-id 192.0.2.10\n \
                  neighbor 2001:0db8:0:0:0:0:0:1 remote-as 64496\n \
                  neighbor 2001:db8::1 remote-as 64497\n!\n";
    let imported =
        import_source(SourceFormat::Frr, "frr-one-neighbor.conf", source).expect("import");
    let toml = &imported.config_toml;
    assert_eq!(toml.matches("[[neighbors]]").count(), 1, "{toml}");
    assert!(toml.contains("remote_asn = 64497"), "{toml}");
    assert!(!toml.contains("64496"), "{toml}");
    let (code, _stdout, stderr) = run_check(toml);
    assert_eq!(code, Some(0), "{stderr}\n{toml}");
}

/// Identity diagnostics apply only to neighbors that survive translation.
///
/// Load-bearing proof: moving link-local/duplicate checks ahead of the
/// missing-AS skip reports two nonexistent emitted rows; the warning
/// assertions fail even though the retained config remains daemon-valid.
#[test]
fn skipped_neighbors_do_not_poison_emitted_identity_checks() {
    let source = "[global.config]\nas = 64500\nrouter-id = \"192.0.2.10\"\n\
                  [[neighbors]]\n[neighbors.config]\nneighbor-address = \"fe80::1\"\n\
                  [[neighbors]]\n[neighbors.config]\n\
                  neighbor-address = \"2001:0db8:0:0:0:0:0:1\"\n\
                  [[neighbors]]\n[neighbors.config]\n\
                  neighbor-address = \"2001:db8::1\"\npeer-as = 64496\n";
    let imported =
        import_source(SourceFormat::Gobgp, "gobgp-skipped-identity.toml", source).expect("import");
    assert_eq!(imported.report.skipped.len(), 2);
    assert!(
        imported
            .report
            .warnings
            .iter()
            .all(|message| !message.contains("link-local")
                && !message.contains("duplicate neighbor")),
        "{:?}",
        imported.report.warnings
    );
    let (code, stdout, stderr) = run_check(&imported.config_toml);
    assert_eq!(
        code,
        Some(0),
        "retained config failed --check\nstdout:\n{stdout}\nstderr:\n{stderr}\nconfig:\n{}",
        imported.config_toml
    );
}

/// Group timers share the daemon's hold-time constraint with neighbors.
///
/// Load-bearing proof: removing the group normalization emits `hold_time = 2`,
/// returns exit 0, and makes the real daemon reject the translation.
#[test]
fn invalid_group_hold_time_is_repaired_and_requires_review() {
    let source = "[global.config]\nas = 64500\nrouter-id = \"192.0.2.10\"\n\
                  [[peer-groups]]\n[peer-groups.config]\npeer-group-name = \"ixp\"\n\
                  peer-as = 64496\n[peer-groups.timers.config]\nhold-time = 2\n\
                  [[neighbors]]\n[neighbors.config]\n\
                  neighbor-address = \"192.0.2.1\"\npeer-group = \"ixp\"\n";
    let imported =
        import_source(SourceFormat::Gobgp, "gobgp-group-hold.toml", source).expect("import");
    let (code, stdout, stderr) = run_check(&imported.config_toml);
    assert_eq!(
        code,
        Some(0),
        "repaired config failed --check\nstdout:\n{stdout}\nstderr:\n{stderr}\nconfig:\n{}",
        imported.config_toml
    );
    assert!(imported.config_toml.contains("hold_time = 3"));
    assert_eq!(imported.report.exit_code, 2);
    assert!(
        imported
            .report
            .warnings
            .iter()
            .any(|message| message.contains("peer group ixp")
                && message.contains("hold time 2")
                && message.contains("minimum 3")),
        "{:?}",
        imported.report.warnings
    );
}

/// TOML-decoded control characters must be re-encoded as valid TOML escapes.
///
/// Load-bearing proof: restoring the old hand-escaper writes a raw U+0001,
/// so the structural escape assertion and the real daemon check both fail.
#[test]
fn imported_control_characters_are_toml_escaped() {
    let source = "[global.config]\nas = 64500\nrouter-id = \"192.0.2.10\"\n\
                  [[neighbors]]\n[neighbors.config]\n\
                  neighbor-address = \"192.0.2.1\"\npeer-as = 64496\n\
                  description = \"\\u0001\\t\"\n";
    let imported =
        import_source(SourceFormat::Gobgp, "gobgp-control.toml", source).expect("import");
    assert_eq!(imported.report.exit_code, 0);
    assert!(
        imported
            .config_toml
            .contains("description = \"\\u0001\\t\""),
        "{}",
        imported.config_toml
    );
    let (code, stdout, stderr) = run_check(&imported.config_toml);
    assert_eq!(
        code,
        Some(0),
        "escaped config failed --check\nstdout:\n{stdout}\nstderr:\n{stderr}\nconfig:\n{}",
        imported.config_toml
    );
}

/// Distinct decoded strings must remain distinct TOML keys after emission.
///
/// Load-bearing proof: replacing LF/CR with spaces collapses all three group
/// names onto one TOML table, so the key assertions and real daemon check fail.
#[test]
fn escaped_group_names_do_not_collapse_onto_space() {
    let source = "[global.config]\nas = 64500\nrouter-id = \"192.0.2.10\"\n\
                  [[peer-groups]]\n[peer-groups.config]\n\
                  peer-group-name = \"ixp\\nred\"\npeer-as = 64496\n\
                  [[peer-groups]]\n[peer-groups.config]\n\
                  peer-group-name = \"ixp\\rred\"\npeer-as = 64497\n\
                  [[peer-groups]]\n[peer-groups.config]\n\
                  peer-group-name = \"ixp red\"\npeer-as = 64498\n\
                  [[neighbors]]\n[neighbors.config]\n\
                  neighbor-address = \"192.0.2.1\"\npeer-as = 64499\n";
    let imported =
        import_source(SourceFormat::Gobgp, "gobgp-group-controls.toml", source).expect("import");
    assert_eq!(imported.report.exit_code, 0);
    for key in [
        "[peer_groups.\"ixp\\nred\"]",
        "[peer_groups.\"ixp\\rred\"]",
        "[peer_groups.\"ixp red\"]",
    ] {
        assert!(imported.config_toml.contains(key), "missing {key:?}");
    }
    let (code, stdout, stderr) = run_check(&imported.config_toml);
    assert_eq!(
        code,
        Some(0),
        "escaped config failed --check\nstdout:\n{stdout}\nstderr:\n{stderr}\nconfig:\n{}",
        imported.config_toml
    );
}

/// The defect this gate exists for: an imported config has no policy, and
/// `--check` is the last thing an operator runs before copying it to a
/// production box. It must name the unpoliced neighbors, and its summary
/// line must not be readable as a clean result. Exit stays 0 — a permit-all
/// route server is a legitimate configuration, so this is a warning.
#[test]
fn check_warns_about_unpoliced_ebgp_in_both_enforcement_modes() {
    for (format, path, contents) in SOURCES {
        let imported = import_source(format, path, contents)
            .unwrap_or_else(|e| panic!("{path}: import failed: {e}"));
        let addresses: Vec<&str> = imported
            .config_toml
            .lines()
            .filter_map(|l| l.strip_prefix("address = \""))
            .filter_map(|l| l.strip_suffix('"'))
            .collect();
        assert!(!addresses.is_empty(), "{path}: fixture has no neighbors");

        // As emitted: `ebgp_requires_policy = true`, so the unpoliced
        // directions run the reserved deny and carry nothing.
        let (code, stdout, stderr) = run_check(&imported.config_toml);
        assert_eq!(code, Some(0), "{path}: warnings must not change the exit");
        assert!(
            stderr.contains("WARNING") && stderr.contains("reserved deny"),
            "{path}: fail-closed check must say so:\n{stderr}"
        );
        for address in &addresses {
            assert!(
                stderr.contains(address),
                "{path}: {address} unnamed in:\n{stderr}"
            );
        }
        assert!(
            !stdout.contains("config OK"),
            "{path}: a flagged check must not summarize as OK:\n{stdout}"
        );
        assert!(
            stdout.contains(&format!("{} WARNING", addresses.len())),
            "{path}: the summary must carry the count:\n{stdout}"
        );

        // Same config run permit-all: the same neighbors, the opposite
        // consequence.
        let permit_all: String = imported
            .config_toml
            .lines()
            .filter(|l| !l.starts_with("ebgp_requires_policy"))
            .map(|l| format!("{l}\n"))
            .collect();
        let (code, stdout, stderr) = run_check(&permit_all);
        assert_eq!(code, Some(0), "{path}: warnings must not change the exit");
        assert!(
            stderr.contains("WARNING") && stderr.contains("unfiltered"),
            "{path}: permit-all check must say so:\n{stderr}"
        );
        assert!(!stdout.contains("config OK"), "{path}:\n{stdout}");
    }
}

#[test]
fn bird_and_frr_max_prefix_actions_pass_rustbgpd_check() {
    let bird = "router id 192.0.2.10;\n\
                template bgp rs_block {\n\
                  local as 65500;\n\
                  ipv4 { import limit 5000 action block; };\n\
                }\n\
                protocol bgp m_block from rs_block {\n\
                  neighbor 192.0.2.1 as 64501;\n\
                }\n\
                protocol bgp m_warn {\n\
                  local as 65500;\n\
                  neighbor 192.0.2.2 as 64502;\n\
                  ipv4 { import limit 200 action warn; };\n\
                }\n\
                protocol bgp m_override from rs_block {\n\
                  neighbor 192.0.2.3 as 64503;\n\
                  ipv4 { import limit 300 action disable; };\n\
                }\n";
    let bird_inherited = "router id 192.0.2.10;\n\
                          template bgp rs_block {\n\
                            local as 65500;\n\
                            ipv4 { import limit 5000 action block; };\n\
                          }\n\
                          protocol bgp m_conflict from rs_block {\n\
                            neighbor 192.0.2.1 as 64501;\n\
                            ipv6 { import limit 100; };\n\
                          }\n";
    let frr = "router bgp 65500\n\
               bgp router-id 192.0.2.10\n\
               no bgp default ipv4-unicast\n\
               neighbor 192.0.2.1 remote-as 64501\n\
               address-family ipv4 unicast\n\
                neighbor 192.0.2.1 activate\n\
                neighbor 192.0.2.1 maximum-prefix 100 warning-only\n\
               exit-address-family\n!\n";

    let bird_imported =
        import_source(SourceFormat::Bird, "bird-limit-actions.conf", bird).expect("bird import");
    assert_eq!(
        bird_imported.report.exit_code, 0,
        "{:?}",
        bird_imported.report
    );
    let bird_doc: toml::Value = toml::from_str(&bird_imported.config_toml).expect("valid toml");
    assert_eq!(
        bird_doc["peer_groups"]["rs_block"]["max_prefix_action"].as_str(),
        Some("block")
    );
    let bird_neighbors = bird_doc["neighbors"].as_array().expect("neighbors");
    assert!(
        bird_neighbors
            .iter()
            .find(|n| n["address"].as_str() == Some("192.0.2.1"))
            .expect("192.0.2.1")
            .get("max_prefix_action")
            .is_none(),
        "192.0.2.1 inherits block from rs_block"
    );
    assert_eq!(
        bird_neighbors
            .iter()
            .find(|n| n["address"].as_str() == Some("192.0.2.2"))
            .expect("192.0.2.2")["max_prefix_action"]
            .as_str(),
        Some("warning")
    );
    assert_eq!(
        bird_neighbors
            .iter()
            .find(|n| n["address"].as_str() == Some("192.0.2.3"))
            .expect("192.0.2.3")["max_prefix_action"]
            .as_str(),
        Some("shutdown")
    );

    let inherited_imported = import_source(
        SourceFormat::Bird,
        "bird-inherited-conflict.conf",
        bird_inherited,
    )
    .expect("bird inherited import");
    assert_eq!(
        inherited_imported.report.exit_code, 2,
        "{:?}",
        inherited_imported.report
    );
    let inherited_doc: toml::Value =
        toml::from_str(&inherited_imported.config_toml).expect("valid toml");
    assert_eq!(
        inherited_doc["peer_groups"]["rs_block"]["max_prefix_action"].as_str(),
        Some("block")
    );
    let m_conflict = &inherited_doc["neighbors"].as_array().expect("neighbors")[0];
    let conflict_families: Vec<&str> = m_conflict["families"]
        .as_array()
        .expect("families")
        .iter()
        .map(|v| v.as_str().expect("str"))
        .collect();
    assert_eq!(conflict_families, vec!["ipv4_unicast", "ipv6_unicast"]);
    assert_eq!(m_conflict["max_prefix_action"].as_str(), Some("shutdown"));

    let frr_imported =
        import_source(SourceFormat::Frr, "frr-limit-actions.conf", frr).expect("frr import");
    assert_eq!(
        frr_imported.report.exit_code, 0,
        "{:?}",
        frr_imported.report
    );
    let frr_doc: toml::Value = toml::from_str(&frr_imported.config_toml).expect("valid toml");
    let frr_n = &frr_doc["neighbors"].as_array().expect("neighbors")[0];
    assert_eq!(frr_n["max_prefix_action"].as_str(), Some("warning"));

    for (path, imported) in [
        ("bird-limit-actions.conf", &bird_imported),
        ("bird-inherited-conflict.conf", &inherited_imported),
        ("frr-limit-actions.conf", &frr_imported),
    ] {
        assert!(
            !imported.config_toml.contains("\nmax_prefixes = "),
            "{path}: block mode must never emit aggregate max_prefixes:\n{}",
            imported.config_toml
        );
        let (code, stdout, stderr) = run_check(&imported.config_toml);
        assert_eq!(
            code,
            Some(0),
            "{path}: rustbgpd --check rejected emitted config\nstdout:\n{stdout}\nstderr:\n{stderr}\nconfig:\n{}",
            imported.config_toml
        );
    }
}

#[test]
fn bird_local_as_template_cases_pass_rustbgpd_check() {
    let cases = [
        (
            "bird-local-as-override.conf",
            "router id 192.0.2.1;
             protocol bgp primary { local 192.0.2.1 as 65001; neighbor 192.0.2.2 as 65002; ipv4 { import all; export all; }; }
             template bgp migrated { local 192.0.2.1 as 65100; ipv4 { import all; export all; }; }
             protocol bgp stays_global from migrated { local 192.0.2.1 as 65001; neighbor 192.0.2.3 as 65003; }
             protocol bgp uses_template from migrated { neighbor 192.0.2.4 as 65004; }
",
        ),
        (
            "bird-local-as-internal.conf",
            "router id 192.0.2.1;
             protocol bgp primary { local 192.0.2.1 as 65001; neighbor 192.0.2.2 as 65002; ipv4 { import all; export all; }; }
             template bgp migrated { local 192.0.2.1 as 65100; ipv4 { import all; export all; }; }
             protocol bgp internal_via_template from migrated { neighbor 192.0.2.5 as 65100; }
",
        ),
        (
            "bird-local-as-chain.conf",
            "router id 192.0.2.1;
             protocol bgp primary { local 192.0.2.1 as 65001; neighbor 192.0.2.2 as 65002; ipv4 { import all; export all; }; }
             template bgp base_tpl { local 192.0.2.1 as 65100; ipv4 { import all; export all; }; }
             template bgp child_tpl from base_tpl { hold time 90; }
             protocol bgp via_chain from child_tpl { neighbor 192.0.2.6 as 65006; }
",
        ),
    ];
    for (name, source) in cases {
        let imported = import_source(SourceFormat::Bird, name, source).expect("bird import");
        let (code, stdout, stderr) = run_check(&imported.config_toml);
        assert_eq!(
            code,
            Some(0),
            "{name}: rustbgpd --check rejected emitted config
stdout:
{stdout}
stderr:
{stderr}
config:
{}",
            imported.config_toml
        );
    }
}

/// Run `rustbgpd --check --strict`; used for the importer settings added for
/// v0.91. The importer never invents policy, so the test adds an explicit
/// allow-all policy chain before strict validation of the structural output.
fn run_strict_check(config_toml: &str) -> (Option<i32>, String, String) {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = dir.path().join("config.toml");
    std::fs::write(&config, config_toml).expect("write config");
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_rustbgpd"))
        .arg("--check")
        .arg("--strict")
        .arg(&config)
        .env("NO_COLOR", "1")
        .output()
        .expect("run rustbgpd --check --strict");
    (
        output.status.code(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

fn with_allow_policy(toml: String) -> String {
    let toml = toml.replace(
        "[[neighbors]]\n",
        "[[neighbors]]\nimport_policy_chain = [\"allow-all\"]\nexport_policy_chain = [\"allow-all\"]\n",
    );
    format!("{toml}\n[policy.definitions.allow-all]\ndefault_action = \"permit\"\n")
}

#[test]
fn ttl_networks_gobgp_and_bird_mappings_pass_strict_check() {
    let frr = "router bgp 65000
 bgp router-id 192.0.2.10
 neighbor G peer-group
 neighbor G ttl-security hops 3
 neighbor 192.0.2.2 peer-group G
 neighbor 192.0.2.2 remote-as 65001
 neighbor 192.0.2.3 remote-as 65000
 neighbor 192.0.2.3 ttl-security hops 254
 network 198.51.100.0/24 route-map TAG
exit
!
route-map TAG permit 10
 set local-preference 200
 set metric 50
 set community 65000:1 no-export no-advertise local-AS no-peer blackhole graceful-shutdown
 set large-community 65000:1:2
 set extcommunity rt 65000:70000 192.0.2.1:7 70000:8
exit
";
    let gobgp = "[global.config]
as = 65000
router-id = \"192.0.2.10\"
[[peer-groups]]
[peer-groups.config]
peer-group-name = \"G\"
local-as = 65002
[peer-groups.bfd.config]
enabled = true
desired-minimum-tx-interval = 4294967000
required-minimum-receive = 100000
detection-multiplier = 255
[[neighbors]]
[neighbors.config]
neighbor-address = \"192.0.2.2\"
peer-group = \"G\"
peer-as = 65001
[[neighbors]]
[neighbors.config]
neighbor-address = \"192.0.2.3\"
peer-group = \"G\"
peer-as = 65000
[neighbors.bfd.config]
multihop = true
[[bmp-servers]]
[bmp-servers.config]
address = \"192.0.2.40\"
route-monitoring-policy = \"all\"
[[rpki-servers]]
[rpki-servers.config]
address = \"192.0.2.50\"
record-lifetime = 60
";
    let bird = "router id 192.0.2.10;
protocol rpki r1 { remote 192.0.2.60; refresh 86400; retry 7200; }
protocol rpki r2 { remote \"rtr.example.net\" port 3323; refresh 1; retry 1; expire 600; }
protocol bgp edge { local as 65000; neighbor 192.0.2.2 as 65001; ipv4 { import all; export all; }; }
";
    for (format, source, expected) in [
        (SourceFormat::Frr, frr, "ttl_security_hops = 254"),
        (SourceFormat::Gobgp, gobgp, "multiplier = 255"),
        (SourceFormat::Bird, bird, "expire_interval = 600"),
    ] {
        let imported = import_source(format, "source", source).expect("import");
        assert!(imported.config_toml.contains(expected));
        let config = with_allow_policy(imported.config_toml);
        let (code, stdout, stderr) = run_strict_check(&config);
        assert_eq!(
            code,
            Some(0),
            "rustbgpd --check --strict rejected the import\nstdout:\n{stdout}\nstderr:\n{stderr}\nconfig:\n{config}"
        );
    }
}

#[test]
fn new_import_mappings_pass_strict_check() {
    let source = "rpki\n rpki polling_period 86400\n rpki retry_interval 7200\n \
        rpki cache tcp rtr.example.net 3323 preference 1\nexit\n!\n\
        bfd\n profile fast\n  detect-multiplier 4\n  receive-interval 150\n exit\n !\n \
        profile off\n  shutdown\n exit\n !\nexit\n!\n\
        router bgp 65000\n bgp router-id 192.0.2.10\n \
        neighbor 192.0.2.2 remote-as 65001\n neighbor 192.0.2.2 bfd profile fast\n \
        neighbor 192.0.2.3 remote-as 65001\n neighbor 192.0.2.3 ebgp-multihop 5\n \
        neighbor 192.0.2.3 bfd\n \
        neighbor 192.0.2.4 remote-as 65001\n neighbor 192.0.2.4 bfd profile off\n \
        bmp targets lab\n  bmp monitor ipv4 unicast pre-policy\n  \
        bmp monitor ipv4 unicast post-policy\n  \
        bmp connect 192.0.2.20 port 1790 min-retry 100 max-retry 250\n exit\n!\n";
    let imported = import_source(SourceFormat::Frr, "frr-new.conf", source).expect("import");
    let config = with_allow_policy(imported.config_toml.clone());
    let (code, stdout, stderr) = run_strict_check(&config);
    assert_eq!(
        code,
        Some(0),
        "rustbgpd --check --strict rejected the import\nstdout:\n{stdout}\nstderr:\n{stderr}\nconfig:\n{config}"
    );
}

/// The importer maps an RPKI cache host exactly when the daemon accepts it.
#[test]
fn rpki_host_names_match_rustbgpd_check() {
    let long_label = format!("{}.example.net", "a".repeat(64));
    let longest_label = format!("{}.example.net", "a".repeat(63));
    let long_name = format!("{}example.net", "a.".repeat(122));
    let bgp = "router bgp 65000\n bgp router-id 192.0.2.10\n neighbor 192.0.2.2 remote-as 65001\n\
               exit\n!\n";
    let base = import_source(SourceFormat::Frr, "frr.conf", bgp).expect("import");
    for host in [
        "rtr.example.net",
        "rtr.example.net.",
        "rtr-1",
        "3com.example.net",
        "192.0.2.1",
        "2001:db8::1",
        &longest_label,
        "rtr_cache.example.net",
        "rtr..example.net",
        ".example.net",
        "rtr.example.net..",
        "-rtr.example.net",
        "rtr-.example.net",
        "192.0.2",
        "192.0.2.256",
        &long_label,
        &long_name,
    ] {
        let source = format!("{bgp}rpki\n rpki cache tcp {host} 3323 preference 1\nexit\n");
        let imported = import_source(SourceFormat::Frr, "frr.conf", &source).expect("import");
        let mapped = imported.config_toml.contains("[[rpki.cache_servers]]");
        let reported = imported
            .report
            .skipped
            .iter()
            .any(|skip| skip.stanza.contains("rpki cache tcp"));
        assert_ne!(mapped, reported, "{host}");

        let address = match host.parse::<std::net::Ipv6Addr>() {
            Ok(_) => format!("[{host}]:3323"),
            Err(_) => format!("{host}:3323"),
        };
        let config = format!(
            "{}\n[[rpki.cache_servers]]\naddress = \"{address}\"\n",
            base.config_toml
        );
        let (code, _, stderr) = run_check(&config);
        assert_eq!(mapped, code == Some(0), "{host}: {stderr}");
    }
}
