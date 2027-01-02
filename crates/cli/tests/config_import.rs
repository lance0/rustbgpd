//! `rbgp config import` — golden translations, honesty-report content
//! (skipped stanzas with source line numbers), and the exit-code
//! ladder. The emitted-config `rustbgpd --check` acceptance gate lives
//! in the workspace-root tests (`tests/config_import_emitted_check.rs`)
//! where the daemon binary is available.

use rustbgpctl::importer::{ImportError, SourceFormat, detect_format, import_source, run_import};

const BIRD: &str = include_str!("fixtures/import/bird.conf");
const BIRD3: &str = include_str!("fixtures/import/bird3.conf");
const BIRD_INCLUDES: &str = include_str!("fixtures/import/bird-includes.conf");
const FRR: &str = include_str!("fixtures/import/frr.conf");
const GOBGP: &str = include_str!("fixtures/import/gobgp.toml");

fn skip_lines(report: &rustbgpctl::importer::Report) -> Vec<(Option<usize>, String)> {
    report
        .skipped
        .iter()
        .map(|s| (s.line, s.stanza.clone()))
        .collect()
}

// ---------------------------------------------------------------------------
// Golden translations
// ---------------------------------------------------------------------------

#[test]
fn bird_literal_constants_and_explicit_restart_survive_template_inheritance() {
    let source = "define MY_AS=64500; define RID = 192.0.2.1; router id RID;\n\
                  define PEER = 2001:db8::2; define THEIR_AS = 4200000001;\n\
                  template bgp base { local as MY_AS; graceful restart off; ipv6; }\n\
                  template bgp child from base { }\n\
                  protocol bgp a from child { neighbor PEER as THEIR_AS; }\n\
                  protocol bgp b from child { neighbor 2001:db8::3 as 64501; \
                  graceful restart on; graceful restart time 0; }";
    let imported = import_source(SourceFormat::Bird, "source", source).unwrap();
    let doc: toml::Value = toml::from_str(&imported.config_toml).unwrap();
    assert_eq!(doc["global"]["asn"].as_integer(), Some(64500));
    assert_eq!(doc["global"]["router_id"].as_str(), Some("192.0.2.1"));
    assert_eq!(
        doc["peer_groups"]["child"]["graceful_restart"].as_bool(),
        Some(false)
    );
    let a = &doc["neighbors"][0];
    assert_eq!(a["address"].as_str(), Some("2001:db8::2"));
    assert_eq!(a["remote_asn"].as_integer(), Some(4_200_000_001));
    assert!(a.get("graceful_restart").is_none());
    assert_eq!(
        doc["neighbors"][1]["graceful_restart"].as_bool(),
        Some(true)
    );
    assert!(
        imported
            .report
            .skipped
            .iter()
            .any(|s| s.stanza.ends_with("graceful restart time 0"))
    );
}

#[test]
fn bird_does_not_expand_expressions_strings_or_ambiguous_definitions() {
    for definition in [
        "define ASN = 64500 + 1;",
        "define ASN = \"hidden-value\";",
        "define ASN = 64500; define ASN = 64501;",
        "define ASN = 4294967296;",
        "define ASN = [ 64500 ];",
        "",
    ] {
        let source = format!(
            "{definition} protocol bgp a {{ local as ASN; neighbor 192.0.2.2 as 64501; ipv4; }} define ASN=64502;"
        );
        let err = import_source(SourceFormat::Bird, "source", &source).unwrap_err();
        assert_eq!(err.exit_code(), 3);
        assert!(!err.to_string().contains("hidden-value"));
    }
}

#[test]
fn bird_golden_translation() {
    let imported = import_source(SourceFormat::Bird, "bird.conf", BIRD).expect("translates");
    assert_eq!(
        imported.config_toml,
        include_str!("fixtures/import/expected-bird.toml")
    );
    assert!(!imported.config_toml.contains("examples/minimal"));
    assert!(
        imported
            .config_toml
            .contains("the generated gRPC settings below are self-contained")
    );
}

#[test]
fn bird3_golden_translation_and_operational_guidance() {
    let imported = import_source(SourceFormat::Bird, "bird3.conf", BIRD3).expect("translates");
    assert_eq!(
        imported.config_toml,
        include_str!("fixtures/import/expected-bird3.toml")
    );
    assert_eq!(imported.report.source_format, "BIRD 2/3");
    let doc: toml::Value = toml::from_str(&imported.config_toml).unwrap();
    for peer in doc["neighbors"].as_array().unwrap() {
        assert_eq!(peer["route_server_client"].as_bool(), Some(true));
        assert_eq!(peer["interpret_rfc1997"].as_bool(), Some(true));
        assert_eq!(peer["rs_control_communities"].as_bool(), Some(false));
    }
    for (line, stanza) in [(14, "import table on"), (28, "export table on")] {
        let skip = imported
            .report
            .skipped
            .iter()
            .find(|skip| skip.line == Some(line) && skip.stanza.ends_with(stanza))
            .unwrap_or_else(|| panic!("missing line {line} {stanza:?}"));
        assert!(skip.guidance.contains("operational state"));
        assert_eq!(skip.guidance.contains("retain_pre_policy"), line == 14);
        assert!(!skip.guidance.contains(".rpol"));
    }
}

#[test]
fn bird_empty_channels_and_rr_client_on_are_recognized() {
    let source = "router id 192.0.2.10;\n\
                  protocol bgp edge { local as 64500; neighbor 192.0.2.1 as 64500; \
                  ipv4; ipv6; rr client on; }\n";
    let imported =
        import_source(SourceFormat::Bird, "empty-channels.conf", source).expect("translates");

    assert!(
        imported
            .config_toml
            .contains("families = [\"ipv4_unicast\", \"ipv6_unicast\"]"),
        "{}",
        imported.config_toml
    );
    assert_eq!(imported.report.skipped.len(), 0);
    assert_eq!(imported.report.exit_code, 0);
    assert!(
        imported
            .config_toml
            .contains("route_reflector_client = true")
    );
}

#[test]
fn reflector_clients_translate_and_skipped_dynamic_ranges_name_the_target_settings() {
    let frr = "router bgp 65000\n\
               bgp router-id 192.0.2.10\n\
               neighbor DYN peer-group\n\
               neighbor DYN remote-as 65150\n\
               bgp listen range 192.0.2.0/25 peer-group DYN\n\
               neighbor 192.0.2.200 remote-as 65000\n\
               address-family ipv4 unicast\n\
               neighbor 192.0.2.200 route-reflector-client\n\
               exit-address-family\n";
    let go = "[global.config]\nas = 65000\nrouter-id = \"192.0.2.10\"\n\
              [[neighbors]]\n[neighbors.config]\nneighbor-address = \"192.0.2.200\"\npeer-as = 65000\n\
              [neighbors.route-reflector.config]\nroute-reflector-client = true\n\
              route-reflector-cluster-id = \"192.0.2.99\"\n\
              [[peer-groups]]\n[peer-groups.config]\npeer-group-name = \"DYN\"\npeer-as = 65150\n\
              [[dynamic-neighbors]]\n[dynamic-neighbors.config]\nprefix = \"192.0.2.0/25\"\npeer-group = \"DYN\"\n";
    for (format, source, range_line) in [(SourceFormat::Frr, frr, 5), (SourceFormat::Gobgp, go, 15)]
    {
        let imported = import_source(format, "roles", source).unwrap();
        assert!(
            imported
                .config_toml
                .contains("route_reflector_client = true"),
            "{format:?}: {}",
            imported.config_toml
        );
        if format == SourceFormat::Gobgp {
            assert!(
                imported.config_toml.contains("cluster_id = \"192.0.2.99\""),
                "{}",
                imported.config_toml
            );
        }
        let guidance = &imported
            .report
            .skipped
            .iter()
            .find(|s| s.line == Some(range_line))
            .unwrap()
            .guidance;
        assert!(guidance.contains("remote_asn"));
        assert!(guidance.contains("wildcard"));
    }
}

#[test]
fn frr_golden_translation() {
    let imported = import_source(SourceFormat::Frr, "frr.conf", FRR).expect("translates");
    assert_eq!(
        imported.config_toml,
        include_str!("fixtures/import/expected-frr.toml")
    );
}

#[test]
fn gobgp_golden_translation() {
    let imported = import_source(SourceFormat::Gobgp, "gobgp.toml", GOBGP).expect("translates");
    assert_eq!(
        imported.config_toml,
        include_str!("fixtures/import/expected-gobgp.toml")
    );
}

// ---------------------------------------------------------------------------
// Honesty report: every untranslated stanza, with source line numbers
// ---------------------------------------------------------------------------

#[test]
fn bird_report_lists_skipped_stanzas_with_lines() {
    let report = import_source(SourceFormat::Bird, "bird.conf", BIRD)
        .expect("translates")
        .report;
    let skips = skip_lines(&report);
    // Filters and filter-adjacent stanzas, each pinned to its source line.
    assert!(
        skips
            .iter()
            .any(|(l, s)| *l == Some(8) && s.starts_with("define OUR_NETS"))
    );
    assert!(
        skips
            .iter()
            .any(|(l, s)| *l == Some(14) && s.contains("protocol static"))
    );
    assert!(
        skips
            .iter()
            .any(|(l, s)| *l == Some(20) && s.contains("filter export_to_upstream"))
    );
    assert!(
        skips
            .iter()
            .any(|(l, s)| *l == Some(53) && s.contains("export where"))
    );
    assert!(
        skips
            .iter()
            .any(|(l, s)| *l == Some(63) && s.contains("import filter"))
    );
    // Filter skips carry the .rpol pointer.
    assert!(
        report
            .skipped
            .iter()
            .filter(|s| s.stanza.contains("filter"))
            .all(|s| s.guidance.contains(".rpol")),
        "filter guidance must point at .rpol"
    );
    // MD5 presence is flagged; the secret itself never appears anywhere.
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("192.0.2.1") && w.contains("MD5"))
    );
    let imported = import_source(SourceFormat::Bird, "bird.conf", BIRD).expect("translates");
    assert!(!imported.config_toml.contains("example-md5-secret"));
    assert_eq!(report.exit_code, 2);
}

/// Load-bearing include-boundary proof: removing the pre-context include
/// intercept changes or loses these diagnostics, including the one inside an
/// otherwise ignored block. Weakening its operator guidance also changes the
/// exact tuples.
#[test]
fn bird_includes_are_reported_from_every_parser_context() {
    const GUIDANCE: &str = "BIRD imports are deliberately single-file; flatten all referenced \
                            files into one source before importing";

    let imported = import_source(SourceFormat::Bird, "bird-includes.conf", BIRD_INCLUDES)
        .expect("translates the available skeleton");
    assert_eq!(imported.report.source_path, "bird-includes.conf");
    let skips = imported
        .report
        .skipped
        .iter()
        .map(|skip| (skip.line, skip.stanza.as_str(), skip.guidance.as_str()))
        .collect::<Vec<_>>();

    assert_eq!(
        skips,
        vec![
            (Some(1), r#"include "conf.d/*.conf""#, GUIDANCE),
            (Some(6), r#"include "peer.conf""#, GUIDANCE),
            (Some(9), r#"include "policy.conf""#, GUIDANCE),
            (Some(15), r#"include "device.conf""#, GUIDANCE),
        ]
    );
    assert_eq!(imported.report.exit_code, 2);
    assert!(imported.report.warnings.is_empty());
    assert_eq!(imported.report.local_asn, 64500);
    assert_eq!(imported.report.router_id, "192.0.2.10");
    assert_eq!(imported.report.neighbor_count, 1);
    assert!(imported.config_toml.contains("address = \"192.0.2.1\""));
    assert!(imported.config_toml.contains("remote_asn = 64496"));
    assert!(
        imported
            .config_toml
            .contains("families = [\"ipv4_unicast\"]")
    );
}

#[test]
fn frr_external_is_not_an_unresolved_or_numeric_as() {
    let source = "router bgp 64500\n bgp router-id 192.0.2.1\n\
                  bgp bestpath as-path multipath-relax\n\
                  neighbor edge peer-group\n neighbor edge remote-as external\n\
                  neighbor 192.0.2.2 peer-group edge\n neighbor 192.0.2.3 remote-as external\n\
                  neighbor 192.0.2.4 remote-as internal\n neighbor 192.0.2.5 remote-as 0\n\
                  neighbor 192.0.2.6 remote-as 1.2\n";
    let imported = import_source(SourceFormat::Frr, "source", source).unwrap();
    let doc: toml::Value = toml::from_str(&imported.config_toml).unwrap();
    assert_eq!(doc["global"]["multipath_relax"].as_bool(), Some(true));
    assert_eq!(doc["global"]["ebgp_requires_policy"].as_bool(), Some(true));
    let peers = doc["neighbors"].as_array().unwrap();
    assert_eq!(peers.len(), 4);
    assert_eq!(peers[0]["remote_asn"].as_str(), Some("external"));
    assert_eq!(peers[1]["remote_asn"].as_str(), Some("external"));
    assert_eq!(peers[2]["remote_asn"].as_integer(), Some(64500));
    assert_eq!(peers[3]["remote_asn"].as_integer(), Some(0));
    assert!(
        imported
            .report
            .warnings
            .iter()
            .any(|w| w.contains("remote AS 0"))
    );
    assert!(
        imported
            .report
            .skipped
            .iter()
            .any(|s| s.guidance.contains("ASDOT"))
    );
    let reset = format!("{source} no bgp bestpath as-path multipath-relax\n");
    let imported = import_source(SourceFormat::Frr, "source", &reset).unwrap();
    assert!(!imported.config_toml.contains("multipath_relax = true"));
}

#[test]
fn frr_report_lists_skipped_stanzas_with_lines() {
    let report = import_source(SourceFormat::Frr, "frr.conf", FRR)
        .expect("translates")
        .report;
    let skips = skip_lines(&report);
    assert!(
        skips
            .iter()
            .any(|(l, s)| *l == Some(7) && s.starts_with("ip prefix-list OUR-NETS seq 5"))
    );
    assert!(
        skips
            .iter()
            .any(|(l, s)| *l == Some(8) && s.starts_with("ip prefix-list OUR-NETS seq 10"))
    );
    assert!(
        skips
            .iter()
            .any(|(l, s)| *l == Some(10) && s.starts_with("route-map UPSTREAM-OUT"))
    );
    assert!(
        skips
            .iter()
            .any(|(l, s)| *l == Some(12) && s == "route-map UPSTREAM-OUT deny 20")
    );
    assert!(!skips.iter().any(|(l, _)| *l == Some(29)), "network");
    assert!(
        skips
            .iter()
            .any(|(l, s)| *l == Some(33) && s.contains("route-map UPSTREAM-OUT out"))
    );
    assert!(
        skips
            .iter()
            .any(|(l, s)| *l == Some(41) && s.starts_with("ip route"))
    );
    // Benign daemon boilerplate is not noise in the report.
    assert!(
        !skips
            .iter()
            .any(|(_, s)| s.contains("hostname") || s.contains("frr version"))
    );
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("192.0.2.1") && w.contains("MD5"))
    );
    let imported = import_source(SourceFormat::Frr, "frr.conf", FRR).expect("translates");
    assert!(!imported.config_toml.contains("example-md5-secret"));
    assert_eq!(report.exit_code, 2);
}

#[test]
fn gobgp_report_only_locates_unique_matches() {
    let report = import_source(SourceFormat::Gobgp, "gobgp.toml", GOBGP)
        .expect("translates")
        .report;
    let skips = skip_lines(&report);
    assert!(
        skips
            .iter()
            .any(|(l, s)| l.is_none() && s == "policy-definitions")
    );
    assert!(
        skips
            .iter()
            .any(|(l, s)| l.is_none() && s == "defined-sets")
    );
    assert!(
        skips
            .iter()
            .any(|(l, s)| l.is_none() && s == "global.apply-policy")
    );
    assert!(
        skips
            .iter()
            .any(|(l, s)| l.is_some() && s.contains("192.0.2.200") && s.contains("apply-policy"))
    );
    assert!(skips.iter().any(|(_, s)| s.contains("afi-safi l2vpn-evpn")));
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("192.0.2.1") && w.contains("MD5"))
    );
    let imported = import_source(SourceFormat::Gobgp, "gobgp.toml", GOBGP).expect("translates");
    assert!(!imported.config_toml.contains("example-md5-secret"));
    assert_eq!(report.exit_code, 2);
}

/// The two BIRD spellings that reuse block/statement punctuation inside an
/// expression. Before the scanner tracked bracket and paren depth, the
/// prefix-set ranges split one `define` into one entry per member plus a
/// trailing bare `]`, and the `;`-separated declaration lists split each
/// header into fragments and left the following `{` reported with an empty
/// stanza. Both shapes come straight from ARouteServer-generated output.
const BIRD_EXPRESSION_PUNCTUATION: &str = "\
router id 192.0.2.2;

define bogons =
[\t0.0.0.0/8{8,32},\t# RFC 1122
\t10.0.0.0/8{8,32}\t# RFC 1918
];

function prefix_len_is_valid
(int pref_len_min; int pref_len_max)
int set bogon_asns;
{
\treturn true;
}

filter channel_export_ipv4
int i;
{
\taccept;
}

include
\"peers.conf\";

protocol bgp member_alpha {
  local as 999;
  neighbor 192.0.2.11 as 64501;
}
";

#[test]
fn bird_expression_punctuation_reports_one_entry_per_construct() {
    let report = import_source(SourceFormat::Bird, "ars.conf", BIRD_EXPRESSION_PUNCTUATION)
        .expect("translates")
        .report;

    assert!(
        report.skipped.iter().all(|s| !s.stanza.trim().is_empty()),
        "no report entry may have a blank stanza: {:?}",
        skip_lines(&report)
    );
    assert_eq!(
        skip_lines(&report),
        vec![
            (Some(3), "define bogons <value omitted>".to_owned()),
            (
                Some(8),
                "function prefix_len_is_valid (int pref_len_min; int pref_len_max) int set \
                 bogon_asns"
                    .to_owned()
            ),
            (Some(15), "filter channel_export_ipv4 int i".to_owned()),
            (Some(21), "include \"peers.conf\"".to_owned()),
        ],
    );
    // A filter/function header that arrived through the statement path is
    // still a filter to hand-translate, not an unknown structural stanza.
    assert!(
        report
            .skipped
            .iter()
            .filter(|s| s.stanza.starts_with("filter") || s.stanza.starts_with("function"))
            .all(|s| s.guidance.contains(".rpol")),
    );
    // The neighbor after all of it still translates: the depth counters must
    // not have swallowed the rest of the file.
    assert_eq!(report.neighbor_count, 1);
}

// ---------------------------------------------------------------------------
// RFC 8212 fail-closed knob in the emitted config
// ---------------------------------------------------------------------------

#[test]
fn emitted_global_fails_closed_and_the_report_says_so() {
    let imported = import_source(SourceFormat::Bird, "bird.conf", BIRD).expect("translates");
    // Inside `[global]`: before the first following section header.
    let global = imported
        .config_toml
        .split("\n[global.telemetry]")
        .next()
        .expect("global section");
    assert!(
        global.contains("\nebgp_requires_policy = true\n"),
        "generated [global] must fail closed: {global}"
    );

    assert!(imported.report.ebgp_requires_policy);
    let text = imported.report.render_text();
    assert!(text.contains("ebgp_requires_policy = true"));
    assert!(
        text.contains("the source config did not ask for"),
        "the report must own the decision, not just mention the knob: {text}"
    );
    assert!(
        text.contains("restart"),
        "the report must say the knob is restart-required: {text}"
    );
}

// ---------------------------------------------------------------------------
// Exit-code ladder
// ---------------------------------------------------------------------------

const CLEAN_FRR: &str = "\
router bgp 64500
 bgp router-id 192.0.2.10
 neighbor 192.0.2.1 remote-as 64496
 neighbor 192.0.2.1 description upstream
 !
 address-family ipv4 unicast
  neighbor 192.0.2.1 activate
 exit-address-family
!
";

#[test]
fn clean_import_still_explains_open_capability_changes() {
    for (format, source) in [
        (SourceFormat::Frr, CLEAN_FRR),
        (
            SourceFormat::Bird,
            "router id 192.0.2.10;\n\
             protocol bgp p { local as 65000; neighbor 192.0.2.1 as 65000; ipv4; }",
        ),
        (
            SourceFormat::Gobgp,
            "[global.config]\nas = 65000\nrouter-id = \"192.0.2.10\"\n\
             [[neighbors]]\n[neighbors.config]\nneighbor-address = \"192.0.2.1\"\npeer-as = 65000",
        ),
    ] {
        let report = import_source(format, "source", source)
            .expect("translates")
            .report;
        assert_eq!(report.exit_code, 0);
        let text = report.render_text();
        let json = serde_json::to_value(&report).unwrap();
        for note in json["defaults"].as_array().unwrap() {
            assert!(text.contains(note.as_str().unwrap()));
        }
        for term in ["MED across", "Extended Next Hop"] {
            assert!(text.contains(term), "{text}");
        }
        if format != SourceFormat::Bird {
            assert!(text.contains("FQDN"), "{text}");
        }
        if format != SourceFormat::Gobgp {
            assert!(text.contains("helper-only GR"), "{text}");
            assert!(text.contains("llgr_stale_time"), "{text}");
        }
        if format == SourceFormat::Bird {
            assert!(text.contains("export none"), "{text}");
            assert!(!text.contains("different first AS"), "{text}");
        }
        assert_eq!(
            text.contains("receive = true in [neighbors.add_path]"),
            format == SourceFormat::Frr
        );
    }
}

#[test]
fn defaults_bird_resolves_route_server_switches_independently() {
    let source = "router id 192.0.2.10;
        template bgp base { local as 65000; rs client; ipv4 { import limit 10 action block; }; }
        template bgp child from base { interpret communities off; hold time 0; }
        protocol bgp standard from base { neighbor 192.0.2.1 as 65001; }
        protocol bgp relay from child { neighbor 192.0.2.2 as 65002; }
        protocol bgp strict from child { neighbor 192.0.2.3 as 65003; interpret communities yes; }
        protocol bgp edge from child { neighbor 192.0.2.4 as 65004; rs client no; }
        protocol bgp internal from base { neighbor 192.0.2.5 as 65000; }
        protocol bgp unknown from child { neighbor 192.0.2.6 as 65006; interpret communities VAR; }";
    let result = import_source(SourceFormat::Bird, "bird.conf", source).unwrap();
    let doc: toml::Value = toml::from_str(&result.config_toml).unwrap();
    let peers = doc["neighbors"].as_array().unwrap();
    assert_eq!(peers[0]["hold_time"].as_integer(), Some(240));
    assert_eq!(
        doc["peer_groups"]["child"]["hold_time"].as_integer(),
        Some(0)
    );
    for (i, interpret) in [(0, true), (1, false), (2, true), (5, true)] {
        assert_eq!(peers[i]["route_server_client"].as_bool(), Some(true));
        assert_eq!(peers[i]["rs_control_communities"].as_bool(), Some(false));
        assert_eq!(peers[i]["interpret_rfc1997"].as_bool(), Some(interpret));
    }
    assert!(peers[1].get("hold_time").is_none());
    assert_eq!(peers[3]["interpret_rfc1997"].as_bool(), Some(false));
    for i in [3, 4] {
        assert!(peers[i].get("route_server_client").is_none());
        assert!(peers[i].get("rs_control_communities").is_none());
    }
    let text = result.report.render_text();
    for term in [
        "NO_ADVERTISE",
        "different first AS",
        "third-party next hop",
        "one hop",
        "IGP cost",
        "Extended Message",
        "BIRD 2 block",
        "unresolved switch",
        "requires eBGP",
    ] {
        assert!(text.contains(term), "missing {term}: {text}");
    }
}

#[test]
fn bird_template_interpret_communities_off_is_omitted_on_ibgp_member() {
    let source = "router id 192.0.2.10;
        template bgp base { local as 65000; interpret communities off; }
        protocol bgp internal from base { neighbor 192.0.2.1 as 65000; }
        protocol bgp external from base { neighbor 192.0.2.2 as 65001; }";
    let result = import_source(SourceFormat::Bird, "bird.conf", source).unwrap();
    let doc: toml::Value = toml::from_str(&result.config_toml).unwrap();
    let peers = doc["neighbors"].as_array().unwrap();
    assert_eq!(peers.len(), 2);
    assert!(
        peers[0].get("interpret_rfc1997").is_none(),
        "an iBGP member ignores interpret_rfc1997 and must not carry it: {:#?}",
        peers[0]
    );
    assert_eq!(peers[1]["interpret_rfc1997"].as_bool(), Some(false));
    let text = result.report.render_text();
    assert!(
        text.contains("BIRD interpret communities off relays NO_ADVERTISE to every neighbor"),
        "the source guidance about BIRD interpret communities must stay: {text}"
    );
}

#[test]
fn bird_route_server_guide_requires_an_emitted_rs_client() {
    let source = "router id 192.0.2.10;
        template bgp base { local as 65000; rs client; rr client; }
        protocol bgp edge from base { neighbor 192.0.2.1 as 65001; rs client off; }
        protocol bgp core from base { neighbor 192.0.2.2 as 65000; }";
    let result = import_source(SourceFormat::Bird, "bird.conf", source).unwrap();
    assert!(!result.config_toml.contains("route_server_client"));
    assert!(!result.config_toml.contains("rs_control_communities"));
    assert_eq!(result.report.guide, "docs/cookbook/route-reflector.md");
    let text = result.report.render_text();
    assert!(!text.contains("origin validation communities"), "{text}");
    assert!(!text.contains("OV_VALID"), "{text}");
}

#[test]
fn defaults_frr_profile_respects_explicit_timers() {
    for (profile, hold) in [("", 180), ("traditional", 180), ("datacenter", 9)] {
        let profile_line = if profile.is_empty() {
            String::new()
        } else {
            format!("frr defaults {profile}\n")
        };
        let source = format!(
            "{profile_line}router bgp 65000\n bgp router-id 192.0.2.10\n \
             neighbor 192.0.2.1 remote-as 65001\n neighbor 192.0.2.1 maximum-prefix 10\n \
             neighbor 192.0.2.2 remote-as 65002\n neighbor 192.0.2.2 timers 0 0\n"
        );
        for (timers, expected) in [("", hold), (" timers bgp 15 45\n", 45)] {
            let result =
                import_source(SourceFormat::Frr, "frr.conf", &format!("{source}{timers}")).unwrap();
            let doc: toml::Value = toml::from_str(&result.config_toml).unwrap();
            assert_eq!(
                doc["neighbors"][0]["hold_time"].as_integer(),
                Some(expected)
            );
            assert_eq!(doc["neighbors"][1]["hold_time"].as_integer(), Some(0));
            assert_eq!(doc["global"]["ebgp_requires_policy"].as_bool(), Some(true));
            let text = result.report.render_text();
            assert_eq!(text.contains("software-version"), profile == "datacenter");
            for term in [
                "75%",
                "older path",
                "third-party next hop",
                "Add-Path receive",
            ] {
                assert!(text.contains(term), "{text}");
            }
        }
    }
}

#[test]
fn defaults_gobgp_limits_precede_policy_and_restart_inherits() {
    let source = r#"[global.config]
as = 65000
router-id = "192.0.2.10"
[[peer-groups]]
[peer-groups.config]
peer-group-name = "G"
peer-as = 65001
[peer-groups.graceful-restart.config]
enabled = true
helper-only = true
[[peer-groups.afi-safis]]
[peer-groups.afi-safis.config]
afi-safi-name = "ipv6-unicast"
[peer-groups.afi-safis.prefix-limit.config]
max-prefixes = 11
[[neighbors]]
[neighbors.config]
neighbor-address = "192.0.2.1"
peer-group = "G"
[[neighbors]]
[neighbors.config]
neighbor-address = "192.0.2.2"
peer-group = "G"
[neighbors.graceful-restart.config]
enabled = false
[[neighbors]]
[neighbors.config]
neighbor-address = "192.0.2.3"
peer-as = 65003
[neighbors.route-server.config]
route-server-client = true
[[neighbors.afi-safis]]
[neighbors.afi-safis.config]
afi-safi-name = "ipv4-unicast"
[neighbors.afi-safis.prefix-limit.config]
max-prefixes = 3
"#;
    let result = import_source(SourceFormat::Gobgp, "go.toml", source).unwrap();
    let doc: toml::Value = toml::from_str(&result.config_toml).unwrap();
    let group = &doc["peer_groups"]["G"];
    let peers = doc["neighbors"].as_array().unwrap();
    assert_eq!(
        group["max_prefixes_received_ipv6_unicast"].as_integer(),
        Some(11)
    );
    assert_eq!(
        peers[2]["max_prefixes_received_ipv4_unicast"].as_integer(),
        Some(3)
    );
    assert!(peers[2].get("max_prefixes_ipv4_unicast").is_none());
    assert_eq!(group["graceful_restart"].as_bool(), Some(true));
    assert!(peers[0].get("graceful_restart").is_none());
    for i in [1, 2] {
        assert_eq!(peers[i]["graceful_restart"].as_bool(), Some(false));
    }
    let text = result.report.render_text();
    for term in [
        "destination AS",
        "different first AS",
        "older path",
        "received paths",
        "helper mode",
        "rs_control_communities = false",
    ] {
        assert!(text.contains(term), "missing {term}: {text}");
    }
}

#[test]
fn exit_0_clean_full_translation() {
    let imported = import_source(SourceFormat::Frr, "clean.conf", CLEAN_FRR).expect("translates");
    assert!(
        imported.report.skipped.is_empty(),
        "{:?}",
        imported.report.skipped
    );
    assert_eq!(imported.report.exit_code, 0);

    let clean_bird = "router id 192.0.2.10;\n\
                      protocol bgp up { local as 64500; neighbor 192.0.2.1 as 64496; \
                      ipv4 { import all; }; }\n";
    let imported = import_source(SourceFormat::Bird, "clean.conf", clean_bird).expect("translates");
    assert!(
        imported.report.skipped.is_empty(),
        "{:?}",
        imported.report.skipped
    );
    assert_eq!(imported.report.exit_code, 0);

    let clean_gobgp = "[global.config]\nas = 64500\nrouter-id = \"192.0.2.10\"\n\
                       [[neighbors]]\n[neighbors.config]\n\
                       neighbor-address = \"192.0.2.1\"\npeer-as = 64496\n";
    let imported =
        import_source(SourceFormat::Gobgp, "clean.toml", clean_gobgp).expect("translates");
    assert!(
        imported.report.skipped.is_empty(),
        "{:?}",
        imported.report.skipped
    );
    assert_eq!(imported.report.exit_code, 0);
}

#[test]
fn exit_1_parse_and_format_errors() {
    let err = import_source(SourceFormat::Gobgp, "x.toml", "not = [valid").unwrap_err();
    assert!(matches!(err, ImportError::Parse(_)));
    assert_eq!(err.exit_code(), 1);

    // A parse error must not echo the source line: it may be a password.
    let err = import_source(
        SourceFormat::Gobgp,
        "x.toml",
        "[[neighbors]]\n[neighbors.config]\nauth-password = \"s3cr3t-import\n",
    )
    .unwrap_err();
    let text = err.to_string();
    assert!(!text.contains("s3cr3t-import"), "{text}");
    assert!(text.contains("source parse error: line 3: "), "{text}");

    let err = detect_format("mystery.conf", "hello world\n").unwrap_err();
    assert!(matches!(err, ImportError::Format(_)));
    assert_eq!(err.exit_code(), 1);
}

#[test]
fn exit_2_translated_with_skips() {
    for (format, path, contents) in [
        (SourceFormat::Bird, "bird.conf", BIRD),
        (SourceFormat::Frr, "frr.conf", FRR),
        (SourceFormat::Gobgp, "gobgp.toml", GOBGP),
    ] {
        let imported = import_source(format, path, contents).expect("translates");
        assert!(!imported.report.skipped.is_empty());
        assert_eq!(imported.report.exit_code, 2, "{path}");
    }
}

/// Load-bearing exit-contract proof: a placeholder-bearing translation must
/// require review even when no stanza was skipped. Reverting `Report::exit_code`
/// to inspect only `skipped` makes this return zero.
#[test]
fn exit_2_translated_with_warning_only() {
    let source = "router bgp 64500\n neighbor 192.0.2.1 remote-as 64496\n!\n";
    let imported = import_source(SourceFormat::Frr, "warning.conf", source).expect("translates");
    assert!(imported.report.skipped.is_empty());
    assert!(!imported.report.warnings.is_empty());
    assert_eq!(imported.report.exit_code, 2);
}

#[test]
fn refusals_explain_unsupported_instances_without_echoing_source_values() {
    for (format, source, expected) in [
        (SourceFormat::Frr, "router bgp 1.10\n", "ASDOT"),
        (
            SourceFormat::Frr,
            "router bgp 64500\nrouter bgp 64500 vrf blue\n neighbor 192.0.2.1 password hidden-value\n",
            "line 2: BGP instance of a VRF",
        ),
        (
            SourceFormat::Gobgp,
            "[bgp.global.config]\nas = 64500\nsecret = 'hidden-value'\n",
            "[bgp.*] wrapper",
        ),
    ] {
        let error = import_source(format, "source", source).unwrap_err();
        assert_eq!(error.exit_code(), 3);
        let message = error.to_string();
        assert!(message.contains(expected), "{message}");
        assert!(!message.contains("hidden-value"));
    }
}

#[test]
fn frr_adjacent_top_level_policy_and_router_origination_are_reported() {
    let source = "router bgp 64500\n neighbor 192.0.2.1 remote-as 64501\n network 192.0.2.0/24 route-map IN\n\
                  route-map OUT deny 10\n match ip address prefix-list BLOCK\n\
                  ip prefix-list BLOCK permit 192.0.2.0/24\n";
    let report = import_source(SourceFormat::Frr, "source", source)
        .unwrap()
        .report;
    assert!(
        report
            .skipped
            .iter()
            .any(|s| s.line == Some(3) && s.guidance.contains("[[networks]]"))
    );
    assert!(
        report
            .skipped
            .iter()
            .any(|s| s.line == Some(6) && s.stanza.starts_with("ip prefix-list"))
    );
    assert!(!report.skipped.iter().any(|s| s.line == Some(5)));
}

#[test]
fn frr_network_becomes_a_networks_entry() {
    let source = |check: &str| {
        format!(
            "router bgp 64500\n bgp router-id 192.0.2.10\n{check} \
             neighbor 192.0.2.1 remote-as 64500\n network 198.51.100.7/24\n \
             address-family ipv4 unicast\n  network 203.0.113.0/24\n  \
             network 198.51.100.0/24\n exit-address-family\n \
             address-family ipv6 unicast\n  network 2001:db8:1::1/48\n exit-address-family\n"
        )
    };
    // FRR's default ties the announcement to its routing table.
    let imported = import_source(SourceFormat::Frr, "source", &source("")).unwrap();
    let doc: toml::Value = toml::from_str(&imported.config_toml).unwrap();
    let own = doc["networks"].as_array().unwrap();
    assert_eq!(own.len(), 1);
    assert_eq!(
        own[0]["prefixes"],
        toml::Value::from(vec!["198.51.100.0/24", "203.0.113.0/24", "2001:db8:1::/48"])
    );
    assert!(imported.report.skipped.is_empty(), "{:?}", imported.report);
    assert_eq!(imported.report.warnings.len(), 1);
    assert!(imported.report.warnings[0].contains("always announces"));

    let unchecked = source(" no bgp network import-check\n");
    let report = import_source(SourceFormat::Frr, "source", &unchecked)
        .unwrap()
        .report;
    assert_eq!(report.exit_code, 0, "{report:?}");

    // The daemon refuses a longer list. The importer says so and keeps it all.
    for (count, warned) in [(4096, false), (4097, true)] {
        let networks: String = (0..count)
            .map(|index| format!(" network 10.{}.{}.0/24\n", index / 256, index % 256))
            .collect();
        let source = format!(
            "router bgp 64500\n bgp router-id 192.0.2.10\n no bgp network import-check\n \
             neighbor 192.0.2.1 remote-as 64500\n{networks}"
        );
        let imported = import_source(SourceFormat::Frr, "source", &source).unwrap();
        let doc: toml::Value = toml::from_str(&imported.config_toml).unwrap();
        let kept = doc["networks"][0]["prefixes"].as_array().unwrap().len();
        assert_eq!(kept, count);
        let warnings = &imported.report.warnings;
        assert_eq!(warnings.len(), usize::from(warned), "{warnings:?}");
        assert!(warnings.iter().all(|text| text.contains("at most 4096")));
    }

    for line in [
        "network 198.51.100.0/24 route-map TAG",
        "network 198.51.100.0/24 label-index 7",
        "network 2001:db8::/32",
        "network 198.51.100.0/33",
        "network 10.0.0.0",
    ] {
        let source = format!("router bgp 64500\n neighbor 192.0.2.1 remote-as 64501\n {line}\n");
        let imported = import_source(SourceFormat::Frr, "source", &source).unwrap();
        assert!(!imported.config_toml.contains("[[networks]]"), "{line}");
        assert_eq!(imported.report.skipped.len(), 1, "{line}");
        assert_eq!(imported.report.skipped[0].stanza, line);
    }
}

#[test]
fn exit_3_refused_when_nothing_translatable() {
    // Valid FRR shape, but no BGP instance at all.
    let err = import_source(SourceFormat::Frr, "x.conf", "hostname r1\nlog syslog\n").unwrap_err();
    assert!(matches!(err, ImportError::Empty(_)), "{err:?}");
    assert_eq!(err.exit_code(), 3);

    // A BGP instance with no translatable neighbors.
    let err = import_source(
        SourceFormat::Frr,
        "x.conf",
        "router bgp 64500\n bgp router-id 192.0.2.1\n",
    )
    .unwrap_err();
    assert!(matches!(err, ImportError::Empty(_)), "{err:?}");
    assert_eq!(err.exit_code(), 3);
}

// ---------------------------------------------------------------------------
// Structural details worth pinning
// ---------------------------------------------------------------------------

#[test]
fn format_detection() {
    assert!(matches!(
        detect_format("a.conf", BIRD),
        Ok(SourceFormat::Bird)
    ));
    assert!(matches!(
        detect_format("a.conf", FRR),
        Ok(SourceFormat::Frr)
    ));
    assert!(matches!(
        detect_format("a.toml", GOBGP),
        Ok(SourceFormat::Gobgp)
    ));
    // Extension wins for TOML even without [global.config] on top.
    assert!(matches!(
        detect_format("b.toml", "x = 1\n"),
        Ok(SourceFormat::Gobgp)
    ));
    // Only the lowercase suffix overrides recognizable configuration content.
    assert!(matches!(
        detect_format("a.toml", FRR),
        Ok(SourceFormat::Gobgp)
    ));
    assert!(matches!(
        detect_format("a.TOML", FRR),
        Ok(SourceFormat::Frr)
    ));
}

#[test]
fn group_remote_as_resolves_onto_members() {
    // FRR: remote-as on the peer-group only.
    let imported = import_source(SourceFormat::Frr, "frr.conf", FRR).expect("translates");
    assert!(
        imported
            .config_toml
            .contains("address = \"192.0.2.1\"\nremote_asn = 64496")
    );
    // GoBGP: peer-as on the peer-group only.
    let imported = import_source(SourceFormat::Gobgp, "gobgp.toml", GOBGP).expect("translates");
    assert!(
        imported
            .config_toml
            .contains("address = \"192.0.2.200\"\nremote_asn = 64499")
    );
}

/// Load-bearing FRR-default proof: removing the additive default-IPv4
/// post-pass leaves this explicitly IPv6-activated peer with IPv6 only,
/// contrary to FRR's default AF semantics.
#[test]
fn frr_default_ipv4_is_additive_to_explicit_ipv6() {
    let source = "\
router bgp 64500
 bgp router-id 192.0.2.10
 neighbor 192.0.2.1 remote-as 64496
 address-family ipv6 unicast
  neighbor 192.0.2.1 activate
 exit-address-family
!
";
    let imported = import_source(SourceFormat::Frr, "dual.conf", source).expect("translates");
    assert!(
        imported
            .config_toml
            .contains("families = [\"ipv6_unicast\", \"ipv4_unicast\"]"),
        "{}",
        imported.config_toml
    );
}

/// Load-bearing instance-boundary proof: accepting suffix tokens on the first
/// `router bgp` line imports a VRF as rustbgpd's global instance and causes the
/// real global instance below it to be discarded.
#[test]
fn frr_vrf_instance_is_not_imported_as_global() {
    let source = "\
router bgp 65100 vrf BLUE
 bgp router-id 198.51.100.1
 neighbor 198.51.100.2 remote-as 65101
!
router bgp 64500
 bgp router-id 192.0.2.10
 neighbor 192.0.2.1 remote-as 64496
!
";
    let imported = import_source(SourceFormat::Frr, "vrf.conf", source).expect("translates");
    assert_eq!(imported.report.local_asn, 64500);
    assert_eq!(imported.report.neighbor_count, 1);
    assert!(imported.config_toml.contains("address = \"192.0.2.1\""));
    assert!(!imported.config_toml.contains("198.51.100.2"));
    assert!(imported.report.skipped.iter().any(|skip| {
        skip.stanza == "router bgp 65100 vrf BLUE"
            && skip
                .guidance
                .contains("set vrf on each [[neighbors]] entry")
    }));
}

/// Load-bearing numeric-boundary proof: Rust's float-to-integer cast saturates,
/// so removing the explicit upper bound silently turns this invalid GoBGP AS
/// into 4294967295 instead of refusing the source.
#[test]
fn gobgp_rejects_out_of_range_float_asn() {
    let source = "\
[global.config]
as = 1e100
router-id = \"192.0.2.10\"
[[neighbors]]
[neighbors.config]
neighbor-address = \"192.0.2.1\"
peer-as = 64496
";
    let error = import_source(SourceFormat::Gobgp, "overflow.toml", source).unwrap_err();
    assert!(matches!(error, ImportError::Empty(_)), "{error:?}");
}

// ---------------------------------------------------------------------------
// Fail-closed on fields the daemon's `--check` rejects: a config the
// daemon refuses wholesale must never leave the importer with exit 0.
// ---------------------------------------------------------------------------

#[test]
fn unspecified_neighbor_address_warns() {
    for address in ["0.0.0.0", "::"] {
        let source = format!(
            "[global.config]\nas = 64500\nrouter-id = \"192.0.2.10\"\n[[neighbors]]\n\
             [neighbors.config]\nneighbor-address = \"{address}\"\npeer-as = 64496\n"
        );
        let imported =
            import_source(SourceFormat::Gobgp, "peer.toml", &source).expect("translates");
        assert_eq!(imported.report.exit_code, 2, "{address}");
        assert!(
            imported
                .report
                .warnings
                .iter()
                .any(|warning| { warning.contains(address) && warning.contains("--check") })
        );
    }
}

#[test]
fn unparseable_router_id_warns_in_every_frontend() {
    for (format, path, source, bad) in [
        (
            SourceFormat::Frr,
            "frr-badrid.conf",
            "router bgp 64500\n bgp router-id 2001:db8::1\n neighbor 192.0.2.1 remote-as 64496\n!\n",
            "2001:db8::1",
        ),
        (
            SourceFormat::Bird,
            "bird-badrid.conf",
            "router id fe80::1;\nprotocol bgp up { local as 64500; \
             neighbor 192.0.2.1 as 64496; }\n",
            "fe80::1",
        ),
        (
            SourceFormat::Gobgp,
            "gobgp-badrid.toml",
            "[global.config]\nas = 64500\nrouter-id = \"not-an-ip\"\n[[neighbors]]\n\
             [neighbors.config]\nneighbor-address = \"192.0.2.1\"\npeer-as = 64496\n",
            "not-an-ip",
        ),
        // The daemon also refuses the unspecified address.
        (
            SourceFormat::Frr,
            "frr-zerorid.conf",
            "router bgp 64500\n bgp router-id 0.0.0.0\n neighbor 192.0.2.1 remote-as 64496\n!\n",
            "0.0.0.0",
        ),
    ] {
        let imported = import_source(format, path, source).expect("translates");
        assert_eq!(imported.report.exit_code, 2, "{path}");
        assert!(
            imported
                .report
                .warnings
                .iter()
                .any(|w| w.contains("router-id") && w.contains(bad) && w.contains("--check")),
            "{path}: {:?}",
            imported.report.warnings
        );
    }
}

#[test]
fn dangling_peer_group_reference_warns_in_every_frontend() {
    for (format, path, source, group) in [
        (
            SourceFormat::Frr,
            "frr-dangling.conf",
            "router bgp 64500\n bgp router-id 192.0.2.10\n \
             neighbor 192.0.2.1 remote-as 64496\n \
             neighbor 192.0.2.1 peer-group CORE\n!\n",
            "CORE",
        ),
        (
            SourceFormat::Bird,
            "bird-dangling.conf",
            "router id 192.0.2.10;\nprotocol bgp up from missing_tmpl { local as 64500; \
             neighbor 192.0.2.1 as 64496; }\n",
            "missing_tmpl",
        ),
        (
            SourceFormat::Gobgp,
            "gobgp-dangling.toml",
            "[global.config]\nas = 64500\nrouter-id = \"192.0.2.10\"\n[[neighbors]]\n\
             [neighbors.config]\nneighbor-address = \"192.0.2.1\"\npeer-as = 64496\n\
             peer-group = \"CORE\"\n",
            "CORE",
        ),
    ] {
        let imported = import_source(format, path, source).expect("translates");
        assert_eq!(imported.report.exit_code, 2, "{path}");
        assert!(
            imported
                .report
                .warnings
                .iter()
                .any(|w| w.contains("192.0.2.1") && w.contains(group) && w.contains("--check")),
            "{path}: {:?}",
            imported.report.warnings
        );
    }
}

// ---------------------------------------------------------------------------
// Out-of-range numerics are reported, never silently dropped
// ---------------------------------------------------------------------------

#[test]
fn gobgp_out_of_range_hold_time_warns_and_is_not_emitted() {
    let source = "[global.config]\nas = 64500\nrouter-id = \"192.0.2.10\"\n[[neighbors]]\n\
                  [neighbors.config]\nneighbor-address = \"192.0.2.1\"\npeer-as = 64496\n\
                  [neighbors.timers.config]\nhold-time = 70000\n";
    let imported = import_source(SourceFormat::Gobgp, "hold.toml", source).expect("translates");
    assert!(!imported.config_toml.contains("hold_time"));
    assert_eq!(imported.report.exit_code, 2);
    assert!(
        imported
            .report
            .warnings
            .iter()
            .any(|w| w.contains("hold-time") && w.contains("70000")),
        "{:?}",
        imported.report.warnings
    );
}

#[test]
fn gobgp_out_of_range_peer_as_warns_alongside_the_skip() {
    let source = "[global.config]\nas = 64500\nrouter-id = \"192.0.2.10\"\n[[neighbors]]\n\
                  [neighbors.config]\nneighbor-address = \"192.0.2.1\"\npeer-as = 64496\n\
                  [[neighbors]]\n[neighbors.config]\n\
                  neighbor-address = \"192.0.2.2\"\npeer-as = 4294967296\n";
    let imported = import_source(SourceFormat::Gobgp, "peeras.toml", source).expect("translates");
    assert_eq!(imported.report.exit_code, 2);
    assert!(
        imported
            .report
            .warnings
            .iter()
            .any(|w| w.contains("peer-as") && w.contains("4294967296")),
        "{:?}",
        imported.report.warnings
    );
    // The undeterminable neighbor still lands on the skip ladder.
    assert!(
        imported
            .report
            .skipped
            .iter()
            .any(|s| s.stanza.contains("192.0.2.2"))
    );
}

#[test]
fn gobgp_out_of_range_local_as_is_named_in_the_refusal() {
    let source = "[global.config]\nas = 4294967296\nrouter-id = \"192.0.2.10\"\n[[neighbors]]\n\
                  [neighbors.config]\nneighbor-address = \"192.0.2.1\"\npeer-as = 64496\n";
    let error = import_source(SourceFormat::Gobgp, "localas.toml", source).unwrap_err();
    assert!(matches!(error, ImportError::Empty(_)), "{error:?}");
    let rendered = error.to_string();
    assert!(
        rendered.contains("global.config.as") && rendered.contains("4294967296"),
        "the refusal must name the dropped field and value: {rendered}"
    );
}

#[test]
fn gobgp_out_of_range_max_prefixes_warns() {
    let source = "[global.config]\nas = 64500\nrouter-id = \"192.0.2.10\"\n[[neighbors]]\n\
                  [neighbors.config]\nneighbor-address = \"192.0.2.1\"\npeer-as = 64496\n\
                  [[neighbors.afi-safis]]\n[neighbors.afi-safis.config]\n\
                  afi-safi-name = \"ipv4-unicast\"\n\
                  [neighbors.afi-safis.prefix-limit.config]\nmax-prefixes = -5\n";
    let imported = import_source(SourceFormat::Gobgp, "maxpfx.toml", source).expect("translates");
    assert!(!imported.config_toml.contains("max_prefixes"));
    assert_eq!(imported.report.exit_code, 2);
    assert!(
        imported
            .report
            .warnings
            .iter()
            .any(|w| w.contains("max-prefixes") && w.contains("-5")),
        "{:?}",
        imported.report.warnings
    );
}

#[test]
fn frr_unparseable_keepalive_warns_instead_of_skipping_the_ratio_check() {
    let source = "router bgp 64500\n bgp router-id 192.0.2.10\n \
                  neighbor 192.0.2.1 remote-as 64496\n \
                  neighbor 192.0.2.1 timers garbage 180\n!\n";
    let imported = import_source(SourceFormat::Frr, "keepalive.conf", source).expect("translates");
    assert_eq!(imported.report.exit_code, 2);
    assert!(
        imported
            .report
            .warnings
            .iter()
            .any(|w| w.contains("keepalive") && w.contains("garbage")),
        "{:?}",
        imported.report.warnings
    );
}

/// BIRD numeric parse failures already land on the skip ladder; pin it.
#[test]
fn bird_out_of_range_hold_time_lands_on_the_skip_ladder() {
    let source = "router id 192.0.2.10;\nprotocol bgp up { local as 64500; \
                  neighbor 192.0.2.1 as 64496; hold time 70000; }\n";
    let imported = import_source(SourceFormat::Bird, "hold.conf", source).expect("translates");
    assert_eq!(imported.report.exit_code, 2);
    assert!(
        imported
            .report
            .skipped
            .iter()
            .any(|s| s.stanza.contains("hold time 70000")),
        "{:?}",
        imported.report.skipped
    );
    assert!(imported.config_toml.contains("hold_time = 240"));
}

#[test]
fn keepalive_mismatch_is_warned_never_guessed() {
    for (format, path, contents, needle) in [
        (SourceFormat::Bird, "bird.conf", BIRD, "upstream2"),
        (SourceFormat::Frr, "frr.conf", FRR, "2001:db8::1"),
        (SourceFormat::Gobgp, "gobgp.toml", GOBGP, "2001:db8::1"),
    ] {
        let report = import_source(format, path, contents)
            .expect("translates")
            .report;
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.contains(needle) && w.contains("hold_time/3")),
            "{path}: {:?}",
            report.warnings
        );
    }
}

// ---------------------------------------------------------------------------
// Malformed BIRD sources: the scanner has no error recovery, so every
// unbalanced or truncated construct must end as a refusal or a report
// entry — never a panic, never a half-built session
// ---------------------------------------------------------------------------

/// A `protocol bgp` body is only finalized at its matching `}`, so anything
/// that eats the close brace drops the session instead of emitting it half
/// translated. Exit 3 with nothing written is the contract for all of it.
#[test]
fn bird_malformed_sources_refuse_instead_of_emitting_partial_sessions() {
    for (case, source) in [
        (
            "missing closing brace",
            "router id 192.0.2.10;\nprotocol bgp up {\n local as 64500;\n \
             neighbor 192.0.2.1 as 64496;\n",
        ),
        (
            "unterminated string",
            "router id 192.0.2.10;\nprotocol bgp up {\n local as 64500;\n \
             neighbor 192.0.2.1 as 64496;\n description \"never closed;\n}\n",
        ),
        (
            // A second `"` inside an already-quoted value re-opens the string,
            // so the rest of the file is swallowed as text.
            "unbalanced quotes",
            "protocol bgp up { local as 64500; neighbor 192.0.2.1 as 64496; \
             description \"a\"b\"; }\n",
        ),
        (
            "nested protocol blocks, none terminated",
            "protocol bgp a {\n local as 64500;\n neighbor 192.0.2.1 as 64496;\n ipv4 {\n \
             import all;\n protocol bgp b {\n neighbor 192.0.2.2 as 64497;\n",
        ),
        (
            "empty peer definition",
            "router id 192.0.2.10;\nprotocol bgp {\n}\n",
        ),
        (
            "peer definition with no neighbor statement",
            "router id 192.0.2.10;\nprotocol bgp lonely {\n local as 64500;\n}\n",
        ),
        (
            "neighbor without a remote AS",
            "protocol bgp up { local as 64500; neighbor 192.0.2.1; }\n",
        ),
        (
            "truncated mid-token",
            "router id 192.0.2.10;\nprotocol bgp up {\n local as 64500;\n \
             neighbor 192.0.2.1 as 64",
        ),
        (
            // The stray close pops the peer frame early; the neighbor then
            // lands at top level, where it is reported rather than attached.
            "stray closing brace inside a peer body",
            "protocol bgp up {\n local as 64500;\n }\n neighbor 192.0.2.1 as 64496;\n}\n",
        ),
        (
            "unterminated block comment",
            "/* router id 192.0.2.10;\nprotocol bgp up { local as 64500; \
             neighbor 192.0.2.1 as 64496; }\n",
        ),
        (
            // `;` inside a parameter list separates declarations, so the peer
            // header is absorbed into the unterminated `function` header.
            "unterminated parameter list",
            "function f (int a;\nprotocol bgp up { local as 64500; \
             neighbor 192.0.2.1 as 64496; }\n",
        ),
    ] {
        let error = import_source(SourceFormat::Bird, "malformed.conf", source)
            .err()
            .unwrap_or_else(|| panic!("{case}: expected a refusal, got a translation"));
        assert!(matches!(error, ImportError::Empty(_)), "{case}: {error:?}");
        assert_eq!(error.exit_code(), 3, "{case}");
        assert!(error.to_string().contains("nothing written"), "{case}");
    }
}

/// The other half: unbalanced punctuation BIRD itself would reject must stop at
/// the scanner's next reset token instead of swallowing the rest of the file.
/// The two depth counters clear at different tokens — a bracket run at the next
/// `;`, a paren run at the next `{`/`}` — so each bound is pinned separately,
/// together with the recovery after it.
#[test]
fn bird_stray_punctuation_recovers_at_the_next_reset_token() {
    // Closes with no opener pop an empty frame stack; the file still translates.
    let source = "}\nrouter id 192.0.2.10;\n\
                  protocol bgp up { local as 64500; neighbor 192.0.2.1 as 64496; \
                  ipv4 { import all; }; }\n};\n};\n";
    let imported =
        import_source(SourceFormat::Bird, "stray-close.conf", source).expect("translates");
    assert_eq!(imported.report.neighbor_count, 1);
    assert_eq!(imported.report.exit_code, 0);

    // An unterminated set literal keeps `{`/`}` literal until the next `;`.
    let source = "define bogons = [ 1.0.0.0/8{8,32};\n\
                  protocol bgp up { local as 64500; neighbor 192.0.2.1 as 64496; }\n";
    let imported =
        import_source(SourceFormat::Bird, "open-bracket.conf", source).expect("translates");
    assert_eq!(imported.report.neighbor_count, 1);
    assert!(
        imported
            .report
            .skipped
            .iter()
            .any(|s| s.stanza.starts_with("define bogons")),
        "{:?}",
        skip_lines(&imported.report)
    );

    // With no `;` before it, the same run absorbs the following peer's header
    // and body text up to the first `;` inside it — that terminator is the
    // reset, and the peer after it translates.
    let source = "define bogons = [ 1.0.0.0/8\n\
                  protocol bgp lost { local as 64500; neighbor 192.0.2.1 as 64496; }\n\
                  protocol bgp kept { local as 64500; neighbor 192.0.2.2 as 64497; }\n";
    let imported =
        import_source(SourceFormat::Bird, "open-bracket-run.conf", source).expect("translates");
    assert_eq!(imported.report.neighbor_count, 1);
    assert!(imported.config_toml.contains("address = \"192.0.2.2\""));

    // A paren run ignores `;` entirely: it absorbs whole statements — across
    // lines, and with them the next block's header — until the `{` that resets
    // it. That block is framed and ignored; the peer after it translates.
    let source = "function f (int a;\nrouter id 192.0.2.10;\nlog syslog all;\n\
                  protocol bgp lost { local as 64500; neighbor 192.0.2.1 as 64496; }\n\
                  protocol bgp kept { local as 64500; neighbor 192.0.2.2 as 64497; }\n";
    let imported =
        import_source(SourceFormat::Bird, "open-paren-run.conf", source).expect("translates");
    assert_eq!(imported.report.neighbor_count, 1);
    assert!(imported.config_toml.contains("address = \"192.0.2.2\""));
    assert_eq!(
        skip_lines(&imported.report),
        vec![(
            Some(1),
            "function f (int a; router id 192.0.2.10; log syslog all; protocol bgp lost".to_owned()
        )],
        "the absorbed run must be one report entry, ending at the resetting brace"
    );

    // Braces and semicolons inside a quoted value are text, not structure.
    let source = "protocol bgp up { local as 64500; neighbor 192.0.2.1 as 64496; \
                  description \"}; protocol bgp x {\"; }\n";
    let imported =
        import_source(SourceFormat::Bird, "string-braces.conf", source).expect("translates");
    assert_eq!(imported.report.neighbor_count, 1);
    assert!(
        imported
            .config_toml
            .contains("description = \"}; protocol bgp x {\"")
    );
}

/// Every prefix of both golden fixtures — files cut mid-token, mid-string,
/// mid-comment, mid-block. Each must return, and whatever it does emit must be
/// complete: `finish` resolves each emitted neighbor's remote AS through an
/// `expect`, so a half-built session reaching the emitter would abort here.
#[test]
fn bird_truncation_at_every_boundary_emits_a_complete_config_or_refuses() {
    for (name, full) in [("bird.conf", BIRD), ("bird3.conf", BIRD3)] {
        for (cut, _) in full.char_indices() {
            let Ok(imported) = import_source(SourceFormat::Bird, name, &full[..cut]) else {
                continue;
            };
            let neighbors = imported.report.neighbor_count;
            assert_eq!(
                imported.config_toml.matches("\n[[neighbors]]\n").count(),
                neighbors,
                "{name} cut at {cut}"
            );
            assert_eq!(
                imported.config_toml.matches("\nremote_asn = ").count(),
                neighbors,
                "{name} cut at {cut}: every emitted neighbor needs a remote AS"
            );
        }
    }
}

/// Block depth lives on the heap, not the call stack: a pathologically nested
/// file — closed or not — must not recurse, and must not lose the peer it
/// already parsed.
#[test]
fn bird_deeply_nested_blocks_do_not_recurse() {
    const PEER: &str = "protocol bgp up { local as 64500; neighbor 192.0.2.1 as 64496; }\n";
    for source in [
        format!("{PEER}{}{}", "x {".repeat(10_000), "}".repeat(10_000)),
        format!("{PEER}{}", "x {".repeat(10_000)),
    ] {
        let imported =
            import_source(SourceFormat::Bird, "nested.conf", &source).expect("translates");
        assert_eq!(imported.report.neighbor_count, 1);
    }
}

/// The importer's only raw byte index (`text["description".len()..]`) runs on
/// statement text, so an argument-less `description;` slices at the very end of
/// the string. It translates the session (with an empty description); the point
/// is that the index is in bounds.
#[test]
fn bird_argument_less_description_indexes_in_bounds() {
    let source = "protocol bgp up { local as 64500; neighbor 192.0.2.1 as 64496; description; }\n";
    let imported = import_source(SourceFormat::Bird, "desc.conf", source).expect("translates");
    assert_eq!(imported.report.neighbor_count, 1);
}

// ---------------------------------------------------------------------------
// run_import (the CLI surface): I/O paths of the ladder
// ---------------------------------------------------------------------------

#[test]
fn run_import_missing_file_is_exit_1() {
    assert_eq!(run_import("/nonexistent/x.conf", None, None, false), 1);
}

#[test]
fn run_import_json_requires_out() {
    assert_eq!(run_import("/nonexistent/x.conf", None, None, true), 1);
}

/// Direct-exit import failures carry the CLI's standard `Error:` prefix.
#[test]
fn run_import_errors_use_the_standard_prefix() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = |name: &str| dir.path().join(name).to_str().expect("utf8").to_owned();
    let (missing, unknown, frr, unwritable) = (
        path("missing.conf"),
        path("unknown.conf"),
        path("frr.conf"),
        path("absent-dir/config.toml"),
    );
    std::fs::write(&unknown, "hello world\n").expect("write source");
    std::fs::write(&frr, FRR).expect("write source");
    for (args, prefix) in [
        (
            vec!["--json", "config", "import", &missing],
            "Error: --json prints the import report",
        ),
        (vec!["config", "import", &missing], "Error: cannot read "),
        (
            vec!["config", "import", &unknown],
            "Error: cannot determine source format",
        ),
        (
            vec!["config", "import", &frr, "--out", &unwritable],
            "Error: cannot write ",
        ),
    ] {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_rbgp"))
            .args(&args)
            .output()
            .expect("run rbgp");
        assert_eq!(output.status.code(), Some(1), "{args:?}: {output:?}");
        assert!(output.stdout.is_empty(), "{args:?}: {output:?}");
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(stderr.starts_with(prefix), "{args:?}: {stderr}");
    }
}

#[test]
fn run_import_writes_config_and_exits_2_on_skips() {
    let dir = tempfile::tempdir().expect("tempdir");
    let source = dir.path().join("frr.conf");
    std::fs::write(&source, FRR).expect("write source");
    let out = dir.path().join("config.toml");
    let code = run_import(
        source.to_str().expect("utf8"),
        None,
        Some(out.to_str().expect("utf8")),
        false,
    );
    assert_eq!(code, 2);
    let written = std::fs::read_to_string(&out).expect("config written");
    assert_eq!(written, include_str!("fixtures/import/expected-frr.toml"));
}

// ---------------------------------------------------------------------------
// Administrative down: source admin state maps to `admin_down`
// ---------------------------------------------------------------------------

#[test]
fn bird_disabled_maps_to_admin_down() {
    let source = "router id 192.0.2.10;\n\
                  template bgp parked { local as 64500; disabled; }\n\
                  protocol bgp quarantined from parked { neighbor 192.0.2.1 as 64496; }\n\
                  protocol bgp back from parked { neighbor 192.0.2.2 as 64497; disabled no; }\n\
                  protocol bgp live { local as 64500; neighbor 192.0.2.3 as 64498; \
                  disabled off; }\n\
                  protocol bgp down { local as 64500; neighbor 192.0.2.4 as 64499; \
                  disabled yes; }\n";
    let imported = import_source(SourceFormat::Bird, "disabled.conf", source).expect("translates");
    let toml = &imported.config_toml;
    assert!(
        toml.contains("[peer_groups.\"parked\"]\nadmin_down = true\n"),
        "{toml}"
    );
    assert!(
        toml.contains("address = \"192.0.2.2\"\nremote_asn = 64497\npeer_group = \"parked\"\nadmin_down = false\n"),
        "{toml}"
    );
    assert!(
        toml.contains("address = \"192.0.2.3\"\nremote_asn = 64498\nadmin_down = false\n"),
        "{toml}"
    );
    assert!(
        toml.contains("address = \"192.0.2.4\"\nremote_asn = 64499\nadmin_down = true\n"),
        "{toml}"
    );
    assert!(
        imported
            .report
            .skipped
            .iter()
            .all(|skip| !skip.stanza.contains("disabled")),
        "{:?}",
        imported.report.skipped
    );
}

#[test]
fn frr_neighbor_shutdown_maps_to_admin_down_with_message() {
    let source = "router bgp 64500\n \
                  bgp router-id 192.0.2.10\n \
                  neighbor PARKED peer-group\n \
                  neighbor PARKED remote-as 64496\n \
                  neighbor PARKED shutdown\n \
                  neighbor 192.0.2.1 peer-group PARKED\n \
                  neighbor 192.0.2.2 remote-as 64497\n \
                  neighbor 192.0.2.2 shutdown message abuse report 4711\n \
                  neighbor 192.0.2.3 remote-as 64498\n \
                  neighbor 192.0.2.3 shutdown rtt 100\n\
                  !\n";
    let imported =
        import_source(SourceFormat::Frr, "frr-shutdown.conf", source).expect("translates");
    let toml = &imported.config_toml;
    assert!(
        toml.contains("[peer_groups.\"PARKED\"]\nadmin_down = true\n"),
        "{toml}"
    );
    assert!(
        toml.contains(
            "address = \"192.0.2.2\"\nremote_asn = 64497\nadmin_down = true\n\
             admin_down_reason = \"abuse report 4711\"\n"
        ),
        "{toml}"
    );
    assert!(
        !toml.contains("address = \"192.0.2.3\"\nremote_asn = 64498\nadmin_down"),
        "an RTT-conditional shutdown is not an admin state: {toml}"
    );
    let skips = skip_lines(&imported.report);
    assert_eq!(
        skips,
        vec![(Some(10), "neighbor 192.0.2.3 shutdown rtt 100".to_owned())],
        "only the conditional form is reported"
    );
}

#[test]
fn frr_overlong_shutdown_message_is_emitted_with_a_warning() {
    let message = "x".repeat(129);
    let source = format!(
        "router bgp 64500\n bgp router-id 192.0.2.10\n neighbor 192.0.2.2 remote-as 64497\n \
         neighbor 192.0.2.2 shutdown message {message}\n!\n"
    );
    let imported = import_source(SourceFormat::Frr, "frr.conf", &source).expect("translates");
    assert!(imported.config_toml.contains(&message));
    assert!(
        imported
            .report
            .warnings
            .iter()
            .any(|warning| warning.contains("192.0.2.2") && warning.contains("admin_down_reason")),
        "{:?}",
        imported.report.warnings
    );
    assert_eq!(imported.report.exit_code, 2);
}

#[test]
fn gobgp_admin_down_maps_to_admin_down() {
    let source = r#"
[global.config]
as = 64500
router-id = "192.0.2.10"

[[neighbors]]
[neighbors.config]
neighbor-address = "192.0.2.1"
peer-as = 64496
admin-down = true

[[neighbors]]
[neighbors.config]
neighbor-address = "192.0.2.2"
peer-as = 64497
admin-down = false

[[neighbors]]
[neighbors.config]
neighbor-address = "192.0.2.3"
peer-as = 64498
admin-down = "yes"
"#;
    let imported = import_source(SourceFormat::Gobgp, "gobgp.toml", source).expect("translates");
    let toml = &imported.config_toml;
    assert!(
        toml.contains("address = \"192.0.2.1\"\nremote_asn = 64496\nadmin_down = true\n"),
        "{toml}"
    );
    assert!(
        toml.contains("address = \"192.0.2.2\"\nremote_asn = 64497\nadmin_down = false\n"),
        "{toml}"
    );
    assert!(
        !toml.contains("address = \"192.0.2.3\"\nremote_asn = 64498\nadmin_down"),
        "{toml}"
    );
    assert!(
        imported.report.skipped.is_empty(),
        "{:?}",
        imported.report.skipped
    );
    assert!(
        imported
            .report
            .warnings
            .iter()
            .any(|warning| warning.contains("neighbors[2]") && warning.contains("admin-down")),
        "{:?}",
        imported.report.warnings
    );
}

#[test]
fn bird_import_limit_action_block() {
    let source = "router id 192.0.2.10;\n\
                  protocol bgp p_block {\n\
                    local as 65500;\n\
                    neighbor 192.0.2.1 as 64501;\n\
                    ipv4 { import limit 100 action block; };\n\
                  }\n";
    let imported = import_source(SourceFormat::Bird, "block.conf", source).expect("translates");
    let toml = &imported.config_toml;
    assert!(toml.contains("max_prefixes_ipv4_unicast = 100\n"), "{toml}");
    assert!(toml.contains("max_prefix_action = \"block\"\n"), "{toml}");
    assert!(!toml.contains("\nmax_prefixes = "), "{toml}");
    assert!(
        imported.report.warnings.is_empty(),
        "{:?}",
        imported.report.warnings
    );
    assert!(
        imported.report.skipped.is_empty(),
        "{:?}",
        imported.report.skipped
    );
    assert_eq!(imported.report.exit_code, 0);
}

#[test]
fn bird_import_limit_action_warn() {
    let source = "router id 192.0.2.10;\n\
                  protocol bgp p_warn {\n\
                    local as 65500;\n\
                    neighbor 192.0.2.2 as 64502;\n\
                    ipv4 { import limit 200 action warn; };\n\
                  }\n";
    let imported = import_source(SourceFormat::Bird, "warn.conf", source).expect("translates");
    let toml = &imported.config_toml;
    assert!(toml.contains("max_prefixes_ipv4_unicast = 200\n"), "{toml}");
    assert!(toml.contains("max_prefix_action = \"warning\"\n"), "{toml}");
    assert!(
        imported.report.warnings.is_empty(),
        "{:?}",
        imported.report.warnings
    );
    assert!(
        imported.report.skipped.is_empty(),
        "{:?}",
        imported.report.skipped
    );
    assert_eq!(imported.report.exit_code, 0);
}

#[test]
fn bird_import_limit_action_disable_default_and_group_override() {
    let source = "router id 192.0.2.10;\n\
                  template bgp rs_block {\n\
                    local as 65500;\n\
                    ipv4 { import limit 5000 action block; };\n\
                  }\n\
                  protocol bgp p_dis {\n\
                    local as 65500;\n\
                    neighbor 192.0.2.3 as 64503;\n\
                    ipv4 { import limit 300 action disable; };\n\
                  }\n\
                  protocol bgp p_default {\n\
                    local as 65500;\n\
                    neighbor 192.0.2.4 as 64504;\n\
                    ipv4 { import limit 400; };\n\
                  }\n\
                  protocol bgp p_override from rs_block {\n\
                    neighbor 192.0.2.5 as 64505;\n\
                    ipv4 { import limit 1000 action disable; };\n\
                  }\n";
    let imported = import_source(SourceFormat::Bird, "disable.conf", source).expect("translates");
    let toml = &imported.config_toml;
    assert!(
        toml.contains("[peer_groups.\"rs_block\"]\nfamilies = [\"ipv4_unicast\"]\nmax_prefixes_ipv4_unicast = 5000\nmax_prefix_action = \"block\"\n"),
        "{toml}"
    );
    let doc: toml::Value = toml::from_str(toml).unwrap();
    for (ip, bound) in [("192.0.2.3", 300), ("192.0.2.4", 400), ("192.0.2.5", 1000)] {
        let peer = doc["neighbors"]
            .as_array()
            .unwrap()
            .iter()
            .find(|n| n["address"].as_str() == Some(ip))
            .unwrap();
        assert_eq!(peer["max_prefixes_ipv4_unicast"].as_integer(), Some(bound));
        if ip == "192.0.2.5" {
            assert_eq!(peer["peer_group"].as_str(), Some("rs_block"));
            assert_eq!(peer["max_prefix_action"].as_str(), Some("shutdown"));
        } else {
            assert!(peer.get("max_prefix_action").is_none());
        }
    }
    assert!(
        imported.report.warnings.is_empty(),
        "{:?}",
        imported.report.warnings
    );
    assert!(
        imported.report.skipped.is_empty(),
        "{:?}",
        imported.report.skipped
    );
    assert_eq!(imported.report.exit_code, 0);
}

#[test]
fn bird_import_limit_action_restart_warns_and_exits_two() {
    let source = "router id 192.0.2.10;\n\
                  protocol bgp p_restart {\n\
                    local as 65500;\n\
                    neighbor 192.0.2.6 as 64506;\n\
                    ipv4 { import limit 500 action restart; };\n\
                  }\n";
    let imported = import_source(SourceFormat::Bird, "restart.conf", source).expect("translates");
    assert!(
        imported
            .config_toml
            .contains("max_prefixes_ipv4_unicast = 500\n"),
        "{}",
        imported.config_toml
    );
    assert!(
        !imported.config_toml.contains("max_prefix_action"),
        "{}",
        imported.config_toml
    );
    assert!(
        imported.report.warnings.iter().any(|w| {
            w.contains("192.0.2.6")
                && w.contains("restart")
                && w.contains("shutdown")
                && w.contains("max_prefix_restart_seconds")
        }),
        "{:?}",
        imported.report.warnings
    );
    assert_eq!(imported.report.exit_code, 2);
}

#[test]
fn bird_import_limit_unrecognized_tail_and_channel_conflict_warn() {
    let source = "router id 192.0.2.10;\n\
                  protocol bgp p_extra {\n\
                    local as 65500;\n\
                    neighbor 192.0.2.7 as 64507;\n\
                    ipv4 { import limit 600 action block extra; };\n\
                  }\n\
                  protocol bgp p_conflict {\n\
                    local as 65500;\n\
                    neighbor 192.0.2.8 as 64508;\n\
                    ipv4 { import limit 700 action block; };\n\
                    ipv6 { import limit 800 action warn; };\n\
                  }\n";
    let imported =
        import_source(SourceFormat::Bird, "limit-warn.conf", source).expect("translates");
    let doc: toml::Value = toml::from_str(&imported.config_toml).expect("valid toml");
    let neighbors = doc["neighbors"].as_array().expect("neighbors array");
    let p_conflict = neighbors
        .iter()
        .find(|n| n["address"].as_str() == Some("192.0.2.8"))
        .expect("192.0.2.8 present");
    assert!(
        p_conflict.get("max_prefix_action").is_none(),
        "conflicting ungrouped neighbor must resolve to default shutdown: {p_conflict}"
    );
    assert!(
        imported.report.warnings.iter().any(|w| {
            w.contains("192.0.2.7") && w.contains("action block extra") && w.contains("shutdown")
        }),
        "{:?}",
        imported.report.warnings
    );
    assert!(
        imported.report.warnings.iter().any(|w| {
            w.contains("192.0.2.8") && w.contains("conflict") && w.contains("shutdown")
        }),
        "{:?}",
        imported.report.warnings
    );
    assert_eq!(imported.report.exit_code, 2);
}

#[test]
fn bird_inherited_limit_and_family_resolution_both_directions() {
    let source = "router id 192.0.2.10;\n\
                  template bgp rs_block {\n\
                    local as 65500;\n\
                    ipv4 { import limit 5000 action block; };\n\
                  }\n\
                  template bgp rs_default {\n\
                    local as 65500;\n\
                    ipv4 { import limit 5000; };\n\
                  }\n\
                  protocol bgp m_block_conflict from rs_block {\n\
                    neighbor 192.0.2.1 as 64501;\n\
                    ipv6 { import limit 100; };\n\
                  }\n\
                  protocol bgp m_default_conflict from rs_default {\n\
                    neighbor 192.0.2.2 as 64502;\n\
                    ipv6 { import limit 100 action warn; };\n\
                  }\n\
                  protocol bgp m_agree from rs_block {\n\
                    neighbor 192.0.2.3 as 64503;\n\
                    ipv6 { import limit 100 action block; };\n\
                  }\n\
                  protocol bgp m_override_warn from rs_default {\n\
                    neighbor 192.0.2.4 as 64504;\n\
                    ipv4 { import limit 100 action warn; };\n\
                  }\n";
    let imported =
        import_source(SourceFormat::Bird, "inherit-dirs.conf", source).expect("translates");
    let doc: toml::Value = toml::from_str(&imported.config_toml).expect("valid toml");
    let groups = doc["peer_groups"].as_table().expect("peer_groups table");
    assert_eq!(
        groups["rs_block"]["max_prefix_action"].as_str(),
        Some("block")
    );
    assert!(groups["rs_default"].get("max_prefix_action").is_none());

    let find_neighbor = |addr: &str| {
        doc["neighbors"]
            .as_array()
            .expect("neighbors array")
            .iter()
            .find(|n| n["address"].as_str() == Some(addr))
            .unwrap_or_else(|| panic!("neighbor {addr} missing"))
    };
    fn families_of(tbl: &toml::Value) -> Vec<&str> {
        tbl["families"]
            .as_array()
            .expect("families array")
            .iter()
            .map(|v| v.as_str().expect("string family"))
            .collect()
    }

    // Direction 1: group block (v4) + member default (v6) -> keep both families, emit shutdown + warn.
    let m1 = find_neighbor("192.0.2.1");
    assert_eq!(families_of(m1), vec!["ipv4_unicast", "ipv6_unicast"]);
    assert_eq!(m1["max_prefixes_ipv6_unicast"].as_integer(), Some(100));
    assert_eq!(m1["max_prefix_action"].as_str(), Some("shutdown"));

    // Direction 2: group default (v4) + member warn (v6) -> keep both families, resolve shutdown + warn.
    let m2 = find_neighbor("192.0.2.2");
    assert_eq!(families_of(m2), vec!["ipv4_unicast", "ipv6_unicast"]);
    assert_eq!(m2["max_prefixes_ipv6_unicast"].as_integer(), Some(100));
    assert!(
        m2.get("max_prefix_action").is_none(),
        "matches group default shutdown: {m2}"
    );

    // Agreeing group block (v4) + member block (v6) -> keep both families, inherit block, no warning.
    let m3 = find_neighbor("192.0.2.3");
    assert_eq!(families_of(m3), vec!["ipv4_unicast", "ipv6_unicast"]);
    assert!(
        m3.get("max_prefix_action").is_none(),
        "inherits group block cleanly: {m3}"
    );

    // Same-family override on default group -> emit explicit warning, no warning diagnostic.
    let m4 = find_neighbor("192.0.2.4");
    assert_eq!(families_of(m4), vec!["ipv4_unicast"]);
    assert_eq!(m4["max_prefixes_ipv4_unicast"].as_integer(), Some(100));
    assert_eq!(m4["max_prefix_action"].as_str(), Some("warning"));

    assert!(
        imported
            .report
            .warnings
            .iter()
            .any(|w| w.contains("192.0.2.1") && w.contains("conflict")),
        "{:?}",
        imported.report.warnings
    );
    assert!(
        imported
            .report
            .warnings
            .iter()
            .any(|w| w.contains("192.0.2.2") && w.contains("conflict")),
        "{:?}",
        imported.report.warnings
    );
    assert!(
        imported
            .report
            .warnings
            .iter()
            .all(|w| !w.contains("192.0.2.3") && !w.contains("192.0.2.4")),
        "{:?}",
        imported.report.warnings
    );
    assert_eq!(imported.report.exit_code, 2);
}

#[test]
fn conflicting_family_actions_emit_shutdown_independent_of_order() {
    let bird = "router id 192.0.2.10;\n\
                protocol bgp v4_first {\n\
                  local as 65500;\n\
                  neighbor 192.0.2.1 as 64501;\n\
                  ipv4 { import limit 100 action block; };\n\
                  ipv6 { import limit 200 action warn; };\n\
                }\n\
                protocol bgp v6_first {\n\
                  local as 65500;\n\
                  neighbor 192.0.2.2 as 64502;\n\
                  ipv6 { import limit 200 action warn; };\n\
                  ipv4 { import limit 100 action block; };\n\
                }\n\
                protocol bgp restart_and_block {\n\
                  local as 65500;\n\
                  neighbor 192.0.2.3 as 64503;\n\
                  ipv4 { import limit 300 action restart; };\n\
                  ipv6 { import limit 400 action block; };\n\
                }\n";
    let imported = import_source(SourceFormat::Bird, "order.conf", bird).expect("translates");
    let doc: toml::Value = toml::from_str(&imported.config_toml).expect("valid toml");
    for addr in ["192.0.2.1", "192.0.2.2", "192.0.2.3"] {
        let n = doc["neighbors"]
            .as_array()
            .expect("neighbors")
            .iter()
            .find(|n| n["address"].as_str() == Some(addr))
            .expect("neighbor");
        assert!(
            n.get("max_prefix_action").is_none(),
            "{addr} must resolve to default shutdown regardless of family order: {n}"
        );
        assert!(
            imported
                .report
                .warnings
                .iter()
                .any(|w| w.contains(addr) && w.contains("conflict") && w.contains("shutdown")),
            "{addr}: {:?}",
            imported.report.warnings
        );
    }
    assert!(
        imported.report.warnings.iter().any(|w| {
            w.contains("192.0.2.3")
                && w.contains("restart")
                && w.contains("max_prefix_restart_seconds")
        }),
        "{:?}",
        imported.report.warnings
    );
    assert_eq!(imported.report.exit_code, 2);

    let frr = "router bgp 65500\n\
               bgp router-id 192.0.2.10\n\
               no bgp default ipv4-unicast\n\
               neighbor 192.0.2.1 remote-as 64501\n\
               neighbor 192.0.2.2 remote-as 64502\n\
               address-family ipv4 unicast\n\
                neighbor 192.0.2.1 activate\n\
                neighbor 192.0.2.1 maximum-prefix 100 warning-only\n\
                neighbor 192.0.2.2 activate\n\
                neighbor 192.0.2.2 maximum-prefix 100\n\
               exit-address-family\n\
               address-family ipv6 unicast\n\
                neighbor 192.0.2.1 activate\n\
                neighbor 192.0.2.1 maximum-prefix 200\n\
                neighbor 192.0.2.2 activate\n\
                neighbor 192.0.2.2 maximum-prefix 200 warning-only\n\
               exit-address-family\n!\n";
    let imported = import_source(SourceFormat::Frr, "frr-order.conf", frr).expect("translates");
    let doc: toml::Value = toml::from_str(&imported.config_toml).expect("valid toml");
    for addr in ["192.0.2.1", "192.0.2.2"] {
        let n = doc["neighbors"]
            .as_array()
            .expect("neighbors")
            .iter()
            .find(|n| n["address"].as_str() == Some(addr))
            .expect("neighbor");
        assert!(
            n.get("max_prefix_action").is_none(),
            "FRR {addr} must resolve to default shutdown regardless of family order: {n}"
        );
        assert!(
            imported
                .report
                .warnings
                .iter()
                .any(|w| w.contains(addr) && w.contains("conflict") && w.contains("shutdown")),
            "{addr}: {:?}",
            imported.report.warnings
        );
    }
    assert_eq!(imported.report.exit_code, 2);
}

#[test]
fn same_family_repeat_replaces_limit_and_action_pair() {
    let bird = "router id 192.0.2.10;\n\
                protocol bgp p_rep {\n\
                  local as 65500;\n\
                  neighbor 192.0.2.1 as 64501;\n\
                  ipv4 {\n\
                    import limit 100 action restart;\n\
                    import limit 250 action block;\n\
                  };\n\
                }\n";
    let imported = import_source(SourceFormat::Bird, "bird-repeat.conf", bird).expect("translates");
    let doc: toml::Value = toml::from_str(&imported.config_toml).expect("valid toml");
    let n = &doc["neighbors"].as_array().expect("neighbors")[0];
    assert_eq!(n["max_prefixes_ipv4_unicast"].as_integer(), Some(250));
    assert_eq!(n["max_prefix_action"].as_str(), Some("block"));
    assert!(
        imported.report.warnings.is_empty(),
        "replaced earlier restart limit must not leave a stale warning: {:?}",
        imported.report.warnings
    );
    assert_eq!(imported.report.exit_code, 0);

    let frr = "router bgp 65500\n\
               bgp router-id 192.0.2.10\n\
               no bgp default ipv4-unicast\n\
               neighbor 192.0.2.1 remote-as 64501\n\
               address-family ipv4 unicast\n\
                neighbor 192.0.2.1 activate\n\
                neighbor 192.0.2.1 maximum-prefix 100 80 warning-only\n\
                neighbor 192.0.2.1 maximum-prefix 300\n\
               exit-address-family\n!\n";
    let imported = import_source(SourceFormat::Frr, "frr-repeat.conf", frr).expect("translates");
    let doc: toml::Value = toml::from_str(&imported.config_toml).expect("valid toml");
    let n = &doc["neighbors"].as_array().expect("neighbors")[0];
    assert_eq!(n["max_prefixes_ipv4_unicast"].as_integer(), Some(300));
    assert!(n.get("max_prefix_action").is_none());
    assert!(
        imported.report.warnings.is_empty(),
        "replaced earlier FRR limit must not leave a stale warning: {:?}",
        imported.report.warnings
    );
    assert_eq!(imported.report.exit_code, 0);
}

#[test]
fn bird_chained_templates_resolve_and_warn_on_cycle_or_missing_parent() {
    let source = "router id 192.0.2.10;\n\
                  template bgp base {\n\
                    local as 65500;\n\
                    hold time 90;\n\
                    ipv4 { import limit 5000 action block; };\n\
                  }\n\
                  template bgp child from base {\n\
                    ipv6 { import limit 200 action block; };\n\
                  }\n\
                  protocol bgp m1 from child {\n\
                    neighbor 192.0.2.1 as 64501;\n\
                  }\n";
    let imported = import_source(SourceFormat::Bird, "chain.conf", source).expect("translates");
    let doc: toml::Value = toml::from_str(&imported.config_toml).expect("valid toml");
    let child = &doc["peer_groups"]["child"];
    let families: Vec<&str> = child["families"]
        .as_array()
        .expect("families")
        .iter()
        .map(|v| v.as_str().expect("str"))
        .collect();
    assert_eq!(families, vec!["ipv4_unicast", "ipv6_unicast"]);
    assert_eq!(child["hold_time"].as_integer(), Some(90));
    assert_eq!(child["max_prefixes_ipv4_unicast"].as_integer(), Some(5000));
    assert_eq!(child["max_prefixes_ipv6_unicast"].as_integer(), Some(200));
    assert_eq!(child["max_prefix_action"].as_str(), Some("block"));
    assert!(
        imported.report.warnings.is_empty(),
        "{:?}",
        imported.report.warnings
    );
    assert_eq!(imported.report.exit_code, 0);

    let bad = "router id 192.0.2.10;\n\
               template bgp a from b { local as 65500; }\n\
               template bgp b from a { local as 65500; }\n\
               template bgp orphan from missing_base { local as 65500; }\n\
               protocol bgp m1 from a { neighbor 192.0.2.1 as 64501; ipv4; }\n";
    let imported = import_source(SourceFormat::Bird, "chain-bad.conf", bad).expect("translates");
    assert!(
        imported
            .report
            .warnings
            .iter()
            .any(|w| w.contains("cyclic template inheritance")),
        "{:?}",
        imported.report.warnings
    );
    assert!(
        imported
            .report
            .warnings
            .iter()
            .any(|w| w.contains("missing_base") && w.contains("not found")),
        "{:?}",
        imported.report.warnings
    );
    assert_eq!(imported.report.exit_code, 2);
}

#[test]
fn bird_port_179_is_silent_with_or_without_a_local_address() {
    let clean = "router id 192.0.2.10;\n\
                 protocol bgp p_default_port {\n\
                   local port 179 as 65500;\n\
                   neighbor 192.0.2.1 port 179 as 64501;\n\
                   ipv4;\n\
                 }\n";
    let imported = import_source(SourceFormat::Bird, "port179.conf", clean).expect("translates");
    assert!(
        imported.report.warnings.is_empty(),
        "port 179 matches rustbgpd defaults: {:?}",
        imported.report.warnings
    );
    assert_eq!(imported.report.exit_code, 0);

    let local_ip = "router id 192.0.2.10;\n\
                    protocol bgp p_local_ip {\n\
                      local 192.0.2.10 port 179 as 65500;\n\
                      neighbor 192.0.2.2 as 64502;\n\
                      ipv4;\n\
                    }\n";
    let imported =
        import_source(SourceFormat::Bird, "local-ip.conf", local_ip).expect("translates");
    let doc: toml::Value = toml::from_str(&imported.config_toml).unwrap();
    assert_eq!(
        doc["neighbors"][0]["local_address"].as_str(),
        Some("192.0.2.10")
    );
    assert_eq!(
        imported.report.exit_code, 0,
        "{:?}",
        imported.report.warnings
    );
}

#[test]
fn repeated_source_addresses_must_agree() {
    for (format, source) in [
        (
            SourceFormat::Bird,
            "router id 192.0.2.10; protocol bgp p {
                local 192.0.2.10 as 64500; source address 192.0.2.10;
                neighbor 192.0.2.1 as 64501; ipv4; }",
        ),
        (
            SourceFormat::Frr,
            "router bgp 64500
 bgp router-id 192.0.2.10
 neighbor 192.0.2.1 remote-as 64501
 neighbor 192.0.2.1 update-source 192.0.2.10
 neighbor 192.0.2.1 update-source 192.0.2.10",
        ),
    ] {
        let imported = import_source(format, "repeated.conf", source).unwrap();
        assert_eq!(
            imported.report.exit_code, 0,
            "{:?}",
            imported.report.skipped
        );
        let doc: toml::Value = toml::from_str(&imported.config_toml).unwrap();
        assert_eq!(
            doc["neighbors"][0]["local_address"].as_str(),
            Some("192.0.2.10")
        );
        for other in ["192.0.2.11", "0.0.0.0"] {
            let (before, after) = source.rsplit_once("192.0.2.10").unwrap();
            let source = format!("{before}{other}{after}");
            let imported = import_source(format, "conflict.conf", &source).unwrap();
            assert_eq!(imported.report.exit_code, 2);
            assert!(!imported.config_toml.contains("local_address"));
        }
    }
}

#[test]
fn bird_source_constants_inherit_and_explicit_overrides_win() {
    let source = "router id 192.0.2.1; define SRC = 2001:db8::1;
        template bgp base { local SRC as 64500; ipv6; }
        template bgp child from base { hold time 90; }
        protocol bgp a from child { neighbor 2001:db8::2 as 64501; }
        protocol bgp b from child { source address 2001:db8::4; neighbor 2001:db8::3 as 64502; }";
    let imported = import_source(SourceFormat::Bird, "bird.conf", source).unwrap();
    let doc: toml::Value = toml::from_str(&imported.config_toml).unwrap();
    assert_eq!(
        doc["peer_groups"]["child"]["local_address"].as_str(),
        Some("2001:db8::1")
    );
    assert_eq!(doc["neighbors"][0]["peer_group"].as_str(), Some("child"));
    assert_eq!(
        doc["neighbors"][1]["local_address"].as_str(),
        Some("2001:db8::4")
    );
}

#[test]
fn frr_mixed_transports_and_interface_overrides_do_not_inherit_the_wrong_bind() {
    let source = "router bgp 64500
 bgp router-id 192.0.2.10
 neighbor G peer-group
 neighbor G remote-as 64501
 neighbor G update-source 192.0.2.10
 neighbor 192.0.2.1 peer-group G
 neighbor 192.0.2.2 peer-group G
 neighbor 192.0.2.2 update-source lo
 neighbor 2001:db8::1 peer-group G
 neighbor 2001:db8::2 peer-group G
 neighbor 2001:db8::2 update-source 2001:db8::10";
    let imported = import_source(SourceFormat::Frr, "frr.conf", source).unwrap();
    let doc: toml::Value = toml::from_str(&imported.config_toml).unwrap();
    assert!(doc["peer_groups"]["G"].get("local_address").is_none());
    let peers = &doc["neighbors"];
    assert_eq!(peers[0]["local_address"].as_str(), Some("192.0.2.10"));
    assert!(peers[1].get("local_address").is_none());
    assert!(peers[2].get("local_address").is_none());
    assert_eq!(peers[3]["local_address"].as_str(), Some("2001:db8::10"));
    assert_eq!(imported.report.exit_code, 2);
    assert!(
        imported
            .report
            .skipped
            .iter()
            .any(|s| s.line == Some(8) && s.guidance.contains("local_address"))
    );
    assert!(
        imported
            .report
            .warnings
            .iter()
            .any(|s| s.contains("2001:db8::1") && s.contains("local_address"))
    );
}

#[test]
fn gobgp_reports_the_transport_keys_it_does_not_translate() {
    let source = r#"[global.config]
as = 64500
router-id = "192.0.2.10"
[[neighbors]]
[neighbors.config]
neighbor-address = "192.0.2.1"
peer-as = 64501
[neighbors.transport.config]
local-address = "192.0.2.10"
passive-mode = true
mtu-discovery = true
"#;
    let imported = import_source(SourceFormat::Gobgp, "go.toml", source).unwrap();
    let doc: toml::Value = toml::from_str(&imported.config_toml).unwrap();
    assert_eq!(
        doc["neighbors"][0]["local_address"].as_str(),
        Some("192.0.2.10")
    );
    assert_eq!(doc["neighbors"][0]["passive"].as_bool(), Some(true));
    assert!(
        imported
            .report
            .skipped
            .iter()
            .any(|s| s.stanza.ends_with(": transport"))
    );
    assert_eq!(imported.report.exit_code, 2);
}

#[test]
fn gobgp_invalid_member_bind_does_not_fall_back_to_group() {
    let source = r#"[global.config]
as = 64500
router-id = "192.0.2.10"
[[peer-groups]]
[peer-groups.config]
peer-group-name = "G"
peer-as = 64501
[peer-groups.transport.config]
local-address = "192.0.2.10"
[[neighbors]]
[neighbors.config]
neighbor-address = "192.0.2.1"
peer-group = "G"
[neighbors.transport.config]
local-address = 42
"#;
    let imported = import_source(SourceFormat::Gobgp, "go.toml", source).unwrap();
    assert!(!imported.config_toml.contains("local_address"));
    assert_eq!(imported.report.exit_code, 2);
    assert!(
        imported
            .report
            .skipped
            .iter()
            .any(|s| s.stanza.contains("local-address") && s.guidance.contains("local_address"))
    );
}

#[test]
fn unusable_or_ambiguous_local_addresses_are_reported_not_emitted() {
    for opts in [
        "0.0.0.0",
        "224.0.0.1",
        "255.255.255.255",
        "::",
        "fe80::1",
        "::ffff:192.0.2.10",
        "192.0.2.1 192.0.2.2",
        "UNKNOWN",
    ] {
        let source = format!(
            "router id 192.0.2.10; protocol bgp p {{ local {opts} as 64500; neighbor 192.0.2.3 as 64501; ipv4; }}"
        );
        let imported = import_source(SourceFormat::Bird, "bird.conf", &source).unwrap();
        assert_eq!(imported.report.exit_code, 2, "{opts}");
        assert!(!imported.config_toml.contains("local_address"), "{opts}");
        assert!(
            imported
                .report
                .skipped
                .iter()
                .any(|s| s.guidance.contains("local_address")),
            "{opts}"
        );
    }
}

#[test]
fn frr_no_default_ipv4_peer_group_families_and_limit_inheritance() {
    let source = "router bgp 65500\n\
                  bgp router-id 192.0.2.10\n\
                  no bgp default ipv4-unicast\n\
                  neighbor G peer-group\n\
                  neighbor G remote-as 64501\n\
                  neighbor 192.0.2.1 peer-group G\n\
                  address-family ipv4 unicast\n\
                   neighbor G activate\n\
                   neighbor G maximum-prefix 5000 warning-only\n\
                  exit-address-family\n\
                  address-family ipv6 unicast\n\
                   neighbor G activate\n\
                   neighbor 192.0.2.1 activate\n\
                   neighbor 192.0.2.1 maximum-prefix 100\n\
                  exit-address-family\n!\n";
    let imported = import_source(SourceFormat::Frr, "frr-group.conf", source).expect("translates");
    let doc: toml::Value = toml::from_str(&imported.config_toml).expect("valid toml");
    let group = &doc["peer_groups"]["G"];
    let g_fams: Vec<&str> = group["families"]
        .as_array()
        .expect("group families")
        .iter()
        .map(|v| v.as_str().expect("str"))
        .collect();
    assert_eq!(g_fams, vec!["ipv4_unicast", "ipv6_unicast"]);
    assert_eq!(group["max_prefix_action"].as_str(), Some("warning"));

    let n = &doc["neighbors"].as_array().expect("neighbors")[0];
    let n_fams: Vec<&str> = n["families"]
        .as_array()
        .expect("neighbor families")
        .iter()
        .map(|v| v.as_str().expect("str"))
        .collect();
    assert_eq!(n_fams, vec!["ipv4_unicast", "ipv6_unicast"]);
    assert_eq!(n["max_prefixes_ipv6_unicast"].as_integer(), Some(100));
    assert_eq!(n["max_prefix_action"].as_str(), Some("shutdown"));
    assert!(
        imported
            .report
            .warnings
            .iter()
            .any(|w| w.contains("192.0.2.1") && w.contains("conflict") && w.contains("shutdown")),
        "{:?}",
        imported.report.warnings
    );
    assert_eq!(imported.report.exit_code, 2);
}

#[test]
fn gobgp_member_families_replace_peer_group_families() {
    let source = r#"
[global.config]
as = 65000
router-id = "192.0.2.1"

[[peer-groups]]
[peer-groups.config]
peer-group-name = "G"
peer-as = 65001
[[peer-groups.afi-safis]]
[peer-groups.afi-safis.config]
afi-safi-name = "ipv4-unicast"

[[neighbors]]
[neighbors.config]
neighbor-address = "192.0.2.2"
peer-group = "G"
[[neighbors.afi-safis]]
[neighbors.afi-safis.config]
afi-safi-name = "ipv6-unicast"
"#;
    let imported =
        import_source(SourceFormat::Gobgp, "gobgp-pg-fams.toml", source).expect("translates");
    let doc: toml::Value = toml::from_str(&imported.config_toml).expect("valid toml");
    let n = &doc["neighbors"].as_array().expect("neighbors")[0];
    let fams: Vec<&str> = n["families"]
        .as_array()
        .expect("families")
        .iter()
        .map(|v| v.as_str().expect("str"))
        .collect();
    assert_eq!(
        fams,
        vec!["ipv6_unicast"],
        "GoBGP replaces peer-group afi-safis when neighbor sets its own"
    );
    assert!(
        imported.report.warnings.is_empty(),
        "{:?}",
        imported.report.warnings
    );
    assert_eq!(imported.report.exit_code, 0);
}

#[test]
fn bird_keepalive_without_hold_requires_review_after_inheritance() {
    for (template, member) in [("keepalive time 1;", ""), ("", "keepalive time 1;")] {
        let source = format!(
            "router id 192.0.2.10;\n\
             template bgp base {{ local as 65000; {template} ipv4; }}\n\
             protocol bgp first from base {{ neighbor 192.0.2.1 as 65000; {member} }}\n\
             protocol bgp second from base {{ neighbor 192.0.2.2 as 65000; hold time 3; }}\n"
        );
        let report = import_source(SourceFormat::Bird, "timers.conf", &source)
            .expect("translates")
            .report;
        assert_eq!(report.exit_code, 2);
        assert_eq!(report.warnings.len(), 1, "{:?}", report.warnings);
        let warning = &report.warnings[0];
        assert!(warning.contains("192.0.2.1 (line 3)"), "{warning}");
        assert!(warning.contains("keepalive time 1"), "{warning}");
        assert!(warning.contains("hold_time/3"), "{warning}");
    }
}

#[test]
fn bird_keepalive_in_child_template_warns_against_inherited_hold_time() {
    let source = "router id 192.0.2.10;\n\
                  template bgp hold_tpl {\n\
                    local as 65001;\n\
                    hold time 90;\n\
                  }\n\
                  template bgp child_tpl from hold_tpl {\n\
                    keepalive time 10;\n\
                  }\n\
                  protocol bgp p from child_tpl {\n\
                    neighbor 192.0.2.2 as 65002;\n\
                  }\n";
    let imported =
        import_source(SourceFormat::Bird, "tpl-keepalive.conf", source).expect("translates");
    assert!(
        imported
            .report
            .warnings
            .iter()
            .any(|w| w.contains("192.0.2.2")
                && w.contains("keepalive 10s")
                && w.contains("hold_time/3")),
        "{:?}",
        imported.report.warnings
    );
    assert_eq!(imported.report.exit_code, 2);
    let doc: toml::Value = toml::from_str(&imported.config_toml).expect("valid toml");
    assert_eq!(
        doc["peer_groups"]["child_tpl"]["hold_time"].as_integer(),
        Some(90),
        "inherited hold time stays emitted"
    );
    assert_eq!(
        doc["neighbors"].as_array().unwrap()[0]["peer_group"].as_str(),
        Some("child_tpl")
    );
    assert!(!imported.config_toml.contains("keepalive ="));
    assert!(!imported.config_toml.contains("keepalive_interval"));
}

#[test]
fn bird_keepalive_in_protocol_warns_against_inherited_template_hold_time() {
    let source = "router id 192.0.2.10;\n\
                  template bgp hold_tpl {\n\
                    local as 65001;\n\
                    hold time 90;\n\
                  }\n\
                  protocol bgp p from hold_tpl {\n\
                    neighbor 192.0.2.2 as 65002;\n\
                    keepalive time 10;\n\
                  }\n";
    let imported =
        import_source(SourceFormat::Bird, "proto-keepalive.conf", source).expect("translates");
    assert!(
        imported
            .report
            .warnings
            .iter()
            .any(|w| w.contains("192.0.2.2")
                && w.contains("keepalive 10s")
                && w.contains("hold_time/3")),
        "{:?}",
        imported.report.warnings
    );
    assert_eq!(imported.report.exit_code, 2);
}

#[test]
fn frr_peer_group_join_with_another_remote_as_warns_and_exits_two() {
    let source = "router bgp 65001\n\
                  bgp router-id 192.0.2.1\n\
                  neighbor PG peer-group\n\
                  neighbor PG remote-as 65003\n\
                  neighbor 192.0.2.2 remote-as 65002\n\
                  neighbor 192.0.2.2 peer-group PG\n!\n";
    let imported =
        import_source(SourceFormat::Frr, "frr-order-as.conf", source).expect("translates");
    assert!(
        imported.report.warnings.iter().any(|w| {
            w.contains("192.0.2.2")
                && w.contains("peer group PG")
                && w.contains("65002")
                && w.contains("65003")
                && w.contains("FRR")
        }),
        "{:?}",
        imported.report.warnings
    );
    assert_eq!(imported.report.exit_code, 2);
    let doc: toml::Value = toml::from_str(&imported.config_toml).expect("valid toml");
    assert_eq!(
        doc["neighbors"].as_array().unwrap()[0]["remote_asn"].as_integer(),
        Some(65002)
    );
}

#[test]
fn frr_peer_group_join_without_activated_family_warns_and_exits_two() {
    let source = "router bgp 65001\n\
                  bgp router-id 192.0.2.1\n\
                  no bgp default ipv4-unicast\n\
                  neighbor PG peer-group\n\
                  neighbor 192.0.2.2 remote-as 65002\n\
                  address-family ipv6 unicast\n\
                   neighbor 192.0.2.2 activate\n\
                  exit-address-family\n\
                  neighbor 192.0.2.2 peer-group PG\n!\n";
    let imported =
        import_source(SourceFormat::Frr, "frr-order-af.conf", source).expect("translates");
    assert!(
        imported.report.warnings.iter().any(|w| {
            w.contains("192.0.2.2")
                && w.contains("peer group PG")
                && w.contains("ipv6_unicast")
                && w.contains("FRR")
        }),
        "{:?}",
        imported.report.warnings
    );
    assert_eq!(imported.report.exit_code, 2);
}

#[test]
fn frr_peer_group_join_before_family_activation_is_clean() {
    let source = "router bgp 65001\n\
                  bgp router-id 192.0.2.1\n\
                  no bgp default ipv4-unicast\n\
                  neighbor PG peer-group\n\
                  neighbor 192.0.2.2 remote-as 65002\n\
                  neighbor 192.0.2.2 peer-group PG\n\
                  address-family ipv6 unicast\n\
                   neighbor 192.0.2.2 activate\n\
                  exit-address-family\n!\n";
    let imported = import_source(SourceFormat::Frr, "frr-join-before-activate.conf", source)
        .expect("translates");
    assert!(
        imported.report.warnings.is_empty(),
        "join-before-activation must not trigger the order warning: {:?}",
        imported.report.warnings
    );
    assert_eq!(imported.report.exit_code, 0);
}

#[test]
fn frr_saved_running_config_with_group_members_and_ipv6_is_clean() {
    let source = r#"frr version 10.7.1_git
frr defaults traditional
hostname router
!
router bgp 65001
 bgp router-id 192.0.2.1
 no bgp default ipv4-unicast
 neighbor G peer-group
 neighbor G remote-as 65002
 neighbor 192.0.2.1 peer-group G
 neighbor 192.0.2.2 peer-group G
 !
 address-family ipv6 unicast
  neighbor 192.0.2.1 activate
  neighbor 192.0.2.2 activate
 exit-address-family
exit
!
end
"#;
    let imported = import_source(SourceFormat::Frr, "frr-saved.conf", source).expect("translates");
    assert!(
        imported.report.warnings.is_empty(),
        "saved FRR running-config must not trigger order warnings: {:?}",
        imported.report.warnings
    );
    assert_eq!(imported.report.exit_code, 0);
    let doc: toml::Value = toml::from_str(&imported.config_toml).expect("valid toml");
    assert!(doc["peer_groups"]["G"].get("families").is_none());
    let members = doc["neighbors"].as_array().expect("neighbors");
    assert_eq!(members.len(), 2);
    assert!(members.iter().all(|member| {
        member["families"].as_array().is_some_and(|families| {
            families
                .iter()
                .any(|family| family.as_str() == Some("ipv6_unicast"))
        })
    }));
}

#[test]
fn frr_member_inherits_group_limit_conflict_the_group_did_not_warn() {
    let source = r#"router bgp 65001
 bgp router-id 192.0.2.1
 no bgp default ipv4-unicast
 neighbor G peer-group
 neighbor G remote-as 65002
 neighbor 192.0.2.2 peer-group G
 !
 address-family ipv4 unicast
  neighbor G activate
  neighbor G maximum-prefix 100 warning-only
 exit-address-family
 !
 address-family ipv6 unicast
  neighbor G maximum-prefix 50
  neighbor 192.0.2.2 activate
 exit-address-family
"#;
    let imported = import_source(
        SourceFormat::Frr,
        "frr-inherited-limit-conflict.conf",
        source,
    )
    .expect("translates");
    let conflicts: Vec<_> = imported
        .report
        .warnings
        .iter()
        .filter(|warning| warning.contains("conflicting max-prefix actions"))
        .collect();
    assert_eq!(
        conflicts.len(),
        1,
        "expected one inherited conflict warning: {:?}",
        imported.report.warnings
    );
    let warning = conflicts[0];
    assert!(warning.contains("neighbor 192.0.2.2"), "{warning}");
    assert!(warning.contains("peer group G line 10"), "{warning}");
    assert!(warning.contains("peer group G line 14"), "{warning}");
    assert_eq!(imported.report.exit_code, 2);
    let doc: toml::Value = toml::from_str(&imported.config_toml).expect("valid toml");
    assert_eq!(
        doc["neighbors"].as_array().unwrap()[0]["max_prefix_action"].as_str(),
        Some("shutdown")
    );
}

#[test]
fn frr_group_active_both_families_conflict_warns_once() {
    let source = "router bgp 65001\n\
                  bgp router-id 192.0.2.1\n\
                  no bgp default ipv4-unicast\n\
                  neighbor G peer-group\n\
                  neighbor G remote-as 65002\n\
                  neighbor 192.0.2.2 peer-group G\n\
                  address-family ipv4 unicast\n\
                   neighbor G activate\n\
                   neighbor G maximum-prefix 100 warning-only\n\
                  exit-address-family\n\
                  address-family ipv6 unicast\n\
                   neighbor G activate\n\
                   neighbor G maximum-prefix 50\n\
                  exit-address-family\n";
    let imported = import_source(
        SourceFormat::Frr,
        "frr-group-both-limit-conflict.conf",
        source,
    )
    .expect("translates");
    let conflicts: Vec<_> = imported
        .report
        .warnings
        .iter()
        .filter(|warning| warning.contains("conflicting max-prefix actions"))
        .collect();
    assert_eq!(conflicts.len(), 1, "{:?}", imported.report.warnings);
    assert!(
        conflicts[0].starts_with("peer group G:"),
        "{}",
        conflicts[0]
    );
    assert_eq!(imported.report.exit_code, 2);
}

#[test]
fn frr_group_active_both_families_equal_actions_stay_clean() {
    let source = "router bgp 65001\n\
                  bgp router-id 192.0.2.1\n\
                  no bgp default ipv4-unicast\n\
                  neighbor G peer-group\n\
                  neighbor G remote-as 65002\n\
                  neighbor 192.0.2.2 peer-group G\n\
                  address-family ipv4 unicast\n\
                   neighbor G activate\n\
                   neighbor G maximum-prefix 100 warning-only\n\
                  exit-address-family\n\
                  address-family ipv6 unicast\n\
                   neighbor G activate\n\
                   neighbor G maximum-prefix 50 warning-only\n\
                  exit-address-family\n";
    let imported = import_source(SourceFormat::Frr, "frr-group-equal-actions.conf", source)
        .expect("translates");
    assert!(
        imported.report.warnings.is_empty(),
        "{:?}",
        imported.report.warnings
    );
    assert_eq!(imported.report.exit_code, 0);
}

#[test]
fn unused_bird_template_conflicting_limit_actions_is_silent() {
    let source = "router id 192.0.2.10;\n\
                  template bgp unused {\n\
                    local as 65001;\n\
                    ipv4 { import limit 100 action warn; };\n\
                    ipv6 { import limit 200 action disable; };\n\
                  }\n\
                  protocol bgp p {\n\
                    local as 65001;\n\
                    neighbor 192.0.2.2 as 65002;\n\
                    ipv4 { import all; };\n\
                  }\n";
    let imported = import_source(SourceFormat::Bird, "unused.conf", source).expect("translates");
    assert!(
        imported.report.warnings.is_empty(),
        "{:?}",
        imported.report.warnings
    );
    assert_eq!(imported.report.exit_code, 0);
}

#[test]
fn inherited_limit_conflict_warning_names_template_and_lines() {
    let source = "router id 192.0.2.10;\n\
                  template bgp rs_block {\n\
                    local as 65500;\n\
                    ipv4 { import limit 5000 action block; };\n\
                  }\n\
                  protocol bgp p from rs_block {\n\
                    neighbor 192.0.2.1 as 64501;\n\
                    ipv6 { import limit 100; };\n\
                  }\n";
    let imported =
        import_source(SourceFormat::Bird, "conflict-origin.conf", source).expect("translates");
    let warning = imported
        .report
        .warnings
        .iter()
        .find(|w| w.contains("192.0.2.1") && w.contains("conflict"))
        .unwrap_or_else(|| panic!("missing conflict warning: {:?}", imported.report.warnings));
    assert!(warning.contains("template rs_block"), "{warning}");
    assert!(warning.contains("line"), "{warning}");
    assert_eq!(imported.report.exit_code, 2);
}

#[test]
fn frr_inactive_family_limit_does_not_decide_action_or_warn() {
    let source = "router bgp 65001\n\
                  bgp router-id 192.0.2.1\n\
                  neighbor 192.0.2.2 remote-as 65002\n\
                  address-family ipv4 unicast\n\
                   neighbor 192.0.2.2 maximum-prefix 100 warning-only\n\
                  exit-address-family\n\
                  address-family ipv6 unicast\n\
                   neighbor 192.0.2.2 maximum-prefix 200\n\
                  exit-address-family\n!\n";
    let imported =
        import_source(SourceFormat::Frr, "frr-inactive.conf", source).expect("translates");
    assert!(
        imported.report.warnings.is_empty(),
        "{:?}",
        imported.report.warnings
    );
    let doc: toml::Value = toml::from_str(&imported.config_toml).expect("valid toml");
    assert_eq!(
        doc["neighbors"].as_array().unwrap()[0]["max_prefix_action"].as_str(),
        Some("warning")
    );
    assert_eq!(imported.report.exit_code, 0);
}

#[test]
fn frr_group_inactive_family_limit_does_not_decide_action_or_warn() {
    let source = "router bgp 65001\n\
                  bgp router-id 192.0.2.1\n\
                  neighbor G peer-group\n\
                  neighbor G remote-as 65002\n\
                  neighbor 192.0.2.2 peer-group G\n\
                  address-family ipv4 unicast\n\
                   neighbor G maximum-prefix 100 warning-only\n\
                  exit-address-family\n\
                  address-family ipv6 unicast\n\
                   neighbor G maximum-prefix 200\n\
                  exit-address-family\n!\n";
    let imported =
        import_source(SourceFormat::Frr, "frr-group-inactive.conf", source).expect("translates");
    assert!(
        imported.report.warnings.is_empty(),
        "{:?}",
        imported.report.warnings
    );
    let doc: toml::Value = toml::from_str(&imported.config_toml).expect("valid toml");
    assert_eq!(
        doc["peer_groups"]["G"]["max_prefix_action"].as_str(),
        Some("warning")
    );
    assert_eq!(imported.report.exit_code, 0);
}

#[test]
fn frr_member_bare_maximum_prefix_inherits_group_warning_only() {
    let source = "router bgp 65000\n\
                  bgp router-id 192.0.2.1\n\
                  neighbor G peer-group\n\
                  neighbor G remote-as 65001\n\
                  neighbor 192.0.2.2 peer-group G\n\
                  address-family ipv4 unicast\n\
                   neighbor G maximum-prefix 100 warning-only\n\
                   neighbor 192.0.2.2 maximum-prefix 200\n\
                  exit-address-family\n!\n";
    let imported =
        import_source(SourceFormat::Frr, "frr-inherit-warn.conf", source).expect("translates");
    let doc: toml::Value = toml::from_str(&imported.config_toml).expect("valid toml");
    assert_eq!(
        doc["peer_groups"]["G"]["max_prefix_action"].as_str(),
        Some("warning")
    );
    let n = &doc["neighbors"].as_array().expect("neighbors")[0];
    assert_eq!(n["max_prefixes_ipv4_unicast"].as_integer(), Some(200));
    assert!(
        n.get("max_prefix_action").is_none(),
        "FRR member inherits warning-only from group when giving only a count: {n}"
    );
    assert!(
        imported.report.warnings.is_empty(),
        "{:?}",
        imported.report.warnings
    );
    assert_eq!(imported.report.exit_code, 0);
}

#[test]
fn frr_restart_does_not_override_group_warning_only() {
    let source = "router bgp 65000\n\
                  bgp router-id 192.0.2.1\n\
                  neighbor G peer-group\n\
                  neighbor G remote-as 65000\n\
                  neighbor 192.0.2.2 peer-group G\n\
                  address-family ipv4 unicast\n\
                   neighbor G maximum-prefix 2 warning-only\n\
                   neighbor 192.0.2.2 maximum-prefix 3 restart 5\n\
                  exit-address-family\n";
    for (config, action) in [
        (source.to_owned(), "warning"),
        (source.replace(" warning-only", ""), "shutdown"),
    ] {
        let imported = import_source(SourceFormat::Frr, "limits.conf", &config).unwrap();
        let doc: toml::Value = toml::from_str(&imported.config_toml).unwrap();
        let neighbor = &doc["neighbors"][0];
        assert_eq!(neighbor["max_prefixes_ipv4_unicast"].as_integer(), Some(3));
        let effective = neighbor
            .get("max_prefix_action")
            .or_else(|| doc["peer_groups"]["G"].get("max_prefix_action"))
            .and_then(toml::Value::as_str)
            .unwrap_or("shutdown");
        assert_eq!(effective, action);
        assert!(imported.report.warnings.iter().any(|warning| {
            warning.contains("restart 5") && warning.contains(&format!("`{action}` action"))
        }));
    }
}

#[test]
fn frr_no_default_ipv4_neighbor_with_no_active_family_warns() {
    let source = "router bgp 65000\n\
                  bgp router-id 192.0.2.1\n\
                  no bgp default ipv4-unicast\n\
                  neighbor 192.0.2.2 remote-as 65001\n!\n";
    let imported = import_source(SourceFormat::Frr, "frr-no-af.conf", source).expect("translates");
    assert!(
        imported.report.warnings.iter().any(|w| {
            w.contains("192.0.2.2")
                && w.contains("leaves no address family active in FRR")
                && !w.contains("no bgp default ipv4-unicast")
                && !w.contains("no neighbor")
        }),
        "{:?}",
        imported.report.warnings
    );
    assert_eq!(imported.report.exit_code, 2);
}

#[test]
fn frr_empty_family_warning_is_cause_neutral_after_late_default_change() {
    let source = "router bgp 65000\n\
                  bgp router-id 192.0.2.10\n\
                  no bgp default ipv4-unicast\n\
                  neighbor 192.0.2.1 remote-as 65000\n\
                  bgp default ipv4-unicast\n";
    let imported =
        import_source(SourceFormat::Frr, "frr-late-default.conf", source).expect("translates");
    assert!(
        imported.report.warnings.iter().any(|w| {
            w.contains("192.0.2.1")
                && w.contains("leaves no address family active in FRR")
                && !w.contains("no bgp default ipv4-unicast")
                && !w.contains("no neighbor")
        }),
        "{:?}",
        imported.report.warnings
    );
    assert_eq!(imported.report.exit_code, 2);
}

#[test]
fn frr_timers_connect_does_not_replace_hold_time() {
    let source = "router bgp 65000\n\
                  bgp router-id 192.0.2.10\n\
                  no bgp default ipv4-unicast\n\
                  neighbor 192.0.2.1 remote-as 64496\n\
                  neighbor 192.0.2.1 timers 3 9\n\
                  neighbor 192.0.2.1 timers connect 1\n\
                  neighbor 192.0.2.1 timers delayopen 10\n\
                  address-family ipv4 unicast\n\
                   neighbor 192.0.2.1 activate\n\
                  exit-address-family\n!\n";
    let imported =
        import_source(SourceFormat::Frr, "frr-connect-timer.conf", source).expect("translates");
    let doc: toml::Value = toml::from_str(&imported.config_toml).expect("valid toml");
    let n = &doc["neighbors"].as_array().expect("neighbors")[0];
    assert_eq!(n["hold_time"].as_integer(), Some(9));
    let [warning] = imported.report.warnings.as_slice() else {
        panic!(
            "only the longer waits are reported: {:?}",
            imported.report.warnings
        );
    };
    assert!(warning.contains("doubles this wait"), "{warning}");
    assert!(
        imported
            .report
            .skipped
            .iter()
            .all(|s| !s.stanza.contains("timers connect")),
        "{:?}",
        imported.report.skipped
    );
    assert_eq!(n["connect_retry_time"].as_integer(), Some(1));
    assert!(
        imported
            .report
            .skipped
            .iter()
            .any(|s| s.stanza.contains("timers delayopen")),
        "{:?}",
        imported.report.skipped
    );
    assert_eq!(imported.report.exit_code, 2);

    let only_connect = "router bgp 65000\n\
                        bgp router-id 192.0.2.10\n\
                        neighbor 192.0.2.1 remote-as 64496\n\
                        neighbor 192.0.2.1 timers connect 1\n!\n";
    let imported = import_source(SourceFormat::Frr, "frr-connect-only.conf", only_connect)
        .expect("translates");
    let doc: toml::Value = toml::from_str(&imported.config_toml).expect("valid toml");
    let n = &doc["neighbors"].as_array().expect("neighbors")[0];
    assert_eq!(n["hold_time"].as_integer(), Some(180));
    assert_eq!(imported.report.exit_code, 2);
}

#[test]
fn frr_instance_timers_apply_only_without_neighbor_or_group_hold() {
    let parse_neighbor_hold = |source: &str, address: &str| -> Option<i64> {
        let imported = import_source(SourceFormat::Frr, "frr-instance-timers.conf", source)
            .expect("translates");
        let doc: toml::Value = toml::from_str(&imported.config_toml).expect("valid toml");
        doc["neighbors"]
            .as_array()
            .expect("neighbors")
            .iter()
            .find(|neighbor| neighbor["address"].as_str() == Some(address))
            .and_then(|neighbor| neighbor.get("hold_time"))
            .and_then(toml::Value::as_integer)
    };

    let before = "router bgp 65000\n\
                  bgp router-id 192.0.2.10\n\
                  timers bgp 60 180\n\
                  neighbor 192.0.2.1 remote-as 64496\n!\n";
    assert_eq!(parse_neighbor_hold(before, "192.0.2.1"), Some(180));
    let imported =
        import_source(SourceFormat::Frr, "frr-instance-before.conf", before).expect("translates");
    assert!(
        imported.report.warnings.is_empty(),
        "{:?}",
        imported.report.warnings
    );
    assert_eq!(imported.report.exit_code, 0);

    let after = "router bgp 65000\n\
                 bgp router-id 192.0.2.10\n\
                 neighbor 192.0.2.1 remote-as 64496\n\
                 timers bgp 60 180\n!\n";
    assert_eq!(parse_neighbor_hold(after, "192.0.2.1"), Some(180));

    let neighbor_override = "router bgp 65000\n\
                             bgp router-id 192.0.2.10\n\
                             timers bgp 60 180\n\
                             neighbor 192.0.2.1 remote-as 64496\n\
                             neighbor 192.0.2.1 timers 30 90\n!\n";
    assert_eq!(
        parse_neighbor_hold(neighbor_override, "192.0.2.1"),
        Some(90)
    );

    let group_override = "router bgp 65000\n\
                          bgp router-id 192.0.2.10\n\
                          timers bgp 60 180\n\
                          neighbor G peer-group\n\
                          neighbor G timers 30 90\n\
                          neighbor 192.0.2.1 remote-as 64496\n\
                          neighbor 192.0.2.1 peer-group G\n!\n";
    let imported = import_source(SourceFormat::Frr, "frr-instance-group.conf", group_override)
        .expect("translates");
    let doc: toml::Value = toml::from_str(&imported.config_toml).expect("valid toml");
    assert_eq!(doc["peer_groups"]["G"]["hold_time"].as_integer(), Some(90));
    let neighbor = &doc["neighbors"].as_array().expect("neighbors")[0];
    assert!(
        neighbor.get("hold_time").is_none(),
        "group hold must win without a neighbor override: {neighbor}"
    );

    let group_without_hold = "router bgp 65000\n\
                              bgp router-id 192.0.2.10\n\
                              timers bgp 60 180\n\
                              neighbor G peer-group\n\
                              neighbor 192.0.2.1 remote-as 64496\n\
                              neighbor 192.0.2.1 peer-group G\n!\n";
    assert_eq!(
        parse_neighbor_hold(group_without_hold, "192.0.2.1"),
        Some(180)
    );
}

#[test]
fn frr_ipv6_only_sets_disable_ipv4_unicast() {
    let source = "router bgp 65000\n\
                  bgp router-id 192.0.2.10\n\
                  no bgp default ipv4-unicast\n\
                  neighbor 2001:db8::1 remote-as 64501\n\
                  address-family ipv6 unicast\n\
                   neighbor 2001:db8::1 activate\n\
                  exit-address-family\n!\n";
    let imported =
        import_source(SourceFormat::Frr, "frr-ipv6-only.conf", source).expect("translates");
    let doc: toml::Value = toml::from_str(&imported.config_toml).expect("valid toml");
    let n = &doc["neighbors"].as_array().expect("neighbors")[0];
    assert_eq!(n["families"][0].as_str(), Some("ipv6_unicast"));
    assert_eq!(n["families"].as_array().map(Vec::len), Some(1));
    assert_eq!(n["disable_ipv4_unicast"].as_bool(), Some(true));
    assert!(imported.report.warnings.is_empty());
    assert_eq!(imported.report.exit_code, 0);
}

#[test]
fn frr_no_neighbor_activate_removes_ipv4_family_and_disables_fallback() {
    let source = "router bgp 65000\n\
                  bgp router-id 192.0.2.10\n\
                  neighbor 2001:db8::1 remote-as 64501\n\
                  address-family ipv4 unicast\n\
                   no neighbor 2001:db8::1 activate\n\
                  exit-address-family\n\
                  address-family ipv6 unicast\n\
                   neighbor 2001:db8::1 activate\n\
                  exit-address-family\n!\n";
    let imported =
        import_source(SourceFormat::Frr, "frr-no-ipv4-activate.conf", source).expect("translates");
    let doc: toml::Value = toml::from_str(&imported.config_toml).expect("valid toml");
    let n = &doc["neighbors"].as_array().expect("neighbors")[0];
    assert_eq!(n["families"][0].as_str(), Some("ipv6_unicast"));
    assert_eq!(n["families"].as_array().map(Vec::len), Some(1));
    assert_eq!(n["disable_ipv4_unicast"].as_bool(), Some(true));
    assert!(imported.report.warnings.is_empty());
    assert_eq!(imported.report.exit_code, 0);
}

#[test]
fn ipv6_only_sources_disable_implicit_ipv4_in_bird_and_gobgp() {
    let bird = "router id 192.0.2.10;\n\
                protocol bgp v6only {\n\
                  local as 65000;\n\
                  neighbor 2001:db8::1 as 65001;\n\
                  ipv6;\n\
                }\n";
    let imported =
        import_source(SourceFormat::Bird, "bird-ipv6-only.conf", bird).expect("translates");
    let doc: toml::Value = toml::from_str(&imported.config_toml).expect("valid toml");
    let n = &doc["neighbors"].as_array().expect("neighbors")[0];
    assert_eq!(n["families"][0].as_str(), Some("ipv6_unicast"));
    assert_eq!(n["families"].as_array().map(Vec::len), Some(1));
    assert_eq!(n["disable_ipv4_unicast"].as_bool(), Some(true));
    assert_eq!(imported.report.exit_code, 0);

    let gobgp = r#"
[global.config]
as = 65000
router-id = "192.0.2.10"

[[neighbors]]
[neighbors.config]
neighbor-address = "2001:db8::1"
peer-as = 65001
[[neighbors.afi-safis]]
[neighbors.afi-safis.config]
afi-safi-name = "ipv6-unicast"
"#;
    let imported =
        import_source(SourceFormat::Gobgp, "gobgp-ipv6-only.toml", gobgp).expect("translates");
    let doc: toml::Value = toml::from_str(&imported.config_toml).expect("valid toml");
    let n = &doc["neighbors"].as_array().expect("neighbors")[0];
    assert_eq!(n["families"][0].as_str(), Some("ipv6_unicast"));
    assert_eq!(n["families"].as_array().map(Vec::len), Some(1));
    assert_eq!(n["disable_ipv4_unicast"].as_bool(), Some(true));
    assert_eq!(imported.report.exit_code, 0);
}

#[test]
fn frr_member_deactivation_stays_through_group_inheritance() {
    let source = "router bgp 65000\n\
                  bgp router-id 192.0.2.10\n\
                  neighbor G peer-group\n\
                  neighbor G remote-as 65000\n\
                  neighbor 192.0.2.1 peer-group G\n\
                  address-family ipv6 unicast\n\
                   neighbor G activate\n\
                  exit-address-family\n\
                  address-family ipv4 unicast\n\
                   no neighbor 192.0.2.1 activate\n\
                  exit-address-family\n!\n";
    let imported =
        import_source(SourceFormat::Frr, "frr-member-deactivate.conf", source).expect("translates");
    assert!(
        imported.report.warnings.is_empty(),
        "{:?}",
        imported.report.warnings
    );
    assert_eq!(imported.report.exit_code, 0);
    let doc: toml::Value = toml::from_str(&imported.config_toml).expect("valid toml");
    assert!(
        doc["peer_groups"]["G"].get("families").is_none(),
        "group must not re-add the member's deactivated family: {}",
        imported.config_toml
    );
    let n = &doc["neighbors"].as_array().expect("neighbors")[0];
    assert_eq!(
        n["families"]
            .as_array()
            .expect("families")
            .iter()
            .map(|v| v.as_str().expect("str"))
            .collect::<Vec<_>>(),
        vec!["ipv6_unicast"]
    );
    assert_eq!(n["disable_ipv4_unicast"].as_bool(), Some(true));
}

#[test]
fn frr_group_deactivation_updates_current_members_and_order_is_member_override() {
    let base = "router bgp 65000\n\
                bgp router-id 192.0.2.10\n\
                neighbor G peer-group\n\
                neighbor G remote-as 65000\n\
                neighbor 192.0.2.1 peer-group G\n\
                address-family ipv6 unicast\n\
                 neighbor G activate\n\
                exit-address-family\n\
                address-family ipv4 unicast\n";
    let tail = " exit-address-family\n!\n";
    let group_clears =
        format!("{base}  neighbor 192.0.2.1 activate\n  no neighbor G activate\n{tail}");
    let imported = import_source(SourceFormat::Frr, "frr-group-clears.conf", &group_clears)
        .expect("translates");
    assert!(
        imported.report.warnings.is_empty(),
        "{:?}",
        imported.report.warnings
    );
    assert_eq!(imported.report.exit_code, 0);
    let doc: toml::Value = toml::from_str(&imported.config_toml).expect("valid toml");
    assert_eq!(
        doc["peer_groups"]["G"]["families"]
            .as_array()
            .expect("group families")
            .iter()
            .map(|v| v.as_str().expect("str"))
            .collect::<Vec<_>>(),
        vec!["ipv6_unicast"]
    );
    let n = &doc["neighbors"].as_array().expect("neighbors")[0];
    assert_eq!(
        n["families"]
            .as_array()
            .expect("neighbor families")
            .iter()
            .map(|v| v.as_str().expect("str"))
            .collect::<Vec<_>>(),
        vec!["ipv6_unicast"]
    );

    let member_override =
        format!("{base}  no neighbor G activate\n  neighbor 192.0.2.1 activate\n{tail}");
    let imported = import_source(
        SourceFormat::Frr,
        "frr-member-override.conf",
        &member_override,
    )
    .expect("translates");
    assert!(
        imported.report.warnings.is_empty(),
        "{:?}",
        imported.report.warnings
    );
    assert_eq!(imported.report.exit_code, 0);
    let doc: toml::Value = toml::from_str(&imported.config_toml).expect("valid toml");
    let n = &doc["neighbors"].as_array().expect("neighbors")[0];
    assert_eq!(
        n["families"]
            .as_array()
            .expect("neighbor families")
            .iter()
            .map(|v| v.as_str().expect("str"))
            .collect::<Vec<_>>(),
        vec!["ipv6_unicast", "ipv4_unicast"]
    );
}

#[test]
fn frr_canonical_ipv6_deactivation_applies_to_the_same_neighbor() {
    let source = "router bgp 65000\n\
                  bgp router-id 192.0.2.10\n\
                  neighbor 2001:db8::1 remote-as 65000\n\
                  address-family ipv4 unicast\n\
                   no neighbor 2001:0db8::1 activate\n\
                  exit-address-family\n\
                  address-family ipv6 unicast\n\
                   neighbor 2001:db8::1 activate\n\
                  exit-address-family\n!\n";
    let imported =
        import_source(SourceFormat::Frr, "frr-canonical-v6.conf", source).expect("translates");
    assert!(
        imported.report.warnings.is_empty(),
        "{:?}",
        imported.report.warnings
    );
    assert_eq!(imported.report.exit_code, 0);
    let doc: toml::Value = toml::from_str(&imported.config_toml).expect("valid toml");
    let n = &doc["neighbors"].as_array().expect("neighbors")[0];
    assert_eq!(n["address"].as_str(), Some("2001:db8::1"));
    assert_eq!(
        n["families"]
            .as_array()
            .expect("families")
            .iter()
            .map(|v| v.as_str().expect("str"))
            .collect::<Vec<_>>(),
        vec!["ipv6_unicast"]
    );
    assert_eq!(n["disable_ipv4_unicast"].as_bool(), Some(true));
}

#[test]
fn frr_bang_and_nested_exit_preserve_the_bgp_block() {
    let source = "router bgp 65000\n\
                  bgp router-id 192.0.2.10\n\
                  neighbor 192.0.2.1 remote-as 64496\n\
                  bmp targets bmp1\n\
                   bmp connect 192.0.2.10 port 1789\n\
                  exit\n\
                  !\n\
                  address-family ipv6 unicast\n\
                   neighbor 192.0.2.1 activate\n\
                  exit-address-family\n\
                  exit\n\
                  !\n\
                  interface lo\n\
                   ip address 192.0.2.10/32\n\
                  exit\n\
                  !\n\
                  router bgp 65000\n\
                  bgp router-id 192.0.2.10\n\
                  neighbor 192.0.2.2 remote-as 64497\n\
                  address-family ipv6 unicast\n\
                   neighbor 192.0.2.2 activate\n\
                  exit-address-family\n\
                  exit\n";
    let imported = import_source(SourceFormat::Frr, "frr-nested.conf", source).expect("translates");
    let doc: toml::Value = toml::from_str(&imported.config_toml).expect("valid toml");
    let neighbors = doc["neighbors"].as_array().expect("neighbors");
    assert_eq!(neighbors.len(), 2, "{}", imported.config_toml);
    for neighbor in neighbors {
        let families: Vec<&str> = neighbor["families"]
            .as_array()
            .expect("families")
            .iter()
            .map(|v| v.as_str().expect("str"))
            .collect();
        assert_eq!(families, vec!["ipv6_unicast", "ipv4_unicast"]);
    }
    assert_eq!(imported.report.exit_code, 2);
    assert!(
        imported
            .report
            .skipped
            .iter()
            .any(|skip| skip.stanza.contains("bmp targets bmp1")),
        "{:?}",
        imported.report.skipped
    );
}

#[test]
fn bird_template_family_resolves_before_default_warning() {
    let source = "router id 192.0.2.10;\n\
                  template bgp t {\n\
                    local as 65000;\n\
                    ipv6;\n\
                  }\n\
                  protocol bgp p from t {\n\
                    neighbor 2001:db8::1 as 65000;\n\
                    ipv4 multicast;\n\
                  }\n";
    let imported =
        import_source(SourceFormat::Bird, "bird-template-v6.conf", source).expect("translates");
    assert!(
        imported
            .report
            .warnings
            .iter()
            .all(|warning| !warning.contains("default families")),
        "{:?}",
        imported.report.warnings
    );
    let doc: toml::Value = toml::from_str(&imported.config_toml).expect("valid toml");
    let n = &doc["neighbors"].as_array().expect("neighbors")[0];
    assert_eq!(n["peer_group"].as_str(), Some("t"));
    assert_eq!(n["disable_ipv4_unicast"].as_bool(), Some(true));
    assert_eq!(
        doc["peer_groups"]["t"]["families"][0].as_str(),
        Some("ipv6_unicast")
    );
}

#[test]
fn gobgp_numbered_ipv6_neighbor_without_afi_safis_is_ipv6_only() {
    let source = r#"
[global.config]
as = 65000
router-id = "192.0.2.10"

[[neighbors]]
[neighbors.config]
neighbor-address = "2001:db8::1"
peer-as = 65000
"#;
    let imported =
        import_source(SourceFormat::Gobgp, "gobgp-v6-default.toml", source).expect("translates");
    assert!(
        imported.report.warnings.is_empty(),
        "{:?}",
        imported.report.warnings
    );
    assert_eq!(imported.report.exit_code, 0);
    let doc: toml::Value = toml::from_str(&imported.config_toml).expect("valid toml");
    let n = &doc["neighbors"].as_array().expect("neighbors")[0];
    assert_eq!(
        n["families"]
            .as_array()
            .expect("families")
            .iter()
            .map(|v| v.as_str().expect("str"))
            .collect::<Vec<_>>(),
        vec!["ipv6_unicast"]
    );
    assert_eq!(n["disable_ipv4_unicast"].as_bool(), Some(true));

    let explicit_ipv4 = source.replace(
        "peer-as = 65000\n",
        "peer-as = 65000\n[[neighbors.afi-safis]]\n[neighbors.afi-safis.config]\nafi-safi-name = \"ipv4-unicast\"\n",
    );
    let imported =
        import_source(SourceFormat::Gobgp, "gobgp-v6-v4.toml", &explicit_ipv4).expect("translates");
    let doc: toml::Value = toml::from_str(&imported.config_toml).expect("valid toml");
    let n = &doc["neighbors"].as_array().expect("neighbors")[0];
    assert_eq!(n["families"][0].as_str(), Some("ipv4_unicast"));
    assert!(n.get("disable_ipv4_unicast").is_none());
    assert_eq!(imported.report.exit_code, 0);

    let inherited = r#"
[global.config]
as = 65000
router-id = "192.0.2.10"

[[peer-groups]]
[peer-groups.config]
peer-group-name = "G"
peer-as = 65001
[[peer-groups.afi-safis]]
[peer-groups.afi-safis.config]
afi-safi-name = "ipv6-unicast"

[[neighbors]]
[neighbors.config]
neighbor-address = "2001:db8::2"
peer-group = "G"
"#;
    let imported =
        import_source(SourceFormat::Gobgp, "gobgp-v6-group.toml", inherited).expect("translates");
    assert_eq!(imported.report.exit_code, 0);
    let doc: toml::Value = toml::from_str(&imported.config_toml).expect("valid toml");
    let n = &doc["neighbors"].as_array().expect("neighbors")[0];
    assert_eq!(n["peer_group"].as_str(), Some("G"));
    assert_eq!(n["disable_ipv4_unicast"].as_bool(), Some(true));
}

#[test]
fn frr_repeated_peer_group_binding_preserves_member_families() {
    let first = "router bgp 65000\n\
                 bgp router-id 192.0.2.10\n\
                 neighbor G peer-group\n\
                 neighbor G remote-as 65000\n\
                 neighbor 192.0.2.1 peer-group G\n\
                 address-family ipv6 unicast\n\
                  neighbor G activate\n\
                 exit-address-family\n\
                 address-family ipv4 unicast\n\
                  no neighbor 192.0.2.1 activate\n\
                 exit-address-family\n\
                 neighbor 192.0.2.1 peer-group G\n";
    let second_block = format!("{first}exit\nrouter bgp 65000\n neighbor 192.0.2.1 peer-group G\n");
    for (label, source) in [
        ("same block", first.to_owned()),
        ("second block", second_block),
    ] {
        let imported =
            import_source(SourceFormat::Frr, "frr-repeat-bind.conf", &source).expect("translates");
        assert!(
            imported.report.warnings.is_empty(),
            "{label}: {:?}",
            imported.report.warnings
        );
        assert_eq!(imported.report.exit_code, 0, "{label}");
        let doc: toml::Value = toml::from_str(&imported.config_toml).expect("valid toml");
        let n = &doc["neighbors"].as_array().expect("neighbors")[0];
        assert_eq!(
            n["families"]
                .as_array()
                .expect("families")
                .iter()
                .map(|v| v.as_str().expect("str"))
                .collect::<Vec<_>>(),
            vec!["ipv6_unicast"],
            "{label}: {}",
            imported.config_toml
        );
        assert_eq!(n["disable_ipv4_unicast"].as_bool(), Some(true), "{label}");
    }
}

#[test]
fn ipv4_mapped_neighbor_addresses_normalize_with_warning_for_all_formats() {
    let gobgp = r#"
[global.config]
as = 65000
router-id = "192.0.2.10"

[[neighbors]]
[neighbors.config]
neighbor-address = "::ffff:192.0.2.1"
peer-as = 65000
"#;
    let imported =
        import_source(SourceFormat::Gobgp, "gobgp-mapped.toml", gobgp).expect("translates");
    assert_eq!(imported.report.exit_code, 2);
    assert!(
        imported
            .report
            .warnings
            .iter()
            .any(|w| { w.contains("IPv4-mapped IPv6") && w.contains("192.0.2.1") }),
        "{:?}",
        imported.report.warnings
    );
    let doc: toml::Value = toml::from_str(&imported.config_toml).expect("valid toml");
    let n = &doc["neighbors"].as_array().expect("neighbors")[0];
    assert_eq!(n["address"].as_str(), Some("192.0.2.1"));
    assert!(n.get("families").is_none(), "{n}");
    assert!(n.get("disable_ipv4_unicast").is_none(), "{n}");

    let frr = "router bgp 65000\n\
               bgp router-id 192.0.2.10\n\
               neighbor ::ffff:192.0.2.1 remote-as 65000\n";
    let imported = import_source(SourceFormat::Frr, "frr-mapped.conf", frr).expect("translates");
    assert_eq!(imported.report.exit_code, 2);
    assert!(
        imported
            .report
            .warnings
            .iter()
            .any(|w| { w.contains("IPv4-mapped IPv6") && w.contains("192.0.2.1") }),
        "{:?}",
        imported.report.warnings
    );
    let doc: toml::Value = toml::from_str(&imported.config_toml).expect("valid toml");
    let n = &doc["neighbors"].as_array().expect("neighbors")[0];
    assert_eq!(n["address"].as_str(), Some("192.0.2.1"));

    let bird = "router id 192.0.2.10;\n\
                protocol bgp mapped {\n\
                  local as 65000;\n\
                  neighbor ::ffff:192.0.2.1 as 65000;\n\
                  ipv4;\n\
                }\n";
    let imported = import_source(SourceFormat::Bird, "bird-mapped.conf", bird).expect("translates");
    assert_eq!(imported.report.exit_code, 2);
    let doc: toml::Value = toml::from_str(&imported.config_toml).expect("valid toml");
    let n = &doc["neighbors"].as_array().expect("neighbors")[0];
    assert_eq!(n["address"].as_str(), Some("192.0.2.1"));
}

#[test]
fn ipv4_mapped_and_plain_neighbors_report_the_duplicate() {
    let gobgp = r#"
[global.config]
as = 65000
router-id = "192.0.2.10"

[[neighbors]]
[neighbors.config]
neighbor-address = "::ffff:192.0.2.1"
peer-as = 65000

[[neighbors]]
[neighbors.config]
neighbor-address = "192.0.2.1"
peer-as = 65000
"#;
    let imported =
        import_source(SourceFormat::Gobgp, "gobgp-mapped-dup.toml", gobgp).expect("translates");
    assert_eq!(imported.report.exit_code, 2);
    assert!(
        imported.report.warnings.iter().any(|w| {
            w.contains("duplicate neighbor 192.0.2.1")
                && w.contains("resolves to the same IP address")
        }),
        "{:?}",
        imported.report.warnings
    );
    let doc: toml::Value = toml::from_str(&imported.config_toml).expect("valid toml");
    let neighbors = doc["neighbors"].as_array().expect("neighbors");
    assert_eq!(neighbors.len(), 2);
    assert!(
        neighbors
            .iter()
            .all(|n| n["address"].as_str() == Some("192.0.2.1"))
    );
}

#[test]
fn frr_sibling_address_family_header_replaces_the_open_family() {
    let source = "router bgp 65000\n\
                  bgp router-id 192.0.2.10\n\
                  neighbor 192.0.2.1 remote-as 65000\n\
                  address-family ipv4 unicast\n\
                   no neighbor 192.0.2.1 activate\n\
                  !\n\
                  address-family ipv6 unicast\n\
                   neighbor 192.0.2.1 activate\n\
                  exit-address-family\n";
    let imported =
        import_source(SourceFormat::Frr, "frr-sibling-af.conf", source).expect("translates");
    assert!(
        imported.report.warnings.is_empty(),
        "{:?}",
        imported.report.warnings
    );
    assert_eq!(imported.report.exit_code, 0);
    let doc: toml::Value = toml::from_str(&imported.config_toml).expect("valid toml");
    let n = &doc["neighbors"].as_array().expect("neighbors")[0];
    assert_eq!(
        n["families"]
            .as_array()
            .expect("families")
            .iter()
            .map(|v| v.as_str().expect("str"))
            .collect::<Vec<_>>(),
        vec!["ipv6_unicast"]
    );
    assert_eq!(n["disable_ipv4_unicast"].as_bool(), Some(true));
}

#[test]
fn frr_unknown_address_family_header_stops_the_previous_family() {
    let source = "router bgp 65000\n\
                  bgp router-id 192.0.2.10\n\
                  neighbor 192.0.2.1 remote-as 65000\n\
                  address-family ipv4 unicast\n\
                   no neighbor 192.0.2.1 activate\n\
                  address-family ipv4 multicast\n\
                   neighbor 192.0.2.1 activate\n\
                  exit-address-family\n";
    let imported =
        import_source(SourceFormat::Frr, "frr-unknown-af.conf", source).expect("translates");
    assert_eq!(imported.report.exit_code, 2);
    assert!(
        imported
            .report
            .skipped
            .iter()
            .any(|s| s.stanza.contains("address-family ipv4 multicast")),
        "{:?}",
        imported.report.skipped
    );
    assert!(
        imported
            .report
            .warnings
            .iter()
            .any(|w| w.contains("192.0.2.1") && w.contains("leaves no address family active")),
        "{:?}",
        imported.report.warnings
    );
    let doc: toml::Value = toml::from_str(&imported.config_toml).expect("valid toml");
    let n = &doc["neighbors"].as_array().expect("neighbors")[0];
    assert!(n.get("families").is_none(), "{n}");
}

#[test]
fn frr_interface_neighbor_activation_is_reported_for_both_families() {
    let source = "router bgp 65001\n\
                  bgp router-id 10.0.0.1\n\
                  neighbor FABRIC peer-group\n\
                  neighbor FABRIC remote-as external\n\
                  neighbor swp1 interface peer-group FABRIC\n\
                  neighbor swp2 interface remote-as external\n\
                  neighbor 192.0.2.1 remote-as 65002\n\
                  address-family ipv4 unicast\n\
                   neighbor swp2 activate\n\
                   no neighbor swp2 activate\n\
                   neighbor FABRIC activate\n\
                  exit-address-family\n\
                  address-family ipv6 unicast\n\
                   neighbor swp1 activate\n\
                   neighbor swp2 activate\n\
                  exit-address-family\n";
    let imported = import_source(SourceFormat::Frr, "if.conf", source).expect("translates");
    assert_eq!(imported.report.exit_code, 2);
    for (stanza, guidance) in [
        (
            "neighbor swp2 activate",
            "carry the activation over by hand",
        ),
        (
            "no neighbor swp2 activate",
            "carry the deactivation over by hand",
        ),
        (
            "neighbor swp1 activate",
            "carry the activation over by hand",
        ),
    ] {
        let skip = imported
            .report
            .skipped
            .iter()
            .find(|s| s.stanza == stanza)
            .unwrap_or_else(|| panic!("missing skip for {stanza}: {:?}", imported.report.skipped));
        assert!(skip.guidance.contains(guidance), "{skip:?}");
        assert!(
            skip.guidance
                .contains("neither an imported IP neighbor nor a declared peer group"),
            "{skip:?}"
        );
        assert!(!skip.guidance.contains("FRR"), "{skip:?}");
    }
}

#[test]
fn frr_unusual_order_commands_are_reported() {
    let cases = [
        (
            "undeclared group activation",
            "router bgp 65000\n\
             bgp router-id 192.0.2.10\n\
             neighbor 192.0.2.1 remote-as 65000\n\
             address-family ipv6 unicast\n\
              neighbor G activate\n\
             exit-address-family\n\
             neighbor G peer-group\n\
             neighbor G remote-as 65000\n",
            "neighbor G activate",
        ),
        (
            "no router bgp",
            "router bgp 65000\n\
             bgp router-id 192.0.2.10\n\
             neighbor 192.0.2.1 remote-as 65000\n\
             no router bgp 65000\n",
            "no router bgp 65000",
        ),
        (
            "no neighbor peer-group",
            "router bgp 65000\n\
             bgp router-id 192.0.2.10\n\
             neighbor G peer-group\n\
             neighbor G remote-as 65000\n\
             neighbor 192.0.2.1 peer-group G\n\
             no neighbor 192.0.2.1 peer-group G\n",
            "no neighbor 192.0.2.1 peer-group G",
        ),
        (
            "no neighbor",
            "router bgp 65000\n\
             bgp router-id 192.0.2.10\n\
             neighbor 192.0.2.1 remote-as 65000\n\
             no neighbor 192.0.2.1\n",
            "no neighbor 192.0.2.1",
        ),
        (
            "different peer group",
            "router bgp 65000\n\
             bgp router-id 192.0.2.10\n\
             neighbor G1 peer-group\n\
             neighbor G1 remote-as 65000\n\
             neighbor G2 peer-group\n\
             neighbor G2 remote-as 65000\n\
             neighbor 192.0.2.1 peer-group G1\n\
             neighbor 192.0.2.1 peer-group G2\n",
            "neighbor 192.0.2.1 peer-group G2",
        ),
        (
            "remove and re-add peer",
            "router bgp 65000\n\
             bgp router-id 192.0.2.10\n\
             neighbor 192.0.2.1 remote-as 65000\n\
             no neighbor 192.0.2.1\n\
             neighbor 192.0.2.1 remote-as 65001\n",
            "no neighbor 192.0.2.1",
        ),
        (
            "remove and re-add group",
            "router bgp 65000\n\
             bgp router-id 192.0.2.10\n\
             neighbor G peer-group\n\
             neighbor G remote-as 65000\n\
             neighbor 192.0.2.1 peer-group G\n\
             no neighbor G\n\
             neighbor G peer-group\n\
             neighbor G remote-as 65000\n",
            "no neighbor G",
        ),
    ];
    for (label, source, expected_skip) in cases {
        let imported =
            import_source(SourceFormat::Frr, "frr-unusual.conf", source).expect("translates");
        assert_eq!(imported.report.exit_code, 2, "{label}");
        assert!(
            imported
                .report
                .skipped
                .iter()
                .any(|s| s.stanza.contains(expected_skip)),
            "{label}: expected skip {expected_skip:?}, got {:?}",
            imported.report.skipped
        );
    }
}

#[test]
fn bird_multicast_and_multiword_channels_are_skipped_not_unicast() {
    let source = "router id 192.0.2.1;\n\
                  protocol bgp foo {\n\
                    local as 65000;\n\
                    neighbor 192.0.2.2 as 65001;\n\
                    ipv4 multicast {\n\
                      import limit 100 action block;\n\
                    };\n\
                    ipv6 multicast;\n\
                  }\n";
    let imported =
        import_source(SourceFormat::Bird, "bird-mcast.conf", source).expect("translates");
    let doc: toml::Value = toml::from_str(&imported.config_toml).expect("valid toml");
    let n = &doc["neighbors"].as_array().expect("neighbors")[0];
    assert!(
        n.get("families").is_none(),
        "multicast channels must not emit unicast families: {n}"
    );
    assert!(
        n.get("max_prefixes_ipv4_unicast").is_none(),
        "multicast limit must not become ipv4_unicast limit: {n}"
    );
    assert!(
        n.get("max_prefix_action").is_none(),
        "multicast limit action must not leak onto neighbor: {n}"
    );
    assert!(
        imported
            .report
            .skipped
            .iter()
            .any(|s| s.stanza.contains("ipv4 multicast")),
        "{:?}",
        imported.report.skipped
    );
    assert!(
        imported
            .report
            .skipped
            .iter()
            .any(|s| s.stanza.contains("ipv6 multicast")),
        "{:?}",
        imported.report.skipped
    );
    assert_eq!(imported.report.exit_code, 2);
}

#[test]
fn bird_single_quoted_template_names_resolve_inheritance() {
    let source = "router id 192.0.2.1;\n\
                  template bgp 'base' {\n\
                    local as 65000;\n\
                    disabled;\n\
                    ipv4 { import limit 100 action block; };\n\
                  }\n\
                  template bgp child from base {}\n\
                  protocol bgp foo from 'child' {\n\
                    neighbor 192.0.2.2 as 65001;\n\
                  }\n";
    let imported =
        import_source(SourceFormat::Bird, "bird-quoted.conf", source).expect("translates");
    let doc: toml::Value = toml::from_str(&imported.config_toml).expect("valid toml");
    let child = &doc["peer_groups"]["child"];
    assert_eq!(child["admin_down"].as_bool(), Some(true));
    assert_eq!(child["max_prefixes_ipv4_unicast"].as_integer(), Some(100));
    assert_eq!(child["max_prefix_action"].as_str(), Some("block"));
    let n = &doc["neighbors"].as_array().expect("neighbors")[0];
    assert_eq!(n["peer_group"].as_str(), Some("child"));
    assert!(
        imported.report.warnings.is_empty(),
        "{:?}",
        imported.report.warnings
    );
    assert!(
        imported.report.skipped.is_empty(),
        "{:?}",
        imported.report.skipped
    );
    assert_eq!(imported.report.exit_code, 0);
}

#[test]
fn bird_neighbor_port_translates_and_local_port_warns() {
    let source = "router id 192.0.2.10;\n\
                  protocol bgp p_port {\n\
                    local 192.0.2.10 port 1179 as 65500;\n\
                    neighbor 192.0.2.9 port 2179 as 64509;\n\
                    ipv4;\n\
                  }\n";
    let imported = import_source(SourceFormat::Bird, "port.conf", source).expect("translates");
    assert!(
        imported
            .report
            .warnings
            .iter()
            .any(|w| w.contains("p_port") && w.contains("port 1179")),
        "{:?}",
        imported.report.warnings
    );
    assert!(imported.config_toml.contains("remote_port = 2179"));
    assert_eq!(imported.report.exit_code, 2);
}

#[test]
fn frr_router_level_maximum_prefix_uses_the_ipv4_counter() {
    let base = "router bgp 65000\n\
                bgp router-id 192.0.2.10\n\
                neighbor 192.0.2.1 remote-as 64501\n";
    let import = |lines: &str| {
        let result = import_source(SourceFormat::Frr, "limits.conf", &format!("{base}{lines}"))
            .expect("translates");
        assert_eq!(result.report.exit_code, 0, "{:?}", result.report);
        toml::from_str::<toml::Value>(&result.config_toml).unwrap()
    };
    let limit = "neighbor 192.0.2.1 maximum-prefix 50000\n";
    let root = import(limit);
    assert_eq!(
        root,
        import(&format!("address-family ipv4 unicast\n{limit}"))
    );
    let peer = &root["neighbors"][0];
    assert_eq!(peer["max_prefixes_ipv4_unicast"].as_integer(), Some(50000));
    assert!(peer.get("max_prefixes_ipv6_unicast").is_none());
    let both = import(&format!(
        "{limit}address-family ipv6 unicast\n\
         neighbor 192.0.2.1 activate\n\
         neighbor 192.0.2.1 maximum-prefix 100\n\
         exit-address-family\n\
         neighbor 192.0.2.1 maximum-prefix 200\n"
    ));
    let peer = &both["neighbors"][0];
    assert_eq!(peer["max_prefixes_ipv4_unicast"].as_integer(), Some(200));
    assert_eq!(peer["max_prefixes_ipv6_unicast"].as_integer(), Some(100));
}

#[test]
fn frr_force_warns_about_the_counter_change_only_for_the_effective_limit() {
    let source = "router bgp 65000\n\
                  bgp router-id 192.0.2.10\n\
                  neighbor 192.0.2.1 remote-as 64501\n\
                  neighbor 192.0.2.1 soft-reconfiguration inbound\n\
                  neighbor 192.0.2.1 maximum-prefix 100 force\n";
    let result = import_source(SourceFormat::Frr, "limits.conf", source).unwrap();
    assert!(result.report.warnings.iter().any(|w| {
        w.contains("filtered routes")
            && w.contains("accepted routes")
            && w.contains("max_prefixes_received_ipv4_unicast")
    }));
    let replaced = format!("{source}neighbor 192.0.2.1 maximum-prefix 200 restart 5\n");
    let result = import_source(SourceFormat::Frr, "limits.conf", &replaced).unwrap();
    let warnings = result.report.warnings;
    assert!(warnings.iter().any(|w| w.contains("restart 5")));
    assert!(warnings.iter().all(|w| !w.contains("filtered")));
}

#[test]
fn frr_route_server_requires_transparency_and_separate_role_settings() {
    for (mode, strict) in [(" strict-mode", true), ("", false)] {
        let source = format!(
            "router bgp 65000\n\
             bgp router-id 192.0.2.10\n\
             neighbor 192.0.2.1 remote-as 64501\n\
             neighbor 192.0.2.1 route-server-client\n\
             neighbor 192.0.2.1 local-role rs-server{mode}\n\
             neighbor 192.0.2.1 maximum-prefix 50000\n"
        );
        let report = import_source(SourceFormat::Frr, "rs.conf", &source)
            .unwrap()
            .report;
        assert_eq!(report.exit_code, 2);
        let skips = report.skipped;
        assert_eq!(skips.len(), 2);
        assert_eq!(skips[0].line, Some(4));
        assert!(skips[0].guidance.contains("route_server_client = true"));
        assert!(skips[0].guidance.contains("rs_control_communities = false"));
        assert_eq!(skips[1].line, Some(5));
        assert!(skips[1].guidance.contains("role = \"route_server\""));
        assert!(
            skips[1]
                .guidance
                .contains(&format!("strict_role = {strict}"))
        );
        assert!(
            skips
                .iter()
                .all(|s| s.guidance.contains("before enabling exports"))
        );
    }
}

#[test]
fn frr_maximum_prefix_warning_only_and_trailing_options() {
    let source = "router bgp 65500\n\
                  bgp router-id 192.0.2.10\n\
                  no bgp default ipv4-unicast\n\
                  neighbor 192.0.2.1 remote-as 64501\n\
                  neighbor 192.0.2.2 remote-as 64502\n\
                  neighbor 192.0.2.3 remote-as 64503\n\
                  address-family ipv4 unicast\n\
                   neighbor 192.0.2.1 activate\n\
                   neighbor 192.0.2.1 maximum-prefix 100 warning-only\n\
                   neighbor 192.0.2.2 activate\n\
                   neighbor 192.0.2.2 maximum-prefix 200 80 warning-only\n\
                   neighbor 192.0.2.3 activate\n\
                   neighbor 192.0.2.3 maximum-prefix 300 restart 5\n\
                  exit-address-family\n!\n";
    let imported = import_source(SourceFormat::Frr, "frr-limits.conf", source).expect("translates");
    let toml = &imported.config_toml;
    let doc: toml::Value = toml::from_str(toml).unwrap();
    for (index, bound) in [(0, 100), (1, 200)] {
        let peer = &doc["neighbors"][index];
        assert_eq!(peer["max_prefixes_ipv4_unicast"].as_integer(), Some(bound));
        assert_eq!(peer["max_prefix_action"].as_str(), Some("warning"));
    }
    assert!(
        imported
            .report
            .warnings
            .iter()
            .any(|w| w.contains("192.0.2.2") && w.contains("80")),
        "{:?}",
        imported.report.warnings
    );
    assert!(
        imported
            .report
            .warnings
            .iter()
            .any(|w| w.contains("192.0.2.3") && w.contains("restart 5")),
        "{:?}",
        imported.report.warnings
    );
    assert_eq!(imported.report.exit_code, 2);
}

#[test]
fn gobgp_afi_safi_untranslated_settings_report_each_and_exit_two() {
    let source = r#"
[global.config]
as = 64500
router-id = "192.0.2.10"

[[neighbors]]
[neighbors.config]
neighbor-address = "192.0.2.1"
peer-as = 64496
[[neighbors.afi-safis]]
[neighbors.afi-safis.config]
afi-safi-name = "ipv4-unicast"
extra-flag = true
[neighbors.afi-safis.prefix-limit.config]
max-prefixes = 1000
shutdown-threshold-pct = 80
restart-timer = 60
[neighbors.afi-safis.prefix-limit.state]
prefixes-received = 0
[neighbors.afi-safis.add-paths.config]
receive = true
send-max = 4
[neighbors.afi-safis.mp-graceful-restart.config]
enabled = true
[neighbors.afi-safis.long-lived-graceful-restart.config]
enabled = true
[neighbors.afi-safis.apply-policy.config]
import-policy-list = ["p1"]
"#;
    let imported =
        import_source(SourceFormat::Gobgp, "gobgp-afi-safi.toml", source).expect("translates");
    let doc: toml::Value = toml::from_str(&imported.config_toml).expect("valid toml");
    let n = &doc["neighbors"].as_array().expect("neighbors")[0];
    assert_eq!(
        n["max_prefixes_received_ipv4_unicast"].as_integer(),
        Some(1000)
    );
    assert_eq!(imported.report.exit_code, 2);

    let stanzas: Vec<&str> = imported
        .report
        .skipped
        .iter()
        .map(|s| s.stanza.as_str())
        .collect();
    for expected in [
        "config.extra-flag",
        "prefix-limit.config.shutdown-threshold-pct",
        "prefix-limit.config.restart-timer",
        "prefix-limit.state",
        "add-paths",
        "mp-graceful-restart",
        "long-lived-graceful-restart",
        "apply-policy",
    ] {
        assert!(
            stanzas.iter().any(|s| s.contains(expected)),
            "missing skip for {expected:?} in {stanzas:?}"
        );
    }
    let pct_skip = imported
        .report
        .skipped
        .iter()
        .find(|s| s.stanza.contains("shutdown-threshold-pct"))
        .expect("shutdown-threshold-pct skip");
    assert!(
        pct_skip.guidance.contains("max_prefix_warning_percent"),
        "{pct_skip:?}"
    );
    let policy_skip = imported
        .report
        .skipped
        .iter()
        .find(|s| s.stanza.contains("apply-policy"))
        .expect("apply-policy skip");
    assert!(policy_skip.guidance.contains(".rpol"), "{policy_skip:?}");
}

#[test]
fn bird_no_channel_warns_only_when_not_inherited() {
    let source = "router id 192.0.2.10;\n\
                  template bgp base { local as 65000; }\n\
                  protocol bgp idle from base { neighbor 192.0.2.1 as 65000; }\n\
                  protocol bgp active from base { neighbor 192.0.2.2 as 65000; ipv4; }";
    let report = import_source(SourceFormat::Bird, "channels.conf", source)
        .unwrap()
        .report;
    assert_eq!(report.exit_code, 2);
    assert_eq!(report.warnings.len(), 1);
    let warning = &report.warnings[0];
    assert!(warning.contains("protocol idle (line 3)"), "{warning}");
    assert!(warning.contains("cannot establish"), "{warning}");
    assert!(warning.contains("default families"), "{warning}");
    let inherited = source.replace("local as 65000;", "local as 65000; ipv4;");
    let report = import_source(SourceFormat::Bird, "channels.conf", &inherited)
        .unwrap()
        .report;
    assert_eq!(report.exit_code, 0);
}

#[test]
fn bird_evpn_only_is_an_unsupported_channel_not_an_absent_one() {
    for (template, member) in [("evpn;", ""), ("", "evpn { import all; };")] {
        let source = format!(
            "router id 192.0.2.10;\n\
             template bgp base {{ local as 65000; {template} }}\n\
             protocol bgp member from base {{ neighbor 192.0.2.1 as 65000; {member} }}"
        );
        let report = import_source(SourceFormat::Bird, "evpn.conf", &source)
            .unwrap()
            .report;
        assert_eq!(report.warnings.len(), 1, "{report:?}");
        assert!(report.warnings[0].contains("no supported ipv4/ipv6 unicast channel"));
        assert!(!report.warnings[0].contains("cannot establish"));
    }
}

#[test]
fn bird_unsupported_only_channels_warn_about_default_families() {
    let source = "router id 192.0.2.10;\n\
                  protocol bgp evpn_only {\n\
                    local as 65000;\n\
                    neighbor 192.0.2.1 as 65001;\n\
                    ipv4 multicast;\n\
                  }\n";
    let imported = import_source(SourceFormat::Bird, "bird-unsupported-family.conf", source)
        .expect("translates");
    let doc: toml::Value = toml::from_str(&imported.config_toml).expect("valid toml");
    let n = &doc["neighbors"].as_array().expect("neighbors")[0];
    assert!(n.get("families").is_none(), "{n}");
    assert!(
        imported.report.warnings.iter().any(|w| {
            w.contains("protocol evpn_only")
                && w.contains("no supported ipv4/ipv6 unicast channel")
                && w.contains("default families")
        }),
        "{:?}",
        imported.report.warnings
    );
    assert_eq!(imported.report.exit_code, 2);
}

#[test]
fn gobgp_unsupported_only_afi_safis_warn_about_default_families() {
    let source = r#"
[global.config]
as = 65000
router-id = "192.0.2.10"

[[neighbors]]
[neighbors.config]
neighbor-address = "192.0.2.1"
peer-as = 65000
[[neighbors.afi-safis]]
[neighbors.afi-safis.config]
afi-safi-name = "l2vpn-evpn"
"#;
    let imported = import_source(SourceFormat::Gobgp, "gobgp-unsupported-family.toml", source)
        .expect("translates");
    let doc: toml::Value = toml::from_str(&imported.config_toml).expect("valid toml");
    let n = &doc["neighbors"].as_array().expect("neighbors")[0];
    assert!(n.get("families").is_none(), "{n}");
    assert!(
        imported.report.warnings.iter().any(|w| {
            w.contains("192.0.2.1")
                && w.contains("no supported ipv4-unicast/ipv6-unicast family")
                && w.contains("default families")
        }),
        "{:?}",
        imported.report.warnings
    );
    assert_eq!(imported.report.exit_code, 2);
}

#[test]
fn gobgp_afi_safi_enabled_true_clean_and_false_or_non_bool_warn() {
    let clean = r#"
[global.config]
as = 64500
router-id = "192.0.2.10"

[[neighbors]]
[neighbors.config]
neighbor-address = "192.0.2.1"
peer-as = 64496
[[neighbors.afi-safis]]
[neighbors.afi-safis.config]
afi-safi-name = "ipv4-unicast"
enabled = true
"#;
    let imported =
        import_source(SourceFormat::Gobgp, "gobgp-enabled-true.toml", clean).expect("translates");
    assert!(
        imported.report.warnings.is_empty(),
        "{:?}",
        imported.report.warnings
    );
    assert!(
        imported.report.skipped.is_empty(),
        "{:?}",
        imported.report.skipped
    );
    assert_eq!(imported.report.exit_code, 0);

    let disabled_and_bad = r#"
[global.config]
as = 64500
router-id = "192.0.2.10"

[[neighbors]]
[neighbors.config]
neighbor-address = "192.0.2.1"
peer-as = 64496
[[neighbors.afi-safis]]
[neighbors.afi-safis.config]
afi-safi-name = "ipv4-unicast"
enabled = false
[[neighbors.afi-safis]]
[neighbors.afi-safis.config]
afi-safi-name = "ipv6-unicast"
enabled = "no"
"#;
    let imported = import_source(
        SourceFormat::Gobgp,
        "gobgp-enabled-false.toml",
        disabled_and_bad,
    )
    .expect("translates");
    assert_eq!(imported.report.exit_code, 2);
    assert!(
        imported.report.warnings.iter().any(|w| {
            w.contains("ipv4-unicast") && w.contains("enabled = false") && w.contains("OPEN")
        }),
        "{:?}",
        imported.report.warnings
    );
    assert!(
        imported
            .report
            .warnings
            .iter()
            .any(|w| w.contains("ipv6-unicast")
                && w.contains("enabled is a string, expected a boolean")),
        "{:?}",
        imported.report.warnings
    );
    let doc: toml::Value = toml::from_str(&imported.config_toml).expect("valid toml");
    let fams: Vec<&str> = doc["neighbors"].as_array().expect("neighbors")[0]["families"]
        .as_array()
        .expect("families")
        .iter()
        .map(|v| v.as_str().expect("str"))
        .collect();
    assert_eq!(fams, vec!["ipv4_unicast", "ipv6_unicast"]);
}

#[test]
fn gobgp_timers_non_table_and_extra_sections_report_and_exit_two() {
    let source = r#"
[global.config]
as = 64500
router-id = "192.0.2.10"

[[neighbors]]
timers = 30
[neighbors.config]
neighbor-address = "192.0.2.1"
peer-as = 64496

[[neighbors]]
[neighbors.config]
neighbor-address = "192.0.2.2"
peer-as = 64497
[neighbors.timers]
config = 30

[[neighbors]]
[neighbors.config]
neighbor-address = "192.0.2.3"
peer-as = 64498
[neighbors.timers.config]
hold-time = 90
[neighbors.timers.state]
negotiated-hold-time = 90
"#;
    let imported =
        import_source(SourceFormat::Gobgp, "gobgp-timers.toml", source).expect("translates");
    assert_eq!(imported.report.exit_code, 2);
    assert!(
        imported.report.warnings.iter().any(|w| {
            w.contains("192.0.2.1")
                && w.contains("timers is an integer, expected a table")
                && !w.contains("= 30")
        }),
        "{:?}",
        imported.report.warnings
    );
    assert!(
        imported.report.warnings.iter().any(|w| {
            w.contains("192.0.2.2")
                && w.contains("timers.config is an integer, expected a table")
                && !w.contains("= 30")
        }),
        "{:?}",
        imported.report.warnings
    );
    assert!(
        imported
            .report
            .skipped
            .iter()
            .any(|s| s.stanza.contains("192.0.2.3") && s.stanza.contains("timers.state")),
        "{:?}",
        imported.report.skipped
    );
    let doc: toml::Value = toml::from_str(&imported.config_toml).expect("valid toml");
    let n3 = doc["neighbors"]
        .as_array()
        .expect("neighbors")
        .iter()
        .find(|n| n["address"].as_str() == Some("192.0.2.3"))
        .expect("192.0.2.3");
    assert_eq!(n3["hold_time"].as_integer(), Some(90));
}

#[test]
fn gobgp_non_string_and_wrong_typed_structural_fields_warn_and_exit_two() {
    let source = r#"
[global.config]
as = 64500
router-id = 12345

[[peer-groups]]
[peer-groups.config]
peer-group-name = 456
peer-as = 64499

[[neighbors]]
afi-safis = "ipv4-unicast"
[neighbors.config]
neighbor-address = "192.0.2.1"
peer-as = 64496
description = 42
peer-group = ["ixp"]
auth-password = 99999

[[neighbors]]
[neighbors.config]
neighbor-address = 123
peer-as = 64497
"#;
    let imported =
        import_source(SourceFormat::Gobgp, "gobgp-bad-types.toml", source).expect("translates");
    assert_eq!(imported.report.exit_code, 2);
    for expected in [
        "global.config.router-id",
        "config.peer-group-name",
        "config.description",
        "config.peer-group",
        "config.auth-password",
        "afi-safis",
        "config.neighbor-address",
    ] {
        assert!(
            imported
                .report
                .warnings
                .iter()
                .any(|w| w.contains(expected)),
            "missing warning for {expected:?} in {:?}",
            imported.report.warnings
        );
    }
    assert!(
        imported
            .report
            .warnings
            .iter()
            .all(|w| !w.contains("99999")),
        "auth-password warning must never echo secret value: {:?}",
        imported.report.warnings
    );
    assert!(
        !imported.config_toml.contains("99999"),
        "emitted config must never contain auth-password value"
    );
}

#[test]
fn gobgp_container_type_warnings_never_leak_auth_password() {
    let cases = [
        (
            "single-bracket-neighbors.toml",
            3,
            "neighbors is a table",
            "SENTINEL-GOBGP-NEIGHBORS-SECRET",
            r#"
[global.config]
as = 64500
router-id = "192.0.2.10"

[neighbors.config]
neighbor-address = "192.0.2.1"
peer-as = 64496
auth-password = "SENTINEL-GOBGP-NEIGHBORS-SECRET"
"#,
        ),
        (
            "single-bracket-peer-groups.toml",
            2,
            "peer-groups is a table",
            "SENTINEL-GOBGP-GROUPS-SECRET",
            r#"
[global.config]
as = 64500
router-id = "192.0.2.10"

[peer-groups.config]
peer-group-name = "ixp"
peer-as = 64499
auth-password = "SENTINEL-GOBGP-GROUPS-SECRET"

[[neighbors]]
[neighbors.config]
neighbor-address = "192.0.2.1"
peer-as = 64496
"#,
        ),
        (
            "array-config.toml",
            2,
            "config is an array",
            "SENTINEL-GOBGP-ARRAY-CONFIG-SECRET",
            r#"
[global.config]
as = 64500
router-id = "192.0.2.10"

[[neighbors]]
config = [{ auth-password = "SENTINEL-GOBGP-ARRAY-CONFIG-SECRET" }]

[[neighbors]]
[neighbors.config]
neighbor-address = "192.0.2.2"
peer-as = 64496
"#,
        ),
    ];

    let dir = tempfile::tempdir().expect("tempdir");
    for (filename, code, entry, secret, source) in cases {
        let src = dir.path().join(filename);
        std::fs::write(&src, source).expect("write source");
        for json in [false, true] {
            let out = dir.path().join(format!("{filename}.{json}.out.toml"));
            let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_rbgp"));
            cmd.args(["config", "import", "--format", "gobgp"])
                .arg(&src)
                .arg("--out")
                .arg(&out);
            if json {
                cmd.arg("--json");
            }
            let output = cmd.output().expect("run rbgp config import");
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert_eq!(output.status.code(), Some(code), "{filename}: {stderr}");
            let report = if json && code == 2 { &stdout } else { &stderr };
            assert!(
                report
                    .lines()
                    .any(|line| line.contains(entry) && line.contains("<redacted>")),
                "{report}"
            );
            assert!(
                !stdout.contains(secret),
                "{filename} (json={json}): {stdout}"
            );
            assert!(
                !stderr.contains(secret),
                "{filename} (json={json}): {stderr}"
            );
            if code == 2 {
                let written = std::fs::read_to_string(&out).expect("translated config");
                assert!(
                    !written.contains(secret),
                    "{filename} (json={json}): secret leaked to emitted config:\n{written}"
                );
            }
        }
    }
}

#[test]
fn bird_and_frr_skips_never_leak_passwords() {
    let frr_secret_1 = "SENTINEL-FRR-ENABLE-SECRET";
    let frr_secret_2 = "SENTINEL-FRR-KEYSTRING-SECRET";
    let frr_secret_3 = "SENTINEL-FRR-NO-PASS-SECRET";
    let frr_source = format!(
        "enable secret 5 {frr_secret_1}\n\
         !\n\
         key chain BGP-KEYS\n \
          key 1\n  \
           key-string {frr_secret_2}\n\
         !\n\
         router bgp 64500\n \
          bgp router-id 192.0.2.10\n \
          neighbor 192.0.2.1 remote-as 64496\n \
          no neighbor 192.0.2.1 password {frr_secret_3}\n\
         !\n"
    );

    let bird_secret_1 = "SENTINEL-BIRD-TOP-SECRET";
    let bird_secret_2 = "SENTINEL-BIRD-CHAN-SECRET";
    let bird_source = format!(
        "router id 192.0.2.10;\n\
         password \"{bird_secret_1}\";\n\
         protocol bgp p1 {{\n\
           local as 64500;\n\
           neighbor 192.0.2.1 as 64496;\n\
           ipv4 {{\n\
             password \"{bird_secret_2}\";\n\
           }};\n\
         }}\n"
    );

    let dir = tempfile::tempdir().expect("tempdir");
    for (format_flag, filename, source, secrets) in [
        (
            "frr",
            "frr-secrets.conf",
            frr_source,
            vec![frr_secret_1, frr_secret_2, frr_secret_3],
        ),
        (
            "bird",
            "bird-secrets.conf",
            bird_source,
            vec![bird_secret_1, bird_secret_2],
        ),
    ] {
        let src = dir.path().join(filename);
        std::fs::write(&src, &source).expect("write source");
        for json in [false, true] {
            let out = dir.path().join(format!("{filename}.{json}.out.toml"));
            let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_rbgp"));
            cmd.args(["config", "import", "--format", format_flag])
                .arg(&src)
                .arg("--out")
                .arg(&out);
            if json {
                cmd.arg("--json");
            }
            let output = cmd.output().expect("run rbgp config import");
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert_eq!(output.status.code(), Some(2), "{filename}: {stderr}");
            let report = if json { &stdout } else { &stderr };
            if format_flag == "frr" {
                assert!(report.contains("key-string <redacted>"), "{report}");
                assert!(
                    report.contains("no neighbor 192.0.2.1 password <redacted>"),
                    "{report}"
                );
                assert!(!report.contains("enable secret"), "{report}");
            } else {
                assert_eq!(report.matches("password <redacted>").count(), 2, "{report}");
            }
            let written = std::fs::read_to_string(&out).expect("translated config");
            for secret in &secrets {
                assert!(
                    !stdout.contains(secret),
                    "{filename} (json={json}): secret {secret} leaked to stdout:\n{stdout}"
                );
                assert!(
                    !stderr.contains(secret),
                    "{filename} (json={json}): secret {secret} leaked to stderr:\n{stderr}"
                );
                assert!(
                    !written.contains(secret),
                    "{filename} (json={json}): secret {secret} leaked to emitted config:\n{written}"
                );
            }
        }
    }
}

#[test]
fn frr_aaa_and_snmp_skips_never_leak_secrets() {
    let tacacs = "SENTINEL-FRR-TACACS-SECRET";
    let radius = "SENTINEL-FRR-RADIUS-SECRET";
    let snmp = "SENTINEL-FRR-SNMP-COMMUNITY";
    let source = format!(
        "tacacs-server host 192.0.2.9 key {tacacs}\n\
         radius-server host 192.0.2.9 key {radius}\n\
         snmp-server community {snmp} ro\n\
         snmp-server location LAB\n\
         bgp community-list standard PUBLIC permit 65000:1\n\
         !\n\
         router bgp 64500\n \
          bgp router-id 192.0.2.10\n \
          neighbor 192.0.2.1 remote-as 64496\n\
         !\n"
    );
    let dir = tempfile::tempdir().expect("tempdir");
    let src = dir.path().join("frr-aaa-snmp.conf");
    std::fs::write(&src, source).expect("write source");
    for json in [false, true] {
        let out = dir.path().join(format!("frr-aaa-snmp.{json}.out.toml"));
        let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_rbgp"));
        cmd.args(["config", "import", "--format", "frr"])
            .arg(&src)
            .arg("--out")
            .arg(&out);
        if json {
            cmd.arg("--json");
        }
        let output = cmd.output().expect("run rbgp config import");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{json}: {stderr}");
        let report = if json { &stdout } else { &stderr };
        assert!(
            report.contains("tacacs-server host 192.0.2.9 key <redacted>"),
            "{json}: {report}"
        );
        assert!(
            report.contains("radius-server host 192.0.2.9 key <redacted>"),
            "{json}: {report}"
        );
        assert!(
            report.contains("snmp-server community <redacted>"),
            "{json}: {report}"
        );
        assert!(
            report.contains("snmp-server location LAB"),
            "{json}: {report}"
        );
        assert!(
            report.contains("bgp community-list standard PUBLIC permit 65000:1"),
            "{json}: {report}"
        );
        let written = std::fs::read_to_string(&out).expect("translated config");
        for secret in [tacacs, radius, snmp] {
            assert!(
                !stdout.contains(secret),
                "{json}: secret {secret} leaked to stdout:\n{stdout}"
            );
            assert!(
                !stderr.contains(secret),
                "{json}: secret {secret} leaked to stderr:\n{stderr}"
            );
            assert!(
                !written.contains(secret),
                "{json}: secret {secret} leaked to emitted config:\n{written}"
            );
        }
    }
}

#[test]
fn limit_and_port_warnings_redact_quoted_secrets() {
    for (format, source, expected) in [
        (
            SourceFormat::Bird,
            r#"
router id 192.0.2.10;
protocol bgp p {
    local as 64500;
    neighbor 192.0.2.1 SeCrEt "SENTINEL" as 64496;
    ipv4 { import limit 50 PaSsWoRd"SENTINEL"; };
}
"#,
            "import limit",
        ),
        (
            SourceFormat::Frr,
            "router bgp 64500\n bgp router-id 192.0.2.10\n\
             timers bgp password\"SENTINEL\" 90\n\
             neighbor 192.0.2.1 remote-as 64496\n address-family ipv4 unicast\n\
             neighbor 192.0.2.1 maximum-prefix 50 KEY-STRING 'SENTINEL'\n",
            "maximum-prefix",
        ),
    ] {
        let report = import_source(format, "limits.conf", source)
            .expect("translates")
            .report;
        assert_eq!(report.exit_code, 2);
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.contains(expected) && w.contains("<redacted>"))
        );
        let other = if format == SourceFormat::Bird {
            "SeCrEt <redacted>"
        } else {
            "password <redacted>"
        };
        assert!(report.warnings.iter().any(|w| w.contains(other)));
        assert!(!report.render_text().contains("SENTINEL"));
        assert!(
            !serde_json::to_string(&report)
                .expect("JSON")
                .contains("SENTINEL")
        );
    }
}

#[test]
fn frr_key_chain_does_not_hide_following_settings() {
    let source = "key chain bgp\n key 1\n  key-string hidden\nip route 192.0.2.0/24 Null0\n!\n\
                  router bgp 64500\n neighbor 192.0.2.1 remote-as 64496\n";
    let report = import_source(SourceFormat::Frr, "keys.conf", source)
        .expect("translates")
        .report;
    let skips = skip_lines(&report);
    assert!(skips.contains(&(Some(3), "key-string <redacted>".to_owned())));
    assert!(skips.contains(&(Some(4), "ip route 192.0.2.0/24 Null0".to_owned())));
}

#[test]
fn gobgp_wrong_scalar_types_report_only_key_and_type() {
    let source = r#"
global.config = { as = 64500, router-id = "192.0.2.10" }
[[neighbors]]
config = { neighbor-address = "192.0.2.1", peer-as = 64496, description = 987654, admin-down = "SENTINEL" }
timers.config = { hold-time = "SENTINEL", keepalive-interval = "SENTINEL" }
[[neighbors.afi-safis]]
config.afi-safi-name = 987654
[[neighbors.afi-safis]]
config = { afi-safi-name = "ipv4-unicast", enabled = "SENTINEL" }
"#;
    let report = import_source(SourceFormat::Gobgp, "types.toml", source)
        .expect("translates")
        .report;
    assert_eq!(report.exit_code, 2);
    for entry in [
        "description is an integer",
        "admin-down is a string",
        "hold-time is a string",
        "keepalive-interval is a string",
        "afi-safi-name is an integer",
        "enabled is a string",
    ] {
        assert!(report.warnings.iter().any(|w| w.contains(entry)), "{entry}");
    }
    let text = report.render_text();
    assert!(!text.contains("SENTINEL") && !text.contains("987654"));
}

#[test]
fn gobgp_only_peer_group_description_warns() {
    let source = r#"
global.config = { as = 64500, router-id = "192.0.2.10" }
[[peer-groups]]
config = { peer-group-name = "edge", peer-as = 64496, description = "group label" }
[[neighbors]]
config = { neighbor-address = "192.0.2.1", peer-group = "edge", description = "neighbor label" }
"#;
    let imported = import_source(SourceFormat::Gobgp, "groups.toml", source).expect("translates");
    assert_eq!(imported.report.exit_code, 2);
    assert_eq!(imported.report.warnings.len(), 1);
    assert!(
        imported.report.warnings[0]
            .contains("peer-groups (edge): config.description is not translated")
    );
    assert!(imported.config_toml.contains("neighbor label"));
    assert!(!imported.config_toml.contains("group label"));
}

#[test]
fn gobgp_keepalive_requires_hold_and_compares_without_overflow() {
    for (timers, expected) in [
        (
            "keepalive-interval = 30",
            Some("keepalive-interval without"),
        ),
        (
            "hold-time = 90\nkeepalive-interval = 4294967295",
            Some("not hold/3"),
        ),
        ("hold-time = 91\nkeepalive-interval = 30", None),
    ] {
        let source = format!(
            r#"
[global.config]
as = 64500
router-id = "192.0.2.10"
[[neighbors]]
[neighbors.config]
neighbor-address = "192.0.2.1"
peer-as = 64496
[neighbors.timers.config]
{timers}
"#
        );
        let report = import_source(SourceFormat::Gobgp, "timers.toml", &source)
            .expect("translates")
            .report;
        if let Some(entry) = expected {
            assert_eq!(report.exit_code, 2);
            assert!(report.warnings.iter().any(|w| w.contains(entry)));
        } else {
            assert_eq!(report.exit_code, 0);
        }
    }
}

#[test]
fn bird_define_value_is_omitted_from_text_and_json_reports() {
    let source = "router id 192.0.2.10;\n\
                  define md5 = \"hunter2-secret\";\n\
                  protocol bgp p {\n\
                    local as 65001;\n\
                    neighbor 192.0.2.2 as 65002;\n\
                    password md5;\n\
                    ipv4 { import all; export all; };\n\
                  }\n";
    let imported = import_source(SourceFormat::Bird, "define.conf", source).expect("translates");
    let define = imported
        .report
        .skipped
        .iter()
        .find(|skip| skip.stanza.starts_with("define "))
        .expect("define is reported");
    assert_eq!(define.stanza, "define md5 <value omitted>");
    assert_eq!(define.line, Some(2));
    let text = imported.report.render_text();
    assert!(!text.contains("hunter2-secret"), "{text}");
    assert!(text.contains("define md5 <value omitted>"), "{text}");
    let json = serde_json::to_string(&imported.report).expect("serialize report");
    assert!(!json.contains("hunter2-secret"), "{json}");
    assert!(json.contains("define md5 <value omitted>"), "{json}");

    let control = "router id 192.0.2.10;\n\
                   protocol bgp p {\n\
                     local as 65001;\n\
                     neighbor 192.0.2.2 as 65002;\n\
                     ipv4 { import all; export all; };\n\
                   }\n";
    let healthy = import_source(SourceFormat::Bird, "clean.conf", control).expect("translates");
    assert!(healthy.report.skipped.is_empty());
    assert_eq!(healthy.report.exit_code, 0);
}

#[test]
fn bird_define_symbols_without_spaces_or_quoted_do_not_leak_values() {
    let cases = [
        (
            "define md5=\"hunter2-marker\";",
            "define md5 <value omitted>",
        ),
        (
            "define md5= \"hunter2-marker\";",
            "define md5 <value omitted>",
        ),
        (
            "define md5 =\"hunter2-marker\";",
            "define md5 <value omitted>",
        ),
        (
            "define 'md5=name' = \"hunter2-marker\";",
            "define md5=name <value omitted>",
        ),
        (
            "define \"name with space=1\" = \"hunter2-marker\";",
            "define name with space=1 <value omitted>",
        ),
        ("define = \"hunter2-marker\";", "define <value omitted>"),
        (
            "define \"\" = \"hunter2-marker\";",
            "define <value omitted>",
        ),
        ("define \"hunter2-marker\";", "define <value omitted>"),
    ];
    for (line, expected) in cases {
        let source = format!(
            "router id 192.0.2.10;\n{line}\nprotocol bgp p {{\n  local as 65001;\n  neighbor 192.0.2.2 as 65002;\n  ipv4 {{ import all; export all; }};\n}}\n"
        );
        let imported = import_source(SourceFormat::Bird, "define-edge.conf", &source)
            .unwrap_or_else(|error| panic!("{line}: {error}"));
        let define = imported
            .report
            .skipped
            .iter()
            .find(|skip| skip.stanza.starts_with("define"))
            .unwrap_or_else(|| panic!("{line}: define is reported"));
        assert_eq!(define.stanza, expected, "{line}");
        let text = imported.report.render_text();
        let json = serde_json::to_string(&imported.report).expect("serialize report");
        assert!(!text.contains("hunter2-marker"), "{line}: {text}");
        assert!(!json.contains("hunter2-marker"), "{line}: {json}");
    }
}

#[test]
fn gobgp_zero_hold_uses_default_even_over_group_timer() {
    for (group, member, expected_group, expected_member) in
        [(45, 0, 45, 90), (0, 30, 90, 30), (45, 30, 45, 30)]
    {
        let config = format!(
            r#"[global.config]
as = 65000
router-id = "192.0.2.10"
[[peer-groups]]
[peer-groups.config]
peer-group-name = "G"
peer-as = 65000
[peer-groups.timers.config]
hold-time = {group}
[[neighbors]]
[neighbors.config]
neighbor-address = "192.0.2.1"
peer-group = "G"
[neighbors.timers.config]
hold-time = {member}
"#
        );
        let imported = import_source(SourceFormat::Gobgp, "timers.toml", &config).unwrap();
        let doc: toml::Value = toml::from_str(&imported.config_toml).unwrap();
        assert_eq!(
            doc["neighbors"][0]["hold_time"].as_integer(),
            Some(expected_member)
        );
        assert_eq!(
            doc["peer_groups"]["G"]["hold_time"].as_integer(),
            Some(expected_group)
        );
        assert_eq!(
            imported.report.exit_code,
            if member == 0 || group == 0 { 2 } else { 0 }
        );
        if member == 0 {
            assert!(imported.report.warnings.iter().any(|warning| {
                warning.contains("192.0.2.1")
                    && warning.contains("hold_time = 90")
                    && warning.contains("disables")
            }));
        }
    }
}

#[test]
fn gobgp_replacing_a_family_without_its_group_limit_requires_review() {
    for (family, other) in [("ipv4", "ipv6"), ("ipv6", "ipv4")] {
        let base = format!(
            r#"[global.config]
as = 65000
router-id = "192.0.2.10"
[[peer-groups]]
[peer-groups.config]
peer-group-name = "members"
peer-as = 65000
[[peer-groups.afi-safis]]
[peer-groups.afi-safis.config]
afi-safi-name = "{family}-unicast"
[peer-groups.afi-safis.prefix-limit.config]
max-prefixes = 2
[[neighbors]]
[neighbors.config]
neighbor-address = "192.0.2.1"
peer-group = "members"
"#
        );
        let entry = format!(
            "[[neighbors.afi-safis]]\n[neighbors.afi-safis.config]\nafi-safi-name = \"{family}-unicast\"\n"
        );
        let import = |extra: &str| {
            import_source(SourceFormat::Gobgp, "group.toml", &format!("{base}{extra}"))
                .expect("translates")
                .report
        };
        let report = import(&entry);
        assert_eq!(report.exit_code, 2);
        assert_eq!(report.warnings.len(), 1);
        let warning = &report.warnings[0];
        for detail in ["192.0.2.1", family, "unlimited", "members", "shut"] {
            assert!(warning.contains(detail), "{warning}");
        }
        assert_eq!(import("").exit_code, 0);
        assert_eq!(import(&entry.replace(family, other)).exit_code, 0);
        let own = format!("{entry}[neighbors.afi-safis.prefix-limit.config]\nmax-prefixes = 3");
        assert_eq!(import(&own).exit_code, 0);
    }
}

#[test]
fn gobgp_unlimited_member_warns_only_when_group_limits_same_family() {
    let source = r#"
[global.config]
as = 64500
router-id = "192.0.2.10"
[[peer-groups]]
[peer-groups.config]
peer-group-name = "G"
peer-as = 65002
[[peer-groups.afi-safis]]
[peer-groups.afi-safis.config]
afi-safi-name = "ipv4-unicast"
[peer-groups.afi-safis.prefix-limit.config]
max-prefixes = 100
[[neighbors]]
[neighbors.config]
neighbor-address = "192.0.2.1"
peer-group = "G"
[[neighbors.afi-safis]]
[neighbors.afi-safis.config]
afi-safi-name = "ipv4-unicast"
[neighbors.afi-safis.prefix-limit.config]
max-prefixes = 0
"#;
    let imported =
        import_source(SourceFormat::Gobgp, "zero-limit.toml", source).expect("translates");
    let warning = imported
        .report
        .warnings
        .iter()
        .find(|warning| warning.contains("192.0.2.1") && warning.contains("max-prefixes = 0"))
        .unwrap_or_else(|| panic!("missing warning: {:?}", imported.report.warnings));
    assert!(warning.contains("unlimited"), "{warning}");
    assert!(warning.contains("peer group G"), "{warning}");
    assert!(warning.contains("ipv4_unicast"), "{warning}");
    assert!(warning.contains("inherits"), "{warning}");
    assert_eq!(imported.report.exit_code, 2);

    let control = source.replace(
        "[peer-groups.afi-safis.prefix-limit.config]\nmax-prefixes = 100\n",
        "",
    );
    let healthy = import_source(SourceFormat::Gobgp, "zero-limit-control.toml", &control)
        .expect("translates");
    assert!(
        healthy.report.warnings.is_empty(),
        "{:?}",
        healthy.report.warnings
    );
    assert_eq!(healthy.report.exit_code, 0);
}

#[test]
fn gobgp_group_keepalive_with_neighbor_hold_warns_once_per_neighbor() {
    let source = r#"
[global.config]
as = 64500
router-id = "192.0.2.10"
[[peer-groups]]
[peer-groups.config]
peer-group-name = "G"
peer-as = 65002
[peer-groups.timers.config]
keepalive-interval = 30
[[neighbors]]
[neighbors.config]
neighbor-address = "192.0.2.1"
peer-group = "G"
[neighbors.timers.config]
hold-time = 180
[[neighbors]]
[neighbors.config]
neighbor-address = "192.0.2.2"
peer-group = "G"
[neighbors.timers.config]
hold-time = 180
"#;
    let imported =
        import_source(SourceFormat::Gobgp, "group-keepalive.toml", source).expect("translates");
    assert_eq!(
        imported.report.warnings.len(),
        2,
        "{:?}",
        imported.report.warnings
    );
    for address in ["192.0.2.1", "192.0.2.2"] {
        let matching: Vec<_> = imported
            .report
            .warnings
            .iter()
            .filter(|warning| warning.contains(address))
            .collect();
        assert_eq!(
            matching.len(),
            1,
            "{address}: {:?}",
            imported.report.warnings
        );
        assert!(matching[0].contains("keepalive 30s"), "{}", matching[0]);
        assert!(matching[0].contains("hold/3"), "{}", matching[0]);
        assert!(matching[0].contains("180/3"), "{}", matching[0]);
    }
    assert_eq!(imported.report.exit_code, 2);

    let control = source.replace("hold-time = 180", "hold-time = 90");
    let healthy = import_source(
        SourceFormat::Gobgp,
        "group-keepalive-control.toml",
        &control,
    )
    .expect("translates");
    assert!(
        healthy.report.warnings.is_empty(),
        "{:?}",
        healthy.report.warnings
    );
    assert_eq!(healthy.report.exit_code, 0);
}

#[test]
fn integer_hold_division_accepts_keepalive_33_and_rejects_mismatch() {
    let direct = "router id 192.0.2.10;\n\
                  protocol bgp p {\n\
                    local as 65001;\n\
                    neighbor 192.0.2.2 as 65002;\n\
                    hold time 100;\n\
                    keepalive time 33;\n\
                    ipv4 { import all; export all; };\n\
                  }\n";
    let imported = import_source(SourceFormat::Bird, "hold100.conf", direct).expect("translates");
    assert!(
        imported.report.warnings.is_empty(),
        "{:?}",
        imported.report.warnings
    );
    assert_eq!(imported.report.exit_code, 0);

    let inherited = "router id 192.0.2.10;\n\
                     template bgp hold_tpl {\n\
                       local as 65001;\n\
                       hold time 100;\n\
                       ipv4 { import all; export all; };\n\
                     }\n\
                     protocol bgp p from hold_tpl {\n\
                       neighbor 192.0.2.2 as 65002;\n\
                       keepalive time 33;\n\
                     }\n";
    let imported =
        import_source(SourceFormat::Bird, "hold100-tpl.conf", inherited).expect("translates");
    assert!(
        imported.report.warnings.is_empty(),
        "{:?}",
        imported.report.warnings
    );
    assert_eq!(imported.report.exit_code, 0);

    let frr = "router bgp 65001\n\
               bgp router-id 192.0.2.1\n\
               neighbor 192.0.2.2 remote-as 65002\n\
               neighbor 192.0.2.2 timers 33 100\n!\n";
    let imported = import_source(SourceFormat::Frr, "hold100-frr.conf", frr).expect("translates");
    assert!(
        imported.report.warnings.is_empty(),
        "{:?}",
        imported.report.warnings
    );
    assert_eq!(imported.report.exit_code, 0);

    let mismatch = direct.replace("keepalive time 33", "keepalive time 30");
    let imported =
        import_source(SourceFormat::Bird, "hold100-bad.conf", &mismatch).expect("translates");
    assert!(
        imported
            .report
            .warnings
            .iter()
            .any(|warning| warning.contains("keepalive 30s") && warning.contains("hold_time/3"))
    );
    assert_eq!(imported.report.exit_code, 2);
}

#[test]
fn gobgp_wrong_entry_fields_are_reported_as_not_translated() {
    let source = r#"
[global.config]
as = 64500
router-id = "192.0.2.10"
[[peer-groups]]
[peer-groups.config]
peer-group-name = "G"
peer-as = 65002
neighbor-address = "203.0.113.9"
peer-group = "OTHER"
[[neighbors]]
[neighbors.config]
neighbor-address = "192.0.2.1"
peer-group = "G"
peer-group-name = "WRONG"
"#;
    let imported =
        import_source(SourceFormat::Gobgp, "wrong-entry.toml", source).expect("translates");
    for field in [
        "config.peer-group-name",
        "config.neighbor-address",
        "config.peer-group",
    ] {
        let skip = imported
            .report
            .skipped
            .iter()
            .find(|skip| skip.stanza.ends_with(field))
            .unwrap_or_else(|| panic!("missing skip for {field}: {:?}", imported.report.skipped));
        assert!(
            skip.guidance.contains("not translated"),
            "{}",
            skip.guidance
        );
    }
    assert_eq!(imported.report.exit_code, 2);

    let control = r#"
[global.config]
as = 64500
router-id = "192.0.2.10"
[[peer-groups]]
[peer-groups.config]
peer-group-name = "G"
peer-as = 65002
[[neighbors]]
[neighbors.config]
neighbor-address = "192.0.2.1"
peer-group = "G"
"#;
    let healthy =
        import_source(SourceFormat::Gobgp, "correct-entry.toml", control).expect("translates");
    assert!(
        healthy.report.skipped.is_empty(),
        "{:?}",
        healthy.report.skipped
    );
    assert!(
        healthy.report.warnings.is_empty(),
        "{:?}",
        healthy.report.warnings
    );
    assert_eq!(healthy.report.exit_code, 0);
}

#[test]
fn bird_secondary_channel_points_to_per_client_best() {
    let source = "router id 192.0.2.10;\n\
                  protocol bgp rs {\n\
                    local as 65001;\n\
                    neighbor 192.0.2.2 as 65002;\n\
                    ipv4 { secondary on; import all; export all; };\n\
                  }\n";
    let imported = import_source(SourceFormat::Bird, "secondary.conf", source).expect("translates");
    let skip = imported
        .report
        .skipped
        .iter()
        .find(|skip| skip.stanza.ends_with("secondary on"))
        .unwrap_or_else(|| panic!("missing secondary skip: {:?}", imported.report.skipped));
    assert!(
        skip.guidance.contains("per_client_best"),
        "{}",
        skip.guidance
    );
    assert!(
        skip.guidance.contains("route_server_client"),
        "{}",
        skip.guidance
    );
    assert!(skip.guidance.contains("sorted"), "{}", skip.guidance);
    assert!(skip.guidance.contains("Add-Path"), "{}", skip.guidance);
    assert_eq!(imported.report.exit_code, 2);

    let control = source.replace(" secondary on;", "");
    let healthy =
        import_source(SourceFormat::Bird, "secondary-control.conf", &control).expect("translates");
    assert!(
        healthy.report.skipped.is_empty(),
        "{:?}",
        healthy.report.skipped
    );
    assert_eq!(healthy.report.exit_code, 0);
}

#[test]
fn group_auth_warns_and_emits_auth_comment() {
    let source = "router id 192.0.2.10;\n\
                  template bgp base {\n\
                    local as 65000;\n\
                    password \"SENTINEL-GROUP-SECRET\";\n\
                    ipv4;\n\
                  }\n\
                  protocol bgp p from base {\n\
                    neighbor 192.0.2.1 as 65001;\n\
                  }\n";
    let imported =
        import_source(SourceFormat::Bird, "group-auth.conf", source).expect("translates");
    assert!(
        imported.report.warnings.iter().any(|warning| {
            warning.starts_with("peer group base: source configures TCP MD5/auth")
        }),
        "{:?}",
        imported.report.warnings
    );
    // Only the template declares authentication, not the individual member.
    assert!(!imported.report.warnings.iter().any(|warning| {
        warning.starts_with("neighbor 192.0.2.1: source configures TCP MD5/auth")
    }));
    let group_section = imported
        .config_toml
        .split("[peer_groups.\"base\"]")
        .nth(1)
        .expect("base group section");
    let group_section = group_section
        .split("[[neighbors]]")
        .next()
        .expect("group before neighbors");
    assert!(
        group_section.contains("# The source configures TCP MD5/auth here. Secrets are never"),
        "{group_section}"
    );
    assert!(!imported.config_toml.contains("SENTINEL-GROUP-SECRET"));
    assert_eq!(imported.report.exit_code, 2);
}

#[test]
fn bird_template_self_cycle_and_inheritance_edge_merges() {
    let cycle = "router id 192.0.2.10;\n\
                 template bgp selfy from selfy { local as 65000; }\n\
                 protocol bgp p from selfy {\n\
                   neighbor 192.0.2.1 as 65001;\n\
                   ipv4;\n\
                 }\n";
    let imported = import_source(SourceFormat::Bird, "self-cycle.conf", cycle).expect("translates");
    assert!(
        imported.report.warnings.iter().any(|warning| {
            warning.contains("peer group selfy: cyclic template inheritance through \"selfy\"")
        }),
        "{:?}",
        imported.report.warnings
    );
    assert_eq!(imported.report.exit_code, 2);

    let source = "router id 192.0.2.10;\n\
                  template bgp parent {\n\
                    local as 65000;\n\
                    neighbor 192.0.2.50 as 65002;\n\
                    hold time 90;\n\
                    disabled;\n\
                    ipv4 { import limit 500 action block; }\n\
                    ipv6 { import limit 600 action warn; }\n\
                  }\n\
                  template bgp child_override from parent {\n\
                    neighbor 192.0.2.51 as 65003;\n\
                    hold time 45;\n\
                    ipv4 { import limit 100 action block; }\n\
                  }\n\
                  template bgp child_inherit from parent {\n\
                    ipv4;\n\
                  }\n\
                  template bgp unsupported_parent {\n\
                    local as 65000;\n\
                    ipv4 multicast;\n\
                  }\n\
                  template bgp unsupported_child from unsupported_parent {\n\
                    local as 65000;\n\
                  }\n\
                  protocol bgp pu from unsupported_child {\n\
                    neighbor 192.0.2.52 as 65004;\n\
                  }\n";
    let imported =
        import_source(SourceFormat::Bird, "inheritance-edges.conf", source).expect("translates");
    let doc: toml::Value = toml::from_str(&imported.config_toml).expect("valid toml");
    let override_child = &doc["peer_groups"]["child_override"];
    assert_eq!(override_child["hold_time"].as_integer(), Some(45));
    assert_eq!(
        override_child["max_prefixes_ipv4_unicast"].as_integer(),
        Some(100)
    );
    assert_eq!(
        override_child["max_prefixes_ipv6_unicast"].as_integer(),
        Some(600)
    );
    assert_eq!(override_child["admin_down"].as_bool(), Some(true));
    assert!(
        override_child.get("max_prefix_action").is_none(),
        "group action resolved from matching limits: {override_child}"
    );
    let inherit_child = &doc["peer_groups"]["child_inherit"];
    assert_eq!(inherit_child["hold_time"].as_integer(), Some(90));
    assert_eq!(
        inherit_child["max_prefixes_ipv4_unicast"].as_integer(),
        Some(500)
    );
    assert_eq!(
        inherit_child["max_prefixes_ipv6_unicast"].as_integer(),
        Some(600)
    );
    let unsupported_child = &doc["peer_groups"]["unsupported_child"];
    assert!(
        unsupported_child.get("families").is_none(),
        "unsupported-only inheritance must not invent families: {unsupported_child}"
    );
    assert!(
        imported.report.warnings.iter().any(|warning| {
            warning.contains("pu (line")
                && warning.contains("no supported ipv4/ipv6 unicast channel")
        }),
        "{:?}",
        imported.report.warnings
    );
}

#[test]
fn frr_reflector_cluster_id_and_families_table() {
    let cases = [
        (
            "dotted cluster-id + all reflected families",
            "router bgp 65000\n\
             bgp router-id 10.0.0.1\n\
             bgp cluster-id 10.0.0.100\n\
             no bgp default ipv4-unicast\n\
             neighbor 10.0.0.2 remote-as internal\n\
             address-family ipv4 vpn\n\
              neighbor 10.0.0.2 activate\n\
              neighbor 10.0.0.2 route-reflector-client\n\
              bgp retain route-target all\n\
             exit-address-family\n\
             address-family ipv6 vpn\n\
              neighbor 10.0.0.2 activate\n\
              neighbor 10.0.0.2 route-reflector-client\n\
             exit-address-family\n\
             address-family ipv4 labeled-unicast\n\
              neighbor 10.0.0.2 activate\n\
              neighbor 10.0.0.2 route-reflector-client\n\
             exit-address-family\n\
             address-family ipv6 labeled-unicast\n\
              neighbor 10.0.0.2 activate\n\
              neighbor 10.0.0.2 route-reflector-client\n\
             exit-address-family\n\
             address-family l2vpn evpn\n\
              neighbor 10.0.0.2 activate\n\
              neighbor 10.0.0.2 route-reflector-client\n\
             exit-address-family\n",
            0,
            Some("10.0.0.100"),
            vec![
                "l3vpn_ipv4_unicast",
                "l3vpn_ipv6_unicast",
                "ipv4_labeled_unicast",
                "ipv6_labeled_unicast",
                "l2vpn_evpn",
            ],
            Some(true),
        ),
        (
            "numeric cluster-id converted to ipv4",
            "router bgp 65000\n\
             bgp router-id 10.0.0.1\n\
             bgp cluster-id 167772260\n\
             neighbor 10.0.0.2 remote-as 65000\n\
             address-family ipv4 unicast\n\
              neighbor 10.0.0.2 route-reflector-client\n\
             exit-address-family\n",
            0,
            Some("10.0.0.100"),
            vec!["ipv4_unicast"],
            Some(true),
        ),
        (
            "invalid cluster-id warns",
            "router bgp 65000\n\
             bgp router-id 10.0.0.1\n\
             bgp cluster-id not-an-ip\n\
             neighbor 10.0.0.2 remote-as 65000\n",
            2,
            Some("not-an-ip"),
            vec!["ipv4_unicast"],
            None,
        ),
    ];

    for (name, source, expected_exit, expected_cid, expected_fams, expected_rr) in cases {
        let imported = import_source(SourceFormat::Frr, name, source).expect("translates");
        assert_eq!(
            imported.report.exit_code, expected_exit,
            "{name}: report={:?}",
            imported.report
        );
        let doc: toml::Value = toml::from_str(&imported.config_toml).expect("valid toml");
        assert_eq!(
            doc["global"]
                .get("cluster_id")
                .and_then(toml::Value::as_str),
            expected_cid,
            "{name}"
        );
        let n = &doc["neighbors"][0];
        let fams: Vec<&str> = n["families"]
            .as_array()
            .expect("families")
            .iter()
            .filter_map(toml::Value::as_str)
            .collect();
        assert_eq!(fams, expected_fams, "{name}");
        assert_eq!(
            n.get("route_reflector_client")
                .and_then(toml::Value::as_bool),
            expected_rr,
            "{name}"
        );
        if expected_fams.contains(&"l3vpn_ipv4_unicast") {
            assert_eq!(
                n.get("disable_ipv4_unicast").and_then(toml::Value::as_bool),
                Some(true),
                "{name}"
            );
        }
    }
}

#[test]
fn frr_route_reflector_client_inheritance_order_and_mismatch_table() {
    // 1. Peer-group inheritance in both line orders (clean exit 0).
    let order_normal = "router bgp 65000\n\
                        bgp router-id 10.0.0.1\n\
                        bgp cluster-id 10.0.0.100\n\
                        neighbor RR peer-group\n\
                        neighbor RR remote-as internal\n\
                        neighbor 10.0.0.2 peer-group RR\n\
                        address-family ipv4 unicast\n\
                         neighbor RR route-reflector-client\n\
                        exit-address-family\n\
                        address-family ipv4 vpn\n\
                         neighbor RR activate\n\
                         neighbor RR route-reflector-client\n\
                        exit-address-family\n";
    let order_reversed = "router bgp 65000\n\
                          bgp router-id 10.0.0.1\n\
                          bgp cluster-id 10.0.0.100\n\
                          neighbor RR peer-group\n\
                          neighbor RR remote-as internal\n\
                          address-family ipv4 vpn\n\
                           neighbor RR route-reflector-client\n\
                           neighbor RR activate\n\
                          exit-address-family\n\
                          address-family ipv4 unicast\n\
                           neighbor RR route-reflector-client\n\
                          exit-address-family\n\
                          neighbor 10.0.0.2 peer-group RR\n";
    for (name, src) in [("normal", order_normal), ("reversed", order_reversed)] {
        let imported = import_source(SourceFormat::Frr, name, src).unwrap();
        assert_eq!(
            imported.report.exit_code, 0,
            "{name}: {:?}",
            imported.report
        );
        let doc: toml::Value = toml::from_str(&imported.config_toml).unwrap();
        assert_eq!(
            doc["peer_groups"]["RR"]["route_reflector_client"].as_bool(),
            Some(true),
            "{name}"
        );
        assert!(
            doc["neighbors"][0].get("route_reflector_client").is_none(),
            "{name}: should inherit"
        );
    }

    // 2. Single-family activation only (clean exit 0). A neighbor without
    //    the client flag must not pick up another neighbor's inactive one.
    let single_af = "router bgp 65000\n\
                     bgp router-id 10.0.0.1\n\
                     no bgp default ipv4-unicast\n\
                     neighbor 10.0.0.2 remote-as 65000\n\
                     neighbor 10.0.0.3 remote-as 65000\n\
                     address-family ipv4 vpn\n\
                      neighbor 10.0.0.2 activate\n\
                      neighbor 10.0.0.2 route-reflector-client\n\
                      neighbor 10.0.0.3 activate\n\
                     exit-address-family\n";
    let imported = import_source(SourceFormat::Frr, "single-af", single_af).unwrap();
    assert_eq!(imported.report.exit_code, 0, "{:?}", imported.report);
    assert!(
        !imported
            .report
            .warnings
            .iter()
            .any(|w| w.contains("10.0.0.3")),
        "{:?}",
        imported.report.warnings
    );
    let doc: toml::Value = toml::from_str(&imported.config_toml).unwrap();
    assert_eq!(
        doc["neighbors"][0]["route_reflector_client"].as_bool(),
        Some(true)
    );
    assert!(doc["neighbors"][1].get("route_reflector_client").is_none());
    assert!(
        imported
            .report
            .defaults
            .iter()
            .any(|d| d.contains("unreachable next hop"))
    );

    // 3. Mixed per-AF client flag on one neighbor -> never widened silently!
    let mixed_neighbor = "router bgp 65000\n\
                          bgp router-id 10.0.0.1\n\
                          neighbor 10.0.0.2 remote-as 65000\n\
                          address-family ipv4 unicast\n\
                           neighbor 10.0.0.2 route-reflector-client\n\
                          exit-address-family\n\
                          address-family ipv4 vpn\n\
                           neighbor 10.0.0.2 activate\n\
                          exit-address-family\n";
    let imported = import_source(SourceFormat::Frr, "mixed-neighbor", mixed_neighbor).unwrap();
    assert_eq!(imported.report.exit_code, 2);
    let doc: toml::Value = toml::from_str(&imported.config_toml).unwrap();
    assert!(doc["neighbors"][0].get("route_reflector_client").is_none());
    assert!(
        imported.report.warnings.iter().any(|w| {
            w.contains("10.0.0.2") && w.contains("ipv4_unicast") && w.contains("l3vpn_ipv4_unicast")
        }),
        "{:?}",
        imported.report.warnings
    );

    // 4. Member of RR group activates an extra family without route-reflector-client ->
    //    explicitly emits route_reflector_client = false so it does not inherit true!
    let mixed_group_member = "router bgp 65000\n\
                              bgp router-id 10.0.0.1\n\
                              neighbor RR peer-group\n\
                              neighbor RR remote-as 65000\n\
                              neighbor 10.0.0.2 peer-group RR\n\
                              neighbor 10.0.0.3 peer-group RR\n\
                              address-family ipv4 unicast\n\
                               neighbor RR route-reflector-client\n\
                              exit-address-family\n\
                              address-family ipv6 unicast\n\
                               neighbor 10.0.0.3 activate\n\
                              exit-address-family\n";
    let imported = import_source(SourceFormat::Frr, "mixed-member", mixed_group_member).unwrap();
    assert_eq!(imported.report.exit_code, 2);
    let doc: toml::Value = toml::from_str(&imported.config_toml).unwrap();
    assert_eq!(
        doc["peer_groups"]["RR"]["route_reflector_client"].as_bool(),
        Some(true)
    );
    assert!(doc["neighbors"][0].get("route_reflector_client").is_none());
    assert_eq!(
        doc["neighbors"][1]["route_reflector_client"].as_bool(),
        Some(false)
    );

    // 5. Mistakes: eBGP route-reflector-client and inactive-AF route-reflector-client.
    let mistakes = "router bgp 65000\n\
                    bgp router-id 10.0.0.1\n\
                    no bgp default ipv4-unicast\n\
                    neighbor 10.0.0.2 remote-as 65001\n\
                    neighbor 10.0.0.3 remote-as 65000\n\
                    address-family ipv4 unicast\n\
                     neighbor 10.0.0.2 activate\n\
                     neighbor 10.0.0.2 route-reflector-client\n\
                     neighbor 10.0.0.3 route-reflector-client\n\
                    exit-address-family\n\
                    address-family ipv6 unicast\n\
                     neighbor 10.0.0.3 activate\n\
                    exit-address-family\n";
    let imported = import_source(SourceFormat::Frr, "mistakes", mistakes).unwrap();
    assert_eq!(imported.report.exit_code, 2);
    let doc: toml::Value = toml::from_str(&imported.config_toml).unwrap();
    assert!(doc["neighbors"][0].get("route_reflector_client").is_none());
    assert!(doc["neighbors"][1].get("route_reflector_client").is_none());
    assert!(
        imported
            .report
            .warnings
            .iter()
            .any(|w| w.contains("10.0.0.2") && w.contains("iBGP"))
    );
    assert!(
        imported
            .report
            .warnings
            .iter()
            .any(|w| w.contains("10.0.0.3") && w.contains("inactive"))
    );
}

#[test]
fn frr_graceful_restart_and_no_client_to_client_table() {
    let gr_on = "router bgp 65000\n\
                 bgp router-id 10.0.0.1\n\
                 bgp graceful-restart\n\
                 bgp graceful-restart restart-time 180\n\
                 bgp graceful-restart stalepath-time 420\n\
                 neighbor RR peer-group\n\
                 neighbor RR remote-as 65000\n\
                 neighbor 10.0.0.2 peer-group RR\n\
                 neighbor 10.0.0.3 remote-as 65000\n\
                 neighbor 10.0.0.3 graceful-restart-disable\n";
    let imported = import_source(SourceFormat::Frr, "gr-on", gr_on).unwrap();
    assert_eq!(imported.report.exit_code, 0, "{:?}", imported.report);
    let doc: toml::Value = toml::from_str(&imported.config_toml).unwrap();
    assert_eq!(
        doc["peer_groups"]["RR"]["graceful_restart"].as_bool(),
        Some(true)
    );
    assert_eq!(
        doc["peer_groups"]["RR"]["gr_restart_time"].as_integer(),
        Some(180)
    );
    assert_eq!(
        doc["peer_groups"]["RR"]["gr_stale_routes_time"].as_integer(),
        Some(420)
    );
    assert_eq!(
        doc["neighbors"][1]["graceful_restart"].as_bool(),
        Some(false)
    );

    let gr_off = "router bgp 65000\n\
                  bgp router-id 10.0.0.1\n\
                  bgp graceful-restart-disable\n\
                  neighbor 10.0.0.2 remote-as 65000\n\
                  neighbor 10.0.0.3 remote-as 65000\n\
                  neighbor 10.0.0.3 graceful-restart\n";
    let imported = import_source(SourceFormat::Frr, "gr-off", gr_off).unwrap();
    assert_eq!(imported.report.exit_code, 0, "{:?}", imported.report);
    let doc: toml::Value = toml::from_str(&imported.config_toml).unwrap();
    assert_eq!(
        doc["neighbors"][0]["graceful_restart"].as_bool(),
        Some(false)
    );
    assert_eq!(
        doc["neighbors"][1]["graceful_restart"].as_bool(),
        Some(true)
    );

    let bad_gr_and_no_c2c = "router bgp 65000\n\
                             bgp router-id 10.0.0.1\n\
                             bgp graceful-restart\n\
                             bgp graceful-restart stalepath-time 4000\n\
                             no bgp client-to-client reflection\n\
                             neighbor 10.0.0.2 remote-as 65000\n\
                             address-family ipv4 unicast\n\
                              neighbor 10.0.0.2 route-reflector-client\n\
                             exit-address-family\n";
    let imported = import_source(SourceFormat::Frr, "no-c2c", bad_gr_and_no_c2c).unwrap();
    assert_eq!(imported.report.exit_code, 2);
    assert!(
        imported.report.skipped.iter().any(|s| {
            s.stanza.contains("no bgp client-to-client reflection")
                && s.guidance.contains("between clients")
        }),
        "{:?}",
        imported.report.skipped
    );
    assert!(
        imported
            .report
            .warnings
            .iter()
            .any(|w| w.contains("gr_stale_routes_time") && w.contains("3600")),
        "{:?}",
        imported.report.warnings
    );
}

#[test]
fn bird_and_gobgp_route_reflector_table() {
    let bird = "router id 10.0.0.1;\n\
                template bgp rr_clients {\n\
                  local as 65000;\n\
                  rr client;\n\
                  rr cluster id 10.0.0.100;\n\
                  ipv4;\n\
                }\n\
                protocol bgp c1 from rr_clients { neighbor 10.0.0.2 as 65000; }\n\
                protocol bgp c2 from rr_clients { neighbor 10.0.0.3 as 65000; rr client off; }\n";
    let imported = import_source(SourceFormat::Bird, "bird-rr.conf", bird).unwrap();
    assert_eq!(imported.report.exit_code, 0, "{:?}", imported.report);
    let doc: toml::Value = toml::from_str(&imported.config_toml).unwrap();
    assert_eq!(doc["global"]["cluster_id"].as_str(), Some("10.0.0.100"));
    assert_eq!(
        doc["peer_groups"]["rr_clients"]["route_reflector_client"].as_bool(),
        Some(true)
    );
    assert!(doc["neighbors"][0].get("route_reflector_client").is_none());
    assert_eq!(
        doc["neighbors"][1]["route_reflector_client"].as_bool(),
        Some(false)
    );

    let gobgp = "[global.config]\nas = 65000\nrouter-id = \"10.0.0.1\"\n\
                 [[peer-groups]]\n\
                 [peer-groups.config]\npeer-group-name = \"rr\"\npeer-as = 65000\n\
                 [peer-groups.route-reflector.config]\n\
                 route-reflector-client = true\n\
                 route-reflector-cluster-id = \"10.0.0.100\"\n\
                 [[neighbors]]\n\
                 [neighbors.config]\nneighbor-address = \"10.0.0.2\"\npeer-group = \"rr\"\n";
    let imported = import_source(SourceFormat::Gobgp, "gobgp-rr.toml", gobgp).unwrap();
    assert_eq!(imported.report.exit_code, 0, "{:?}", imported.report);
    let doc: toml::Value = toml::from_str(&imported.config_toml).unwrap();
    assert_eq!(doc["global"]["cluster_id"].as_str(), Some("10.0.0.100"));
    assert_eq!(
        doc["peer_groups"]["rr"]["route_reflector_client"].as_bool(),
        Some(true)
    );
    assert!(doc["neighbors"][0].get("route_reflector_client").is_none());

    let gobgp_conflict = "[global.config]\nas = 65000\nrouter-id = \"10.0.0.1\"\n\
                          [[neighbors]]\n\
                          [neighbors.config]\nneighbor-address = \"10.0.0.2\"\npeer-as = 65000\n\
                          [neighbors.route-reflector.config]\n\
                          route-reflector-client = true\n\
                          route-reflector-cluster-id = \"10.0.0.100\"\n\
                          [[neighbors]]\n\
                          [neighbors.config]\nneighbor-address = \"10.0.0.3\"\npeer-as = 65000\n\
                          [neighbors.route-reflector.config]\n\
                          route-reflector-client = true\n\
                          route-reflector-cluster-id = \"10.0.0.200\"\n";
    let imported =
        import_source(SourceFormat::Gobgp, "gobgp-conflict.toml", gobgp_conflict).unwrap();
    assert_eq!(imported.report.exit_code, 2);
    assert!(
        imported
            .report
            .warnings
            .iter()
            .any(|w| w.contains("cluster ID") && w.contains("10.0.0.200"))
    );
}

/// Each of these used to import as clean, or could, although the two daemons differ.
#[test]
fn frr_reflector_differences_are_reported_table() {
    let import = |peers: &str, family: &str, lines: &str| {
        let source = format!(
            "router bgp 65000\n bgp router-id 10.0.0.1\n no bgp default ipv4-unicast\n{peers}\
              address-family {family}\n{lines} exit-address-family\n"
        );
        import_source(SourceFormat::Frr, "frr.conf", &source)
            .unwrap()
            .report
    };
    let ibgp = " neighbor 10.0.0.2 remote-as 65000\n";
    let ebgp = " neighbor 10.0.0.2 remote-as 65001\n";
    let activate = "  neighbor 10.0.0.2 activate\n";
    let families = [
        ("ipv4 vpn", true),
        ("ipv6 vpn", true),
        ("ipv4 labeled-unicast", true),
        ("ipv6 labeled-unicast", true),
        ("l2vpn evpn", false),
    ];
    for (family, rewrites) in families {
        assert_eq!(import(ibgp, family, activate).exit_code, 0, "{family}");
        // FRR replaces the next hop over eBGP, except for EVPN.
        let report = import(ebgp, family, activate);
        assert_eq!(
            report.warnings.iter().any(|w| w.contains("own next hop")),
            rewrites,
            "{family}: {:?}",
            report.warnings
        );
        for line in [
            "neighbor 10.0.0.2 maximum-prefix 100",
            "neighbor 10.0.0.2 allowas-in origin",
            "neighbor 10.0.0.2 soft-reconfiguration inbound",
            "neighbor 10.0.0.2 addpath-tx-all-paths",
            "neighbor 10.0.0.2 default-originate",
            "no neighbor 10.0.0.2 send-community",
            "neighbor 10.0.0.2 next-hop-self",
            "neighbor 10.0.0.2 next-hop-self force",
            "neighbor 10.0.0.2 route-map RM out",
            "no bgp retain route-target all",
            "advertise-all-vni",
            "network 10.1.0.0/16 rd 65000:1 label 100",
            "some-new-command",
        ] {
            let report = import(ibgp, family, &format!("{activate}  {line}\n"));
            assert_eq!(report.skipped.len(), 1, "{family}: {line}");
            assert_eq!(report.skipped[0].stanza, line, "{family}");
            assert!(
                !line.contains("next-hop-self")
                    || report.skipped[0].guidance.contains("cannot change"),
                "{family}: {:?}",
                report.skipped
            );
        }
    }
    // FRR 10.7.1 has no route-target constraint family.
    assert_eq!(import(ibgp, "rtfilter unicast", activate).exit_code, 2);

    // FRR sends routes between the two families; rustbgpd does not.
    for (afi, exit) in [("ipv4", 2), ("ipv6", 0)] {
        let report = import(
            &format!("{ibgp} neighbor 10.0.0.3 remote-as 65000\n"),
            &format!("{afi} labeled-unicast"),
            &format!(
                "{activate} exit-address-family\n address-family ipv4 unicast\n  \
                  neighbor 10.0.0.3 activate\n"
            ),
        );
        assert_eq!(report.exit_code, exit, "{afi}: {:?}", report.warnings);
        assert_eq!(
            report.warnings.iter().any(|w| w.contains("one table")),
            exit == 2
        );
    }
}

/// The `no` form on a group member restores the group's setting in FRR.
#[test]
fn frr_group_member_cannot_cancel_the_reflector_client_flag_table() {
    let member = "no neighbor 10.0.0.2 route-reflector-client";
    let group = "neighbor RR route-reflector-client";
    let own = "neighbor 10.0.0.2 route-reflector-client";
    for (lines, client) in [
        (vec![group, member], true),
        (vec![member, group], true),
        (vec![own, group, member], true),
        (vec![own, "no neighbor RR route-reflector-client"], true),
        (vec![own, member], false),
        (vec![group, "no neighbor RR route-reflector-client"], false),
    ] {
        let source = format!(
            "router bgp 65000\n bgp router-id 10.0.0.1\n neighbor RR peer-group\n \
             neighbor RR remote-as 65000\n neighbor 10.0.0.2 peer-group RR\n \
             address-family ipv4 unicast\n  {}\n exit-address-family\n",
            lines.join("\n  ")
        );
        let imported = import_source(SourceFormat::Frr, "frr.conf", &source).unwrap();
        assert_eq!(imported.report.exit_code, 0, "{lines:?}");
        let doc: toml::Value = toml::from_str(&imported.config_toml).unwrap();
        let flag = |table: &toml::Value| {
            table
                .get("route_reflector_client")
                .and_then(toml::Value::as_bool)
        };
        assert_eq!(
            flag(&doc["neighbors"][0]).or(flag(&doc["peer_groups"]["RR"])),
            client.then_some(true),
            "{lines:?}"
        );
    }
}

/// BIRD and `GoBGP` clients without a cluster ID use the router ID, and a
/// cluster ID on a neighbor that is not a client has no effect.
#[test]
fn cluster_ids_that_one_daemon_setting_cannot_express_are_reported_table() {
    let own = Some("10.0.0.100");
    for (first, second, cluster_id, exit) in [
        ((true, own), (true, own), own, 0),
        ((true, own), (true, None), own, 2),
        ((true, None), (true, own), own, 2),
        ((true, own), (true, Some("10.0.0.200")), own, 2),
        ((true, Some("10.0.0.1")), (true, None), Some("10.0.0.1"), 0),
        ((true, None), (false, own), None, 0),
        ((true, own), (false, Some("10.0.0.200")), own, 0),
        ((true, Some("167772260")), (true, own), own, 0),
    ] {
        let mut bird = "router id 10.0.0.1;\n".to_owned();
        let mut gobgp = "[global.config]\nas = 65000\nrouter-id = \"10.0.0.1\"\n".to_owned();
        for (peer, (client, id)) in [(2, first), (3, second)] {
            let id_line = id.map_or(String::new(), |id| format!("rr cluster id {id};"));
            bird += &format!(
                "protocol bgp p{peer} {{ local as 65000; neighbor 10.0.0.{peer} as 65000; \
                 ipv4; rr client {}; {id_line} }}\n",
                if client { "on" } else { "off" }
            );
            let id_line = id.map_or(String::new(), |id| {
                format!("route-reflector-cluster-id = \"{id}\"\n")
            });
            gobgp += &format!(
                "[[neighbors]]\n[neighbors.config]\nneighbor-address = \"10.0.0.{peer}\"\n\
                 peer-as = 65000\n[neighbors.route-reflector.config]\n\
                 route-reflector-client = {client}\n{id_line}"
            );
        }
        for (format, source) in [(SourceFormat::Bird, bird), (SourceFormat::Gobgp, gobgp)] {
            let imported = import_source(format, "rr", &source).unwrap();
            let case = format!("{format:?} {first:?} {second:?}: {:?}", imported.report);
            assert_eq!(imported.report.exit_code, exit, "{case}");
            let doc: toml::Value = toml::from_str(&imported.config_toml).unwrap();
            assert_eq!(
                doc["global"]
                    .get("cluster_id")
                    .and_then(toml::Value::as_str),
                cluster_id,
                "{case}"
            );
        }
    }
}

/// FRR has instance-wide timers, also when only one member restarts gracefully.
#[test]
fn frr_restart_timers_reach_a_member_that_overrides_a_disabled_group() {
    let source = "router bgp 65000\n bgp router-id 10.0.0.1\n bgp graceful-restart-disable\n \
                  bgp graceful-restart restart-time 200\n bgp graceful-restart notification\n \
                  neighbor RR peer-group\n neighbor RR remote-as 65000\n \
                  neighbor 10.0.0.2 peer-group RR\n neighbor 10.0.0.2 graceful-restart\n";
    let imported = import_source(SourceFormat::Frr, "frr.conf", source).unwrap();
    assert_eq!(imported.report.exit_code, 0, "{:?}", imported.report);
    let doc: toml::Value = toml::from_str(&imported.config_toml).unwrap();
    let group = &doc["peer_groups"]["RR"];
    assert_eq!(group["graceful_restart"].as_bool(), Some(false));
    assert_eq!(group["gr_restart_time"].as_integer(), Some(200));
    assert_eq!(
        doc["neighbors"][0]["graceful_restart"].as_bool(),
        Some(true)
    );
}

#[test]
fn frr_emits_honor_graceful_shutdown_and_keeps_it_format_specific() {
    let frr = import_source(SourceFormat::Frr, "frr.conf", CLEAN_FRR).unwrap();
    let doc: toml::Value = toml::from_str(&frr.config_toml).unwrap();
    assert_eq!(
        doc["global"]["honor_graceful_shutdown"].as_bool(),
        Some(true)
    );
    let bird = "router id 192.0.2.10;\n\
                protocol bgp p { local as 65000; neighbor 192.0.2.1 as 65001; ipv4; }";
    let bird = import_source(SourceFormat::Bird, "bird.conf", bird).unwrap();
    assert!(!bird.config_toml.contains("honor_graceful_shutdown"));
    let gobgp = "[global.config]\nas = 65000\nrouter-id = \"192.0.2.10\"\n\
                 [[neighbors]]\n[neighbors.config]\nneighbor-address = \"192.0.2.1\"\npeer-as = 65001\n";
    let gobgp = import_source(SourceFormat::Gobgp, "go.toml", gobgp).unwrap();
    assert!(!gobgp.config_toml.contains("honor_graceful_shutdown"));
}

/// A minimal source with `lines` in its one BGP peer.
fn one_peer(format: SourceFormat, lines: &str) -> String {
    match format {
        SourceFormat::Frr => format!(
            "router bgp 65000\n bgp router-id 192.0.2.10\n neighbor 192.0.2.2 remote-as 65001\n\
             {lines}"
        ),
        SourceFormat::Bird => format!(
            "router id 192.0.2.10;\nprotocol bgp edge {{\n local as 65000;\n \
             neighbor 192.0.2.2 as 65001;\n ipv4 {{ import all; export all; }};\n{lines}}}\n"
        ),
        SourceFormat::Gobgp => format!(
            "[global.config]\nas = 65000\nrouter-id = \"192.0.2.10\"\n[[neighbors]]\n\
             [neighbors.config]\nneighbor-address = \"192.0.2.2\"\npeer-as = 65001\n{lines}"
        ),
    }
}

#[test]
fn skipped_lines_name_the_setting_to_use() {
    use SourceFormat::{Bird, Frr, Gobgp};
    for (format, lines, expected) in [
        (
            Frr,
            "neighbor 192.0.2.2 route-server-client",
            "unless the received one is on the client's subnet",
        ),
        (
            Frr,
            "neighbor 192.0.2.2 ttl-security hops 0",
            "ttl_security = true and ttl_security_hops",
        ),
        (
            Frr,
            "neighbor 192.0.2.2 bfd strict hold-time 20",
            "strict = true in the neighbor's bfd table",
        ),
        (
            Frr,
            "network 192.0.2.0/24 backdoor",
            "outside the structural subset",
        ),
        (
            Frr,
            "neighbor 192.0.2.2 remove-private-AS",
            "remove_private_as = \"remove\"",
        ),
        (
            Frr,
            "neighbor 192.0.2.2 remove-private-AS all",
            "remove_private_as = \"all\"",
        ),
        (
            Frr,
            "neighbor 192.0.2.2 remove-private-AS all replace-AS",
            "remove_private_as = \"replace\" by",
        ),
        (
            Frr,
            "neighbor 192.0.2.2 remove-private-AS replace-AS",
            "mix private and public ASNs",
        ),
        (
            Frr,
            "neighbor 192.0.2.2 maximum-prefix-out 50",
            "max_prefixes_out_ipv4_unicast = 50",
        ),
        (
            Frr,
            "neighbor 192.0.2.2 addpath-tx-all-paths",
            "leave send_max out",
        ),
        (
            Frr,
            "neighbor 192.0.2.2 addpath-tx-best-selected 1",
            "send_max = 2",
        ),
        (
            Frr,
            "neighbor 192.0.2.2 addpath-rx-paths-limit 4",
            "receive_max = 4",
        ),
        (
            Frr,
            "neighbor 192.0.2.2 advertisement-interval 30",
            "pace changes at the source",
        ),
        (
            Frr,
            "neighbor 192.0.2.2 capability software-version",
            "does not send this capability",
        ),
        (
            Frr,
            "neighbor 192.0.2.2 graceful-restart-helper",
            "leave graceful_restart on",
        ),
        (Frr, "neighbor 192.0.2.2 graceful-shutdown", "rbgp gshut"),
        (
            Frr,
            "bgp graceful-shutdown",
            "does not send LOCAL_PREF 0 to iBGP peers",
        ),
        (Frr, "bgp deterministic-med", "in any order of arrival"),
        (Frr, "no bgp enforce-first-as", "route_server_client"),
        (
            Frr,
            "no neighbor 192.0.2.2 enforce-first-as",
            "route_server_client",
        ),
        (
            Frr,
            "neighbor 192.0.2.2 local-role rs-client",
            "role = \"route_server_client\"",
        ),
        (
            Frr,
            "neighbor 192.0.2.2 local-role rs-client strict-mode",
            "strict_role = true",
        ),
        (
            Frr,
            "neighbor 192.0.2.2 local-role provider",
            "role = \"provider\"",
        ),
        (Frr, "no bgp reject-as-sets", "AS_SET as withdrawn"),
        (
            Frr,
            "bgp bestpath med missing-as-worst",
            "set MED 4294967295",
        ),
        (
            Frr,
            "bgp bestpath med confed missing-as-worst",
            "set MED 4294967295",
        ),
        (Bird, "enforce first as off;", "route_server_client"),
        (
            Bird,
            "startup hold time 60;",
            "waits a fixed 240 s for the peer's OPEN",
        ),
        (Bird, "min hold time 30;", "set min_hold_time"),
        (Bird, "min keepalive time 10;", "three times this value"),
        (Bird, "allow as sets on;", "AS_SET as withdrawn"),
        (Bird, "prefer older on;", "never age"),
        (Bird, "default bgp_med 100;", "!exists route.med"),
        (Bird, "med metric off;", "compares MED across all"),
        (Bird, "path metric off;", "always compares AS path length"),
        (Bird, "igp metric on;", "ignores IGP cost"),
        (Bird, "graceful restart aware;", "leave graceful_restart on"),
        (Bird, "graceful restart time 300;", "set gr_restart_time"),
        (
            Bird,
            "max graceful restart time 300;",
            "set gr_peer_restart_time_max",
        ),
        (Bird, "min graceful restart time 30;", "no lower bound"),
        (Bird, "long lived stale time 600;", "llgr_stale_time > 0"),
        (
            Bird,
            "enable extended messages off;",
            "always offers this capability",
        ),
        (Bird, "require enhanced route refresh;", "cannot require it"),
        (
            Bird,
            "advertise hostname on;",
            "does not send or require a hostname",
        ),
        (
            Bird,
            "flow4 { import all; };",
            "needs a covering unicast route",
        ),
        (
            Bird,
            "ipv6 { export limit 10 action block; };",
            "max_prefixes_out_ipv6_unicast",
        ),
        (
            Gobgp,
            "remove-private-as = \"all\"",
            "leaves route-server clients alone",
        ),
        (
            Gobgp,
            "send-software-version = true",
            "does not send this capability",
        ),
        (
            Gobgp,
            "[neighbors.add-paths.config]\nsend-max = 4",
            "GoBGP takes the best send-max paths, then",
        ),
        (
            Gobgp,
            "[[neighbors.afi-safis]]\n[neighbors.afi-safis.config]\nafi-safi-name = \"rtc\"",
            "withholds ordinary unicast",
        ),
        (
            Gobgp,
            "[[neighbors.afi-safis]]\n[neighbors.afi-safis.config]\nafi-safi-name = \"ipv4-unicast\"\n[neighbors.afi-safis.prefix-limit.config]\nmax-prefixes = 5\nrestart-timer = 60",
            "max_prefix_restart_seconds",
        ),
        (
            Gobgp,
            "[global.route-selection-options.config]\nignore-as-path-length = true",
            "always compares AS path length",
        ),
        (Gobgp, "[[rpki-servers]]", "needs a numeric address"),
    ] {
        let report = import_source(
            format,
            "router.conf",
            &one_peer(format, &format!("{lines}\n")),
        )
        .unwrap()
        .report;
        let [skip] = report.skipped.as_slice() else {
            panic!("{lines}: expected one entry, got {:?}", report.skipped);
        };
        assert!(
            skip.guidance.contains(expected),
            "{lines}: {}",
            skip.guidance
        );
        assert_eq!(report.exit_code, 2, "{lines}");
    }
}

#[test]
fn gobgp_route_server_secondary_route_names_path_hiding_choices() {
    let source = one_peer(
        SourceFormat::Gobgp,
        "[neighbors.route-server.config]\nroute-server-client = true\nsecondary-route = true\n",
    );
    let report = import_source(SourceFormat::Gobgp, "go.toml", &source)
        .unwrap()
        .report;
    assert_eq!(report.exit_code, 2);
    let [skip] = report.skipped.as_slice() else {
        panic!("expected one entry, got {:?}", report.skipped);
    };
    assert!(skip.stanza.ends_with("route-server"), "{:?}", skip);
    for term in ["secondary-route", "per_client_best", "Add-Path"] {
        assert!(skip.guidance.contains(term), "{}", skip.guidance);
    }
}

#[test]
fn settings_equal_to_rustbgpd_are_clean() {
    use SourceFormat::{Bird, Frr, Gobgp};
    for (format, lines) in [
        (
            Frr,
            "bgp always-compare-med\nbgp enforce-first-as\nbgp reject-as-sets\n\
             bgp bestpath compare-routerid\nno bgp graceful-shutdown\n\
             bgp route-reflector allow-outbound-policy\n\
             no neighbor 192.0.2.2 capability fqdn\n\
             no neighbor 192.0.2.2 capability software-version\n\
             neighbor 192.0.2.2 advertisement-interval 0\n\
             neighbor 192.0.2.2 disable-addpath-rx\n\
             neighbor 192.0.2.2 enforce-first-as\n",
        ),
        (
            Bird,
            "med metric;\npath metric on;\nigp metric off;\nprefer older off;\n\
             allow as sets off;\nenable route refresh on;\nenable enhanced route refresh;\n\
             enable extended messages yes;\nenable as4;\nrequire as4 no;\ncapabilities on;\n\
             advertise hostname off;\nlong lived graceful restart off;\n\
             enforce first as on;\nenforce first as;\n",
        ),
        (
            Gobgp,
            "send-software-version = false\n[neighbors.timers.config]\nminimum-advertisement-interval = 30\n",
        ),
    ] {
        let report = import_source(format, "router.conf", &one_peer(format, lines))
            .unwrap()
            .report;
        assert_eq!(
            report.exit_code, 0,
            "{:?} {:?}",
            report.skipped, report.warnings
        );
    }
}

#[test]
fn frr_reflected_route_map_guidance_only_where_frr_ignores_changes() {
    let source = "router bgp 65000\n bgp router-id 192.0.2.10\n\
                  neighbor PE peer-group\nneighbor PE remote-as 65000\n\
                  neighbor 192.0.2.2 peer-group PE\n\
                  neighbor 192.0.2.3 remote-as 65000\n\
                  neighbor 192.0.2.4 remote-as 65001\n\
                  neighbor PE route-map CLIENTS out\n\
                  neighbor 192.0.2.3 route-map CORE out\n\
                  neighbor 192.0.2.4 route-map EDGE out\n\
                  neighbor PE route-map CLIENTS in\n\
                  neighbor PE route-reflector-client\n";
    let flagged = |source: &str| {
        let report = import_source(SourceFormat::Frr, "frr.conf", source)
            .unwrap()
            .report;
        report
            .skipped
            .iter()
            .filter(|skip| {
                skip.guidance
                    .contains("ignores this map's attribute changes")
            })
            .map(|skip| skip.line.unwrap())
            .collect::<Vec<_>>()
    };
    assert_eq!(flagged(source), [8, 9], "group and non-client iBGP peer");
    assert!(flagged(&source.replace("neighbor PE route-reflector-client\n", "")).is_empty());
    assert!(
        flagged(&format!(
            "{source}bgp route-reflector allow-outbound-policy\n"
        ))
        .is_empty()
    );
}

#[test]
fn frr_stalepath_time_also_bounds_the_outage() {
    let source = one_peer(
        SourceFormat::Frr,
        "bgp graceful-restart stalepath-time 200\n",
    );
    let imported = import_source(SourceFormat::Frr, "frr.conf", &source).unwrap();
    let doc: toml::Value = toml::from_str(&imported.config_toml).unwrap();
    for key in ["gr_peer_restart_time_max", "gr_stale_routes_time"] {
        assert_eq!(doc["neighbors"][0][key].as_integer(), Some(200), "{key}");
    }
    assert_eq!(imported.report.exit_code, 0);
}

/// Import `source` and return the parsed output with its warnings, those that
/// every small FRR source causes left out.
fn import_frr(source: &str) -> (toml::Value, Vec<String>, rustbgpctl::importer::Report) {
    let imported = import_source(SourceFormat::Frr, "frr.conf", source).unwrap();
    let doc = toml::from_str(&imported.config_toml).unwrap();
    let warnings = imported.report.warnings.clone();
    (doc, warnings, imported.report)
}

/// `show running-config` of FRR 10.7.1, shortened.
#[test]
fn frr_bfd_follows_the_session_that_frr_starts() {
    let source = "\
router bgp 65000
 bgp router-id 192.0.2.10
 neighbor G peer-group
 neighbor G bfd
 neighbor G bfd profile fast
 neighbor 192.0.2.2 peer-group G
 neighbor 192.0.2.2 remote-as 65001
 neighbor 192.0.2.2 bfd
 neighbor 192.0.2.7 peer-group G
 neighbor 192.0.2.7 remote-as 65001
 neighbor 10.9.0.4 remote-as 65000
 neighbor 10.9.0.4 bfd
 neighbor 192.0.2.1 remote-as 65001
 neighbor 192.0.2.1 bfd
 neighbor 192.0.2.1 bfd profile fast
 neighbor 192.0.2.3 remote-as 65001
 neighbor 192.0.2.3 bfd
 neighbor 192.0.2.3 ebgp-multihop 5
 neighbor 192.0.2.5 remote-as 65001
 neighbor 192.0.2.5 bfd
 neighbor 192.0.2.5 ttl-security hops 1
 neighbor 192.0.2.6 remote-as 65001
 neighbor 192.0.2.6 bfd
 neighbor 192.0.2.6 bfd profile nosuch
 neighbor 192.0.2.8 remote-as 65001
 neighbor 192.0.2.8 bfd
 neighbor 192.0.2.8 bfd profile slow
 neighbor 192.0.2.9 remote-as 65001
 neighbor 192.0.2.9 ebgp-multihop 1
 neighbor 192.0.2.9 bfd profile fast
 neighbor 192.0.2.9 bfd
 neighbor 192.0.2.11 remote-as 65001
exit
!
bfd
 profile fast
  detect-multiplier 5
  transmit-interval 250
  receive-interval 200
 exit
 !
 profile slow
  transmit-interval 900
  shutdown
 exit
 !
exit
!
end
";
    let (doc, warnings, _) = import_frr(source);
    // FRR reads the same file without indentation.
    let flat: Vec<&str> = source.lines().map(str::trim).collect();
    assert_eq!(import_frr(&flat.join("\n")).0, doc);
    let timers: Vec<_> = doc["bfd_profiles"]
        .as_array()
        .unwrap()
        .iter()
        .map(|profile| {
            (
                profile["name"].as_str().unwrap(),
                profile["multiplier"].as_integer().unwrap(),
                profile["min_rx_interval"].as_integer().unwrap(),
                profile["min_tx_interval"].as_integer().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        timers,
        [
            ("fast", 5, 200, 250),
            ("slow", 3, 300, 900),
            ("frr-default", 3, 300, 300),
        ]
    );
    let attached = |address: &str| {
        let neighbors = doc["neighbors"].as_array().unwrap();
        let neighbor = neighbors
            .iter()
            .find(|neighbor| neighbor["address"].as_str() == Some(address))
            .unwrap();
        neighbor.get("bfd").map(ToString::to_string)
    };
    for (address, expected) in [
        ("192.0.2.1", Some(r#"{ profile = "fast" }"#)),
        // A member's plain `bfd` keeps the group's profile.
        ("192.0.2.2", Some(r#"{ profile = "fast" }"#)),
        ("192.0.2.7", Some(r#"{ profile = "fast" }"#)),
        // The order of the two lines has no effect; one hop is single-hop.
        ("192.0.2.9", Some(r#"{ profile = "fast" }"#)),
        (
            "192.0.2.3",
            Some(r#"{ multihop = true, profile = "frr-default" }"#),
        ),
        (
            "192.0.2.5",
            Some(r#"{ multihop = true, profile = "frr-default" }"#),
        ),
        ("192.0.2.6", Some(r#"{ profile = "frr-default" }"#)),
        (
            "192.0.2.8",
            Some(r#"{ enabled = false, profile = "slow" }"#),
        ),
        ("192.0.2.11", None),
        // iBGP: single-hop or multihop depends on FRR's interfaces.
        ("10.9.0.4", None),
    ] {
        assert_eq!(attached(address).as_deref(), expected, "{address}");
    }
    assert!(doc["peer_groups"]["G"].get("bfd").is_none());
    for expected in [
        "neighbors 10.9.0.4: not emitted for iBGP",
        "neighbors 192.0.2.3, 192.0.2.5: `ebgp-multihop` or `ttl-security`",
        "neighbors 192.0.2.6: profile \"nosuch\" is not defined",
        "neighbors 192.0.2.8: profile \"slow\" is shut down",
    ] {
        let count = warnings.iter().filter(|w| w.contains(expected)).count();
        assert_eq!(count, 1, "{expected}: {warnings:#?}");
    }
}

#[test]
fn frr_bfd_reports_what_has_no_setting_once() {
    let source = one_peer(
        SourceFormat::Frr,
        " neighbor 192.0.2.2 bfd profile p\n exit\n",
    ) + "bfd\n profile p\n  detect-multiplier 1\n  receive-interval 50\n  echo-mode\n exit\n \
           !\n peer 192.0.2.9 multihop local-address 192.0.2.1\n  detect-multiplier 9\n  \
           no shutdown\n exit\n !\nexit\n";
    let (doc, warnings, report) = import_frr(&source);
    let profile = &doc["bfd_profiles"][0];
    assert_eq!(profile["multiplier"].as_integer(), Some(3));
    assert_eq!(profile["min_rx_interval"].as_integer(), Some(300));
    for line in ["detect-multiplier 1", "receive-interval 50"] {
        assert!(warnings.iter().any(|w| w.contains(line)), "{warnings:?}");
    }
    let stanzas: Vec<&str> = report.skipped.iter().map(|s| s.stanza.as_str()).collect();
    assert_eq!(
        stanzas,
        [
            "echo-mode",
            "peer 192.0.2.9 multihop local-address 192.0.2.1"
        ]
    );
}

#[test]
fn frr_bfd_block_without_indentation_reads_every_option() {
    for option in [
        "echo-mode",
        "echo transmit-interval 50",
        "passive-mode",
        "minimum-ttl 250",
        "no log-session-changes",
        "authentication key-chain k",
    ] {
        let source = format!(
            "{}bfd\nprofile p\n{option}\ndetect-multiplier 7\nexit\nprofile q\n\
             detect-multiplier 9\nexit\nexit\n",
            one_peer(
                SourceFormat::Frr,
                " neighbor 192.0.2.2 bfd profile q\n exit\n"
            )
        );
        let (doc, _, report) = import_frr(&source);
        let multiplier = |index: usize| doc["bfd_profiles"][index]["multiplier"].as_integer();
        assert_eq!(
            (multiplier(0), multiplier(1)),
            (Some(7), Some(9)),
            "{option}"
        );
        let stanzas: Vec<&str> = report.skipped.iter().map(|s| s.stanza.as_str()).collect();
        assert_eq!(stanzas, [option]);
    }
}

#[test]
fn frr_shut_down_profile_named_frr_default_stays_with_its_own_neighbors() {
    let source = one_peer(
        SourceFormat::Frr,
        " neighbor 192.0.2.2 bfd\n\
         neighbor 192.0.2.3 remote-as 65001\n\
         neighbor 192.0.2.3 bfd profile frr-default\n\
         neighbor 192.0.2.4 remote-as 65001\n\
         neighbor 192.0.2.4 bfd profile nosuch\nexit\n",
    ) + "bfd\n profile frr-default\n  shutdown\n exit\nexit\n";
    let (doc, _, _) = import_frr(&source);
    let enabled: Vec<Option<bool>> = doc["neighbors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|neighbor| {
            neighbor["bfd"]
                .get("enabled")
                .and_then(toml::Value::as_bool)
        })
        .collect();
    assert_eq!(enabled, [None, Some(false), None]);
}

/// `profile` inside a `peer` block attaches one; what follows is the peer's.
/// Only `exit` closes the block: FRR ignores the indentation.
#[test]
fn frr_bfd_peer_options_do_not_change_a_profile() {
    let source = one_peer(
        SourceFormat::Frr,
        " neighbor 192.0.2.2 bfd profile p\n exit\n",
    ) + "bfd\n profile p\n  detect-multiplier 5\n exit\n !\n peer 192.0.2.9\n  \
         profile p\n  detect-multiplier 9\n exit\n !\n peer 192.0.2.8\n  profile nosuch\n exit\n \
         !\n profile q\n  detect-multiplier 7\n exit\nexit\n";
    for source in [
        source.clone(),
        source.replace("\n  ", "\n "),
        source.replace("\n  ", "\n").replace("\n ", "\n"),
    ] {
        let (doc, _, _) = import_frr(&source);
        let profiles: Vec<_> = doc["bfd_profiles"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| (p["name"].as_str().unwrap(), p["multiplier"].as_integer()))
            .collect();
        assert_eq!(profiles, [("p", Some(5)), ("q", Some(7))], "{source}");
    }
}

#[test]
fn frr_rpki_caches_translate() {
    let peer = one_peer(SourceFormat::Frr, " exit\n");
    let source = format!(
        "rpki\n rpki polling_period 300\n rpki retry_interval 100\n rpki expire_interval 900\n \
         rpki cache tcp 192.0.2.50 3323 preference 1\nexit\n!\n{peer}"
    );
    let (doc, warnings, report) = import_frr(&source);
    let cache = &doc["rpki"]["cache_servers"][0];
    assert_eq!(cache["address"].as_str(), Some("192.0.2.50:3323"));
    assert_eq!(cache["refresh_interval"].as_integer(), Some(300));
    assert_eq!(cache["retry_interval"].as_integer(), Some(100));
    assert_eq!(cache["expire_interval"].as_integer(), Some(900));
    assert!(report.skipped.is_empty(), "{report:?}");
    // One cache has nothing to prefer.
    let [warning] = warnings.as_slice() else {
        panic!("{warnings:?}");
    };
    assert!(warning.contains("cache alone rejects"), "{warning}");

    let source = format!(
        "rpki\n rpki polling_period 86400\n \
         rpki cache tcp rtr.example.net 3323 source 192.0.2.9 preference 1\n \
         rpki cache tcp 2001:db8::1 323 preference 2\n \
         rpki cache tcp rtr2.example.net rpki-rtr preference 3\nexit\n!\n\
         vrf blue\n rpki\n  rpki polling_period 60\n  \
         rpki cache tcp 192.0.2.99 3323 preference 1\n exit\nexit-vrf\n!\n{peer}"
    );
    let (doc, warnings, report) = import_frr(&source);
    let caches = doc["rpki"]["cache_servers"].as_array().unwrap();
    let addresses: Vec<_> = caches
        .iter()
        .map(|c| c["address"].as_str().unwrap())
        .collect();
    assert_eq!(addresses, ["rtr.example.net:3323", "[2001:db8::1]:323"]);
    // The daemon refuses a refresh interval above the expire interval.
    assert!(caches.iter().all(|c| c.get("refresh_interval").is_none()));
    for expected in ["polling_period 86400", "source address", "`preference`"] {
        let count = warnings.iter().filter(|w| w.contains(expected)).count();
        assert_eq!(count, 1, "{expected}: {warnings:#?}");
    }
    assert!(report.skipped.iter().any(|s| s.stanza.contains("rpki-rtr")));
}

#[test]
fn frr_bmp_targets_translate() {
    let source = one_peer(
        SourceFormat::Frr,
        " !\n bmp targets lab\n\
  bmp stats interval 60000\n\
  bmp monitor ipv4 unicast pre-policy\n\
  bmp monitor ipv4 unicast post-policy\n\
  bmp monitor ipv4 unicast loc-rib\n\
  bmp connect 192.0.2.20 port 1790 min-retry 1000 max-retry 2000\n\
 exit\nexit\n!\n",
    );
    let (doc, _, report) = import_frr(&source);
    let collector = &doc["bmp"]["collectors"][0];
    assert_eq!(collector["address"].as_str(), Some("192.0.2.20:1790"));
    assert_eq!(collector["reconnect_interval"].as_integer(), Some(2));
    assert_eq!(
        collector["monitor"].to_string(),
        r#"["rib_in_pre", "rib_in_post", "loc_rib"]"#
    );
    assert_eq!(report.exit_code, 0, "{report:?}");

    let source = one_peer(
        SourceFormat::Frr,
        " !\n bmp targets A\n\
  bmp monitor ipv4 unicast pre-policy\n\
  bmp monitor l2vpn evpn post-policy\n\
  bmp connect 192.0.2.20 port 1790 min-retry 30000 max-retry 720000\n\
  bmp connect bmp.example.net port 1790 min-retry 1000 max-retry 2000\n\
 exit\n !\n bmp targets B\n\
  bmp stats interval 60000\n\
  bmp monitor ipv4 unicast loc-rib\n\
  bmp connect 192.0.2.20 port 1790 min-retry 1000 max-retry 2000 source-interface eth0\n\
 exit\n !\n bmp targets C\n\
  bmp monitor ipv4 unicast loc-rib\n\
   bmp listener 0.0.0.0 port 5001\n\
 exit\n !\n address-family ipv6 unicast\n\
  neighbor 192.0.2.2 activate\n exit-address-family\nexit\n!\n",
    );
    let (doc, warnings, report) = import_frr(&source);
    let collectors = doc["bmp"]["collectors"].as_array().unwrap();
    assert_eq!(collectors.len(), 1, "{collectors:?}");
    assert_eq!(
        collectors[0]["monitor"].to_string(),
        r#"["rib_in_pre", "loc_rib"]"#
    );
    assert_eq!(collectors[0]["reconnect_interval"].as_integer(), Some(720));
    for expected in [
        "waits 30000 ms",
        "targets A: a rustbgpd monitor view covers all address families; these collectors also \
         receive rib_in_pre of ipv6_unicast",
        "targets B: a rustbgpd monitor view covers all address families; these collectors also \
         receive loc_rib of ipv6_unicast",
        "targets A: rustbgpd sends BMP statistics",
        "is also in another target",
        "no source-interface",
    ] {
        let count = warnings.iter().filter(|w| w.contains(expected)).count();
        assert_eq!(count, 1, "{expected}: {warnings:#?}");
    }
    assert_eq!(warnings.len(), 6, "{warnings:#?}");
    let stanzas: Vec<&str> = report.skipped.iter().map(|s| s.stanza.as_str()).collect();
    assert_eq!(
        stanzas,
        [
            "bmp monitor l2vpn evpn post-policy",
            "bmp connect bmp.example.net port 1790 min-retry 1000 max-retry 2000",
            "bmp targets C",
            "bmp listener 0.0.0.0 port 5001",
        ]
    );
}

#[test]
fn frr_new_feature_guidance_names_the_rustbgpd_setting() {
    for (line, expected) in [
        (
            "distance 200",
            ["administrative distance", "[[fib_tables]].metric"],
        ),
        ("table-map FIB", ["[[fib_tables]].policy", "cannot rewrite"]),
        ("default-metric 100", ["[[networks]]", "MED"]),
        ("redistribute connected", ["[[fib_tables]]", "[[networks]]"]),
        (
            "network 198.51.100.0/24 route-map TAG",
            ["[[networks]]", "route-map"],
        ),
    ] {
        let report = import_source(
            SourceFormat::Frr,
            "frr.conf",
            &one_peer(SourceFormat::Frr, &format!("{line}\n")),
        )
        .unwrap()
        .report;
        let [skip] = report.skipped.as_slice() else {
            panic!("{line}: {:?}", report.skipped);
        };
        for term in expected {
            assert!(skip.guidance.contains(term), "{line}: {}", skip.guidance);
        }
    }
    let source = "router bgp 65000\n bgp router-id 192.0.2.10\n \
                  neighbor 192.0.2.1 remote-as 65001\n \
                  segment-routing srv6\n exit\n!\n\
                  vrf blue\n router bgp 65000\n exit\n!\n";
    let report = import_source(SourceFormat::Frr, "frr.conf", source)
        .unwrap()
        .report;
    assert!(
        report
            .skipped
            .iter()
            .any(|s| s.guidance.contains("[[srv6_locators]]"))
    );
    assert!(
        report
            .skipped
            .iter()
            .any(|s| s.stanza == "vrf blue" && s.guidance.contains("[[vrfs]]"))
    );
}

#[test]
fn frr_ttl_security_follows_the_peer_group() {
    let (doc, _, report) = import_frr(
        "\
router bgp 65000
 bgp router-id 192.0.2.10
 neighbor G peer-group
 neighbor G remote-as 65001
 neighbor G ttl-security hops 3
 neighbor 192.0.2.2 peer-group G
 neighbor 192.0.2.2 ttl-security hops 9
 no neighbor 192.0.2.2 ttl-security hops 9
 neighbor 192.0.2.3 peer-group G
 neighbor 192.0.2.3 ttl-security hops 5
 neighbor 192.0.2.4 remote-as 65001
 neighbor 192.0.2.4 ttl-security hops 4
 neighbor 192.0.2.4 bfd
 no neighbor 192.0.2.4 ttl-security hops 4
",
    );
    let group = &doc["peer_groups"]["G"];
    assert_eq!(group["ttl_security"].as_bool(), Some(true));
    assert_eq!(group["ttl_security_hops"].as_integer(), Some(3));
    // `no` on a member restores the value of the group. It does not turn the check off.
    assert!(doc["neighbors"][0].get("ttl_security").is_none());
    assert!(doc["neighbors"][0].get("ttl_security_hops").is_none());
    assert_eq!(
        doc["neighbors"][1]["ttl_security_hops"].as_integer(),
        Some(5)
    );
    assert!(doc["neighbors"][2].get("ttl_security").is_none());
    assert!(doc["neighbors"][2]["bfd"].get("multihop").is_none());
    assert!(report.skipped.is_empty(), "{:?}", report.skipped);
}

/// One `network` line with route-map TAG, then these lines after `router bgp`.
fn frr_mapped_network(route_maps: &str) -> String {
    one_peer(
        SourceFormat::Frr,
        &format!("network 198.51.100.0/24 route-map TAG\nexit\n!\n{route_maps}"),
    )
}

#[test]
fn frr_network_route_map_sets_fixed_attributes() {
    for (body, expected) in [
        (
            " description own routes\n set origin igp\n set metric 50\n set local-preference 200\n \
             set community 65000:100 no-export local-AS no-peer\n \
             set large-community 4200000000:1:2\n \
             set extcommunity rt 65000:70000 192.0.2.1:7 70000:8\nexit\n",
            "communities = [\"65000:100\", \"NO_EXPORT\", \"NO_EXPORT_SUBCONFED\", \
             \"65535:65284\", \"LC:4200000000:1:2\", \"RT:65000:70000\", \"RT:192.0.2.1:7\", \
             \"RT:70000:8\"]\nlocal_pref = 200\nmed = 50\n",
        ),
        // FRR also reads the entry without indentation.
        ("set metric 50\n", "med = 50\n"),
    ] {
        let source = frr_mapped_network(&format!("route-map TAG permit 10\n{body}"));
        let imported = import_source(SourceFormat::Frr, "frr.conf", &source).unwrap();
        let toml = &imported.config_toml;
        let expected = format!("[[networks]]\nprefixes = [\"198.51.100.0/24\"]\n{expected}");
        assert!(toml.contains(&expected), "{toml}");
        assert!(imported.report.skipped.is_empty(), "{body}");
    }
}

/// A route-map that can do anything else leaves the prefix out, and the report names both.
#[test]
fn frr_network_route_map_with_another_effect_is_reported() {
    for body in [
        " match ip address prefix-list X\n set metric 50\n",
        "match ip address prefix-list X\nset metric 50\n",
        " set metric 50\n call OTHER\n",
        " set metric 50\n on-match next\n",
        " set metric 50\n continue 20\n",
        " set metric +50\n",
        " set local-preference -10\n",
        " set metric rtt\n",
        " set origin incomplete\n",
        " set as-path prepend 65000\n",
        " set weight 10\n",
        " set ip next-hop 192.0.2.9\n",
        " set community 65000:1 additive\n",
        " set community none\n",
        " set community 65000:1\n set community 65000:2\n",
        " set large-community 1:2\n",
        " set extcommunity rt 70000:70000\n",
        " set extcommunity soo 65000:1\n",
        " no set metric 50\n",
        " set metric 50\n!\nroute-map TAG deny 20\n",
        " set metric 50\n!\nno route-map TAG\n",
    ] {
        let source = frr_mapped_network(&format!("route-map TAG permit 10\n{body}"));
        let (doc, _, report) = import_frr(&source);
        assert!(doc.get("networks").is_none(), "{body}: {doc}");
        let stanzas: Vec<_> = report.skipped.iter().map(|s| s.stanza.as_str()).collect();
        assert_eq!(stanzas[0], "network 198.51.100.0/24 route-map TAG");
        assert!(stanzas[1].contains("route-map TAG"), "{body}: {stanzas:?}");
    }
    for (map, reports) in [("", 1), ("route-map TAG deny 10\n set metric 50\n", 2)] {
        let (doc, _, report) = import_frr(&frr_mapped_network(map));
        assert!(doc.get("networks").is_none(), "{doc}");
        assert_eq!(report.skipped.len(), reports, "{:?}", report.skipped);
    }
}

#[test]
fn frr_network_lines_replace_each_other_and_shared_route_maps_are_reported() {
    let map = "route-map TAG permit 10\n set metric 50\n";
    let source = one_peer(
        SourceFormat::Frr,
        &format!(
            "network 198.51.100.0/24\n network 198.51.100.0/24 route-map TAG\n \
             network 203.0.113.0/24 route-map OLD\n network 203.0.113.0/24\nexit\n!\n{map}"
        ),
    );
    let (doc, _, report) = import_frr(&source);
    let networks = doc["networks"].as_array().unwrap();
    assert_eq!(networks.len(), 2, "{networks:?}");
    assert_eq!(networks[0]["prefixes"][0].as_str(), Some("203.0.113.0/24"));
    assert!(networks[0].get("med").is_none());
    assert_eq!(networks[1]["prefixes"][0].as_str(), Some("198.51.100.0/24"));
    assert_eq!(networks[1]["med"].as_integer(), Some(50));
    assert!(report.skipped.is_empty(), "{:?}", report.skipped);

    for other in [
        "router bgp 65000\n neighbor 192.0.2.2 route-map TAG out\n",
        "router ospf\n redistribute static route-map TAG\n",
        "router bgp 65000 vrf blue\n network 192.0.2.0/24 route-map TAG\n",
    ] {
        let (doc, _, report) = import_frr(&frr_mapped_network(&format!("{other}!\n{map}")));
        assert_eq!(doc["networks"][0]["med"].as_integer(), Some(50), "{other}");
        let reported = (report.skipped.iter()).any(|s| s.stanza == "route-map TAG permit 10");
        assert!(reported, "{other}: {:?}", report.skipped);
    }
}

/// Imports `protocol rpki r1 { BODY }` next to one BGP neighbor.
fn import_bird_rpki(body: &str) -> (Option<toml::Value>, Vec<String>, Vec<String>) {
    let source = format!(
        "roa4 table r4;\ndefine RTRPORT = 3323;\nprotocol rpki r1 {{ {body} }}\n{}",
        one_peer(SourceFormat::Bird, "")
    );
    let imported = import_source(SourceFormat::Bird, "bird.conf", &source).unwrap();
    let doc: toml::Value = toml::from_str(&imported.config_toml).unwrap();
    let cache = (doc.get("rpki")).map(|rpki| rpki["cache_servers"][0].clone());
    let skipped = (imported.report.skipped.iter())
        .map(|skip| format!("{} — {}", skip.stanza, skip.guidance))
        .collect();
    (cache, imported.report.warnings, skipped)
}

#[test]
fn bird_rpki_caches_are_translated() {
    for (body, expected, reported) in [
        (
            "roa4 { table r4; }; remote 192.0.2.10 port 3323; refresh 900; retry 90; \
             expire 7200; transport tcp { authentication none; };",
            "address = \"192.0.2.10:3323\"\nexpire_interval = 7200\nrefresh_interval = 900\n\
             retry_interval = 90\n",
            None,
        ),
        (
            "roa4 { table r4; }; remote \"rtr.example.net\"; port RTRPORT; transport tcp; \
             vrf default; disabled no;",
            "address = \"rtr.example.net:3323\"\n",
            None,
        ),
        (
            "remote 2001:db8::1; retry keep 90;",
            "address = \"[2001:db8::1]:323\"\nretry_interval = 90\n",
            Some("retry keep 90 — value used, but not `keep`"),
        ),
        (
            "remote 192.0.2.10; ignore max length on;",
            "address = \"192.0.2.10:323\"\n",
            Some("ignore max length on — rustbgpd always applies"),
        ),
        (
            "remote 192.0.2.10; local address 192.0.2.7;",
            "address = \"192.0.2.10:323\"\n",
            Some("local address 192.0.2.7 — rustbgpd cannot set the source address"),
        ),
        (
            "roa4 { table r4; import filter f; }; remote 192.0.2.10;",
            "address = \"192.0.2.10:323\"\n",
            Some("import filter f — rustbgpd uses every record"),
        ),
    ] {
        let (cache, _, skipped) = import_bird_rpki(body);
        let cache = toml::to_string(&cache.expect(body)).unwrap();
        assert_eq!(cache, expected, "{body}");
        match reported {
            Some(text) => assert!(skipped.iter().any(|s| s.contains(text)), "{skipped:?}"),
            None => assert!(skipped.is_empty(), "{skipped:?}"),
        }
    }
    // BIRD's default expiry is 7200 seconds.
    let (cache, warnings, _) = import_bird_rpki("remote 192.0.2.10; refresh 86400;");
    assert!(cache.unwrap().get("refresh_interval").is_none());
    let text = "RPKI refresh 86400 is longer than the expire interval 7200";
    assert!(warnings.iter().any(|w| w.contains(text)), "{warnings:?}");
}

#[test]
fn bird_rpki_caches_that_cannot_be_reached_the_same_way_are_left_out() {
    for (body, reason) in [
        ("disabled; remote 192.0.2.10;", "disabled in BIRD"),
        ("vrf \"blue\"; remote 192.0.2.10;", "outside VRFs only"),
        (
            "remote 192.0.2.10; transport ssh { user \"bird\"; bird private key \"/k\"; };",
            "`transport ssh` is not translated, nor are its user and keys",
        ),
        (
            "remote 192.0.2.10; transport tcp { authentication md5; password \"hidden-value\"; };",
            "md5_password",
        ),
        (
            "remote 192.0.2.10 port UNKNOWN;",
            "port is not a plain number",
        ),
        (
            "remote 192.0.2.10; expire (2 * 3600);",
            "interval is not a plain number",
        ),
        ("refresh 900;", "[[rpki.cache_servers]]"),
    ] {
        let (cache, warnings, skipped) = import_bird_rpki(body);
        assert!(cache.is_none(), "{body}: {cache:?}");
        assert!(skipped.iter().any(|s| s.contains(reason)), "{skipped:?}");
        assert!(!format!("{warnings:?}{skipped:?}").contains("hidden-value"));
    }
    let source = format!(
        "protocol rpki a {{ roa4 {{ table t1; }}; remote 192.0.2.10; }}\n\
         protocol rpki b {{ roa4 {{ table t2; }}; remote 192.0.2.11; }}\n\
         protocol rpki c from T {{ remote 192.0.2.12; }}\n{}",
        one_peer(SourceFormat::Bird, "")
    );
    let imported = import_source(SourceFormat::Bird, "bird.conf", &source).unwrap();
    assert!(!imported.config_toml.contains("192.0.2.12"));
    for (stanza, reason) in [
        ("protocol rpki b", "fills other tables"),
        ("protocol rpki c", "its template"),
    ] {
        let skipped = &imported.report.skipped;
        let found = (skipped.iter()).any(|s| s.stanza == stanza && s.guidance.contains(reason));
        assert!(found, "{stanza}: {skipped:?}");
        assert!(!skipped.iter().any(|s| s.guidance.contains("  ")));
    }
}

#[test]
fn bird_sessions_in_a_vrf_are_left_out_and_other_tables_are_named() {
    let source = "router id 192.0.2.10;
template bgp T { local as 65000; vrf \"blue\"; }
template bgp U from T { hold time 90; }
protocol bgp a from U { neighbor 192.0.2.3 as 65001; ipv4; }
protocol bgp b from U { neighbor 192.0.2.4 as 65001; vrf default; ipv4; }
protocol bgp c { local as 65000; neighbor 192.0.2.5 as 65001; vrf \"blue\"; ipv4; }
protocol bgp d { local as 65000; neighbor 192.0.2.6 as 65001; ipv4 { table t_d; }; }
protocol bgp e { local as 65000; neighbor 192.0.2.7 as 65001; ipv4 { table master4; }; }
";
    let imported = import_source(SourceFormat::Bird, "bird.conf", source).unwrap();
    let doc: toml::Value = toml::from_str(&imported.config_toml).unwrap();
    let addresses: Vec<_> = (doc["neighbors"].as_array().unwrap().iter())
        .map(|neighbor| neighbor["address"].as_str().unwrap())
        .collect();
    assert_eq!(addresses, ["192.0.2.4", "192.0.2.6", "192.0.2.7"]);
    let skipped: Vec<_> = (imported.report.skipped.iter())
        .map(|skip| skip.stanza.as_str())
        .collect();
    let expected = [
        "protocol a: session in a VRF",
        "protocol c: session in a VRF",
        "protocol d: table t_d",
    ];
    assert_eq!(skipped, expected);
    assert!(imported.report.skipped[0].guidance.contains("[[vrfs]]"));
}

#[test]
fn bird_bmp_warns_with_rustbgpd_settings() {
    let source = format!(
        "protocol bmp {{\n station address ip 192.0.2.30 port 1790;\n \
         monitoring rib in pre_policy yes;\n}}\n{}",
        one_peer(SourceFormat::Bird, "")
    );
    let imported = import_source(SourceFormat::Bird, "bird.conf", &source).unwrap();
    assert!(!imported.config_toml.contains("[bmp]"));
    let [bmp] = imported.report.skipped.as_slice() else {
        panic!("{:?}", imported.report.skipped);
    };
    assert!(bmp.guidance.contains("[bmp]"));
    assert!(bmp.guidance.contains("[[bmp.collectors]]"));
}

#[test]
fn bird_new_feature_guidance_names_the_rustbgpd_setting() {
    let top = |construct: &str| {
        let source = format!(
            "router id 192.0.2.10;\n{construct}\n\
             protocol bgp edge {{ local as 65000; neighbor 192.0.2.5 as 65001; \
             ipv4 {{ import all; export all; }}; }}\n"
        );
        import_source(SourceFormat::Bird, "bird.conf", &source)
            .unwrap()
            .report
    };
    for (construct, expected) in [
        (
            "protocol kernel k { ipv4 { export all; }; }",
            ["[[fib_tables]]", "preferred_sources"],
        ),
        (
            "protocol static s { ipv4; route 192.0.2.0/24 blackhole; }",
            ["[[networks]]", "static"],
        ),
        (
            "protocol bfd { interface \"eth0\" { min rx interval 100 ms; }; }",
            ["[[bfd_profiles]]", "graceful"],
        ),
    ] {
        let report = top(construct);
        let prefix = construct
            .split_whitespace()
            .take(2)
            .collect::<Vec<_>>()
            .join(" ");
        let skip = report
            .skipped
            .iter()
            .find(|s| s.stanza.starts_with(&prefix))
            .unwrap_or_else(|| panic!("{construct}: {:?}", report.skipped));
        for term in expected {
            assert!(
                skip.guidance.contains(term),
                "{construct}: {}",
                skip.guidance
            );
        }
    }
    let inline = "router id 192.0.2.10;\n\
        protocol bgp edge { local as 65000; neighbor 192.0.2.5 as 65001; \
        ipv4 { gateway recursive; import all; export all; }; bfd on; }\n";
    let report = import_source(SourceFormat::Bird, "bird-inline.conf", inline)
        .unwrap()
        .report;
    assert!(report.skipped.iter().any(|s| {
        s.stanza.contains("gateway recursive") && s.guidance.contains("[global.next_hop_tracking]")
    }));
    assert!(
        report
            .skipped
            .iter()
            .any(|s| s.stanza.contains("bfd on") && s.guidance.contains("[[bfd_profiles]]"))
    );
}

fn import_gobgp(source: &str) -> (toml::Value, rustbgpctl::importer::Report) {
    let source = format!("[global.config]\nas = 65000\nrouter-id = \"192.0.2.10\"\n{source}");
    let imported = import_source(SourceFormat::Gobgp, "gobgp.toml", &source).unwrap();
    let doc = toml::from_str(&imported.config_toml).unwrap();
    (doc, imported.report)
}

/// A `[[neighbors]]` entry with AS 65001 and these further lines.
fn gobgp_neighbor(address: &str, lines: &str) -> String {
    format!(
        "[[neighbors]]\n[neighbors.config]\nneighbor-address = \"{address}\"\npeer-as = 65001\n\
         {lines}\n"
    )
}

fn neighbor_setting(doc: &toml::Value, address: &str, key: &str) -> Option<toml::Value> {
    let mut neighbors = doc["neighbors"].as_array().unwrap().iter();
    let neighbor = neighbors.find(|n| n["address"].as_str() == Some(address));
    neighbor.expect(address).get(key).cloned()
}

fn assert_warnings(report: &rustbgpctl::importer::Report, starts: &[&str]) {
    for start in starts {
        let found = report.warnings.iter().any(|w| w.starts_with(start));
        assert!(found, "{start}: {:?}", report.warnings);
    }
}

#[test]
fn gobgp_local_as_is_resolved_per_neighbor() {
    let source = [
        "[[peer-groups]]\n[peer-groups.config]\npeer-group-name = \"G\"\nlocal-as = 65100\n",
        &gobgp_neighbor("192.0.2.1", "peer-group = \"G\""),
        // Back to the global AS in a group with another local-as.
        &gobgp_neighbor("192.0.2.2", "peer-group = \"G\"\nlocal-as = 65000"),
        &gobgp_neighbor("192.0.2.3", "peer-group = \"G\"\nlocal-as = 0"),
        &gobgp_neighbor("192.0.2.4", "local-as = 65200"),
        // The neighbor's own AS makes an iBGP session.
        &gobgp_neighbor("192.0.2.5", "local-as = 65001"),
    ]
    .concat();
    let (doc, report) = import_gobgp(&source);
    for (address, expected) in [
        ("192.0.2.1", Some(65100)),
        ("192.0.2.2", None),
        ("192.0.2.3", None),
        ("192.0.2.4", Some(65200)),
        ("192.0.2.5", None),
    ] {
        let value = neighbor_setting(&doc, address, "local_asn");
        assert_eq!(value.and_then(|v| v.as_integer()), expected, "{address}");
    }
    assert!(doc["peer_groups"]["G"].get("local_asn").is_none());
    assert_warnings(
        &report,
        &[
            "local-as of neighbors 192.0.2.1, 192.0.2.4: GoBGP looks only",
            "neighbor 192.0.2.5: local AS 65001 differs from global AS 65000",
        ],
    );
}

#[test]
fn gobgp_bfd_takes_unset_keys_from_the_peer_group() {
    let bfd = |address: &str, group: &str, lines: &str| {
        gobgp_neighbor(
            address,
            &format!("{group}\n[neighbors.bfd.config]\n{lines}"),
        )
    };
    let on = |address: &str, lines: &str| bfd(address, "", &format!("enabled = true\n{lines}"));
    let group = "peer-group = \"G\"";
    let source = [
        "[[peer-groups]]\n[peer-groups.config]\npeer-group-name = \"G\"\n\
         [peer-groups.bfd.config]\nenabled = true\ndesired-minimum-tx-interval = 300000\n\
         required-minimum-receive = 200000\ndetection-multiplier = 5\n",
        "[[peer-groups]]\n[peer-groups.config]\npeer-group-name = \"EMPTY\"\n\
         [peer-groups.bfd.config]\nenabled = true\n",
        &gobgp_neighbor("192.0.2.1", group),
        &bfd("192.0.2.2", group, "enabled = false"),
        &bfd("192.0.2.3", group, "required-minimum-receive = 0"),
        &on("192.0.2.4", "multihop = true\nport = 4784"),
        &bfd("192.0.2.5", "", "detection-multiplier = 4"),
        &on("192.0.2.6", "port = 4784"),
        &on("192.0.2.7", "desired-minimum-tx-interval = 300001"),
        &on("192.0.2.8", "required-minimum-receive = 50000"),
        &bfd("192.0.2.9", group, "detection-multiplier = 1"),
    ]
    .concat();
    let (doc, report) = import_gobgp(&source);
    for (address, expected) in [
        ("192.0.2.1", Some("{ profile = \"gobgp-300-200-5\" }")),
        ("192.0.2.2", None),
        ("192.0.2.3", Some("{ profile = \"gobgp-300-1000-5\" }")),
        (
            "192.0.2.4",
            Some("{ multihop = true, profile = \"gobgp-1000-1000-3\" }"),
        ),
        ("192.0.2.5", None),
        ("192.0.2.6", None),
        ("192.0.2.7", None),
        ("192.0.2.8", None),
        ("192.0.2.9", None),
    ] {
        let value = neighbor_setting(&doc, address, "bfd").map(|v| v.to_string());
        assert_eq!(value.as_deref(), expected, "{address}");
    }
    let profile = &doc["bfd_profiles"][0];
    assert_eq!(profile["min_tx_interval"].as_integer(), Some(300));
    assert_eq!(profile["min_rx_interval"].as_integer(), Some(200));
    assert_eq!(profile["multiplier"].as_integer(), Some(5));
    assert_warnings(
        &report,
        &[
            "192.0.2.4: multihop BFD: unlike GoBGP",
            "192.0.2.6: bfd port 4784: rustbgpd uses 3784",
            "192.0.2.7: bfd desired-minimum-tx-interval 300001",
            "192.0.2.8: bfd required-minimum-receive 50000",
            "192.0.2.9: bfd detection-multiplier 1",
            "peer group EMPTY: local-as and BFD go to each neighbor",
        ],
    );
}

#[test]
fn gobgp_bmp_and_rpki_servers_are_translated() {
    let server = |kind: &str, lines: &str| format!("[[{kind}]]\n[{kind}.config]\n{lines}\n");
    let bmp = |lines: &str| server("bmp-servers", lines);
    let rpki = |lines: &str| server("rpki-servers", lines);
    let source = [
        gobgp_neighbor("192.0.2.1", ""),
        bmp("address = \"192.0.2.40\"\nsys-name = \"x\""),
        bmp(
            "address = \"2001:db8::1\"\nport = 1790\nroute-monitoring-policy = \"all\"\n\
             statistics-timeout = 60\nroute-mirroring-enabled = false",
        ),
        bmp("address = \"192.0.2.41\"\nroute-monitoring-policy = \"both\""),
        bmp("address = \"bmp.example.net\""),
        rpki("address = \"192.0.2.50\"\nrecord-lifetime = 1800\npreference = 1"),
        rpki("address = \"192.0.2.51\"\nport = 70000"),
    ]
    .concat();
    let (doc, report) = import_gobgp(&source);
    assert_eq!(
        doc["bmp"]["collectors"].to_string(),
        "[{ address = \"192.0.2.40:11019\", monitor = [\"rib_in_pre\"], reconnect_interval = 30 }, \
         { address = \"[2001:db8::1]:1790\", monitor = [\"rib_in_pre\", \"rib_in_post\", \
         \"loc_rib\"], reconnect_interval = 30 }]"
    );
    assert_eq!(
        doc["rpki"]["cache_servers"].to_string(),
        "[{ address = \"192.0.2.50:323\" }]"
    );
    for stanza in [
        "bmp-servers 192.0.2.40:11019: sys-name",
        "bmp-servers 192.0.2.41:11019: route-monitoring-policy",
        "bmp-servers[3]",
        "rpki-servers 192.0.2.50:323: preference",
        "rpki-servers[1]",
    ] {
        let found = report.skipped.iter().any(|s| s.stanza == stanza);
        assert!(found, "{stanza}: {:?}", report.skipped);
    }
    assert_warnings(
        &report,
        &[
            "bmp-servers 192.0.2.40:11019: rustbgpd sends BMP statistics every 60 seconds",
            "rpki-servers 192.0.2.50:323: GoBGP drops the records 1800 seconds",
        ],
    );
}

#[test]
fn gobgp_sessions_in_a_vrf_are_left_out() {
    let source = [
        gobgp_neighbor("192.0.2.1", "vrf = \"\""),
        gobgp_neighbor(
            "192.0.2.2",
            "vrf = \"blue\"\nauth-password = \"hidden-value\"",
        ),
        "[[vrfs]]\n[vrfs.config]\nname = \"blue\"\nrd = \"65000:1\"\n".to_owned(),
    ]
    .concat();
    let (doc, report) = import_gobgp(&source);
    assert_eq!(doc["neighbors"].as_array().unwrap().len(), 1);
    let stanzas: Vec<_> = report.skipped.iter().map(|s| s.stanza.as_str()).collect();
    assert!(stanzas.contains(&"vrfs"), "{stanzas:?}");
    let session = (report.skipped.iter())
        .find(|s| s.stanza == "neighbors[1] (192.0.2.2): session in a VRF")
        .expect("reported");
    assert!(session.guidance.contains("set vrf on each"));
    assert_eq!(stanzas.len(), 2, "{stanzas:?}");
}

#[test]
fn gobgp_new_feature_guidance_names_the_rustbgpd_setting() {
    for (lines, expected) in [
        (
            "[zebra.config]\nenabled = true\n",
            ["[[fib_tables]]", "preferred_sources"],
        ),
        (
            "[global.route-selection-options.config]\nignore-as-path-length = true\n",
            ["[global.next_hop_tracking]", "route-selection-options"],
        ),
    ] {
        let report = import_source(
            SourceFormat::Gobgp,
            "go.toml",
            &one_peer(SourceFormat::Gobgp, lines),
        )
        .unwrap()
        .report;
        let skip = report
            .skipped
            .iter()
            .find(|s| expected.iter().all(|term| s.guidance.contains(term)))
            .unwrap_or_else(|| panic!("{lines}: {:?}", report.skipped));
        assert!(!skip.guidance.is_empty());
    }
}

#[test]
fn default_summaries_follow_the_role_and_stay_short() {
    let frr = |lines: &str| {
        one_peer(
            SourceFormat::Frr,
            &format!("neighbor 192.0.2.2 maximum-prefix 9\n{lines}"),
        )
    };
    let bird = "router id 192.0.2.10;\n\
        protocol bgp a { local as 65000; neighbor 192.0.2.2 as 65001; rs client; ipv4 { import limit 9; }; }\n\
        protocol bgp b { local as 65000; neighbor 192.0.2.3 as 65000; interpret communities off; ipv4; }\n";
    let gobgp = one_peer(
        SourceFormat::Gobgp,
        "[[neighbors.afi-safis]]\n[neighbors.afi-safis.config]\nafi-safi-name = \"ipv4-unicast\"\n\
         [neighbors.afi-safis.prefix-limit.config]\nmax-prefixes = 9\n\
         [[neighbors]]\n[neighbors.config]\nneighbor-address = \"192.0.2.3\"\npeer-as = 65000\n\
         [neighbors.route-reflector.config]\nroute-reflector-client = true\n",
    );
    let rr = |family: &str| {
        frr(&format!(
            "no bgp default ipv4-unicast\nneighbor 192.0.2.3 remote-as 65000\n\
             address-family {family}\n neighbor 192.0.2.3 activate\n \
             neighbor 192.0.2.3 route-reflector-client\nexit-address-family\n"
        ))
    };
    let migration = "docs/cookbook/route-server-migration.md";
    for (format, source, guide, own) in [
        (SourceFormat::Frr, frr(""), migration, "BLACKHOLE"),
        (
            SourceFormat::Frr,
            frr("neighbor 192.0.2.2 route-server-client\n"),
            migration,
            "OV_INVALID",
        ),
        (
            SourceFormat::Frr,
            rr("ipv4 unicast"),
            "docs/cookbook/route-reflector.md",
            "unreachable next hop",
        ),
        (
            SourceFormat::Frr,
            rr("ipv4 vpn"),
            "docs/cookbook/l3vpn-route-reflector.md",
            "unreachable next hop",
        ),
        (
            SourceFormat::Frr,
            rr("l2vpn evpn"),
            "docs/cookbook/evpn-fabric-rr.md",
            "unreachable next hop",
        ),
        (SourceFormat::Bird, bird.to_owned(), migration, "OV_INVALID"),
        (
            SourceFormat::Gobgp,
            gobgp,
            "docs/cookbook/route-reflector.md",
            "ORIGINATOR_ID",
        ),
    ] {
        let report = import_source(format, "router.conf", &source)
            .unwrap()
            .report;
        let has = |text: &str| report.defaults.iter().any(|note| note.contains(text));
        assert_eq!(report.guide, guide);
        assert!(has(own), "{guide}: {:?}", report.defaults);
        assert_eq!(has("OV_INVALID"), own == "OV_INVALID");
        assert_eq!(has("unreachable next hop"), own == "unreachable next hop");
        assert!(report.defaults.len() <= 8, "{:?}", report.defaults);
        // All three count a missing MED as zero, and both sides drop a learned
        // MED toward an ordinary eBGP peer.
        assert!(!has("missing MED") && !has("learned MED"));
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        assert!(root.join(guide).is_file(), "{guide}");
    }
}

#[test]
fn import_frr_local_as_modes_and_dual_as_skip() {
    let source = "router bgp 65001
 bgp router-id 192.0.2.1
 neighbor IXP peer-group
 neighbor IXP local-as 65100
 neighbor 192.0.2.2 peer-group IXP
 neighbor 192.0.2.2 remote-as 65002
 neighbor 192.0.2.2 local-as 65101 no-prepend replace-as
 neighbor 192.0.2.3 remote-as 65003
 neighbor 192.0.2.3 local-as 65102
 neighbor 192.0.2.4 remote-as 65004
 neighbor 192.0.2.4 local-as 65103 no-prepend
 neighbor 192.0.2.5 remote-as 65005
 neighbor 192.0.2.5 local-as 65104 no-prepend replace-as dual-as
 neighbor 192.0.2.6 remote-as 65006
 neighbor 192.0.2.6 local-as 65105 no-prepend replace-as
!
";
    let imported = import_source(SourceFormat::Frr, "frr.conf", source).expect("translates");
    let doc: toml::Value = toml::from_str(&imported.config_toml).expect("valid TOML");
    assert_eq!(
        doc["peer_groups"]["IXP"]["local_asn"].as_integer(),
        Some(65100)
    );
    assert_eq!(
        doc["peer_groups"]["IXP"]["local_asn_mode"].as_str(),
        Some("prepend-both")
    );
    let neighbors = doc["neighbors"].as_array().unwrap();
    fn find<'a>(arr: &'a [toml::Value], addr: &str) -> &'a toml::Value {
        arr.iter()
            .find(|n| n["address"].as_str() == Some(addr))
            .unwrap()
    }
    // Overriding group's prepend-both with no-prepend replace-as emits explicit "replace".
    assert_eq!(
        find(neighbors, "192.0.2.2")["local_asn"].as_integer(),
        Some(65101)
    );
    assert_eq!(
        find(neighbors, "192.0.2.2")["local_asn_mode"].as_str(),
        Some("replace")
    );
    // Bare local-as -> prepend-both.
    assert_eq!(
        find(neighbors, "192.0.2.3")["local_asn"].as_integer(),
        Some(65102)
    );
    assert_eq!(
        find(neighbors, "192.0.2.3")["local_asn_mode"].as_str(),
        Some("prepend-both")
    );
    // no-prepend -> keep-global.
    assert_eq!(
        find(neighbors, "192.0.2.4")["local_asn"].as_integer(),
        Some(65103)
    );
    assert_eq!(
        find(neighbors, "192.0.2.4")["local_asn_mode"].as_str(),
        Some("keep-global")
    );
    // dual-as stays skipped.
    assert!(find(neighbors, "192.0.2.5").get("local_asn").is_none());
    // Standalone no-prepend replace-as omits default local_asn_mode.
    assert_eq!(
        find(neighbors, "192.0.2.6")["local_asn"].as_integer(),
        Some(65105)
    );
    assert!(find(neighbors, "192.0.2.6").get("local_asn_mode").is_none());

    let skipped: Vec<&str> = imported
        .report
        .skipped
        .iter()
        .map(|u| u.guidance.as_str())
        .collect();
    assert_eq!(
        skipped.len(),
        1,
        "only dual-as should be skipped: {skipped:?}"
    );
    assert!(skipped[0].contains("dual-as"));
}

#[test]
fn import_bird_local_as_differs_from_global() {
    let source = "router id 192.0.2.1;

protocol bgp primary {
    local 192.0.2.1 as 65001;
    neighbor 192.0.2.2 as 65002;
    ipv4 { import all; export all; };
}

protocol bgp migrated_ebgp {
    local 192.0.2.1 as 65100;
    neighbor 192.0.2.3 as 65003;
    ipv4 { import all; export all; };
}

protocol bgp migrated_ibgp {
    local 192.0.2.1 as 65100;
    neighbor 192.0.2.4 as 65100;
    ipv4 { import all; export all; };
}
";
    let imported = import_source(SourceFormat::Bird, "bird.conf", source).expect("translates");
    assert_eq!(imported.report.local_asn, 65001);
    assert!(
        imported.config_toml.contains("local_asn = 65100"),
        "eBGP BIRD protocol with distinct local AS must emit local_asn:
{}",
        imported.config_toml
    );
    assert!(
        imported
            .report
            .warnings
            .iter()
            .any(|w| w.contains("192.0.2.4") && w.contains("local_asn")),
        "iBGP BIRD protocol with distinct local AS must warn, got: {:?}",
        imported.report.warnings
    );
}

#[test]
fn import_bird_local_as_template_override_internal_and_chained_templates() {
    // 1. Explicit global AS on a member overrides a template's different local AS.
    let override_src = "router id 192.0.2.1;

protocol bgp primary {
    local 192.0.2.1 as 65001;
    neighbor 192.0.2.2 as 65002;
    ipv4 { import all; export all; };
}

template bgp migrated {
    local 192.0.2.1 as 65100;
    ipv4 { import all; export all; };
}

protocol bgp stays_global from migrated {
    local 192.0.2.1 as 65001;
    neighbor 192.0.2.3 as 65003;
}

protocol bgp uses_template from migrated {
    neighbor 192.0.2.4 as 65004;
}
";
    let imp1 = import_source(SourceFormat::Bird, "override.conf", override_src).unwrap();
    let doc1: toml::Value = toml::from_str(&imp1.config_toml).unwrap();
    assert!(doc1["peer_groups"]["migrated"].get("local_asn").is_none());
    let n1 = doc1["neighbors"].as_array().unwrap();
    fn by_addr<'a>(arr: &'a [toml::Value], addr: &str) -> &'a toml::Value {
        arr.iter()
            .find(|n| n["address"].as_str() == Some(addr))
            .unwrap()
    }
    assert!(by_addr(n1, "192.0.2.3").get("local_asn").is_none());
    assert_eq!(
        by_addr(n1, "192.0.2.4")["local_asn"].as_integer(),
        Some(65100)
    );

    // 2. Member peering with the template's local AS (internal session) warns and omits local_asn.
    let internal_src = "router id 192.0.2.1;

protocol bgp primary {
    local 192.0.2.1 as 65001;
    neighbor 192.0.2.2 as 65002;
    ipv4 { import all; export all; };
}

template bgp migrated {
    local 192.0.2.1 as 65100;
    ipv4 { import all; export all; };
}

protocol bgp internal_via_template from migrated {
    neighbor 192.0.2.5 as 65100;
}
";
    let imp2 = import_source(SourceFormat::Bird, "internal.conf", internal_src).unwrap();
    let doc2: toml::Value = toml::from_str(&imp2.config_toml).unwrap();
    assert!(doc2["peer_groups"]["migrated"].get("local_asn").is_none());
    let n2 = doc2["neighbors"].as_array().unwrap();
    assert!(by_addr(n2, "192.0.2.5").get("local_asn").is_none());
    assert!(
        imp2.report
            .warnings
            .iter()
            .any(|w| w.contains("192.0.2.5") && w.contains("65100") && w.contains("local_asn")),
        "expected warning for internal session inheriting template local AS, got: {:?}",
        imp2.report.warnings
    );

    // 3. Chained template (base -> child -> member) propagates local_asn to the neighbor.
    let chain_src = "router id 192.0.2.1;

protocol bgp primary {
    local 192.0.2.1 as 65001;
    neighbor 192.0.2.2 as 65002;
    ipv4 { import all; export all; };
}

template bgp base_tpl {
    local 192.0.2.1 as 65100;
    ipv4 { import all; export all; };
}

template bgp child_tpl from base_tpl {
    hold time 90;
}

protocol bgp via_chain from child_tpl {
    neighbor 192.0.2.6 as 65006;
}
";
    let imp3 = import_source(SourceFormat::Bird, "chain.conf", chain_src).unwrap();
    let doc3: toml::Value = toml::from_str(&imp3.config_toml).unwrap();
    assert!(doc3["peer_groups"]["base_tpl"].get("local_asn").is_none());
    assert!(doc3["peer_groups"]["child_tpl"].get("local_asn").is_none());
    let n3 = doc3["neighbors"].as_array().unwrap();
    assert_eq!(
        by_addr(n3, "192.0.2.6")["local_asn"].as_integer(),
        Some(65100)
    );
}

#[test]
fn import_frr_local_as_ibgp_and_group_global_member_warn() {
    let source = "router bgp 65001
 bgp router-id 192.0.2.1
 neighbor MIG peer-group
 neighbor MIG local-as 65100
 neighbor 192.0.2.2 remote-as 65100
 neighbor 192.0.2.2 local-as 65100
 neighbor 192.0.2.3 peer-group MIG
 neighbor 192.0.2.3 remote-as 65001
 neighbor 192.0.2.4 peer-group MIG
 neighbor 192.0.2.4 remote-as 65004
!
";
    let imported = import_source(SourceFormat::Frr, "frr.conf", source).expect("translates");
    let doc: toml::Value = toml::from_str(&imported.config_toml).expect("valid TOML");
    let neighbors = doc["neighbors"].as_array().expect("neighbors array");
    let by_addr = |addr: &str| {
        neighbors
            .iter()
            .find(|n| n["address"].as_str() == Some(addr))
            .unwrap()
    };
    // Direct iBGP over old AS: warns and omits local_asn/local_asn_mode.
    assert!(by_addr("192.0.2.2").get("local_asn").is_none());
    assert!(by_addr("192.0.2.2").get("local_asn_mode").is_none());
    assert!(
        imported
            .report
            .warnings
            .iter()
            .any(|w| w.contains("192.0.2.2") && w.contains("65100")),
        "expected warning for FRR iBGP over local-as, got: {:?}",
        imported.report.warnings
    );
    // Group member in global AS: warns so import is not reported as clean.
    assert!(
        imported
            .report
            .warnings
            .iter()
            .any(|w| w.contains("192.0.2.3") && w.contains("65100") && w.contains("65001")),
        "expected warning for group local-as member in global AS, got: {:?}",
        imported.report.warnings
    );
    // Normal eBGP member still inherits group local_asn cleanly.
    assert_eq!(
        doc["peer_groups"]["MIG"]["local_asn"].as_integer(),
        Some(65100)
    );
    assert_eq!(by_addr("192.0.2.4")["peer_group"].as_str(), Some("MIG"));
}

/// The emitted `[[neighbors]]` or `[peer_groups]` value of a session option.
fn emitted<'a>(doc: &'a toml::Value, owner: &str, key: &str) -> Option<&'a toml::Value> {
    (doc.get("peer_groups").and_then(|groups| groups.get(owner)))
        .or_else(|| {
            (doc["neighbors"].as_array().unwrap().iter())
                .find(|n| n["address"].as_str() == Some(owner))
        })
        .expect(owner)
        .get(key)
}

#[test]
fn own_as_acceptance_translates_from_all_three_sources() {
    let frr = "router bgp 65001\n bgp router-id 192.0.2.1\n neighbor SITES peer-group\n \
        neighbor SITES remote-as 65002\n neighbor 192.0.2.2 peer-group SITES\n \
        neighbor 192.0.2.3 remote-as 65003\n neighbor 192.0.2.4 remote-as 65004\n \
        neighbor 192.0.2.5 remote-as 65005\n address-family ipv4 unicast\n  \
        neighbor SITES allowas-in 2\n  neighbor 192.0.2.3 allowas-in\n  \
        neighbor 192.0.2.4 allowas-in origin\n  neighbor 192.0.2.5 allowas-in 11\n \
        exit-address-family\n!\n";
    let bird = "router id 192.0.2.1;\ntemplate bgp SITES {\n  local as 65001;\n  \
        allow local as 2;\n}\nprotocol bgp a from SITES {\n  neighbor 192.0.2.2 as 65002;\n}\n\
        protocol bgp b {\n  local as 65001;\n  neighbor 192.0.2.3 as 65003;\n  \
        allow local as 3;\n}\nprotocol bgp c {\n  local as 65001;\n  \
        neighbor 192.0.2.4 as 65004;\n  allow local as;\n}\nprotocol bgp d {\n  \
        local as 65001;\n  neighbor 192.0.2.5 as 65005;\n  allow local as 11;\n}\n";
    let go = |peer: &str, asn: u32, times: &str| {
        format!(
            "[[neighbors]]\n[neighbors.config]\nneighbor-address = \"{peer}\"\npeer-as = {asn}\n\
             [neighbors.as-path-options.config]\nallow-own-as = {times}\n"
        )
    };
    let gobgp = format!(
        "[global.config]\nas = 65001\nrouter-id = \"192.0.2.1\"\n\
         [[peer-groups]]\n[peer-groups.config]\npeer-group-name = \"SITES\"\npeer-as = 65002\n\
         [peer-groups.as-path-options.config]\nallow-own-as = 2\n\
         [[neighbors]]\n[neighbors.config]\nneighbor-address = \"192.0.2.2\"\n\
         peer-group = \"SITES\"\n{}{}{}",
        // GoBGP writes some whole numbers like this.
        go("192.0.2.3", 65003, "3.0"),
        go("192.0.2.4", 65004, "true"),
        go("192.0.2.5", 65005, "11"),
    );
    for (format, source) in [
        (SourceFormat::Frr, frr),
        (SourceFormat::Bird, bird),
        (SourceFormat::Gobgp, gobgp.as_str()),
    ] {
        let imported = import_source(format, "source", source).expect("translates");
        let doc: toml::Value = toml::from_str(&imported.config_toml).expect("valid TOML");
        let times = |owner| emitted(&doc, owner, "allow_own_as").and_then(toml::Value::as_integer);
        let case = format!("{format:?}\n{}", imported.config_toml);
        assert_eq!(times("SITES"), Some(2), "{case}");
        assert_eq!(times("192.0.2.2"), None, "inherited: {case}");
        assert_eq!(times("192.0.2.3"), Some(3), "{case}");
        // No number in BIRD and `origin` in FRR have no equivalent, and more
        // than ten is out of range here. The report names each of them.
        assert_eq!(times("192.0.2.4"), None, "{case}");
        assert_eq!(times("192.0.2.5"), None, "{case}");
        let report = &imported.report;
        let named = (report.skipped.iter())
            .filter(|skip| skip.guidance.contains("allow_own_as"))
            .count()
            + (report.warnings.iter())
                .filter(|warning| warning.contains("set allow_own_as by hand"))
                .count();
        assert_eq!(named, 2, "{:?} {:?}", report.skipped, report.warnings);
    }
}

#[test]
fn a_frr_setting_of_some_families_warns_that_it_will_cover_all() {
    for (second, warns) in [("", true), ("  neighbor 192.0.2.2 allowas-in 1\n", false)] {
        let source = format!(
            "router bgp 65001\n bgp router-id 192.0.2.1\n neighbor 192.0.2.2 remote-as 65002\n \
             address-family ipv4 unicast\n  neighbor 192.0.2.2 allowas-in 1\n exit-address-family\n \
             address-family ipv6 unicast\n  neighbor 192.0.2.2 activate\n{second} \
             exit-address-family\n!\n"
        );
        let report = import_source(SourceFormat::Frr, "frr.conf", &source)
            .expect("translates")
            .report;
        let warned =
            (report.warnings.iter()).any(|w| w.contains("allowas-in is not set for ipv6_unicast"));
        assert_eq!(warned, warns, "{:?}", report.warnings);
    }
}

#[test]
fn as_override_translates_except_on_ibgp() {
    let frr = "router bgp 65001\n bgp router-id 192.0.2.1\n neighbor SITES peer-group\n \
        neighbor SITES remote-as 65002\n neighbor 192.0.2.2 peer-group SITES\n \
        neighbor 192.0.2.3 remote-as 65003\n neighbor 192.0.2.4 remote-as 65001\n \
        address-family ipv4 unicast\n  neighbor SITES as-override\n  \
        neighbor 192.0.2.3 as-override\n  neighbor 192.0.2.4 as-override\n \
        exit-address-family\n!\n";
    let go = |peer: &str, asn: u32, on: &str| {
        format!(
            "[[neighbors]]\n[neighbors.config]\nneighbor-address = \"{peer}\"\npeer-as = {asn}\n\
             [neighbors.as-path-options.config]\nreplace-peer-as = {on}\n"
        )
    };
    let gobgp = format!(
        "[global.config]\nas = 65001\nrouter-id = \"192.0.2.1\"\n\
         [[peer-groups]]\n[peer-groups.config]\npeer-group-name = \"SITES\"\npeer-as = 65002\n\
         [peer-groups.as-path-options.config]\nreplace-peer-as = true\n\
         [[neighbors]]\n[neighbors.config]\nneighbor-address = \"192.0.2.2\"\n\
         peer-group = \"SITES\"\n{}{}{}",
        go("192.0.2.3", 65003, "true"),
        go("192.0.2.4", 65001, "true"),
        go("192.0.2.5", 65005, "1"),
    );
    for (format, source) in [
        (SourceFormat::Frr, frr),
        (SourceFormat::Gobgp, gobgp.as_str()),
    ] {
        let imported = import_source(format, "source", source).expect("translates");
        let doc: toml::Value = toml::from_str(&imported.config_toml).expect("valid TOML");
        let on = |owner| emitted(&doc, owner, "as_override").and_then(toml::Value::as_bool);
        let case = format!("{format:?}\n{}", imported.config_toml);
        assert_eq!(on("SITES"), Some(true), "{case}");
        assert_eq!(on("192.0.2.2"), None, "inherited: {case}");
        assert_eq!(on("192.0.2.3"), Some(true), "{case}");
        assert_eq!(on("192.0.2.4"), Some(false), "{case}");
        let warned = |text: &str| imported.report.warnings.iter().any(|w| w.contains(text));
        assert!(
            warned("192.0.2.4: AS override has no use on iBGP"),
            "{case}"
        );
        if format == SourceFormat::Gobgp {
            assert_eq!(on("192.0.2.5"), None, "{case}");
            assert!(
                warned("set as_override by hand"),
                "{:?}",
                imported.report.warnings
            );
        }
    }
}

#[test]
fn frr_allowas_in_that_differs_between_families_warns() {
    // Lines of the IPv4 block, lines of the IPv6 block, and the warning.
    for (ipv4, ipv6, expected) in [
        (
            "neighbor 192.0.2.2 allowas-in 1",
            "neighbor 192.0.2.2 allowas-in",
            Some("3 for ipv6_unicast, 1 for ipv4_unicast; rustbgpd applies allow_own_as = 3"),
        ),
        (
            "neighbor SITES allowas-in 1",
            "neighbor SITES allowas-in 4",
            Some("4 for ipv6_unicast, 1 for ipv4_unicast; rustbgpd applies allow_own_as = 4"),
        ),
        // The neighbor's own number replaces the group's in that family only.
        (
            "neighbor SITES allowas-in 5",
            "neighbor SITES allowas-in 5\n  neighbor 192.0.2.2 allowas-in 2",
            Some("2 for ipv6_unicast, 5 for ipv4_unicast; rustbgpd applies allow_own_as = 2"),
        ),
        (
            "neighbor 192.0.2.2 allowas-in 2",
            "neighbor 192.0.2.2 allowas-in 2",
            None,
        ),
        (
            "neighbor SITES allowas-in 2",
            "neighbor SITES allowas-in 6\n  neighbor 192.0.2.2 allowas-in 2",
            None,
        ),
    ] {
        let source = format!(
            "router bgp 65001\n bgp router-id 192.0.2.1\n neighbor SITES peer-group\n \
             neighbor SITES remote-as 65002\n neighbor 192.0.2.2 peer-group SITES\n \
             address-family ipv4 unicast\n  {ipv4}\n exit-address-family\n \
             address-family ipv6 unicast\n  neighbor SITES activate\n  {ipv6}\n \
             exit-address-family\n!\n"
        );
        let report = import_source(SourceFormat::Frr, "frr.conf", &source)
            .expect("translates")
            .report;
        let warned: Vec<_> = (report.warnings.iter())
            .filter(|warning| warning.contains("allowas-in"))
            .collect();
        assert_eq!(warned.len(), usize::from(expected.is_some()), "{warned:?}");
        if let Some(expected) = expected {
            assert!(
                warned[0].starts_with(&format!("neighbor 192.0.2.2: allowas-in is {expected}")),
                "{warned:?}"
            );
        }
    }
}

#[test]
fn frr_as_override_with_another_local_as_warns() {
    let all = "neighbor SITES local-as 65009\n neighbor SITES as-override";
    for (settings, expected) in [
        (
            "neighbor 192.0.2.2 local-as 65009 no-prepend replace-as\n neighbor 192.0.2.2 as-override",
            Some(65009),
        ),
        (all, Some(65009)),
        (
            "neighbor SITES local-as 65009\n neighbor 192.0.2.2 local-as 65008\n \
             neighbor SITES as-override",
            Some(65008),
        ),
        ("neighbor SITES local-as 65009", None),
        ("neighbor SITES as-override", None),
        // The same AS as `router bgp`: both put in 65001.
        (
            "neighbor SITES local-as 65001\n neighbor SITES as-override",
            None,
        ),
    ] {
        let source = format!(
            "router bgp 65001\n bgp router-id 192.0.2.1\n neighbor SITES peer-group\n \
             neighbor SITES remote-as 65002\n neighbor 192.0.2.2 peer-group SITES\n {settings}\n!\n"
        );
        let report = import_source(SourceFormat::Frr, "frr.conf", &source)
            .expect("translates")
            .report;
        let warned: Vec<_> = (report.warnings.iter())
            .filter(|warning| warning.contains("as-override"))
            .collect();
        assert_eq!(warned.len(), usize::from(expected.is_some()), "{warned:?}");
        if let Some(asn) = expected {
            assert!(
                warned[0].starts_with(&format!(
                    "neighbor 192.0.2.2: as-override with local-as {asn}: FRR puts the router bgp \
                     AS 65001 in place of the neighbor's AS, rustbgpd puts {asn}."
                )),
                "{warned:?}"
            );
        }
    }
}

#[test]
fn bird_literal_define_used_in_bgp_is_not_reported_as_untranslated() {
    let source = "define RS_AS = 65501;\n\
                  protocol bgp a { local as RS_AS; neighbor 192.0.2.2 as 64501; ipv4; }\n";
    let imported = import_source(SourceFormat::Bird, "source", source).expect("translates");
    let doc: toml::Value = toml::from_str(&imported.config_toml).unwrap();
    assert_eq!(doc["global"]["asn"].as_integer(), Some(65501));
    assert!(
        imported
            .report
            .skipped
            .iter()
            .all(|skip| !skip.stanza.starts_with("define RS_AS")),
        "resolved literal define must not be reported as untranslated: {:?}",
        imported.report.skipped
    );

    let source = "define NETS = [ 192.0.2.0/24 ];\n\
                  protocol bgp a { local as 64500; neighbor 192.0.2.2 as 64501; ipv4; }\n";
    let imported = import_source(SourceFormat::Bird, "source", source).expect("translates");
    assert!(
        imported
            .report
            .skipped
            .iter()
            .any(|skip| skip.stanza.starts_with("define NETS")),
        "an expression define is still reported: {:?}",
        imported.report.skipped
    );
}

#[test]
fn the_port_to_dial_translates_from_all_three_sources() {
    let frr = "router bgp 65001\n bgp router-id 192.0.2.1\n neighbor 192.0.2.2 remote-as 65002\n \
        neighbor 192.0.2.2 port 1179\n neighbor 192.0.2.3 remote-as 65003\n \
        neighbor 192.0.2.3 port 0\n!\n";
    let bird = "router id 192.0.2.1;\nprotocol bgp a {\n  local as 65001;\n  \
        neighbor 192.0.2.2 port 1179 as 65002;\n  ipv4;\n}\nprotocol bgp b {\n  local as 65001;\n  \
        neighbor 192.0.2.3 port 0 as 65003;\n  ipv4;\n}\n";
    let gobgp = "[global.config]\nas = 65001\nrouter-id = \"192.0.2.1\"\n\
        [[neighbors]]\n[neighbors.config]\nneighbor-address = \"192.0.2.2\"\npeer-as = 65002\n\
        [neighbors.transport.config]\nremote-port = 1179\n\
        [[neighbors]]\n[neighbors.config]\nneighbor-address = \"192.0.2.3\"\npeer-as = 65003\n\
        [neighbors.transport.config]\nremote-port = 0\n";
    for (format, source) in [
        (SourceFormat::Frr, frr),
        (SourceFormat::Bird, bird),
        (SourceFormat::Gobgp, gobgp),
    ] {
        let imported = import_source(format, "source", source).expect("translates");
        let doc: toml::Value = toml::from_str(&imported.config_toml).expect("valid TOML");
        let port = |owner| emitted(&doc, owner, "remote_port").and_then(toml::Value::as_integer);
        assert_eq!(
            port("192.0.2.2"),
            Some(1179),
            "{format:?}\n{}",
            imported.config_toml
        );
        assert_eq!(
            port("192.0.2.3"),
            None,
            "{format:?}\n{}",
            imported.config_toml
        );
        let report = &imported.report;
        assert_eq!(
            report.skipped.len() + report.warnings.len(),
            1,
            "only the unusable port is reported: {:?} {:?}",
            report.skipped,
            report.warnings
        );
    }
}

/// BIRD keeps a template's port until a protocol writes one, 179 included.
#[test]
fn a_bird_protocol_can_leave_the_port_of_its_template() {
    let source = "router id 192.0.2.1;\ntemplate bgp T {\n  local as 65001;\n  \
        neighbor 192.0.2.9 port 1179 as 65009;\n  ipv4;\n}\n\
        protocol bgp a from T {\n  neighbor 192.0.2.2 port 179 as 65002;\n}\n\
        protocol bgp b from T {\n  neighbor 192.0.2.3 as 65003;\n}\n";
    let imported = import_source(SourceFormat::Bird, "source", source).expect("translates");
    let doc: toml::Value = toml::from_str(&imported.config_toml).expect("valid TOML");
    let port = |owner| {
        emitted(&doc, owner, "remote_port")
            .or_else(|| emitted(&doc, "T", "remote_port"))
            .and_then(toml::Value::as_integer)
    };
    let config = &imported.config_toml;
    assert_eq!(port("192.0.2.2"), Some(179), "{config}");
    assert_eq!(port("192.0.2.3"), Some(1179), "{config}");
}

/// A group's setting reaches its members unless one turns it off.
#[test]
fn passive_translates_from_all_three_sources() {
    let frr = "router bgp 65001\n bgp router-id 192.0.2.1\n neighbor G peer-group\n \
        neighbor G remote-as 65002\n neighbor G passive\n neighbor 192.0.2.2 peer-group G\n!\n";
    let bird = "router id 192.0.2.1;\ntemplate bgp G {\n  local as 65001;\n  passive;\n  ipv4;\n}\n\
        protocol bgp a from G {\n  neighbor 192.0.2.2 as 65002;\n}\n\
        protocol bgp b from G {\n  neighbor 192.0.2.3 as 65003;\n  passive off;\n}\n";
    let gobgp = "[global.config]\nas = 65001\nrouter-id = \"192.0.2.1\"\n\
        [[peer-groups]]\n[peer-groups.config]\npeer-group-name = \"G\"\n\
        [peer-groups.transport.config]\npassive-mode = true\n\
        [[neighbors]]\n[neighbors.config]\nneighbor-address = \"192.0.2.2\"\npeer-as = 65002\n\
        peer-group = \"G\"\n\
        [[neighbors]]\n[neighbors.config]\nneighbor-address = \"192.0.2.3\"\npeer-as = 65003\n\
        peer-group = \"G\"\n[neighbors.transport.config]\npassive-mode = false\n";
    for (format, source) in [
        (SourceFormat::Frr, frr),
        (SourceFormat::Bird, bird),
        (SourceFormat::Gobgp, gobgp),
    ] {
        let imported = import_source(format, "source", source).expect("translates");
        let report = &imported.report;
        assert_eq!(
            report.exit_code, 0,
            "{:?} {:?}",
            report.skipped, report.warnings
        );
        let config = &imported.config_toml;
        let doc: toml::Value = toml::from_str(config).expect("valid TOML");
        let passive = |owner| emitted(&doc, owner, "passive").and_then(toml::Value::as_bool);
        assert_eq!(passive("G"), Some(true), "{format:?}\n{config}");
        assert_eq!(passive("192.0.2.2"), None, "{format:?}\n{config}");
        if format != SourceFormat::Frr {
            assert_eq!(passive("192.0.2.3"), Some(false), "{format:?}\n{config}");
        }
    }
}

#[test]
fn the_connect_retry_timer_translates_from_all_three_sources() {
    let frr = |secs: &str| {
        format!(
            "router bgp 65001\n bgp router-id 192.0.2.1\n neighbor 192.0.2.2 remote-as 65002\n \
             neighbor 192.0.2.2 timers connect {secs}\n!\n"
        )
    };
    let bird = |secs: &str| {
        format!(
            "router id 192.0.2.1;\nprotocol bgp a {{\n  local as 65001;\n  \
             neighbor 192.0.2.2 as 65002;\n  connect retry time {secs};\n  ipv4;\n}}\n"
        )
    };
    let gobgp = |secs: &str| {
        format!(
            "[global.config]\nas = 65001\nrouter-id = \"192.0.2.1\"\n[[neighbors]]\n\
             [neighbors.config]\nneighbor-address = \"192.0.2.2\"\npeer-as = 65002\n\
             [neighbors.timers.config]\nconnect-retry = {secs}\n"
        )
    };
    // The longest wait is 300 seconds. Zero is not an interval.
    for (secs, expected) in [("20", Some(20)), ("65535", Some(300)), ("0", None)] {
        for (format, source) in [
            (SourceFormat::Frr, frr(secs)),
            (SourceFormat::Bird, bird(secs)),
            (SourceFormat::Gobgp, gobgp(secs)),
        ] {
            let imported = import_source(format, "source", &source).expect("translates");
            let doc: toml::Value = toml::from_str(&imported.config_toml).expect("valid TOML");
            let value = emitted(&doc, "192.0.2.2", "connect_retry_time");
            assert_eq!(
                value.and_then(toml::Value::as_integer),
                expected,
                "{format:?} {secs}"
            );
            let report = &imported.report;
            assert_eq!(
                report.skipped.len() + report.warnings.len(),
                1,
                "{format:?} {secs}: {:?} {:?}",
                report.skipped,
                report.warnings
            );
        }
    }
}
