//! Golden-file, refusal, abort, and fingerprint coverage for the
//! renderer. The single checked-in fixture carries three clients; the
//! third has a deliberately empty IRR prefix bundle, so the untouched
//! fixture proves the implausible-set abort and every other case is a
//! targeted mutation of the same context.

use rs_config_render::{
    Exit, Options, RenderError, SiteLocalFile, SiteLocalInput, render, render_site_local,
};
use rustbgpd_policy::rpol::run_rpol_tests;

const FIXTURE: &str = include_str!("fixtures/context-small.yml");

/// A verbatim `arouteserver template-context` dump (pinned
/// pierky/arouteserver image, arouteserver 1.23.2) of the M90
/// differential lab's site — the *sectioned report* form.
const SECTIONED: &str =
    include_str!("../../../tests/interop/m90-differential/context-sectioned.yml");
/// The hand-authored single-document context for the same site.
const M90_HAND: &str = include_str!("../../../tests/interop/m90-differential/context.yml");
/// The M106 sibling site (IRR white lists plus the daemon's control
/// matrix), dumped by the same pinned image, and its hand-authored twin.
const M106_SECTIONED: &str = include_str!(
    "../../../tests/interop/m106-rs-white-list-control-differential/context-sectioned.yml"
);
const M106_HAND: &str =
    include_str!("../../../tests/interop/m106-rs-white-list-control-differential/context.yml");
/// The M107 RFC 8950 uniform-fleet site (IPv6-only members, `rfc8950`
/// on), dumped by the same pinned image, and its hand-authored twin.
const M107_SECTIONED: &str =
    include_str!("../../../tests/interop/m107-rs-rfc8950-uniform-fleet/context-sectioned.yml");
const M107_HAND: &str =
    include_str!("../../../tests/interop/m107-rs-rfc8950-uniform-fleet/context.yml");

fn fixture_value() -> serde_yaml::Value {
    serde_yaml::from_str(FIXTURE).expect("fixture parses")
}

/// Set a nested mapping value, creating no intermediate nodes — every
/// path used here exists in the fixture.
fn set_path(root: &mut serde_yaml::Value, path: &[&str], new: serde_yaml::Value) {
    let mut node = root;
    for key in &path[..path.len() - 1] {
        node = node
            .as_mapping_mut()
            .unwrap_or_else(|| panic!("{key}: parent is not a mapping"))
            .get_mut(serde_yaml::Value::String((*key).to_owned()))
            .unwrap_or_else(|| panic!("missing fixture path segment {key}"));
    }
    node.as_mapping_mut()
        .expect("leaf parent is a mapping")
        .insert(
            serde_yaml::Value::String(path[path.len() - 1].to_owned()),
            new,
        );
}

fn set_client(root: &mut serde_yaml::Value, n: usize, path: &[&str], new: serde_yaml::Value) {
    set_path(&mut root["clients"][n], path, new);
}

fn set_client_multihop(root: &mut serde_yaml::Value, n: usize, ttl: u64) {
    set_client(root, n, &["cfg", "multihop"], ttl.into());
}

fn set_client_announce(root: &mut serde_yaml::Value, n: usize, value: bool) {
    set_client(
        root,
        n,
        &["cfg", "blackhole_filtering", "announce_to_client"],
        value.into(),
    );
}

fn set_blackhole_policy(root: &mut serde_yaml::Value, family: &str, policy: Option<&str>) {
    let value = policy.map_or(serde_yaml::Value::Null, |p| p.into());
    set_path(root, &["cfg", "blackhole_filtering", family], value);
}

fn to_yaml(value: &serde_yaml::Value) -> String {
    serde_yaml::to_string(value).expect("value serializes")
}

/// The fixture with the deliberately-broken third client removed — the
/// healthy context every non-abort test renders.
fn healthy_value() -> serde_yaml::Value {
    let mut value = fixture_value();
    let clients = value["clients"].as_sequence_mut().expect("clients list");
    clients.retain(|c| c["id"].as_str() != Some("AS51325_1"));
    value["irrdb_info"]
        .as_mapping_mut()
        .expect("irrdb_info mapping")
        .remove(serde_yaml::Value::String("AS51325_bundle".to_owned()));
    value
}

fn rtr_options() -> Options {
    Options {
        rtr_caches: vec!["127.0.0.1:3323".to_owned()],
        ..Options::default()
    }
}

/// Load-bearing: the rendered hygiene tests pin every scrub term. Deleting any
/// one leaves `expect rs-hygiene == accept` true, so only the `removes`
/// assertions of `member-sent-scrubbed-communities-are-removed` can catch it.
#[test]
fn hygiene_tests_fail_when_a_scrub_term_is_deleted() {
    let rendered = render(&to_yaml(&healthy_value()), &rtr_options()).expect("healthy render");
    let hygiene = &rendered.files["policy/rs-hygiene.rpol"];
    assert!(run_rpol_tests(hygiene).unwrap().all_passed());
    let scrubs = hygiene
        .lines()
        .filter(|line| line.trim_start().starts_with("term scrub-"))
        .collect::<Vec<_>>();
    assert_eq!(scrubs.len(), 4, "{hygiene}");
    for scrub in scrubs {
        let without = hygiene.replace(&format!("{scrub}\n"), "");
        let report = run_rpol_tests(&without).unwrap();
        let names = report
            .failures
            .iter()
            .map(|failure| failure.name.as_str())
            .collect::<Vec<_>>();
        assert_eq!(
            names,
            ["member-sent-scrubbed-communities-are-removed"],
            "{scrub}"
        );
    }
}

/// The invalid-ASN loop never meets a path the long-path term rejects, so a
/// path past the loop's 4,096-element cap is a plain reject rather than a
/// fail-closed evaluation error. A path at the limit is rejected by
/// `reject-invalid-asn`; longer ones by `reject-long-as-path`, which the
/// term ablations below pin as the reject cause.
#[test]
fn long_paths_with_invalid_asns_reject_without_an_evaluation_error() {
    let rendered = render(&to_yaml(&healthy_value()), &rtr_options()).expect("healthy render");
    let mut hygiene = rendered.files["policy/rs-hygiene.rpol"].clone();
    for (name, len) in [
        ("at-the-limit", 32),
        ("just-over", 33),
        ("past-loop-cap", 5000),
    ] {
        // `len` ASNs in all: `len - 1` fillers, then the invalid ASN.
        let path = vec!["3333"; len - 1].join(" ");
        hygiene.push_str(&format!(
            "test long-{name} {{\n    route {{ prefix 203.0.113.0/24; as-path \"{path} 64512\" }}\n    \
             expect rs-hygiene == reject\n}}\n"
        ));
    }
    let report = run_rpol_tests(&hygiene).unwrap();
    assert!(report.all_passed(), "{:#?}", report.failures);

    // Which of the new cases stop rejecting once a term is removed.
    let failing_without = |term: &str| {
        let start = hygiene.find(term).expect("rendered term");
        let end = if hygiene[start..].starts_with("    term reject-invalid-asn {\n") {
            start + hygiene[start..].find("\n    }\n").expect("term end") + "\n    }\n".len()
        } else {
            start + hygiene[start..].find('\n').expect("line end") + 1
        };
        let without = format!("{}{}", &hygiene[..start], &hygiene[end..]);
        run_rpol_tests(&without)
            .unwrap()
            .failures
            .iter()
            .map(|failure| failure.name.clone())
            .filter(|name| name.starts_with("long-"))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        failing_without("    term reject-invalid-asn {\n"),
        ["long-at-the-limit"]
    );
    assert_eq!(
        failing_without("    term reject-long-as-path "),
        ["long-just-over", "long-past-loop-cap"]
    );
}

fn refusals(result: Result<rs_config_render::Rendered, RenderError>) -> Vec<String> {
    match result {
        Err(RenderError::Refused(items)) => items,
        Ok(_) => panic!("expected refusal, render succeeded"),
        Err(other) => panic!("expected refusal, got: {other}"),
    }
}

fn set_general_community(root: &mut serde_yaml::Value, name: &str, value: serde_yaml::Value) {
    root["cfg"]["communities"]
        .as_mapping_mut()
        .expect("fixture cfg.communities is a mapping")
        .insert(serde_yaml::Value::String(name.to_owned()), value);
}

#[test]
fn golden_files_match() {
    let rendered = render(&to_yaml(&healthy_value()), &rtr_options()).expect("healthy render");
    let goldens = [
        ("config.toml", include_str!("golden/config.toml")),
        (
            "policy/rs-hygiene.rpol",
            include_str!("golden/rs-hygiene.rpol"),
        ),
        (
            "policy/client-as4242-1.rpol",
            include_str!("golden/client-as4242-1.rpol"),
        ),
        (
            "policy/client-as197000-1.rpol",
            include_str!("golden/client-as197000-1.rpol"),
        ),
        (
            "datasets/client-as4242-1-origins.list",
            include_str!("golden/client-as4242-1-origins.list"),
        ),
        (
            "datasets/client-as4242-1-prefixes.list",
            include_str!("golden/client-as4242-1-prefixes.list"),
        ),
        (
            "datasets/client-as197000-1-origins.list",
            include_str!("golden/client-as197000-1-origins.list"),
        ),
        (
            "datasets/client-as197000-1-prefixes.list",
            include_str!("golden/client-as197000-1-prefixes.list"),
        ),
    ];
    assert_eq!(
        rendered.files.len(),
        goldens.len(),
        "unexpected file set: {:?}",
        rendered.files.keys().collect::<Vec<_>>()
    );
    for (path, expected) in goldens {
        let actual = rendered
            .files
            .get(path)
            .unwrap_or_else(|| panic!("missing rendered file {path}"));
        assert_eq!(actual, expected, "golden mismatch for {path}");
    }
    assert!(!rendered.files["config.toml"].contains("blackhole-cover"));
    assert!(
        rendered
            .files
            .keys()
            .all(|path| !path.contains("blackhole-cover"))
    );
    assert!(rendered.warnings.is_empty(), "{:?}", rendered.warnings);
}

/// Route-server-client export keeps extended communities, so an RFC 8097
/// tag on import reaches every member (draft-ietf-sidrops-avoid-rpki-state-in-bgp §6).
#[test]
fn hygiene_never_tags_rpki_validation_state() {
    for reject_invalid in [true, false] {
        let mut value = healthy_value();
        set_path(
            &mut value,
            &[
                "cfg",
                "filtering",
                "rpki_bgp_origin_validation",
                "reject_invalid",
            ],
            reject_invalid.into(),
        );
        let rendered = render(&to_yaml(&value), &rtr_options()).expect("render");
        assert!(
            rendered.files["config.toml"].contains("[rpki]"),
            "OV must be on"
        );
        let hygiene = &rendered.files["policy/rs-hygiene.rpol"];
        assert!(
            !hygiene.contains("add ext-community OV_"),
            "rs-hygiene.rpol tags RFC 8097 validation state toward members \
             (reject_invalid = {reject_invalid}):\n{hygiene}"
        );
    }
}

/// `reject_invalid: true` rejects RPKI-invalid routes on import.
/// `reject_invalid: false` keeps them, and `rs-rpki-invalid-export` leads
/// every export chain, ahead of site hooks and blackhole policy, so no client
/// receives an ordinary invalid route. Authorized BLACKHOLE requests pass on
/// to the client's blackhole export policy.
#[test]
fn rpki_invalid_rejects_follow_reject_invalid() {
    let site = SiteLocalInput {
        merge: SiteLocalFile {
            source_path: "merge.toml".into(),
            bytes: b"[policy]\nexport_chain = [\"site-all\"]\n\
                     [[neighbors]]\naddress = \"192.0.2.11\"\nexport_policy_chain = [\"site-peer\"]\n"
                .to_vec(),
        },
        policies: vec![SiteLocalFile {
            source_path: "site.rpol".into(),
            bytes: b"policy site-all { term t { accept } }\npolicy site-peer { term t { accept } }\n"
                .to_vec(),
        }],
    };
    for reject_invalid in [true, false] {
        for blackhole in [false, true] {
            let mut value = healthy_value();
            set_path(
                &mut value,
                &[
                    "cfg",
                    "filtering",
                    "rpki_bgp_origin_validation",
                    "reject_invalid",
                ],
                reject_invalid.into(),
            );
            if blackhole {
                set_blackhole_policy(&mut value, "policy_ipv4", Some("propagate-unchanged"));
                set_path(
                    &mut value,
                    &["cfg", "communities", "blackholing", "std"],
                    serde_yaml::Value::String("65500:666".to_owned()),
                );
            }
            let case = format!("reject_invalid = {reject_invalid}, blackhole = {blackhole}");
            let rendered = render(&to_yaml(&value), &rtr_options()).expect("render");
            let hygiene = &rendered.files["policy/rs-hygiene.rpol"];
            assert_eq!(
                hygiene.contains("term reject-rpki-invalid "),
                reject_invalid,
                "{case}:\n{hygiene}"
            );
            if blackhole {
                let client = &rendered.files["policy/client-as4242-1.rpol"];
                assert_eq!(
                    client.contains("term reject-ordinary-rpki-invalid "),
                    reject_invalid,
                    "{case}:\n{client}"
                );
            }

            let export = !reject_invalid;
            assert_eq!(
                hygiene.contains(
                    "policy rs-rpki-invalid-export {\n\
                     \x20   # Authorized blackhole requests are not origin-validated.\n\
                     \x20   term announce-blackhole-request { if (route.family == ipv4-unicast) && route.communities has BLACKHOLE { accept } }\n\
                     \x20   term deny-rpki-invalid { if route.rpki == invalid { reject } }\n}"
                ),
                export && blackhole,
                "{case}:\n{hygiene}"
            );
            assert_eq!(
                hygiene.contains(
                    "policy rs-rpki-invalid-export {\n\
                     \x20   term deny-rpki-invalid { if route.rpki == invalid { reject } }\n}"
                ),
                export && !blackhole,
                "{case}:\n{hygiene}"
            );
            assert_eq!(
                hygiene.contains("expect rs-rpki-invalid-export == reject"),
                export,
                "{case}"
            );
            let report = run_rpol_tests(hygiene).unwrap();
            assert!(report.all_passed(), "{case}: {:?}", report.failures);

            let head = if export {
                "\"rs-rpki-invalid-export\", "
            } else {
                ""
            };
            let base = if blackhole {
                "rs-blackhole-export-1"
            } else {
                "rs-transparent-export"
            };
            let config = &rendered.files["config.toml"];
            assert!(
                config.contains(&format!(
                    "\nexport_chain = [{head}\"rs-transparent-export\"]\n"
                )),
                "{case}:\n{config}"
            );
            if blackhole {
                assert!(
                    config.contains(&format!("\nexport_policy_chain = [{head}\"{base}\"]\n")),
                    "{case}:\n{config}"
                );
            }

            let with_site =
                render_site_local(&to_yaml(&value), &rtr_options(), &site).expect("site render");
            let config = &with_site.files["config.toml"];
            let peer = format!("[{head}\"site-all\", \"site-peer\", \"{base}\"]");
            let other = format!("[{head}\"site-all\", \"{base}\"]");
            assert!(
                config.contains(&format!("\nexport_policy_chain = {peer}\n")),
                "{case}:\n{config}"
            );
            let chains: Vec<String> = with_site.receipt["site_local"]["final_neighbors"]
                .as_array()
                .unwrap()
                .iter()
                .map(|n| n["export_policy_chain"].to_string().replace(',', ", "))
                .collect();
            assert_eq!(chains[0], peer, "{case}");
            if !blackhole {
                assert_eq!(chains[1], other, "{case}");
                assert!(
                    config.contains(&format!("\nexport_policy_chain = {other}\n")),
                    "{case}:\n{config}"
                );
            }
        }
    }
}

#[test]
fn receipt_carries_cardinalities_and_fingerprint() {
    let rendered = render(&to_yaml(&healthy_value()), &rtr_options()).expect("healthy render");
    let receipt = &rendered.receipt;
    assert_eq!(
        receipt["context_fingerprint"],
        rs_config_render::expected_fingerprint()
    );
    let clients = receipt["clients"].as_array().expect("clients array");
    assert_eq!(clients.len(), 2);
    assert_eq!(clients[0]["id"], "AS4242_1");
    assert_eq!(clients[0]["prefix_set_size"], 2);
    assert_eq!(clients[0]["origin_set_size"], 2);
    assert_eq!(clients[0]["max_prefixes_ipv4_unicast"], 5000);
    assert_eq!(clients[1]["id"], "AS197000_1");
    assert_eq!(clients[1]["prefix_set_size"], 1);
    assert_eq!(clients[1]["max_prefixes_ipv6_unicast"], 1000);
    assert!(receipt["rendered_at_utc"].as_str().unwrap().ends_with('Z'));
}

#[test]
fn one_client_irr_change_only_changes_its_dataset_and_receipt_cardinality() {
    let baseline = render(&to_yaml(&healthy_value()), &rtr_options()).unwrap();
    let mut changed = healthy_value();
    changed["irrdb_info"]["AS197000_bundle"]["prefixes"]
        .as_sequence_mut()
        .unwrap()
        .push(
            serde_yaml::from_str("{prefix: '2001:db8:ffff::', length: 48, exact: true}").unwrap(),
        );
    let changed = render(&to_yaml(&changed), &rtr_options()).unwrap();
    let changed_paths = baseline
        .files
        .iter()
        .filter_map(|(path, before)| (changed.files[path] != *before).then_some(path.as_str()))
        .collect::<Vec<_>>();
    assert_eq!(changed_paths, ["datasets/client-as197000-1-prefixes.list"]);
    assert_eq!(
        changed.files["datasets/client-as197000-1-prefixes.list"],
        "2001:db8:ffff::/48\n2a10:cc40::/29 le 48\n"
    );
    let mut before_receipt = baseline.receipt;
    let mut after_receipt = changed.receipt;
    for receipt in [&mut before_receipt, &mut after_receipt] {
        receipt.as_object_mut().unwrap().remove("rendered_at_unix");
        receipt.as_object_mut().unwrap().remove("rendered_at_utc");
    }
    assert_eq!(before_receipt["clients"][0], after_receipt["clients"][0]);
    assert_eq!(before_receipt["clients"][1]["prefix_set_size"], 1);
    assert_eq!(after_receipt["clients"][1]["prefix_set_size"], 2);
    before_receipt["clients"][1]["prefix_set_size"] = 2.into();
    assert_eq!(before_receipt, after_receipt);
}

#[test]
fn client_dataset_names_are_safe_and_collision_free() {
    let mut unsafe_id = healthy_value();
    unsafe_id["clients"][0]["id"] = "../escape".into();
    assert!(
        render(&to_yaml(&unsafe_id), &rtr_options())
            .unwrap_err()
            .to_string()
            .contains("safe policy/dataset artifact name")
    );

    let mut collision = healthy_value();
    let mut twin = collision["clients"][0].clone();
    twin["id"] = "AS4242-1".into();
    twin["ip"] = "192.0.2.99".into();
    collision["clients"].as_sequence_mut().unwrap().push(twin);
    assert!(
        render(&to_yaml(&collision), &rtr_options())
            .unwrap_err()
            .to_string()
            .contains("collides with another client")
    );
}

#[cfg(unix)]
#[test]
fn cli_stdout_matrix_retains_files_and_receipt() {
    use std::os::{fd::OwnedFd, unix::net::UnixStream};
    use std::process::{Command, Stdio};

    fn command(context: &std::path::Path, out: &std::path::Path) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_rs-config-render"));
        command
            .arg("--context")
            .arg(context)
            .arg("--out-dir")
            .arg(out)
            .arg("--rtr-cache")
            .arg("127.0.0.1:3323");
        command
    }

    fn assert_outputs(out: &std::path::Path) {
        for path in [
            "config.toml",
            "policy/rs-hygiene.rpol",
            "policy/client-as4242-1.rpol",
            "policy/client-as197000-1.rpol",
            "datasets/client-as4242-1-origins.list",
            "datasets/client-as4242-1-prefixes.list",
            "datasets/client-as197000-1-origins.list",
            "datasets/client-as197000-1-prefixes.list",
            "render-receipt.json",
        ] {
            assert!(out.join(path).is_file(), "missing retained {path}");
        }
        let receipt: serde_json::Value =
            serde_json::from_slice(&std::fs::read(out.join("render-receipt.json")).unwrap())
                .unwrap();
        assert_eq!(receipt["clients"].as_array().unwrap().len(), 2);
    }

    let temp = tempfile::tempdir().unwrap();
    let context = temp.path().join("context.yml");
    std::fs::write(&context, to_yaml(&healthy_value())).unwrap();

    let healthy_dir = temp.path().join("healthy");
    let healthy = command(&context, &healthy_dir).output().unwrap();
    assert_eq!(healthy.status.code(), Some(0), "{healthy:?}");
    assert!(healthy.stderr.is_empty(), "{healthy:?}");
    assert_eq!(
        healthy.stdout,
        format!(
            "rendered 8 file(s) + receipt into {} — gate with `rustbgpd --check --strict {}` before swapping\n",
            healthy_dir.display(),
            healthy_dir.join("config.toml").display()
        )
        .as_bytes()
    );
    assert_outputs(&healthy_dir);

    let closed_dir = temp.path().join("closed");
    let (peer, stdout) = UnixStream::pair().unwrap();
    drop(peer);
    let mut closed_command = command(&context, &closed_dir);
    closed_command.stdout(Stdio::from(OwnedFd::from(stdout)));
    let closed = closed_command.output().unwrap();
    assert_eq!(closed.status.code(), Some(1), "{closed:?}");
    assert!(
        closed.stdout.is_empty() && closed.stderr.is_empty(),
        "{closed:?}"
    );
    assert_outputs(&closed_dir);
}

#[test]
fn empty_prefix_set_aborts_the_render() {
    // The untouched fixture: client AS51325_1 resolved zero IRR prefixes.
    match render(FIXTURE, &rtr_options()) {
        Err(RenderError::Implausible(items)) => {
            assert_eq!(items.len(), 1, "{items:?}");
            assert!(items[0].contains("AS51325_1"), "{items:?}");
            assert!(items[0].contains("0 IRR prefix"), "{items:?}");
        }
        other => panic!("expected implausible-set abort, got {other:?}"),
    }
}

#[test]
fn prefix_floor_is_configurable() {
    let opts = Options {
        min_prefixes: 3,
        ..rtr_options()
    };
    match render(&to_yaml(&healthy_value()), &opts) {
        Err(RenderError::Implausible(items)) => {
            // Both healthy clients sit under a floor of 3.
            assert_eq!(items.len(), 2, "{items:?}");
        }
        other => panic!("expected floor abort, got {other:?}"),
    }

    let mut value = healthy_value();
    value["irrdb_info"]["AS197000_bundle"]["prefixes"] = serde_yaml::from_str(
        "- {prefix: '2a10:cc40::', length: 29, exact: true}\n- {prefix: '2a10:cc40::', length: 29}",
    )
    .unwrap();
    let yaml = to_yaml(&value);
    let mut opts = rtr_options();
    opts.min_prefixes = 2;
    assert!(matches!(
        render(&yaml, &opts),
        Err(RenderError::Implausible(_))
    ));
    let rendered = render(&yaml, &rtr_options()).unwrap();
    assert_eq!(rendered.receipt["clients"][1]["prefix_set_size"], 1);
    assert_eq!(
        rendered.files["datasets/client-as197000-1-prefixes.list"],
        "2a10:cc40::/29\n"
    );
}

#[test]
fn shape_drift_is_refused_and_overridable() {
    let mut value = healthy_value();
    set_path(
        &mut value,
        &["a_new_upstream_key"],
        serde_yaml::Value::Bool(true),
    );
    let yaml = to_yaml(&value);
    match render(&yaml, &rtr_options()) {
        Err(RenderError::ShapeMismatch {
            missing,
            unexpected,
            expected_fingerprint,
            found_fingerprint,
        }) => {
            assert!(missing.is_empty(), "{missing:?}");
            assert_eq!(unexpected, vec!["a_new_upstream_key".to_owned()]);
            assert_ne!(expected_fingerprint, found_fingerprint);
        }
        other => panic!("expected shape mismatch, got {other:?}"),
    }
    let opts = Options {
        allow_shape_drift: true,
        ..rtr_options()
    };
    let rendered = render(&yaml, &opts).expect("override renders");
    assert!(
        rendered
            .warnings
            .iter()
            .any(|w| w.contains("fingerprint mismatch overridden")),
        "{:?}",
        rendered.warnings
    );
}

#[test]
fn missing_top_level_key_is_named_in_the_mismatch() {
    let mut value = healthy_value();
    value
        .as_mapping_mut()
        .unwrap()
        .remove(serde_yaml::Value::String("rpki_roas".to_owned()));
    match render(&to_yaml(&value), &rtr_options()) {
        Err(RenderError::ShapeMismatch { missing, .. }) => {
            assert_eq!(missing, vec!["rpki_roas".to_owned()]);
        }
        other => panic!("expected shape mismatch, got {other:?}"),
    }
}

#[test]
fn refusal_matrix() {
    use serde_yaml::Value;
    let cases: &[(&[&str], Value, &str)] = &[
        (
            &["cfg", "filtering", "next_hop", "policy"],
            Value::String("same-as".into()),
            "same-as",
        ),
        (
            &["cfg", "filtering", "reject_policy", "policy"],
            Value::String("tag".into()),
            "reject_policy `tag`",
        ),
        (
            &["rtt_based_functions_are_used"],
            Value::Bool(true),
            "RTT-based communities",
        ),
        (
            &["cfg", "prepend_rs_as"],
            Value::Bool(true),
            "prepend_rs_as",
        ),
        (
            &["perform_graceful_shutdown"],
            Value::Bool(true),
            "perform_graceful_shutdown",
        ),
        (
            &[
                "cfg",
                "communities",
                "do_not_announce_to_peers_with_rtt_lower_than",
                "std",
            ],
            Value::String("0:64999".into()),
            "RTT-based community",
        ),
    ];
    for (path, new, marker) in cases {
        let mut value = healthy_value();
        set_path(&mut value, path, new.clone());
        let items = refusals(render(&to_yaml(&value), &rtr_options()));
        assert!(
            items.iter().any(|i| i.contains(marker)),
            "no refusal containing {marker:?} for {path:?}: {items:?}"
        );
    }
}

fn tag_and_reject_value() -> serde_yaml::Value {
    let mut value = healthy_value();
    set_path(
        &mut value,
        &["cfg", "filtering", "reject_policy", "policy"],
        "tag_and_reject".into(),
    );
    for (name, values) in [
        (
            "reject_cause",
            "{std: '65520:dyn_val', lrg: '64496:65520:dyn_val'}",
        ),
        (
            "reject_cause_map_3",
            "{std: '64512:3', lrg: '64496:65521:3'}",
        ),
        ("reject_cause_map_12", "{lrg: '64496:65521:12'}"),
    ] {
        set_general_community(&mut value, name, serde_yaml::from_str(values).unwrap());
    }
    set_client(
        &mut value,
        0,
        &["cfg", "filtering", "reject_policy"],
        serde_yaml::from_str("{policy: reject}").unwrap(),
    );
    value
}

#[test]
fn tag_and_reject_artifact_and_order_are_exact_and_mixed_policy_scoped() {
    let baseline = render(&to_yaml(&healthy_value()), &rtr_options()).unwrap();
    let rendered = render(&to_yaml(&tag_and_reject_value()), &rtr_options()).unwrap();
    assert_eq!(
        rendered.files["birdwatcher-reject-communities.json"],
        "{\n  \"schema\": \"rustbgpd.arouteserver-reject-communities.v1\",\n  \"peers\": [\n    \"2001:db8:0:1::22\"\n  ],\n  \"std\": {\n    \"dynamic\": \"65520:dyn_val\",\n    \"cause_map\": {\n      \"3\": \"64512:3\"\n    }\n  },\n  \"lrg\": {\n    \"dynamic\": \"64496:65520:dyn_val\",\n    \"cause_map\": {\n      \"3\": \"64496:65521:3\",\n      \"12\": \"64496:65521:12\"\n    }\n  }\n}\n"
    );
    assert_eq!(
        rendered.files["policy/client-as4242-1.rpol"],
        baseline.files["policy/client-as4242-1.rpol"]
    );
    let policy = &rendered.files["policy/client-as197000-1.rpol"];
    let positions = [
        "reject-irrdb-origin-as-filtered",
        "reject-irrdb-prefix-filtered",
        "term accept-authorized",
    ]
    .map(|term| policy.find(term).unwrap());
    assert!(
        positions.windows(2).all(|pair| pair[0] < pair[1]),
        "{policy}"
    );
    assert!(!policy.contains("term rest"), "{policy}");

    let mut reverse = tag_and_reject_value();
    set_path(
        &mut reverse,
        &["cfg", "filtering", "reject_policy", "policy"],
        "reject".into(),
    );
    set_client(
        &mut reverse,
        0,
        &["cfg", "filtering", "reject_policy"],
        serde_yaml::from_str("{policy: tag_and_reject}").unwrap(),
    );
    let reverse = render(&to_yaml(&reverse), &rtr_options()).unwrap();
    let artifact: serde_json::Value =
        serde_json::from_str(&reverse.files["birdwatcher-reject-communities.json"]).unwrap();
    assert_eq!(artifact["peers"], serde_json::json!(["192.0.2.11"]));
    assert!(reverse.files["policy/client-as4242-1.rpol"].contains("reject-irrdb-prefix-filtered"));
    assert_eq!(
        reverse.files["policy/client-as197000-1.rpol"],
        baseline.files["policy/client-as197000-1.rpol"]
    );
}

#[test]
fn tag_and_reject_refuses_malformed_extended_announcer_and_invalid_causes() {
    for (name, values, marker) in [
        ("reject_cause", "{std: 'dyn_val:1'}", "dyn_val exactly last"),
        (
            "reject_cause",
            "{lrg: '64496:65520:dyn_val', ext: 'RT:1:1'}",
            ".ext is unsupported",
        ),
        (
            "rejected_route_announced_by",
            "{std: '65520:dyn_val'}",
            "authoritative announcer data",
        ),
        ("reject_cause_map_16", "{std: '64512:16'}", "outside 1..15"),
    ] {
        let mut value = tag_and_reject_value();
        set_general_community(&mut value, name, serde_yaml::from_str(values).unwrap());
        let errors = refusals(render(&to_yaml(&value), &rtr_options()));
        assert!(
            errors.iter().any(|error| error.contains(marker)),
            "{errors:?}"
        );
    }
}

#[test]
/// arouteserver scrubs `rejected_route_announced_by` on receipt over its whole
/// `dyn_val` range, which rpol cannot remove, so a configured value is refused
/// under plain `reject` too, not only when a client uses `tag_and_reject`.
fn rejected_route_announced_by_is_refused_under_plain_reject() {
    let mut value = healthy_value();
    set_general_community(
        &mut value,
        "rejected_route_announced_by",
        yaml("{std: null, lrg: '65500:65524:dyn_val', ext: null}"),
    );
    let items = refusals(render(&to_yaml(&value), &rtr_options()));
    assert!(
        items.contains(
            &"communities.rejected_route_announced_by requires authoritative announcer data, \
              and its dyn_val range cannot be scrubbed"
                .to_owned()
        ),
        "{items:?}"
    );
}

#[test]
fn rpki_not_performed_community_refuses_configured_forms() {
    for (kind, marker) in [
        ("std", "65000:1"),
        ("lrg", "65000:1:1"),
        ("ext", "RT:65000:1"),
    ] {
        let mut value = healthy_value();
        set_general_community(
            &mut value,
            "rpki_bgp_origin_validation_not_performed",
            serde_yaml::from_str(&format!("{{{kind}: '{marker}'}}")).unwrap(),
        );
        assert_eq!(
            refusals(render(&to_yaml(&value), &rtr_options())),
            [
                "communities.rpki_bgp_origin_validation_not_performed is configured; unsupported tagging/scrubbing cannot be rendered"
            ]
        );
    }
}

#[test]
fn null_rpki_not_performed_community_is_output_identity() {
    let missing = render(&to_yaml(&healthy_value()), &rtr_options()).unwrap();
    let mut value = healthy_value();
    set_general_community(
        &mut value,
        "rpki_bgp_origin_validation_not_performed",
        serde_yaml::from_str("{std: null, lrg: null, ext: null}").unwrap(),
    );
    let all_null = render(&to_yaml(&value), &rtr_options()).unwrap();
    assert_eq!(all_null.files, missing.files);
    assert_eq!(all_null.warnings, missing.warnings);
    for field in [
        "context_fingerprint",
        "source_data_ages",
        "clients",
        "warnings",
    ] {
        assert_eq!(all_null.receipt[field], missing.receipt[field], "{field}");
    }
}

#[test]
/// Load-bearing: removing either field/refusal makes a nonzero case render;
/// ignoring precedence wrongly refuses AS4242_1's explicit zero override.
fn effective_nonzero_multihop_is_refused() {
    use serde_yaml::Value;
    for (general, client, id, ttl) in [(2, Some(0), "AS197000_1", 2), (0, Some(3), "AS4242_1", 3)] {
        let mut value = healthy_value();
        set_path(
            &mut value,
            &["cfg", "multihop"],
            Value::Number(general.into()),
        );
        if let Some(client) = client {
            set_client_multihop(&mut value, 0, client);
        }
        assert_eq!(
            refusals(render(&to_yaml(&value), &rtr_options())),
            [format!(
                "client {id}: effective multihop={ttl} is not rendered; set this client to 0 or disable general multihop"
            )]
        );
    }
}

/// The healthy fixture without its IPv4 member: an IPv6-only fleet.
fn ipv6_only_value() -> serde_yaml::Value {
    let mut value = healthy_value();
    let clients = value["clients"].as_sequence_mut().expect("clients list");
    clients.retain(|c| c["id"].as_str() != Some("AS4242_1"));
    value["irrdb_info"]
        .as_mapping_mut()
        .expect("irrdb_info mapping")
        .remove(serde_yaml::Value::String("AS4242_bundle".to_owned()));
    value
}

const MIXED_FLEET_REFUSAL: &str = "client AS197000_1: effective rfc8950=true needs next-hop \
translation toward IPv4-session client AS4242_1 (ADR-0128, not implemented); only a uniform \
IPv6 fleet is rendered";

#[test]
/// Load-bearing: an RFC 8950 session renders only inside a uniform IPv6
/// fleet; a mixed fleet would need the ADR-0128 translation and is refused.
fn rfc8950_renders_uniform_ipv6_fleets_and_refuses_mixed_ones() {
    use serde_yaml::Value;
    let mut inherited = healthy_value();
    set_path(&mut inherited, &["cfg", "rfc8950"], Value::Bool(true));
    inherited["clients"][1]["cfg"]
        .as_mapping_mut()
        .unwrap()
        .remove(Value::String("rfc8950".into()));
    assert_eq!(
        refusals(render(&to_yaml(&inherited), &rtr_options())),
        [MIXED_FLEET_REFUSAL]
    );

    let mut client = healthy_value();
    set_client(&mut client, 1, &["cfg", "rfc8950"], Value::Bool(true));
    assert_eq!(
        refusals(render(&to_yaml(&client), &rtr_options())),
        [MIXED_FLEET_REFUSAL]
    );

    let mut inert = healthy_value();
    set_path(&mut inert, &["cfg", "rfc8950"], Value::Bool(true));
    render(&to_yaml(&inert), &rtr_options()).expect("client false overrides general true");
    set_client(&mut inert, 0, &["cfg", "rfc8950"], Value::Bool(true));
    render(&to_yaml(&inert), &rtr_options()).expect("RFC8950 is inert on an IPv4 session");

    let mut uniform = ipv6_only_value();
    set_client(&mut uniform, 0, &["cfg", "rfc8950"], Value::Bool(true));
    set_client(
        &mut uniform,
        0,
        &["cfg", "filtering", "irrdb", "white_list_route"],
        serde_yaml::from_str("[{prefix: 198.51.100.0, length: 24}]").unwrap(),
    );
    let rendered = render(&to_yaml(&uniform), &rtr_options()).expect("uniform IPv6 fleet");
    let expected = "\n[[neighbors]]\naddress = \"2001:db8:0:1::22\"\nremote_asn = 197000\n\
description = \"member-two-v6\"\nfamilies = [\"ipv4_unicast\", \"ipv6_unicast\"]\n\
route_server_client = true\nrole = \"route_server\"\n\
# RFC 8950: IPv4 unicast rides this IPv6 session. The dual-family session\n\
# negotiates the extended next hop, and strict_peer accepts an IPv4 route\n\
# only with this session's own IPv6 address as its next hop.\n\
next_hop_ownership = \"strict_peer\"\nttl_security = true\nper_client_best = true\n\
rs_control_communities = false\nmax_prefixes_ipv6_unicast = 1000\n\
import_policy_chain = [\"rs-hygiene\", \"client-as197000-1\"]\n";
    let config = &rendered.files["config.toml"];
    assert!(config.contains(expected), "{config}");
    // The session carries both families, so an IPv4 white-list route is kept.
    assert!(
        rendered.files["policy/client-as197000-1.rpol"]
            .contains("prefix-set client-as197000-1-white-list-route-1 { 198.51.100.0/24 le 32 }")
    );

    let mut blackhole = ipv6_only_value();
    set_client(&mut blackhole, 0, &["cfg", "rfc8950"], Value::Bool(true));
    set_blackhole_policy(&mut blackhole, "policy_ipv4", Some("propagate-unchanged"));
    assert_eq!(
        refusals(render(&to_yaml(&blackhole), &rtr_options())),
        [
            "client AS197000_1: effective rfc8950=true with blackhole_filtering.policy_ipv4 \
          is not rendered; IPv4 blackhole terms are bound to IPv4 sessions"
        ]
    );
}

#[test]
/// Load-bearing: an active, supported blackhole policy renders explicitly
/// instead of falling back to the daemon's global implicit behavior.
fn blackhole_policy_is_rendered_without_global_implicit_behavior() {
    use serde_yaml::Value;
    let mut value = healthy_value();
    set_blackhole_policy(&mut value, "policy_ipv4", Some("propagate-unchanged"));
    set_path(
        &mut value,
        &["cfg", "blackhole_filtering", "add_noexport"],
        Value::Bool(true),
    );
    set_path(
        &mut value,
        &["cfg", "communities", "blackholing", "std"],
        Value::String("65500:666".to_owned()),
    );
    set_client_announce(&mut value, 0, false);
    value["clients"][0]["cfg"]["blackhole_filtering"]["add_noexport"] = false.into();
    assert!(
        refusals(render(&to_yaml(&value), &rtr_options()))
            .iter()
            .any(|item| item
                .contains("only blackhole_filtering.announce_to_client and client_community may"))
    );
    value["clients"][0]["cfg"]["blackhole_filtering"]["add_noexport"] = Value::Null;
    let rendered = render(&to_yaml(&value), &rtr_options()).expect("supported policy renders");
    assert!(rendered.files["config.toml"].contains("honor_blackhole = false"));
    assert!(!rendered.files["config.toml"].contains("NO_ADVERTISE"));
    assert!(
        rendered.files["policy/rs-hygiene.rpol"]
            .contains("route { family ipv6-unicast; prefix 2001:db8::/32")
    );

    set_blackhole_policy(&mut value, "policy_ipv6", Some("propagate-unchanged"));
    let both = render(&to_yaml(&value), &rtr_options()).unwrap();
    assert!(!both.files["policy/rs-hygiene.rpol"].contains("test rpki-invalid-is-rejected"));

    value["clients"]
        .as_sequence_mut()
        .unwrap()
        .retain(|client| !client["ip"].as_str().unwrap().contains(':'));
    set_blackhole_policy(&mut value, "policy_ipv4", None);
    let no_matching_neighbor = render(&to_yaml(&value), &rtr_options()).unwrap();
    assert!(no_matching_neighbor.files["config.toml"].contains("honor_blackhole = false"));
    assert!(
        no_matching_neighbor.files["policy/rs-hygiene.rpol"]
            .contains("route { family ipv4-unicast; prefix 203.0.113.0/24")
    );
}

#[test]
fn blackhole_import_covering_markers_and_export_matrix() {
    let mut value = healthy_value();
    set_blackhole_policy(&mut value, "policy_ipv4", Some("propagate-unchanged"));
    set_path(
        &mut value,
        &["cfg", "blackhole_filtering", "add_noexport"],
        true.into(),
    );
    for (kind, marker) in [
        ("std", "65500:666"),
        ("lrg", "65500:666:1"),
        ("ext", "RT:65500:666"),
    ] {
        set_path(
            &mut value,
            &["cfg", "communities", "blackholing", kind],
            marker.into(),
        );
    }
    let prefix = &mut value["irrdb_info"]["AS4242_bundle"]["prefixes"][0];
    prefix["exact"] = false.into();
    prefix["ge"] = 26.into();
    prefix["le"] = 28.into();
    let mut twin = value["clients"][0].clone();
    twin["id"] = "AS4242_2".into();
    twin["ip"] = "192.0.2.12".into();
    value["clients"].as_sequence_mut().unwrap().push(twin);
    let rendered = render(&to_yaml(&value), &rtr_options()).unwrap();
    let client = &rendered.files["policy/client-as4242-1.rpol"];
    assert!(client.contains("dataset prefix-set client-as4242-1-blackhole-cover"));
    assert_eq!(
        rendered.files["datasets/client-as4242-1-blackhole-cover.list"],
        "198.51.100.0/24 le 32\n203.0.113.0/24 ge 26 le 32\n"
    );
    assert!(
        rendered.files["config.toml"].contains(
            "[policy.datasets.client-as4242-1-blackhole-cover]\npath = \"datasets/client-as4242-1-blackhole-cover.list\""
        )
    );
    let cases = r#"
test ordinary-exact-prefix-remains-authorized {
    dataset client-as4242-1-origins { 4242 }
    dataset client-as4242-1-prefixes { 203.0.113.0/24 }
    dataset client-as4242-1-blackhole-cover { 203.0.113.0/24 ge 26 le 32 }
    route { family ipv4-unicast; prefix 203.0.113.0/24; as-path "4242" }
    expect client-as4242-1 == accept
}
test marked-covered-host-is-authorized {
    dataset client-as4242-1-origins { 4242 }
    dataset client-as4242-1-prefixes { 203.0.113.0/24 }
    dataset client-as4242-1-blackhole-cover { 203.0.113.0/24 ge 26 le 32 }
    route { family ipv4-unicast; prefix 203.0.113.1/32; as-path "4242"; communities [65535:666] }
    expect client-as4242-1 == accept with community BLACKHOLE
}
test marked-prefix-below-cover-ge-is-rejected {
    dataset client-as4242-1-origins { 4242 }
    dataset client-as4242-1-prefixes { 203.0.113.0/24 }
    dataset client-as4242-1-blackhole-cover { 203.0.113.0/24 ge 26 le 32 }
    route { family ipv4-unicast; prefix 203.0.113.0/25; as-path "4242"; communities [65535:666] }
    expect client-as4242-1 == reject
}
test marked-prefix-outside-cover-is-rejected {
    dataset client-as4242-1-origins { 4242 }
    dataset client-as4242-1-prefixes { 203.0.113.0/24 }
    dataset client-as4242-1-blackhole-cover { 203.0.113.0/24 ge 26 le 32 }
    route { family ipv4-unicast; prefix 198.51.100.1/32; as-path "4242"; communities [65535:666] }
    expect client-as4242-1 == reject
}
test wrong-afi-never-uses-v4-cover {
    dataset client-as4242-1-origins { 4242 }
    dataset client-as4242-1-prefixes { 203.0.113.0/24 }
    dataset client-as4242-1-blackhole-cover { 203.0.113.0/24 ge 26 le 32 }
    route { family ipv6-unicast; prefix 2001:db8::1/128; as-path "4242"; communities [65535:666] }
    expect client-as4242-1 == reject
}
"#;
    let report = run_rpol_tests(&format!("{client}\n{cases}")).unwrap();
    assert!(report.all_passed(), "{:?}", report.failures);
    for guard in [
        "route.communities has 65500:666",
        "route.large-communities has 65500:666:1",
        "route.ext-communities has RT:65500:666",
    ] {
        assert!(client.contains(guard), "{guard}\n{client}");
    }
    let config = &rendered.files["config.toml"];
    assert!(config.contains("set_community_add = [\"BLACKHOLE\", \"NO_EXPORT\"]"));
    assert!(
        config.contains(
            "set_community_remove = [\"65500:666\", \"LC:65500:666:1\", \"RT:65500:666\"]"
        )
    );
    assert!(!config.contains("NO_ADVERTISE"));
    assert!(!config.contains("set_next_hop ="));
    assert_eq!(
        config
            .matches("[policy.definitions.rs-blackhole-export-1]")
            .count(),
        1
    );
    assert_eq!(
        config
            .matches("export_policy_chain = [\"rs-blackhole-export-1\"]")
            .count(),
        2
    );

    set_path(
        &mut value,
        &["cfg", "blackhole_filtering", "announce_to_client"],
        false.into(),
    );
    set_client_announce(&mut value, 0, true);
    let inherited_off_overridden_on = render(&to_yaml(&value), &rtr_options()).unwrap();
    assert!(
        inherited_off_overridden_on.files["config.toml"]
            .contains("set_community_add = [\"BLACKHOLE\", \"NO_EXPORT\"]")
    );
    set_path(
        &mut value,
        &["cfg", "blackhole_filtering", "announce_to_client"],
        true.into(),
    );
    set_client_announce(&mut value, 0, false);
    let inherited_on_overridden_off = render(&to_yaml(&value), &rtr_options()).unwrap();
    assert!(inherited_on_overridden_off.files["config.toml"].contains("action = \"deny\""));
}

#[test]
fn rfc8950_blackhole_export_only_matches_ipv6() {
    let mut value: serde_yaml::Value = serde_yaml::from_str(M107_HAND).unwrap();
    set_blackhole_policy(&mut value, "policy_ipv6", Some("propagate-unchanged"));
    value["cfg"]["blackhole_filtering"]["announce_to_client"] = false.into();
    set_general_community(
        &mut value,
        "blackholing",
        serde_yaml::from_str("{std: '64510:666'}").unwrap(),
    );
    let rendered = render(&to_yaml(&value), &Options::default()).unwrap();
    let statements = blackhole_statements(&rendered);
    assert_eq!(statements.len(), 2);
    for statement in statements {
        assert_eq!(statement["action"].as_str(), Some("deny"));
        assert_eq!(
            statement.get("prefix").and_then(toml::Value::as_str),
            Some("::/0")
        );
        assert_eq!(statement["le"].as_integer(), Some(128));
    }
}

#[test]
fn blackhole_unknown_malformed_and_rewrite_errors_refuse() {
    for (family, address, reason) in [
        ("ipv4", "0.0.0.0", "unspecified"),
        ("ipv6", "ff02::1", "multicast"),
    ] {
        let mut value = healthy_value();
        set_blackhole_policy(
            &mut value,
            &format!("policy_{family}"),
            Some("rewrite-next-hop"),
        );
        set_path(
            &mut value,
            &[
                "cfg",
                "blackhole_filtering",
                &format!("rewrite_next_hop_{family}"),
            ],
            address.into(),
        );
        let errors = refusals(render(&to_yaml(&value), &rtr_options()));
        assert!(
            errors.iter().any(|item| item.contains(reason)),
            "{errors:?}"
        );
    }
    let cases = [
        ("unknown", None, "unknown blackhole_filtering.policy_ipv4"),
        (
            "rewrite-next-hop",
            None,
            "requires a valid rewrite_next_hop_ipv4",
        ),
        (
            "rewrite-next-hop",
            Some("2001:db8::66"),
            "wrong address family",
        ),
    ];
    for (policy, next_hop, expected) in cases {
        let mut value = healthy_value();
        set_blackhole_policy(&mut value, "policy_ipv4", Some(policy));
        if let Some(next_hop) = next_hop {
            set_path(
                &mut value,
                &["cfg", "blackhole_filtering", "rewrite_next_hop_ipv4"],
                next_hop.into(),
            );
        }
        assert!(
            refusals(render(&to_yaml(&value), &rtr_options()))
                .iter()
                .any(|item| item.contains(expected))
        );
    }
    let mut base = healthy_value();
    set_blackhole_policy(&mut base, "policy_ipv4", Some("propagate-unchanged"));
    for (kind, marker, accepted) in [
        ("ext", "RT:65000:4294967295", true),
        ("ext", "RO:65535:4294967295", true),
        ("ext", "RT:65536:65535", true),
        ("ext", "RO:4294967295:65535", true),
        ("ext", "RT:192.0.2.1:65535", true),
        ("ext", "RO:203.0.113.9:0", true),
        ("ext", "rt:65000:1", false),
        ("ext", "ro:65000:1", false),
        ("ext", "RT:4294967296:1", false),
        ("ext", "RT:65536:65536", false),
        ("ext", "RT:192.0.2.1:65536", false),
        ("ext", "RT:-1:1", false),
        ("ext", "RT:1:-1", false),
        ("ext", "RT:+1:1", false),
        ("ext", "RT:1:+1", false),
        ("ext", "RT:1", false),
        ("ext", "RT:1:2:3", false),
        ("ext", "not-a-community", false),
        ("lrg", "not-a-community", false),
    ] {
        let mut value = base.clone();
        set_path(
            &mut value,
            &["cfg", "communities", "blackholing", kind],
            marker.into(),
        );
        assert_eq!(
            render(&to_yaml(&value), &rtr_options()).is_ok(),
            accepted,
            "{marker}"
        );
    }
}

#[test]
fn active_blackhole_requires_irr_origin_enforcement() {
    let mut value = healthy_value();
    set_blackhole_policy(&mut value, "policy_ipv4", Some("propagate-unchanged"));
    set_path(
        &mut value,
        &["cfg", "filtering", "irrdb", "enforce_origin_in_as_set"],
        false.into(),
    );
    value["irrdb_info"]["AS4242_bundle"]["asns"] = serde_yaml::Value::Sequence(Vec::new());
    let items = refusals(render(&to_yaml(&value), &rtr_options()));
    assert!(
        items.iter().any(|item| item
            .contains("active blackhole policy requires irrdb.enforce_origin_in_as_set=true")),
        "{items:?}"
    );
}

#[test]
/// Load-bearing: deleting the refusal exits zero and overwrites the sentinel bytes.
fn cli_refusal_is_exit_two_and_writes_nothing() {
    use std::{fs, process::Command};
    let mut value = healthy_value();
    set_general_community(
        &mut value,
        "rpki_bgp_origin_validation_not_performed",
        serde_yaml::from_str("{std: '65000:1'}").unwrap(),
    );
    let tmp = tempfile::tempdir().unwrap();
    let context = tmp.path().join("context.yml");
    let out = tmp.path().join("out");
    let config = out.join("config.toml");
    fs::write(&context, to_yaml(&value)).unwrap();
    fs::create_dir(&out).unwrap();
    fs::write(&config, b"last-good\n").unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_rs-config-render"))
        .arg("--context")
        .arg(context)
        .arg("--out-dir")
        .arg(out)
        .arg("--rtr-cache")
        .arg("127.0.0.1:3323")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("communities.rpki_bgp_origin_validation_not_performed is configured; unsupported tagging/scrubbing cannot be rendered"),
        "{output:?}"
    );
    assert_eq!(fs::read(config).unwrap(), b"last-good\n");
}

#[test]
fn per_client_next_hop_override_is_refused() {
    let mut value = healthy_value();
    let mut clients = value["clients"].clone();
    set_path(
        &mut clients[1],
        &["cfg", "filtering", "next_hop", "policy"],
        serde_yaml::Value::String("same-as".into()),
    );
    set_path(&mut value, &["clients"], clients);
    let items = refusals(render(&to_yaml(&value), &rtr_options()));
    assert!(
        items
            .iter()
            .any(|i| i.contains("client AS197000_1") && i.contains("same-as")),
        "{items:?}"
    );
}

#[test]
fn disabling_all_irr_enforcement_is_refused() {
    let mut value = healthy_value();
    set_path(
        &mut value,
        &["cfg", "filtering", "irrdb", "enforce_origin_in_as_set"],
        serde_yaml::Value::Bool(false),
    );
    set_path(
        &mut value,
        &["cfg", "filtering", "irrdb", "enforce_prefix_in_as_set"],
        serde_yaml::Value::Bool(false),
    );
    let items = refusals(render(&to_yaml(&value), &rtr_options()));
    assert!(
        items.iter().any(|i| i.contains("enforce_origin_in_as_set")),
        "{items:?}"
    );
}

#[test]
fn rpki_without_rtr_cache_is_refused() {
    let items = refusals(render(&to_yaml(&healthy_value()), &Options::default()));
    assert!(items.iter().any(|i| i.contains("--rtr-cache")), "{items:?}");
}

#[test]
fn add_path_replaces_per_client_best() {
    let mut value = healthy_value();
    set_path(
        &mut value,
        &["cfg", "add_path"],
        serde_yaml::Value::Bool(true),
    );
    let rendered = render(&to_yaml(&value), &rtr_options()).expect("render");
    let toml = &rendered.files["config.toml"];
    assert!(toml.contains("[neighbors.add_path]"), "{toml}");
    // The assignment, not the bare name: the export-policy comment block
    // names the knob prose-side in every render.
    assert!(!toml.contains("per_client_best = true"), "{toml}");
}

// ---------------------------------------------------------------------------
// Sectioned template-context ingestion (the format arouteserver 1.23.2
// actually emits)
// ---------------------------------------------------------------------------

/// Drop the context-shape fingerprint line — the one legitimate
/// difference between renders of the two input forms.
fn strip_fingerprint(text: &str) -> String {
    text.lines()
        .filter(|line| !line.contains("fingerprint"))
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn sectioned_dump_renders_identically_to_the_hand_authored_context() {
    let real = render(SECTIONED, &Options::default()).expect("sectioned dump renders");
    let hand = render(M90_HAND, &Options::default()).expect("hand-authored context renders");
    assert_eq!(
        real.files.keys().collect::<Vec<_>>(),
        hand.files.keys().collect::<Vec<_>>()
    );
    for (path, content) in &real.files {
        assert_eq!(
            strip_fingerprint(content),
            strip_fingerprint(&hand.files[path]),
            "render divergence between input forms in {path}"
        );
    }
    assert_eq!(real.warnings, hand.warnings);
    assert_eq!(real.receipt["clients"], hand.receipt["clients"]);
    // The real dump resolves TWO overlapping bundles per client (the
    // AS-SET and the bare origin-ASN object); the union must dedupe.
    assert_eq!(real.receipt["clients"][0]["prefix_set_size"], 2);
    assert_eq!(real.receipt["clients"][0]["origin_set_size"], 1);
}

#[test]
/// The real dump of the M106 site carries the white lists both raw and as a
/// synthetic bundle, plus the expanded control matrix; both forms render the
/// same tagged accept term, datasets, scrub, and explicit knob.
fn m106_sectioned_dump_renders_identically_and_exercises_both_surfaces() {
    let real = render(M106_SECTIONED, &Options::default()).expect("real M106 dump renders");
    let hand = render(M106_HAND, &Options::default()).expect("hand-authored M106 context renders");
    assert_eq!(real.files.len(), hand.files.len());
    for (path, content) in &real.files {
        assert_eq!(
            strip_fingerprint(content),
            strip_fingerprint(&hand.files[path]),
            "render divergence in {path}"
        );
    }
    let config = &real.files["config.toml"];
    assert_eq!(config.matches("rs_control_communities = true\n").count(), 4);
    // The differential's session rows: member1's MD5 key and member4's strict
    // Role render from the real dump, on those members only.
    assert_eq!(
        neighbor(&real, "192.0.2.11")["md5_password"].as_str(),
        Some("m106-md5-member1")
    );
    assert_eq!(
        neighbor(&real, "192.0.2.14")["strict_role"].as_bool(),
        Some(true)
    );
    for address in ["192.0.2.12", "192.0.2.13", "192.0.2.14"] {
        assert!(!neighbor(&real, address).contains_key("md5_password"));
    }
    for address in ["192.0.2.11", "192.0.2.12", "192.0.2.13"] {
        assert!(!neighbor(&real, address).contains_key("strict_role"));
    }
    assert!(
        real.files["datasets/client-as64500-1-prefixes.list"].contains("198.51.100.128/25 le 32\n")
    );
    assert_eq!(
        real.files["datasets/client-as64500-1-origins.list"],
        "64500\n64510\n"
    );
    assert!(real.files["policy/client-as64501-1.rpol"].contains(
        "term accept-white-list-route-1 { if route.prefix in client-as64501-1-white-list-route-1 && route.origin-as == 64501 { add community 65530:2; add large-community 64496:65530:2; accept } }"
    ));
    assert!(real.files["policy/rs-hygiene.rpol"].contains(
        "term scrub-white-list-tag { remove community 65530:2; remove large-community 64496:65530:2 }"
    ));
    for rpol in ["policy/rs-hygiene.rpol", "policy/client-as64501-1.rpol"] {
        let report = run_rpol_tests(&real.files[rpol]).unwrap();
        assert!(report.all_passed(), "{rpol}: {:?}", report.failures);
    }
    assert_eq!(
        real.receipt["clients"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["white_list_routes"].as_u64().unwrap())
            .collect::<Vec<_>>(),
        [0, 1, 0, 0]
    );
}

#[test]
/// The real dump of the M107 site carries `rfc8950: true` on both IPv6
/// clients; both forms render the uniform-fleet shape identically.
fn m107_sectioned_dump_renders_the_uniform_fleet_shape() {
    let real = render(M107_SECTIONED, &Options::default()).expect("real M107 dump renders");
    let hand = render(M107_HAND, &Options::default()).expect("hand-authored M107 context renders");
    assert_eq!(
        real.files.keys().collect::<Vec<_>>(),
        hand.files.keys().collect::<Vec<_>>()
    );
    for (path, content) in &real.files {
        assert_eq!(
            strip_fingerprint(content),
            strip_fingerprint(&hand.files[path]),
            "render divergence in {path}"
        );
    }
    let config = &real.files["config.toml"];
    assert_eq!(
        config
            .matches("families = [\"ipv4_unicast\", \"ipv6_unicast\"]\n")
            .count(),
        2
    );
    assert_eq!(
        config
            .matches("next_hop_ownership = \"strict_peer\"\n")
            .count(),
        2
    );
    assert_eq!(
        config.matches("rs_control_communities = false\n").count(),
        2
    );
    assert!(!config.contains("families = [\"ipv6_unicast\"]"));
    assert_eq!(
        real.files["datasets/client-as64500-1-prefixes.list"],
        "198.51.100.0/24 le 25\n2001:db8:1::/48\n"
    );
    for rpol in ["policy/rs-hygiene.rpol", "policy/client-as64500-1.rpol"] {
        let report = run_rpol_tests(&real.files[rpol]).unwrap();
        assert!(report.all_passed(), "{rpol}: {:?}", report.failures);
    }
}

#[test]
fn sectioned_unknown_section_is_refused_and_overridable() {
    let doctored = format!("{SECTIONED}\n\nshiny_new_knob\n--------------\ntrue\n");
    match render(&doctored, &Options::default()) {
        Err(RenderError::ShapeMismatch {
            missing,
            unexpected,
            ..
        }) => {
            assert!(missing.is_empty(), "{missing:?}");
            assert_eq!(unexpected, vec!["shiny_new_knob".to_owned()]);
        }
        other => panic!("expected shape mismatch, got {other:?}"),
    }
    let opts = Options {
        allow_shape_drift: true,
        ..Options::default()
    };
    let rendered = render(&doctored, &opts).expect("drift override renders");
    assert!(
        rendered
            .warnings
            .iter()
            .any(|w| w.contains("fingerprint mismatch overridden")),
        "{:?}",
        rendered.warnings
    );
}

#[test]
fn sectioned_missing_section_is_refused() {
    // The never-via section is the report's last; cut it off.
    let truncated = SECTIONED
        .split("never_via_route_servers_asns")
        .next()
        .expect("fixture carries the never-via section");
    match render(truncated, &Options::default()) {
        Err(RenderError::ShapeMismatch { missing, .. }) => {
            assert_eq!(missing, vec!["never_via_route_servers_asns".to_owned()]);
        }
        other => panic!("expected shape mismatch, got {other:?}"),
    }
}

#[test]
fn sectioned_malformed_section_body_is_a_parse_error() {
    let corrupted = SECTIONED.replace("\nrpki_roas\n---------\n[]", "\nrpki_roas\n---------\n[");
    assert_ne!(corrupted, SECTIONED, "corruption target not found");
    match render(&corrupted, &Options::default()) {
        Err(err @ RenderError::Parse(_)) => {
            assert_eq!(err.exit_code(), Exit::InvalidInput);
            assert!(err.to_string().contains("rpki_roas"), "{err}");
        }
        other => panic!("expected parse error, got {other:?}"),
    }
}

#[test]
fn client_black_list_is_refused() {
    let entry: serde_yaml::Value =
        serde_yaml::from_str("[{prefix: 203.0.113.0, length: 24}]").unwrap();
    let mut value = healthy_value();
    set_client(
        &mut value,
        0,
        &["cfg", "filtering", "black_list_pref"],
        entry,
    );
    let items = refusals(render(&to_yaml(&value), &rtr_options()));
    assert!(
        items
            .iter()
            .any(|i| i.contains("black_list_pref") && i.contains("client AS4242_1")),
        "{items:?}"
    );
}

fn white_listed_value() -> serde_yaml::Value {
    let mut value = healthy_value();
    set_client(
        &mut value,
        0,
        &["cfg", "filtering", "irrdb", "white_list_pref"],
        serde_yaml::from_str("[{prefix: 192.0.2.0, length: 24, max_length: 32}]").unwrap(),
    );
    set_client(
        &mut value,
        0,
        &["cfg", "filtering", "irrdb", "white_list_asn"],
        serde_yaml::from_str("[64500, AS64501]").unwrap(),
    );
    set_client(
        &mut value,
        0,
        &["cfg", "filtering", "irrdb", "white_list_route"],
        serde_yaml::from_str(
            "[{prefix: 198.51.100.0, length: 25, le: 26, asn: 64502}, \
             {prefix: 10.0.0.0, length: 8}, {prefix: '2001:db8::', length: 32}]",
        )
        .unwrap(),
    );
    set_general_community(
        &mut value,
        "route_validated_via_white_list",
        serde_yaml::from_str("{std: '65530:2', lrg: '65500:65530:2', ext: null}").unwrap(),
    );
    value
}

#[test]
fn irr_result_communities_are_refused_even_when_as_set_tagging_is_disabled() {
    for name in [
        "origin_present_in_as_set",
        "origin_not_present_in_as_set",
        "prefix_present_in_as_set",
        "prefix_not_present_in_as_set",
    ] {
        let mut value = healthy_value();
        set_path(
            &mut value,
            &["cfg", "filtering", "irrdb", "tag_as_set"],
            false.into(),
        );
        set_general_community(
            &mut value,
            name,
            serde_yaml::from_str("{std: '65000:1', lrg: null, ext: null}").unwrap(),
        );
        let items = refusals(render(&to_yaml(&value), &rtr_options()));
        assert!(
            items.iter().any(|item| item.contains(name)),
            "{name}: {items:?}"
        );
    }
}

#[test]
/// Load-bearing: white lists render as extra IRR members plus ordered accept
/// terms ahead of the fail-closed tail, tagged only when the site tags and
/// scrubbed in shared hygiene; removing any half breaks an exact assertion.
fn white_lists_render_as_irr_members_and_ordered_accept_terms() {
    use serde_yaml::Value;
    let rendered = render(&to_yaml(&white_listed_value()), &rtr_options()).expect("render");
    let prefixes = &rendered.files["datasets/client-as4242-1-prefixes.list"];
    assert!(prefixes.contains("192.0.2.0/24 le 32\n"), "{prefixes}");
    let origins = &rendered.files["datasets/client-as4242-1-origins.list"];
    assert_eq!(origins, "4242\n4243\n64500\n64501\n");
    let client = &rendered.files["policy/client-as4242-1.rpol"];
    let expected = "dataset asn-set client-as4242-1-origins\n\
dataset prefix-set client-as4242-1-prefixes\n\
prefix-set client-as4242-1-white-list-route-1 { 10.0.0.0/8 le 32 }\n\
prefix-set client-as4242-1-white-list-route-2 { 198.51.100.0/25 le 26 }\n\
\npolicy client-as4242-1 {\n\
\x20   # IRR white list: accepted before origin/prefix enforcement.\n\
\x20   term accept-white-list-route-1 { if route.prefix in client-as4242-1-white-list-route-1 { add community 65530:2; add large-community 65500:65530:2; accept } }\n\
\x20   term accept-white-list-route-2 { if route.prefix in client-as4242-1-white-list-route-2 && route.origin-as == 64502 { add community 65530:2; add large-community 65500:65530:2; accept } }\n\
\x20   term accept-authorized {\n";
    assert!(client.contains(expected), "{client}");
    assert!(
        !client.contains("2001:db8::"),
        "IPv6 entry skipped on an IPv4 session"
    );
    assert!(client.contains(
        "test client-as4242-1-white-listed-route-is-accepted {\n    dataset client-as4242-1-origins { 64498 }\n    dataset client-as4242-1-prefixes { 192.0.2.0/24 }\n    route { prefix 10.0.0.0/8; as-path \"64497\" }\n    expect client-as4242-1 == accept\n}\n"
    ), "{client}");
    let cases = r#"
test wrong-origin-is-not-white-listed {
    dataset client-as4242-1-origins { 64498 }
    dataset client-as4242-1-prefixes { 192.0.2.0/24 }
    route { prefix 198.51.100.0/26; as-path "64503" }
    expect client-as4242-1 == reject
}
test bound-origin-is-white-listed {
    dataset client-as4242-1-origins { 64498 }
    dataset client-as4242-1-prefixes { 192.0.2.0/24 }
    route { prefix 198.51.100.0/26; as-path "64502" }
    expect client-as4242-1 == accept
}
test outside-window-is-not-white-listed {
    dataset client-as4242-1-origins { 64498 }
    dataset client-as4242-1-prefixes { 192.0.2.0/24 }
    route { prefix 198.51.100.0/27; as-path "64502" }
    expect client-as4242-1 == reject
}
"#;
    let report = run_rpol_tests(&format!("{client}\n{cases}")).unwrap();
    assert!(report.all_passed(), "{:?}", report.failures);
    let hygiene = &rendered.files["policy/rs-hygiene.rpol"];
    assert!(
        hygiene.contains(
            "policy rs-hygiene {\n\
             \x20   # The white-list tag is set by the route server only; members cannot pre-tag.\n\
             \x20   term scrub-white-list-tag { remove community 65530:2; remove large-community 65500:65530:2 }\n"
        ),
        "{hygiene}"
    );
    assert!(run_rpol_tests(hygiene).unwrap().all_passed());
    assert_eq!(rendered.receipt["clients"][0]["white_list_routes"], 2);

    // tag_and_reject keeps the white-list terms ahead of the IRR reject terms.
    let mut tagged = white_listed_value();
    set_path(
        &mut tagged,
        &["cfg", "filtering", "reject_policy", "policy"],
        Value::String("tag_and_reject".into()),
    );
    set_general_community(
        &mut tagged,
        "reject_cause",
        serde_yaml::from_str("{std: '65520:dyn_val', lrg: null, ext: null}").unwrap(),
    );
    let client = render(&to_yaml(&tagged), &rtr_options())
        .expect("render")
        .files["policy/client-as4242-1.rpol"]
        .clone();
    let white = client.find("term accept-white-list-route-1").unwrap();
    let origin = client.find("term reject-irrdb-origin-as-filtered").unwrap();
    assert!(white < origin, "{client}");

    // Without tag_as_set nothing is tagged, but the configured tag is still
    // scrubbed on entry, as arouteserver's scrub_communities_in() does.
    let mut untagged = white_listed_value();
    set_path(
        &mut untagged,
        &["cfg", "filtering", "irrdb", "tag_as_set"],
        Value::Bool(false),
    );
    let rendered = render(&to_yaml(&untagged), &rtr_options()).expect("render");
    assert!(rendered.files["policy/client-as4242-1.rpol"].contains(
        "term accept-white-list-route-1 { if route.prefix in client-as4242-1-white-list-route-1 { accept } }"
    ));
    assert!(rendered.files["policy/rs-hygiene.rpol"].contains(
        "    term scrub-white-list-tag { remove community 65530:2; remove large-community 65500:65530:2 }\n"
    ));

    for (tag, marker) in [
        (
            "{std: '65530:2', lrg: null, ext: 'rt:65530:2'}",
            "communities.route_validated_via_white_list.ext is unsupported",
        ),
        (
            "{std: 'rs_as:2', lrg: null, ext: null}",
            "communities.route_validated_via_white_list is malformed",
        ),
    ] {
        let mut value = white_listed_value();
        set_general_community(
            &mut value,
            "route_validated_via_white_list",
            serde_yaml::from_str(tag).unwrap(),
        );
        let items = refusals(render(&to_yaml(&value), &rtr_options()));
        assert!(items.iter().any(|i| i == marker), "{items:?}");
    }
}

#[test]
/// Load-bearing: arouteserver 1.23.2 `scrub_communities_in()`
/// (`templates/bird/common.j2` 131-136) removes every configured outbound
/// `*_validated_*` tag on receipt, whether or not `tag_as_set` is on or the
/// feature that sets it is enabled, so a member cannot pass a lookalike tag
/// through to other clients. Making the scrub conditional again fails here.
fn validation_tags_are_scrubbed_whether_or_not_they_are_set() {
    let mut value = healthy_value();
    set_path(
        &mut value,
        &["cfg", "filtering", "irrdb", "tag_as_set"],
        false.into(),
    );
    for (name, std) in [
        ("route_validated_via_white_list", "65530:2"),
        ("prefix_validated_via_rpki_roas", "65530:3"),
        ("prefix_validated_via_arin_whois_db_dump", "65530:4"),
        ("prefix_validated_via_registrobr_whois_db_dump", "65530:5"),
    ] {
        let lrg = format!("65500:{}", std);
        set_general_community(
            &mut value,
            name,
            yaml(&format!("{{std: '{std}', lrg: '{lrg}', ext: null}}")),
        );
    }
    let rendered = render(&to_yaml(&value), &rtr_options()).unwrap();
    let hygiene = &rendered.files["policy/rs-hygiene.rpol"];
    assert!(
        hygiene.contains(
            "    # The white-list tag is set by the route server only; members cannot pre-tag.\n\
             \x20   term scrub-white-list-tag { remove community 65530:2; remove large-community 65500:65530:2 }\n\
             \x20   # The ROA tag is set by the route server only; members cannot pre-tag.\n\
             \x20   term scrub-rpki-roa-tag { remove community 65530:3; remove large-community 65500:65530:3 }\n\
             \x20   # The ARIN whois tag is set by the route server only; members cannot pre-tag.\n\
             \x20   term scrub-arin-whois-tag { remove community 65530:4; remove large-community 65500:65530:4 }\n\
             \x20   # The registro.br whois tag is set by the route server only; members cannot pre-tag.\n\
             \x20   term scrub-registrobr-whois-tag { remove community 65530:5; remove large-community 65500:65530:5 }\n"
        ),
        "{hygiene}"
    );
    assert!(run_rpol_tests(hygiene).unwrap().all_passed());
    // Nothing is tagged: the client policies never add a validation tag.
    for (path, content) in &rendered.files {
        if path.starts_with("policy/client-") {
            assert!(!content.contains("add community 65530:"), "{path}");
        }
    }
    // A form the renderer cannot scrub is refused rather than passed through.
    for name in [
        "prefix_validated_via_arin_whois_db_dump",
        "prefix_validated_via_registrobr_whois_db_dump",
    ] {
        for (tag, marker) in [
            (
                "{std: null, lrg: null, ext: 'rt:65530:4'}",
                "ext is unsupported",
            ),
            ("{std: 'rs_as:4', lrg: null, ext: null}", "is malformed"),
        ] {
            let mut value = healthy_value();
            set_general_community(&mut value, name, yaml(tag));
            let items = refusals(render(&to_yaml(&value), &rtr_options()));
            let expected = if marker.starts_with("ext") {
                format!("communities.{name}.{marker}")
            } else {
                format!("communities.{name} {marker}")
            };
            assert!(items.contains(&expected), "{items:?}");
        }
    }
}

#[test]
/// Load-bearing: arouteserver 1.23.2 `scrub_communities_in()`
/// (`templates/bird/common.j2` 131-157) also removes every configured
/// internal community and every `custom_communities` entry on receipt;
/// `config/general.py` 42-85 and 324-330 assign the community types. The
/// renderer never sets these communities, so an rpol `with` assertion cannot
/// observe their removal; the exact term text pins it instead.
fn internal_and_custom_communities_are_scrubbed_without_being_set() {
    let mut value = healthy_value();
    for (name, std) in [
        ("rpki_bgp_origin_validation_valid", "65530:30"),
        ("rpki_bgp_origin_validation_unknown", "65530:31"),
        ("rpki_bgp_origin_validation_invalid", "65530:32"),
        ("reject_cause_map_3", "65530:40"),
        // A shared value is removed once.
        ("reject_cause_map_4", "65530:40"),
        ("reject_cause_map_5", "65530:41"),
    ] {
        set_general_community(
            &mut value,
            name,
            yaml(&format!("{{std: '{std}', lrg: '65500:{std}', ext: null}}")),
        );
    }
    set_path(
        &mut value,
        &["cfg", "custom_communities"],
        yaml(
            "{location_ams: {std: '65530:100', lrg: null, ext: null}, \
              location_fra: {std: null, lrg: '65500:65530:101', ext: null}}",
        ),
    );
    let rendered = render(&to_yaml(&value), &rtr_options()).unwrap();
    let hygiene = &rendered.files["policy/rs-hygiene.rpol"];
    assert!(
        hygiene.contains(
            "    # arouteserver's internal rpki_bgp_origin_validation_valid community; members cannot send it.\n\
             \x20   term scrub-rpki-ov-valid { remove community 65530:30; remove large-community 65500:65530:30 }\n\
             \x20   # arouteserver's internal rpki_bgp_origin_validation_unknown community; members cannot send it.\n\
             \x20   term scrub-rpki-ov-unknown { remove community 65530:31; remove large-community 65500:65530:31 }\n\
             \x20   # arouteserver's internal rpki_bgp_origin_validation_invalid community; members cannot send it.\n\
             \x20   term scrub-rpki-ov-invalid { remove community 65530:32; remove large-community 65500:65530:32 }\n\
             \x20   # arouteserver's internal reject_cause_map_* communities; members cannot send them.\n\
             \x20   term scrub-reject-cause-map { remove community 65530:40; remove large-community 65500:65530:40; remove community 65530:41; remove large-community 65500:65530:41 }\n\
             \x20   # arouteserver custom_communities are attached by the route server only; members cannot send them.\n\
             \x20   term scrub-custom-communities { remove community 65530:100; remove large-community 65500:65530:101 }\n"
        ),
        "{hygiene}"
    );
    assert!(run_rpol_tests(hygiene).unwrap().all_passed());
    // Nothing sets them: no client policy adds any of these values.
    for (path, content) in &rendered.files {
        if path.starts_with("policy/client-") {
            assert!(!content.contains("add community 65530:"), "{path}");
            assert!(!content.contains("add large-community 65500:"), "{path}");
        }
    }

    // A form the renderer cannot scrub is refused rather than passed through.
    for (section, name) in [
        ("communities", "rpki_bgp_origin_validation_invalid"),
        ("communities", "reject_cause_map_3"),
        ("custom_communities", "location_ams"),
    ] {
        for (tag, expected) in [
            (
                "{std: null, lrg: null, ext: 'rt:65530:4'}",
                format!("{section}.{name}.ext is unsupported"),
            ),
            (
                "{std: 'rs_as:4', lrg: null, ext: null}",
                format!("{section}.{name} is malformed"),
            ),
        ] {
            let mut value = healthy_value();
            value["cfg"][section]
                .as_mapping_mut()
                .unwrap()
                .insert(name.into(), yaml(tag));
            let items = refusals(render(&to_yaml(&value), &rtr_options()));
            assert!(items.contains(&expected), "{items:?}");
        }
    }

    // Attaching a custom community is not rendered; dropping it is refused.
    let mut value = healthy_value();
    set_client(
        &mut value,
        0,
        &["cfg", "attach_custom_communities"],
        yaml("[location_ams]"),
    );
    let items = refusals(render(&to_yaml(&value), &rtr_options()));
    assert!(
        items.contains(
            &"client AS4242_1: attach_custom_communities is not rendered; the attached \
              communities would be silently dropped"
                .to_owned()
        ),
        "{items:?}"
    );
    // The null a real template-context carries is not a request.
    let mut value = healthy_value();
    set_client(
        &mut value,
        0,
        &["cfg", "attach_custom_communities"],
        serde_yaml::Value::Null,
    );
    render(&to_yaml(&value), &rtr_options()).unwrap();
}

fn yaml(text: &str) -> serde_yaml::Value {
    serde_yaml::from_str(text).unwrap()
}

fn rpki_roas_value() -> serde_yaml::Value {
    let mut value = healthy_value();
    set_path(
        &mut value,
        &[
            "cfg",
            "filtering",
            "irrdb",
            "use_rpki_roas_as_route_objects",
        ],
        yaml("{enabled: true}"),
    );
    value
}

/// Runs one in-language `test` against a rendered client policy (its generated
/// tests stripped) and returns the terms of `policy` whose guards matched in
/// that walk: the last one decided the route.
fn matched_terms(source: &str, policy: &str, test: &str) -> Vec<String> {
    let policies = source.split("\ntest ").next().unwrap();
    let file = rustbgpd_policy::rpol::RpolFile::parse(&format!("{policies}\n{test}")).unwrap();
    let (report, coverage) = file.run_tests_with_coverage();
    assert!(
        report.all_passed(),
        "{:?}\n{policies}\n{test}",
        report.failures
    );
    coverage
        .policies
        .iter()
        .find(|covered| covered.name == policy)
        .unwrap()
        .terms
        .iter()
        .filter(|term| term.matched > 0)
        .map(|term| term.name.clone())
        .collect()
}

#[test]
/// Load-bearing: prefixes shorter than 2000::/3 are outside the global unicast
/// space, with or without an IPv6 length window that also covers them.
fn short_ipv6_prefixes_are_not_global_unicast_without_a_length_window() {
    let mut open = healthy_value();
    set_path(
        &mut open,
        &["cfg", "filtering", "ipv6_pref_len"],
        serde_yaml::Value::Null,
    );
    for (value, window) in [(healthy_value(), true), (open, false)] {
        let rendered = render(&to_yaml(&value), &rtr_options()).unwrap();
        let hygiene = &rendered.files["policy/rs-hygiene.rpol"];
        assert_eq!(hygiene.contains("rs-v6-len-outside-window"), window);
        for prefix in ["::/0", "::/1", "8000::/1", "::/2", "c000::/2"] {
            let terms = matched_terms(
                hygiene,
                "rs-hygiene",
                &format!(
                    "test short {{ route {{ prefix {prefix} }} expect rs-hygiene == reject }}"
                ),
            );
            assert_eq!(
                terms.last().map(String::as_str),
                Some("reject-v6-not-global-unicast"),
                "{prefix}"
            );
        }
    }
}

#[test]
/// Load-bearing: `use_rpki_roas_as_route_objects` accepts a route whose origin
/// is in the client's AS-SET and whose prefix has a valid ROA but no IRR route
/// object, ahead of the white list and IRR enforcement (arouteserver 1.23.2
/// `clients.j2` `verify_<client>_irrdb`). Dropping the term rejects the valid
/// route; dropping its origin guard accepts an unregistered origin.
fn rpki_roas_as_route_objects_accept_valid_routes_without_route_objects() {
    let baseline = render(&to_yaml(&healthy_value()), &rtr_options()).unwrap();
    let mut disabled = healthy_value();
    set_path(
        &mut disabled,
        &[
            "cfg",
            "filtering",
            "irrdb",
            "use_rpki_roas_as_route_objects",
        ],
        yaml("{enabled: false}"),
    );
    assert_eq!(
        render(&to_yaml(&disabled), &rtr_options()).unwrap().files,
        baseline.files
    );

    let rendered = render(&to_yaml(&rpki_roas_value()), &rtr_options()).unwrap();
    for path in ["config.toml", "policy/rs-hygiene.rpol"] {
        assert_eq!(rendered.files[path], baseline.files[path], "{path}");
    }
    let client = &rendered.files["policy/client-as4242-1.rpol"];
    let overrides = "dataset client-as4242-1-origins { 4242 } dataset client-as4242-1-prefixes { 192.0.2.0/24 }";
    let case = |client: &str, path: &str, rpki: &str, verdict: &str| {
        matched_terms(
            client,
            "client-as4242-1",
            &format!(
                "test roa-case {{ {overrides} route {{ prefix 198.51.100.0/24; as-path \"{path}\"; rpki {rpki} }} expect client-as4242-1 == {verdict} }}"
            ),
        )
    };
    assert_eq!(
        case(client, "4242", "valid", "accept"),
        ["accept-rpki-roa-as-route-object"]
    );
    assert_eq!(case(client, "4242", "not-found", "reject"), ["rest"]);
    assert_eq!(case(client, "4242", "invalid", "reject"), ["rest"]);
    assert_eq!(case(client, "4244", "valid", "reject"), ["rest"]);
    assert!(client.contains(
        "\npolicy client-as4242-1 {\n\
\x20   # RPKI ROAs as route objects: an AS-SET origin with a valid ROA needs no IRR route object.\n\
\x20   term accept-rpki-roa-as-route-object { if route.origin-as in client-as4242-1-origins && route.rpki == valid { accept } }\n\
\x20   term accept-authorized {\n"
    ), "{client}");
    assert!(run_rpol_tests(client).unwrap().all_passed());
    for test in [
        "test client-as4242-1-rpki-valid-without-route-object-is-accepted",
        "test client-as4242-1-rpki-not-found-without-route-object-is-rejected",
        "test client-as4242-1-rpki-valid-unregistered-origin-is-rejected",
    ] {
        assert!(client.contains(test), "missing {test}");
    }
    // The invalid route never reaches the client policy: shared hygiene leads
    // the import chain and rejects it as RPKI-invalid.
    assert_eq!(
        matched_terms(
            &rendered.files["policy/rs-hygiene.rpol"],
            "rs-hygiene",
            "test invalid-roa { route { prefix 198.51.100.0/24; as-path \"4242\"; rpki invalid } expect rs-hygiene == reject }",
        )
        .last()
        .map(String::as_str),
        Some("reject-rpki-invalid")
    );

    // tag_and_reject keeps the IRR reject reasons for routes without a valid ROA.
    let mut tagged = rpki_roas_value();
    set_path(
        &mut tagged,
        &["cfg", "filtering", "reject_policy", "policy"],
        "tag_and_reject".into(),
    );
    set_general_community(
        &mut tagged,
        "reject_cause",
        yaml("{std: '65520:dyn_val', lrg: null, ext: null}"),
    );
    let tagged = render(&to_yaml(&tagged), &rtr_options()).unwrap();
    let client = &tagged.files["policy/client-as4242-1.rpol"];
    assert_eq!(
        case(client, "4242", "valid", "accept"),
        ["accept-rpki-roa-as-route-object"]
    );
    assert_eq!(
        case(client, "4242", "not-found", "reject"),
        ["reject-irrdb-prefix-filtered"]
    );
    assert_eq!(
        case(client, "4244", "valid", "reject"),
        ["reject-irrdb-origin-as-filtered"]
    );

    // The tag community is added only with tag_as_set, and scrubbed on entry.
    let mut community = rpki_roas_value();
    set_general_community(
        &mut community,
        "prefix_validated_via_rpki_roas",
        yaml("{std: '65530:3', lrg: '65500:65530:3', ext: null}"),
    );
    let tagged = render(&to_yaml(&community), &rtr_options()).unwrap();
    let client = &tagged.files["policy/client-as4242-1.rpol"];
    assert!(client.contains(
        "term accept-rpki-roa-as-route-object { if route.origin-as in client-as4242-1-origins && route.rpki == valid { add community 65530:3; add large-community 65500:65530:3; accept } }"
    ), "{client}");
    let report = run_rpol_tests(&format!(
        "{client}\ntest roa-tagged {{ {overrides} route {{ prefix 198.51.100.0/24; as-path \"4242\"; rpki valid }} expect client-as4242-1 == accept with community 65530:3, large-community 65500:65530:3 }}"
    ))
    .unwrap();
    assert!(report.all_passed(), "{:?}", report.failures);
    assert!(tagged.files["policy/rs-hygiene.rpol"].contains(
        "    term scrub-rpki-roa-tag { remove community 65530:3; remove large-community 65500:65530:3 }\n"
    ));
    set_path(
        &mut community,
        &["cfg", "filtering", "irrdb", "tag_as_set"],
        false.into(),
    );
    let untagged = render(&to_yaml(&community), &rtr_options()).unwrap();
    assert!(untagged.files["policy/client-as4242-1.rpol"].contains(
        "term accept-rpki-roa-as-route-object { if route.origin-as in client-as4242-1-origins && route.rpki == valid { accept } }"
    ));
    assert!(untagged.files["policy/rs-hygiene.rpol"].contains(
        "    term scrub-rpki-roa-tag { remove community 65530:3; remove large-community 65500:65530:3 }\n"
    ));
    for (tag, marker) in [
        (
            "{std: null, lrg: null, ext: 'rt:65530:3'}",
            "communities.prefix_validated_via_rpki_roas.ext is unsupported",
        ),
        (
            "{std: 'rs_as:3', lrg: null, ext: null}",
            "communities.prefix_validated_via_rpki_roas is malformed",
        ),
    ] {
        let mut value = rpki_roas_value();
        set_general_community(&mut value, "prefix_validated_via_rpki_roas", yaml(tag));
        let items = refusals(render(&to_yaml(&value), &rtr_options()));
        assert!(items.iter().any(|i| i == marker), "{items:?}");
    }

    // The ROA lookup needs the RTR cache even without origin validation.
    let mut roas_only = rpki_roas_value();
    set_path(
        &mut roas_only,
        &["cfg", "filtering", "rpki_bgp_origin_validation", "enabled"],
        false.into(),
    );
    let rendered = render(&to_yaml(&roas_only), &rtr_options()).unwrap();
    assert!(
        rendered.files["config.toml"]
            .contains("\n[rpki]\n[[rpki.cache_servers]]\naddress = \"127.0.0.1:3323\"\n")
    );
    assert!(!rendered.files["policy/rs-hygiene.rpol"].contains("route.rpki"));
    let items = refusals(render(&to_yaml(&roas_only), &Options::default()));
    assert!(
        items
            .iter()
            .any(|i| i.contains("use_rpki_roas_as_route_objects") && i.contains("--rtr-cache")),
        "{items:?}"
    );

    // The ROA path is bound to the AS-SET origin dataset.
    let mut no_origin = rpki_roas_value();
    set_path(
        &mut no_origin,
        &["cfg", "filtering", "irrdb", "enforce_origin_in_as_set"],
        false.into(),
    );
    let items = refusals(render(&to_yaml(&no_origin), &rtr_options()));
    assert!(
        items
            .iter()
            .any(|i| i.contains("use_rpki_roas_as_route_objects")
                && i.contains("enforce_origin_in_as_set")),
        "{items:?}"
    );
}

#[test]
fn rpki_roa_generated_tests_respect_disabled_prefix_enforcement() {
    for reject_policy in ["reject", "tag_and_reject"] {
        let mut value = rpki_roas_value();
        set_path(
            &mut value,
            &["cfg", "filtering", "irrdb", "enforce_prefix_in_as_set"],
            false.into(),
        );
        set_path(
            &mut value,
            &["cfg", "filtering", "reject_policy", "policy"],
            reject_policy.into(),
        );
        if reject_policy == "tag_and_reject" {
            set_general_community(
                &mut value,
                "reject_cause",
                yaml("{std: '65520:dyn_val', lrg: null, ext: null}"),
            );
        }
        let rendered = render(&to_yaml(&value), &rtr_options()).unwrap();
        let client = &rendered.files["policy/client-as4242-1.rpol"];
        // An emitted-test block that vanished would pass the run below
        // vacuously, so pin the case this renders under prefix enforcement off.
        assert!(
            client.contains("test client-as4242-1-rpki-not-found-without-route-object-is-accepted"),
            "{reject_policy}: {client}"
        );
        let report = run_rpol_tests(client).unwrap();
        assert!(
            report.all_passed(),
            "{reject_policy}: {:?}",
            report.failures
        );
    }
}

#[test]
fn registry_whois_dump_sources_are_refused() {
    for name in ["use_arin_bulk_whois_data", "use_registrobr_bulk_whois_data"] {
        let mut value = healthy_value();
        set_path(
            &mut value,
            &["cfg", "filtering", "irrdb", name],
            yaml("{enabled: false, source: null}"),
        );
        render(&to_yaml(&value), &rtr_options()).unwrap();
        set_path(
            &mut value,
            &["cfg", "filtering", "irrdb", name],
            yaml("{enabled: true, source: 'ftp://registry.example/dump.txt'}"),
        );
        let items = refusals(render(&to_yaml(&value), &rtr_options()));
        assert!(
            items.iter().any(|i| i.contains(&format!("irrdb.{name}"))),
            "{name}: {items:?}"
        );
    }
}

#[test]
fn unknown_irrdb_options_fail_the_parse() {
    for (path, value) in [
        (
            &["cfg", "filtering", "irrdb", "use_future_bulk_data"][..],
            "{enabled: false}",
        ),
        (
            &[
                "cfg",
                "filtering",
                "irrdb",
                "use_rpki_roas_as_route_objects",
            ][..],
            "{enabled: false, max_age: 1}",
        ),
    ] {
        let mut context = healthy_value();
        set_path(&mut context, path, yaml(value));
        match render(&to_yaml(&context), &rtr_options()) {
            Err(RenderError::Parse(message)) => {
                let key = if value.contains("max_age") {
                    "max_age"
                } else {
                    "use_future_bulk_data"
                };
                assert!(message.contains(key), "{message}");
            }
            Err(other) => panic!("expected a parse error, got {other}"),
            Ok(_) => panic!("unknown irrdb option rendered"),
        }
    }
}

/// The daemon's control matrix as arouteserver spells it for `rs_as`.
fn set_control_matrix(root: &mut serde_yaml::Value, rs_as: u64) {
    let std16 = rs_as <= u64::from(u16::MAX);
    let entries: [(&str, Option<String>, String); 9] = [
        (
            "do_not_announce_to_peer",
            Some("0:peer_as".into()),
            format!("{rs_as}:0:peer_as"),
        ),
        (
            "announce_to_peer",
            std16.then(|| format!("{rs_as}:peer_as")),
            format!("{rs_as}:1:peer_as"),
        ),
        (
            "do_not_announce_to_any",
            std16.then(|| format!("0:{rs_as}")),
            format!("{rs_as}:0:0"),
        ),
        ("prepend_once_to_peer", None, format!("{rs_as}:101:peer_as")),
        (
            "prepend_twice_to_peer",
            None,
            format!("{rs_as}:102:peer_as"),
        ),
        (
            "prepend_thrice_to_peer",
            None,
            format!("{rs_as}:103:peer_as"),
        ),
        ("prepend_once_to_any", None, format!("{rs_as}:101:0")),
        ("prepend_twice_to_any", None, format!("{rs_as}:102:0")),
        ("prepend_thrice_to_any", None, format!("{rs_as}:103:0")),
    ];
    for (name, std, lrg) in entries {
        let mut map = serde_yaml::Mapping::new();
        map.insert(
            "std".into(),
            std.map_or(serde_yaml::Value::Null, Into::into),
        );
        map.insert("lrg".into(), lrg.into());
        map.insert("ext".into(), serde_yaml::Value::Null);
        set_general_community(root, name, serde_yaml::Value::Mapping(map));
    }
}

#[test]
/// Load-bearing: the daemon's control matrix is fixed, so the knob renders
/// off for a site without control communities and on only when the site
/// configures exactly that matrix; any other value or an unsupported action
/// refuses with the offending key.
fn control_communities_follow_the_daemon_matrix() {
    use serde_yaml::Value;
    let off = render(&to_yaml(&healthy_value()), &rtr_options()).expect("render");
    let config = &off.files["config.toml"];
    assert_eq!(
        config.matches("rs_control_communities = false\n").count(),
        2
    );
    assert!(config.contains("# The site configures no control communities"));

    let mut on = healthy_value();
    set_control_matrix(&mut on, 65500);
    let config =
        render(&to_yaml(&on), &rtr_options()).expect("render").files["config.toml"].clone();
    assert_eq!(config.matches("rs_control_communities = true\n").count(), 2);
    assert!(!config.contains("rs_control_communities = false"));
    assert!(
        config.contains("# RFC 7947 §2.3.2 control communities: the site configures exactly the")
    );

    let mut missing = on.clone();
    set_general_community(
        &mut missing,
        "prepend_thrice_to_any",
        serde_yaml::from_str("{std: null, lrg: null, ext: null}").unwrap(),
    );
    assert_eq!(
        refusals(render(&to_yaml(&missing), &rtr_options())),
        [
            "communities.prepend_thrice_to_any: the daemon enforces a fixed control matrix; \
          expected std=null lrg=65500:103:0 ext=null, got std=null lrg=null ext=null"
        ]
    );

    let mut differs = on.clone();
    set_general_community(
        &mut differs,
        "prepend_once_to_peer",
        serde_yaml::from_str("{std: null, lrg: '65500:65504:peer_as', ext: null}").unwrap(),
    );
    assert_eq!(
        refusals(render(&to_yaml(&differs), &rtr_options())),
        [
            "communities.prepend_once_to_peer: the daemon enforces a fixed control matrix; \
          expected std=null lrg=65500:101:peer_as ext=null, got std=null \
          lrg=65500:65504:peer_as ext=null"
        ]
    );

    let mut extended = on.clone();
    set_general_community(
        &mut extended,
        "do_not_announce_to_peer",
        serde_yaml::from_str("{std: '0:peer_as', lrg: '65500:0:peer_as', ext: 'rt:0:peer_as'}")
            .unwrap(),
    );
    let items = refusals(render(&to_yaml(&extended), &rtr_options()));
    assert!(
        items
            .iter()
            .any(|i| i.starts_with("communities.do_not_announce_to_peer:")
                && i.ends_with("ext=rt:0:peer_as")),
        "{items:?}"
    );

    // A lone subset is still a mismatch: the daemon would act on the rest.
    let mut subset = healthy_value();
    set_general_community(
        &mut subset,
        "do_not_announce_to_peer",
        serde_yaml::from_str("{std: '0:peer_as', lrg: '65500:0:peer_as', ext: null}").unwrap(),
    );
    let items = refusals(render(&to_yaml(&subset), &rtr_options()));
    assert_eq!(items.len(), 8, "{items:?}");
    assert!(items.iter().all(|i| i.contains("fixed control matrix")));

    for name in [
        "add_noexport_to_any",
        "add_noadvertise_to_any",
        "add_noexport_to_peer",
        "add_noadvertise_to_peer",
    ] {
        let mut value = healthy_value();
        set_general_community(
            &mut value,
            name,
            serde_yaml::from_str("{std: '65281:peer_as', lrg: null, ext: null}").unwrap(),
        );
        assert_eq!(
            refusals(render(&to_yaml(&value), &rtr_options())),
            [format!(
                "communities.{name} is configured; the daemon has no equivalent action"
            )]
        );
    }

    // A 32-bit route-server ASN has no standard form embedding it.
    let mut wide = healthy_value();
    set_path(
        &mut wide,
        &["cfg", "rs_as"],
        Value::Number(4_200_000_000u64.into()),
    );
    set_control_matrix(&mut wide, 4_200_000_000);
    let config = render(&to_yaml(&wide), &rtr_options())
        .expect("render")
        .files["config.toml"]
        .clone();
    assert!(config.contains("rs_control_communities = true\n"));
    set_general_community(
        &mut wide,
        "do_not_announce_to_any",
        serde_yaml::from_str("{std: '0:65500', lrg: '4200000000:0:0', ext: null}").unwrap(),
    );
    assert_eq!(
        refusals(render(&to_yaml(&wide), &rtr_options())),
        [
            "communities.do_not_announce_to_any: the daemon enforces a fixed control matrix; \
          expected std=null lrg=4200000000:0:0 ext=null, got std=0:65500 \
          lrg=4200000000:0:0 ext=null"
        ]
    );
}

#[test]
/// Load-bearing proof: removing the effective-action gate, client-to-general
/// fallback, minute conversion, client timer override, receipt field, or
/// zero-limit filter breaks an exact config or receipt assertion below.
fn effective_max_prefix_action_controls_limit_emission() {
    let mut value = healthy_value();
    // ARouteServer can leave resolved limits populated while disabling
    // enforcement with an absent action. Neither the config nor receipt may
    // imply an active ceiling in that state.
    set_path(
        &mut value,
        &["cfg", "filtering", "max_prefix", "action"],
        serde_yaml::Value::Null,
    );
    let mut clients = value["clients"].clone();
    set_path(
        &mut clients[0],
        &["cfg", "filtering", "max_prefix", "action"],
        serde_yaml::Value::Null,
    );
    set_path(&mut value, &["clients"], clients);
    let disabled = render(&to_yaml(&value), &rtr_options()).expect("no-action render");
    assert!(
        !disabled.files["config.toml"].contains("max_prefixes_"),
        "{}",
        disabled.files["config.toml"]
    );
    assert!(!disabled.files["config.toml"].contains("max_prefix_restart_seconds"));
    for client in disabled.receipt["clients"].as_array().unwrap() {
        assert!(client["max_prefixes_ipv4_unicast"].is_null(), "{client}");
        assert!(client["max_prefixes_ipv6_unicast"].is_null(), "{client}");
        assert!(client["max_prefix_restart_seconds"].is_null(), "{client}");
    }

    // The same clients inherit an enabled general shutdown action. Positive
    // limits emit, while ARouteServer's zero sentinel remains unset.
    set_path(
        &mut value,
        &["cfg", "filtering", "max_prefix", "action"],
        serde_yaml::Value::String("shutdown".into()),
    );
    let enabled = render(&to_yaml(&value), &rtr_options()).expect("inherited shutdown render");
    let toml = &enabled.files["config.toml"];
    assert!(toml.contains("max_prefixes_ipv4_unicast = 5000"), "{toml}");
    assert!(toml.contains("max_prefixes_ipv6_unicast = 1000"), "{toml}");
    assert!(!toml.contains("max_prefixes_ipv4_unicast = 0"), "{toml}");
    assert!(!toml.contains("max_prefixes_ipv6_unicast = 0"), "{toml}");
    assert!(!toml.contains("max_prefix_restart_seconds"), "{toml}");
    assert!(
        enabled.receipt["clients"]
            .as_array()
            .unwrap()
            .iter()
            .all(|client| client["max_prefix_restart_seconds"].is_null())
    );

    // General and client restart timers inherit leaf-wise and convert from
    // ARouteServer minutes to rustbgpd seconds.
    value["cfg"]["filtering"]["max_prefix"]["action"] = "restart".into();
    value["cfg"]["filtering"]["max_prefix"]["restart_after"] = 37.into();
    value["clients"][0]["cfg"]["filtering"]["max_prefix"]["action"] = "restart".into();
    value["clients"][0]["cfg"]["filtering"]["max_prefix"]["restart_after"] = 2.into();
    let restarted = render(&to_yaml(&value), &rtr_options()).expect("timed restart render");
    let toml = &restarted.files["config.toml"];
    assert!(
        toml.contains("max_prefixes_ipv4_unicast = 5000\nmax_prefix_restart_seconds = 120"),
        "{toml}"
    );
    assert!(
        toml.contains("max_prefixes_ipv6_unicast = 1000\nmax_prefix_restart_seconds = 2220"),
        "{toml}"
    );
    let clients = restarted.receipt["clients"].as_array().unwrap();
    assert_eq!(clients[0]["max_prefix_restart_seconds"], 120);
    assert_eq!(clients[1]["max_prefix_restart_seconds"], 2220);
}

#[test]
/// Load-bearing proof: validating the raw general action instead of the
/// client-effective action makes this render refuse `block`.
fn client_shutdown_overrides_unsupported_general_max_prefix_action() {
    let mut value = healthy_value();
    set_path(
        &mut value,
        &["cfg", "filtering", "max_prefix", "action"],
        serde_yaml::Value::String("block".into()),
    );
    let mut clients = value["clients"].clone();
    for client in clients.as_sequence_mut().unwrap() {
        set_path(
            client,
            &["cfg", "filtering", "max_prefix", "action"],
            serde_yaml::Value::String("shutdown".into()),
        );
    }
    set_path(&mut value, &["clients"], clients);
    let rendered = render(&to_yaml(&value), &rtr_options()).expect("client override render");
    assert!(
        rendered.files["config.toml"].contains("max_prefixes_ipv4_unicast = 5000"),
        "{}",
        rendered.files["config.toml"]
    );
}

#[test]
/// Load-bearing proof: accepting an unsupported action or deleting the
/// required/nonzero/checked restart timer validation breaks a refusal; changing
/// the largest representable minute conversion breaks the boundary assertion.
fn restart_action_validates_timer_and_unsupported_actions_are_refused() {
    let mut unknown = healthy_value();
    let mut clients = unknown["clients"].clone();
    set_path(
        &mut clients[0],
        &["cfg", "filtering", "max_prefix", "action"],
        serde_yaml::Value::String("mystery".into()),
    );
    set_path(&mut unknown, &["clients"], clients);
    let items = refusals(render(&to_yaml(&unknown), &rtr_options()));
    assert!(
        items
            .iter()
            .any(|item| item.contains("client AS4242_1") && item.contains("action `mystery`")),
        "{items:?}"
    );

    for (restart_after, marker) in [
        (None, "requires restart_after > 0"),
        (Some(0), "requires restart_after > 0"),
        (Some(71_582_789), "u32-second maximum"),
    ] {
        let mut value = healthy_value();
        value["cfg"]["filtering"]["max_prefix"]["restart_after"] =
            restart_after.map_or(serde_yaml::Value::Null, |_| 37.into());
        value["clients"][0]["cfg"]["filtering"]["max_prefix"]["action"] = "restart".into();
        value["clients"][0]["cfg"]["filtering"]["max_prefix"]["limit_ipv4"] = 0.into();
        if let Some(minutes) = restart_after {
            value["clients"][0]["cfg"]["filtering"]["max_prefix"]["restart_after"] = minutes.into();
        }
        let items = refusals(render(&to_yaml(&value), &rtr_options()));
        assert!(
            items
                .iter()
                .any(|item| item.contains("client AS4242_1") && item.contains(marker)),
            "{restart_after:?}: {items:?}"
        );
    }

    let mut boundary = healthy_value();
    boundary["clients"][0]["cfg"]["filtering"]["max_prefix"]["action"] = "restart".into();
    boundary["clients"][0]["cfg"]["filtering"]["max_prefix"]["restart_after"] = 71_582_788.into();
    let rendered = render(&to_yaml(&boundary), &rtr_options()).expect("boundary restart");
    assert!(
        rendered.files["config.toml"].contains("max_prefix_restart_seconds = 4294967280"),
        "{}",
        rendered.files["config.toml"]
    );
}

#[test]
/// Load-bearing proof: defaulting an omitted value to false, reversing
/// client-over-general precedence, emitting the accepted-route keys for a
/// true value, or emitting any limit key without an active shutdown/restart
/// positive limit breaks an asserted key below.
fn rejected_route_counting_selects_the_received_prefix_keys() {
    fn client_keys(rendered: &rs_config_render::Rendered, ip: &str) -> Vec<String> {
        let config = &rendered.files["config.toml"];
        let start = config
            .find(&format!("address = \"{ip}\""))
            .unwrap_or_else(|| panic!("client {ip} missing from {config}"));
        let block = &config[start..];
        let block = block.find("\n[[").map_or(block, |end| &block[..end]);
        block
            .lines()
            .filter(|line| line.starts_with("max_prefixes_"))
            .map(str::to_owned)
            .collect()
    }

    // ARouteServer 1.23.2 defaults an omitted value to true: the pre-policy
    // received bounds are the faithful translation, not accepted-only ones.
    let mut omitted = healthy_value();
    omitted["cfg"]["filtering"]["max_prefix"]
        .as_mapping_mut()
        .expect("max_prefix mapping")
        .remove(serde_yaml::Value::String(
            "count_rejected_routes".to_owned(),
        ));
    let rendered = render(&to_yaml(&omitted), &rtr_options()).expect("omitted value renders");
    let keys = client_keys(&rendered, "192.0.2.11");
    assert!(
        keys.iter()
            .any(|key| key.starts_with("max_prefixes_received_ipv4_unicast = ")),
        "{keys:?}"
    );
    assert!(
        !keys
            .iter()
            .any(|key| key.starts_with("max_prefixes_ipv4_unicast = ")),
        "{keys:?}"
    );

    // A general true value is inherited by every client and lands in the
    // receipt under the received key only.
    let mut inherited = healthy_value();
    set_path(
        &mut inherited,
        &["cfg", "filtering", "max_prefix", "count_rejected_routes"],
        serde_yaml::Value::Bool(true),
    );
    let rendered = render(&to_yaml(&inherited), &rtr_options()).expect("inherited true renders");
    for client in rendered.receipt["clients"].as_array().expect("clients") {
        if client["max_prefixes_received_ipv4_unicast"].is_null()
            && client["max_prefixes_received_ipv6_unicast"].is_null()
        {
            continue;
        }
        assert!(client["max_prefixes_ipv4_unicast"].is_null(), "{client}");
        assert!(client["max_prefixes_ipv6_unicast"].is_null(), "{client}");
    }
    assert!(
        rendered.files["config.toml"].contains("max_prefixes_received_ipv6_unicast = "),
        "{}",
        rendered.files["config.toml"]
    );
    assert!(!rendered.files["config.toml"].contains("\nmax_prefixes_ipv"));

    // A client can select the accepted-route model over an inherited true.
    let mut overridden = inherited.clone();
    let mut clients = overridden["clients"].clone();
    set_path(
        &mut clients[0],
        &["cfg", "filtering", "max_prefix", "count_rejected_routes"],
        serde_yaml::Value::Bool(false),
    );
    set_path(&mut overridden, &["clients"], clients);
    let rendered = render(&to_yaml(&overridden), &rtr_options()).expect("override renders");
    let keys = client_keys(&rendered, "192.0.2.11");
    assert!(
        keys.iter().any(|key| key.starts_with("max_prefixes_ipv")),
        "{keys:?}"
    );
    assert!(!keys.iter().any(|key| key.contains("received")), "{keys:?}");
    assert!(
        rendered.files["config.toml"].contains("max_prefixes_received_ipv"),
        "sibling keeps the inherited received model: {}",
        rendered.files["config.toml"]
    );

    // Counting semantics are irrelevant when no shutdown action is active,
    // even if ARouteServer leaves resolved positive limits in the context.
    let mut disabled = healthy_value();
    set_path(
        &mut disabled,
        &["cfg", "filtering", "max_prefix", "action"],
        serde_yaml::Value::Null,
    );
    set_path(
        &mut disabled,
        &["cfg", "filtering", "max_prefix", "count_rejected_routes"],
        serde_yaml::Value::Bool(true),
    );
    let mut clients = disabled["clients"].clone();
    set_path(
        &mut clients[0],
        &["cfg", "filtering", "max_prefix", "action"],
        serde_yaml::Value::Null,
    );
    set_path(&mut disabled, &["clients"], clients);
    let rendered = render(&to_yaml(&disabled), &rtr_options()).expect("disabled max-prefix");
    assert!(client_keys(&rendered, "192.0.2.11").is_empty());

    // A timed restart with only zero/unset family limits is also inactive.
    let mut zero_limits = healthy_value();
    set_path(
        &mut zero_limits,
        &["cfg", "filtering", "max_prefix", "action"],
        serde_yaml::Value::String("restart".into()),
    );
    set_path(
        &mut zero_limits,
        &["cfg", "filtering", "max_prefix", "count_rejected_routes"],
        serde_yaml::Value::Bool(true),
    );
    let mut clients = zero_limits["clients"].clone();
    for client in clients.as_sequence_mut().expect("clients list") {
        set_path(
            client,
            &["cfg", "filtering", "max_prefix", "action"],
            serde_yaml::Value::String("restart".into()),
        );
        set_path(
            client,
            &["cfg", "filtering", "max_prefix", "limit_ipv4"],
            serde_yaml::Value::Number(0.into()),
        );
        set_path(
            client,
            &["cfg", "filtering", "max_prefix", "limit_ipv6"],
            serde_yaml::Value::Number(0.into()),
        );
    }
    set_path(&mut zero_limits, &["clients"], clients);
    let rendered =
        render(&to_yaml(&zero_limits), &rtr_options()).expect("zero limits disable enforcement");
    assert!(!rendered.files["config.toml"].contains("max_prefixes_"));
    assert!(!rendered.files["config.toml"].contains("max_prefix_restart_seconds"));
    assert!(
        rendered.receipt["clients"]
            .as_array()
            .unwrap()
            .iter()
            .all(|client| client["max_prefix_restart_seconds"].is_null()
                && client["max_prefixes_received_ipv4_unicast"].is_null())
    );
}

#[test]
/// M90 fixture proof: the checked-in differential context keeps every member
/// on the accepted-route model; flipping one member to ARouteServer's default
/// moves exactly that member's limits to the received keys with the same
/// values, and the receipt reports them under the emitted key only.
fn m90_member_with_rejected_route_counting_renders_received_limits() {
    let mut value: serde_yaml::Value = serde_yaml::from_str(M90_HAND).expect("M90 context parses");
    let mut clients = value["clients"].clone();
    set_path(
        &mut clients[2],
        &["cfg", "filtering", "max_prefix", "count_rejected_routes"],
        serde_yaml::Value::Bool(true),
    );
    set_path(&mut value, &["clients"], clients);
    let rendered = render(&to_yaml(&value), &Options::default()).expect("M90 variant renders");
    let config = &rendered.files["config.toml"];
    assert_eq!(
        config
            .matches("\nmax_prefixes_ipv4_unicast = 100\n")
            .count(),
        2,
        "{config}"
    );
    assert_eq!(
        config
            .matches("\nmax_prefixes_ipv6_unicast = 12000\n")
            .count(),
        2,
        "{config}"
    );
    assert_eq!(
        config
            .matches("\nmax_prefixes_received_ipv4_unicast = 100\n")
            .count(),
        1,
        "{config}"
    );
    assert_eq!(
        config
            .matches("\nmax_prefixes_received_ipv6_unicast = 12000\n")
            .count(),
        1,
        "{config}"
    );
    let receipt = rendered.receipt["clients"].as_array().expect("clients");
    let flipped = receipt
        .iter()
        .find(|client| client["id"] == "AS64502_1")
        .expect("flipped member in receipt");
    assert_eq!(flipped["max_prefixes_received_ipv4_unicast"], 100);
    assert_eq!(flipped["max_prefixes_received_ipv6_unicast"], 12000);
    assert!(flipped["max_prefixes_ipv4_unicast"].is_null());
    assert!(flipped["max_prefixes_ipv6_unicast"].is_null());
    let untouched = receipt
        .iter()
        .find(|client| client["id"] == "AS64500_1")
        .expect("untouched member in receipt");
    assert_eq!(untouched["max_prefixes_ipv4_unicast"], 100);
    assert!(untouched["max_prefixes_received_ipv4_unicast"].is_null());
}

#[test]
/// Load-bearing proof: refusing `block`/`warning` again, emitting the action
/// without a positive family limit, emitting it for `shutdown`/`restart`, or
/// dropping it from the receipt breaks an assertion below.
fn block_and_warning_actions_render_the_daemon_action_key() {
    for action in ["block", "warning"] {
        let mut value = healthy_value();
        let mut clients = value["clients"].clone();
        set_path(
            &mut clients[0],
            &["cfg", "filtering", "max_prefix", "action"],
            serde_yaml::Value::String(action.into()),
        );
        set_path(&mut value, &["clients"], clients);
        let rendered = render(&to_yaml(&value), &rtr_options())
            .unwrap_or_else(|error| panic!("{action} must render: {error}"));
        let config = &rendered.files["config.toml"];
        let start = config
            .find("address = \"192.0.2.11\"")
            .expect("client block");
        let block = &config[start..];
        let block = block.find("\n[[").map_or(block, |end| &block[..end]);
        assert!(
            block.contains(&format!("max_prefix_action = \"{action}\"")),
            "{action}: {block}"
        );
        assert!(
            block.contains("max_prefixes_ipv4_unicast = "),
            "{action}: {block}"
        );
        assert!(
            !block.contains("max_prefix_restart_seconds"),
            "{action} never emits a restart timer: {block}"
        );
        let receipt = rendered.receipt["clients"].as_array().expect("clients");
        let flipped = receipt
            .iter()
            .find(|client| client["id"] == "AS4242_1")
            .expect("flipped client");
        assert_eq!(flipped["max_prefix_action"], action);
        let sibling = receipt
            .iter()
            .find(|client| client["id"] == "AS197000_1")
            .expect("sibling");
        assert!(sibling["max_prefix_action"].is_null(), "{sibling}");
        assert!(
            !config.matches("max_prefix_action").count().eq(&0),
            "{config}"
        );
    }

    // Without a positive family limit the action is inert, like the timer.
    let mut zero_limits = healthy_value();
    let mut clients = zero_limits["clients"].clone();
    set_path(
        &mut clients[0],
        &["cfg", "filtering", "max_prefix", "action"],
        serde_yaml::Value::String("block".into()),
    );
    set_path(
        &mut clients[0],
        &["cfg", "filtering", "max_prefix", "limit_ipv4"],
        serde_yaml::Value::Number(0.into()),
    );
    set_path(
        &mut clients[0],
        &["cfg", "filtering", "max_prefix", "limit_ipv6"],
        serde_yaml::Value::Number(0.into()),
    );
    set_path(&mut zero_limits, &["clients"], clients);
    let rendered = render(&to_yaml(&zero_limits), &rtr_options()).expect("zero limits render");
    assert!(!rendered.files["config.toml"].contains("max_prefix_action"));
}

#[test]
/// M90 fixture proof: flipping one member of the checked-in differential
/// context to `action: block` emits `max_prefix_action = "block"` for exactly
/// that member alongside its unchanged limits; the others stay on shutdown.
fn m90_member_with_block_action_renders_the_action_key() {
    let mut value: serde_yaml::Value = serde_yaml::from_str(M90_HAND).expect("M90 context parses");
    let mut clients = value["clients"].clone();
    set_path(
        &mut clients[1],
        &["cfg", "filtering", "max_prefix", "action"],
        serde_yaml::Value::String("block".into()),
    );
    set_path(&mut value, &["clients"], clients);
    let rendered = render(&to_yaml(&value), &Options::default()).expect("M90 variant renders");
    let config = &rendered.files["config.toml"];
    assert_eq!(
        config.matches("\nmax_prefix_action = \"block\"\n").count(),
        1,
        "{config}"
    );
    assert_eq!(
        config
            .matches("\nmax_prefixes_ipv4_unicast = 100\n")
            .count(),
        3,
        "{config}"
    );
    let receipt = rendered.receipt["clients"].as_array().expect("clients");
    let flipped = receipt
        .iter()
        .find(|client| client["id"] == "AS64501_1")
        .expect("flipped member");
    assert_eq!(flipped["max_prefix_action"], "block");
    assert_eq!(flipped["max_prefixes_ipv4_unicast"], 100);
    assert!(
        receipt
            .iter()
            .filter(|client| client["id"] != "AS64501_1")
            .all(|client| client["max_prefix_action"].is_null())
    );
}

#[test]
/// Load-bearing: arouteserver 1.23.2 gates its transit-free block on
/// `transit_free.action` (`templates/bird/clients.j2`) and `general.yml`
/// documents the default as none, so a null or absent action with `asns`
/// populated must render no filter, not reject terms the site never enabled.
fn transit_free_without_action_renders_no_filter() {
    let hygiene = &render(&to_yaml(&healthy_value()), &rtr_options())
        .expect("healthy render")
        .files["policy/rs-hygiene.rpol"];
    assert!(hygiene.contains("asn-set rs-transit-free-asns { 174, 3356 }"));
    assert!(hygiene.contains("term reject-transit-free-in-path"));

    for absent in [false, true] {
        let mut value = healthy_value();
        let transit_free = value["cfg"]["filtering"]["transit_free"]
            .as_mapping_mut()
            .expect("fixture transit_free is a mapping");
        if absent {
            transit_free.remove(serde_yaml::Value::String("action".to_owned()));
        } else {
            transit_free.insert("action".into(), serde_yaml::Value::Null);
        }
        let hygiene = &render(&to_yaml(&value), &rtr_options())
            .expect("a disabled transit-free filter is not a refusal")
            .files["policy/rs-hygiene.rpol"];
        assert!(
            !hygiene.contains("rs-transit-free-asns"),
            "absent={absent}: {hygiene}"
        );
        assert!(
            !hygiene.contains("reject-transit-free-in-path"),
            "absent={absent}: {hygiene}"
        );
        assert!(run_rpol_tests(hygiene).unwrap().all_passed());
    }
}

/// The rendered neighbor table for `address`.
fn neighbor(rendered: &rs_config_render::Rendered, address: &str) -> toml::Table {
    let config: toml::Table =
        toml::from_str(&rendered.files["config.toml"]).expect("config.toml parses");
    config["neighbors"]
        .as_array()
        .expect("neighbors array")
        .iter()
        .map(|n| n.as_table().expect("neighbor table").clone())
        .find(|n| n["address"].as_str() == Some(address))
        .unwrap_or_else(|| panic!("no neighbor {address}"))
}

#[test]
/// Load-bearing: dropping the password renders a neighbor without the key,
/// and that member's MD5-signed session never establishes.
fn client_password_renders_as_md5_password() {
    let mut value = healthy_value();
    let password = format!("s3cr\"et\\key{}", "x".repeat(69));
    assert_eq!(password.len(), 80);
    set_client(&mut value, 0, &["password"], password.clone().into());
    set_client(&mut value, 1, &["password"], serde_yaml::Value::Null);
    let rendered = render(&to_yaml(&value), &rtr_options()).expect("render");
    assert_eq!(
        neighbor(&rendered, "192.0.2.11")["md5_password"].as_str(),
        Some(password.as_str())
    );
    assert!(!neighbor(&rendered, "2001:db8:0:1::22").contains_key("md5_password"));
    assert!(
        !rendered.receipt.to_string().contains("s3cr"),
        "the receipt must not carry the key"
    );
    let mut too_long = healthy_value();
    set_client(&mut too_long, 0, &["password"], "x".repeat(81).into());
    let items = refusals(render(&to_yaml(&too_long), &rtr_options()));
    assert!(
        items
            .iter()
            .any(|item| item.starts_with("client AS4242_1: password exceeds 80 bytes")),
        "{items:?}"
    );
}

#[test]
/// Load-bearing: a general or per-client `roles.strict_mode: true` renders
/// `strict_role = true`; the per-client value wins. `roles.enabled: false`
/// is a documented divergence: the route-server Role is still advertised.
fn roles_strict_mode_renders_strict_role() {
    let strict = |rendered: &rs_config_render::Rendered, address: &str| {
        neighbor(rendered, address)
            .get("strict_role")
            .and_then(toml::Value::as_bool)
    };
    let mut general = healthy_value();
    set_path(
        &mut general,
        &["cfg", "filtering", "roles"],
        yaml("{enabled: false, strict_mode: true}"),
    );
    let rendered = render(&to_yaml(&general), &rtr_options()).expect("render");
    assert_eq!(strict(&rendered, "192.0.2.11"), Some(true));
    assert_eq!(strict(&rendered, "2001:db8:0:1::22"), Some(true));
    assert_eq!(
        neighbor(&rendered, "192.0.2.11")["role"].as_str(),
        Some("route_server")
    );

    set_client(
        &mut general,
        1,
        &["cfg", "filtering", "roles"],
        yaml("{enabled: true, local_role: rs, strict_mode: false}"),
    );
    let rendered = render(&to_yaml(&general), &rtr_options()).expect("render");
    assert_eq!(strict(&rendered, "192.0.2.11"), Some(true));
    assert_eq!(strict(&rendered, "2001:db8:0:1::22"), None);

    let mut client = healthy_value();
    set_client(
        &mut client,
        1,
        &["cfg", "filtering", "roles"],
        yaml("{enabled: true, local_role: rs, strict_mode: true}"),
    );
    let rendered = render(&to_yaml(&client), &rtr_options()).expect("render");
    assert_eq!(strict(&rendered, "192.0.2.11"), None);
    assert_eq!(strict(&rendered, "2001:db8:0:1::22"), Some(true));
}

#[test]
/// Load-bearing: IRR enforcement resolves per client. A client that disables
/// prefix enforcement loses its prefix dataset and conjunct while its
/// neighbor keeps both; a client that disables both is refused by name even
/// when the general values enforce.
fn per_client_irr_enforcement_is_rendered_per_client() {
    let mut value = healthy_value();
    set_client(
        &mut value,
        0,
        &["cfg", "filtering", "irrdb", "enforce_prefix_in_as_set"],
        false.into(),
    );
    let rendered = render(&to_yaml(&value), &rtr_options()).expect("render");
    assert!(
        !rendered
            .files
            .contains_key("datasets/client-as4242-1-prefixes.list")
    );
    assert!(
        rendered
            .files
            .contains_key("datasets/client-as4242-1-origins.list")
    );
    assert!(
        rendered
            .files
            .contains_key("datasets/client-as197000-1-prefixes.list")
    );
    assert!(!rendered.files["policy/client-as4242-1.rpol"].contains("client-as4242-1-prefixes"));
    let report = run_rpol_tests(&rendered.files["policy/client-as4242-1.rpol"]).unwrap();
    assert!(report.all_passed(), "{:?}", report.failures);

    // The general values relax while every client keeps enforcing: renders.
    let mut relaxed = healthy_value();
    for key in ["enforce_origin_in_as_set", "enforce_prefix_in_as_set"] {
        set_path(
            &mut relaxed,
            &["cfg", "filtering", "irrdb", key],
            false.into(),
        );
        for n in 0..2 {
            set_client(
                &mut relaxed,
                n,
                &["cfg", "filtering", "irrdb", key],
                true.into(),
            );
        }
    }
    let rendered = render(&to_yaml(&relaxed), &rtr_options()).expect("render");
    assert!(
        rendered
            .files
            .contains_key("datasets/client-as4242-1-prefixes.list")
    );

    set_client(
        &mut value,
        0,
        &["cfg", "filtering", "irrdb", "enforce_origin_in_as_set"],
        false.into(),
    );
    let items = refusals(render(&to_yaml(&value), &rtr_options()));
    assert!(
        items.iter().any(|i| i.starts_with("client AS4242_1:")
            && i.contains("both IRR enforcement knobs may not be disabled")),
        "{items:?}"
    );
}

#[test]
/// Load-bearing: with prefix enforcement off an empty prefix list passes the
/// plausibility floor, but no blackhole request can then be authorized.
fn empty_blackhole_cover_is_warned_about() {
    let mut value = healthy_value();
    set_client(
        &mut value,
        0,
        &["cfg", "filtering", "irrdb", "enforce_prefix_in_as_set"],
        false.into(),
    );
    set_blackhole_policy(&mut value, "policy_ipv4", Some("propagate-unchanged"));
    let warnings = |value: &serde_yaml::Value| {
        let rendered = render(&to_yaml(value), &rtr_options()).expect("render");
        assert_eq!(
            rendered.receipt["warnings"],
            serde_json::json!(rendered.warnings)
        );
        rendered.warnings
    };
    assert!(warnings(&value).is_empty());

    let bundle = value["clients"][0]["cfg"]["filtering"]["irrdb"]["as_set_bundle_ids"][0].clone();
    // An IPv6 prefix does not cover a request on this client's IPv4 session.
    for prefixes in [
        "[]",
        "[{prefix: '2001:db8::', length: 32, exact: false, ge: 32, le: 128}]",
    ] {
        value["irrdb_info"][&bundle]["prefixes"] = yaml(prefixes);
        assert_eq!(
            warnings(&value),
            [
                "client AS4242_1: no registered IPv4 prefix, so every blackhole request from this \
              client will be rejected"
            ]
        );
    }

    set_blackhole_policy(&mut value, "policy_ipv4", None);
    assert!(warnings(&value).is_empty());
}

#[test]
/// Load-bearing: each per-client option the rendered sessions cannot carry is
/// refused by client and key when it changes ARouteServer's behavior, one
/// fixture per key.
fn per_client_overrides_are_refused_by_client_and_key() {
    let cases: &[(&[&str], &str, &str)] = &[
        (
            &["cfg", "filtering", "ipv4_pref_len"],
            "{min: 8, max: 26}",
            "ipv4_pref_len",
        ),
        (
            &["cfg", "filtering", "ipv6_pref_len"],
            "{min: 12, max: 64}",
            "ipv6_pref_len",
        ),
        (
            &["cfg", "filtering", "reject_invalid_as_in_as_path"],
            "false",
            "reject_invalid_as_in_as_path",
        ),
        (
            &["cfg", "filtering", "rpki_bgp_origin_validation"],
            "{enabled: true, reject_invalid: false}",
            "rpki_bgp_origin_validation.reject_invalid",
        ),
        (
            &["cfg", "graceful_shutdown"],
            "{enabled: false}",
            "graceful_shutdown.enabled=false",
        ),
        (&["cfg", "prepend_rs_as"], "true", "prepend_rs_as"),
        (
            &["cfg", "filtering", "roles"],
            "{enabled: true, local_role: peer, strict_mode: false}",
            "roles.local_role `peer`",
        ),
        (
            &["cfg", "custom_options"],
            "{bird: {any: {protocol: {config_lines: ['debug all;']}}}}",
            "custom_options",
        ),
    ];
    for (path, new, key) in cases {
        let mut value = healthy_value();
        set_client(&mut value, 0, path, yaml(new));
        let items = refusals(render(&to_yaml(&value), &rtr_options()));
        assert!(
            items
                .iter()
                .any(|i| i.starts_with("client AS4242_1:") && i.contains(key)),
            "no refusal naming AS4242_1 and {key:?}: {items:?}"
        );
    }

    // The resolved dump repeats every general value on each client; equal
    // values render.
    let mut value = healthy_value();
    for (path, same) in [
        (
            &["cfg", "filtering", "ipv4_pref_len"][..],
            "{min: 8, max: 24}",
        ),
        (
            &["cfg", "filtering", "reject_invalid_as_in_as_path"],
            "true",
        ),
        (
            &["cfg", "filtering", "rpki_bgp_origin_validation"],
            "{enabled: true, reject_invalid: true}",
        ),
        (&["cfg", "graceful_shutdown"], "{enabled: true}"),
        (&["cfg", "prepend_rs_as"], "false"),
        (&["cfg", "passive"], "false"),
        (&["16bit_mapped_asn"], "64512"),
    ] {
        set_client(&mut value, 0, path, yaml(same));
    }
    let rendered = render(&to_yaml(&value), &rtr_options()).expect("equal values render");
    assert!(
        rendered
            .warnings
            .iter()
            .any(|w| w.starts_with("client AS4242_1: passive=false is ignored")),
        "{:?}",
        rendered.warnings
    );

    // A mapped 16-bit ASN refuses only while control communities render on.
    set_control_matrix(&mut value, 65500);
    let items = refusals(render(&to_yaml(&value), &rtr_options()));
    assert!(
        items
            .iter()
            .any(|i| i.starts_with("client AS4242_1:") && i.contains("16bit_mapped_asn 64512")),
        "{items:?}"
    );
}

#[test]
/// Load-bearing: an option the model does not know fails the parse instead of
/// being dropped, at the client `cfg` level, under its `filtering` map, and
/// under each strict map inside it.
fn unknown_client_options_fail_the_parse() {
    for (path, new) in [
        (&["cfg", "filtering", "next_new_option"][..], "true"),
        (&["cfg", "filtering", "irrdb", "next_new_option"], "true"),
        (&["cfg", "next_new_option"], "true"),
        (
            &["cfg", "filtering", "max_prefix"],
            "{limit_ipv4: 5000, action: shutdown, next_new_option: true}",
        ),
        (
            &["cfg", "filtering", "roles"],
            "{enabled: true, strict_mode: true, next_new_option: true}",
        ),
        (
            &["cfg", "filtering", "rpki_bgp_origin_validation"],
            "{enabled: true, reject_invalid: true, next_new_option: true}",
        ),
    ] {
        let mut value = healthy_value();
        set_client(&mut value, 0, path, yaml(new));
        match render(&to_yaml(&value), &rtr_options()) {
            Err(error @ RenderError::Parse(_)) => {
                assert!(error.to_string().contains("next_new_option"), "{error}");
                assert_eq!(error.exit_code(), Exit::InvalidInput);
            }
            Err(other) => panic!("{path:?}: expected a parse error, got {other}"),
            Ok(_) => panic!("{path:?}: unknown key was dropped silently"),
        }
    }
}

#[cfg(unix)]
#[test]
/// Load-bearing: `config.toml` can carry MD5 keys, so arouteserver-mode output
/// lands in a mode-0700 directory as mode-0600 files, and an existing output
/// directory must be private and empty, as in IXP Manager mode.
fn cli_output_is_private() {
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

    let mode = |path: &std::path::Path| {
        std::fs::symlink_metadata(path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777
    };
    let render = |context: &std::path::Path, out: &std::path::Path| {
        Command::new(env!("CARGO_BIN_EXE_rs-config-render"))
            .arg("--context")
            .arg(context)
            .arg("--out-dir")
            .arg(out)
            .arg("--rtr-cache")
            .arg("127.0.0.1:3323")
            .output()
            .unwrap()
    };
    let temp = tempfile::tempdir().unwrap();
    let context = temp.path().join("context.yml");
    let mut value = healthy_value();
    set_client(&mut value, 0, &["password"], "private-key".into());
    std::fs::write(&context, to_yaml(&value)).unwrap();

    let out = temp.path().join("out");
    let output = render(&context, &out);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(
        std::fs::read_to_string(out.join("config.toml"))
            .unwrap()
            .contains("md5_password = \"private-key\"")
    );
    assert_eq!(mode(&out), 0o700);
    for dir in ["policy", "datasets"] {
        assert_eq!(mode(&out.join(dir)), 0o700, "{dir}");
    }
    for file in [
        "config.toml",
        "render-receipt.json",
        "policy/rs-hygiene.rpol",
        "datasets/client-as4242-1-origins.list",
    ] {
        assert_eq!(mode(&out.join(file)), 0o600, "{file}");
    }

    // A non-empty directory (a previous render) and a non-private empty one
    // are refused before anything is written.
    let output = render(&context, &out);
    assert_eq!(output.status.code(), Some(8), "{output:?}");
    let shared = temp.path().join("shared");
    std::fs::create_dir(&shared).unwrap();
    std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o755)).unwrap();
    let output = render(&context, &shared);
    assert_eq!(output.status.code(), Some(8), "{output:?}");
    assert_eq!(std::fs::read_dir(&shared).unwrap().count(), 0);
}

#[cfg(unix)]
#[test]
/// Load-bearing: a directory or file that cannot be written is reported with
/// its path and the OS cause, not as a non-empty output directory.
fn cli_output_write_failure_names_path_and_cause() {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir().unwrap();
    let context = temp.path().join("context.yml");
    std::fs::write(&context, to_yaml(&healthy_value())).unwrap();
    let parent = temp.path().join("read-only");
    std::fs::create_dir(&parent).unwrap();
    std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o500)).unwrap();
    let out = parent.join("out");
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_rs-config-render"))
        .arg("--context")
        .arg(&context)
        .arg("--out-dir")
        .arg(&out)
        .arg("--rtr-cache")
        .arg("127.0.0.1:3323")
        .output()
        .unwrap();
    std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(output.status.code(), Some(8), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(&format!("cannot create {}", out.display())),
        "{stderr}"
    );
    assert!(stderr.contains("Permission denied"), "{stderr}");
    assert!(!stderr.contains("absent or empty"), "{stderr}");
}

/// Real arouteserver 1.27.0 dump of the M90 site, trimmed to one client. The
/// image digest and the trimming are recorded in the file.
const ARS_127: &str = include_str!("fixtures/context-arouteserver-1.27.yml");

/// The 1.27.0 dump with each `(old, new)` applied; `old` must occur once, so a
/// replacement cannot miss or hit both the general and the client value.
fn ars_127(edits: &[(&str, &str)]) -> String {
    edits.iter().fold(ARS_127.to_owned(), |text, (old, new)| {
        assert_eq!(text.matches(old).count(), 1, "{old:?}");
        text.replace(old, new)
    })
}

const BLACKHOLE_V4: (&str, &str) = (
    "    policy_ipv4: null\n",
    "    policy_ipv4: propagate-unchanged\n",
);
const CLIENT_RTBH: (&str, &str) = (
    "        lrg: null\n        peering_db: true\n        std: null\n",
    "        lrg: 64500:666:0\n        peering_db: true\n        std: 64500:666\n",
);

/// The blackhole export statements of the first export policy, one per marker.
fn blackhole_statements(rendered: &rs_config_render::Rendered) -> Vec<toml::Value> {
    let config: toml::Table = toml::from_str(&rendered.files["config.toml"]).unwrap();
    config["policy"]["definitions"]["rs-blackhole-export-1"]["statements"]
        .as_array()
        .unwrap()
        .clone()
}

#[test]
/// Load-bearing: the options arouteserver 1.24-1.27 added are all off or empty
/// by default, so an upgraded site with unchanged input renders what the
/// 1.23.2 dump of the same site does.
fn arouteserver_127_defaults_render_the_same_policy_as_1232() {
    let new = render(ARS_127, &Options::default()).expect("1.27.0 defaults render");
    let old = render(SECTIONED, &Options::default()).expect("1.23.2 dump renders");
    assert!(new.warnings.is_empty(), "{:?}", new.warnings);
    for file in [
        "policy/rs-hygiene.rpol",
        "policy/client-as64500-1.rpol",
        "datasets/client-as64500-1-origins.list",
        "datasets/client-as64500-1-prefixes.list",
    ] {
        assert_eq!(
            strip_fingerprint(&new.files[file]),
            strip_fingerprint(&old.files[file]),
            "{file}"
        );
    }
    assert_eq!(neighbor(&new, "192.0.2.11"), neighbor(&old, "192.0.2.11"));
}

#[test]
fn aspa_shape_keys_are_all_or_none() {
    let mut value = healthy_value();
    set_path(&mut value, &["rpki_aspas"], yaml("[]"));
    match render(&to_yaml(&value), &rtr_options()) {
        Err(RenderError::ShapeMismatch {
            missing,
            unexpected,
            ..
        }) => {
            assert_eq!(missing, ["aspa_supported_by_target"]);
            assert!(unexpected.is_empty(), "{unexpected:?}");
        }
        other => panic!("expected shape mismatch, got {other:?}"),
    }
    set_path(&mut value, &["aspa_supported_by_target"], false.into());
    render(&to_yaml(&value), &rtr_options()).expect("the 1.25+ shape renders");
}

#[test]
/// Load-bearing: the daemon withdraws every AS_SET route, so `allow_as_set:
/// true` is refused at either level and the `false` default needs no term.
fn allow_as_set_is_refused_at_both_levels() {
    let general = ("\n    allow_as_set: false\n", "\n    allow_as_set: true\n");
    let client = (
        "\n      allow_as_set: false\n",
        "\n      allow_as_set: true\n",
    );
    for (edits, scope) in [
        (&[general][..], "filtering.allow_as_set=true"),
        (&[client], "client AS64500_1: allow_as_set=true"),
        // The dump copies a general value to every client: one refusal.
        (&[general, client], "filtering.allow_as_set=true"),
    ] {
        let items = refusals(render(&ars_127(edits), &Options::default()));
        assert_eq!(items.len(), 1, "{items:?}");
        assert!(items[0].starts_with(scope), "{items:?}");
        assert!(items[0].contains("set it to False"), "{items:?}");
    }
}

#[test]
fn aspa_verification_renders_rtr_and_refuses_json_and_per_client_enable() {
    let general = (
        "    rpki_aspa_verification:\n      enabled: false\n",
        "    rpki_aspa_verification:\n      enabled: true\n",
    );
    let client = (
        "      rpki_aspa_verification:\n        enabled: false\n",
        "      rpki_aspa_verification:\n        enabled: true\n",
    );
    let source_rtr = ("    source: json\n", "    source: rtr\n");
    let general_reject = (
        "\n    reject_policy:\n      policy: tag_and_reject\n",
        "\n    reject_policy:\n      policy: reject\n",
    );
    let client_reject = (
        "\n      reject_policy:\n        policy: tag_and_reject\n",
        "\n      reject_policy:\n        policy: reject\n",
    );

    // ARouteServer's default file source is not something the daemon can read.
    let items = refusals(render(
        &ars_127(&[general, general_reject, client_reject]),
        &rtr_options(),
    ));
    assert_eq!(items.len(), 1, "{items:?}");
    assert!(
        items[0].contains("cfg.rpki_aspas.source=json") && items[0].contains("RTR version 2"),
        "{items:?}"
    );

    // Enabled with source rtr renders RTR caches, import rejection, and the
    // export-side deny/strip policy.
    let rendered = render(
        &ars_127(&[general, source_rtr, general_reject, client_reject]),
        &rtr_options(),
    )
    .expect("rtr ASPA renders");
    let config = &rendered.files["config.toml"];
    assert!(
        config.contains("\n[rpki]\nlocal_revalidation = true\n[[rpki.cache_servers]]\naddress = \"127.0.0.1:3323\"\n"),
        "{config}"
    );
    assert!(
        config.contains("\nexport_chain = [\"rs-aspa-export\", \"rs-transparent-export\"]\n"),
        "{config}"
    );
    let client_rpol = &rendered.files["policy/client-as64500-1.rpol"];
    let term_position = |term: &str| {
        client_rpol
            .find(term)
            .unwrap_or_else(|| panic!("missing {term} in client policy:\n{client_rpol}"))
    };
    assert!(
        client_rpol.contains("term reject-aspa-invalid { if route.aspa == invalid { reject } }"),
        "{client_rpol}"
    );
    // IRR rejection terms precede ASPA rejection, which precedes acceptance.
    let origin_term = term_position("term reject-irrdb-origin-as-filtered");
    let prefix_term = term_position("term reject-irrdb-prefix-filtered");
    let aspa_term = term_position("term reject-aspa-invalid");
    let accept_term = term_position("term accept-authorized");
    assert!(
        origin_term < aspa_term && prefix_term < aspa_term && aspa_term < accept_term,
        "{client_rpol}"
    );
    assert!(
        client_rpol.contains("test client-as64500-1-aspa-invalid-is-rejected"),
        "{client_rpol}"
    );
    let hygiene = &rendered.files["policy/rs-hygiene.rpol"];
    assert!(
        hygiene.contains(
            "policy rs-aspa-export {\n\
             \x20   term deny-aspa-invalid { if route.aspa == invalid { reject } }\n}"
        ),
        "{hygiene}"
    );
    for rpol in ["policy/rs-hygiene.rpol", "policy/client-as64500-1.rpol"] {
        let report = run_rpol_tests(&rendered.files[rpol]).unwrap();
        assert!(report.all_passed(), "{rpol}: {:?}", report.failures);
    }

    // A client copying the general enabled value renders without a second refusal.
    render(
        &ars_127(&[general, source_rtr, client, general_reject, client_reject]),
        &rtr_options(),
    )
    .expect("general + client enabled renders");
    // The BIRD template ignores a client's enabled flag; enabling only there is
    // refused instead of being silently dropped.
    let items = refusals(render(&ars_127(&[client, source_rtr]), &rtr_options()));
    assert_eq!(items.len(), 1, "{items:?}");
    assert!(
        items[0].starts_with("client AS64500_1: rpki_aspa_verification is enabled"),
        "{items:?}"
    );
    assert!(items[0].contains("set enabled to False"), "{items:?}");
    // RTR source requires a cache address.
    let items = refusals(render(
        &ars_127(&[general, source_rtr, general_reject, client_reject]),
        &Options::default(),
    ));
    assert_eq!(items.len(), 1, "{items:?}");
    assert!(items[0].contains("--rtr-cache"), "{items:?}");
    // Unknown source is refused while verification is enabled.
    let source_unknown = ("    source: json\n", "    source: http\n");
    let items = refusals(render(
        &ars_127(&[general, source_unknown, general_reject, client_reject]),
        &rtr_options(),
    ));
    assert_eq!(items.len(), 1, "{items:?}");
    assert!(
        items[0].contains("unknown cfg.rpki_aspas.source `http`"),
        "{items:?}"
    );

    // `reject_invalid` does nothing while verification is off, and the source
    // is likewise inert while off.
    let inert = ars_127(&[
        (
            "      rpki_aspa_verification:\n        enabled: false\n        reject_invalid: true\n",
            "      rpki_aspa_verification:\n        enabled: false\n        reject_invalid: false\n",
        ),
        source_rtr,
    ]);
    assert_eq!(
        render(&inert, &Options::default()).unwrap().files,
        render(ARS_127, &Options::default()).unwrap().files
    );
}

#[test]
fn aspa_verification_tags_and_per_client_reject_follow_arouteserver() {
    let general = (
        "    rpki_aspa_verification:\n      enabled: false\n",
        "    rpki_aspa_verification:\n      enabled: true\n",
    );
    let source_rtr = ("    source: json\n", "    source: rtr\n");
    let general_reject = (
        "\n    reject_policy:\n      policy: tag_and_reject\n",
        "\n    reject_policy:\n      policy: reject\n",
    );
    let client_reject = (
        "\n      reject_policy:\n        policy: tag_and_reject\n",
        "\n      reject_policy:\n        policy: reject\n",
    );
    let client_reject_false = (
        "      rpki_aspa_verification:\n        enabled: false\n        reject_invalid: true\n",
        "      rpki_aspa_verification:\n        enabled: false\n        reject_invalid: false\n",
    );
    let rendered = render(
        &ars_127(&[general, source_rtr, client_reject_false]),
        &rtr_options(),
    )
    .expect("per-client reject_invalid: false renders");
    assert!(!rendered.files["config.toml"].contains("local_revalidation"));
    let client = &rendered.files["policy/client-as64500-1.rpol"];
    assert!(
        !client.contains("term reject-aspa-invalid"),
        "per-client reject_invalid: false must keep ASPA-invalid routes:\n{client}"
    );
    assert!(
        rendered.files["config.toml"]
            .contains("\nexport_chain = [\"rs-aspa-export\", \"rs-transparent-export\"]\n"),
        "{}",
        rendered.files["config.toml"]
    );
    let with_test = format!(
        "{client}\n\
         test aspa-invalid-accepted-when-reject-disabled {{\n\
         \x20   dataset client-as64500-1-origins {{ 64496 }}\n\
         \x20   dataset client-as64500-1-prefixes {{ 192.0.2.0/24 }}\n\
         \x20   route {{ prefix 192.0.2.0/24; as-path \"64496\"; aspa invalid }}\n\
         \x20   expect client-as64500-1 == accept\n\
         }}\n"
    );
    let report = run_rpol_tests(&with_test).unwrap();
    assert!(report.all_passed(), "{:?}", report.failures);
    let report = run_rpol_tests(&rendered.files["policy/rs-hygiene.rpol"]).unwrap();
    assert!(report.all_passed(), "{:?}", report.failures);

    let unset = |name: &str| {
        format!(
            "    {name}:\n      ext: null\n      lrg: null\n      peer_as: false\n      std: null\n"
        )
    };
    let set = |name: &str, lrg: &str, std: &str| {
        format!(
            "    {name}:\n      ext: null\n      lrg: {lrg}\n      peer_as: false\n      std: {std}\n"
        )
    };
    let mut text = ars_127(&[general, source_rtr, general_reject, client_reject]);
    for (name, lrg, std) in [
        ("rpki_aspa_verification_valid", "64496:40:1", "64512:41"),
        ("rpki_aspa_verification_unknown", "64496:40:2", "64512:42"),
        ("rpki_aspa_verification_invalid", "64496:40:3", "64512:43"),
    ] {
        assert!(text.contains(&unset(name)), "{name}");
        text = text.replace(&unset(name), &set(name, lrg, std));
    }
    let rendered = render(&text, &rtr_options()).expect("ASPA tags render");
    let client = &rendered.files["policy/client-as64500-1.rpol"];
    for term in [
        "term tag-aspa-valid { if route.aspa == valid { add community 64512:41; add large-community 64496:40:1 } }",
        "term tag-aspa-unknown { if route.aspa == unknown { add community 64512:42; add large-community 64496:40:2 } }",
        "term tag-aspa-invalid { if route.aspa == invalid { add community 64512:43; add large-community 64496:40:3 } }",
    ] {
        assert!(client.contains(term), "{term}\n{client}");
    }
    let hygiene = &rendered.files["policy/rs-hygiene.rpol"];
    for term in [
        "term strip-aspa-valid { remove community 64512:41; remove large-community 64496:40:1 }",
        "term strip-aspa-unknown { remove community 64512:42; remove large-community 64496:40:2 }",
        "term strip-aspa-invalid { remove community 64512:43; remove large-community 64496:40:3 }",
    ] {
        assert!(hygiene.contains(term), "{term}\n{hygiene}");
    }
    let with_tests = format!(
        "{client}\n\
         test aspa-valid-route-tags {{\n\
         \x20   dataset client-as64500-1-origins {{ 64496 }}\n\
         \x20   dataset client-as64500-1-prefixes {{ 192.0.2.0/24 }}\n\
         \x20   route {{ prefix 192.0.2.0/24; as-path \"64496\"; aspa valid }}\n\
         \x20   expect client-as64500-1 == accept with community 64512:41, large-community 64496:40:1\n\
         }}\n\
         test aspa-unknown-route-tags {{\n\
         \x20   dataset client-as64500-1-origins {{ 64496 }}\n\
         \x20   dataset client-as64500-1-prefixes {{ 192.0.2.0/24 }}\n\
         \x20   route {{ prefix 192.0.2.0/24; as-path \"64496\"; aspa unknown }}\n\
         \x20   expect client-as64500-1 == accept with community 64512:42, large-community 64496:40:2\n\
         }}\n"
    );
    let report = run_rpol_tests(&with_tests).unwrap();
    assert!(report.all_passed(), "{:?}", report.failures);
    let report = run_rpol_tests(hygiene).unwrap();
    assert!(report.all_passed(), "{:?}", report.failures);
}

#[test]
fn aspa_tag_and_reject_with_import_rejection_is_refused() {
    let general = (
        "    rpki_aspa_verification:\n      enabled: false\n",
        "    rpki_aspa_verification:\n      enabled: true\n",
    );
    let source_rtr = ("    source: json\n", "    source: rtr\n");
    let general_reject = (
        "\n    reject_policy:\n      policy: tag_and_reject\n",
        "\n    reject_policy:\n      policy: reject\n",
    );
    let client_reject_false = (
        "      rpki_aspa_verification:\n        enabled: false\n        reject_invalid: true\n",
        "      rpki_aspa_verification:\n        enabled: false\n        reject_invalid: false\n",
    );

    // Effective tag_and_reject + enabled ASPA import rejection is refused:
    // reject cause 16 is not translated.
    let items = refusals(render(&ars_127(&[general, source_rtr]), &rtr_options()));
    assert_eq!(items.len(), 1, "{items:?}");
    assert!(
        items[0].starts_with("client AS64500_1: effective reject_policy `tag_and_reject`"),
        "{items:?}"
    );
    assert!(
        items[0].contains("reject cause 16") && items[0].contains("not translated"),
        "{items:?}"
    );

    // Effective tag_and_reject with reject_invalid false has no ASPA import
    // rejection to lose cause 16 on, so it renders.
    render(
        &ars_127(&[general, source_rtr, client_reject_false]),
        &rtr_options(),
    )
    .expect("tag_and_reject with reject_invalid false renders");

    // A per-client tag_and_reject override is effective even when the general
    // reject policy is plain reject.
    let items = refusals(render(
        &ars_127(&[general, source_rtr, general_reject]),
        &rtr_options(),
    ));
    assert_eq!(items.len(), 1, "{items:?}");
    assert!(
        items[0].starts_with("client AS64500_1: effective reject_policy `tag_and_reject`")
            && items[0].contains("reject cause 16"),
        "{items:?}"
    );
}

#[test]
/// Load-bearing: arouteserver scrubs its internal ASPA state communities on
/// receipt even with verification off, and tags every route with the
/// not-performed one. The first is rendered, the second refused.
fn aspa_communities_are_scrubbed_or_refused() {
    let unset = |name: &str| {
        format!(
            "    {name}:\n      ext: null\n      lrg: null\n      peer_as: false\n      std: null\n"
        )
    };
    let set = |name: &str, lrg: &str, std: &str| {
        format!(
            "    {name}:\n      ext: null\n      lrg: {lrg}\n      peer_as: false\n      std: {std}\n"
        )
    };
    let mut text = ARS_127.to_owned();
    for (name, lrg, std) in [
        ("rpki_aspa_verification_valid", "64496:40:1", "64512:41"),
        ("rpki_aspa_verification_unknown", "64496:40:2", "64512:42"),
        ("rpki_aspa_verification_invalid", "64496:40:3", "64512:43"),
    ] {
        assert!(text.contains(&unset(name)), "{name}");
        text = text.replace(&unset(name), &set(name, lrg, std));
    }
    let rendered = render(&text, &Options::default()).expect("state communities render");
    let hygiene = &rendered.files["policy/rs-hygiene.rpol"];
    for term in [
        "term scrub-rpki-aspa-valid { remove community 64512:41; remove large-community 64496:40:1 }",
        "term scrub-rpki-aspa-unknown { remove community 64512:42; remove large-community 64496:40:2 }",
        "term scrub-rpki-aspa-invalid { remove community 64512:43; remove large-community 64496:40:3 }",
    ] {
        assert!(hygiene.contains(term), "{term}\n{hygiene}");
    }
    let report = run_rpol_tests(hygiene).unwrap();
    assert!(report.all_passed(), "{:?}", report.failures);

    let name = "rpki_aspa_verification_not_performed";
    let text = ARS_127.replace(&unset(name), &set(name, "null", "64512:40"));
    let items = refusals(render(&text, &Options::default()));
    assert_eq!(items.len(), 1, "{items:?}");
    assert!(
        items[0].starts_with("communities.rpki_aspa_verification_not_performed is configured"),
        "{items:?}"
    );
}

#[test]
/// Load-bearing: the client's RTBH community is added after the route server's
/// own markers are removed, and `replace` drops BLACKHOLE.
fn client_rtbh_community_is_rendered_on_blackhole_export() {
    let adds = |edits: &[(&str, &str)]| {
        let rendered = render(&ars_127(edits), &Options::default()).expect("renders");
        let statements = blackhole_statements(&rendered);
        assert_eq!(statements.len(), 1, "{statements:?}");
        (
            statements[0]["set_community_add"].clone(),
            statements[0].get("set_community_remove").cloned(),
        )
    };
    let list =
        |text: &str| toml::from_str::<toml::Table>(&format!("v = {text}")).unwrap()["v"].clone();
    let general_replace = (
        "      action: add\n      peering_db",
        "      action: replace\n      peering_db",
    );
    let client_replace = (
        "        action: add\n        lrg: null\n        peering_db: true\n        std: null\n",
        "        action: replace\n        lrg: 64500:666:0\n        peering_db: true\n        std: 64500:666\n",
    );
    assert_eq!(
        adds(&[BLACKHOLE_V4]),
        (list("['BLACKHOLE', 'NO_EXPORT']"), None)
    );
    assert_eq!(
        adds(&[BLACKHOLE_V4, CLIENT_RTBH]),
        (
            list("['BLACKHOLE', 'NO_EXPORT', '64500:666', 'LC:64500:666:0']"),
            None
        )
    );
    assert_eq!(
        adds(&[BLACKHOLE_V4, client_replace]),
        (
            list("['NO_EXPORT', '64500:666', 'LC:64500:666:0']"),
            Some(list("['BLACKHOLE']"))
        )
    );
    // The resolved client action wins over the general one.
    assert_eq!(adds(&[BLACKHOLE_V4, general_replace, CLIENT_RTBH]).1, None);
    // `replace` without a community of the client's own changes nothing.
    assert_eq!(
        adds(&[
            BLACKHOLE_V4,
            (
                "        action: add\n        lrg",
                "        action: replace\n        lrg"
            )
        ]),
        (list("['BLACKHOLE', 'NO_EXPORT']"), None)
    );
    // A client that itself uses BLACKHOLE keeps it under `replace`.
    assert_eq!(
        adds(&[
            BLACKHOLE_V4,
            (
                client_replace.0,
                "        action: replace\n        lrg: null\n        peering_db: true\n        std: 65535:666\n"
            )
        ])
        .1,
        None
    );

    // Not announced to the client, or no active policy: the community is
    // never used, so the render is the one without it.
    let silent = (
        "      announce_to_client: true\n      client_community",
        "      announce_to_client: false\n      client_community",
    );
    for edits in [&[BLACKHOLE_V4, silent][..], &[]] {
        let with: Vec<_> = edits.iter().copied().chain([CLIENT_RTBH]).collect();
        assert_eq!(
            render(&ars_127(&with), &Options::default()).unwrap().files,
            render(&ars_127(edits), &Options::default()).unwrap().files
        );
    }
}

#[test]
/// A hand-authored context without client actions inherits the general one, and
/// only clients with a community of their own leave the shared export policy.
fn client_rtbh_community_inherits_the_general_action_per_client() {
    let mut value = healthy_value();
    set_blackhole_policy(&mut value, "policy_ipv4", Some("propagate-unchanged"));
    set_path(
        &mut value,
        &["cfg", "communities", "blackholing", "std"],
        "65500:666".into(),
    );
    set_path(
        &mut value,
        &["cfg", "blackhole_filtering", "client_community"],
        yaml("{peering_db: true, action: replace}"),
    );
    let mut twin = value["clients"][0].clone();
    twin["id"] = "AS4242_2".into();
    twin["ip"] = "192.0.2.12".into();
    value["clients"].as_sequence_mut().unwrap().push(twin);
    // The client's own community is also the route server's marker.
    set_client(
        &mut value,
        0,
        &["cfg", "blackhole_filtering", "client_community"],
        yaml("{std: '65500:666', lrg: null}"),
    );
    let rendered = render(&to_yaml(&value), &rtr_options()).unwrap();
    let chain = |ip: &str| {
        neighbor(&rendered, ip)["export_policy_chain"]
            .as_array()
            .unwrap()
            .last()
            .unwrap()
            .as_str()
            .unwrap()
            .to_owned()
    };
    assert_ne!(chain("192.0.2.11"), chain("192.0.2.12"));
    let config: toml::Table = toml::from_str(&rendered.files["config.toml"]).unwrap();
    let statements = |ip: &str| {
        config["policy"]["definitions"][&chain(ip)]["statements"][0]
            .as_table()
            .unwrap()
            .clone()
    };
    let tagged = statements("192.0.2.11");
    assert_eq!(tagged["set_community_add"].to_string(), "[\"65500:666\"]");
    assert_eq!(
        tagged["set_community_remove"].to_string(),
        "[\"65500:666\", \"BLACKHOLE\"]"
    );
    let plain = statements("192.0.2.12");
    assert_eq!(plain["set_community_add"].to_string(), "[\"BLACKHOLE\"]");
    assert_eq!(plain["set_community_remove"].to_string(), "[\"65500:666\"]");
}

#[test]
/// Load-bearing: the daemon scrubs its control communities after export
/// policy, so a client community in that range would never be delivered.
fn client_rtbh_community_the_daemon_would_remove_is_refused() {
    let mut base = healthy_value();
    set_blackhole_policy(&mut base, "policy_ipv4", Some("propagate-unchanged"));
    let with = |base: &serde_yaml::Value, community: &str| {
        let mut value = base.clone();
        set_client(
            &mut value,
            0,
            &["cfg", "blackhole_filtering", "client_community"],
            yaml(community),
        );
        render(&to_yaml(&value), &rtr_options())
    };
    for malformed in ["{std: '64500'}", "{std: '65536:1'}", "{lrg: '1:2'}"] {
        let items = refusals(with(&base, malformed));
        assert_eq!(items.len(), 1, "{items:?}");
        assert!(
            items[0].starts_with("client AS4242_1: blackhole_filtering.client_community.")
                && items[0].contains("is malformed"),
            "{items:?}"
        );
    }
    let in_range = [
        "{std: '0:666'}",
        "{std: '65500:666'}",
        "{lrg: '65500:0:666'}",
        "{lrg: '65500:1:666'}",
        "{lrg: '65500:102:0'}",
    ];
    for community in in_range {
        with(&base, community).expect("without control communities nothing is scrubbed");
    }
    // The daemon withholds a route export policy tags NO_ADVERTISE. It
    // delivers the other well-known values when policy adds them.
    let well_known = |base: &serde_yaml::Value| {
        let items = refusals(with(base, "{std: '65535:65282'}"));
        assert_eq!(items.len(), 1, "{items:?}");
        assert!(
            items[0].starts_with("client AS4242_1: blackhole_filtering.client_community.std")
                && items[0].contains("NO_ADVERTISE"),
            "{items:?}"
        );
        for delivered in [
            "{std: '65535:65281'}",
            "{std: '65535:65283'}",
            "{std: '65535:0'}",
        ] {
            with(base, delivered).expect("the daemon delivers it");
        }
    };
    well_known(&base);
    set_control_matrix(&mut base, 65500);
    well_known(&base);
    for community in in_range {
        let items = refusals(with(&base, community));
        assert_eq!(items.len(), 1, "{items:?}");
        assert!(
            items[0].starts_with("client AS4242_1: blackhole_filtering.client_community.")
                && items[0].contains("control communities"),
            "{items:?}"
        );
    }
    for community in [
        "{std: '65535:666'}",
        "{std: '4242:666'}",
        "{lrg: '65500:2:666'}",
        "{lrg: '4242:0:666'}",
    ] {
        with(&base, community).expect("outside the control range");
    }
    // Blackhole routes are not announced to this client, so the value is unused.
    let mut silent = base.clone();
    set_client_announce(&mut silent, 0, false);
    render(&to_yaml(&silent), &rtr_options()).expect("silent client renders");
    let community = &mut silent["clients"][0]["cfg"]["blackhole_filtering"]["client_community"];
    *community = yaml("{std: '0:666'}");
    render(&to_yaml(&silent), &rtr_options()).expect("an unused community is not refused");

    // Upstream has no general value to inherit.
    set_path(
        &mut base,
        &["cfg", "blackhole_filtering", "client_community"],
        yaml("{std: '4242:666'}"),
    );
    let items = refusals(render(&to_yaml(&base), &rtr_options()));
    assert!(
        items
            .iter()
            .any(|i| i.contains("client_community.std and lrg can be set only on a client")),
        "{items:?}"
    );
}

#[test]
/// Known general options with no rendering are refused at any value that
/// changes what arouteserver does.
fn general_options_without_a_rendering_are_refused() {
    let mut value = healthy_value();
    for (path, same) in [
        (
            &["cfg", "rfc1997_wellknown_communities"][..],
            "{policy: pass}",
        ),
        (
            &["cfg", "graceful_shutdown"],
            "{enabled: false, local_pref: 10}",
        ),
        (
            &["cfg", "graceful_shutdown"],
            "{enabled: true, local_pref: 0}",
        ),
        (
            &["cfg", "communities", "next_new_community"],
            "{std: null, lrg: null, ext: null, peer_as: false, type: outbound}",
        ),
    ] {
        set_path(&mut value, path, yaml(same));
        render(&to_yaml(&value), &rtr_options()).expect("no effect, so it renders");
    }
    for (path, new, marker) in [
        (
            &["cfg", "rfc1997_wellknown_communities"][..],
            "{policy: rfc1997}",
            "rfc1997_wellknown_communities.policy `rfc1997`",
        ),
        (
            &["cfg", "graceful_shutdown"],
            "{enabled: true, local_pref: 10}",
            "graceful_shutdown.local_pref=10",
        ),
        (
            &["cfg", "communities", "next_new_community"],
            "{std: '65500:1'}",
            "communities.next_new_community is configured",
        ),
    ] {
        let mut value = value.clone();
        set_path(&mut value, path, yaml(new));
        let items = refusals(render(&to_yaml(&value), &rtr_options()));
        assert_eq!(items.len(), 1, "{items:?}");
        assert!(items[0].starts_with(marker), "{items:?}");
    }
}

#[test]
/// Load-bearing: an option the model does not know fails the parse in every
/// general map and in the client maps the test above does not cover.
fn unknown_general_options_fail_the_parse() {
    let strict = |value: &serde_yaml::Value, at: &str| match render(&to_yaml(value), &rtr_options())
    {
        Err(error @ RenderError::Parse(_)) => {
            assert!(
                error.to_string().contains("`next_new_option`"),
                "{at}: {error}"
            );
            assert_eq!(error.exit_code(), Exit::InvalidInput);
        }
        Err(other) => panic!("{at}: expected a parse error, got {other}"),
        Ok(_) => panic!("{at}: unknown key was dropped silently"),
    };
    let add = |value: &mut serde_yaml::Value| {
        if !value.is_mapping() {
            *value = yaml("{}");
        }
        value
            .as_mapping_mut()
            .unwrap()
            .insert("next_new_option".into(), true.into());
    };
    let mut base = healthy_value();
    set_path(&mut base, &["cfg", "filtering", "roles"], yaml("{}"));
    render(&to_yaml(&base), &rtr_options()).expect("renders without the unknown key");
    for path in [
        &["cfg"][..],
        &["cfg", "graceful_shutdown"],
        &["cfg", "rfc1997_wellknown_communities"],
        &["cfg", "blackhole_filtering"],
        &["cfg", "blackhole_filtering", "client_community"],
        &["cfg", "communities", "blackholing"],
        &["cfg", "custom_communities", "location_ams"],
        &["cfg", "filtering"],
        &["cfg", "filtering", "next_hop"],
        &["cfg", "filtering", "ipv4_pref_len"],
        &["cfg", "filtering", "ipv6_pref_len"],
        &["cfg", "filtering", "transit_free"],
        &["cfg", "filtering", "rpki_bgp_origin_validation"],
        &["cfg", "filtering", "rpki_aspa_verification"],
        &["cfg", "filtering", "max_prefix"],
        &["cfg", "filtering", "reject_policy"],
        &["cfg", "filtering", "roles"],
    ] {
        let mut value = base.clone();
        let mut node = &mut value;
        for key in path {
            node = &mut node[*key];
        }
        add(node);
        strict(&value, &path.join("."));
    }
    let mut value = base.clone();
    add(&mut value["cfg"]["filtering"]["global_black_list_pref"][0]);
    strict(&value, "global_black_list_pref[0]");
    for path in [
        &[][..],
        &["cfg", "graceful_shutdown"],
        &["cfg", "blackhole_filtering"],
        &["cfg", "blackhole_filtering", "client_community"],
        &["cfg", "filtering", "rpki_aspa_verification"],
    ] {
        let mut value = base.clone();
        let mut node = &mut value["clients"][0];
        for key in path {
            node = &mut node[*key];
        }
        add(node);
        strict(&value, &format!("client.{}", path.join(".")));
    }
}

/// Load-bearing: the entries `rbgp neighbor prefix-limits --clients-yml`
/// prints (pinned to this file by its own test), merged into the site's
/// clients, render to exactly the suggested limits and counting stages.
#[test]
fn prefix_limit_suggestions_render_to_exactly_those_limits() {
    const SUGGESTED: &str =
        include_str!("../../../crates/cli/tests/fixtures/prefix-limits-clients.yml");
    let suggested: serde_yaml::Value = serde_yaml::from_str(SUGGESTED).expect("suggestions parse");
    let mut value = healthy_value();
    for entry in suggested["clients"].as_sequence().expect("clients list") {
        let client = value["clients"]
            .as_sequence_mut()
            .expect("clients list")
            .iter_mut()
            .find(|client| client["ip"] == entry["ip"] && client["asn"] == entry["asn"])
            .expect("suggested client is in the site");
        let max_prefix = client["cfg"]["filtering"]["max_prefix"]
            .as_mapping_mut()
            .expect("max_prefix mapping");
        for (key, new) in entry["cfg"]["filtering"]["max_prefix"]
            .as_mapping()
            .expect("suggested max_prefix mapping")
        {
            max_prefix.insert(key.clone(), new.clone());
        }
    }
    let rendered = render(&to_yaml(&value), &rtr_options()).expect("suggestions render");
    let limits: Vec<&str> = rendered.files["config.toml"]
        .lines()
        .filter(|line| line.starts_with("max_prefixes"))
        .collect();
    assert_eq!(
        limits,
        [
            "max_prefixes_received_ipv4_unicast = 800",
            "max_prefixes_ipv6_unicast = 160",
        ]
    );
}

#[test]
fn malformed_context_prefixes_are_refused_before_rendering() {
    let cases = [
        (
            "- prefix: ''\n  length: 8\n",
            None,
            "bogons[0]: prefix \"\" is not an IP address",
        ),
        (
            "- prefix: '10.0.0.0'\n  length: 33\n",
            None,
            "bogons[0]: prefix 10.0.0.0/33 exceeds",
        ),
        (
            "- prefix: '10.0.0.1'\n  length: 8\n",
            None,
            "bogons[0]: prefix 10.0.0.1/8 has host bits set",
        ),
        (
            "- prefix: '10.0.0.0'\n  length: 8\n  ge: 20\n  le: 16\n",
            None,
            "bogons[0]: prefix 10.0.0.0/8: ge 20 exceeds le 16",
        ),
        (
            "",
            Some(
                "as_set_bundle_ids: [AS4242_bundle]\nwhite_list_pref:\n  - prefix: 'not-a-prefix'\n    length: 24\n",
            ),
            "client AS4242_1: white_list_pref[0]: prefix \"not-a-prefix\" is not an IP address",
        ),
        (
            "",
            Some(
                "as_set_bundle_ids: [AS4242_bundle]\nwhite_list_route:\n  - prefix: 'not-a-prefix'\n    length: 24\n",
            ),
            "client AS4242_1: white_list_route[0]: prefix \"not-a-prefix\" is not an IP address",
        ),
    ];
    for (yaml, client_irrdb, marker) in cases {
        let mut value = healthy_value();
        if let Some(irrdb) = client_irrdb {
            set_client(
                &mut value,
                0,
                &["cfg", "filtering", "irrdb"],
                serde_yaml::from_str(irrdb).unwrap(),
            );
        } else {
            set_path(&mut value, &["bogons"], serde_yaml::from_str(yaml).unwrap());
        }
        let items = refusals(render(&to_yaml(&value), &rtr_options()));
        assert!(
            items.iter().any(|item| item.contains(marker)),
            "no refusal containing {marker:?}: {items:?}"
        );
    }
}

#[test]
fn prefix_maxima_and_white_list_windows_render() {
    let mut value = healthy_value();
    set_path(
        &mut value,
        &["cfg", "filtering", "ipv4_pref_len"],
        yaml("{min: 32, max: 32}"),
    );
    set_path(
        &mut value,
        &["cfg", "filtering", "ipv6_pref_len"],
        yaml("{min: 128, max: 128}"),
    );
    set_client(
        &mut value,
        0,
        &["cfg", "filtering", "irrdb", "white_list_route"],
        serde_yaml::from_str(
            "[{prefix: 198.51.100.7, length: 32, ge: 32, le: 32, asn: 64502}, \
             {prefix: '2001:db8::1', length: 128, ge: 128, le: 128}]",
        )
        .unwrap(),
    );
    let rendered = render(&to_yaml(&value), &rtr_options()).expect("valid maxima render");
    let policy = &rendered.files["policy/client-as4242-1.rpol"];
    assert!(
        policy.contains("prefix-set client-as4242-1-white-list-route-1 { 198.51.100.7/32 }"),
        "{policy}"
    );
    assert!(run_rpol_tests(policy).unwrap().all_passed());
}

#[test]
fn a_member_with_the_route_server_asn_is_refused() {
    let mut value = healthy_value();
    let own = value["cfg"]["rs_as"].clone();
    set_client(&mut value, 0, &["asn"], own);
    let items = refusals(render(&to_yaml(&value), &rtr_options()));
    assert!(
        items
            .iter()
            .any(|item| item.contains("is the route server's own")),
        "{items:?}"
    );
}

#[test]
fn member_addresses_the_daemon_rejects_are_refused() {
    for address in ["0.0.0.0", "224.0.0.1", "::", "fe80::1", "::ffff:192.0.2.1"] {
        let mut value = healthy_value();
        set_client(&mut value, 0, &["ip"], address.into());
        let items = refusals(render(&to_yaml(&value), &rtr_options()));
        assert!(
            items
                .iter()
                .any(|item| item.contains("not a usable session address")),
            "{address}: {items:?}"
        );
    }
    let mut value = healthy_value();
    let first = value["clients"][0]["ip"].clone();
    set_client(&mut value, 1, &["ip"], first);
    let items = refusals(render(&to_yaml(&value), &rtr_options()));
    assert!(
        items
            .iter()
            .any(|item| item.contains("is used by another client")),
        "{items:?}"
    );
}

#[test]
fn control_characters_in_member_text_are_escaped_in_config_toml() {
    let mut value = healthy_value();
    let description = "line one\nline \"two\"\t\\ end";
    let password = "p\"\\\t\u{7f}";
    set_client(&mut value, 0, &["description"], description.into());
    set_client(&mut value, 0, &["password"], password.into());
    let rendered = render(&to_yaml(&value), &rtr_options()).expect("render");
    let neighbor = neighbor(&rendered, "192.0.2.11");
    assert_eq!(neighbor["md5_password"].as_str(), Some(password));
    assert_eq!(neighbor["description"].as_str(), Some(description));
}
