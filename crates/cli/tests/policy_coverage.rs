//! Offline policy coverage thresholds retain distinct evaluated and matched facts.

use std::path::Path;
use std::process::{Command, Output};

const TWO_OF_THREE: &str = "
policy p {
    term a { if route.local-pref >= 500 { reject } }
    term b { if route.med <= 10 { accept } }
    term c { reject }
}
test hits-b { route { med 5 } expect p == accept }
test hits-c { route { med 50 } expect p == reject }
";

fn run(path: &Path, args: &[&str]) -> Output {
    let address = format!("unix://{}/absent.sock", path.parent().unwrap().display());
    Command::new(env!("CARGO_BIN_EXE_rbgp"))
        .args(["--addr", &address, "--no-color", "policy", "check"])
        .arg(path)
        .args(args)
        .output()
        .expect("run offline policy check")
}

#[test]
fn matched_threshold_catches_an_evaluated_but_never_matched_guard() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("policy.rpol");
    std::fs::write(&path, TWO_OF_THREE).unwrap();

    let old = run(&path, &["--coverage-min", "100", "-j"]);
    assert_eq!(old.status.code(), Some(0), "{old:?}");
    let old_json: serde_json::Value = serde_json::from_slice(&old.stdout).unwrap();
    assert_eq!(old_json["coverage"]["terms_total"], 3);
    assert_eq!(old_json["coverage"]["terms_exercised"], 3);
    assert_eq!(old_json["coverage"]["percent"], 100.0);
    assert_eq!(old_json["coverage"]["terms_matched"], 2);
    assert_eq!(
        old_json["coverage"]["matched_percent"].as_f64().unwrap(),
        2.0 / 3.0 * 100.0
    );

    let strict = run(&path, &["--coverage-matched-min", "100", "-j"]);
    assert_eq!(strict.status.code(), Some(3), "{strict:?}");
    let strict_json: serde_json::Value = serde_json::from_slice(&strict.stdout).unwrap();
    // The report describes test and coverage facts, independently of
    // the requested threshold. Its existing `ok` still means tests passed.
    assert_eq!(old_json, strict_json);
    assert!(
        String::from_utf8_lossy(&strict.stderr)
            .contains("matched coverage 66.7% is below --coverage-matched-min 100%")
    );

    for (threshold, expected) in [("0", 0), ("66.6", 0), ("66.7", 3)] {
        let output = run(
            &path,
            &["--coverage-min", "100", "--coverage-matched-min", threshold],
        );
        assert_eq!(output.status.code(), Some(expected), "{output:?}");
        assert!(
            String::from_utf8_lossy(&output.stdout)
                .contains("matched coverage: 2/3 terms matched by tests")
        );
    }

    let plain = run(&path, &["-j"]);
    assert_eq!(plain.status.code(), Some(0), "{plain:?}");
    let plain_json: serde_json::Value = serde_json::from_slice(&plain.stdout).unwrap();
    assert!(plain_json.get("coverage").is_none());

    std::fs::write(
        &path,
        format!("{TWO_OF_THREE}\ntest hits-a {{ route {{ local-pref 500 }} expect p == reject }}"),
    )
    .unwrap();
    let covered = run(&path, &["--coverage-matched-min", "100"]);
    assert_eq!(covered.status.code(), Some(0), "{covered:?}");
    assert!(
        String::from_utf8_lossy(&covered.stdout)
            .contains("matched coverage: 3/3 terms matched by tests")
    );
}

#[test]
fn matched_threshold_preserves_imports_parameters_and_apply_only_denominator() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("main.rpol");
    let library = directory.path().join("library.rpol");
    std::fs::write(
        &library,
        "policy p(n: u32) {
            term hit { if route.med == n { accept } }
            term rest { reject }
        }
        policy outer { term t { if apply(p(10)) { accept } } }
        policy helper { term t { accept } }
        policy caller { term t { if apply(helper) { accept } } }",
    )
    .unwrap();
    std::fs::write(
        &path,
        "import \"library.rpol\"
        test t {
            route { med 10 }
            expect p(10) == accept
            expect p(20) == reject
            expect outer == accept
            expect caller == accept
        }",
    )
    .unwrap();
    let output = run(&path, &["--coverage-matched-min", "100", "-j"]);
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let coverage = &json["coverage"];
    assert_eq!(coverage["terms_total"], 5);
    assert_eq!(coverage["terms_matched"], 4);
    assert_eq!(coverage["matched_percent"], 80.0);
    let policies = coverage["policies"].as_array().unwrap();
    let p = policies.iter().find(|p| p["name"] == "p").unwrap();
    assert_eq!(p["terms"][0]["matched"], 1);
    assert_eq!(p["terms"][1]["matched"], 1);
    assert!(p["file"].as_str().unwrap().ends_with("library.rpol"));
    let helper = policies.iter().find(|p| p["name"] == "helper").unwrap();
    assert_eq!(helper["status"], "apply-only");
    assert_eq!(helper["terms"][0]["matched"], 0);
    let boundary = run(&path, &["--coverage-matched-min", "80"]);
    assert_eq!(boundary.status.code(), Some(0), "{boundary:?}");
}

#[test]
fn coverage_thresholds_keep_error_precedence() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("policy.rpol");
    for (source, expected) in [
        ("policy p { term t { if route.zzz == 1 { accept } } }", 1),
        (
            "policy p { term t { reject } } test t { route { med 0 } expect p == accept }",
            2,
        ),
        ("policy p { term t { reject } }", 3),
        ("policy p {}", 0),
    ] {
        std::fs::write(&path, source).unwrap();
        for thresholds in [
            &["--coverage-min", "100"][..],
            &["--coverage-matched-min", "100"][..],
            &["--coverage-min", "100", "--coverage-matched-min", "100"][..],
        ] {
            let mut args = thresholds.to_vec();
            args.push("-j");
            let output = run(&path, &args);
            assert_eq!(output.status.code(), Some(expected), "{source}: {output:?}");
        }
    }
}

#[test]
fn coverage_thresholds_reject_invalid_percentages_before_loading_file() {
    let directory = tempfile::tempdir().unwrap();
    let valid = directory.path().join("policy.rpol");
    std::fs::write(&valid, TWO_OF_THREE).unwrap();
    let missing = directory.path().join("missing.rpol");
    for flag in ["--coverage-min", "--coverage-matched-min"] {
        for threshold in ["NaN", "-1", "100.1", "inf", "-inf", "1e309", "wrong"] {
            let option = format!("{flag}={threshold}");
            for path in [&valid, &missing] {
                let output = run(path, &[&option, "-j"]);
                assert_eq!(output.status.code(), Some(64), "{option}: {output:?}");
                assert!(output.stdout.is_empty(), "{output:?}");
                assert!(
                    String::from_utf8_lossy(&output.stderr)
                        .contains("coverage percentage must be a number from 0 through 100")
                );
            }
        }
    }
}

#[test]
fn evaluated_threshold_preserves_valid_boundaries_and_number_formats() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("policy.rpol");
    std::fs::write(
        &path,
        "policy p { term all { accept } term dead { reject } }
         test accepts { route { med 0 } expect p == accept }",
    )
    .unwrap();
    for (threshold, expected) in [
        ("0", 0),
        ("-0", 0),
        ("50", 0),
        ("5e1", 0),
        ("50.1", 3),
        ("100", 3),
    ] {
        let option = format!("--coverage-min={threshold}");
        let output = run(&path, &[&option, "-j"]);
        assert_eq!(output.status.code(), Some(expected), "{option}: {output:?}");
        let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(json["coverage"]["terms_total"], 2);
        assert_eq!(json["coverage"]["terms_exercised"], 1);
        assert_eq!(json["coverage"]["percent"], 50.0);
        assert_eq!(json["ok"], true);
    }
}

#[test]
fn else_if_chain_reports_per_branch_coverage_and_flat_if_is_unchanged() {
    let directory = tempfile::tempdir().unwrap();
    let chain_path = directory.path().join("chain.rpol");
    std::fs::write(
        &chain_path,
        "policy p {
            term t {
                if route.med >= 100 { set local-pref 10; accept }
                else if route.med >= 50 { set local-pref 20; accept }
                else { reject }
            }
        }
        test branch1_only {
            route { med 120 }
            expect p == accept
        }
        ",
    )
    .unwrap();

    let text = run(&chain_path, &["--coverage"]);
    assert_eq!(text.status.code(), Some(0), "{text:?}");
    let stdout = String::from_utf8_lossy(&text.stdout);
    assert!(
        stdout.contains("    term t  evaluated 1x, matched 1x\n"),
        "{stdout}"
    );
    assert!(
        stdout.contains("      branch t.1  evaluated 1x, matched 1x\n"),
        "{stdout}"
    );
    assert!(
        stdout.contains("      branch t.2  never evaluated               <- not reached\n"),
        "{stdout}"
    );
    assert!(
        stdout.contains("      branch t    never evaluated               <- not reached\n"),
        "{stdout}"
    );

    let json_out = run(&chain_path, &["--coverage", "-j"]);
    assert_eq!(json_out.status.code(), Some(0), "{json_out:?}");
    let json: serde_json::Value = serde_json::from_slice(&json_out.stdout).unwrap();
    assert_eq!(json["format_version"], "2.0");
    let term = &json["coverage"]["policies"][0]["terms"][0];
    assert_eq!(term["name"], "t");
    assert_eq!(term["evaluated"], 1);
    assert_eq!(term["matched"], 1);
    assert_eq!(
        term["branches"],
        serde_json::json!([
            { "name": "t.1", "evaluated": 1, "matched": 1 },
            { "name": "t.2", "evaluated": 0, "matched": 0 },
            { "name": "t", "evaluated": 0, "matched": 0 }
        ])
    );

    // A flat `if` (no chain) omits `branches` in JSON and emits no branch lines
    // in text output — byte-for-byte unchanged.
    let flat_path = directory.path().join("flat.rpol");
    std::fs::write(
        &flat_path,
        "policy p {
            term t { if route.med >= 100 { accept } }
        }
        test hits {
            route { med 120 }
            expect p == accept
        }
        ",
    )
    .unwrap();
    let flat_text = run(&flat_path, &["--coverage"]);
    assert_eq!(flat_text.status.code(), Some(0), "{flat_text:?}");
    let flat_stdout = String::from_utf8_lossy(&flat_text.stdout);
    let expected_flat_text = format!(
        "{}: 1 passed, 0 failed\n\
         coverage: 1/1 terms exercised by tests\n\
         matched coverage: 1/1 terms matched by tests\n\
         \x20\x20policy p\n\
         \x20\x20\x20\x20term t  evaluated 1x, matched 1x\n",
        flat_path.display()
    );
    assert_eq!(flat_stdout.as_ref(), expected_flat_text);
    let flat_json_out = run(&flat_path, &["--coverage", "-j"]);
    assert_eq!(flat_json_out.status.code(), Some(0), "{flat_json_out:?}");
    let path_json = serde_json::to_string(&flat_path.display().to_string()).unwrap();
    let expected_flat_json_bytes = format!(
        "{{\n\
         \x20\x20\"format\": \"rbgp-policy-check\",\n\
         \x20\x20\"format_version\": \"2.0\",\n\
         \x20\x20\"file\": {path_json},\n\
         \x20\x20\"ok\": true,\n\
         \x20\x20\"findings\": [],\n\
         \x20\x20\"tests_total\": 1,\n\
         \x20\x20\"tests_passed\": 1,\n\
         \x20\x20\"failures\": [],\n\
         \x20\x20\"coverage\": {{\n\
         \x20\x20\x20\x20\"terms_total\": 1,\n\
         \x20\x20\x20\x20\"terms_exercised\": 1,\n\
         \x20\x20\x20\x20\"percent\": 100.0,\n\
         \x20\x20\x20\x20\"terms_matched\": 1,\n\
         \x20\x20\x20\x20\"matched_percent\": 100.0,\n\
         \x20\x20\x20\x20\"policies\": [\n\
         \x20\x20\x20\x20\x20\x20{{\n\
         \x20\x20\x20\x20\x20\x20\x20\x20\"name\": \"p\",\n\
         \x20\x20\x20\x20\x20\x20\x20\x20\"file\": {path_json},\n\
         \x20\x20\x20\x20\x20\x20\x20\x20\"status\": \"tested\",\n\
         \x20\x20\x20\x20\x20\x20\x20\x20\"terms\": [\n\
         \x20\x20\x20\x20\x20\x20\x20\x20\x20\x20{{\n\
         \x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\"name\": \"t\",\n\
         \x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\"evaluated\": 1,\n\
         \x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\x20\"matched\": 1\n\
         \x20\x20\x20\x20\x20\x20\x20\x20\x20\x20}}\n\
         \x20\x20\x20\x20\x20\x20\x20\x20]\n\
         \x20\x20\x20\x20\x20\x20}}\n\
         \x20\x20\x20\x20],\n\
         \x20\x20\x20\x20\"lints\": []\n\
         \x20\x20}}\n\
         }}\n"
    );
    assert_eq!(
        String::from_utf8_lossy(&flat_json_out.stdout).as_ref(),
        expected_flat_json_bytes
    );

    // A chain no test reaches still lists its branches with zero counts.
    let untested_path = directory.path().join("untested-chain.rpol");
    std::fs::write(
        &untested_path,
        "policy chain {
            term t {
                if route.med >= 100 { accept }
                else if route.med >= 50 { accept }
                else { reject }
            }
        }
        policy hit { term t { accept } }
        test one {
            route { prefix 192.0.2.0/24 }
            expect hit == accept
        }
        ",
    )
    .unwrap();
    let untested_json_out = run(&untested_path, &["--coverage", "-j"]);
    assert_eq!(
        untested_json_out.status.code(),
        Some(0),
        "{untested_json_out:?}"
    );
    let untested_json: serde_json::Value =
        serde_json::from_slice(&untested_json_out.stdout).unwrap();
    let chain = untested_json["coverage"]["policies"]
        .as_array()
        .unwrap()
        .iter()
        .find(|policy| policy["name"] == "chain")
        .unwrap();
    assert_eq!(chain["status"], "untested");
    assert_eq!(
        chain["terms"][0]["branches"],
        serde_json::json!([
            { "name": "t.1", "evaluated": 0, "matched": 0 },
            { "name": "t.2", "evaluated": 0, "matched": 0 },
            { "name": "t", "evaluated": 0, "matched": 0 }
        ])
    );

    // An untested parameterized policy must not be compiled with placeholder
    // arguments (which can panic on a valid prepend count or set parameter).
    let parameterized_path = directory.path().join("parameterized.rpol");
    std::fs::write(
        &parameterized_path,
        "policy pad(n: u32) { term t { prepend as 65000 n; accept } }
        policy chain {
            term t {
                if route.med >= 100 { accept }
                else if route.med >= 50 { accept }
                else { reject }
            }
        }
        ",
    )
    .unwrap();
    for args in [
        vec!["--coverage"],
        vec!["--coverage", "-j"],
        vec!["--coverage-min", "0"],
        vec!["--coverage-matched-min", "0"],
    ] {
        let output = run(&parameterized_path, &args);
        assert_eq!(output.status.code(), Some(0), "{args:?}: {output:?}");
    }
    let parameterized_json_out = run(&parameterized_path, &["--coverage", "-j"]);
    let parameterized_json: serde_json::Value =
        serde_json::from_slice(&parameterized_json_out.stdout).unwrap();
    let policies = parameterized_json["coverage"]["policies"]
        .as_array()
        .unwrap();
    let pad = policies
        .iter()
        .find(|policy| policy["name"] == "pad")
        .unwrap();
    assert_eq!(pad["status"], "untested");
    assert!(
        pad["terms"][0].get("branches").is_none(),
        "parameterized policy keeps no branches: {}",
        pad["terms"][0]
    );
    let chain = policies
        .iter()
        .find(|policy| policy["name"] == "chain")
        .unwrap();
    assert_eq!(
        chain["terms"][0]["branches"],
        serde_json::json!([
            { "name": "t.1", "evaluated": 0, "matched": 0 },
            { "name": "t.2", "evaluated": 0, "matched": 0 },
            { "name": "t", "evaluated": 0, "matched": 0 }
        ])
    );
}
