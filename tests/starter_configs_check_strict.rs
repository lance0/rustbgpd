//! Every shipped starter config passes `rustbgpd --check --strict`.
//!
//! `--check` warns about an eBGP neighbor that resolves no explicit policy,
//! and `--strict` turns that warning into a failing exit code. A starter that
//! trips our own safety warning teaches the operator who runs it first that
//! the warning is noise, which is the one thing that makes the warning
//! worthless. So the starters are held to the strict gate: a first run of a
//! shipped config is clean, or this test is red.
//!
//! Both sides are enumerated rather than listed. Examples come from the
//! `examples/` tree, profiles come from the daemon's own "available:" line,
//! so a starter added later is covered without editing this file — a
//! hand-maintained array here would go stale exactly when it mattered.

use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The repo's public test-only bearer token, substituted for a starter's
/// `token_file` when that path only exists inside a container.
const TOKEN_FIXTURE: &str = "tests/fixtures/grpc-test-only-operator.token";
const TCP_BEGIN: &str = "# use-case-remote-tcp:begin";
const TCP_END: &str = "# use-case-remote-tcp:end";
const TOKEN_PLACEHOLDER: &str = "/etc/rustbgpd/grpc-token";

/// A private copy of the token fixture in `dir`. A checkout leaves the
/// fixture group- or world-readable, which `--check --strict` rightly
/// refuses; a deployed token is mode 0600 and owned by the daemon user,
/// here the test user.
fn private_token_copy(dir: &Path) -> PathBuf {
    use std::os::unix::fs::PermissionsExt as _;
    let token = dir.join("operator.token");
    fs::copy(repo_root().join(TOKEN_FIXTURE), &token).expect("copy token fixture");
    fs::set_permissions(&token, fs::Permissions::from_mode(0o600)).expect("chmod token copy");
    token
}

fn repo_root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

/// Run the daemon binary and return `(exit_code, stdout, stderr)`.
fn run(args: &[&str]) -> (Option<i32>, String, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_rustbgpd"))
        .args(args)
        // Warnings are framed for a terminal; keep assertions on text.
        .env("NO_COLOR", "1")
        .current_dir(repo_root())
        .output()
        .expect("run rustbgpd");
    (
        output.status.code(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

/// The `--init-config` profile names, read off the daemon's own rejection of
/// an unknown profile (`available: ...`). That message is generated
/// from `PROFILE_NAMES`, so adding a profile adds it here too — and the
/// binary is the only place an integration test can see that list, since the
/// `config` module is a lib export only under `bench-internals`.
fn profile_names() -> Vec<String> {
    let (code, _, stderr) = run(&["--init-config", "no-such-profile", "--stdout"]);
    assert_eq!(code, Some(2), "unknown profile must be rejected: {stderr}");
    let listed = stderr
        .split_once("available: ")
        .unwrap_or_else(|| panic!("profile rejection no longer lists the profiles:\n{stderr}"))
        .1;
    listed
        .trim()
        .split(", ")
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Every TOML config under `examples/`. `Cargo.toml` is the only other kind
/// of TOML that lives there (the two runnable adapter crates), so excluding
/// it by name keeps this an enumeration rather than an allowlist.
fn example_configs() -> Vec<PathBuf> {
    let mut configs = Vec::new();
    for entry in fs::read_dir(repo_root().join("examples")).expect("read examples/") {
        let dir = entry.expect("examples/ entry").path();
        if !dir.is_dir() {
            continue;
        }
        for entry in fs::read_dir(&dir).expect("read example dir") {
            let file = entry.expect("example dir entry").path();
            if file.extension().is_some_and(|ext| ext == "toml")
                && file.file_name().is_some_and(|name| name != "Cargo.toml")
            {
                configs.push(file);
            }
        }
    }
    configs.sort();
    configs
}

/// Assert a clean strict check and say which starter failed if not.
fn assert_clean(label: &str, code: Option<i32>, stdout: &str, stderr: &str) {
    assert_eq!(
        code,
        Some(0),
        "{label} does not pass `rustbgpd --check --strict`.\n\
         A shipped starter must pin an explicit RFC 8212 posture and give every \
         eBGP neighbor explicit import and export chains (permit-all is fine when \
         the comment says it is deliberate).\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stdout.contains("config OK"),
        "{label} exited 0 without a clean summary:\n{stdout}"
    );
}

fn assert_once(source: &str, marker: &str) {
    assert_eq!(source.matches(marker).count(), 1, "marker drift: {marker}");
}
fn has_line(source: &str, expected: &str) -> bool {
    source.lines().any(|line| line == expected)
}
fn anchored_toml_fence<'a>(document: &'a str, marker: &str) -> &'a str {
    assert_once(document, marker);
    let tail = document.split_once(marker).expect("unique marker").1;
    let fence = tail
        .strip_prefix("\n\n```toml\n")
        .unwrap_or_else(|| panic!("{marker} no longer directly anchors a TOML fence"));
    fence
        .split_once("\n```")
        .unwrap_or_else(|| panic!("unterminated fence after {marker}"))
        .0
}

fn enable_remote_tcp(source: &str, token_literal: &str) -> String {
    assert_once(source, TCP_BEGIN);
    assert_once(source, TCP_END);
    assert_once(source, TOKEN_PLACEHOLDER);
    let (before, tail) = source.split_once(TCP_BEGIN).expect("TCP begin marker");
    let (recipe, after) = tail.split_once(TCP_END).expect("TCP end marker");
    format!("{before}{}{after}", recipe.replace("\n# ", "\n"))
        .replace(&format!("\"{TOKEN_PLACEHOLDER}\""), token_literal)
}

#[test]
fn every_init_config_profile_passes_check_strict() {
    let profiles = profile_names();
    assert!(!profiles.is_empty(), "enumerated no profiles");

    let dir = tempfile::tempdir().expect("tempdir");
    for profile in &profiles {
        let (code, toml, stderr) = run(&["--init-config", profile, "--stdout"]);
        assert_eq!(code, Some(0), "--init-config {profile} failed:\n{stderr}");
        let path = dir.path().join(format!("{profile}.toml"));
        fs::write(&path, toml).expect("write emitted profile");

        let path = path.to_str().expect("utf-8 temp path");
        let (code, stdout, stderr) = run(&["--check", "--strict", path]);
        assert_clean(&format!("--init-config {profile}"), code, &stdout, &stderr);
    }
}

/// A `[global.telemetry.grpc_tcp] token_file` this host cannot read, if the
/// starter names one. The compose starter's token is bind-mounted at run
/// time, so on a checkout it points at a path that does not exist —
/// `--check` rejects the config before it ever reaches the policy warnings
/// this test is about.
fn unreadable_token_file(source: &str) -> Option<String> {
    let value: toml::Value = toml::from_str(source).ok()?;
    let token = value
        .get("global")?
        .get("telemetry")?
        .get("grpc_tcp")?
        .get("token_file")?
        .as_str()?;
    (!Path::new(token).exists()).then(|| token.to_owned())
}

#[test]
fn every_example_config_passes_check_strict() {
    let configs = example_configs();
    assert!(!configs.is_empty(), "enumerated no example configs");
    let token_dir = tempfile::tempdir().expect("tempdir");
    let host_token = private_token_copy(token_dir.path());

    for config in &configs {
        let source = fs::read_to_string(config).expect("read example config");
        // Staged beside the original, never elsewhere: `[policy] rpol_files`
        // and other resource paths resolve relative to the config's own
        // directory. Held alive until the check has run.
        let staged = unreadable_token_file(&source).map(|token| {
            let mut file = tempfile::Builder::new()
                .suffix(".config-check")
                .tempfile_in(config.parent().expect("config has a parent directory"))
                .expect("stage config beside its relative resources");
            file.write_all(
                source
                    .replace(&token, &host_token.display().to_string())
                    .as_bytes(),
            )
            .expect("write staged config");
            file
        });
        let checked = staged
            .as_ref()
            .map_or(config.as_path(), tempfile::NamedTempFile::path);

        let path = checked.to_str().expect("utf-8 example path");
        let (code, stdout, stderr) = run(&["--check", "--strict", path]);
        assert_clean(&config.display().to_string(), code, &stdout, &stderr);
    }
}

/// The hosting-provider example configures an RPKI cache and its import policy
/// rejects Invalid routes, so `--check --strict` passes without the unused-
/// validation note.
#[test]
fn hosting_provider_example_uses_its_rpki_cache() {
    let source = fs::read_to_string(repo_root().join("examples/hosting-provider/config.toml"))
        .expect("read hosting-provider example");
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("hosting-provider.toml");
    fs::write(&path, source).expect("write hosting-provider config");
    let (code, stdout, stderr) = run(&["--check", "--strict", path.to_str().expect("utf-8 path")]);
    assert_clean("hosting-provider example", code, &stdout, &stderr);
    assert!(
        !stdout.contains("RPKI caches are configured"),
        "the example's import policy uses validation state:\n{stdout}"
    );
}

#[test]
fn mitigation_example_allows_injection_and_mirrors_outbound_updates() {
    let source = fs::read_to_string(repo_root().join("examples/ddos-mitigation/config.toml"))
        .expect("read mitigation example");
    let dir = tempfile::tempdir().expect("tempdir");
    let token = private_token_copy(dir.path());
    let literal = toml::Value::String(token.display().to_string()).to_string();
    let enabled = enable_remote_tcp(&source, &literal);
    let config: toml::Value = toml::from_str(&enabled).expect("enabled TCP example is TOML");
    let tcp = &config["global"]["telemetry"]["grpc_tcp"];
    assert_eq!(tcp["enabled"].as_bool(), Some(true));
    let principal = tcp["principal"].as_str().expect("controller principal");
    assert_eq!(
        config["security"]["grpc"]["roles"][principal].as_str(),
        Some("operator")
    );
    let views = config["bmp"]["collectors"][0]["monitor"]
        .as_array()
        .expect("collector monitor views");
    for view in ["rib_in_pre", "rib_out_post"] {
        assert!(views.iter().any(|v| v.as_str() == Some(view)), "{view}");
    }
    let guard = "unicast-only.rpol";
    fs::copy(
        repo_root().join("examples/ddos-mitigation").join(guard),
        dir.path().join(guard),
    )
    .expect("copy the policy file the example loads");
    let path = dir.path().join("mitigation.toml");
    fs::write(&path, enabled).expect("write enabled example");
    let (code, stdout, stderr) = run(&["--check", "--strict", path.to_str().expect("UTF-8")]);
    assert_clean("mitigation TCP example", code, &stdout, &stderr);
}

#[test]
fn reflector_config_fences_pass_check_strict() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("reflector.toml");
    for (guide, family) in [
        ("docs/explanation/use-cases.md", "evpn"),
        ("docs/reference/configuration.md", "unicast"),
    ] {
        let document = fs::read_to_string(repo_root().join(guide)).expect("read guide");
        let marker = format!("<!-- reflector-config:{family} -->");
        fs::write(&path, anchored_toml_fence(&document, &marker)).expect("write reflector config");
        let (code, stdout, stderr) =
            run(&["--check", "--strict", path.to_str().expect("utf-8 path")]);
        assert_clean(guide, code, &stdout, &stderr);
    }
}

#[test]
fn use_case_config_fences_pass_base_and_authenticated_tcp_check_strict() {
    let document = fs::read_to_string(repo_root().join("docs/explanation/use-cases.md"))
        .expect("read use-case guide");
    assert_eq!(document.matches("<!-- use-case-config:").count(), 3);
    let bearer_header = r#"-H "authorization: Bearer $(< /etc/rustbgpd/grpc-token)""#;
    // Every grpcurl call targets the documented UDS or TCP listener, and the
    // bearer header rides on exactly the TCP calls.
    let mut tcp_calls = 0;
    for call in document.split("grpcurl -plaintext").skip(1) {
        let call = call
            .split_once(" rustbgpd.v1.")
            .expect("grpcurl call names a rustbgpd.v1 method")
            .0;
        let tcp = call.ends_with("localhost:50051");
        assert!(
            tcp || call.ends_with("-unix /var/lib/rustbgpd/grpc.sock"),
            "grpcurl call targets neither documented listener: {call}"
        );
        assert_eq!(
            call.contains(bearer_header),
            tcp,
            "bearer header must appear on exactly the localhost:50051 calls: {call}"
        );
        tcp_calls += usize::from(tcp);
    }
    assert!(tcp_calls > 0, "no authenticated TCP grpcurl example left");
    assert_eq!(document.matches(bearer_header).count(), tcp_calls);
    let cases = [
        ("ddos-mitigation", "mitigation-platform", "operator"),
        ("hosting-provider", "provisioning-system", "operator"),
        ("route-collector", "looking-glass", "observer"),
    ];
    let dir = tempfile::tempdir().expect("tempdir");
    let token = private_token_copy(dir.path());
    let token_literal = toml::Value::String(token.display().to_string()).to_string();
    let mut checks = 0;
    for (name, tcp_principal, tcp_role) in cases {
        let marker = format!("<!-- use-case-config:{name} -->");
        let fence = anchored_toml_fence(&document, &marker);
        assert!(!has_line(fence, "[global.telemetry.grpc_tcp]"));
        if name == "route-collector" {
            assert!(has_line(fence, "principal = \"looking-glass\""));
            assert!(has_line(fence, "looking-glass = \"observer\""));
        } else {
            assert!(!has_line(fence, "[global.telemetry.grpc_uds]"));
            assert!(!has_line(fence, "[security.grpc.roles]"));
        }
        let cfg: toml::Value = toml::from_str(fence).expect("fence is TOML");
        let policy = match name {
            "ddos-mitigation" => Some((
                "reject-edge-routes",
                "distribute-mitigation",
                "deny",
                "permit",
            )),
            "route-collector" => Some(("observe-all", "deny-all", "permit", "deny")),
            _ => None,
        };
        if let Some((import, export, ia, ea)) = policy {
            assert_eq!(cfg["global"]["ebgp_requires_policy"].as_bool(), Some(true));
            for (key, expected) in [("import_chain", import), ("export_chain", export)] {
                let chain = cfg["policy"][key].as_array().expect("policy chain array");
                assert_eq!(chain.len(), 1);
                assert_eq!(chain[0].as_str(), Some(expected));
            }
            assert_eq!(
                cfg["policy"]["definitions"][import]["default_action"].as_str(),
                Some(ia)
            );
            assert_eq!(
                cfg["policy"]["definitions"][export]["default_action"].as_str(),
                Some(ea)
            );
        }
        let tcp_source = enable_remote_tcp(fence, &token_literal);
        assert!(has_line(&tcp_source, "[global.telemetry.grpc_tcp]"));
        assert!(has_line(
            &tcp_source,
            &format!("token_file = {token_literal}")
        ));
        assert!(has_line(
            &tcp_source,
            &format!("principal = \"{tcp_principal}\"")
        ));
        assert!(has_line(
            &tcp_source,
            &format!("{tcp_principal} = \"{tcp_role}\"")
        ));
        for (variant, source) in [("base", fence), ("tcp", tcp_source.as_str())] {
            let path = dir.path().join(format!("{name}-{variant}.toml"));
            fs::write(&path, source).expect("write extracted fence");
            let (code, stdout, stderr) =
                run(&["--check", "--strict", path.to_str().expect("UTF-8")]);
            checks += 1;
            assert_clean(&format!("{name} {variant}"), code, &stdout, &stderr);
        }
    }
    assert_eq!(checks, 6, "receipt must execute exactly six strict checks");
}

#[test]
fn route_server_cookbook_does_not_apply_strict_peer_cross_family() {
    let cookbook = fs::read_to_string(repo_root().join("docs/cookbook/route-server.md"))
        .expect("read cookbook");
    let strict_stanza = cookbook
        .split("[[neighbors]]")
        .find(|stanza| stanza.contains("next_hop_ownership = \"strict_peer\""))
        .expect("cookbook must retain a strict_peer example");
    assert!(
        !(strict_stanza.contains("\"ipv4_unicast\"") && strict_stanza.contains("\"ipv6_unicast\"")),
        "strict_peer compares the wire next hop literally with the session address; \
         the cookbook must use same-AF sessions"
    );
}
