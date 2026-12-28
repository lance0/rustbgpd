use super::*;

#[test]
fn effective_chain_appends_gshut_when_honor_enabled_for_ebgp() {
    let cfg = parse(&gshut_toml(true, 65002)).unwrap();
    let neighbor = &cfg.neighbors[0];
    let (import, _export) = cfg.effective_policy_chains_for_neighbor(neighbor).unwrap();
    let chain = import.expect("EBGP + honor enabled must yield an import chain");
    assert!(
        !chain.policies.is_empty(),
        "implicit GShut policy must be present"
    );
    let last = chain.policies.last().expect("chain not empty");
    let stmt = &last.entries[0];
    assert_eq!(
        stmt.match_community,
        vec![rustbgpd_policy::CommunityMatch::Standard {
            value: rustbgpd_wire::COMMUNITY_GRACEFUL_SHUTDOWN,
        }],
        "tail statement must match GRACEFUL_SHUTDOWN"
    );
    assert_eq!(
        stmt.modifications.set_local_pref,
        Some(0),
        "RFC 8326 §4 receiver MUST set local_pref to a low value"
    );
}

#[test]
fn effective_chain_does_not_append_gshut_for_ibgp() {
    // remote_asn == local asn (65001) → iBGP, exempt per RFC 8326 §4.
    let cfg = parse(&gshut_toml(true, 65001)).unwrap();
    let neighbor = &cfg.neighbors[0];
    let (import, _export) = cfg.effective_policy_chains_for_neighbor(neighbor).unwrap();
    assert!(
        import.is_none(),
        "iBGP must not get the implicit GShut rule (LOCAL_PREF preserved within an AS)"
    );
}

#[test]
fn effective_chain_does_not_append_gshut_when_honor_disabled() {
    let cfg = parse(&gshut_toml(false, 65002)).unwrap();
    let neighbor = &cfg.neighbors[0];
    let (import, _export) = cfg.effective_policy_chains_for_neighbor(neighbor).unwrap();
    assert!(
        import.is_none(),
        "honor_graceful_shutdown = false must leave the chain untouched"
    );
}

#[test]
fn effective_chain_gshut_runs_after_operator_chain() {
    // Implicit GShut rule must sit at the END of the chain so its
    // set_local_pref=0 wins over an operator policy that also sets
    // local_pref. PolicyChain::evaluate accumulates with last-writer-
    // wins on scalar fields; running first would let the operator's
    // value silently overwrite the GShut demotion.
    let toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
honor_graceful_shutdown = true

[global.telemetry]
log_format = "json"

[policy.definitions.deny-everything]
default_action = "deny"

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
hold_time = 90
import_policy_chain = ["deny-everything"]
"#;
    let cfg = parse(toml).unwrap();
    let neighbor = &cfg.neighbors[0];
    let (import, _export) = cfg.effective_policy_chains_for_neighbor(neighbor).unwrap();
    let chain = import.expect("EBGP + honor enabled must yield an import chain");
    assert!(
        chain.policies.len() >= 2,
        "chain must contain operator's deny-everything + implicit GShut policy"
    );
    let last = chain.policies.last().expect("chain not empty");
    let stmt = &last.entries[0];
    assert_eq!(
        stmt.match_community,
        vec![rustbgpd_policy::CommunityMatch::Standard {
            value: rustbgpd_wire::COMMUNITY_GRACEFUL_SHUTDOWN,
        }],
        "implicit GShut policy must be at chain tail (last index), AFTER operator policies"
    );
}

#[test]
fn gshut_demotion_wins_over_operator_local_pref() {
    // Headline RFC 8326 §4 invariant: when both an operator policy
    // and the implicit GShut rule set local_pref on the same route,
    // the GShut demotion must win — otherwise an operator who set
    // local_pref = 200 on EBGP imports would silently defeat the
    // RFC 8326 receiver semantics for any GShut-tagged path.
    use rustbgpd_policy::{RouteContext, evaluate_chain};
    use rustbgpd_wire::{AspaValidation, RpkiValidation};
    let toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
honor_graceful_shutdown = true

[global.telemetry]
log_format = "json"

[policy.definitions.bump-local-pref]
default_action = "permit"

  [[policy.definitions.bump-local-pref.statements]]
  prefix = "0.0.0.0/0"
  ge = 0
  action = "permit"
  set_local_pref = 200

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
hold_time = 90
import_policy_chain = ["bump-local-pref"]
"#;
    let cfg = parse(toml).unwrap();
    let neighbor = &cfg.neighbors[0];
    let (import, _export) = cfg.effective_policy_chains_for_neighbor(neighbor).unwrap();
    let chain = import.expect("EBGP + honor enabled must yield an import chain");

    // Build a context for a route carrying GRACEFUL_SHUTDOWN.
    let prefix = rustbgpd_wire::Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(
        std::net::Ipv4Addr::new(10, 0, 0, 0),
        8,
    ));
    let comms = [rustbgpd_wire::COMMUNITY_GRACEFUL_SHUTDOWN];
    let ctx = RouteContext {
        prefix: Some(prefix),
        next_hop: None,
        extended_communities: &[],
        communities: &comms,
        large_communities: &[],
        as_path_str: "",
        as_path: None,
        as_path_len: 0,
        origin_asn: None,
        validation_state: RpkiValidation::NotFound,
        aspa_state: AspaValidation::Unknown,
        peer_address: None,
        peer_asn: None,
        peer_group: None,
        route_type: None,
        family: None,
        evpn_route_type: None,
        local_pref: None,
        med: None,
    };
    let result = evaluate_chain(Some(&chain), &ctx);
    assert_eq!(
        result.action,
        rustbgpd_policy::PolicyAction::Permit,
        "GShut-tagged route must permit through operator + implicit chain"
    );
    assert_eq!(
        result.modifications.set_local_pref,
        Some(0),
        "GShut demotion at chain tail MUST overwrite operator's set_local_pref=200; \
         got {:?}",
        result.modifications.set_local_pref
    );
}

#[test]
fn effective_chain_appends_blackhole_when_honor_enabled_for_ebgp() {
    let cfg = parse(&blackhole_toml(true, 65002)).unwrap();
    let neighbor = &cfg.neighbors[0];
    let (import, _export) = cfg.effective_policy_chains_for_neighbor(neighbor).unwrap();
    let chain = import.expect("EBGP + honor enabled must yield an import chain");
    let last = chain.policies.last().expect("chain not empty");
    let stmt = &last.entries[0];
    assert_eq!(
        stmt.match_community,
        vec![rustbgpd_policy::CommunityMatch::Standard {
            value: rustbgpd_wire::COMMUNITY_BLACKHOLE,
        }],
        "tail statement must match BLACKHOLE"
    );
    assert_eq!(
        stmt.modifications.communities_add,
        vec![
            rustbgpd_wire::COMMUNITY_BLACKHOLE,
            rustbgpd_wire::COMMUNITY_NO_ADVERTISE,
        ],
        "RFC 7999 receiver scoping must preserve BLACKHOLE and add NO_ADVERTISE"
    );
}

#[test]
fn effective_chain_does_not_append_blackhole_for_ibgp() {
    let cfg = parse(&blackhole_toml(true, 65001)).unwrap();
    let neighbor = &cfg.neighbors[0];
    let (import, _export) = cfg.effective_policy_chains_for_neighbor(neighbor).unwrap();
    assert!(
        import.is_none(),
        "iBGP must not get the implicit BLACKHOLE receiver rule"
    );
}

#[test]
fn effective_chain_does_not_append_blackhole_when_honor_disabled() {
    let cfg = parse(&blackhole_toml(false, 65002)).unwrap();
    let neighbor = &cfg.neighbors[0];
    let (import, _export) = cfg.effective_policy_chains_for_neighbor(neighbor).unwrap();
    assert!(
        import.is_none(),
        "honor_blackhole = false must leave the chain untouched"
    );
}

#[test]
fn blackhole_fib_discard_defaults_off() {
    let cfg = parse(&blackhole_toml(false, 65002)).unwrap();
    assert!(!cfg.global.install_blackhole_discard);
    assert!(!cfg.global.allow_blackhole_broad_prefixes);
    assert_eq!(cfg.global.blackhole_discard_max_active, None);
    assert_eq!(cfg.global.blackhole_discard_install_rate_per_minute, None);
    assert_eq!(cfg.global.blackhole_discard_install_burst, None);
}

#[test]
fn blackhole_discard_limits_validate_pair_and_positive_values() {
    for invalid in [
        "blackhole_discard_max_active = 0\n",
        "blackhole_discard_install_rate_per_minute = 1\n",
        "blackhole_discard_install_burst = 1\n",
        "blackhole_discard_install_rate_per_minute = 0\nblackhole_discard_install_burst = 1\n",
        "blackhole_discard_install_rate_per_minute = 1\nblackhole_discard_install_burst = 0\n",
    ] {
        let toml = valid_toml().replace(
            "listen_port = 179\n",
            &format!("listen_port = 179\n{invalid}"),
        );
        assert!(parse(&toml).is_err(), "accepted invalid limits: {invalid}");
    }
    let toml = valid_toml().replace(
        "listen_port = 179\n",
        "listen_port = 179\nblackhole_discard_max_active = 2\nblackhole_discard_install_rate_per_minute = 3\nblackhole_discard_install_burst = 4\n",
    );
    let cfg = parse(&toml).unwrap();
    assert_eq!(cfg.global.blackhole_discard_max_active, Some(2));
    assert_eq!(
        cfg.global.blackhole_discard_install_rate_per_minute,
        Some(3)
    );
    assert_eq!(cfg.global.blackhole_discard_install_burst, Some(4));
}

#[test]
fn blackhole_fib_discard_flags_parse() {
    let toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
honor_blackhole = true
install_blackhole_discard = true
allow_blackhole_broad_prefixes = true

[global.telemetry]
log_format = "json"

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
hold_time = 90
"#;
    let cfg = parse(toml).unwrap();
    assert!(cfg.global.honor_blackhole);
    assert!(cfg.global.install_blackhole_discard);
    assert!(cfg.global.allow_blackhole_broad_prefixes);
}

#[test]
fn blackhole_fib_discard_diff_marks_restart_required() {
    let old = parse(valid_toml()).unwrap();
    let new_toml = valid_toml().replace(
        "listen_port = 179\n",
        "listen_port = 179\ninstall_blackhole_discard = true\nallow_blackhole_broad_prefixes = true\n",
    );
    let new = parse(&new_toml).unwrap();
    let diff = super::diff_config(&old, &new);

    assert!(diff.blackhole_fib_discard_changed);
    assert!(diff.has_restart_required_changes());
}

#[test]
fn blackhole_discard_limit_diff_marks_restart_required() {
    let old = parse(valid_toml()).unwrap();
    let new = parse(&valid_toml().replace(
        "listen_port = 179\n",
        "listen_port = 179\nblackhole_discard_max_active = 10\n",
    ))
    .unwrap();
    let diff = super::diff_config(&old, &new);
    assert!(diff.blackhole_fib_discard_changed);
    assert!(diff.has_restart_required_changes());
    assert!(!diff.global_changed);
}

#[test]
fn discard_limit_change_does_not_hide_live_honor_neighbor_conflict() {
    let old = parse(valid_toml()).unwrap();
    let candidate = valid_toml()
        .replace(
            "listen_port = 179",
            "listen_port = 179\nhonor_blackhole = true\nblackhole_discard_max_active = 10",
        )
        .replace("hold_time = 90", "hold_time = 60");
    let new = parse(&candidate).unwrap();
    let diff = super::diff_config(&old, &new);
    assert!(diff.blackhole_fib_discard_changed);
    assert!(
        matches!(diff.sighup_route, super::SighupReloadRoute::Rejected { .. }),
        "{:?}",
        diff.sighup_route
    );
    assert!(diff.honor_blackhole_changed);
}

#[test]
fn blackhole_honor_change_with_fib_discard_marks_fib_restart_only() {
    let old_toml = valid_toml().replace(
        "listen_port = 179\n",
        "listen_port = 179\nhonor_blackhole = false\ninstall_blackhole_discard = true\n",
    );
    let new_toml = valid_toml().replace(
        "listen_port = 179\n",
        "listen_port = 179\nhonor_blackhole = true\ninstall_blackhole_discard = true\n",
    );
    let old = parse(&old_toml).unwrap();
    let new = parse(&new_toml).unwrap();
    let diff = super::diff_config(&old, &new);

    assert!(!diff.global_changed);
    assert!(!diff.honor_blackhole_changed);
    assert!(diff.blackhole_fib_discard_changed);
    assert!(diff.has_restart_required_changes());
}

#[test]
fn blackhole_tail_readds_marker_and_no_advertise_after_operator_remove() {
    use rustbgpd_policy::{RouteContext, evaluate_chain};
    use rustbgpd_wire::{AspaValidation, RpkiValidation};

    let toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
honor_blackhole = true

[global.telemetry]
log_format = "json"

[policy.definitions.strip-communities]
default_action = "permit"

  [[policy.definitions.strip-communities.statements]]
  prefix = "0.0.0.0/0"
  ge = 0
  action = "permit"
  set_community_remove = ["BLACKHOLE", "NO_ADVERTISE"]

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
hold_time = 90
import_policy_chain = ["strip-communities"]
"#;
    let cfg = parse(toml).unwrap();
    let neighbor = &cfg.neighbors[0];
    let (import, _export) = cfg.effective_policy_chains_for_neighbor(neighbor).unwrap();
    let chain = import.expect("EBGP + honor enabled must yield an import chain");

    let prefix = rustbgpd_wire::Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(
        std::net::Ipv4Addr::new(10, 0, 0, 0),
        8,
    ));
    let comms = [rustbgpd_wire::COMMUNITY_BLACKHOLE];
    let ctx = RouteContext {
        prefix: Some(prefix),
        next_hop: None,
        extended_communities: &[],
        communities: &comms,
        large_communities: &[],
        as_path_str: "",
        as_path: None,
        as_path_len: 0,
        origin_asn: None,
        validation_state: RpkiValidation::NotFound,
        aspa_state: AspaValidation::Unknown,
        peer_address: None,
        peer_asn: None,
        peer_group: None,
        route_type: None,
        family: None,
        evpn_route_type: None,
        local_pref: None,
        med: None,
    };
    let result = evaluate_chain(Some(&chain), &ctx);
    assert_eq!(result.action, rustbgpd_policy::PolicyAction::Permit);
    assert_eq!(
        result.modifications.communities_add,
        vec![
            rustbgpd_wire::COMMUNITY_BLACKHOLE,
            rustbgpd_wire::COMMUNITY_NO_ADVERTISE,
        ],
        "BLACKHOLE chain-tail rule must win after an earlier remove"
    );
    assert!(
        result.modifications.communities_remove.is_empty(),
        "tail add should cancel earlier removes for BLACKHOLE / NO_ADVERTISE"
    );
}

/// Resolve the import chain of an EBGP (`65002`) or iBGP (`65001`) neighbor
/// with `knobs` in `[global]`, the TOML policy `definitions` and `chain`.
fn honor_import_chain(
    knobs: &str,
    definitions: &str,
    chain: &str,
    peer_asn: u32,
) -> rustbgpd_policy::PolicyChain {
    let toml = format!(
        r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
{knobs}

[global.telemetry]
log_format = "json"

{definitions}

[[neighbors]]
address = "10.0.0.2"
remote_asn = {peer_asn}
hold_time = 90
import_policy_chain = [{chain}]
"#
    );
    let cfg = parse(&toml).unwrap();
    let (import, _export) = cfg
        .effective_policy_chains_for_neighbor(&cfg.neighbors[0])
        .unwrap();
    import.expect("an operator import chain is configured")
}

const ADD_BLACKHOLE: &str = r#"
[policy.definitions.add-blackhole]
default_action = "permit"

  [[policy.definitions.add-blackhole.statements]]
  prefix = "192.0.2.1/32"
  action = "permit"
  set_community_add = ["BLACKHOLE"]
"#;

/// Evaluate `chain` on a received `192.0.2.1/32` carrying `received`
/// through the live walk, and check that the dry run and explain agree
/// with it, including on whether the trailing member matched.
fn evaluate_honor_chain(
    chain: &rustbgpd_policy::PolicyChain,
    received: &[u32],
) -> rustbgpd_policy::PolicyResult {
    let ctx = rustbgpd_policy::RouteContext {
        communities: received,
        ..route_server_test_context(
            route_server_test_prefix("192.0.2.1/32"),
            rustbgpd_wire::RpkiValidation::NotFound,
            rustbgpd_wire::AspaValidation::Unknown,
        )
    };
    let live = chain.evaluate(&ctx);
    let compiled = chain.compiled();
    let mut hits = compiled.zero_term_hits();
    assert_eq!(
        compiled.evaluate_recording_hits(&ctx, &mut hits),
        live,
        "dry run matches the live walk"
    );
    let trace = rustbgpd_policy::explain_chain_statements(Some(chain), &ctx);
    assert_eq!(trace.action, live.action, "explain matches the live walk");
    let tail = trace.steps.last().expect("explain walks the chain");
    assert_eq!(
        tail.statement_index.is_some(),
        hits.last().expect("chain has members")[0] > 0,
        "explain and the dry run agree on whether the tail matched"
    );
    live
}

#[test]
fn honor_blackhole_scopes_a_policy_added_blackhole() {
    let chain = honor_import_chain(
        "honor_blackhole = true",
        ADD_BLACKHOLE,
        r#""add-blackhole""#,
        65002,
    );
    assert_eq!(
        chain.compiled().policies.last().map(|tail| tail.source),
        Some(rustbgpd_policy::ir::PolicySource::HonorTail {
            marker: Some(rustbgpd_wire::COMMUNITY_BLACKHOLE),
        }),
        "the tail takes the marker fast path"
    );
    let result = evaluate_honor_chain(&chain, &[]);
    assert_eq!(result.action, rustbgpd_policy::PolicyAction::Permit);
    assert!(
        result
            .modifications
            .communities_add
            .contains(&rustbgpd_wire::COMMUNITY_NO_ADVERTISE),
        "a policy-added BLACKHOLE must stay local: {:?}",
        result.modifications.communities_add
    );
    assert!(
        result
            .modifications
            .communities_add
            .contains(&rustbgpd_wire::COMMUNITY_BLACKHOLE)
    );
}

/// A client's own `NO_ADVERTISE` reaches the other clients of a route server,
/// but a blackhole request stays here even if it arrived with the community.
#[test]
fn honor_blackhole_claims_a_no_advertise_the_client_sent() {
    use rustbgpd_wire::{COMMUNITY_BLACKHOLE, COMMUNITY_NO_ADVERTISE, PathAttribute};
    let received = |communities: &[u32]| {
        rustbgpd_rib::AttrSet::from_route_server_client(vec![PathAttribute::Communities(
            communities.to_vec(),
        )])
    };
    let permit = "[policy.definitions.permit]\ndefault_action = \"permit\"\n";
    for (honor, communities, relayed) in [
        (true, vec![COMMUNITY_NO_ADVERTISE], true),
        (
            true,
            vec![COMMUNITY_BLACKHOLE, COMMUNITY_NO_ADVERTISE],
            false,
        ),
        (
            false,
            vec![COMMUNITY_BLACKHOLE, COMMUNITY_NO_ADVERTISE],
            true,
        ),
    ] {
        let chain = honor_import_chain(
            &format!("honor_blackhole = {honor}"),
            permit,
            r#""permit""#,
            65002,
        );
        let mods = chain
            .evaluate(&rustbgpd_policy::RouteContext {
                communities: &communities,
                ..route_server_test_context(
                    route_server_test_prefix("192.0.2.1/32"),
                    rustbgpd_wire::RpkiValidation::NotFound,
                    rustbgpd_wire::AspaValidation::Unknown,
                )
            })
            .modifications;
        let mut attrs = received(&communities);
        rustbgpd_rib::AttrSet::apply_import_modifications(&mut attrs, &mods);
        assert_eq!(
            attrs.relays_no_advertise(),
            relayed,
            "{honor} {communities:?}"
        );
    }
}

#[test]
fn rpol_done_keeps_both_honor_tails_after_the_caller() {
    let dir = rpol_config_dir(
        "policy mark { term t { add community BLACKHOLE; add community GRACEFUL_SHUTDOWN; done } }
         policy caller { term t { set local-pref 300; apply mark; reject } }",
        r#""caller""#,
    );
    let path = dir.path().join("config.toml");
    let toml = fs::read_to_string(&path).unwrap().replacen(
        "listen_port = 179\n",
        "listen_port = 179\nhonor_blackhole = true\nhonor_graceful_shutdown = true\n",
        1,
    );
    fs::write(&path, toml).unwrap();
    let config = load_dir(&dir).unwrap();
    let (import, _) = config
        .effective_policy_chains_for_neighbor(&config.neighbors[0])
        .unwrap();
    let result = evaluate_honor_chain(&import.unwrap(), &[]);
    assert_eq!(result.modifications.set_local_pref, Some(0));
    assert!(
        result
            .modifications
            .communities_add
            .contains(&rustbgpd_wire::COMMUNITY_NO_ADVERTISE)
    );
}

#[test]
fn honor_blackhole_scopes_an_rpol_added_blackhole() {
    let dir = rpol_config_dir(
        "policy add-blackhole { default-action accept term rtbh { add community BLACKHOLE } }",
        r#""add-blackhole""#,
    );
    let path = dir.path().join("config.toml");
    let toml = fs::read_to_string(&path).unwrap().replacen(
        "listen_port = 179\n",
        "listen_port = 179\nhonor_blackhole = true\n",
        1,
    );
    fs::write(&path, toml).unwrap();
    let config = load_dir(&dir).expect("rpol config loads");
    let (import, _) = config
        .effective_policy_chains_for_neighbor(&config.neighbors[0])
        .unwrap();
    let result = evaluate_honor_chain(&import.expect("configured chain"), &[]);
    assert!(
        result
            .modifications
            .communities_add
            .contains(&rustbgpd_wire::COMMUNITY_NO_ADVERTISE),
        "an rpol-added BLACKHOLE must stay local: {:?}",
        result.modifications.communities_add
    );
}

#[test]
fn honor_graceful_shutdown_demotes_a_policy_added_gshut() {
    let chain = honor_import_chain(
        "honor_graceful_shutdown = true",
        r#"
[policy.definitions.add-gshut]
default_action = "permit"

  [[policy.definitions.add-gshut.statements]]
  prefix = "192.0.2.1/32"
  action = "permit"
  set_local_pref = 300
  set_community_add = ["GRACEFUL_SHUTDOWN"]
"#,
        r#""add-gshut""#,
        65002,
    );
    let result = evaluate_honor_chain(&chain, &[]);
    assert_eq!(result.modifications.set_local_pref, Some(0));
}

#[test]
fn honor_tails_ignore_an_add_a_later_policy_removes() {
    let chain = honor_import_chain(
        "honor_blackhole = true\nhonor_graceful_shutdown = true",
        r#"
[policy.definitions.add-markers]
default_action = "permit"

  [[policy.definitions.add-markers.statements]]
  prefix = "192.0.2.1/32"
  action = "permit"
  set_community_add = ["BLACKHOLE", "GRACEFUL_SHUTDOWN"]

[policy.definitions.remove-markers]
default_action = "permit"

  [[policy.definitions.remove-markers.statements]]
  prefix = "192.0.2.1/32"
  action = "permit"
  set_community_remove = ["BLACKHOLE", "GRACEFUL_SHUTDOWN"]
"#,
        r#""add-markers", "remove-markers""#,
        65002,
    );
    let result = evaluate_honor_chain(&chain, &[]);
    assert!(
        !result
            .modifications
            .communities_add
            .contains(&rustbgpd_wire::COMMUNITY_NO_ADVERTISE),
        "a canceled add must not fire the tail: {:?}",
        result.modifications
    );
    assert_eq!(result.modifications.set_local_pref, None);
}

#[test]
fn policy_added_blackhole_is_untouched_without_an_honor_tail() {
    for (knobs, peer_asn) in [
        ("honor_blackhole = false", 65002),
        ("honor_blackhole = true", 65001),
    ] {
        let chain = honor_import_chain(knobs, ADD_BLACKHOLE, r#""add-blackhole""#, peer_asn);
        let result = evaluate_honor_chain(&chain, &[]);
        assert_eq!(
            result.modifications.communities_add,
            vec![rustbgpd_wire::COMMUNITY_BLACKHOLE],
            "{knobs}, AS{peer_asn}: no tail, the operator's add stands alone"
        );
    }
}

#[test]
fn honor_blackhole_ignores_an_add_a_later_rpol_member_removes() {
    for removal in [
        "remove community BLACKHOLE",
        "remove community in blackhole-requests",
    ] {
        let dir = rpol_config_dir(
            &format!(
                "community-set blackhole-requests {{ BLACKHOLE, 65000:666 }}\n\
                 policy strip-blackhole {{ default-action accept term t {{ {removal} }} }}"
            ),
            r#""add-blackhole", "strip-blackhole""#,
        );
        let path = dir.path().join("config.toml");
        let toml = fs::read_to_string(&path)
            .unwrap()
            .replacen(
                "listen_port = 179\n",
                "listen_port = 179\nhonor_blackhole = true\n",
                1,
            )
            .replacen(
                "[policy.definitions.toml-pass]",
                &format!("{ADD_BLACKHOLE}\n[policy.definitions.toml-pass]"),
                1,
            );
        fs::write(&path, toml).unwrap();
        let config = load_dir(&dir).expect("mixed config loads");
        let (import, _) = config
            .effective_policy_chains_for_neighbor(&config.neighbors[0])
            .unwrap();
        let result = evaluate_honor_chain(&import.expect("configured chain"), &[]);
        assert!(
            !result
                .modifications
                .communities_add
                .contains(&rustbgpd_wire::COMMUNITY_BLACKHOLE)
                && !result
                    .modifications
                    .communities_add
                    .contains(&rustbgpd_wire::COMMUNITY_NO_ADVERTISE),
            "`{removal}` cancels the add, so the tail must not fire: {:?}",
            result.modifications
        );
    }
}
