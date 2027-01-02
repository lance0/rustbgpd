use super::*;

#[test]
fn diff_neighbors_detects_added() {
    let old = vec![test_neighbor("10.0.0.1", 65001)];
    let new = vec![
        test_neighbor("10.0.0.1", 65001),
        test_neighbor("10.0.0.2", 65002),
    ];
    let diff = super::diff_neighbors(&old, &new);
    assert_eq!(diff.removed.len(), 0);
    assert_eq!(diff.changed.len(), 0);
    assert_eq!(diff.added.len(), 1);
    assert_eq!(diff.added[0].address, "10.0.0.2");
}

#[test]
fn diff_neighbors_detects_removed() {
    let old = vec![
        test_neighbor("10.0.0.1", 65001),
        test_neighbor("10.0.0.2", 65002),
    ];
    let new = vec![test_neighbor("10.0.0.1", 65001)];
    let diff = super::diff_neighbors(&old, &new);
    assert_eq!(diff.added.len(), 0);
    assert_eq!(diff.changed.len(), 0);
    assert_eq!(diff.removed.len(), 1);
    assert_eq!(
        diff.removed[0],
        PeerKey::new("10.0.0.2".parse::<IpAddr>().unwrap(), None, None)
    );
}

#[test]
fn diff_neighbors_detects_changed() {
    let old = vec![test_neighbor("10.0.0.1", 65001)];
    let new = vec![test_neighbor("10.0.0.1", 65099)];
    let diff = super::diff_neighbors(&old, &new);
    assert_eq!(diff.added.len(), 0);
    assert_eq!(diff.removed.len(), 0);
    assert_eq!(diff.changed.len(), 1);
    assert_eq!(
        diff.changed[0].remote_asn,
        crate::config::RemoteAsn::Asn(65099)
    );
}

#[test]
fn diff_neighbors_follows_file_order() {
    let list = |rows: &[(u8, u32)]| -> Vec<Neighbor> {
        rows.iter()
            .map(|(host, asn)| test_neighbor(&format!("10.0.0.{host}"), *asn))
            .collect()
    };
    let old = list(&[
        (9, 1),
        (3, 1),
        (7, 1),
        (1, 1),
        (8, 1),
        (2, 1),
        (6, 1),
        (4, 1),
    ]);
    // The new file keeps four neighbors in another order, with a new ASN.
    let new = list(&[(5, 1), (2, 2), (8, 2), (0, 1), (3, 2), (7, 2)]);
    let diff = super::diff_neighbors(&old, &new);
    let hosts =
        |rows: &[Neighbor]| -> Vec<String> { rows.iter().map(|n| n.address.clone()).collect() };
    let removed: Vec<_> = diff
        .removed
        .iter()
        .map(|key| key.address.to_string())
        .collect();
    assert_eq!(removed, ["10.0.0.9", "10.0.0.1", "10.0.0.6", "10.0.0.4"]);
    assert_eq!(hosts(&diff.added), ["10.0.0.5", "10.0.0.0"]);
    assert_eq!(
        hosts(&diff.changed),
        ["10.0.0.2", "10.0.0.8", "10.0.0.3", "10.0.0.7"]
    );
}

#[test]
fn diff_neighbors_no_changes() {
    let peers = vec![
        test_neighbor("10.0.0.1", 65001),
        test_neighbor("10.0.0.2", 65002),
    ];
    let diff = super::diff_neighbors(&peers, &peers);
    assert_eq!(diff.added.len(), 0);
    assert_eq!(diff.removed.len(), 0);
    assert_eq!(diff.changed.len(), 0);
}

#[test]
fn load_canonicalizes_static_neighbor_address_spelling() {
    // Uppercase, zero-expanded, and fully-expanded spellings all load as
    // the one canonical form, so raw-string address comparisons against
    // `IpAddr::to_string()` cannot silently miss.
    for spelling in [
        "2001:db8::1",
        "2001:DB8::1",
        "2001:db8:0:0:0:0:0:1",
        "2001:0db8:0000:0000:0000:0000:0000:0001",
    ] {
        let config = loaded_config_with_neighbor_address(spelling);
        assert_eq!(
            config.neighbors[0].address, "2001:db8::1",
            "spelling {spelling} must canonicalize"
        );
    }
}

#[test]
fn reload_with_respelled_ipv6_neighbor_diffs_empty() {
    // A representation-only respelling of the same IPv6 address is the
    // same peer: reload must plan no session teardown (no removed+added
    // pair) and no change.
    let old = loaded_config_with_neighbor_address("2001:db8::1");
    for respelled in [
        "2001:DB8::1",
        "2001:db8:0:0:0:0:0:1",
        "2001:0db8:0000:0000:0000:0000:0000:0001",
    ] {
        let new = loaded_config_with_neighbor_address(respelled);
        let diff = super::diff_neighbors(&old.neighbors, &new.neighbors);
        assert!(
            diff.removed.is_empty(),
            "{respelled}: respelling must not plan a session teardown: {:?}",
            diff.removed
        );
        assert!(
            diff.added.is_empty(),
            "{respelled}: respelling must not plan a session add: {:?}",
            diff.added
        );
        assert!(
            diff.changed.is_empty(),
            "{respelled}: respelling is not a neighbor change"
        );
    }
}

#[test]
fn genuine_ipv6_address_change_still_diffs_removed_and_added() {
    // Canonicalization must not mask a real address change.
    let old = loaded_config_with_neighbor_address("2001:db8::1");
    let new = loaded_config_with_neighbor_address("2001:db8::2");
    let diff = super::diff_neighbors(&old.neighbors, &new.neighbors);
    assert_eq!(diff.removed.len(), 1);
    assert_eq!(
        diff.removed[0],
        PeerKey::new("2001:db8::1".parse::<IpAddr>().unwrap(), None, None)
    );
    assert_eq!(diff.added.len(), 1);
    assert_eq!(diff.added[0].address, "2001:db8::2");
    assert_eq!(diff.changed.len(), 0);
}

#[test]
fn ipv4_neighbor_address_load_is_identity() {
    // `IpAddr` round-trip is the identity for a valid dotted quad; pin it.
    let config = loaded_config_with_neighbor_address("192.0.2.1");
    assert_eq!(config.neighbors[0].address, "192.0.2.1");
}

#[test]
fn diff_neighbors_ignores_tcp_ao_only_changes_because_reload_pins_them() {
    let old = vec![test_neighbor("10.0.0.1", 65001)];
    let mut new_neighbor = test_neighbor("10.0.0.1", 65001);
    new_neighbor.tcp_ao = Some(
        TcpAoConfig {
            key: "secret".into(),
            send_id: 1,
            recv_id: 1,
            algorithm: "hmac(sha256)".into(),
            preferred: true,
            deprecated: false,
        }
        .into(),
    );

    let diff = super::diff_neighbors(&old, &[new_neighbor]);
    assert_eq!(diff.added.len(), 0);
    assert_eq!(diff.removed.len(), 0);
    assert_eq!(diff.changed.len(), 0);
}

#[test]
fn diff_neighbors_detects_prefix_orf_receive_only_change() {
    // ORF is negotiated in OPEN like add_path / families / role, so it is live
    // config (effective on the next session via the ReconcilePeers delete/re-add
    // path), NOT a startup-pinned resource like tcp_ao / tcp_mss. A bare
    // prefix_orf_receive toggle must therefore surface as a changed neighbor,
    // not a silent no-op (the inverse of the tcp_ao case above).
    let old = vec![test_neighbor("10.0.0.1", 65001)];
    let mut new_neighbor = test_neighbor("10.0.0.1", 65001);
    new_neighbor.prefix_orf_receive = Some(true);

    let diff = super::diff_neighbors(&old, &[new_neighbor]);
    assert_eq!(diff.added.len(), 0);
    assert_eq!(diff.removed.len(), 0);
    assert_eq!(diff.changed.len(), 1);

    let changes = super::describe_neighbor_changes(&old[0], &diff.changed[0]);
    assert!(
        changes
            .iter()
            .any(|c| c.render().contains("prefix_orf_receive")),
        "describe_neighbor_changes must name prefix_orf_receive, got {changes:?}"
    );
}

#[test]
fn lowering_add_path_receive_max_rebuilds_for_open_renegotiation() {
    let mut old_neighbor = test_neighbor("10.0.0.1", 65001);
    old_neighbor.add_path = Some(AddPathConfig {
        receive: true,
        send: false,
        send_max: None,
        receive_max: Some(4),
    });
    let mut new_neighbor = old_neighbor.clone();
    new_neighbor.add_path.as_mut().unwrap().receive_max = Some(2);
    let diff = super::diff_neighbors(&[old_neighbor.clone()], &[new_neighbor.clone()]);
    assert_eq!(diff.changed.len(), 1);
    let changes = super::describe_neighbor_changes(&old_neighbor, &new_neighbor);
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].field, "add_path");
    assert_eq!(
        changes[0].impact,
        Some(super::ConfigFieldImpact::SessionReset)
    );
}

#[test]
fn diff_neighbors_detects_disable_ipv4_unicast_only_change() {
    // disable_ipv4_unicast is an OPEN-time property like prefix_orf_receive:
    // live config, effective on the next session via ReconcilePeers. A bare
    // toggle must surface as a changed neighbor, not a silent no-op.
    let old = vec![test_neighbor("10.0.0.1", 65001)];
    let mut new_neighbor = test_neighbor("10.0.0.1", 65001);
    new_neighbor.disable_ipv4_unicast = Some(true);

    let diff = super::diff_neighbors(&old, &[new_neighbor]);
    assert_eq!(diff.added.len(), 0);
    assert_eq!(diff.removed.len(), 0);
    assert_eq!(diff.changed.len(), 1);

    let changes = super::describe_neighbor_changes(&old[0], &diff.changed[0]);
    assert!(
        changes
            .iter()
            .any(|c| c.render().contains("disable_ipv4_unicast")),
        "describe_neighbor_changes must name disable_ipv4_unicast, got {changes:?}"
    );
}

#[test]
fn link_local_next_hop_toggle_resets_session_for_open_renegotiation() {
    // Capability 77 is advertised in OPEN, so a toggle must rebuild the session.
    let old = test_neighbor("10.0.0.1", 65001);
    let mut new = old.clone();
    new.link_local_next_hop = Some(true);
    let diff = super::diff_neighbors(std::slice::from_ref(&old), std::slice::from_ref(&new));
    assert_eq!(diff.changed.len(), 1);
    let changes = super::describe_neighbor_changes(&old, &new);
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].field, "link_local_next_hop");
    assert_eq!(
        changes[0].impact,
        Some(super::ConfigFieldImpact::SessionReset)
    );

    let old_group = PeerGroupConfig::default();
    let new_group = PeerGroupConfig {
        link_local_next_hop: Some(true),
        ..PeerGroupConfig::default()
    };
    let changes = super::describe_peer_group_changes(&old_group, &new_group);
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].field, "link_local_next_hop");
}

#[test]
fn diff_config_flags_tcp_ao_changes_as_restart_required() {
    let mut old = parse(valid_toml()).unwrap();
    old.neighbors[0].tcp_ao = Some(
        TcpAoConfig {
            key: "old-secret".into(),
            send_id: 1,
            recv_id: 1,
            algorithm: "hmac(sha256)".into(),
            preferred: false,
            deprecated: false,
        }
        .into(),
    );
    let mut new = old.clone();
    new.neighbors[0].tcp_ao = Some(
        TcpAoConfig {
            key: "new-secret".into(),
            send_id: 1,
            recv_id: 1,
            algorithm: "hmac(sha256)".into(),
            preferred: false,
            deprecated: false,
        }
        .into(),
    );

    let diff = super::diff_config(&old, &new);
    assert!(diff.neighbor_tcp_ao_changed);
    assert!(diff.has_restart_required_changes());
    assert!(!diff.has_reload_applied_changes());

    let json = super::config_diff_json_value(&diff);
    assert_eq!(json["restart_required"]["neighbor_tcp_ao_changed"], true);

    let text = super::format_config_diff_with_style(&diff, &super::ConfigDiffTextStyle::default());
    assert!(text.contains("[[neighbors]].tcp_ao changed"));
    assert!(!text.contains("old-secret"));
    assert!(!text.contains("new-secret"));
}

/// ADR-0073 reversal: import explainability is opt-in. A config that
/// never mentions `[policy.explain]` must resolve to a disabled cache,
/// and an explicit `enabled = true` must behave exactly as before.
///
/// Pinned on the schema/serde default specifically — this is the path a
/// config file takes, and it is distinct from `TransportConfig::new`
/// (pinned in `crates/transport/src/config.rs`), which embedders reach
/// without ever loading a config file. Either default flipping back on
/// its own leaves the other construction path uncovered, so each gets
/// its own test.
#[test]
fn omitted_policy_explain_block_resolves_to_disabled() {
    let config = parse(valid_toml()).unwrap();
    assert!(
        !config.policy.explain.enabled,
        "an omitted [policy.explain] block must leave import explain off"
    );
    assert!(
        !config
            .resolve_neighbor(&config.neighbors[0])
            .unwrap()
            .transport_config
            .explain_enabled,
        "the disabled schema default must reach the per-session transport config"
    );

    // Opting in explicitly is unchanged: the cache is populated and
    // `cache_size` still defaults to the same 4096 entries per session.
    let opted_in = parse(&format!(
        "{}\n[policy.explain]\nenabled = true\n",
        valid_toml()
    ))
    .unwrap();
    assert!(opted_in.policy.explain.enabled);
    assert_eq!(opted_in.policy.explain.cache_size, 4096);
    let resolved = opted_in
        .resolve_neighbor(&opted_in.neighbors[0])
        .unwrap()
        .transport_config;
    assert!(
        resolved.explain_enabled,
        "explicit enabled = true must still enable the cache"
    );
    assert_eq!(resolved.explain_cache_size, 4096);
}

#[test]
fn resolve_neighbor_threads_policy_explain_settings() {
    // ADR-0073: the resolved-neighbor transport path (used by
    // snapshot-sync gRPC peer adds via PeerManager) must thread the
    // [policy.explain] knobs, not leave them at TransportConfig::new
    // defaults.
    let mut config = parse(valid_toml()).unwrap();
    config.policy.explain.enabled = false;
    config.policy.explain.cache_size = 256;
    let resolved = config.resolve_neighbor(&config.neighbors[0]).unwrap();
    assert!(
        !resolved.transport_config.explain_enabled,
        "enabled must propagate through resolve_neighbor"
    );
    assert_eq!(resolved.transport_config.explain_cache_size, 256);
}

#[test]
fn resolve_neighbor_threads_reject_retention_settings() {
    // LAN-472: the resolved-neighbor transport path must thread the
    // [policy.reject_retention] knobs, mirroring the [policy.explain]
    // threading above.
    let mut config = parse(valid_toml()).unwrap();
    config.policy.reject_retention.enabled = false;
    config.policy.reject_retention.capacity = 64;
    let resolved = config.resolve_neighbor(&config.neighbors[0]).unwrap();
    assert!(
        !resolved.transport_config.reject_retention_enabled,
        "enabled must propagate through resolve_neighbor"
    );
    assert_eq!(resolved.transport_config.reject_retention_capacity, 64);
}

#[test]
fn policy_cache_caps_are_validated_even_when_disabled() {
    let mut config = parse(valid_toml()).unwrap();
    config.policy.explain.enabled = false;
    config.policy.reject_retention.enabled = false;
    for field in [
        "[policy.explain] cache_size",
        "[policy.reject_retention] capacity",
    ] {
        for value in [0, 2_097_152] {
            if field.contains("explain") {
                config.policy.explain.cache_size = value;
            } else {
                config.policy.reject_retention.capacity = value;
            }
            config.validate().unwrap();
        }
        if field.contains("explain") {
            config.policy.explain.cache_size = 2_097_153;
        } else {
            config.policy.reject_retention.capacity = 2_097_153;
        }
        let error = config.validate().unwrap_err().to_string();
        assert!(error.contains(field), "{error}");
        assert!(error.contains("maximum 2097152"), "{error}");
        if field.contains("explain") {
            config.policy.explain.cache_size = 4096;
        } else {
            config.policy.reject_retention.capacity = 1024;
        }
    }
}

#[test]
fn diff_config_applies_reject_retention_at_the_next_session() {
    // A [policy.reject_retention] edit needs no daemon restart and must be
    // visible in `--diff` (JSON + text), matching the [policy.explain]
    // contract.
    let old = parse(valid_toml()).unwrap();
    let mut new = old.clone();
    new.policy.reject_retention.enabled = false;
    new.policy.reject_retention.capacity = 128;

    let diff = super::diff_config(&old, &new);
    assert!(diff.policy_reject_retention_changed);
    assert!(!diff.has_restart_required_changes());
    assert!(diff.has_reload_applied_changes());

    let json = super::config_diff_json_value(&diff);
    assert_eq!(
        json["reload_applied"]["policy_reject_retention_changed"],
        true
    );

    let text = super::format_config_diff_with_style(&diff, &super::ConfigDiffTextStyle::default());
    assert!(
        text.contains("~ [policy.reject_retention] applies at each neighbor's next session"),
        "{text}"
    );
    assert!(!text.contains("restart"), "{text}");
}

#[test]
fn diff_config_applies_policy_explain_at_the_next_session() {
    // ADR-0073: a [policy.explain] edit applies per peer without a daemon
    // restart and must be visible in `--diff` (JSON + text).
    let old = parse(valid_toml()).unwrap();
    let mut new = old.clone();
    new.policy.explain.enabled = false;
    new.policy.explain.cache_size = 512;

    let diff = super::diff_config(&old, &new);
    assert!(diff.policy_explain_changed);
    assert!(!diff.has_restart_required_changes());
    assert!(diff.has_reload_applied_changes());

    let json = super::config_diff_json_value(&diff);
    assert_eq!(json["reload_applied"]["policy_explain_changed"], true);

    let text = super::format_config_diff_with_style(&diff, &super::ConfigDiffTextStyle::default());
    assert!(
        text.contains("~ [policy.explain] applies at each neighbor's next session"),
        "{text}"
    );
    assert!(!text.contains("restart"), "{text}");
}

#[test]
fn diff_config_no_policy_explain_change_is_clean() {
    let old = parse(valid_toml()).unwrap();
    let new = old.clone();
    let diff = super::diff_config(&old, &new);
    assert!(!diff.policy_explain_changed);
    assert!(!diff.has_actionable_changes());
}

#[test]
fn tcp_mss_add_change_remove_and_inheritance_are_restart_pinned() {
    let base = parse(valid_toml()).unwrap();

    let mut neighbor_added = base.clone();
    let mut added = test_neighbor("10.0.0.3", 65003);
    added.tcp_mss = Some(1200);
    neighbor_added.neighbors.push(added);

    let mut neighbor_changed = base.clone();
    neighbor_changed.neighbors[0].tcp_mss = Some(1200);

    let mut neighbor_present = base.clone();
    neighbor_present.neighbors[0].tcp_mss = Some(1200);
    let mut neighbor_removed = neighbor_present.clone();
    neighbor_removed.neighbors.clear();

    let mut group_added = base.clone();
    group_added.peer_groups.insert(
        "tunnel".to_string(),
        PeerGroupConfig {
            tcp_mss: Some(1360),
            ..Default::default()
        },
    );

    let mut group_present = base.clone();
    group_present.peer_groups.insert(
        "tunnel".to_string(),
        PeerGroupConfig {
            tcp_mss: Some(1360),
            ..Default::default()
        },
    );
    let mut group_changed = group_present.clone();
    group_changed.peer_groups.get_mut("tunnel").unwrap().tcp_mss = Some(1200);
    let mut group_removed = group_present.clone();
    group_removed.peer_groups.remove("tunnel");

    let mut inherited_before = base.clone();
    inherited_before.neighbors[0].peer_group = Some("tunnel".to_string());
    inherited_before
        .peer_groups
        .insert("tunnel".to_string(), PeerGroupConfig::default());
    let mut inherited_after = inherited_before.clone();
    inherited_after
        .peer_groups
        .get_mut("tunnel")
        .unwrap()
        .tcp_mss = Some(1360);

    for (label, old, new) in [
        ("neighbor add", &base, &neighbor_added),
        ("neighbor change", &base, &neighbor_changed),
        ("neighbor remove", &neighbor_present, &neighbor_removed),
        ("group add", &base, &group_added),
        ("group change", &group_present, &group_changed),
        ("group remove", &group_present, &group_removed),
        ("inherited change", &inherited_before, &inherited_after),
    ] {
        let diff = super::diff_config(old, new);
        assert!(diff.tcp_mss_changed, "{label}");
        assert!(diff.has_restart_required_changes(), "{label}");
        assert_eq!(
            super::config_diff_json_value(&diff)["restart_required"]["tcp_mss_changed"],
            true,
            "{label}"
        );
        assert!(
            super::format_config_diff_with_style(&diff, &super::ConfigDiffTextStyle::default())
                .contains("[[neighbors]] / [peer_groups.*].tcp_mss"),
            "{label}"
        );
        assert_eq!(
            super::classify_config_transaction_v1(&diff).restart_required_sections,
            vec!["[[neighbors]] / [peer_groups.*].tcp_mss"],
            "{label}"
        );

        let mut pinned = new.clone();
        assert!(
            super::pin_tcp_mss_startup_only_runtime(&mut pinned, old),
            "{label}"
        );
        assert_eq!(
            super::effective_static_neighbor_tcp_mss(old),
            super::effective_static_neighbor_tcp_mss(&pinned),
            "{label}"
        );
        assert_eq!(
            super::configured_peer_group_tcp_mss(old),
            super::configured_peer_group_tcp_mss(&pinned),
            "{label}"
        );
        assert!(!super::diff_config(old, &pinned).tcp_mss_changed, "{label}");
    }
}

#[test]
fn tcp_mss_pin_restores_a_removed_neighbors_ordinary_peer_group() {
    let mut current = parse(valid_toml()).unwrap();
    current
        .peer_groups
        .insert("ordinary".to_string(), PeerGroupConfig::default());
    current.neighbors[0].peer_group = Some("ordinary".to_string());
    current.neighbors[0].tcp_mss = Some(1360);
    let mut candidate = current.clone();
    candidate.neighbors.clear();
    candidate.peer_groups.remove("ordinary");

    assert!(super::pin_tcp_mss_startup_only_runtime(
        &mut candidate,
        &current
    ));
    candidate
        .validate()
        .expect("pinning a removed MSS neighbor must restore its ordinary peer group");
}

#[test]
fn diff_config_flags_security_grpc_as_restart_required() {
    // LAN-286: `[security.grpc]` is resolved once at startup when the
    // gRPC listeners are built — an edit must classify as
    // restart-required, not vanish from the diff.
    let old = parse(valid_toml()).unwrap();
    let mut new = old.clone();
    new.security
        .grpc
        .roles
        .insert("observer-readonly".to_string(), GrpcRoleConfig::Observer);

    let diff = super::diff_config(&old, &new);
    assert!(diff.security_grpc_changed);
    assert!(diff.has_restart_required_changes());
    assert!(
        !diff.has_reload_applied_changes(),
        "a security-only edit does not hot-apply"
    );

    let json = super::config_diff_json_value(&diff);
    assert_eq!(json["restart_required"]["security_grpc_changed"], true);

    let text = super::format_config_diff_with_style(&diff, &super::ConfigDiffTextStyle::default());
    assert!(text.contains("[security.grpc]"), "{text}");

    let sections = super::classify_config_transaction_v1(&diff);
    assert!(
        sections
            .restart_required_sections
            .contains(&"[security.grpc]".to_string()),
        "{sections:?}"
    );
}

#[test]
fn removed_event_history_section_is_rejected() {
    // The durable event history was removed; a leftover section must fail
    // the load instead of being silently ignored.
    let toml = format!("{}\n[event_history]\nenabled = false\n", valid_toml());
    let err = parse(&toml).unwrap_err().to_string();
    assert!(err.contains("event_history"), "{err}");
}

#[test]
fn diff_config_flags_inbound_admission_as_restart_required() {
    // ADR-0120: every `[inbound_admission]` field is restart-required
    // (the accept-path limiter is built once at startup) — an edit must
    // classify as restart-required, not vanish from the diff.
    let old = parse(valid_toml()).unwrap();
    let mut new = old.clone();
    new.inbound_admission.enabled = !new.inbound_admission.enabled;

    let diff = super::diff_config(&old, &new);
    assert!(diff.inbound_admission_changed);
    assert!(diff.has_restart_required_changes());
    assert!(
        !diff.has_reload_applied_changes(),
        "an inbound-admission-only edit does not hot-apply"
    );

    let json = super::config_diff_json_value(&diff);
    assert_eq!(json["restart_required"]["inbound_admission_changed"], true);

    let text = super::format_config_diff_with_style(&diff, &super::ConfigDiffTextStyle::default());
    assert!(text.contains("[inbound_admission]"), "{text}");

    let sections = super::classify_config_transaction_v1(&diff);
    assert!(
        sections
            .restart_required_sections
            .contains(&"[inbound_admission]".to_string()),
        "{sections:?}"
    );
}

#[test]
fn diff_config_reports_a_derived_cluster_id_enable_as_restart_required() {
    let old = parse(valid_toml()).unwrap();
    let mut new = old.clone();
    new.neighbors[0].remote_asn = 65001.into();
    new.neighbors[0].route_reflector_client = Some(true);
    assert_eq!(old.cluster_id(), None);
    assert_eq!(new.cluster_id(), Some("10.0.0.1".parse().unwrap()));

    let diff = super::diff_config(&old, &new);
    assert!(
        diff.global_changes
            .iter()
            .any(|change| change.field == "cluster_id (derived)"),
        "{:?}",
        diff.global_changes
    );
    assert!(diff.global_changed);
}

#[test]
fn diff_config_reports_hot_neighbor_fields_with_a_pinned_tcp_ao_edit() {
    let mut old = parse(valid_toml()).unwrap();
    old.neighbors[0].hold_time = Some(90);
    old.neighbors[0].tcp_ao = Some(
        TcpAoConfig {
            key: "old-secret".into(),
            send_id: 1,
            recv_id: 1,
            algorithm: "hmac(sha256)".into(),
            preferred: false,
            deprecated: false,
        }
        .into(),
    );
    let mut new = old.clone();
    new.neighbors[0].hold_time = Some(120);
    new.neighbors[0].tcp_ao = Some(
        TcpAoConfig {
            key: "new-secret".into(),
            send_id: 1,
            recv_id: 1,
            algorithm: "hmac(sha256)".into(),
            preferred: false,
            deprecated: false,
        }
        .into(),
    );

    let diff = super::diff_config(&old, &new);

    // The keyring edit needs a restart, but the co-edited hold time is hot: the
    // pin keeps only the authentication boundary, so `--diff` reports the
    // applied field instead of hiding it with the whole neighbor.
    assert!(diff.neighbor_tcp_ao_changed);
    assert_eq!(diff.neighbors.changed.len(), 1);
    assert_eq!(diff.neighbors.changed[0].address, "10.0.0.2");
    assert!(diff.has_reload_applied_changes());
    assert!(diff.has_restart_required_changes());
}

#[test]
fn tcp_ao_pin_intersects_inline_sets_per_neighbor_not_across_swapped_peers() {
    let live = format!(
        "{}\n{}",
        valid_toml(),
        r#"
tcp_ao = { key = "prior-key", send_id = 1, recv_id = 1, algorithm = "hmac(sha256)" }
[[neighbors.import_policy]]
action = "permit"
match_neighbor_set = "left"

[[neighbors]]
address = "10.0.0.3"
remote_asn = 65003
tcp_ao = { key = "prior-key", send_id = 1, recv_id = 1, algorithm = "hmac(sha256)" }
[[neighbors.import_policy]]
action = "permit"
match_neighbor_set = "right"

[policy.neighbor_sets.left]
remote_asns = [65002]
[policy.neighbor_sets.right]
remote_asns = [65003]
"#
    );
    let changed = live
        .replace("prior-key", "edited-key")
        .replace("\"left\"", "\"swap\"")
        .replace("\"right\"", "\"left\"")
        .replace("\"swap\"", "\"right\"")
        .replace("[65002]", "[65004]")
        .replace("[65003]", "[65005]");
    let diff = super::diff_config(&parse(&live).unwrap(), &parse(&changed).unwrap());
    assert_eq!(diff.neighbor_tcp_ao_held, ["[[neighbors]].tcp_ao"]);
    assert_eq!(diff.policy.neighbor_sets_changed, ["left", "right"]);
}

#[test]
fn tcp_ao_pin_reports_only_held_fields_and_retained_definitions() {
    let live = parse(&format!(
        "{}\n{}",
        valid_toml(),
        r#"
peer_group = "secure"
tcp_ao = { key = "prior-key", send_id = 1, recv_id = 1, algorithm = "hmac(sha256)" }

[peer_groups.secure]
import_policy_chain = ["keep"]

[[policy.definitions.keep.statements]]
action = "permit"
match_neighbor_set = "ixp"

[policy.neighbor_sets.ixp]
peer_groups = ["members"]

[peer_groups.members]
hold_time = 60
"#
    ))
    .unwrap();
    let candidate = parse(&format!(
        "{}\n{}",
        valid_toml(),
        r#"
peer_group = "other"
md5_password = "other-password"

[peer_groups.other]
hold_time = 60
"#
    ))
    .unwrap();
    let diff = super::diff_config(&live, &candidate);
    assert!(diff.reload_validation_error.is_none());
    let text = super::format_config_diff_with_style(&diff, &super::ConfigDiffTextStyle::default());
    let json = super::config_diff_json_value(&diff);
    let held = [
        "[[neighbors]].md5_password",
        "[[neighbors]].peer_group",
        "[[neighbors]].tcp_ao",
        "[peer_groups.members]",
        "[peer_groups.secure]",
        "[policy.definitions.keep]",
        "[policy.neighbor_sets.ixp]",
    ];
    assert!(
        text.contains(&format!("Held until restart: {}", held.join(", "))),
        "{text}"
    );
    assert_eq!(
        json["restart_required"]["neighbor_tcp_ao_held"],
        serde_json::json!(held)
    );
    assert_eq!(
        super::classify_config_transaction_v1(&diff).restart_required_sections,
        held
    );
    assert_eq!(diff.peer_groups.added, ["other"]);
    for secret in ["prior-key", "other-password"] {
        assert!(!text.contains(secret) && !json.to_string().contains(secret));
    }
}

#[test]
fn diff_config_pins_tcp_ao_neighbor_dependencies() {
    let old_toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[peer_groups.secure]
hold_time = 90
import_policy_chain = ["keep"]

[peer_groups.rs-clients]
hold_time = 60

[policy.neighbor_sets.ixp]
peer_groups = ["rs-clients"]

[[policy.definitions.keep.statements]]
action = "permit"
match_neighbor_set = "ixp"

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
peer_group = "secure"
tcp_ao = { key = "old-secret", send_id = 1, recv_id = 1, algorithm = "hmac(sha256)" }
"#;
    let new_toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[peer_groups.secure]
hold_time = 90
md5_password = "md5-secret"
import_policy_chain = ["keep"]

[policy.definitions.keep]
default_action = "deny"

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
peer_group = "secure"
"#;
    let old = parse(old_toml).unwrap();
    let new = parse(new_toml).unwrap();

    let diff = super::diff_config(&old, &new);

    assert!(diff.neighbor_tcp_ao_changed);
    assert_eq!(diff.peer_groups.changed.len(), 0);
    assert_eq!(diff.policy.definitions_changed.len(), 0);
    assert!(!diff.has_reload_applied_changes());
    assert!(diff.has_restart_required_changes());

    // The held policy edit does not refuse another neighbor's reload.
    let other = "[[neighbors]]\naddress = \"10.0.0.9\"\nremote_asn = 65009\n\
                 max_prefixes_ipv4_unicast = ";
    let old = parse(&format!("{old_toml}{other}10\n")).unwrap();
    let new = parse(&format!("{new_toml}{other}20\nttl_security = true\n")).unwrap();
    let diff = super::diff_config(&old, &new);
    assert!(
        matches!(diff.sighup_route, SighupReloadRoute::Sequential { .. }),
        "{:?}",
        diff.sighup_route
    );
}

#[test]
fn diff_config_pins_removed_tcp_ao_neighbor_dependencies() {
    let old_toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[peer_groups.secure]
hold_time = 90
import_policy_chain = ["keep"]

[peer_groups.rs-clients]
hold_time = 60

[policy.neighbor_sets.ixp]
peer_groups = ["rs-clients"]

[[policy.definitions.keep.statements]]
action = "permit"
match_neighbor_set = "ixp"

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
peer_group = "secure"
tcp_ao = { key = "old-secret", send_id = 1, recv_id = 1, algorithm = "hmac(sha256)" }
"#;
    let new_toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"
"#;
    let old = parse(old_toml).unwrap();
    let mut runtime = parse(new_toml).unwrap();

    let pinned = super::pin_tcp_ao_startup_only_runtime(&mut runtime, &old).neighbors;

    assert_eq!(pinned, 1);
    assert!(runtime.validate().is_ok());
    assert!(
        runtime
            .neighbors
            .iter()
            .any(|neighbor| neighbor.address == "10.0.0.2"
                && neighbor.peer_group.as_deref() == Some("secure")
                && neighbor.tcp_ao.is_some())
    );
    assert!(runtime.peer_groups.contains_key("secure"));
    assert!(runtime.peer_groups.contains_key("rs-clients"));
    assert!(runtime.policy.definitions.contains_key("keep"));
    assert!(runtime.policy.neighbor_sets.contains_key("ixp"));

    let diff = super::diff_config(&old, &runtime);
    assert_eq!(diff.neighbors.removed.len(), 0);
    assert_eq!(diff.peer_groups.removed.len(), 0);
    assert_eq!(diff.policy.definitions_removed.len(), 0);
    assert_eq!(diff.policy.neighbor_sets_removed.len(), 0);
}

#[test]
fn tcp_ao_pinning_preserves_inherited_global_policy_chains() {
    let old_toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[policy]
import_chain = ["import-keep"]
export_chain = ["export-keep"]

[policy.definitions.import-keep]
default_action = "permit"

[policy.definitions.export-keep]
default_action = "permit"

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
tcp_ao = { key = "old-secret", send_id = 1, recv_id = 1, algorithm = "hmac(sha256)" }
"#;
    let new_toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"
"#;
    let old = parse(old_toml).unwrap();
    let mut runtime = parse(new_toml).unwrap();

    let pinned = super::pin_tcp_ao_startup_only_runtime(&mut runtime, &old).neighbors;

    assert_eq!(pinned, 1);
    assert_eq!(runtime.policy.import_chain, vec!["import-keep"]);
    assert_eq!(runtime.policy.export_chain, vec!["export-keep"]);
    assert!(runtime.policy.definitions.contains_key("import-keep"));
    assert!(runtime.policy.definitions.contains_key("export-keep"));
    assert!(runtime.validate().is_ok());

    let diff = super::diff_config(&old, &runtime);
    assert!(!diff.policy.import_chain_changed);
    assert!(!diff.policy.export_chain_changed);
    assert_eq!(diff.policy.definitions_removed.len(), 0);
}

#[test]
fn reload_pins_global_asn_before_tcp_ao_pin_with_removed_rr_neighbor() {
    let old_toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65001
route_reflector_client = true
tcp_ao = { key = "old-secret", send_id = 1, recv_id = 1, algorithm = "hmac(sha256)" }
"#;
    let new_toml = r#"
[global]
asn = 65002
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"
"#;
    let old = parse(old_toml).unwrap();
    let mut runtime = parse(new_toml).unwrap();

    // The reload pins startup-owned globals in their own step first.
    super::pin_unreconciled_daemon_runtime_fields(&mut runtime, &old);
    let pinned = super::pin_tcp_ao_startup_only_runtime(&mut runtime, &old).neighbors;

    assert_eq!(pinned, 1);
    assert_eq!(runtime.global.asn, 65001);
    assert!(runtime.validate().is_ok());
    assert!(runtime.neighbors.iter().any(|neighbor| {
        neighbor.address == "10.0.0.2"
            && neighbor.remote_asn == crate::config::RemoteAsn::Asn(65001)
            && neighbor.route_reflector_client == Some(true)
            && neighbor.tcp_ao.is_some()
    }));
}

#[test]
fn reload_pins_global_asn_and_rejects_ebgp_rr_under_a_pinned_tcp_ao_edit() {
    let old_toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65001
route_reflector_client = true
tcp_ao = { key = "old-secret", send_id = 1, recv_id = 1, algorithm = "hmac(sha256)" }
"#;
    let new_toml = r#"
[global]
asn = 65002
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
route_reflector_client = true
tcp_ao = { key = "new-secret", send_id = 2, recv_id = 2, algorithm = "hmac(sha256)" }
"#;
    let old = parse(old_toml).unwrap();
    let mut runtime = parse(new_toml).unwrap();

    // The reload pins startup-owned globals in their own step first.
    super::pin_unreconciled_daemon_runtime_fields(&mut runtime, &old);
    let pinned = super::pin_tcp_ao_startup_only_runtime(&mut runtime, &old).neighbors;

    assert_eq!(pinned, 1);
    assert_eq!(runtime.global.asn, 65001);
    // The neighbor keeps its co-edited remote ASN, so the pinned global ASN
    // makes the route-reflector client an eBGP session: the reload rejects it
    // loudly instead of silently restoring the whole neighbor record.
    let error = runtime
        .validate()
        .expect_err("an eBGP RR client under a pinned ASN must be refused");
    assert!(
        error
            .to_string()
            .contains("route_reflector_client requires iBGP"),
        "{error}"
    );
}

#[test]
fn diff_config_preserves_unrelated_policy_diff_when_tcp_ao_neighbor_is_pinned() {
    let old_toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
tcp_ao = { key = "old-secret", send_id = 1, recv_id = 1, algorithm = "hmac(sha256)" }
"#;
    let new_toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[policy.definitions.unrelated]
default_action = "permit"

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
"#;
    let old = parse(old_toml).unwrap();
    let new = parse(new_toml).unwrap();

    let diff = super::diff_config(&old, &new);

    assert!(diff.neighbor_tcp_ao_changed);
    assert_eq!(diff.policy.definitions_added, vec!["unrelated"]);
    assert!(diff.has_reload_applied_changes());
    assert!(diff.has_restart_required_changes());
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "fixture-heavy TCP-AO pinning regression"
)]
fn tcp_ao_pinning_keeps_new_unprotected_neighbor_peer_group_valid() {
    let old = parse(valid_toml()).unwrap();
    let mut new = old.clone();
    new.peer_groups.insert(
        "new-group".to_string(),
        PeerGroupConfig {
            admin_down: None,
            admin_down_reason: None,
            tcp_mss: None,
            min_hold_time: None,
            hold_time: Some(60),
            send_hold_time: None,
            slow_peer_threshold_pct: None,
            slow_peer_duration: None,
            slow_peer_isolation: None,
            fast_external_failover: None,
            max_prefixes: None,
            max_prefixes_ipv4_unicast: None,
            max_prefixes_ipv6_unicast: None,
            max_prefixes_received_ipv4_unicast: None,
            max_prefixes_received_ipv6_unicast: None,
            max_prefixes_l3vpn_ipv4_unicast: None,
            max_prefixes_l3vpn_ipv6_unicast: None,
            max_prefixes_ipv4_labeled_unicast: None,
            max_prefixes_ipv6_labeled_unicast: None,
            max_prefixes_l2vpn_evpn: None,
            max_prefixes_ipv4_flowspec: None,
            max_prefixes_ipv6_flowspec: None,
            max_prefixes_rtc: None,
            max_prefixes_linkstate: None,
            max_prefixes_linkstate_vpn: None,
            max_prefix_action: None,
            max_prefix_warning_percent: None,
            max_prefixes_out_ipv4_unicast: None,
            max_prefixes_out_ipv6_unicast: None,
            max_prefix_restart_seconds: None,
            md5_password: None,
            ttl_security: None,
            ttl_security_hops: None,
            bfd: None,
            families: Vec::new(),
            required_families: Vec::new(),
            graceful_restart: None,
            gr_restart_time: None,
            gr_peer_restart_time_max: None,
            gr_stale_routes_time: None,
            gr_eor_grace_time: None,
            llgr_stale_time: None,
            local_address: None,
            local_asn: None,
            local_asn_mode: None,
            allow_own_as: None,
            as_override: None,
            remote_port: None,
            passive: None,
            connect_retry_time: None,
            local_ipv6_nexthop: None,
            route_reflector_client: None,
            orr_vantage: None,
            route_server_client: None,
            send_non_transitive_extended_communities: None,
            per_client_best: None,
            next_hop_ownership: None,
            interpret_rfc1997: None,
            accept_origin_validation_state: None,
            retain_pre_policy: None,
            rs_control_communities: None,
            role: None,
            strict_role: None,
            prefix_orf_receive: None,
            disable_ipv4_unicast: None,
            link_local_next_hop: None,
            remove_private_as: None,
            discard_path_attributes: None,
            add_path: None,
            log_level: None,
            import_policy: Vec::new(),
            export_policy: Vec::new(),
            import_policy_chain: Vec::new(),
            export_policy_chain: Vec::new(),
            conditional_advertisements: Vec::new(),
            route_flap_dampening: None,
        },
    );
    new.neighbors.push(Neighbor {
        admin_down: None,
        admin_down_reason: None,
        tcp_mss: None,
        min_hold_time: None,
        address: "10.0.0.3".into(),
        interface: None,
        vrf: None,
        remote_asn: 65003.into(),
        description: None,
        peer_group: Some("new-group".into()),
        hold_time: None,
        send_hold_time: None,
        slow_peer_threshold_pct: None,
        slow_peer_duration: None,
        slow_peer_isolation: None,
        fast_external_failover: None,
        max_prefixes: None,
        max_prefixes_ipv4_unicast: None,
        max_prefixes_ipv6_unicast: None,
        max_prefixes_received_ipv4_unicast: None,
        max_prefixes_received_ipv6_unicast: None,
        max_prefixes_l3vpn_ipv4_unicast: None,
        max_prefixes_l3vpn_ipv6_unicast: None,
        max_prefixes_ipv4_labeled_unicast: None,
        max_prefixes_ipv6_labeled_unicast: None,
        max_prefixes_l2vpn_evpn: None,
        max_prefixes_ipv4_flowspec: None,
        max_prefixes_ipv6_flowspec: None,
        max_prefixes_rtc: None,
        max_prefixes_linkstate: None,
        max_prefixes_linkstate_vpn: None,
        max_prefix_action: None,
        max_prefix_warning_percent: None,
        max_prefixes_out_ipv4_unicast: None,
        max_prefixes_out_ipv6_unicast: None,
        max_prefix_restart_seconds: None,
        md5_password: None,
        bfd: None,
        tcp_ao: Some(
            TcpAoConfig {
                key: "secret".into(),
                send_id: 1,
                recv_id: 1,
                algorithm: "hmac(sha256)".into(),
                preferred: false,
                deprecated: false,
            }
            .into(),
        ),
        ttl_security: None,
        ttl_security_hops: None,
        families: Vec::new(),
        required_families: Vec::new(),
        graceful_restart: None,
        gr_restart_time: None,
        gr_peer_restart_time_max: None,
        gr_stale_routes_time: None,
        gr_eor_grace_time: None,
        llgr_stale_time: None,
        local_address: None,
        local_asn: None,
        local_asn_mode: None,
        allow_own_as: None,
        as_override: None,
        remote_port: None,
        passive: None,
        connect_retry_time: None,
        local_ipv6_nexthop: None,
        route_reflector_client: None,
        orr_vantage: None,
        route_server_client: None,
        send_non_transitive_extended_communities: None,
        per_client_best: None,
        next_hop_ownership: None,
        interpret_rfc1997: None,
        accept_origin_validation_state: None,
        retain_pre_policy: None,
        rs_control_communities: None,
        role: None,
        strict_role: None,
        prefix_orf_receive: None,
        disable_ipv4_unicast: None,
        link_local_next_hop: None,
        remove_private_as: None,
        discard_path_attributes: None,
        add_path: None,
        import_policy: Vec::new(),
        export_policy: Vec::new(),
        import_policy_chain: Vec::new(),
        export_policy_chain: Vec::new(),
        conditional_advertisements: Vec::new(),
        route_flap_dampening: None,
        log_level: None,
    });
    new.neighbors.push(Neighbor {
        admin_down: None,
        admin_down_reason: None,
        tcp_mss: None,
        min_hold_time: None,
        address: "10.0.0.4".into(),
        interface: None,
        vrf: None,
        remote_asn: 65004.into(),
        description: None,
        peer_group: Some("new-group".into()),
        hold_time: None,
        send_hold_time: None,
        slow_peer_threshold_pct: None,
        slow_peer_duration: None,
        slow_peer_isolation: None,
        fast_external_failover: None,
        max_prefixes: None,
        max_prefixes_ipv4_unicast: None,
        max_prefixes_ipv6_unicast: None,
        max_prefixes_received_ipv4_unicast: None,
        max_prefixes_received_ipv6_unicast: None,
        max_prefixes_l3vpn_ipv4_unicast: None,
        max_prefixes_l3vpn_ipv6_unicast: None,
        max_prefixes_ipv4_labeled_unicast: None,
        max_prefixes_ipv6_labeled_unicast: None,
        max_prefixes_l2vpn_evpn: None,
        max_prefixes_ipv4_flowspec: None,
        max_prefixes_ipv6_flowspec: None,
        max_prefixes_rtc: None,
        max_prefixes_linkstate: None,
        max_prefixes_linkstate_vpn: None,
        max_prefix_action: None,
        max_prefix_warning_percent: None,
        max_prefixes_out_ipv4_unicast: None,
        max_prefixes_out_ipv6_unicast: None,
        max_prefix_restart_seconds: None,
        md5_password: None,
        tcp_ao: None,
        bfd: None,
        ttl_security: None,
        ttl_security_hops: None,
        families: Vec::new(),
        required_families: Vec::new(),
        graceful_restart: None,
        gr_restart_time: None,
        gr_peer_restart_time_max: None,
        gr_stale_routes_time: None,
        gr_eor_grace_time: None,
        llgr_stale_time: None,
        local_address: None,
        local_asn: None,
        local_asn_mode: None,
        allow_own_as: None,
        as_override: None,
        remote_port: None,
        passive: None,
        connect_retry_time: None,
        local_ipv6_nexthop: None,
        route_reflector_client: None,
        orr_vantage: None,
        route_server_client: None,
        send_non_transitive_extended_communities: None,
        per_client_best: None,
        next_hop_ownership: None,
        interpret_rfc1997: None,
        accept_origin_validation_state: None,
        retain_pre_policy: None,
        rs_control_communities: None,
        role: None,
        strict_role: None,
        prefix_orf_receive: None,
        disable_ipv4_unicast: None,
        link_local_next_hop: None,
        remove_private_as: None,
        discard_path_attributes: None,
        add_path: None,
        import_policy: Vec::new(),
        export_policy: Vec::new(),
        import_policy_chain: Vec::new(),
        export_policy_chain: Vec::new(),
        conditional_advertisements: Vec::new(),
        route_flap_dampening: None,
        log_level: None,
    });

    let pinned = super::pin_tcp_ao_startup_only_runtime(&mut new, &old).neighbors;

    assert_eq!(pinned, 1);
    assert!(new.validate().is_ok());
    assert!(new.neighbors.iter().any(|neighbor| {
        neighbor.address == "10.0.0.4" && neighbor.peer_group.as_deref() == Some("new-group")
    }));
    assert!(
        new.neighbors
            .iter()
            .all(|neighbor| neighbor.address != "10.0.0.3")
    );
}

#[test]
fn tcp_ao_neighbor_pin_keeps_hot_coedited_fields() {
    let live = parse(&valid_toml().replace(
        "hold_time = 90",
        "hold_time = 90\ntcp_ao = { key = \"prior-key\", send_id = 1, recv_id = 1, algorithm = \"hmac(sha256)\" }",
    ))
    .unwrap();
    let mut candidate = parse(
        &valid_toml()
            .replace("description = \"peer-1\"", "description = \"edited\"")
            .replace(
                "hold_time = 90",
                "hold_time = 90\nadmin_down = true\nmax_prefixes = 5\n\
                 tcp_ao = { key = \"edited-key\", send_id = 7, recv_id = 9, algorithm = \"hmac(sha256)\" }",
            ),
    )
    .unwrap();
    let pinned = super::pin_tcp_ao_startup_only_runtime(&mut candidate, &live).neighbors;
    assert_eq!(pinned, 1);
    let neighbor = &candidate.neighbors[0];
    // The authentication boundary is pinned...
    let keyring = neighbor.tcp_ao.as_ref().expect("AO stays pinned");
    assert_eq!((keyring.0[0].send_id, keyring.0[0].recv_id), (1, 1));
    // ...and every hot co-edit stays with the reload.
    assert_eq!(neighbor.admin_down, Some(true));
    assert_eq!(neighbor.description.as_deref(), Some("edited"));
    assert_eq!(neighbor.max_prefixes, Some(5));
    assert!(candidate.validate().is_ok());
}

#[test]
fn first_dynamic_keyring_keeps_an_existing_range_but_never_strips_md5() {
    let mut live = dynamic_tcp_ao_transaction_config(
        None,
        "[[dynamic_neighbors]]\nprefix = \"192.0.2.0/24\"\npeer_group = \"dynamic\"\n",
    );
    let mut desired = dynamic_tcp_ao_transaction_config(Some(("192.0.2.0/24", "new")), "");
    let diff = super::diff_config(&live, &desired);
    assert!(diff.dynamic_neighbor_tcp_ao_changed);
    assert!(!diff.dynamic_neighbors_reload_applied_changed);
    desired.dynamic_neighbors[0].prefix = "192.0.2.1/24".into();
    desired.dynamic_neighbors[0].description = Some("updated".into());
    let mut pinned = desired.clone();
    assert_eq!(
        super::pin_dynamic_tcp_ao_startup_only(&mut pinned, &live),
        Ok(1)
    );
    assert!(pinned.dynamic_neighbors[0].tcp_ao.is_none());
    assert_eq!(
        pinned.dynamic_neighbors[0].description.as_deref(),
        Some("updated")
    );

    live.peer_groups.get_mut("dynamic").unwrap().md5_password = Some("prior".into());
    let diff = super::diff_config(&live, &desired);
    let error = diff.reload_validation_error.unwrap();
    assert!(error.contains("192.0.2.0/24"), "{error}");
    assert!(error.contains("TCP MD5"), "{error}");
}

/// Keeping a range without its first keyring must not hand it the addresses
/// of a TCP MD5 range or static neighbor that the same edit removes.
#[test]
fn first_dynamic_keyring_is_refused_when_md5_inside_the_range_leaves() {
    let range = "[[dynamic_neighbors]]\nprefix = \"192.0.2.0/24\"\npeer_group = \"dynamic\"\n";
    let desired = dynamic_tcp_ao_transaction_config(Some(("192.0.2.0/24", "new")), "");
    for (extra, owner) in [
        (
            "[peer_groups.md5]\nmd5_password = \"prior\"\n[[dynamic_neighbors]]\n\
             prefix = \"192.0.2.0/25\"\npeer_group = \"md5\"\n",
            "192.0.2.0/25",
        ),
        (
            "[[neighbors]]\naddress = \"192.0.2.5\"\nremote_asn = 65010\nmd5_password = \"prior\"\n",
            "192.0.2.5/32",
        ),
        (
            "[peer_groups.md5]\nmd5_password = \"prior\"\n[[neighbors]]\n\
             address = \"192.0.2.5\"\nremote_asn = 65010\npeer_group = \"md5\"\n",
            "192.0.2.5/32",
        ),
    ] {
        let live = dynamic_tcp_ao_transaction_config(None, &format!("{range}{extra}"));
        let error = super::diff_config(&live, &desired)
            .reload_validation_error
            .expect("the edit must be refused");
        assert!(error.contains(owner), "{error}");
    }

    // An MD5 neighbor outside the range is no reason to refuse.
    let outside =
        "[[neighbors]]\naddress = \"198.51.100.5\"\nremote_asn = 65010\nmd5_password = \"prior\"\n";
    let live = dynamic_tcp_ao_transaction_config(None, &format!("{range}{outside}"));
    let diff = super::diff_config(&live, &desired);
    assert_eq!(diff.reload_validation_error, None);
}

#[test]
fn dynamic_tcp_ao_pin_keeps_hot_range_fields() {
    let live = parse(&format!(
        "{}\n[peer_groups.ix-members]\nhold_time = 90\n\n[[dynamic_neighbors]]\n\
         prefix = \"192.0.2.0/24\"\npeer_group = \"ix-members\"\n\
         description = \"live\"\ntcp_ao = {{ key = \"prior-key\", send_id = 1, recv_id = 1, algorithm = \"hmac(sha256)\" }}\n",
        valid_toml()
    ))
    .unwrap();
    let mut candidate = live.clone();
    let index = candidate
        .dynamic_neighbors
        .iter()
        .position(|range| range.prefix == "192.0.2.0/24")
        .unwrap();
    let range = &mut candidate.dynamic_neighbors[index];
    range.description = Some("edited".to_string());
    let keyring = range.tcp_ao.as_mut().expect("the live range has AO");
    keyring.0[0].key = "edited-key".to_string();
    keyring.0[0].send_id = 7;
    keyring.0[0].recv_id = 9;
    let pinned = super::pin_dynamic_tcp_ao_startup_only(&mut candidate, &live).unwrap();
    assert_eq!(pinned, 1);
    let range = candidate
        .dynamic_neighbors
        .iter()
        .find(|range| range.prefix == "192.0.2.0/24")
        .unwrap();
    let keyring = range.tcp_ao.as_ref().expect("AO stays pinned");
    assert_eq!((keyring.0[0].send_id, keyring.0[0].recv_id), (1, 1));
    assert_eq!(range.description.as_deref(), Some("edited"));
}

#[test]
fn tcp_ao_global_pin_census_has_a_decision_for_every_field() {
    // The TCP-AO dependency pin leaves `[global]` alone. Every field is either
    // hot-applied (the reload's own step applies the candidate value) or
    // restart-required and pinned by an earlier or later step. Destructure the
    // whole struct so a new field fails to compile here until it is classified.
    let live = parse(valid_toml()).unwrap();
    let global = &live.global;
    let crate::config::Global {
        // Pinned before the TCP-AO pin by pin_unreconciled_daemon_runtime_fields.
        asn: _,
        router_id: _,
        listen_port: _,
        listen_addresses: _,
        cluster_id: _,
        worker_threads: _,
        multipath_relax: _,
        link_bandwidth_weighted: _,
        fast_external_failover: _,
        warm_cache_checkpoint_on_shutdown: _,
        max_as_path_length: _,
        gr_eor_replay_owners: _,
        runtime_state_dir: _,
        unnumbered: _,
        next_hop_tracking: _,
        telemetry: _,
        // Pinned after validation by the RFC 8212 posture pin.
        ebgp_requires_policy: _,
        // Pinned after validation by the BLACKHOLE FIB discard block.
        install_blackhole_discard: _,
        allow_blackhole_broad_prefixes: _,
        blackhole_discard_max_active: _,
        blackhole_discard_install_rate_per_minute: _,
        blackhole_discard_install_burst: _,
        // Hot-applied: the reload's own step owns the candidate value.
        honor_graceful_shutdown: _,
        honor_blackhole: _,
        dynamic_neighbor_limit: _,
    } = global;
    let crate::config::TelemetryConfig {
        prometheus_addr: _,
        dataplane_readiness: _,
        log_format: _,
        grpc_tcp: _,
        grpc_uds: _,
    } = &global.telemetry;
}
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "the neighbor literal names every field"
)]
fn diff_config_does_not_mark_tcp_ao_neighbor_add_as_reload_applied() {
    let old = parse(valid_toml()).unwrap();
    let mut new = old.clone();
    new.neighbors.push(Neighbor {
        admin_down: None,
        admin_down_reason: None,
        tcp_mss: None,
        min_hold_time: None,
        address: "10.0.0.3".into(),
        interface: None,
        vrf: None,
        remote_asn: 65003.into(),
        description: None,
        peer_group: None,
        hold_time: None,
        send_hold_time: None,
        slow_peer_threshold_pct: None,
        slow_peer_duration: None,
        slow_peer_isolation: None,
        fast_external_failover: None,
        max_prefixes: None,
        max_prefixes_ipv4_unicast: None,
        max_prefixes_ipv6_unicast: None,
        max_prefixes_received_ipv4_unicast: None,
        max_prefixes_received_ipv6_unicast: None,
        max_prefixes_l3vpn_ipv4_unicast: None,
        max_prefixes_l3vpn_ipv6_unicast: None,
        max_prefixes_ipv4_labeled_unicast: None,
        max_prefixes_ipv6_labeled_unicast: None,
        max_prefixes_l2vpn_evpn: None,
        max_prefixes_ipv4_flowspec: None,
        max_prefixes_ipv6_flowspec: None,
        max_prefixes_rtc: None,
        max_prefixes_linkstate: None,
        max_prefixes_linkstate_vpn: None,
        max_prefix_action: None,
        max_prefix_warning_percent: None,
        max_prefixes_out_ipv4_unicast: None,
        max_prefixes_out_ipv6_unicast: None,
        max_prefix_restart_seconds: None,
        md5_password: None,
        bfd: None,
        tcp_ao: Some(
            TcpAoConfig {
                key: "secret".into(),
                send_id: 1,
                recv_id: 1,
                algorithm: "hmac(sha256)".into(),
                preferred: false,
                deprecated: false,
            }
            .into(),
        ),
        ttl_security: None,
        ttl_security_hops: None,
        families: Vec::new(),
        required_families: Vec::new(),
        graceful_restart: None,
        gr_restart_time: None,
        gr_peer_restart_time_max: None,
        gr_stale_routes_time: None,
        gr_eor_grace_time: None,
        llgr_stale_time: None,
        local_address: None,
        local_asn: None,
        local_asn_mode: None,
        allow_own_as: None,
        as_override: None,
        remote_port: None,
        passive: None,
        connect_retry_time: None,
        local_ipv6_nexthop: None,
        route_reflector_client: None,
        orr_vantage: None,
        route_server_client: None,
        send_non_transitive_extended_communities: None,
        per_client_best: None,
        next_hop_ownership: None,
        interpret_rfc1997: None,
        accept_origin_validation_state: None,
        retain_pre_policy: None,
        rs_control_communities: None,
        role: None,
        strict_role: None,
        prefix_orf_receive: None,
        disable_ipv4_unicast: None,
        link_local_next_hop: None,
        remove_private_as: None,
        discard_path_attributes: None,
        add_path: None,
        import_policy: Vec::new(),
        export_policy: Vec::new(),
        import_policy_chain: Vec::new(),
        export_policy_chain: Vec::new(),
        conditional_advertisements: Vec::new(),
        route_flap_dampening: None,
        log_level: None,
    });

    let diff = super::diff_config(&old, &new);

    assert!(diff.neighbor_tcp_ao_changed);
    assert!(diff.neighbors.added.is_empty());
    assert!(!diff.has_reload_applied_changes());
    assert!(diff.has_restart_required_changes());
}

#[test]
fn describe_neighbor_changes_detects_field_diffs() {
    let old = test_neighbor("10.0.0.1", 65001);
    let mut new = old.clone();
    new.remote_asn = 65099.into();
    new.hold_time = Some(45);
    new.families = vec!["ipv4_unicast".into(), "ipv6_unicast".into()];

    let changes = super::describe_neighbor_changes(&old, &new);
    assert_eq!(changes.len(), 3);
    assert!(changes[0].render().contains("remote_asn"));
    assert!(changes[1].render().contains("hold_time"));
    assert!(changes[2].render().contains("families"));
}

#[test]
fn describe_neighbor_changes_empty_when_equal() {
    let n = test_neighbor("10.0.0.1", 65001);
    let changes = super::describe_neighbor_changes(&n, &n);
    assert!(changes.is_empty());
}

#[test]
fn describe_neighbor_changes_hides_md5_value() {
    let old = test_neighbor("10.0.0.1", 65001);
    let mut new = old.clone();
    new.md5_password = Some("secret".into());

    let changes = super::describe_neighbor_changes(&old, &new);
    assert_eq!(changes.len(), 1);
    assert!(changes[0].render().contains("<changed>"));
    assert!(!changes[0].render().contains("secret"));
}

#[test]
fn describe_neighbor_changes_hides_tcp_ao_key() {
    let old = test_neighbor("10.0.0.1", 65001);
    let mut new = old.clone();
    new.tcp_ao = Some(
        TcpAoConfig {
            key: "secret".into(),
            send_id: 1,
            recv_id: 1,
            algorithm: "hmac(sha256)".into(),
            preferred: true,
            deprecated: false,
        }
        .into(),
    );

    let changes = super::describe_neighbor_changes(&old, &new);
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].render(), "tcp_ao: <changed>  [restart required]");
    assert!(!changes[0].render().contains("secret"));
    assert_eq!(changes[0].old, serde_json::Value::Null);
    assert_eq!(changes[0].new, serde_json::Value::Null);
}

// ── LAN-321: operator-grade diff rendering + impact classification ───

#[test]
fn config_field_impact_surfaces_reload_matrix_classes() {
    // Mutation-red for min_hold_time: removing its impact-map or either
    // neighbor/group diff row breaks the exact assertions below.
    use super::ConfigFieldImpact::{HotApplied, RestartRequired, SessionReset};
    let class = |field: &str| super::config_field_impact(field).map(|(class, _)| class);

    // Session-affecting: a hold_time edit classifies as session reset.
    assert_eq!(class("hold_time"), Some(SessionReset));
    assert_eq!(class("min_hold_time"), Some(SessionReset));
    assert_eq!(class("families"), Some(SessionReset));
    assert_eq!(class("md5_password"), Some(SessionReset));
    assert_eq!(
        class("send_non_transitive_extended_communities"),
        Some(SessionReset)
    );
    assert_eq!(class("accept_origin_validation_state"), Some(SessionReset));
    // Hot-applied: a description edit never touches the session.
    assert_eq!(class("description"), Some(HotApplied));
    assert_eq!(class("retain_pre_policy"), Some(HotApplied));
    assert_eq!(class("gr_peer_restart_time_max"), Some(HotApplied));
    assert_eq!(class("log_level"), Some(HotApplied));
    assert_eq!(class("max_prefixes"), Some(HotApplied));
    assert_eq!(class("bfd"), Some(HotApplied));
    // Restart-required, matching the reload matrix pins.
    assert_eq!(class("tcp_ao"), Some(RestartRequired));
    // LAN-341 adjudication: both flow through the reconcile rebuild path
    // (remote_asn is not part of the diff key; a peer_group reassignment
    // changes the peer's effective inherited config), so both are honest
    // session resets in the diff annotations.
    assert_eq!(class("remote_asn"), Some(SessionReset));
    assert_eq!(class("peer_group"), Some(SessionReset));
    assert_eq!(class("discard_path_attributes"), Some(SessionReset));

    let old = test_neighbor("10.0.0.2", 65002);
    let mut new = old.clone();
    new.min_hold_time = Some(30);
    let changes = super::describe_neighbor_changes(&old, &new);
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].field, "min_hold_time");
    assert_eq!(changes[0].impact, Some(SessionReset));

    let old_group = PeerGroupConfig::default();
    let mut new_group = old_group.clone();
    new_group.min_hold_time = Some(30);
    let group_changes = super::describe_peer_group_changes(&old_group, &new_group);
    assert_eq!(group_changes.len(), 1);
    assert_eq!(group_changes[0].field, "min_hold_time");
    assert_eq!(group_changes[0].impact, Some(SessionReset));

    let mut new_group = old_group.clone();
    new_group.discard_path_attributes = Some(BTreeSet::from([4, 8]));
    let group_changes = super::describe_peer_group_changes(&old_group, &new_group);
    assert_eq!(group_changes.len(), 1);
    assert_eq!(group_changes[0].field, "discard_path_attributes");
    assert_eq!(group_changes[0].impact, Some(SessionReset));

    let mut new_group = old_group.clone();
    new_group.send_non_transitive_extended_communities = Some(true);
    let group_changes = super::describe_peer_group_changes(&old_group, &new_group);
    assert_eq!(group_changes.len(), 1);
    assert_eq!(
        group_changes[0].field,
        "send_non_transitive_extended_communities"
    );
    assert_eq!(group_changes[0].impact, Some(SessionReset));

    let mut new_group = old_group.clone();
    new_group.accept_origin_validation_state = Some(true);
    let group_changes = super::describe_peer_group_changes(&old_group, &new_group);
    assert_eq!(group_changes.len(), 1);
    assert_eq!(group_changes[0].field, "accept_origin_validation_state");
    assert_eq!(group_changes[0].impact, Some(SessionReset));
}

#[test]
fn discard_attribute_purge_normalization_treats_none_and_empty_as_equal() {
    let omitted = None;
    let explicit_empty = Some(BTreeSet::new());
    let med = Some(BTreeSet::from([4]));
    assert_eq!(
        super::normalized_discard_path_attributes(omitted.as_ref()),
        super::normalized_discard_path_attributes(explicit_empty.as_ref())
    );
    assert_ne!(
        super::normalized_discard_path_attributes(explicit_empty.as_ref()),
        super::normalized_discard_path_attributes(med.as_ref())
    );
}

// ── LAN-341: hot-applicable partition predicate ───────────────────────

#[test]
fn neighbor_change_hot_applicable_partitions_by_impact_class() {
    let old = test_neighbor("10.0.0.2", 65002);

    // Hot-applied-only edit → in-place apply.
    let mut hot = old.clone();
    hot.description = Some("edge".to_string());
    hot.gr_peer_restart_time_max = Some(300);
    hot.max_prefixes = Some(500);
    hot.import_policy_chain = vec!["allow-all".to_string()];
    assert!(super::neighbor_change_hot_applicable(&old, &hot));

    // No change at all → not hot-applicable (nothing to apply; the
    // caller's diff should not have flagged it).
    assert!(!super::neighbor_change_hot_applicable(&old, &old));

    // A session-reset field alone → rebuild.
    let mut reset = old.clone();
    reset.hold_time = Some(30);
    assert!(!super::neighbor_change_hot_applicable(&old, &reset));

    let mut minimum = old.clone();
    minimum.min_hold_time = Some(30);
    assert!(!super::neighbor_change_hot_applicable(&old, &minimum));

    // Mixed hot + session-reset → rebuild (one bounce applies both).
    let mut mixed = hot.clone();
    mixed.hold_time = Some(30);
    assert!(!super::neighbor_change_hot_applicable(&old, &mixed));

    // remote_asn and peer_group edits are session resets, never hot.
    let mut asn = old.clone();
    asn.remote_asn = 65003.into();
    assert!(!super::neighbor_change_hot_applicable(&old, &asn));
    let mut group = old.clone();
    group.peer_group = Some("ix".to_string());
    assert!(!super::neighbor_change_hot_applicable(&old, &group));
}

#[test]
fn slow_peer_edit_on_static_neighbor_takes_session_rebuild_path() {
    let old = test_neighbor("10.0.0.2", 65002);
    let mut new = old.clone();
    new.slow_peer_threshold_pct = Some(25);
    new.slow_peer_duration = Some(10);
    new.slow_peer_isolation = Some(true);

    // Detected: a slow_peer-only edit must be visible to the reconciler
    // at all — it was silently invisible to `diff_neighbors` before.
    let diff = super::diff_neighbors(std::slice::from_ref(&old), std::slice::from_ref(&new));
    assert_eq!(
        diff.changed.len(),
        1,
        "a slow_peer-only edit must be reported by diff_neighbors"
    );

    // Reported: `--diff` / reload logging must name all three fields,
    // classed session-reset (captured into the session transport config).
    let changes = super::describe_neighbor_changes(&old, &new);
    let fields: Vec<&str> = changes.iter().map(|change| change.field.as_ref()).collect();
    for field in [
        "slow_peer_threshold_pct",
        "slow_peer_duration",
        "slow_peer_isolation",
    ] {
        assert!(
            fields.contains(&field),
            "describe_neighbor_changes must name {field}, got {fields:?}"
        );
    }
    assert!(
        changes
            .iter()
            .all(|change| change.impact == Some(super::ConfigFieldImpact::SessionReset)),
        "slow_peer fields must classify as session reset: {changes:?}"
    );

    // Applied: the reload partition must take the session-rebuild path,
    // never hot-apply in place.
    assert!(
        !super::neighbor_change_hot_applicable(&old, &new),
        "a slow_peer edit must rebuild the session, not hot-apply"
    );
}

#[test]
fn slow_peer_edit_on_peer_group_keeps_conservative_reshape() {
    let old_group = PeerGroupConfig::default();
    let mut new_group = old_group.clone();
    new_group.slow_peer_threshold_pct = Some(25);
    new_group.slow_peer_duration = Some(10);
    new_group.slow_peer_isolation = Some(true);

    // Detected: diff_peer_groups compares whole structs, so the group
    // edit is visible.
    let old_map = std::collections::HashMap::from([("ixp".to_string(), old_group.clone())]);
    let new_map = std::collections::HashMap::from([("ixp".to_string(), new_group.clone())]);
    let diff = super::diff_peer_groups(&old_map, &new_map);
    assert_eq!(
        diff.changed,
        vec!["ixp".to_string()],
        "a group slow_peer edit must be reported as changed"
    );
    let fields: Vec<_> = super::describe_peer_group_changes(&old_group, &new_group)
        .into_iter()
        .map(|change| change.field)
        .collect();
    assert_eq!(
        fields,
        [
            "slow_peer_threshold_pct",
            "slow_peer_duration",
            "slow_peer_isolation"
        ]
    );

    // Applied: the group path stays on the conservative reshape
    // (delete + re-add) fallback — never hot-applied to members in place.
    assert!(
        !super::peer_group_change_hot_applicable(&old_group, &new_group),
        "a group slow_peer edit must reshape members, not hot-apply"
    );
}

#[test]
fn config_diff_human_output_is_operator_grade() {
    // Mixed diff: one added, one changed (hot + session-reset fields),
    // one untouched neighbor.
    let mut old = parse(valid_toml()).unwrap();
    *old.neighbors = vec![
        test_neighbor("10.0.0.2", 65002),
        test_neighbor("10.0.0.9", 65009),
    ];
    old.neighbors[0].hold_time = Some(90);
    let mut new = old.clone();
    new.neighbors[0].hold_time = Some(30);
    new.neighbors[0].description = Some("edge".to_string());
    new.neighbors.push(test_neighbor("10.0.0.3", 65003));

    let diff = super::diff_config(&old, &new);
    let text = super::format_config_diff_with_style(&diff, &super::ConfigDiffTextStyle::default());

    // The 0.50.0 defect: Rust Debug formatting leaked into operator output.
    assert!(!text.contains("Some("), "{text}");
    assert!(!text.contains("None"), "{text}");

    assert!(text.contains("+ 10.0.0.3 (AS 65003)"), "{text}");
    assert!(
        text.contains("hold_time: 90 → 30  [session reset: OPEN renegotiation]"),
        "{text}"
    );
    assert!(
        text.contains("description: (unset) → edge  [hot-applied]"),
        "{text}"
    );
    assert!(
        !text.contains("10.0.0.9"),
        "unchanged neighbors must not appear: {text}"
    );
    assert!(
        text.ends_with("Plan: 1 to add, 1 to change · 1 session will reset\n"),
        "{text}"
    );
}

#[test]
fn config_diff_json_changes_have_stable_field_shape() {
    let mut old = parse(valid_toml()).unwrap();
    *old.neighbors = vec![test_neighbor("10.0.0.2", 65002)];
    old.neighbors[0].hold_time = Some(90);
    let mut new = old.clone();
    new.neighbors[0].hold_time = Some(30);
    new.neighbors[0].description = Some("edge".to_string());

    let diff = super::diff_config(&old, &new);
    let json = super::config_diff_json_value(&diff);

    let changes = &json["reload_applied"]["neighbors"]["changed"][0]["changes"];
    // describe order: description before hold_time.
    assert_eq!(changes[0]["field"], "description");
    assert_eq!(changes[0]["old"], serde_json::Value::Null);
    assert_eq!(changes[0]["new"], "edge");
    assert_eq!(changes[0]["impact"], "hot_applied");
    assert_eq!(changes[1]["field"], "hold_time");
    assert_eq!(changes[1]["old"], 90);
    assert_eq!(changes[1]["new"], 30);
    assert_eq!(changes[1]["impact"], "session_reset");

    assert_eq!(json["summary"]["neighbors_added"], 0);
    assert_eq!(json["summary"]["neighbors_changed"], 1);
    assert_eq!(json["summary"]["neighbors_removed"], 0);
    assert_eq!(json["summary"]["sessions_will_reset"], 1);
    assert_eq!(json["summary"]["restart_required"], false);
}

#[test]
fn config_diff_summary_line_covers_restart_and_no_reset_cases() {
    // Hot-applied-only change: no session resets expected.
    let mut old = parse(valid_toml()).unwrap();
    *old.neighbors = vec![test_neighbor("10.0.0.2", 65002)];
    let mut new = old.clone();
    new.neighbors[0].description = Some("edge".to_string());
    let diff = super::diff_config(&old, &new);
    let text = super::format_config_diff_with_style(&diff, &super::ConfigDiffTextStyle::default());
    assert!(
        text.ends_with("Plan: 1 to change · no session resets expected\n"),
        "{text}"
    );

    // Restart-required change ([inbound_admission]): the summary names the restart
    // and makes no "no resets" claim.
    let mut new = old.clone();
    new.inbound_admission.enabled = true;
    let diff = super::diff_config(&old, &new);
    let text = super::format_config_diff_with_style(&diff, &super::ConfigDiffTextStyle::default());
    assert!(
        text.ends_with("Plan: no neighbor changes · daemon restart required for some changes\n"),
        "{text}"
    );
    assert!(!text.contains("no session resets expected"), "{text}");
}

#[test]
fn tcp_ao_debug_redacts_key() {
    let tcp_ao = TcpAoConfig {
        key: "secret".into(),
        send_id: 1,
        recv_id: 1,
        algorithm: "hmac(sha256)".into(),
        preferred: false,
        deprecated: false,
    };

    let rendered = format!("{tcp_ao:?}");

    assert!(rendered.contains("<redacted>"));
    assert!(!rendered.contains("secret"));
}

// ── Config diff tests ────────────────────────────────────────────────

#[test]
fn diff_config_identical_has_no_changes() {
    let config = parse(valid_toml()).unwrap();
    let diff = super::diff_config(&config, &config);
    assert!(!diff.has_any_changes());
}

#[test]
fn added_internal_neighbor_preview_uses_running_asn_until_restart() {
    let old = parse(valid_toml()).unwrap();
    let mut candidate = valid_toml().replace("asn = 65001", "asn = 65003");
    candidate.push_str(
        r#"
[[neighbors]]
address = "10.0.0.3"
remote_asn = "internal"
"#,
    );
    let new = parse(&candidate).unwrap();
    let diff = super::diff_config(&old, &new);
    assert!(diff.has_restart_required_changes());
    assert_eq!(diff.neighbors.added[0].remote_asn, old.global.asn);
    assert!(super::format_config_diff(&diff).contains("10.0.0.3 (AS 65001)"));
    let document = super::config_diff_json_value(&diff);
    assert_eq!(
        document["reload_applied"]["neighbors"]["added"][0]["remote_asn"],
        65001
    );
}

#[test]
fn diff_config_neighbor_added() {
    let old = parse(valid_toml()).unwrap();
    let new_toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
description = "peer-1"
hold_time = 90

[[neighbors]]
address = "10.0.0.3"
remote_asn = 65003
"#;
    let new = parse(new_toml).unwrap();
    let diff = super::diff_config(&old, &new);
    assert!(diff.has_any_changes());
    assert_eq!(diff.neighbors.added.len(), 1);
    assert_eq!(diff.neighbors.added[0].address, "10.0.0.3");
    assert_eq!(diff.neighbors.added[0].remote_asn, 65003);
    assert_eq!(diff.neighbors.added[0].remote_asn_mode, "numeric");
    assert_eq!(diff.neighbors.removed.len(), 0);
    assert!(diff.neighbors.changed.is_empty());
}

#[test]
fn diff_config_neighbor_removed() {
    let old = parse(valid_toml()).unwrap();
    let new_toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"
"#;
    let new = parse(new_toml).unwrap();
    let diff = super::diff_config(&old, &new);
    assert!(diff.has_any_changes());
    assert_eq!(diff.neighbors.removed.len(), 1);
    assert_eq!(diff.neighbors.removed[0], "10.0.0.2");
}

#[test]
fn diff_config_neighbor_changed() {
    let old = parse(valid_toml()).unwrap();
    let new_toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
description = "peer-1"
hold_time = 45
"#;
    let new = parse(new_toml).unwrap();
    let diff = super::diff_config(&old, &new);
    assert!(diff.has_any_changes());
    assert_eq!(diff.neighbors.changed.len(), 1);
    assert_eq!(diff.neighbors.changed[0].address, "10.0.0.2");
    assert!(
        diff.neighbors.changed[0]
            .changes
            .iter()
            .any(|c| c.render().contains("hold_time"))
    );
}

#[test]
fn diff_config_global_change_flags_restart() {
    let old = parse(valid_toml()).unwrap();
    let new_toml = r#"
[global]
asn = 65001
router_id = "10.0.0.99"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
description = "peer-1"
hold_time = 90
"#;
    let new = parse(new_toml).unwrap();
    let diff = super::diff_config(&old, &new);
    assert!(diff.has_any_changes());
    assert!(diff.global_changed);
    assert!(!diff.rpki_changed);
}

#[test]
fn warm_cache_checkpoint_toggle_is_restart_required_and_defaults_off() {
    let old = parse(valid_toml()).unwrap();
    assert!(!old.global.warm_cache_checkpoint_on_shutdown);
    let new_toml = valid_toml().replace(
        "listen_port = 179\n",
        "listen_port = 179\nwarm_cache_checkpoint_on_shutdown = true\n",
    );
    let new = parse(&new_toml).unwrap();
    let diff = super::diff_config(&old, &new);

    assert!(new.global.warm_cache_checkpoint_on_shutdown);
    assert!(diff.global_changed);
    assert!(diff.has_restart_required_changes());
    assert!(!diff.has_reload_applied_changes());
}

#[test]
fn diff_config_honor_graceful_shutdown_only_is_reload_applied_not_restart_required() {
    let old = parse(valid_toml()).unwrap();
    let new_toml = valid_toml().replace(
        "listen_port = 179\n",
        "listen_port = 179\nhonor_graceful_shutdown = true\n",
    );
    let new = parse(&new_toml).unwrap();
    let diff = super::diff_config(&old, &new);

    assert!(
        !diff.global_changed,
        "hot-applied honor_graceful_shutdown must not set the coarse restart bucket"
    );
    assert!(diff.honor_graceful_shutdown_changed);
    assert!(!diff.has_restart_required_changes());
    assert!(diff.has_reload_applied_changes());
}

#[test]
fn diff_config_honor_blackhole_only_is_reload_applied_not_restart_required() {
    let old = parse(valid_toml()).unwrap();
    let new_toml = valid_toml().replace(
        "listen_port = 179\n",
        "listen_port = 179\nhonor_blackhole = true\n",
    );
    let new = parse(&new_toml).unwrap();
    let diff = super::diff_config(&old, &new);

    assert!(
        !diff.global_changed,
        "hot-applied honor_blackhole must not set the coarse restart bucket"
    );
    assert!(!diff.blackhole_fib_discard_changed);
    assert!(diff.honor_blackhole_changed);
    assert!(!diff.has_restart_required_changes());
    assert!(diff.has_reload_applied_changes());
}

#[test]
fn diff_config_role_change_is_reload_applied() {
    let old = parse(valid_toml()).unwrap();
    let new_toml = valid_toml().replace(
        "hold_time = 90\n",
        "hold_time = 90\nrole = \"provider\"\nstrict_role = true\n",
    );
    let new = parse(&new_toml).unwrap();
    let diff = super::diff_config(&old, &new);

    assert!(
        diff.has_reload_applied_changes(),
        "PeerManager applies Role capability changes by reconfiguring the peer session"
    );
    assert!(
        diff.neighbors
            .changed
            .iter()
            .any(|summary| summary.address == "10.0.0.2"
                && summary
                    .changes
                    .iter()
                    .any(|change| change.render().contains("role"))
                && summary
                    .changes
                    .iter()
                    .any(|change| change.render().contains("strict_role"))),
        "neighbor details must explain role/strict_role drift: {:?}",
        diff.neighbors.changed
    );
}

#[test]
fn diff_config_peer_group_added() {
    let old = parse(valid_toml()).unwrap();
    let new_toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
description = "peer-1"
hold_time = 90

[peer_groups.upstream]
hold_time = 30
"#;
    let new = parse(new_toml).unwrap();
    let diff = super::diff_config(&old, &new);
    assert!(diff.has_any_changes());
    assert_eq!(diff.peer_groups.added, vec!["upstream"]);
}

#[test]
fn diff_config_policy_definition_added() {
    let old = parse(valid_toml()).unwrap();
    let new_toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
description = "peer-1"
hold_time = 90

[policy.definitions.reject-bogons]
default_action = "permit"

[[policy.definitions.reject-bogons.statements]]
action = "deny"
prefix = "0.0.0.0/0"
"#;
    let new = parse(new_toml).unwrap();
    let diff = super::diff_config(&old, &new);
    assert!(diff.has_any_changes());
    assert_eq!(diff.policy.definitions_added, vec!["reject-bogons"]);
}

#[test]
fn diff_config_json_serializes() {
    let old = parse(valid_toml()).unwrap();
    let diff = super::diff_config(&old, &old);
    let json = serde_json::to_string(&diff).unwrap();
    assert!(json.contains("\"global_changed\":false"));
    // EVPN-instance drift must appear in the serialized diff so JSON
    // consumers (CI guards, dashboards) can act on it.
    assert!(
        json.contains("\"evpn_instances_changed\":false"),
        "expected evpn_instances_changed in serialized diff: {json}"
    );
    assert!(
        json.contains("\"honor_graceful_shutdown_changed\":false"),
        "expected honor_graceful_shutdown_changed in serialized diff: {json}"
    );
    assert!(
        json.contains("\"honor_blackhole_changed\":false"),
        "expected honor_blackhole_changed in serialized diff: {json}"
    );
    assert!(
        json.contains("\"evpn_ip_vrfs_changed\":false"),
        "expected evpn_ip_vrfs_changed in serialized diff: {json}"
    );
    assert!(
        json.contains("\"ethernet_segments_changed\":false"),
        "expected ethernet_segments_changed in serialized diff: {json}"
    );
    assert!(
        json.contains("\"fib_tables_changed\":false"),
        "expected fib_tables_changed in serialized diff: {json}"
    );
    assert!(
        json.contains("\"apply_bum_enforcement_changed\":false"),
        "expected apply_bum_enforcement_changed in serialized diff: {json}"
    );
    assert!(
        json.contains("\"blackhole_fib_discard_changed\":false"),
        "expected blackhole_fib_discard_changed in serialized diff: {json}"
    );
}

#[test]
fn diff_peer_group_changes_detects_field_diffs() {
    let old = PeerGroupConfig {
        hold_time: Some(90),
        send_hold_time: None,
        ..Default::default()
    };
    let new = PeerGroupConfig {
        hold_time: Some(45),
        send_hold_time: None,
        ..Default::default()
    };
    let changes = super::describe_peer_group_changes(&old, &new);
    assert_eq!(changes.len(), 1);
    assert!(changes[0].render().contains("hold_time"));
    assert!(changes[0].render().contains("90"));
    assert!(changes[0].render().contains("45"));
}

#[test]
fn diff_peer_group_bfd_is_summarized_and_hot_applied() {
    let old = PeerGroupConfig::default();
    let new = PeerGroupConfig {
        bfd: Some(BfdConfig {
            profile: "fast".into(),
            enabled: true,
            strict: true,
            multihop: false,
        }),
        ..Default::default()
    };
    for (before, after) in [(&old, &new), (&new, &old)] {
        let changes = super::describe_peer_group_changes(before, after);
        assert_eq!(
            serde_json::to_value(&changes).unwrap(),
            serde_json::json!([{
                "field": "bfd", "old": null, "new": null, "impact": "hot_applied"
            }])
        );
        assert!(changes[0].render().contains("bfd: <changed>"));
        assert!(
            changes[0]
                .render()
                .contains("strict BFD may stop BGP until Up")
        );
        assert!(super::peer_group_change_hot_applicable(before, after));
    }
}

#[test]
fn diff_strict_bfd_warns_about_admission_without_forcing_session_replacement() {
    let old = parse(valid_toml()).unwrap().neighbors.remove(0);
    let mut new = old.clone();
    new.bfd = Some(BfdConfig {
        profile: "fast".into(),
        enabled: true,
        strict: true,
        multihop: false,
    });
    for (before, after) in [(&old, &new), (&new, &old)] {
        let changes = super::describe_neighbor_changes(before, after);
        assert_eq!(changes.len(), 1);
        assert!(
            changes[0]
                .render()
                .contains("strict BFD may stop BGP until Up")
        );
        assert!(super::neighbor_change_hot_applicable(before, after));
        assert_eq!(
            changes[0].impact,
            Some(super::ConfigFieldImpact::HotApplied)
        );
    }
}

/// Policy-only edits are reload-applied (per-named definitions
/// flow through `apply_policy_change_owned` on SIGHUP).
#[test]
fn diff_config_named_policy_only_is_reload_applied() {
    let old = parse(valid_toml()).unwrap();
    let new_toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
description = "peer-1"
hold_time = 90

[policy.definitions.new-policy]
default_action = "deny"
"#;
    let new = parse(new_toml).unwrap();
    let diff = super::diff_config(&old, &new);
    assert!(diff.has_any_changes());
    assert!(
        diff.has_reload_applied_changes(),
        "named policy add must be reload-applied"
    );
    assert!(
        !diff.has_informational_changes(),
        "named policy edits no longer fall in the informational bucket"
    );
}

#[test]
fn reload_matrix_documents_every_neighbor_field() {
    let matrix = load_reload_matrix();
    let section = reload_matrix_section(&matrix, "## `[[neighbors]]`", "## `[peer_groups.<name>]`");
    for field in RELOAD_MATRIX_NEIGHBOR_FIELDS {
        let needle = format!("`{field}`");
        assert!(
            section.contains(&needle),
            "Neighbor field {needle} is in RELOAD_MATRIX_NEIGHBOR_FIELDS \
             (src/config/tests/mod.rs) but absent from docs/reference/reload-matrix.md. \
             Either add a row for it in the [[neighbors]] section of the \
             matrix, or remove the entry from the list."
        );
    }
}

#[test]
fn reload_matrix_documents_every_peer_group_field() {
    let matrix = load_reload_matrix();
    let section = reload_matrix_section(
        &matrix,
        "## `[peer_groups.<name>]`",
        "## `[[dynamic_neighbors]]`",
    );
    for field in RELOAD_MATRIX_PEER_GROUP_FIELDS {
        let needle = format!("`{field}`");
        assert!(
            section.contains(&needle),
            "PeerGroupConfig field {needle} is in \
             RELOAD_MATRIX_PEER_GROUP_FIELDS (src/config/tests/mod.rs) but \
             absent from docs/reference/reload-matrix.md. Either add a row for it \
             in the [[peer_groups]] section of the matrix, or remove the \
             entry from the list."
        );
    }
}

/// The name-coverage tests above only prove a field *appears* in the
/// matrix. This one pins the CLASS column (live vs restart-required) for
/// the knobs where the class is load-bearing — a docs-vs-reality drift on
/// these actively misleads an operator about whether a SIGHUP suffices.
///
/// `log_level` is now genuinely live (re-applied on SIGHUP via the
/// telemetry tracing reload handle), so the doc claim is finally true; if
/// someone regresses it back to inert and re-marks the row restart-required
/// (or vice versa) this fails. `tcp_ao` pins its deliberately narrow SIGHUP
/// exception: add-only install, observation-gated selection, and deletion of
/// deprecated unselected keys are live, while key edits and selected or
/// nondeprecated-key deletion remain restart-required. `bfd` pins member
/// reconciliation as reload-applied. `ebgp_requires_policy` pins the ADR-0112
/// RFC 8212 enforcement mode: re-marking it live would tell operators a SIGHUP can flip
/// import and export on every EBGP session, which the reload path refuses.
#[test]
fn reload_matrix_pins_load_bearing_field_classes() {
    let matrix = load_reload_matrix();
    for (field, class_cell) in [
        ("log_level", "| live |"),
        (
            "tcp_ao",
            "| live (ordered rotation generations) / otherwise restart-required |",
        ),
        ("bfd", "| reload-applied |"),
        ("[evpn_core_isolation]", "| coordinator-gated |"),
        ("ebgp_requires_policy", "| restart-required |"),
        ("validation", "| restart-required |"),
        ("next_hop_tracking", "| restart-required |"),
        ("log_format", "| restart-required |"),
    ] {
        let rows = reload_matrix_rows_for(&matrix, field);
        assert!(
            !rows.is_empty(),
            "no reload-matrix table row found for `{field}`"
        );
        for row in rows {
            assert!(
                row.contains(class_cell),
                "reload-matrix class drift: the row for `{field}` must be \
                 classed `{class_cell}` (load-bearing: it tells operators \
                 whether SIGHUP is enough). Row reads: {row}"
            );
        }
    }

    let cap_rows = reload_matrix_rows_for(&matrix, "gr_peer_restart_time_max");
    assert_eq!(
        cap_rows.len(),
        2,
        "the GR peer restart cap must have neighbor and peer-group rows"
    );
    assert!(
        cap_rows[0].contains("| live |"),
        "the neighbor cap is hot-applied in place: {}",
        cap_rows[0]
    );
    assert!(
        cap_rows[1].contains("| live |"),
        "an all-hot peer-group cap edit hot-applies to static and dynamic \
         members in place: {}",
        cap_rows[1]
    );

    // Fast external failover: the neighbor and peer-group opt-outs are read at
    // event time (live, no session reset); the global default is pinned.
    let ffo_rows = reload_matrix_rows_for(&matrix, "fast_external_failover");
    assert_eq!(
        ffo_rows.len(),
        3,
        "fast_external_failover needs neighbor, peer-group and global rows"
    );
    assert!(ffo_rows[0].contains("| live |"), "{}", ffo_rows[0]);
    assert!(ffo_rows[1].contains("| live |"), "{}", ffo_rows[1]);
    assert!(
        ffo_rows[2].contains("| restart-required |"),
        "{}",
        ffo_rows[2]
    );
    assert_eq!(
        config_field_impact("fast_external_failover").map(|(impact, _)| impact),
        Some(ConfigFieldImpact::HotApplied)
    );

    // ADR-0113: the outbound maxima are hot-applied at field level, so a
    // maxima-only peer-group edit is an all-`live` change set and must not
    // be documented as a session reset on either row.
    for field in [
        "max_prefixes_out_ipv4_unicast",
        "max_prefixes_out_ipv6_unicast",
    ] {
        let rows = reload_matrix_rows_for(&matrix, field);
        assert_eq!(
            rows.len(),
            2,
            "`{field}` must have neighbor and peer-group rows"
        );
        for row in rows {
            assert!(
                row.contains("| live |"),
                "an outbound maximum hot-applies in place on both the \
                 neighbor and the peer-group path: {row}"
            );
        }
        assert_eq!(
            config_field_impact(field).map(|(impact, _)| impact),
            Some(ConfigFieldImpact::HotApplied),
            "`{field}` must classify as hot-applied, or the maxima-only \
             peer-group edit falls back to the ADR-0081 reshape"
        );
    }

    // The predicate the peer-group apply path consults, driven directly:
    // a maxima-only group edit must take the in-place cohort path.
    let old_group = PeerGroupConfig {
        max_prefixes_out_ipv4_unicast: std::num::NonZeroU32::new(8),
        ..Default::default()
    };
    let new_group = PeerGroupConfig {
        max_prefixes_out_ipv4_unicast: std::num::NonZeroU32::new(64),
        ..old_group.clone()
    };
    assert!(
        peer_group_change_hot_applicable(&old_group, &new_group),
        "a peer-group outbound-maximum edit must hot-apply in place"
    );
}

#[test]
fn diff_config_flags_flowspec_validation_as_restart_required() {
    let off = parse(valid_toml()).unwrap();
    let mut enabled = off.clone();
    enabled.flowspec.validation = FlowSpecValidationMode::Rfc9117;
    for (old, new) in [(&off, &enabled), (&enabled, &off)] {
        let diff = diff_config(old, new);
        assert!(diff.flowspec_changed);
        assert!(diff.has_restart_required_changes());
        assert!(diff.has_any_changes());
        assert!(!diff.has_reload_applied_changes());
        assert!(!diff.has_informational_changes());
        assert_eq!(
            config_diff_json_value(&diff)["restart_required"]["flowspec_changed"],
            true
        );
        let text = format_config_diff_with_style(&diff, &ConfigDiffTextStyle::default());
        assert!(text.contains("[flowspec]"), "{text}");
        let class = classify_config_transaction_v1(&diff);
        assert!(!class.is_committable());
        assert_eq!(class.supported_sections.len(), 0);
        assert_eq!(class.restart_required_sections, ["[flowspec]"]);
    }
}

/// Restart-required `[global]` edits are named field by field, with old and
/// new values, on every diff surface: the JSON `global_changes`, the human
/// diff, and the v1 transaction's `restart_required_sections`. The section
/// token `[global]` stays for consumers that match it.
#[test]
fn global_restart_required_edits_name_each_field_with_values() {
    let old = parse(valid_toml()).unwrap();
    let mut new = old.clone();
    new.global.router_id = "10.0.0.9".to_string();
    new.global.cluster_id = Some("10.255.0.1".to_string());
    new.global.telemetry.log_format = LogFormatConfig::Text;

    let diff = super::diff_config(&old, &new);
    assert!(diff.global_changed);
    let named: Vec<(&str, serde_json::Value, serde_json::Value)> = diff
        .global_changes
        .iter()
        .map(|change| {
            (
                change.field.as_ref(),
                change.old.clone(),
                change.new.clone(),
            )
        })
        .collect();
    assert_eq!(
        named,
        vec![
            (
                "cluster_id",
                serde_json::Value::Null,
                serde_json::json!("10.255.0.1")
            ),
            (
                "router_id",
                serde_json::json!("10.0.0.1"),
                serde_json::json!("10.0.0.9")
            ),
            (
                "telemetry.log_format",
                serde_json::json!("json"),
                serde_json::json!("text")
            ),
        ]
    );

    let json = super::config_diff_json_value(&diff);
    assert_eq!(json["restart_required"]["global_changed"], true);
    assert_eq!(json["global_changes"][1]["field"], "router_id");
    assert_eq!(json["global_changes"][1]["new"], "10.0.0.9");

    let text = super::format_config_diff_with_style(&diff, &super::ConfigDiffTextStyle::default());
    for line in [
        "[global] changed",
        "cluster_id: (unset) → 10.255.0.1",
        "router_id: 10.0.0.1 → 10.0.0.9",
        "telemetry.log_format: json → text",
    ] {
        assert!(text.contains(line), "missing {line:?}: {text}");
    }

    assert!(
        diff.global_changes
            .iter()
            .all(|change| change.impact == Some(ConfigFieldImpact::RestartRequired)),
        "{:?}",
        diff.global_changes
    );
    assert_eq!(json["global_changes"][1]["impact"], "restart_required");

    // The transaction receipt lists names only: clients join the list with
    // ", ", so an entry must never carry a value.
    let class = super::classify_config_transaction_v1(&diff);
    assert_eq!(
        class.restart_required_sections,
        vec![
            "[global]",
            "[global].cluster_id",
            "[global].router_id",
            "[global].telemetry.log_format",
        ]
    );
}

/// If the structs differ but the leaf walk names no field, the report keeps
/// one summarized `[global]` entry instead of going empty.
#[test]
fn global_change_without_a_named_leaf_is_still_reported() {
    let same = serde_json::json!({"router_id": "10.0.0.1"});
    let changes = super::global_leaf_changes(&same, &same);
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].field, "[global]");
    assert_eq!(changes[0].render(), "[global]: <changed>");
    assert_eq!(changes[0].impact, Some(ConfigFieldImpact::RestartRequired));
}

/// A control character in a value is escaped, so it cannot split a diff or
/// log line.
#[test]
fn global_field_values_escape_control_characters() {
    let old = parse(valid_toml()).unwrap();
    let mut new = old.clone();
    new.global.runtime_state_dir = "/var/lib/a\nb".to_string();
    let changes = super::global_restart_required_changes(&old.global, &new.global);
    let rendered = changes[0].render();
    assert!(rendered.ends_with("/var/lib/a\\nb"), "{rendered}");
    assert!(!rendered.contains('\n'), "{rendered}");
}

#[test]
fn worker_threads_zero_and_omission_need_no_restart() {
    let unset = parse(valid_toml()).unwrap();
    let mut zero = unset.clone();
    zero.global.worker_threads = Some(0);
    let mut fixed = unset.clone();
    fixed.global.worker_threads = Some(2);
    for (old, new) in [(&unset, &zero), (&zero, &unset)] {
        let diff = super::diff_config(old, new);
        assert!(!diff.has_actionable_changes());
        assert!(super::classify_config_transaction_v1(&diff).is_noop());
        assert!(super::diff_config(old, &fixed).has_restart_required_changes());
        assert!(super::diff_config(&fixed, new).has_restart_required_changes());
    }
}

/// The diff and the SIGHUP reload ERROR share one `[global]` comparator, and
/// it leaves out the knobs reported on their own terms. Each row
/// edits one field: a restart-required one must be named by the comparator;
/// an exempt one must be absent from it and raise its own diff flag instead.
#[test]
fn global_restart_required_comparator_exempts_separately_reported_knobs() {
    type Edit = fn(&mut Global);
    type Flag = fn(&ConfigDiff) -> bool;
    let restart_required: [(&str, Edit); 6] = [
        ("router_id", |g| g.router_id = "10.0.0.9".to_string()),
        ("listen_port", |g| g.listen_port = 1179),
        ("cluster_id", |g| {
            g.cluster_id = Some("10.255.0.1".to_string());
        }),
        ("max_as_path_length", |g| g.max_as_path_length = 64),
        ("telemetry.log_format", |g| {
            g.telemetry.log_format = LogFormatConfig::Text;
        }),
        ("next_hop_tracking", |g| {
            g.next_hop_tracking.ipv4 = vec!["10.239.0.0/24".to_string()];
        }),
    ];
    let exempt: [(&str, Edit, Flag); 9] = [
        (
            "honor_graceful_shutdown",
            |g| g.honor_graceful_shutdown = !g.honor_graceful_shutdown,
            |d| d.honor_graceful_shutdown_changed,
        ),
        (
            "honor_blackhole",
            |g| g.honor_blackhole = !g.honor_blackhole,
            |d| d.honor_blackhole_changed,
        ),
        (
            "install_blackhole_discard",
            |g| g.install_blackhole_discard = !g.install_blackhole_discard,
            |d| d.blackhole_fib_discard_changed,
        ),
        (
            "allow_blackhole_broad_prefixes",
            |g| g.allow_blackhole_broad_prefixes = !g.allow_blackhole_broad_prefixes,
            |d| d.blackhole_fib_discard_changed,
        ),
        (
            "blackhole_discard_max_active",
            |g| g.blackhole_discard_max_active = Some(7),
            |d| d.blackhole_fib_discard_changed,
        ),
        (
            "blackhole_discard_install_rate_per_minute",
            |g| g.blackhole_discard_install_rate_per_minute = Some(7),
            |d| d.blackhole_fib_discard_changed,
        ),
        (
            "blackhole_discard_install_burst",
            |g| g.blackhole_discard_install_burst = Some(7),
            |d| d.blackhole_fib_discard_changed,
        ),
        (
            "dynamic_neighbor_limit",
            |g| g.dynamic_neighbor_limit = Some(7),
            |d| d.dynamic_neighbor_limit_changed,
        ),
        (
            "ebgp_requires_policy",
            |g| g.ebgp_requires_policy = Some(true),
            |d| d.ebgp_requires_policy_changed,
        ),
    ];

    let old = parse(valid_toml()).unwrap();
    for (field, edit) in restart_required {
        let mut new = old.clone();
        edit(&mut new.global);
        let changes = super::global_restart_required_changes(&old.global, &new.global);
        let names: Vec<&str> = changes.iter().map(|c| c.field.as_ref()).collect();
        assert_eq!(names, vec![field], "restart-required edit {field}");
        let diff = super::diff_config(&old, &new);
        assert!(diff.global_changed, "{field}");
        assert!(diff.has_restart_required_changes(), "{field}");
    }
    for (field, edit, own_flag) in exempt {
        let mut new = old.clone();
        edit(&mut new.global);
        assert_ne!(old.global, new.global, "row {field} must edit something");
        assert!(
            super::global_restart_required_changes(&old.global, &new.global).is_empty(),
            "{field} is reported on its own terms, not in the [global] bucket"
        );
        let diff = super::diff_config(&old, &new);
        assert!(!diff.global_changed, "{field}");
        assert!(own_flag(&diff), "{field} must raise its own diff flag");
    }
}

fn restart_section_fixture() -> Config {
    let sections = r#"
[rpki]
max_records_per_cache = 500
max_records_total = 1000
local_revalidation = true
rank_by_validation = true

[[rpki.cache_servers]]
address = "192.0.2.1:3323"
md5_password = "private-marker-md5"

[[rpki.cache_servers]]
address = "192.0.2.2:3323"
max_expire_interval = 9000
[rpki.cache_servers.tcp_ao]
key = "private-marker-ao"
send_id = 1
recv_id = 2
algorithm = "hmac(sha256)"

[bmp]
sys_name = "private-marker-name"
sys_descr = "private-marker-description"
[[bmp.collectors]]
address = "192.0.2.3:11019"

[mrt]
output_dir = "/var/private-marker-dir"
file_prefix = "private-marker-prefix"
max_files = 3
"#;
    parse(&format!("{}{sections}", valid_toml())).unwrap()
}

#[test]
fn restart_section_diffs_name_nested_fields_and_withhold_sensitive_values() {
    let absent = parse(valid_toml()).unwrap();
    let present = restart_section_fixture();
    for (old, new) in [(&absent, &present), (&present, &absent)] {
        let diff = super::diff_config(old, new);
        let json = super::config_diff_json_value(&diff);
        let text =
            super::format_config_diff_with_style(&diff, &super::ConfigDiffTextStyle::default());
        let class = super::classify_config_transaction_v1(&diff);
        let names = class.restart_required_sections;
        for (section, fields) in [("rpki", &diff.rpki_changes), ("mrt", &diff.mrt_changes)] {
            assert!(names.contains(&format!("[{section}]")));
            for change in fields {
                assert!(names.contains(&format!("[{section}].{}", change.field)));
                assert!(text.contains(&change.render()));
                assert_eq!(change.impact, Some(ConfigFieldImpact::RestartRequired));
            }
        }
        assert!(class.supported_sections.contains(&"[bmp]".to_string()));
        assert!(diff.bmp_changed);
        assert_eq!(json["reload_applied"]["bmp_changed"], true);
        assert!(json["restart_required"]["bmp_changed"].is_null());
        for change in &diff.bmp_changes {
            assert!(!names.iter().any(|name| name.starts_with("[bmp]")));
            assert!(text.contains(&change.render()));
            assert_eq!(change.impact, Some(ConfigFieldImpact::HotApplied));
        }
        for (section, field) in [
            ("rpki", "cache_servers[0].md5_password"),
            ("rpki", "cache_servers[1].tcp_ao[0].key"),
            ("bmp", "sys_name"),
            ("bmp", "sys_descr"),
            ("mrt", "output_dir"),
            ("mrt", "file_prefix"),
        ] {
            let entry = json[format!("{section}_changes")]
                .as_array()
                .unwrap()
                .iter()
                .find(|e| e["field"] == field)
                .unwrap();
            assert!(entry["old"].is_null() && entry["new"].is_null());
            assert!(text.contains(&format!("{field}: <changed>")));
        }
        assert!(!json.to_string().contains("private-marker"));
        assert!(!text.contains("private-marker"));
        assert!(!names.join(" ").contains("private-marker"));
    }
}

#[test]
fn restart_section_diff_prints_classified_values() {
    let absent = parse(valid_toml()).unwrap();
    let present = restart_section_fixture();
    let additions = super::config_diff_json_value(&super::diff_config(&absent, &present));
    let expected = serde_json::json!({
        "rpki_changes": {
            "local_revalidation": true, "rank_by_validation": true, "max_records_per_cache": 500, "max_records_total": 1000,
            "cache_servers[0].address": "192.0.2.1:3323",
            "cache_servers[0].refresh_interval": 3600, "cache_servers[0].retry_interval": 600,
            "cache_servers[0].expire_interval": 7200, "cache_servers[1].max_expire_interval": 9000,
            "cache_servers[1].tcp_ao[0].send_id": 1, "cache_servers[1].tcp_ao[0].recv_id": 2,
            "cache_servers[1].tcp_ao[0].algorithm": "hmac(sha256)",
            "cache_servers[1].tcp_ao[0].preferred": false,
            "cache_servers[1].tcp_ao[0].deprecated": false
        },
        "bmp_changes": {
            "collectors[192.0.2.3:11019].address": "192.0.2.3:11019",
            "collectors[192.0.2.3:11019].reconnect_interval": 30, "collectors[192.0.2.3:11019].monitor": ["rib_in_pre"],
            "collectors[192.0.2.3:11019].version": 3, "collectors[192.0.2.3:11019].on_identity_conflict": "refuse"
        },
        "mrt_changes": {"dump_interval": 7200, "compress": false, "max_files": 3}
    });
    for (section, fields) in expected.as_object().unwrap() {
        for (field, value) in fields.as_object().unwrap() {
            let entry = additions[section]
                .as_array()
                .unwrap()
                .iter()
                .find(|e| e["field"].as_str() == Some(field.as_str()))
                .unwrap();
            assert!(entry["old"].is_null(), "{field}");
            assert_eq!(&entry["new"], value, "{field}");
        }
    }
}

#[test]
fn rpki_key_only_rotation_is_named_without_disclosing_either_value() {
    let base = r#"[[cache_servers]]
address = "192.0.2.1:3323"
[[cache_servers.tcp_ao]]
key = "first-marker"
algorithm = "hmac(sha256)"
send_id = 1
recv_id = 1
[[cache_servers.tcp_ao]]
key = "before-marker"
algorithm = "hmac(sha256)"
send_id = 2
recv_id = 2"#;
    let old: RpkiConfig = toml::from_str(base).unwrap();
    let new: RpkiConfig = toml::from_str(&base.replace("before-marker", "after-marker")).unwrap();
    let changes = super::rpki_restart_required_changes(Some(&old), Some(&new));
    assert_eq!(changes.len(), 1);
    assert_eq!(
        changes[0].render(),
        "cache_servers[0].tcp_ao[1].key: <changed>"
    );
    assert!(changes[0].old.is_null() && changes[0].new.is_null());
    assert!(super::rpki_restart_required_changes(Some(&new), Some(&new)).is_empty());
}

#[test]
fn listener_credential_paths_are_redacted_on_add_edit_and_removal() {
    let absent = serde_json::json!({"telemetry": {"grpc_tcp": null, "grpc_uds": null}});
    let listener = |marker| {
        serde_json::json!({"telemetry": {
            "grpc_tcp": {
                "address": "192.0.2.4:50051",
                "token_file": marker, "tls_key_file": marker, "tls_cert_file": marker,
                "tls_client_ca_file": marker, "tls_client_crl_file": marker
            },
            "grpc_uds": {"token_file": marker}
        }})
    };
    let old = listener("/old/private-marker");
    let new = listener("/new/private-marker");
    for (a, b) in [(&absent, &old), (&old, &new), (&new, &absent)] {
        let changes = super::global_leaf_changes(a, b);
        for listener in ["telemetry.grpc_tcp", "telemetry.grpc_uds"] {
            assert_eq!(
                changes.iter().any(|c| c.field == listener),
                a == &absent || b == &absent
            );
        }
        for field in [
            "telemetry.grpc_tcp.token_file",
            "telemetry.grpc_tcp.tls_key_file",
            "telemetry.grpc_tcp.tls_cert_file",
            "telemetry.grpc_tcp.tls_client_ca_file",
            "telemetry.grpc_tcp.tls_client_crl_file",
            "telemetry.grpc_uds.token_file",
        ] {
            let change = changes.iter().find(|c| c.field == field).unwrap();
            assert!(change.old.is_null() && change.new.is_null());
            assert_eq!(change.render(), format!("{field}: <changed>"));
        }
        assert!(
            !serde_json::to_string(&changes)
                .unwrap()
                .contains("private-marker")
        );
    }
}

// ---- #4257 round-2 probes and regressions ----

fn secure_toml(neighbor_extra: &str, groups: &str) -> String {
    format!(
        r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[peer_groups.plain]
hold_time = 90
{groups}
[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
{neighbor_extra}
"#
    )
}

/// AO -> MD5-via-group migration on one SIGHUP: the held AO add must keep the
/// live group, or the pinned candidate would inherit MD5 next to AO.
#[test]
fn tcp_ao_pin_keeps_peer_group_for_group_md5_migration() {
    let live = parse(&secure_toml(
        "peer_group = \"plain\"\ntcp_ao = { key = \"prior-key\", send_id = 1, recv_id = 1, algorithm = \"hmac(sha256)\" }",
        "",
    ))
    .unwrap();
    let mut candidate = parse(&secure_toml(
        "peer_group = \"md5group\"\ndescription = \"edited\"",
        "[peer_groups.md5group]\nhold_time = 90\nmd5_password = \"group-md5\"\n",
    ))
    .unwrap();
    assert_eq!(
        super::pin_tcp_ao_startup_only_runtime(&mut candidate, &live).neighbors,
        1
    );
    let neighbor = &candidate.neighbors[0];
    assert_eq!(neighbor.peer_group.as_deref(), Some("plain"));
    assert!(neighbor.tcp_ao.is_some());
    assert_eq!(neighbor.description.as_deref(), Some("edited"));
    candidate
        .validate()
        .expect("the pinned AO neighbor stays in its live non-MD5 group");
}

/// AO -> direct MD5 migration: the pin keeps AO, so it must keep the live
/// (absent) `md5_password`.
#[test]
fn tcp_ao_pin_keeps_md5_absent_for_direct_md5_migration() {
    let live = parse(&secure_toml(
        "tcp_ao = { key = \"prior-key\", send_id = 1, recv_id = 1, algorithm = \"hmac(sha256)\" }",
        "",
    ))
    .unwrap();
    let mut candidate = parse(&secure_toml("md5_password = \"direct-md5\"", "")).unwrap();
    assert_eq!(
        super::pin_tcp_ao_startup_only_runtime(&mut candidate, &live).neighbors,
        1
    );
    assert!(candidate.neighbors[0].md5_password.is_none());
    candidate
        .validate()
        .expect("AO stays pinned without a co-installed MD5 password");
}

/// MD5 -> AO migration (direct): the held AO add must keep the live MD5.
#[test]
fn tcp_ao_pin_keeps_direct_md5_for_md5_to_ao_migration() {
    let live = parse(&secure_toml("md5_password = \"live-md5\"", "")).unwrap();
    let mut candidate = parse(&secure_toml(
        "tcp_ao = { key = \"next-key\", send_id = 1, recv_id = 1, algorithm = \"hmac(sha256)\" }",
        "",
    ))
    .unwrap();
    assert_eq!(
        super::pin_tcp_ao_startup_only_runtime(&mut candidate, &live).neighbors,
        1
    );
    let neighbor = &candidate.neighbors[0];
    assert!(neighbor.tcp_ao.is_none());
    assert_eq!(neighbor.md5_password.as_deref(), Some("live-md5"));
}

/// MD5-via-group -> AO migration: the held AO add must keep the live group.
#[test]
fn tcp_ao_pin_keeps_md5_group_for_group_md5_to_ao_migration() {
    let groups = "[peer_groups.md5group]\nhold_time = 90\nmd5_password = \"group-md5\"\n";
    let live = parse(&secure_toml("peer_group = \"md5group\"", groups)).unwrap();
    let mut candidate = parse(&secure_toml(
        "peer_group = \"plain\"\ntcp_ao = { key = \"next-key\", send_id = 1, recv_id = 1, algorithm = \"hmac(sha256)\" }",
        groups,
    ))
    .unwrap();
    assert_eq!(
        super::pin_tcp_ao_startup_only_runtime(&mut candidate, &live).neighbors,
        1
    );
    let neighbor = &candidate.neighbors[0];
    assert!(neighbor.tcp_ao.is_none());
    assert_eq!(neighbor.peer_group.as_deref(), Some("md5group"));
    assert!(candidate.peer_groups["md5group"].md5_password.is_some());
}

/// A protected range whose keyring is unchanged but whose description changes:
/// nothing is held, so no pending TCP-AO restart is reported.
#[test]
fn protected_range_description_edit_is_not_reported_as_pinned() {
    let live = parse(&format!(
        "{}\n[peer_groups.ix-members]\nhold_time = 90\n\n[[dynamic_neighbors]]\n\
         prefix = \"192.0.2.0/24\"\npeer_group = \"ix-members\"\n\
         description = \"live\"\ntcp_ao = {{ key = \"prior-key\", send_id = 1, recv_id = 1, algorithm = \"hmac(sha256)\" }}\n",
        valid_toml()
    ))
    .unwrap();
    let mut desired = live.clone();
    let index = desired
        .dynamic_neighbors
        .iter()
        .position(|range| range.prefix == "192.0.2.0/24")
        .unwrap();
    desired.dynamic_neighbors[index].description = Some("edited".to_string());
    let mut candidate = desired.clone();
    let reported = super::pin_dynamic_tcp_ao_startup_only(&mut candidate, &live).unwrap();
    assert_eq!(candidate.dynamic_neighbors, desired.dynamic_neighbors);
    let diff = super::diff_config(&live, &desired);
    assert!(diff.dynamic_neighbors_reload_applied_changed);
    assert_eq!(
        (reported, diff.dynamic_neighbor_tcp_ao_changed),
        (0, false),
        "a description-only edit holds nothing and must not report a restart"
    );
}

/// Removing `tcp_ao` from an existing protected range while co-editing a hot
/// field pins the keyring back and keeps the hot field.
#[test]
fn protected_range_keyring_removal_keeps_coedited_fields() {
    let live = parse(&format!(
        "{}\n[peer_groups.ix-members]\nhold_time = 90\n\n[[dynamic_neighbors]]\n\
         prefix = \"192.0.2.0/24\"\npeer_group = \"ix-members\"\n\
         description = \"live\"\ntcp_ao = {{ key = \"prior-key\", send_id = 1, recv_id = 1, algorithm = \"hmac(sha256)\" }}\n",
        valid_toml()
    ))
    .unwrap();
    let mut candidate = live.clone();
    let index = candidate
        .dynamic_neighbors
        .iter()
        .position(|range| range.prefix == "192.0.2.0/24")
        .unwrap();
    candidate.dynamic_neighbors[index].tcp_ao = None;
    candidate.dynamic_neighbors[index].description = Some("edited".to_string());
    let pinned = super::pin_dynamic_tcp_ao_startup_only(&mut candidate, &live).unwrap();
    assert_eq!(pinned, 1);
    let range = candidate
        .dynamic_neighbors
        .iter()
        .find(|range| range.prefix == "192.0.2.0/24")
        .unwrap();
    assert!(range.tcp_ao.is_some(), "the keyring removal is held");
    assert_eq!(range.description.as_deref(), Some("edited"));
}

/// `--diff` routes and validates from the same post-pin candidate SIGHUP
/// executes: a pinned TCP-AO key edit is not a live rotation.
#[test]
fn diff_config_routes_a_pinned_tcp_ao_edit_as_generation() {
    let old = parse(&valid_toml().replace(
        "hold_time = 90",
        "hold_time = 90\ntcp_ao = { key = \"old-key\", send_id = 1, recv_id = 1, algorithm = \"hmac(sha256)\" }",
    ))
    .unwrap();
    let new = parse(&valid_toml().replace(
        "hold_time = 90",
        "hold_time = 120\ntcp_ao = { key = \"new-key\", send_id = 1, recv_id = 1, algorithm = \"hmac(sha256)\" }",
    ))
    .unwrap();
    let diff = super::diff_config(&old, &new);
    assert!(diff.neighbor_tcp_ao_pinned);
    assert_eq!(diff.sighup_route, super::SighupReloadRoute::Generation);
}

/// The post-pin candidate is what `--diff` reports: a restart-only global edit
/// (ASN) cannot make a neighbor's effective session shape move, and an
/// incompatible co-edit under a pinned AO key is refused, not applied.
#[test]
fn diff_config_reflects_the_pinned_candidate() {
    let old = parse(valid_toml()).unwrap();
    let mut new = old.clone();
    new.global.asn = 65002;
    new.neighbors[0].remote_asn = 65002.into();
    new.neighbors[0].tcp_ao = Some(
        TcpAoConfig {
            key: "new-key".into(),
            send_id: 9,
            recv_id: 9,
            algorithm: "hmac(sha256)".into(),
            preferred: false,
            deprecated: false,
        }
        .into(),
    );
    let diff = super::diff_config(&old, &new);
    assert!(
        diff.effective_neighbor_impact.is_empty(),
        "the pinned global ASN keeps the neighbor eBGP: {:?}",
        diff.effective_neighbor_impact
    );
    assert_eq!(
        diff.sighup_route,
        super::SighupReloadRoute::Sequential {
            reasons: Vec::new()
        },
        "only pinned and restart-required fields changed, so nothing applies"
    );
}

/// An incompatible co-edit under a pinned AO key is refused by the reload; the
/// diff must say so and must not list the change as applied.
#[test]
fn diff_config_reports_a_refused_pinned_candidate() {
    let old = parse(&valid_toml().replace(
        "hold_time = 90",
        "hold_time = 90\ntcp_ao = { key = \"old-key\", send_id = 1, recv_id = 1, algorithm = \"hmac(sha256)\" }",
    ))
    .unwrap();
    let mut new = old.clone();
    new.global.asn = 65002;
    new.neighbors[0].remote_asn = 65002.into();
    new.neighbors[0].route_reflector_client = Some(true);
    new.neighbors[0].description = Some("edited".to_string());
    new.neighbors[0].tcp_ao = Some(
        TcpAoConfig {
            key: "new-key".into(),
            send_id: 9,
            recv_id: 9,
            algorithm: "hmac(sha256)".into(),
            preferred: false,
            deprecated: false,
        }
        .into(),
    );
    let diff = super::diff_config(&old, &new);
    assert!(diff.reload_validation_error.is_some());
    assert!(matches!(
        diff.sighup_route,
        super::SighupReloadRoute::Rejected { .. }
    ));
    let rendered = super::format_config_diff(&diff);
    assert!(
        !rendered.contains("Reload-applied changes:"),
        "a refused candidate must not show applied changes: {rendered}"
    );
    assert!(rendered.contains("reload.validate"), "{rendered}");
}

/// `--diff` validates the same post-pin candidate SIGHUP does: removing a
/// protected dynamic range while adding a plaintext static peer inside it
/// restores the range, so the candidate must fail validation here too.
#[test]
fn diff_config_validates_the_dynamic_ao_pin_before_reporting_applied_edits() {
    let old_toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[peer_groups.dyn]
hold_time = 90

[[dynamic_neighbors]]
prefix = "10.0.0.0/24"
peer_group = "dyn"
remote_asn = 65002
tcp_ao = { key = "dyn-secret", send_id = 1, recv_id = 2, algorithm = "hmac(sha256)" }
"#;
    let new_toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[peer_groups.dyn]
hold_time = 90

[[neighbors]]
address = "10.0.0.9"
remote_asn = 65002
"#;
    let old = parse(old_toml).unwrap();
    let new = parse(new_toml).unwrap();
    assert!(
        new.validate().is_ok(),
        "the raw candidate must be valid on its own"
    );

    let diff = super::diff_config(&old, &new);
    assert!(
        diff.reload_validation_error.is_some(),
        "the restored protected range must fail validation"
    );
    assert!(!diff.has_reload_applied_changes());
    assert!(matches!(
        &diff.sighup_route,
        super::SighupReloadRoute::Rejected { reasons }
            if reasons.iter().any(|reason| reason.starts_with("reload.validate:"))
    ));
}

#[test]
fn diff_config_json_suppresses_a_refused_candidates_applied_edits() {
    let old_toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[peer_groups.dyn]
hold_time = 90

[[dynamic_neighbors]]
prefix = "10.0.0.0/24"
peer_group = "dyn"
remote_asn = 65002
tcp_ao = { key = "dyn-secret", send_id = 1, recv_id = 2, algorithm = "hmac(sha256)" }
"#;
    let new_toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[peer_groups.dyn]
hold_time = 90

[[neighbors]]
address = "10.0.0.9"
remote_asn = 65002
"#;
    let old = parse(old_toml).unwrap();
    let new = parse(new_toml).unwrap();
    let diff = super::diff_config(&old, &new);
    assert!(diff.reload_validation_error.is_some());

    let json = super::config_diff_json_value(&diff);
    assert_eq!(json["reload_applied"], serde_json::json!({}));
    assert_eq!(json["summary"]["neighbors_added"], 0);
    assert_eq!(json["summary"]["neighbors_changed"], 0);
    assert_eq!(json["summary"]["neighbors_removed"], 0);
    assert_eq!(json["summary"]["sessions_will_reset"], 0);
    assert_eq!(json["sighup_reload"]["route"], "rejected");
    assert!(
        json["sighup_reload"]["reasons"][0]
            .as_str()
            .is_some_and(|reason| reason.starts_with("reload.validate:")),
        "{json}"
    );
}

/// Restoring the live peer group with the AO pin also keeps the live explicit
/// `tcp_mss`, so a moved member's effective clamp cannot rise with its group.
#[test]
fn tcp_ao_pin_keeps_the_live_explicit_tcp_mss_with_the_restored_group() {
    let old_toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[peer_groups.a]
tcp_mss = 1200

[peer_groups.b]
tcp_mss = 1000

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
peer_group = "a"
tcp_mss = 1000
tcp_ao = { key = "live", send_id = 1, recv_id = 1, algorithm = "hmac(sha256)" }
"#;
    let new_toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[peer_groups.a]
tcp_mss = 1200

[peer_groups.b]
tcp_mss = 1000

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
peer_group = "b"
tcp_ao = { key = "candidate", send_id = 1, recv_id = 1, algorithm = "hmac(sha256)" }
"#;
    let old = parse(old_toml).unwrap();
    let mut new = parse(new_toml).unwrap();
    // SIGHUP pins MSS first, then the AO boundary; both passes run here.
    super::pin_reload_tcp_mss(&mut new, &old);
    assert_eq!(
        super::pin_tcp_ao_startup_only_runtime(&mut new, &old).neighbors,
        1
    );

    let neighbor = &new.neighbors[0];
    assert_eq!(neighbor.peer_group.as_deref(), Some("a"));
    assert_eq!(neighbor.tcp_mss, Some(1000));
    let effective = neighbor.tcp_mss.or_else(|| new.peer_groups["a"].tcp_mss);
    assert_eq!(effective, Some(1000), "the running clamp must be kept");
}

/// Adding the first derived RR client must not mark an unrelated eBGP
/// neighbor's session Replace: the reflection mode is a startup constant,
/// not part of a resolved session comparison.
#[test]
fn adding_the_first_rr_client_replaces_only_that_neighbor() {
    let old_toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
hold_time = 90
"#;
    let new_toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
hold_time = 90

[[neighbors]]
address = "10.0.0.3"
remote_asn = 65001
route_reflector_client = true
hold_time = 90
"#;
    let old = parse(old_toml).unwrap();
    let new = parse(new_toml).unwrap();
    let actions = super::plan_reload_peer_actions(&old, &new).unwrap();
    assert_eq!(
        actions.len(),
        1,
        "only the added client has a session action: {actions:?}"
    );
    assert_eq!(
        actions[0].key.address,
        "10.0.0.3".parse::<std::net::IpAddr>().unwrap()
    );
    assert_eq!(actions[0].kind, super::ReloadPeerActionKind::Add);
}

#[test]
fn diff_policy_lists_names_sorted() {
    let base = parse(valid_toml()).unwrap().policy;
    let (mut old, mut new) = (base.clone(), base);
    let def = |action: &str| NamedPolicyConfig {
        default_action: action.to_string(),
        statements: Vec::new(),
    };
    let set = |asn: u32| NeighborSetConfig {
        remote_asns: vec![asn],
        ..NeighborSetConfig::default()
    };
    // 16 names visited in a scrambled order (7 is coprime with 16).
    for i in (0..16).map(|i| i * 7 % 16) {
        for (kind, in_old, in_new) in [
            ("add", false, true),
            ("rem", true, false),
            ("chg", true, true),
        ] {
            let name = format!("{kind}{i:02}");
            if in_old {
                old.definitions.insert(name.clone(), def("permit"));
                old.neighbor_sets.insert(name.clone(), set(65001));
            }
            if in_new {
                let (d, n) = if in_old {
                    ("deny", 65002)
                } else {
                    ("permit", 65001)
                };
                new.definitions.insert(name.clone(), def(d));
                new.neighbor_sets.insert(name, set(n));
            }
        }
    }
    let diff = diff_policy(&old, &new);
    let expected = |kind: &str| (0..16).map(|i| format!("{kind}{i:02}")).collect::<Vec<_>>();
    assert_eq!(diff.definitions_added, expected("add"));
    assert_eq!(diff.definitions_removed, expected("rem"));
    assert_eq!(diff.definitions_changed, expected("chg"));
    assert_eq!(diff.neighbor_sets_added, expected("add"));
    assert_eq!(diff.neighbor_sets_removed, expected("rem"));
    assert_eq!(diff.neighbor_sets_changed, expected("chg"));
}

/// `Config::cluster_id` reads every neighbor when none is a route-reflector
/// client, so a pass over all neighbors must not call it for each one.
#[test]
fn whole_config_passes_read_each_neighbor_for_the_cluster_id_at_most_once() {
    use std::fmt::Write as _;

    let config = |neighbors: usize, hold_time: u32| {
        let mut toml = String::from(
            "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n\
             [global.telemetry]\nlog_format = \"json\"\n[peer_groups.edge]\n",
        );
        for i in 1..=neighbors {
            let _ = write!(
                toml,
                "[[neighbors]]\naddress = \"10.9.0.{i}\"\nremote_asn = {}\n\
                 hold_time = {hold_time}\n",
                65100 + i
            );
        }
        toml.push_str("[[neighbors]]\ninterface = \"swp1\"\nremote_asn = \"external\"\n");
        toml.push_str(
            "[[dynamic_neighbors]]\nprefix = \"10.20.0.0/24\"\npeer_group = \"edge\"\n\
             remote_asn = 65200\n",
        );
        parse(&toml).unwrap()
    };
    let visits = |neighbors: usize| {
        let (old, new) = (config(neighbors, 90), config(neighbors, 60));
        let count = |pass: &dyn Fn()| {
            CLUSTER_ID_NEIGHBOR_VISITS.set(0);
            pass();
            CLUSTER_ID_NEIGHBOR_VISITS.get()
        };
        [
            count(&|| drop(diff_config(&old, &new))),
            count(&|| drop(plan_reload_peer_actions(&old, &new).unwrap())),
            count(&|| drop(old.resolved_neighbors_for_startup().unwrap())),
            count(&|| drop(old.resolved_neighbors_for_comparison().unwrap())),
            count(&|| drop(old.interface_only_resolved_for_comparison().unwrap())),
            // The changed neighbors a reload resolves one at a time.
            count(&|| {
                for neighbor in &new.neighbors {
                    new.resolve_neighbor(neighbor).unwrap();
                    new.resolve_neighbor_hot_fields(neighbor).unwrap();
                }
            }),
        ]
    };
    // The comparison looks the value up once in each of its two configs, for
    // the restart-required report; `+ 1` is the interface-only neighbor.
    assert_eq!(
        (visits(8), visits(32)),
        ([2 * (8 + 1), 0, 0, 0, 0, 0], [2 * (32 + 1), 0, 0, 0, 0, 0])
    );
}

#[test]
fn diff_config_refuses_pinned_honor_blackhole_with_discard_communities() {
    let old = parse(
        r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
install_blackhole_discard = true
honor_blackhole = true

[global.telemetry]
log_format = "json"

[[neighbors]]
address = "192.0.2.2"
remote_asn = 65002
route_server_client = true
"#,
    )
    .unwrap();
    let new = parse(
        r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
install_blackhole_discard = true
honor_blackhole = false

[global.telemetry]
log_format = "json"

[[neighbors]]
address = "192.0.2.2"
remote_asn = 65002
route_server_client = true
discard_path_attributes = [8]
"#,
    )
    .unwrap();

    let diff = super::diff_config(&old, &new);
    let error = diff
        .reload_validation_error
        .as_deref()
        .expect("pinned honor_blackhole + discard_path_attributes = [8] must fail validation");
    for detail in [
        "honor_blackhole",
        "waits for a restart",
        "Communities (8)",
        "change both with a restart",
    ] {
        assert!(error.contains(detail), "expected {detail:?} in {error:?}");
    }
    assert!(matches!(
        &diff.sighup_route,
        super::SighupReloadRoute::Rejected { reasons }
            if reasons.iter().any(|reason| reason.starts_with("reload.validate:"))
    ));
    let rendered = super::format_config_diff(&diff);
    assert!(
        !rendered.contains("Reload-applied changes:"),
        "refused candidate must not list reload-applied changes: {rendered}"
    );
    assert!(rendered.contains("reload.validate"), "{rendered}");

    let json = super::config_diff_json_value(&diff);
    assert_eq!(json["reload_applied"], serde_json::json!({}));
    assert_eq!(json["sighup_reload"]["route"], "rejected");
}

/// A reload that is refused for a mix of families applies nothing, so no
/// output may show a plan of applied changes beside the refusal.
#[test]
fn a_rejected_reload_shows_no_applied_changes() {
    let old = parse(&format!(
        "{}\n[[fib_tables]]\nname = \"edge\"\ntable_id = 1000\nmetric = 100\nfamilies = [\"ipv4_unicast\"]\n",
        valid_toml()
    ))
    .unwrap();
    let mut new = old.clone();
    new.fib_tables[0].metric += 1;
    new.neighbors[0].remote_asn = 65003.into();
    let diff = super::diff_config(&old, &new);
    assert!(matches!(
        diff.sighup_route,
        super::SighupReloadRoute::Rejected { .. }
    ));
    assert!(!diff.has_reload_applied_changes());
    assert!(diff.has_actionable_changes(), "`--diff` must still exit 1");

    let text = super::format_config_diff(&diff);
    for claim in ["Reload-applied", "hot-applied", "to change", "will reset"] {
        assert!(!text.contains(claim), "{claim:?} in {text}");
    }
    assert!(text.contains("SIGHUP reload route: rejected"), "{text}");
    assert!(
        text.ends_with("Plan: the reload is rejected and applies nothing\n"),
        "{text}"
    );
    let json = super::config_diff_json_value(&diff);
    assert_eq!(json["reload_applied"], serde_json::json!({}));
    assert_eq!(json["summary"]["neighbors_changed"], 0);
    assert_eq!(json["summary"]["sessions_will_reset"], 0);
    assert_eq!(json["has_actionable_changes"], true);

    // A transaction has its own verdict, so its text leaves SIGHUP's out.
    let mut transaction = super::diff_config(&old, &new);
    transaction.expect_transaction_resets();
    let text = super::format_config_diff(&transaction);
    assert!(text.contains("remote_asn"), "{text}");
    assert!(!text.contains("rejected"), "{text}");

    // Either edit alone applies.
    new.fib_tables = old.fib_tables.clone();
    let text = super::format_config_diff(&super::diff_config(&old, &new));
    assert!(text.contains("Reload-applied changes:"), "{text}");
}

/// Markers show where a test case writes a key.
const WITHOUT_DEFAULTS: &str = r#"
config_epoch = 2
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
#GLOBAL
[global.telemetry]
log_format = "json"
[global.telemetry.grpc_tcp]
address = "127.0.0.1:50051"
token_file = "tests/fixtures/grpc-test-only-operator.token"
principal = "operator"
#GRPC
[security.grpc.roles]
operator = "operator"
#TABLES
[rpki]
#RPKI
[[rpki.cache_servers]]
address = "192.0.2.10:3323"
[bmp]
#BMP
[[bmp.collectors]]
address = "192.0.2.11:5000"
[[evpn_instances]]
vni = 100
rd = "65001:100"
route_targets = ["65001:100"]
local_vtep_ip = "10.0.0.1"
[[ethernet_segments]]
esi = "00:00:00:00:00:00:00:00:00:01"
member_vnis = [100]
originator_ip = "10.0.0.1"
interface = "bond0"
#ES
[[fib_tables]]
name = "edge"
table_id = 1000
metric = 100
families = ["ipv4_unicast"]
#FIB
"#;

#[test]
fn empty_optional_tables_are_no_change_in_either_direction() {
    let load = |tables: &str| parse(&format!("{}\n{tables}", valid_toml())).unwrap();
    let absent = load("");
    for tables in [
        "[bmp]",
        "[bmp]\nsys_name = ''",
        "[rpki]",
        "[rpki]\nmax_records_per_cache = 4000000\nmax_records_total = 10000000",
        "[gnmi_dialout]",
        "[global.next_hop_tracking]",
    ] {
        let empty = load(tables);
        for (old, new) in [(&absent, &empty), (&empty, &absent)] {
            let diff = super::diff_config(old, new);
            assert!(!diff.has_any_changes(), "{tables}");
            assert!(super::classify_config_transaction_v1(&diff).is_noop());
        }
    }
    for tables in [
        "[bmp]\nsys_name = 'edge'",
        "[bmp]\nsys_descr = 'edge'",
        "[[bmp.collectors]]\naddress = '192.0.2.1:5000'",
        "[rpki]\nlocal_revalidation = true",
        "[rpki]\nrank_by_validation = true",
        "[rpki]\nmax_records_per_cache = 100",
        "[rpki]\nmax_records_total = 5000000",
        "[[rpki.cache_servers]]\naddress = '192.0.2.1:3323'",
    ] {
        let active = load(tables);
        for (old, new) in [(&absent, &active), (&active, &absent)] {
            let diff = super::diff_config(old, new);
            assert!(diff.rpki_changed || diff.bmp_changed, "{tables}");
        }
    }
    let mut active = absent.clone();
    active.gnmi_dialout = parse(&gnmi_dialout_toml("")).unwrap().gnmi_dialout;
    assert!(super::diff_config(&absent, &active).gnmi_dialout_changed);
    assert!(super::diff_config(&active, &absent).gnmi_dialout_changed);
}

/// Writing out a default value, or leaving one out again, changes nothing.
#[test]
fn a_written_default_value_is_no_change() {
    let load = |edits: &[(&str, &str)]| {
        let mut toml = WITHOUT_DEFAULTS.to_string();
        for (marker, text) in edits {
            assert!(toml.contains(marker), "{marker}");
            toml = toml.replacen(marker, text, 1);
        }
        parse_strict(&toml).unwrap_or_else(|error| panic!("{edits:?}: {error}"))
    };
    let short = load(&[]);
    let socket = format!(
        "[global.telemetry.grpc_uds]\npath = \"{}\"\nmode = 384\nmax_tier = \"operator_only\"\n",
        short.default_grpc_uds_path().display()
    );
    // Marker, the default value written out, and another value.
    for (marker, default, other) in [
        (
            "#GLOBAL",
            "dynamic_neighbor_limit = 100",
            "dynamic_neighbor_limit = 99",
        ),
        (
            "#GLOBAL",
            "fast_external_failover = true",
            "fast_external_failover = false",
        ),
        ("#GLOBAL", "worker_threads = 0", "worker_threads = 3"),
        (
            "#TABLES",
            "[global.unnumbered]\nrouter_advertisements = true\nra_interval_secs = 10",
            "[global.unnumbered]\nra_interval_secs = 11",
        ),
        (
            "#GRPC",
            "max_tier = \"operator_only\"",
            "max_tier = \"read\"",
        ),
        (
            "#TABLES",
            &socket,
            "[global.telemetry.grpc_uds]\nenabled = false\n",
        ),
        (
            "#RPKI",
            "max_records_per_cache = 4000000\nmax_records_total = 10000000",
            "max_records_per_cache = 3999999",
        ),
        ("#BMP", "sys_name = \"rustbgpd\"", "sys_name = \"edge\""),
        ("#BMP", "sys_name = \"\"", "sys_name = \" \""),
        (
            "#ES",
            "recovery_delay_seconds = 30",
            "recovery_delay_seconds = 31",
        ),
        ("#FIB", "maximum_paths = 1", "maximum_paths = 2"),
    ] {
        let long = load(&[(marker, default)]);
        for (old, new) in [(&short, &long), (&long, &short)] {
            let diff = super::diff_config(old, new);
            assert!(
                !diff.has_any_changes(),
                "{default}: {}",
                super::format_config_diff(&diff)
            );
            assert!(super::classify_config_transaction_v1(&diff).is_noop());
        }
        for old in [&short, &long] {
            let diff = super::diff_config(old, &load(&[(marker, other)]));
            assert!(diff.has_any_changes(), "{other}");
        }
    }

    // A written default beside a real edit in the same table is not listed.
    let diff = super::diff_config(
        &short,
        &load(&[(
            "#RPKI",
            "max_records_per_cache = 9\nmax_records_total = 10000000",
        )]),
    );
    let fields: Vec<_> = diff.rpki_changes.iter().map(|c| &c.field).collect();
    assert_eq!(fields, ["max_records_per_cache"]);
}

#[test]
fn diff_local_address_marks_same_source_hot_applied_and_different_source_reset() {
    let base = Config::load_toml_with_diagnostics(
        r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
listen_addresses = ["127.0.0.2"]

[global.telemetry]
log_format = "json"

[global.telemetry.grpc_uds]
path = "/tmp/rustbgpd-local-addr-hot.sock"
principal = "local-admin"

[security.grpc.roles]
"local-admin" = "operator"

[peer_groups.core]

[[neighbors]]
address = "127.0.0.10"
remote_asn = 65002

[[neighbors]]
address = "127.0.0.11"
remote_asn = 65003
peer_group = "core"
"#,
        "base.toml",
    )
    .unwrap();
    let assert_class =
        |old: &Config, new: &Config, resets: bool, impact: ConfigFieldImpact, text: &str| {
            let diff = diff_config(old, new);
            let n = diff
                .neighbors
                .changed
                .iter()
                .find(|n| n.address == "127.0.0.10")
                .unwrap();
            assert_eq!(n.resets_session, resets);
            assert_eq!(n.changes[0].impact, Some(impact));
            assert!(
                n.changes[0].render().contains(text),
                "got {}",
                n.changes[0].render()
            );
            let pg = &diff
                .peer_group_details
                .iter()
                .find(|(k, _)| k == "core")
                .unwrap()
                .1;
            assert_eq!(pg[0].impact, Some(impact));
            assert!(pg[0].render().contains(text), "got {}", pg[0].render());
            let eff = diff
                .effective_neighbor_impact
                .iter()
                .find(|n| n.address == "127.0.0.11")
                .unwrap();
            assert_eq!(eff.resets_session, resets);
        };

    let mut same = base.clone();
    same.neighbors[0].local_address = Some("127.0.0.2".to_string());
    same.peer_groups.get_mut("core").unwrap().local_address = Some("127.0.0.2".to_string());
    assert_class(
        &base,
        &same,
        false,
        ConfigFieldImpact::HotApplied,
        "[hot-applied]",
    );
    assert_class(
        &same,
        &base,
        false,
        ConfigFieldImpact::HotApplied,
        "[hot-applied]",
    );

    let mut changed = same.clone();
    changed.neighbors[0].local_address = Some("127.0.0.3".to_string());
    changed.peer_groups.get_mut("core").unwrap().local_address = Some("127.0.0.3".to_string());
    assert_class(
        &same,
        &changed,
        true,
        ConfigFieldImpact::SessionReset,
        "[session reset: TCP re-establish]",
    );
}
