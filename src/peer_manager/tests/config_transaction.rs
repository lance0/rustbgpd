use super::*;
use rustbgpd_rib::PeerId;

#[test]
fn the_plan_text_says_in_plain_words_what_can_be_applied() {
    use rustbgpd_api::peer_types::RuntimeConfigTransactionStatus as Status;

    let sections = |names: &[&str]| names.iter().map(ToString::to_string).collect::<Vec<_>>();
    let text = |status, now: &[&str], refused: &[&str], restart: &[&str]| {
        super::super::reconcile::format_transaction_plan_text(
            status,
            &sections(now),
            &sections(refused),
            &sections(restart),
        )
    };
    assert_eq!(text(Status::Noop, &[], &[], &[]), "No changes.\n");
    assert!(
        text(Status::Committable, &["[[neighbors]]"], &[], &[]).starts_with(
            "This change can be applied.\n\
             Changed sections that can be applied now:\n  - [[neighbors]]\n"
        )
    );
    let mixed = text(
        Status::Rejected,
        &["[[neighbors]] modify", "[policy] definitions"],
        &["mixed transaction families"],
        &["[global] asn"],
    );
    assert!(mixed.contains("[[neighbors]] modify"));
    assert!(mixed.contains("mixed transaction families"));
    assert!(!mixed.contains("can be applied now"));
    assert!(!mixed.contains("apply the rest now"));
    assert_eq!(
        text(
            Status::Rejected,
            &[],
            &["[gnmi_dialout]"],
            &["[global] asn"]
        ),
        "This change cannot be applied as one transaction.\n\
         Refused:\n  - [gnmi_dialout]\n\
         Sections that need a daemon restart:\n  - [global] asn\n\
         To change these, edit the daemon's config file and restart rustbgpd.\n"
    );
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one plan fixture checks member retention, global policy definitions and label updates together"
)]
async fn transaction_plan_retains_missing_interface_member() {
    assert!(nix::net::if_::if_nametoindex("rbgp-missing").is_err());
    let mut mgr = test_peer_manager();
    mgr.replace_current_config(load_test_config(
        r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[peer_groups.edge]
hold_time = 90

[policy.definitions.f]
default_action = "permit"

[policy.definitions.unused]
default_action = "deny"

[[neighbors]]
address = "fe80::5"
interface = "rbgp-missing"
remote_asn = 65005
peer_group = "edge"
import_policy_chain = ["f"]
"#,
    ));
    let initial = toml::to_string_pretty(&mgr.current_config).unwrap();
    let candidate = initial.replace("default_action = \"permit\"", "default_action = \"deny\"");
    let (rib_tx, mut rib_rx) = mpsc::channel(4);
    mgr.rib_tx = rib_tx;
    let responder = tokio::spawn(async move {
        for _ in 0..7 {
            let Some(RibUpdate::QueryUpdateGroupSnapshot { reply }) = rib_rx.recv().await else {
                panic!("transaction plan snapshot query missing");
            };
            let _ = reply.send(rustbgpd_rib::UpdateGroupSnapshot::default());
        }
    });
    let noop = mgr
        .plan_config_transaction(&initial, None, true)
        .await
        .unwrap();
    assert_eq!(
        noop.status,
        rustbgpd_api::peer_types::RuntimeConfigTransactionStatus::Noop
    );
    let changed = mgr
        .plan_config_transaction(&candidate, None, true)
        .await
        .unwrap();
    assert_eq!(
        changed.status,
        rustbgpd_api::peer_types::RuntimeConfigTransactionStatus::Committable
    );
    assert!(
        changed
            .supported_sections
            .contains(&"[policy] live impact".to_string())
    );
    let global_only = mgr
        .plan_config_transaction(
            &initial.replace(
                "[policy.definitions.unused]\ndefault_action = \"deny\"",
                "[policy.definitions.unused]\ndefault_action = \"permit\"",
            ),
            None,
            true,
        )
        .await
        .unwrap();
    assert_eq!(
        global_only.status,
        rustbgpd_api::peer_types::RuntimeConfigTransactionStatus::Committable
    );
    assert_eq!(
        global_only.supported_sections,
        vec!["[policy] definitions".to_string()]
    );
    assert!(
        global_only
            .human_text
            .contains("Policy definitions: definition \"unused\" changed."),
        "{}",
        global_only.human_text
    );
    // A label rebuilds no session, so it needs no interface.
    let label = "remote_asn = 65005\ndescription = \"changed\"";
    let labeled = mgr
        .plan_config_transaction(&initial.replace("remote_asn = 65005", label), None, true)
        .await
        .unwrap();
    assert_eq!(
        labeled.status,
        rustbgpd_api::peer_types::RuntimeConfigTransactionStatus::Committable
    );
    let explicit = initial.replace("remote_asn = 65005", "remote_asn = 65005\nhold_time = 90");
    let pinned = mgr
        .plan_config_transaction(&explicit, None, true)
        .await
        .unwrap();
    assert_eq!(
        pinned.status,
        rustbgpd_api::peer_types::RuntimeConfigTransactionStatus::Committable
    );
    assert_eq!(pinned.supported_sections, ["[[neighbors]] modify"]);
    for candidate in [
        initial.replace("remote_asn = 65005", "remote_asn = 65005\nhold_time = 45"),
        initial.replace(
            "[peer_groups.edge]",
            "[peer_groups.edge]\nmax_prefixes = 1000",
        ),
    ] {
        let error = mgr
            .plan_config_transaction(&candidate, None, true)
            .await
            .unwrap_err();
        let rustbgpd_api::peer_types::RuntimeConfigTransactionPlanError::InvalidCandidate(reason) =
            error
        else {
            panic!("unexpected fresh-scope planning error: {error:?}");
        };
        assert!(reason.contains("rbgp-missing"), "{reason}");
    }
    responder.await.unwrap();
}

/// Neighbors that share a link-local address are planned separately: an
/// unchanged pair in different peer groups is a no-op, and editing one
/// member's group does not resolve the other member's missing interface.
#[tokio::test]
async fn transaction_plan_keeps_same_address_neighbors_apart() {
    assert!(nix::net::if_::if_nametoindex("rbgp-missing").is_err());
    let mut mgr = test_peer_manager();
    mgr.replace_current_config(load_test_config(
        r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[peer_groups.edge]
hold_time = 90

[peer_groups.core]

[[neighbors]]
address = "fe80::5"
interface = "rbgp-missing"
remote_asn = 65005
peer_group = "core"

[[neighbors]]
address = "fe80::5"
interface = "lo"
remote_asn = 65005
peer_group = "edge"
"#,
    ));
    let initial = toml::to_string_pretty(&mgr.current_config).unwrap();
    let candidate = initial.replace("hold_time = 90", "hold_time = 180");
    assert_ne!(candidate, initial);
    let in_place = initial.replace(
        "interface = \"lo\"",
        "interface = \"lo\"\nmax_prefixes = 1000",
    );
    assert_ne!(in_place, initial);
    let (rib_tx, mut rib_rx) = mpsc::channel(4);
    mgr.rib_tx = rib_tx;
    let responder = tokio::spawn(async move {
        for _ in 0..3 {
            let Some(RibUpdate::QueryUpdateGroupSnapshot { reply }) = rib_rx.recv().await else {
                panic!("transaction plan snapshot query missing");
            };
            let _ = reply.send(rustbgpd_rib::UpdateGroupSnapshot::default());
        }
    });
    let noop = mgr
        .plan_config_transaction(&initial, None, true)
        .await
        .unwrap();
    assert_eq!(
        noop.status,
        rustbgpd_api::peer_types::RuntimeConfigTransactionStatus::Noop
    );
    let changed = mgr
        .plan_config_transaction(&candidate, None, true)
        .await
        .unwrap();
    assert_eq!(
        changed.status,
        rustbgpd_api::peer_types::RuntimeConfigTransactionStatus::Committable,
        "{changed:?}"
    );
    // A reload applies this limit in place; the transaction rebuilds.
    let rebuilt = mgr
        .plan_config_transaction(&in_place, None, true)
        .await
        .unwrap();
    let diff: serde_json::Value = serde_json::from_str(&rebuilt.diff.diff_json).unwrap();
    assert_eq!(diff["summary"]["sessions_will_reset"], 1, "{rebuilt:?}");
    responder.await.unwrap();
}

#[tokio::test]
async fn stale_live_snapshot_is_rejected_before_candidate_validation() {
    let config = load_test_config(
        r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"
"#,
    );
    let candidate = toml::to_string_pretty(&config).unwrap();
    let (_tx, rx) = mpsc::channel(4);
    let (_internal_tx, internal_rx) = mpsc::channel(1);
    let (rib_tx, mut rib_rx) = mpsc::channel(4);
    let mut mgr = PeerManager::new_with_config(
        rx,
        internal_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
        None,
        config,
    );
    let responder = tokio::spawn(async move {
        let Some(RibUpdate::QueryUpdateGroupSnapshot { reply }) = rib_rx.recv().await else {
            panic!("first plan snapshot query missing");
        };
        reply
            .send(rustbgpd_rib::UpdateGroupSnapshot::default())
            .unwrap();
        let Some(RibUpdate::QueryUpdateGroupSnapshot { reply }) = rib_rx.recv().await else {
            panic!("apply re-plan snapshot query missing");
        };
        reply
            .send(rustbgpd_rib::UpdateGroupSnapshot {
                peers: vec![rustbgpd_rib::UpdateGroupPeerSnapshot {
                    peer: PeerId::from_addr("192.0.2.1".parse().unwrap()),
                    input: rustbgpd_rib::UpdateGroupClassifierInput {
                        sole_neighbor: false,
                        policy_fingerprint: None,
                        policy_provenance: None,
                        policy_requires_peer_context: false,
                        target_is_ebgp: false,
                        target_is_rr_client: true,
                        target_local_role: None,
                        interpret_rfc1997: rustbgpd_rib::Rfc1997Export::Enforce,
                        sendable_families: vec![(1, 1)],
                        llgr_families: vec![],
                        add_path_send: false,
                        per_client_best: false,
                        orr_vantage: None,
                        orf_installed: false,
                        conditional_advertisement: false,
                    },
                    classification: rustbgpd_rib::UpdateGroupClassification::Groupable(
                        rustbgpd_rib::UpdateGroupFingerprint {
                            policy_fingerprint: None,
                            target_is_ebgp: false,
                            target_is_rr_client: true,
                            target_local_role: None,
                            interpret_rfc1997: rustbgpd_rib::Rfc1997Export::Enforce,
                            sendable_ipv4_unicast: true,
                            sendable_ipv6_unicast: false,
                            sendable_vpnv4: false,
                            sendable_vpnv6: false,
                            rtc_negotiated: false,
                            per_client_best: false,
                            llgr_families: vec![],
                        },
                    ),
                    runtime_membership: "group:0".to_string(),
                }],
            })
            .unwrap();
    });
    let planned = mgr
        .plan_config_transaction(&candidate, None, true)
        .await
        .unwrap();
    let error = mgr
        .plan_config_transaction(
            "this is not valid TOML =",
            Some(&planned.runtime_snapshot_token),
            true,
        )
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        rustbgpd_api::peer_types::RuntimeConfigTransactionPlanError::StaleSnapshot { .. }
    ));
    responder.await.unwrap();
}

#[tokio::test]
async fn candidate_neighbor_resolution_failure_is_invalid_candidate() {
    let config = load_test_config(
        r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"
"#,
    );
    let mut candidate = toml::to_string_pretty(&config).unwrap();
    candidate.push_str(
        r#"
[[neighbors]]
address = "fe80::2"
interface = "rustbgpd-interface-that-does-not-exist"
remote_asn = 65002
"#,
    );
    let (_tx, rx) = mpsc::channel(4);
    let (_internal_tx, internal_rx) = mpsc::channel(1);
    let (rib_tx, mut rib_rx) = mpsc::channel(4);
    let mut mgr = PeerManager::new_with_config(
        rx,
        internal_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
        None,
        config,
    );
    let responder = tokio::spawn(async move {
        let Some(RibUpdate::QueryUpdateGroupSnapshot { reply }) = rib_rx.recv().await else {
            panic!("plan snapshot query missing");
        };
        reply
            .send(rustbgpd_rib::UpdateGroupSnapshot::default())
            .unwrap();
    });

    let error = mgr
        .plan_config_transaction(&candidate, None, true)
        .await
        .unwrap_err();

    assert!(matches!(
        error,
        rustbgpd_api::peer_types::RuntimeConfigTransactionPlanError::InvalidCandidate(_)
    ));
    responder.await.unwrap();
}

#[tokio::test]
async fn transaction_plan_rejects_full_snapshot_family_with_external_policy_inputs() {
    let dir = tempfile::tempdir().unwrap();
    let rpol_path = dir.path().join("edge.rpol");
    let dataset_path = dir.path().join("customers.list");
    std::fs::write(
        &rpol_path,
        r"
dataset asn-set customers

policy edge-in {
    term customer { if route.origin-as in customers { accept } }
    term rest { reject }
}
",
    )
    .unwrap();
    std::fs::write(&dataset_path, "64500\n").unwrap();
    let config = load_test_config(&format!(
        r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[policy]
rpol_files = [{rpol_path:?}]

[policy.datasets.customers]
path = {dataset_path:?}

[[neighbors]]
address = "192.0.2.1"
remote_asn = 65002
description = "before"
import_policy_chain = ["edge-in"]
"#,
        rpol_path = rpol_path.display().to_string(),
        dataset_path = dataset_path.display().to_string()
    ));
    let live_dataset = std::sync::Arc::clone(
        config
            .policy
            .dataset_bindings
            .get("customers")
            .expect("live dataset binding"),
    );
    let live_status = live_dataset.status();
    std::fs::write(&dataset_path, "64500\n64999\n").unwrap();
    let mut candidate = config.clone();
    candidate.neighbors[0].description = Some("after".to_string());
    let candidate = toml::to_string_pretty(&candidate).unwrap();
    let (_tx, rx) = mpsc::channel(4);
    let (_internal_tx, internal_rx) = mpsc::channel(1);
    let (rib_tx, mut rib_rx) = mpsc::channel(4);
    let mut mgr = PeerManager::new_with_config(
        rx,
        internal_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
        None,
        config,
    );
    let responder = tokio::spawn(async move {
        let Some(RibUpdate::QueryUpdateGroupSnapshot { reply }) = rib_rx.recv().await else {
            panic!("plan snapshot query missing");
        };
        reply
            .send(rustbgpd_rib::UpdateGroupSnapshot::default())
            .unwrap();
    });

    let plan = mgr
        .plan_config_transaction(&candidate, None, true)
        .await
        .unwrap();

    assert_eq!(
        plan.status,
        rustbgpd_api::peer_types::RuntimeConfigTransactionStatus::Rejected
    );
    assert_eq!(plan.supported_sections, vec!["[[neighbors]] modify"]);
    assert_eq!(plan.unsupported_sections.len(), 1);
    assert!(plan.unsupported_sections[0].contains("external inputs"));
    assert_eq!(
        mgr.current_config.neighbors[0].description.as_deref(),
        Some("before")
    );
    assert_eq!(live_dataset.status(), live_status);
    assert_eq!(live_dataset.pin().data.records(), 1);
    responder.await.unwrap();
}

/// Write an rpol + dataset + config-file fixture and return the paths as
/// `(config, rpol, dataset)`. All references in the TOML are absolute so a
/// candidate serialized from the loaded config re-resolves the same files.
fn external_inputs_fixture(
    dir: &std::path::Path,
) -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
    let rpol_path = dir.join("edge.rpol");
    let dataset_path = dir.join("customers.list");
    std::fs::write(
        &rpol_path,
        r"
dataset asn-set customers

policy edge-in {
    term customer { if route.origin-as in customers { accept } }
    term rest { reject }
}
",
    )
    .unwrap();
    std::fs::write(&dataset_path, "64500\n").unwrap();
    let config_toml = crate::test_support::tier_authorized_uds_test_config(&format!(
        r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[policy]
rpol_files = [{rpol_path:?}]

[policy.datasets.customers]
path = {dataset_path:?}

[[neighbors]]
address = "192.0.2.1"
remote_asn = 65002
description = "before"
import_policy_chain = ["edge-in"]
"#,
        rpol_path = rpol_path.display().to_string(),
        dataset_path = dataset_path.display().to_string()
    ));
    let config_path = dir.join("config.toml");
    std::fs::write(&config_path, config_toml).unwrap();
    (config_path, rpol_path, dataset_path)
}

/// A manager whose running config came from an accepted snapshot load and
/// that holds the accepted-identity watch (ADR-0130), plus the RIB channel
/// and the sender halves the manager must keep alive.
#[expect(
    clippy::type_complexity,
    reason = "test fixture returns every channel half the scenario must keep alive"
)]
fn accepted_identity_manager(
    config_path: &std::path::Path,
) -> (
    PeerManager,
    Arc<crate::config::AcceptedConfigSnapshot>,
    mpsc::Receiver<RibUpdate>,
    (
        mpsc::Sender<PeerManagerCommand>,
        mpsc::Sender<InternalCommand>,
        watch::Sender<Arc<crate::config::AcceptedConfigSnapshot>>,
    ),
) {
    let accepted = Arc::new(
        crate::config::AcceptedConfigSnapshot::load(config_path, None).expect("accepted load"),
    );
    let (accepted_tx, accepted_rx) = watch::channel(Arc::clone(&accepted));
    let (tx, rx) = mpsc::channel(4);
    let (internal_tx, internal_rx) = mpsc::channel(1);
    let (rib_tx, rib_rx) = mpsc::channel(4);
    let mgr = PeerManager::new_with_config(
        rx,
        internal_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
        None,
        accepted.config(),
    )
    .with_accepted_identity(accepted_rx);
    (mgr, accepted, rib_rx, (tx, internal_tx, accepted_tx))
}

fn answer_snapshot_queries(
    mut rib_rx: mpsc::Receiver<RibUpdate>,
    count: usize,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        for _ in 0..count {
            let Some(RibUpdate::QueryUpdateGroupSnapshot { reply }) = rib_rx.recv().await else {
                panic!("plan snapshot query missing");
            };
            reply
                .send(rustbgpd_rib::UpdateGroupSnapshot::default())
                .unwrap();
        }
    })
}

#[tokio::test]
async fn transaction_plan_supports_full_snapshot_family_with_unchanged_external_inputs() {
    let dir = tempfile::tempdir().unwrap();
    let (config_path, _rpol_path, _dataset_path) = external_inputs_fixture(dir.path());
    let (mut mgr, _accepted, rib_rx, _keepalive) = accepted_identity_manager(&config_path);
    let responder = answer_snapshot_queries(rib_rx, 1);

    let mut candidate = mgr.current_config.clone();
    candidate.neighbors[0].description = Some("after".to_string());
    let candidate = toml::to_string_pretty(&candidate).unwrap();

    let plan = mgr
        .plan_config_transaction(&candidate, None, true)
        .await
        .unwrap();

    assert_eq!(
        plan.status,
        rustbgpd_api::peer_types::RuntimeConfigTransactionStatus::Committable,
        "{:?}",
        plan.unsupported_sections
    );
    assert_eq!(plan.supported_sections, vec!["[[neighbors]] modify"]);
    assert_eq!(plan.unsupported_sections.len(), 0);
    responder.await.unwrap();
}

/// An edit to a profile in use is one entry in the list of dropped edits.
#[tokio::test]
async fn transaction_plan_names_a_dropped_bfd_profile_edit_once() {
    let dir = tempfile::tempdir().unwrap();
    let (config_path, _rpol_path, _dataset_path) = external_inputs_fixture(dir.path());
    let mut file = std::fs::read_to_string(&config_path).unwrap();
    file.push_str(
        "\n[[bfd_profiles]]\nname = \"fast\"\nmultiplier = 5\n\
         [peer_groups.edge]\nbfd = { profile = \"fast\" }\n",
    );
    std::fs::write(&config_path, file).unwrap();
    let (mut mgr, _accepted, rib_rx, _keepalive) = accepted_identity_manager(&config_path);
    let _responder = answer_snapshot_queries(rib_rx, 1);
    mgr.current_config.bfd_profiles[0].multiplier = 3;
    let running = toml::to_string_pretty(&mgr.current_config).unwrap();
    let plan = mgr.plan_config_transaction(&running, None, true).await;
    assert_eq!(
        plan.unwrap().supported_sections,
        ["config file only: drop [[bfd_profiles]]"]
    );
}

/// The accepted file has an edit that does not run. The running config as a
/// candidate drops it from the file, but only with the accepted policy files.
/// A candidate that is not the document for the file, as from gNMI, is a no-op.
#[tokio::test]
async fn transaction_plan_of_the_running_config_drops_an_edit_from_the_file() {
    use rustbgpd_api::peer_types::RuntimeConfigTransactionStatus as Status;

    let dir = tempfile::tempdir().unwrap();
    let (config_path, _rpol_path, dataset_path) = external_inputs_fixture(dir.path());
    let (mut mgr, _accepted, rib_rx, _keepalive) = accepted_identity_manager(&config_path);
    let responder = answer_snapshot_queries(rib_rx, 4);
    let same = toml::to_string_pretty(&mgr.current_config).unwrap();
    mgr.current_config.global.worker_threads = Some(3);
    let running = toml::to_string_pretty(&mgr.current_config).unwrap();

    let plan = mgr.plan_config_transaction(&running, None, true).await;
    let plan = plan.unwrap();
    assert_eq!(plan.status, Status::Committable, "{}", plan.human_text);
    assert_eq!(
        plan.supported_sections,
        ["config file only: drop [global].worker_threads"]
    );
    let plan = mgr.plan_config_transaction(&running, None, false).await;
    assert_eq!(plan.unwrap().status, Status::Noop);
    let plan = mgr.plan_config_transaction(&same, None, true).await;
    assert_eq!(
        plan.unwrap().status,
        Status::Rejected,
        "it waits for a restart"
    );

    std::fs::write(&dataset_path, "64500\n64999\n").unwrap();
    let plan = mgr.plan_config_transaction(&running, None, true).await;
    let plan = plan.unwrap();
    assert_eq!(plan.status, Status::Rejected);
    assert!(plan.unsupported_sections[0].contains("external inputs"));
    responder.await.unwrap();
}

#[tokio::test]
async fn transaction_plan_rejects_dataset_byte_drift_against_accepted_identity() {
    let dir = tempfile::tempdir().unwrap();
    let (config_path, _rpol_path, dataset_path) = external_inputs_fixture(dir.path());
    let (mut mgr, _accepted, rib_rx, _keepalive) = accepted_identity_manager(&config_path);
    let responder = answer_snapshot_queries(rib_rx, 2);

    let mut candidate = mgr.current_config.clone();
    candidate.neighbors[0].description = Some("after".to_string());
    let candidate = toml::to_string_pretty(&candidate).unwrap();

    // A real content edit between the accepted load and the candidate plan.
    // The dataset binding declaration is unchanged, so only the ADR-0130
    // identity comparison can catch this.
    std::fs::write(&dataset_path, "64500\n64999\n").unwrap();
    let plan = mgr
        .plan_config_transaction(&candidate, None, true)
        .await
        .unwrap();
    assert_eq!(
        plan.status,
        rustbgpd_api::peer_types::RuntimeConfigTransactionStatus::Rejected
    );
    assert_eq!(plan.supported_sections, vec!["[[neighbors]] modify"]);
    assert!(plan.unsupported_sections[0].contains("external inputs"));

    // Byte identity, not parse identity: a semantically equal rewrite is
    // still drift and still rejected.
    std::fs::write(&dataset_path, "# same set\n64500\n").unwrap();
    let plan = mgr
        .plan_config_transaction(&candidate, None, true)
        .await
        .unwrap();
    assert_eq!(
        plan.status,
        rustbgpd_api::peer_types::RuntimeConfigTransactionStatus::Rejected
    );
    assert!(plan.unsupported_sections[0].contains("external inputs"));
    responder.await.unwrap();
}

#[tokio::test]
async fn transaction_plan_rejects_rpol_byte_drift_against_accepted_identity() {
    let dir = tempfile::tempdir().unwrap();
    let (config_path, rpol_path, _dataset_path) = external_inputs_fixture(dir.path());
    let (mut mgr, _accepted, rib_rx, _keepalive) = accepted_identity_manager(&config_path);
    let responder = answer_snapshot_queries(rib_rx, 1);

    let mut candidate = mgr.current_config.clone();
    candidate.neighbors[0].description = Some("after".to_string());
    let candidate = toml::to_string_pretty(&candidate).unwrap();

    // Comment-only edit: compiled policy content is unchanged, but the
    // source bytes are not the accepted bytes.
    let source = std::fs::read_to_string(&rpol_path).unwrap();
    std::fs::write(&rpol_path, format!("# touched\n{source}")).unwrap();
    let plan = mgr
        .plan_config_transaction(&candidate, None, true)
        .await
        .unwrap();
    assert_eq!(
        plan.status,
        rustbgpd_api::peer_types::RuntimeConfigTransactionStatus::Rejected
    );
    assert!(
        plan.unsupported_sections
            .iter()
            .any(|section| section.contains("external inputs")),
        "{:?}",
        plan.unsupported_sections
    );
    responder.await.unwrap();
}

#[tokio::test]
async fn transaction_plan_fails_closed_when_external_source_is_unreadable() {
    let dir = tempfile::tempdir().unwrap();
    let (config_path, _rpol_path, dataset_path) = external_inputs_fixture(dir.path());
    let (mut mgr, _accepted, rib_rx, _keepalive) = accepted_identity_manager(&config_path);
    let responder = answer_snapshot_queries(rib_rx, 1);

    let mut candidate = mgr.current_config.clone();
    candidate.neighbors[0].description = Some("after".to_string());
    let candidate = toml::to_string_pretty(&candidate).unwrap();

    std::fs::remove_file(&dataset_path).unwrap();
    let error = mgr
        .plan_config_transaction(&candidate, None, true)
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        rustbgpd_api::peer_types::RuntimeConfigTransactionPlanError::InvalidCandidate(_)
    ));
    responder.await.unwrap();
}

#[tokio::test]
async fn verified_plan_reattaches_live_external_state() {
    let dir = tempfile::tempdir().unwrap();
    let (config_path, _rpol_path, _dataset_path) = external_inputs_fixture(dir.path());
    let (mut mgr, _accepted, rib_rx, _keepalive) = accepted_identity_manager(&config_path);
    let responder = answer_snapshot_queries(rib_rx, 3);

    let mut candidate_source = mgr.current_config.clone();
    candidate_source.neighbors[0].description = Some("after".to_string());
    let candidate_toml = toml::to_string_pretty(&candidate_source).unwrap();
    // A captured load builds detached rpol storage and fresh dataset handles.
    let mut candidate = Config::load_toml_candidate_captured(&candidate_toml, "candidate").unwrap();
    let fresh_handle = Arc::clone(candidate.policy.dataset_bindings.get("customers").unwrap());
    let live_handle = Arc::clone(
        mgr.current_config
            .policy
            .dataset_bindings
            .get("customers")
            .unwrap(),
    );
    assert!(!Arc::ptr_eq(&fresh_handle, &live_handle));

    let plan = mgr
        .plan_preloaded_config_transaction(&mut candidate, None, false)
        .await
        .unwrap();

    assert_eq!(
        plan.status,
        rustbgpd_api::peer_types::RuntimeConfigTransactionStatus::Committable
    );
    // The verified candidate's freshly loaded external state is verification
    // evidence only: the plan re-attached the live dataset handle and shared
    // rpol storage, so adopting the candidate cannot detach live policy
    // state (ADR-0121 §8 / ADR-0130).
    assert!(Arc::ptr_eq(
        candidate.policy.dataset_bindings.get("customers").unwrap(),
        &live_handle
    ));
    assert!(Arc::ptr_eq(
        &candidate.policy.rpol.policies["edge-in"].file,
        &mgr.current_config.policy.rpol.policies["edge-in"].file
    ));
    assert!(candidate.policy.external_sources_digest.0.is_none());

    // The live-policy apply path replans the staged snapshot once to return
    // its post-commit token. That no-op must succeed without reusing the
    // consumed one-load identity evidence.
    mgr.replace_current_config(candidate.clone());
    let post_commit = mgr
        .plan_preloaded_config_transaction(&mut candidate, None, false)
        .await
        .unwrap();
    assert_eq!(
        post_commit.status,
        rustbgpd_api::peer_types::RuntimeConfigTransactionStatus::Noop
    );

    candidate.neighbors[0].description = Some("later".to_string());
    let replay = mgr
        .plan_preloaded_config_transaction(&mut candidate, None, false)
        .await
        .unwrap();
    assert_eq!(
        replay.status,
        rustbgpd_api::peer_types::RuntimeConfigTransactionStatus::Rejected
    );
    responder.await.unwrap();
}

#[tokio::test]
async fn ingress_discard_reshape_requires_new_negotiation() {
    let current = load_test_config(
        r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[[neighbors]]
address = "192.0.2.1"
remote_asn = 65002
route_server_client = true
"#,
    );
    let resolved = current.resolved_neighbors().unwrap();
    let neighbor = &resolved[0];
    let live_input = rustbgpd_rib::UpdateGroupClassifierInput {
        sole_neighbor: false,
        policy_fingerprint: None,
        policy_provenance: None,
        policy_requires_peer_context: false,
        target_is_ebgp: true,
        target_is_rr_client: neighbor.transport_config.route_reflector_client,
        target_local_role: neighbor
            .transport_config
            .peer
            .local_role
            .map(rustbgpd_wire::BgpRole::to_u8),
        sendable_families: vec![(1, 1)],
        llgr_families: Vec::new(),
        add_path_send: false,
        per_client_best: neighbor.transport_config.per_client_best,
        interpret_rfc1997: rustbgpd_rib::Rfc1997Export::RelayReceived,
        orr_vantage: neighbor.transport_config.orr_vantage,
        orf_installed: false,
        conditional_advertisement: false,
    };
    let live_classification = rustbgpd_rib::classify_update_group(live_input.clone());
    let mut candidate = current.clone();
    candidate.neighbors[0].discard_path_attributes = Some(std::collections::BTreeSet::from([4]));
    let candidate = toml::to_string_pretty(&candidate).unwrap();

    let (_tx, rx) = mpsc::channel(4);
    let (_internal_tx, internal_rx) = mpsc::channel(1);
    let (rib_tx, mut rib_rx) = mpsc::channel(4);
    let mut mgr = PeerManager::new_with_config(
        rx,
        internal_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
        None,
        current,
    );
    let responder = tokio::spawn(async move {
        let Some(RibUpdate::QueryUpdateGroupSnapshot { reply }) = rib_rx.recv().await else {
            panic!("plan snapshot query missing");
        };
        reply
            .send(rustbgpd_rib::UpdateGroupSnapshot {
                peers: vec![rustbgpd_rib::UpdateGroupPeerSnapshot {
                    peer: PeerId::from_addr("192.0.2.1".parse().unwrap()),
                    input: live_input,
                    classification: live_classification,
                    runtime_membership: "group:0".to_string(),
                }],
            })
            .unwrap();
    });

    let plan = mgr
        .plan_config_transaction(&candidate, None, true)
        .await
        .unwrap();

    assert_eq!(
        plan.status,
        rustbgpd_api::peer_types::RuntimeConfigTransactionStatus::Committable
    );
    assert_eq!(
        plan.supported_sections,
        ["[[neighbors]] modify", "effective neighbor session reshape"]
    );
    let diff_json: serde_json::Value = serde_json::from_str(&plan.diff.diff_json).unwrap();
    let changes = diff_json["reload_applied"]["neighbors"]["changed"][0]["changes"]
        .as_array()
        .unwrap();
    let discard_change = changes
        .iter()
        .find(|change| change["field"] == "discard_path_attributes")
        .expect("discard field is present in the config plan");
    assert_eq!(discard_change["impact"], "session_reset");
    assert_rebuilt_impact(&plan.update_group_impact);
    responder.await.unwrap();
}

fn assert_rebuilt_impact(impact: &rustbgpd_rib::UpdateGroupImpactPlan) {
    assert_eq!(impact.entries.len(), 1);
    assert_eq!(impact.entries[0].transition, "indeterminate");
    assert_eq!(
        impact.entries[0].reason,
        "indeterminate_session_negotiation"
    );
    assert!(!impact.entries[0].local_resync);
    assert_eq!(impact.rollup.indeterminate, 1);
    assert_eq!(impact.rollup.local_resyncs, 0);
    assert_eq!(impact.capacity_class, "unknown");
}

fn dataset_export_config(
    dir: &std::path::Path,
) -> (String, std::path::PathBuf, std::path::PathBuf) {
    let rpol_path = dir.join("catalog.rpol");
    let dataset_path = dir.join("customers.list");
    std::fs::write(
        &rpol_path,
        r"
dataset asn-set customers

policy dataset-export {
    term customer { if route.origin-as in customers { accept } }
    term rest { reject }
}
",
    )
    .unwrap();
    std::fs::write(&dataset_path, "64500\n").unwrap();
    let config = format!(
        r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[policy]
rpol_files = [{rpol_path:?}]

[policy.datasets.customers]
path = {dataset_path:?}

[[neighbors]]
address = "192.0.2.1"
remote_asn = 65002
export_policy_chain = ["dataset-export"]
"#,
        rpol_path = rpol_path.display().to_string(),
        dataset_path = dataset_path.display().to_string()
    );
    (config, rpol_path, dataset_path)
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "keeps the external dataset, real peer snapshot, and both planner verdicts in one load-bearing scenario"
)]
async fn independent_external_reparse_noop_and_pure_fib_have_zero_update_group_impact() {
    let dir = tempfile::tempdir().unwrap();
    let (config, rpol_path, dataset_path) = dataset_export_config(dir.path());
    let mut current = load_test_config(&config);
    current.fib_tables.push(crate::config::FibTableConfig {
        name: "edge".to_string(),
        table_id: 1000,
        vrf: None,
        metric: 200,
        protocol: crate::config::DEFAULT_FIB_PROTOCOL,
        resolve_via_table: None,
        families: vec!["ipv4_unicast".to_string()],
        allowed_peer_groups: Vec::new(),
        allowed_neighbors: Vec::new(),
        max_routes: None,
        maximum_paths: None,
        maximum_paths_ebgp: None,
        maximum_paths_ibgp: None,
        policy: None,
        allow_default_route: false,
        preferred_sources: Vec::new(),
    });
    let noop_candidate = toml::to_string_pretty(&current).unwrap();
    let mut fib_candidate = current.clone();
    fib_candidate.fib_tables[0].metric = 201;
    let fib_candidate = toml::to_string_pretty(&fib_candidate).unwrap();
    let resolved = current.resolved_neighbors().unwrap();
    let live_input = dataset_export_input(&resolved[0]);
    let live_classification = rustbgpd_rib::classify_update_group(live_input.clone());
    let (tx, rx) = mpsc::channel(4);
    let (internal_tx, internal_rx) = mpsc::channel(1);
    let (rib_tx, mut rib_rx) = mpsc::channel(4);
    let raw_prior = current.clone();
    let mut mgr = PeerManager::new_with_config(
        rx,
        internal_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
        None,
        current,
    );
    let responder = tokio::spawn(async move {
        for _ in 0..5 {
            let reply = loop {
                match rib_rx.recv().await {
                    Some(RibUpdate::PublishDampeningOwners { reply, .. }) => {
                        reply.send(Ok(())).unwrap();
                    }
                    Some(RibUpdate::QueryUpdateGroupSnapshot { reply }) => break reply,
                    _ => panic!("plan snapshot query missing"),
                }
            };
            reply
                .send(rustbgpd_rib::UpdateGroupSnapshot {
                    peers: vec![rustbgpd_rib::UpdateGroupPeerSnapshot {
                        peer: PeerId::from_addr("192.0.2.1".parse().unwrap()),
                        input: live_input.clone(),
                        classification: live_classification.clone(),
                        runtime_membership: "group:0".to_string(),
                    }],
                })
                .unwrap();
        }
    });

    let noop = mgr
        .plan_config_transaction(&noop_candidate, None, true)
        .await
        .unwrap();
    let fib = mgr
        .plan_config_transaction(&fib_candidate, None, true)
        .await
        .unwrap();

    assert_eq!(
        noop.status,
        rustbgpd_api::peer_types::RuntimeConfigTransactionStatus::Noop
    );
    assert_eq!(noop.supported_sections.len(), 0);
    assert_eq!(noop.unsupported_sections.len(), 0);
    assert_eq!(noop.update_group_impact.entries.len(), 1);
    assert_eq!(noop.update_group_impact.entries[0].transition, "no_op");
    assert!(!noop.update_group_impact.entries[0].local_resync);
    assert_eq!(noop.update_group_impact.rollup.affected_peers, 0);
    assert_eq!(noop.update_group_impact.rollup.affected_families, 0);
    assert_eq!(noop.update_group_impact.rollup.local_resyncs, 0);
    assert_eq!(noop.update_group_impact.rollup.no_op, 1);
    assert!(noop.committed_candidate.is_none());
    assert!(!noop.human_text.contains("Plan:"));
    assert_eq!(
        fib.status,
        rustbgpd_api::peer_types::RuntimeConfigTransactionStatus::Committable
    );
    assert_eq!(fib.supported_sections, vec!["[[fib_tables]]"]);
    assert_eq!(fib.unsupported_sections.len(), 0);
    assert!(fib.human_text.contains("no session resets expected"));
    assert_eq!(fib.update_group_impact.entries.len(), 1);
    assert_eq!(fib.update_group_impact.entries[0].transition, "no_op");
    assert!(!fib.update_group_impact.entries[0].local_resync);
    assert_eq!(fib.update_group_impact.rollup.affected_peers, 0);
    assert_eq!(fib.update_group_impact.rollup.affected_families, 0);
    assert_eq!(fib.update_group_impact.rollup.local_resyncs, 0);
    assert_eq!(fib.update_group_impact.rollup.no_op, 1);
    assert!(fib.diff.has_informational_changes);
    assert!(!fib.diff.has_restart_required_changes);
    assert!(
        fib.diff
            .human_text
            .contains("Also written to the config file, with unchanged values")
    );
    let diff_json: serde_json::Value = serde_json::from_str(&fib.diff.diff_json).unwrap();
    assert_eq!(diff_json["has_informational_changes"], true);
    assert_eq!(
        diff_json["informational"]["rfc8212_materialization"]["route_behavior_changed"],
        false
    );
    let committed = fib
        .committed_candidate
        .as_ref()
        .expect("committable plan must retain one candidate")
        .as_str();
    assert!(committed.contains("config_epoch = 1"), "{committed}");
    assert!(
        committed.contains("ebgp_requires_policy = false"),
        "{committed}"
    );
    let chained = mgr
        .plan_config_transaction(committed, None, true)
        .await
        .unwrap();
    assert_eq!(
        chained.post_commit_runtime_snapshot_token,
        fib.post_commit_runtime_snapshot_token
    );

    // After materialization, trusted rollback must carry the live tuple
    // without losing the accepted raw prior's FIB/source state.
    mgr.current_config.config_epoch = Some(crate::config::ConfigEpoch::V1);
    mgr.current_config.global.ebgp_requires_policy = Some(false);
    mgr.current_config.fib_tables[0].metric = 201;
    let mut rollback_prior = raw_prior.clone();
    let rollback = mgr
        .plan_preloaded_config_transaction(&mut rollback_prior, None, false)
        .await
        .unwrap();
    assert_eq!(
        rollback.status,
        rustbgpd_api::peer_types::RuntimeConfigTransactionStatus::Committable
    );
    assert_eq!(rollback.supported_sections, vec!["[[fib_tables]]"]);
    assert_eq!(
        rollback_prior.config_epoch,
        Some(crate::config::ConfigEpoch::V1)
    );
    assert_eq!(rollback_prior.global.ebgp_requires_policy, Some(false));
    assert_eq!(rollback_prior.fib_tables[0].metric, 200);
    assert_eq!(
        rollback_prior.policy.rpol_files,
        raw_prior.policy.rpol_files
    );
    assert_eq!(rollback_prior.policy.datasets, raw_prior.policy.datasets);
    mgr.replace_current_config(raw_prior);

    // Capture one accepted candidate, then remove both external sources before
    // the real actor consumes the private command. Any planner reparse or
    // deferred handle read now fails; the captured Arc remains authoritative.
    let retained_path = dir.path().join("retained.toml");
    std::fs::write(&retained_path, &fib_candidate).unwrap();
    let accepted =
        Arc::new(crate::config::AcceptedConfigSnapshot::load(&retained_path, None).unwrap());
    let expected_rpol = accepted.config_ref().policy.rpol.clone();
    let expected_dataset = Arc::clone(
        accepted
            .config_ref()
            .policy
            .dataset_bindings
            .get("customers")
            .expect("retained candidate dataset binding"),
    );
    std::fs::remove_file(&rpol_path).unwrap();
    std::fs::remove_file(&dataset_path).unwrap();
    let task = tokio::spawn(mgr.run());
    let (reply_tx, reply_rx) = oneshot::channel();
    internal_tx
        .send(InternalCommand::PlanAcceptedTransactionConfig {
            snapshot: accepted.clone(),
            expected_runtime_snapshot_token: None,
            read_coordinator: None,
            restore: false,
            reply: reply_tx,
        })
        .await
        .unwrap();
    let preloaded = reply_rx.await.unwrap().unwrap();
    assert_eq!(
        preloaded.plan.status,
        rustbgpd_api::peer_types::RuntimeConfigTransactionStatus::Committable
    );
    assert_eq!(preloaded.plan.supported_sections, vec!["[[fib_tables]]"]);
    assert_eq!(preloaded.plan.update_group_impact.rollup.no_op, 1);
    assert!(preloaded.plan.committed_candidate.is_some());
    let planned_dataset = preloaded
        .candidate
        .policy
        .dataset_bindings
        .get("customers")
        .expect("planned candidate dataset binding");
    assert_eq!(planned_dataset.status(), expected_dataset.status());
    assert_eq!(planned_dataset.pin().data.records(), 1);
    assert!(
        preloaded.candidate.resolved_neighbors().unwrap()[0]
            .export_policy
            .as_ref()
            .expect("retained candidate policy")
            .references_dataset("customers")
    );

    let (stage_tx, stage_rx) = oneshot::channel();
    internal_tx
        .send(InternalCommand::StageTransactionConfig {
            candidate: preloaded.candidate,
            scope: TransactionConfigScope::Full,
            reply: stage_tx,
        })
        .await
        .unwrap();
    let rollback = stage_rx.await.unwrap().unwrap();
    let (snapshot_tx, snapshot_rx) = oneshot::channel();
    tx.send(PeerManagerCommand::RuntimeConfigSnapshot { reply: snapshot_tx })
        .await
        .unwrap();
    let staged = snapshot_rx.await.unwrap().unwrap();
    assert_eq!(staged.rpol, expected_rpol);
    assert_eq!(staged.rpol_files, accepted.config_ref().policy.rpol_files);
    let (restore_tx, restore_rx) = oneshot::channel();
    internal_tx
        .send(InternalCommand::RestoreTransactionConfig {
            rollback,
            reply: restore_tx,
        })
        .await
        .unwrap();
    restore_rx.await.unwrap().unwrap();
    tx.send(PeerManagerCommand::Shutdown).await.unwrap();
    task.await.unwrap();
    responder.await.unwrap();
}

fn dataset_export_input(
    neighbor: &crate::config::ResolvedNeighbor,
) -> rustbgpd_rib::UpdateGroupClassifierInput {
    let policy = neighbor
        .export_policy
        .as_ref()
        .expect("export chain resolved");
    assert!(policy.references_dataset("customers"));
    rustbgpd_rib::UpdateGroupClassifierInput {
        sole_neighbor: false,
        policy_fingerprint: Some(policy.groupability_fingerprint().to_string()),
        policy_provenance: Some(policy.groupability_provenance().to_string()),
        policy_requires_peer_context: policy.requires_peer_context(),
        target_is_ebgp: true,
        target_is_rr_client: neighbor.transport_config.route_reflector_client,
        target_local_role: neighbor
            .transport_config
            .peer
            .local_role
            .map(rustbgpd_wire::BgpRole::to_u8),
        sendable_families: vec![(1, 1)],
        llgr_families: Vec::new(),
        add_path_send: false,
        per_client_best: neighbor.transport_config.per_client_best,
        interpret_rfc1997: rustbgpd_rib::Rfc1997Export::new(
            neighbor.transport_config.interpret_rfc1997,
            neighbor.transport_config.route_server_client,
        ),
        orr_vantage: neighbor.transport_config.orr_vantage,
        orf_installed: false,
        conditional_advertisement: false,
    }
}

#[tokio::test]
async fn two_neighbors_planned_across_a_dataset_refresh_are_both_no_op() {
    use rustbgpd_policy::{datasets::DatasetData, sets::AsnSet};

    let dir = tempfile::tempdir().unwrap();
    let (mut config, _, _) = dataset_export_config(dir.path());
    config.push_str(
        r#"
[[neighbors]]
address = "192.0.2.2"
remote_asn = 65002
export_policy_chain = ["dataset-export"]
"#,
    );
    let path = dir.path().join("config.toml");
    std::fs::write(
        &path,
        crate::test_support::tier_authorized_uds_test_config(&config),
    )
    .unwrap();
    let (mut mgr, _accepted, mut rib_rx, _keepalive) = accepted_identity_manager(&path);
    let neighbors = mgr.current_config.resolved_neighbors().unwrap();
    let row = |address: &str, index: usize| {
        let input = dataset_export_input(&neighbors[index]);
        rustbgpd_rib::UpdateGroupPeerSnapshot {
            peer: PeerId::from_addr(address.parse().unwrap()),
            classification: rustbgpd_rib::classify_update_group(input.clone()),
            input,
            runtime_membership: "group:0".to_string(),
        }
    };
    // The first peer's cached identity predates publication; the second
    // joins the same group after the live handle changes.
    let first = row("192.0.2.1", 0);
    let handle = mgr
        .current_config
        .policy
        .dataset_bindings
        .get("customers")
        .unwrap();
    assert_eq!(
        handle.refresh(DatasetData::Asn(AsnSet::new([64500, 64999]))),
        Some(2)
    );
    let snapshot = rustbgpd_rib::UpdateGroupSnapshot {
        peers: vec![first, row("192.0.2.2", 1)],
    };
    let responder = tokio::spawn(async move {
        let Some(RibUpdate::QueryUpdateGroupSnapshot { reply }) = rib_rx.recv().await else {
            panic!("plan snapshot query missing");
        };
        reply.send(snapshot).unwrap();
    });

    let unchanged = toml::to_string_pretty(&mgr.current_config).unwrap();
    let plan = mgr
        .plan_config_transaction(&unchanged, None, true)
        .await
        .unwrap();
    responder.await.unwrap();

    assert_eq!(
        plan.status,
        rustbgpd_api::peer_types::RuntimeConfigTransactionStatus::Noop,
        "{}",
        plan.human_text
    );
    assert_eq!(plan.update_group_impact.entries.len(), 2);
    assert_eq!(plan.update_group_impact.rollup.projected_shared_groups, 1);
    for entry in &plan.update_group_impact.entries {
        assert_eq!(
            entry.transition, "no_op",
            "peer {} changed: {entry:?}",
            entry.peer.addr
        );
        assert!(!entry.local_resync, "peer {} resynced", entry.peer.addr);
    }
    assert_eq!(plan.update_group_impact.rollup.no_op, 2);
    assert_eq!(plan.update_group_impact.rollup.affected_peers, 0);
    assert_eq!(plan.update_group_impact.rollup.affected_families, 0);
    assert_eq!(plan.update_group_impact.rollup.local_resyncs, 0);
}

#[tokio::test]
async fn transaction_fib_stage_overlays_only_tables_and_posture_and_restores_raw_prior() {
    let (tx, rx) = mpsc::channel(8);
    let (internal_tx, internal_rx) = mpsc::channel(1);
    let (rib_tx, mut rib_rx) = mpsc::channel(8);
    let mut live = make_dynamic_manager_config();
    live.policy.rpol_files = vec!["live-source.rpol".to_string()];
    live.fib_tables = vec![crate::test_support::basic_fib_table("edge", 1000)];
    let mut candidate = live.clone();
    candidate.global.asn = 64512;
    candidate.policy.rpol_files = vec!["candidate-source.rpol".to_string()];
    candidate.config_epoch = Some(crate::config::ConfigEpoch::V1);
    candidate.global.ebgp_requires_policy = Some(false);
    candidate.fib_tables[0].name = "core".to_string();
    candidate.fib_tables[0].table_id = 1001;

    let manager = PeerManager::new_with_config(
        rx,
        internal_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
        None,
        live.clone(),
    );
    let handle = tokio::spawn(manager.run());
    acknowledge_initial_dampening_owners(&mut rib_rx).await;

    let (stage_tx, stage_rx) = oneshot::channel();
    internal_tx
        .send(InternalCommand::StageTransactionConfig {
            candidate: Box::new(candidate),
            scope: TransactionConfigScope::FibTablesOnly,
            reply: stage_tx,
        })
        .await
        .unwrap();
    let rollback = stage_rx.await.unwrap().unwrap();
    assert_eq!(rollback.previous().config_epoch, None);
    assert_eq!(rollback.previous().global.ebgp_requires_policy, None);
    assert_eq!(rollback.previous().fib_tables[0].name, "edge");

    let (snapshot_tx, snapshot_rx) = oneshot::channel();
    tx.send(PeerManagerCommand::RuntimeConfigSnapshot { reply: snapshot_tx })
        .await
        .unwrap();
    let staged: Config = toml::from_str(&snapshot_rx.await.unwrap().unwrap().toml).unwrap();
    assert_eq!(staged.global.asn, live.global.asn);
    assert_eq!(staged.policy.rpol_files, live.policy.rpol_files);
    assert_eq!(staged.fib_tables[0].name, "core");
    assert_eq!(staged.config_epoch, Some(crate::config::ConfigEpoch::V1));
    assert_eq!(staged.global.ebgp_requires_policy, Some(false));

    let (restore_tx, restore_rx) = oneshot::channel();
    internal_tx
        .send(InternalCommand::RestoreTransactionConfig {
            rollback,
            reply: restore_tx,
        })
        .await
        .unwrap();
    restore_rx.await.unwrap().unwrap();
    let (snapshot_tx, snapshot_rx) = oneshot::channel();
    tx.send(PeerManagerCommand::RuntimeConfigSnapshot { reply: snapshot_tx })
        .await
        .unwrap();
    let restored: Config = toml::from_str(&snapshot_rx.await.unwrap().unwrap().toml).unwrap();
    assert_eq!(restored.config_epoch, None);
    assert_eq!(restored.global.ebgp_requires_policy, None);
    assert_eq!(restored.fib_tables[0].name, "edge");
    assert_eq!(restored.policy.rpol_files, live.policy.rpol_files);
    tx.send(PeerManagerCommand::Shutdown).await.unwrap();
    handle.await.unwrap();
}

#[tokio::test]
async fn stage_config_snapshot_rebuilds_matcher_and_returns_previous_toml() {
    let (tx, rx) = mpsc::channel(16);
    let (internal_tx, internal_rx) = mpsc::channel(1);
    let (rib_tx, mut rib_rx) = mpsc::channel(64);
    let config = make_dynamic_manager_config();
    let mut replacement = config.clone();
    replacement.dynamic_neighbors = vec![crate::config::DynamicNeighborConfig {
        prefix: "10.20.0.0/16".to_string(),
        peer_group: "ix-members".to_string(),
        remote_asn: 65020,
        description: Some("transaction range".to_string()),
        tcp_ao: None,
        bfd: None,
    }];

    let manager = PeerManager::new_with_config(
        rx,
        internal_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
        None,
        config,
    );
    let handle = tokio::spawn(manager.run());
    acknowledge_initial_dampening_owners(&mut rib_rx).await;

    let (reply_tx, reply_rx) = oneshot::channel();
    internal_tx
        .send(InternalCommand::StageTransactionConfig {
            candidate: Box::new(replacement),
            scope: TransactionConfigScope::Full,
            reply: reply_tx,
        })
        .await
        .unwrap();
    let rollback = reply_rx.await.unwrap().unwrap();
    assert_eq!(
        rollback.previous().dynamic_neighbors[0].prefix,
        "127.0.0.0/8"
    );

    let (list_tx, list_rx) = oneshot::channel();
    tx.send(PeerManagerCommand::ListDynamicRanges { reply: list_tx })
        .await
        .unwrap();
    let ranges = list_rx.await.unwrap();
    assert_eq!(ranges.len(), 1);
    assert_eq!(ranges[0].prefix, "10.20.0.0/16");
    assert_eq!(ranges[0].peer_group, "ix-members");
    assert_eq!(ranges[0].remote_asn, 65020);

    tx.send(PeerManagerCommand::Shutdown).await.unwrap();
    handle.await.unwrap();
}

#[tokio::test]
async fn staged_snapshot_fences_dynamic_accept_and_rollback_restores_prior_ranges() {
    let (tx, rx) = mpsc::channel(16);
    let (internal_tx, internal_rx) = mpsc::channel(1);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    let mut initial = make_dynamic_manager_config();
    initial.dynamic_neighbors.clear();

    let mut candidate = initial.clone();
    candidate.dynamic_neighbors = vec![crate::config::DynamicNeighborConfig {
        prefix: "127.0.0.0/8".to_string(),
        peer_group: "ix-members".to_string(),
        remote_asn: 0,
        description: Some("candidate-only".to_string()),
        tcp_ao: None,
        bfd: None,
    }];

    let manager = PeerManager::new_with_config(
        rx,
        internal_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
        None,
        initial,
    );
    let handle = tokio::spawn(manager.run());

    let (stage_tx, stage_rx) = oneshot::channel();
    internal_tx
        .send(InternalCommand::StageTransactionConfig {
            candidate: Box::new(candidate),
            scope: TransactionConfigScope::Full,
            reply: stage_tx,
        })
        .await
        .unwrap();
    let rollback = stage_rx.await.unwrap().unwrap();

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let listener_addr = listener.local_addr().unwrap();
    let client = tokio::spawn(async move { TcpStream::connect(listener_addr).await.unwrap() });
    let (server_stream, remote_addr) = listener.accept().await.unwrap();
    let client_stream = client.await.unwrap();
    tx.send(PeerManagerCommand::AcceptInbound {
        stream: server_stream,
        peer_addr: remote_addr,
        tcp_ao_info: None,
        tcp_ao_generation: None,
        vrf: None,
    })
    .await
    .unwrap();

    let (list_tx, list_rx) = oneshot::channel();
    tx.send(PeerManagerCommand::ListPeers { reply: list_tx })
        .await
        .unwrap();
    assert!(
        list_rx.await.unwrap().is_empty(),
        "dynamic inbound must not be accepted while a config snapshot is staged but uncommitted"
    );

    // Rolling back the uncommitted stage restores the prior (empty) ranges;
    // because staged inbound is fenced, nothing was admitted under the candidate.
    let (restore_tx, restore_rx) = oneshot::channel();
    internal_tx
        .send(InternalCommand::RestoreTransactionConfig {
            rollback,
            reply: restore_tx,
        })
        .await
        .unwrap();
    restore_rx.await.unwrap().unwrap();

    let after_rollback_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let after_rollback_addr = after_rollback_listener.local_addr().unwrap();
    let client2 =
        tokio::spawn(async move { TcpStream::connect(after_rollback_addr).await.unwrap() });
    let (server_stream2, remote_addr2) = after_rollback_listener.accept().await.unwrap();
    let client_stream2 = client2.await.unwrap();
    tx.send(PeerManagerCommand::AcceptInbound {
        stream: server_stream2,
        peer_addr: remote_addr2,
        tcp_ao_info: None,
        tcp_ao_generation: None,
        vrf: None,
    })
    .await
    .unwrap();

    let (list_tx, list_rx) = oneshot::channel();
    tx.send(PeerManagerCommand::ListPeers { reply: list_tx })
        .await
        .unwrap();
    assert!(
        list_rx.await.unwrap().is_empty(),
        "rollback restores the prior empty range set so dynamic inbound stays refused"
    );

    drop(client_stream);
    drop(client_stream2);
    tx.send(PeerManagerCommand::Shutdown).await.unwrap();
    handle.await.unwrap();
}

#[tokio::test]
async fn committed_snapshot_stage_admits_dynamic_inbound_with_candidate_peer_group() {
    let (tx, rx) = mpsc::channel(16);
    let (internal_tx, internal_rx) = mpsc::channel(1);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    let mut initial = make_dynamic_manager_config();
    initial.dynamic_neighbors.clear();

    let mut candidate = initial.clone();
    candidate.dynamic_neighbors = vec![crate::config::DynamicNeighborConfig {
        prefix: "127.0.0.0/8".to_string(),
        peer_group: "ix-members".to_string(),
        remote_asn: 0,
        description: Some("candidate-only".to_string()),
        tcp_ao: None,
        bfd: None,
    }];

    let manager = PeerManager::new_with_config(
        rx,
        internal_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
        None,
        initial,
    );
    let handle = tokio::spawn(manager.run());

    let (stage_tx, stage_rx) = oneshot::channel();
    internal_tx
        .send(InternalCommand::StageTransactionConfig {
            candidate: Box::new(candidate),
            scope: TransactionConfigScope::Full,
            reply: stage_tx,
        })
        .await
        .unwrap();
    let _rollback = stage_rx.await.unwrap().unwrap();

    let (commit_tx, commit_rx) = oneshot::channel();
    tx.send(PeerManagerCommand::CommitConfigSnapshotStage { reply: commit_tx })
        .await
        .unwrap();
    commit_rx.await.unwrap().unwrap();

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let listener_addr = listener.local_addr().unwrap();
    let client = tokio::spawn(async move { TcpStream::connect(listener_addr).await.unwrap() });
    let (server_stream, remote_addr) = listener.accept().await.unwrap();
    let client_stream = client.await.unwrap();
    tx.send(PeerManagerCommand::AcceptInbound {
        stream: server_stream,
        peer_addr: remote_addr,
        tcp_ao_info: None,
        tcp_ao_generation: None,
        vrf: None,
    })
    .await
    .unwrap();

    let (list_tx, list_rx) = oneshot::channel();
    tx.send(PeerManagerCommand::ListPeers { reply: list_tx })
        .await
        .unwrap();
    let peers = list_rx.await.unwrap();
    assert_eq!(
        peers.len(),
        1,
        "dynamic inbound should be accepted once the staged snapshot is committed"
    );
    assert_eq!(
        peers[0].accepted_dynamic_range.as_ref().unwrap().peer_group,
        "ix-members"
    );

    drop(client_stream);
    tx.send(PeerManagerCommand::Shutdown).await.unwrap();
    handle.await.unwrap();
}

#[tokio::test]
async fn runtime_config_snapshot_returns_current_staged_config() {
    let (tx, rx) = mpsc::channel(16);
    let (internal_tx, internal_rx) = mpsc::channel(1);
    let (rib_tx, mut rib_rx) = mpsc::channel(64);
    let config = make_dynamic_manager_config();
    let mut replacement = config.clone();
    replacement.dynamic_neighbors = vec![crate::config::DynamicNeighborConfig {
        prefix: "10.30.0.0/16".to_string(),
        peer_group: "ix-members".to_string(),
        remote_asn: 65030,
        description: Some("transaction range".to_string()),
        tcp_ao: None,
        bfd: None,
    }];

    let manager = PeerManager::new_with_config(
        rx,
        internal_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
        None,
        config,
    );
    let handle = tokio::spawn(manager.run());
    acknowledge_initial_dampening_owners(&mut rib_rx).await;

    let (stage_tx, stage_rx) = oneshot::channel();
    internal_tx
        .send(InternalCommand::StageTransactionConfig {
            candidate: Box::new(replacement),
            scope: TransactionConfigScope::Full,
            reply: stage_tx,
        })
        .await
        .unwrap();
    stage_rx.await.unwrap().unwrap();

    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(PeerManagerCommand::RuntimeConfigSnapshot { reply: reply_tx })
        .await
        .unwrap();
    let snapshot_toml = reply_rx.await.unwrap().unwrap();
    assert!(!snapshot_toml.toml.contains("config_epoch"));
    assert!(!snapshot_toml.toml.contains("ebgp_requires_policy"));
    let snapshot =
        Config::load_toml_with_diagnostics(&snapshot_toml.toml, "runtime snapshot").unwrap();
    assert_eq!(snapshot.config_epoch, None);
    assert_eq!(snapshot.global.ebgp_requires_policy, None);
    assert_eq!(snapshot.dynamic_neighbors.len(), 1);
    assert_eq!(snapshot.dynamic_neighbors[0].prefix, "10.30.0.0/16");
    assert_eq!(snapshot.dynamic_neighbors[0].remote_asn, 65030);

    tx.send(PeerManagerCommand::Shutdown).await.unwrap();
    handle.await.unwrap();
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one actor test contrasts staged restore and commit retirement boundaries"
)]
async fn policy_route_series_retire_only_when_a_staged_snapshot_commits() {
    use rustbgpd_api::peer_types::ResolvedPeerPolicy;

    let (tx, rx) = mpsc::channel(16);
    let (internal_tx, internal_rx) = mpsc::channel(2);
    let (rib_tx, mut rib_rx) = mpsc::channel(16);
    let config = make_dynamic_manager_config();
    let candidate = config.clone();
    let metrics = BgpMetrics::new();
    let address: IpAddr = "192.0.2.142".parse().unwrap();
    let mut manager = PeerManager::new_with_config(
        rx,
        internal_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        metrics.clone(),
        rib_tx,
        None,
        None,
        config,
    );
    insert_test_managed_peer(
        &mut manager,
        address,
        acking_policy_handle(address, SessionState::Established),
        false,
    );
    manager.peers.get_mut(&key(address)).unwrap().import_policy =
        Some(named_deny_policy_chain(&[Some("staged-old")]));
    metrics.record_policy_routes("192.0.2.142", "staged-old", "import", "deny");
    let handle = tokio::spawn(manager.run());
    acknowledge_initial_dampening_owners(&mut rib_rx).await;

    let (stage_tx, stage_rx) = oneshot::channel();
    internal_tx
        .send(InternalCommand::StageTransactionConfig {
            candidate: Box::new(candidate.clone()),
            scope: TransactionConfigScope::Full,
            reply: stage_tx,
        })
        .await
        .unwrap();
    let rollback = stage_rx.await.unwrap().unwrap();

    let (apply_tx, apply_rx) = oneshot::channel();
    tx.send(PeerManagerCommand::ApplyPolicyImpactSnapshot {
        static_targets: vec![ResolvedPeerPolicy {
            address,
            interface: None,
            vrf: None,
            import_policy: Some(named_deny_policy_chain(&[Some("staged-new")])),
            export_policy: None,
        }],
        dynamic_ranges: Vec::new(),
        reply: apply_tx,
    })
    .await
    .unwrap();
    apply_rx.await.unwrap().unwrap();
    assert_eq!(
        policy_route_counter(&metrics, "192.0.2.142", "staged-old", "import", "deny"),
        Some(1.0),
        "staged installation is not yet a durable retirement boundary"
    );

    let (restore_tx, restore_rx) = oneshot::channel();
    internal_tx
        .send(InternalCommand::RestoreTransactionConfig {
            rollback,
            reply: restore_tx,
        })
        .await
        .unwrap();
    restore_rx.await.unwrap().unwrap();
    assert_eq!(
        policy_route_counter(&metrics, "192.0.2.142", "staged-old", "import", "deny"),
        Some(1.0),
        "restore discards the staged snapshot without retiring history"
    );

    let (reset_tx, reset_rx) = oneshot::channel();
    tx.send(PeerManagerCommand::ApplyPolicyImpactSnapshot {
        static_targets: vec![ResolvedPeerPolicy {
            address,
            interface: None,
            vrf: None,
            import_policy: Some(named_deny_policy_chain(&[Some("staged-old")])),
            export_policy: None,
        }],
        dynamic_ranges: Vec::new(),
        reply: reset_tx,
    })
    .await
    .unwrap();
    reset_rx.await.unwrap().unwrap();

    let (stage_tx, stage_rx) = oneshot::channel();
    internal_tx
        .send(InternalCommand::StageTransactionConfig {
            candidate: Box::new(candidate),
            scope: TransactionConfigScope::Full,
            reply: stage_tx,
        })
        .await
        .unwrap();
    stage_rx.await.unwrap().unwrap();
    let (apply_tx, apply_rx) = oneshot::channel();
    tx.send(PeerManagerCommand::ApplyPolicyImpactSnapshot {
        static_targets: vec![ResolvedPeerPolicy {
            address,
            interface: None,
            vrf: None,
            import_policy: Some(named_deny_policy_chain(&[Some("staged-new")])),
            export_policy: None,
        }],
        dynamic_ranges: Vec::new(),
        reply: apply_tx,
    })
    .await
    .unwrap();
    apply_rx.await.unwrap().unwrap();

    let (commit_tx, commit_rx) = oneshot::channel();
    tx.send(PeerManagerCommand::CommitConfigSnapshotStage { reply: commit_tx })
        .await
        .unwrap();
    commit_rx.await.unwrap().unwrap();
    assert_eq!(
        policy_route_counter(&metrics, "192.0.2.142", "staged-old", "import", "deny"),
        None,
        "commit consumes the prior installed snapshot and retires stale labels"
    );

    tx.send(PeerManagerCommand::Shutdown).await.unwrap();
    handle.await.unwrap();
}

#[test]
fn runtime_config_diff_compares_candidate_against_live_snapshot_and_redacts_secret() {
    let (_tx, rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    let current = load_test_config(
        r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
md5_password = "old-secret"
"#,
    );
    let mgr = PeerManager::new_with_config(
        rx,
        mpsc::channel(1).1,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
        None,
        current,
    );

    let candidate = tier_authorized_uds_test_config(
        r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
md5_password = "new-secret"
"#,
    );
    let diff = mgr.diff_runtime_config(&candidate).unwrap();

    assert!(diff.has_reload_applied_changes);
    assert!(diff.has_actionable_changes);
    assert!(diff.human_text.contains("md5_password: <changed>"));
    assert!(!diff.human_text.contains("old-secret"));
    assert!(!diff.human_text.contains("new-secret"));
    assert!(diff.diff_json.contains("\"field\": \"md5_password\""));
    assert!(!diff.diff_json.contains("old-secret"));
    assert!(!diff.diff_json.contains("new-secret"));
}

/// A runtime edit saves the file with the epoch and boolean spelled out while
/// the running config keeps them omitted. Planning or diffing that file must
/// report no change, and an edit on top must name only itself.
#[tokio::test]
async fn plan_and_diff_of_the_daemon_saved_file_report_no_change() {
    let base = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"
"#;
    for toml in [
        base.to_string(),
        format!("config_epoch = 2\n{base}"),
        base.replace(
            "listen_port = 179",
            "listen_port = 179\nebgp_requires_policy = true",
        ),
    ] {
        let current = load_test_config(&toml);
        let saved = crate::config::persisted_config_document(&current).unwrap();
        assert!(saved.contains("config_epoch = "), "{saved}");
        assert!(saved.contains("ebgp_requires_policy = "), "{saved}");
        let (_tx, rx) = mpsc::channel(4);
        let (_internal_tx, internal_rx) = mpsc::channel(1);
        let (rib_tx, mut rib_rx) = mpsc::channel(4);
        let mut mgr = PeerManager::new_with_config(
            rx,
            internal_rx,
            65001,
            Ipv4Addr::new(10, 0, 0, 1),
            None,
            None,
            BgpMetrics::new(),
            rib_tx,
            None,
            None,
            current,
        );
        let responder = tokio::spawn(async move {
            for _ in 0..2 {
                let Some(RibUpdate::QueryUpdateGroupSnapshot { reply }) = rib_rx.recv().await
                else {
                    panic!("plan snapshot query missing");
                };
                reply
                    .send(rustbgpd_rib::UpdateGroupSnapshot { peers: Vec::new() })
                    .unwrap();
            }
        });

        let diff = mgr.diff_runtime_config(&saved).unwrap();
        assert!(!diff.has_any_changes, "{toml}: {}", diff.human_text);

        let plan = mgr
            .plan_config_transaction(&saved, None, true)
            .await
            .unwrap();
        assert_eq!(
            plan.status,
            rustbgpd_api::peer_types::RuntimeConfigTransactionStatus::Noop,
            "{toml}: {}",
            plan.human_text
        );
        assert_eq!(
            plan.runtime_snapshot_token,
            plan.post_commit_runtime_snapshot_token
        );

        let edited = saved.replace("listen_port = 179", "listen_port = 1179");
        let plan = mgr
            .plan_config_transaction(&edited, None, true)
            .await
            .unwrap();
        assert_eq!(
            plan.restart_required_sections,
            ["[global]", "[global].listen_port"],
            "{toml}"
        );
        responder.await.unwrap();
    }
}

/// ADR-0119 activated cell through the runtime transaction seams. With a live
/// epoch-2/omitted config (effective `true`, source `epoch_2_default`):
///
/// - a unary Apply plan for a real non-tuple mutation materializes the
///   committed candidate to explicit `config_epoch = 2` plus
///   `ebgp_requires_policy = true` and receipts the exact tuple transition
///   with route behavior unchanged;
/// - a candidate that drifts the effective value to explicit `false` is
///   rejected restart-required, never committed;
/// - the trusted preloaded/rollback path commits the same canonical tuple.
///
/// Reverting the epoch-aware posture arm, the materialization guard, or the
/// canonical target makes a named assertion red.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "keeps the unary materialization, drift rejection, and preloaded rollback verdicts of the activated cell in one load-bearing scenario"
)]
async fn epoch_two_omission_transactions_materialize_and_reject_effective_drift() {
    let mut current = load_test_config(
        r#"
config_epoch = 2

[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"
"#,
    );
    current.fib_tables.push(crate::config::FibTableConfig {
        name: "edge".to_string(),
        table_id: 1000,
        vrf: None,
        metric: 200,
        protocol: crate::config::DEFAULT_FIB_PROTOCOL,
        resolve_via_table: None,
        families: vec!["ipv4_unicast".to_string()],
        allowed_peer_groups: Vec::new(),
        allowed_neighbors: Vec::new(),
        max_routes: None,
        maximum_paths: None,
        maximum_paths_ebgp: None,
        maximum_paths_ibgp: None,
        policy: None,
        allow_default_route: false,
        preferred_sources: Vec::new(),
    });
    let live_posture = current.rfc8212_posture();
    assert!(live_posture.policy_effective);
    assert_eq!(
        live_posture.policy_source,
        crate::config::Rfc8212PolicySource::Epoch2Default
    );

    let mut fib_candidate = current.clone();
    fib_candidate.fib_tables[0].metric = 201;
    let fib_candidate_toml = toml::to_string_pretty(&fib_candidate).unwrap();
    assert!(
        fib_candidate_toml.contains("config_epoch = 2")
            && !fib_candidate_toml.contains("ebgp_requires_policy"),
        "raw candidate serialization must retain the omitted boolean"
    );
    let mut drift_candidate = fib_candidate.clone();
    drift_candidate.global.ebgp_requires_policy = Some(false);
    let drift_candidate_toml = toml::to_string_pretty(&drift_candidate).unwrap();

    let (_tx, rx) = mpsc::channel(4);
    let (_internal_tx, internal_rx) = mpsc::channel(1);
    let (rib_tx, mut rib_rx) = mpsc::channel(4);
    let mut mgr = PeerManager::new_with_config(
        rx,
        internal_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
        None,
        current,
    );
    let responder = tokio::spawn(async move {
        for _ in 0..3 {
            let Some(RibUpdate::QueryUpdateGroupSnapshot { reply }) = rib_rx.recv().await else {
                panic!("plan snapshot query missing");
            };
            reply
                .send(rustbgpd_rib::UpdateGroupSnapshot { peers: Vec::new() })
                .unwrap();
        }
    });

    // Unary Apply seam: the epoch-cell tuple materializes canonically.
    let plan = mgr
        .plan_config_transaction(&fib_candidate_toml, None, true)
        .await
        .unwrap();
    assert_eq!(
        plan.status,
        rustbgpd_api::peer_types::RuntimeConfigTransactionStatus::Committable
    );
    assert_eq!(plan.supported_sections, vec!["[[fib_tables]]"]);
    assert!(!plan.diff.has_restart_required_changes);
    assert!(
        plan.diff
            .human_text
            .contains("Also written to the config file, with unchanged values"),
        "{}",
        plan.diff.human_text
    );
    assert!(
        plan.diff.human_text.contains(
            "[global].ebgp_requires_policy: raw=<omitted> effective=true \
             source=epoch_2_default -> raw=true effective=true source=explicit_true"
        ),
        "{}",
        plan.diff.human_text
    );
    let diff_json: serde_json::Value = serde_json::from_str(&plan.diff.diff_json).unwrap();
    assert_eq!(
        diff_json["informational"]["rfc8212_materialization"]["route_behavior_changed"],
        false
    );
    let committed = plan
        .committed_candidate
        .as_ref()
        .expect("committable plan must retain one candidate")
        .as_str();
    assert!(committed.contains("config_epoch = 2"), "{committed}");
    assert!(
        committed.contains("ebgp_requires_policy = true"),
        "{committed}"
    );

    // Effective drift out of the activated cell stays restart-required.
    let rejected = mgr
        .plan_config_transaction(&drift_candidate_toml, None, true)
        .await
        .unwrap();
    assert_eq!(
        rejected.status,
        rustbgpd_api::peer_types::RuntimeConfigTransactionStatus::Rejected
    );
    assert!(rejected.diff.has_restart_required_changes);
    assert!(
        rejected
            .diff
            .human_text
            .contains("[global].ebgp_requires_policy"),
        "{}",
        rejected.diff.human_text
    );
    assert!(rejected.committed_candidate.is_none());

    // Trusted preloaded/rollback seam: the same canonical tuple commits.
    let mut preloaded = fib_candidate.clone();
    let rollback = mgr
        .plan_preloaded_config_transaction(&mut preloaded, None, false)
        .await
        .unwrap();
    assert_eq!(
        rollback.status,
        rustbgpd_api::peer_types::RuntimeConfigTransactionStatus::Committable
    );
    assert_eq!(rollback.supported_sections, vec!["[[fib_tables]]"]);
    assert_eq!(preloaded.config_epoch, Some(crate::config::ConfigEpoch::V2));
    assert_eq!(preloaded.global.ebgp_requires_policy, Some(true));
    let committed = rollback
        .committed_candidate
        .as_ref()
        .expect("committable rollback plan must retain one candidate")
        .as_str();
    assert!(
        committed.contains("ebgp_requires_policy = true"),
        "{committed}"
    );
    responder.await.unwrap();
}

const RR_TRANSACTION_TOML: &str = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[policy.definitions.f]
default_action = "permit"

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65001
route_reflector_client = true
import_policy_chain = ["f"]
"#;

fn rr_transaction_manager(enable: bool) -> PeerManager {
    let mut config = load_test_config(RR_TRANSACTION_TOML);
    if !enable {
        config.neighbors[0].route_reflector_client = None;
    }
    let (_tx, rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel::<RibUpdate>(64);
    let mut mgr = PeerManager::new_with_config(
        rx,
        mpsc::channel(1).1,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
        None,
        config,
    );
    let mut rib_rx = {
        let (tx, rx) = mpsc::channel(4);
        mgr.rib_tx = tx;
        rx
    };
    tokio::spawn(async move {
        while let Some(RibUpdate::QueryUpdateGroupSnapshot { reply }) = rib_rx.recv().await {
            let _ = reply.send(rustbgpd_rib::UpdateGroupSnapshot::default());
        }
    });
    mgr
}

/// After a SIGHUP adds the first RR client, the published snapshot already
/// derives the mode; an unchanged or policy-only transaction is not rejected.
#[tokio::test]
async fn transaction_after_a_pending_sighup_is_not_rejected() {
    let mgr = rr_transaction_manager(true);
    let mut mgr = mgr;
    let initial = toml::to_string_pretty(&mgr.current_config).unwrap();
    let candidate = initial.replace("default_action = \"permit\"", "default_action = \"deny\"");
    for (name, text) in [("unchanged", &initial), ("policy-only", &candidate)] {
        let plan = mgr.plan_config_transaction(text, None, true).await.unwrap();
        assert_ne!(
            plan.status,
            rustbgpd_api::peer_types::RuntimeConfigTransactionStatus::Rejected,
            "{name} candidate from the running config was rejected"
        );
    }
}

/// A transaction that itself enables derived RR mode is rejected, like the
/// same edit over gRPC.
#[tokio::test]
async fn transaction_enabling_derived_rr_mode_is_rejected() {
    let mut mgr = rr_transaction_manager(false);
    let initial = toml::to_string_pretty(&mgr.current_config).unwrap();
    let candidate = initial.replace(
        "remote_asn = 65001\n",
        "remote_asn = 65001\nroute_reflector_client = true\n",
    );
    assert_ne!(initial, candidate, "the fixture must add the RR flag");
    let plan = mgr
        .plan_config_transaction(&candidate, None, true)
        .await
        .unwrap();
    assert_eq!(
        plan.status,
        rustbgpd_api::peer_types::RuntimeConfigTransactionStatus::Rejected
    );
    assert!(
        plan.unsupported_sections
            .iter()
            .any(|section| section.contains("route reflection")),
        "{:?}",
        plan.unsupported_sections
    );
}

fn derived_rr_transaction_manager() -> PeerManager {
    derived_rr_transaction_manager_with(load_test_config(RR_TRANSACTION_TOML))
}

fn derived_rr_transaction_manager_with(config: Config) -> PeerManager {
    let (_tx, rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel::<RibUpdate>(64);
    let mut mgr = PeerManager::new_with_config(
        rx,
        mpsc::channel(1).1,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        Some(Ipv4Addr::new(10, 0, 0, 1)),
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
        None,
        config,
    );
    let mut rib_rx = {
        let (tx, rx) = mpsc::channel(4);
        mgr.rib_tx = tx;
        rx
    };
    tokio::spawn(async move {
        while let Some(update) = rib_rx.recv().await {
            if let RibUpdate::QueryUpdateGroupSnapshot { reply } = update {
                let _ = reply.send(rustbgpd_rib::UpdateGroupSnapshot::default());
            }
        }
    });
    mgr
}

/// A daemon started in derived RR mode keeps reflecting after a transaction
/// deletes its last client; re-adding one is not a new mode and must not be
/// reported as a restart-required derived change.
#[tokio::test]
async fn transaction_readd_after_deleting_the_last_rr_client_is_not_rejected() {
    let baseline = load_test_config(RR_TRANSACTION_TOML);
    let mut without_client = baseline.clone();
    without_client
        .neighbors
        .retain(|neighbor| neighbor.address != "10.0.0.2");
    let mut mgr = derived_rr_transaction_manager_with(without_client);
    let candidate = toml::to_string_pretty(&baseline).unwrap();

    let plan = mgr
        .plan_config_transaction(&candidate, None, true)
        .await
        .unwrap();
    assert_ne!(
        plan.status,
        rustbgpd_api::peer_types::RuntimeConfigTransactionStatus::Rejected,
        "the running RIB still reflects; the re-add is not a mode change: unsupported={:?} restart={:?}",
        plan.unsupported_sections,
        plan.restart_required_sections
    );
    assert!(
        !plan
            .restart_required_sections
            .contains(&"[global]".to_string()),
        "{:?}",
        plan.restart_required_sections
    );
}

/// The FIB reconciler starts only with a table in the startup config. If it
/// runs, a table can come back after the last one was deleted; if not, the
/// first table needs a restart. A diff says the same as a plan.
#[tokio::test]
async fn first_fib_table_needs_a_restart_only_without_a_reconciler() {
    use rustbgpd_api::peer_types::RuntimeConfigTransactionStatus::{Committable, Rejected};

    let empty = load_test_config(RR_TRANSACTION_TOML);
    let mut with_table = empty.clone();
    with_table.fib_tables = vec![crate::test_support::basic_fib_table("edge", 1000)];
    let candidate = toml::to_string_pretty(&with_table).unwrap();
    for (startup, running) in [(&with_table, true), (&empty, false)] {
        let mut mgr = derived_rr_transaction_manager_with(startup.clone());
        mgr.current_config = empty.clone();
        let diff = mgr.diff_runtime_config(&candidate).unwrap();
        assert_eq!(diff.has_restart_required_changes, !running);
        for restore in [false, true] {
            let plan = if restore {
                mgr.plan_preloaded_config_transaction(&mut with_table.clone(), None, true)
                    .await
            } else {
                mgr.plan_config_transaction(&candidate, None, true).await
            }
            .unwrap();
            let expected = if running { Committable } else { Rejected };
            assert_eq!(plan.status, expected, "undo: {restore}");
            assert_eq!(
                plan.restart_required_sections.is_empty(),
                running,
                "undo: {restore}"
            );
        }
    }
}

/// The EVPN actors start only for the startup config. If they run, an L2VNI
/// can come back after the last one was deleted; if not, the first one needs a
/// restart, and no output may call it hot-applied.
#[tokio::test]
async fn first_l2vni_needs_a_restart_only_without_its_actors() {
    let empty = load_test_config(RR_TRANSACTION_TOML);
    let with_l2vni = load_test_config(&format!(
        "{RR_TRANSACTION_TOML}\n[[evpn_instances]]\nvni = 100\nrd = \"65001:100\"\n\
         route_targets = [\"65001:100\"]\nlocal_vtep_ip = \"10.0.0.1\"\n"
    ));
    let candidate = toml::to_string_pretty(&with_l2vni).unwrap();
    for (startup, running) in [(&with_l2vni, true), (&empty, false)] {
        let mut mgr = derived_rr_transaction_manager_with(startup.clone());
        mgr.current_config = empty.clone();
        let diff = mgr.diff_runtime_config(&candidate).unwrap();
        assert_eq!(diff.has_restart_required_changes, !running);
        for restore in [false, true] {
            let mut restore_candidate = with_l2vni.clone();
            let plan = if restore {
                mgr.plan_preloaded_config_transaction(&mut restore_candidate, None, true)
                    .await
                    .unwrap()
            } else {
                mgr.plan_config_transaction(&candidate, None, true)
                    .await
                    .unwrap()
            };
            for text in [&diff.human_text, &plan.diff.human_text] {
                assert_eq!(
                    text.contains("hot-applied"),
                    running,
                    "undo: {restore}: {text}"
                );
            }
            assert_eq!(
                (plan.restart_required_sections.iter()).any(|s| s == "[[evpn_instances]]"),
                !running,
                "undo: {restore}: {:?}",
                plan.restart_required_sections
            );
            assert_eq!(
                plan.unsupported_sections
                    .iter()
                    .any(|section| section == "EVPN runtime coordinator"),
                running,
                "undo: {restore}: {:?}",
                plan.unsupported_sections
            );
        }
    }
}

/// A genuine explicit `[global].cluster_id` edit stays restart-required.
#[tokio::test]
async fn transaction_explicit_cluster_id_change_is_still_restart_required() {
    let mut mgr = derived_rr_transaction_manager();
    let initial = toml::to_string_pretty(&mgr.current_config).unwrap();
    let candidate = initial.replace(
        "router_id = \"10.0.0.1\"",
        "router_id = \"10.0.0.1\"\ncluster_id = \"10.0.0.8\"",
    );
    let plan = mgr
        .plan_config_transaction(&candidate, None, true)
        .await
        .unwrap();
    assert_eq!(
        plan.status,
        rustbgpd_api::peer_types::RuntimeConfigTransactionStatus::Rejected
    );
    assert!(
        plan.restart_required_sections
            .contains(&"[global]".to_string()),
        "{:?}",
        plan.restart_required_sections
    );
}

/// The sequence the guard's restore exception exists for: startup had no RR
/// mode; a SIGHUP added the first client (the running RIB stays without
/// reflection); a confirmed transaction then removed it; its rollback
/// restores the snapshot the SIGHUP left. Planning that restore must not be
/// refused by the derived-mode guard, while the same candidate as a forward
/// edit still is.
#[tokio::test]
async fn commit_confirm_restore_of_the_sighup_snapshot_is_not_refused() {
    let baseline = load_test_config(RR_TRANSACTION_TOML);
    let mut after_sighup = baseline.clone();
    after_sighup
        .neighbors
        .retain(|neighbor| neighbor.address != "10.0.0.2");
    let mut mgr = derived_rr_transaction_manager_with(after_sighup);
    // The manager above starts in RR mode; rebuild the pre-restart running
    // state the sequence needs: no startup cluster id.
    mgr.cluster_id = None;

    let mut restore_candidate = baseline.clone();
    let plan = mgr
        .plan_preloaded_config_transaction(&mut restore_candidate, None, true)
        .await
        .expect("a restore plan must not be refused");
    assert_ne!(
        plan.status,
        rustbgpd_api::peer_types::RuntimeConfigTransactionStatus::Rejected,
        "unsupported={:?} restart={:?}",
        plan.unsupported_sections,
        plan.restart_required_sections
    );
    assert!(
        !plan
            .restart_required_sections
            .contains(&"[global]".to_string()),
        "the restored SIGHUP state is not a new mode: {:?}",
        plan.restart_required_sections
    );
    assert!(
        restore_candidate
            .neighbors
            .iter()
            .any(|neighbor| neighbor.address == "10.0.0.2"
                && neighbor.route_reflector_client == Some(true)),
        "the restored candidate carries the client flag the SIGHUP left"
    );

    // The same candidate as a forward edit is still refused by the guard.
    let mut forward_candidate = baseline.clone();
    let rejected = mgr
        .plan_preloaded_config_transaction(&mut forward_candidate, None, false)
        .await
        .expect("a forward plan returns a classification");
    assert_eq!(
        rejected.status,
        rustbgpd_api::peer_types::RuntimeConfigTransactionStatus::Rejected
    );
}

/// A daemon running derived RR mode whose live config omits the RFC 8212
/// representation pair: deleting the last client over gRPC and re-adding it
/// by transaction from a rewritten file that makes the pair explicit must be
/// Committable. The tuple pair must be materialized before the derived-mode
/// entry is classified, or the re-add is rejected on the representation.
#[tokio::test]
async fn transaction_readd_from_rewritten_file_with_explicit_pair_is_committable() {
    let mut mgr = derived_rr_transaction_manager();
    // The gRPC delete path needs the peer registered, as the daemon has it.
    for resolved in mgr.current_config.clone().resolved_neighbors().unwrap() {
        mgr.add_peer(PeerManager::peer_manager_config_from_resolved(
            resolved, false,
        ))
        .await
        .unwrap();
    }
    mgr.delete_peer_runtime(key("10.0.0.2".parse().unwrap()), true)
        .await
        .unwrap();
    assert!(
        !mgr.current_config
            .neighbors
            .iter()
            .any(|neighbor| neighbor.address == "10.0.0.2"),
        "the gRPC delete removed the last client"
    );
    let posture = mgr.current_config.rfc8212_posture();
    assert_eq!(posture.config_epoch_raw, None);
    assert_eq!(posture.policy_raw, None);

    // The rewritten file re-adds the client and makes the RFC 8212 pair
    // explicit at the live effective values.
    let candidate = format!(
        "config_epoch = {}\n{}",
        posture.config_epoch_effective.value(),
        crate::test_support::tier_authorized_uds_test_config(RR_TRANSACTION_TOML).replacen(
            "router_id = \"10.0.0.1\"",
            &format!(
                "router_id = \"10.0.0.1\"\nebgp_requires_policy = {}",
                posture.policy_effective
            ),
            1,
        )
    );
    assert!(
        candidate.contains("ebgp_requires_policy ="),
        "the rewritten file must make the policy half explicit"
    );

    let plan = mgr
        .plan_config_transaction(&candidate, None, true)
        .await
        .unwrap();
    assert_eq!(
        plan.status,
        rustbgpd_api::peer_types::RuntimeConfigTransactionStatus::Committable,
        "unsupported={:?} restart={:?}",
        plan.unsupported_sections,
        plan.restart_required_sections
    );
    assert!(plan.committed_candidate.is_some());
}

/// Deleting the last RR client while a dynamic range is configured is a
/// transaction the running daemon can commit: the derived cluster id is not
/// an "effective inheritance impact" on the range.
#[tokio::test]
async fn transaction_deleting_the_last_rr_client_with_a_dynamic_range_is_committable() {
    let mut baseline = load_test_config(RR_TRANSACTION_TOML);
    baseline.peer_groups.insert(
        "dyn".to_string(),
        crate::config::PeerGroupConfig {
            hold_time: Some(90),
            ..Default::default()
        },
    );
    baseline
        .dynamic_neighbors
        .push(crate::config::DynamicNeighborConfig {
            prefix: "192.0.2.0/24".to_string(),
            peer_group: "dyn".to_string(),
            remote_asn: 65010,
            description: None,
            tcp_ao: None,
            bfd: None,
        });
    let mut mgr = derived_rr_transaction_manager_with(baseline.clone());
    let mut candidate = baseline.clone();
    candidate
        .neighbors
        .retain(|neighbor| neighbor.address != "10.0.0.2");
    let candidate = toml::to_string_pretty(&candidate).unwrap();

    let plan = mgr
        .plan_config_transaction(&candidate, None, true)
        .await
        .unwrap();
    assert_eq!(
        plan.status,
        rustbgpd_api::peer_types::RuntimeConfigTransactionStatus::Committable,
        "unsupported={:?} restart={:?}",
        plan.unsupported_sections,
        plan.restart_required_sections
    );
}

/// Regression: if a dynamic range was removed in an earlier committed change
/// while its enabled member survived (per `release_unadmitted_idle_dynamic`),
/// a later unrelated full config transaction that fails and rolls back via
/// `RestoreTransactionConfig` must preserve that enabled member, while still
/// releasing unadmitted admin-disabled and retained dynamic members through
/// the idle-member pass.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "covers enabled survivor preservation alongside disabled and retained idle release across a rolled-back full transaction"
)]
async fn unrelated_full_transaction_rollback_preserves_enabled_and_releases_idle_dynamic_members() {
    let (tx, rx) = mpsc::channel(16);
    let (internal_tx, internal_rx) = mpsc::channel(2);
    let (rib_tx, mut rib_rx) = mpsc::channel(64);
    let initial = make_dynamic_manager_config();
    let mut no_ranges = initial.clone();
    no_ranges.dynamic_neighbors.clear();
    let mut unrelated_candidate = no_ranges.clone();
    unrelated_candidate.peer_groups.insert(
        "unrelated-group".to_string(),
        crate::config::PeerGroupConfig {
            hold_time: Some(90),
            ..Default::default()
        },
    );

    let mut manager = PeerManager::new_with_config(
        rx,
        internal_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
        None,
        initial,
    );

    // Seed two additional enabled dynamic members under 127.0.0.0/8: one will
    // be admin-disabled while Transaction 2 is staged, and one will fall back
    // to Idle with GR retention while Transaction 2 is staged.
    let disabled_addr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 44));
    insert_test_dynamic_managed_peer(
        &mut manager,
        disabled_addr,
        44,
        fake_peer_handle(
            disabled_addr,
            SessionState::Idle,
            None,
            Arc::new(FakePeerCounters::default()),
        ),
        true,
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 0)),
        8,
        "ix-members",
    );
    let retained_addr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 45));
    let retained_handle = fake_peer_handle(
        retained_addr,
        SessionState::Established,
        None,
        Arc::new(FakePeerCounters::default()),
    );
    retained_handle.publish_session_end_retention(rustbgpd_transport::SessionEndRetention {
        theirs: true,
        ours_for: None,
        established: true,
    });
    insert_test_dynamic_managed_peer(
        &mut manager,
        retained_addr,
        45,
        retained_handle,
        true,
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 0)),
        8,
        "ix-members",
    );
    let retained_peer = manager.peers[&key(retained_addr)]
        .transport_config
        .rib_peer
        .resolve(
            || rustbgpd_rib::PeerEndpoint::new(retained_addr, None, None),
            65045,
        );
    let notify_tx = manager.session_notify_tx.clone();

    let handle = tokio::spawn(manager.run());
    acknowledge_initial_dampening_owners(&mut rib_rx).await;

    // Admit a live enabled dynamic member under 127.0.0.0/8.
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let listener_addr = listener.local_addr().unwrap();
    let client = tokio::spawn(async move { TcpStream::connect(listener_addr).await.unwrap() });
    let (server_stream, remote_addr) = listener.accept().await.unwrap();
    let client_stream = client.await.unwrap();
    tx.send(PeerManagerCommand::AcceptInbound {
        stream: server_stream,
        peer_addr: remote_addr,
        tcp_ao_info: None,
        tcp_ao_generation: None,
        vrf: None,
    })
    .await
    .unwrap();

    let list_peers = || async {
        let (list_tx, list_rx) = oneshot::channel();
        tx.send(PeerManagerCommand::ListPeers { reply: list_tx })
            .await
            .unwrap();
        list_rx.await.unwrap()
    };
    let peers = list_peers().await;
    assert_eq!(
        peers.len(),
        3,
        "live dynamic member plus two seeded enabled members"
    );
    assert!(peers.iter().all(|peer| peer.is_dynamic && peer.enabled));

    // Transaction 1 (committed): remove the dynamic range. All three enabled
    // dynamic members survive.
    let (stage1_tx, stage1_rx) = oneshot::channel();
    internal_tx
        .send(InternalCommand::StageTransactionConfig {
            candidate: Box::new(no_ranges),
            scope: TransactionConfigScope::Full,
            reply: stage1_tx,
        })
        .await
        .unwrap();
    let _rollback1 = stage1_rx.await.unwrap().unwrap();
    let (commit1_tx, commit1_rx) = oneshot::channel();
    tx.send(PeerManagerCommand::CommitConfigSnapshotStage { reply: commit1_tx })
        .await
        .unwrap();
    commit1_rx.await.unwrap().unwrap();

    let peers_after_remove = list_peers().await;
    assert_eq!(
        peers_after_remove.len(),
        3,
        "enabled dynamic members survive range removal"
    );

    // Transaction 2 (unrelated Full transaction): stage it, then while staged
    // disable `disabled_addr` and transition `retained_addr` to retained idle
    // (both are deferred while `config_snapshot_staged == true`).
    let (stage2_tx, stage2_rx) = oneshot::channel();
    internal_tx
        .send(InternalCommand::StageTransactionConfig {
            candidate: Box::new(unrelated_candidate),
            scope: TransactionConfigScope::Full,
            reply: stage2_tx,
        })
        .await
        .unwrap();
    let rollback2 = stage2_rx.await.unwrap().unwrap();

    let (disable_tx, disable_rx) = oneshot::channel();
    tx.send(PeerManagerCommand::DisablePeer {
        peer: key(disabled_addr),
        reason: None,
        reply: disable_tx,
    })
    .await
    .unwrap();
    disable_rx.await.unwrap().unwrap();

    notify_tx
        .send(rustbgpd_transport::SessionNotification::BackToIdle {
            session_id: 45,
            role: rustbgpd_transport::SessionRole::Primary,
            peer_addr: retained_addr,
        })
        .unwrap();

    // Wait until `BackToIdle` is processed and `retained_addr` moves out of
    // live `peers` into `retained_dynamic` before sending the rollback.
    let peers_while_staged = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let peers = list_peers().await;
            if peers.iter().all(|peer| peer.address != retained_addr) {
                return peers;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("retained member left live peer inventory while staged");
    assert!(
        peers_while_staged
            .iter()
            .any(|peer| peer.address == disabled_addr && !peer.enabled),
        "disabled member stays deferred while staged"
    );
    let mut saw_retained_delete_while_staged = false;
    while let Ok(update) = rib_rx.try_recv() {
        if matches!(update, RibUpdate::PeerDeleted { peer, .. } if peer == retained_peer) {
            saw_retained_delete_while_staged = true;
        }
    }
    assert!(
        !saw_retained_delete_while_staged,
        "retained member stays deferred while staged"
    );

    // Roll back Transaction 2 via `RestoreTransactionConfig`.
    let (restore2_tx, restore2_rx) = oneshot::channel();
    internal_tx
        .send(InternalCommand::RestoreTransactionConfig {
            rollback: rollback2,
            reply: restore2_tx,
        })
        .await
        .unwrap();
    restore2_rx.await.unwrap().unwrap();

    // The surviving enabled member must remain; the unadmitted disabled and
    // retained members must be released by the post-rollback idle pass.
    let peers_after_rollback = list_peers().await;
    assert_eq!(
        peers_after_rollback.len(),
        1,
        "unrelated Full transaction rollback must preserve the enabled survivor and release the disabled member"
    );
    assert_eq!(peers_after_rollback[0].address, remote_addr.ip());
    assert!(peers_after_rollback[0].enabled);

    let mut saw_retained_delete = false;
    while let Ok(update) = rib_rx.try_recv() {
        if matches!(update, RibUpdate::PeerDeleted { peer, .. } if peer == retained_peer) {
            saw_retained_delete = true;
        }
    }
    assert!(
        saw_retained_delete,
        "unadmitted retained dynamic member must be released after rollback"
    );

    drop(client_stream);
    tx.send(PeerManagerCommand::Shutdown).await.unwrap();
    handle.await.unwrap();
}

/// An operator applies their own copy again and again. It omits what the first
/// commit wrote out, and that must never look like a posture change.
#[tokio::test]
async fn an_operators_copy_without_the_epoch_stays_committable_after_a_commit() {
    let source = |description: &str| {
        crate::test_support::tier_authorized_uds_test_config(&format!(
            r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
ebgp_requires_policy = true

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
description = "{description}"
"#
        ))
    };
    let running =
        crate::config::Config::load_toml_with_diagnostics(&source("one"), "test").unwrap();
    let (_tx, rx) = mpsc::channel(4);
    let (_internal_tx, internal_rx) = mpsc::channel(1);
    let (rib_tx, mut rib_rx) = mpsc::channel(4);
    let mut mgr = PeerManager::new_with_config(
        rx,
        internal_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
        None,
        running,
    );
    let responder = tokio::spawn(async move {
        while let Some(update) = rib_rx.recv().await {
            if let RibUpdate::QueryUpdateGroupSnapshot { reply } = update {
                let _ = reply.send(rustbgpd_rib::UpdateGroupSnapshot { peers: Vec::new() });
            }
        }
    });
    for description in ["two", "three", "four"] {
        let plan = mgr
            .plan_config_transaction(&source(description), None, true)
            .await
            .unwrap();
        assert_eq!(
            plan.status,
            rustbgpd_api::peer_types::RuntimeConfigTransactionStatus::Committable,
            "{description}: {}",
            plan.human_text
        );
        let committed = plan.committed_candidate.expect("one candidate");
        assert!(committed.as_str().contains("config_epoch = 1"));
        assert!(committed.as_str().contains("ebgp_requires_policy = true"));
        // What a commit leaves running: the persisted document.
        mgr.current_config =
            crate::config::Config::load_toml_with_diagnostics(committed.as_str(), "commit")
                .unwrap();
    }

    // A real change is refused and says what to do.
    let changed = source("four").replace("ebgp_requires_policy = true\n", "");
    let plan = mgr
        .plan_config_transaction(&changed, None, true)
        .await
        .unwrap();
    assert_eq!(
        plan.restart_required_sections,
        ["[global].ebgp_requires_policy"]
    );
    assert!(
        plan.human_text
            .contains("edit the daemon's config file and restart rustbgpd"),
        "{}",
        plan.human_text
    );
    drop(mgr);
    responder.abort();
}

/// Sessions read the diagnostic settings from the published value when they
/// establish: a staged candidate must stay invisible, a committed one and the
/// commit of its rollback must both arrive.
#[tokio::test]
async fn transaction_commit_publishes_diagnostic_settings() {
    let (tx, rx) = mpsc::channel(8);
    let (internal_tx, internal_rx) = mpsc::channel(8);
    let (rib_tx, mut rib_rx) = mpsc::channel(8);
    let base = make_dynamic_manager_config();
    let mut candidate = base.clone();
    candidate.policy.explain.enabled = !base.policy.explain.enabled;
    let mgr = PeerManager::new_with_config(
        rx,
        internal_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
        None,
        base.clone(),
    );
    let mut published = mgr.diagnostics.subscribe();
    let refused = candidate.clone();
    let task = tokio::spawn(mgr.run());
    acknowledge_initial_dampening_owners(&mut rib_rx).await;
    tokio::spawn(async move { while rib_rx.recv().await.is_some() {} });
    let (before, after) = (
        base.policy.explain.enabled,
        candidate.policy.explain.enabled,
    );
    for (config, prior, next) in [(candidate, before, after), (base, after, before)] {
        let (reply, done) = oneshot::channel();
        internal_tx
            .send(InternalCommand::StageTransactionConfig {
                candidate: Box::new(config),
                scope: TransactionConfigScope::Full,
                reply,
            })
            .await
            .unwrap();
        done.await.unwrap().unwrap();
        assert_eq!(published.borrow().explain_enabled, prior);
        let (reply, done) = oneshot::channel();
        tx.send(PeerManagerCommand::CommitConfigSnapshotStage { reply })
            .await
            .unwrap();
        done.await.unwrap().unwrap();
        assert_eq!(published.borrow().explain_enabled, next);
    }

    // A session rebuilt while a refused candidate was staged has its settings,
    // so the rollback must publish the old ones again.
    let (reply, done) = oneshot::channel();
    internal_tx
        .send(InternalCommand::StageTransactionConfig {
            candidate: Box::new(refused),
            scope: TransactionConfigScope::Full,
            reply,
        })
        .await
        .unwrap();
    let rollback = done.await.unwrap().unwrap();
    published.mark_unchanged();
    let (reply, done) = oneshot::channel();
    internal_tx
        .send(InternalCommand::RestoreTransactionConfig { rollback, reply })
        .await
        .unwrap();
    done.await.unwrap().unwrap();
    assert!(published.has_changed().unwrap());
    assert_eq!(published.borrow().explain_enabled, before);
    task.abort();
}

/// Restoring a written external candidate is a committable config-file
/// restore, not a no-op: a no-op would skip writing the restored file.
#[tokio::test]
async fn restore_of_written_external_candidate_reports_config_file_restore() {
    use rustbgpd_api::peer_types::RuntimeConfigTransactionStatus as Status;

    let dir = tempfile::tempdir().unwrap();
    let (config_path, _rpol_path, _dataset_path) = external_inputs_fixture(dir.path());
    let (mut mgr, _accepted, rib_rx, _keepalive) = accepted_identity_manager(&config_path);
    let responder = answer_snapshot_queries(rib_rx, 1);
    let candidate_toml = toml::to_string_pretty(&mgr.current_config).unwrap();
    let mut candidate = Config::load_toml_candidate_captured(&candidate_toml, "candidate").unwrap();
    assert!(candidate.policy.external_sources_digest.0.is_some());
    let plan = mgr
        .plan_preloaded_config_transaction(&mut candidate, None, true)
        .await
        .unwrap();
    assert_eq!(plan.status, Status::Committable, "{}", plan.human_text);
    assert_eq!(
        plan.supported_sections,
        ["config file only: restore".to_string()]
    );
    assert!(
        plan.human_text.contains("The config file does: restore"),
        "{}",
        plan.human_text
    );
    responder.await.unwrap();
}
