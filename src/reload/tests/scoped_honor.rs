use std::cell::Cell;
use std::fmt::Write as _;
use std::net::IpAddr;

use rustbgpd_api::peer_types::PolicyStatementDefinition;

use super::*;

// Current-thread tests scope counters to one reload future. Other libtests and
// the mock channel consumer do not contribute visits.
thread_local! {
    static VISITS: Cell<Option<(usize, usize)>> = const { Cell::new(None) };
}

pub(super) fn visit_source_row() {
    VISITS.set(
        VISITS
            .get()
            .map(|(rows, statements)| (rows + 1, statements)),
    );
}

pub(super) fn visit_source_statement() {
    VISITS.set(
        VISITS
            .get()
            .map(|(rows, statements)| (rows, statements + 1)),
    );
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Contents {
    statements: usize,
    elements: usize,
    bytes: usize,
}

impl Contents {
    fn strings(&mut self, strings: &[String]) {
        self.elements += strings.len();
        self.bytes += strings.iter().map(String::len).sum::<usize>();
    }

    fn statement(&mut self, rule: &PolicyStatementDefinition) {
        self.statements += 1;
        self.elements += 1;
        self.bytes += rule.action.len();
        for field in [
            &rule.prefix,
            &rule.match_as_path,
            &rule.match_neighbor_set,
            &rule.match_route_type,
            &rule.match_next_hop,
            &rule.match_rpki_validation,
            &rule.match_aspa_validation,
            &rule.set_next_hop,
        ]
        .into_iter()
        .flatten()
        {
            self.bytes += field.len();
        }
        self.strings(&rule.match_community);
        self.strings(&rule.set_community_add);
        self.strings(&rule.set_community_remove);
    }

    fn of(rows: &HonorPolicyRows) -> Self {
        let mut result = Self::default();
        for ((_, interface, _), row) in rows {
            result.bytes += interface.as_ref().map_or(0, String::len);
            result.bytes += row.peer_group.as_ref().map_or(0, String::len);
            result.strings(&row.import_names);
            result.strings(&row.export_names);
            for statement in row.import.iter().chain(&row.export) {
                result.statement(statement);
            }
        }
        result
    }
}

fn config_and_expected(n: usize, width: usize) -> (Config, Contents) {
    let mut source = String::from(
        r#"
[global]
asn = 65001
router_id = "192.0.2.1"
listen_port = 179
[global.telemetry]
log_format = "json"
[peer_groups.group]
hold_time = 90
[policy.definitions.permit-a]
default_action = "permit"
[[policy.definitions.permit-a.statements]]
action = "permit"
match_as_path_length_ge = 0
set_med = 41
[policy.definitions.permit-b]
default_action = "permit"
[[policy.definitions.permit-b.statements]]
action = "permit"
match_as_path_length_ge = 0
set_med = 42
"#,
    );
    let communities: Vec<String> = (0..width).map(|i| format!("65000:{}", 100 + i)).collect();
    let regex = "65000_".repeat(width);
    for index in 0..n {
        source.push_str("\n[[neighbors]]\nremote_asn = 65002\npeer_group = \"group\"\n");
        if index == 0 {
            source.push_str("address = \"fe80::1\"\ninterface = \"eth7\"\n");
        } else {
            writeln!(source, "address = \"192.0.2.{}\"", index + 1).unwrap();
        }
        if index % 2 == 0 {
            source.push_str("import_policy_chain = [\"permit-a\", \"permit-b\"]\nexport_policy_chain = [\"permit-b\", \"permit-a\"]\n");
        } else {
            for direction in ["import", "export"] {
                for i in 0..width {
                    writeln!(source, "[[neighbors.{direction}_policy]]\naction = \"permit\"\nmatch_as_path = {regex:?}\nmatch_community = {communities:?}\nset_community_add = {communities:?}\nset_community_remove = [\"65000:999\"]\nset_med = {}", 51+i).unwrap();
                }
            }
        }
    }
    let config = Config::load_toml_with_diagnostics(
        &crate::test_support::tier_authorized_uds_test_config(&source),
        "scoped honor fixture",
    )
    .unwrap();
    // Construct the expected shape directly from the recipe; this does not
    // traverse the observed config, call the production converter or inspect the carrier.
    let named = n / 2;
    let inline = n / 2 * 2 * width;
    let community_bytes: usize = communities.iter().map(String::len).sum();
    let expected = Contents {
        statements: inline,
        elements: named * 4 + inline * (1 + width * 2 + 1),
        bytes: "eth7".len()
            + n * "group".len()
            + named * 4 * "permit-a".len()
            + inline * ("permit".len() + regex.len() + 2 * community_bytes + "65000:999".len()),
    };
    (config, expected)
}

pub(crate) fn actor_fixture(n: usize, width: usize) -> Config {
    config_and_expected(n, width).0
}

async fn reload_honors(
    config: &Config,
    h: usize,
    tx: &mpsc::Sender<PeerManagerCommand>,
) -> SighupReloadOutcome {
    let mut desired = config.clone();
    desired.global.honor_graceful_shutdown = h >= 1;
    desired.global.honor_blackhole = h == 2;
    let desired = AcceptedConfigSnapshot::from_config_for_test(desired);
    reload_config_with_tcp_ao_recorded(
        SighupReloadPlan {
            baseline_runtime: config.clone(),
            desired,
            honor_redrive: HonorRedrive::default(),
            running_cluster_id: None,
        },
        config.global.telemetry.grpc_tcp.as_ref(),
        config.global.telemetry.grpc_uds.as_ref(),
        tx,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
    )
    .await
}

async fn count_cell(n: usize, h: usize, width: usize) {
    let (config, expected) = config_and_expected(n, width);
    let (tx, mut rx) = mpsc::channel(1);
    VISITS.set(Some((0, 0)));
    let receiver = async {
        for step in 0..h {
            let Some(PeerManagerCommand::SequentialHonor {
                setting,
                rows,
                reply,
            }) = rx.recv().await
            else {
                panic!("expected scoped honor command {step}");
            };
            assert!(matches!(
                (step, setting),
                (0, SequentialHonor::GracefulShutdown(true))
                    | (1, SequentialHonor::Blackhole(true))
            ));
            assert_eq!(rows.len(), n);
            assert_eq!(Contents::of(&rows), expected);
            assert_eq!(
                VISITS.get(),
                Some(((step + 1) * n, (step + 1) * expected.statements))
            );
            reply.send(Ok(())).unwrap();
        }
        // One check for members left running, however many neighbors there are.
        if h > 0 {
            let Some(PeerManagerCommand::BounceDynamicRangePeers { ranges, reply, .. }) =
                rx.recv().await
            else {
                panic!("expected the check for members left running");
            };
            assert!(ranges.is_empty(), "a reload resets no member");
            let nobody = rustbgpd_api::peer_types::DynamicPeerBounceOutcome::default();
            reply.send(nobody).unwrap();
        }
    };
    let (outcome, ()) = tokio::join!(reload_honors(&config, h, &tx), receiver);
    assert!(outcome.is_some(), "{outcome:?}");
    assert_eq!(VISITS.replace(None), Some((h * n, h * expected.statements)));
    assert!(matches!(
        rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    eprintln!(
        "producer n={n} h={h} width={width} rows={} statements={} elements={} payload_bytes={}",
        h * n,
        h * expected.statements,
        h * expected.elements,
        h * expected.bytes
    );
}

#[tokio::test]
async fn source_work_tracks_rows_commands_and_nested_data() {
    for n in [8, 32] {
        for h in 0..=2 {
            for width in [1, 3] {
                Box::pin(tokio::time::timeout(
                    std::time::Duration::from_secs(15),
                    count_cell(n, h, width),
                ))
                .await
                .unwrap();
            }
        }
    }
}

fn harmless_context() -> rustbgpd_policy::RouteContext<'static> {
    rustbgpd_policy::RouteContext {
        prefix: None,
        next_hop: None,
        extended_communities: &[],
        communities: &[],
        large_communities: &[],
        as_path_str: "",
        as_path: None,
        as_path_len: 0,
        origin_asn: None,
        validation_state: rustbgpd_wire::RpkiValidation::NotFound,
        aspa_state: rustbgpd_wire::AspaValidation::Unknown,
        peer_address: None,
        peer_asn: None,
        peer_group: None,
        route_type: None,
        family: None,
        evpn_route_type: None,
        local_pref: None,
        med: None,
    }
}

// Resolve the two projected chain attachments against the same active catalog;
// both alternatives always permit. Only their MEDs distinguish the inputs.
fn permitted_markers(catalog: &Config, rows: &HonorPolicyRows, index: usize) -> [u32; 2] {
    let mut neighbor = catalog.neighbors[index].clone();
    let address = neighbor.address.parse::<IpAddr>().unwrap();
    let row = &rows[&(Some(address), neighbor.interface.clone(), neighbor.vrf())];
    neighbor.import_policy_chain.clone_from(&row.import_names);
    neighbor.export_policy_chain.clone_from(&row.export_names);
    let policies = catalog
        .effective_policy_for_neighbor(&neighbor, true)
        .unwrap();
    [policies.import.unwrap(), policies.export.unwrap()].map(|chain| {
        let result = chain.evaluate(&harmless_context());
        assert_eq!(result.action, rustbgpd_policy::PolicyAction::Permit);
        result
            .modifications
            .set_med
            .expect("named permitted marker")
    })
}

#[test]
fn mixed_acknowledged_rows_keep_the_untouched_peers_permitted_markers() {
    let (mut prior, _) = config_and_expected(8, 1);
    for index in [0, 2] {
        prior.neighbors[index].import_policy_chain = vec!["permit-a".to_string()];
        prior.neighbors[index].export_policy_chain = vec!["permit-b".to_string()];
    }
    let mut desired = prior.clone();
    for index in [0, 2] {
        desired.neighbors[index].import_policy_chain = vec!["permit-b".to_string()];
        desired.neighbors[index].export_policy_chain = vec!["permit-a".to_string()];
    }
    let mut working = prior.clone();
    working.neighbors[0] = desired.neighbors[0].clone();
    let rows = honor_policy_rows(&working);
    assert_eq!(permitted_markers(&prior, &rows, 0), [42, 41]);
    assert_eq!(permitted_markers(&prior, &rows, 2), [41, 42]);

    let desired_rows = honor_policy_rows(&desired);
    assert_eq!(permitted_markers(&prior, &desired_rows, 2), [42, 41]);
}

fn ordinary_read() -> (
    PeerManagerCommand,
    oneshot::Receiver<Vec<rustbgpd_api::peer_types::PeerInfo>>,
) {
    let (reply, rx) = oneshot::channel();
    (PeerManagerCommand::ListPeers { reply }, rx)
}

#[tokio::test]
async fn capacity_one_fifo_constructs_rows_only_after_admission_and_keeps_requests_separate() {
    let (config, _) = config_and_expected(8, 1);
    let (tx, mut rx) = mpsc::channel(1);
    let (before, mut before_reply) = ordinary_read();
    tx.try_send(before)
        .unwrap_or_else(|_| panic!("ordinary read fits"));
    VISITS.set(Some((0, 0)));
    let mut reload = Box::pin(reload_honors(&config, 1, &tx));
    tokio::select! {
        biased;
        _ = &mut reload => panic!("honor must wait behind the earlier command"),
        () = std::future::ready(()) => {}
    }
    assert_eq!(VISITS.get(), Some((0, 0)));
    let Some(PeerManagerCommand::ListPeers { reply }) = rx.recv().await else {
        panic!("earlier read was not first")
    };
    reply.send(Vec::new()).unwrap();
    assert_eq!(before_reply.try_recv().unwrap().len(), 0);
    tokio::select! {
        biased;
        _ = &mut reload => panic!("honor needs its own reply"),
        () = std::future::ready(()) => {}
    }
    let Some(PeerManagerCommand::SequentialHonor { rows, reply, .. }) = rx.try_recv().ok() else {
        panic!("honor was not second")
    };
    let (after, mut after_reply) = ordinary_read();
    tx.try_send(after)
        .unwrap_or_else(|_| panic!("younger read fits behind honor"));
    assert!(matches!(
        after_reply.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    assert_eq!(rows.len(), 8);
    drop(rows);
    reply.send(Ok(())).unwrap();
    assert!(reload.await.is_some());
    let Some(PeerManagerCommand::ListPeers { reply }) = rx.recv().await else {
        panic!("younger read was not last")
    };
    reply.send(Vec::new()).unwrap();
    assert_eq!(after_reply.try_recv().unwrap().len(), 0);
    assert_eq!(VISITS.replace(None), Some((8, 8)));
}

#[tokio::test]
async fn queued_caller_cancellation_never_projects_before_admission() {
    let (config, _) = config_and_expected(8, 1);
    let (tx, mut rx) = mpsc::channel(1);
    let (before, _before_reply) = ordinary_read();
    tx.try_send(before)
        .unwrap_or_else(|_| panic!("ordinary read fits"));
    VISITS.set(Some((0, 0)));
    let mut reload = Box::pin(reload_honors(&config, 1, &tx));
    tokio::select! {
        biased;
        _ = &mut reload => panic!("unexpected admission to a full queue"),
        () = std::future::ready(()) => {}
    }
    drop(reload);
    assert!(matches!(
        rx.try_recv(),
        Ok(PeerManagerCommand::ListPeers { .. })
    ));
    assert!(matches!(
        rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    assert_eq!(VISITS.replace(None), Some((0, 0)));
}

// This independent step-5 witness uses description-only edits, with all
// policy inputs unchanged. It does not manufacture a step-6 call on failure.
#[tokio::test]
async fn rejected_peer_effect_exits_before_honor_and_retry_uses_the_applied_mix() {
    let (prior, _) = config_and_expected(8, 1);
    let mut desired = prior.clone();
    for index in [2, 4] {
        desired.neighbors[index].description = Some("updated label".into());
    }
    // The independent listener edit selects the sequential path.
    desired.neighbors[6].ttl_security = Some(true);
    let first = Box::pin(partial_round(&prior, &desired, true)).await;
    let SighupCompletion::KnownPartial { failures } = first.0.completion else {
        panic!("the earlier acknowledged edit must survive the second rejection")
    };
    assert_eq!(failures.len(), 1);
    assert_eq!(first.1.len(), 2);
    let (accepted, rejected) = (first.1[0], first.1[1]);
    let description = |config: &Config, address: IpAddr| {
        config
            .neighbor_record(&rustbgpd_api::peer_types::PeerKey::new(address, None, None))
            .unwrap()
            .description
            .clone()
    };
    assert_eq!(
        description(&first.0.runtime, accepted).as_deref(),
        Some("updated label")
    );
    assert_eq!(
        description(&first.0.runtime, rejected),
        description(&prior, rejected)
    );
    let retry = Box::pin(partial_round(&first.0.runtime, &desired, false)).await;
    assert!(matches!(retry.0.completion, SighupCompletion::Complete));
    assert_eq!(retry.1, [rejected]);
    assert_eq!(
        description(&retry.0.runtime, accepted),
        description(&desired, accepted)
    );
    assert_eq!(
        description(&retry.0.runtime, rejected),
        description(&desired, rejected)
    );
}

async fn partial_round(
    prior: &Config,
    desired: &Config,
    reject_second: bool,
) -> (SighupAuthority, Vec<IpAddr>) {
    let (tx, mut rx) = mpsc::channel(2);
    let actor = tokio::spawn(async move {
        let mut hot = Vec::new();
        let mut honors = 0;
        while let Some(cmd) = rx.recv().await {
            match cmd {
                PeerManagerCommand::HotUpdatePeer { config, reply } => {
                    hot.push(config.address);
                    if reject_second && hot.len() == 2 {
                        reply
                            .send(OwnedHotUpdatePeerOutcome::RejectedNoEffect(
                                rustbgpd_api::peer_types::PeerLifecycleError::Internal(
                                    "unapplied description".into(),
                                ),
                            ))
                            .unwrap();
                    } else {
                        reply
                            .send(OwnedHotUpdatePeerOutcome::Success {
                                stop_pending: false,
                            })
                            .unwrap();
                    }
                }
                PeerManagerCommand::ReconcilePeers {
                    changed,
                    added,
                    removed,
                    reply,
                } => {
                    assert!(!reject_second);
                    assert!(added.is_empty() && removed.is_empty());
                    assert_eq!(changed.len(), 1);
                    let row = &changed[0];
                    let key = rustbgpd_api::peer_types::PeerKey::new(
                        row.address,
                        row.interface.clone(),
                        None,
                    );
                    reply
                        .send(rustbgpd_api::peer_types::PeerReconcileOutcome {
                            effects: vec![PeerReconcileEffect::Replaced(key)],
                            ..Default::default()
                        })
                        .unwrap();
                }
                PeerManagerCommand::SequentialHonor { rows, reply, .. } => {
                    assert!(!reject_second, "known partial must return before honor");
                    assert_eq!(rows.len(), 8);
                    honors += 1;
                    reply.send(Ok(())).unwrap();
                }
                PeerManagerCommand::SyncExplainConfig { reply, .. } => {
                    reply.send(()).unwrap();
                }
                _ => panic!("unexpected sequential reload operation"),
            }
        }
        assert_eq!(honors, usize::from(!reject_second));
        hot
    });
    let outcome = reload_config_with_tcp_ao_recorded(
        SighupReloadPlan {
            baseline_runtime: prior.clone(),
            desired: AcceptedConfigSnapshot::from_config_for_test(desired.clone()),
            running_cluster_id: None,
            honor_redrive: HonorRedrive {
                graceful_shutdown: true,
                blackhole: false,
            },
        },
        prior.global.telemetry.grpc_tcp.as_ref(),
        prior.global.telemetry.grpc_uds.as_ref(),
        &tx,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
    )
    .await;
    drop(tx);
    let hot = actor.await.unwrap();
    let SighupReloadOutcome::Acknowledged(authority) = outcome else {
        panic!("{outcome:?}")
    };
    (authority, hot)
}

/// Drive the actual step-7 sender and receiving method without a network peer.
pub(crate) async fn delete_once(
    working: &mut Config,
    kind: CatalogKind,
    name: &str,
    apply: impl AsyncFnOnce(
        crate::peer_manager::SequentialDeleteInput,
    ) -> (OwnedCatalogMutationOutcome, usize),
) -> Result<policy_admin::CatalogDeletion, String> {
    let (tx, mut rx) = mpsc::channel(1);
    let reload = async move {
        let mut progress = SighupMutationProgress::new(None, false);
        sequential_delete_step(
            Some(&tx),
            &mut progress,
            working,
            &mut Arc::default(),
            kind,
            name,
        )
        .await
        .map_err(|failure| match failure {
            OwnedStepFailure::Partial(error) | OwnedStepFailure::Fenced { error, .. } => {
                error.to_string()
            }
        })?;
        Ok(progress.deletions.pop().unwrap())
    };
    let receive = async {
        if let Some(InternalCommand::SequentialCatalogDelete { input, reply }) = rx.recv().await {
            reply.send(apply(input).await).unwrap();
        }
    };
    tokio::join!(reload, receive).0
}

fn retiring_catalog_fixture() -> Config {
    let mut working = actor_fixture(2, 1);
    let mut obsolete = working.policy.definitions["permit-a"].clone();
    obsolete.statements[0].match_neighbor_set = Some("retiring".into());
    working
        .policy
        .definitions
        .insert("obsolete".into(), obsolete);
    working.policy.neighbor_sets.insert(
        "retiring".into(),
        crate::config::NeighborSetConfig {
            addresses: vec!["192.0.2.2".into()],
            remote_asns: Vec::new(),
            peer_groups: Vec::new(),
        },
    );
    // Two addressed owners share an IP. Only eth7 has switched away from
    // the obsolete policy; eth8's inline attachments are unchanged.
    working.neighbors[1].address = "fe80::1".into();
    working.neighbors[1].interface = Some("eth8".into());
    let mut committed = working.clone();
    committed.neighbors[0].export_policy_chain = vec!["obsolete".into()];
    assert!(
        CatalogKind::Policy
            .validate_delete(&mut committed, "obsolete")
            .is_err()
    );
    working
        .peer_groups
        .insert("G".into(), crate::config::PeerGroupConfig::default());
    working.policy.neighbor_sets.insert(
        "S".into(),
        crate::config::NeighborSetConfig {
            addresses: Vec::new(),
            remote_asns: Vec::new(),
            peer_groups: vec!["G".into()],
        },
    );
    working.neighbors[1].import_policy[0].match_neighbor_set = Some("S".into());
    working
}

#[tokio::test]
async fn sequential_group_delete_names_the_referring_set_before_dispatch() {
    let mut working = retiring_catalog_fixture();
    let mut progress = SighupMutationProgress::new(None, false);
    let Err(OwnedStepFailure::Partial(ReloadStepError::Rejected(owner))) = sequential_delete_step(
        None,
        &mut progress,
        &mut working,
        &mut Arc::default(),
        CatalogKind::Group,
        "G",
    )
    .await
    else {
        panic!("a structural validation or channel error is not an owner diagnostic");
    };
    assert_eq!(owner, "peer group G is still referenced by neighbor_set S");
    assert!(working.peer_groups.contains_key("G"));
}

#[tokio::test]
async fn sequential_catalog_steps_retire_a_policy_before_its_set_only_after_ack() {
    let mut working = retiring_catalog_fixture();
    let desired = AcceptedConfigSnapshot::from_config_for_test(working.clone());
    let (tx, mut rx) = mpsc::channel(1);
    let actor = tokio::spawn(async move {
        for attempt in 0..3 {
            let Some(InternalCommand::SequentialCatalogDelete {
                input: crate::peer_manager::SequentialDeleteInput::Policies { rows, .. },
                reply,
            }) = rx.recv().await
            else {
                panic!("expected the private deletion request");
            };
            let addr = Some("fe80::1".parse().unwrap());
            assert_eq!(
                rows[&(addr, Some("eth7".into()), None)].export_names,
                ["permit-b", "permit-a"]
            );
            assert_eq!(
                rows[&(addr, Some("eth8".into()), None)].export[0].set_med,
                Some(51)
            );
            let outcome = if attempt == 0 {
                OwnedCatalogMutationOutcome::FullyCompensated(CatalogMutationError::internal(
                    "restored prior policy",
                ))
            } else {
                OwnedCatalogMutationOutcome::Success
            };
            reply.send((outcome, attempt)).unwrap();
        }
    });
    let mut removed = Arc::default();
    let mut progress = SighupMutationProgress::new(None, false);
    let refusal = sequential_delete_step(
        Some(&tx),
        &mut progress,
        &mut working,
        &mut removed,
        CatalogKind::Policy,
        "obsolete",
    )
    .await;
    assert!(matches!(refusal, Err(OwnedStepFailure::Partial(_))));
    assert_eq!(
        progress.deletions,
        [],
        "a fully compensated deletion must not be published"
    );
    assert!(working.policy.definitions.contains_key("obsolete"));
    assert!(
        CatalogKind::NeighborSet
            .validate_delete(&mut working, "retiring")
            .is_err()
    );
    for (kind, name) in [
        (CatalogKind::Policy, "obsolete"),
        (CatalogKind::NeighborSet, "retiring"),
    ] {
        assert!(
            sequential_delete_step(
                Some(&tx),
                &mut progress,
                &mut working,
                &mut removed,
                kind,
                name
            )
            .await
            .is_ok()
        );
    }
    assert!(!working.policy.definitions.contains_key("obsolete"));
    assert!(!working.policy.neighbor_sets.contains_key("retiring"));
    let failure = sequential_delete_step(
        Some(&tx),
        &mut progress,
        &mut working,
        &mut removed,
        CatalogKind::NeighborSet,
        "S",
    )
    .await
    .err()
    .unwrap();
    let outcome = owned_step_failure(
        &progress,
        working,
        &desired,
        "neighbor_set.delete",
        "S".into(),
        failure,
    )
    .await;
    assert_partial_catalog_retirement(outcome);
    actor.await.unwrap();
}

fn assert_partial_catalog_retirement(outcome: SighupReloadOutcome) {
    let SighupReloadOutcome::Acknowledged(authority) = outcome else {
        panic!("expected known partial");
    };
    let SighupCompletion::KnownPartial { failures } = authority.completion else {
        panic!("expected owned diagnostic");
    };
    assert!(
        matches!(&failures[0].error, ReloadStepError::Rejected(reason) if reason == "neighbor set S is still referenced by neighbor fe80::1%eth8 import_policy")
    );
    assert!(
        authority.runtime.peer_groups.contains_key("G")
            && authority.runtime.policy.neighbor_sets.contains_key("S")
    );
    assert_eq!(
        authority
            .deletions
            .iter()
            .map(|d| (d.name.as_str(), d.affected))
            .collect::<Vec<_>>(),
        [("obsolete", 1), ("retiring", 2)]
    );
}

#[tokio::test]
async fn lost_sequential_catalog_receipt_never_returns_a_snapshot_to_publish() {
    let mut working = retiring_catalog_fixture();
    let desired = AcceptedConfigSnapshot::from_config_for_test(working.clone());
    let (tx, mut rx) = mpsc::channel(1);
    let actor = tokio::spawn(async move {
        let Some(InternalCommand::SequentialCatalogDelete { reply, .. }) = rx.recv().await else {
            panic!("expected policy delete");
        };
        reply
            .send((OwnedCatalogMutationOutcome::Success, 2))
            .unwrap();
        let Some(InternalCommand::SequentialCatalogDelete { reply, .. }) = rx.recv().await else {
            panic!("expected set delete");
        };
        drop(reply);
    });
    let mut progress = SighupMutationProgress::new(None, false);
    let mut removed = Arc::default();
    assert!(
        sequential_delete_step(
            Some(&tx),
            &mut progress,
            &mut working,
            &mut removed,
            CatalogKind::Policy,
            "obsolete"
        )
        .await
        .is_ok()
    );
    let failure = sequential_delete_step(
        Some(&tx),
        &mut progress,
        &mut working,
        &mut removed,
        CatalogKind::NeighborSet,
        "retiring",
    )
    .await
    .err()
    .unwrap();
    let outcome = owned_step_failure(
        &progress,
        working,
        &desired,
        "neighbor_set.delete",
        "retiring".into(),
        failure,
    )
    .await;
    assert!(matches!(
        outcome,
        SighupReloadOutcome::RecoveryFenced {
            reason: RuntimeConfigFenceReason::AcknowledgementLost,
            ..
        }
    ));
    actor.await.unwrap();
}

#[tokio::test]
async fn cancellation_after_admission_leaves_rows_with_only_the_accepted_command() {
    let (config, _) = config_and_expected(8, 1);
    let (tx, mut rx) = mpsc::channel(1);
    VISITS.set(Some((0, 0)));
    let mut reload = Box::pin(reload_honors(&config, 1, &tx));
    tokio::select! {
        biased;
        _ = &mut reload => panic!("accepted honor still needs its own receipt"),
        () = std::future::ready(()) => {}
    }
    assert_eq!(VISITS.get(), Some((8, 8)));
    drop(reload);
    let PeerManagerCommand::SequentialHonor { rows, reply, .. } = rx.try_recv().unwrap() else {
        panic!("dropping the enqueuer did not retract the accepted honor");
    };
    assert!(reply.is_closed());
    assert_eq!(rows.len(), 8);
    // Deliberately retain the accepted command's rows while a later ordinary
    // command passes the same channel, then release the owner's payload.
    let (query, answer) = ordinary_read();
    tx.try_send(query)
        .unwrap_or_else(|_| panic!("queue slot is free"));
    let PeerManagerCommand::ListPeers { reply } = rx.try_recv().unwrap() else {
        panic!("the next command must be the ordinary read");
    };
    reply.send(Vec::new()).unwrap();
    assert!(answer.await.unwrap().is_empty());
    drop(rows);
    assert!(matches!(
        rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    assert_eq!(VISITS.replace(None), Some((8, 8)));
}
