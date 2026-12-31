//! An import change can be refused after the RIB has staged new limits.
//! The client does not negotiate Route Refresh, so the real policy preflight
//! rejects it. Recovery must not advertise beyond the old cap in the meantime.
use super::*;
use crate::peer_manager::generation::ReloadGenerationOutcome;
use crate::reload::{self, SighupReloadOutcome, SighupReloadPlan};
use rustbgpd_api::runtime_config_settlement::{
    OwnedRuntimeConfigOperation, OwnedRuntimeConfigOutcome, RuntimeConfigFenceReason,
    RuntimeConfigSettlementPhase,
};

const BASE: &str = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"
[policy.definitions.pass]
default_action = "permit"
[policy.definitions.block]
default_action = "deny"
[[neighbors]]
address = "127.0.0.7"
remote_asn = 65002
import_policy_chain = ["pass"]
export_policy_chain = ["pass"]
max_prefixes_out_ipv4_unicast = 1
"#;

#[tokio::test]
async fn first_receiver_is_capped_before_roster_completion() {
    let initial = load_test_config(
        &BASE
            .replace("127.0.0.7", "127.0.0.8")
            .replace("65002", "65003"),
    );
    let (tx, rx) = mpsc::channel(64);
    let (_queries, query_rx) = mpsc::channel(4);
    let rib = RibManager::new(rx, query_rx, None, None, BgpMetrics::new()).with_local_as(65001);
    let task = crate::start_rib(rib, &tx, &initial).await.unwrap();
    let mut mgr = test_peer_manager();
    mgr.rib_tx = tx.clone();
    mgr.add_peer(make_config(OBSERVER, OBSERVER_ASN))
        .await
        .unwrap();
    mgr.add_peer(make_config(SOURCE, SOURCE_ASN)).await.unwrap();
    let mut open = graceful_open(OBSERVER_ASN);
    open.bgp_identifier = Ipv4Addr::new(10, 0, 0, 3);
    let (mut client, _) = establish_peer_with(&mut mgr, OBSERVER, open).await;
    let (mut source, _) = establish_source_with(&mut mgr, graceful_open(SOURCE_ASN)).await;
    let receiver = mgr.rib_peer_of(&key(OBSERVER));
    send_bgp_message(&mut source, &peer_update([198, 51, 100, 0], None)).await;
    read_prefix(&mut client, &mut BytesMut::new(), prefix()).await;
    for (count, net) in [(2, [203, 0, 113, 0]), (3, [192, 0, 2, 0])] {
        send_bgp_message(&mut source, &peer_update(net, None)).await;
        await_loc_rib_count(&tx, count).await;
        assert_eq!(advertised_count(&tx, receiver).await, 1);
        let (reply, state) = oneshot::channel();
        tx.send(RibUpdate::QueryPeerOutboundState {
            peer: receiver,
            reply,
        })
        .await
        .unwrap();
        let row = state
            .await
            .unwrap()
            .outbound_prefix_limits
            .into_iter()
            .find(|r| r.family == "ipv4_unicast")
            .unwrap();
        assert_eq!((row.limit, row.usage, row.blocking), (Some(1), 1, true));
    }
    task.abort();
}

async fn read_prefix(socket: &mut TcpStream, buf: &mut BytesMut, expected: Prefix) {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Message::Update(update) = read_bgp_message(socket, buf).await {
                let parsed = update.parse(true, false, &[]).unwrap();
                assert_eq!(parsed.withdrawn, []);
                let hits = parsed
                    .announced
                    .iter()
                    .filter(|entry| Prefix::V4(entry.prefix) == expected)
                    .count();
                if hits != 0 {
                    assert_eq!(hits, 1);
                    return;
                }
            }
        }
    })
    .await
    .expect("client receives the expected prefix");
}

async fn row(f: &Retained) -> (Option<u32>, u64, bool) {
    let (reply, rx) = oneshot::channel();
    f.rib_tx
        .send(RibUpdate::QueryPeerOutboundState {
            peer: f.source_peer,
            reply,
        })
        .await
        .unwrap();
    let row = rx
        .await
        .unwrap()
        .outbound_prefix_limits
        .into_iter()
        .find(|r| r.family == "ipv4_unicast")
        .unwrap();
    (row.limit, row.usage, row.blocking)
}

// Reverse the usual fixture direction: the raw registration feeds routes
// to the TCP session, so we can read its advertisements off the wire.
async fn announce(f: &Retained, route: Prefix) {
    f.rib_tx
        .send(RibUpdate::RoutesReceived {
            peer: observer_peer(),
            session_id: 1,
            announced: vec![crate::test_support::route_from_peer(
                route,
                "10.0.0.3".parse().unwrap(),
                rustbgpd_rib::RouteOrigin::Ebgp,
                0,
                OBSERVER,
            )],
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        })
        .await
        .unwrap();
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Case {
    Accept,
    Refuse,
    Unused,
    LostAck,
}

async fn lose_stage_ack(mut rx: mpsc::Receiver<RibUpdate>, rib: mpsc::Sender<RibUpdate>) {
    rib.send(rx.recv().await.unwrap()).await.unwrap();
    let Some(RibUpdate::StageOutboundPrefixLimits { txn, reply }) = rx.recv().await else {
        panic!("expected staging")
    };
    let (tx, staged) = oneshot::channel();
    rib.send(RibUpdate::StageOutboundPrefixLimits { txn, reply: tx })
        .await
        .unwrap();
    staged.await.unwrap().unwrap();
    drop(reply);
}

async fn established_client(initial: &Config) -> (Retained, TcpStream) {
    let (mgr, rib, task) = manager_with_rib_for(initial.clone());
    reload::apply_outbound_prefix_limits(&rib, initial)
        .await
        .unwrap();
    let cfg = PeerManager::peer_manager_config_from_resolved(
        initial.resolve_neighbor(&initial.neighbors[0]).unwrap(),
        false,
    );
    Box::pin(established_source_on(
        mgr,
        rib,
        task,
        cfg,
        graceful_open(SOURCE_ASN),
    ))
    .await
}

fn limit_candidate(
    case: Case,
    path: &std::path::Path,
    initial: &Config,
) -> (String, Arc<crate::AcceptedConfigSnapshot>) {
    let mut candidate = BASE.replace("unicast = 1", "unicast = 2");
    if case != Case::Accept {
        candidate = candidate.replace(
            "import_policy_chain = [\"pass\"]",
            "import_policy_chain = [\"block\"]",
        );
    }
    let candidate = tier_authorized_uds_test_config(&candidate);
    std::fs::write(path, &candidate).unwrap();
    let prior = crate::AcceptedConfigSnapshot::from_config_for_test(initial.clone());
    let desired = crate::AcceptedConfigSnapshot::load_for_reload(
        path,
        &prior,
        &initial.policy.dataset_bindings,
    )
    .unwrap();
    (candidate, Arc::new(desired))
}

async fn reload_limit(case: Case, operation: &OwnedRuntimeConfigOperation) -> SighupReloadOutcome {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("test.toml");
    let initial = load_test_config(BASE);
    let (candidate, desired) = limit_candidate(case, &path, &initial);
    let (mut f, mut socket) = Box::pin(established_client(&initial)).await;
    let rib = f.rib_tx.clone();
    let mut buf = BytesMut::new();
    let first = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24));
    let second = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24));
    announce(&f, first).await;
    read_prefix(&mut socket, &mut buf, first).await;
    let blocked = case != Case::Unused;
    if blocked {
        announce(&f, second).await;
        await_loc_rib_count(&rib, 3).await;
    }
    let before = (Some(1), 1, blocked);
    assert_eq!(row(&f).await, before);
    let (pm, _rx) = mpsc::channel(1);
    let (internal, mut commands) = mpsc::channel(1);
    let (via, rx) = mpsc::channel(1);
    let dispatch = if case == Case::LostAck {
        tokio::spawn(lose_stage_ack(rx, rib.clone()));
        &via
    } else {
        &rib
    };
    let reload = reload::reload_config_with_tcp_ao(
        SighupReloadPlan {
            baseline_runtime: initial.clone(),
            desired,
            honor_redrive: reload::HonorRedrive::default(),
            running_cluster_id: None,
        },
        initial.global.telemetry.grpc_tcp.as_ref(),
        initial.global.telemetry.grpc_uds.as_ref(),
        &pm,
        Some(&internal),
        Some(dispatch),
        None,
        None,
        None,
        Some(operation),
    );
    let manager = async {
        if case == Case::LostAck {
            return;
        }
        let Some(InternalCommand::ApplyReloadGeneration {
            candidate,
            actions,
            datasets,
            reply,
            ..
        }) = commands.recv().await
        else {
            panic!("expected generation")
        };
        // FIFO barrier while the generation is undecided. Even an immediate
        // recovery tick may not send the blocked prefix.
        assert_eq!(row(&f).await, before);
        let result = Box::pin(f.mgr.apply_reload_generation(*candidate, actions, datasets)).await;
        if case == Case::Accept {
            assert!(
                matches!(&result, ReloadGenerationOutcome::Applied(_)),
                "{result:?}"
            );
        } else {
            assert!(
                matches!(&result, ReloadGenerationOutcome::RejectedNoEffect(message)
                    if message.contains("Route Refresh")),
                "{result:?}"
            );
        }
        reply.send(result).unwrap();
    };
    let (outcome, ()) = tokio::join!(Box::pin(reload), Box::pin(manager));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), candidate);
    if case == Case::Accept {
        read_prefix(&mut socket, &mut buf, second).await;
        assert_eq!(row(&f).await, (Some(2), 2, false));
    } else {
        assert_eq!(row(&f).await, before);
        assert_eq!(
            f.mgr.current_config.outbound_prefix_limits(),
            initial.outbound_prefix_limits()
        );
    }
    f.rib_task.abort();
    outcome
}

async fn settle(case: Case) {
    let settlement = crate::RuntimeConfigSettlementWatchdog::new();
    let result = settlement
        .execute_owned(
            crate::RuntimeConfigOperationKind::Sighup,
            crate::RuntimeConfigCoordinator::new(),
            crate::DaemonGate::new(),
            crate::OwnedRuntimeConfigRequestContext::detached().response_attached(),
            move |op| async move {
                op.advance_phase(RuntimeConfigSettlementPhase::Mutating);
                let outcome = tokio::time::timeout(
                    Duration::from_secs(15),
                    Box::pin(reload_limit(case, &op)),
                )
                .await
                .unwrap();
                match outcome {
                    SighupReloadOutcome::Acknowledged(_) if case == Case::Accept => {
                        OwnedRuntimeConfigOutcome::AcknowledgedAuthority(())
                    }
                    SighupReloadOutcome::CleanNoEffect(error)
                        if matches!(case, Case::Unused | Case::Refuse) =>
                    {
                        OwnedRuntimeConfigOutcome::CleanNoEffect(Err(error))
                    }
                    SighupReloadOutcome::RecoveryFenced {
                        error,
                        reason: RuntimeConfigFenceReason::AcknowledgementLost,
                    } if case == Case::LostAck => {
                        eprintln!("lost stage acknowledgement: {error}");
                        OwnedRuntimeConfigOutcome::Fenced {
                            error,
                            reason: RuntimeConfigFenceReason::AcknowledgementLost,
                        }
                    }
                    other => panic!("unexpected settlement: {other:?}"),
                }
            },
        )
        .await;
    assert_eq!(result.is_ok(), case == Case::Accept);
    assert!(!settlement.has_owner());
}

// Run the real watchdog in children: a regression must not stop the
// surrounding test process. Check a receipt too, since a panic in the
// executor can itself cause exit 70.
#[tokio::test]
async fn generation_limit_settlement() {
    const CHILD: &str = "RUSTBGPD_TEST_LIMIT_SETTLEMENT";
    match std::env::var(CHILD).as_deref() {
        Ok("lost") => {
            Box::pin(settle(Case::LostAck)).await;
            panic!("a lost staging acknowledgement must not settle");
        }
        Ok("clean") => {
            for case in [Case::Refuse, Case::Unused, Case::Accept] {
                Box::pin(settle(case)).await;
            }
            eprintln!("clean limit settlements");
        }
        _ => {
            for (case, status, receipt) in [
                ("clean", 0, "clean limit settlements"),
                (
                    "lost",
                    70,
                    "lost stage acknowledgement: prefix_limit.activate",
                ),
            ] {
                let output = std::process::Command::new(std::env::current_exe().unwrap())
                    .args(["generation_limit_settlement", "--nocapture"])
                    .env(CHILD, case)
                    .output()
                    .unwrap();
                assert!(
                    String::from_utf8_lossy(&output.stderr).contains(receipt),
                    "{output:?}"
                );
                assert_eq!(output.status.code(), Some(status), "{output:?}");
            }
        }
    }
}
