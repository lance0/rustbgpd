//! A real session that works through one UPDATE for longer than the 500 ms the
//! manager waits for a policy update. The update is withdrawn: the edit is
//! refused, the daemon keeps running, and the session never installs the chain.

use super::*;
use rustbgpd_policy::{Policy, PolicyAction, PolicyStatement, RouteContext, RouteModifications};
use std::time::Instant;

/// Routes in the UPDATE that keeps the session busy.
const BURST: u32 = 1_000;
/// How long it should keep the session busy: well past the 500 ms.
const BUSY: Duration = Duration::from_millis(2_500);

/// An import chain of `count` prefix statements that match no test route.
fn long_chain(count: u32) -> PolicyChain {
    let entries = (0..count)
        .map(|i| PolicyStatement {
            prefix: Some(Prefix::V4(Ipv4Prefix::new(
                Ipv4Addr::from((172 << 24) | (i << 4)),
                28,
            ))),
            ge: None,
            le: None,
            action: PolicyAction::Deny,
            match_community: vec![],
            match_as_path: None,
            match_neighbor_set: None,
            match_route_type: None,
            match_evpn_route_type: None,
            match_rpki_validation: None,
            match_aspa_validation: None,
            match_as_path_length_ge: None,
            match_as_path_length_le: None,
            match_local_pref_ge: None,
            match_local_pref_le: None,
            match_med_ge: None,
            match_med_le: None,
            match_next_hop: None,
            modifications: RouteModifications::default(),
        })
        .collect();
    PolicyChain::new(vec![Policy {
        entries,
        default_action: PolicyAction::Permit,
    }])
}

fn burst() -> Message {
    let Message::Update(one) = peer_update(HELD, None) else {
        unreachable!("peer_update builds an UPDATE")
    };
    let attributes = one.parse(true, false, &[]).unwrap().attributes;
    let nlri: Vec<_> = (0..BURST)
        .map(|i| rustbgpd_wire::Ipv4NlriEntry {
            path_id: 0,
            prefix: Ipv4Prefix::new(Ipv4Addr::from((20 << 24) | (i << 8)), 24),
        })
        .collect();
    Message::Update(UpdateMessage::build(
        &nlri,
        &[],
        &attributes,
        true,
        false,
        Ipv4UnicastMode::Body,
    ))
}

/// A chain that keeps the session busy for about [`BUSY`] on this machine.
fn busy_chain() -> PolicyChain {
    const PROBE: u32 = 20_000;
    let probe = long_chain(PROBE);
    let _ = probe.compiled_shared();
    let context = RouteContext {
        prefix: Some(network(HELD)),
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
    };
    let start = Instant::now();
    for _ in 0..20 {
        assert_eq!(probe.evaluate(&context).action, PolicyAction::Permit);
    }
    let per_statement = start.elapsed().as_nanos() / u128::from(20 * PROBE);
    let statements = BUSY.as_nanos() / (per_statement.max(1) * u128::from(BURST));
    long_chain(u32::try_from(statements).unwrap().max(PROBE))
}

/// Which chain the edit changes, and the path that applies it.
#[derive(Clone, Copy, Debug)]
struct Case {
    import: bool,
    path: Path,
}

#[derive(Clone, Copy, Debug)]
enum Path {
    /// A policy command or transaction.
    Api,
    /// A neighbor edit in a reload.
    Reload,
    /// A peer-group edit.
    Group,
}

async fn edit_policy(f: &mut Retained, case: Case, installed: &PolicyChain) -> (Class, String) {
    let import = if case.import {
        deny_policy_chain()
    } else {
        installed.clone()
    };
    let export = (!case.import).then(deny_policy_chain);
    match case.path {
        Path::Api => apply_snapshot(&mut f.mgr, vec![policy(SOURCE, Some(import), export)]).await,
        Path::Reload => {
            let mut config = make_config(SOURCE, SOURCE_ASN);
            config.import_policy = Some(import);
            config.export_policy = export;
            let (reply, result) = oneshot::channel();
            let _ = Box::pin(
                f.mgr
                    .dispatch_command(PeerManagerCommand::HotUpdatePeer { config, reply }),
            )
            .await;
            let outcome = result.await.unwrap();
            (hot_class(&outcome), format!("{outcome:?}"))
        }
        Path::Group => group_edit(&mut f.mgr, false, keys([SOURCE])).await,
    }
}

async fn a_busy_session_keeps_its_policy(case: Case) {
    // The work of other sessions. Without any, no idle worker takes over the
    // timers while the busy session holds the worker that drove them.
    let running = Arc::new(());
    let (runtime, others) = (tokio::runtime::Handle::current(), Arc::downgrade(&running));
    std::thread::spawn(move || {
        while others.upgrade().is_some() {
            std::thread::sleep(Duration::from_millis(2));
            drop(runtime.spawn(async {}));
        }
    });

    let (mgr, rib, task) = manager_with_rib_for(load_test_config(GROUP_RELOAD_TOML));
    let installed = busy_chain();
    let mut config = make_config(SOURCE, SOURCE_ASN);
    config.import_policy = Some(installed.clone());
    if matches!(case.path, Path::Group) {
        config.peer_group = Some("edge".to_string());
    }
    let (mut f, mut source) = Box::pin(live_source(mgr, &rib, task, config)).await;

    send_bgp_message(&mut source, &burst()).await;
    tokio::time::timeout(Duration::from_secs(5), async {
        let session = f.mgr.peers[&key(SOURCE)].handle();
        let answer_within = Duration::from_millis(20);
        while session.query_state_timeout(answer_within).await.is_some() {}
    })
    .await
    .expect("the UPDATE keeps the session busy");

    let (class, reply) = edit_policy(&mut f, case, &installed).await;
    assert_eq!(class, Class::NoEffect, "{case:?}: {reply}");
    assert!(reply.contains("did not take the policy"), "{reply}");
    assert!(
        f.mgr.peers[&key(SOURCE)].policy_settled(Some(&installed), None),
        "nothing is owed or unknown"
    );

    // The withdrawn command is still in the session's queue and must do
    // nothing there: a route sent after it is gone passes the prior chains.
    let session = f.mgr.peers[&key(SOURCE)].handle();
    assert!(session.query_state().await.is_some());
    send_bgp_message(&mut source, &peer_update(LATER, None)).await;
    f.observer.await_advertised(network(LATER)).await;
    assert!(rib_export_chain(&rib, f.source_peer).await.is_none());

    let (class, reply) = edit_policy(&mut f, case, &installed).await;
    assert_eq!(
        class,
        Class::Applied,
        "{case:?}: the retry applies: {reply}"
    );
    f.rib_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_busy_session_refuses_an_import_change_through_the_api() {
    let case = Case {
        import: true,
        path: Path::Api,
    };
    Box::pin(a_busy_session_keeps_its_policy(case)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_busy_session_refuses_an_export_change_through_the_api() {
    let case = Case {
        import: false,
        path: Path::Api,
    };
    Box::pin(a_busy_session_keeps_its_policy(case)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_busy_session_refuses_an_import_change_through_the_reload() {
    let case = Case {
        import: true,
        path: Path::Reload,
    };
    Box::pin(a_busy_session_keeps_its_policy(case)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_busy_session_refuses_an_export_change_through_the_reload() {
    let case = Case {
        import: false,
        path: Path::Reload,
    };
    Box::pin(a_busy_session_keeps_its_policy(case)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_busy_session_refuses_a_peer_group_policy_change() {
    let case = Case {
        import: true,
        path: Path::Group,
    };
    Box::pin(a_busy_session_keeps_its_policy(case)).await;
}
