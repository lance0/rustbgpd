//! `retain_pre_policy` through a reload, over a real session. The peer's OPEN
//! has no Route Refresh capability, so whatever a new import policy does to
//! the route it sent, the session did with the input it kept.

use super::*;
use crate::config::{PreparedDatasetGeneration, plan_reload_peer_actions};
use crate::peer_manager::generation::{CompensatedGeneration, ReloadGenerationOutcome};

/// IPv6 is configured and not negotiated: a whole-peer replay passes over it.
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
[peer_groups.edge]
retain_pre_policy = false
[[neighbors]]
address = "127.0.0.7"
remote_asn = 65002
peer_group = "edge"
families = ["ipv4_unicast", "ipv6_unicast"]
import_policy_chain = ["pass"]
export_policy_chain = ["pass"]
"#;

fn with(retain: bool, chain: &str) -> Config {
    load_test_config(
        &BASE
            .replace(
                "retain_pre_policy = false",
                &format!("retain_pre_policy = {retain}"),
            )
            .replace(
                "import_policy_chain = [\"pass\"]",
                &format!("import_policy_chain = [\"{chain}\"]"),
            ),
    )
}

async fn established(retain: bool) -> (Retained, TcpStream) {
    let initial = with(retain, "pass");
    let (mgr, rib, task) = manager_with_rib_for(initial.clone());
    let source = PeerManager::peer_manager_config_from_resolved(
        initial.resolve_neighbor(&initial.neighbors[0]).unwrap(),
        false,
    );
    let open = graceful_open(SOURCE_ASN);
    Box::pin(established_source_on(mgr, rib, task, source, open)).await
}

async fn reload(f: &mut Retained, retain: bool, chain: &str) -> ReloadGenerationOutcome {
    let candidate = with(retain, chain);
    let actions = plan_reload_peer_actions(&f.mgr.current_config, &candidate).unwrap();
    Box::pin(f.mgr.apply_reload_generation(
        candidate,
        actions,
        PreparedDatasetGeneration::default(),
    ))
    .await
}

/// Whether the running session lists pre-policy routes, and how many.
async fn kept(f: &Retained) -> (bool, usize) {
    kept_by(&f.mgr).await
}

async fn kept_by(mgr: &PeerManager) -> (bool, usize) {
    let page = page(mgr).await;
    (page.enabled, page.routes.len())
}

/// What the running session answers about the routes it keeps.
async fn page(mgr: &PeerManager) -> rustbgpd_transport::PrePolicyPage {
    let (reply, answer) = oneshot::channel();
    mgr.peers[&key(SOURCE)]
        .handle()
        .commands_sender()
        .send(PeerCommand::ListPrePolicyRoutes {
            afi: None,
            after: None,
            page_size: 10,
            reply,
        })
        .await
        .unwrap();
    answer.await.unwrap()
}

/// Wait for the peer's IPv4 End-of-RIB. After a graceful restart its import
/// policy cannot run over kept routes before that, and a peer without Route
/// Refresh refuses the change.
pub(super) async fn await_end_of_rib(mgr: &PeerManager) {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let families = page(mgr).await.families;
            if families.iter().any(|f| f.afi == Afi::Ipv4 && f.end_of_rib) {
                return;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the peer's End-of-RIB arrives");
}

#[tokio::test]
async fn a_reload_changes_the_import_policy_of_a_peer_without_route_refresh() {
    let (mut f, _source) = established(true).await;
    let session = f.mgr.peers[&key(SOURCE)].session_id();
    assert_eq!(kept(&f).await, (true, 1));

    let outcome = reload(&mut f, true, "block").await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    f.observer.await_withdrawn(prefix()).await;
    assert_eq!(kept(&f).await, (true, 1), "a denied route is still kept");

    let outcome = reload(&mut f, true, "pass").await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    f.observer.await_advertised(prefix()).await;
    assert_eq!(f.mgr.peers[&key(SOURCE)].session_id(), session);
    f.rib_task.abort();
}

/// After a graceful restart the RIB still holds routes the session did not
/// keep, so the change is refused until End-of-RIB.
#[tokio::test]
async fn after_a_restart_the_same_reload_waits_for_end_of_rib() {
    let (mut f, source) = established(true).await;
    let old = f.mgr.peers[&key(SOURCE)].session_id();
    drop(source);
    await_back_to_idle(&mut f.mgr, old).await;
    let (mut source, session) =
        Box::pin(establish_source_with(&mut f.mgr, graceful_open(SOURCE_ASN))).await;

    for _ in 0..2 {
        let outcome = Box::pin(reload(&mut f, true, "block")).await;
        assert!(
            format!("{outcome:?}").contains("did not negotiate Route Refresh"),
            "{outcome:?}"
        );
        assert_eq!(loc_rib_count(&f.rib_tx).await, 1);
    }

    send_bgp_message(&mut source, &peer_update([198, 51, 100, 0], None)).await;
    send_bgp_message(&mut source, &restart_reconnect::end_of_rib()).await;
    await_end_of_rib(&f.mgr).await;
    let outcome = Box::pin(reload(&mut f, true, "block")).await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    await_loc_rib_count(&f.rib_tx, 0).await;
    assert_eq!(f.mgr.peers[&key(SOURCE)].session_id(), session);
    f.rib_task.abort();
}

/// The same reload without the setting is refused as before.
#[tokio::test]
async fn the_same_reload_without_the_setting_is_refused() {
    let (mut f, _source) = established(false).await;
    let outcome = reload(&mut f, false, "block").await;
    assert!(
        !matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    f.observer.drain();
    assert!(f.observer.routes.contains(&prefix()));
    f.rib_task.abort();
}

/// The peer sent two routes that policy refuses, and a dataset change permits
/// both. A limit leaves room for one, which must not fail the reload: the peer
/// cannot send the other again. Nor does the change wait for the End-of-RIB of
/// a peer that came back by graceful restart.
#[tokio::test]
async fn a_dataset_reload_past_a_blocking_limit_is_applied() {
    use rustbgpd_wire::{AsPath, AsPathSegment, Ipv4NlriEntry, Ipv4Prefix, Origin, PathAttribute};
    // Only what an accepted-prefix limit withholds is kept.
    for (limit, listed, restarted) in [
        ("max_prefixes_ipv4_unicast", 2, false),
        ("max_prefixes_ipv4_unicast", 2, true),
        ("max_prefixes_received_ipv4_unicast", 1, false),
    ] {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("in.rpol"),
            "dataset asn-set members\n\
             policy listed { term listed { if route.origin-as in members { accept } } \
             term other { reject } }",
        )
        .unwrap();
        let text = BASE
            .replace(
                "[policy.definitions.pass]",
                "[policy]\nrpol_files = [\"in.rpol\"]\n[policy.datasets.members]\n\
                 path = \"members.list\"\n[policy.definitions.pass]",
            )
            .replace(
                "retain_pre_policy = false",
                &format!("retain_pre_policy = true\nmax_prefix_action = \"block\"\n{limit} = 1"),
            )
            .replace(
                "import_policy_chain = [\"pass\"]",
                "import_policy_chain = [\"listed\"]",
            );
        let path = dir.path().join("rustbgpd.toml");
        std::fs::write(&path, tier_authorized_uds_test_config(&text)).unwrap();
        let path = path.to_str().unwrap();
        let members = dir.path().join("members.list");
        std::fs::write(&members, "64501\n").unwrap();
        let initial = Config::load_with_diagnostics(path).unwrap();
        let (mut mgr, rib, task) = manager_with_rib_for(initial.clone());
        for resolved in initial.resolved_neighbors().unwrap() {
            let config = PeerManager::peer_manager_config_from_resolved(resolved, false);
            mgr.add_peer(config, false).await.unwrap();
        }
        let mut open = graceful_open(SOURCE_ASN);
        for capability in &mut open.capabilities {
            if let Capability::GracefulRestart { restart_state, .. } = capability {
                *restart_state = restarted;
            }
        }
        let (mut source, _) = establish_source_with(&mut mgr, open).await;
        let session = mgr.peers[&key(SOURCE)].session_id();
        let routes = [100, 101].map(|subnet| Ipv4NlriEntry {
            path_id: 0,
            prefix: Ipv4Prefix::new(Ipv4Addr::new(198, 51, subnet, 0), 24),
        });
        let attrs = [
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![SOURCE_ASN])],
            }),
            PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
        ];
        let update = UpdateMessage::build(&routes, &[], &attrs, true, false, Ipv4UnicastMode::Body);
        send_bgp_message(&mut source, &Message::Update(update)).await;
        let kept = async |mgr: &PeerManager| {
            let (reply, answer) = oneshot::channel();
            let list = PeerCommand::ListPrePolicyRoutes {
                afi: None,
                after: None,
                page_size: 10,
                reply,
            };
            let commands = mgr.peers[&key(SOURCE)].handle().commands_sender();
            commands.send(list).await.unwrap();
            answer.await.unwrap().routes.len()
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            while kept(&mgr).await != listed {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(loc_rib_count(&rib).await, 0);

        std::fs::write(&members, format!("{SOURCE_ASN}\n")).unwrap();
        let bindings = &mgr.current_config.policy.dataset_bindings;
        let mut candidate =
            Config::load_with_diagnostics_and_staged_datasets(path, bindings).unwrap();
        let datasets = candidate
            .prepare_staged_datasets(bindings)
            .prepare_generation(&mgr.current_config, &candidate)
            .unwrap();
        assert_eq!(datasets.changed_names().len(), 1);
        let actions = plan_reload_peer_actions(&mgr.current_config, &candidate).unwrap();
        let outcome = Box::pin(mgr.apply_reload_generation(candidate, actions, datasets)).await;
        assert!(
            matches!(outcome, ReloadGenerationOutcome::Applied(_)),
            "{limit}: {outcome:?}"
        );
        await_loc_rib_count(&rib, 1).await;
        assert_eq!(kept(&mgr).await, listed, "{limit}");
        assert_eq!(mgr.peers[&key(SOURCE)].session_id(), session, "{limit}");
        task.abort();
    }
}

/// The setting moves in place, inherited from the group. The one reload that
/// turns it off may also need the input it kept.
#[tokio::test]
async fn a_reload_turns_the_setting_on_and_off_without_a_session_reset() {
    let (mut f, _source) = established(false).await;
    let session = f.mgr.peers[&key(SOURCE)].session_id();
    assert_eq!(kept(&f).await, (false, 0));
    for (retain, listed) in [(true, (true, 0)), (false, (false, 0))] {
        let outcome = reload(&mut f, retain, "pass").await;
        assert!(
            matches!(outcome, ReloadGenerationOutcome::Applied(_)),
            "{outcome:?}"
        );
        assert_eq!(kept(&f).await, listed);
        let source = &f.mgr.peers[&key(SOURCE)];
        assert_eq!(source.transport_config.retain_pre_policy, retain);
        assert_eq!(source.session_id(), session);
    }
    f.observer.drain();
    assert!(f.observer.withdrawn.is_empty());
    f.rib_task.abort();

    let (mut f, _source) = established(true).await;
    let outcome = reload(&mut f, false, "block").await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    f.observer.await_withdrawn(prefix()).await;
    assert_eq!(kept(&f).await, (false, 0));
    f.rib_task.abort();
}

/// What the reload changes beside the group's setting, and on what kind of
/// member.
#[derive(Clone, Copy, Debug)]
struct Edit {
    /// The import policy reads other dataset contents, or else is another one.
    dataset: bool,
    dynamic: bool,
    local_revalidation: bool,
}

const OTHER: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 9));

/// The source inherits everything from `edge`. The other neighbor's session is
/// replaced, which can fail after the source took its part.
fn edited(dir: &std::path::Path, edit: Edit, after: bool, retain: bool) -> std::path::PathBuf {
    std::fs::write(
        dir.join("in.rpol"),
        "dataset asn-set members\n\
         policy listed { term listed { if route.origin-as in members { accept } } \
         term other { reject } }\n\
         policy none { term all { reject } }",
    )
    .unwrap();
    let listed = if after && edit.dataset {
        64501
    } else {
        SOURCE_ASN
    };
    std::fs::write(dir.join("members.list"), format!("{listed}\n")).unwrap();
    let chain = if after && !edit.dataset {
        "none"
    } else {
        "listed"
    };
    let hold = if after { 60 } else { 90 };
    let source = if edit.dynamic {
        "[[dynamic_neighbors]]\nprefix = \"127.0.0.0/28\""
    } else {
        "[[neighbors]]\naddress = \"127.0.0.7\""
    };
    let rpki = if edit.local_revalidation {
        "[rpki]\nlocal_revalidation = true"
    } else {
        ""
    };
    let text = format!(
        r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"
{rpki}
[policy]
rpol_files = ["in.rpol"]
[policy.datasets.members]
path = "members.list"
[policy.definitions.pass]
default_action = "permit"
[peer_groups.edge]
retain_pre_policy = {retain}
families = ["ipv4_unicast", "ipv6_unicast"]
import_policy_chain = ["{chain}"]
export_policy_chain = ["pass"]
{source}
remote_asn = {SOURCE_ASN}
peer_group = "edge"
[[neighbors]]
address = "{OTHER}"
remote_asn = 65009
hold_time = {hold}
"#
    );
    let path = dir.join("rustbgpd.toml");
    std::fs::write(&path, tier_authorized_uds_test_config(&text)).unwrap();
    path
}

/// The source has sent one IPv4 and one IPv6 route and cannot send them again
/// without a new session.
async fn kept_in_both_families(
    config: &Config,
) -> (
    PeerManager,
    mpsc::Sender<RibUpdate>,
    tokio::task::JoinHandle<()>,
    TcpStream,
) {
    use rustbgpd_wire::{AsPath, AsPathSegment, MpReachNlri, Origin, PathAttribute};
    let (mut mgr, rib, task) = manager_with_rib_for(config.clone());
    for resolved in config.resolved_neighbors().unwrap() {
        let config = PeerManager::peer_manager_config_from_resolved(resolved, false);
        mgr.add_peer(config, false).await.unwrap();
    }
    let mut open = graceful_open(SOURCE_ASN);
    open.capabilities.push(Capability::MultiProtocol {
        afi: Afi::Ipv6,
        safi: Safi::Unicast,
    });
    let (mut source, _) = establish_source_with(&mut mgr, open).await;
    send_bgp_message(&mut source, &peer_update([198, 51, 100, 0], None)).await;
    let reach = MpReachNlri {
        afi: Afi::Ipv6,
        safi: Safi::Unicast,
        next_hop: "2001:db8::7".parse().unwrap(),
        link_local_next_hop: None,
        announced: vec![rustbgpd_wire::NlriEntry {
            path_id: 0,
            prefix: Prefix::V6(rustbgpd_wire::Ipv6Prefix::new(
                "2001:db8:feed::".parse().unwrap(),
                48,
            )),
        }],
        flowspec_announced: vec![],
        vpn_flowspec_announced: vec![],
        vpn_announced: vec![],
        labeled_announced: vec![],
        rtc_announced: vec![],
        evpn_announced: vec![],
        bgpls_announced: vec![],
    };
    let attrs = [
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![SOURCE_ASN])],
        }),
        PathAttribute::MpReachNlri(Box::new(reach)),
    ];
    let update = UpdateMessage::build(&[], &[], &attrs, true, false, Ipv4UnicastMode::Body);
    send_bgp_message(&mut source, &Message::Update(update)).await;
    await_loc_rib_count(&rib, 2).await;
    assert_eq!(kept_by(&mgr).await, (true, 2));
    (mgr, rib, task, source)
}

/// The edit went back: the session is the one that was up, and it still holds
/// both routes for the next change.
async fn assert_nothing_changed(
    mgr: &PeerManager,
    rib: &mpsc::Sender<RibUpdate>,
    session: u64,
    edit: Edit,
) {
    let source = &mgr.peers[&key(SOURCE)];
    assert_eq!(source.session_id(), session, "{edit:?}");
    assert!(source.handle().is_established(), "{edit:?}");
    assert!(source.transport_config.retain_pre_policy, "{edit:?}");
    assert_eq!(kept_by(mgr).await, (true, 2), "{edit:?}");
    await_loc_rib_count(rib, 2).await;
}

/// The edit was applied: both routes are evaluated again, on the same session,
/// before the kept copies go.
async fn assert_turned_off(
    mgr: &PeerManager,
    rib: &mpsc::Sender<RibUpdate>,
    session: u64,
    edit: Edit,
) {
    await_loc_rib_count(rib, 0).await;
    let source = &mgr.peers[&key(SOURCE)];
    assert_eq!(source.session_id(), session, "{edit:?}");
    assert!(source.handle().is_established(), "{edit:?}");
    assert!(!source.transport_config.retain_pre_policy, "{edit:?}");
    assert_eq!(kept_by(mgr).await, (false, 0), "{edit:?}");
}

async fn reload_edit(edit: Edit, retain: bool, fail: bool) {
    let dir = tempfile::tempdir().unwrap();
    let path = edited(dir.path(), edit, false, true);
    let initial = Config::load_with_diagnostics(path.to_str().unwrap()).unwrap();
    let (mut mgr, rib, task, _source) = kept_in_both_families(&initial).await;
    let session = mgr.peers[&key(SOURCE)].session_id();
    if fail {
        mgr.inject_reconfigure_failures.insert(key(OTHER), 0);
    }

    let path = edited(dir.path(), edit, true, retain);
    let bindings = &mgr.current_config.policy.dataset_bindings;
    let mut candidate =
        Config::load_with_diagnostics_and_staged_datasets(path.to_str().unwrap(), bindings)
            .unwrap();
    let datasets = candidate
        .prepare_staged_datasets(bindings)
        .prepare_generation(&mgr.current_config, &candidate)
        .unwrap();
    assert_eq!(datasets.changed_names().is_empty(), !edit.dataset);
    let actions = plan_reload_peer_actions(&mgr.current_config, &candidate).unwrap();
    let outcome = Box::pin(mgr.apply_reload_generation(candidate, actions, datasets)).await;
    if fail {
        let ReloadGenerationOutcome::FullyCompensated(CompensatedGeneration {
            error: message, ..
        }) = outcome
        else {
            panic!("{edit:?}: {outcome:?}");
        };
        assert!(message.ends_with("prior generation restored"), "{message}");
        assert_nothing_changed(&mgr, &rib, session, edit).await;
    } else {
        assert!(
            matches!(outcome, ReloadGenerationOutcome::Applied(_)),
            "{edit:?}: {outcome:?}"
        );
        assert_turned_off(&mgr, &rib, session, edit).await;
    }
    task.abort();
}

fn edits() -> impl Iterator<Item = Edit> {
    [
        (false, false, false),
        (false, true, false),
        (true, false, false),
        (true, true, false),
        (true, false, true),
    ]
    .into_iter()
    .map(|(dataset, dynamic, local_revalidation)| Edit {
        dataset,
        dynamic,
        local_revalidation,
    })
}

/// The control: a reload that leaves the setting on is undone from the kept
/// routes.
#[tokio::test]
async fn a_failed_reload_is_undone_from_the_kept_routes() {
    for edit in edits() {
        Box::pin(reload_edit(edit, true, true)).await;
    }
}

/// The reload that turns the setting off needs the kept routes until nothing
/// can undo it: the peer cannot send its routes again.
#[tokio::test]
async fn a_failed_reload_that_turns_the_setting_off_keeps_the_routes() {
    for edit in edits() {
        Box::pin(reload_edit(edit, false, true)).await;
    }
}

#[tokio::test]
async fn an_applied_reload_that_turns_the_setting_off_frees_the_routes() {
    for edit in edits() {
        Box::pin(reload_edit(edit, false, false)).await;
    }
}

/// The reload edits the policy of a range and gives the address of one of its
/// members to a static neighbor, and a later neighbor fails to start. The
/// ended member has no policy left to put back, and that is no failure.
#[tokio::test]
async fn a_failed_reload_over_a_replaced_member_is_undone() {
    for dataset in [false, true] {
        let edit = Edit {
            dataset,
            dynamic: true,
            local_revalidation: false,
        };
        let dir = tempfile::tempdir().unwrap();
        let path = edited(dir.path(), edit, false, true);
        let initial = Config::load_with_diagnostics(path.to_str().unwrap()).unwrap();
        let (mut mgr, rib, task, _source) = kept_in_both_families(&initial).await;

        let path = edited(dir.path(), edit, true, true);
        let text = std::fs::read_to_string(&path).unwrap();
        let text = text.replace("hold_time = 60", "hold_time = 90")
            + &format!(
                "[[neighbors]]\naddress = \"{SOURCE}\"\nremote_asn = {SOURCE_ASN}\n\
                 peer_group = \"edge\"\nadmin_down = true\n\
                 [[neighbors]]\naddress = \"127.0.0.50\"\nremote_asn = 65050\n"
            );
        std::fs::write(&path, text).unwrap();
        let bindings = &mgr.current_config.policy.dataset_bindings;
        let mut candidate =
            Config::load_with_diagnostics_and_staged_datasets(path.to_str().unwrap(), bindings)
                .unwrap();
        let datasets = candidate
            .prepare_staged_datasets(bindings)
            .prepare_generation(&mgr.current_config, &candidate)
            .unwrap();
        assert_eq!(datasets.changed_names().is_empty(), !dataset);
        let actions = plan_reload_peer_actions(&mgr.current_config, &candidate).unwrap();
        mgr.fail_next_peer_start = true;
        let outcome = Box::pin(mgr.apply_reload_generation(candidate, actions, datasets)).await;
        let ReloadGenerationOutcome::FullyCompensated(message) = outcome else {
            panic!("dataset={dataset}: {outcome:?}");
        };
        assert!(message.error.contains("add 127.0.0.50:"), "{message:?}");
        assert!(!mgr.peers.contains_key(&key(SOURCE)), "dataset={dataset}");
        await_loc_rib_count(&rib, 0).await;
        task.abort();
    }
}

/// After a graceful restart, a refused change names the End-of-RIB that ends
/// the refusal. Without the kept routes only disabling the neighbor helps. The
/// check before a change, the session itself and the RFC 8212 check agree.
#[tokio::test]
async fn a_refused_import_change_after_a_restart_names_what_ends_the_refusal() {
    for retain in [false, true] {
        let (mut f, source) = Box::pin(established(retain)).await;
        drop(source);
        await_retention(&f.rib_tx, f.source_peer, 1).await;
        let (_source, _) =
            Box::pin(establish_source_with(&mut f.mgr, graceful_open(SOURCE_ASN))).await;

        let reload = Box::pin(reload(&mut f, retain, "block")).await;
        let reads = OperatorReadAdmission::Served;
        let presence = f
            .mgr
            .qualify_rfc8212_import_transition(&key(SOURCE), None, reads, None)
            .await
            .unwrap_err()
            .to_string();
        let install = rustbgpd_transport::ImportPolicyInstall::Change;
        let session = f.mgr.peers[&key(SOURCE)]
            .handle()
            .update_import_policy_timeout(None, install, Duration::from_secs(5))
            .await
            .unwrap_err();
        let session = crate::peer_manager::policy::install_refusal(&key(SOURCE), &session);
        for text in [format!("{reload:?}"), presence, session.to_string()] {
            let wait = text.contains("wait for the neighbor's End-of-RIB and try again");
            assert_eq!(wait, retain, "{text}");
            assert_eq!(text.contains("disable"), !retain, "{text}");
        }
        f.rib_task.abort();
    }
}
