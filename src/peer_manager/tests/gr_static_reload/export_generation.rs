//! A successful reload must not emit an UPDATE that neither complete
//! configuration would send. Inspect the old socket, including announcements
//! subsequently withdrawn or corrected by an outbound refresh.
use super::*;
use crate::config::{PreparedDatasetGeneration, plan_reload_peer_actions};
use crate::peer_manager::generation::ReloadGenerationOutcome;
use crate::test_support::route_from_peer;
use rustbgpd_wire::{AsPath, AsPathSegment, Ipv6Prefix, Origin, PathAttribute};

mod datasets;
mod walk;

const BASE: &str = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"
[policy.definitions.pass]
default_action = "permit"
[policy.definitions.block]
default_action = "deny"
"#;
const CLIENT: &str = r#"
[[neighbors]]
address = "127.0.0.7"
remote_asn = 65002
import_policy_chain = ["pass"]
"#;

fn target() -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24)
}

fn barrier() -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24)
}

async fn client(initial: &Config) -> (Retained, TcpStream) {
    let (mgr, rib, task) = manager_with_rib_for(initial.clone());
    let cfg = PeerManager::peer_manager_config_from_resolved(
        initial.resolve_neighbor(&initial.neighbors[0]).unwrap(),
        false,
    );
    let mut open = graceful_open(SOURCE_ASN);
    open.capabilities
        .extend([Capability::RouteRefresh, Capability::EnhancedRouteRefresh]);
    open.capabilities.push(Capability::MultiProtocol {
        afi: Afi::Ipv6,
        safi: Safi::Unicast,
    });
    Box::pin(established_source_on(mgr, rib, task, cfg, open)).await
}

// Feed the real TCP client from the fixture's other registration. The AS path
// and 0:65002 tag exercise independent export decisions.
async fn announce(f: &Retained, prefix: Ipv4Prefix) {
    let mut route = route_from_peer(
        Prefix::V4(prefix),
        "10.0.0.3".parse().unwrap(),
        rustbgpd_rib::RouteOrigin::Ebgp,
        0,
        OBSERVER,
    );
    let mut attrs = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![OBSERVER_ASN])],
        }),
    ];
    if prefix == target() {
        attrs.push(PathAttribute::Communities(vec![SOURCE_ASN]));
    }
    route.attributes = rustbgpd_rib::AttrSet::new(attrs);
    f.rib_tx
        .send(RibUpdate::RoutesReceived {
            peer: observer_peer(),
            session_id: 1,
            announced: vec![route],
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

#[derive(Default, Debug)]
struct Seen {
    paths: Vec<AsPath>,
    next_hops: Vec<IpAddr>,
}

// A later prefix on the same session, or the replacing session's predecessor
// sending Cease, bounds the read without sleeping or testing for silence.
async fn read_exports(socket: &mut TcpStream, replaced: bool) -> Seen {
    let mut buf = BytesMut::new();
    let mut seen = Seen::default();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let msg = read_bgp_message(socket, &mut buf).await;
            let Message::Update(update) = msg else {
                if let Message::Notification(notification) = msg {
                    assert!(replaced, "unexpected close: {notification:?}");
                    assert_eq!(notification.code, rustbgpd_wire::NotificationCode::Cease);
                    break;
                }
                continue;
            };
            let parsed = update.parse(true, false, &[]).unwrap();
            for attr in parsed.attributes {
                match attr {
                    PathAttribute::AsPath(path)
                        if parsed.announced.iter().any(|n| n.prefix == target()) =>
                    {
                        seen.paths.push(path);
                    }
                    PathAttribute::MpReachNlri(mp)
                        if mp.afi == Afi::Ipv6 && !mp.announced.is_empty() =>
                    {
                        seen.next_hops.push(mp.next_hop);
                    }
                    _ => {}
                }
            }
            if !replaced && parsed.announced.iter().any(|n| n.prefix == barrier()) {
                break;
            }
        }
    })
    .await
    .expect("old writer reaches the barrier");
    seen
}

async fn reload(f: &mut Retained, candidate: Config, datasets: PreparedDatasetGeneration) -> bool {
    let actions = plan_reload_peer_actions(&f.mgr.current_config, &candidate).unwrap();
    let before = f.mgr.peers[&key(SOURCE)].session_id();
    await_loc_rib_count(&f.rib_tx, 2).await;
    assert_eq!(advertised_count(&f.rib_tx, f.source_peer).await, 0);
    let outcome = Box::pin(f.mgr.apply_reload_generation(candidate, actions, datasets)).await;
    let ReloadGenerationOutcome::Applied(receipt) = outcome else {
        panic!("{outcome:?}");
    };
    let replaced = f.mgr.peers[&key(SOURCE)].session_id() != before;
    assert_eq!(receipt.replaced, usize::from(replaced));
    replaced
}

async fn hot_exports(old: Config, next: Config, ipv6: bool) -> Seen {
    let (mut f, mut socket) = Box::pin(client(&old)).await;
    if ipv6 {
        let route = route_from_peer(
            Prefix::V6(Ipv6Prefix::new("2001:db8:feed::".parse().unwrap(), 48)),
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            rustbgpd_rib::RouteOrigin::Local,
            0,
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        );
        let (reply, response) = oneshot::channel();
        f.rib_tx
            .send(RibUpdate::InjectRoute { route, reply })
            .await
            .unwrap();
        response.await.unwrap().unwrap();
    } else {
        announce(&f, target()).await;
    }
    assert!(!Box::pin(reload(&mut f, next, PreparedDatasetGeneration::default())).await);
    announce(&f, barrier()).await;
    let seen = read_exports(&mut socket, false).await;
    f.rib_task.abort();
    seen
}

async fn v6_exports(before: bool, after: bool) -> Vec<IpAddr> {
    let config = |policy: &str, configured: bool| {
        let nh = if configured {
            "local_ipv6_nexthop = \"2001:db8::1\""
        } else {
            ""
        };
        load_test_config(&format!(
            r#"{BASE}{CLIENT}
families = ["ipv4_unicast", "ipv6_unicast"]
export_policy_chain = ["{policy}"]
{nh}"#
        ))
    };
    Box::pin(hot_exports(
        config("block", before),
        config("pass", after),
        true,
    ))
    .await
    .next_hops
}

#[tokio::test]
async fn permit_respects_the_available_ipv6_next_hop() {
    assert_eq!(
        v6_exports(true, true).await,
        ["2001:db8::1".parse::<IpAddr>().unwrap()]
    );
    assert_eq!(v6_exports(false, false).await, Vec::<IpAddr>::new());
}

#[tokio::test]
async fn permit_cannot_use_the_removed_ipv6_next_hop() {
    assert_eq!(v6_exports(true, false).await, Vec::<IpAddr>::new());
}

async fn group_exports(before: bool, after: bool) -> Vec<AsPath> {
    let config = |policy: &str, strip: bool| {
        let knob = if strip {
            "remove_private_as = \"all\""
        } else {
            ""
        };
        load_test_config(&format!(
            r#"{BASE}
[peer_groups.edge]
export_policy_chain = ["{policy}"]
{knob}
{CLIENT}
peer_group = "edge""#
        ))
    };
    let old = config("block", before);
    let next = config("pass", after);
    assert!(crate::config::peer_group_change_hot_applicable(
        &old.peer_groups["edge"],
        &next.peer_groups["edge"]
    ));
    Box::pin(hot_exports(old, next, false)).await.paths
}

fn path(sequence: Vec<u32>) -> AsPath {
    AsPath {
        segments: vec![AsPathSegment::AsSequence(sequence)],
    }
}

#[tokio::test]
async fn group_permit_respects_existing_private_as_handling() {
    assert_eq!(
        group_exports(false, false).await,
        [path(vec![65001, OBSERVER_ASN])]
    );
    assert_eq!(group_exports(true, true).await, [path(vec![65001])]);
}

#[tokio::test]
async fn group_permit_must_strip_private_as_from_the_first_update() {
    let paths = group_exports(false, true).await;
    let expected = path(vec![65001]);
    assert_eq!(paths.first(), Some(&expected));
    assert!(paths.iter().all(|p| p == &expected), "{paths:?}");
}

async fn detach_gate(before: bool, after: bool) -> Vec<AsPath> {
    let config = |control: bool, attachments: &str| {
        load_test_config(&format!(
            r#"{BASE}
[policy.conditional_advertisements.backup]
advertise_policy = "pass"
advertise_if = "present"
condition_prefixes = ["10.0.0.0/8"]
{CLIENT}
route_server_client = true
rs_control_communities = {control}
export_policy_chain = ["pass"]
conditional_advertisements = [{attachments}]"#
        ))
    };
    let (mut f, mut socket) = Box::pin(client(&config(before, "\"backup\""))).await;
    announce(&f, target()).await;
    let replaced = Box::pin(reload(
        &mut f,
        config(after, ""),
        PreparedDatasetGeneration::default(),
    ))
    .await;
    assert_eq!(replaced, before != after);
    f.mgr.run_due_reconciles().await;
    if !replaced {
        announce(&f, barrier()).await;
    }
    let seen = read_exports(&mut socket, replaced).await;
    f.rib_task.abort();
    seen.paths
}

#[tokio::test]
async fn detaching_gate_respects_existing_rs_control() {
    assert_eq!(
        Box::pin(detach_gate(false, false)).await,
        [path(vec![OBSERVER_ASN])]
    );
    assert_eq!(
        Box::pin(detach_gate(true, true)).await,
        Vec::<AsPath>::new()
    );
}

#[tokio::test]
async fn detaching_gate_cannot_bypass_rs_control_before_replacement() {
    assert_eq!(
        Box::pin(detach_gate(false, true)).await,
        Vec::<AsPath>::new()
    );
}

async fn rs_exports(before: bool, after: bool) -> Vec<AsPath> {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("config.toml");
    let policy = dir.path().join("members.rpol");
    std::fs::write(
        &policy,
        r"dataset prefix-set primary
policy members-out {
  term selected { if route.prefix in primary { reject } }
  term rest { accept }
}",
    )
    .unwrap();
    let write = |control: bool, deny: &str| {
        std::fs::write(dir.path().join("primary.list"), deny).unwrap();
        let toml = format!(
            r#"{BASE}
[policy]
rpol_files = [{policy:?}]
[policy.datasets.primary]
path = "primary.list"
{CLIENT}
hold_time = 90
route_server_client = true
rs_control_communities = {control}
export_policy_chain = ["members-out"]"#
        );
        std::fs::write(&file, tier_authorized_uds_test_config(&toml)).unwrap();
    };
    write(before, "203.0.113.0/24");
    let initial = Config::load_with_diagnostics(file.to_str().unwrap()).unwrap();
    let (mut f, mut socket) = Box::pin(client(&initial)).await;
    announce(&f, target()).await;
    write(after, "198.51.100.0/24");
    let bindings = &initial.policy.dataset_bindings;
    let mut next =
        Config::load_with_diagnostics_and_staged_datasets(file.to_str().unwrap(), bindings)
            .unwrap();
    let staged = next.prepare_staged_datasets(bindings);
    let datasets = staged.prepare_generation(&initial, &next).unwrap();
    assert_eq!(datasets.changed_names(), ["primary"]);
    let replaced = Box::pin(reload(&mut f, next, datasets)).await;
    assert_eq!(replaced, before != after);
    if !replaced {
        announce(&f, barrier()).await;
    }
    let seen = read_exports(&mut socket, replaced).await;
    f.rib_task.abort();
    seen.paths
}

#[tokio::test]
async fn dataset_permit_respects_existing_rs_control() {
    assert_eq!(
        Box::pin(rs_exports(false, false)).await,
        [path(vec![OBSERVER_ASN])]
    );
    assert_eq!(Box::pin(rs_exports(true, true)).await, Vec::<AsPath>::new());
}

#[tokio::test]
async fn dataset_permit_cannot_bypass_rs_control_before_replacement() {
    assert_eq!(
        Box::pin(rs_exports(false, true)).await,
        Vec::<AsPath>::new()
    );
}

// A denying chain can hide the usual barrier prefix. Read through the start
// of a later refresh, including any UPDATE withdrawn before the commit.
async fn before_refresh(socket: &mut TcpStream) -> Vec<AsPath> {
    use rustbgpd_wire::{RouteRefreshMessage, RouteRefreshSubtype};
    let request = RouteRefreshMessage::new(Afi::Ipv4, Safi::Unicast);
    send_bgp_message(socket, &Message::RouteRefresh(request)).await;
    let mut paths = Vec::new();
    let mut buf = BytesMut::new();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match read_bgp_message(socket, &mut buf).await {
                Message::RouteRefresh(rr) if rr.subtype() == RouteRefreshSubtype::BoRR => break,
                Message::Update(update) => {
                    let parsed = update.parse(true, false, &[]).unwrap();
                    if parsed.announced.iter().any(|n| n.prefix == target()) {
                        for attr in parsed.attributes {
                            if let PathAttribute::AsPath(path) = attr {
                                paths.push(path);
                            }
                        }
                    }
                }
                Message::Notification(reason) => panic!("unexpected close: {reason:?}"),
                _ => {}
            }
        }
    })
    .await
    .expect("the writer reaches the refresh marker");
    paths
}

// A continuing session: no session setting changes, so no hold covers it.
async fn continuing_gate(old: (&str, &str), next: (&str, &str)) -> Vec<AsPath> {
    let config = |(policy, attachments): (&str, &str)| {
        load_test_config(&format!(
            r#"{BASE}
[policy.conditional_advertisements.backup]
advertise_policy = "pass"
advertise_if = "present"
condition_prefixes = ["10.0.0.0/8"]
{CLIENT}
export_policy_chain = ["{policy}"]
conditional_advertisements = [{attachments}]"#
        ))
    };
    let (mut f, mut socket) = Box::pin(client(&config(old))).await;
    announce(&f, target()).await;
    let datasets = PreparedDatasetGeneration::default();
    assert!(!Box::pin(reload(&mut f, config(next), datasets)).await);
    f.mgr.run_due_reconciles().await;
    let paths = before_refresh(&mut socket).await;
    f.rib_task.abort();
    paths
}

#[tokio::test]
async fn continuing_gate_controls() {
    let gated = "\"backup\"";
    assert_eq!(
        Box::pin(continuing_gate(("pass", gated), ("pass", ""))).await,
        [path(vec![65001, OBSERVER_ASN])]
    );
    assert_eq!(
        Box::pin(continuing_gate(("block", gated), ("block", ""))).await,
        Vec::<AsPath>::new()
    );
}

#[tokio::test]
async fn detaching_gate_cannot_expose_the_old_export_chain() {
    assert_eq!(
        Box::pin(continuing_gate(("pass", "\"backup\""), ("block", ""))).await,
        Vec::<AsPath>::new()
    );
}

fn shared_gate_config(denied: &str) -> crate::config::Config {
    load_test_config(&format!(
        r#"{BASE}
[policy.definitions.shared]
default_action = "permit"
[[policy.definitions.shared.statements]]
action = "deny"
prefix = "{denied}"
[policy.conditional_advertisements.backup]
advertise_policy = "shared"
advertise_if = "present"
condition_prefixes = ["10.0.0.0/8"]
{CLIENT}
export_policy_chain = ["shared"]
conditional_advertisements = ["backup"]"#
    ))
}

// `SetPolicy` on one definition used both as the export chain and as a gate's
// advertise policy. A route received between the two steps is exported at once.
async fn catalog_policy_edit(denied: &str) -> Vec<AsPath> {
    use rustbgpd_api::peer_types::{
        OwnedCatalogMutation, OwnedCatalogMutationOutcome, PeerManagerCommand,
    };
    let (mut f, mut socket) = Box::pin(client(&shared_gate_config("192.0.2.128/25"))).await;
    f.mgr.reconcile_conditional_advertisements().await;
    await_loc_rib_count(&f.rib_tx, 1).await;
    let (tx, mut rx) = mpsc::channel(64);
    let real = std::mem::replace(&mut f.mgr.rib_tx, tx);
    let announced = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let seen_install = Arc::clone(&announced);
    let forward = tokio::spawn(async move {
        while let Some(update) = rx.recv().await {
            let install = matches!(update, RibUpdate::InstallConditionalAdvertisements { .. });
            real.send(update).await.unwrap();
            if install && !seen_install.load(std::sync::atomic::Ordering::Relaxed) {
                let mut route = route_from_peer(
                    Prefix::V4(target()),
                    "10.0.0.3".parse().unwrap(),
                    rustbgpd_rib::RouteOrigin::Ebgp,
                    0,
                    OBSERVER,
                );
                route.attributes = rustbgpd_rib::AttrSet::new(vec![
                    PathAttribute::Origin(Origin::Igp),
                    PathAttribute::AsPath(AsPath {
                        segments: vec![AsPathSegment::AsSequence(vec![OBSERVER_ASN])],
                    }),
                ]);
                real.send(RibUpdate::RoutesReceived {
                    peer: observer_peer(),
                    session_id: 1,
                    announced: vec![route],
                    withdrawn: vec![],
                    flowspec_announced: vec![],
                    flowspec_withdrawn: vec![],
                    evpn_announced: vec![],
                    evpn_withdrawn: vec![],
                    validated_with: None,
                })
                .await
                .unwrap();
                seen_install.store(true, std::sync::atomic::Ordering::Relaxed);
            }
        }
    });
    let next = shared_gate_config(denied);
    let (reply, response) = oneshot::channel();
    let _ = Box::pin(
        f.mgr
            .dispatch_command(PeerManagerCommand::OwnedCatalogMutation {
                mutation: OwnedCatalogMutation::SetPolicy {
                    name: "shared".into(),
                    definition: Box::new(
                        crate::policy_admin::named_policy_from_config(&next, "shared").unwrap(),
                    ),
                },
                reply,
            }),
    )
    .await;
    let outcome = response.await.unwrap();
    assert!(
        matches!(outcome, OwnedCatalogMutationOutcome::Success),
        "{outcome:?}"
    );
    assert!(announced.load(std::sync::atomic::Ordering::Relaxed));
    f.mgr.run_due_reconciles().await;
    let seen = before_refresh(&mut socket).await;
    forward.abort();
    f.rib_task.abort();
    seen
}

#[tokio::test]
async fn catalog_policy_edit_control_keeps_the_gate() {
    // The edited gate still selects the target, so it holds the route.
    assert_eq!(
        Box::pin(catalog_policy_edit("198.51.100.0/24")).await,
        Vec::<AsPath>::new()
    );
}

#[tokio::test]
async fn catalog_policy_edit_cannot_pair_the_new_gate_with_the_old_chain() {
    assert_eq!(
        Box::pin(catalog_policy_edit("203.0.113.0/24")).await,
        Vec::<AsPath>::new()
    );
}

/// An unchanged gate whose condition reads the changed dataset. Returns the
/// paths sent to the client by a reload that applies, or by one that fails
/// late and rolls back.
async fn condition_dataset_reload(old: [&str; 2], next: [&str; 2], fails: bool) -> Vec<AsPath> {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("config.toml");
    let policy = dir.path().join("members.rpol");
    std::fs::write(
        &policy,
        r"dataset prefix-set primary
policy primary-up {
  term selected { if route.prefix in primary { accept } }
  term rest { reject }
}",
    )
    .unwrap();
    let write = |[chain, primary]: [&str; 2], tail: &str| {
        std::fs::write(dir.path().join("primary.list"), primary).unwrap();
        let toml = format!(
            r#"{BASE}
[policy]
rpol_files = [{policy:?}]
[policy.datasets.primary]
path = "primary.list"
[policy.conditional_advertisements.backup]
advertise_policy = "pass"
advertise_if = "present"
condition_prefixes = ["192.0.2.0/24"]
condition_policy = "primary-up"
settle_time = 0
{CLIENT}
export_policy_chain = ["{chain}"]
conditional_advertisements = ["backup"]
{tail}"#
        );
        std::fs::write(&file, tier_authorized_uds_test_config(&toml)).unwrap();
    };
    write(old, "");
    let initial = Config::load_with_diagnostics(file.to_str().unwrap()).unwrap();
    let (mut f, mut socket) = Box::pin(client(&initial)).await;
    let sent = |[chain, listed]: [&str; 2]| 2 * usize::from([chain, listed] == RELEASED);
    announce(&f, target()).await;
    announce(&f, barrier()).await;
    await_loc_rib_count(&f.rib_tx, 3).await;
    assert_eq!(advertised_count(&f.rib_tx, f.source_peer).await, sent(old));
    let last = sent(if fails { old } else { next });
    let addition = "[[neighbors]]\naddress = \"127.0.0.90\"\nremote_asn = 65090\n";
    write(next, if fails { addition } else { "" });
    let bindings = &initial.policy.dataset_bindings;
    let mut next =
        Config::load_with_diagnostics_and_staged_datasets(file.to_str().unwrap(), bindings)
            .unwrap();
    let staged = next.prepare_staged_datasets(bindings);
    let datasets = staged.prepare_generation(&initial, &next).unwrap();
    assert_eq!(datasets.changed_names(), ["primary"]);
    let actions = plan_reload_peer_actions(&f.mgr.current_config, &next).unwrap();
    f.mgr.fail_next_peer_start = fails;
    let outcome = Box::pin(f.mgr.apply_reload_generation(next, actions, datasets)).await;
    if fails {
        assert!(
            matches!(outcome, ReloadGenerationOutcome::FullyCompensated(_)),
            "{outcome:?}"
        );
    } else {
        assert!(
            matches!(outcome, ReloadGenerationOutcome::Applied(_)),
            "{outcome:?}"
        );
    }
    f.mgr.run_due_reconciles().await;
    // The closing install releases held routes at the next resync.
    tokio::time::timeout(Duration::from_secs(5), async {
        while advertised_count(&f.rib_tx, f.source_peer).await != last {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    let seen = before_refresh(&mut socket).await;
    f.rib_task.abort();
    seen
}

// The leak tests release the gate only where the export chain denies, so
// neither configuration sends the route.
const GATE_HOLDS: &str = "198.51.100.0/24";
const GATE_ADVERTISES: &str = "192.0.2.0/24";
const RELEASED: [&str; 2] = ["pass", GATE_ADVERTISES];

#[tokio::test]
async fn a_condition_dataset_can_release_the_gate() {
    let released = condition_dataset_reload(["block", GATE_HOLDS], RELEASED, false);
    assert_eq!(Box::pin(released).await, [path(vec![65001, OBSERVER_ASN])]);
}

#[tokio::test]
async fn a_new_chain_cannot_run_under_the_old_condition_dataset() {
    let sent = condition_dataset_reload(["block", GATE_ADVERTISES], ["pass", GATE_HOLDS], false);
    assert_eq!(Box::pin(sent).await, Vec::<AsPath>::new());
}

#[tokio::test]
async fn a_restored_chain_cannot_run_under_the_new_condition_dataset() {
    let sent = condition_dataset_reload(["pass", GATE_HOLDS], ["block", GATE_ADVERTISES], true);
    assert_eq!(Box::pin(sent).await, Vec::<AsPath>::new());
}

// The same shared-definition edit as `catalog_policy_edit`, applied
// as a config transaction through the owner loop: stage, then live impact.
async fn transaction_policy_edit(denied: &str) -> Vec<AsPath> {
    use crate::peer_manager::{InternalCommand, TransactionConfigScope};
    use rustbgpd_api::peer_types::{PeerManagerCommand, ResolvedPeerPolicy};
    let old = shared_gate_config("192.0.2.128/25");
    let next = shared_gate_config(denied);
    let class =
        crate::config::classify_config_transaction_v1(&crate::config::diff_config(&old, &next));
    assert_eq!(
        class.supported_sections,
        ["[policy] definitions", "[policy] live impact"]
    );
    assert!(class.unsupported_sections.is_empty(), "{class:?}");
    assert!(class.restart_required_sections.is_empty(), "{class:?}");

    let (mut f, mut socket) = Box::pin(client(&old)).await;
    await_loc_rib_count(&f.rib_tx, 1).await;
    f.mgr.run_due_reconciles().await;
    let (tx, rx) = mpsc::channel(8);
    let (internal_tx, internal_rx) = mpsc::channel(8);
    f.mgr.rx = rx;
    f.mgr.internal_rx = Some(internal_rx);
    let run = tokio::spawn(f.mgr.run());
    let (reply, staged) = oneshot::channel();
    internal_tx
        .send(InternalCommand::StageTransactionConfig {
            candidate: Box::new(next.clone()),
            scope: TransactionConfigScope::Full,
            reply,
        })
        .await
        .unwrap();
    let _rollback = staged.await.unwrap().unwrap();
    // The coordinator resolves the live targets here.
    let chains = next
        .effective_policy_for_neighbor(&next.neighbors[0], false)
        .unwrap();
    // The owner answers a read only after the loop turn that follows the stage.
    let (reply, listed) = oneshot::channel();
    tx.send(PeerManagerCommand::ListPeers { reply })
        .await
        .unwrap();
    listed.await.unwrap();
    // A route received between the two steps is exported at once.
    let mut route = route_from_peer(
        Prefix::V4(target()),
        "10.0.0.3".parse().unwrap(),
        rustbgpd_rib::RouteOrigin::Ebgp,
        0,
        OBSERVER,
    );
    route.attributes = rustbgpd_rib::AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(path(vec![OBSERVER_ASN])),
    ]);
    f.rib_tx
        .send(RibUpdate::RoutesReceived {
            peer: observer_peer(),
            session_id: 1,
            announced: vec![route],
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        })
        .await
        .unwrap();
    await_loc_rib_count(&f.rib_tx, 2).await;
    let (reply, applied) = oneshot::channel();
    tx.send(PeerManagerCommand::ApplyPolicyImpactSnapshot {
        static_targets: vec![ResolvedPeerPolicy {
            address: SOURCE,
            interface: None,
            vrf: None,
            import_policy: chains.import,
            export_policy: chains.export,
        }],
        dynamic_ranges: Vec::new(),
        reply,
    })
    .await
    .unwrap();
    applied.await.unwrap().unwrap();
    let (reply, committed) = oneshot::channel();
    tx.send(PeerManagerCommand::CommitConfigSnapshotStage { reply })
        .await
        .unwrap();
    committed.await.unwrap().unwrap();
    let seen = before_refresh(&mut socket).await;
    run.abort();
    f.rib_task.abort();
    seen
}

#[tokio::test]
async fn review_transaction_policy_edit_control_keeps_the_gate() {
    assert_eq!(
        Box::pin(transaction_policy_edit("198.51.100.0/24")).await,
        Vec::<AsPath>::new()
    );
}

#[tokio::test]
async fn review_transaction_policy_edit_cannot_pair_the_new_gate_with_the_old_chain() {
    assert_eq!(
        Box::pin(transaction_policy_edit("203.0.113.0/24")).await,
        Vec::<AsPath>::new()
    );
}
