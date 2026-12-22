//! API catalog mutations must not pair a new exported policy with old
//! per-session export-shaping settings, nor emit a route either complete
//! configuration denies.
use super::*;
use crate::config::peer_group_change_hot_applicable;
use crate::test_support::route_from_peer;
use bytes::BytesMut;
use rustbgpd_api::peer_types::{
    OwnedCatalogMutation, OwnedCatalogMutationOutcome, PeerGroupDefinition, PeerManagerCommand,
};
use rustbgpd_wire::{AsPath, AsPathSegment, Ipv6Prefix, Origin, PathAttribute};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use tokio::net::TcpStream;
use tokio::sync::oneshot;

mod edits;

const BASE: &str = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"
[policy.definitions.permit-all]
default_action = "permit"
[policy.definitions.deny-v6]
default_action = "permit"
[[policy.definitions.deny-v6.statements]]
action = "deny"
prefix = "2001:db8:feed::/48"
[policy.definitions.deny-target]
default_action = "permit"
[[policy.definitions.deny-target.statements]]
action = "deny"
prefix = "203.0.113.0/24"
"#;

fn target() -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24)
}

fn barrier() -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24)
}

fn group_config(policy: &str, next_hop: Option<&str>, remove_private_as: Option<&str>) -> Config {
    let next_hop = next_hop
        .map(|value| format!("local_ipv6_nexthop = \"{value}\"\n"))
        .unwrap_or_default();
    let remove_private_as = remove_private_as
        .map(|value| format!("remove_private_as = \"{value}\"\n"))
        .unwrap_or_default();
    load_test_config(&format!(
        r#"{BASE}
[peer_groups.edge]
hold_time = 90
families = ["ipv4_unicast", "ipv6_unicast"]
export_policy_chain = ["{policy}"]
{next_hop}{remove_private_as}
[[neighbors]]
address = "127.0.0.7"
remote_asn = 65002
peer_group = "edge"

[[neighbors]]
address = "127.0.0.9"
remote_asn = 65003
peer_group = "edge"
"#
    ))
}

async fn client(initial: &Config) -> (Retained, TcpStream) {
    let (mgr, rib, task) = manager_with_rib_for(initial.clone());
    let cfg = PeerManager::peer_manager_config_from_resolved(
        initial.resolve_neighbor(&initial.neighbors[0]).unwrap(),
        false,
    );
    let mut open = graceful_open(SOURCE_ASN);
    open.capabilities.push(Capability::MultiProtocol {
        afi: Afi::Ipv6,
        safi: Safi::Unicast,
    });
    Box::pin(established_source_on(mgr, rib, task, cfg, open)).await
}

async fn announce_prefix(f: &Retained, prefix: Ipv4Prefix) {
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

async fn read_exports(socket: &mut TcpStream) -> Seen {
    let mut buf = BytesMut::new();
    let mut seen = Seen::default();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let msg = read_bgp_message(socket, &mut buf).await;
            let Message::Update(update) = msg else {
                if let Message::Notification(notification) = msg {
                    panic!("unexpected close: {notification:?}");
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
            if parsed.announced.iter().any(|n| n.prefix == barrier()) {
                break;
            }
        }
    })
    .await
    .expect("the client reaches the barrier route");
    seen
}

fn next_definition(
    f: &Retained,
    policy: &str,
    next_hop: Option<&str>,
    remove_private_as: Option<&str>,
) -> PeerGroupDefinition {
    let mut definition =
        crate::policy_admin::config_peer_group_to_api(&f.mgr.current_config.peer_groups["edge"]);
    definition.export_policy_chain = vec![policy.to_string()];
    definition.local_ipv6_nexthop = next_hop.map(str::to_string);
    definition.remove_private_as = remove_private_as.map(str::to_string);
    definition
}

pub(super) async fn set_peer_group(
    f: &mut Retained,
    definition: PeerGroupDefinition,
) -> OwnedCatalogMutationOutcome {
    let (reply, response) = oneshot::channel();
    let _ = Box::pin(
        f.mgr
            .dispatch_command(PeerManagerCommand::OwnedCatalogMutation {
                mutation: OwnedCatalogMutation::SetPeerGroup {
                    name: "edge".to_string(),
                    definition: Box::new(definition),
                },
                reply,
            }),
    )
    .await;
    response.await.expect("peer manager answers SetPeerGroup")
}

fn assert_hot(old: &Config, new_definition: &PeerGroupDefinition) {
    let next = crate::policy_admin::apply_peer_group_definition(
        old.peer_groups.get("edge"),
        new_definition.clone(),
    );
    assert!(
        peer_group_change_hot_applicable(&old.peer_groups["edge"], &next),
        "fixture must take the API peer-group hot path"
    );
}

/// API `SetPeerGroup` with a policy permit and the sole IPv6 next-hop removed
/// must not emit the IPv6 route through the old next hop. The fixture is a
/// real loopback eBGP session on the running RIB.
#[tokio::test]
async fn set_peer_group_permit_cannot_use_the_removed_ipv6_nexthop() {
    let old = group_config("deny-v6", Some("2001:db8::1"), None);
    let (mut f, mut socket) = Box::pin(client(&old)).await;
    let definition = next_definition(&f, "permit-all", None, None);
    assert_hot(&old, &definition);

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
    await_loc_rib_count(&f.rib_tx, 2).await;
    assert_eq!(advertised_count(&f.rib_tx, f.source_peer).await, 0);

    let outcome = set_peer_group(&mut f, definition).await;
    assert!(
        matches!(outcome, OwnedCatalogMutationOutcome::Success),
        "{outcome:?}"
    );
    announce_prefix(&f, barrier()).await;
    let seen = read_exports(&mut socket).await;
    assert!(
        seen.next_hops.is_empty(),
        "new group removed local_ipv6_nexthop; neither config permits this UPDATE: {:?}",
        seen.next_hops
    );
    f.rib_task.abort();
}

fn path(sequence: Vec<u32>) -> AsPath {
    AsPath {
        segments: vec![AsPathSegment::AsSequence(sequence)],
    }
}

/// A later member refusal compensates the first member. Its rollback must not
/// expose the route while restoring the prior policy ahead of the prior
/// next-hop setting: before (permit-all without a next hop) and the candidate
/// (deny-v6 with a next hop) both deny the IPv6 route.
#[tokio::test]
async fn set_peer_group_compensation_must_not_pair_old_policy_with_candidate_nexthop() {
    const STUB: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 9));
    let old = group_config("permit-all", None, None);
    let (mut f, mut socket) = Box::pin(client(&old)).await;
    let definition = next_definition(&f, "deny-v6", Some("2001:db8::1"), None);
    assert_hot(&old, &definition);

    let _ = install_reset_recording_peer_at(&mut f.mgr, &key(STUB), true, 0, None);
    f.mgr.inject_hot_update_refusals.insert(key(STUB));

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
    await_loc_rib_count(&f.rib_tx, 2).await;
    assert_eq!(advertised_count(&f.rib_tx, f.source_peer).await, 0);

    let outcome = set_peer_group(&mut f, definition).await;
    assert!(
        matches!(outcome, OwnedCatalogMutationOutcome::FullyCompensated(_)),
        "the later member refusal must compensate the first member: {outcome:?}"
    );
    announce_prefix(&f, barrier()).await;
    let seen = read_exports(&mut socket).await;
    assert!(
        seen.next_hops.is_empty(),
        "compensation paired the prior permit-all policy with the candidate next hop; \
         both complete configs deny the route: {:?}",
        seen.next_hops
    );
    f.rib_task.abort();
}

/// `SetPeerGroup` permits a previously denied prefix and enables
/// `remove_private_as` in one hot edit. The first UPDATE for the newly
/// permitted prefix must already carry the stripped `AS_PATH`.
#[tokio::test]
async fn set_peer_group_permit_must_strip_private_as_from_the_first_update() {
    let old = group_config("deny-target", None, None);
    let (mut f, mut socket) = Box::pin(client(&old)).await;
    let definition = next_definition(&f, "permit-all", None, Some("all"));
    assert_hot(&old, &definition);

    announce_prefix(&f, target()).await;
    await_loc_rib_count(&f.rib_tx, 2).await;
    assert_eq!(advertised_count(&f.rib_tx, f.source_peer).await, 0);

    let outcome = set_peer_group(&mut f, definition).await;
    assert!(
        matches!(outcome, OwnedCatalogMutationOutcome::Success),
        "{outcome:?}"
    );
    announce_prefix(&f, barrier()).await;
    let seen = read_exports(&mut socket).await;
    let expected = path(vec![65001]);
    assert_eq!(
        seen.paths.first(),
        Some(&expected),
        "first UPDATE must strip private ASNs: {:?}",
        seen.paths
    );
    assert!(
        seen.paths.iter().all(|p| p == &expected),
        "every UPDATE must carry the stripped AS_PATH: {:?}",
        seen.paths
    );
    f.rib_task.abort();
}

/// Control: when `remove_private_as` is already in force, a policy-only
/// `SetPeerGroup` (no hot knob change) delivers the newly permitted prefix
/// with the stripped `AS_PATH`. This separates the fixture's path parsing and
/// export encoding from the hot-edit ordering above.
#[tokio::test]
async fn set_peer_group_policy_only_permit_uses_existing_remove_private_as() {
    let old = group_config("deny-target", None, Some("all"));
    let (mut f, mut socket) = Box::pin(client(&old)).await;
    let definition = next_definition(&f, "permit-all", None, Some("all"));
    assert!(
        f.mgr.peer_group_policy_only_update("edge", &definition),
        "the control must take the policy-only snapshot path"
    );

    announce_prefix(&f, target()).await;
    await_loc_rib_count(&f.rib_tx, 2).await;
    assert_eq!(advertised_count(&f.rib_tx, f.source_peer).await, 0);

    let outcome = set_peer_group(&mut f, definition).await;
    assert!(
        matches!(outcome, OwnedCatalogMutationOutcome::Success),
        "{outcome:?}"
    );
    announce_prefix(&f, barrier()).await;
    let seen = read_exports(&mut socket).await;
    let expected = path(vec![65001]);
    assert_eq!(
        seen.paths.first(),
        Some(&expected),
        "existing remove_private_as must strip the first UPDATE: {:?}",
        seen.paths
    );
    f.rib_task.abort();
}
