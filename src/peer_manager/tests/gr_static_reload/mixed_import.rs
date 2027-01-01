//! A single import edit replays kept unicast locally but must ask the
//! peer for its RT memberships. The peer sees the resulting `VPNv6` delta.
use super::*;

use rustbgpd_api::peer_types::OwnedCatalogMutationOutcome;
use rustbgpd_rib::{AttrSet, RouteOrigin, VpnRibRoute};
use rustbgpd_wire::{
    AsPath, AsPathSegment, ExtendedCommunity, MpReachNlri, MplsLabelEntry, Origin, PathAttribute,
    RouteRefreshMessage, RouteRefreshSubtype, RtcNlri, VpnNlri, VpnPrefix,
};

const RTC: (Afi, Safi) = (Afi::Ipv4, Safi::RtConstrain);
const VPN: (Afi, Safi) = (Afi::Ipv6, Safi::MplsVpn);
const BASE: &str = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"
[policy.definitions.pass]
default_action = "permit"
[policy.definitions.narrow]
default_action = "permit"
[[policy.definitions.narrow.statements]]
action = "deny"
prefix = "198.51.100.0/24"
[[policy.definitions.narrow.statements]]
action = "deny"
match_community = ["65002:2"]
[peer_groups.edge]
retain_pre_policy = true
families = ["ipv4_unicast", "l3vpn_ipv6_unicast", "rtc"]
import_policy_chain = ["pass"]
export_policy_chain = ["pass"]
[[neighbors]]
address = "127.0.0.7"
remote_asn = 65002
peer_group = "edge"
"#;

fn rt(id: u16) -> u64 {
    0x0002_fde9_0000_0000 | u64::from(id)
}

fn vpn(id: u16) -> VpnRibRoute {
    VpnRibRoute {
        nlri: VpnNlri {
            labels: vec![MplsLabelEntry::try_new(100, 0, true).unwrap()],
            route_distinguisher: "65001:9".parse().unwrap(),
            prefix: VpnPrefix::v6(Ipv6Addr::new(0x2001, 0xdb8, id, 0, 0, 0, 0, 0), 48).unwrap(),
        },
        peer: observer_peer(),
        peer_router_id: Ipv4Addr::new(10, 0, 0, 3),
        next_hop: "2001:db8::3".parse().unwrap(),
        link_local_next_hop: None,
        next_hop_scope: None,
        attributes: AttrSet::new(vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![OBSERVER_ASN])],
            }),
            PathAttribute::ExtendedCommunities(vec![ExtendedCommunity::new(rt(id))]),
        ]),
        origin_type: RouteOrigin::Ebgp,
        received_at: std::time::Instant::now(),
        path_id: 0,
        is_stale: false,
        status: rustbgpd_rib::route::PathStatus::default(),
    }
}

fn interest(id: u16) -> Message {
    let reach = MpReachNlri {
        afi: RTC.0,
        safi: RTC.1,
        next_hop: Ipv4Addr::new(10, 0, 0, 2).into(),
        link_local_next_hop: None,
        rtc_announced: vec![RtcNlri::new(SOURCE_ASN, rt(id), 96).unwrap()],
        announced: vec![],
        flowspec_announced: vec![],
        evpn_announced: vec![],
        bgpls_announced: vec![],
        labeled_announced: vec![],
        vpn_announced: vec![],
        vpn_flowspec_announced: vec![],
    };
    Message::Update(UpdateMessage::build(
        &[],
        &[],
        &[
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![SOURCE_ASN])],
            }),
            PathAttribute::Communities(vec![(SOURCE_ASN << 16) | u32::from(id)]),
            PathAttribute::MpReachNlri(Box::new(reach)),
        ],
        true,
        false,
        Ipv4UnicastMode::Body,
    ))
}

async fn edit(f: &mut Retained, policy: &str) {
    let mut definition =
        crate::policy_admin::config_peer_group_to_api(&f.mgr.current_config.peer_groups["edge"]);
    definition.import_policy_chain = vec![policy.to_owned()];
    let result = Box::pin(api_pairing::set_peer_group(f, definition)).await;
    assert!(
        matches!(result, OwnedCatalogMutationOutcome::Success),
        "{result:?}"
    );
}

async fn replay(socket: &mut TcpStream, buf: &mut BytesMut, enhanced: bool, restore: bool) {
    let mut pending = vec![RTC, VPN];
    // Fetch both before replying. The RTC replay can itself trigger VPN updates.
    let mut requests = Vec::new();
    while !pending.is_empty() {
        let msg = read_bgp_message(socket, buf).await;
        // RTC can release the initial VPN End-of-RIB after the last row.
        // No route change is allowed before the peer replays its interests.
        if let Message::Update(update) = &msg {
            let parsed = update.parse(true, false, &[]).unwrap();
            assert!(
                matches!(parsed.attributes.as_slice(), [PathAttribute::MpUnreachNlri(mp)]
                if (mp.afi,mp.safi) == VPN && mp.vpn_withdrawn.is_empty())
            );
            continue;
        }
        let Message::RouteRefresh(rr) = msg else {
            panic!("expected a refresh request, got {msg:?}")
        };
        let family = (rr.afi().unwrap(), rr.safi().unwrap());
        pending.remove(
            pending
                .iter()
                .position(|f| *f == family)
                .expect("only RTC and VPNv6, once each"),
        );
        requests.push(family);
    }
    for family in requests {
        let marker = |subtype| {
            Message::RouteRefresh(RouteRefreshMessage::new_with_subtype(
                family.0, family.1, subtype,
            ))
        };
        if enhanced {
            send_bgp_message(socket, &marker(RouteRefreshSubtype::BoRR)).await;
        }
        if family == RTC {
            send_bgp_message(socket, &interest(1)).await;
            if restore || !enhanced {
                send_bgp_message(socket, &interest(2)).await;
            }
        }
        if enhanced {
            send_bgp_message(socket, &marker(RouteRefreshSubtype::EoRR)).await;
        }
    }
}

async fn expect_delta(
    socket: &mut TcpStream,
    buf: &mut BytesMut,
    mut wanted: Vec<(bool, VpnPrefix)>,
) {
    while !wanted.is_empty() {
        let msg = read_bgp_message(socket, buf).await;
        let Message::Update(update) = msg else {
            assert_eq!(msg, Message::Keepalive);
            continue;
        };
        for attr in update.parse(true, false, &[]).unwrap().attributes {
            let (announce, rows) = match attr {
                PathAttribute::MpReachNlri(mp) => (true, mp.vpn_announced),
                PathAttribute::MpUnreachNlri(mp) => (false, mp.vpn_withdrawn),
                _ => continue,
            };
            for row in rows {
                assert_eq!(row.nlri.route_distinguisher, "65001:9".parse().unwrap());
                let change = (announce, row.nlri.prefix);
                let index = wanted
                    .iter()
                    .position(|v| *v == change)
                    .unwrap_or_else(|| panic!("unexpected {change:?}, wanted {wanted:?}"));
                wanted.swap_remove(index);
            }
        }
    }
}

async fn check(enhanced: bool) {
    let initial = load_test_config(BASE);
    let (mgr, rib, task) = manager_with_rib_for(initial.clone());
    let cfg = PeerManager::peer_manager_config_from_resolved(
        initial.resolve_neighbor(&initial.neighbors[0]).unwrap(),
        false,
    );
    let mut open = super::super::collision::mock_open(Ipv4Addr::new(10, 0, 0, 2));
    open.capabilities.push(Capability::RouteRefresh);
    if enhanced {
        open.capabilities.push(Capability::EnhancedRouteRefresh);
    }
    for (afi, safi) in [RTC, VPN] {
        open.capabilities
            .push(Capability::MultiProtocol { afi, safi });
    }
    let (mut f, mut socket) = Box::pin(established_source_on(mgr, rib, task, cfg, open)).await;
    let session = f.mgr.peers[&key(SOURCE)].session_id();
    let mut buf = BytesMut::new();
    let (kept, filtered) = (vpn(1), vpn(2));
    let (stable, changed) = (kept.nlri.prefix, filtered.nlri.prefix);
    f.rib_tx
        .send(RibUpdate::VpnRoutesReceived {
            peer: observer_peer(),
            session_id: 1,
            announced: vec![kept, filtered],
            withdrawn: vec![],
        })
        .await
        .unwrap();
    for id in [1, 2] {
        send_bgp_message(&mut socket, &interest(id)).await;
    }
    expect_delta(&mut socket, &mut buf, vec![(true, stable), (true, changed)]).await;
    for restore in [false, true] {
        Box::pin(edit(&mut f, if restore { "pass" } else { "narrow" })).await;
        if restore {
            f.observer.await_advertised(prefix()).await;
        } else {
            f.observer.await_withdrawn(prefix()).await;
        }
        replay(&mut socket, &mut buf, enhanced, restore).await;
        expect_delta(&mut socket, &mut buf, vec![(restore, changed)]).await;
        assert_eq!(f.mgr.peers[&key(SOURCE)].session_id(), session);
    }
    f.rib_task.abort();
}

#[tokio::test]
async fn group_import_replays_kept_unicast_and_refreshes_rtc_for_vpn6() {
    for enhanced in [true, false] {
        tokio::time::timeout(Duration::from_secs(12), Box::pin(check(enhanced)))
            .await
            .unwrap();
    }
}
