//! A retired session's end must not remove either family from its replacement.
//! Both directions are read from real reflector-client connections.
use super::*;
use bytes::Bytes;
use rustbgpd_wire::{
    AsPath, BgpLsNlri, BgpLsNlriType, EthernetTagId, EvpnImet, EvpnRoute, ExtendedCommunity,
    MpReachNlri, Origin, PathAttribute, RouteDistinguisher, RouteRefreshMessage,
};

const CONFIG: &str = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
cluster_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"
[policy.definitions.pass]
default_action = "permit"
[policy.definitions.block]
default_action = "deny"
[peer_groups.old]
export_policy_chain = ["block"]
[peer_groups.live]
export_policy_chain = ["pass"]
[[neighbors]]
address = "127.0.0.7"
remote_asn = 65001
families = ["l2vpn_evpn", "linkstate_vpn"]
route_reflector_client = true
peer_group = "old"
[[neighbors]]
address = "127.0.0.8"
remote_asn = 65001
families = ["l2vpn_evpn", "linkstate_vpn"]
route_reflector_client = true
peer_group = "live"
"#;
const FAMILIES: [(Afi, Safi); 2] = [(Afi::L2Vpn, Safi::Evpn), (Afi::BgpLs, Safi::BgpLsVpn)];

fn open(id: u8) -> OpenMessage {
    let mut capabilities = vec![Capability::FourOctetAs { asn: 65001 }];
    capabilities.extend(FAMILIES.map(|(afi, safi)| Capability::MultiProtocol { afi, safi }));
    OpenMessage {
        version: 4,
        my_as: 65001,
        hold_time: 90,
        bgp_identifier: Ipv4Addr::new(10, 0, 0, id),
        capabilities,
    }
}

fn rows(id: u8) -> (EvpnRoute, BgpLsNlri) {
    let rd = [0, 0, 0xfd, 0xe9, 0, 0, 0, id];
    let imet = EvpnRoute::Imet(EvpnImet {
        rd: RouteDistinguisher(rd),
        ethernet_tag: EthernetTagId(0),
        originator_ip: Ipv4Addr::new(192, 0, 2, id).into(),
    });
    // Same OSPF node in each VPN: only the RD distinguishes the objects.
    let node = BgpLsNlri::try_new(
        BgpLsNlriType::Node,
        Some(rd),
        Bytes::from_static(&[
            3, 0, 0, 0, 0, 0, 0, 0, 1, 1, 0, 0, 8, 2, 3, 0, 4, 192, 0, 2, 9,
        ]),
    )
    .unwrap();
    (imet, node)
}

async fn announce(socket: &mut TcpStream, id: u8) {
    let (imet, node) = rows(id);
    for (afi, safi) in FAMILIES {
        let reach = MpReachNlri {
            afi,
            safi,
            next_hop: Ipv4Addr::new(192, 0, 2, id).into(),
            link_local_next_hop: None,
            announced: vec![],
            flowspec_announced: vec![],
            vpn_flowspec_announced: vec![],
            vpn_announced: vec![],
            labeled_announced: vec![],
            rtc_announced: vec![],
            evpn_announced: if safi == Safi::Evpn {
                vec![imet.clone()]
            } else {
                vec![]
            },
            bgpls_announced: if safi == Safi::BgpLsVpn {
                vec![node.clone()]
            } else {
                vec![]
            },
        };
        let attrs = [
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath { segments: vec![] }),
            PathAttribute::LocalPref(100),
            PathAttribute::ExtendedCommunities(vec![ExtendedCommunity::new(0x0002_fde9_0000_0064)]),
            PathAttribute::MpReachNlri(Box::new(reach)),
        ];
        send_bgp_message(
            socket,
            &Message::Update(UpdateMessage::build(
                &[],
                &[],
                &attrs,
                true,
                false,
                Ipv4UnicastMode::Body,
            )),
        )
        .await;
    }
}

async fn expect(socket: &mut TcpStream, buf: &mut BytesMut, id: u8, withdraw: bool) {
    let (imet, node) = rows(id);
    let mut pending = FAMILIES.to_vec();
    while !pending.is_empty() {
        let msg = tokio::time::timeout(Duration::from_secs(5), read_bgp_message(socket, buf))
            .await
            .unwrap_or_else(|_| panic!("missing {pending:?} for RD {id}, withdraw={withdraw}"));
        let Message::Update(update) = msg else {
            assert_eq!(msg, Message::Keepalive);
            continue;
        };
        for attr in update.parse(true, false, &[]).unwrap().attributes {
            let (afi, safi, evpn, ls) = match attr {
                PathAttribute::MpReachNlri(mp) => {
                    assert!(!withdraw);
                    (mp.afi, mp.safi, mp.evpn_announced, mp.bgpls_announced)
                }
                PathAttribute::MpUnreachNlri(mp) => {
                    if mp.evpn_withdrawn.is_empty() && mp.bgpls_withdrawn.is_empty() {
                        continue;
                    }
                    assert!(
                        withdraw,
                        "unexpected {:?}/{:?} withdrawal before RD {id}",
                        mp.afi, mp.safi
                    );
                    (mp.afi, mp.safi, mp.evpn_withdrawn, mp.bgpls_withdrawn)
                }
                _ => continue,
            };
            let index = pending
                .iter()
                .position(|f| *f == (afi, safi))
                .expect("one change per family");
            pending.swap_remove(index);
            if safi == Safi::Evpn {
                assert_eq!(evpn.as_slice(), std::slice::from_ref(&imet));
            } else {
                assert_eq!(ls.as_slice(), std::slice::from_ref(&node));
            }
        }
    }
}

fn neighbor(config: &Config, n: usize) -> PeerManagerNeighborConfig {
    PeerManager::peer_manager_config_from_resolved(
        config.resolve_neighbor(&config.neighbors[n]).unwrap(),
        false,
    )
}

async fn scenario() {
    let initial = load_test_config(CONFIG);
    let (mut mgr, rib, actor) = manager_with_rib_for(initial.clone());
    for n in 0..2 {
        Box::pin(mgr.add_peer(neighbor(&initial, n), false))
            .await
            .unwrap();
    }
    let mut observer_open = open(8);
    observer_open.capabilities.push(Capability::RouteRefresh);
    let (mut observer, _) = Box::pin(establish_peer_with(&mut mgr, OBSERVER, observer_open)).await;
    let mut buf = BytesMut::new();
    let (mut old, retired) = Box::pin(establish_source_with(&mut mgr, open(7))).await;
    announce(&mut old, 1).await;
    expect(&mut observer, &mut buf, 1, false).await;
    announce(&mut observer, 8).await;
    let next = load_test_config(&CONFIG.replace("peer_group = \"old\"", "peer_group = \"live\""));
    Box::pin(mgr.reconfigure_peer(neighbor(&next, 0)))
        .await
        .unwrap();
    expect(&mut observer, &mut buf, 1, true).await;
    let (mut new, current) = Box::pin(establish_source_with(&mut mgr, open(7))).await;
    assert_ne!(retired, current);
    announce(&mut new, 2).await;
    expect(&mut observer, &mut buf, 2, false).await;
    rib.send(RibUpdate::LateSessionEnd(Box::new(RibUpdate::PeerDown {
        peer: mgr.rib_peer_of(&key(SOURCE)),
        session_id: retired,
    })))
    .await
    .unwrap();
    let mut reader = BytesMut::new();
    expect(&mut new, &mut reader, 8, false).await;
    // A fresh pair proves the replacement can still receive after the late end.
    announce(&mut observer, 9).await;
    expect(&mut new, &mut reader, 9, false).await;
    // Fence the late end on the observer's wire. Both RD 2 routes must
    // replay without a withdrawal before disable can account for one.
    for (afi, safi) in FAMILIES {
        let request = RouteRefreshMessage::new(afi, safi);
        send_bgp_message(&mut observer, &Message::RouteRefresh(request)).await;
    }
    expect(&mut observer, &mut buf, 2, false).await;
    Box::pin(mgr.disable_peer(key(SOURCE), None)).await.unwrap();
    expect(&mut observer, &mut buf, 2, true).await;
    Box::pin(mgr.enable_peer(key(SOURCE))).await.unwrap();
    let (mut enabled, _) = Box::pin(establish_source_with(&mut mgr, open(7))).await;
    announce(&mut enabled, 3).await;
    expect(&mut observer, &mut buf, 3, false).await;
    Box::pin(mgr.delete_peer(key(SOURCE), false)).await.unwrap();
    expect(&mut observer, &mut buf, 3, true).await;
    actor.abort();
}

#[tokio::test]
async fn evpn_and_ls_vpn_follow_the_replacement_through_disable_enable_and_delete() {
    tokio::time::timeout(Duration::from_secs(15), Box::pin(scenario()))
        .await
        .unwrap();
}
