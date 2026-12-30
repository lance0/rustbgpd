//! Fuzzing harness entrypoints for kernel netlink message decoders.
//!
//! Covers all four kernel-to-daemon netlink surfaces:
//! - raw `nexthop_raw` datagrams (`RTM_NEWNEXTHOP`, `RTM_NEWNEIGH`, `NLMSG_ERROR`,
//!   `NLMSG_DONE`, `NLMSG_OVERRUN`, `NLM_F_DUMP_INTR`),
//! - raw `vlan_tunnel` (`RTM_NEWVLAN`) datagrams,
//! - typed `RouteNetlinkMessage` routes & policy rules (`routes`, `l3_adoption`,
//!   `notify`, `netlink_request::dump_terminal_rows`),
//! - typed `RouteNetlinkMessage` links (`links` / `LinkCache`, `admin_link`,
//!   `bond_lacp`, `ip_vrf`, `link_carrier`, `notify`), and
//! - typed `RouteNetlinkMessage` neighbors & bridge FDB (`fdb`, `notify`,
//!   `l3_adoption`).

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::OnceLock;

use netlink_packet_core::{NLM_F_DUMP_INTR, NetlinkBuffer, NetlinkMessage, NetlinkPayload};
use netlink_packet_route::link::{
    InfoBridge, InfoData, InfoKind, InfoVxlan, LinkAttribute, LinkFlags, LinkInfo, LinkMessage,
};
use netlink_packet_route::neighbour::{NeighbourAttribute, NeighbourFlags, NeighbourMessage};
use netlink_packet_route::route::{RouteMessage, RouteProtocol};
use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};
use rustbgpd_evpn::EvpnIpPrefixValue;
use rustbgpd_evpn::ip_vrf::{IpVrfId, IpVrfRouteDump};

use super::admin_link::parse_link;
use super::bond_lacp::fuzz_lacp_partner_from_link;
use super::fdb::fuzz_ingest_fdb;
use super::ip_vrf::{IpVrfObservations, ingest_link_message};
use super::l3_adoption::{
    RouteAdoptionVerdict, classify_adoption_l3vxlan_fdb, classify_adoption_neighbor,
    classify_adoption_route, classify_foreign_l3vxlan_fdb, classify_foreign_neighbor,
    classify_foreign_route,
};
use super::link_carrier::fuzz_link_name_and_carrier;
use super::links::{LinkCache, extract_altnames, fuzz_build_link_cache};
use super::netlink_request::{DumpError, dump_terminal_rows};
use super::nexthop_raw::socket::fuzz_nexthop_datagram;
use super::notify::{
    NeighEventKind, RouteEventKind, classify_fdb_drift, classify_link_event, classify_neigh,
    classify_route,
};
use super::routes::{
    IpVrfRoutingResolution, extract_prefix, extract_table_id, fuzz_rule_proves_lookup,
    ingest_route_message,
};
use super::vlan_tunnel::fuzz_vlan_datagram;

const MAX_MESSAGES_PER_DATAGRAM: usize = 32;

fn deserialize_messages(mut buf: &[u8]) -> Vec<NetlinkMessage<RouteNetlinkMessage>> {
    let mut out = Vec::new();
    while buf.len() >= 16 && out.len() < MAX_MESSAGES_PER_DATAGRAM {
        let Ok(nlbuf) = NetlinkBuffer::new_checked(buf) else {
            break;
        };
        let len = nlbuf.length() as usize;
        if len < 16 || len > buf.len() {
            break;
        }
        // Upstream netlink-packet-route 0.34.0 `bareudp.rs:71` panics via
        // `copy_from_slice` when `IFLA_BAREUDP_SRCPORT_MIN` is not 2 bytes
        // (real Linux kernels always emit 2 bytes, and rustbgpd does not
        // inspect bareudp links). Skip bareudp messages so the campaign
        // exercises the rest of the kernel netlink surface.
        if !buf[..len].windows(7).any(|w| w == b"bareudp")
            && let Ok(msg) = NetlinkMessage::<RouteNetlinkMessage>::deserialize(&buf[..len])
        {
            out.push(msg);
        }
        let step = (len + 3) & !3;
        if step == 0 || step >= buf.len() {
            break;
        }
        buf = &buf[step..];
    }
    out
}

fn fixture_vrf_tables() -> &'static (IpVrfRoutingResolution, HashMap<u32, IpVrfId>) {
    static FIXTURE: OnceLock<(IpVrfRoutingResolution, HashMap<u32, IpVrfId>)> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let vrf_a = IpVrfId::new(1000).expect("valid vrf id");
        let vrf_b = IpVrfId::new(2000).expect("valid vrf id");
        let mut tables = HashMap::new();
        tables.insert(100, vrf_a);
        tables.insert(254, vrf_b);
        let mut l3vxlan_ifindexes = HashMap::new();
        l3vxlan_ifindexes.insert(vrf_a, 42);
        l3vxlan_ifindexes.insert(vrf_b, 43);
        let resolution = IpVrfRoutingResolution {
            tables: tables.clone(),
            l3vxlan_ifindexes,
        };
        (resolution, tables)
    })
}

fn fixture_managed_l3() -> &'static HashMap<u32, IpVrfId> {
    static FIXTURE: OnceLock<HashMap<u32, IpVrfId>> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let mut map = HashMap::new();
        map.insert(42, IpVrfId::new(1000).expect("valid vrf id"));
        map.insert(43, IpVrfId::new(2000).expect("valid vrf id"));
        map
    })
}

fn fixture_link_cache() -> &'static LinkCache {
    static FIXTURE: OnceLock<LinkCache> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        // Legacy single-VXLAN bridge (br100, ifindex 10) + vxlan100 (11) + eth1 (12)
        let mut br100 = LinkMessage::default();
        br100.header.index = 10;
        br100.header.flags = LinkFlags::Up | LinkFlags::LowerUp;
        br100.attributes.push(LinkAttribute::IfName("br100".into()));
        br100.attributes.push(LinkAttribute::LinkInfo(vec![
            LinkInfo::Kind(InfoKind::Bridge),
            LinkInfo::Data(InfoData::Bridge(vec![InfoBridge::VlanFiltering(false)])),
        ]));

        let mut vxlan100 = LinkMessage::default();
        vxlan100.header.index = 11;
        vxlan100.header.flags = LinkFlags::Up | LinkFlags::LowerUp;
        vxlan100
            .attributes
            .push(LinkAttribute::IfName("vxlan100".into()));
        vxlan100.attributes.push(LinkAttribute::Controller(10));
        vxlan100.attributes.push(LinkAttribute::LinkInfo(vec![
            LinkInfo::Kind(InfoKind::Vxlan),
            LinkInfo::Data(InfoData::Vxlan(vec![
                InfoVxlan::Id(10_000),
                InfoVxlan::Local(Ipv4Addr::new(192, 0, 2, 1)),
                InfoVxlan::Learning(false),
            ])),
        ]));

        let mut eth1 = LinkMessage::default();
        eth1.header.index = 12;
        eth1.header.flags = LinkFlags::Up | LinkFlags::LowerUp;
        eth1.attributes.push(LinkAttribute::IfName("eth1".into()));
        eth1.attributes.push(LinkAttribute::Controller(10));

        // VLAN-aware SVD bridge (br200, ifindex 20) + vxlan_svd (21) + eth2 (22)
        let mut br200 = LinkMessage::default();
        br200.header.index = 20;
        br200.header.flags = LinkFlags::Up | LinkFlags::LowerUp;
        br200.attributes.push(LinkAttribute::IfName("br200".into()));
        br200.attributes.push(LinkAttribute::LinkInfo(vec![
            LinkInfo::Kind(InfoKind::Bridge),
            LinkInfo::Data(InfoData::Bridge(vec![InfoBridge::VlanFiltering(true)])),
        ]));

        let mut vxlan_svd = LinkMessage::default();
        vxlan_svd.header.index = 21;
        vxlan_svd.header.flags = LinkFlags::Up | LinkFlags::LowerUp;
        vxlan_svd
            .attributes
            .push(LinkAttribute::IfName("vxlan_svd".into()));
        vxlan_svd.attributes.push(LinkAttribute::Controller(20));
        vxlan_svd.attributes.push(LinkAttribute::LinkInfo(vec![
            LinkInfo::Kind(InfoKind::Vxlan),
            LinkInfo::Data(InfoData::Vxlan(vec![
                InfoVxlan::CollectMetadata(true),
                InfoVxlan::Local(Ipv4Addr::new(192, 0, 2, 1)),
                InfoVxlan::Learning(false),
            ])),
        ]));

        let mut eth2 = LinkMessage::default();
        eth2.header.index = 22;
        eth2.header.flags = LinkFlags::Up | LinkFlags::LowerUp;
        eth2.attributes.push(LinkAttribute::IfName("eth2".into()));
        eth2.attributes.push(LinkAttribute::Controller(20));

        let mut cache =
            fuzz_build_link_cache(&[br100, vxlan100, eth1, br200, vxlan_svd, eth2], &[]);
        cache.bridge_port_to_vni.insert(12, 10_000);
        cache.bridge_port_vlan_to_vni.insert((22, 100), 20_000);
        cache.bridge_ports_requiring_vlan_attribution.insert(22);
        cache.vxlan_port_vlan_to_vni.insert((21, 100), 20_000);
        cache.vxlan_ports_requiring_vlan_attribution.insert(21);
        cache
    })
}

fn check_prefix_canonical(prefix: EvpnIpPrefixValue) {
    match prefix {
        EvpnIpPrefixValue::V4(p) => {
            assert!(p.len <= 32, "IPv4 prefix len out of bounds: {}", p.len);
            let mask = if p.len == 0 { 0 } else { !0u32 << (32 - p.len) };
            assert_eq!(
                u32::from(p.addr) & !mask,
                0,
                "IPv4 prefix has nonzero host bits: {p:?}"
            );
        }
        EvpnIpPrefixValue::V6(p) => {
            assert!(p.len <= 128, "IPv6 prefix len out of bounds: {}", p.len);
            let mask = if p.len == 0 {
                0
            } else {
                !0u128 << (128 - p.len)
            };
            assert_eq!(
                u128::from(p.addr) & !mask,
                0,
                "IPv6 prefix has nonzero host bits: {p:?}"
            );
        }
    }
}

fn check_route_message(
    route: &RouteMessage,
    resolution: &IpVrfRoutingResolution,
    tables: &HashMap<u32, IpVrfId>,
    dump: &mut IpVrfRouteDump,
) {
    let table_a = extract_table_id(route);
    let table_b = extract_table_id(route);
    assert_eq!(table_a, table_b, "extract_table_id non-deterministic");

    let pfx_a = extract_prefix(route);
    let pfx_b = extract_prefix(route);
    assert_eq!(pfx_a, pfx_b, "extract_prefix non-deterministic");
    if let Some(prefix) = pfx_a {
        check_prefix_canonical(prefix);
    }

    ingest_route_message(route, resolution, dump);

    let adopt_a = classify_adoption_route(route, tables);
    let adopt_b = classify_adoption_route(route, tables);
    assert_eq!(
        adopt_a, adopt_b,
        "classify_adoption_route non-deterministic"
    );

    let foreign_a = classify_foreign_route(route, tables);
    let foreign_b = classify_foreign_route(route, tables);
    assert_eq!(
        foreign_a, foreign_b,
        "classify_foreign_route non-deterministic"
    );

    // Disjointness oracle: a route carrying our ownership marker (whether
    // adoptable or marked-but-unusable) must never also be classified as foreign.
    if !matches!(adopt_a, RouteAdoptionVerdict::NotOurs) {
        assert!(
            foreign_a.is_none(),
            "route classified as both ours ({adopt_a:?}) and foreign ({foreign_a:?})"
        );
    }

    assert_eq!(
        classify_route(route, RouteEventKind::New),
        classify_route(route, RouteEventKind::New)
    );
    assert_eq!(
        classify_route(route, RouteEventKind::Del),
        classify_route(route, RouteEventKind::Del)
    );
}

fn check_dump_terminal(
    msg: &NetlinkMessage<RouteNetlinkMessage>,
    label: &str,
    is_row: impl Fn(&RouteNetlinkMessage) -> bool,
) {
    // Upstream netlink-packet-core 0.9.0 ErrorMessage::to_io calls
    // `raw_code().abs()`, which panics under debug_assertions on i32::MIN
    // (real Linux kernels only emit -1..-4095). Skip formatting that sentinel
    // here so the campaign exercises the rest of the netlink surface.
    if matches!(&msg.payload, NetlinkPayload::Error(e) if e.raw_code() == i32::MIN) {
        return;
    }
    let _ = dump_terminal_rows(msg, label, is_row);
}

fn check_dump_terminal_intr(msg: &NetlinkMessage<RouteNetlinkMessage>) {
    let mut intr = msg.clone();
    intr.header.flags |= NLM_F_DUMP_INTR;
    let verdict = dump_terminal_rows(&intr, "fuzz", |_| true);
    assert!(
        matches!(verdict, Some(Err(DumpError::Incomplete(_)))),
        "NLM_F_DUMP_INTR message was not rejected by dump_terminal_rows: {verdict:?}"
    );
}

fn fuzz_routes_and_rules(payload: &[u8]) {
    let (resolution, tables) = fixture_vrf_tables();
    let msgs = deserialize_messages(payload);
    let mut dump = IpVrfRouteDump::default();

    for msg in &msgs {
        check_dump_terminal(msg, "route", |row| {
            matches!(row, RouteNetlinkMessage::NewRoute(_))
        });
        check_dump_terminal_intr(msg);

        match &msg.payload {
            NetlinkPayload::InnerMessage(
                RouteNetlinkMessage::NewRoute(route) | RouteNetlinkMessage::DelRoute(route),
            ) => {
                check_route_message(route, resolution, tables, &mut dump);

                // Canonical round-trip idempotence: serialize -> deserialize ->
                // serialize -> deserialize must preserve every route classification.
                let mut canonical = msg.clone();
                canonical.finalize();
                let mut wire1 = vec![0u8; canonical.buffer_len()];
                canonical.serialize(&mut wire1);
                if let Ok(mut rt1) = NetlinkMessage::<RouteNetlinkMessage>::deserialize(&wire1) {
                    rt1.finalize();
                    let mut wire2 = vec![0u8; rt1.buffer_len()];
                    rt1.serialize(&mut wire2);
                    if let Ok(rt2) = NetlinkMessage::<RouteNetlinkMessage>::deserialize(&wire2)
                        && let (
                            NetlinkPayload::InnerMessage(
                                RouteNetlinkMessage::NewRoute(r1)
                                | RouteNetlinkMessage::DelRoute(r1),
                            ),
                            NetlinkPayload::InnerMessage(
                                RouteNetlinkMessage::NewRoute(r2)
                                | RouteNetlinkMessage::DelRoute(r2),
                            ),
                        ) = (&rt1.payload, &rt2.payload)
                    {
                        assert_eq!(extract_table_id(r1), extract_table_id(r2));
                        assert_eq!(extract_prefix(r1), extract_prefix(r2));
                        assert_eq!(
                            classify_adoption_route(r1, tables),
                            classify_adoption_route(r2, tables)
                        );
                        assert_eq!(
                            classify_foreign_route(r1, tables),
                            classify_foreign_route(r2, tables)
                        );
                    }
                }
            }
            NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewRule(rule)) => {
                assert_eq!(fuzz_rule_proves_lookup(rule), fuzz_rule_proves_lookup(rule));
            }
            _ => {}
        }
    }
}

fn fuzz_links(payload: &[u8]) {
    let msgs = deserialize_messages(payload);
    let mut link_msgs = Vec::new();
    let mut vlan_rows = Vec::new();
    let mut ip_vrf_obs_a = IpVrfObservations::default();
    let mut ip_vrf_obs_b = IpVrfObservations::default();

    for msg in &msgs {
        check_dump_terminal(msg, "link", |row| {
            matches!(row, RouteNetlinkMessage::NewLink(_))
        });
        check_dump_terminal_intr(msg);

        if let NetlinkPayload::InnerMessage(
            RouteNetlinkMessage::NewLink(link) | RouteNetlinkMessage::DelLink(link),
        ) = &msg.payload
        {
            if link.header.interface_family == AddressFamily::Bridge {
                vlan_rows.push(link.clone());
            } else {
                link_msgs.push(link.clone());
            }

            let admin_a = parse_link(link);
            let admin_b = parse_link(link);
            assert_eq!(admin_a, admin_b, "admin_link::parse_link non-deterministic");

            let carrier_a = fuzz_link_name_and_carrier(link);
            let carrier_b = fuzz_link_name_and_carrier(link);
            assert_eq!(carrier_a, carrier_b, "link_carrier non-deterministic");
            assert_eq!(
                admin_a.is_some(),
                carrier_a.is_some(),
                "admin_link and link_carrier disagreed on IFLA_IFNAME presence"
            );
            if let (Some(admin), Some((name, carrier))) = (&admin_a, &carrier_a) {
                let ifname_count = link
                    .attributes
                    .iter()
                    .filter(|a| matches!(a, LinkAttribute::IfName(_)))
                    .count();
                if ifname_count == 1 {
                    assert_eq!(admin.name, *name);
                }
                assert_eq!(
                    admin.carrier, *carrier,
                    "admin_link and link_carrier disagreed on IFF_LOWER_UP"
                );
            }

            let alts_a = extract_altnames(link);
            let alts_b = extract_altnames(link);
            assert_eq!(alts_a, alts_b);

            let lacp_a = fuzz_lacp_partner_from_link(link);
            let lacp_b = fuzz_lacp_partner_from_link(link);
            assert_eq!(
                lacp_a.as_ref().ok(),
                lacp_b.as_ref().ok(),
                "lacp_partner_from_link non-deterministic"
            );
            if let Ok(partner) = lacp_a {
                assert_ne!(
                    partner.system_mac, [0; 6],
                    "lacp_partner_from_link accepted zero system MAC"
                );
                assert!(
                    link.header
                        .flags
                        .contains(LinkFlags::Up | LinkFlags::LowerUp),
                    "lacp_partner_from_link accepted down/no-carrier bond"
                );
            }

            ingest_link_message(link, &mut ip_vrf_obs_a);
            ingest_link_message(link, &mut ip_vrf_obs_b);
        }
    }

    let cache_a = fuzz_build_link_cache(&link_msgs, &vlan_rows);
    let cache_b = fuzz_build_link_cache(&link_msgs, &vlan_rows);
    assert_eq!(cache_a.bridges.len(), cache_b.bridges.len());
    assert_eq!(cache_a.vxlan_links.len(), cache_b.vxlan_links.len());
    assert_eq!(cache_a.vrfs.len(), cache_b.vrfs.len());
    assert_eq!(
        cache_a.bridge_ports_by_name.len(),
        cache_b.bridge_ports_by_name.len()
    );
    for bridge in cache_a.bridges.values() {
        if bridge.vxlan_attach_count != 1 {
            assert!(
                bridge.vxlan.is_none(),
                "bridge with vxlan_attach_count={} still populated legacy single-vxlan slot",
                bridge.vxlan_attach_count
            );
        }
    }

    for link in &link_msgs {
        assert_eq!(
            classify_link_event(link, &cache_a),
            classify_link_event(link, &cache_a)
        );
    }
}

fn has_non_bgp_protocol(msg: &NeighbourMessage) -> bool {
    msg.attributes
        .iter()
        .find_map(|attr| match attr {
            NeighbourAttribute::Protocol(p) => Some(*p),
            _ => None,
        })
        .is_some_and(|p| p != RouteProtocol::Bgp)
}

fn fuzz_neighbors_and_fdb(payload: &[u8]) {
    let cache = fixture_link_cache();
    let managed_l3 = fixture_managed_l3();
    let msgs = deserialize_messages(payload);
    let mut neigh_msgs = Vec::new();

    for msg in &msgs {
        check_dump_terminal(msg, "neigh", |row| {
            matches!(row, RouteNetlinkMessage::NewNeighbour(_))
        });
        check_dump_terminal_intr(msg);

        if let NetlinkPayload::InnerMessage(
            RouteNetlinkMessage::NewNeighbour(neigh) | RouteNetlinkMessage::DelNeighbour(neigh),
        ) = &msg.payload
        {
            neigh_msgs.push(neigh.clone());

            let obs_new_a = classify_neigh(NeighEventKind::New, neigh, cache);
            let obs_new_b = classify_neigh(NeighEventKind::New, neigh, cache);
            assert_eq!(
                obs_new_a, obs_new_b,
                "classify_neigh(New) non-deterministic"
            );

            let obs_del_a = classify_neigh(NeighEventKind::Del, neigh, cache);
            let obs_del_b = classify_neigh(NeighEventKind::Del, neigh, cache);
            assert_eq!(
                obs_del_a, obs_del_b,
                "classify_neigh(Del) non-deterministic"
            );

            // Own-echo guard for IP neighbors.
            if matches!(
                neigh.header.family,
                AddressFamily::Inet | AddressFamily::Inet6
            ) && neigh.header.flags.contains(NeighbourFlags::ExtLearned)
            {
                assert!(
                    obs_new_a.is_none() && obs_del_a.is_none(),
                    "IP neighbor with NTF_EXT_LEARNED was not dropped by classify_neigh"
                );
            }

            assert_eq!(
                classify_fdb_drift(neigh, cache),
                classify_fdb_drift(neigh, cache)
            );

            // L3 neighbor adoption vs foreign classification.
            let adopt_n = classify_adoption_neighbor(neigh, managed_l3);
            assert_eq!(adopt_n, classify_adoption_neighbor(neigh, managed_l3));
            if has_non_bgp_protocol(neigh) {
                assert!(
                    adopt_n.is_none(),
                    "non-BGP NDA_PROTOCOL neighbor was adopted: {adopt_n:?}"
                );
            }
            if adopt_n.is_none() {
                assert_eq!(
                    classify_foreign_neighbor(neigh, managed_l3),
                    classify_foreign_neighbor(neigh, managed_l3)
                );
            }

            // L3 VXLAN FDB adoption vs foreign classification.
            let adopt_fdb = classify_adoption_l3vxlan_fdb(neigh, managed_l3);
            assert_eq!(adopt_fdb, classify_adoption_l3vxlan_fdb(neigh, managed_l3));
            if has_non_bgp_protocol(neigh) {
                assert!(
                    adopt_fdb.is_none(),
                    "non-BGP NDA_PROTOCOL L3VXLAN FDB row was adopted: {adopt_fdb:?}"
                );
            }
            if adopt_fdb.is_none() {
                assert_eq!(
                    classify_foreign_l3vxlan_fdb(neigh, managed_l3),
                    classify_foreign_l3vxlan_fdb(neigh, managed_l3)
                );
            }
        }
    }

    fuzz_ingest_fdb(&neigh_msgs, cache);
}

/// Fuzz entrypoint for kernel netlink messages across all 5 surfaces.
pub fn fuzz_netlink_kernel(data: &[u8]) {
    let Some((&mode, payload)) = data.split_first() else {
        return;
    };
    match mode % 5 {
        0 => fuzz_nexthop_datagram(payload),
        1 => fuzz_vlan_datagram(payload),
        2 => fuzz_routes_and_rules(payload),
        3 => fuzz_links(payload),
        _ => fuzz_neighbors_and_fdb(payload),
    }
}
