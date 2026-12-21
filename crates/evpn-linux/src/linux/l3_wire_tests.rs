//! Drive the same entry points as the actor. Only the request socket may
//! receive writes; its replacement must accept the next request.
use super::*;
use crate::dataplane::NexthopOps;
use netlink_packet_core::{
    ErrorMessage, NLM_F_ACK, NLM_F_CREATE, NLM_F_EXCL, NLM_F_REPLACE, NLM_F_REQUEST,
};
use netlink_packet_route::neighbour::NeighbourAttribute;
use rustbgpd_evpn::{EvpnIpPrefixValue, Ipv4Prefix};
use std::net::Ipv4Addr;

const MAC: MacAddress = MacAddress::new([2, 0, 0, 0, 1, 1]);
const NH: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));

pub(super) fn route() -> DataplaneOp {
    DataplaneOp::AddRemoteIpRoute {
        vrf_id: IpVrfId::new(101).unwrap(),
        prefix: EvpnIpPrefixValue::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24)),
        table_id: 100,
        l3vxlan_ifindex: 42,
        next_hop: NH,
        router_mac: MAC,
    }
}

fn reply(errno: i32) -> Vec<scripted_socket::Reply> {
    let mut error = ErrorMessage::default();
    error.code = std::num::NonZeroI32::new(-errno);
    vec![(NetlinkPayload::Error(error), 0)]
}

fn dataplane(first: Handle) -> LinuxDataplane {
    LinuxDataplane {
        _observer: scripted_socket::handle(|_| reply(0)),
        fdb_request: request::FdbRequest::from_handles([
            first,
            scripted_socket::handle(|_| reply(0)),
        ]),
        unreachable_means_gone: [None; 2],
        link_cache: Arc::new(Mutex::new(Arc::new(links::LinkCache::default()))),
        local_mac_rx: None,
        local_host_reader: None,
        resync_needed: Arc::new(Notify::new()),
        kernel_event_rx: mpsc::channel(1).1,
        nexthop_socket: nexthop_raw::NexthopSocket::connect().unwrap(),
        vlan_inventory_required: false,
    }
}

async fn lost_write(first: Handle) {
    let mut dp = dataplane(first);
    let result = tokio::time::timeout(request::WRITE_TIMEOUT * 2, dp.apply(&route()))
        .await
        .expect("write exceeded its deadline");
    assert!(
        matches!(result, Err(DataplaneError::Unconfirmed(_))),
        "lost ACK: {result:?}"
    );
    assert!(dp.fdb_request.is_retired());
    dp.apply(&route()).await.expect("reconnected write");
    assert!(!dp.fdb_request.is_retired());
}

#[tokio::test(start_paused = true)]
async fn silent_l3_ack_retires_request_socket() {
    let start = Instant::now();
    lost_write(scripted_socket::handle(|_| vec![])).await;
    assert!(start.elapsed() >= request::WRITE_TIMEOUT);
}

#[tokio::test(start_paused = true)]
async fn closed_l3_reply_stream_retires_request_socket() {
    lost_write(scripted_socket::close_after_send(|_| {})).await;
}

#[tokio::test]
async fn l3_writes_preserve_flags_and_errno_rules() {
    let sent = Arc::new(std::sync::Mutex::new(Vec::new()));
    let log = Arc::clone(&sent);
    let mut dp = dataplane(scripted_socket::handle(move |msg| {
        let mut log = log.lock().unwrap();
        log.push(msg.header.flags);
        match log.len() {
            2 => reply(libc::EEXIST),
            3 | 4 => {
                let NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewNeighbour(n)) =
                    &msg.payload
                else {
                    panic!("expected neighbor")
                };
                assert_eq!(
                    n.attributes
                        .iter()
                        .any(|a| matches!(a, NeighbourAttribute::Protocol(_))),
                    log.len() == 3
                );
                // Refuse both attempts so this test never changes the process-wide stamp setting.
                reply(libc::EINVAL)
            }
            6 => reply(libc::ENOENT),
            _ => reply(0),
        }
    }));
    dp.apply(&route()).await.unwrap();
    assert!(!dp.add_missing_ip_route(&route()).await.unwrap());
    let op = DataplaneOp::AddL3Neighbor {
        vrf_id: IpVrfId::new(101).unwrap(),
        l3vxlan_ifindex: 42,
        next_hop: NH,
        router_mac: MAC,
    };
    assert!(matches!(
        dp.apply(&op).await,
        Err(DataplaneError::InvalidArgument(_))
    ));
    dp.install_l3_fdb_nhg_row(42, MAC, 7).await.unwrap();
    dp.remove_l3_fdb_nhg_row(42, MAC).await.unwrap();
    let base = NLM_F_REQUEST | NLM_F_ACK;
    let replace = base | NLM_F_CREATE | NLM_F_REPLACE;
    assert_eq!(
        *sent.lock().unwrap(),
        [
            replace,
            base | NLM_F_CREATE | NLM_F_EXCL,
            replace,
            replace,
            replace,
            base
        ]
    );
}
