//! Drive the same entry points as the actor. Only the request socket may
//! receive writes; its replacement must accept the next request.
use super::*;
use DataplaneError::{InvalidArgument, UnconfirmedUnstamped};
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

fn requests(first: Handle) -> request::FdbRequest {
    request::FdbRequest::from_handles([first, scripted_socket::handle(|_| reply(0))])
}

pub(crate) async fn failed_confirmation(errno: Option<i32>) -> DataplaneError {
    let mut replies = [Some(libc::EINVAL), Some(0), errno].into_iter();
    let mut dp = requests(scripted_socket::handle(move |_| {
        replies.next().unwrap().map_or_else(Vec::new, reply)
    }));
    let unavailable = std::sync::atomic::AtomicBool::new(false);
    l3::install_l3_neighbor(&mut dp, 42, NH, MAC, &unavailable)
        .await
        .unwrap_err()
}

async fn lost_write(first: Handle) {
    let mut requests = requests(first);
    let route = route();
    let write = apply_l3_op(&mut requests, &route);
    let first = tokio::time::timeout(request::WRITE_TIMEOUT * 2, write)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(first, Err(DataplaneError::Unconfirmed(_))));
    assert!(requests.is_retired());
    assert!(matches!(
        apply_l3_op(&mut requests, &route).await,
        Some(Ok(()))
    ));
    assert!(!requests.is_retired());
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

#[tokio::test(start_paused = true)]
async fn l3_neighbor_stamp_requires_two_refusals() {
    use std::sync::atomic::AtomicBool;

    let nh = "2001:db8::2".parse().unwrap();
    for confirmation in [Some(0), Some(libc::EINVAL), Some(libc::EPERM), None] {
        let unavailable = AtomicBool::new(false);
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let mut replies = [Some(libc::EINVAL), Some(0), confirmation].into_iter();
        let mut dp = requests(scripted_socket::handle(move |msg| {
            let NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewNeighbour(n)) = &msg.payload
            else {
                panic!("expected neighbor")
            };
            tx.send(
                n.attributes
                    .iter()
                    .any(|a| matches!(a, NeighbourAttribute::Protocol(_))),
            )
            .unwrap();
            replies
                .next()
                .unwrap_or(Some(0))
                .map_or_else(Vec::new, reply)
        }));
        let result = l3::install_l3_neighbor(&mut dp, 42, nh, MAC, &unavailable).await;
        assert_eq!(rx.try_recv(), Ok(true));
        assert_eq!(rx.try_recv(), Ok(false));
        assert_eq!(rx.try_recv(), Ok(true), "restore the mark on this row");
        match confirmation {
            None | Some(libc::EPERM) => {
                let Err(DataplaneError::NeighborStampFailed(cause)) = result else {
                    panic!("lost the acknowledged neighbor")
                };
                match *cause {
                    DataplaneError::Unconfirmed(_) => assert!(confirmation.is_none()),
                    DataplaneError::PermissionDenied(_) => {
                        assert_eq!(confirmation, Some(libc::EPERM));
                    }
                    other => panic!("unexpected confirmation failure: {other}"),
                }
            }
            _ => result.unwrap(),
        }
        assert_eq!(
            unavailable.load(std::sync::atomic::Ordering::Relaxed),
            confirmation == Some(libc::EINVAL)
        );
        if confirmation.is_some() {
            l3::install_l3_neighbor(&mut dp, 42, NH, MAC, &unavailable)
                .await
                .unwrap();
            assert_eq!(rx.try_recv(), Ok(confirmation != Some(libc::EINVAL)));
        }
    }
}

#[tokio::test(start_paused = true)]
async fn l3_writes_preserve_flags_and_errno_rules() {
    let base = NLM_F_REQUEST | NLM_F_ACK;
    let replace = base | NLM_F_CREATE | NLM_F_REPLACE;
    let add = base | NLM_F_CREATE | NLM_F_EXCL;
    let mut flags = [
        replace, add, replace, replace, replace, base, replace, replace,
    ]
    .into_iter();
    let mut step = 0;
    let mut dp = requests(scripted_socket::handle(move |msg| {
        step += 1;
        assert_eq!(Some(msg.header.flags), flags.next());
        match step {
            2 => reply(libc::EEXIST),
            3 | 4 | 7 | 8 => {
                let NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewNeighbour(n)) =
                    &msg.payload
                else {
                    panic!("expected neighbor")
                };
                let stamped = n
                    .attributes
                    .iter()
                    .any(|a| matches!(a, NeighbourAttribute::Protocol(_)));
                assert_eq!(stamped, step == 3 || step == 7);
                if step == 8 {
                    vec![]
                } else {
                    reply(libc::EINVAL)
                }
            }
            6 => reply(libc::ENOENT),
            _ => reply(0),
        }
    }));
    let route = route();
    apply_l3_op(&mut dp, &route).await.unwrap().unwrap();
    assert!(!l3::add_missing_ip_route(&mut dp, &route).await.unwrap());
    let first = l3::apply_add_l3_neighbor(&mut dp, 42, NH, MAC).await;
    assert!(matches!(first, Err(InvalidArgument(_))));
    l3::apply_add_l3vxlan_fdb_nhg(&mut dp, 42, MAC, 7)
        .await
        .unwrap();
    l3::apply_remove_l3vxlan_fdb(&mut dp, 42, MAC)
        .await
        .unwrap();
    let second = l3::apply_add_l3_neighbor(&mut dp, 42, NH, MAC).await;
    assert!(matches!(second, Err(UnconfirmedUnstamped(_))));
}
