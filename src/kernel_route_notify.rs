//! `RTNLGRP_IPV4_ROUTE` / `RTNLGRP_IPV6_ROUTE` subscriber — kernel
//! route-table change feed for the general-FIB and BLACKHOLE
//! reconcilers' kernel-side drift eventing.
//!
//! Both reconcilers were already event-driven for *RIB*-side changes
//! (best-route broadcasts), but kernel-side drift — a programmed route
//! row deleted or clobbered externally (`ip route del` / `ip route
//! replace`, a table flush) — was only repaired by the 30 s periodic
//! reconcile pass. This module subscribes each actor's existing
//! rtnetlink connection to the kernel route multicast groups and
//! forwards parsed [`KernelRouteEvent`]s; the actor-side classifiers
//! (`kernel_route_drift_wakes` in `fib_runtime` / `blackhole`) decide
//! whether an event is drift of *owned* state worth a coalesced wake.
//!
//! The evpn-linux notify task (PR #476's `notify.rs`) is the template:
//! pure classification on parsed messages, a coalesced wake, and the
//! periodic pass retained as the backstop. The evpn-linux socket
//! already subscribes to these same route groups for its own IP-VRF
//! observation — that subscription belongs to the EVPN dataplane
//! actor and cannot serve the FIB/blackhole actors, which run with
//! EVPN disabled and own their own `NETLINK_ROUTE` connections.
//! Multicast membership is per-socket, so each actor subscribes its
//! own connection; nothing here touches the evpn-linux socket. The
//! general-FIB reconciler keeps this subscription on a socket separate
//! from its programming socket, so route-event load cannot fill the
//! receive buffer that carries unicast ACKs for its route writes.
//!
//! Subscription failures degrade gracefully: the actor keeps running
//! with the periodic reconcile as its only kernel-drift repair, which
//! is exactly the pre-eventing behavior.

#[cfg(target_os = "linux")]
pub(crate) mod absence;

use rustbgpd_telemetry::BgpMetrics;
#[cfg(target_os = "linux")]
use rustbgpd_telemetry::metrics::NetlinkSubscriber;
use rustbgpd_wire::Prefix;
use tokio::sync::mpsc;

/// Bound for the kernel-route-event wake feed. Drop-on-full is safe:
/// the reconcile is level-triggered and a 30 s periodic pass is the
/// backstop, so a dropped wake under a route-message storm is repaired
/// on the next pass rather than lost (the #476 evpn-linux pattern).
const KERNEL_ROUTE_EVENT_BUFFER: usize = 64;

#[cfg(target_os = "linux")]
pub(crate) use rustbgpd_evpn_linux::linux::netlink_request::RouteDumpCapability;

/// Multicast group ID for link state changes — enum value `RTNLGRP_LINK`
/// from `<linux/rtnetlink.h>` (value `1`). Subscribed for `general_fib` so
/// scoped link-local holds wake on interface link-up even when no `fe80::/64`
/// route notification arrives (for example with `addrgenmode none`).
#[cfg(any(target_os = "linux", test))]
pub(crate) const RTNLGRP_LINK: u32 = 1;

/// Multicast group ID for IPv4 route-table changes — enum value
/// `RTNLGRP_IPV4_ROUTE` from `<linux/rtnetlink.h>` (value `7`).
///
/// **Critical:** this is the **enum group id** consumed by
/// `NETLINK_ADD_MEMBERSHIP`, not the legacy bitmask
/// `RTMGRP_IPV4_ROUTE = 0x40`. See the pinned table in
/// `crates/evpn-linux/src/linux/notify.rs`, which documents how the
/// off-by-one / bitmask confusions were caught (the M37 and M39
/// interop smokes). The pin test below keeps the values honest.
#[cfg(any(target_os = "linux", test))]
pub(crate) const RTNLGRP_IPV4_ROUTE: u32 = 7;

/// Multicast group ID for IPv6 route-table changes — enum value
/// `RTNLGRP_IPV6_ROUTE` from `<linux/rtnetlink.h>` (value `11`).
#[cfg(any(target_os = "linux", test))]
pub(crate) const RTNLGRP_IPV6_ROUTE: u32 = 11;

/// IPv4 routes can leave with their interface without an `RTM_DELROUTE`.
#[cfg(target_os = "linux")]
pub(crate) fn subscribe_routes_and_links(
    socket: &mut rtnetlink::sys::Socket,
) -> std::io::Result<()> {
    socket.bind_auto()?;
    socket.add_membership(RTNLGRP_IPV4_ROUTE)?;
    socket.add_membership(RTNLGRP_IPV6_ROUTE)?;
    socket.add_membership(RTNLGRP_LINK)
}

/// Kind of `RTM_*ROUTE` / `RTM_NEWLINK` notification we received.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KernelRouteEventKind {
    /// `RTM_NEWROUTE` — kernel added (or replaced) a route.
    New,
    /// `RTM_DELROUTE` — kernel removed a route.
    Del,
    /// `RTM_NEWLINK` with `IFF_UP` — an interface is administratively up.
    LinkUp,
}

/// Kernel route type, reduced to the variants the drift classifiers
/// distinguish.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KernelRouteType {
    /// `RTN_UNICAST` — the general-FIB reconciler's install type.
    Unicast,
    /// `RTN_BLACKHOLE` — half of the BLACKHOLE ownership marker.
    BlackHole,
    /// Anything else (`local`, `broadcast`, `unreachable`, ...).
    Other,
}

/// One parsed kernel route notification, reduced to the identity
/// fields the drift classifiers match on. Platform-neutral so the
/// classifiers and their unit tests build everywhere; only the parse
/// and subscription sides are Linux-gated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct KernelRouteEvent {
    /// New (add/replace) or Del.
    pub kind: KernelRouteEventKind,
    /// Resolved route table id (`RTA_TABLE` over the header byte, so
    /// table ids ≥ 256 behind the `RT_TABLE_COMPAT` sentinel resolve
    /// correctly).
    pub table_id: u32,
    /// Kernel route metric / priority (`RTA_PRIORITY`, 0 when absent —
    /// the kernel omits the attribute for metric-0 rows).
    pub metric: u32,
    /// Destination prefix. `None` when the message carries no
    /// reconstructible destination (non-default routes missing
    /// `RTA_DST`, or `LinkUp` notifications).
    pub prefix: Option<Prefix>,
    /// Output interface index (`RTA_OIF` on route notifications, or
    /// `ifi_index` on `LinkUp` notifications).
    pub oif: Option<u32>,
    /// A route straight to an interface, without a gateway, such as the
    /// route of an interface address. Addresses in its prefix are neighbors.
    pub on_link: bool,
    /// Linux route protocol byte; zero for link notifications.
    pub protocol: u8,
    /// Reduced route type.
    pub route_type: KernelRouteType,
}

/// Await the next kernel route event from an optional stream. A `None`
/// stream (fake/non-Linux backing, or a stream the caller retired
/// after it closed) parks forever, so the actor's `select!` arm simply
/// never fires and the periodic backstop carries kernel-drift repair.
pub(crate) async fn recv_kernel_route_event(
    rx: &mut Option<mpsc::Receiver<KernelRouteEvent>>,
) -> Option<KernelRouteEvent> {
    match rx.as_mut() {
        Some(rx) => rx.recv().await,
        None => std::future::pending().await,
    }
}

/// Subscribe a reconciler (general FIB or BLACKHOLE) to kernel route-table
/// changes on a connection dedicated to notifications.
///
/// The socket is bound and its memberships are installed synchronously before
/// this returns, so no notification can slip past between subscription and the
/// first reconcile pass. The spawned task owns both the connection and the
/// forwarder: dropping the actor's receiver ends it even with no traffic, and
/// a lost subscription merely closes the stream so the actor keeps the
/// periodic reconcile backstop.
#[cfg(target_os = "linux")]
pub(crate) fn subscribe_kernel_route_events(
    subscriber: NetlinkSubscriber,
    metrics: BgpMetrics,
) -> Result<mpsc::Receiver<KernelRouteEvent>, String> {
    let (connection, handle, messages) = open_route_notifications(subscriber, &metrics)?;
    let (event_tx, event_rx) = mpsc::channel(KERNEL_ROUTE_EVENT_BUFFER);
    tokio::spawn(async move {
        // Keep the request handle alive with the socket for the lifetime of
        // the subscription.
        let _handle = handle;
        tokio::select! {
            biased;
            // Dropping `event_tx` (actor receiver) makes the forwarder return;
            // dropping the connection then closes the socket without waiting
            // for another event.
            () = connection => {}
            () = forward_route_notifications(messages, event_tx, subscriber, metrics) => {}
        }
    });
    Ok(event_rx)
}

/// Open a `NETLINK_ROUTE` connection subscribed to the route multicast
/// groups. Membership is added before the connection is first polled, so no
/// notification can slip past between socket creation and subscription. A
/// membership failure warns and degrades to periodic-only kernel-drift repair.
#[cfg(target_os = "linux")]
fn open_route_notifications(
    subscriber: NetlinkSubscriber,
    metrics: &BgpMetrics,
) -> Result<
    (
        RouteNotificationConnection,
        rtnetlink::Handle,
        RouteNotificationMessages,
    ),
    String,
> {
    use rtnetlink::sys::{AsyncSocket, SocketAddr};

    let actor = subscriber.as_str();
    let (mut connection, handle, messages) =
        rtnetlink::new_connection().map_err(|e| format!("open NETLINK_ROUTE: {e}"))?;
    // A listener-only socket never sends, so nothing would autobind it.
    // Bind before adding memberships; the port stays stable for the
    // connection's lifetime.
    connection
        .socket_mut()
        .socket_mut()
        .bind(&SocketAddr::new(0, 0))
        .map_err(|e| format!("bind NETLINK_ROUTE: {e}"))?;
    let groups: &[(u32, &str, &str)] = match subscriber {
        NetlinkSubscriber::GeneralFib => &[
            (RTNLGRP_IPV4_ROUTE, "RTNLGRP_IPV4_ROUTE", "ipv4_route"),
            (RTNLGRP_IPV6_ROUTE, "RTNLGRP_IPV6_ROUTE", "ipv6_route"),
            (RTNLGRP_LINK, "RTNLGRP_LINK", "link"),
        ],
        _ => &[
            (RTNLGRP_IPV4_ROUTE, "RTNLGRP_IPV4_ROUTE", "ipv4_route"),
            (RTNLGRP_IPV6_ROUTE, "RTNLGRP_IPV6_ROUTE", "ipv6_route"),
        ],
    };
    for &(group, name, label) in groups {
        if let Err(e) = connection.socket_mut().socket_mut().add_membership(group) {
            metrics.record_kernel_route_notify_subscription_failure(actor, label);
            tracing::warn!(
                error = %e,
                group = name,
                actor,
                "kernel route-event subscription failed; kernel-side drift repair \
                 degrades to the periodic reconcile backstop"
            );
        }
    }
    Ok((connection, handle, messages))
}

#[cfg(target_os = "linux")]
type RouteNotificationConnection =
    rtnetlink::proto::Connection<netlink_packet_route::RouteNetlinkMessage>;

#[cfg(target_os = "linux")]
type RouteNotificationMessages = futures::channel::mpsc::UnboundedReceiver<(
    rtnetlink::packet_core::NetlinkMessage<netlink_packet_route::RouteNetlinkMessage>,
    rtnetlink::sys::SocketAddr,
)>;

/// Drain the connection's unsolicited-message stream, forwarding
/// parsed `RTM_NEWROUTE` / `RTM_DELROUTE` notifications. Ends when
/// either side closes (connection shutdown or the actor dropping its
/// receiver).
#[cfg(target_os = "linux")]
async fn forward_route_notifications(
    mut messages: RouteNotificationMessages,
    event_tx: mpsc::Sender<KernelRouteEvent>,
    subscriber: NetlinkSubscriber,
    metrics: BgpMetrics,
) {
    use futures::StreamExt;
    use mpsc::error::TrySendError;
    use netlink_packet_route::RouteNetlinkMessage;
    use rtnetlink::packet_core::NetlinkPayload;

    let actor = subscriber.as_str();

    // Log the first drop-on-full only, so a sustained storm doesn't
    // spam the log; the periodic backstop repairs whatever was dropped.
    let mut warned_full = false;
    let mut warned_overrun = false;
    loop {
        let message = tokio::select! {
            biased;
            () = event_tx.closed() => return,
            message = messages.next() => message,
        };
        let Some((message, _addr)) = message else {
            return;
        };
        let inner = match message.payload {
            NetlinkPayload::Overrun(_) => {
                metrics.record_netlink_subscription_overrun(subscriber);
                if !warned_overrun {
                    warned_overrun = true;
                    tracing::warn!(
                        actor,
                        "kernel route netlink subscription overran; one or more events may have \
                         been lost, leaving the periodic reconcile as the repair backstop"
                    );
                }
                continue;
            }
            NetlinkPayload::InnerMessage(inner) => inner,
            _ => continue,
        };
        let event = match inner {
            RouteNetlinkMessage::NewRoute(msg) => {
                parse_kernel_route_event(KernelRouteEventKind::New, &msg)
            }
            RouteNetlinkMessage::DelRoute(msg) => {
                parse_kernel_route_event(KernelRouteEventKind::Del, &msg)
            }
            RouteNetlinkMessage::NewLink(msg)
                if msg
                    .header
                    .flags
                    .contains(netlink_packet_route::link::LinkFlags::Up) =>
            {
                parse_kernel_link_up_event(&msg)
            }
            _ => continue,
        };
        // Drop-on-full is the point: never `.await` the send. The
        // reconcile is level-triggered with a 30 s periodic backstop,
        // so a dropped wake under a storm is repaired on the next pass.
        match event_tx.try_send(event) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => {
                metrics.record_kernel_route_notify_drop(actor, "channel_full");
                if !warned_full {
                    warned_full = true;
                    tracing::debug!(
                        "kernel route-event wake feed full; dropping events, the \
                         periodic reconcile backstop will repair the drift"
                    );
                }
            }
            // The actor dropped its receiver — the stream is retired.
            Err(TrySendError::Closed(_)) => return,
        }
    }
}

/// Reduce one kernel `RouteMessage` to the identity fields the drift
/// classifiers match on. Pure, so the table/metric/prefix resolution
/// rules are unit-testable without a netlink socket.
#[cfg(target_os = "linux")]
pub(crate) fn parse_kernel_route_event(
    kind: KernelRouteEventKind,
    msg: &netlink_packet_route::route::RouteMessage,
) -> KernelRouteEvent {
    use netlink_packet_route::AddressFamily;
    use netlink_packet_route::route::{RouteAddress, RouteAttribute, RouteType};
    use rustbgpd_wire::{Ipv4Prefix, Ipv6Prefix};

    let mut table_id = u32::from(msg.header.table);
    let mut metric = 0;
    let mut destination = None;
    let mut oif = None;
    let mut gateway = false;
    for attr in &msg.attributes {
        match attr {
            RouteAttribute::Gateway(_) | RouteAttribute::Via(_) | RouteAttribute::MultiPath(_) => {
                gateway = true;
            }
            RouteAttribute::Table(id) => table_id = *id,
            RouteAttribute::Priority(value) => metric = *value,
            RouteAttribute::Destination(addr) => destination = Some(addr),
            RouteAttribute::Oif(id) => oif = Some(*id),
            _ => {}
        }
    }

    let len = msg.header.destination_prefix_length;
    let prefix = match (msg.header.address_family, destination) {
        (AddressFamily::Inet, Some(RouteAddress::Inet(addr))) => {
            Some(Prefix::V4(Ipv4Prefix::new(*addr, len)))
        }
        (AddressFamily::Inet6, Some(RouteAddress::Inet6(addr))) => {
            Some(Prefix::V6(Ipv6Prefix::new(*addr, len)))
        }
        // A missing destination is only valid for the default route.
        (AddressFamily::Inet, None) if len == 0 => Some(Prefix::V4(Ipv4Prefix::new(
            std::net::Ipv4Addr::UNSPECIFIED,
            0,
        ))),
        (AddressFamily::Inet6, None) if len == 0 => Some(Prefix::V6(Ipv6Prefix::new(
            std::net::Ipv6Addr::UNSPECIFIED,
            0,
        ))),
        _ => None,
    };

    KernelRouteEvent {
        kind,
        table_id,
        metric,
        prefix,
        oif,
        on_link: oif.is_some() && !gateway,
        protocol: u8::from(msg.header.protocol),
        route_type: match msg.header.kind {
            RouteType::Unicast => KernelRouteType::Unicast,
            RouteType::BlackHole => KernelRouteType::BlackHole,
            _ => KernelRouteType::Other,
        },
    }
}

/// Reduce one `RTM_NEWLINK` notification for an administratively-up link to a
/// [`KernelRouteEventKind::LinkUp`] wake carrying its interface index.
#[cfg(target_os = "linux")]
pub(crate) fn parse_kernel_link_up_event(
    msg: &netlink_packet_route::link::LinkMessage,
) -> KernelRouteEvent {
    KernelRouteEvent {
        kind: KernelRouteEventKind::LinkUp,
        table_id: 0,
        metric: 0,
        prefix: None,
        oif: Some(msg.header.index),
        on_link: false,
        protocol: 0,
        route_type: KernelRouteType::Other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Same enum-id-vs-legacy-bitmask pin as the evpn-linux notify
    /// module: `add_membership` takes the `rtnetlink_groups` enum
    /// value, and these constants silently subscribing to the wrong
    /// group is exactly the failure mode that needs a tripwire.
    #[test]
    fn route_group_ids_are_rtnetlink_enum_values() {
        assert_eq!(RTNLGRP_LINK, 1);
        assert_eq!(RTNLGRP_IPV4_ROUTE, 7);
        assert_eq!(RTNLGRP_IPV6_ROUTE, 11);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn each_route_subscriber_counts_overruns_without_fabricating_events() {
        use rtnetlink::packet_core::{NetlinkMessage, NetlinkPayload};

        for subscriber in [
            NetlinkSubscriber::GeneralFib,
            NetlinkSubscriber::BlackholeDiscard,
        ] {
            let metrics = BgpMetrics::new();
            let (messages_tx, messages_rx) = futures::channel::mpsc::unbounded();
            let (event_tx, mut event_rx) = mpsc::channel(1);
            for _ in 0..2 {
                let message = NetlinkMessage::new(
                    rtnetlink::packet_core::NetlinkHeader::default(),
                    NetlinkPayload::<netlink_packet_route::RouteNetlinkMessage>::Overrun(Vec::new()),
                );
                messages_tx
                    .unbounded_send((message, rtnetlink::sys::SocketAddr::new(0, 0)))
                    .expect("synthetic overrun queued");
            }
            drop(messages_tx);

            forward_route_notifications(messages_rx, event_tx, subscriber, metrics.clone()).await;

            assert!(
                event_rx.recv().await.is_none(),
                "overrun is not a route event for {}",
                subscriber.as_str()
            );
            let family = metrics
                .registry()
                .gather()
                .into_iter()
                .find(|family| family.name() == "bgp_netlink_subscription_overruns_total")
                .expect("netlink overrun metric registered");
            let observed: std::collections::BTreeMap<_, _> = family
                .get_metric()
                .iter()
                .map(|metric| {
                    assert_eq!(metric.get_label().len(), 1, "only actor label");
                    assert_eq!(metric.get_label()[0].name(), "actor");
                    (
                        metric.get_label()[0].value().to_owned(),
                        metric.get_counter().get_value(),
                    )
                })
                .collect();
            let expected: std::collections::BTreeMap<_, _> = [
                NetlinkSubscriber::LinkCarrier,
                NetlinkSubscriber::GeneralFib,
                NetlinkSubscriber::BlackholeDiscard,
                NetlinkSubscriber::FastExternalFailover,
                NetlinkSubscriber::Evpn,
            ]
            .into_iter()
            .map(|candidate| {
                (
                    candidate.as_str().to_owned(),
                    if candidate == subscriber { 2.0 } else { 0.0 },
                )
            })
            .collect();
            assert_eq!(
                observed,
                expected,
                "{} receive loop must account exactly and continue after the first overrun",
                subscriber.as_str()
            );
        }
    }

    #[cfg(target_os = "linux")]
    mod parse {
        use netlink_packet_route::AddressFamily;
        use netlink_packet_route::route::{
            RouteAddress, RouteAttribute, RouteHeader, RouteMessage, RouteProtocol, RouteType,
        };
        use rustbgpd_wire::Ipv4Prefix;

        use super::super::*;

        fn message(
            table: u8,
            protocol: RouteProtocol,
            kind: RouteType,
            attributes: Vec<RouteAttribute>,
        ) -> RouteMessage {
            let mut msg = RouteMessage::default();
            msg.header = RouteHeader {
                address_family: AddressFamily::Inet,
                destination_prefix_length: 32,
                table,
                protocol,
                kind,
                ..Default::default()
            };
            msg.attributes = attributes;
            msg
        }

        #[test]
        fn parse_resolves_table_attribute_over_header_byte() {
            // RT_TABLE_COMPAT sentinel in the header; real id in RTA_TABLE.
            let msg = message(
                252,
                RouteProtocol::Bgp,
                RouteType::Unicast,
                vec![RouteAttribute::Table(1000)],
            );
            let event = parse_kernel_route_event(KernelRouteEventKind::Del, &msg);
            assert_eq!(event.table_id, 1000);
            assert_eq!(event.protocol, u8::from(RouteProtocol::Bgp));
            assert_eq!(event.route_type, KernelRouteType::Unicast);
        }

        #[test]
        fn parse_defaults_metric_to_zero_and_reads_priority() {
            let bare = message(254, RouteProtocol::Static, RouteType::Unicast, Vec::new());
            assert_eq!(
                parse_kernel_route_event(KernelRouteEventKind::New, &bare).metric,
                0
            );
            let with_metric = message(
                254,
                RouteProtocol::Static,
                RouteType::Unicast,
                vec![RouteAttribute::Priority(200)],
            );
            assert_eq!(
                parse_kernel_route_event(KernelRouteEventKind::New, &with_metric).metric,
                200
            );
        }

        #[test]
        fn parse_extracts_destination_prefix() {
            let msg = message(
                254,
                RouteProtocol::Bgp,
                RouteType::BlackHole,
                vec![RouteAttribute::Destination(RouteAddress::Inet(
                    "198.51.100.9".parse().unwrap(),
                ))],
            );
            let event = parse_kernel_route_event(KernelRouteEventKind::Del, &msg);
            assert_eq!(
                event.prefix,
                Some(Prefix::V4(Ipv4Prefix::new(
                    "198.51.100.9".parse().unwrap(),
                    32
                )))
            );
            assert_eq!(event.route_type, KernelRouteType::BlackHole);
        }

        #[test]
        fn parse_reconstructs_default_route_and_drops_unparseable_destination() {
            let mut default_route =
                message(254, RouteProtocol::Static, RouteType::Unicast, Vec::new());
            default_route.header.destination_prefix_length = 0;
            assert_eq!(
                parse_kernel_route_event(KernelRouteEventKind::Del, &default_route).prefix,
                Some(Prefix::V4(Ipv4Prefix::new(
                    std::net::Ipv4Addr::UNSPECIFIED,
                    0
                )))
            );
            // /32 with no RTA_DST: no reconstructible destination.
            let missing = message(254, RouteProtocol::Static, RouteType::Unicast, Vec::new());
            assert_eq!(
                parse_kernel_route_event(KernelRouteEventKind::Del, &missing).prefix,
                None
            );
        }

        #[test]
        fn parse_extracts_oif_and_link_up_ifindex() {
            let with_oif = message(
                254,
                RouteProtocol::Kernel,
                RouteType::Unicast,
                vec![RouteAttribute::Oif(11)],
            );
            assert_eq!(
                parse_kernel_route_event(KernelRouteEventKind::New, &with_oif).oif,
                Some(11)
            );
            let bare = message(254, RouteProtocol::Kernel, RouteType::Unicast, Vec::new());
            assert_eq!(
                parse_kernel_route_event(KernelRouteEventKind::New, &bare).oif,
                None
            );

            // Only a route without a gateway reaches its prefix by itself.
            assert!(parse_kernel_route_event(KernelRouteEventKind::New, &with_oif).on_link);
            assert!(!parse_kernel_route_event(KernelRouteEventKind::New, &bare).on_link);
            let mut gateway = with_oif;
            gateway
                .attributes
                .push(RouteAttribute::Gateway(RouteAddress::Inet(
                    std::net::Ipv4Addr::new(192, 0, 2, 1),
                )));
            assert!(!parse_kernel_route_event(KernelRouteEventKind::New, &gateway).on_link);

            let mut link = netlink_packet_route::link::LinkMessage::default();
            link.header.index = 17;
            let event = parse_kernel_link_up_event(&link);
            assert_eq!(event.kind, KernelRouteEventKind::LinkUp);
            assert_eq!(event.oif, Some(17));
            assert_eq!(event.prefix, None);
        }
    }
}
