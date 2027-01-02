//! Fast external failover link monitor.
//!
//! Keeps an authoritative [`LinkSnapshot`] of the kernel's interfaces (name,
//! `IFF_UP`, `IFF_LOWER_UP`) and addresses on a dedicated `NETLINK_ROUTE`
//! socket subscribed to `RTNLGRP_LINK` and the IPv4/IPv6 address groups, and
//! publishes it on a `watch` channel. The monitor only ever writes the latest
//! state, so it is never blocked by its consumers; the peer manager treats
//! each published change as a coalesced "links changed" poke and asks
//! eligible sessions to judge their own connections against the snapshot
//! they then read.
//!
//! Unknown is never down. The snapshot is `valid` only after a complete dump.
//! A netlink overrun invalidates it until a re-dump succeeds on a new socket
//! (the overrun one still holds notifications older than the dump), and a
//! failed dump leaves it invalid rather than empty: an empty table read as
//! "every address is gone" would stop every session. Unlike the EVPN carrier
//! projection (`evpn-linux` `link_carrier.rs`, which fails closed), nothing
//! here infers down from absence of observation. There is no debounce (FRR
//! has none): dampening belongs in the bond's `downdelay` or the link's
//! carrier settings.

use std::collections::btree_map::Entry;

use rustbgpd_transport::{InterfaceAddress, LinkSnapshot, LinkState};

/// One classified kernel message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Observation {
    /// `RTM_NEWLINK`.
    Link {
        ifindex: u32,
        name: Option<String>,
        /// `None` when the message does not carry the list.
        altnames: Option<Vec<String>>,
        admin_up: bool,
        lower_up: bool,
        /// The VRF device it is enslaved to.
        vrf: Option<u32>,
    },
    /// `RTM_DELLINK`.
    LinkRemoved { ifindex: u32 },
    /// `RTM_NEWADDR`.
    AddressAdded {
        ifindex: u32,
        address: InterfaceAddress,
    },
    /// `RTM_DELADDR`.
    AddressRemoved {
        ifindex: u32,
        address: InterfaceAddress,
    },
}

/// A complete dump: interfaces and addresses.
pub(crate) type Dump = (Vec<(u32, LinkState)>, Vec<(u32, InterfaceAddress)>);

/// The monitor's working copy of the snapshot. Pure: the netlink side feeds
/// it observations and dumps and publishes it when it changes.
#[derive(Debug, Default)]
pub(crate) struct LinkTable {
    snapshot: LinkSnapshot,
}

impl LinkTable {
    pub(crate) fn snapshot(&self) -> &LinkSnapshot {
        &self.snapshot
    }

    /// Apply one observation. Returns whether the snapshot changed.
    pub(crate) fn apply(&mut self, observation: Observation) -> bool {
        let snapshot = &mut self.snapshot;
        match observation {
            Observation::Link {
                ifindex,
                name,
                altnames,
                admin_up,
                lower_up,
                vrf,
            } => match snapshot.links.entry(ifindex) {
                Entry::Vacant(entry) => {
                    entry.insert(LinkState {
                        name: name.unwrap_or_else(|| format!("ifindex{ifindex}")),
                        altnames: altnames.unwrap_or_default(),
                        admin_up,
                        lower_up,
                        vrf,
                    });
                    true
                }
                Entry::Occupied(mut entry) => {
                    let link = entry.get_mut();
                    let before = link.clone();
                    if let Some(name) = name {
                        link.name = name;
                    }
                    if let Some(altnames) = altnames {
                        link.altnames = altnames;
                    }
                    link.admin_up = admin_up;
                    link.lower_up = lower_up;
                    link.vrf = vrf;
                    *link != before
                }
            },
            Observation::LinkRemoved { ifindex } => {
                let link = snapshot.links.remove(&ifindex).is_some();
                snapshot.addresses.remove(&ifindex).is_some() || link
            }
            Observation::AddressAdded { ifindex, address } => {
                let addresses = snapshot.addresses.entry(ifindex).or_default();
                let added = !addresses.contains(&address);
                if added {
                    addresses.push(address);
                }
                added
            }
            Observation::AddressRemoved { ifindex, address } => snapshot
                .addresses
                .get_mut(&ifindex)
                .is_some_and(|addresses| {
                    let before = addresses.len();
                    addresses.retain(|known| *known != address);
                    addresses.len() != before
                }),
        }
    }

    /// Notifications may have been lost: the tables are no longer known to be
    /// current. Returns whether the snapshot changed.
    pub(crate) fn invalidate(&mut self) -> bool {
        std::mem::replace(&mut self.snapshot.valid, false)
    }

    /// Apply the result of a full dump. A successful dump replaces both tables
    /// and makes the snapshot valid; a failed one leaves it invalid with its
    /// last contents, never empty-and-valid. Returns whether it changed.
    pub(crate) fn resync<E>(&mut self, dump: Result<Dump, E>) -> bool {
        let Ok((links, addresses)) = dump else {
            return self.invalidate();
        };
        let mut fresh = LinkSnapshot {
            valid: true,
            links: links.into_iter().collect(),
            ..LinkSnapshot::default()
        };
        for (ifindex, address) in addresses {
            let known = fresh.addresses.entry(ifindex).or_default();
            if !known.contains(&address) {
                known.push(address);
            }
        }
        let changed = fresh != self.snapshot;
        self.snapshot = fresh;
        changed
    }
}

/// Apply every observation that was available at once, then publish a single
/// snapshot if it differs from the published one. Queued messages from before
/// a dump, or a down whose recovery is already queued behind it, net out
/// instead of reaching sessions as a transient state.
pub(crate) fn ingest(
    table: &mut LinkTable,
    batch: impl IntoIterator<Item = Observation>,
    tx: &tokio::sync::watch::Sender<std::sync::Arc<LinkSnapshot>>,
) -> bool {
    for observation in batch {
        table.apply(observation);
    }
    publish(table, tx)
}

/// Publish the table if it differs from what sessions currently read.
pub(crate) fn publish(
    table: &LinkTable,
    tx: &tokio::sync::watch::Sender<std::sync::Arc<LinkSnapshot>>,
) -> bool {
    tx.send_if_modified(|published| {
        if **published == *table.snapshot() {
            false
        } else {
            *published = std::sync::Arc::new(table.snapshot().clone());
            true
        }
    })
}

#[cfg(target_os = "linux")]
pub(crate) use linux::spawn;

#[cfg(target_os = "linux")]
mod linux {
    use std::sync::Arc;
    use std::time::Duration;

    use super::{Dump, LinkTable, Observation, ingest, publish};
    use futures::StreamExt;
    use netlink_packet_route::address::{AddressAttribute, AddressMessage};
    use netlink_packet_route::link::{
        InfoKind, InfoPortKind, LinkAttribute, LinkFlags, LinkInfo, LinkMessage,
    };
    use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};
    use rtnetlink::packet_core::{NetlinkMessage, NetlinkPayload};
    use rtnetlink::sys::AsyncSocket;
    use rustbgpd_evpn_linux::{DataplaneError, extract_altnames, read_addresses, read_every_link};
    use rustbgpd_telemetry::BgpMetrics;
    use rustbgpd_telemetry::metrics::NetlinkSubscriber;
    use rustbgpd_transport::{InterfaceAddress, LinkSnapshot, LinkState};
    use tokio::sync::watch;
    use tokio::task::JoinSet;
    use tracing::{debug, info, warn};

    /// How often an invalid snapshot retries its full dump.
    const RESYNC_RETRY: Duration = Duration::from_secs(1);

    /// One subscribed netlink socket. Dropping it stops its connection task
    /// first, so nothing is left forwarding to the closed channel.
    struct Subscription {
        _connection: JoinSet<()>,
        messages: Messages,
        handle: rtnetlink::Handle,
    }

    fn subscribe() -> std::io::Result<Subscription> {
        let (mut connection, handle, messages) = rtnetlink::new_connection()?;
        // Subscribe before the connection runs and before the dump, so no
        // change between the dump and the first message is missed.
        for group in [
            libc::RTNLGRP_LINK,
            libc::RTNLGRP_IPV4_IFADDR,
            libc::RTNLGRP_IPV6_IFADDR,
        ] {
            connection.socket_mut().socket_mut().add_membership(group)?;
        }
        // The dump waits for its `NLMSG_DONE`.
        connection.set_forward_done(true);
        let mut task = JoinSet::new();
        task.spawn(connection);
        Ok(Subscription {
            _connection: task,
            messages,
            handle,
        })
    }

    /// Open the monitor's netlink socket and start it. `None` when the socket
    /// cannot be opened; sessions then rely on the hold timer and BFD.
    pub(crate) async fn spawn(metrics: BgpMetrics) -> Option<watch::Receiver<Arc<LinkSnapshot>>> {
        let mut subscription = match subscribe() {
            Ok(subscription) => subscription,
            Err(error) => {
                warn!(%error, "fast external failover disabled: netlink subscription failed");
                return None;
            }
        };
        let mut table = LinkTable::default();
        let (tx, rx) = watch::channel(Arc::new(table.snapshot().clone()));
        load(&mut subscription, &mut table, &tx).await;
        if !table.snapshot().valid {
            warn!(
                "fast external failover: initial interface dump failed; no session is stopped \
                 until a dump succeeds"
            );
        }
        tokio::spawn(run(subscription, table, tx, metrics));
        info!("fast external failover link monitor started");
        Some(rx)
    }

    async fn dump(handle: &rtnetlink::Handle) -> Result<Dump, DataplaneError> {
        let mut links = Vec::new();
        for link in read_every_link(handle).await? {
            if let Observation::Link {
                ifindex,
                name,
                altnames,
                admin_up,
                lower_up,
                vrf,
            } = link_observation(&link)
            {
                links.push((
                    ifindex,
                    LinkState {
                        name: name.unwrap_or_else(|| format!("ifindex{ifindex}")),
                        altnames: altnames.unwrap_or_default(),
                        admin_up,
                        lower_up,
                        vrf,
                    },
                ));
            }
        }
        let mut addresses = Vec::new();
        for message in read_addresses(handle).await? {
            if let Some(address) = interface_address(&message) {
                addresses.push((message.header.index, address));
            }
        }
        Ok((links, addresses))
    }

    type Messages = futures::channel::mpsc::UnboundedReceiver<(
        NetlinkMessage<RouteNetlinkMessage>,
        rtnetlink::sys::SocketAddr,
    )>;

    /// Every message available right now, without waiting, starting with
    /// `first`. Returns the observations and whether an overrun was among
    /// them.
    fn drain(
        first: Option<NetlinkMessage<RouteNetlinkMessage>>,
        messages: &mut Messages,
    ) -> (Vec<Observation>, bool) {
        let mut batch = Vec::new();
        let mut overrun = false;
        let mut next = first.or_else(|| messages.try_recv().ok().map(|(message, _)| message));
        while let Some(message) = next {
            match message.payload {
                NetlinkPayload::InnerMessage(inner) => batch.extend(observation(&inner)),
                NetlinkPayload::Overrun(_) => overrun = true,
                _ => {}
            }
            next = messages.try_recv().ok().map(|(message, _)| message);
        }
        (batch, overrun)
    }

    /// Full dump, then whatever was queued meanwhile, then one publish.
    async fn load(
        subscription: &mut Subscription,
        table: &mut LinkTable,
        tx: &watch::Sender<Arc<LinkSnapshot>>,
    ) {
        table.resync(dump(&subscription.handle).await);
        let (batch, overrun) = drain(None, &mut subscription.messages);
        if overrun {
            // Lost again while dumping: stay invalid; the retry resyncs.
            table.invalidate();
        }
        ingest(table, batch, tx);
    }

    /// Start over on a new socket. The kernel reports an overrun ahead of the
    /// notifications still queued on that socket, and drops further ones
    /// without a second report until the queue is empty. Dumping on the same
    /// socket could therefore replay a queued old name or state over the
    /// newer dump, or miss a change behind it, and publish that as valid with
    /// nothing left to correct it.
    async fn resync(
        subscription: &mut Subscription,
        table: &mut LinkTable,
        tx: &watch::Sender<Arc<LinkSnapshot>>,
    ) {
        match subscribe() {
            Ok(fresh) => {
                *subscription = fresh;
                load(subscription, table, tx).await;
            }
            // Still invalid: the retry tries again.
            Err(error) => debug!(%error, "fast external failover: netlink subscription failed"),
        }
    }

    async fn run(
        mut subscription: Subscription,
        mut table: LinkTable,
        tx: watch::Sender<Arc<LinkSnapshot>>,
        metrics: BgpMetrics,
    ) {
        let mut retry = tokio::time::interval(RESYNC_RETRY);
        retry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                message = subscription.messages.next() => {
                    let Some((message, _)) = message else {
                        break;
                    };
                    let (batch, overrun) = drain(Some(message), &mut subscription.messages);
                    if overrun {
                        metrics.record_netlink_subscription_overrun(
                            NetlinkSubscriber::FastExternalFailover,
                        );
                        warn!(
                            "fast external failover: netlink overrun; link state is unknown \
                             and no session is stopped until a re-dump succeeds"
                        );
                        table.invalidate();
                        publish(&table, &tx);
                        resync(&mut subscription, &mut table, &tx).await;
                    } else {
                        ingest(&mut table, batch, &tx);
                    }
                }
                _ = retry.tick(), if !table.snapshot().valid => {
                    resync(&mut subscription, &mut table, &tx).await;
                }
            }
            if tx.is_closed() {
                return;
            }
        }
        // The snapshot can no longer be kept current.
        table.invalidate();
        publish(&table, &tx);
        warn!("fast external failover: netlink connection closed; link monitor exiting");
    }

    fn observation(message: &RouteNetlinkMessage) -> Option<Observation> {
        match message {
            // `AF_BRIDGE` describes a bridge port: its `RTM_DELLINK` says the
            // link left the bridge, not that it is gone. Changes to the link
            // itself come as `AF_UNSPEC`.
            RouteNetlinkMessage::NewLink(link) | RouteNetlinkMessage::DelLink(link)
                if link.header.interface_family == AddressFamily::Bridge =>
            {
                None
            }
            RouteNetlinkMessage::NewLink(link) => Some(link_observation(link)),
            RouteNetlinkMessage::DelLink(link) => Some(Observation::LinkRemoved {
                ifindex: link.header.index,
            }),
            RouteNetlinkMessage::NewAddress(message) => {
                interface_address(message).map(|address| Observation::AddressAdded {
                    ifindex: message.header.index,
                    address,
                })
            }
            RouteNetlinkMessage::DelAddress(message) => {
                interface_address(message).map(|address| Observation::AddressRemoved {
                    ifindex: message.header.index,
                    address,
                })
            }
            _ => None,
        }
    }

    fn link_observation(link: &LinkMessage) -> Observation {
        let flags = link.header.flags;
        Observation::Link {
            ifindex: link.header.index,
            name: link
                .attributes
                .iter()
                .find_map(|attribute| match attribute {
                    LinkAttribute::IfName(name) => Some(name.clone()),
                    _ => None,
                }),
            // The kernel leaves an empty list out, but a bridge port update
            // (`AF_BRIDGE`) never has one.
            altnames: (link.header.interface_family == AddressFamily::Unspec)
                .then(|| extract_altnames(link)),
            admin_up: flags.contains(LinkFlags::Up),
            lower_up: flags.contains(LinkFlags::LowerUp),
            vrf: vrf_of(link),
        }
    }

    /// The VRF device `link` is enslaved to, or `link` itself if it is one. A
    /// bridge or a bond is a controller too, so the kind of the port decides.
    fn vrf_of(link: &LinkMessage) -> Option<u32> {
        let has_info = |wanted| {
            link.attributes.iter().any(|attribute| {
                matches!(attribute, LinkAttribute::LinkInfo(info) if info.contains(&wanted))
            })
        };
        if has_info(LinkInfo::Kind(InfoKind::Vrf)) {
            return Some(link.header.index);
        }
        let in_vrf = has_info(LinkInfo::PortKind(InfoPortKind::Vrf));
        link.attributes
            .iter()
            .find_map(|attribute| match attribute {
                LinkAttribute::Controller(index) if in_vrf => Some(*index),
                _ => None,
            })
    }

    /// `IFA_LOCAL` is the address sockets bind to; `IFA_ADDRESS` is the
    /// connected prefix (the remote end on point-to-point links). IPv6
    /// usually carries only `IFA_ADDRESS`.
    fn interface_address(message: &AddressMessage) -> Option<InterfaceAddress> {
        let mut local = None;
        let mut address = None;
        for attribute in &message.attributes {
            match attribute {
                AddressAttribute::Local(ip) => local = Some(*ip),
                AddressAttribute::Address(ip) => address = Some(*ip),
                _ => {}
            }
        }
        let prefix = address.or(local)?;
        Some(InterfaceAddress {
            local: local.unwrap_or(prefix),
            prefix,
            prefix_len: message.header.prefix_len,
        })
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use rtnetlink::packet_core::NetlinkHeader;

        fn link_message(lower_up: bool) -> NetlinkMessage<RouteNetlinkMessage> {
            let mut link = LinkMessage::default();
            link.header.index = 4;
            link.header.flags = LinkFlags::Up;
            if lower_up {
                link.header.flags |= LinkFlags::LowerUp;
            }
            link.attributes.push(LinkAttribute::IfName("eth0".into()));
            RouteNetlinkMessage::NewLink(link).into()
        }

        #[test]
        fn resync_drains_queued_recovery_and_overrun() {
            let (sender, mut messages) = futures::channel::mpsc::unbounded();
            let address = rtnetlink::sys::SocketAddr::new(0, 0);
            sender
                .unbounded_send((link_message(true), address))
                .unwrap();
            sender
                .unbounded_send((
                    NetlinkMessage::new(
                        NetlinkHeader::default(),
                        NetlinkPayload::Overrun(Vec::new()),
                    ),
                    address,
                ))
                .unwrap();

            let (batch, overrun) = drain(None, &mut messages);
            assert_eq!(
                batch,
                [Observation::Link {
                    ifindex: 4,
                    name: Some("eth0".into()),
                    altnames: Some(Vec::new()),
                    admin_up: true,
                    lower_up: true,
                    vrf: None,
                }]
            );
            assert!(overrun, "a second overrun during the dump invalidates it");
            assert!(messages.try_recv().is_err());
        }

        #[test]
        fn first_notification_precedes_queued_recovery() {
            let (sender, mut messages) = futures::channel::mpsc::unbounded();
            sender
                .unbounded_send((link_message(true), rtnetlink::sys::SocketAddr::new(0, 0)))
                .unwrap();

            let (batch, overrun) = drain(Some(link_message(false)), &mut messages);
            let states: Vec<_> = batch
                .iter()
                .map(|event| match event {
                    Observation::Link { lower_up, .. } => *lower_up,
                    _ => panic!("expected link notification"),
                })
                .collect();
            assert_eq!(states, [false, true]);
            assert!(!overrun);
        }

        /// The kernel can leave a live link or its address out of an
        /// interrupted list, and a missing address stops the session.
        #[tokio::test]
        async fn dump_reads_interrupted_lists_again() {
            let NetlinkPayload::InnerMessage(link) = link_message(true).payload else {
                unreachable!()
            };
            let mut address = AddressMessage::default();
            address.header.index = 4;
            address.header.prefix_len = 30;
            address
                .attributes
                .push(AddressAttribute::Local("10.0.0.1".parse().unwrap()));
            let address = RouteNetlinkMessage::NewAddress(address);
            let (handle, _) = crate::scripted_socket::lists(
                vec![(vec![], true), (vec![link], false)],
                vec![(vec![], true), (vec![address], false)],
            );
            let (links, addresses) = dump(&handle).await.unwrap();
            assert_eq!((links.len(), addresses.len()), (1, 1));
        }

        /// The kernel can leave the same live row out of every interrupted
        /// list. No event follows for an unchanged link or address, so such a
        /// dump must leave the snapshot invalid.
        #[tokio::test]
        async fn a_dump_the_kernel_keeps_interrupting_fails() {
            let NetlinkPayload::InnerMessage(link) = link_message(true).payload else {
                unreachable!()
            };
            for (links, addresses) in [(true, false), (false, true)] {
                let (handle, _) = crate::scripted_socket::lists(
                    vec![(vec![link.clone()], links)],
                    vec![(vec![], addresses)],
                );
                assert!(dump(&handle).await.is_err(), "links interrupted: {links}");
            }
        }

        /// What Linux 7.0 sends when `p0` leaves its bridge, or the bridge is
        /// deleted. The `AF_BRIDGE` removal ends the port's membership, not the
        /// link, and the kernel does not announce the kept address again.
        #[test]
        fn leaving_a_bridge_removes_neither_the_link_nor_its_addresses() {
            let port = |family| {
                let mut link = LinkMessage::default();
                link.header.interface_family = family;
                link.header.index = 3;
                link.header.flags = LinkFlags::Up | LinkFlags::LowerUp;
                link.attributes.push(LinkAttribute::IfName("p0".into()));
                link
            };
            let mut address = AddressMessage::default();
            address.header.index = 3;
            address.header.prefix_len = 24;
            address
                .attributes
                .push(AddressAttribute::Local("10.9.9.1".parse().unwrap()));

            let mut table = LinkTable::default();
            for message in [
                RouteNetlinkMessage::NewLink(port(AddressFamily::Unspec)),
                RouteNetlinkMessage::NewAddress(address),
            ] {
                table.apply(observation(&message).unwrap());
            }
            let before = table.snapshot().clone();
            for message in [
                RouteNetlinkMessage::NewLink(port(AddressFamily::Unspec)),
                RouteNetlinkMessage::NewLink(port(AddressFamily::Bridge)),
                RouteNetlinkMessage::DelLink(port(AddressFamily::Bridge)),
                RouteNetlinkMessage::NewLink(port(AddressFamily::Unspec)),
            ] {
                if let Some(observation) = observation(&message) {
                    table.apply(observation);
                }
            }
            let member = RouteNetlinkMessage::NewLink(port(AddressFamily::Bridge));
            assert!(observation(&member).is_none());
            assert_eq!(*table.snapshot(), before);

            let mut address = AddressMessage::default();
            address.header.index = 3;
            address.header.prefix_len = 24;
            address
                .attributes
                .push(AddressAttribute::Local("10.9.9.1".parse().unwrap()));
            let removed = RouteNetlinkMessage::DelAddress(address);
            assert!(table.apply(observation(&removed).unwrap()));
            assert_eq!(table.snapshot().addresses[&3], []);

            let removed = RouteNetlinkMessage::DelLink(port(AddressFamily::Unspec));
            assert!(table.apply(observation(&removed).unwrap()));
            assert_eq!(table.snapshot().links.len(), 0);
        }

        /// The kernel reports an overrun ahead of the notifications already
        /// queued, so an old one can arrive once the re-dump is under way.
        /// Replayed over the dump, it left a valid snapshot with a wrong name
        /// that nothing corrected, and a strict BFD peer on that interface
        /// held for good.
        #[tokio::test]
        async fn a_notification_from_before_an_overrun_never_overwrites_the_resync() {
            let Ok(mut subscription) = subscribe() else {
                return;
            };
            let (sender, messages) = futures::channel::mpsc::unbounded();
            subscription.messages = messages;
            let address = rtnetlink::sys::SocketAddr::new(0, 0);
            let mut table = LinkTable::default();
            let (tx, mut rx) = watch::channel(Arc::new(LinkSnapshot::default()));
            load(&mut subscription, &mut table, &tx).await;
            let snapshot = Arc::clone(&rx.borrow_and_update());
            let (&ifindex, link) = snapshot.links.first_key_value().unwrap();

            let metrics = BgpMetrics::with_registry(prometheus::Registry::new());
            let monitor = tokio::spawn(run(subscription, table, tx, metrics));
            let overrun = NetlinkMessage::new(
                NetlinkHeader::default(),
                NetlinkPayload::Overrun(Vec::new()),
            );
            sender.unbounded_send((overrun, address)).unwrap();
            // The invalid snapshot is published right before the re-dump.
            rx.wait_for(|snapshot| !snapshot.valid).await.unwrap();
            let mut old = LinkMessage::default();
            old.header.index = ifindex;
            old.attributes
                .push(LinkAttribute::IfName("old-name".into()));
            // Fails once the monitor has left that socket behind.
            let _ = sender.unbounded_send((RouteNetlinkMessage::NewLink(old).into(), address));

            let resynced = rx
                .wait_for(|snapshot| snapshot.valid)
                .await
                .unwrap()
                .clone();
            assert_eq!(resynced.links[&ifindex], *link);
            monitor.abort();
        }

        /// A monitor over scripted empty dumps, and the sender of its
        /// notifications.
        fn scripted_subscription() -> (
            Subscription,
            futures::channel::mpsc::UnboundedSender<(
                NetlinkMessage<RouteNetlinkMessage>,
                rtnetlink::sys::SocketAddr,
            )>,
        ) {
            let (handle, _) =
                crate::scripted_socket::lists(vec![(vec![], false)], vec![(vec![], false)]);
            let (sender, messages) = futures::channel::mpsc::unbounded();
            let subscription = Subscription {
                _connection: JoinSet::new(),
                messages,
                handle,
            };
            (subscription, sender)
        }

        /// A change lost while the dump ran would never be corrected, so the
        /// dump must not count as current.
        #[tokio::test]
        async fn an_overrun_during_the_dump_leaves_the_snapshot_invalid() {
            for overrun in [false, true] {
                let (mut subscription, sender) = scripted_subscription();
                if overrun {
                    let message = NetlinkMessage::new(
                        NetlinkHeader::default(),
                        NetlinkPayload::Overrun(Vec::new()),
                    );
                    sender
                        .unbounded_send((message, rtnetlink::sys::SocketAddr::new(0, 0)))
                        .unwrap();
                }
                let mut table = LinkTable::default();
                let (tx, rx) = watch::channel(Arc::new(table.snapshot().clone()));
                load(&mut subscription, &mut table, &tx).await;
                assert_eq!(rx.borrow().valid, !overrun);
            }
        }

        /// Without its netlink connection the monitor cannot see a link come
        /// back, so sessions must stop acting on what it last saw.
        #[tokio::test]
        async fn a_closed_netlink_connection_invalidates_the_last_snapshot() {
            let (subscription, sender) = scripted_subscription();
            drop(sender);
            let mut table = LinkTable::default();
            let up = LinkState {
                name: "eth0".into(),
                altnames: Vec::new(),
                admin_up: true,
                lower_up: true,
                vrf: None,
            };
            assert!(table.resync(Ok::<_, ()>((vec![(4, up)], Vec::new()))));
            let (tx, rx) = watch::channel(Arc::new(table.snapshot().clone()));
            let metrics = BgpMetrics::with_registry(prometheus::Registry::new());
            run(subscription, table, tx, metrics).await;
            let snapshot = rx.borrow();
            assert!(!snapshot.valid);
            assert!(snapshot.links.contains_key(&4), "last contents are kept");
        }

        /// Only a VRF is another routing domain; a bond or bridge is not.
        #[test]
        fn a_link_is_in_a_vrf_by_its_own_kind_or_that_of_its_controller() {
            let port = |kind: InfoPortKind| {
                let mut link = LinkMessage::default();
                link.attributes = vec![
                    LinkAttribute::Controller(3),
                    LinkAttribute::LinkInfo(vec![LinkInfo::PortKind(kind)]),
                ];
                vrf_of(&link)
            };
            assert_eq!(port(InfoPortKind::Vrf), Some(3));
            assert_eq!(port(InfoPortKind::Bridge), None);
            assert_eq!(vrf_of(&LinkMessage::default()), None);
            // The VRF device can have addresses too.
            let device = |kind: InfoKind| {
                let mut link = LinkMessage::default();
                link.header.index = 3;
                link.attributes = vec![LinkAttribute::LinkInfo(vec![LinkInfo::Kind(kind)])];
                vrf_of(&link)
            };
            assert_eq!(device(InfoKind::Vrf), Some(3));
            assert_eq!(device(InfoKind::Bridge), None);
        }

        #[tokio::test]
        async fn the_monitor_stops_when_no_reader_remains() {
            let (subscription, sender) = scripted_subscription();
            let mut table = LinkTable::default();
            assert!(table.resync(Ok::<_, ()>((Vec::new(), Vec::new()))));
            let (tx, rx) = watch::channel(Arc::new(table.snapshot().clone()));
            drop(rx);
            sender
                .unbounded_send((link_message(true), rtnetlink::sys::SocketAddr::new(0, 0)))
                .unwrap();
            let metrics = BgpMetrics::with_registry(prometheus::Registry::new());
            tokio::time::timeout(
                Duration::from_secs(10),
                run(subscription, table, tx, metrics),
            )
            .await
            .expect("the monitor must not outlive its readers");
        }

        /// The connection of the monitor reports the end of a dump.
        #[tokio::test]
        async fn the_monitor_starts_with_a_valid_snapshot() {
            let metrics = BgpMetrics::with_registry(prometheus::Registry::new());
            if let Some(snapshot) = spawn(metrics).await {
                assert!(snapshot.borrow().valid);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(local: &str, len: u8) -> InterfaceAddress {
        InterfaceAddress {
            local: local.parse().unwrap(),
            prefix: local.parse().unwrap(),
            prefix_len: len,
        }
    }

    fn eth0(admin_up: bool, lower_up: bool) -> Observation {
        Observation::Link {
            ifindex: 4,
            name: Some("eth0".into()),
            altnames: Some(Vec::new()),
            admin_up,
            lower_up,
            vrf: None,
        }
    }

    fn dumped() -> LinkTable {
        let mut table = LinkTable::default();
        let dump: Dump = (
            vec![(
                4,
                LinkState {
                    name: "eth0".into(),
                    altnames: Vec::new(),
                    admin_up: true,
                    lower_up: true,
                    vrf: None,
                },
            )],
            vec![(4, addr("10.0.0.1", 30))],
        );
        assert!(table.resync(Ok::<_, ()>(dump)));
        table
    }

    #[test]
    fn invalid_until_the_first_successful_dump() {
        let mut table = LinkTable::default();
        assert!(!table.snapshot().valid);
        assert!(!table.resync(Err::<Dump, _>("dump failed")));
        assert!(!table.snapshot().valid);
        assert!(dumped().snapshot().valid);
    }

    /// A failed re-dump after an overrun leaves the snapshot invalid with its
    /// last contents; it never publishes an empty table as valid.
    #[test]
    fn a_failed_dump_never_yields_an_empty_valid_table() {
        let mut table = dumped();
        assert!(table.invalidate());
        assert!(!table.resync(Err::<Dump, _>("dump failed")));
        let snapshot = table.snapshot();
        assert!(!snapshot.valid);
        assert_eq!(snapshot.addresses[&4], vec![addr("10.0.0.1", 30)]);
        assert!(table.resync(Ok::<_, ()>((Vec::new(), Vec::new()))));
        assert!(table.snapshot().valid, "a successful dump revalidates");
    }

    #[test]
    fn observations_update_link_and_address_state() {
        let mut table = dumped();
        assert!(table.apply(eth0(true, false)));
        assert!(!table.snapshot().links[&4].lower_up);
        assert!(
            !table.apply(eth0(true, false)),
            "unchanged state is not a change"
        );
        assert!(table.apply(eth0(true, true)));
        assert!(table.apply(Observation::AddressRemoved {
            ifindex: 4,
            address: addr("10.0.0.1", 30),
        }));
        assert_eq!(table.snapshot().addresses[&4], Vec::new());
        assert!(table.apply(Observation::AddressAdded {
            ifindex: 4,
            address: addr("10.0.0.1", 30),
        }));
        assert!(!table.apply(Observation::AddressAdded {
            ifindex: 4,
            address: addr("10.0.0.1", 30),
        }));
        assert!(table.apply(Observation::LinkRemoved { ifindex: 4 }));
        assert!(table.snapshot().links.is_empty());
        assert!(table.snapshot().addresses.is_empty());
        assert!(table.snapshot().valid);
    }

    /// A down and its recovery drained in one batch net out: sessions never
    /// see the transient down. A persistent down is published.
    #[test]
    fn a_queued_down_then_up_burst_is_never_published() {
        let mut table = dumped();
        let (tx, mut rx) =
            tokio::sync::watch::channel(std::sync::Arc::new(table.snapshot().clone()));
        rx.mark_unchanged();
        assert!(!ingest(
            &mut table,
            [eth0(true, false), eth0(true, true)],
            &tx
        ));
        assert!(!rx.has_changed().unwrap());
        assert!(ingest(&mut table, [eth0(true, false)], &tx));
        assert!(rx.has_changed().unwrap());
        assert!(!rx.borrow_and_update().links[&4].lower_up);
    }

    #[test]
    fn a_name_less_link_message_keeps_the_known_name() {
        let mut table = dumped();
        table.apply(Observation::Link {
            ifindex: 4,
            name: None,
            altnames: Some(vec!["enp1s0".into()]),
            admin_up: true,
            lower_up: true,
            vrf: Some(3),
        });
        table.apply(Observation::Link {
            ifindex: 4,
            name: None,
            altnames: None,
            admin_up: false,
            lower_up: false,
            vrf: None,
        });
        let link = &table.snapshot().links[&4];
        assert_eq!(link.name, "eth0");
        assert_eq!(link.vrf, None, "it left the VRF");
        assert_eq!(link.altnames, ["enp1s0"]);
        // A full link message without a list means the last one is gone.
        table.apply(eth0(true, true));
        assert_eq!(table.snapshot().links[&4].altnames, Vec::<String>::new());
    }
}
