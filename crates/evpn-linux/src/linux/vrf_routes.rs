//! Connected and static prefixes from one VRF table. Events invalidate a
//! snapshot rather than patching it: a route deletion need not identify
//! which of several paths with the same prefix and metric disappeared.

use std::collections::BTreeSet;
use std::ops::{Deref, DerefMut};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use netlink_packet_route::route::{
    RouteAttribute, RouteFlags, RouteMessage, RouteNextHopFlags, RouteProtocol, RouteType,
};
use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};
use rustbgpd_evpn::EvpnIpPrefixValue;
use tokio::sync::watch;
use tokio::time::Instant;
use tracing::warn;

use super::request::{DUMP_TIMEOUT, FdbRequest};
use super::routes;
use crate::error::DataplaneError;

/// A failed or incomplete dump cannot authorize withdrawals.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VrfPrefixes {
    /// Both families were read successfully, possibly with no matches.
    Known(BTreeSet<EvpnIpPrefixValue>),
    /// Keep the last advertised set until the reader recovers.
    Unknown,
}

fn source_protocol(protocol: RouteProtocol) -> bool {
    matches!(
        protocol,
        RouteProtocol::Kernel | RouteProtocol::Static | RouteProtocol::Boot
    )
}

/// Return the destination if this is a usable connected or static route.
/// A source- or TOS-specific route cannot be advertised as destination-only.
#[must_use]
pub fn eligible(table: u32, row: &RouteMessage) -> Option<EvpnIpPrefixValue> {
    let h = &row.header;
    if h.kind != RouteType::Unicast
        || h.destination_prefix_length == 0
        || h.source_prefix_length != 0
        || h.tos != 0
        || !source_protocol(h.protocol)
        || h.flags.intersects(RouteFlags::Dead | RouteFlags::Linkdown)
        || routes::extract_table_id(row) != table
    {
        return None;
    }
    for attr in &row.attributes {
        if let RouteAttribute::MultiPath(paths) = attr
            && paths.iter().all(|p| {
                p.flags
                    .intersects(RouteNextHopFlags::Dead | RouteNextHopFlags::Linkdown)
            })
        {
            return None;
        }
    }
    let prefix = routes::extract_prefix(row)?;
    let allowed = match prefix {
        EvpnIpPrefixValue::V4(p) => {
            !p.addr.is_link_local() && !p.addr.is_multicast() && !p.addr.is_broadcast()
        }
        EvpnIpPrefixValue::V6(p) => !p.addr.is_unicast_link_local() && !p.addr.is_multicast(),
    };
    allowed.then_some(prefix)
}

/// The listener must not keep either the observer task or its snapshot alive.
/// Refer to the published prefix set directly instead of indexing it twice.
struct Subscription {
    wake: watch::Sender<()>,
    snapshot: std::sync::Weak<watch::Sender<VrfPrefixes>>,
    running: Arc<AtomicBool>,
}

/// A wake for one table observer plus the flag that marks its snapshot in
/// flight. While a dump runs, any event for the table must cause one more read
/// because the published set may not contain a prefix the dump already read.
pub(super) struct RouteWake {
    receiver: watch::Receiver<()>,
    running: Arc<AtomicBool>,
}

impl Deref for RouteWake {
    type Target = watch::Receiver<()>;
    fn deref(&self) -> &Self::Target {
        &self.receiver
    }
}

impl DerefMut for RouteWake {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.receiver
    }
}

impl From<watch::Receiver<()>> for RouteWake {
    fn from(receiver: watch::Receiver<()>) -> Self {
        Self {
            receiver,
            running: Arc::new(AtomicBool::new(false)),
        }
    }
}

// Keep the no-subscriber path a single OnceLock check. The sole SRv6
// owner can replace its filters on a committed roster change without
// disturbing the multicast socket or per-VRF prefix observers.
pub(super) struct Registration<T>(std::sync::OnceLock<std::sync::Mutex<T>>);

impl<T> Default for Registration<T> {
    fn default() -> Self {
        Self(std::sync::OnceLock::new())
    }
}

impl<T> Registration<T> {
    pub(super) fn replace(&self, value: T) {
        if let Err(value) = self.0.set(std::sync::Mutex::new(value)) {
            *self.get().expect("initialized") = value.into_inner().expect("new registration");
        }
    }

    pub(super) fn get(&self) -> Option<std::sync::MutexGuard<'_, T>> {
        self.0
            .get()
            .map(|slot| slot.lock().expect("route subscription"))
    }
}

#[derive(Default)]
pub(super) struct RouteEvents {
    tables: std::sync::Mutex<std::collections::BTreeMap<u32, Vec<Subscription>>>,
    pub(super) sid: Registration<super::srv6::SidWatch>,
    pub(super) encap: Registration<super::srv6::EncapWatch>,
}

pub(super) fn initial_state() -> Arc<watch::Sender<VrfPrefixes>> {
    Arc::new(watch::channel(VrfPrefixes::Unknown).0)
}

impl RouteEvents {
    pub(super) fn subscribe(
        &self,
        table: u32,
        state: &Arc<watch::Sender<VrfPrefixes>>,
    ) -> RouteWake {
        let mut tables = self.tables.lock().expect("route subscriptions");
        tables.retain(|_, watchers| {
            watchers.retain(|s| !s.wake.is_closed());
            !watchers.is_empty()
        });
        let (wake, rx) = watch::channel(());
        let running = Arc::new(AtomicBool::new(false));
        tables.entry(table).or_default().push(Subscription {
            wake,
            snapshot: Arc::downgrade(state),
            running: Arc::clone(&running),
        });
        RouteWake {
            receiver: rx,
            running,
        }
    }

    pub(super) fn invalidate_all(&self) {
        if let Some(encap) = self.encap.get() {
            encap.invalidate();
        }
        if let Some(sid) = self.sid.get() {
            sid.invalidate();
        }
        self.tables
            .lock()
            .expect("route subscriptions")
            .retain(|_, watchers| {
                watchers.retain(|s| s.wake.send(()).is_ok());
                !watchers.is_empty()
            });
    }

    pub(super) fn notify_route(&self, row: &RouteMessage) {
        if let Some(sid) = self.sid.get() {
            sid.route(row);
        }
        let table = routes::extract_table_id(row);
        let tables = self.tables.lock().expect("route subscriptions");
        let Some(watchers) = tables.get(&table) else {
            return;
        };
        // A replacement can arrive as only NEWROUTE. Even an excluded
        // protocol can displace a prefix that is currently being exported.
        let new_candidate = eligible(table, row).is_some();
        let replacement = if new_candidate {
            None
        } else {
            routes::extract_prefix(row)
        };
        for watcher in watchers {
            let wake = new_candidate
                || watcher.running.load(Ordering::SeqCst)
                || watcher
                    .snapshot
                    .upgrade()
                    .is_some_and(|state| match &*state.borrow() {
                        VrfPrefixes::Unknown => true,
                        VrfPrefixes::Known(set) => {
                            replacement.is_some_and(|prefix| set.contains(&prefix))
                        }
                    });
            if wake {
                let _ = watcher.wake.send(());
            }
        }
    }
}

/// A closed event receiver for a polling-only observer. [`spawn`] sees the
/// closed channel and never waits for a listener that does not exist.
pub(super) fn polling_events() -> RouteWake {
    let (tx, rx) = watch::channel(());
    drop(tx);
    RouteWake::from(rx)
}

/// The reader stops when the last receiver is dropped.
pub type VrfRouteObserver = watch::Receiver<VrfPrefixes>;

async fn snapshot(request: &mut FdbRequest, table: u32) -> Result<VrfPrefixes, DataplaneError> {
    let deadline = Instant::now() + DUMP_TIMEOUT;
    let mut prefixes = BTreeSet::new();
    for family in [AddressFamily::Inet, AddressFamily::Inet6] {
        // A route builder defaults to main/boot/unicast. Set only family and
        // RTA_TABLE so strict dump checking does not filter connected rows.
        let mut query = RouteMessage::default();
        query.header.address_family = family;
        query.attributes.push(RouteAttribute::Table(table));
        request
            .dump(
                "VRF routes",
                RouteNetlinkMessage::GetRoute(query).into(),
                |row| matches!(row, RouteNetlinkMessage::NewRoute(_)),
                deadline,
                &mut prefixes,
                |row, out| {
                    if let RouteNetlinkMessage::NewRoute(msg) = row
                        && let Some(prefix) = eligible(table, msg)
                    {
                        out.insert(prefix);
                    }
                },
            )
            .await?;
    }
    Ok(VrfPrefixes::Known(prefixes))
}

async fn read(request: &mut FdbRequest, table: u32, warn_on_failure: bool) -> VrfPrefixes {
    snapshot(request, table).await.unwrap_or_else(|error| {
        if warn_on_failure {
            warn!(table, %error, "VRF route snapshot failed; retrying");
        }
        VrfPrefixes::Unknown
    })
}

/// Subscribe before the first dump. Each new dump covers all invalidations
/// up to its start, including a burst coalesced into one wake.
pub(super) async fn spawn(
    table: u32,
    mut source: FdbRequest,
    events: impl Into<RouteWake>,
    state: Arc<watch::Sender<VrfPrefixes>>,
) -> VrfRouteObserver {
    const MIN_INTERVAL: Duration = Duration::from_secs(1);
    let RouteWake {
        receiver: mut events,
        running,
    } = events.into();
    let initial = read(&mut source, table, true).await;
    state.send_replace(initial);
    let rx = state.subscribe();
    tokio::spawn(async move {
        let mut listening = !events.is_closed();
        loop {
            // Kernel losses need not produce an
            // overrun notification. Reconcile even on a quiet table.
            let known = matches!(*state.borrow(), VrfPrefixes::Known(_));
            let now = Instant::now();
            let earliest = now + MIN_INTERVAL;
            let deadline = if known && listening {
                now + Duration::from_secs(60)
            } else {
                earliest
            };
            tokio::select! {
                () = state.closed() => return,
                () = tokio::time::sleep_until(deadline) => {},
                event = events.changed(), if listening => listening = event.is_ok(),
            }
            tokio::time::sleep_until(earliest).await;
            events.mark_unchanged();
            running.store(true, Ordering::SeqCst);
            let next = tokio::select! {
                () = state.closed() => return,
                result = read(&mut source, table, known) => result,
            };
            state.send_if_modified(|current| {
                if *current == next {
                    return false;
                }
                *current = next;
                true
            });
            running.store(false, Ordering::SeqCst);
        }
    });
    rx
}

#[cfg(test)]
mod tests {
    use super::super::scripted_socket;
    use super::*;
    use netlink_packet_core::{ErrorMessage, NetlinkPayload};
    use netlink_packet_route::route::{RouteAddress, RouteNextHop};
    use rustbgpd_evpn::{Ipv4Prefix, Ipv6Prefix};
    use std::collections::VecDeque;
    use std::net::{Ipv4Addr, Ipv6Addr};
    const TABLE: u32 = 1001;
    fn v4(addr: [u8; 4], len: u8) -> EvpnIpPrefixValue {
        EvpnIpPrefixValue::V4(Ipv4Prefix::new(Ipv4Addr::from(addr), len))
    }

    fn v6(addr: [u16; 8], len: u8) -> EvpnIpPrefixValue {
        let addr = Ipv6Addr::new(
            addr[0], addr[1], addr[2], addr[3], addr[4], addr[5], addr[6], addr[7],
        );
        EvpnIpPrefixValue::V6(Ipv6Prefix::new(addr, len))
    }

    fn row(table: u32, prefix: EvpnIpPrefixValue) -> RouteMessage {
        let mut msg = RouteMessage::default();
        msg.header.kind = RouteType::Unicast;
        msg.header.protocol = RouteProtocol::Static;
        msg.header.table = 252;
        msg.attributes.push(RouteAttribute::Table(table));
        let (family, len, addr) = match prefix {
            EvpnIpPrefixValue::V4(p) => (AddressFamily::Inet, p.len, RouteAddress::Inet(p.addr)),
            EvpnIpPrefixValue::V6(p) => (AddressFamily::Inet6, p.len, RouteAddress::Inet6(p.addr)),
        };
        msg.header.address_family = family;
        msg.header.destination_prefix_length = len;
        msg.attributes.push(RouteAttribute::Destination(addr));
        msg
    }
    fn dump(rows: Vec<RouteMessage>) -> Vec<scripted_socket::Reply> {
        scripted_socket::dump((
            rows.into_iter()
                .map(RouteNetlinkMessage::NewRoute)
                .collect(),
            false,
        ))
    }
    fn refuse() -> Vec<scripted_socket::Reply> {
        let mut error = ErrorMessage::default();
        error.code = std::num::NonZeroI32::new(-libc::EIO);
        vec![(NetlinkPayload::Error(error), 0)]
    }

    fn request_with(replies: Vec<Vec<scripted_socket::Reply>>) -> FdbRequest {
        FdbRequest::from_handle(request_with_handle(replies))
    }
    fn request_with_handle(replies: Vec<Vec<scripted_socket::Reply>>) -> rtnetlink::Handle {
        let mut replies = VecDeque::from(replies);
        scripted_socket::handle(move |_| replies.pop_front().unwrap_or_else(refuse))
    }

    async fn wait_until(
        rx: &mut watch::Receiver<VrfPrefixes>,
        expected: &VrfPrefixes,
    ) -> VrfPrefixes {
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                {
                    let state = rx.borrow_and_update().clone();
                    if &state == expected {
                        return state;
                    }
                }
                rx.changed().await.expect("observer task ended");
            }
        })
        .await
        .expect("expected VRF prefix state did not arrive")
    }

    #[test]
    fn accepts_only_connected_static_and_boot_unicast_rows_of_the_table() {
        let prefix = v4([203, 0, 113, 0], 24);
        for protocol in [
            RouteProtocol::Kernel,
            RouteProtocol::Static,
            RouteProtocol::Boot,
        ] {
            let mut row = row(TABLE, prefix);
            row.header.protocol = protocol;
            assert!(eligible(TABLE, &row).is_some(), "{protocol:?}");
        }
        for prefix in [v4([10, 0, 0, 1], 32), v6([0xfd00, 0, 0, 0, 0, 0, 0, 0], 64)] {
            assert!(eligible(TABLE, &row(TABLE, prefix)).is_some(), "{prefix}");
        }
        assert!(eligible(TABLE + 1, &row(TABLE, prefix)).is_none());
        let mut mismatch = row(TABLE, prefix);
        mismatch.header.address_family = AddressFamily::Inet6;
        assert!(eligible(TABLE, &mismatch).is_none());
        mismatch = row(TABLE, prefix);
        mismatch.header.address_family = AddressFamily::Unspec;
        assert!(eligible(TABLE, &mismatch).is_none());
    }

    #[test]
    fn rejects_daemon_protocols_and_non_unicast_row_types() {
        let prefix = v4([203, 0, 113, 0], 24);
        for protocol in [
            RouteProtocol::Bgp,
            super::super::srv6::SRV6_PROTOCOL,
            RouteProtocol::Zebra,
            RouteProtocol::Bird,
            RouteProtocol::Ospf,
            RouteProtocol::Isis,
            RouteProtocol::Rip,
            RouteProtocol::Babel,
            RouteProtocol::Other(99),
        ] {
            let mut row = row(TABLE, prefix);
            row.header.protocol = protocol;
            assert!(eligible(TABLE, &row).is_none(), "{protocol:?}");
        }
        for route_type in [
            RouteType::Local,
            RouteType::Broadcast,
            RouteType::Multicast,
            RouteType::BlackHole,
            RouteType::Unreachable,
            RouteType::Prohibit,
            RouteType::Throw,
        ] {
            let mut row = row(TABLE, prefix);
            row.header.kind = route_type;
            assert!(eligible(TABLE, &row).is_none(), "{route_type:?}");
        }
    }

    #[test]
    fn rejects_dead_linkdown_and_special_prefixes() {
        let prefix = v4([203, 0, 113, 0], 24);
        for flags in [
            RouteFlags::Dead,
            RouteFlags::Linkdown,
            RouteFlags::Dead | RouteFlags::Linkdown,
        ] {
            let mut row = row(TABLE, prefix);
            row.header.flags = flags;
            assert!(eligible(TABLE, &row).is_none(), "{flags:?}");
        }
        for prefix in [
            v4([0, 0, 0, 0], 0),
            v6([0, 0, 0, 0, 0, 0, 0, 0], 0),
            v4([169, 254, 0, 0], 16),
            v4([224, 0, 0, 0], 4),
            v4([255, 255, 255, 255], 32),
            v6([0xfe80, 0, 0, 0, 0, 0, 0, 0], 64),
            v6([0xff00, 0, 0, 0, 0, 0, 0, 0], 8),
        ] {
            assert!(eligible(TABLE, &row(TABLE, prefix)).is_none(), "{prefix}");
        }
        let mut tos = row(TABLE, prefix);
        tos.header.tos = 0x10;
        assert!(eligible(TABLE, &tos).is_none());
        let mut source = row(TABLE, prefix);
        source.header.source_prefix_length = 64;
        assert!(eligible(TABLE, &source).is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn snapshot_filters_both_families_and_keeps_empty_known() {
        let mut local = row(TABLE, v4([10, 0, 0, 1], 32));
        local.header.kind = RouteType::Local;
        let mut dead = row(TABLE, v4([10, 0, 0, 2], 32));
        dead.header.flags = RouteFlags::Dead;
        let v4_rows = vec![
            row(TABLE, v4([10, 0, 0, 0], 24)),
            local,
            dead,
            row(TABLE, v4([0, 0, 0, 0], 0)),
            row(TABLE + 1, v4([10, 9, 0, 0], 24)),
        ];
        let v6_rows = vec![
            row(TABLE, v6([0xfd10, 0, 0, 0, 0, 0, 0, 0], 64)),
            row(TABLE, v6([0xfe80, 0, 0, 0, 0, 0, 0, 0], 64)),
        ];
        let request = request_with(vec![dump(v4_rows), dump(v6_rows)]);
        let (events, rx) = watch::channel(());
        let observer = spawn(TABLE, request, rx, initial_state()).await;
        let mut expected = BTreeSet::new();
        expected.insert(v4([10, 0, 0, 0], 24));
        expected.insert(v6([0xfd10, 0, 0, 0, 0, 0, 0, 0], 64));
        assert_eq!(observer.borrow().clone(), VrfPrefixes::Known(expected));
        drop(events);

        let request = request_with(vec![dump(Vec::new()), dump(Vec::new())]);
        let (_events, rx) = watch::channel(());
        let observer = spawn(TABLE, request, rx, initial_state()).await;
        assert_eq!(
            observer.borrow().clone(),
            VrfPrefixes::Known(BTreeSet::new())
        );
    }

    #[tokio::test(start_paused = true)]
    async fn failed_dump_is_unknown_never_empty() {
        let good_v4 = dump(vec![row(TABLE, v4([10, 0, 0, 0], 24))]);
        let request = request_with(vec![good_v4, refuse()]);
        let (_events, rx) = watch::channel(());
        let observer = spawn(TABLE, request, rx, initial_state()).await;
        assert_eq!(observer.borrow().clone(), VrfPrefixes::Unknown);

        let request = request_with(vec![refuse()]);
        let (_events, rx) = watch::channel(());
        let observer = spawn(TABLE, request, rx, initial_state()).await;
        assert_eq!(observer.borrow().clone(), VrfPrefixes::Unknown);
    }

    #[tokio::test(start_paused = true)]
    async fn lost_event_resnapshots_and_failed_resnapshot_reports_unknown() {
        let first = vec![row(TABLE, v4([10, 0, 0, 0], 24))];
        let second = vec![row(TABLE, v4([10, 1, 0, 0], 24))];
        let request = request_with(vec![
            dump(first),
            dump(Vec::new()),
            refuse(),
            dump(second),
            dump(Vec::new()),
        ]);
        let (events, rx) = watch::channel(());
        let observer = spawn(TABLE, request, rx, initial_state()).await;
        let mut updates = observer.clone();
        let mut expected = BTreeSet::new();
        expected.insert(v4([10, 0, 0, 0], 24));
        assert_eq!(observer.borrow().clone(), VrfPrefixes::Known(expected));

        events.send(()).unwrap();
        assert_eq!(
            wait_until(&mut updates, &VrfPrefixes::Unknown).await,
            VrfPrefixes::Unknown
        );
        events.send(()).unwrap();
        let mut expected = BTreeSet::new();
        expected.insert(v4([10, 1, 0, 0], 24));
        assert_eq!(
            wait_until(&mut updates, &VrfPrefixes::Known(expected.clone())).await,
            VrfPrefixes::Known(expected)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn coalesced_invalidations_resnapshot() {
        let first = dump(vec![row(TABLE, v4([10, 0, 0, 0], 24))]);
        let second = dump(vec![row(TABLE, v4([10, 1, 0, 0], 24))]);
        let request = request_with(vec![first, dump(Vec::new()), second, dump(Vec::new())]);
        let (events, rx) = watch::channel(());
        let observer = spawn(TABLE, request, rx, initial_state()).await;
        let mut updates = observer.clone();
        let mut expected = BTreeSet::new();
        expected.insert(v4([10, 0, 0, 0], 24));
        assert_eq!(observer.borrow().clone(), VrfPrefixes::Known(expected));

        // Two invalidations before the reader polls require one snapshot.
        events.send(()).unwrap();
        events.send(()).unwrap();
        let mut expected = BTreeSet::new();
        expected.insert(v4([10, 1, 0, 0], 24));
        assert_eq!(
            wait_until(&mut updates, &VrfPrefixes::Known(expected.clone())).await,
            VrfPrefixes::Known(expected)
        );
    }

    #[test]
    fn multipath_needs_a_live_next_hop() {
        let prefix = v4([192, 0, 2, 0], 24);
        let mut msg = row(TABLE, prefix);
        let mut a = RouteNextHop::default();
        a.flags = RouteNextHopFlags::Dead;
        let mut b = RouteNextHop::default();
        b.flags = RouteNextHopFlags::Linkdown;
        msg.attributes.push(RouteAttribute::MultiPath(vec![a, b]));
        assert_eq!(eligible(TABLE, &msg), None);
        let Some(RouteAttribute::MultiPath(paths)) = msg.attributes.last_mut() else {
            unreachable!()
        };
        paths[1].flags = RouteNextHopFlags::empty();
        assert_eq!(eligible(TABLE, &msg), Some(prefix));
    }

    #[tokio::test(start_paused = true)]
    async fn retry_without_an_event_after_interrupted_ipv6_dump() {
        let prefix = v4([192, 0, 2, 0], 24);
        let first = dump(vec![row(TABLE, prefix)]);
        let interrupted = scripted_socket::dump((vec![], true));
        let request = FdbRequest::from_handles([
            request_with_handle(vec![first, interrupted]),
            request_with_handle(vec![dump(vec![row(TABLE, prefix)]), dump(vec![])]),
        ]);
        let (_events, rx) = watch::channel(());
        let mut state = spawn(TABLE, request, rx, initial_state()).await;
        assert_eq!(*state.borrow(), VrfPrefixes::Unknown);
        tokio::time::timeout(Duration::from_secs(3), state.changed())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            *state.borrow(),
            VrfPrefixes::Known(BTreeSet::from([prefix]))
        );
    }
    #[tokio::test(start_paused = true)]
    async fn polling_only_observer_takes_initial_snapshot_and_rereads() {
        let prefix = v4([192, 0, 2, 0], 24);
        let request = request_with(vec![
            dump(vec![]),
            dump(vec![]),
            dump(vec![]),
            dump(vec![]),
            dump(vec![row(TABLE, prefix)]),
            dump(vec![]),
        ]);
        let mut state = spawn(TABLE, request, polling_events(), initial_state()).await;
        assert_eq!(*state.borrow(), VrfPrefixes::Known(BTreeSet::new()));
        let expected = VrfPrefixes::Known(BTreeSet::from([prefix]));
        assert_eq!(wait_until(&mut state, &expected).await, expected);
    }

    #[tokio::test(start_paused = true)]
    async fn listener_loss_wakes_sleeping_observer_and_polls() {
        let prefix = v4([192, 0, 2, 0], 24);
        let request = request_with(vec![
            dump(vec![]),
            dump(vec![]),
            dump(vec![row(TABLE, prefix)]),
            dump(vec![]),
            dump(vec![]),
            dump(vec![]),
        ]);
        let (events, rx) = watch::channel(());
        let mut state = spawn(TABLE, request, rx, initial_state()).await;
        assert_eq!(*state.borrow(), VrfPrefixes::Known(BTreeSet::new()));
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(1)).await;
        drop(events);
        let expected = VrfPrefixes::Known(BTreeSet::from([prefix]));
        assert_eq!(wait_until(&mut state, &expected).await, expected);
    }

    #[tokio::test(start_paused = true)]
    async fn listener_exit_falls_back_to_periodic_snapshots() {
        let prefix = v4([192, 0, 2, 0], 24);
        let request = request_with(vec![
            dump(vec![]),
            dump(vec![]),
            dump(vec![]),
            dump(vec![]),
            dump(vec![row(TABLE, prefix)]),
            dump(vec![]),
        ]);
        let (events, rx) = watch::channel(());
        let mut state = spawn(TABLE, request, rx, initial_state()).await;
        drop(events);
        tokio::time::timeout(Duration::from_secs(3), state.changed())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            *state.borrow(),
            VrfPrefixes::Known(BTreeSet::from([prefix]))
        );
    }
    #[tokio::test(start_paused = true)]
    async fn unrelated_imports_skip_dumps_but_bgp_replacement_wakes_after_static_burst() {
        use super::super::{notify, notify_loop};
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        use tokio::sync::{Mutex, Notify, mpsc};
        let dumps = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&dumps);
        let prefix = v4([192, 0, 2, 0], 24);
        let handle = scripted_socket::handle(move |request| {
            let NetlinkPayload::InnerMessage(RouteNetlinkMessage::GetRoute(query)) =
                &request.payload
            else {
                panic!("not a route dump")
            };
            assert_eq!(query.attributes, [RouteAttribute::Table(TABLE)]);
            let n = counted.fetch_add(1, Ordering::SeqCst);
            if n == 2 {
                dump(vec![row(TABLE, prefix)])
            } else {
                dump(vec![])
            }
        });
        let events = Arc::new(RouteEvents::default());
        let published = initial_state();
        let rx = events.subscribe(TABLE, &published);
        let mut state = spawn(TABLE, FdbRequest::from_handle(handle), rx, published).await;
        assert_eq!(dumps.load(Ordering::SeqCst), 2);
        let (tx, messages) = futures::channel::mpsc::unbounded();
        for protocol in [RouteProtocol::Bgp, super::super::srv6::SRV6_PROTOCOL] {
            for index in 1..=1000u32 {
                let mut msg = row(TABLE, v4((0x0a00_0000 + index).to_be_bytes(), 32));
                msg.header.protocol = protocol;
                for event in [
                    RouteNetlinkMessage::NewRoute(msg.clone()),
                    RouteNetlinkMessage::DelRoute(msg),
                ] {
                    tx.unbounded_send((event.into(), netlink_sys::SocketAddr::new(0, 0)))
                        .unwrap();
                }
            }
        }
        for _ in 0..1000 {
            events.notify_route(&row(TABLE + 1, prefix));
        }
        drop(tx);
        let (local, _local_rx) = mpsc::channel(1);
        let (kernel, _kernel_rx) = mpsc::channel(1);
        notify_loop(
            messages,
            Arc::new(Mutex::new(Arc::new(notify::tests::cache_for(100, 11, 22)))),
            local,
            kernel,
            Arc::new(|_| {}),
            Arc::new(Notify::new()),
            Arc::default(),
            events.clone(),
        )
        .await;
        tokio::time::advance(Duration::from_secs(2)).await;
        tokio::task::yield_now().await;
        assert_eq!(
            dumps.load(Ordering::SeqCst),
            2,
            "1,000 unrelated adds and deletes per protocol (BGP and SRv6) must cause no new dump"
        );
        assert_eq!(*state.borrow(), VrfPrefixes::Known(BTreeSet::new()));
        for _ in 0..100 {
            events.notify_route(&row(TABLE, prefix));
        }
        wait_until(&mut state, &VrfPrefixes::Known(BTreeSet::from([prefix]))).await;
        let mut replacement = row(TABLE, prefix);
        replacement.header.protocol = RouteProtocol::Bgp;
        events.notify_route(&replacement);
        tokio::time::advance(Duration::from_millis(999)).await;
        tokio::task::yield_now().await;
        assert_eq!(dumps.load(Ordering::SeqCst), 4);
        tokio::time::timeout(
            Duration::from_secs(2),
            wait_until(&mut state, &VrfPrefixes::Known(BTreeSet::new())),
        )
        .await
        .expect("BGP replacement wakes without a delete or the periodic timer");
        assert_eq!(dumps.load(Ordering::SeqCst), 6);
    }

    #[tokio::test(start_paused = true)]
    async fn replacement_during_held_snapshot_forces_one_more_read() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let prefix = v4([192, 0, 2, 0], 24);
        let mut replacement = row(TABLE, prefix);
        replacement.header.protocol = RouteProtocol::Bgp;
        let dumps = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&dumps);
        let handle = scripted_socket::slow(Duration::from_secs(10), move |_| {
            let n = counted.fetch_add(1, Ordering::SeqCst);
            if n == 2 {
                dump(vec![row(TABLE, prefix)])
            } else {
                dump(vec![])
            }
        });
        let events = Arc::new(RouteEvents::default());
        let published = initial_state();
        let wake = events.subscribe(TABLE, &published);
        let mut state = spawn(TABLE, FdbRequest::from_handle(handle), wake, published).await;
        assert_eq!(*state.borrow(), VrfPrefixes::Known(BTreeSet::new()));
        assert_eq!(dumps.load(Ordering::SeqCst), 2);

        events.notify_route(&row(TABLE, prefix));
        for _ in 0..3 {
            if dumps.load(Ordering::SeqCst) >= 3 {
                break;
            }
            tokio::time::advance(Duration::from_secs(1)).await;
            for _ in 0..20 {
                tokio::task::yield_now().await;
            }
        }
        assert_eq!(
            dumps.load(Ordering::SeqCst),
            3,
            "second snapshot v4 dump must be held in flight"
        );

        events.notify_route(&replacement);
        tokio::time::advance(Duration::from_secs(10)).await;
        for _ in 0..50 {
            if dumps.load(Ordering::SeqCst) >= 4 {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(dumps.load(Ordering::SeqCst), 4);
        tokio::time::advance(Duration::from_secs(10)).await;
        let intermediate = VrfPrefixes::Known(BTreeSet::from([prefix]));
        assert_eq!(wait_until(&mut state, &intermediate).await, intermediate);
        assert_eq!(dumps.load(Ordering::SeqCst), 4);

        for _ in 0..3 {
            if dumps.load(Ordering::SeqCst) >= 5 {
                break;
            }
            tokio::time::advance(Duration::from_secs(1)).await;
            for _ in 0..20 {
                tokio::task::yield_now().await;
            }
        }
        assert_eq!(
            dumps.load(Ordering::SeqCst),
            5,
            "replacement during the held snapshot must force another read"
        );
        tokio::time::advance(Duration::from_secs(10)).await;
        for _ in 0..50 {
            if dumps.load(Ordering::SeqCst) >= 6 {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(dumps.load(Ordering::SeqCst), 6);
        tokio::time::advance(Duration::from_secs(10)).await;
        let empty = VrfPrefixes::Known(BTreeSet::new());
        assert_eq!(wait_until(&mut state, &empty).await, empty);
    }
}
