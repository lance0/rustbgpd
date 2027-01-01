//! Linux netlink dataplane implementation — Gate 7b.
//!
//! Implements the [`crate::Dataplane`] trait against the `rtnetlink`
//! and `netlink-packet-route` crates (versions pinned in
//! `crates/evpn-linux/Cargo.toml`). Three private submodules:
//!
//! - `fdb` — bridge FDB dump + program/withdraw via `RTM_NEWNEIGH` /
//!   `RTM_DELNEIGH` with `NTF_EXT_LEARNED` and `NUD_NOARP` /
//!   `NUD_PERMANENT` so the entry is non-expiring.
//! - `links` — bridge + VXLAN inventory via `LinkHandle::get`. Used
//!   by `probe` to resolve bridge names to ifindex, validate VXLAN
//!   port attachment, and validate ADR-0089 VLAN-aware bridge bindings.
//! - `probe` — per-instance readiness checks. Returns
//!   [`crate::InstanceProbe::Ready`] only when the operator-built
//!   topology matches the [`rustbgpd_evpn::EvpnInstance`] expectations.
//!
//! The trait's `next_event` still returns `pending()` for reconcile-
//! trigger events; the reconcile actor falls back to its 60 s periodic
//! dump cadence, so kernel drift is repaired structurally rather than
//! through edge-triggered notifications. `RTNLGRP_NEIGH` is active for
//! local-MAC observations through the dedicated
//! [`crate::Dataplane::take_local_mac_rx`] channel. `RTNLGRP_LINK`
//! carrier eventing lives in the standalone [`link_carrier`] monitor
//! (ADR-0085 Decision 4) on its own dedicated connection; wiring the
//! wider inventory or reconcile triggers to link events remains
//! follow-up work.
//!
//! ## Failure semantics
//!
//! - `connect()` failures (no netlink socket, missing permissions)
//!   surface as `DataplaneError::Io`. The daemon's spawn site catches
//!   this and logs at `warn!` without crashing — the EVPN dataplane
//!   becomes a no-op rather than wedging the whole daemon.
//! - `apply()` failures bubble up per-op so the actor's backoff
//!   schedule retries individual ops.
//! - `probe()` returns [`ProbeError`] when the kernel
//!   topology could not be observed (link dump, or the optional VLAN
//!   extension dump a bound VLAN-aware instance needs). The actor skips
//!   the pass and keeps the last accepted verdicts; a topology the
//!   kernel reported but that does not match the instance stays
//!   `NotReady`.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::Arc;

use futures::StreamExt;
use netlink_packet_core::NetlinkPayload;
use netlink_packet_route::RouteNetlinkMessage;
use netlink_sys::AsyncSocket;
use rtnetlink::Handle;
use rustbgpd_evpn::ip_vrf::{IpVrfRouteDump, IpVrfStatus, IpVrfTable, probe as probe_ip_vrf};
use rustbgpd_evpn::{EvpnInstanceId, EvpnInstanceTable, IpVrfId, LocalMacObservation, MacAddress};
use tokio::sync::{Mutex, Notify, mpsc, watch};
use tokio::time::Instant;
use tracing::warn;

use crate::dataplane::{Dataplane, DataplaneOp, KernelEvent, RoutePresence};
use crate::error::{DataplaneError, ProbeError};
use crate::local_hosts::LocalHostReader;
use crate::local_hosts::LocalMacEvent;
use crate::snapshot::{InstanceProbes, KernelSnapshot};

mod ac_gate;
pub mod admin_link;
pub mod bond_lacp;
mod bum_filter;
mod fdb;
mod fdb_nhg;
#[cfg(feature = "fuzz-support")]
#[doc(hidden)]
pub mod fuzz_support;
mod ip_vrf;
mod l3;
mod l3_adoption;
#[cfg(test)]
pub(crate) mod l3_wire_tests;
pub mod link_carrier;
mod links;
mod local_hosts;
mod managed_netdev;
pub mod netlink_request;
pub mod nexthop_raw;
mod notify;
mod probe;
mod request;
mod routes;
#[cfg(test)]
mod scripted_socket;
pub mod srv6;
mod vlan_tunnel;
pub mod vrf_routes;

pub use links::{extract_altnames, read_addresses, read_every_link, read_links};
#[cfg(test)]
pub(crate) use managed_netdev::settle_svd_tunnel_add;
#[cfg(debug_assertions)]
pub use request::FdbRequestCounts;
#[cfg(test)]
pub(crate) use request::LOOKUP_TIMEOUT;
#[cfg(test)]
pub(crate) use vlan_tunnel::run_port_vlan_dump;

type ObservationDropHook = Arc<dyn Fn(&'static str) + Send + Sync + 'static>;

/// Linux-only dataplane impl backed by `rtnetlink`.
///
/// The struct holds the `rtnetlink::Handle` and a mutex-guarded link
/// inventory cache. The cache is refreshed on every `dump_snapshot` so
/// `probe()` and the FDB dump pass see consistent state.
pub struct LinuxDataplane {
    // Keep the multicast driver alive after the initial link dump.
    _observer: Handle,
    fdb_request: request::FdbRequest,
    /// Fan-out of route and link notifications from the existing listener
    /// to VRF route observers. With no receiver, the listener skips event
    /// construction. Kept weak on purpose: when the listener exits its last
    /// strong reference drops, closing existing observers and making later
    /// subscriptions fall back to polling.
    route_events: Option<std::sync::Weak<vrf_routes::RouteEvents>>,
    /// Per address family: whether `ENETUNREACH` proves that a VRF has no
    /// route. Read from the policy rules at most once for each route read.
    unreachable_means_gone: [Option<bool>; 2],
    /// Last full link inventory from a successful dump. `probe` reads
    /// this to resolve bridge names to ifindex without hammering
    /// netlink. Wrapped in `Mutex` because the trait methods take
    /// `&mut self` so we already serialize, but `probe` and
    /// `dump_snapshot` both write here from the same actor task — the lock
    /// makes future concurrency easy if the actor ever splits.
    ///
    /// The inventory is published as an `Arc` so readers (the notify
    /// task on every neighbour event, the apply path on every FDB op)
    /// take a reference-counted snapshot instead of deep-cloning every
    /// map; see [`link_cache_snapshot`].
    link_cache: SharedLinkCache,
    /// Upward `LocalMacEvent` channel receiver, taken once via
    /// [`Dataplane::take_local_mac_rx`] and handed to the daemon's
    /// originator. `Some` while the dataplane owns it; `None` after
    /// the daemon takes ownership. The matching sender is held by the
    /// background notify task spawned in [`Self::connect`].
    local_mac_rx: Option<mpsc::Receiver<LocalMacEvent>>,
    /// Handle of the local-host reader task, taken once via
    /// [`Self::take_local_host_reader`].
    local_host_reader: Option<LocalHostReader>,
    /// Raised when the originator must compare its local hosts with the
    /// kernel; the originator waits on it through `local_host_reader`.
    resync_needed: Arc<Notify>,
    /// Upward `KernelEvent` channel for the reconcile actor's
    /// [`Dataplane::next_event`]. The notify task pushes
    /// [`KernelEvent::KernelStateChanged`] here when:
    ///
    /// - an `RTNLGRP_IPV4_ROUTE` / `RTNLGRP_IPV6_ROUTE` message
    ///   survives [`notify::classify_route`] (operator `ip addr del`
    ///   or any custom-table route change),
    /// - an `RTNLGRP_NEIGH` `AF_BRIDGE` delete survives
    ///   [`notify::classify_fdb_drift`] (a programmed remote-MAC row
    ///   flushed off a managed VXLAN port), or
    /// - an `RTNLGRP_LINK` message survives
    ///   [`notify::classify_link_event`] (bridge-port flag/state
    ///   drift on the BUM-filter / AC-gate surface, VXLAN or managed
    ///   bridge topology change, AC-port enslavement),
    ///
    /// so all three drift classes reach the actor within
    /// milliseconds instead of waiting for the periodic dump cycle.
    kernel_event_rx: mpsc::Receiver<KernelEvent>,
    /// Dedicated `NETLINK_ROUTE` socket for ADR-0059 FDB nexthop
    /// group programming. Separate from the multicast and request
    /// sockets. Slice 2 (`nexthop_raw::NexthopSocket`) supplies the
    /// underlying primitive; slice 3b uses it via `NexthopOps`.
    nexthop_socket: nexthop_raw::NexthopSocket,
    /// `true` when the last [`Dataplane::probe`] saw a bound VLAN-aware
    /// instance whose readiness depends on the optional `AF_BRIDGE`
    /// VLAN/tunnel extension inventory. [`Dataplane::dump_snapshot`]
    /// carries no instance table, so it uses this hint to fail closed
    /// instead of planning from a snapshot whose VLAN attribution is
    /// empty for reasons other than the kernel's topology.
    vlan_inventory_required: bool,
}

/// Use the live route-event feed while its listener exists; otherwise hand out
/// a closed receiver so the observer runs polling-only.
fn vrf_route_events(
    route_events: Option<&std::sync::Weak<vrf_routes::RouteEvents>>,
    table: u32,
    state: &Arc<watch::Sender<vrf_routes::VrfPrefixes>>,
) -> vrf_routes::RouteWake {
    route_events
        .and_then(std::sync::Weak::upgrade)
        .map_or_else(vrf_routes::polling_events, |events| {
            events.subscribe(table, state)
        })
}

impl LinuxDataplane {
    /// Debug-build instrumentation: FDB request counts at the netlink
    /// boundary (host dumps, exact key lookups, port VLAN scans).
    #[cfg(debug_assertions)]
    #[doc(hidden)]
    #[must_use]
    pub fn fdb_request_counts(&self) -> request::FdbRequestCounts {
        self.fdb_request.counts()
    }

    /// Handle that compares the originator's local hosts with the kernel,
    /// taken **once** like the receiver of [`Dataplane::take_local_mac_rx`].
    /// That channel carries changes only; the comparison recovers hosts the
    /// kernel learned before the subscription and observations that were
    /// lost.
    pub fn take_local_host_reader(&mut self) -> Option<LocalHostReader> {
        self.local_host_reader.take()
    }

    /// Observe one VRF routing table through this dataplane's existing route
    /// and link listener. The initial snapshot is part of the returned
    /// handle's state: a failed dump reports [`vrf_routes::VrfPrefixes::Unknown`].
    ///
    /// # Errors
    /// [`DataplaneError::Io`] when the request socket cannot be opened,
    /// [`DataplaneError::InvalidArgument`] for the wildcard table zero.
    ///
    /// When the multicast listener is unavailable, or exits later, the returned
    /// observer is polling-only: it still takes the initial snapshot and
    /// re-reads the table periodically.
    pub async fn observe_vrf_routes(
        &self,
        table: u32,
    ) -> Result<vrf_routes::VrfRouteObserver, DataplaneError> {
        if table == 0 {
            return Err(DataplaneError::InvalidArgument(
                "VRF route observation requires a nonzero table".into(),
            ));
        }
        let source = request::FdbRequest::for_vrf()?;
        let state = vrf_routes::initial_state();
        let events = vrf_route_events(self.route_events.as_ref(), table, &state);
        Ok(vrf_routes::spawn(table, source, events, state).await)
    }

    /// Open a netlink socket and spawn the rtnetlink connection task.
    /// Returns `Err` if the kernel rejects the socket (no
    /// `CAP_NET_ADMIN`, `AF_NETLINK` unavailable, etc.). The daemon's
    /// spawn path catches this and logs `warn!` rather than crashing
    /// the daemon.
    ///
    /// # Errors
    /// Returns [`DataplaneError::Io`] if `rtnetlink::new_connection`
    /// fails.
    pub async fn connect() -> Result<Self, DataplaneError> {
        Self::connect_with_observation_drop_hook(|_| {}).await
    }

    /// Open a netlink socket and install a hook called whenever a
    /// classified local-MAC observation cannot be forwarded to the
    /// daemon originator, and with `netlink_overrun` when the kernel
    /// dropped messages of any subscribed group.
    ///
    /// The hook keeps `rustbgpd-evpn-linux` independent of the
    /// daemon's telemetry crate while still allowing the binary to
    /// attach Prometheus accounting at the boundary.
    ///
    /// # Errors
    /// Returns [`DataplaneError::Io`] if `rtnetlink::new_connection`
    /// fails.
    pub async fn connect_with_observation_drop_hook<F>(
        on_observation_drop: F,
    ) -> Result<Self, DataplaneError>
    where
        F: Fn(&'static str) + Send + Sync + 'static,
    {
        let fdb_request = request::FdbRequest::connect()?;
        let (mut connection, handle, messages) =
            rtnetlink::new_connection().map_err(DataplaneError::Io)?;

        // Subscribe to RTNLGRP_NEIGH + RTNLGRP_IPV4_ROUTE +
        // RTNLGRP_IPV6_ROUTE + RTNLGRP_LINK on the same socket that
        // carries our solicited dump/program traffic. `add_membership` is a
        // synchronous setsockopt call, so it must happen before we
        // hand the connection to the runtime via `tokio::spawn`.
        // Failure on any subscription is logged but non-fatal — the
        // dataplane still works for downward programming, just with
        // the corresponding upward feed silent.
        //
        // - `RTNLGRP_NEIGH` (id 3) feeds the slice 6a/6b local-MAC
        //   observation pipeline.
        // - `RTNLGRP_IPV4_ROUTE` (7) + `RTNLGRP_IPV6_ROUTE` (11)
        //   feed the slice 6a kernel-event channel so `ip addr del`
        //   / `ip route add ... table N` in an IP-VRF's custom
        //   table refreshes the IP-VRF route observation within
        //   ~50 ms instead of waiting for the actor's 60 s
        //   periodic dump. The downstream Type 5 withdraw (slice
        //   6b origination) and any L3 FIB cleanup (slice 6c
        //   install) ride off the same reconcile pass. (5 and 7
        //   would be `RTNLGRP_IPV4_IFADDR` / `RTNLGRP_IPV4_ROUTE` —
        //   the off-by-one is exactly what `notify::tests::
        //   route_rtnlgrp_constants_match_kernel_enum_values`
        //   guards against.)
        // - `RTNLGRP_LINK` (1) feeds the same kernel-event channel
        //   for link drift on the EVPN surface: bridge-port flag /
        //   state writes (the BUM-filter and AC-gate enforcement
        //   targets), VXLAN/bridge topology bring-up and teardown,
        //   and AC-port enslavement — repaired within the coalesce
        //   window instead of the 60 s periodic dump.
        //   `notify::classify_link_event` keeps container-runtime
        //   veth churn out of the wake path.
        let mut route_feed = true;
        for (group, name) in [
            (notify::RTNLGRP_NEIGH, "RTNLGRP_NEIGH"),
            (notify::RTNLGRP_IPV4_ROUTE, "RTNLGRP_IPV4_ROUTE"),
            (notify::RTNLGRP_IPV6_ROUTE, "RTNLGRP_IPV6_ROUTE"),
            (link_carrier::RTNLGRP_LINK, "RTNLGRP_LINK"),
        ] {
            if let Err(e) = connection.socket_mut().socket_mut().add_membership(group) {
                if group != notify::RTNLGRP_NEIGH {
                    route_feed = false;
                }
                warn!(
                    error = %e,
                    group_name = name,
                    "rtnetlink multicast subscription failed; corresponding upward feed will be silent"
                );
            }
        }

        // Spawn the netlink connection driver. rtnetlink's design has
        // the connection task read/write the netlink socket while the
        // Handle issues commands; both must run for any request to
        // make progress.
        // `read_links` waits for the end of a dump.
        connection.set_forward_done(true);
        tokio::spawn(connection);

        let link_cache: SharedLinkCache =
            Arc::new(Mutex::new(Arc::new(links::LinkCache::default())));

        // Prime the link cache with one synchronous dump_links pass
        // BEFORE spawning the notify loop. The notify classifier
        // resolves a bridge-port ifindex to a VNI via
        // `LinkCache::bridge_port_to_vni`; if the cache is empty when
        // an early RTM_NEWNEIGH arrives (which it is, by default —
        // the supervisor's polling cycle is what would normally
        // populate it), the event drops silently. A startup-time
        // dump closes the race.
        //
        // **Bounded with a 2 s timeout**: this runs on the daemon's
        // startup critical path before gRPC, listener, peers, etc.,
        // so a stuck rtnetlink dump must not wedge the whole boot.
        // The prime is best-effort — the supervisor's periodic dump
        // will repopulate the cache within 5 s of the timeout, so
        // the worst case is a brief window where early local-MAC
        // events miss-and-drop.
        match tokio::time::timeout(
            std::time::Duration::from_secs(2),
            links::dump_links(&handle),
        )
        .await
        {
            Ok(Ok(cache)) => {
                *link_cache.lock().await = Arc::new(cache);
                tracing::debug!("primed link cache for RTNLGRP_NEIGH classifier");
            }
            Ok(Err(e)) => {
                warn!(
                    error = %e,
                    "initial link cache prime failed; early local-MAC events may drop until supervisor's first dump"
                );
            }
            Err(_) => {
                warn!(
                    "initial link cache prime timed out after 2s; continuing startup — \
                     supervisor's periodic dump will populate the cache shortly"
                );
            }
        }

        // 1024-slot upward channel — matches the bound the daemon
        // originator advertises in its module docs. The reconcile pass
        // does not feed this channel, so an overflow raises
        // `resync_needed` and the originator compares its local hosts
        // with the kernel.
        let (local_mac_tx, local_mac_rx) = mpsc::channel(1024);
        // One slot for the kernel-event wake feed. Every wake asks for
        // the same full pass, so one that is waiting covers all that come
        // before it is taken, and a burst cannot queue up passes.
        let (kernel_event_tx, kernel_event_rx) = mpsc::channel(1);
        let route_events_for_notify = Arc::new(vrf_routes::RouteEvents::default());
        let route_events = route_feed.then(|| Arc::downgrade(&route_events_for_notify));
        let cache_for_notify = Arc::clone(&link_cache);
        let on_observation_drop: ObservationDropHook = Arc::new(on_observation_drop);
        let resync_needed = Arc::new(Notify::new());
        let host_places = local_hosts::SharedHostPlaces::default();
        tokio::spawn(notify_loop(
            messages,
            cache_for_notify,
            local_mac_tx,
            kernel_event_tx,
            on_observation_drop,
            Arc::clone(&resync_needed),
            Arc::clone(&host_places),
            route_events_for_notify,
        ));
        let (local_host_reader, queries) = LocalHostReader::channel(Arc::clone(&resync_needed));
        tokio::spawn(local_hosts::serve(
            request::FdbRequest::connect()?,
            Arc::clone(&link_cache),
            queries,
            Arc::clone(&resync_needed),
            host_places,
        ));

        // ADR-0059 slice 3b: open the dedicated NETLINK_ROUTE socket
        // for FDB nexthop group programming. Distinct from the primary
        // `handle` so nexthop request/reply traffic doesn't compete
        // with FDB / link / route messages on a single socket. Startup
        // adoption (dumping rustbgpd-tagged nexthops and reserving
        // their IDs in the allocator) is deferred to the reconcile
        // actor's first pass — the actor calls `dump_owned_nexthops()`
        // through `NexthopOps` before any `compute_diff` Pass 1b
        // emission, so allocator collisions are prevented without
        // baking adoption into the synchronous constructor.
        let nexthop_socket = nexthop_raw::NexthopSocket::connect().map_err(|e| match e {
            nexthop_raw::NexthopError::Io(io_err) => DataplaneError::Io(io_err),
            other => DataplaneError::Other(format!("nexthop socket connect: {other}")),
        })?;

        Ok(Self {
            _observer: handle,
            fdb_request,
            route_events,
            unreachable_means_gone: [None; 2],
            link_cache,
            local_mac_rx: Some(local_mac_rx),
            local_host_reader: Some(local_host_reader),
            resync_needed,
            kernel_event_rx,
            nexthop_socket,
            vlan_inventory_required: false,
        })
    }
}

/// The published link inventory: replaced wholesale by each dump,
/// read through cheap `Arc` snapshots.
type SharedLinkCache = Arc<Mutex<Arc<links::LinkCache>>>;

/// Take a snapshot of the published link inventory. The lock is held
/// only to bump the reference count, so a reader never deep-clones the
/// cache's maps and never holds the lock across netlink I/O.
async fn link_cache_snapshot(link_cache: &Mutex<Arc<links::LinkCache>>) -> Arc<links::LinkCache> {
    Arc::clone(&*link_cache.lock().await)
}

/// Publish a new link inventory. A port that now belongs to another VNI
/// may already hold hosts whose events could not be attributed.
fn publish_link_cache(
    published: &mut Arc<links::LinkCache>,
    cache: Arc<links::LinkCache>,
    resync_needed: &Notify,
) {
    let changed = !published.attributes_hosts_like(&cache);
    *published = cache;
    if changed {
        resync_needed.notify_one();
    }
}

/// Drain the unsolicited multicast message stream and forward
/// classified observations to the daemon. Exits when the upstream
/// connection task closes the stream.
#[expect(
    clippy::too_many_arguments,
    reason = "one shared netlink listener fans out to independent consumers"
)]
async fn notify_loop(
    mut messages: futures::channel::mpsc::UnboundedReceiver<(
        netlink_packet_core::NetlinkMessage<RouteNetlinkMessage>,
        netlink_sys::SocketAddr,
    )>,
    link_cache: SharedLinkCache,
    local_mac_tx: mpsc::Sender<LocalMacEvent>,
    kernel_event_tx: mpsc::Sender<KernelEvent>,
    on_observation_drop: ObservationDropHook,
    resync_needed: Arc<Notify>,
    host_places: local_hosts::SharedHostPlaces,
    route_events: Arc<vrf_routes::RouteEvents>,
) {
    // A lost observation leaves the originator's host list wrong until it
    // is compared with the kernel again.
    let on_observation_drop: ObservationDropHook = Arc::new(move |reason| {
        on_observation_drop(reason);
        resync_needed.notify_one();
    });

    while let Some((msg, _src)) = messages.next().await {
        let payload = match msg.payload {
            NetlinkPayload::InnerMessage(payload) => payload,
            // The kernel dropped events because the socket buffer was
            // full (`ENOBUFS`). They can be of any subscribed group, so
            // the reconcile actor re-reads its state too.
            NetlinkPayload::Overrun(_) => {
                on_observation_drop("netlink_overrun");
                let _ = kernel_event_tx.try_send(KernelEvent::KernelStateChanged);
                route_events.invalidate_all();
                continue;
            }
            _ => continue,
        };
        match payload {
            RouteNetlinkMessage::NewNeighbour(neigh) => {
                let cache = link_cache_snapshot(&link_cache).await;
                if let Some(obs) =
                    notify::classify_neigh(notify::NeighEventKind::New, &neigh, &cache)
                {
                    if let LocalMacObservation::Learned { vni, .. }
                    | LocalMacObservation::IpAdded { vni, .. } = obs
                    {
                        local_hosts::remember_place(&host_places, vni, &neigh);
                    }
                    forward_observation_or_record_drop(
                        &local_mac_tx,
                        &cache,
                        obs,
                        &on_observation_drop,
                    );
                }
            }
            RouteNetlinkMessage::DelNeighbour(neigh) => {
                let cache = link_cache_snapshot(&link_cache).await;
                if let Some(obs) =
                    notify::classify_neigh(notify::NeighEventKind::Del, &neigh, &cache)
                {
                    forward_observation_or_record_drop(
                        &local_mac_tx,
                        &cache,
                        obs,
                        &on_observation_drop,
                    );
                }
                // Independent of the observation pipeline: a delete
                // on a managed VXLAN port is kernel-side drift of a
                // programmed remote-MAC row (`bridge fdb del` /
                // flush). Wake the reconcile actor so the re-diff
                // repairs it within the coalesce window instead of
                // the periodic dump. Same `try_send` rationale as
                // the route arms below.
                if notify::classify_fdb_drift(&neigh, &cache) {
                    let _ = kernel_event_tx.try_send(KernelEvent::KernelStateChanged);
                }
            }
            RouteNetlinkMessage::NewRoute(route) => {
                if let Some(w) = route_events.encap.get() {
                    w.route(&route, false);
                }
                route_events.notify_route(&route);
                // `try_send` is right here: the actor's coalesce
                // window collapses bursts into a single pass, so
                // backpressure adds latency, not correctness. A
                // dropped wake is recovered by the next periodic
                // dump anyway.
                if notify::classify_route(&route, notify::RouteEventKind::New) {
                    let _ = kernel_event_tx.try_send(KernelEvent::KernelStateChanged);
                }
            }
            RouteNetlinkMessage::DelRoute(route) => {
                if let Some(w) = route_events.encap.get() {
                    w.route(&route, true);
                }
                route_events.notify_route(&route);
                if notify::classify_route(&route, notify::RouteEventKind::Del) {
                    let _ = kernel_event_tx.try_send(KernelEvent::KernelStateChanged);
                }
            }
            // `RTNLGRP_LINK` drift feed: bridge-port flag / state
            // writes (BUM-filter + AC-gate enforcement surface),
            // VXLAN/bridge topology bring-up and teardown, AC-port
            // enslavement. The classifier keeps unrelated host link
            // churn (container veths, VNI-less bridges) out of the
            // wake path; our own port writes echo here and cost one
            // coalesced no-op pass.
            RouteNetlinkMessage::NewLink(link) | RouteNetlinkMessage::DelLink(link) => {
                route_events.invalidate_all();
                // Classify against a reference-counted snapshot: a deep
                // clone per event would be a per-event allocation on a
                // group that is chatty under host container churn.
                let cache = link_cache_snapshot(&link_cache).await;
                let relevant = notify::classify_link_event(&link, &cache);
                if relevant {
                    let _ = kernel_event_tx.try_send(KernelEvent::KernelStateChanged);
                }
            }
            _ => {}
        }
    }
}

fn forward_observation_or_record_drop(
    local_mac_tx: &mpsc::Sender<LocalMacEvent>,
    cache: &links::LinkCache,
    obs: LocalMacObservation,
    on_observation_drop: &ObservationDropHook,
) {
    let binding = cache.configured_bridges.get(&obs.vni().as_u32()).cloned();
    match local_mac_tx.try_send(LocalMacEvent {
        observation: obs,
        binding,
    }) {
        Ok(()) => {}
        Err(mpsc::error::TrySendError::Full(_)) => {
            on_observation_drop("channel_full");
            warn!("local-MAC observation buffer full; dropped event");
        }
        Err(mpsc::error::TrySendError::Closed(_)) => {
            on_observation_drop("channel_closed");
            warn!("local-MAC observation originator gone; dropped event");
        }
    }
}

/// Use the same fixed-VNI and tunnel bindings as local MAC attribution.
/// A configured VLAN still needs flooding if it has no segment or target.
fn snapshot_vlan_targets(cache: &links::LinkCache, snapshot: &mut KernelSnapshot) {
    for (name, vid) in cache.local_mac_vlan_bindings.keys() {
        let Some(bridge) = cache.bridges.get(name).filter(|b| b.vlan_filtering) else {
            continue;
        };
        let vlans = snapshot.bum_vlans.entry(name.clone()).or_insert_with(|| {
            // A bound port without any VLAN rows is still a port of this
            // bridge. Never widen its segment to the other ports.
            let mut ports = bridge.port_ifindexes.clone();
            ports.sort_unstable();
            ports.dedup();
            let older = |port| cache.older_vlan_rows.contains(&port);
            let stale = older(bridge.ifindex)
                || ports.iter().copied().any(older)
                || bridge.vxlan_ports.iter().any(|p| older(p.ifindex))
                || bridge.svd_vxlan_ports.iter().any(|p| older(p.ifindex));
            crate::snapshot::BumVlans {
                ports,
                stale,
                ..Default::default()
            }
        });
        vlans.configured.insert(*vid);
    }
    for (&(port, vid), &vni) in &cache.vxlan_port_vlan_to_vni {
        if let Some(binding) = cache.configured_bridges.get(&vni)
            && let Some(vlans) = snapshot.bum_vlans.get_mut(&binding.bridge)
        {
            vlans.targets.insert(vni, (vid, port));
        }
    }
}

impl Dataplane for LinuxDataplane {
    async fn probe(&mut self, instances: &EvpnInstanceTable) -> Result<InstanceProbes, ProbeError> {
        // Refresh the link cache before probing so probe() sees the
        // same inventory the next dump_snapshot will see. A failure
        // here is no evidence about any instance: report it as a typed
        // probe error so the actor skips the pass instead of treating
        // every owned row as absent and draining it.
        let mut cache = links::dump_pass_links(&mut self.fdb_request)
            .await
            .map_err(ProbeError::LinkInventory)?;
        cache.bind_local_mac_vlan_attribution(instances);
        // The AF_BRIDGE extension dump is optional for legacy
        // topologies. A bound VLAN-aware/SVD instance cannot be
        // verified without it, so an empty VLAN inventory there is
        // missing evidence, not a VLAN-less bridge.
        self.vlan_inventory_required = probe::check_vlan_evidence(instances, &cache)?;
        let cache = Arc::new(cache);
        publish_link_cache(
            &mut *self.link_cache.lock().await,
            Arc::clone(&cache),
            &self.resync_needed,
        );
        Ok(probe::probe_instances(instances, &cache))
    }

    async fn dump_snapshot(&mut self) -> Result<KernelSnapshot, DataplaneError> {
        let mut cache = links::dump_pass_links(&mut self.fdb_request).await?;
        // A snapshot without the VLAN/tunnel rows cannot attribute
        // VLAN-aware rows, so planning from it would be the same
        // missing-evidence failure the probe refuses. Legacy
        // deployments never set the hint.
        if self.vlan_inventory_required
            && let Some(reason) = &cache.vlan_inventory_error
        {
            return Err(DataplaneError::Other(format!(
                "bridge VLAN/tunnel inventory dump failed while a VLAN-aware instance requires it: {reason}"
            )));
        }
        let cache = {
            let mut guard = self.link_cache.lock().await;
            cache.inherit_local_mac_vlan_attribution_from(&guard);
            // The same rule as in the probe, whose inventory was another read.
            if let Some(reason) = cache.older_row_hiding_a_binding() {
                return Err(DataplaneError::Other(format!(
                    "bridge VLAN inventory is incomplete: {reason}"
                )));
            }
            let cache = Arc::new(cache);
            publish_link_cache(&mut guard, Arc::clone(&cache), &self.resync_needed);
            cache
        };
        let fdb_entries = fdb::dump_fdb(&mut self.fdb_request, &cache).await?;
        let mut snap = KernelSnapshot::new();
        snap.local_fdb = fdb_entries.local;
        snap.vlan_copies = fdb_entries.vlan_copies;
        for ((vni, _vlan, _mac), entry) in fdb_entries.unicast {
            snap.insert_fdb(vni, entry);
        }
        for (vni, dst, owned) in fdb_entries.flood {
            snap.insert_flood_row(vni, dst, owned);
        }
        // Share the exact link identities and master index from this dump.
        // The typed subsets alone omit collisions and unmodelled CE ports.
        snap.link_names = Arc::clone(&cache.all_link_names);
        snap.master_slaves = Arc::clone(&cache.master_slaves_by_name);
        snap.link_dump_incomplete = cache.link_dump_interrupted;
        snapshot_vlan_targets(&cache, &mut snap);
        snap.vxlans = cache
            .vxlan_links
            .iter()
            .map(|(n, l)| (n.clone(), l.clone()))
            .collect();
        snap.vrfs = cache
            .vrfs
            .iter()
            .map(|(n, l)| (n.clone(), l.clone()))
            .collect();
        snap.vlan_uppers = cache
            .vlan_upper_link_infos
            .iter()
            .map(|(n, l)| (n.clone(), l.clone()))
            .collect();
        for (name, link) in &cache.bridges {
            // The legacy binding needs one VXLAN. VLAN-aware bridges
            // resolve each VNI separately.
            let vxlan = if link.vxlan_attach_count == 1 {
                link.vxlan.clone()
            } else {
                None
            };
            snap.links.insert(
                name.clone(),
                crate::snapshot::KernelLinkInfo {
                    ifindex: link.ifindex,
                    up: link.up,
                    bridge_name: name.clone(),
                    vlan_filtering: link.vlan_filtering,
                    altnames: link.altnames.clone(),
                    vxlan,
                    svd_vxlan_ports: link.svd_vxlan_ports.clone(),
                    ce_port_ifindexes: link.ce_port_ifindexes.clone(),
                    vlans: link.vlans.clone(),
                    vlan_tunnels: link.vlan_tunnels.clone(),
                    port_vlan_inventory: link.port_vlan_inventory.clone(),
                },
            );
        }
        snap.bridge_ports.extend(cache.bridge_ports_by_name.clone());
        Ok(snap)
    }

    async fn dump_ip_vrf_routes(
        &mut self,
        ip_vrfs: &IpVrfTable,
    ) -> Result<IpVrfRouteDump, DataplaneError> {
        if ip_vrfs.is_empty() {
            return Ok(IpVrfRouteDump::default());
        }
        self.unreachable_means_gone = [None; 2];
        // One read budget for the link inventory and both route families.
        let deadline = Instant::now() + request::DUMP_TIMEOUT;
        let observations =
            ip_vrf::dump_ip_vrf_observations(&mut self.fdb_request, deadline).await?;
        let resolution = routes::IpVrfRoutingResolution::from_table(
            ip_vrfs,
            &observations.vxlan_name_to_ifindex(),
        );
        routes::dump_routes(&mut self.fdb_request, &resolution, deadline).await
    }

    async fn lookup_ip_vrf_route(
        &mut self,
        vrf_ifindex: u32,
        l3vxlan_ifindex: u32,
        table_id: u32,
        prefix: rustbgpd_evpn::EvpnIpPrefixValue,
    ) -> RoutePresence {
        routes::lookup_route(
            &mut self.fdb_request,
            &mut self.unreachable_means_gone,
            vrf_ifindex,
            l3vxlan_ifindex,
            table_id,
            prefix,
        )
        .await
    }

    async fn dump_l3_adoption_candidates(
        &mut self,
        ip_vrfs: &IpVrfTable,
        prior_tables: &BTreeMap<u32, IpVrfId>,
    ) -> Option<crate::l3_adoption::L3AdoptionDump> {
        // Delegates wholesale — the empty-table short-circuit, the
        // marker classifiers, and the all-or-nothing failure handling
        // (any sub-dump error → `None`, with the failing surface
        // logged) live in `linux::l3_adoption`.
        self.unreachable_means_gone = [None; 2];
        l3_adoption::dump_l3_adoption_candidates(&mut self.fdb_request, ip_vrfs, prior_tables).await
    }

    async fn lookup_remote_fdb(
        &mut self,
        vni: EvpnInstanceId,
        mac: MacAddress,
        vlan: Option<u16>,
    ) -> Result<Option<crate::snapshot::KernelFdbEntry>, DataplaneError> {
        self.confirm_remote_fdb(vni, mac, vlan, false).await
    }

    async fn confirm_remote_fdb(
        &mut self,
        vni: EvpnInstanceId,
        mac: MacAddress,
        vlan: Option<u16>,
        surrendered: bool,
    ) -> Result<Option<crate::snapshot::KernelFdbEntry>, DataplaneError> {
        let cache = link_cache_snapshot(&self.link_cache).await;
        fdb::lookup_remote_fdb(&mut self.fdb_request, &cache, vni, mac, vlan, surrendered).await
    }

    async fn apply_remote_fdb(
        &mut self,
        op: &DataplaneOp,
    ) -> Result<crate::FdbApplyOutcome, DataplaneError> {
        let cache = link_cache_snapshot(&self.link_cache).await;
        fdb::apply_op(&mut self.fdb_request, &cache, op).await
    }

    async fn add_missing_ip_route(&mut self, op: &DataplaneOp) -> Result<bool, DataplaneError> {
        l3::add_missing_ip_route(&mut self.fdb_request, op).await
    }

    async fn lookup_l3_row(
        &mut self,
        vrf_id: IpVrfId,
        row: crate::l3_adoption::L3RowKey,
        live: &mut crate::l3_adoption::L3AdoptionDump,
    ) -> Result<bool, DataplaneError> {
        l3_adoption::lookup_l3_row(
            &mut self.fdb_request,
            &mut self.unreachable_means_gone,
            vrf_id,
            row,
            live,
        )
        .await
    }

    async fn lookup_l3_vxlan_fdb(
        &mut self,
        vrf_id: IpVrfId,
        l3vxlan_ifindex: u32,
        router_mac: MacAddress,
    ) -> Result<crate::dataplane::L3VxlanFdbLookup, DataplaneError> {
        l3_adoption::lookup_l3_vxlan_fdb(&mut self.fdb_request, vrf_id, l3vxlan_ifindex, router_mac)
            .await
    }

    async fn probe_ip_vrfs(
        &mut self,
        ip_vrfs: &IpVrfTable,
    ) -> Result<HashMap<IpVrfId, IpVrfStatus>, DataplaneError> {
        if ip_vrfs.is_empty() {
            return Ok(HashMap::new());
        }
        let observations = ip_vrf::dump_ip_vrf_observations(
            &mut self.fdb_request,
            Instant::now() + request::DUMP_TIMEOUT,
        )
        .await?;
        let mut out: HashMap<IpVrfId, IpVrfStatus> = HashMap::with_capacity(ip_vrfs.len());
        for vrf in ip_vrfs.iter() {
            let snap = observations.snapshot_for(&vrf.vrf_device, &vrf.l3vxlan_device);
            out.insert(vrf.id, probe_ip_vrf(vrf, &snap));
        }
        Ok(out)
    }

    async fn apply_remote_self(
        &mut self,
        vni: EvpnInstanceId,
        mac: MacAddress,
        vlan: Option<u16>,
        expected: Option<crate::dataplane::SelfTarget>,
        desired: Option<crate::dataplane::SelfTarget>,
    ) -> Result<(), DataplaneError> {
        let cache = link_cache_snapshot(&self.link_cache).await;
        fdb::apply_remote_self(
            &mut self.fdb_request,
            &cache,
            vni,
            mac,
            vlan,
            expected,
            desired,
        )
        .await
    }

    async fn apply(&mut self, op: &DataplaneOp) -> Result<(), DataplaneError> {
        if let Some(result) = apply_l3_op(&mut self.fdb_request, op).await {
            return result;
        }
        if let Some(result) = managed_netdev::apply_managed_netdev_op(self, op).await {
            return result;
        }
        match op {
            DataplaneOp::SetBumPortFlags { ifindex, flags } => {
                bum_filter::apply_bum_port_flags(&mut self.fdb_request, *ifindex, *flags).await
            }
            DataplaneOp::SetAcPortState { ifindex, blocked } => {
                ac_gate::apply_ac_port_state(&mut self.fdb_request, *ifindex, *blocked).await
            }
            DataplaneOp::AddPeerSyncFdb { .. } | DataplaneOp::RemovePeerSyncFdb { .. } => {
                let cache = link_cache_snapshot(&self.link_cache).await;
                fdb::apply_peer_sync_op(&mut self.fdb_request, &cache, op).await
            }
            DataplaneOp::AddRemoteFdb { .. }
            | DataplaneOp::UpdateRemoteFdb { .. }
            | DataplaneOp::RemoveRemoteFdb { .. } => self.apply_remote_fdb(op).await.map(|_| ()),
            DataplaneOp::AddFloodFdb { vni, dst } => {
                let cache = link_cache_snapshot(&self.link_cache).await;
                fdb::apply_flood_op(&mut self.fdb_request, &cache, *vni, *dst, true).await
            }
            DataplaneOp::RemoveFloodFdb { vni, dst } => {
                let cache = link_cache_snapshot(&self.link_cache).await;
                fdb::apply_flood_op(&mut self.fdb_request, &cache, *vni, *dst, false).await
            }
            DataplaneOp::AddRemoteIpRoute { .. }
            | DataplaneOp::RemoveRemoteIpRoute { .. }
            | DataplaneOp::AddRemoteIpRouteEcmp { .. }
            | DataplaneOp::RemoveRemoteIpRouteEcmp { .. }
            | DataplaneOp::AddL3Neighbor { .. }
            | DataplaneOp::RemoveL3Neighbor { .. }
            | DataplaneOp::AddL3VxlanFdb { .. }
            | DataplaneOp::RemoveL3VxlanFdb { .. }
            | DataplaneOp::CreateManagedBridge { .. }
            | DataplaneOp::RemoveManagedBridge { .. }
            | DataplaneOp::CreateManagedVxlan { .. }
            | DataplaneOp::RemoveManagedVxlan { .. }
            | DataplaneOp::CreateManagedSvdVxlan { .. }
            | DataplaneOp::RemoveManagedSvdVxlan { .. }
            | DataplaneOp::CreateManagedVrf { .. }
            | DataplaneOp::RemoveManagedVrf { .. }
            | DataplaneOp::CreateManagedL3Vxlan { .. }
            | DataplaneOp::RemoveManagedL3Vxlan { .. }
            | DataplaneOp::CreateManagedVlanUpper { .. }
            | DataplaneOp::RemoveManagedVlanUpper { .. } => {
                unreachable!("plain L3 and managed-netdev ops are handled before this match")
            }
            // ADR-0059 slice 3 FDB-NHG ops never reach `Dataplane::apply` —
            // the reconcile actor's coordinator routes them through
            // `NexthopOps` + `linux::fdb_nhg` directly, because they
            // require allocator + refcount state owned by the actor.
            // If one slips through here, the routing is broken; use
            // `InvalidArgument` so the failure classifier marks it
            // `Permanent` and the actor suppresses the op rather than
            // backoff-retrying a programming bug forever.
            DataplaneOp::InstallFdbNhg { .. }
            | DataplaneOp::UpdateFdbNhgMembers { .. }
            | DataplaneOp::RemoveFdbNhg { .. }
            | DataplaneOp::InstallL3FdbNhg { .. }
            | DataplaneOp::RemoveL3FdbNhg { .. } => Err(DataplaneError::InvalidArgument(
                "FDB-NHG ops must be applied via the reconcile-actor coordinator, \
                 not Dataplane::apply"
                    .into(),
            )),
        }
    }

    async fn reap_remote_fdb(
        &mut self,
        vni: rustbgpd_evpn::EvpnInstanceId,
        vlan: Option<u16>,
        mac: MacAddress,
        dst: Option<IpAddr>,
        current: impl FnOnce() -> bool + Send,
    ) -> Result<crate::dataplane::ReapOutcome, DataplaneError> {
        let cache = link_cache_snapshot(&self.link_cache).await;
        fdb::reap_remote_fdb(&mut self.fdb_request, &cache, vni, vlan, mac, dst, current).await
    }

    fn next_event(&mut self) -> impl Future<Output = Option<KernelEvent>> + Send {
        // Drain the kernel-event channel populated by the notify
        // task: route changes (`RTNLGRP_IPV4_ROUTE` /
        // `RTNLGRP_IPV6_ROUTE` via `classify_route`), programmed-FDB
        // drift (`RTNLGRP_NEIGH` `AF_BRIDGE` deletes on a managed
        // VXLAN port via `classify_fdb_drift`), and link drift on the
        // EVPN surface (`RTNLGRP_LINK` via `classify_link_event`).
        // The reconcile actor awaits this in its `tokio::select!`
        // and re-runs `coalesce_and_reconcile` on every wake — an
        // operator `ip route add` in a custom table, a `bridge fdb
        // del` against a programmed row, or a `bridge link set`
        // flipping a port flag all repair within milliseconds
        // instead of waiting for the 60 s periodic dump.
        //
        // `RTNLGRP_NEIGH` *observation* events (local learns/ages,
        // IP bindings) stay on the dedicated `LocalMacEvent`
        // channel surfaced by `take_local_mac_rx` (ADR-0054 §1's
        // "narrow upward interface" rationale).
        self.kernel_event_rx.recv()
    }

    fn take_local_mac_rx(&mut self) -> Option<mpsc::Receiver<LocalMacEvent>> {
        self.local_mac_rx.take()
    }
}

async fn apply_l3_op(
    handle: &mut request::FdbRequest,
    op: &DataplaneOp,
) -> Option<Result<(), DataplaneError>> {
    match op {
        DataplaneOp::AddRemoteIpRoute {
            prefix,
            table_id,
            l3vxlan_ifindex,
            next_hop,
            ..
        } => Some(
            l3::apply_add_ip_route(handle, *prefix, *table_id, *l3vxlan_ifindex, *next_hop).await,
        ),
        DataplaneOp::RemoveRemoteIpRoute {
            prefix,
            table_id,
            l3vxlan_ifindex,
            next_hop,
            ..
        } => Some(
            l3::apply_remove_ip_route(handle, *prefix, *table_id, *l3vxlan_ifindex, *next_hop)
                .await,
        ),
        DataplaneOp::AddRemoteIpRouteEcmp {
            prefix,
            table_id,
            l3vxlan_ifindex,
            next_hops,
            ..
        } => Some(
            l3::apply_add_ip_route_ecmp(handle, *prefix, *table_id, *l3vxlan_ifindex, next_hops)
                .await,
        ),
        DataplaneOp::RemoveRemoteIpRouteEcmp {
            prefix,
            table_id,
            l3vxlan_ifindex,
            next_hops,
            ..
        } => Some(
            l3::apply_remove_ip_route_ecmp(handle, *prefix, *table_id, *l3vxlan_ifindex, next_hops)
                .await,
        ),
        DataplaneOp::AddL3Neighbor {
            l3vxlan_ifindex,
            next_hop,
            router_mac,
            ..
        } => {
            Some(l3::apply_add_l3_neighbor(handle, *l3vxlan_ifindex, *next_hop, *router_mac).await)
        }
        DataplaneOp::RemoveL3Neighbor {
            l3vxlan_ifindex,
            next_hop,
            ..
        } => Some(l3::apply_remove_l3_neighbor(handle, *l3vxlan_ifindex, *next_hop).await),
        DataplaneOp::AddL3VxlanFdb {
            l3vxlan_ifindex,
            router_mac,
            dst,
            ..
        } => Some(l3::apply_add_l3vxlan_fdb(handle, *l3vxlan_ifindex, *router_mac, *dst).await),
        DataplaneOp::RemoveL3VxlanFdb {
            l3vxlan_ifindex,
            router_mac,
            ..
        } => Some(l3::apply_remove_l3vxlan_fdb(handle, *l3vxlan_ifindex, *router_mac).await),
        _ => None,
    }
}

impl crate::dataplane::NexthopOps for LinuxDataplane {
    async fn add_nexthop_member(
        &mut self,
        id: u32,
        gateway: std::net::IpAddr,
    ) -> Result<(), DataplaneError> {
        self.nexthop_socket
            .add_fdb_member(id, gateway)
            .await
            .map_err(map_nexthop_add_error)
    }

    async fn add_nexthop_group(
        &mut self,
        id: u32,
        member_ids: &[u32],
    ) -> Result<(), DataplaneError> {
        // Build domain-shaped members; allocator already guarantees
        // non-zero IDs upstream so `NexthopGroupMember::new` here
        // can't fail except on programmer error (zero ID slipped
        // through). Surface that as a permanent error so the actor
        // suppresses rather than retrying.
        let mut members = Vec::with_capacity(member_ids.len());
        for mid in member_ids {
            let m = nexthop_raw::NexthopGroupMember::new(*mid).map_err(|e| {
                DataplaneError::InvalidArgument(format!("invalid group member id 0x{mid:08x}: {e}"))
            })?;
            members.push(m);
        }
        self.nexthop_socket
            .add_fdb_group(id, &members)
            .await
            .map_err(map_nexthop_add_error)
    }

    async fn del_nexthop(&mut self, id: u32) -> Result<(), DataplaneError> {
        self.nexthop_socket.del(id).await.map_err(map_nexthop_error)
    }

    async fn install_fdb_nhg_row(
        &mut self,
        vni: rustbgpd_evpn::EvpnInstanceId,
        mac: rustbgpd_evpn::MacAddress,
        vlan: Option<u16>,
        nh_id: u32,
    ) -> Result<(), DataplaneError> {
        let cache = link_cache_snapshot(&self.link_cache).await;
        fdb_nhg::apply_install_fdb_nhg_row(&mut self.fdb_request, &cache, vni, mac, vlan, nh_id)
            .await
    }

    async fn remove_fdb_nhg_row(
        &mut self,
        vni: rustbgpd_evpn::EvpnInstanceId,
        mac: rustbgpd_evpn::MacAddress,
        vlan: Option<u16>,
        nh_id: Option<u32>,
    ) -> Result<crate::FdbApplyOutcome, DataplaneError> {
        let cache = link_cache_snapshot(&self.link_cache).await;
        fdb_nhg::apply_remove_fdb_nhg_row(&mut self.fdb_request, &cache, vni, mac, vlan, nh_id)
            .await
    }

    async fn install_l3_fdb_nhg_row(
        &mut self,
        l3vxlan_ifindex: u32,
        router_mac: rustbgpd_evpn::MacAddress,
        nh_id: u32,
    ) -> Result<(), DataplaneError> {
        l3::apply_add_l3vxlan_fdb_nhg(&mut self.fdb_request, l3vxlan_ifindex, router_mac, nh_id)
            .await
    }

    async fn remove_l3_fdb_nhg_row(
        &mut self,
        l3vxlan_ifindex: u32,
        router_mac: rustbgpd_evpn::MacAddress,
    ) -> Result<(), DataplaneError> {
        l3::apply_remove_l3vxlan_fdb(&mut self.fdb_request, l3vxlan_ifindex, router_mac).await
    }

    async fn dump_owned_nexthops(
        &mut self,
    ) -> Result<Vec<crate::dataplane::KernelNexthop>, DataplaneError> {
        self.nexthop_socket
            .dump_owned()
            .await
            .map_err(map_nexthop_error)
    }

    async fn dump_owned_l3_nexthops(
        &mut self,
    ) -> Result<Vec<crate::dataplane::KernelNexthop>, DataplaneError> {
        self.nexthop_socket
            .dump_owned_l3()
            .await
            .map_err(map_nexthop_error)
    }

    async fn fdb_nexthop_references(
        &mut self,
    ) -> Result<crate::dataplane::FdbNexthopReferences, DataplaneError> {
        self.nexthop_socket
            .fdb_nexthop_references()
            .await
            .map_err(map_nexthop_error)
    }
}

// Only a submitted add can leave an object behind. Keep a local connect/send
// failure distinct from an I/O error reported after submission by a backend.
pub(crate) fn map_nexthop_add_error(error: nexthop_raw::NexthopError) -> DataplaneError {
    match error {
        nexthop_raw::NexthopError::Io(err) => {
            DataplaneError::Other(format!("nexthop not sent: {err}"))
        }
        other => map_nexthop_error(other),
    }
}

/// Map `NexthopError` (slice-2 socket-layer typed failure) into the
/// dataplane-wide `DataplaneError`. `Io` propagates;
/// `Kernel(errno)` routes through [`map_nexthop_kernel_errno`] for
/// per-errno classification (`PermissionDenied` / `KernelTooOld` /
/// `InvalidArgument` / `Other` — see that function for the
/// permanent-vs-transient mapping); validation and encode failures become
/// `InvalidArgument` (permanent — our message shape is wrong); truncation /
/// unexpected message become `Other` (transient — the next dump pass will retry
/// on its own cadence).
fn map_nexthop_error(e: nexthop_raw::NexthopError) -> DataplaneError {
    match e {
        nexthop_raw::NexthopError::Io(io) => DataplaneError::Io(io),
        nexthop_raw::NexthopError::Unconfirmed(s) => DataplaneError::UnconfirmedNexthop(s),
        nexthop_raw::NexthopError::Kernel(errno) => map_nexthop_kernel_errno(errno),
        nexthop_raw::NexthopError::Validation(v) => {
            DataplaneError::InvalidArgument(format!("nexthop validation: {v}"))
        }
        nexthop_raw::NexthopError::Encode(v) => {
            DataplaneError::InvalidArgument(format!("nexthop encode: {v}"))
        }
        other => DataplaneError::Other(format!("nexthop socket: {other}")),
    }
}

/// Classify a positive errno from the nexthop netlink socket. Mirrors
/// the dispatch in `crate::linux::fdb::errno_to_dataplane_error` so
/// transient kernel errors (`EBUSY` / `ENOMEM` / etc.) stay
/// `FailureClass::Transient` instead of getting trapped in the
/// actor's permanent-failure suppression — a blanket
/// `InvalidArgument` would suppress them forever and strand
/// allocator reservations + kernel nexthops.
fn map_nexthop_kernel_errno(errno: i32) -> DataplaneError {
    let detail = format!("nexthop kernel errno {errno}");
    match errno {
        libc::EPERM | libc::EACCES => DataplaneError::PermissionDenied(detail),
        libc::EOPNOTSUPP => DataplaneError::KernelTooOld {
            feature: "NDA_NH_ID / FDB nexthop groups (Linux \u{2265} 5.8)".to_string(),
        },
        libc::EINVAL => DataplaneError::InvalidArgument(detail),
        _ => DataplaneError::Other(detail),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn route_event_receiver_falls_back_to_polling_after_listener_loss() {
        let table = 1001;
        let state = vrf_routes::initial_state();
        let no_feed = vrf_route_events(None, table, &state);
        assert!(
            no_feed.has_changed().is_err(),
            "a dataplane without a route feed must hand out a polling-only receiver"
        );

        let events = Arc::new(vrf_routes::RouteEvents::default());
        let weak = Arc::downgrade(&events);
        let mut live = vrf_route_events(Some(&weak), table, &state);
        assert!(!live.has_changed().unwrap(), "live feed starts quiet");
        events.invalidate_all();
        assert!(live.has_changed().unwrap(), "live feed wakes observers");
        live.borrow_and_update();

        drop(events);
        assert!(
            live.has_changed().is_err(),
            "listener loss closes existing observers"
        );
        assert!(
            vrf_route_events(Some(&weak), table, &state)
                .has_changed()
                .is_err(),
            "a new subscriber after listener loss must poll"
        );
    }

    #[tokio::test]
    #[ignore = "requires iproute2 and permission to create a network namespace"]
    async fn fdb_reconnect_preserves_multicast_feeds() {
        use std::process::Command;
        use std::time::Duration;
        use tokio::time::timeout;

        if std::env::var_os("EVPN_OBSERVER_TEST_INNER").is_none() {
            let status = Command::new("unshare")
                .args(["--net", "--"])
                .arg(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "linux::tests::fdb_reconnect_preserves_multicast_feeds",
                    "--ignored",
                ])
                .env("EVPN_OBSERVER_TEST_INNER", "1")
                .status()
                .unwrap();
            assert!(status.success());
            return;
        }
        assert_ne!(
            std::fs::read_link("/proc/self/ns/net").unwrap(),
            std::fs::read_link("/proc/1/ns/net").unwrap()
        );
        let run = |script| {
            assert!(
                Command::new("sh")
                    .args(["-ec", script])
                    .status()
                    .unwrap()
                    .success()
            );
        };
        run("ip link set lo up
             ip addr add 10.255.0.1/32 dev lo
             ip link add br100 type bridge
             ip link add vx100 type vxlan id 100 local 10.255.0.1 dstport 4789 nolearning
             ip link add ac100 type dummy
             ip link set vx100 master br100
             ip link set ac100 master br100
             ip link set br100 up
             ip link set vx100 up
             ip link set ac100 up");
        let mut dp = LinuxDataplane::connect().await.unwrap();
        let mut observations = dp.take_local_mac_rx().unwrap();
        // Lose an admitted L3 reply. The replacement request socket must
        // work without replacing any of the original multicast feeds.
        dp.fdb_request =
            request::FdbRequest::from_handle(scripted_socket::close_after_send(|_| {}));
        assert!(matches!(
            dp.apply(&l3_wire_tests::route()).await,
            Err(DataplaneError::Unconfirmed(_))
        ));
        assert!(dp.fdb_request.is_retired());
        dp.dump_snapshot()
            .await
            .expect("FDB dump on replacement socket");

        let bound = Duration::from_secs(2);
        assert!(dp.kernel_event_rx.is_empty());
        run("ip route add 192.0.2.0/24 dev lo table 100 proto static");
        assert!(matches!(
            timeout(bound, dp.next_event()).await,
            Ok(Some(KernelEvent::KernelStateChanged))
        ));
        run("ip route del 192.0.2.0/24 dev lo table 100 proto static");
        timeout(bound, dp.next_event())
            .await
            .expect("route delete after retirement")
            .unwrap();
        run("ip link set vx100 mtu 1400");
        assert!(matches!(
            timeout(bound, dp.next_event()).await,
            Ok(Some(KernelEvent::KernelStateChanged))
        ));
        run("bridge fdb add 02:00:00:00:00:09 dev ac100 master static");
        timeout(bound, async {
            loop {
                if matches!(observations.recv().await.expect("original feed closed").observation,
                    LocalMacObservation::Learned { vni, mac, .. }
                    if vni.as_u32() == 100 && mac == rustbgpd_evpn::MacAddress::new([2, 0, 0, 0, 0, 9]))
                {
                    break;
                }
            }
        }).await.expect("local MAC update after reconnect");
    }

    /// Constructing the dataplane via `connect()` must not panic on
    /// hosts where the netlink socket fails (e.g., container without
    /// `CAP_NET_ADMIN`). It either succeeds and returns a usable
    /// dataplane, or it returns an Err that the daemon spawn path
    /// catches.
    #[tokio::test]
    async fn connect_returns_ok_or_err_does_not_panic() {
        match LinuxDataplane::connect().await {
            Ok(_dp) => {
                // Got a netlink socket — connection task spawned.
                // Don't actually issue requests in PR-CI because
                // results depend on host kernel state.
            }
            Err(e) => {
                // Plausible on a netns-restricted runner.
                tracing::info!(error = %e, "connect failed (expected on CI)");
            }
        }
    }

    #[test]
    fn local_mac_observation_try_send_failure_calls_drop_hook() {
        let (tx, rx) = mpsc::channel(1);
        let full_drops = Arc::new(AtomicUsize::new(0));
        let closed_drops = Arc::new(AtomicUsize::new(0));
        let full_drops_hook = Arc::clone(&full_drops);
        let closed_drops_hook = Arc::clone(&closed_drops);
        let hook: ObservationDropHook = Arc::new(move |reason| match reason {
            "channel_full" => {
                full_drops_hook.fetch_add(1, Ordering::Relaxed);
            }
            "channel_closed" => {
                closed_drops_hook.fetch_add(1, Ordering::Relaxed);
            }
            other => panic!("unexpected drop reason {other}"),
        });
        let obs = LocalMacObservation::Aged {
            vni: rustbgpd_evpn::EvpnInstanceId::new(100).unwrap(),
            mac: rustbgpd_evpn::MacAddress::new([0xaa; 6]),
        };

        forward_observation_or_record_drop(&tx, &links::LinkCache::default(), obs.clone(), &hook);
        forward_observation_or_record_drop(&tx, &links::LinkCache::default(), obs.clone(), &hook);
        assert_eq!(full_drops.load(Ordering::Relaxed), 1);
        assert_eq!(closed_drops.load(Ordering::Relaxed), 0);

        drop(rx);
        forward_observation_or_record_drop(&tx, &links::LinkCache::default(), obs, &hook);
        assert_eq!(full_drops.load(Ordering::Relaxed), 1);
        assert_eq!(closed_drops.load(Ordering::Relaxed), 1);
    }

    /// LAN-2909 L-E1: readers share the published inventory instead of
    /// deep-cloning it. Every neighbour event and every FDB op used to
    /// copy each map in the cache under the lock.
    #[tokio::test]
    async fn link_cache_snapshots_share_the_published_inventory() {
        let link_cache = Mutex::new(Arc::new(notify::tests::cache_for(100, 11, 22)));
        let first = link_cache_snapshot(&link_cache).await;
        let second = link_cache_snapshot(&link_cache).await;
        assert!(
            Arc::ptr_eq(&first, &second),
            "snapshot deep-cloned the cache"
        );
        assert!(Arc::ptr_eq(&first, &*link_cache.lock().await));
    }

    /// `notify_loop` forwards `IpAdded` events directly (the originator owns
    /// IP-to-MAC displacement) and emits `IpRemoved { mac: None }` on
    /// `NUD_FAILED` without `NDA_LLADDR`.
    #[tokio::test]
    async fn notify_loop_forwards_rebind_and_failed_without_lladdr() {
        use netlink_packet_core::{NetlinkHeader, NetlinkMessage};
        use netlink_packet_route::AddressFamily;
        use netlink_packet_route::neighbour::{NeighbourFlags, NeighbourState};

        let (msg_tx, msg_rx) = futures::channel::mpsc::unbounded();
        let (obs_tx, mut obs_rx) = mpsc::channel(16);
        let (event_tx, _event_rx) = mpsc::channel(16);
        let link_cache = Arc::new(Mutex::new(Arc::new(notify::tests::cache_for(100, 11, 22))));
        let hook: ObservationDropHook =
            Arc::new(|reason: &'static str| panic!("unexpected observation drop: {reason}"));

        let ip: IpAddr = "192.0.2.10".parse().unwrap();
        let old = [0x02, 0, 0, 0, 0, 0xAA];
        let new = [0x02, 0, 0, 0, 0, 0xBB];
        for (state, mac) in [
            (NeighbourState::Reachable, Some(old)),
            (NeighbourState::Reachable, Some(new)),
            (NeighbourState::Failed, None),
        ] {
            let neigh = notify::tests::ip_neigh_msg(
                AddressFamily::Inet,
                99,
                state,
                NeighbourFlags::empty(),
                mac,
                Some(ip),
            );
            let msg = NetlinkMessage::new(
                NetlinkHeader::default(),
                NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewNeighbour(neigh)),
            );
            msg_tx
                .unbounded_send((msg, netlink_sys::SocketAddr::new(0, 0)))
                .unwrap();
        }
        drop(msg_tx);
        notify_loop(
            msg_rx,
            link_cache,
            obs_tx,
            event_tx,
            hook,
            Arc::default(),
            Arc::default(),
            Arc::default(),
        )
        .await;

        let mut got = Vec::new();
        while let Some(obs) = obs_rx.recv().await {
            got.push(obs.observation);
        }
        let vni = rustbgpd_evpn::EvpnInstanceId::new(100).unwrap();
        let old = MacAddress::new(old);
        let new = MacAddress::new(new);
        assert_eq!(
            got,
            vec![
                LocalMacObservation::IpAdded { vni, mac: old, ip },
                LocalMacObservation::IpAdded { vni, mac: new, ip },
                LocalMacObservation::IpRemoved { vni, mac: None, ip },
            ]
        );
    }

    /// On a VLAN-unaware bridge, Linux can hold a dynamically learned
    /// `(mac, vlan=None)` row alongside a permanent `(mac, vlan=1)` row at
    /// the same time. The permanent VLAN-1 notification must not withdraw
    /// the live learned host, whereas turning the learned `vlan=None` key
    /// itself permanent (e.g. `bridge fdb replace ... master`) must emit
    /// `Aged`. A `self` NIC filter on the same port must neither learn nor
    /// withdraw the bridge-master host.
    #[tokio::test]
    async fn notify_loop_vlan_unaware_permanent_on_other_vlan_keeps_learned_host() {
        use netlink_packet_core::{NetlinkHeader, NetlinkMessage};
        use netlink_packet_route::AddressFamily;
        use netlink_packet_route::neighbour::{NeighbourFlags, NeighbourState};

        let (msg_tx, msg_rx) = futures::channel::mpsc::unbounded();
        let (obs_tx, mut obs_rx) = mpsc::channel(16);
        let (event_tx, _event_rx) = mpsc::channel(16);
        let link_cache = Arc::new(Mutex::new(Arc::new(notify::tests::cache_for(100, 11, 22))));
        let hook: ObservationDropHook =
            Arc::new(|reason: &'static str| panic!("unexpected observation drop: {reason}"));

        let host_mac = [0x02, 0xee, 0x00, 0x00, 0x00, 0x01];
        let send_new = |neigh| {
            let msg = NetlinkMessage::new(
                NetlinkHeader::default(),
                NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewNeighbour(neigh)),
            );
            msg_tx
                .unbounded_send((msg, netlink_sys::SocketAddr::new(0, 0)))
                .unwrap();
        };
        let send_del = |neigh| {
            let msg = NetlinkMessage::new(
                NetlinkHeader::default(),
                NetlinkPayload::InnerMessage(RouteNetlinkMessage::DelNeighbour(neigh)),
            );
            msg_tx
                .unbounded_send((msg, netlink_sys::SocketAddr::new(0, 0)))
                .unwrap();
        };

        // 1. Dynamic learn on vlan=None.
        send_new(notify::tests::neigh_msg(
            AddressFamily::Bridge,
            22,
            NeighbourFlags::empty(),
            Some(host_mac.to_vec()),
        ));

        // 2. Permanent entry on vlan=1 (coexists on vlan_filtering=0): must NOT emit Aged.
        let mut perm_vlan1 = notify::tests::with_vlan(
            notify::tests::neigh_msg(
                AddressFamily::Bridge,
                22,
                NeighbourFlags::empty(),
                Some(host_mac.to_vec()),
            ),
            1,
        );
        perm_vlan1.header.state = NeighbourState::Permanent;
        send_new(perm_vlan1.clone());
        // Deleting that permanent vlan=1 entry also must NOT emit Aged.
        send_del(perm_vlan1);

        // 3. NTF_SELF NIC filter on the same port (New + Del): must NOT emit Aged.
        let mut self_entry = notify::tests::neigh_msg(
            AddressFamily::Bridge,
            22,
            NeighbourFlags::Own,
            Some(host_mac.to_vec()),
        );
        self_entry.header.state = NeighbourState::Other(fdb::NUD_NOARP_PERMANENT);
        send_new(self_entry.clone());
        send_del(self_entry);

        // 4. Replacing the learned vlan=None key with permanent MUST emit Aged.
        let mut perm_no_vlan = notify::tests::neigh_msg(
            AddressFamily::Bridge,
            22,
            NeighbourFlags::empty(),
            Some(host_mac.to_vec()),
        );
        perm_no_vlan.header.state = NeighbourState::Permanent;
        send_new(perm_no_vlan);

        drop(msg_tx);
        notify_loop(
            msg_rx,
            link_cache,
            obs_tx,
            event_tx,
            hook,
            Arc::default(),
            Arc::default(),
            Arc::default(),
        )
        .await;

        let mut got = Vec::new();
        while let Some(obs) = obs_rx.recv().await {
            got.push(obs.observation);
        }
        let vni = rustbgpd_evpn::EvpnInstanceId::new(100).unwrap();
        let mac = MacAddress::new(host_mac);
        assert_eq!(
            got,
            vec![
                LocalMacObservation::Learned {
                    vni,
                    mac,
                    ifindex: 22,
                },
                LocalMacObservation::Aged { vni, mac },
            ]
        );
    }

    /// Repro for stale-tracker bug 1: a `bridge_vlan` reload (10 -> 30) drops
    /// mapping for the old VLAN before its `DELNEIGH` arrives; a subsequent
    /// learn and age on VLAN 30 must still emit `Aged` cleanly.
    #[tokio::test]
    async fn notify_loop_vlan_reload_does_not_block_later_withdrawal() {
        use netlink_packet_route::AddressFamily;
        use netlink_packet_route::neighbour::NeighbourFlags;

        let (msg_tx, msg_rx) = futures::channel::mpsc::unbounded();
        let (obs_tx, mut obs_rx) = mpsc::channel(16);
        let (event_tx, _event_rx) = mpsc::channel(16);

        let make_vlan_cache = |vid: u16| {
            let mut c = notify::tests::cache_for(100, 11, 22);
            c.bridges.get_mut("br100").unwrap().vlan_filtering = true;
            c.bridge_port_to_vni.clear();
            c.bridge_ports_requiring_vlan_attribution.insert(22);
            c.bridge_port_vlan_to_vni.insert((22, vid), 100);
            c.configured_bridges.insert(
                100,
                Arc::new(crate::local_hosts::HostBinding {
                    bridge: "br100".into(),
                    vlan: Some(rustbgpd_evpn::BridgeVlan::new(vid.into()).unwrap()),
                }),
            );
            c
        };

        let link_cache = Arc::new(Mutex::new(Arc::new(make_vlan_cache(10))));
        let hook: ObservationDropHook =
            Arc::new(|reason: &'static str| panic!("unexpected observation drop: {reason}"));
        let loop_task = tokio::spawn(notify_loop(
            msg_rx,
            Arc::clone(&link_cache),
            obs_tx,
            event_tx,
            hook,
            Arc::default(),
            Arc::default(),
            Arc::default(),
        ));

        let host_mac = [0x02, 0xee, 0x00, 0x00, 0x00, 0x10];
        let vni = rustbgpd_evpn::EvpnInstanceId::new(100).unwrap();
        let mac = MacAddress::new(host_mac);
        let send = |payload| {
            let msg = netlink_packet_core::NetlinkMessage::from(payload);
            msg_tx
                .unbounded_send((msg, netlink_sys::SocketAddr::new(0, 0)))
                .unwrap();
        };

        let row = |vid| {
            notify::tests::with_vlan(
                notify::tests::neigh_msg(
                    AddressFamily::Bridge,
                    22,
                    NeighbourFlags::empty(),
                    Some(host_mac.to_vec()),
                ),
                vid,
            )
        };
        // 1. Host learned on VLAN 10.
        send(RouteNetlinkMessage::NewNeighbour(row(10)));
        let event = obs_rx.recv().await.unwrap();
        assert_eq!(event.binding.unwrap().vlan.unwrap().as_u16(), 10);
        assert_eq!(
            event.observation,
            LocalMacObservation::Learned {
                vni,
                mac,
                ifindex: 22,
            }
        );

        // 2. SIGHUP reloads bridge_vlan 10 -> 30, then VLAN 10 row disappears.
        *link_cache.lock().await = Arc::new(make_vlan_cache(30));
        send(RouteNetlinkMessage::DelNeighbour(row(10)));

        // 3. Host learned on VLAN 30, then ages on VLAN 30.
        send(RouteNetlinkMessage::NewNeighbour(row(30)));
        send(RouteNetlinkMessage::DelNeighbour(row(30)));

        drop(msg_tx);
        loop_task.await.unwrap();

        let mut tail = Vec::new();
        while let Some(obs) = obs_rx.recv().await {
            assert_eq!(obs.binding.unwrap().vlan.unwrap().as_u16(), 30);
            tail.push(obs.observation);
        }
        assert_eq!(
            tail,
            vec![
                LocalMacObservation::Learned {
                    vni,
                    mac,
                    ifindex: 22,
                },
                LocalMacObservation::Aged { vni, mac },
            ],
            "aging on VLAN 30 after bridge_vlan reload must emit Aged"
        );
    }

    /// Repro for stale-tracker bug 2: on a VLAN-unaware bridge, `fdb add ...
    /// master static` notifies both no-VLAN and VLAN 1; if VLAN 1 is later
    /// removed from the port and `fdb del ... master` deletes only the no-VLAN
    /// row, the withdrawal must still emit `Aged`.
    #[tokio::test]
    async fn notify_loop_orphan_vlan1_static_does_not_block_later_withdrawal() {
        use netlink_packet_core::{NetlinkHeader, NetlinkMessage};
        use netlink_packet_route::AddressFamily;
        use netlink_packet_route::neighbour::{NeighbourFlags, NeighbourState};

        let (msg_tx, msg_rx) = futures::channel::mpsc::unbounded();
        let (obs_tx, mut obs_rx) = mpsc::channel(16);
        let (event_tx, _event_rx) = mpsc::channel(16);
        let link_cache = Arc::new(Mutex::new(Arc::new(notify::tests::cache_for(100, 11, 22))));
        let hook: ObservationDropHook =
            Arc::new(|reason: &'static str| panic!("unexpected observation drop: {reason}"));

        let host_mac = [0x02, 0xee, 0x00, 0x00, 0x00, 0x11];
        let mut static_no_vlan = notify::tests::neigh_msg(
            AddressFamily::Bridge,
            22,
            NeighbourFlags::empty(),
            Some(host_mac.to_vec()),
        );
        static_no_vlan.header.state = NeighbourState::Noarp;
        let static_vlan1 = notify::tests::with_vlan(static_no_vlan.clone(), 1);

        let send = |payload| {
            let msg = NetlinkMessage::new(
                NetlinkHeader::default(),
                NetlinkPayload::InnerMessage(payload),
            );
            msg_tx
                .unbounded_send((msg, netlink_sys::SocketAddr::new(0, 0)))
                .unwrap();
        };

        // 1. `bridge fdb add H dev veth0 master static` emits both keys.
        send(RouteNetlinkMessage::NewNeighbour(static_no_vlan.clone()));
        send(RouteNetlinkMessage::NewNeighbour(static_vlan1));
        // 2. Port drops VLAN 1, then `bridge fdb del H dev veth0 master`
        //    deletes only the no-VLAN key (kernel leaves VLAN 1 orphaned).
        send(RouteNetlinkMessage::DelNeighbour(static_no_vlan));

        drop(msg_tx);
        notify_loop(
            msg_rx,
            link_cache,
            obs_tx,
            event_tx,
            hook,
            Arc::default(),
            Arc::default(),
            Arc::default(),
        )
        .await;

        let mut got = Vec::new();
        while let Some(obs) = obs_rx.recv().await {
            got.push(obs.observation);
        }
        let vni = rustbgpd_evpn::EvpnInstanceId::new(100).unwrap();
        let mac = MacAddress::new(host_mac);
        assert!(
            got.last() == Some(&LocalMacObservation::Aged { vni, mac }),
            "deleting the no-VLAN static row must emit Aged even with an orphaned VLAN-1 copy; got={got:?}"
        );
    }

    /// Kernel `ENOBUFS` on the multicast notification socket arrives as
    /// `NetlinkPayload::Overrun`. `notify_loop` must count it through the
    /// observation-drop hook, ask the originator to compare its local hosts,
    /// and wake the reconcile actor for the other lost event groups.
    #[tokio::test]
    async fn notify_loop_records_netlink_overrun_and_wakes_reconcile() {
        use futures::FutureExt;
        use netlink_packet_core::{NetlinkHeader, NetlinkMessage};
        use std::sync::Mutex as StdMutex;

        let (msg_tx, msg_rx) = futures::channel::mpsc::unbounded();
        let (obs_tx, _obs_rx) = mpsc::channel(16);
        let (event_tx, mut event_rx) = mpsc::channel(16);
        let link_cache = Arc::new(Mutex::new(Arc::new(notify::tests::cache_for(100, 11, 22))));
        let resync_needed = Arc::new(Notify::new());
        let drops = Arc::new(StdMutex::new(Vec::<&'static str>::new()));
        let drops_for_hook = Arc::clone(&drops);
        let hook: ObservationDropHook = Arc::new(move |reason: &'static str| {
            drops_for_hook.lock().unwrap().push(reason);
        });

        let overrun = NetlinkMessage::new(
            NetlinkHeader::default(),
            NetlinkPayload::Overrun(Vec::new()),
        );
        msg_tx
            .unbounded_send((overrun, netlink_sys::SocketAddr::new(0, 0)))
            .unwrap();
        drop(msg_tx);

        notify_loop(
            msg_rx,
            link_cache,
            obs_tx,
            event_tx,
            hook,
            Arc::clone(&resync_needed),
            Arc::default(),
            Arc::default(),
        )
        .await;

        assert!(
            resync_needed.notified().now_or_never().is_some(),
            "NetlinkPayload::Overrun must ask for a local-host comparison"
        );
        let recorded = drops.lock().unwrap().clone();
        assert_eq!(
            recorded,
            vec!["netlink_overrun"],
            "NetlinkPayload::Overrun must be reported through the observation-drop hook"
        );
        assert!(
            matches!(event_rx.try_recv(), Ok(KernelEvent::KernelStateChanged)),
            "NetlinkPayload::Overrun must wake the reconcile actor"
        );
    }

    /// An observation the originator never received leaves its host list
    /// wrong, so the drop must ask for a comparison.
    #[tokio::test]
    async fn notify_loop_asks_for_a_comparison_after_a_full_channel() {
        use futures::FutureExt;
        use netlink_packet_core::{NetlinkHeader, NetlinkMessage};
        use netlink_packet_route::AddressFamily;
        use netlink_packet_route::neighbour::NeighbourFlags;

        for (hosts, expected) in [(1u8, false), (2, true)] {
            let (msg_tx, msg_rx) = futures::channel::mpsc::unbounded();
            let (obs_tx, _obs_rx) = mpsc::channel(1);
            let (event_tx, _event_rx) = mpsc::channel(1);
            let link_cache = Arc::new(Mutex::new(Arc::new(notify::tests::cache_for(100, 11, 22))));
            let resync_needed = Arc::new(Notify::new());
            for host in 0..hosts {
                let learned = notify::tests::neigh_msg(
                    AddressFamily::Bridge,
                    22,
                    NeighbourFlags::empty(),
                    Some(vec![2, 0, 0, 0, 0, host]),
                );
                msg_tx
                    .unbounded_send((
                        NetlinkMessage::new(
                            NetlinkHeader::default(),
                            NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewNeighbour(
                                learned,
                            )),
                        ),
                        netlink_sys::SocketAddr::new(0, 0),
                    ))
                    .unwrap();
            }
            drop(msg_tx);
            notify_loop(
                msg_rx,
                link_cache,
                obs_tx,
                event_tx,
                Arc::new(|_| {}),
                Arc::clone(&resync_needed),
                Arc::default(),
                Arc::default(),
            )
            .await;
            assert_eq!(resync_needed.notified().now_or_never().is_some(), expected);
        }
    }

    #[test]
    fn link_inventory_asks_for_a_comparison_only_when_port_attribution_changes() {
        use futures::FutureExt;

        let before = Arc::new(notify::tests::cache_for(100, 11, 22));
        let mut published = Arc::clone(&before);
        let resync_needed = Notify::new();
        publish_link_cache(&mut published, before, &resync_needed);
        assert!(resync_needed.notified().now_or_never().is_none());

        let mut changed = notify::tests::cache_for(100, 11, 22);
        changed.bridge_port_to_vni.insert(23, 100);
        publish_link_cache(&mut published, Arc::new(changed.clone()), &resync_needed);
        assert!(resync_needed.notified().now_or_never().is_some());
        assert_eq!(published.bridge_port_to_vni.get(&23), Some(&100));

        changed.bridge_port_vlan_to_vni.insert((24, 10), 100);
        publish_link_cache(&mut published, Arc::new(changed), &resync_needed);
        assert!(resync_needed.notified().now_or_never().is_some());
    }

    #[test]
    fn nexthop_encode_error_classifies_permanent() {
        let err = map_nexthop_error(nexthop_raw::NexthopError::Encode(
            nexthop_raw::encode::NexthopEncodeError::AttributeLengthOverflow { len: 65_536 },
        ));

        assert_eq!(err.class(), crate::error::FailureClass::Permanent);
        assert!(
            matches!(err, DataplaneError::InvalidArgument(message) if message.contains("nexthop encode"))
        );
    }
}

#[cfg(test)]
mod port_write_deadline_tests {
    use std::sync::{Arc, Mutex as StdMutex};
    use std::time::Duration;

    use netlink_packet_core::{ErrorMessage, NetlinkPayload, Nla};
    use netlink_packet_route::RouteNetlinkMessage;
    use netlink_packet_route::link::{
        InfoBridgePort, InfoData, InfoKind, InfoPortData, InfoPortKind, InfoVxlan, LinkAttribute,
        LinkFlags, LinkInfo, LinkMessage, LinkProtoInfoBridge, State,
    };
    use rustbgpd_evpn::ip_vrf::IpVrfId;
    use rustbgpd_evpn::{
        AcGateState, BumEnforcementTable, DataplaneIntent, DfRole, EthernetSegmentIdentifier,
        EvpnInstanceId, EvpnInstanceTable, EvpnIpPrefixValue, MacAddress,
    };

    use super::{ac_gate, bum_filter, links, probe, request, scripted_socket};
    use crate::ac_gate::{BR_STATE_DISABLED, BR_STATE_FORWARDING};
    use crate::bum_filter::{BumPortFlags, ObservedBumPortFlags};
    use crate::dataplane::{
        Dataplane, DataplaneOp, FdbApplyOutcome, FdbNexthopReferences, KernelEvent, KernelNexthop,
        L3VxlanFdbLookup, NexthopOps, ReapOutcome, RoutePresence, SelfTarget,
    };
    use crate::error::{DataplaneError, ProbeError};
    use crate::in_memory::InMemoryDataplane;
    use crate::l3_adoption::{L3AdoptionDump, L3RowKey};
    use crate::reconcile::{ReconcileActor, ReconcileActorConfig};
    use crate::snapshot::{InstanceProbes, KernelFdbEntry, KernelLinkInfo, KernelSnapshot};

    const BRIDGE_IFINDEX: u32 = 5;
    const VXLAN_IFINDEX: u32 = 6;
    const PORT_IFINDEX: u32 = 10;
    const BRIDGE_NAME: &str = "br100";
    const VXLAN_NAME: &str = "vxlan100";
    const PORT_NAME: &str = "eth2";

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum WriteReplyMode {
        Ack,
        NoReply { apply_in_kernel: bool },
        CloseConnection { apply_in_kernel: bool },
    }

    struct MockPortKernel {
        flood_flags: ObservedBumPortFlags,
        port_state: Option<u8>,
        next_write_mode: WriteReplyMode,
        bum_writes: Vec<(u32, BumPortFlags)>,
        ac_writes: Vec<(u32, bool)>,
        link_dumps: usize,
        link_dump_interrupted: bool,
    }

    impl MockPortKernel {
        fn new() -> Self {
            Self {
                flood_flags: ObservedBumPortFlags::from_flags(BumPortFlags::allow_all()),
                port_state: Some(BR_STATE_FORWARDING),
                next_write_mode: WriteReplyMode::Ack,
                bum_writes: Vec::new(),
                ac_writes: Vec::new(),
                link_dumps: 0,
                link_dump_interrupted: false,
            }
        }

        fn link_rows(&self) -> Vec<RouteNetlinkMessage> {
            let mut br = LinkMessage::default();
            br.header.index = BRIDGE_IFINDEX;
            br.header.flags = LinkFlags::Up;
            br.attributes = vec![
                LinkAttribute::IfName(BRIDGE_NAME.to_string()),
                LinkAttribute::LinkInfo(vec![LinkInfo::Kind(InfoKind::Bridge)]),
            ];

            let mut vxlan = LinkMessage::default();
            vxlan.header.index = VXLAN_IFINDEX;
            vxlan.header.flags = LinkFlags::Up;
            vxlan.attributes = vec![
                LinkAttribute::IfName(VXLAN_NAME.to_string()),
                LinkAttribute::Controller(BRIDGE_IFINDEX),
                LinkAttribute::LinkInfo(vec![
                    LinkInfo::Kind(InfoKind::Vxlan),
                    LinkInfo::Data(InfoData::Vxlan(vec![
                        InfoVxlan::Id(100),
                        InfoVxlan::Local("10.0.0.1".parse().unwrap()),
                        InfoVxlan::Learning(false),
                    ])),
                ]),
            ];

            let mut brport_attrs = Vec::new();
            if let Some(u) = self.flood_flags.unicast_flood {
                brport_attrs.push(InfoBridgePort::UnicastFlood(u));
            }
            if let Some(m) = self.flood_flags.multicast_flood {
                brport_attrs.push(InfoBridgePort::MulticastFlood(m));
            }
            if let Some(b) = self.flood_flags.broadcast_flood {
                brport_attrs.push(InfoBridgePort::BroadcastFlood(b));
            }
            if let Some(state) = self.port_state {
                brport_attrs.push(InfoBridgePort::State(state.into()));
            }
            let mut ce = LinkMessage::default();
            ce.header.index = PORT_IFINDEX;
            ce.header.flags = LinkFlags::Up;
            ce.attributes = vec![
                LinkAttribute::IfName(PORT_NAME.to_string()),
                LinkAttribute::Controller(BRIDGE_IFINDEX),
                LinkAttribute::OperState(State::Up),
                LinkAttribute::LinkInfo(vec![
                    LinkInfo::PortKind(InfoPortKind::Bridge),
                    LinkInfo::PortData(InfoPortData::BridgePort(brport_attrs)),
                ]),
            ];

            vec![
                RouteNetlinkMessage::NewLink(br),
                RouteNetlinkMessage::NewLink(vxlan),
                RouteNetlinkMessage::NewLink(ce),
            ]
        }

        fn record_and_maybe_apply(&mut self, msg: &scripted_socket::Message, apply: bool) {
            let NetlinkPayload::InnerMessage(inner) = &msg.payload else {
                panic!("unexpected payload: {msg:?}");
            };
            match inner {
                RouteNetlinkMessage::SetLink(link) if matches!(link.attributes.as_slice(), [LinkAttribute::ProtoInfoBridge(attrs)] if attrs.len() == 3) =>
                {
                    let [LinkAttribute::ProtoInfoBridge(attrs)] = link.attributes.as_slice() else {
                        unreachable!()
                    };
                    let read = |attr: InfoBridgePort| {
                        let nla = attrs
                            .iter()
                            .find(|nla| nla.kind() == attr.kind())
                            .expect("missing flood flag");
                        let mut value = [0];
                        nla.emit_value(&mut value);
                        value[0] != 0
                    };
                    let flags = BumPortFlags {
                        unicast_flood: read(InfoBridgePort::UnicastFlood(false)),
                        multicast_flood: read(InfoBridgePort::MulticastFlood(false)),
                        broadcast_flood: read(InfoBridgePort::BroadcastFlood(false)),
                    };
                    let observed = ObservedBumPortFlags::from_flags(flags);
                    self.bum_writes.push((link.header.index, flags));
                    if apply && link.header.index == PORT_IFINDEX {
                        self.flood_flags = observed;
                    }
                }
                RouteNetlinkMessage::SetLink(link) => {
                    let state = link
                        .attributes
                        .iter()
                        .find_map(|attr| match attr {
                            LinkAttribute::ProtoInfoBridge(attrs) => {
                                attrs.iter().find_map(|a| match a {
                                    LinkProtoInfoBridge::Other(nla) if nla.kind() == 1 => {
                                        let mut buf = vec![0u8; nla.value_len()];
                                        nla.emit_value(&mut buf);
                                        buf.first().copied()
                                    }
                                    _ => None,
                                })
                            }
                            _ => None,
                        })
                        .expect("bridge-port state attr");
                    let blocked = state == BR_STATE_DISABLED;
                    self.ac_writes.push((link.header.index, blocked));
                    if apply && link.header.index == PORT_IFINDEX {
                        self.port_state = Some(state);
                    }
                }
                other => panic!("unexpected write message: {other:?}"),
            }
        }
    }

    struct ScriptedPortDataplane {
        kernel: Arc<StdMutex<MockPortKernel>>,
        fdb_request: request::FdbRequest,
        fallback: InMemoryDataplane,
    }

    impl ScriptedPortDataplane {
        fn new(kernel: Arc<StdMutex<MockPortKernel>>) -> Self {
            let fdb_request = Self::open_request(&kernel);
            Self {
                kernel,
                fdb_request,
                fallback: InMemoryDataplane::new(),
            }
        }

        fn open_request(kernel: &Arc<StdMutex<MockPortKernel>>) -> request::FdbRequest {
            let mode = kernel.lock().unwrap().next_write_mode;
            let k = Arc::clone(kernel);
            let handle = match mode {
                WriteReplyMode::CloseConnection { apply_in_kernel } => {
                    scripted_socket::close_after_send(move |req| {
                        k.lock()
                            .unwrap()
                            .record_and_maybe_apply(req, apply_in_kernel);
                    })
                }
                WriteReplyMode::Ack | WriteReplyMode::NoReply { .. } => {
                    scripted_socket::handle(move |req| match &req.payload {
                        NetlinkPayload::InnerMessage(RouteNetlinkMessage::GetLink(_)) => {
                            let mut guard = k.lock().unwrap();
                            guard.link_dumps += 1;
                            let rows = guard.link_rows();
                            let interrupted = guard.link_dump_interrupted;
                            scripted_socket::dump((rows, interrupted))
                        }
                        NetlinkPayload::InnerMessage(
                            RouteNetlinkMessage::NewLink(_) | RouteNetlinkMessage::SetLink(_),
                        ) => {
                            let mut guard = k.lock().unwrap();
                            match guard.next_write_mode {
                                WriteReplyMode::Ack => {
                                    guard.record_and_maybe_apply(req, true);
                                    vec![(NetlinkPayload::Error(ErrorMessage::default()), 0)]
                                }
                                WriteReplyMode::NoReply { apply_in_kernel } => {
                                    guard.record_and_maybe_apply(req, apply_in_kernel);
                                    Vec::new()
                                }
                                WriteReplyMode::CloseConnection { .. } => {
                                    unreachable!("close mode uses close_after_send")
                                }
                            }
                        }
                        other => panic!("unexpected netlink request: {other:?}"),
                    })
                }
            };
            request::FdbRequest::from_handle(handle)
        }

        fn refresh_handle_for_mode(&mut self) {
            self.fdb_request = Self::open_request(&self.kernel);
        }
    }

    impl Dataplane for ScriptedPortDataplane {
        async fn probe(
            &mut self,
            instances: &EvpnInstanceTable,
        ) -> Result<InstanceProbes, ProbeError> {
            // Dumps always use the normal request handle (non-closing).
            let saved = self.kernel.lock().unwrap().next_write_mode;
            if matches!(saved, WriteReplyMode::CloseConnection { .. }) {
                self.kernel.lock().unwrap().next_write_mode = WriteReplyMode::Ack;
                self.refresh_handle_for_mode();
            }
            let cache = links::dump_pass_links(&mut self.fdb_request)
                .await
                .map_err(ProbeError::LinkInventory)?;
            self.kernel.lock().unwrap().next_write_mode = saved;
            Ok(probe::probe_instances(instances, &cache))
        }

        async fn dump_snapshot(&mut self) -> Result<KernelSnapshot, DataplaneError> {
            let saved = self.kernel.lock().unwrap().next_write_mode;
            if matches!(saved, WriteReplyMode::CloseConnection { .. }) {
                self.kernel.lock().unwrap().next_write_mode = WriteReplyMode::Ack;
                self.refresh_handle_for_mode();
            }
            let cache = links::dump_pass_links(&mut self.fdb_request).await?;
            self.kernel.lock().unwrap().next_write_mode = saved;

            let mut snap = KernelSnapshot::new();
            snap.link_names = Arc::clone(&cache.all_link_names);
            snap.master_slaves = Arc::clone(&cache.master_slaves_by_name);
            snap.link_dump_incomplete = cache.link_dump_interrupted;
            for (name, link) in &cache.bridges {
                let vxlan = if link.vxlan_attach_count == 1 {
                    link.vxlan.clone()
                } else {
                    None
                };
                snap.links.insert(
                    name.clone(),
                    KernelLinkInfo {
                        ifindex: link.ifindex,
                        up: link.up,
                        bridge_name: name.clone(),
                        vlan_filtering: link.vlan_filtering,
                        altnames: link.altnames.clone(),
                        vxlan,
                        svd_vxlan_ports: link.svd_vxlan_ports.clone(),
                        ce_port_ifindexes: link.ce_port_ifindexes.clone(),
                        vlans: link.vlans.clone(),
                        vlan_tunnels: link.vlan_tunnels.clone(),
                        port_vlan_inventory: link.port_vlan_inventory.clone(),
                    },
                );
            }
            snap.bridge_ports.extend(cache.bridge_ports_by_name.clone());
            Ok(snap)
        }

        async fn apply(&mut self, op: &DataplaneOp) -> Result<(), DataplaneError> {
            if matches!(
                self.kernel.lock().unwrap().next_write_mode,
                WriteReplyMode::CloseConnection { .. }
            ) {
                self.refresh_handle_for_mode();
            }
            let result = match *op {
                DataplaneOp::SetBumPortFlags { ifindex, flags } => {
                    bum_filter::apply_bum_port_flags(&mut self.fdb_request, ifindex, flags).await
                }
                DataplaneOp::SetAcPortState { ifindex, blocked } => {
                    ac_gate::apply_ac_port_state(&mut self.fdb_request, ifindex, blocked).await
                }
                ref other => panic!("unexpected dataplane op: {other:?}"),
            };
            if matches!(result, Err(DataplaneError::Unconfirmed(_))) {
                assert!(
                    self.fdb_request.is_retired(),
                    "Unconfirmed write must retire the FdbRequest socket"
                );
                self.kernel.lock().unwrap().next_write_mode = WriteReplyMode::Ack;
                self.refresh_handle_for_mode();
            }
            result
        }

        async fn lookup_ip_vrf_route(
            &mut self,
            vrf_ifindex: u32,
            l3vxlan_ifindex: u32,
            table_id: u32,
            prefix: EvpnIpPrefixValue,
        ) -> RoutePresence {
            self.fallback
                .lookup_ip_vrf_route(vrf_ifindex, l3vxlan_ifindex, table_id, prefix)
                .await
        }

        async fn reap_remote_fdb(
            &mut self,
            vni: EvpnInstanceId,
            vlan: Option<u16>,
            mac: MacAddress,
            dst: Option<std::net::IpAddr>,
            current: impl FnOnce() -> bool + Send,
        ) -> Result<ReapOutcome, DataplaneError> {
            self.fallback
                .reap_remote_fdb(vni, vlan, mac, dst, current)
                .await
        }

        async fn apply_remote_self(
            &mut self,
            vni: EvpnInstanceId,
            mac: MacAddress,
            vlan: Option<u16>,
            expected: Option<SelfTarget>,
            desired: Option<SelfTarget>,
        ) -> Result<(), DataplaneError> {
            self.fallback
                .apply_remote_self(vni, mac, vlan, expected, desired)
                .await
        }

        async fn next_event(&mut self) -> Option<KernelEvent> {
            self.fallback.next_event().await
        }

        async fn lookup_remote_fdb(
            &mut self,
            vni: EvpnInstanceId,
            mac: MacAddress,
            vlan: Option<u16>,
        ) -> Result<Option<KernelFdbEntry>, DataplaneError> {
            self.fallback.lookup_remote_fdb(vni, mac, vlan).await
        }

        async fn add_missing_ip_route(&mut self, op: &DataplaneOp) -> Result<bool, DataplaneError> {
            self.fallback.add_missing_ip_route(op).await
        }

        async fn lookup_l3_row(
            &mut self,
            vrf_id: IpVrfId,
            row: L3RowKey,
            live: &mut L3AdoptionDump,
        ) -> Result<bool, DataplaneError> {
            self.fallback.lookup_l3_row(vrf_id, row, live).await
        }

        async fn lookup_l3_vxlan_fdb(
            &mut self,
            vrf_id: IpVrfId,
            l3vxlan_ifindex: u32,
            router_mac: MacAddress,
        ) -> Result<L3VxlanFdbLookup, DataplaneError> {
            self.fallback
                .lookup_l3_vxlan_fdb(vrf_id, l3vxlan_ifindex, router_mac)
                .await
        }
    }

    impl NexthopOps for ScriptedPortDataplane {
        async fn add_nexthop_member(
            &mut self,
            id: u32,
            gateway: std::net::IpAddr,
        ) -> Result<(), DataplaneError> {
            self.fallback.add_nexthop_member(id, gateway).await
        }

        async fn add_nexthop_group(
            &mut self,
            id: u32,
            member_ids: &[u32],
        ) -> Result<(), DataplaneError> {
            self.fallback.add_nexthop_group(id, member_ids).await
        }

        async fn del_nexthop(&mut self, id: u32) -> Result<(), DataplaneError> {
            self.fallback.del_nexthop(id).await
        }

        async fn install_fdb_nhg_row(
            &mut self,
            vni: EvpnInstanceId,
            mac: MacAddress,
            vlan: Option<u16>,
            nh_id: u32,
        ) -> Result<(), DataplaneError> {
            self.fallback
                .install_fdb_nhg_row(vni, mac, vlan, nh_id)
                .await
        }

        async fn remove_fdb_nhg_row(
            &mut self,
            vni: EvpnInstanceId,
            mac: MacAddress,
            vlan: Option<u16>,
            nh_id: Option<u32>,
        ) -> Result<FdbApplyOutcome, DataplaneError> {
            self.fallback
                .remove_fdb_nhg_row(vni, mac, vlan, nh_id)
                .await
        }

        async fn install_l3_fdb_nhg_row(
            &mut self,
            l3vxlan_ifindex: u32,
            router_mac: MacAddress,
            nh_id: u32,
        ) -> Result<(), DataplaneError> {
            self.fallback
                .install_l3_fdb_nhg_row(l3vxlan_ifindex, router_mac, nh_id)
                .await
        }

        async fn remove_l3_fdb_nhg_row(
            &mut self,
            l3vxlan_ifindex: u32,
            router_mac: MacAddress,
        ) -> Result<(), DataplaneError> {
            self.fallback
                .remove_l3_fdb_nhg_row(l3vxlan_ifindex, router_mac)
                .await
        }

        async fn dump_owned_nexthops(&mut self) -> Result<Vec<KernelNexthop>, DataplaneError> {
            self.fallback.dump_owned_nexthops().await
        }

        async fn fdb_nexthop_references(&mut self) -> Result<FdbNexthopReferences, DataplaneError> {
            self.fallback.fdb_nexthop_references().await
        }
    }

    fn bum_suppress_intent() -> DataplaneIntent {
        let mut bum = BumEnforcementTable::new();
        bum.insert(
            EthernetSegmentIdentifier::new([1; 10]),
            EvpnInstanceId::new(100).unwrap(),
            DfRole::NonDf,
            BRIDGE_NAME.to_string(),
        );
        let mut intent = DataplaneIntent::empty();
        intent.bum_enforcement = Arc::new(bum);
        intent
    }

    fn ac_block_intent() -> DataplaneIntent {
        let mut bum = BumEnforcementTable::new();
        bum.set_ac_gate(
            EthernetSegmentIdentifier::new([1; 10]),
            PORT_NAME.to_string(),
            AcGateState::Blocked,
        );
        let mut intent = DataplaneIntent::empty();
        intent.bum_enforcement = Arc::new(bum);
        intent
    }

    fn test_actor(
        kernel: Arc<StdMutex<MockPortKernel>>,
        intent: DataplaneIntent,
    ) -> (
        ReconcileActor<ScriptedPortDataplane>,
        tokio::sync::watch::Sender<Arc<DataplaneIntent>>,
    ) {
        let (intent_tx, intent_rx) = tokio::sync::watch::channel(Arc::new(intent));
        let (report_tx, _report_rx) = tokio::sync::mpsc::channel(16);
        let mut config = ReconcileActorConfig::for_tests();
        config.apply_bum_enforcement = true;
        let actor = ReconcileActor::new(
            config,
            ScriptedPortDataplane::new(kernel),
            intent_rx,
            report_tx,
            tokio_util::sync::CancellationToken::new(),
        );
        (actor, intent_tx)
    }

    #[tokio::test(start_paused = true)]
    async fn bum_write_no_reply_applied_settles_on_next_fresh_dump_and_restores_on_drain() {
        let kernel = Arc::new(StdMutex::new(MockPortKernel::new()));
        kernel.lock().unwrap().next_write_mode = WriteReplyMode::NoReply {
            apply_in_kernel: true,
        };
        let (mut actor, _intent_tx) = test_actor(Arc::clone(&kernel), bum_suppress_intent());

        // Pass 1: unanswered SetBumPortFlags hits WRITE_TIMEOUT, retires socket,
        // and records PORT_IFINDEX as unconfirmed (Pass 1's snapshot cannot settle it).
        actor.reconcile_once_for_test().await;
        assert_eq!(actor.bum_unconfirmed_ifindexes(), vec![PORT_IFINDEX]);
        assert_eq!(kernel.lock().unwrap().bum_writes.len(), 1);
        assert_eq!(
            kernel.lock().unwrap().flood_flags,
            ObservedBumPortFlags::from_flags(BumPortFlags::suppress_all())
        );

        // Pass 2: fresh complete link dump observes suppressed flags -> settles
        // without issuing any second write.
        actor.reconcile_once_for_test().await;
        assert_eq!(actor.bum_unconfirmed_ifindexes(), Vec::<u32>::new());
        assert_eq!(kernel.lock().unwrap().bum_writes.len(), 1);

        // Shutdown drain restores the port back to allow_all cleanly.
        actor.drain_for_test().await;
        assert!(actor.last_drain_ports_clean());
        assert_eq!(
            kernel.lock().unwrap().flood_flags,
            ObservedBumPortFlags::from_flags(BumPortFlags::allow_all())
        );
        assert_eq!(
            kernel.lock().unwrap().bum_writes.last().copied(),
            Some((PORT_IFINDEX, BumPortFlags::allow_all()))
        );
    }

    #[tokio::test(start_paused = true)]
    async fn bum_write_no_reply_not_applied_retries_after_backoff() {
        let kernel = Arc::new(StdMutex::new(MockPortKernel::new()));
        kernel.lock().unwrap().next_write_mode = WriteReplyMode::NoReply {
            apply_in_kernel: false,
        };
        let (mut actor, _intent_tx) = test_actor(Arc::clone(&kernel), bum_suppress_intent());

        actor.reconcile_once_for_test().await;
        assert_eq!(actor.bum_unconfirmed_ifindexes(), vec![PORT_IFINDEX]);
        assert_eq!(kernel.lock().unwrap().bum_writes.len(), 1);
        assert_eq!(
            kernel.lock().unwrap().flood_flags,
            ObservedBumPortFlags::from_flags(BumPortFlags::allow_all())
        );

        // Before backoff elapses, fresh dump settles unconfirmed to allow_all
        // and defers the retry (0 writes).
        tokio::time::advance(Duration::from_millis(10)).await;
        actor.reconcile_once_for_test().await;
        assert_eq!(actor.bum_unconfirmed_ifindexes(), Vec::<u32>::new());
        assert_eq!(kernel.lock().unwrap().bum_writes.len(), 1);

        // After backoff elapses, retry runs and converges.
        tokio::time::advance(Duration::from_secs(2)).await;
        actor.reconcile_once_for_test().await;
        assert_eq!(actor.bum_unconfirmed_ifindexes(), Vec::<u32>::new());
        assert_eq!(kernel.lock().unwrap().bum_writes.len(), 2);
        assert_eq!(
            kernel.lock().unwrap().flood_flags,
            ObservedBumPortFlags::from_flags(BumPortFlags::suppress_all())
        );
    }

    #[tokio::test(start_paused = true)]
    async fn bum_write_closed_connection_applied_restores_on_immediate_drain() {
        let kernel = Arc::new(StdMutex::new(MockPortKernel::new()));
        kernel.lock().unwrap().next_write_mode = WriteReplyMode::CloseConnection {
            apply_in_kernel: true,
        };
        let (mut actor, _intent_tx) = test_actor(Arc::clone(&kernel), bum_suppress_intent());

        actor.reconcile_once_for_test().await;
        assert_eq!(actor.bum_unconfirmed_ifindexes(), vec![PORT_IFINDEX]);
        assert_eq!(
            kernel.lock().unwrap().flood_flags,
            ObservedBumPortFlags::from_flags(BumPortFlags::suppress_all())
        );

        // Immediate shutdown before any follow-up reconcile pass must restore the
        // unconfirmed port because the kernel applied the suppress write.
        actor.drain_for_test().await;
        assert!(actor.last_drain_ports_clean());
        assert_eq!(actor.bum_unconfirmed_ifindexes(), Vec::<u32>::new());
        assert_eq!(
            kernel.lock().unwrap().flood_flags,
            ObservedBumPortFlags::from_flags(BumPortFlags::allow_all())
        );
        assert_eq!(kernel.lock().unwrap().bum_writes.len(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn bum_write_closed_connection_not_applied_retries_and_settles_on_intent_withdraw() {
        let kernel = Arc::new(StdMutex::new(MockPortKernel::new()));
        kernel.lock().unwrap().next_write_mode = WriteReplyMode::CloseConnection {
            apply_in_kernel: false,
        };
        let (mut actor, intent_tx) = test_actor(Arc::clone(&kernel), bum_suppress_intent());

        actor.reconcile_once_for_test().await;
        assert_eq!(actor.bum_unconfirmed_ifindexes(), vec![PORT_IFINDEX]);
        assert_eq!(kernel.lock().unwrap().bum_writes.len(), 1);

        // Withdraw intent: fresh dump observes allow_all, settling with 0 writes.
        intent_tx.send(Arc::new(DataplaneIntent::empty())).unwrap();
        actor.reconcile_once_for_test().await;
        assert_eq!(actor.bum_unconfirmed_ifindexes(), Vec::<u32>::new());
        assert_eq!(kernel.lock().unwrap().bum_writes.len(), 1);

        // Drain also emits 0 writes and reports clean.
        actor.drain_for_test().await;
        assert!(actor.last_drain_ports_clean());
        assert_eq!(kernel.lock().unwrap().bum_writes.len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn ac_gate_write_no_reply_applied_settles_on_next_fresh_dump_and_restores_on_drain() {
        let kernel = Arc::new(StdMutex::new(MockPortKernel::new()));
        kernel.lock().unwrap().next_write_mode = WriteReplyMode::NoReply {
            apply_in_kernel: true,
        };
        let (mut actor, _intent_tx) = test_actor(Arc::clone(&kernel), ac_block_intent());

        actor.reconcile_once_for_test().await;
        assert_eq!(actor.ac_gate_unconfirmed_ifindexes(), vec![PORT_IFINDEX]);
        assert_eq!(kernel.lock().unwrap().ac_writes, vec![(PORT_IFINDEX, true)]);
        assert_eq!(kernel.lock().unwrap().port_state, Some(BR_STATE_DISABLED));

        // Fresh complete dump observes BR_STATE_DISABLED -> settles with 0 writes.
        actor.reconcile_once_for_test().await;
        assert_eq!(actor.ac_gate_unconfirmed_ifindexes(), Vec::<u32>::new());
        assert_eq!(kernel.lock().unwrap().ac_writes.len(), 1);

        // Shutdown drain restores the port back to BR_STATE_FORWARDING cleanly.
        actor.drain_for_test().await;
        assert!(actor.last_drain_ports_clean());
        assert_eq!(kernel.lock().unwrap().port_state, Some(BR_STATE_FORWARDING));
        assert_eq!(
            kernel.lock().unwrap().ac_writes.last().copied(),
            Some((PORT_IFINDEX, false))
        );
    }

    #[tokio::test(start_paused = true)]
    async fn ac_gate_write_no_reply_not_applied_retries_after_backoff() {
        let kernel = Arc::new(StdMutex::new(MockPortKernel::new()));
        kernel.lock().unwrap().next_write_mode = WriteReplyMode::NoReply {
            apply_in_kernel: false,
        };
        let (mut actor, _intent_tx) = test_actor(Arc::clone(&kernel), ac_block_intent());

        actor.reconcile_once_for_test().await;
        assert_eq!(actor.ac_gate_unconfirmed_ifindexes(), vec![PORT_IFINDEX]);
        assert_eq!(kernel.lock().unwrap().ac_writes, vec![(PORT_IFINDEX, true)]);
        assert_eq!(kernel.lock().unwrap().port_state, Some(BR_STATE_FORWARDING));

        // Before backoff elapses, fresh dump settles unconfirmed and defers retry.
        tokio::time::advance(Duration::from_millis(10)).await;
        actor.reconcile_once_for_test().await;
        assert_eq!(actor.ac_gate_unconfirmed_ifindexes(), Vec::<u32>::new());
        assert_eq!(kernel.lock().unwrap().ac_writes.len(), 1);

        // After backoff elapses, retry succeeds and blocks the port.
        tokio::time::advance(Duration::from_secs(2)).await;
        actor.reconcile_once_for_test().await;
        assert_eq!(actor.ac_gate_unconfirmed_ifindexes(), Vec::<u32>::new());
        assert_eq!(
            kernel.lock().unwrap().ac_writes,
            vec![(PORT_IFINDEX, true), (PORT_IFINDEX, true)]
        );
        assert_eq!(kernel.lock().unwrap().port_state, Some(BR_STATE_DISABLED));
    }

    #[tokio::test(start_paused = true)]
    async fn ac_gate_write_closed_connection_applied_restores_on_immediate_drain() {
        let kernel = Arc::new(StdMutex::new(MockPortKernel::new()));
        kernel.lock().unwrap().next_write_mode = WriteReplyMode::CloseConnection {
            apply_in_kernel: true,
        };
        let (mut actor, _intent_tx) = test_actor(Arc::clone(&kernel), ac_block_intent());

        actor.reconcile_once_for_test().await;
        assert_eq!(actor.ac_gate_unconfirmed_ifindexes(), vec![PORT_IFINDEX]);
        assert_eq!(kernel.lock().unwrap().port_state, Some(BR_STATE_DISABLED));

        // Immediate shutdown before Pass 2 must restore the unconfirmed port.
        actor.drain_for_test().await;
        assert!(actor.last_drain_ports_clean());
        assert_eq!(actor.ac_gate_unconfirmed_ifindexes(), Vec::<u32>::new());
        assert_eq!(kernel.lock().unwrap().port_state, Some(BR_STATE_FORWARDING));
        assert_eq!(
            kernel.lock().unwrap().ac_writes,
            vec![(PORT_IFINDEX, true), (PORT_IFINDEX, false)]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn ac_gate_write_closed_connection_not_applied_settles_without_write_on_drain() {
        let kernel = Arc::new(StdMutex::new(MockPortKernel::new()));
        kernel.lock().unwrap().next_write_mode = WriteReplyMode::CloseConnection {
            apply_in_kernel: false,
        };
        let (mut actor, _intent_tx) = test_actor(Arc::clone(&kernel), ac_block_intent());

        actor.reconcile_once_for_test().await;
        assert_eq!(actor.ac_gate_unconfirmed_ifindexes(), vec![PORT_IFINDEX]);
        assert_eq!(kernel.lock().unwrap().port_state, Some(BR_STATE_FORWARDING));

        // Immediate shutdown sees the port is already BR_STATE_FORWARDING in the
        // fresh complete dump -> settles with 0 restore writes and reports clean.
        actor.drain_for_test().await;
        assert!(actor.last_drain_ports_clean());
        assert_eq!(actor.ac_gate_unconfirmed_ifindexes(), Vec::<u32>::new());
        assert_eq!(kernel.lock().unwrap().ac_writes, vec![(PORT_IFINDEX, true)]);
    }
}
