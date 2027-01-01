//! Unified live event stream service.

use std::pin::Pin;
use std::sync::{Arc, Mutex};

use tokio::sync::broadcast;
use tokio_stream::Stream;
use tokio_stream::StreamExt;
use tokio_stream::wrappers::{BroadcastStream, errors::BroadcastStreamRecvError};
use tonic::{Request, Response, Status};
use tracing::debug;

pub(crate) mod convert;
pub(crate) mod dataplane;
pub(crate) mod filters;

use convert::{evpn_event_to_bgp_event, policy_event_to_bgp_event, session_event_to_bgp_event};
pub(crate) use convert::{route_event_to_bgp_event, stream_lag_bgp_event};
use dataplane::spawn_dataplane_poller;
#[cfg(test)]
use dataplane::{DataplaneSummary, dataplane_summaries};
use filters::{
    parse_list_evpn_events_filter, parse_list_policy_events_filter,
    parse_list_session_events_filter, parse_watch_events_filter,
};

use crate::actor_read::{peer_manager_operator_read, peer_manager_read, rib_manager_read};
use crate::health_probe::DaemonGate;
use crate::peer_types::{
    EnqueuedOperatorQuery, PeerManagerCommand, PeerManagerOperatorQuery, SessionEvent,
};
use crate::proto;
use crate::rib_service::{BlackholeDiscardSnapshotFn, FibRouteSnapshotReader};
use rustbgpd_rib::RibUpdate;
#[cfg(test)]
use rustbgpd_rib::RouteEventType;
use rustbgpd_telemetry::BgpMetrics;
#[cfg(test)]
use rustbgpd_wire::Prefix;

#[cfg(not(test))]
const DATAPLANE_EVENT_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_secs(1);
#[cfg(test)]
const DATAPLANE_EVENT_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(10);

pub(crate) type DataplaneEventBroadcaster = Arc<Mutex<Option<broadcast::Sender<proto::BgpEvent>>>>;

/// Only data occupies ring slots. Each survivor carries cumulative bridge loss.
#[derive(Clone)]
pub struct BridgeEvents {
    tx: broadcast::Sender<(u64, proto::BgpEvent)>,
    missed: Arc<Mutex<u64>>,
}

impl BridgeEvents {
    /// Allocate the bounded data ring.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            tx: broadcast::channel(capacity).0,
            missed: Arc::default(),
        }
    }

    fn counter(&self) -> std::sync::MutexGuard<'_, u64> {
        self.missed.lock().expect("bridge loss counter")
    }

    /// Record loss once at the source, not once per watcher.
    pub fn record_gap(&self, count: u64) {
        let mut missed = self.counter();
        *missed = missed.saturating_add(count);
    }

    /// Publish a survivor.
    pub fn publish(&self, event: proto::BgpEvent) {
        let _ = self.tx.send((*self.counter(), event));
    }

    /// Subscribe and capture the baseline together, excluding prior losses.
    pub fn subscribe_with_gaps(
        &self,
    ) -> impl Stream<Item = Result<proto::BgpEvent, BroadcastStreamRecvError>> + use<> {
        let baseline = self.counter();
        let rx = BroadcastStream::new(self.tx.subscribe());
        let mut seen = *baseline;
        futures::StreamExt::flat_map(rx, move |item| {
            let gap = item.as_ref().ok().and_then(|(missed, event)| {
                let lost = *missed - std::mem::replace(&mut seen, *missed);
                (lost > 0).then(|| Ok(convert::lag_event(event.category(), lost, "bridge")))
            });
            let event = item.map(|(_, event)| event);
            futures::stream::iter(gap.into_iter().chain(std::iter::once(event)))
        })
    }
}

#[must_use]
pub(crate) fn dataplane_event_broadcaster() -> DataplaneEventBroadcaster {
    Arc::new(Mutex::new(None))
}

const MAX_WATCH_EVENTS_STREAMS: usize = 64;

/// One admission pool across all listeners and supervised server runs.
#[derive(Clone)]
pub struct WatchEventSlots(Arc<tokio::sync::Semaphore>);

impl Default for WatchEventSlots {
    fn default() -> Self {
        Self(Arc::new(tokio::sync::Semaphore::new(
            MAX_WATCH_EVENTS_STREAMS,
        )))
    }
}

/// gRPC service exposing a unified live daemon event stream.
#[derive(Clone)]
pub struct EventService {
    rib_tx: tokio::sync::mpsc::Sender<RibUpdate>,
    peer_mgr_tx: tokio::sync::mpsc::Sender<PeerManagerCommand>,
    operator_tx: Option<tokio::sync::mpsc::Sender<EnqueuedOperatorQuery>>,
    blackhole_discard_snapshot: BlackholeDiscardSnapshotFn,
    fib_route_snapshot: FibRouteSnapshotReader,
    dataplane_events: DataplaneEventBroadcaster,
    dataplane_route_events: Option<BridgeEvents>,
    bfd_events: Option<BridgeEvents>,
    watch_slots: WatchEventSlots,
    shutdown: Option<tokio::sync::watch::Receiver<bool>>,
    metrics: BgpMetrics,
    /// Published managed-peer roster for scoped neighbor selectors.
    roster: Option<crate::import_roster::ImportRosterReader>,
    /// Startup roster boundary for scoped neighbor selectors.
    initial_roster_gate: Option<DaemonGate>,
}

impl EventService {
    /// Minimal service for this crate's own unit tests.
    ///
    /// `cfg(test)` holds only inside this crate, so neither the daemon, nor
    /// other workspace crates, nor this crate's `tests/*.rs` integration
    /// targets can reach this constructor or the two
    /// `with_dataplane_snapshots*` ones below it, even under
    /// `cargo test --workspace`. Callers inside the crate build the service
    /// through `with_dataplane_snapshots_broadcaster_and_metrics`, as
    /// `server::serve` does; callers outside it drive the served gRPC
    /// surface rather than constructing an `EventService`.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn new(
        rib_tx: tokio::sync::mpsc::Sender<RibUpdate>,
        peer_mgr_tx: tokio::sync::mpsc::Sender<PeerManagerCommand>,
    ) -> Self {
        Self::with_dataplane_snapshots(
            rib_tx,
            peer_mgr_tx,
            std::sync::Arc::new(Vec::new),
            FibRouteSnapshotReader::default(),
        )
    }

    #[cfg(test)]
    #[must_use]
    pub fn with_dataplane_snapshots(
        rib_tx: tokio::sync::mpsc::Sender<RibUpdate>,
        peer_mgr_tx: tokio::sync::mpsc::Sender<PeerManagerCommand>,
        blackhole_discard_snapshot: BlackholeDiscardSnapshotFn,
        fib_route_snapshot: FibRouteSnapshotReader,
    ) -> Self {
        Self::with_dataplane_snapshots_and_broadcaster(
            rib_tx,
            peer_mgr_tx,
            blackhole_discard_snapshot,
            fib_route_snapshot,
            dataplane_event_broadcaster(),
        )
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_dataplane_snapshots_and_broadcaster(
        rib_tx: tokio::sync::mpsc::Sender<RibUpdate>,
        peer_mgr_tx: tokio::sync::mpsc::Sender<PeerManagerCommand>,
        blackhole_discard_snapshot: BlackholeDiscardSnapshotFn,
        fib_route_snapshot: FibRouteSnapshotReader,
        dataplane_events: DataplaneEventBroadcaster,
    ) -> Self {
        Self::with_dataplane_snapshots_broadcaster_and_metrics(
            rib_tx,
            peer_mgr_tx,
            blackhole_discard_snapshot,
            fib_route_snapshot,
            dataplane_events,
            None,
            None,
            WatchEventSlots::default(),
            BgpMetrics::new(),
        )
    }

    #[must_use]
    #[expect(
        clippy::too_many_arguments,
        reason = "EventService aggregates several independent event sources + snapshots"
    )]
    pub(crate) fn with_dataplane_snapshots_broadcaster_and_metrics(
        rib_tx: tokio::sync::mpsc::Sender<RibUpdate>,
        peer_mgr_tx: tokio::sync::mpsc::Sender<PeerManagerCommand>,
        blackhole_discard_snapshot: BlackholeDiscardSnapshotFn,
        fib_route_snapshot: FibRouteSnapshotReader,
        dataplane_events: DataplaneEventBroadcaster,
        dataplane_route_events: Option<BridgeEvents>,
        bfd_events: Option<BridgeEvents>,
        watch_slots: WatchEventSlots,
        metrics: BgpMetrics,
    ) -> Self {
        Self {
            rib_tx,
            peer_mgr_tx,
            operator_tx: None,
            blackhole_discard_snapshot,
            fib_route_snapshot,
            dataplane_events,
            dataplane_route_events,
            bfd_events,
            watch_slots,
            shutdown: None,
            metrics,
            roster: None,
            initial_roster_gate: None,
        }
    }

    #[must_use]
    pub(crate) fn with_shutdown(mut self, shutdown: tokio::sync::watch::Receiver<bool>) -> Self {
        self.shutdown = Some(shutdown);
        self
    }

    /// Resolve scoped neighbor selectors against the managed-peer roster.
    #[must_use]
    pub(crate) fn with_peer_roster(
        mut self,
        roster: crate::import_roster::ImportRosterReader,
    ) -> Self {
        self.roster = Some(roster);
        self
    }

    /// Use the daemon's startup roster boundary for scoped neighbor selectors.
    #[must_use]
    pub(crate) fn with_initial_roster_gate(mut self, gate: DaemonGate) -> Self {
        self.initial_roster_gate = Some(gate);
        self
    }

    /// Route `WatchEvents` session and policy admission through the peer
    /// manager's operator-read lane instead of the ordinary command queue.
    #[must_use]
    pub(crate) fn with_operator_queries(
        mut self,
        operator_tx: tokio::sync::mpsc::Sender<EnqueuedOperatorQuery>,
    ) -> Self {
        self.operator_tx = Some(operator_tx);
        self
    }

    fn subscribe_dataplane_events(&self) -> broadcast::Receiver<proto::BgpEvent> {
        let guard = self
            .dataplane_events
            .lock()
            .expect("dataplane event broadcaster mutex poisoned");
        if let Some(tx) = guard.as_ref() {
            return tx.subscribe();
        }

        // Do not publish a joinable stream until its baseline exists. A
        // concurrent opener can win while this one projects the snapshots.
        drop(guard);
        let baseline = dataplane::read_dataplane_summaries(
            &self.blackhole_discard_snapshot,
            &self.fib_route_snapshot,
        );
        let mut guard = self
            .dataplane_events
            .lock()
            .expect("dataplane event broadcaster mutex poisoned");
        if let Some(tx) = guard.as_ref() {
            return tx.subscribe();
        }
        let (tx, rx) = broadcast::channel(16);
        *guard = Some(tx.clone());
        drop(guard);

        spawn_dataplane_poller(
            tx,
            baseline,
            self.dataplane_events.clone(),
            self.blackhole_discard_snapshot.clone(),
            self.fib_route_snapshot.clone(),
        );
        rx
    }

    #[expect(
        clippy::too_many_lines,
        reason = "WatchEvents assembles route, session, policy, and dataplane source streams with per-source filters and metrics"
    )]
    async fn subscribe(
        &self,
        request: Request<proto::WatchEventsRequest>,
    ) -> Result<impl Stream<Item = Result<proto::BgpEvent, Status>> + use<>, Status> {
        let req = request.into_inner();
        let initial_roster_pending = self
            .initial_roster_gate
            .as_ref()
            .is_some_and(DaemonGate::initial_roster_pending);
        // The manager publishes an empty roster before registration. Its
        // version alone cannot tell us whether the scope can be checked.
        let filter = match parse_watch_events_filter(&req, self.roster.as_ref()) {
            Ok(filter) => filter,
            Err(status) if initial_roster_pending && status.code() == tonic::Code::NotFound => {
                return Err(crate::actor_read::roster_pending());
            }
            Err(status) => return Err(status),
        };
        if initial_roster_pending && filter.has_scoped_peer() {
            return Err(crate::actor_read::roster_pending());
        }
        // Reserve before subscribing to any source. Admission failure or
        // cancellation drops the permit here; success moves it into the stream.
        let permit = self
            .watch_slots
            .0
            .clone()
            .try_acquire_owned()
            .map_err(|_| {
                crate::injection_service::limit_exhausted(
                    "WATCH_EVENTS_STREAM_LIMIT",
                    MAX_WATCH_EVENTS_STREAMS,
                    format!("all {MAX_WATCH_EVENTS_STREAMS} WatchEvents streams are in use"),
                )
            })?;

        let route_stream: Pin<Box<dyn Stream<Item = Result<proto::BgpEvent, Status>> + Send>> =
            if filter.wants_route_events() {
                let broadcast_rx = rib_manager_read(&self.rib_tx, |reply| {
                    RibUpdate::SubscribeRouteEvents { reply }
                })
                .await?;
                let route_filter = filter.clone();
                let route_metrics = self.metrics.clone();
                let route_subscriber_guard =
                    route_metrics.event_stream_subscriber_guard("watch_events", "route");
                Box::pin(BroadcastStream::new(broadcast_rx).filter_map(
                    move |result| match result {
                        Err(BroadcastStreamRecvError::Lagged(missed)) => {
                            let _subscriber_guard = &route_subscriber_guard;
                            route_metrics.record_event_stream_lagged(
                                "watch_events",
                                "route",
                                missed,
                            );
                            debug!(
                                missed,
                                "WatchEvents route subscriber lagged, emitting missed-event signal"
                            );
                            Some(Ok(stream_lag_bgp_event(
                                proto::EventCategory::Route,
                                missed,
                            )))
                        }
                        Ok(event) => {
                            let _subscriber_guard = &route_subscriber_guard;
                            if route_filter.matches_route_event(&event) {
                                Some(Ok(route_event_to_bgp_event(event.as_ref().clone())))
                            } else {
                                None
                            }
                        }
                    },
                ))
            } else {
                Box::pin(tokio_stream::empty())
            };

        let session_stream: Pin<Box<dyn Stream<Item = Result<proto::BgpEvent, Status>> + Send>> =
            if filter.wants_session_events() {
                let broadcast_rx = peer_manager_operator_read(
                    &self.peer_mgr_tx,
                    self.operator_tx.as_ref(),
                    |reply| PeerManagerOperatorQuery::SubscribeSessionEvents { reply },
                )
                .await?;
                let session_filter = filter.clone();
                let session_metrics = self.metrics.clone();
                let session_subscriber_guard =
                    session_metrics.event_stream_subscriber_guard("watch_events", "session");
                Box::pin(BroadcastStream::new(broadcast_rx).filter_map(
                    move |result| match result {
                        Err(BroadcastStreamRecvError::Lagged(missed)) => {
                            let _subscriber_guard = &session_subscriber_guard;
                            session_metrics.record_event_stream_lagged(
                                "watch_events",
                                "session",
                                missed,
                            );
                            debug!(
                                missed,
                                "WatchEvents session subscriber lagged, emitting missed-event signal"
                            );
                            Some(Ok(stream_lag_bgp_event(
                                proto::EventCategory::Session,
                                missed,
                            )))
                        }
                        Ok(event) => {
                            let _subscriber_guard = &session_subscriber_guard;
                            if session_filter.matches_session_event(&event) {
                                Some(Ok(session_event_to_bgp_event(event.as_ref().clone())))
                            } else {
                                None
                            }
                        }
                    },
                ))
            } else {
                Box::pin(tokio_stream::empty())
            };

        let policy_stream: Pin<Box<dyn Stream<Item = Result<proto::BgpEvent, Status>> + Send>> =
            if filter.wants_policy_events() {
                let broadcast_rx = peer_manager_operator_read(
                    &self.peer_mgr_tx,
                    self.operator_tx.as_ref(),
                    |reply| PeerManagerOperatorQuery::SubscribePolicyEvents { reply },
                )
                .await?;
                let policy_filter = filter.clone();
                let policy_metrics = self.metrics.clone();
                let policy_subscriber_guard =
                    policy_metrics.event_stream_subscriber_guard("watch_events", "policy");
                Box::pin(BroadcastStream::new(broadcast_rx).filter_map(
                    move |result| match result {
                        Err(BroadcastStreamRecvError::Lagged(missed)) => {
                            let _subscriber_guard = &policy_subscriber_guard;
                            policy_metrics.record_event_stream_lagged(
                                "watch_events",
                                "policy",
                                missed,
                            );
                            debug!(
                                missed,
                                "WatchEvents policy subscriber lagged, emitting missed-event signal"
                            );
                            Some(Ok(stream_lag_bgp_event(
                                proto::EventCategory::Policy,
                                missed,
                            )))
                        }
                        Ok(event) => {
                            let _subscriber_guard = &policy_subscriber_guard;
                            if policy_filter.matches_policy_event(&event) {
                                Some(Ok(policy_event_to_bgp_event(event.as_ref().clone())))
                            } else {
                                None
                            }
                        }
                    },
                ))
            } else {
                Box::pin(tokio_stream::empty())
            };

        let dataplane_stream: Pin<Box<dyn Stream<Item = Result<proto::BgpEvent, Status>> + Send>> =
            if filter.wants_dataplane_events() {
                let broadcast_rx = self.subscribe_dataplane_events();
                let dataplane_route_rx = self
                    .dataplane_route_events
                    .as_ref()
                    .map(BridgeEvents::subscribe_with_gaps);
                let dataplane_filter = filter.clone();
                let dataplane_metrics = self.metrics.clone();
                let dataplane_subscriber_guard =
                    dataplane_metrics.event_stream_subscriber_guard("watch_events", "dataplane");
                let aggregate_stream =
                    BroadcastStream::new(broadcast_rx).filter_map(move |result| match result {
                        Err(BroadcastStreamRecvError::Lagged(missed)) => {
                            let _subscriber_guard = &dataplane_subscriber_guard;
                            dataplane_metrics.record_event_stream_lagged(
                                "watch_events",
                                "dataplane",
                                missed,
                            );
                            debug!(
                                missed,
                                "WatchEvents dataplane subscriber lagged, emitting missed-event signal"
                            );
                            Some(Ok(stream_lag_bgp_event(
                                proto::EventCategory::Dataplane,
                                missed,
                            )))
                        }
                        Ok(event) => {
                            let _subscriber_guard = &dataplane_subscriber_guard;
                            if dataplane_filter.matches_dataplane_bgp_event(&event) {
                                Some(Ok(event))
                            } else {
                                None
                            }
                        }
                    });
                let route_stream: Pin<
                    Box<dyn Stream<Item = Result<proto::BgpEvent, Status>> + Send>,
                > = if let Some(dataplane_route_rx) = dataplane_route_rx {
                    let dataplane_filter = filter.clone();
                    let dataplane_route_metrics = self.metrics.clone();
                    let dataplane_route_subscriber_guard = dataplane_route_metrics
                        .event_stream_subscriber_guard("watch_events", "dataplane_route");
                    Box::pin(dataplane_route_rx.filter_map(
                        move |result| match result {
                            Err(BroadcastStreamRecvError::Lagged(missed)) => {
                                let _subscriber_guard = &dataplane_route_subscriber_guard;
                                dataplane_route_metrics.record_event_stream_lagged(
                                    "watch_events",
                                    "dataplane_route",
                                    missed,
                                );
                                debug!(
                                    missed,
                                    "WatchEvents dataplane route subscriber lagged, emitting missed-event signal"
                                );
                                Some(Ok(stream_lag_bgp_event(
                                    proto::EventCategory::Dataplane,
                                    missed,
                                )))
                            }
                            Ok(event) => {
                                let _subscriber_guard = &dataplane_route_subscriber_guard;
                                if dataplane_filter.matches_dataplane_bgp_event(&event) {
                                    Some(Ok(event))
                                } else {
                                    None
                                }
                            }
                        },
                    ))
                } else {
                    Box::pin(tokio_stream::empty())
                };
                Box::pin(aggregate_stream.merge(route_stream))
            } else {
                Box::pin(tokio_stream::empty())
            };

        let evpn_stream: Pin<Box<dyn Stream<Item = Result<proto::BgpEvent, Status>> + Send>> =
            if filter.wants_evpn_events() {
                let broadcast_rx = rib_manager_read(&self.rib_tx, |reply| {
                    RibUpdate::SubscribeEvpnRouteEvents { reply }
                })
                .await?;
                let evpn_filter = filter.clone();
                let evpn_metrics = self.metrics.clone();
                let evpn_subscriber_guard =
                    evpn_metrics.event_stream_subscriber_guard("watch_events", "evpn");
                Box::pin(BroadcastStream::new(broadcast_rx).filter_map(
                    move |result| match result {
                        Err(BroadcastStreamRecvError::Lagged(missed)) => {
                            let _subscriber_guard = &evpn_subscriber_guard;
                            evpn_metrics.record_event_stream_lagged("watch_events", "evpn", missed);
                            debug!(
                                missed,
                                "WatchEvents EVPN subscriber lagged, emitting missed-event signal"
                            );
                            Some(Ok(stream_lag_bgp_event(proto::EventCategory::Evpn, missed)))
                        }
                        Ok(event) => {
                            let _subscriber_guard = &evpn_subscriber_guard;
                            if evpn_filter.matches_evpn_event(&event) {
                                Some(Ok(evpn_event_to_bgp_event(&event)))
                            } else {
                                None
                            }
                        }
                    },
                ))
            } else {
                Box::pin(tokio_stream::empty())
            };

        let bfd_stream: Pin<Box<dyn Stream<Item = Result<proto::BgpEvent, Status>> + Send>> =
            if filter.wants_bfd_events() {
                if let Some(bfd_event_bridge) = &self.bfd_events {
                    let bfd_filter = filter.clone();
                    let bfd_metrics = self.metrics.clone();
                    let bfd_subscriber_guard =
                        bfd_metrics.event_stream_subscriber_guard("watch_events", "bfd");
                    Box::pin(bfd_event_bridge.subscribe_with_gaps().filter_map(
                        move |result| match result {
                            Err(BroadcastStreamRecvError::Lagged(missed)) => {
                                let _subscriber_guard = &bfd_subscriber_guard;
                                bfd_metrics.record_event_stream_lagged("watch_events", "bfd", missed);
                                debug!(
                                    missed,
                                    "WatchEvents BFD subscriber lagged, emitting missed-event signal"
                                );
                                Some(Ok(stream_lag_bgp_event(proto::EventCategory::Bfd, missed)))
                            }
                            Ok(event) => {
                                let _subscriber_guard = &bfd_subscriber_guard;
                                if bfd_filter.matches_bfd_event(&event) {
                                    Some(Ok(event))
                                } else {
                                    None
                                }
                            }
                        },
                    ))
                } else {
                    Box::pin(tokio_stream::empty())
                }
            } else {
                Box::pin(tokio_stream::empty())
            };

        Ok(route_stream
            .merge(session_stream)
            .merge(policy_stream)
            .merge(dataplane_stream)
            .merge(evpn_stream)
            .merge(bfd_stream)
            .map(move |event| {
                let _permit = &permit;
                event
            }))
    }
}

#[tonic::async_trait]
impl proto::event_service_server::EventService for EventService {
    type WatchEventsStream =
        tokio_stream::wrappers::ReceiverStream<Result<proto::BgpEvent, Status>>;

    async fn watch_events(
        &self,
        request: Request<proto::WatchEventsRequest>,
    ) -> Result<Response<Self::WatchEventsStream>, Status> {
        let shutdown = self.shutdown.clone();
        let mut stopped = Box::pin(async move {
            match shutdown {
                Some(rx) => crate::server::await_shutdown(rx).await,
                None => std::future::pending().await,
            }
        });
        let mut events = tokio::select! {
            biased;
            () = &mut stopped => return Err(Status::unavailable("gRPC server shutting down")),
            result = self.subscribe(request) => result?,
        };

        // Tonic's connection tasks outlive a failed listener. A stalled
        // HTTP/2 client can also stop polling the body, so the subscriptions
        // and slot must have an owner that can observe shutdown independently.
        // Keep one event slot and reserve the other for the terminal status.
        // Shutdown must never wait for a client to read the buffered event.
        let (tx, rx) = tokio::sync::mpsc::channel(2);
        tokio::spawn(async move {
            let Ok(terminal) = tx.try_reserve() else {
                return; // Receiver already dropped.
            };
            tokio::select! {
                biased;
                () = stopped => {
                    drop(events);
                    terminal.send(Err(Status::unavailable("gRPC server shutting down")));
                }
                () = tx.closed() => {}
                () = async {
                    while let Ok(slot) = tx.reserve().await {
                        let Some(event) = events.next().await else { break };
                        slot.send(event);
                    }
                } => {}
            }
        });
        Ok(Response::new(tokio_stream::wrappers::ReceiverStream::new(
            rx,
        )))
    }

    async fn list_evpn_events(
        &self,
        request: Request<proto::ListEvpnEventsRequest>,
    ) -> Result<Response<proto::ListEvpnEventsResponse>, Status> {
        use prost::Message as _;

        // Keep each page comfortably under tonic's 4 MiB default decode limit
        // even when routes carry thousands of extended communities / RTs.
        const EVPN_EVENT_PAGE_MAX_BYTES: usize = 3 * 1024 * 1024;
        // Reserve tag + varint length framing per repeated BgpEvent field.
        const REPEATED_FIELD_FRAMING_BYTES: usize = 8;

        let filter = parse_list_evpn_events_filter(&request.into_inner())?;
        let query_identity = filter.query_identity;
        let page = rib_manager_read(&self.rib_tx, |reply| {
            RibUpdate::QueryEvpnRouteEventHistory {
                peer: filter.peer.as_ref().map(|peer| peer.address),
                peer_interface: filter.peer.and_then(|peer| peer.interface).map(Arc::from),
                route_type: filter.route_type,
                rd: filter.rd,
                event_types: filter.event_types,
                limit: filter.limit,
                before_seq: filter.before_seq,
                reply,
            }
        })
        .await?;

        let mut kept = Vec::with_capacity(page.events.len());
        let mut encoded_bytes = 0usize;
        let mut oldest_included_seq = None;
        let mut trimmed = false;
        // Walk newest-to-oldest so trimming preserves the most recent window
        // and continues seamlessly at the oldest returned event.
        for (seq, event) in page.events.iter().rev() {
            let proto_event = evpn_event_to_bgp_event(event);
            let event_bytes = proto_event.encoded_len() + REPEATED_FIELD_FRAMING_BYTES;
            if !kept.is_empty()
                && encoded_bytes.saturating_add(event_bytes) > EVPN_EVENT_PAGE_MAX_BYTES
            {
                trimmed = true;
                break;
            }
            encoded_bytes = encoded_bytes.saturating_add(event_bytes);
            oldest_included_seq = Some(*seq);
            kept.push(proto_event);
        }
        kept.reverse();
        let next_page_token = match oldest_included_seq {
            Some(seq) if page.has_more || trimmed => {
                filters::encode_evpn_events_page_token(seq, &query_identity)
            }
            _ => String::new(),
        };
        Ok(Response::new(proto::ListEvpnEventsResponse {
            events: kept,
            next_page_token,
        }))
    }

    async fn list_session_events(
        &self,
        request: Request<proto::ListSessionEventsRequest>,
    ) -> Result<Response<proto::ListSessionEventsResponse>, Status> {
        let filter = parse_list_session_events_filter(&request.into_inner())?;
        let history = peer_manager_read(&self.peer_mgr_tx, |reply| {
            PeerManagerCommand::QuerySessionEventHistory {
                peer: filter.peer,
                event_types: filter.event_types,
                limit: filter.limit,
                reply,
            }
        })
        .await?;
        Ok(Response::new(proto::ListSessionEventsResponse {
            events: history
                .events
                .into_iter()
                .map(|event| session_event_to_bgp_event(SessionEvent::Lifecycle(event)))
                .collect(),
            evicted_total: history.evicted_total,
            oldest_retained_unix_ms: history.oldest_retained_unix_ms,
        }))
    }

    async fn list_policy_events(
        &self,
        request: Request<proto::ListPolicyEventsRequest>,
    ) -> Result<Response<proto::ListPolicyEventsResponse>, Status> {
        let filter = parse_list_policy_events_filter(&request.into_inner())?;
        let events = peer_manager_read(&self.peer_mgr_tx, |reply| {
            PeerManagerCommand::QueryPolicyEventHistory {
                peer: filter.peer,
                limit: filter.limit,
                reply,
            }
        })
        .await?;
        Ok(Response::new(proto::ListPolicyEventsResponse {
            events: events.into_iter().map(policy_event_to_bgp_event).collect(),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::peer_types::{PolicyEvent, SessionLifecycleEventType, SessionNotificationEventType};
    use crate::proto::event_service_server::EventService as EventServiceTrait;
    use crate::test_support::{
        blackhole_status, dataplane_route_event, evpn_event, fib_status, lifecycle_event,
        metrics_text as gather_text, notification_event, policy_event, route_event, session_event,
        spawn_fake_evpn_rib, spawn_fake_peer_manager, spawn_fake_peer_manager_with_history,
        spawn_fake_peer_manager_with_policy_history, spawn_fake_rib,
        spawn_fake_rib_with_evpn_history,
    };
    use rustbgpd_rib::RouteEvent;
    use rustbgpd_wire::{Ipv4Prefix, Ipv6Prefix};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::sync::{Arc, Mutex};
    use tokio::sync::broadcast;
    use tokio_stream::StreamExt;

    #[derive(Clone, Copy, Debug)]
    enum ListEventRead {
        Evpn,
        Session,
        Policy,
    }

    const LIST_EVENT_READS: [ListEventRead; 3] = [
        ListEventRead::Evpn,
        ListEventRead::Session,
        ListEventRead::Policy,
    ];

    #[derive(Clone, Copy, Debug)]
    enum WatchEventAdmission {
        Route,
        Session,
        Policy,
        Evpn,
    }

    impl WatchEventAdmission {
        fn category(self) -> proto::EventCategory {
            match self {
                Self::Route => proto::EventCategory::Route,
                Self::Session => proto::EventCategory::Session,
                Self::Policy => proto::EventCategory::Policy,
                Self::Evpn => proto::EventCategory::Evpn,
            }
        }

        fn manager(self) -> &'static str {
            match self {
                Self::Route | Self::Evpn => "RIB",
                Self::Session | Self::Policy => "peer",
            }
        }
    }

    const WATCH_EVENT_ADMISSIONS: [WatchEventAdmission; 4] = [
        WatchEventAdmission::Route,
        WatchEventAdmission::Session,
        WatchEventAdmission::Policy,
        WatchEventAdmission::Evpn,
    ];

    fn watch_event_request(source: WatchEventAdmission) -> proto::WatchEventsRequest {
        proto::WatchEventsRequest {
            categories: vec![source.category() as i32],
            ..Default::default()
        }
    }

    async fn within_test_deadline<T>(future: impl std::future::Future<Output = T>) -> T {
        tokio::time::timeout(std::time::Duration::from_secs(1), future)
            .await
            .expect("test operation timed out")
    }

    async fn invoke_watch_event_admission(
        service: &EventService,
        source: WatchEventAdmission,
    ) -> Result<(), Status> {
        within_test_deadline(service.watch_events(Request::new(watch_event_request(source))))
            .await
            .map(|_| ())
    }

    fn event_service_with_metrics(
        rib_tx: tokio::sync::mpsc::Sender<RibUpdate>,
        peer_tx: tokio::sync::mpsc::Sender<PeerManagerCommand>,
        metrics: &BgpMetrics,
    ) -> EventService {
        EventService::with_dataplane_snapshots_broadcaster_and_metrics(
            rib_tx,
            peer_tx,
            Arc::new(Vec::new),
            FibRouteSnapshotReader::default(),
            dataplane_event_broadcaster(),
            None,
            None,
            WatchEventSlots::default(),
            metrics.clone(),
        )
    }

    #[tokio::test]
    async fn watch_events_limit_is_shared_and_cancellation_returns_the_slot() {
        let (rib_tx, events) = spawn_fake_rib();
        let (peer_tx, mut peer_rx) = tokio::sync::mpsc::channel(1);
        let listener = EventService::new(rib_tx, peer_tx);
        let other = listener.clone();
        let route = || Request::new(watch_event_request(WatchEventAdmission::Route));
        let mut streams = Vec::new();
        for _ in 0..63 {
            streams.push(listener.watch_events(route()).await.unwrap());
        }

        // The last call has subscribed to routes but still awaits sessions.
        let pending = other.watch_events(Request::new(proto::WatchEventsRequest::default()));
        let mut pending = Box::pin(pending);
        let held = tokio::select! {
            command = peer_rx.recv() => command.unwrap(),
            _ = &mut pending => panic!("session admission was not held"),
        };
        assert_eq!(events.receiver_count(), 64);
        let Err(status) = listener.watch_events(route()).await else {
            panic!("pending admission did not count against the limit");
        };
        crate::injection_service::assert_limit(&status, "WATCH_EVENTS_STREAM_LIMIT", "64");
        drop(pending);
        drop(held);
        assert_eq!(events.receiver_count(), 63);
        streams.push(other.watch_events(route()).await.unwrap());
        let Err(status) = listener.watch_events(route()).await else {
            panic!("admitted a 65th stream");
        };
        crate::injection_service::assert_limit(&status, "WATCH_EVENTS_STREAM_LIMIT", "64");
        drop(streams.pop());
        drop(
            within_test_deadline(listener.watch_slots.0.acquire())
                .await
                .unwrap(),
        );
        streams.push(listener.watch_events(route()).await.unwrap());
        assert_eq!(events.receiver_count(), 64);
    }

    #[tokio::test]
    async fn shutdown_reclaims_unpolled_watch_and_pending_admission() {
        let (rib_tx, events) = spawn_fake_rib();
        let (peer_tx, mut peer_rx) = tokio::sync::mpsc::channel(1);
        let (stop, shutdown) = tokio::sync::watch::channel(false);
        let service = EventService::new(rib_tx, peer_tx).with_shutdown(shutdown);
        let mut idle = service
            .watch_events(Request::new(watch_event_request(
                WatchEventAdmission::Route,
            )))
            .await
            .unwrap()
            .into_inner();
        let pending = service.watch_events(Request::new(proto::WatchEventsRequest::default()));
        tokio::pin!(pending);
        let _held = tokio::select! {
            command = peer_rx.recv() => command.unwrap(),
            _ = &mut pending => panic!("session admission was not held"),
        };
        assert_eq!(events.receiver_count(), 2);
        stop.send(true).unwrap();
        let status = within_test_deadline(pending).await.unwrap_err();
        assert_eq!(status.code(), tonic::Code::Unavailable);
        let _all = within_test_deadline(service.watch_slots.0.acquire_many(64))
            .await
            .unwrap();
        assert_eq!(events.receiver_count(), 0);
        let status = idle.next().await.unwrap().unwrap_err();
        assert_eq!(status.code(), tonic::Code::Unavailable);
        assert!(idle.next().await.is_none());
    }

    #[tokio::test]
    async fn shutdown_releases_full_watch_before_client_reads_terminal_status() {
        let (rib_tx, events) = spawn_fake_rib();
        let (peer_tx, _, _) = spawn_fake_peer_manager();
        let (stop, shutdown) = tokio::sync::watch::channel(false);
        let service = EventService::new(rib_tx, peer_tx).with_shutdown(shutdown);
        let mut stream = service
            .watch_events(Request::new(watch_event_request(
                WatchEventAdmission::Route,
            )))
            .await
            .unwrap()
            .into_inner();
        events
            .send(Arc::new(route_event(
                Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24)),
                IpAddr::V4(Ipv4Addr::LOCALHOST),
            )))
            .unwrap();
        within_test_deadline(async {
            while stream.as_ref().is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await;
        stop.send(true).unwrap();
        let _all = within_test_deadline(service.watch_slots.0.acquire_many(64))
            .await
            .unwrap();
        assert_eq!(events.receiver_count(), 0);
        assert_eq!(stream.next().await.unwrap().unwrap().prefix, "203.0.113.0");
        let status = stream.next().await.unwrap().unwrap_err();
        assert_eq!(status.code(), tonic::Code::Unavailable);
        assert!(stream.next().await.is_none());
    }

    #[tokio::test]
    async fn watch_events_disconnect_releases_the_slot_without_an_event() {
        use crate::proto::event_service_client::EventServiceClient;
        use crate::proto::event_service_server::EventServiceServer;
        use tonic::transport::{Endpoint, Uri};

        let (rib_tx, events) = spawn_fake_rib();
        let (peer_tx, _, _) = spawn_fake_peer_manager();
        let service = EventService::new(rib_tx, peer_tx);
        let slots = service.watch_slots.clone();
        let (client_io, mut upstream) = tokio::io::duplex(8192);
        let (mut downstream, server_io) = tokio::io::duplex(8192);
        let connection = tokio::spawn(async move {
            tokio::io::copy_bidirectional(&mut upstream, &mut downstream).await
        });
        tokio::spawn(
            crate::server::grpc_server()
                .add_service(EventServiceServer::new(service))
                .serve_with_incoming(tokio_stream::once(Ok::<_, std::io::Error>(server_io))),
        );
        let mut io = Some(client_io);
        let channel = Endpoint::from_static("http://watch.test")
            .connect_with_connector(tower::service_fn(move |_: Uri| {
                let stream = io.take();
                async move {
                    stream
                        .map(hyper_util::rt::TokioIo::new)
                        .ok_or_else(|| std::io::Error::other("disconnected"))
                }
            }))
            .await
            .unwrap();
        let mut client = EventServiceClient::new(channel);
        let _stream = client
            .watch_events(watch_event_request(WatchEventAdmission::Route))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(slots.0.available_permits(), 63);
        connection.abort();
        let _all = within_test_deadline(slots.0.acquire_many(64))
            .await
            .unwrap();
        assert_eq!(events.receiver_count(), 0);
    }

    async fn invoke_list_event_read(
        service: &EventService,
        rpc: ListEventRead,
    ) -> Result<(), Status> {
        match rpc {
            ListEventRead::Evpn => service
                .list_evpn_events(Request::new(proto::ListEvpnEventsRequest::default()))
                .await
                .map(|_| ()),
            ListEventRead::Session => service
                .list_session_events(Request::new(proto::ListSessionEventsRequest::default()))
                .await
                .map(|_| ()),
            ListEventRead::Policy => service
                .list_policy_events(Request::new(proto::ListPolicyEventsRequest::default()))
                .await
                .map(|_| ()),
        }
    }

    /// Load-bearing: restoring an included list RPC's actor-send mapping to
    /// `INTERNAL` makes its row red. No watch/subscription RPC is included.
    #[tokio::test]
    async fn list_event_read_send_failures_are_unavailable() {
        for rpc in LIST_EVENT_READS {
            let (rib_tx, rib_rx) = tokio::sync::mpsc::channel(1);
            let (peer_tx, peer_rx) = tokio::sync::mpsc::channel(1);
            match rpc {
                ListEventRead::Evpn => drop(rib_rx),
                ListEventRead::Session | ListEventRead::Policy => drop(peer_rx),
            }
            let service = EventService::new(rib_tx, peer_tx);
            let error = invoke_list_event_read(&service, rpc).await.unwrap_err();
            assert_eq!(error.code(), tonic::Code::Unavailable, "{rpc:?}");
            let expected = match rpc {
                ListEventRead::Evpn => "RIB manager unavailable",
                ListEventRead::Session | ListEventRead::Policy => "peer manager unavailable",
            };
            assert_eq!(error.message(), expected, "{rpc:?}");
        }
    }

    /// Load-bearing: restoring an included list RPC's reply-await mapping to
    /// `INTERNAL` makes its accepted-then-dropped row red.
    #[tokio::test]
    async fn list_event_read_reply_drops_are_unavailable() {
        for rpc in LIST_EVENT_READS {
            let (rib_tx, mut rib_rx) = tokio::sync::mpsc::channel(1);
            let (peer_tx, mut peer_rx) = tokio::sync::mpsc::channel(1);
            let actor = match rpc {
                ListEventRead::Evpn => tokio::spawn(async move {
                    drop(rib_rx.recv().await.expect("EVPN history read"));
                }),
                ListEventRead::Session | ListEventRead::Policy => tokio::spawn(async move {
                    drop(peer_rx.recv().await.expect("peer event-history read"));
                }),
            };
            let service = EventService::new(rib_tx, peer_tx);
            let error = invoke_list_event_read(&service, rpc).await.unwrap_err();
            actor.await.unwrap();
            assert_eq!(error.code(), tonic::Code::Unavailable, "{rpc:?}");
            let expected = match rpc {
                ListEventRead::Evpn => "RIB manager dropped reply",
                ListEventRead::Session | ListEventRead::Policy => "peer manager dropped reply",
            };
            assert_eq!(error.message(), expected, "{rpc:?}");
        }
    }

    /// Load-bearing: restoring any included `WatchEvents` actor-send mapping to
    /// `INTERNAL` makes its isolated actual-handler row red.
    #[tokio::test]
    async fn watch_event_admission_send_failures_are_unavailable() {
        for source in WATCH_EVENT_ADMISSIONS {
            let (rib_tx, rib_rx) = tokio::sync::mpsc::channel(1);
            let (peer_tx, peer_rx) = tokio::sync::mpsc::channel(1);
            match source {
                WatchEventAdmission::Route | WatchEventAdmission::Evpn => drop(rib_rx),
                WatchEventAdmission::Session | WatchEventAdmission::Policy => drop(peer_rx),
            }
            let service = EventService::new(rib_tx, peer_tx);
            let error = invoke_watch_event_admission(&service, source)
                .await
                .unwrap_err();
            assert_eq!(error.code(), tonic::Code::Unavailable, "{source:?}");
            assert_eq!(
                error.message(),
                format!("{} manager unavailable", source.manager()),
                "{source:?}"
            );
        }
    }

    /// Load-bearing: restoring any included `WatchEvents` reply-await mapping to
    /// `INTERNAL` makes its accepted-then-dropped actual-handler row red.
    #[tokio::test]
    async fn watch_event_admission_reply_drops_are_unavailable() {
        for source in WATCH_EVENT_ADMISSIONS {
            let (rib_tx, mut rib_rx) = tokio::sync::mpsc::channel(1);
            let (peer_tx, mut peer_rx) = tokio::sync::mpsc::channel(1);
            let actor = match source {
                WatchEventAdmission::Route | WatchEventAdmission::Evpn => {
                    tokio::spawn(async move {
                        drop(rib_rx.recv().await.expect("RIB watch admission"));
                    })
                }
                WatchEventAdmission::Session | WatchEventAdmission::Policy => {
                    tokio::spawn(async move {
                        drop(peer_rx.recv().await.expect("peer watch admission"));
                    })
                }
            };
            let service = EventService::new(rib_tx, peer_tx);
            let error = invoke_watch_event_admission(&service, source)
                .await
                .unwrap_err();
            within_test_deadline(actor).await.unwrap();
            assert_eq!(error.code(), tonic::Code::Unavailable, "{source:?}");
            assert_eq!(
                error.message(),
                format!("{} manager dropped reply", source.manager()),
                "{source:?}"
            );
        }
    }

    /// Load-bearing: leaking the route receiver or its subscriber guard across
    /// a later session-admission error makes the zero-count assertion red;
    /// restoring the session send mapping to `INTERNAL` makes the status red.
    #[tokio::test]
    async fn watch_events_releases_route_admission_when_session_send_fails() {
        let (rib_tx, mut rib_rx) = tokio::sync::mpsc::channel(1);
        let (peer_tx, peer_rx) = tokio::sync::mpsc::channel(1);
        let (route_events_tx, _) = broadcast::channel(1);
        let route_events_for_actor = route_events_tx.clone();
        let rib_actor = tokio::spawn(async move {
            match rib_rx.recv().await.expect("route watch admission") {
                RibUpdate::SubscribeRouteEvents { reply } => {
                    let _ = reply.send(route_events_for_actor.subscribe());
                }
                _ => panic!("expected route watch admission"),
            }
        });
        drop(peer_rx);

        let metrics = BgpMetrics::new();
        let service = event_service_with_metrics(rib_tx, peer_tx, &metrics);
        let Err(error) = within_test_deadline(service.watch_events(Request::new(
            proto::WatchEventsRequest {
                categories: vec![
                    proto::EventCategory::Route as i32,
                    proto::EventCategory::Session as i32,
                ],
                ..Default::default()
            },
        )))
        .await
        else {
            panic!("session admission must fail");
        };
        within_test_deadline(rib_actor).await.unwrap();

        assert_eq!(error.code(), tonic::Code::Unavailable);
        assert_eq!(error.message(), "peer manager unavailable");
        assert_eq!(route_events_tx.receiver_count(), 0);
        assert_eq!(service.watch_slots.0.available_permits(), 64);
        assert!(
            gather_text(&metrics).contains(
                "bgp_event_stream_subscribers{service=\"watch_events\",source=\"route\"} 0"
            )
        );
    }

    /// Load-bearing: leaking any earlier receiver or subscriber guard across
    /// the later EVPN reply drop makes its zero-count assertion red; restoring
    /// the EVPN reply mapping to `INTERNAL` makes the status red.
    #[tokio::test]
    async fn watch_events_releases_earlier_admissions_when_evpn_reply_drops() {
        let (rib_tx, mut rib_rx) = tokio::sync::mpsc::channel(2);
        let (peer_tx, mut peer_rx) = tokio::sync::mpsc::channel(2);
        let (route_events_tx, _) = broadcast::channel(1);
        let (session_events_tx, _) = broadcast::channel(1);
        let (policy_events_tx, _) = broadcast::channel(1);

        let route_events_for_actor = route_events_tx.clone();
        let rib_actor = tokio::spawn(async move {
            match rib_rx.recv().await.expect("route watch admission") {
                RibUpdate::SubscribeRouteEvents { reply } => {
                    let _ = reply.send(route_events_for_actor.subscribe());
                }
                _ => panic!("expected route watch admission"),
            }
            match rib_rx.recv().await.expect("EVPN watch admission") {
                RibUpdate::SubscribeEvpnRouteEvents { reply } => drop(reply),
                _ => panic!("expected EVPN watch admission"),
            }
        });

        let session_events_for_actor = session_events_tx.clone();
        let policy_events_for_actor = policy_events_tx.clone();
        let peer_actor = tokio::spawn(async move {
            match peer_rx.recv().await.expect("session watch admission") {
                PeerManagerCommand::SubscribeSessionEvents { reply } => {
                    let _ = reply.send(session_events_for_actor.subscribe());
                }
                _ => panic!("expected session watch admission"),
            }
            match peer_rx.recv().await.expect("policy watch admission") {
                PeerManagerCommand::SubscribePolicyEvents { reply } => {
                    let _ = reply.send(policy_events_for_actor.subscribe());
                }
                _ => panic!("expected policy watch admission"),
            }
        });

        let metrics = BgpMetrics::new();
        let service = event_service_with_metrics(rib_tx, peer_tx, &metrics);
        let Err(error) = within_test_deadline(service.watch_events(Request::new(
            proto::WatchEventsRequest {
                categories: vec![
                    proto::EventCategory::Route as i32,
                    proto::EventCategory::Session as i32,
                    proto::EventCategory::Policy as i32,
                    proto::EventCategory::Evpn as i32,
                ],
                ..Default::default()
            },
        )))
        .await
        else {
            panic!("EVPN admission must fail");
        };
        within_test_deadline(rib_actor).await.unwrap();
        within_test_deadline(peer_actor).await.unwrap();

        assert_eq!(error.code(), tonic::Code::Unavailable);
        assert_eq!(error.message(), "RIB manager dropped reply");
        for (source, receivers) in [
            ("route", route_events_tx.receiver_count()),
            ("session", session_events_tx.receiver_count()),
            ("policy", policy_events_tx.receiver_count()),
        ] {
            assert_eq!(receivers, 0, "{source} receiver leaked");
            assert!(
                gather_text(&metrics).contains(&format!(
                    "bgp_event_stream_subscribers{{service=\"watch_events\",source=\"{source}\"}} 0"
                )),
                "{source} subscriber gauge did not return to zero"
            );
        }
    }

    #[tokio::test]
    async fn route_event_bridge_emits_bgp_event() {
        let (rib_tx, events_tx) = spawn_fake_rib();
        let (peer_tx, _, _) = spawn_fake_peer_manager();
        let service = EventService::new(rib_tx, peer_tx);
        let response = service
            .watch_events(Request::new(proto::WatchEventsRequest::default()))
            .await
            .unwrap();
        let mut stream = response.into_inner();

        events_tx
            .send(Arc::new(route_event(
                Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24)),
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            )))
            .unwrap();

        let event = stream.next().await.unwrap().unwrap();
        assert_eq!(event.category, proto::EventCategory::Route as i32);
        assert_eq!(event.event_type, proto::BgpEventType::RouteAdded as i32);
        assert_eq!(event.severity, proto::EventSeverity::Info as i32);
        assert_eq!(event.prefix, "203.0.113.0");
        assert_eq!(event.prefix_length, 24);
        let Some(proto::bgp_event::Payload::Route(route)) = event.payload else {
            panic!("expected route payload");
        };
        assert_eq!(route.event_id, 1);
    }

    #[test]
    fn route_bgp_event_contract_duplicates_common_fields() {
        let event = RouteEvent {
            event_id: 0,
            event_type: RouteEventType::BestChanged,
            prefix: Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24)),
            peer: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
            previous_peer: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
            target_peer: None,
            peer_scope: rustbgpd_rib::route::AspaContextId::DEFAULT,
            previous_peer_scope: rustbgpd_rib::route::AspaContextId::DEFAULT,
            target_peer_scope: rustbgpd_rib::route::AspaContextId::DEFAULT,
            timestamp_unix_ms: 123_000,
            path_id: 42,
            reason: String::new(),
        };

        let bgp_event = route_event_to_bgp_event(event);

        assert_eq!(bgp_event.timestamp_unix_ms, 123_000);
        assert_eq!(bgp_event.category, proto::EventCategory::Route as i32);
        assert_eq!(
            bgp_event.event_type,
            proto::BgpEventType::RouteBestChanged as i32
        );
        assert_eq!(bgp_event.severity, proto::EventSeverity::Info as i32);
        assert_eq!(bgp_event.peer_address, "10.0.0.1");
        assert_eq!(bgp_event.previous_peer_address, "10.0.0.2");
        assert_eq!(bgp_event.prefix, "203.0.113.0");
        assert_eq!(bgp_event.prefix_length, 24);
        assert_eq!(bgp_event.afi_safi, proto::AddressFamily::Ipv4Unicast as i32);
        assert_eq!(bgp_event.summary, "route best changed 203.0.113.0/24");

        let Some(proto::bgp_event::Payload::Route(route)) = bgp_event.payload else {
            panic!("expected route payload");
        };
        assert_eq!(route.peer_address, bgp_event.peer_address);
        assert_eq!(route.previous_peer_address, bgp_event.previous_peer_address);
        assert_eq!(route.path_id, 42);
    }

    #[test]
    fn policy_filtered_route_event_carries_target_peer() {
        let event = RouteEvent {
            event_id: 7,
            event_type: RouteEventType::PolicyFiltered,
            prefix: Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24)),
            peer: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
            previous_peer: None,
            target_peer: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
            peer_scope: rustbgpd_rib::route::AspaContextId::DEFAULT,
            previous_peer_scope: rustbgpd_rib::route::AspaContextId::DEFAULT,
            target_peer_scope: rustbgpd_rib::route::AspaContextId::DEFAULT,
            timestamp_unix_ms: 123_000,
            path_id: 9,
            reason: "policy_denied".to_string(),
        };

        let bgp_event = route_event_to_bgp_event(event);

        assert_eq!(
            bgp_event.event_type,
            proto::BgpEventType::RoutePolicyFiltered as i32
        );
        assert_eq!(bgp_event.peer_address, "10.0.0.1");
        assert_eq!(bgp_event.target_peer_address, "10.0.0.2");
        assert!(bgp_event.summary.contains("policy_denied"));
        let Some(proto::bgp_event::Payload::Route(route)) = bgp_event.payload else {
            panic!("expected route payload");
        };
        assert_eq!(route.target_peer_address, "10.0.0.2");
        assert_eq!(route.reason, "policy_denied");
    }

    #[test]
    fn evpn_bgp_event_contract_uses_l2vpn_payload() {
        let peer1 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let peer2 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let bgp_event = evpn_event_to_bgp_event(&evpn_event(
            RouteEventType::BestChanged,
            Some(peer2),
            Some(peer1),
        ));

        assert_eq!(bgp_event.timestamp_unix_ms, 123_000);
        assert_eq!(bgp_event.category, proto::EventCategory::Evpn as i32);
        assert_eq!(
            bgp_event.event_type,
            proto::BgpEventType::EvpnRouteBestChanged as i32
        );
        assert_eq!(bgp_event.peer_address, peer2.to_string());
        assert_eq!(bgp_event.previous_peer_address, peer1.to_string());
        assert_eq!(bgp_event.afi_safi, proto::AddressFamily::L2vpnEvpn as i32);
        assert!(bgp_event.summary.contains("EVPN route best changed"));
        let Some(proto::bgp_event::Payload::Evpn(evpn)) = bgp_event.payload else {
            panic!("expected EVPN payload");
        };
        assert_eq!(evpn.route_type, 2);
        assert_eq!(evpn.rd, "65000:100");
        assert!(evpn.route.is_some());
        assert!(evpn.previous_route.is_some());
    }

    #[tokio::test]
    async fn dataplane_category_filter_does_not_subscribe_route_or_session_events() {
        let (rib_tx, route_events_tx) = spawn_fake_rib();
        let (peer_tx, session_events_tx, _policy_events_tx) = spawn_fake_peer_manager();
        let service = EventService::new(rib_tx, peer_tx);
        let response = service
            .watch_events(Request::new(proto::WatchEventsRequest {
                categories: vec![proto::EventCategory::Dataplane as i32],
                event_types: vec![proto::BgpEventType::DataplaneStatusChanged as i32],
                ..Default::default()
            }))
            .await
            .unwrap();

        assert_eq!(route_events_tx.receiver_count(), 0);
        assert_eq!(session_events_tx.receiver_count(), 0);
        drop(response);
    }

    #[tokio::test]
    async fn incompatible_live_filter_fails_before_subscribing() {
        let (rib_tx, route_events) = spawn_fake_rib();
        let (peer_tx, session_events, _) = spawn_fake_peer_manager();
        let service = EventService::new(rib_tx, peer_tx);
        let request = proto::WatchEventsRequest {
            categories: vec![proto::EventCategory::Session as i32],
            event_types: vec![proto::BgpEventType::RouteAdded as i32],
            ..Default::default()
        };
        let Err(status) = service.watch_events(Request::new(request)).await else {
            panic!("incompatible filter accepted");
        };
        assert_eq!(status.code(), tonic::Code::InvalidArgument);
        assert_eq!(route_events.receiver_count(), 0);
        assert_eq!(session_events.receiver_count(), 0);
    }

    #[tokio::test]
    async fn mixed_live_filter_subscribes_only_to_intersection() {
        let (rib_tx, route_events) = spawn_fake_rib();
        let (peer_tx, session_events, _) = spawn_fake_peer_manager();
        let service = EventService::new(rib_tx, peer_tx);
        let response = service
            .watch_events(Request::new(proto::WatchEventsRequest {
                categories: vec![
                    proto::EventCategory::Route as i32,
                    proto::EventCategory::Session as i32,
                ],
                event_types: vec![proto::BgpEventType::RouteAdded as i32],
                ..Default::default()
            }))
            .await
            .unwrap();
        assert_eq!(route_events.receiver_count(), 1);
        assert_eq!(session_events.receiver_count(), 0);
        drop(response);
    }

    #[tokio::test]
    async fn evpn_event_bridge_emits_bgp_event() {
        let (rib_tx, evpn_events_tx) = spawn_fake_evpn_rib();
        let (peer_tx, _, _) = spawn_fake_peer_manager();
        let service = EventService::new(rib_tx, peer_tx);
        let response = service
            .watch_events(Request::new(proto::WatchEventsRequest {
                categories: vec![proto::EventCategory::Evpn as i32],
                event_types: vec![proto::BgpEventType::EvpnRouteAdded as i32],
                ..Default::default()
            }))
            .await
            .unwrap();
        let mut stream = response.into_inner();

        evpn_events_tx
            .send(Arc::new(evpn_event(
                RouteEventType::Added,
                Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
                None,
            )))
            .unwrap();

        let event = stream.next().await.unwrap().unwrap();
        assert_eq!(event.category, proto::EventCategory::Evpn as i32);
        assert_eq!(event.event_type, proto::BgpEventType::EvpnRouteAdded as i32);
        assert!(matches!(
            event.payload,
            Some(proto::bgp_event::Payload::Evpn(_))
        ));
    }

    #[tokio::test]
    async fn dataplane_subscriber_drop_stops_shared_poller() {
        let (rib_tx, _) = spawn_fake_rib();
        let (peer_tx, _, _) = spawn_fake_peer_manager();
        let service = EventService::new(rib_tx, peer_tx);
        let response = service
            .watch_events(Request::new(proto::WatchEventsRequest {
                categories: vec![proto::EventCategory::Dataplane as i32],
                ..Default::default()
            }))
            .await
            .unwrap();

        {
            let guard = service.dataplane_events.lock().unwrap();
            let tx = guard.as_ref().expect("dataplane poller should be active");
            assert_eq!(tx.receiver_count(), 1);
        }

        drop(response);
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            loop {
                if service.dataplane_events.lock().unwrap().is_none() {
                    break;
                }
                tokio::time::sleep(DATAPLANE_EVENT_POLL_INTERVAL).await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn dataplane_broadcaster_can_be_shared_across_services() {
        let shared = dataplane_event_broadcaster();
        let (rib_tx_a, _) = spawn_fake_rib();
        let (peer_tx_a, _, _) = spawn_fake_peer_manager();
        let service_a = EventService::with_dataplane_snapshots_and_broadcaster(
            rib_tx_a,
            peer_tx_a,
            Arc::new(Vec::new),
            FibRouteSnapshotReader::default(),
            shared.clone(),
        );
        let (rib_tx_b, _) = spawn_fake_rib();
        let (peer_tx_b, _, _) = spawn_fake_peer_manager();
        let service_b = EventService::with_dataplane_snapshots_and_broadcaster(
            rib_tx_b,
            peer_tx_b,
            Arc::new(Vec::new),
            FibRouteSnapshotReader::default(),
            shared.clone(),
        );

        let response_a = service_a
            .watch_events(Request::new(proto::WatchEventsRequest {
                categories: vec![proto::EventCategory::Dataplane as i32],
                ..Default::default()
            }))
            .await
            .unwrap();
        let response_b = service_b
            .watch_events(Request::new(proto::WatchEventsRequest {
                categories: vec![proto::EventCategory::Dataplane as i32],
                ..Default::default()
            }))
            .await
            .unwrap();

        {
            let guard = shared.lock().unwrap();
            let tx = guard
                .as_ref()
                .expect("shared dataplane poller should exist");
            assert_eq!(tx.receiver_count(), 2);
        }

        drop(response_a);
        drop(response_b);
    }

    #[tokio::test]
    async fn dataplane_summary_includes_change_immediately_after_admission() {
        let blackholes = Arc::new(Mutex::new(Vec::<proto::BlackholeDiscard>::new()));
        let (fib_routes, fib_rx) =
            tokio::sync::watch::channel(crate::rib_service::FibRouteSnapshot::default());
        let blackholes_for_service = blackholes.clone();
        let (rib_tx, _) = spawn_fake_rib();
        let (peer_tx, _, _) = spawn_fake_peer_manager();
        let service = EventService::with_dataplane_snapshots(
            rib_tx,
            peer_tx,
            Arc::new(move || blackholes_for_service.lock().unwrap().clone()),
            FibRouteSnapshotReader::new(fib_rx),
        );
        let response = service
            .watch_events(Request::new(proto::WatchEventsRequest {
                categories: vec![proto::EventCategory::Dataplane as i32],
                ..Default::default()
            }))
            .await
            .unwrap();
        let mut stream = response.into_inner();

        // No yield between watch admission and a lasting change. A spawned
        // poller that has not taken its baseline yet would swallow this update.
        fib_routes.send_replace(crate::rib_service::FibRouteSnapshot::new(Arc::new(
            crate::fib_status::FibStatusRows::from(vec![
                fib_status(proto::FibRouteState::Installed),
                fib_status(proto::FibRouteState::Failed),
            ]),
        )));

        let event = tokio::time::timeout(std::time::Duration::from_secs(1), stream.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(event.category, proto::EventCategory::Dataplane as i32);
        assert_eq!(
            event.event_type,
            proto::BgpEventType::DataplaneStatusChanged as i32
        );
        assert_eq!(event.severity, proto::EventSeverity::Warning as i32);
        assert_eq!(
            event.summary,
            "dataplane fib status changed: installed=1 rejected=0 failed=1"
        );
        let Some(proto::bgp_event::Payload::Dataplane(payload)) = event.payload else {
            panic!("expected dataplane payload");
        };
        assert_eq!(payload.source, "fib");
        assert_eq!(payload.installed, 1);
        assert_eq!(payload.failed, 1);
    }

    #[tokio::test]
    async fn dataplane_route_events_filter_by_type_peer_and_prefix() {
        let (rib_tx, _) = spawn_fake_rib();
        let (peer_tx, _, _) = spawn_fake_peer_manager();
        let route_tx = BridgeEvents::new(2);
        let metrics = BgpMetrics::new();
        let service = EventService::with_dataplane_snapshots_broadcaster_and_metrics(
            rib_tx,
            peer_tx,
            Arc::new(Vec::new),
            FibRouteSnapshotReader::default(),
            dataplane_event_broadcaster(),
            Some(route_tx.clone()),
            None,
            WatchEventSlots::default(),
            metrics.clone(),
        );
        let response = service
            .watch_events(Request::new(proto::WatchEventsRequest {
                categories: vec![proto::EventCategory::Dataplane as i32],
                event_types: vec![proto::BgpEventType::DataplaneRouteInstalled as i32],
                neighbor_address: "10.0.0.1".to_string(),
                afi_safi: proto::AddressFamily::Ipv4Unicast as i32,
                prefix: "203.0.113.0".to_string(),
                prefix_length: 24,
            }))
            .await
            .unwrap();
        let mut stream = response.into_inner();

        route_tx.record_gap(3);
        route_tx.publish(dataplane_route_event(
            proto::BgpEventType::DataplaneRouteWithdrawn,
            "203.0.113.0",
            24,
            "10.0.0.1",
        ));
        route_tx.publish(dataplane_route_event(
            proto::BgpEventType::DataplaneRouteInstalled,
            "203.0.113.0",
            24,
            "10.0.0.2",
        ));
        route_tx.publish(dataplane_route_event(
            proto::BgpEventType::DataplaneRouteInstalled,
            "203.0.113.0",
            24,
            "10.0.0.1",
        ));

        let warning = tokio::time::timeout(std::time::Duration::from_secs(1), stream.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(
            warning.payload,
            stream_lag_bgp_event(proto::EventCategory::Dataplane, 1).payload
        );
        let bridge = stream.next().await.unwrap().unwrap();
        assert_eq!(
            bridge.summary,
            "dataplane_route event bridge lagged; missed 3 event(s)"
        );
        assert!(gather_text(&metrics).contains(
            "bgp_event_stream_lagged_total{service=\"watch_events\",source=\"dataplane_route\"} 1"
        ));
        let event = tokio::time::timeout(std::time::Duration::from_secs(1), stream.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(
            event.event_type,
            proto::BgpEventType::DataplaneRouteInstalled as i32
        );
        assert_eq!(event.peer_address, "10.0.0.1");
        assert_eq!(event.prefix, "203.0.113.0");
        let Some(proto::bgp_event::Payload::DataplaneRoute(payload)) = event.payload else {
            panic!("expected dataplane route payload");
        };
        assert_eq!(payload.source, "fib");
        assert_eq!(payload.table_name, "blue");
    }

    fn bfd_bgp_event(event_type: proto::BgpEventType, peer: &str) -> proto::BgpEvent {
        proto::BgpEvent {
            timestamp_unix_ms: 0,
            category: proto::EventCategory::Bfd as i32,
            event_type: event_type as i32,
            severity: proto::EventSeverity::Info as i32,
            peer_address: peer.to_string(),
            previous_peer_address: String::new(),
            prefix: String::new(),
            prefix_length: 0,
            afi_safi: proto::AddressFamily::Unspecified as i32,
            summary: format!("bfd {peer}"),
            target_peer_address: String::new(),
            payload: Some(proto::bgp_event::Payload::Bfd(proto::BfdSessionEvent {
                event_type: event_type as i32,
                peer_address: peer.to_string(),
                peer_interface: String::new(),
                timestamp_unix_ms: 0,
                old_state: proto::BfdSessionState::Down as i32,
                new_state: proto::BfdSessionState::Up as i32,
                diagnostic: "none".to_string(),
                reason: String::new(),
            })),
        }
    }

    #[tokio::test]
    async fn bfd_events_stream_filtered_by_category_and_peer() {
        let (rib_tx, _) = spawn_fake_rib();
        let (peer_tx, _, _) = spawn_fake_peer_manager();
        let bfd_tx = BridgeEvents::new(2);
        bfd_tx.record_gap(9); // Before the watch: not this subscriber's loss.
        let service = EventService::with_dataplane_snapshots_broadcaster_and_metrics(
            rib_tx,
            peer_tx,
            Arc::new(Vec::new),
            FibRouteSnapshotReader::default(),
            dataplane_event_broadcaster(),
            None,
            Some(bfd_tx.clone()),
            WatchEventSlots::default(),
            BgpMetrics::new(),
        );
        let response = service
            .watch_events(Request::new(proto::WatchEventsRequest {
                categories: vec![proto::EventCategory::Bfd as i32],
                event_types: vec![],
                neighbor_address: "10.0.0.1".to_string(),
                afi_safi: proto::AddressFamily::Unspecified as i32,
                prefix: String::new(),
                prefix_length: 0,
            }))
            .await
            .unwrap();
        let mut stream = response.into_inner();

        bfd_tx.record_gap(7);
        // Wrong peer — filtered out.
        bfd_tx.publish(bfd_bgp_event(proto::BgpEventType::BfdSessionUp, "10.0.0.2"));
        // Matching peer — delivered.
        bfd_tx.publish(bfd_bgp_event(proto::BgpEventType::BfdSessionUp, "10.0.0.1"));

        let warning = tokio::time::timeout(std::time::Duration::from_secs(1), stream.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(
            warning.summary,
            "bfd event bridge lagged; missed 7 event(s)"
        );
        let Some(proto::bgp_event::Payload::StreamLag(gap)) = warning.payload else {
            panic!("missing bridge gap")
        };
        assert_eq!(gap.missed_count, 7);
        let event = tokio::time::timeout(std::time::Duration::from_secs(1), stream.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(event.category, proto::EventCategory::Bfd as i32);
        assert_eq!(event.event_type, proto::BgpEventType::BfdSessionUp as i32);
        assert_eq!(event.peer_address, "10.0.0.1");
        let Some(proto::bgp_event::Payload::Bfd(payload)) = event.payload else {
            panic!("expected bfd payload");
        };
        assert_eq!(payload.new_state, proto::BfdSessionState::Up as i32);

        // The next gap excludes both the pre-watch loss and the first warning.
        bfd_tx.record_gap(2);
        bfd_tx.publish(bfd_bgp_event(proto::BgpEventType::BfdSessionUp, "10.0.0.1"));
        let warning = stream.next().await.unwrap().unwrap();
        let Some(proto::bgp_event::Payload::StreamLag(gap)) = warning.payload else {
            panic!("missing second bridge gap")
        };
        assert_eq!(gap.missed_count, 2);
        assert_eq!(
            stream.next().await.unwrap().unwrap().peer_address,
            "10.0.0.1"
        );
    }

    #[tokio::test]
    async fn dataplane_aggregate_stream_filters_events_and_reports_lag() {
        let (rib_tx, _) = spawn_fake_rib();
        let (peer_tx, _, _) = spawn_fake_peer_manager();
        let metrics = BgpMetrics::new();
        let service = EventService::with_dataplane_snapshots_broadcaster_and_metrics(
            rib_tx,
            peer_tx,
            Arc::new(Vec::new),
            FibRouteSnapshotReader::default(),
            dataplane_event_broadcaster(),
            None,
            None,
            WatchEventSlots::default(),
            metrics.clone(),
        );
        let response = service
            .watch_events(Request::new(proto::WatchEventsRequest {
                categories: vec![proto::EventCategory::Dataplane as i32],
                event_types: vec![proto::BgpEventType::DataplaneStatusChanged as i32],
                ..Default::default()
            }))
            .await
            .unwrap();
        let mut stream = response.into_inner();
        let dataplane_event = |event_type: proto::BgpEventType, summary: &str| proto::BgpEvent {
            category: proto::EventCategory::Dataplane as i32,
            event_type: event_type as i32,
            summary: summary.to_string(),
            ..Default::default()
        };
        let tx = service
            .dataplane_events
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .clone();
        tx.send(dataplane_event(
            proto::BgpEventType::DataplaneRouteInstalled,
            "wrong type",
        ))
        .unwrap();
        tx.send(dataplane_event(
            proto::BgpEventType::DataplaneStatusChanged,
            "matching",
        ))
        .unwrap();
        let event = within_test_deadline(stream.next()).await.unwrap().unwrap();
        assert_eq!(event.summary, "matching");
        for index in 0..20 {
            tx.send(dataplane_event(
                proto::BgpEventType::DataplaneStatusChanged,
                &format!("lag {index}"),
            ))
            .unwrap();
        }
        let lag = within_test_deadline(stream.next()).await.unwrap().unwrap();
        assert_eq!(lag.category, proto::EventCategory::Dataplane as i32);
        assert_eq!(lag.event_type, proto::BgpEventType::StreamLagged as i32);
        let Some(proto::bgp_event::Payload::StreamLag(payload)) = lag.payload else {
            panic!("expected stream lag payload");
        };
        assert_eq!(
            payload.source_category,
            proto::EventCategory::Dataplane as i32
        );
        assert_eq!(payload.missed_count, 4);
        assert!(gather_text(&metrics).contains(
            "bgp_event_stream_lagged_total{service=\"watch_events\",source=\"dataplane\"} 4"
        ));
    }

    #[tokio::test]
    async fn bfd_events_not_in_default_route_session_stream() {
        let (rib_tx, _) = spawn_fake_rib();
        let (peer_tx, _, _) = spawn_fake_peer_manager();
        let bfd_tx = BridgeEvents::new(16);
        let service = EventService::with_dataplane_snapshots_broadcaster_and_metrics(
            rib_tx,
            peer_tx,
            Arc::new(Vec::new),
            FibRouteSnapshotReader::default(),
            dataplane_event_broadcaster(),
            None,
            Some(bfd_tx.clone()),
            WatchEventSlots::default(),
            BgpMetrics::new(),
        );
        // Default request (no categories) = route + session only; BFD opt-in.
        let response = service
            .watch_events(Request::new(proto::WatchEventsRequest::default()))
            .await
            .unwrap();
        let mut stream = response.into_inner();
        bfd_tx.publish(bfd_bgp_event(proto::BgpEventType::BfdSessionUp, "10.0.0.1"));
        // The BFD event must not leak into the default stream.
        let result =
            tokio::time::timeout(std::time::Duration::from_millis(300), stream.next()).await;
        assert!(result.is_err(), "BFD event leaked into the default stream");
    }

    /// LAN-1014: on a daemon whose FIB/BFD subsystem never spawns (fixed at
    /// startup — reload and CRUD both answer restart-required), the daemon
    /// wires 1-slot placeholder rings into `ServeConfig` instead of the full
    /// 4096/1024-slot rings. A subscriber arriving before (or without) the
    /// subsystem must still get an open, functional stream: pending while
    /// silent, delivering if a publisher ever sends.
    #[tokio::test]
    async fn bfd_watch_on_one_slot_placeholder_ring_stays_open_and_delivers() {
        let (rib_tx, _) = spawn_fake_rib();
        let (peer_tx, _, _) = spawn_fake_peer_manager();
        let bfd_tx = BridgeEvents::new(1);
        let fib_route_tx = BridgeEvents::new(1);
        let service = EventService::with_dataplane_snapshots_broadcaster_and_metrics(
            rib_tx,
            peer_tx,
            Arc::new(Vec::new),
            FibRouteSnapshotReader::default(),
            dataplane_event_broadcaster(),
            Some(fib_route_tx),
            Some(bfd_tx.clone()),
            WatchEventSlots::default(),
            BgpMetrics::new(),
        );
        let response = service
            .watch_events(Request::new(proto::WatchEventsRequest {
                categories: vec![proto::EventCategory::Bfd as i32],
                event_types: vec![],
                neighbor_address: String::new(),
                afi_safi: proto::AddressFamily::Unspecified as i32,
                prefix: String::new(),
                prefix_length: 0,
            }))
            .await
            .unwrap();
        let mut stream = response.into_inner();

        // No publisher: the stream stays open (pending), it does not end.
        let idle = tokio::time::timeout(std::time::Duration::from_millis(300), stream.next()).await;
        assert!(
            idle.is_err(),
            "BFD stream on a placeholder ring must stay pending, got {idle:?}"
        );

        // A publisher on the 1-slot ring still reaches the subscriber.
        bfd_tx.publish(bfd_bgp_event(proto::BgpEventType::BfdSessionUp, "10.0.0.1"));
        let event = tokio::time::timeout(std::time::Duration::from_secs(1), stream.next())
            .await
            .expect("event on placeholder ring must be delivered")
            .unwrap()
            .unwrap();
        assert_eq!(event.category, proto::EventCategory::Bfd as i32);
    }

    /// LAN-1014 structural pin: tokio broadcast allocates its slot array at
    /// construction, and each slot embeds an `Option<BgpEvent>` payload
    /// (prost oneof sized by its largest variant). Shrinking the never-used
    /// FIB (4096-slot) and BFD (1024-slot) proto rings to 1-slot placeholders
    /// removes 4095 + 1023 = 5118 slots of eager payload capacity per daemon:
    /// 5118 × 1016 B = 5,199,888 B of slot payload, before per-slot metadata.
    /// The boxed optional Prefix-SID and SMET views add 32 B to the earlier
    /// 944 B layout: 64 B across unused placeholders, or 163,840 B with both
    /// actors enabled. SMET adds 16 B per slot instead of 160 B unboxed.
    /// Removing the envelope `event_id` took 16 B back out of each slot, and
    /// the envelope's typed `timestamp_unix_ms` added 8 B.
    /// The two event-time EVPN interface strings add 48 B per slot. Removing
    /// the envelope and payload decimal-string `timestamp` fields (each
    /// payload gaining an 8 B `timestamp_unix_ms` instead) took 40 B out.
    /// The additive `stale` and `llgr_stale` booleans on `EvpnRouteEntry` add
    /// 8 B to each of the two inline `Option<EvpnRouteEntry>` payloads (16 B
    /// per slot, 976 -> 992 B). The entries' `peer_interface` strings add 24 B
    /// to each (48 B per slot, 992 -> 1040 B).
    /// Populated views allocate their boxes and retained attribute data
    /// outside this payload.
    #[test]
    fn watch_events_ring_slot_payload_size_pin() {
        assert_eq!(std::mem::size_of::<Option<proto::BgpEvent>>(), 1040);
    }

    #[test]
    fn dataplane_summaries_count_blackhole_and_fib_states() {
        let summaries = dataplane_summaries(
            &[
                blackhole_status(proto::BlackholeDiscardState::Installed),
                blackhole_status(proto::BlackholeDiscardState::Rejected),
            ],
            &crate::fib_status::FibStatusRows::from(vec![
                fib_status(proto::FibRouteState::Installed),
                fib_status(proto::FibRouteState::Installed),
                fib_status(proto::FibRouteState::Failed),
            ]),
        );

        assert_eq!(
            summaries,
            vec![
                DataplaneSummary {
                    source: "blackhole",
                    installed: 1,
                    rejected: 1,
                    failed: 0,
                },
                DataplaneSummary {
                    source: "fib",
                    installed: 2,
                    rejected: 0,
                    failed: 1,
                },
            ]
        );
    }

    #[tokio::test]
    async fn filters_compose_for_route_events() {
        let (rib_tx, events_tx) = spawn_fake_rib();
        let (peer_tx, _, _) = spawn_fake_peer_manager();
        let service = EventService::new(rib_tx, peer_tx);
        let response = service
            .watch_events(Request::new(proto::WatchEventsRequest {
                categories: vec![proto::EventCategory::Route as i32],
                event_types: vec![proto::BgpEventType::RouteAdded as i32],
                neighbor_address: "10.0.0.1".to_string(),
                afi_safi: proto::AddressFamily::Ipv4Unicast as i32,
                prefix: "203.0.113.0".to_string(),
                prefix_length: 24,
            }))
            .await
            .unwrap();
        let mut stream = response.into_inner();

        events_tx
            .send(Arc::new(route_event(
                Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24)),
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            )))
            .unwrap();
        events_tx
            .send(Arc::new(route_event(
                Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24)),
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            )))
            .unwrap();
        events_tx
            .send(Arc::new(route_event(
                Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24)),
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            )))
            .unwrap();

        let event = stream.next().await.unwrap().unwrap();
        assert_eq!(event.prefix, "203.0.113.0");
        assert_eq!(event.peer_address, "10.0.0.1");
    }

    #[tokio::test]
    async fn route_and_session_category_filters_do_not_cross_match() {
        let (rib_tx, _) = spawn_fake_rib();
        let (peer_tx, session_events_tx, _) = spawn_fake_peer_manager();
        let service = EventService::new(rib_tx, peer_tx);
        let response = service
            .watch_events(Request::new(proto::WatchEventsRequest {
                categories: vec![proto::EventCategory::Session as i32],
                event_types: vec![proto::BgpEventType::SessionEstablished as i32],
                neighbor_address: "10.0.0.1".to_string(),
                ..Default::default()
            }))
            .await
            .unwrap();
        let mut stream = response.into_inner();

        session_events_tx
            .send(Arc::new(session_event(
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                SessionLifecycleEventType::Established,
            )))
            .unwrap();
        session_events_tx
            .send(Arc::new(session_event(
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                SessionLifecycleEventType::Established,
            )))
            .unwrap();

        let event = stream.next().await.unwrap().unwrap();
        assert_eq!(event.category, proto::EventCategory::Session as i32);
        assert_eq!(
            event.event_type,
            proto::BgpEventType::SessionEstablished as i32
        );
        assert_eq!(event.peer_address, "10.0.0.1");
        assert!(matches!(
            event.payload,
            Some(proto::bgp_event::Payload::Session(_))
        ));
    }

    #[tokio::test]
    async fn notification_event_bridge_emits_bgp_event() {
        let (rib_tx, _) = spawn_fake_rib();
        let (peer_tx, session_events_tx, _) = spawn_fake_peer_manager();
        let service = EventService::new(rib_tx, peer_tx);
        let response = service
            .watch_events(Request::new(proto::WatchEventsRequest {
                categories: vec![proto::EventCategory::Session as i32],
                event_types: vec![proto::BgpEventType::NotificationSent as i32],
                neighbor_address: "10.0.0.1".to_string(),
                ..Default::default()
            }))
            .await
            .unwrap();
        let mut stream = response.into_inner();

        session_events_tx
            .send(Arc::new(notification_event(
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                SessionNotificationEventType::Sent,
            )))
            .unwrap();
        session_events_tx
            .send(Arc::new(notification_event(
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                SessionNotificationEventType::Sent,
            )))
            .unwrap();

        let event = stream.next().await.unwrap().unwrap();
        assert_eq!(event.category, proto::EventCategory::Session as i32);
        assert_eq!(
            event.event_type,
            proto::BgpEventType::NotificationSent as i32
        );
        assert_eq!(event.severity, proto::EventSeverity::Warning as i32);
        assert_eq!(event.peer_address, "10.0.0.1");
        let Some(proto::bgp_event::Payload::Notification(notification)) = event.payload else {
            panic!("expected notification payload");
        };
        assert_eq!(notification.direction, "sent");
        assert_eq!(notification.code, 6);
        assert_eq!(notification.subcode, 7);
        assert_eq!(notification.description, "Connection Collision Resolution");
    }

    #[tokio::test]
    async fn list_session_events_returns_bgp_event_history() {
        let peer1 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let peer2 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let peer_tx = spawn_fake_peer_manager_with_history(vec![
            lifecycle_event(peer1, SessionLifecycleEventType::PeerEnabled),
            lifecycle_event(peer2, SessionLifecycleEventType::PeerDisabled),
            lifecycle_event(peer1, SessionLifecycleEventType::PeerDisabled),
        ]);
        let (rib_tx, _) = spawn_fake_rib();
        let service = EventService::new(rib_tx, peer_tx);

        let response = service
            .list_session_events(Request::new(proto::ListSessionEventsRequest {
                neighbor_address: peer1.to_string(),
                event_types: vec![proto::BgpEventType::PeerDisabled as i32],
                limit: 10,
            }))
            .await
            .unwrap()
            .into_inner();

        assert_eq!(response.events.len(), 1);
        let event = &response.events[0];
        assert_eq!(event.category, proto::EventCategory::Session as i32);
        assert_eq!(event.event_type, proto::BgpEventType::PeerDisabled as i32);
        assert_eq!(event.peer_address, peer1.to_string());
        assert!(matches!(
            event.payload,
            Some(proto::bgp_event::Payload::Session(_))
        ));
        // The eviction state is history-wide, not narrowed by the filter.
        assert_eq!(response.evicted_total, 7);
        assert_eq!(response.oldest_retained_unix_ms, 1_700_000_000_000);
    }

    fn replacement_roster() -> crate::import_roster::ImportRosterPublisher {
        use crate::import_roster::{ImportRosterPeer, test_support::publisher};
        publisher(
            vec![ImportRosterPeer {
                key: crate::peer_types::PeerKey::new(
                    "fe80::1".parse().unwrap(),
                    Some("eth1".into()),
                    None,
                ),
                session_id: 2,
                publication: tokio::sync::watch::channel(None).1,
                rib_peer: rustbgpd_transport::RibPeerSlot::default(),
            }],
            Vec::new(),
        )
    }

    #[tokio::test]
    async fn watch_events_scoped_neighbor_filter_waits_for_startup_roster() {
        use crate::health_probe::DaemonGate;
        use crate::import_roster::{ImportRosterPeer, ImportRosterPublisher};

        let (rib_tx, _) = spawn_fake_rib();
        let (peer_tx, _, _) = spawn_fake_peer_manager();
        let mut roster = ImportRosterPublisher::new();
        roster.publish(Vec::new(), Vec::new().into());
        let gate = DaemonGate::new();
        gate.arm_initial_roster();
        let service = EventService::new(rib_tx, peer_tx)
            .with_peer_roster(roster.reader())
            .with_initial_roster_gate(gate.clone());
        let scoped = |address: &str| {
            Request::new(proto::WatchEventsRequest {
                neighbor_address: address.to_string(),
                categories: vec![proto::EventCategory::Route as i32],
                ..Default::default()
            })
        };

        let status = service
            .watch_events(scoped("fe80::1%eth1"))
            .await
            .map(drop)
            .expect_err("scoped selector must wait for the startup roster");
        assert_eq!(status.code(), tonic::Code::Unavailable);

        // Malformed selectors keep their validation answer during startup.
        let status = service
            .watch_events(scoped("fe80::1"))
            .await
            .map(drop)
            .expect_err("bare link-local selector stays invalid");
        assert_eq!(status.code(), tonic::Code::InvalidArgument);

        // General and unscoped watches remain admitted during startup.
        drop(
            service
                .watch_events(Request::new(watch_event_request(
                    WatchEventAdmission::Route,
                )))
                .await
                .unwrap(),
        );
        drop(service.watch_events(scoped("192.0.2.1")).await.unwrap());

        roster.publish(
            vec![ImportRosterPeer {
                key: crate::peer_types::PeerKey::new(
                    "fe80::1".parse().unwrap(),
                    Some("eth1".into()),
                    None,
                ),
                session_id: 1,
                publication: tokio::sync::watch::channel(None).1,
                rib_peer: rustbgpd_transport::RibPeerSlot::default(),
            }],
            Vec::new().into(),
        );
        // A conflicting scope stays retryable until registration completes.
        let status = service
            .watch_events(scoped("fe80::1%eth0"))
            .await
            .map(drop)
            .expect_err("conflicting scope waits for roster registration");
        assert_eq!(status.code(), tonic::Code::Unavailable);
        gate.complete_initial_roster();

        drop(service.watch_events(scoped("fe80::1%eth1")).await.unwrap());
        let status = service
            .watch_events(scoped("fe80::1%eth0"))
            .await
            .map(drop)
            .expect_err("a scope configured on another interface is not found");
        assert_eq!(status.code(), tonic::Code::NotFound);
    }

    #[tokio::test]
    async fn retained_session_history_survives_scope_replacement() {
        let peer = "fe80::1".parse().unwrap();
        let roster = replacement_roster();
        let session = |interface: &str| {
            let mut event = lifecycle_event(peer, SessionLifecycleEventType::PeerRemoved);
            event.peer_label = Some(format!("fe80::1%{interface}"));
            event
        };
        let (rib_tx, _) = spawn_fake_rib();
        let service = EventService::new(
            rib_tx,
            spawn_fake_peer_manager_with_history(vec![session("eth0"), session("eth1")]),
        )
        .with_peer_roster(roster.reader());
        let response = service
            .list_session_events(Request::new(proto::ListSessionEventsRequest {
                neighbor_address: "fe80::1%eth0".into(),
                ..Default::default()
            }))
            .await
            .unwrap()
            .into_inner();
        let [event] = response.events.as_slice() else {
            panic!("only the retained eth0 event matches")
        };
        let Some(proto::bgp_event::Payload::Session(event)) = &event.payload else {
            panic!("session event")
        };
        assert_eq!(event.peer_interface, "eth0");
        let error = service
            .list_session_events(Request::new(proto::ListSessionEventsRequest {
                neighbor_address: "fe80::1".into(),
                ..Default::default()
            }))
            .await
            .unwrap_err();
        assert_eq!(error.code(), tonic::Code::InvalidArgument);
        // Live selection still validates membership in the current roster.
        assert_eq!(
            service
                .watch_events(Request::new(proto::WatchEventsRequest {
                    neighbor_address: "fe80::1%eth0".into(),
                    ..Default::default()
                }))
                .await
                .err()
                .unwrap()
                .code(),
            tonic::Code::NotFound
        );
    }

    #[tokio::test]
    async fn retained_policy_history_survives_scope_replacement() {
        let peer = "fe80::1".parse().unwrap();
        let roster = replacement_roster();
        let policy = |interface: &str| {
            let mut event = policy_event(Some(peer));
            event.peer_label = Some(format!("fe80::1%{interface}"));
            event
        };
        let (rib_tx, _) = spawn_fake_rib();
        let service = EventService::new(
            rib_tx,
            spawn_fake_peer_manager_with_policy_history(vec![policy("eth0"), policy("eth1")]),
        )
        .with_peer_roster(roster.reader());
        let response = service
            .list_policy_events(Request::new(proto::ListPolicyEventsRequest {
                neighbor_address: "fe80::1%eth0".into(),
                ..Default::default()
            }))
            .await
            .unwrap()
            .into_inner();
        let [event] = response.events.as_slice() else {
            panic!("only the retained eth0 event matches")
        };
        let Some(proto::bgp_event::Payload::Policy(event)) = &event.payload else {
            panic!("policy event")
        };
        assert_eq!(event.peer_interface, "eth0");
        let error = service
            .list_policy_events(Request::new(proto::ListPolicyEventsRequest {
                neighbor_address: "fe80::1".into(),
                ..Default::default()
            }))
            .await
            .unwrap_err();
        assert_eq!(error.code(), tonic::Code::InvalidArgument);
    }

    #[tokio::test]
    async fn retained_evpn_history_matches_the_previous_scoped_peer() {
        let peer = "fe80::1".parse().unwrap();
        let mut changed = evpn_event(RouteEventType::BestChanged, Some(peer), Some(peer));
        changed.peer_interface = Some("eth1".into());
        changed.previous_peer_interface = Some("eth0".into());
        let mut sibling = evpn_event(RouteEventType::Added, Some(peer), None);
        sibling.peer_interface = Some("eth1".into());
        let rib_tx = spawn_fake_rib_with_evpn_history(vec![sibling, changed]);
        let (peer_tx, _, _) = spawn_fake_peer_manager();
        let roster = replacement_roster();
        let service = EventService::new(rib_tx, peer_tx).with_peer_roster(roster.reader());
        let response = service
            .list_evpn_events(Request::new(proto::ListEvpnEventsRequest {
                neighbor_address: "fe80::1%eth0".into(),
                ..Default::default()
            }))
            .await
            .unwrap()
            .into_inner();
        let [event] = response.events.as_slice() else {
            panic!("only the previous eth0 source matches")
        };
        let Some(proto::bgp_event::Payload::Evpn(event)) = &event.payload else {
            panic!("EVPN event")
        };
        assert_eq!(event.peer_interface, "eth1");
        assert_eq!(event.previous_peer_interface, "eth0");
        let error = service
            .list_evpn_events(Request::new(proto::ListEvpnEventsRequest {
                neighbor_address: "fe80::1".into(),
                ..Default::default()
            }))
            .await
            .unwrap_err();
        assert_eq!(error.code(), tonic::Code::InvalidArgument);
    }

    #[tokio::test]
    async fn retained_route_history_survives_scope_replacement() {
        use crate::proto::rib_service_server::RibService as _;
        let roster = replacement_roster();
        let (rib_tx, mut rib_rx) = tokio::sync::mpsc::channel(1);
        let (peer_tx, _, _) = spawn_fake_peer_manager();
        let service = crate::rib_service::RibService::new(rib_tx.clone()).with_known_peer_queries(
            crate::actor_read::KnownPeerQueries {
                peer_manager: peer_tx,
                operator_lane: None,
                rib: rib_tx,
                daemon_gate: crate::health_probe::DaemonGate::new(),
                roster: Some(roster.reader()),
            },
        );
        tokio::spawn(async move {
            let Some(RibUpdate::QueryRouteEventHistory {
                peer,
                peer_interface,
                reply,
                ..
            }) = rib_rx.recv().await
            else {
                panic!("history query")
            };
            assert_eq!(peer, Some("fe80::1".parse().unwrap()));
            assert_eq!(peer_interface.as_deref(), Some("eth0"));
            let prefix = Prefix::V4(Ipv4Prefix::new("203.0.113.0".parse().unwrap(), 24));
            let mut event = route_event(prefix, peer.unwrap());
            event.peer_scope = rustbgpd_rib::route::AspaContextId::intern_scoped(
                rustbgpd_wire::AspaValidationContext::default(),
                Some("eth0"),
            );
            reply.send(vec![event]).unwrap();
        });
        let response = service
            .list_route_events(Request::new(proto::ListRouteEventsRequest {
                neighbor_address: "fe80::1%eth0".into(),
                ..Default::default()
            }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(response.events[0].peer_interface, "eth0");
        let error = service
            .list_route_events(Request::new(proto::ListRouteEventsRequest {
                neighbor_address: "fe80::1".into(),
                ..Default::default()
            }))
            .await
            .unwrap_err();
        assert_eq!(error.code(), tonic::Code::InvalidArgument);
    }

    #[tokio::test]
    async fn list_session_events_rejects_route_event_type_filter() {
        let (rib_tx, _) = spawn_fake_rib();
        let peer_tx = spawn_fake_peer_manager_with_history(Vec::new());
        let service = EventService::new(rib_tx, peer_tx);

        let Err(err) = service
            .list_session_events(Request::new(proto::ListSessionEventsRequest {
                event_types: vec![proto::BgpEventType::RouteAdded as i32],
                ..Default::default()
            }))
            .await
        else {
            panic!("route event type should be rejected for session history");
        };
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    #[tokio::test]
    async fn list_policy_events_returns_bgp_event_history() {
        let peer1 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let peer2 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let peer_tx = spawn_fake_peer_manager_with_policy_history(vec![
            policy_event(Some(peer1)),
            policy_event(Some(peer2)),
            PolicyEvent {
                target: "route-map-audit".to_string(),
                ..policy_event(Some(peer1))
            },
        ]);
        let (rib_tx, _) = spawn_fake_rib();
        let service = EventService::new(rib_tx, peer_tx);

        let response = service
            .list_policy_events(Request::new(proto::ListPolicyEventsRequest {
                neighbor_address: peer1.to_string(),
                event_types: vec![proto::BgpEventType::PolicyChanged as i32],
                limit: 10,
            }))
            .await
            .unwrap()
            .into_inner();

        assert_eq!(response.events.len(), 2);
        assert!(
            response
                .events
                .iter()
                .all(|event| event.category == proto::EventCategory::Policy as i32)
        );
        assert_eq!(
            response.events[0].event_type,
            proto::BgpEventType::PolicyChanged as i32
        );
        assert_eq!(response.events[0].peer_address, peer1.to_string());
        let Some(proto::bgp_event::Payload::Policy(policy)) = response.events[1].payload.as_ref()
        else {
            panic!("expected policy payload");
        };
        assert_eq!(policy.target, "route-map-audit");
    }

    #[tokio::test]
    async fn list_policy_events_rejects_session_event_type_filter() {
        let (rib_tx, _) = spawn_fake_rib();
        let peer_tx = spawn_fake_peer_manager_with_policy_history(Vec::new());
        let service = EventService::new(rib_tx, peer_tx);

        let Err(err) = service
            .list_policy_events(Request::new(proto::ListPolicyEventsRequest {
                event_types: vec![proto::BgpEventType::SessionEstablished as i32],
                ..Default::default()
            }))
            .await
        else {
            panic!("session event type should be rejected for policy history");
        };
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    #[tokio::test]
    async fn list_evpn_events_returns_bgp_event_history() {
        let peer1 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let peer2 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let rib_tx = spawn_fake_rib_with_evpn_history(vec![
            evpn_event(RouteEventType::Added, Some(peer1), None),
            evpn_event(RouteEventType::BestChanged, Some(peer2), Some(peer1)),
        ]);
        let (peer_tx, _, _) = spawn_fake_peer_manager();
        let service = EventService::new(rib_tx, peer_tx);

        let response = service
            .list_evpn_events(Request::new(proto::ListEvpnEventsRequest {
                neighbor_address: peer1.to_string(),
                event_types: vec![proto::BgpEventType::EvpnRouteBestChanged as i32],
                route_type_filter: 2,
                rd_filter: "65000:100".to_string(),
                limit: 10,
                page_token: String::new(),
            }))
            .await
            .unwrap()
            .into_inner();

        assert_eq!(response.events.len(), 1);
        assert_eq!(response.next_page_token, "");
        let event = &response.events[0];
        assert_eq!(event.category, proto::EventCategory::Evpn as i32);
        assert_eq!(
            event.event_type,
            proto::BgpEventType::EvpnRouteBestChanged as i32
        );
        assert_eq!(event.previous_peer_address, peer1.to_string());
    }

    #[tokio::test]
    async fn list_evpn_events_bounds_limit_zero_and_pages_to_completion() {
        let peer = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let total = rustbgpd_rib::manager::EVPN_ROUTE_EVENT_HISTORY_MAX_PAGE_SIZE + 45;
        let history: Vec<_> = (0..total)
            .map(|idx| {
                let mut event = evpn_event(RouteEventType::Added, Some(peer), None);
                event.timestamp_unix_ms = i64::try_from(idx + 1).unwrap();
                event
            })
            .collect();
        let rib_tx = spawn_fake_rib_with_evpn_history(history);
        let (peer_tx, _, _) = spawn_fake_peer_manager();
        let service = EventService::new(rib_tx, peer_tx);

        let first = service
            .list_evpn_events(Request::new(proto::ListEvpnEventsRequest {
                limit: 0,
                ..Default::default()
            }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            first.events.len(),
            rustbgpd_rib::manager::EVPN_ROUTE_EVENT_HISTORY_MAX_PAGE_SIZE
        );
        assert_ne!(first.next_page_token, "");

        // Malformed, forged/foreign-signed, or filter-mismatched page_token is rejected.
        let (payload, _sig) = first
            .next_page_token
            .rsplit_once('|')
            .expect("signed token carries a signature separator");
        for bad_token in [
            "bad-token".to_string(),
            payload.to_string(),
            format!("{payload}|0000000000000000"),
        ] {
            let bad = service
                .list_evpn_events(Request::new(proto::ListEvpnEventsRequest {
                    page_token: bad_token,
                    ..Default::default()
                }))
                .await
                .unwrap_err();
            assert_eq!(bad.code(), tonic::Code::InvalidArgument);
        }
        let mismatch = service
            .list_evpn_events(Request::new(proto::ListEvpnEventsRequest {
                route_type_filter: 2,
                page_token: first.next_page_token.clone(),
                ..Default::default()
            }))
            .await
            .unwrap_err();
        assert_eq!(mismatch.code(), tonic::Code::InvalidArgument);

        let second = service
            .list_evpn_events(Request::new(proto::ListEvpnEventsRequest {
                limit: 0,
                page_token: first.next_page_token,
                ..Default::default()
            }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(second.events.len(), 45);
        assert_eq!(second.next_page_token, "");

        let timestamps: Vec<i64> = second
            .events
            .iter()
            .chain(first.events.iter())
            .map(|event| event.timestamp_unix_ms)
            .collect();
        let expected: Vec<i64> = (1..=i64::try_from(total).unwrap()).collect();
        assert_eq!(timestamps, expected);
    }

    #[tokio::test]
    async fn list_evpn_events_splits_wide_rt_pages_by_encoded_byte_budget() {
        use prost::Message as _;

        let peer1 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let peer2 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        // 4,096 extended communities on both route and previous_route (~75-85 KB
        // per event): 50 events stay well below the 256-event count cap while
        // exceeding 4 MiB unpaged, forcing a byte-budget split.
        let wide_ext: Vec<rustbgpd_wire::ExtendedCommunity> = (0..4096_u64)
            .map(|i| {
                rustbgpd_wire::ExtendedCommunity::new(
                    0x0002_0000_0000_0000_u64 | (65_000_u64 << 32) | i,
                )
            })
            .collect();
        let wide_attrs = rustbgpd_rib::AttrSet::new(vec![
            rustbgpd_wire::PathAttribute::Origin(rustbgpd_wire::Origin::Igp),
            rustbgpd_wire::PathAttribute::ExtendedCommunities(wide_ext),
        ]);
        let total = 90usize;
        let history: Vec<_> = (0..total)
            .map(|idx| {
                let mut event = evpn_event(RouteEventType::BestChanged, Some(peer2), Some(peer1));
                event.timestamp_unix_ms = i64::try_from(idx + 1).unwrap();
                if let Some(best) = event.best.as_mut() {
                    best.attributes = Arc::clone(&wide_attrs);
                }
                if let Some(prev) = event.previous_best.as_mut() {
                    prev.attributes = Arc::clone(&wide_attrs);
                }
                event
            })
            .collect();

        let rib_tx = spawn_fake_rib_with_evpn_history(history);
        let (peer_tx, _, _) = spawn_fake_peer_manager();
        let service = EventService::new(rib_tx, peer_tx);

        let mut pages = Vec::new();
        let mut token = String::new();
        loop {
            let resp = service
                .list_evpn_events(Request::new(proto::ListEvpnEventsRequest {
                    limit: 0,
                    page_token: token,
                    ..Default::default()
                }))
                .await
                .unwrap()
                .into_inner();
            assert!(
                resp.encoded_len() <= 3 * 1024 * 1024 + 4096,
                "page must stay within the ~3 MiB byte budget (got {} bytes)",
                resp.encoded_len()
            );
            assert_ne!(resp.events.len(), 0);
            pages.push(resp.events);
            if resp.next_page_token.is_empty() {
                break;
            }
            token = resp.next_page_token;
        }
        assert!(
            pages.len() >= 2,
            "50 wide-RT BestChanged events must split across multiple byte-bounded pages"
        );
        let timestamps: Vec<i64> = pages
            .into_iter()
            .rev()
            .flatten()
            .map(|e| e.timestamp_unix_ms)
            .collect();
        let expected: Vec<i64> = (1..=i64::try_from(total).unwrap()).collect();
        assert_eq!(timestamps, expected);
    }

    #[tokio::test]
    async fn watch_events_rejects_non_unicast_afi_safi() {
        let (rib_tx, _) = spawn_fake_rib();
        let (peer_tx, _, _) = spawn_fake_peer_manager();
        let service = EventService::new(rib_tx, peer_tx);

        for family in [
            proto::AddressFamily::L2vpnEvpn,
            proto::AddressFamily::BgpLs,
            proto::AddressFamily::Ipv4Flowspec,
            proto::AddressFamily::Ipv6Flowspec,
        ] {
            let Err(err) = service
                .watch_events(Request::new(proto::WatchEventsRequest {
                    afi_safi: family as i32,
                    ..Default::default()
                }))
                .await
            else {
                panic!("expected WatchEvents to reject non-unicast family {family:?}");
            };
            assert_eq!(err.code(), tonic::Code::InvalidArgument);
        }
    }

    #[tokio::test]
    async fn list_evpn_events_rejects_route_event_type_filter() {
        let rib_tx = spawn_fake_rib_with_evpn_history(Vec::new());
        let (peer_tx, _, _) = spawn_fake_peer_manager();
        let service = EventService::new(rib_tx, peer_tx);

        let Err(err) = service
            .list_evpn_events(Request::new(proto::ListEvpnEventsRequest {
                event_types: vec![proto::BgpEventType::RouteAdded as i32],
                ..Default::default()
            }))
            .await
        else {
            panic!("route event type should be rejected for EVPN history");
        };
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    #[tokio::test]
    async fn prefix_filter_does_not_match_session_events() {
        let (rib_tx, _) = spawn_fake_rib();
        let (peer_tx, session_events_tx, _) = spawn_fake_peer_manager();
        let service = EventService::new(rib_tx, peer_tx);
        let response = service
            .watch_events(Request::new(proto::WatchEventsRequest {
                categories: vec![proto::EventCategory::Session as i32],
                prefix: "203.0.113.0".to_string(),
                prefix_length: 24,
                ..Default::default()
            }))
            .await
            .unwrap();
        let mut stream = response.into_inner();
        assert_eq!(session_events_tx.receiver_count(), 0);
        assert!(
            session_events_tx
                .send(Arc::new(session_event(
                    IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                    SessionLifecycleEventType::Established,
                )))
                .is_err()
        );
        assert!(stream.next().await.is_none());
    }

    #[tokio::test]
    async fn route_event_type_filter_does_not_subscribe_session_events() {
        let (rib_tx, events_tx) = spawn_fake_rib();
        let (peer_tx, session_events_tx, _) = spawn_fake_peer_manager();
        let service = EventService::new(rib_tx, peer_tx);
        let response = service
            .watch_events(Request::new(proto::WatchEventsRequest {
                event_types: vec![proto::BgpEventType::RouteAdded as i32],
                ..Default::default()
            }))
            .await
            .unwrap();

        assert_eq!(events_tx.receiver_count(), 1);
        assert_eq!(session_events_tx.receiver_count(), 0);
        drop(response);
    }

    #[tokio::test]
    async fn session_event_type_filter_does_not_subscribe_route_events() {
        let (rib_tx, events_tx) = spawn_fake_rib();
        let (peer_tx, session_events_tx, _) = spawn_fake_peer_manager();
        let service = EventService::new(rib_tx, peer_tx);
        let response = service
            .watch_events(Request::new(proto::WatchEventsRequest {
                event_types: vec![proto::BgpEventType::SessionEstablished as i32],
                ..Default::default()
            }))
            .await
            .unwrap();

        assert_eq!(events_tx.receiver_count(), 0);
        assert_eq!(session_events_tx.receiver_count(), 1);
        drop(response);
    }

    #[tokio::test]
    async fn policy_event_bridge_emits_bgp_event() {
        let (rib_tx, _) = spawn_fake_rib();
        let (peer_tx, _, policy_events_tx) = spawn_fake_peer_manager();
        let service = EventService::new(rib_tx, peer_tx);
        let response = service
            .watch_events(Request::new(proto::WatchEventsRequest {
                categories: vec![proto::EventCategory::Policy as i32],
                event_types: vec![proto::BgpEventType::PolicyChanged as i32],
                ..Default::default()
            }))
            .await
            .unwrap();
        let mut stream = response.into_inner();

        policy_events_tx.send(Arc::new(policy_event(None))).unwrap();
        let event = stream.next().await.unwrap().unwrap();
        assert_eq!(event.category, proto::EventCategory::Policy as i32);
        assert_eq!(event.event_type, proto::BgpEventType::PolicyChanged as i32);
        assert_eq!(event.severity, proto::EventSeverity::Info as i32);
        assert_eq!(event.summary, "policy set policy audit-policy");
        assert!(matches!(
            event.payload,
            Some(proto::bgp_event::Payload::Policy(_))
        ));
    }

    #[tokio::test]
    async fn policy_event_type_filter_subscribes_without_policy_category() {
        let (rib_tx, _) = spawn_fake_rib();
        let (peer_tx, _, policy_events_tx) = spawn_fake_peer_manager();
        let service = EventService::new(rib_tx, peer_tx);
        let response = service
            .watch_events(Request::new(proto::WatchEventsRequest {
                event_types: vec![proto::BgpEventType::PolicyChanged as i32],
                ..Default::default()
            }))
            .await
            .unwrap();
        let mut stream = response.into_inner();

        policy_events_tx.send(Arc::new(policy_event(None))).unwrap();
        let event = stream.next().await.unwrap().unwrap();
        assert_eq!(event.category, proto::EventCategory::Policy as i32);
        assert_eq!(event.event_type, proto::BgpEventType::PolicyChanged as i32);
    }

    #[tokio::test]
    async fn peer_filter_matches_only_peer_scoped_policy_events() {
        let (rib_tx, _) = spawn_fake_rib();
        let (peer_tx, _, policy_events_tx) = spawn_fake_peer_manager();
        let service = EventService::new(rib_tx, peer_tx);
        let response = service
            .watch_events(Request::new(proto::WatchEventsRequest {
                categories: vec![proto::EventCategory::Policy as i32],
                neighbor_address: "10.0.0.1".to_string(),
                ..Default::default()
            }))
            .await
            .unwrap();
        let mut stream = response.into_inner();

        policy_events_tx.send(Arc::new(policy_event(None))).unwrap();
        policy_events_tx
            .send(Arc::new(policy_event(Some(IpAddr::V4(Ipv4Addr::new(
                10, 0, 0, 2,
            ))))))
            .unwrap();
        policy_events_tx
            .send(Arc::new(policy_event(Some(IpAddr::V4(Ipv4Addr::new(
                10, 0, 0, 1,
            ))))))
            .unwrap();

        let event = stream.next().await.unwrap().unwrap();
        assert_eq!(event.peer_address, "10.0.0.1");
    }

    #[tokio::test]
    async fn default_watch_does_not_subscribe_policy_events() {
        let (rib_tx, _) = spawn_fake_rib();
        let (peer_tx, _, policy_events_tx) = spawn_fake_peer_manager();
        let service = EventService::new(rib_tx, peer_tx);
        let response = service
            .watch_events(Request::new(proto::WatchEventsRequest::default()))
            .await
            .unwrap();

        assert_eq!(policy_events_tx.receiver_count(), 0);
        drop(response);
    }

    #[tokio::test]
    async fn default_watch_does_not_subscribe_evpn_events() {
        let (rib_tx, evpn_events_tx) = spawn_fake_evpn_rib();
        let (peer_tx, _, _) = spawn_fake_peer_manager();
        let service = EventService::new(rib_tx, peer_tx);
        let response = service
            .watch_events(Request::new(proto::WatchEventsRequest::default()))
            .await
            .unwrap();

        assert_eq!(evpn_events_tx.receiver_count(), 0);
        drop(response);
    }

    #[tokio::test]
    async fn evpn_event_type_filter_subscribes_without_evpn_category() {
        let (rib_tx, evpn_events_tx) = spawn_fake_evpn_rib();
        let (peer_tx, _, _) = spawn_fake_peer_manager();
        let service = EventService::new(rib_tx, peer_tx);
        let response = service
            .watch_events(Request::new(proto::WatchEventsRequest {
                event_types: vec![proto::BgpEventType::EvpnRouteAdded as i32],
                ..Default::default()
            }))
            .await
            .unwrap();

        assert_eq!(evpn_events_tx.receiver_count(), 1);
        drop(response);
    }

    #[tokio::test]
    async fn rejects_unsupported_category_filter() {
        let (rib_tx, _) = spawn_fake_rib();
        let (peer_tx, _, _) = spawn_fake_peer_manager();
        let service = EventService::new(rib_tx, peer_tx);
        let Err(err) = service
            .watch_events(Request::new(proto::WatchEventsRequest {
                categories: vec![proto::EventCategory::Unspecified as i32],
                ..Default::default()
            }))
            .await
        else {
            panic!("unsupported category filter should fail");
        };
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    #[tokio::test]
    async fn rejects_unspecified_category_and_event_type_filters() {
        let (rib_tx, _) = spawn_fake_rib();
        let (peer_tx, _, _) = spawn_fake_peer_manager();
        let service = EventService::new(rib_tx, peer_tx);

        let Err(err) = service
            .watch_events(Request::new(proto::WatchEventsRequest {
                categories: vec![proto::EventCategory::Unspecified as i32],
                ..Default::default()
            }))
            .await
        else {
            panic!("unspecified category filter should fail");
        };
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("EVENT_CATEGORY_UNSPECIFIED"));

        let Err(err) = service
            .watch_events(Request::new(proto::WatchEventsRequest {
                event_types: vec![proto::BgpEventType::Unspecified as i32],
                ..Default::default()
            }))
            .await
        else {
            panic!("unspecified event-type filter should fail");
        };
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("BGP_EVENT_TYPE_UNSPECIFIED"));
    }

    #[tokio::test]
    async fn subscriber_drop_releases_broadcast_receiver() {
        let (rib_tx, events_tx) = spawn_fake_rib();
        let (peer_tx, _, _) = spawn_fake_peer_manager();
        let service = EventService::new(rib_tx, peer_tx);
        let response = service
            .watch_events(Request::new(proto::WatchEventsRequest::default()))
            .await
            .unwrap();
        assert_eq!(events_tx.receiver_count(), 1);
        drop(response);
        tokio::task::yield_now().await;
        assert_eq!(events_tx.receiver_count(), 0);
    }

    #[tokio::test]
    async fn route_lag_emits_missed_event_signal() {
        let (rib_tx, events_tx) = spawn_fake_rib();
        let (peer_tx, _, _) = spawn_fake_peer_manager();
        let service = EventService::new(rib_tx, peer_tx);
        let response = service
            .watch_events(Request::new(proto::WatchEventsRequest {
                categories: vec![proto::EventCategory::Route as i32],
                event_types: vec![proto::BgpEventType::RouteAdded as i32],
                ..Default::default()
            }))
            .await
            .unwrap();
        let mut stream = response.into_inner();

        for i in 0..32 {
            events_tx
                .send(Arc::new(route_event(
                    Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, i), 32)),
                    IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                )))
                .unwrap();
        }

        let event = stream.next().await.unwrap().unwrap();
        assert_eq!(event.category, proto::EventCategory::Route as i32);
        assert_eq!(event.event_type, proto::BgpEventType::StreamLagged as i32);
        assert_eq!(event.severity, proto::EventSeverity::Warning as i32);
        let Some(proto::bgp_event::Payload::StreamLag(lag)) = event.payload else {
            panic!("expected stream lag payload");
        };
        assert_eq!(lag.source_category, proto::EventCategory::Route as i32);
        assert!(lag.missed_count > 0);
    }

    #[tokio::test]
    async fn session_lag_emits_missed_event_signal() {
        let (rib_tx, _) = spawn_fake_rib();
        let (peer_tx, session_events_tx, _) = spawn_fake_peer_manager();
        let service = EventService::new(rib_tx, peer_tx);
        let response = service
            .watch_events(Request::new(proto::WatchEventsRequest {
                categories: vec![proto::EventCategory::Session as i32],
                event_types: vec![proto::BgpEventType::SessionEstablished as i32],
                ..Default::default()
            }))
            .await
            .unwrap();
        let mut stream = response.into_inner();

        for _ in 0..32 {
            session_events_tx
                .send(Arc::new(session_event(
                    IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                    SessionLifecycleEventType::Established,
                )))
                .unwrap();
        }

        let event = stream.next().await.unwrap().unwrap();
        assert_eq!(event.category, proto::EventCategory::Session as i32);
        assert_eq!(event.event_type, proto::BgpEventType::StreamLagged as i32);
        assert_eq!(event.severity, proto::EventSeverity::Warning as i32);
        let Some(proto::bgp_event::Payload::StreamLag(lag)) = event.payload else {
            panic!("expected stream lag payload");
        };
        assert_eq!(lag.source_category, proto::EventCategory::Session as i32);
        assert!(lag.missed_count > 0);
    }

    /// Cross-stream correlation: session, notification and policy events
    /// report a scoped neighbor as route events do, a bare `peer_address`
    /// plus `peer_interface`, on both the envelope and the payload.
    /// Red proof: copying the label into `peer_address` fails every row.
    #[test]
    fn session_and_policy_events_report_address_plus_interface() {
        let peer: IpAddr = "fe80::1".parse().unwrap();
        let mut lifecycle = crate::test_support::lifecycle_event(
            peer,
            crate::peer_types::SessionLifecycleEventType::Established,
        );
        lifecycle.peer_label = Some("fe80::1%eth0".to_string());
        let event = session_event_to_bgp_event(SessionEvent::Lifecycle(lifecycle));
        assert_eq!(event.peer_address, "fe80::1");
        let Some(proto::bgp_event::Payload::Session(payload)) = event.payload else {
            panic!("expected session payload");
        };
        assert_eq!(
            (
                payload.peer_address.as_str(),
                payload.peer_interface.as_str()
            ),
            ("fe80::1", "eth0")
        );

        let SessionEvent::Notification(mut notification) =
            notification_event(peer, SessionNotificationEventType::Sent)
        else {
            unreachable!()
        };
        notification.peer_label = Some("fe80::1%eth0".to_string());
        let event = session_event_to_bgp_event(SessionEvent::Notification(notification));
        assert_eq!(event.peer_address, "fe80::1");
        let Some(proto::bgp_event::Payload::Notification(payload)) = event.payload else {
            panic!("expected notification payload");
        };
        assert_eq!(
            (
                payload.peer_address.as_str(),
                payload.peer_interface.as_str()
            ),
            ("fe80::1", "eth0")
        );

        let mut policy = policy_event(Some(peer));
        policy.peer_label = Some("fe80::1%eth0".to_string());
        let event = policy_event_to_bgp_event(policy);
        assert_eq!(event.peer_address, "fe80::1");
        let Some(proto::bgp_event::Payload::Policy(payload)) = event.payload else {
            panic!("expected policy payload");
        };
        assert_eq!(
            (
                payload.peer_address.as_str(),
                payload.peer_interface.as_str()
            ),
            ("fe80::1", "eth0")
        );

        // A numbered neighbor's label carries no interface.
        let event = policy_event_to_bgp_event(policy_event(Some("192.0.2.1".parse().unwrap())));
        let Some(proto::bgp_event::Payload::Policy(payload)) = event.payload else {
            panic!("expected policy payload");
        };
        assert_eq!(
            (
                payload.peer_address.as_str(),
                payload.peer_interface.as_str()
            ),
            ("192.0.2.1", "")
        );
    }

    #[tokio::test]
    async fn policy_lag_emits_missed_event_signal() {
        let (rib_tx, _) = spawn_fake_rib();
        let (peer_tx, _, policy_events_tx) = spawn_fake_peer_manager();
        let service = EventService::new(rib_tx, peer_tx);
        let response = service
            .watch_events(Request::new(proto::WatchEventsRequest {
                categories: vec![proto::EventCategory::Policy as i32],
                ..Default::default()
            }))
            .await
            .unwrap();
        let mut stream = response.into_inner();

        for _ in 0..32 {
            policy_events_tx.send(Arc::new(policy_event(None))).unwrap();
        }

        let event = stream.next().await.unwrap().unwrap();
        assert_eq!(event.category, proto::EventCategory::Policy as i32);
        assert_eq!(event.event_type, proto::BgpEventType::StreamLagged as i32);
        assert_eq!(event.severity, proto::EventSeverity::Warning as i32);
        let Some(proto::bgp_event::Payload::StreamLag(lag)) = event.payload else {
            panic!("expected stream lag payload");
        };
        assert_eq!(lag.source_category, proto::EventCategory::Policy as i32);
        assert!(lag.missed_count > 0);
    }

    #[tokio::test]
    async fn policy_only_stream_lagged_filter_is_accepted_and_emits_lag() {
        let (rib_tx, _) = spawn_fake_rib();
        let (peer_tx, _, policy_events_tx) = spawn_fake_peer_manager();
        let service = EventService::new(rib_tx, peer_tx);
        let response = service
            .watch_events(Request::new(proto::WatchEventsRequest {
                categories: vec![proto::EventCategory::Policy as i32],
                event_types: vec![proto::BgpEventType::StreamLagged as i32],
                ..Default::default()
            }))
            .await
            .expect("policy + stream_lagged filter must be accepted");
        let mut stream = response.into_inner();

        for _ in 0..32 {
            policy_events_tx.send(Arc::new(policy_event(None))).unwrap();
        }

        let event = stream.next().await.unwrap().unwrap();
        assert_eq!(event.category, proto::EventCategory::Policy as i32);
        assert_eq!(event.event_type, proto::BgpEventType::StreamLagged as i32);
        let Some(proto::bgp_event::Payload::StreamLag(lag)) = event.payload else {
            panic!("expected stream lag payload");
        };
        assert_eq!(lag.source_category, proto::EventCategory::Policy as i32);
        assert!(lag.missed_count > 0);
    }

    #[tokio::test]
    async fn evpn_lag_emits_missed_event_signal() {
        let (rib_tx, evpn_events_tx) = spawn_fake_evpn_rib();
        let (peer_tx, _, _) = spawn_fake_peer_manager();
        let service = EventService::new(rib_tx, peer_tx);
        let response = service
            .watch_events(Request::new(proto::WatchEventsRequest {
                categories: vec![proto::EventCategory::Evpn as i32],
                event_types: vec![proto::BgpEventType::EvpnRouteAdded as i32],
                ..Default::default()
            }))
            .await
            .unwrap();
        let mut stream = response.into_inner();

        for _ in 0..32 {
            evpn_events_tx
                .send(Arc::new(evpn_event(
                    RouteEventType::Added,
                    Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
                    None,
                )))
                .unwrap();
        }

        let event = stream.next().await.unwrap().unwrap();
        assert_eq!(event.category, proto::EventCategory::Evpn as i32);
        assert_eq!(event.event_type, proto::BgpEventType::StreamLagged as i32);
        let Some(proto::bgp_event::Payload::StreamLag(lag)) = event.payload else {
            panic!("expected stream lag payload");
        };
        assert_eq!(lag.source_category, proto::EventCategory::Evpn as i32);
        assert!(lag.missed_count > 0);
    }

    #[tokio::test]
    async fn watch_events_subscriber_gauge_tracks_route_stream_lifecycle() {
        let (rib_tx, _) = spawn_fake_rib();
        let (peer_tx, _, _) = spawn_fake_peer_manager();
        let metrics = BgpMetrics::new();
        let service = EventService::with_dataplane_snapshots_broadcaster_and_metrics(
            rib_tx,
            peer_tx,
            Arc::new(Vec::new),
            FibRouteSnapshotReader::default(),
            dataplane_event_broadcaster(),
            None,
            None,
            WatchEventSlots::default(),
            metrics.clone(),
        );
        let response = service
            .watch_events(Request::new(proto::WatchEventsRequest {
                categories: vec![proto::EventCategory::Route as i32],
                ..Default::default()
            }))
            .await
            .unwrap();

        let text = gather_text(&metrics);
        assert!(
            text.contains(
                "bgp_event_stream_subscribers{service=\"watch_events\",source=\"route\"} 1"
            )
        );

        drop(response);
        tokio::task::yield_now().await;

        let text = gather_text(&metrics);
        assert!(
            text.contains(
                "bgp_event_stream_subscribers{service=\"watch_events\",source=\"route\"} 0"
            )
        );
    }

    #[tokio::test]
    async fn watch_events_lagged_route_subscriber_increments_metric() {
        let (rib_tx, events_tx) = spawn_fake_rib();
        let (peer_tx, _, _) = spawn_fake_peer_manager();
        let metrics = BgpMetrics::new();
        let service = EventService::with_dataplane_snapshots_broadcaster_and_metrics(
            rib_tx,
            peer_tx,
            Arc::new(Vec::new),
            FibRouteSnapshotReader::default(),
            dataplane_event_broadcaster(),
            None,
            None,
            WatchEventSlots::default(),
            metrics.clone(),
        );
        let response = service
            .watch_events(Request::new(proto::WatchEventsRequest {
                categories: vec![proto::EventCategory::Route as i32],
                ..Default::default()
            }))
            .await
            .unwrap();
        let mut stream = response.into_inner();

        for index in 0..20 {
            events_tx
                .send(Arc::new(route_event(
                    Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, index), 32)),
                    IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
                )))
                .unwrap();
        }

        let event = tokio::time::timeout(std::time::Duration::from_secs(1), stream.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(event.category, proto::EventCategory::Route as i32);

        let text = gather_text(&metrics);
        assert!(text.contains(
            "bgp_event_stream_lagged_total{service=\"watch_events\",source=\"route\"} 4"
        ));
    }

    #[test]
    fn v6_prefix_filter_matches_only_v6() {
        let filter = parse_watch_events_filter(
            &proto::WatchEventsRequest {
                afi_safi: proto::AddressFamily::Ipv6Unicast as i32,
                prefix: "2001:db8::".to_string(),
                prefix_length: 64,
                ..Default::default()
            },
            None,
        )
        .unwrap();
        let peer = "2001:db8::1".parse().unwrap();
        let other = route_event(Prefix::V6(Ipv6Prefix::new(Ipv6Addr::LOCALHOST, 128)), peer);
        assert!(!filter.matches_route_event(&other));
        let v4 = route_event(Prefix::V4(Ipv4Prefix::new(Ipv4Addr::LOCALHOST, 32)), peer);
        assert!(!filter.matches_route_event(&v4));

        let mut withdrawal = route_event(
            Prefix::V6(Ipv6Prefix::new("2001:db8::".parse().unwrap(), 64)),
            peer,
        );
        withdrawal.event_type = RouteEventType::Withdrawn;
        assert!(filter.matches_route_event(&withdrawal));
        let event = route_event_to_bgp_event(withdrawal);
        assert_eq!(event.event_type, proto::BgpEventType::RouteWithdrawn as i32);
        assert_eq!(event.afi_safi, proto::AddressFamily::Ipv6Unicast as i32);
        let json: serde_json::Value =
            serde_json::from_str(&crate::json_format::bgp_event_to_json_line(&event)).unwrap();
        assert_eq!(json["event_type"], "BGP_EVENT_TYPE_ROUTE_WITHDRAWN");
        assert_eq!(json["afi_safi"], "ipv6_unicast");
        assert_eq!(json["peer"], "2001:db8::1");
        assert_eq!(json["payload"]["prefix"], "2001:db8::");
        assert_eq!(json["payload"]["prefix_length"], 64);
        assert_eq!(json["payload"]["path_id"], 7);
    }

    #[tokio::test(start_paused = true)]
    async fn watch_events_session_and_policy_admission_use_operator_lane_with_ordinary_parked() {
        let (rib_tx, _rib_rx) = tokio::sync::mpsc::channel(1);
        let (peer_tx, mut peer_rx) = tokio::sync::mpsc::channel(1);
        let (operator_tx, mut operator_rx) = tokio::sync::mpsc::channel::<EnqueuedOperatorQuery>(2);

        let (session_events_tx, _) = broadcast::channel(4);
        let (policy_events_tx, _) = broadcast::channel(4);
        let session_tx = session_events_tx.clone();
        let policy_tx = policy_events_tx.clone();

        // Park the ordinary command receiver (simulating a long reload > 2 s)
        // while the operator lane continues to answer admission queries.
        let actor = tokio::spawn(async move {
            for _ in 0..2 {
                let enqueued = operator_rx.recv().await.expect("expected operator query");
                match enqueued.query {
                    PeerManagerOperatorQuery::SubscribeSessionEvents { reply } => {
                        reply.send(session_tx.subscribe()).unwrap();
                    }
                    PeerManagerOperatorQuery::SubscribePolicyEvents { reply } => {
                        reply.send(policy_tx.subscribe()).unwrap();
                    }
                    _ => panic!("unexpected operator query"),
                }
            }
        });

        let service = EventService::new(rib_tx, peer_tx).with_operator_queries(operator_tx);

        // Advance paused time past the 2 s peer-manager read deadline before
        // subscribing, with ordinary peer_rx completely undrained.
        tokio::time::advance(std::time::Duration::from_secs(3)).await;

        let mut stream = service
            .watch_events(Request::new(proto::WatchEventsRequest {
                categories: vec![
                    proto::EventCategory::Session as i32,
                    proto::EventCategory::Policy as i32,
                ],
                ..Default::default()
            }))
            .await
            .expect("WatchEvents admission must succeed via operator lane while ordinary is parked")
            .into_inner();

        actor.await.unwrap();
        assert!(
            peer_rx.try_recv().is_err(),
            "ordinary command lane must remain unused when operator lane is configured"
        );

        session_events_tx
            .send(Arc::new(SessionEvent::Lifecycle(
                crate::peer_types::SessionLifecycleEvent {
                    event_type: crate::peer_types::SessionLifecycleEventType::PeerEnabled,
                    peer: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                    peer_label: None,
                    old_state: None,
                    new_state: None,
                    session_role: None,
                    timestamp_unix_ms: 1_000,
                    reason: "enabled".to_string(),
                },
            )))
            .unwrap();
        policy_events_tx
            .send(Arc::new(crate::peer_types::PolicyEvent {
                operation: "set",
                target_type: "policy",
                target: "edge-in".to_string(),
                peer: None,
                peer_label: None,
                affected_peer_count: 1,
                timestamp_unix_ms: 1_001,
                reason: "updated".to_string(),
            }))
            .unwrap();

        let mut categories = Vec::new();
        for _ in 0..2 {
            let ev = stream.next().await.unwrap().unwrap();
            categories.push(ev.category);
        }
        categories.sort_unstable();
        assert_eq!(
            categories,
            vec![
                proto::EventCategory::Session as i32,
                proto::EventCategory::Policy as i32,
            ]
        );
    }

    #[tokio::test]
    async fn watch_events_operator_lane_outage_does_not_fall_back_to_ordinary_lane() {
        let (rib_tx, _rib_rx) = tokio::sync::mpsc::channel(1);
        let (peer_tx, mut peer_rx) = tokio::sync::mpsc::channel(1);
        let (operator_tx, operator_rx) = tokio::sync::mpsc::channel::<EnqueuedOperatorQuery>(1);
        drop(operator_rx);

        let service = EventService::new(rib_tx, peer_tx).with_operator_queries(operator_tx);
        for category in [proto::EventCategory::Session, proto::EventCategory::Policy] {
            let Err(err) = service
                .watch_events(Request::new(proto::WatchEventsRequest {
                    categories: vec![category as i32],
                    ..Default::default()
                }))
                .await
            else {
                panic!("expected Unavailable when operator lane is closed");
            };
            assert_eq!(err.code(), tonic::Code::Unavailable);
            assert!(peer_rx.try_recv().is_err());
        }
    }
}
