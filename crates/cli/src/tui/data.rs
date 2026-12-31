use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::commands::control::rpki_vrp_count_sum;
use crate::commands::rib::{
    PolicyClient, RibClient, RouteListRpc, fetch_tui_explain_advertised, fetch_tui_rejected_routes,
    fetch_tui_route_page,
};
use crate::connection::Connection;
use crate::proto::control_service_client::ControlServiceClient;
use crate::proto::event_service_client::EventServiceClient;
use crate::proto::global_service_client::GlobalServiceClient;
use crate::proto::{
    AddressFamily, BgpEvent, BgpEventType, EventCategory, ExplainAdvertisedRouteResponse,
    GetGlobalRequest, GlobalState, HealthRequest, HealthResponse, ListDynamicNeighborsRequest,
    ListNeighborsRequest, ListRejectedRoutesResponse, ListRoutesRequest, ListRoutesResponse,
    MetricsRequest, NeighborState, RouteEvent, WatchEventsRequest, bgp_event,
};

/// Which route table the TUI explorer lists.
///
/// `Best` is the global Loc-RIB with the selected peer retained only as the
/// export-explain target; the other three are scoped to the selected peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RibView {
    Best,
    Received,
    Advertised,
    Rejected,
}

impl RibView {
    pub fn next(self) -> Self {
        match self {
            RibView::Best => RibView::Received,
            RibView::Received => RibView::Advertised,
            RibView::Advertised => RibView::Rejected,
            RibView::Rejected => RibView::Best,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            RibView::Best => "Best",
            RibView::Received => "Received",
            RibView::Advertised => "Advertised",
            RibView::Rejected => "Rejected",
        }
    }

    pub fn peer_scoped(self) -> bool {
        self != RibView::Best
    }

    /// Only Best rows identify the winner used by export explanation.
    pub fn explains_rows(self) -> bool {
        self == RibView::Best
    }

    fn route_list(self) -> Option<RouteListRpc> {
        match self {
            RibView::Best => Some(RouteListRpc::Best),
            RibView::Received => Some(RouteListRpc::Received),
            RibView::Advertised => Some(RouteListRpc::Advertised),
            RibView::Rejected => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RibFamily {
    Ipv4Unicast,
    Ipv6Unicast,
}

impl RibFamily {
    pub fn toggle(self) -> Self {
        match self {
            RibFamily::Ipv4Unicast => RibFamily::Ipv6Unicast,
            RibFamily::Ipv6Unicast => RibFamily::Ipv4Unicast,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            RibFamily::Ipv4Unicast => "IPv4 unicast",
            RibFamily::Ipv6Unicast => "IPv6 unicast",
        }
    }

    pub fn afi_safi(self) -> i32 {
        match self {
            RibFamily::Ipv4Unicast => AddressFamily::Ipv4Unicast as i32,
            RibFamily::Ipv6Unicast => AddressFamily::Ipv6Unicast as i32,
        }
    }

    pub fn matches(self, addr: IpAddr) -> bool {
        match self {
            RibFamily::Ipv4Unicast => addr.is_ipv4(),
            RibFamily::Ipv6Unicast => addr.is_ipv6(),
        }
    }
}

/// One exact prefix, optionally widened to every longer-or-equal match.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct PrefixFilter {
    pub addr: IpAddr,
    pub len: u32,
    pub longer: bool,
}

impl PrefixFilter {
    pub fn label(&self) -> String {
        let suffix = if self.longer { " +longer" } else { "" };
        format!("{}/{}{suffix}", self.addr, self.len)
    }

    /// Client-side equivalent of the server's `prefix_filter` semantics.
    pub fn matches(&self, addr: IpAddr, len: u32) -> bool {
        let within = if self.longer {
            len >= self.len
        } else {
            len == self.len
        };
        within
            && addr.is_ipv4() == self.addr.is_ipv4()
            && network_bits(self.addr, self.len).is_some()
            && network_bits(self.addr, self.len) == network_bits(addr, self.len)
    }
}

fn network_bits(addr: IpAddr, len: u32) -> Option<u128> {
    let (bits, width) = match addr {
        IpAddr::V4(v4) => (u128::from(u32::from(v4)), 32),
        IpAddr::V6(v6) => (u128::from(v6), 128),
    };
    (len <= width).then(|| if len == 0 { 0 } else { bits >> (width - len) })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum RibQueryKind {
    /// One page of the selected table. `page_token` is always empty for
    /// `RibView::Rejected`, whose RPC has no paging.
    List {
        view: RibView,
        family: RibFamily,
        filter: Option<PrefixFilter>,
        page_token: String,
    },
    ExplainAdvertised {
        prefix: String,
        prefix_length: u32,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct RibQueryIdentity {
    pub request_id: u64,
    pub view_id: u64,
    pub peer_address: String,
    pub query: RibQueryKind,
}

#[derive(Debug)]
pub(super) enum RibQueryResponse {
    Page(ListRoutesResponse),
    Rejected(ListRejectedRoutesResponse),
    ExplainAdvertised(Box<ExplainAdvertisedRouteResponse>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct RibQueryError {
    pub code: tonic::Code,
    pub message: String,
}

impl From<tonic::Status> for RibQueryError {
    fn from(status: tonic::Status) -> Self {
        Self {
            code: status.code(),
            message: status.message().to_string(),
        }
    }
}

#[derive(Debug)]
pub(super) struct RibQueryResult {
    pub identity: RibQueryIdentity,
    pub result: Result<RibQueryResponse, RibQueryError>,
}

enum RibQueryCommand {
    Query(RibQueryIdentity),
    Cancel,
    Close,
}

pub(super) struct RibQueryHandle {
    command_tx: mpsc::UnboundedSender<RibQueryCommand>,
    next_request_id: Arc<AtomicU64>,
    task: JoinHandle<()>,
}

impl RibQueryHandle {
    pub fn query(&self, view_id: u64, peer_address: String, query: RibQueryKind) -> Option<u64> {
        let request_id = self.next_request_id.fetch_add(1, Ordering::Relaxed);
        let identity = RibQueryIdentity {
            request_id,
            view_id,
            peer_address,
            query,
        };
        self.command_tx
            .send(RibQueryCommand::Query(identity))
            .ok()
            .map(|()| request_id)
    }

    pub fn cancel(&self) {
        let _ = self.command_tx.send(RibQueryCommand::Cancel);
    }

    pub fn close(&self) {
        let _ = self.command_tx.send(RibQueryCommand::Close);
    }
}

impl Drop for RibQueryHandle {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Spawn the TUI's isolated unary RIB lane.
///
/// The lane owns one client and one RPC future. Receiving another command
/// drops that future before any replacement starts; results use an unbounded
/// sender so a stopped UI can never hold shutdown open.
pub(super) fn spawn_rib_query_lane(
    connection: Connection,
) -> (RibQueryHandle, mpsc::UnboundedReceiver<RibQueryResult>) {
    let (command_tx, command_rx) = mpsc::unbounded_channel();
    let (result_tx, result_rx) = mpsc::unbounded_channel();
    let task = tokio::spawn(rib_query_loop(connection, command_rx, result_tx));
    (
        RibQueryHandle {
            command_tx,
            next_request_id: Arc::new(AtomicU64::new(1)),
            task,
        },
        result_rx,
    )
}

async fn run_rib_query(
    client: &mut RibClient,
    policy: &mut PolicyClient,
    identity: &RibQueryIdentity,
) -> Result<RibQueryResponse, tonic::Status> {
    match &identity.query {
        RibQueryKind::List {
            view,
            family,
            filter,
            page_token,
        } => match view.route_list() {
            None => fetch_tui_rejected_routes(policy, &identity.peer_address)
                .await
                .map(RibQueryResponse::Rejected),
            Some(rpc) => {
                let request = ListRoutesRequest {
                    afi_safi: family.afi_safi(),
                    page_token: page_token.clone(),
                    prefix_filter: filter.map(|f| f.addr.to_string()).unwrap_or_default(),
                    prefix_filter_length: filter.map_or(0, |f| f.len),
                    longer_prefixes: filter.is_some_and(|f| f.longer),
                    // Keypress paging outlives the version fence on a busy
                    // table. Every page, including `p`, uses this mode, so a
                    // stored token always continues in the mode it records.
                    live_paging: true,
                    ..Default::default()
                };
                let peer = view.peer_scoped().then_some(identity.peer_address.as_str());
                fetch_tui_route_page(client, rpc, peer, request)
                    .await
                    .map(RibQueryResponse::Page)
            }
        },
        RibQueryKind::ExplainAdvertised {
            prefix,
            prefix_length,
        } => fetch_tui_explain_advertised(
            client,
            &identity.peer_address,
            prefix.clone(),
            *prefix_length,
        )
        .await
        .map(Box::new)
        .map(RibQueryResponse::ExplainAdvertised),
    }
}

async fn rib_query_loop(
    connection: Connection,
    mut command_rx: mpsc::UnboundedReceiver<RibQueryCommand>,
    result_tx: mpsc::UnboundedSender<RibQueryResult>,
) {
    let mut client = connection.rib_listing_client();
    let mut policy = connection.policy_listing_client();
    let mut pending = None;
    loop {
        let command = match pending.take() {
            Some(command) => command,
            None => match command_rx.recv().await {
                Some(command) => command,
                None => return,
            },
        };
        let RibQueryCommand::Query(identity) = command else {
            if matches!(command, RibQueryCommand::Close) {
                return;
            }
            continue;
        };

        let mut rpc = std::pin::pin!(run_rib_query(&mut client, &mut policy, &identity));
        tokio::select! {
            biased;
            _ = result_tx.closed() => return,
            command = command_rx.recv() => {
                match command {
                    Some(RibQueryCommand::Close) | None => return,
                    Some(command) => pending = Some(command),
                }
            }
            result = &mut rpc => {
                let result = result.map_err(RibQueryError::from);
                if result_tx.send(RibQueryResult { identity: identity.clone(), result }).is_err() {
                    return;
                }
            }
        }
    }
}

pub struct DataSnapshot {
    pub global: Option<GlobalState>,
    pub global_freshness: Freshness,
    pub health: Option<HealthResponse>,
    pub health_fresh: bool,
    pub neighbors: Vec<NeighborState>,
    pub neighbors_freshness: Freshness,
    pub neighbors_rib_status: &'static str,
    pub dynamic_range_count: Option<usize>,
    pub dynamic_ranges_freshness: Freshness,
    pub rpki_vrp_count: Option<u64>,
    pub metrics_freshness: Freshness,
    pub error: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Freshness {
    Fresh,
    Stale,
    Unavailable,
}

pub struct RouteEventEntry {
    pub kind: RouteEventKind,
    pub timestamp_unix_ms: i64,
    pub event_type: String,
    pub prefix: String,
    pub peer_address: String,
    pub previous_peer_address: String,
    pub target_peer_address: String,
    pub reason: String,
    pub path_id: u32,
    pub missed_count: u64,
}

pub enum RouteEventKind {
    Route,
    StreamLag,
}

pub enum RouteEventUpdate {
    Event(RouteEventEntry),
    StreamStatus(Option<String>),
}

pub(super) struct FetcherHandle(JoinHandle<()>, JoinHandle<()>);

impl Drop for FetcherHandle {
    fn drop(&mut self) {
        self.0.abort();
        self.1.abort();
    }
}

fn format_event_type(t: BgpEventType) -> &'static str {
    match t {
        BgpEventType::RouteAdded => "added",
        BgpEventType::RouteWithdrawn => "withdrawn",
        BgpEventType::RouteBestChanged => "best_changed",
        BgpEventType::RoutePolicyFiltered => "policy_filtered",
        BgpEventType::StreamLagged => "stream_lagged",
        _ => "unknown",
    }
}

fn parse_vrp_count(prometheus_text: &str) -> Option<u64> {
    rpki_vrp_count_sum(prometheus_text)
}

pub(super) fn rib_status_incomplete(status: &str) -> bool {
    matches!(status, "timeout" | "unavailable")
}

const METRICS_POLL_INTERVAL: Duration = Duration::from_secs(60);
const DYNAMIC_RANGES_POLL_INTERVAL: Duration = Duration::from_secs(60);
const ROUTE_STREAM_RECONNECT_BACKOFF: Duration = Duration::from_secs(2);

struct FetcherState {
    global: Option<GlobalState>,
    health: Option<HealthResponse>,
    neighbors: Option<Vec<NeighborState>>,
    neighbors_rib_status: &'static str,
    dynamic_range_count: Option<usize>,
    dynamic_ranges_freshness: Freshness,
    next_dynamic_ranges_poll: Instant,
    rpki_vrp_count: Option<u64>,
    metrics_freshness: Freshness,
    next_metrics_poll: Instant,
}

impl FetcherState {
    fn new() -> Self {
        Self {
            global: None,
            health: None,
            neighbors: None,
            neighbors_rib_status: "available",
            dynamic_range_count: None,
            dynamic_ranges_freshness: Freshness::Unavailable,
            next_dynamic_ranges_poll: Instant::now(),
            rpki_vrp_count: None,
            metrics_freshness: Freshness::Unavailable,
            next_metrics_poll: Instant::now(),
        }
    }
}

pub(super) fn spawn_fetcher(
    connection: Connection,
    interval: Duration,
    data_tx: mpsc::Sender<DataSnapshot>,
    event_tx: mpsc::Sender<RouteEventUpdate>,
    event_watch: watch::Receiver<bool>,
) -> FetcherHandle {
    let route_fetcher = tokio::spawn(route_event_loop(connection.clone(), event_tx, event_watch));
    let poller = tokio::spawn(async move {
        // Poll loop
        let mut state = FetcherState::new();
        loop {
            let snapshot = poll_once(&connection, &mut state, interval).await;
            if data_tx.send(snapshot).await.is_err() {
                break;
            }
            tokio::time::sleep(interval).await;
        }
    });
    FetcherHandle(poller, route_fetcher)
}

/// The snapshot for a poll that outlived its deadline: cached data is
/// stale and missing data is unavailable, exactly as an RPC error reports it.
fn timed_out_snapshot(state: &FetcherState, deadline: Duration) -> DataSnapshot {
    DataSnapshot {
        global: state.global.clone(),
        global_freshness: if state.global.is_some() {
            Freshness::Fresh
        } else {
            Freshness::Unavailable
        },
        health: state.health.clone(),
        health_fresh: false,
        neighbors: state.neighbors.clone().unwrap_or_default(),
        neighbors_freshness: if state.neighbors.is_some() {
            Freshness::Stale
        } else {
            Freshness::Unavailable
        },
        neighbors_rib_status: state.neighbors_rib_status,
        dynamic_range_count: state.dynamic_range_count,
        dynamic_ranges_freshness: state.dynamic_ranges_freshness,
        rpki_vrp_count: state.rpki_vrp_count,
        metrics_freshness: state.metrics_freshness,
        error: Some(format!("refresh timed out after {deadline:?}")),
    }
}

async fn poll_once(
    connection: &Connection,
    state: &mut FetcherState,
    interval: Duration,
) -> DataSnapshot {
    // An unresponsive daemon still fails by the next tick. Once it answers,
    // leave room for the server's RIB timeout *and* delivery of the session rows.
    let deadline = Instant::now() + interval;
    let global = async {
        if state.global.is_none() {
            let mut client = GlobalServiceClient::with_interceptor(
                connection.channel(),
                connection.interceptor(),
            );
            if let Ok(response) = client.get_global(GetGlobalRequest {}).await {
                state.global = Some(response.into_inner());
            }
        }
    };
    let core = async {
        let mut error = None;
        let (health, health_fresh) = {
            let mut client = ControlServiceClient::with_interceptor(
                connection.channel(),
                connection.interceptor(),
            );
            match client.get_health(HealthRequest {}).await {
                Ok(r) => {
                    state.health = Some(r.into_inner());
                    (state.health.clone(), true)
                }
                Err(e) => {
                    error = Some(e.message().to_string());
                    (state.health.clone(), false)
                }
            }
        };

        (health, health_fresh, error)
    };
    let (_, core) = tokio::join!(
        tokio::time::timeout_at(deadline, global),
        tokio::time::timeout_at(deadline, core)
    );
    let Ok((health, health_fresh, mut error)) = core else {
        return timed_out_snapshot(state, interval);
    };
    let global_freshness = if state.global.is_some() {
        Freshness::Fresh
    } else {
        Freshness::Unavailable
    };
    // The health probe may itself have waited on the RIB. Start a fresh
    // inventory deadline for the two sequential actor reads and delivery.
    let budget = crate::neighbor_observation::PEER_MANAGER_READ_TIMEOUT
        + crate::neighbor_observation::RIB_SNAPSHOT_TIMEOUT
        + interval;
    let deadline = Instant::now() + budget;
    let inventory = async {
        let mut client = connection.neighbor_listing_client();
        let fetched: Result<(Vec<crate::proto::NeighborState>, &'static str), tonic::Status> =
            async {
                let mut rows = Vec::new();
                let mut seen_tokens = std::collections::HashSet::new();
                let mut page_token = String::new();
                let mut rib_status = "available";
                loop {
                    let page = client
                        .list_neighbors(ListNeighborsRequest {
                            page_size: crate::commands::rib::ROUTE_PAGE_SIZE,
                            page_token,
                        })
                        .await?
                        .into_inner();
                    if !page.next_page_token.is_empty()
                        && !seen_tokens.insert(page.next_page_token.clone())
                    {
                        return Err(tonic::Status::internal(
                            "daemon repeated a ListNeighbors page token",
                        ));
                    }
                    rib_status =
                        crate::neighbor_observation::merge_rib_status(rib_status, page.rib_status);
                    rows.extend(page.neighbors);
                    if page.next_page_token.is_empty() {
                        break;
                    }
                    page_token = page.next_page_token;
                }
                Ok((rows, rib_status))
            }
            .await;
        match fetched {
            Ok((rows, rib_status)) => {
                state.neighbors = Some(rows);
                state.neighbors_rib_status = rib_status;
                Freshness::Fresh
            }
            Err(e) => {
                if error.is_none() {
                    error = Some(e.message().to_string());
                }
                if state.neighbors.is_some() {
                    Freshness::Stale
                } else {
                    Freshness::Unavailable
                }
            }
        }
    };
    let Ok(neighbors_freshness) = tokio::time::timeout_at(deadline, inventory).await else {
        return timed_out_snapshot(state, budget);
    };
    let neighbors = state.neighbors.clone().unwrap_or_default();

    let now = Instant::now();
    if neighbors_freshness == Freshness::Fresh {
        if neighbors.is_empty() {
            if now >= state.next_dynamic_ranges_poll {
                state.next_dynamic_ranges_poll = now + DYNAMIC_RANGES_POLL_INTERVAL;
                let mut client = connection.neighbor_listing_client();
                let fetched = async {
                    let mut count = 0usize;
                    let mut seen_tokens = std::collections::HashSet::new();
                    let mut page_token = String::new();
                    loop {
                        let page = client
                            .list_dynamic_neighbors(ListDynamicNeighborsRequest {
                                page_size: crate::commands::rib::ROUTE_PAGE_SIZE,
                                page_token,
                            })
                            .await?
                            .into_inner();
                        if !page.next_page_token.is_empty()
                            && !seen_tokens.insert(page.next_page_token.clone())
                        {
                            return Err(tonic::Status::internal(
                                "daemon repeated a ListDynamicNeighbors page token",
                            ));
                        }
                        count += page.ranges.len();
                        if page.next_page_token.is_empty() {
                            break;
                        }
                        page_token = page.next_page_token;
                    }
                    Ok(count)
                };
                match tokio::time::timeout_at(deadline, fetched).await {
                    Ok(Ok(count)) => {
                        state.dynamic_range_count = Some(count);
                        state.dynamic_ranges_freshness = Freshness::Fresh;
                    }
                    _ => {
                        state.dynamic_ranges_freshness = if state.dynamic_range_count.is_some() {
                            Freshness::Stale
                        } else {
                            Freshness::Unavailable
                        };
                    }
                }
            }
        } else {
            // A live roster does not need dormant-range inventory. Re-arm the
            // deadline so the next fresh transition to empty fetches at once.
            state.next_dynamic_ranges_poll = now;
        }
    }

    let now = Instant::now();
    if now >= state.next_metrics_poll {
        if state.metrics_freshness == Freshness::Fresh {
            state.metrics_freshness = Freshness::Stale;
        }
        // A range timeout leaves the scrape due for the next refresh.
        if now < deadline {
            state.next_metrics_poll = now + METRICS_POLL_INTERVAL;
            let mut client = connection.control_listing_client();
            if let Ok(Ok(response)) =
                tokio::time::timeout_at(deadline, client.get_metrics(MetricsRequest {})).await
            {
                state.rpki_vrp_count = parse_vrp_count(&response.into_inner().prometheus_text);
                state.metrics_freshness = Freshness::Fresh;
            }
        }
    }

    DataSnapshot {
        global: state.global.clone(),
        global_freshness,
        health,
        health_fresh,
        neighbors,
        neighbors_freshness,
        neighbors_rib_status: state.neighbors_rib_status,
        dynamic_range_count: state.dynamic_range_count,
        dynamic_ranges_freshness: state.dynamic_ranges_freshness,
        rpki_vrp_count: state.rpki_vrp_count,
        metrics_freshness: state.metrics_freshness,
        error,
    }
}

async fn route_event_loop(
    connection: Connection,
    event_tx: mpsc::Sender<RouteEventUpdate>,
    mut enabled: watch::Receiver<bool>,
) {
    loop {
        while !*enabled.borrow_and_update() {
            if enabled.changed().await.is_err() {
                return;
            }
        }

        let completed = tokio::select! {
            _ = stream_route_events(&connection, &event_tx) => true,
            changed = enabled.changed() => {
                if changed.is_err() {
                    return;
                }
                false
            }
        };
        if !completed {
            continue;
        }

        tokio::select! {
            _ = tokio::time::sleep(ROUTE_STREAM_RECONNECT_BACKOFF) => {}
            changed = enabled.changed() => {
                if changed.is_err() {
                    return;
                }
            }
        }
    }
}

async fn stream_route_events(connection: &Connection, event_tx: &mpsc::Sender<RouteEventUpdate>) {
    if let Err(error) = stream_events(connection, event_tx).await {
        let status = format!("route event stream error: {}; retrying", error.message());
        send_stream_status(event_tx, status).await;
    }
}

async fn send_stream_status(event_tx: &mpsc::Sender<RouteEventUpdate>, status: String) -> bool {
    event_tx
        .send(RouteEventUpdate::StreamStatus(Some(status)))
        .await
        .is_ok()
}

async fn stream_events(
    connection: &Connection,
    event_tx: &mpsc::Sender<RouteEventUpdate>,
) -> Result<(), tonic::Status> {
    let mut client =
        EventServiceClient::with_interceptor(connection.channel(), connection.interceptor());
    let mut stream = client
        .watch_events(WatchEventsRequest {
            categories: vec![EventCategory::Route as i32],
            ..Default::default()
        })
        .await?
        .into_inner();
    if event_tx
        .send(RouteEventUpdate::StreamStatus(None))
        .await
        .is_err()
    {
        return Ok(());
    }

    loop {
        match stream.message().await {
            Ok(Some(event)) => {
                if let Some(entry) = route_event_entry(event)
                    && event_tx.send(RouteEventUpdate::Event(entry)).await.is_err()
                {
                    return Ok(());
                }
            }
            Ok(None) => return Ok(()),
            Err(error) => return Err(error),
        }
    }
}

fn route_event_entry(event: BgpEvent) -> Option<RouteEventEntry> {
    let event_type = BgpEventType::try_from(event.event_type).ok()?;
    match event.payload? {
        bgp_event::Payload::Route(route)
            if matches!(
                event_type,
                BgpEventType::RouteAdded
                    | BgpEventType::RouteWithdrawn
                    | BgpEventType::RouteBestChanged
                    | BgpEventType::RoutePolicyFiltered
            ) =>
        {
            Some(route_entry(format_event_type(event_type), route))
        }
        bgp_event::Payload::StreamLag(lag) if event_type == BgpEventType::StreamLagged => {
            Some(RouteEventEntry {
                kind: RouteEventKind::StreamLag,
                timestamp_unix_ms: event.timestamp_unix_ms,
                event_type: format_event_type(event_type).to_string(),
                prefix: String::new(),
                peer_address: String::new(),
                previous_peer_address: String::new(),
                target_peer_address: String::new(),
                reason: lag.reason,
                path_id: 0,
                missed_count: lag.missed_count,
            })
        }
        _ => None,
    }
}

fn route_entry(event_type: &str, mut event: RouteEvent) -> RouteEventEntry {
    // Render scoped neighbors as `address%interface`, like the CLI views.
    use crate::commands::neighbor::scope_address;
    scope_address(&mut event.peer_address, &event.peer_interface);
    scope_address(
        &mut event.previous_peer_address,
        &event.previous_peer_interface,
    );
    scope_address(&mut event.target_peer_address, &event.target_peer_interface);
    RouteEventEntry {
        kind: RouteEventKind::Route,
        timestamp_unix_ms: event.timestamp_unix_ms,
        event_type: event_type.to_string(),
        prefix: format!("{}/{}", event.prefix, event.prefix_length),
        peer_address: event.peer_address,
        previous_peer_address: event.previous_peer_address,
        target_peer_address: event.target_peer_address,
        reason: event.reason,
        path_id: event.path_id,
        missed_count: 0,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;

    use super::*;
    use crate::connection::connect;
    use crate::test_support::spawn_mock_server;

    /// The route-event pane keeps every scoped neighbor's interface.
    #[test]
    fn route_event_entries_render_scoped_neighbors() {
        let entry = route_entry(
            "best changed",
            RouteEvent {
                peer_address: "fe80::1".into(),
                peer_interface: "eth0".into(),
                previous_peer_address: "fe80::2".into(),
                previous_peer_interface: "eth1".into(),
                target_peer_address: "192.0.2.1".into(),
                ..Default::default()
            },
        );
        assert_eq!(entry.peer_address, "fe80::1%eth0");
        assert_eq!(entry.previous_peer_address, "fe80::2%eth1");
        assert_eq!(entry.target_peer_address, "192.0.2.1");
    }

    fn list_query(
        view: RibView,
        family: RibFamily,
        filter: Option<PrefixFilter>,
        token: &str,
    ) -> RibQueryKind {
        RibQueryKind::List {
            view,
            family,
            filter,
            page_token: token.to_string(),
        }
    }

    fn best_query(token: &str) -> RibQueryKind {
        list_query(RibView::Best, RibFamily::Ipv4Unicast, None, token)
    }

    async fn receive_result(
        results: &mut mpsc::UnboundedReceiver<RibQueryResult>,
    ) -> RibQueryResult {
        tokio::time::timeout(Duration::from_secs(2), results.recv())
            .await
            .expect("RIB query result timed out")
            .expect("RIB query lane closed")
    }

    async fn wait_for(mut predicate: impl FnMut() -> bool) {
        for _ in 0..1_000 {
            if predicate() {
                return;
            }
            tokio::task::yield_now().await;
        }
        assert!(predicate(), "condition did not become true");
    }

    async fn settle_tasks() {
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test]
    async fn rib_query_best_page_preserves_request_token_and_response() {
        let server = spawn_mock_server(None).await;
        *server.state.list_route_pages.lock().await =
            vec![rustbgpd_api::proto::ListRoutesResponse {
                selection_release: None,
                routes: vec![rustbgpd_api::proto::Route {
                    prefix: "203.0.113.0".into(),
                    prefix_length: 24,
                    ..Default::default()
                }],
                next_page_token: "opaque-next\0token".into(),
                total_count: 501,
                page_version: Some(rustbgpd_api::proto::RoutePageVersion {
                    epoch: 7,
                    generation: 77,
                }),
            }];
        let connection = connect(&server.addr, None).await.unwrap();
        let (lane, mut results) = spawn_rib_query_lane(connection);

        let request_id = lane
            .query(9, "fe80::1%eth0".into(), best_query("opaque-in\0token"))
            .unwrap();
        let result = receive_result(&mut results).await;

        assert_eq!(request_id, 1);
        assert_eq!(result.identity.request_id, request_id);
        assert_eq!(result.identity.view_id, 9);
        assert_eq!(result.identity.peer_address, "fe80::1%eth0");
        assert_eq!(result.identity.query, best_query("opaque-in\0token"));
        let RibQueryResponse::Page(page) = result.result.unwrap() else {
            panic!("expected Best-RIB page");
        };
        assert_eq!(page.routes.len(), 1);
        assert_eq!(page.total_count, 501);
        assert_eq!(page.next_page_token, "opaque-next\0token");
        assert_eq!(
            page.page_version,
            Some(crate::proto::RoutePageVersion {
                epoch: 7,
                generation: 77,
            })
        );
        let requests = server.state.list_route_requests.lock().await;
        assert_eq!(requests.len(), 1);
        assert_eq!(
            requests[0],
            rustbgpd_api::proto::ListRoutesRequest {
                afi_safi: rustbgpd_api::proto::AddressFamily::Ipv4Unicast as i32,
                page_size: 100,
                page_token: "opaque-in\0token".into(),
                live_paging: true,
                ..Default::default()
            }
        );
    }

    /// Received and Advertised carry the peer scope, family, and prefix
    /// filter on their own RPCs; Best sends the same filter with no scope.
    #[tokio::test]
    async fn rib_query_lane_scopes_received_advertised_and_keeps_best_global() {
        let server = spawn_mock_server(None).await;
        *server.state.list_route_pages.lock().await = (0..3)
            .map(|_| rustbgpd_api::proto::ListRoutesResponse {
                routes: vec![rustbgpd_api::proto::Route {
                    peer_address: "fe80::1".into(),
                    peer_interface: "eth0".into(),
                    ..Default::default()
                }],
                ..Default::default()
            })
            .collect();
        let connection = connect(&server.addr, None).await.unwrap();
        let (lane, mut results) = spawn_rib_query_lane(connection);
        let filter = PrefixFilter {
            addr: "2001:db8::".parse().unwrap(),
            len: 32,
            longer: true,
        };

        for (view, calls) in [
            (RibView::Received, &server.state.list_received_route_calls),
            (
                RibView::Advertised,
                &server.state.list_advertised_route_calls,
            ),
            (RibView::Best, &server.state.list_best_route_calls),
        ] {
            let query = list_query(view, RibFamily::Ipv6Unicast, Some(filter), "opaque\0in");
            lane.query(3, "fe80::1%eth0".into(), query.clone()).unwrap();
            let result = receive_result(&mut results).await;
            assert_eq!(result.identity.query, query);
            let RibQueryResponse::Page(page) = result.result.unwrap() else {
                panic!("expected route page")
            };
            // Rows render the scope the daemon recorded, in every view.
            assert_eq!(page.routes[0].peer_address, "fe80::1%eth0");
            assert_eq!(calls.load(Ordering::SeqCst), 1);
        }
        let expected = |neighbor: &str| rustbgpd_api::proto::ListRoutesRequest {
            neighbor_address: neighbor.into(),
            afi_safi: rustbgpd_api::proto::AddressFamily::Ipv6Unicast as i32,
            page_size: 100,
            page_token: "opaque\0in".into(),
            prefix_filter: "2001:db8::".into(),
            prefix_filter_length: 32,
            longer_prefixes: true,
            live_paging: true,
            ..Default::default()
        };
        let requests = server.state.list_route_requests.lock().await;
        assert_eq!(
            *requests,
            vec![
                expected("fe80::1%eth0"),
                expected("fe80::1%eth0"),
                expected("")
            ]
        );
    }

    #[tokio::test]
    async fn rib_query_lane_rejected_carries_scoped_peer_and_renders_scope() {
        let server = spawn_mock_server(None).await;
        let connection = connect(&server.addr, None).await.unwrap();
        let (lane, mut results) = spawn_rib_query_lane(connection);
        let query = list_query(RibView::Rejected, RibFamily::Ipv4Unicast, None, "");

        lane.query(4, "fe80::1%eth0".into(), query.clone()).unwrap();
        let result = receive_result(&mut results).await;

        assert_eq!(result.identity.query, query);
        let RibQueryResponse::Rejected(page) = result.result.unwrap() else {
            panic!("expected rejected listing");
        };
        assert_eq!(page.peer_address, "fe80::1%eth0");
        assert!(page.retention_enabled);
        let request = server
            .state
            .last_list_rejected
            .lock()
            .await
            .clone()
            .unwrap();
        assert_eq!(request.peer_address, "fe80::1%eth0");
        assert_eq!(
            server
                .state
                .list_rejected_route_calls
                .load(Ordering::SeqCst),
            1
        );
        assert!(server.state.list_route_requests.lock().await.is_empty());
    }

    #[tokio::test]
    async fn rib_query_lane_rejected_refreshes_eviction_count_across_pages() {
        let server = spawn_mock_server(None).await;
        *server.state.list_rejected_routes_page_size.lock().await = Some(2);
        *server.state.list_rejected_routes_response.lock().await = (1..=4_u8)
            .map(|i| rustbgpd_api::proto::RejectedRoute {
                prefix: format!("203.0.113.{i}"),
                prefix_length: 32,
                path_id: 0,
                afi_safi: rustbgpd_api::proto::AddressFamily::Ipv4Unicast as i32,
                reason: "policy_reject".into(),
                ..Default::default()
            })
            .collect();
        *server.state.list_rejected_routes_evictions.lock().await =
            std::collections::VecDeque::from([Some(0), Some(1)]);

        let connection = connect(&server.addr, None).await.unwrap();
        let (lane, mut results) = spawn_rib_query_lane(connection);
        let query = list_query(RibView::Rejected, RibFamily::Ipv4Unicast, None, "");

        lane.query(4, "198.51.100.1".into(), query).unwrap();
        let result = receive_result(&mut results).await;

        let RibQueryResponse::Rejected(page) = result.result.unwrap() else {
            panic!("expected rejected listing");
        };
        assert_eq!(page.routes.len(), 4);
        assert_eq!(page.evictions_since_reset, Some(1));
        assert_eq!(
            server
                .state
                .list_rejected_route_calls
                .load(Ordering::SeqCst),
            2
        );
    }

    #[test]
    fn prefix_filter_matches_exact_and_longer_within_family() {
        let exact = PrefixFilter {
            addr: "203.0.113.0".parse().unwrap(),
            len: 24,
            longer: false,
        };
        assert!(exact.matches("203.0.113.0".parse().unwrap(), 24));
        assert!(!exact.matches("203.0.113.0".parse().unwrap(), 25));
        assert!(!exact.matches("203.0.114.0".parse().unwrap(), 24));
        assert_eq!(exact.label(), "203.0.113.0/24");

        let longer = PrefixFilter {
            longer: true,
            ..exact
        };
        assert!(longer.matches("203.0.113.128".parse().unwrap(), 25));
        assert!(!longer.matches("203.0.113.0".parse().unwrap(), 23));
        assert!(!longer.matches("2001:db8::".parse().unwrap(), 32));
        assert_eq!(longer.label(), "203.0.113.0/24 +longer");

        let v6 = PrefixFilter {
            addr: "2001:db8::".parse().unwrap(),
            len: 32,
            longer: true,
        };
        assert!(v6.matches("2001:db8:1::".parse().unwrap(), 48));
        assert!(!v6.matches("2001:db9::".parse().unwrap(), 48));

        let default_route = PrefixFilter {
            addr: "0.0.0.0".parse().unwrap(),
            len: 0,
            longer: true,
        };
        assert!(default_route.matches("198.51.100.0".parse().unwrap(), 24));
        assert!(!default_route.matches("::".parse().unwrap(), 0));

        let overlong = PrefixFilter {
            addr: "203.0.113.0".parse().unwrap(),
            len: 33,
            longer: false,
        };
        assert!(!overlong.matches("203.0.113.0".parse().unwrap(), 33));
    }

    #[tokio::test]
    async fn rib_query_explain_uses_unicast_winner_shape_and_shared_json() {
        let server = spawn_mock_server(None).await;
        let connection = connect(&server.addr, None).await.unwrap();
        let (lane, mut results) = spawn_rib_query_lane(connection);
        let query = RibQueryKind::ExplainAdvertised {
            prefix: "203.0.113.0".into(),
            prefix_length: 24,
        };

        lane.query(12, "fe80::1%eth0".into(), query.clone())
            .unwrap();
        let result = receive_result(&mut results).await;
        assert_eq!(result.identity.query, query);
        let RibQueryResponse::ExplainAdvertised(response) = result.result.unwrap() else {
            panic!("expected advertised-route explain");
        };
        assert_eq!(response.peer_address, "fe80::1%eth0");
        let request = server
            .state
            .last_explain_advertised
            .lock()
            .await
            .clone()
            .unwrap();
        assert_eq!(request.peer_address, "fe80::1%eth0");
        assert_eq!(request.prefix, "203.0.113.0");
        assert_eq!(request.prefix_length, 24);
        assert_eq!(request.rd, "");
        assert!(!request.labeled);
        assert!(request.source.is_none());

        let shared_bytes = serde_json::to_vec(&crate::commands::rib::explain_to_json(&response))
            .expect("shared CLI/TUI explain JSON serializes");
        let shared_value: serde_json::Value = serde_json::from_slice(&shared_bytes).unwrap();
        assert_eq!(shared_value["decision"], "advertise");
        assert_eq!(shared_value["prefix"], "203.0.113.0/24");
        assert_eq!(shared_value["peer_address"], "fe80::1%eth0");
        assert_eq!(shared_value["gates"][1]["code"], "policy_permitted");
    }

    #[tokio::test]
    async fn rib_query_lane_replaces_and_explicitly_cancels_without_overlap() {
        let server = spawn_mock_server(None).await;
        server.state.rib_query_pause.store(true, Ordering::SeqCst);
        let connection = connect(&server.addr, None).await.unwrap();
        let (lane, mut results) = spawn_rib_query_lane(connection);

        lane.query(1, "192.0.2.1".into(), best_query("old"))
            .unwrap();
        wait_for(|| server.state.rib_query_active.load(Ordering::SeqCst) == 1).await;
        server.state.rib_query_pause.store(false, Ordering::SeqCst);
        let replacement = lane
            .query(2, "192.0.2.2".into(), best_query("new"))
            .unwrap();
        let result = receive_result(&mut results).await;
        assert_eq!(result.identity.request_id, replacement);
        assert_eq!(result.identity.view_id, 2);
        assert_eq!(server.state.rib_query_max_active.load(Ordering::SeqCst), 1);
        assert_eq!(
            server.state.rib_query_cancellations.load(Ordering::SeqCst),
            1
        );

        server.state.rib_query_pause.store(true, Ordering::SeqCst);
        lane.query(3, "192.0.2.3".into(), best_query("cancel"))
            .unwrap();
        wait_for(|| server.state.rib_query_active.load(Ordering::SeqCst) == 1).await;
        lane.cancel();
        wait_for(|| server.state.rib_query_active.load(Ordering::SeqCst) == 0).await;
        assert_eq!(
            server.state.rib_query_cancellations.load(Ordering::SeqCst),
            2
        );
        assert!(results.try_recv().is_err());
    }

    #[tokio::test]
    async fn rib_query_lane_drop_and_receiver_close_cancel_inflight_rpc() {
        for shutdown in ["drop", "receiver", "close"] {
            let server = spawn_mock_server(None).await;
            server.state.rib_query_pause.store(true, Ordering::SeqCst);
            let connection = connect(&server.addr, None).await.unwrap();
            let (lane, results) = spawn_rib_query_lane(connection);
            lane.query(1, "192.0.2.1".into(), best_query("")).unwrap();
            wait_for(|| server.state.rib_query_active.load(Ordering::SeqCst) == 1).await;
            match shutdown {
                "receiver" => drop(results),
                "close" => lane.close(),
                _ => drop(lane),
            }
            wait_for(|| server.state.rib_query_active.load(Ordering::SeqCst) == 0).await;
            assert_eq!(
                server.state.rib_query_cancellations.load(Ordering::SeqCst),
                1
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn rib_query_errors_are_exact_once_and_never_retried() {
        for (code, message) in [
            (tonic::Code::Aborted, "page version expired"),
            (tonic::Code::Unavailable, "RIB unavailable"),
        ] {
            let server = spawn_mock_server(None).await;
            *server.state.list_best_route_error.lock().await = Some((code, message.into()));
            let connection = connect(&server.addr, None).await.unwrap();
            let (lane, mut results) = spawn_rib_query_lane(connection);
            lane.query(1, "192.0.2.1".into(), best_query("opaque"))
                .unwrap();
            let result = loop {
                if let Ok(result) = results.try_recv() {
                    break result;
                }
                tokio::task::yield_now().await;
            };
            let error = result.result.unwrap_err();
            assert_eq!(error.code, code);
            assert_eq!(error.message, message);
            tokio::time::advance(Duration::from_secs(600)).await;
            settle_tasks().await;
            assert_eq!(server.state.list_best_route_calls.load(Ordering::SeqCst), 1);
            assert!(results.try_recv().is_err());
        }
    }

    #[tokio::test]
    async fn rib_query_lane_preserves_bearer_auth_for_both_rpcs() {
        let server = spawn_mock_server(Some("rib-secret")).await;
        let token_file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(token_file.path(), "rib-secret\n").unwrap();
        let connection = connect(&server.addr, token_file.path().to_str())
            .await
            .unwrap();
        let (lane, mut results) = spawn_rib_query_lane(connection);
        lane.query(1, "192.0.2.1".into(), best_query("")).unwrap();
        assert!(receive_result(&mut results).await.result.is_ok());
        lane.query(
            1,
            "192.0.2.1".into(),
            RibQueryKind::ExplainAdvertised {
                prefix: "203.0.113.0".into(),
                prefix_length: 24,
            },
        )
        .unwrap();
        assert!(receive_result(&mut results).await.result.is_ok());

        for supplied in [None, Some("wrong-secret")] {
            let token_file = supplied.map(|token| {
                let file = tempfile::NamedTempFile::new().unwrap();
                std::fs::write(file.path(), token).unwrap();
                file
            });
            let connection = connect(
                &server.addr,
                token_file.as_ref().and_then(|file| file.path().to_str()),
            )
            .await
            .unwrap();
            let (lane, mut results) = spawn_rib_query_lane(connection);
            lane.query(1, "192.0.2.1".into(), best_query("")).unwrap();
            let error = receive_result(&mut results).await.result.unwrap_err();
            assert_eq!(error.code, tonic::Code::Unauthenticated);
            assert_eq!(
                error.message,
                if supplied.is_none() {
                    "missing authorization metadata"
                } else {
                    "invalid bearer token"
                }
            );
            lane.query(
                1,
                "192.0.2.1".into(),
                RibQueryKind::ExplainAdvertised {
                    prefix: "203.0.113.0".into(),
                    prefix_length: 24,
                },
            )
            .unwrap();
            let explain_error = receive_result(&mut results).await.result.unwrap_err();
            assert_eq!(explain_error, error);
            lane.query(
                1,
                "192.0.2.1".into(),
                list_query(RibView::Rejected, RibFamily::Ipv4Unicast, None, ""),
            )
            .unwrap();
            let rejected_error = receive_result(&mut results).await.result.unwrap_err();
            assert_eq!(rejected_error, error);
        }
    }

    fn policy_event(summary: &str) -> rustbgpd_api::proto::BgpEvent {
        rustbgpd_api::proto::BgpEvent {
            timestamp_unix_ms: 1_785_758_400_000,
            category: EventCategory::Route as i32,
            event_type: BgpEventType::RoutePolicyFiltered as i32,
            summary: summary.into(),
            payload: Some(rustbgpd_api::proto::bgp_event::Payload::Route(
                rustbgpd_api::proto::RouteEvent {
                    event_type: rustbgpd_api::proto::RouteEventType::PolicyFiltered as i32,
                    prefix: "203.0.113.0".into(),
                    prefix_length: 24,
                    peer_address: "192.0.2.1".into(),
                    previous_peer_address: "192.0.2.2".into(),
                    target_peer_address: "192.0.2.3".into(),
                    timestamp_unix_ms: 1_785_758_400_000,
                    path_id: 77,
                    reason: "policy_denied".into(),
                    ..Default::default()
                },
            )),
            ..Default::default()
        }
    }

    fn lag_event(summary: &str) -> rustbgpd_api::proto::BgpEvent {
        rustbgpd_api::proto::BgpEvent {
            timestamp_unix_ms: 1_785_758_401_000,
            category: EventCategory::Route as i32,
            event_type: BgpEventType::StreamLagged as i32,
            summary: summary.into(),
            payload: Some(rustbgpd_api::proto::bgp_event::Payload::StreamLag(
                rustbgpd_api::proto::StreamLagEvent {
                    source_category: EventCategory::Route as i32,
                    missed_count: 7,
                    reason: "receiver_lagged".into(),
                },
            )),
            ..Default::default()
        }
    }

    async fn next_event(event_rx: &mut mpsc::Receiver<RouteEventUpdate>) -> RouteEventEntry {
        loop {
            match event_rx.recv().await.unwrap() {
                RouteEventUpdate::Event(event) => return event,
                RouteEventUpdate::StreamStatus(_) => {}
            }
        }
    }

    fn dynamic_range_calls(server: &crate::test_support::MockServerHandle) -> usize {
        server
            .state
            .list_dynamic_neighbors_calls
            .load(Ordering::SeqCst)
    }

    /// Red proof: the old polling parser loses this production-shaped value.
    #[tokio::test]
    async fn rpki_vrp_count_uses_the_exported_family() {
        let server = spawn_mock_server(None).await;
        *server.state.metrics_text.lock().await =
            Some("bgp_rpki_vrps{afi=\"ipv4\"} 12\nbgp_rpki_vrps{afi=\"ipv6\"} 3\n".to_string());
        let connection = connect(&server.addr, None).await.unwrap();
        let mut state = FetcherState::new();
        assert_eq!(
            poll_once(&connection, &mut state, Duration::from_secs(2))
                .await
                .rpki_vrp_count,
            Some(15)
        );
    }

    /// Red proof: putting `GetMetrics` back in every fast poll raises the
    /// pre-deadline call count from one to thirty.
    #[tokio::test(start_paused = true)]
    async fn metrics_scrape_has_an_independent_slow_cadence() {
        let server = spawn_mock_server(None).await;
        let connection = connect(&server.addr, None).await.unwrap();
        let mut state = FetcherState::new();

        poll_once(&connection, &mut state, Duration::from_secs(2)).await;
        for _ in 0..29 {
            tokio::time::advance(Duration::from_secs(2)).await;
            poll_once(&connection, &mut state, Duration::from_secs(2)).await;
        }

        assert_eq!(server.state.metrics_calls.load(Ordering::SeqCst), 1);
        assert_eq!(server.state.health_calls.load(Ordering::SeqCst), 30);
        assert_eq!(server.state.list_neighbors_calls.load(Ordering::SeqCst), 30);

        tokio::time::advance(Duration::from_secs(2)).await;
        poll_once(&connection, &mut state, Duration::from_secs(2)).await;
        assert_eq!(server.state.metrics_calls.load(Ordering::SeqCst), 2);
    }

    /// Red proof: polling dormant inventory on the normal two-second cadence
    /// raises the pre-deadline call count from one to thirty.
    #[tokio::test(start_paused = true)]
    async fn dynamic_ranges_fetch_immediately_then_use_a_slow_empty_cadence() {
        let server = spawn_mock_server(None).await;
        *server.state.list_dynamic_neighbors_response.lock().await =
            vec![rustbgpd_api::proto::DynamicNeighborRange::default(); 2];
        let connection = connect(&server.addr, None).await.unwrap();
        let mut state = FetcherState::new();

        let first = poll_once(&connection, &mut state, Duration::from_secs(2)).await;
        assert_eq!(first.dynamic_range_count, Some(2));
        assert_eq!(first.dynamic_ranges_freshness, Freshness::Fresh);
        for _ in 0..29 {
            tokio::time::advance(Duration::from_secs(2)).await;
            poll_once(&connection, &mut state, Duration::from_secs(2)).await;
        }
        assert_eq!(dynamic_range_calls(&server), 1);

        tokio::time::advance(Duration::from_secs(2)).await;
        poll_once(&connection, &mut state, Duration::from_secs(2)).await;
        assert_eq!(dynamic_range_calls(&server), 2);
    }

    /// Red proof: querying with a live roster increments the first assertion;
    /// removing the re-arm leaves the transition-to-empty count at zero.
    #[tokio::test(start_paused = true)]
    async fn nonempty_roster_skips_dynamic_ranges_and_rearms_next_empty_fetch() {
        let server = spawn_mock_server(None).await;
        let connection = connect(&server.addr, None).await.unwrap();
        let mut state = FetcherState::new();

        server
            .state
            .list_neighbors_failures_remaining
            .store(1, Ordering::SeqCst);
        poll_once(&connection, &mut state, Duration::from_secs(2)).await;
        assert_eq!(dynamic_range_calls(&server), 0);

        *server.state.list_neighbors_response.lock().await =
            vec![rustbgpd_api::proto::NeighborState::default()];
        poll_once(&connection, &mut state, Duration::from_secs(2)).await;
        assert_eq!(dynamic_range_calls(&server), 0);

        server.state.list_neighbors_response.lock().await.clear();
        poll_once(&connection, &mut state, Duration::from_secs(2)).await;
        assert_eq!(dynamic_range_calls(&server), 1);

        tokio::time::advance(Duration::from_secs(2)).await;
        *server.state.list_neighbors_response.lock().await =
            vec![rustbgpd_api::proto::NeighborState::default()];
        poll_once(&connection, &mut state, Duration::from_secs(2)).await;
        assert_eq!(dynamic_range_calls(&server), 1);

        server.state.list_neighbors_response.lock().await.clear();
        poll_once(&connection, &mut state, Duration::from_secs(2)).await;
        assert_eq!(dynamic_range_calls(&server), 2);
    }

    /// Red proof: folding the optional RPC into the core error path marks this
    /// otherwise healthy snapshot disconnected.
    #[tokio::test(start_paused = true)]
    async fn initial_dynamic_range_failure_is_unavailable_without_disconnect() {
        let server = spawn_mock_server(None).await;
        *server.state.list_dynamic_neighbors_error.lock().await = Some((
            tonic::Code::Unavailable,
            "range inventory unavailable".into(),
        ));
        let connection = connect(&server.addr, None).await.unwrap();
        let mut state = FetcherState::new();

        let snapshot = poll_once(&connection, &mut state, Duration::from_secs(2)).await;

        assert_eq!(snapshot.dynamic_range_count, None);
        assert_eq!(snapshot.dynamic_ranges_freshness, Freshness::Unavailable);
        assert!(snapshot.error.is_none());
        assert_eq!(dynamic_range_calls(&server), 1);

        tokio::time::advance(DYNAMIC_RANGES_POLL_INTERVAL - Duration::from_millis(1)).await;
        poll_once(&connection, &mut state, Duration::from_secs(2)).await;
        assert_eq!(dynamic_range_calls(&server), 1);

        tokio::time::advance(Duration::from_millis(1)).await;
        poll_once(&connection, &mut state, Duration::from_secs(2)).await;
        assert_eq!(dynamic_range_calls(&server), 2);
    }

    /// Red proof: clearing the last-good zero on failure makes an unknown
    /// inventory indistinguishable from a proven unconfigured daemon.
    #[tokio::test(start_paused = true)]
    async fn dynamic_range_failure_retains_last_good_zero_as_stale() {
        let server = spawn_mock_server(None).await;
        let connection = connect(&server.addr, None).await.unwrap();
        let mut state = FetcherState::new();

        let first = poll_once(&connection, &mut state, Duration::from_secs(2)).await;
        assert_eq!(first.dynamic_range_count, Some(0));
        assert_eq!(first.dynamic_ranges_freshness, Freshness::Fresh);

        *server.state.list_dynamic_neighbors_error.lock().await = Some((
            tonic::Code::Unavailable,
            "range inventory unavailable".into(),
        ));
        tokio::time::advance(DYNAMIC_RANGES_POLL_INTERVAL).await;
        let failed = poll_once(&connection, &mut state, Duration::from_secs(2)).await;

        assert_eq!(failed.dynamic_range_count, Some(0));
        assert_eq!(failed.dynamic_ranges_freshness, Freshness::Stale);
        assert!(failed.error.is_none());
    }

    /// Red proof: restoring the one-shot startup fetch leaves the second
    /// snapshot's global metadata absent after the first RPC fails.
    #[tokio::test(start_paused = true)]
    async fn global_metadata_retries_until_success_then_stays_cached() {
        let server = spawn_mock_server(None).await;
        server
            .state
            .global_failures_remaining
            .store(1, Ordering::SeqCst);
        let connection = connect(&server.addr, None).await.unwrap();
        let mut state = FetcherState::new();

        let first = poll_once(&connection, &mut state, Duration::from_secs(2)).await;
        assert!(first.global.is_none());
        assert_eq!(first.global_freshness, Freshness::Unavailable);
        assert!(first.error.is_none());

        tokio::time::advance(Duration::from_secs(2)).await;
        let second = poll_once(&connection, &mut state, Duration::from_secs(2)).await;
        assert_eq!(second.global.as_ref().map(|global| global.asn), Some(65001));
        assert_eq!(second.global_freshness, Freshness::Fresh);

        tokio::time::advance(Duration::from_secs(2)).await;
        let third = poll_once(&connection, &mut state, Duration::from_secs(2)).await;
        assert_eq!(third.global.as_ref().map(|global| global.asn), Some(65001));
        assert_eq!(third.global_freshness, Freshness::Fresh);
        assert_eq!(server.state.global_calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn initial_metrics_failure_is_unavailable_without_disconnect() {
        let server = spawn_mock_server(None).await;
        server
            .state
            .metrics_failures_remaining
            .store(1, Ordering::SeqCst);
        let connection = connect(&server.addr, None).await.unwrap();
        let mut state = FetcherState::new();

        let snapshot = poll_once(&connection, &mut state, Duration::from_secs(2)).await;

        assert_eq!(snapshot.rpki_vrp_count, None);
        assert_eq!(snapshot.metrics_freshness, Freshness::Unavailable);
        assert!(snapshot.error.is_none());
        assert_eq!(server.state.metrics_calls.load(Ordering::SeqCst), 1);
    }

    /// Red proof: clearing the cached VRP value on a failed slow scrape makes
    /// the second snapshot report `None` instead of the last-good count.
    #[tokio::test(start_paused = true)]
    async fn metrics_failure_retains_last_good_vrp_count() {
        let server = spawn_mock_server(None).await;
        *server.state.metrics_text.lock().await =
            Some("bgp_rpki_vrps{afi=\"ipv4\"} 12\nbgp_rpki_vrps{afi=\"ipv6\"} 3\n".to_string());
        let connection = connect(&server.addr, None).await.unwrap();
        let mut state = FetcherState::new();

        let first = poll_once(&connection, &mut state, Duration::from_secs(2)).await;
        assert_eq!(first.rpki_vrp_count, Some(15));
        assert_eq!(first.metrics_freshness, Freshness::Fresh);

        server
            .state
            .metrics_failures_remaining
            .store(1, Ordering::SeqCst);
        tokio::time::advance(METRICS_POLL_INTERVAL).await;
        let second = poll_once(&connection, &mut state, Duration::from_secs(2)).await;

        assert_eq!(second.rpki_vrp_count, Some(15));
        assert_eq!(second.metrics_freshness, Freshness::Stale);
        assert!(second.error.is_none());
        assert_eq!(server.state.metrics_calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn successful_metrics_without_rpki_family_clears_last_good_count() {
        let server = spawn_mock_server(None).await;
        *server.state.metrics_text.lock().await =
            Some("bgp_rpki_vrps{afi=\"ipv4\"} 12\nbgp_rpki_vrps{afi=\"ipv6\"} 3\n".to_string());
        let connection = connect(&server.addr, None).await.unwrap();
        let mut state = FetcherState::new();

        let first = poll_once(&connection, &mut state, Duration::from_secs(2)).await;
        assert_eq!(first.rpki_vrp_count, Some(15));
        *server.state.metrics_text.lock().await = Some("# HELP other_metric 1\n".to_string());
        tokio::time::advance(METRICS_POLL_INTERVAL).await;
        let second = poll_once(&connection, &mut state, Duration::from_secs(2)).await;

        assert_eq!(second.rpki_vrp_count, None);
        assert_eq!(second.metrics_freshness, Freshness::Fresh);
        assert!(second.error.is_none());
        assert_eq!(server.state.metrics_calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn optional_deadlines_preserve_core_and_mark_cached_counts_stale() {
        let server = spawn_mock_server(None).await;
        server.state.global_read_stall.store(true, Ordering::SeqCst);
        *server.state.metrics_text.lock().await =
            Some("bgp_rpki_vrps{afi=\"ipv4\"} 12\nbgp_rpki_vrps{afi=\"ipv6\"} 0\n".into());
        let connection = connect(&server.addr, None).await.unwrap();
        let mut state = FetcherState::new();
        let interval = Duration::from_secs(2);
        let first = poll_once(&connection, &mut state, interval).await;
        assert_eq!(first.global_freshness, Freshness::Unavailable);
        assert!(first.health_fresh && first.error.is_none());
        assert_eq!(first.dynamic_range_count, Some(0));
        assert_eq!(first.rpki_vrp_count, Some(12));
        server
            .state
            .global_read_stall
            .store(false, Ordering::SeqCst);
        tokio::time::advance(METRICS_POLL_INTERVAL).await;
        let ranges = server.state.list_dynamic_neighbors_response.lock().await;
        let stalled = poll_once(&connection, &mut state, interval).await;
        assert_eq!(server.state.metrics_calls.load(Ordering::SeqCst), 1);
        assert_eq!(stalled.rpki_vrp_count, Some(12));
        assert_eq!(stalled.metrics_freshness, Freshness::Stale);
        *server.state.metrics_text.lock().await =
            Some("bgp_rpki_vrps{afi=\"ipv4\"} 19\nbgp_rpki_vrps{afi=\"ipv6\"} 0\n".into());
        tokio::time::advance(interval).await;
        let next = poll_once(&connection, &mut state, interval).await;
        drop(ranges);
        assert_eq!(next.rpki_vrp_count, Some(19));
        assert_eq!(next.metrics_freshness, Freshness::Fresh);
        assert_eq!(server.state.metrics_calls.load(Ordering::SeqCst), 2);
        for sample in [stalled, next] {
            assert!(sample.health_fresh && sample.error.is_none());
            assert_eq!(sample.neighbors_freshness, Freshness::Fresh);
            assert_eq!(sample.dynamic_range_count, Some(0));
            assert_eq!(sample.dynamic_ranges_freshness, Freshness::Stale);
        }
    }

    /// A daemon that accepts the connection but never answers must surface
    /// as unavailable by the refresh deadline instead of freezing the loop.
    #[tokio::test]
    async fn unresponsive_daemon_reports_unavailable_by_the_refresh_deadline() {
        let server = spawn_mock_server(None).await;
        server.state.global_read_stall.store(true, Ordering::SeqCst);
        server.state.health_read_stall.store(true, Ordering::SeqCst);
        let connection = connect(&server.addr, None).await.unwrap();
        let (_enabled_tx, enabled_rx) = watch::channel(false);
        let (event_tx, _event_rx) = mpsc::channel(1);
        let (data_tx, mut data_rx) = mpsc::channel(1);
        let _task = spawn_fetcher(
            connection,
            Duration::from_millis(200),
            data_tx,
            event_tx,
            enabled_rx,
        );

        let snapshot = tokio::time::timeout(Duration::from_secs(2), data_rx.recv())
            .await
            .expect("no snapshot arrived within the refresh deadline")
            .expect("fetcher lane closed");
        assert_eq!(snapshot.global_freshness, Freshness::Unavailable);
        assert!(!snapshot.health_fresh);
        assert_eq!(snapshot.neighbors_freshness, Freshness::Unavailable);
        assert_eq!(
            snapshot.error.as_deref(),
            Some("refresh timed out after 200ms")
        );
    }

    /// Red proof: starting the primary stream while disabled or failing to
    /// cancel its response changes the zero/active assertions.
    #[tokio::test]
    async fn route_stream_is_opt_in_and_cancellable() {
        let server = spawn_mock_server(None).await;
        let connection = connect(&server.addr, None).await.unwrap();
        let (enabled_tx, enabled_rx) = watch::channel(false);
        let (event_tx, mut event_rx) = mpsc::channel(1);
        let (data_tx, mut data_rx) = mpsc::channel(1);
        let task = spawn_fetcher(
            connection,
            Duration::from_secs(60),
            data_tx,
            event_tx,
            enabled_rx,
        );

        data_rx.recv().await.unwrap();
        settle_tasks().await;
        assert_eq!(server.state.watch_events_calls.load(Ordering::SeqCst), 0);

        enabled_tx.send(true).unwrap();
        wait_for(|| server.state.watch_events_calls.load(Ordering::SeqCst) == 1).await;
        wait_for(|| server.state.watch_events_active.load(Ordering::SeqCst) == 1).await;
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(1), event_rx.recv()).await,
            Ok(Some(RouteEventUpdate::StreamStatus(None)))
        ));

        enabled_tx.send(false).unwrap();
        wait_for(|| server.state.watch_events_active.load(Ordering::SeqCst) == 0).await;
        assert_eq!(server.state.watch_events_calls.load(Ordering::SeqCst), 1);

        enabled_tx.send(true).unwrap();
        wait_for(|| server.state.watch_events_active.load(Ordering::SeqCst) == 1).await;
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(1), event_rx.recv()).await,
            Ok(Some(RouteEventUpdate::StreamStatus(None)))
        ));
        drop(task);
        wait_for(|| server.state.watch_events_active.load(Ordering::SeqCst) == 0).await;
    }

    /// Red proof: suppressing the admission error loses the exact visible
    /// status.
    #[tokio::test]
    async fn primary_admission_errors_are_visible_without_fallback() {
        for code in [
            tonic::Code::Unimplemented,
            tonic::Code::PermissionDenied,
            tonic::Code::Unavailable,
        ] {
            let server = spawn_mock_server(None).await;
            *server.state.watch_events_admission_error.lock().await =
                Some((code, "primary admission rejected".into()));
            let connection = connect(&server.addr, None).await.unwrap();
            let (_enabled_tx, enabled_rx) = watch::channel(true);
            let (event_tx, mut event_rx) = mpsc::channel(4);
            let task = tokio::spawn(route_event_loop(connection, event_tx, enabled_rx));

            wait_for(|| server.state.watch_events_calls.load(Ordering::SeqCst) == 1).await;
            settle_tasks().await;
            let RouteEventUpdate::StreamStatus(Some(status)) = event_rx.recv().await.unwrap()
            else {
                panic!("stream admission must publish visible status");
            };
            assert_eq!(
                status,
                "route event stream error: primary admission rejected; retrying"
            );
            task.abort();
            let _ = task.await;
        }
    }

    /// Red proof: accepting a non-route event type by numeric coincidence or
    /// reading lag from the conflicting summary breaks these assertions.
    #[tokio::test]
    async fn primary_stream_preserves_policy_context_and_exact_lag_count() {
        let server = spawn_mock_server(None).await;
        let mut non_route = policy_event("must be ignored");
        non_route.event_type = BgpEventType::SessionEstablished as i32;
        *server.state.watch_events_response.lock().await = vec![
            non_route,
            policy_event("misleading policy summary"),
            lag_event("missed 999 events"),
        ];
        let connection = connect(&server.addr, None).await.unwrap();
        let (_enabled_tx, enabled_rx) = watch::channel(true);
        let (event_tx, mut event_rx) = mpsc::channel(8);
        let task = tokio::spawn(route_event_loop(connection, event_tx, enabled_rx));

        let policy = next_event(&mut event_rx).await;
        let lag = next_event(&mut event_rx).await;
        assert_eq!(server.state.watch_events_calls.load(Ordering::SeqCst), 1);
        let request = server.state.last_watch_events.lock().await.clone().unwrap();
        assert_eq!(request.categories, vec![EventCategory::Route as i32]);
        assert!(request.event_types.is_empty());
        assert_eq!(policy.event_type, "policy_filtered");
        assert_eq!(policy.peer_address, "192.0.2.1");
        assert_eq!(policy.previous_peer_address, "192.0.2.2");
        assert_eq!(policy.target_peer_address, "192.0.2.3");
        assert_eq!(policy.reason, "policy_denied");
        assert_eq!(policy.path_id, 77);
        assert_eq!(lag.event_type, "stream_lagged");
        assert_eq!(lag.missed_count, 7);
        assert_eq!(lag.reason, "receiver_lagged");
        task.abort();
        let _ = task.await;
    }

    /// Red proof: suppressing a stream error loses the visible status; removing
    /// the delay reprobes before the exact two-second deadline.
    #[tokio::test(start_paused = true)]
    async fn primary_stream_errors_are_visible_and_reprobe_after_backoff() {
        let server = spawn_mock_server(None).await;
        *server.state.watch_events_stream_error.lock().await =
            Some((tonic::Code::Unavailable, "stream item failed".into()));
        let connection = connect(&server.addr, None).await.unwrap();
        let (_enabled_tx, enabled_rx) = watch::channel(true);
        let (event_tx, mut event_rx) = mpsc::channel(4);
        let task = tokio::spawn(route_event_loop(connection, event_tx, enabled_rx));

        assert!(matches!(
            event_rx.recv().await,
            Some(RouteEventUpdate::StreamStatus(None))
        ));
        let mut visible_error = None;
        for _ in 0..1_000 {
            if let Ok(update) = event_rx.try_recv() {
                visible_error = Some(update);
                break;
            }
            tokio::task::yield_now().await;
        }
        let visible_error = visible_error.expect("stream error status");
        let RouteEventUpdate::StreamStatus(Some(visible_error)) = visible_error else {
            panic!("stream failure must publish visible status");
        };
        assert!(visible_error.contains("stream item failed"));
        tokio::time::advance(ROUTE_STREAM_RECONNECT_BACKOFF - Duration::from_millis(1)).await;
        assert_eq!(server.state.watch_events_calls.load(Ordering::SeqCst), 1);
        tokio::time::advance(Duration::from_millis(1)).await;
        wait_for(|| server.state.watch_events_calls.load(Ordering::SeqCst) == 2).await;
        task.abort();
        let _ = task.await;
    }

    /// Red proof: removing the clean-end delay increments the second-call
    /// assertion before its exact two-second deadline.
    #[tokio::test(start_paused = true)]
    async fn primary_clean_end_reprobes_primary_after_backoff() {
        let server = spawn_mock_server(None).await;
        server
            .state
            .watch_events_clean_end
            .store(true, Ordering::SeqCst);
        let connection = connect(&server.addr, None).await.unwrap();
        let (_enabled_tx, enabled_rx) = watch::channel(true);
        let (event_tx, _event_rx) = mpsc::channel(4);
        let task = tokio::spawn(route_event_loop(connection, event_tx, enabled_rx));

        wait_for(|| server.state.watch_events_calls.load(Ordering::SeqCst) == 1).await;
        wait_for(|| {
            server
                .state
                .watch_events_terminations
                .load(Ordering::SeqCst)
                == 1
        })
        .await;
        settle_tasks().await;
        tokio::time::advance(ROUTE_STREAM_RECONNECT_BACKOFF - Duration::from_millis(1)).await;
        assert_eq!(server.state.watch_events_calls.load(Ordering::SeqCst), 1);
        tokio::time::advance(Duration::from_millis(1)).await;
        wait_for(|| server.state.watch_events_calls.load(Ordering::SeqCst) == 2).await;
        task.abort();
        let _ = task.await;
    }

    /// Red proof: calling first failure stale or dropping cached values changes assertions.
    #[tokio::test]
    async fn transient_poll_failure_retains_last_good_health_and_neighbors() {
        let server = spawn_mock_server(None).await;
        let connection = connect(&server.addr, None).await.unwrap();
        let mut state = FetcherState::new();

        server
            .state
            .list_neighbors_failures_remaining
            .store(1, Ordering::SeqCst);
        let unavailable = poll_once(&connection, &mut state, Duration::from_secs(2)).await;
        assert_eq!(unavailable.neighbors_freshness, Freshness::Unavailable);
        let first = poll_once(&connection, &mut state, Duration::from_secs(2)).await;
        assert!(first.health_fresh);
        assert_eq!(first.neighbors_freshness, Freshness::Fresh);
        assert_eq!(
            first.health.as_ref().map(|health| health.total_routes),
            Some(10)
        );
        assert!(first.neighbors.is_empty());

        server
            .state
            .health_failures_remaining
            .store(1, Ordering::SeqCst);
        server
            .state
            .list_neighbors_failures_remaining
            .store(1, Ordering::SeqCst);
        let failed = poll_once(&connection, &mut state, Duration::from_secs(2)).await;

        assert!(!failed.health_fresh);
        assert_eq!(failed.neighbors_freshness, Freshness::Stale);
        assert_eq!(
            failed.health.as_ref().map(|health| health.total_routes),
            Some(10)
        );
        assert!(failed.neighbors.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn default_poll_keeps_sessions_after_the_daemons_rib_deadline() {
        let server = spawn_mock_server(None).await;
        let health = server.state.health_gate_reason.lock().await;
        let mut pages = server.state.list_neighbors_pages.lock().await;
        let connection = connect(&server.addr, None).await.unwrap();
        let poll = tokio::spawn(async move {
            poll_once(
                &connection,
                &mut FetcherState::new(),
                Duration::from_secs(2),
            )
            .await
        });
        while server.state.health_calls.load(Ordering::SeqCst) == 0 {
            assert!(!poll.is_finished());
            tokio::task::yield_now().await;
        }
        // Spend most of the two-second tick delivering the core reads.
        tokio::time::advance(Duration::from_millis(1800)).await;
        drop(health);
        while server.state.list_neighbors_calls.load(Ordering::SeqCst) == 0 {
            assert!(!poll.is_finished());
            tokio::task::yield_now().await;
        }
        // 1.9 s peer-manager read, 2 s RIB timeout and 500 ms of delivery.
        // 6.2 s from poll start would exhaust even a six-second inventory
        // deadline if it were anchored before the core reads.
        tokio::time::advance(Duration::from_millis(4400)).await;
        tokio::task::yield_now().await;
        assert!(!poll.is_finished());
        pages.push_back(rustbgpd_api::proto::ListNeighborsResponse {
            neighbors: vec![rustbgpd_api::proto::NeighborState {
                prefixes_received: 17,
                rib_status: rustbgpd_api::proto::NeighborRibStatus::Timeout.into(),
                ..Default::default()
            }],
            rib_status: rustbgpd_api::proto::NeighborRibStatus::Timeout.into(),
            ..Default::default()
        });
        drop(pages);
        let snapshot = poll.await.unwrap();
        assert_eq!(snapshot.neighbors_freshness, Freshness::Fresh);
        assert_eq!(snapshot.neighbors[0].prefixes_received, 17);
        assert_eq!(snapshot.neighbors_rib_status, "timeout");
    }

    #[tokio::test]
    async fn poll_once_keeps_partial_rib_status_across_pages() {
        let server = spawn_mock_server(None).await;
        {
            let mut pages = server.state.list_neighbors_pages.lock().await;
            pages.push_back(rustbgpd_api::proto::ListNeighborsResponse {
                next_page_token: "next".to_string(),
                total_count: 1,
                rib_status: rustbgpd_api::proto::NeighborRibStatus::Timeout as i32,
                ..Default::default()
            });
            pages.push_back(rustbgpd_api::proto::ListNeighborsResponse {
                total_count: 1,
                rib_status: rustbgpd_api::proto::NeighborRibStatus::Available as i32,
                ..Default::default()
            });
        }
        let connection = connect(&server.addr, None).await.unwrap();
        let mut state = FetcherState::new();
        let snapshot = poll_once(&connection, &mut state, Duration::from_secs(2)).await;
        assert_eq!(snapshot.neighbors_freshness, Freshness::Fresh);
        assert_eq!(snapshot.neighbors_rib_status, "timeout");
    }
}
