//! Per-collector async TCP client.
//!
//! Maintains a persistent connection to a single BMP collector.
//! Reconnects with backoff on failure. Sends pre-encoded BMP
//! messages received via an mpsc channel.

use std::sync::Arc;
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::Duration;

use bytes::Bytes;
use rustbgpd_telemetry::BgpMetrics;
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot, watch};
use tracing::{debug, info, warn};

use crate::codec;
use crate::status::BmpClientStatusGuard;
use crate::types::{BmpClientConfig, BmpControlEvent};

/// Write timeout for BMP collector TCP writes.
const BMP_WRITE_TIMEOUT_SECS: u64 = 5;
const CONTROL_TIMEOUT: Duration = Duration::from_secs(1);
const COLLECTOR_CHANNEL_CAPACITY: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PostConnectWriteOutcome {
    Sent,
    Retry,
    Shutdown,
}

/// Per-collector BMP client.
///
/// Connects to a single collector, sends an Initiation message, then
/// streams pre-encoded BMP messages from its channel. Reconnects on
/// connection failure with capped exponential backoff.
pub struct BmpClient {
    config: BmpClientConfig,
    sys_name: String,
    sys_descr: String,
    control_tx: mpsc::Sender<BmpControlEvent>,
    metrics: BgpMetrics,
    reconnect_shutdown: Option<watch::Receiver<bool>>,
    termination_reason: Option<Arc<AtomicU16>>,
    status: Option<BmpClientStatusGuard>,
}

impl BmpClient {
    fn generation_closed<T>(rx: &mpsc::Receiver<T>, stop: &watch::Receiver<bool>) -> bool {
        rx.is_closed() && !reconnect_shutdown_requested(stop)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "the teardown owns the receiver, stream, generation, shutdown watch and retry state together"
    )]
    async fn close_generation_and_retry(
        &self,
        mut receiver: mpsc::Receiver<Bytes>,
        mut stream: TcpStream,
        stream_clean: bool,
        generation: u64,
        shutdown: &mut watch::Receiver<bool>,
        backoff: &mut Duration,
        max_backoff: Duration,
    ) -> bool {
        self.record_disconnected();
        self.notify_disconnected(
            self.config.collector_id,
            self.config.collector_addr,
            generation,
        );
        if reconnect_shutdown_requested(shutdown) {
            if stream_clean {
                while let Ok(message) = receiver.try_recv() {
                    if Self::write_all_with_timeout(&mut stream, &message)
                        .await
                        .is_err()
                    {
                        // A failed write may have left a partial frame on the
                        // wire; do not append Termination to it.
                        return true;
                    }
                }
                self.send_termination(&mut stream).await;
            }
            return true;
        }
        drop(receiver);
        drop(stream);
        wait_post_connect_retry(shutdown, backoff, max_backoff).await;
        reconnect_shutdown_requested(shutdown)
    }

    fn notify_disconnected(
        &self,
        collector_id: usize,
        collector_addr: std::net::SocketAddr,
        generation: u64,
    ) {
        if let Err(send_err) = self
            .control_tx
            .try_send(BmpControlEvent::CollectorDisconnected {
                collector_id,
                collector_addr,
                generation,
            })
        {
            let reason = match send_err {
                mpsc::error::TrySendError::Full(_) => "channel_full",
                mpsc::error::TrySendError::Closed(_) => "channel_closed",
            };
            self.record_control_drop("collector_disconnected", reason);
        }
    }

    async fn write_all_with_timeout<W>(stream: &mut W, msg: &[u8]) -> std::io::Result<()>
    where
        W: AsyncWrite + Unpin,
    {
        match tokio::time::timeout(
            Duration::from_secs(BMP_WRITE_TIMEOUT_SECS),
            stream.write_all(msg),
        )
        .await
        {
            Ok(result) => result,
            Err(_) => Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "BMP collector write timed out",
            )),
        }
    }

    async fn flush_with_timeout<W>(stream: &mut W) -> std::io::Result<()>
    where
        W: AsyncWrite + Unpin,
    {
        match tokio::time::timeout(Duration::from_secs(BMP_WRITE_TIMEOUT_SECS), stream.flush())
            .await
        {
            Ok(result) => result,
            Err(_) => Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "BMP collector flush timed out",
            )),
        }
    }

    async fn send_termination<W>(&self, stream: &mut W)
    where
        W: AsyncWrite + Unpin,
    {
        let reason = self
            .termination_reason
            .as_ref()
            .map_or(0, |reason| reason.load(Ordering::SeqCst));
        let (code, text) = if reason == 4 {
            (4, "collector removed from configuration")
        } else {
            (0, "daemon shutting down")
        };
        let term = codec::encode_termination(code, text, self.config.version);
        let _ = Self::write_all_with_timeout(stream, &term).await;
        let _ = Self::flush_with_timeout(stream).await;
    }

    async fn wait_post_connect_retry_or_terminate<W>(
        &self,
        stream: &mut W,
        stream_clean: bool,
        shutdown: &mut watch::Receiver<bool>,
        backoff: &mut Duration,
        max_backoff: Duration,
    ) -> bool
    where
        W: AsyncWrite + Unpin,
    {
        if reconnect_shutdown_requested(shutdown) {
            if stream_clean {
                self.send_termination(stream).await;
            }
            return true;
        }
        wait_post_connect_retry(shutdown, backoff, max_backoff).await;
        if reconnect_shutdown_requested(shutdown) {
            if stream_clean {
                self.send_termination(stream).await;
            }
            return true;
        }
        false
    }

    async fn send_initiation_or_retry<W>(
        &self,
        stream: &mut W,
        message: &[u8],
        shutdown: &mut watch::Receiver<bool>,
        backoff: &mut Duration,
        max_backoff: Duration,
    ) -> PostConnectWriteOutcome
    where
        W: AsyncWrite + Unpin,
    {
        if let Err(error) = Self::write_all_with_timeout(stream, message).await {
            self.record_error(&error);
            warn!(collector = %self.config.collector_addr, %error, "failed to send BMP Initiation");
            return if self
                .wait_post_connect_retry_or_terminate(stream, false, shutdown, backoff, max_backoff)
                .await
            {
                PostConnectWriteOutcome::Shutdown
            } else {
                PostConnectWriteOutcome::Retry
            };
        }
        PostConnectWriteOutcome::Sent
    }

    async fn send_live_or_retry<W>(&self, stream: &mut W, message: &[u8]) -> PostConnectWriteOutcome
    where
        W: AsyncWrite + Unpin,
    {
        if let Err(error) = Self::write_all_with_timeout(stream, message).await {
            self.record_error(&error);
            warn!(collector = %self.config.collector_addr, %error, "BMP write failed, reconnecting");
            return PostConnectWriteOutcome::Retry;
        }
        PostConnectWriteOutcome::Sent
    }

    /// Create a new BMP client for the given collector.
    #[must_use]
    pub fn new(
        config: BmpClientConfig,
        sys_name: String,
        sys_descr: String,
        control_tx: mpsc::Sender<BmpControlEvent>,
        metrics: BgpMetrics,
    ) -> Self {
        Self {
            config,
            sys_name,
            sys_descr,
            control_tx,
            metrics,
            reconnect_shutdown: None,
            termination_reason: None,
            status: None,
        }
    }

    /// Own this client generation's collector status row.
    #[must_use]
    pub fn with_collector_status(mut self, status: BmpClientStatusGuard) -> Self {
        self.status = Some(status);
        self
    }

    fn record_error(&self, error: impl std::fmt::Display) {
        if let Some(status) = &self.status {
            status.failed(error);
        }
    }

    fn record_connected(&self) {
        if let Some(status) = &self.status {
            status.connected();
        }
    }

    fn record_disconnected(&self) {
        if let Some(status) = &self.status {
            status.disconnected();
        }
    }

    fn record_control_drop(&self, kind: &str, reason: &str) {
        if let Some(status) = &self.status {
            status.record_control_drop(kind, reason);
        } else {
            self.metrics.record_bmp_control_event_drop(
                &self.config.collector_addr.to_string(),
                kind,
                reason,
            );
        }
    }

    /// Stop retrying a disconnected collector when daemon shutdown begins.
    ///
    /// The signal interrupts connection and bootstrap retries. Once shutdown
    /// is signaled, a live client drains the manager-accepted queue and sends
    /// Termination last; ordinary generation closure discards its invalidated
    /// queue and reconnects.
    #[must_use]
    pub fn with_reconnect_shutdown(mut self, shutdown: watch::Receiver<bool>) -> Self {
        self.reconnect_shutdown = Some(shutdown);
        self
    }

    /// Set the Termination reason written when a manager-owned stop signal
    /// ends this client's connection (4 for removed collectors, 0 otherwise).
    #[must_use]
    pub(crate) fn with_termination_reason(mut self, reason: Arc<AtomicU16>) -> Self {
        self.termination_reason = Some(reason);
        self
    }

    /// Run the client loop. Connects, sends Initiation, streams messages.
    /// Returns when coordinated daemon shutdown closes the active generation.
    #[expect(
        clippy::too_many_lines,
        reason = "the ordered TCP generation lifecycle is kept in one state-machine loop"
    )]
    pub async fn run(mut self) {
        let addr = self.config.collector_addr;
        let id = self.config.collector_id;
        let max_backoff = Duration::from_secs(self.config.reconnect_interval.max(1));
        let mut post_connect_backoff = Duration::from_secs(1).min(max_backoff);

        // Keep the fallback sender alive for callers that do not install a
        // daemon shutdown signal. A closed watch channel is treated as a stop
        // request by the reconnect loop.
        let (_fallback_shutdown_tx, fallback_shutdown_rx) = watch::channel(false);
        let mut reconnect_shutdown = self
            .reconnect_shutdown
            .take()
            .unwrap_or(fallback_shutdown_rx);

        'reconnect: loop {
            let Some(mut stream) = connect_with_reconnect_shutdown_observed(
                addr,
                max_backoff,
                &mut reconnect_shutdown,
                connect_collector,
                |error| self.record_error(error),
            )
            .await
            else {
                info!(collector = %addr, "BMP reconnect loop shutting down");
                return;
            };

            // Send Initiation message (framed at this collector's
            // configured BMP version)
            let init_msg =
                codec::encode_initiation(&self.sys_name, &self.sys_descr, self.config.version);
            match self
                .send_initiation_or_retry(
                    &mut stream,
                    &init_msg,
                    &mut reconnect_shutdown,
                    &mut post_connect_backoff,
                    max_backoff,
                )
                .await
            {
                PostConnectWriteOutcome::Sent => {}
                PostConnectWriteOutcome::Retry => continue,
                PostConnectWriteOutcome::Shutdown => return,
            }

            let (sender, mut rx) = mpsc::channel(COLLECTOR_CHANNEL_CAPACITY);
            let (bootstrap_tx, bootstrap_rx) = oneshot::channel();
            let event = BmpControlEvent::CollectorConnected {
                collector_id: id,
                collector_addr: addr,
                sender,
                bootstrap: bootstrap_tx,
            };
            let bootstrap = match tokio::time::timeout(CONTROL_TIMEOUT, self.control_tx.send(event))
                .await
            {
                Ok(Ok(())) => match tokio::time::timeout(CONTROL_TIMEOUT, bootstrap_rx).await {
                    Ok(Ok(bootstrap)) => bootstrap,
                    Ok(Err(_)) => {
                        self.record_control_drop("collector_connected", "channel_closed");
                        self.record_error("BMP manager dropped bootstrap acknowledgement");
                        warn!(collector = %addr, "BMP manager dropped bootstrap acknowledgement");
                        if self
                            .wait_post_connect_retry_or_terminate(
                                &mut stream,
                                true,
                                &mut reconnect_shutdown,
                                &mut post_connect_backoff,
                                max_backoff,
                            )
                            .await
                        {
                            return;
                        }
                        continue;
                    }
                    Err(_) => {
                        self.record_control_drop("collector_connected", "channel_timeout");
                        self.record_error("BMP manager bootstrap acknowledgement timed out");
                        warn!(collector = %addr, "BMP manager bootstrap acknowledgement timed out");
                        if self
                            .wait_post_connect_retry_or_terminate(
                                &mut stream,
                                true,
                                &mut reconnect_shutdown,
                                &mut post_connect_backoff,
                                max_backoff,
                            )
                            .await
                        {
                            return;
                        }
                        continue;
                    }
                },
                Ok(Err(_)) => {
                    self.record_control_drop("collector_connected", "channel_closed");
                    self.record_error("BMP control channel closed");
                    if self
                        .wait_post_connect_retry_or_terminate(
                            &mut stream,
                            true,
                            &mut reconnect_shutdown,
                            &mut post_connect_backoff,
                            max_backoff,
                        )
                        .await
                    {
                        return;
                    }
                    continue;
                }
                Err(_) => {
                    self.record_control_drop("collector_connected", "channel_timeout");
                    self.record_error("BMP control channel send timed out");
                    warn!(collector = %addr, "BMP control channel send timed out");
                    if self
                        .wait_post_connect_retry_or_terminate(
                            &mut stream,
                            true,
                            &mut reconnect_shutdown,
                            &mut post_connect_backoff,
                            max_backoff,
                        )
                        .await
                    {
                        return;
                    }
                    continue;
                }
            };
            // Only now does the collector get messages. Before, a collector that
            // never gets this far would look connected on every attempt.
            self.record_connected();
            for message in bootstrap.messages {
                if Self::generation_closed(&rx, &reconnect_shutdown) {
                    if self
                        .close_generation_and_retry(
                            rx,
                            stream,
                            true,
                            bootstrap.generation,
                            &mut reconnect_shutdown,
                            &mut post_connect_backoff,
                            max_backoff,
                        )
                        .await
                    {
                        return;
                    }
                    continue 'reconnect;
                }
                if let Err(e) = Self::write_all_with_timeout(&mut stream, &message).await {
                    self.record_error(&e);
                    warn!(collector = %addr, error = %e, "failed to write BMP bootstrap");
                    if self
                        .close_generation_and_retry(
                            rx,
                            stream,
                            false,
                            bootstrap.generation,
                            &mut reconnect_shutdown,
                            &mut post_connect_backoff,
                            max_backoff,
                        )
                        .await
                    {
                        return;
                    }
                    continue 'reconnect;
                }
            }
            if Self::generation_closed(&rx, &reconnect_shutdown) {
                if self
                    .close_generation_and_retry(
                        rx,
                        stream,
                        true,
                        bootstrap.generation,
                        &mut reconnect_shutdown,
                        &mut post_connect_backoff,
                        max_backoff,
                    )
                    .await
                {
                    return;
                }
                continue;
            }

            match tokio::time::timeout(
                CONTROL_TIMEOUT,
                self.control_tx
                    .send(BmpControlEvent::CollectorBootstrapComplete {
                        collector_id: id,
                        generation: bootstrap.generation,
                    }),
            )
            .await
            {
                Ok(Ok(())) => {
                    post_connect_backoff = Duration::from_secs(1).min(max_backoff);
                }
                Ok(Err(_)) => {
                    self.record_control_drop("collector_bootstrap_complete", "channel_closed");
                    self.record_error("BMP control channel closed");
                    if self
                        .close_generation_and_retry(
                            rx,
                            stream,
                            true,
                            bootstrap.generation,
                            &mut reconnect_shutdown,
                            &mut post_connect_backoff,
                            max_backoff,
                        )
                        .await
                    {
                        return;
                    }
                    continue;
                }
                Err(_) => {
                    self.record_control_drop("collector_bootstrap_complete", "channel_timeout");
                    self.record_error("BMP control channel send timed out");
                    warn!(collector = %addr, "BMP control channel send timed out");
                    if self
                        .close_generation_and_retry(
                            rx,
                            stream,
                            true,
                            bootstrap.generation,
                            &mut reconnect_shutdown,
                            &mut post_connect_backoff,
                            max_backoff,
                        )
                        .await
                    {
                        return;
                    }
                    continue;
                }
            }

            // Stream messages until error or channel close. Also observe the
            // collector's read side: a remote close while idle must reconnect
            // before the next outgoing write.
            let mut discard = [0u8; 64];
            loop {
                let event = tokio::select! {
                    biased;
                    read = stream.read(&mut discard) => match read {
                        Ok(0) => {
                            self.record_error("collector closed the connection");
                            Err(())
                        }
                        Err(error) => {
                            self.record_error(error);
                            Err(())
                        }
                        Ok(_) => match rx.try_recv() {
                            Ok(message) => Ok(Some(message)),
                            Err(mpsc::error::TryRecvError::Disconnected) => Ok(None),
                            Err(mpsc::error::TryRecvError::Empty) => continue,
                        },
                    },
                    message = rx.recv() => Ok(message),
                };
                let msg = match event {
                    Ok(Some(msg)) => msg,
                    Err(()) => {
                        if self
                            .close_generation_and_retry(
                                rx,
                                stream,
                                false,
                                bootstrap.generation,
                                &mut reconnect_shutdown,
                                &mut post_connect_backoff,
                                max_backoff,
                            )
                            .await
                        {
                            return;
                        }
                        continue 'reconnect;
                    }
                    Ok(None) => {
                        if reconnect_shutdown_requested(&reconnect_shutdown) {
                            // Coordinated shutdown closes the generation sender
                            // only after the manager's final messages are queued.
                            self.send_termination(&mut stream).await;
                            info!(collector = %addr, "BMP client shutting down");
                            return;
                        }
                        if self
                            .close_generation_and_retry(
                                rx,
                                stream,
                                true,
                                bootstrap.generation,
                                &mut reconnect_shutdown,
                                &mut post_connect_backoff,
                                max_backoff,
                            )
                            .await
                        {
                            return;
                        }
                        continue 'reconnect;
                    }
                };
                if Self::generation_closed(&rx, &reconnect_shutdown) {
                    if self
                        .close_generation_and_retry(
                            rx,
                            stream,
                            true,
                            bootstrap.generation,
                            &mut reconnect_shutdown,
                            &mut post_connect_backoff,
                            max_backoff,
                        )
                        .await
                    {
                        return;
                    }
                    continue 'reconnect;
                }

                match self.send_live_or_retry(&mut stream, &msg).await {
                    PostConnectWriteOutcome::Sent => {}
                    PostConnectWriteOutcome::Retry => {
                        if self
                            .close_generation_and_retry(
                                rx,
                                stream,
                                false,
                                bootstrap.generation,
                                &mut reconnect_shutdown,
                                &mut post_connect_backoff,
                                max_backoff,
                            )
                            .await
                        {
                            return;
                        }
                        continue 'reconnect;
                    }
                    PostConnectWriteOutcome::Shutdown => return,
                }
            }
        }
    }
}

fn reconnect_shutdown_requested(shutdown: &watch::Receiver<bool>) -> bool {
    *shutdown.borrow() || shutdown.has_changed().is_err()
}

/// Wait between failed post-connect handshakes without delaying shutdown.
async fn wait_reconnect_backoff(shutdown: &mut watch::Receiver<bool>, delay: Duration) {
    if reconnect_shutdown_requested(shutdown) {
        return;
    }
    tokio::select! {
        biased;
        _ = shutdown.changed() => {}
        () = tokio::time::sleep(delay) => {}
    }
}

/// Connect to a collector so that the connection ends about two minutes after
/// its host stops answering. Keepalive covers an idle connection, the user
/// timeout one with messages in flight. The user timeout also ends a
/// connection whose receive window stays full for that long.
async fn connect_collector(addr: std::net::SocketAddr) -> std::io::Result<TcpStream> {
    let stream = TcpStream::connect(addr).await?;
    let socket = socket2::SockRef::from(&stream);
    socket.set_tcp_keepalive(
        &socket2::TcpKeepalive::new()
            .with_time(Duration::from_secs(60))
            .with_interval(Duration::from_secs(15))
            .with_retries(4),
    )?;
    #[cfg(target_os = "linux")]
    socket.set_tcp_user_timeout(Some(Duration::from_secs(120)))?;
    Ok(stream)
}

async fn wait_post_connect_retry(
    shutdown: &mut watch::Receiver<bool>,
    backoff: &mut Duration,
    max_backoff: Duration,
) {
    wait_reconnect_backoff(shutdown, *backoff).await;
    *backoff = backoff.saturating_mul(2).min(max_backoff);
}

#[cfg(test)]
async fn connect_with_reconnect_shutdown<F, Fut>(
    addr: std::net::SocketAddr,
    max_backoff: Duration,
    shutdown: &mut watch::Receiver<bool>,
    connect: F,
) -> Option<TcpStream>
where
    F: FnMut(std::net::SocketAddr) -> Fut,
    Fut: std::future::Future<Output = std::io::Result<TcpStream>>,
{
    connect_with_reconnect_shutdown_observed(addr, max_backoff, shutdown, connect, |_| {}).await
}

async fn connect_with_reconnect_shutdown_observed<F, Fut>(
    addr: std::net::SocketAddr,
    max_backoff: Duration,
    shutdown: &mut watch::Receiver<bool>,
    mut connect: F,
    mut on_error: impl FnMut(&std::io::Error),
) -> Option<TcpStream>
where
    F: FnMut(std::net::SocketAddr) -> Fut,
    Fut: std::future::Future<Output = std::io::Result<TcpStream>>,
{
    let mut backoff = Duration::from_secs(1);
    let mut logged_failure = false;

    loop {
        if reconnect_shutdown_requested(shutdown) {
            return None;
        }

        let connect_result = tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || reconnect_shutdown_requested(shutdown) {
                    return None;
                }
                continue;
            }
            result = connect(addr) => result,
        };

        match connect_result {
            Ok(stream) => {
                info!(collector = %addr, "connected to BMP collector");
                return Some(stream);
            }
            Err(e) => {
                on_error(&e);
                if logged_failure {
                    debug!(collector = %addr, error = %e, backoff_secs = backoff.as_secs(), "BMP connect failed");
                } else {
                    logged_failure = true;
                    warn!(collector = %addr, error = %e, backoff_secs = backoff.as_secs(), "BMP connect failed");
                }
            }
        }

        if reconnect_shutdown_requested(shutdown) {
            return None;
        }
        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || reconnect_shutdown_requested(shutdown) {
                    return None;
                }
            }
            () = tokio::time::sleep(backoff) => {}
        }
        backoff = (backoff * 2).min(max_backoff);
    }
}

#[cfg(test)]
mod tests {
    use std::pin::Pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Poll};

    use super::*;
    use crate::BmpCollectorStatusHandle;
    use crate::types::BmpVersion;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    fn collector_gauge(metrics: &BgpMetrics, addr: std::net::SocketAddr) -> Option<f64> {
        metrics
            .registry()
            .gather()
            .into_iter()
            .find(|family| family.name() == "bmp_collector_connected")
            .and_then(|mut family| {
                family
                    .take_metric()
                    .into_iter()
                    .find(|metric| {
                        metric.get_label().iter().any(|label| {
                            label.name() == "collector" && label.value() == addr.to_string()
                        })
                    })
                    .map(|metric| metric.get_gauge().get_value())
            })
    }

    fn status_handle_with_guard(
        metrics: &BgpMetrics,
        id: usize,
        addr: std::net::SocketAddr,
    ) -> (BmpCollectorStatusHandle, crate::BmpClientStatusGuard) {
        let handle = BmpCollectorStatusHandle::new(metrics.clone());
        handle.replace_collectors([(Some(id), addr.to_string())]);
        let guard = handle.claim_client(id, &addr.to_string()).unwrap();
        (handle, guard)
    }

    fn control_drop_count(metrics: &BgpMetrics, kind: &str, reason: &str) -> f64 {
        metrics
            .registry()
            .gather()
            .iter()
            .find(|family| family.name() == "bmp_control_event_drops_total")
            .map_or(0.0, |family| {
                family
                    .get_metric()
                    .iter()
                    .filter(|metric| {
                        metric
                            .get_label()
                            .iter()
                            .any(|label| label.name() == "kind" && label.value() == kind)
                            && metric
                                .get_label()
                                .iter()
                                .any(|label| label.name() == "reason" && label.value() == reason)
                    })
                    .map(|metric| metric.get_counter().get_value())
                    .sum()
            })
    }

    struct StalledWriter;

    impl AsyncWrite for StalledWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Poll::Pending
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Pending
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    struct BrokenWriter;

    impl AsyncWrite for BrokenWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "injected initiation failure",
            )))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// Load-bearing proof: replacing the connect select with a plain await
    /// trips the pending-connect assertion; replacing the backoff select with
    /// a plain sleep trips the reconnect-sleep assertion; deleting only the
    /// pre-connect state check leaves a receiver subscribed after shutdown in
    /// its pending connector and trips the already-signaled assertion.
    #[tokio::test(start_paused = true)]
    async fn reconnect_shutdown_interrupts_connect_and_backoff() {
        let addr = "127.0.0.1:9".parse().unwrap();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let mut connect_shutdown = shutdown_rx.clone();
        let connect_task = tokio::spawn(async move {
            connect_with_reconnect_shutdown(
                addr,
                Duration::from_secs(30),
                &mut connect_shutdown,
                |_| std::future::pending::<std::io::Result<TcpStream>>(),
            )
            .await
        });

        let attempts = Arc::new(AtomicUsize::new(0));
        let backoff_attempts = Arc::clone(&attempts);
        let mut backoff_shutdown = shutdown_rx.clone();
        let backoff_task = tokio::spawn(async move {
            connect_with_reconnect_shutdown(
                addr,
                Duration::from_secs(30),
                &mut backoff_shutdown,
                move |_| {
                    backoff_attempts.fetch_add(1, Ordering::SeqCst);
                    std::future::ready(Err(std::io::Error::new(
                        std::io::ErrorKind::ConnectionRefused,
                        "test refusal",
                    )))
                },
            )
            .await
        });

        while attempts.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
        assert_eq!(attempts.load(Ordering::SeqCst), 1);

        shutdown_tx.send(true).unwrap();
        tokio::task::yield_now().await;
        assert!(
            connect_task.is_finished(),
            "pending connect ignored shutdown"
        );
        assert!(
            backoff_task.is_finished(),
            "reconnect sleep ignored shutdown"
        );
        assert!(connect_task.await.unwrap().is_none());
        assert!(backoff_task.await.unwrap().is_none());

        let mut already_signaled = shutdown_tx.subscribe();
        let already_signaled_task = tokio::spawn(async move {
            connect_with_reconnect_shutdown(
                addr,
                Duration::from_secs(30),
                &mut already_signaled,
                |_| std::future::pending::<std::io::Result<TcpStream>>(),
            )
            .await
        });
        tokio::task::yield_now().await;
        assert!(
            already_signaled_task.is_finished(),
            "receiver subscribed after shutdown attempted a connection"
        );
        assert!(already_signaled_task.await.unwrap().is_none());
    }

    /// A collector that keeps sending bytes must not starve queued BMP
    /// exports, generation closure, or coordinated shutdown.
    #[tokio::test]
    async fn continuous_collector_bytes_do_not_starve_exports_and_shutdown() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (control_tx, mut control_rx) = mpsc::channel(8);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let payload = Bytes::from_static(b"queued-before-shutdown");

        let client = BmpClient::new(
            BmpClientConfig {
                collector_id: 7,
                collector_addr: addr,
                reconnect_interval: 1,
                version: BmpVersion::V3,
            },
            "rustbgpd".to_string(),
            "test".to_string(),
            control_tx,
            BgpMetrics::new(),
        )
        .with_reconnect_shutdown(shutdown_rx);
        let handle = tokio::spawn(client.run());

        let (stream, _) = listener.accept().await.unwrap();
        let initiation = codec::encode_initiation("rustbgpd", "test", BmpVersion::V3);
        let (mut read_half, mut write_half) = stream.into_split();
        let mut observed = vec![0; initiation.len()];
        read_half.read_exact(&mut observed).await.unwrap();
        assert_eq!(observed, initiation);
        let BmpControlEvent::CollectorConnected {
            sender, bootstrap, ..
        } = control_rx.recv().await.unwrap()
        else {
            panic!("expected connected");
        };
        bootstrap
            .send(crate::types::BmpCollectorBootstrap {
                generation: 42,
                messages: vec![],
            })
            .unwrap();
        assert!(matches!(
            control_rx.recv().await,
            Some(BmpControlEvent::CollectorBootstrapComplete { generation: 42, .. })
        ));

        let (started_tx, started_rx) = oneshot::channel();
        let writer = tokio::spawn(async move {
            let bytes = [b'x'; 256];
            write_half.write_all(&bytes).await.unwrap();
            let _ = started_tx.send(());
            loop {
                if write_half.write_all(&bytes).await.is_err() {
                    break;
                }
            }
        });
        started_rx.await.unwrap();

        sender.send(payload.clone()).await.unwrap();
        shutdown_tx.send(true).unwrap();
        drop(sender);

        let termination = codec::encode_termination(0, "daemon shutting down", BmpVersion::V3);
        let mut tail = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), read_half.read_to_end(&mut tail))
            .await
            .expect("collector bytes starved queued exports and shutdown")
            .unwrap();
        writer.abort();
        let mut expected = payload.to_vec();
        expected.extend_from_slice(&termination);
        assert_eq!(tail, expected);
        handle.await.unwrap();
    }

    /// Load-bearing proof: adding an eager post-Initiation shutdown select
    /// drops the queued payload and Termination; deleting only the
    /// channel-close Termination encode, write, and flush retains the payload
    /// but makes the exact Termination suffix assertion red.
    #[tokio::test]
    async fn connected_shutdown_drains_payload_then_sends_exact_termination() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (control_tx, mut control_rx) = mpsc::channel(8);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let payload = Bytes::from_static(b"queued-before-shutdown");

        let client = BmpClient::new(
            BmpClientConfig {
                collector_id: 7,
                collector_addr: addr,
                reconnect_interval: 1,
                version: BmpVersion::V3,
            },
            "rustbgpd".to_string(),
            "test".to_string(),
            control_tx,
            BgpMetrics::new(),
        )
        .with_reconnect_shutdown(shutdown_rx);
        let handle = tokio::spawn(client.run());

        let (mut stream, _) = listener.accept().await.unwrap();
        let initiation = codec::encode_initiation("rustbgpd", "test", BmpVersion::V3);
        let mut observed_initiation = vec![0; initiation.len()];
        stream.read_exact(&mut observed_initiation).await.unwrap();
        assert_eq!(observed_initiation, initiation);
        let BmpControlEvent::CollectorConnected {
            sender, bootstrap, ..
        } = control_rx.recv().await.unwrap()
        else {
            panic!("expected connected");
        };
        bootstrap
            .send(crate::types::BmpCollectorBootstrap {
                generation: 42,
                messages: vec![],
            })
            .unwrap();
        assert!(matches!(
            control_rx.recv().await,
            Some(BmpControlEvent::CollectorBootstrapComplete { generation: 42, .. })
        ));
        sender.send(payload.clone()).await.unwrap();
        shutdown_tx.send(true).unwrap();
        drop(sender);

        let termination = codec::encode_termination(0, "daemon shutting down", BmpVersion::V3);
        let mut tail = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut tail))
            .await
            .unwrap()
            .unwrap();
        let mut expected = payload.to_vec();
        expected.extend_from_slice(&termination);
        assert_eq!(tail, expected);
        handle.await.unwrap();
    }

    /// Load-bearing proof: dropping the pre-live shutdown termination path
    /// leaves an empty TCP tail when the manager closes the bootstrap
    /// acknowledgement during coordinated shutdown.
    #[tokio::test]
    async fn shutdown_during_bootstrap_sends_termination_last() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (control_tx, mut control_rx) = mpsc::channel(8);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let client = BmpClient::new(
            BmpClientConfig {
                collector_id: 7,
                collector_addr: addr,
                reconnect_interval: 30,
                version: BmpVersion::V3,
            },
            "rustbgpd".to_string(),
            "test".to_string(),
            control_tx,
            BgpMetrics::new(),
        )
        .with_reconnect_shutdown(shutdown_rx);
        let handle = tokio::spawn(client.run());

        let (mut stream, _) = listener.accept().await.unwrap();
        let initiation = codec::encode_initiation("rustbgpd", "test", BmpVersion::V3);
        let mut observed = vec![0; initiation.len()];
        stream.read_exact(&mut observed).await.unwrap();
        let BmpControlEvent::CollectorConnected { bootstrap, .. } =
            control_rx.recv().await.unwrap()
        else {
            panic!("expected connected");
        };
        shutdown_tx.send(true).unwrap();
        drop(bootstrap);

        let termination = codec::encode_termination(0, "daemon shutting down", BmpVersion::V3);
        let mut tail = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut tail))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(tail, termination.to_vec());
        handle.await.unwrap();
    }

    /// Load-bearing proof: removing the stream-cleanliness guard writes the
    /// queued frame and Termination to a connection left partial by a failed
    /// write. Shutdown must simply drop that connection.
    #[tokio::test]
    async fn failed_stream_shutdown_drops_queued_message_and_termination() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client_stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (mut server, _) = listener.accept().await.unwrap();
        let (control_tx, mut control_rx) = mpsc::channel(8);
        let (_shutdown_tx, mut shutdown) = watch::channel(true);
        let client = BmpClient::new(
            BmpClientConfig {
                collector_id: 7,
                collector_addr: addr,
                reconnect_interval: 1,
                version: BmpVersion::V3,
            },
            "rustbgpd".to_string(),
            "test".to_string(),
            control_tx,
            BgpMetrics::new(),
        );
        let (sender, rx) = mpsc::channel(4);
        sender
            .send(Bytes::from_static(b"queued-after-failed-write"))
            .await
            .unwrap();
        let mut backoff = Duration::from_secs(1);
        assert!(
            client
                .close_generation_and_retry(
                    rx,
                    client_stream,
                    false,
                    21,
                    &mut shutdown,
                    &mut backoff,
                    Duration::from_secs(1),
                )
                .await
        );
        assert!(matches!(
            control_rx.try_recv(),
            Ok(BmpControlEvent::CollectorDisconnected { generation: 21, .. })
        ));
        let mut tail = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), server.read_to_end(&mut tail))
            .await
            .unwrap()
            .unwrap();
        assert!(
            tail.is_empty(),
            "failed stream received queued frame or Termination: {tail:?}"
        );
        drop(sender);
    }

    /// Load-bearing proof: without `biased;` here, a ready queued event can
    /// win the randomized select over the collector's ready EOF and be written
    /// to a half-closed connection before the client notices the close.
    #[tokio::test]
    async fn collector_eof_precedes_ready_queued_event() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (control_tx, mut control_rx) = mpsc::channel(8);
        let client = BmpClient::new(
            BmpClientConfig {
                collector_id: 7,
                collector_addr: addr,
                reconnect_interval: 30,
                version: BmpVersion::V3,
            },
            "rustbgpd".to_string(),
            "test".to_string(),
            control_tx,
            BgpMetrics::new(),
        );
        let handle = tokio::spawn(client.run());

        let (mut stream, _) = listener.accept().await.unwrap();
        let initiation = codec::encode_initiation("rustbgpd", "test", BmpVersion::V3);
        let mut observed = vec![0; initiation.len()];
        stream.read_exact(&mut observed).await.unwrap();
        let BmpControlEvent::CollectorConnected {
            sender, bootstrap, ..
        } = control_rx.recv().await.unwrap()
        else {
            panic!("expected connected");
        };
        let (mut read_half, write_half) = stream.into_split();
        sender
            .try_send(Bytes::from_static(b"queued-event-must-not-reach-collector"))
            .unwrap();
        drop(write_half);
        // Let the reactor observe the collector's FIN while the client still
        // waits for its bootstrap acknowledgement, so both select branches
        // are ready on its first live-loop poll.
        tokio::time::sleep(Duration::from_millis(50)).await;
        bootstrap
            .send(crate::types::BmpCollectorBootstrap {
                generation: 17,
                messages: Vec::new(),
            })
            .unwrap();
        assert!(matches!(
            control_rx.recv().await,
            Some(BmpControlEvent::CollectorBootstrapComplete { generation: 17, .. })
        ));
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(2), control_rx.recv())
                .await
                .unwrap(),
            Some(BmpControlEvent::CollectorDisconnected { generation: 17, .. })
        ));
        let mut tail = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), read_half.read_to_end(&mut tail))
            .await
            .unwrap()
            .unwrap();
        assert!(
            tail.is_empty(),
            "queued event reached the half-closed collector: {tail:?}"
        );
        drop(sender);
        handle.abort();
    }

    /// A collector that closes an idle BMP connection must cause a reconnect
    /// before the next BGP event: otherwise the next write lands on a dead TCP
    /// connection (or reports one event lost) and the collector can stay
    /// disconnected indefinitely while the session is quiet.
    #[tokio::test]
    async fn idle_collector_close_reconnects_without_an_outgoing_write() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (control_tx, mut control_rx) = mpsc::channel(8);
        let client = BmpClient::new(
            BmpClientConfig {
                collector_id: 7,
                collector_addr: addr,
                reconnect_interval: 1,
                version: BmpVersion::V3,
            },
            "rustbgpd".to_string(),
            "test".to_string(),
            control_tx,
            BgpMetrics::new(),
        );
        let handle = tokio::spawn(client.run());

        let (mut stream, _) = listener.accept().await.unwrap();
        let initiation = codec::encode_initiation("rustbgpd", "test", BmpVersion::V3);
        let mut observed = vec![0; initiation.len()];
        stream.read_exact(&mut observed).await.unwrap();
        let BmpControlEvent::CollectorConnected {
            sender: _generation_sender,
            bootstrap,
            ..
        } = control_rx.recv().await.unwrap()
        else {
            panic!("expected connected");
        };
        bootstrap
            .send(crate::types::BmpCollectorBootstrap {
                generation: 1,
                messages: Vec::new(),
            })
            .unwrap();
        assert!(matches!(
            control_rx.recv().await,
            Some(BmpControlEvent::CollectorBootstrapComplete { generation: 1, .. })
        ));

        // The collector closes while the client has an empty live queue.
        drop(stream);
        let reconnected = tokio::time::timeout(Duration::from_secs(2), listener.accept()).await;
        handle.abort();
        assert!(
            reconnected.is_ok(),
            "client stayed on a collector-closed TCP connection without reconnecting"
        );
    }

    /// Load-bearing proof: treating every generation-channel close as daemon
    /// shutdown emits a Termination and exits instead of establishing the
    /// second TCP connection.
    #[tokio::test]
    async fn collector_sockets_notice_a_lost_host() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stream = connect_collector(listener.local_addr().unwrap())
            .await
            .unwrap();
        let socket = socket2::SockRef::from(&stream);
        assert!(socket.keepalive().unwrap());
        assert_eq!(
            socket.tcp_keepalive_time().unwrap(),
            Duration::from_secs(60)
        );
        assert_eq!(
            socket.tcp_keepalive_interval().unwrap(),
            Duration::from_secs(15)
        );
        assert_eq!(socket.tcp_keepalive_retries().unwrap(), 4);
        #[cfg(target_os = "linux")]
        assert_eq!(
            socket.tcp_user_timeout().unwrap(),
            Some(Duration::from_secs(120))
        );
    }

    #[tokio::test]
    async fn generation_channel_close_reconnects_without_termination() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (control_tx, mut control_rx) = mpsc::channel(8);
        let client = BmpClient::new(
            BmpClientConfig {
                collector_id: 7,
                collector_addr: addr,
                reconnect_interval: 1,
                version: BmpVersion::V3,
            },
            "rustbgpd".to_string(),
            "test".to_string(),
            control_tx,
            BgpMetrics::new(),
        );
        let handle = tokio::spawn(client.run());

        let (mut first, _) = listener.accept().await.unwrap();
        let initiation = codec::encode_initiation("rustbgpd", "test", BmpVersion::V3);
        let mut observed = vec![0; initiation.len()];
        first.read_exact(&mut observed).await.unwrap();
        let BmpControlEvent::CollectorConnected {
            sender, bootstrap, ..
        } = control_rx.recv().await.unwrap()
        else {
            panic!("expected connected");
        };
        bootstrap
            .send(crate::types::BmpCollectorBootstrap {
                generation: 1,
                messages: vec![],
            })
            .unwrap();
        assert!(matches!(
            control_rx.recv().await,
            Some(BmpControlEvent::CollectorBootstrapComplete { generation: 1, .. })
        ));
        drop(sender);

        let mut tail = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), first.read_to_end(&mut tail))
            .await
            .unwrap()
            .unwrap();
        assert!(
            tail.is_empty(),
            "ordinary generation reset emitted Termination"
        );
        let _second = tokio::time::timeout(Duration::from_secs(2), listener.accept())
            .await
            .expect("client did not reconnect after generation channel closed")
            .unwrap();
        handle.abort();
    }

    /// Production mutation: retaining `stream` while awaiting retry makes EOF
    /// miss the sub-backoff deadline; treating the close as shutdown emits a
    /// Termination instead of an empty tail.
    #[tokio::test]
    async fn empty_generation_close_drops_tcp_before_reconnect_backoff() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (control_tx, mut control_rx) = mpsc::channel(8);
        let client = BmpClient::new(
            BmpClientConfig {
                collector_id: 7,
                collector_addr: addr,
                reconnect_interval: 30,
                version: BmpVersion::V3,
            },
            "rustbgpd".to_string(),
            "test".to_string(),
            control_tx,
            BgpMetrics::new(),
        );
        let handle = tokio::spawn(client.run());
        let (mut stream, _) = listener.accept().await.unwrap();
        let initiation = codec::encode_initiation("rustbgpd", "test", BmpVersion::V3);
        let mut observed = vec![0; initiation.len()];
        stream.read_exact(&mut observed).await.unwrap();
        let BmpControlEvent::CollectorConnected {
            sender, bootstrap, ..
        } = control_rx.recv().await.unwrap()
        else {
            panic!("expected connected");
        };
        bootstrap
            .send(crate::types::BmpCollectorBootstrap {
                generation: 11,
                messages: vec![],
            })
            .unwrap();
        assert!(matches!(
            control_rx.recv().await,
            Some(BmpControlEvent::CollectorBootstrapComplete { generation: 11, .. })
        ));
        drop(sender);

        let mut tail = Vec::new();
        tokio::time::timeout(Duration::from_millis(500), stream.read_to_end(&mut tail))
            .await
            .expect("TCP remained open into one-second retry backoff")
            .unwrap();
        assert!(tail.is_empty(), "ordinary close emitted Termination");
        assert!(
            tokio::time::timeout(Duration::from_millis(100), listener.accept())
                .await
                .is_err(),
            "client reconnected before the one-second backoff"
        );
        assert!(matches!(
            control_rx.recv().await,
            Some(BmpControlEvent::CollectorDisconnected { generation: 11, .. })
        ));
        handle.abort();
    }

    /// Production mutation: deleting the post-`recv(Some)` close check writes
    /// the queued EoR-shaped sentinel. Holding the socket across retry misses
    /// the EOF deadline. The full control channel deterministically parks the
    /// client after its final bootstrap check until the sender is closed.
    #[tokio::test]
    async fn closed_generation_never_starts_prequeued_live_message() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (control_tx, mut control_rx) = mpsc::channel(1);
        let control_fill = control_tx.clone();
        let client = BmpClient::new(
            BmpClientConfig {
                collector_id: 7,
                collector_addr: addr,
                reconnect_interval: 30,
                version: BmpVersion::V3,
            },
            "rustbgpd".to_string(),
            "test".to_string(),
            control_tx,
            BgpMetrics::new(),
        );
        let handle = tokio::spawn(client.run());
        let (mut stream, _) = listener.accept().await.unwrap();
        let initiation = codec::encode_initiation("rustbgpd", "test", BmpVersion::V3);
        let mut observed = vec![0; initiation.len()];
        stream.read_exact(&mut observed).await.unwrap();
        let BmpControlEvent::CollectorConnected {
            sender, bootstrap, ..
        } = control_rx.recv().await.unwrap()
        else {
            panic!("expected connected");
        };
        sender
            .send(Bytes::from_static(&[3, 0, 0, 0, 6, 0]))
            .await
            .unwrap();
        control_fill.send(BmpControlEvent::Shutdown).await.unwrap();
        bootstrap
            .send(crate::types::BmpCollectorBootstrap {
                generation: 12,
                messages: vec![],
            })
            .unwrap();
        tokio::task::yield_now().await;
        drop(sender);
        assert!(matches!(
            control_rx.recv().await,
            Some(BmpControlEvent::Shutdown)
        ));
        assert!(matches!(
            control_rx.recv().await,
            Some(BmpControlEvent::CollectorBootstrapComplete { generation: 12, .. })
        ));

        let mut tail = Vec::new();
        tokio::time::timeout(Duration::from_millis(500), stream.read_to_end(&mut tail))
            .await
            .expect("TCP remained open into one-second retry backoff")
            .unwrap();
        assert!(tail.is_empty(), "closed queue sentinel reached TCP");
        handle.abort();
    }

    /// Production mutation: deleting the per-message bootstrap close check
    /// writes the bootstrap of a generation that closed before its bootstrap
    /// arrived; the final pre-completion check then still reports the
    /// disconnect, so the TCP tail is the distinguishing assertion.
    #[tokio::test]
    async fn closed_generation_never_writes_bootstrap_messages() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (control_tx, mut control_rx) = mpsc::channel(8);
        let client = BmpClient::new(
            BmpClientConfig {
                collector_id: 7,
                collector_addr: addr,
                reconnect_interval: 30,
                version: BmpVersion::V3,
            },
            "rustbgpd".to_string(),
            "test".to_string(),
            control_tx,
            BgpMetrics::new(),
        );
        let handle = tokio::spawn(client.run());
        let (mut stream, _) = listener.accept().await.unwrap();
        let initiation = codec::encode_initiation("rustbgpd", "test", BmpVersion::V3);
        let mut observed = vec![0; initiation.len()];
        stream.read_exact(&mut observed).await.unwrap();
        let BmpControlEvent::CollectorConnected {
            sender, bootstrap, ..
        } = control_rx.recv().await.unwrap()
        else {
            panic!("expected connected");
        };
        drop(sender);
        bootstrap
            .send(crate::types::BmpCollectorBootstrap {
                generation: 13,
                messages: vec![Bytes::from_static(&[3, 0, 0, 0, 6, 0])],
            })
            .unwrap();
        assert!(matches!(
            control_rx.recv().await,
            Some(BmpControlEvent::CollectorDisconnected { generation: 13, .. })
        ));

        let mut tail = Vec::new();
        tokio::time::timeout(Duration::from_millis(500), stream.read_to_end(&mut tail))
            .await
            .expect("TCP remained open into one-second retry backoff")
            .unwrap();
        assert!(tail.is_empty(), "closed generation bootstrap reached TCP");
        handle.abort();
    }

    /// Production mutation: deleting the pre-completion close check reports
    /// `CollectorBootstrapComplete` for a generation that closed before its
    /// empty bootstrap finished; the empty bootstrap keeps the per-message
    /// check out of the way.
    #[tokio::test]
    async fn closed_generation_never_reports_bootstrap_complete() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (control_tx, mut control_rx) = mpsc::channel(8);
        let client = BmpClient::new(
            BmpClientConfig {
                collector_id: 7,
                collector_addr: addr,
                reconnect_interval: 30,
                version: BmpVersion::V3,
            },
            "rustbgpd".to_string(),
            "test".to_string(),
            control_tx,
            BgpMetrics::new(),
        );
        let handle = tokio::spawn(client.run());
        let (mut stream, _) = listener.accept().await.unwrap();
        let initiation = codec::encode_initiation("rustbgpd", "test", BmpVersion::V3);
        let mut observed = vec![0; initiation.len()];
        stream.read_exact(&mut observed).await.unwrap();
        let BmpControlEvent::CollectorConnected {
            sender, bootstrap, ..
        } = control_rx.recv().await.unwrap()
        else {
            panic!("expected connected");
        };
        drop(sender);
        bootstrap
            .send(crate::types::BmpCollectorBootstrap {
                generation: 14,
                messages: vec![],
            })
            .unwrap();
        let event = control_rx.recv().await;
        assert!(
            matches!(
                event,
                Some(BmpControlEvent::CollectorDisconnected { generation: 14, .. })
            ),
            "closed generation must disconnect without completing bootstrap, got {event:?}"
        );
        handle.abort();
    }

    /// Closing after the first direct write makes the per-message predicate
    /// stop before message two. Making `generation_closed` ignore
    /// `Receiver::is_closed` turns it red.
    #[test]
    fn bootstrap_close_after_message_one_excludes_message_two() {
        let (sender, receiver) = mpsc::channel::<Bytes>(1);
        let (_shutdown_tx, shutdown) = watch::channel(false);
        let mut sender = Some(sender);
        let mut written = Vec::new();
        for message in [b"one".as_slice(), b"two".as_slice()] {
            if BmpClient::generation_closed(&receiver, &shutdown) {
                break;
            }
            written.push(message);
            if written.len() == 1 {
                drop(sender.take());
            }
        }
        assert_eq!(written, [b"one".as_slice()]);
    }

    /// Load-bearing call-site proof: removing the bounded retry from the
    /// Initiation failure handler makes this task finish before one second.
    /// The injected writer makes the real Initiation write path fail without
    /// relying on TCP reset timing.
    #[tokio::test(start_paused = true)]
    async fn initiation_write_failure_waits_before_retry() {
        let (control_tx, _control_rx) = mpsc::channel(1);
        let client = BmpClient::new(
            BmpClientConfig {
                collector_id: 7,
                collector_addr: "127.0.0.1:11019".parse().unwrap(),
                reconnect_interval: 4,
                version: BmpVersion::V3,
            },
            "rustbgpd".to_string(),
            "test".to_string(),
            control_tx,
            BgpMetrics::new(),
        );
        let (_shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let task = tokio::spawn(async move {
            let mut writer = BrokenWriter;
            let mut backoff = Duration::from_secs(1);
            let outcome = client
                .send_initiation_or_retry(
                    &mut writer,
                    b"initiation",
                    &mut shutdown_rx,
                    &mut backoff,
                    Duration::from_secs(4),
                )
                .await;
            (outcome, backoff)
        });

        tokio::task::yield_now().await;
        assert!(
            !task.is_finished(),
            "Initiation failure skipped retry delay"
        );
        tokio::time::advance(Duration::from_millis(999)).await;
        assert!(!task.is_finished(), "Initiation retry fired too early");
        tokio::time::advance(Duration::from_millis(1)).await;
        assert_eq!(
            task.await.unwrap(),
            (PostConnectWriteOutcome::Retry, Duration::from_secs(2))
        );
    }

    /// Load-bearing proof: reporting a failed write as sent makes this red.
    /// The generation owner—not the borrowed writer helper—owns TCP close and
    /// retry, so it can discard the socket before awaiting backoff.
    #[tokio::test]
    async fn live_write_failure_returns_retry_to_generation_owner() {
        let (control_tx, _control_rx) = mpsc::channel(1);
        let client = BmpClient::new(
            BmpClientConfig {
                collector_id: 7,
                collector_addr: "127.0.0.1:11020".parse().unwrap(),
                reconnect_interval: 4,
                version: BmpVersion::V3,
            },
            "rustbgpd".to_string(),
            "test".to_string(),
            control_tx,
            BgpMetrics::new(),
        );
        let mut writer = BrokenWriter;
        assert_eq!(
            client.send_live_or_retry(&mut writer, b"live").await,
            PostConnectWriteOutcome::Retry
        );
    }

    /// Load-bearing proof: draining the live receiver before writing the
    /// bootstrap reverses the two sentinels; sending `BootstrapComplete` before
    /// the bootstrap write lets the assertion observe completion too early.
    #[tokio::test]
    async fn writes_bootstrap_before_completion_and_live_queue() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let (control_tx, mut control_rx) = mpsc::channel(8);
        let bootstrap_message = Bytes::from_static(b"bootstrap-before-live");
        let live_message = Bytes::from_static(b"live-after-bootstrap");

        let client = BmpClient::new(
            BmpClientConfig {
                collector_id: 7,
                collector_addr: addr,
                reconnect_interval: 1,
                version: BmpVersion::V3,
            },
            "rustbgpd".to_string(),
            "test".to_string(),
            control_tx,
            BgpMetrics::new(),
        );
        let handle = tokio::spawn(client.run());

        // Initiation is always the first BMP message on a connection.
        let (mut stream, _) = listener.accept().await.unwrap();
        let initiation = codec::encode_initiation("rustbgpd", "test", BmpVersion::V3);
        let mut observed_initiation = vec![0; initiation.len()];
        stream.read_exact(&mut observed_initiation).await.unwrap();
        assert_eq!(observed_initiation, initiation);

        let ev = tokio::time::timeout(std::time::Duration::from_secs(2), control_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let generation_sender = match ev {
            BmpControlEvent::CollectorConnected {
                collector_id,
                collector_addr,
                sender,
                bootstrap,
            } => {
                assert_eq!(collector_id, 7);
                assert_eq!(collector_addr, addr);
                sender.send(live_message.clone()).await.unwrap();
                bootstrap
                    .send(crate::types::BmpCollectorBootstrap {
                        generation: 1,
                        messages: vec![bootstrap_message.clone()],
                    })
                    .unwrap();
                sender
            }
            other => panic!("expected CollectorConnected, got {other:?}"),
        };

        assert!(matches!(
            control_rx.recv().await,
            Some(BmpControlEvent::CollectorBootstrapComplete {
                collector_id: 7,
                generation: 1
            })
        ));
        let mut ordered = vec![0; bootstrap_message.len() + live_message.len()];
        stream.read_exact(&mut ordered).await.unwrap();
        let mut expected = bootstrap_message.to_vec();
        expected.extend_from_slice(&live_message);
        assert_eq!(ordered, expected);
        drop(generation_sender);

        handle.abort();
    }

    /// Load-bearing proof: removing the completion timeout hangs this test;
    /// retaining TCP across its retry misses the EOF deadline; entering the
    /// live loop writes the queued sentinel. The sender closes only after the
    /// client is parked in the full completion-send channel.
    #[tokio::test]
    async fn bootstrap_completion_timeout_never_enters_live_stream() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (control_tx, mut control_rx) = mpsc::channel(1);
        let control_fill_tx = control_tx.clone();
        let metrics = BgpMetrics::new();
        let (status, guard) = status_handle_with_guard(&metrics, 7, addr);
        let client = BmpClient::new(
            BmpClientConfig {
                collector_id: 7,
                collector_addr: addr,
                reconnect_interval: 1,
                version: BmpVersion::V3,
            },
            "rustbgpd".to_string(),
            "test".to_string(),
            control_tx,
            metrics.clone(),
        )
        .with_collector_status(guard);
        let handle = tokio::spawn(client.run());

        let (mut stream, _) = listener.accept().await.unwrap();
        let initiation = codec::encode_initiation("rustbgpd", "test", BmpVersion::V3);
        let mut observed_initiation = vec![0; initiation.len()];
        stream.read_exact(&mut observed_initiation).await.unwrap();
        let BmpControlEvent::CollectorConnected {
            sender, bootstrap, ..
        } = control_rx.recv().await.unwrap()
        else {
            panic!("expected connected");
        };
        sender
            .send(Bytes::from_static(b"must-not-reach-wire"))
            .await
            .unwrap();
        control_fill_tx
            .send(BmpControlEvent::Shutdown)
            .await
            .unwrap();
        bootstrap
            .send(crate::types::BmpCollectorBootstrap {
                generation: 9,
                messages: vec![],
            })
            .unwrap();
        tokio::task::yield_now().await;
        drop(sender);

        tokio::time::sleep(CONTROL_TIMEOUT + Duration::from_millis(100)).await;
        let mut tail = Vec::new();
        tokio::time::timeout(Duration::from_millis(100), stream.read_to_end(&mut tail))
            .await
            .expect("completion timeout retained TCP into reconnect backoff")
            .unwrap();
        assert!(
            tail.is_empty(),
            "live queue drained after completion timeout"
        );
        assert_eq!(
            status.snapshot()[0].last_error.as_deref(),
            Some("BMP control channel send timed out")
        );
        let drops = metrics
            .registry()
            .gather()
            .iter()
            .find(|family| family.name() == "bmp_control_event_drops_total")
            .into_iter()
            .flat_map(|family| family.get_metric().iter())
            .filter(|metric| {
                metric.get_label().iter().any(|label| {
                    label.name() == "kind" && label.value() == "collector_bootstrap_complete"
                }) && metric
                    .get_label()
                    .iter()
                    .any(|label| label.name() == "reason" && label.value() == "channel_timeout")
            })
            .map(|metric| metric.get_counter().get_value())
            .sum::<f64>();
        assert!((drops - 1.0).abs() < f64::EPSILON);
        handle.abort();
    }

    #[tokio::test]
    async fn closed_control_channel_at_bootstrap_completion_shows_its_reason() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (control_tx, mut control_rx) = mpsc::channel(1);
        let metrics = BgpMetrics::new();
        let (status, guard) = status_handle_with_guard(&metrics, 7, addr);
        let client = BmpClient::new(
            BmpClientConfig {
                collector_id: 7,
                collector_addr: addr,
                // The next attempt, which fails too, starts a second later.
                reconnect_interval: 1,
                version: BmpVersion::V3,
            },
            "rustbgpd".to_string(),
            "test".to_string(),
            control_tx,
            metrics.clone(),
        )
        .with_collector_status(guard);
        let handle = tokio::spawn(client.run());
        let (mut stream, _) = listener.accept().await.unwrap();
        let BmpControlEvent::CollectorConnected {
            sender: _sender,
            bootstrap,
            ..
        } = control_rx.recv().await.unwrap()
        else {
            panic!("expected connected");
        };
        drop(control_rx);
        bootstrap
            .send(crate::types::BmpCollectorBootstrap {
                generation: 9,
                messages: vec![],
            })
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut Vec::new()))
            .await
            .unwrap()
            .unwrap();
        let row = &status.snapshot()[0];
        assert!(!row.connected);
        assert_eq!(
            row.last_error.as_deref(),
            Some("BMP control channel closed")
        );
        assert!(
            (control_drop_count(&metrics, "collector_bootstrap_complete", "channel_closed") - 1.0)
                .abs()
                < f64::EPSILON
        );
        handle.abort();
    }

    /// Load-bearing proof: removing the delay makes the task finish before
    /// one second; removing the doubling leaves the returned delay at one
    /// second; ignoring shutdown leaves the final task pending.
    #[tokio::test(start_paused = true)]
    async fn post_connect_retry_is_delayed_capped_and_shutdown_aware() {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut delayed_shutdown = shutdown_rx.clone();
        let delayed = tokio::spawn(async move {
            let mut backoff = Duration::from_secs(1);
            wait_post_connect_retry(&mut delayed_shutdown, &mut backoff, Duration::from_secs(4))
                .await;
            backoff
        });
        tokio::task::yield_now().await;
        assert!(!delayed.is_finished());
        tokio::time::advance(Duration::from_millis(999)).await;
        assert!(!delayed.is_finished());
        tokio::time::advance(Duration::from_millis(1)).await;
        assert_eq!(delayed.await.unwrap(), Duration::from_secs(2));

        let mut interrupted_shutdown = shutdown_rx;
        let interrupted = tokio::spawn(async move {
            let mut backoff = Duration::from_secs(4);
            wait_post_connect_retry(
                &mut interrupted_shutdown,
                &mut backoff,
                Duration::from_secs(4),
            )
            .await;
        });
        tokio::task::yield_now().await;
        assert!(!interrupted.is_finished());
        shutdown_tx.send(true).unwrap();
        tokio::task::yield_now().await;
        assert!(interrupted.is_finished());
    }

    /// Load-bearing proof: removing the Connected send timeout hangs the test;
    /// failing open into the live stream would make the connection persist
    /// without a manager-owned generation. The timeout is surfaced via
    /// `bmp_control_event_drops_total{kind=collector_connected,
    /// reason=channel_timeout}`.
    #[tokio::test]
    async fn collector_connected_send_timeout_increments_control_drop_counter() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        // 1-deep + pre-fill = next send blocks until pre-fill is drained.
        // The manager-side receiver here is never read, so the send
        // hits the 1 s timeout in the client.
        let (control_tx, _control_rx) = mpsc::channel::<BmpControlEvent>(1);
        control_tx
            .try_send(BmpControlEvent::CollectorDisconnected {
                collector_id: 0,
                collector_addr: addr,
                generation: 0,
            })
            .unwrap();

        let metrics = BgpMetrics::new();
        let client = BmpClient::new(
            BmpClientConfig {
                collector_id: 7,
                collector_addr: addr,
                reconnect_interval: 1,
                version: BmpVersion::V3,
            },
            "rustbgpd".to_string(),
            "test".to_string(),
            control_tx,
            metrics.clone(),
        );
        let handle = tokio::spawn(client.run());

        // Accept and drain so the Initiation write completes — the
        // failure mode we want to exercise is post-Initiation.
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 64];
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();

        // Wait long enough for the 1 s control_tx.send timeout to elapse
        // and the metric to be incremented.
        tokio::time::sleep(std::time::Duration::from_millis(1500)).await;

        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "Prometheus counters are monotonic non-negative integers exposed as f64"
        )]
        let drops = metrics
            .registry()
            .gather()
            .iter()
            .find(|f| f.name() == "bmp_control_event_drops_total")
            .map_or(0, |f| {
                f.get_metric()
                    .iter()
                    .filter(|m| {
                        m.get_label()
                            .iter()
                            .any(|l| l.name() == "kind" && l.value() == "collector_connected")
                            && m.get_label()
                                .iter()
                                .any(|l| l.name() == "reason" && l.value() == "channel_timeout")
                    })
                    .map(|m| m.get_counter().get_value() as u64)
                    .sum::<u64>()
            });
        assert!(
            drops >= 1,
            "wedged control channel should bump bmp_control_event_drops_total \
             {{kind=collector_connected, reason=channel_timeout}} (got {drops})"
        );

        handle.abort();
    }

    #[test]
    fn connect_failure_warns_once_per_outage_and_resets_after_connect() {
        use std::sync::Mutex;
        use tracing::field::{Field, Visit};
        use tracing::{Event, Level, Metadata, Subscriber, span};

        struct ConnectFailureCollector {
            levels: Arc<Mutex<Vec<Level>>>,
        }

        struct MessageMatcher {
            matched: bool,
        }

        impl Visit for MessageMatcher {
            fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
                if field.name() == "message" && format!("{value:?}").contains("BMP connect failed")
                {
                    self.matched = true;
                }
            }
        }

        impl Subscriber for ConnectFailureCollector {
            fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
                true
            }
            fn new_span(&self, _span: &span::Attributes<'_>) -> span::Id {
                span::Id::from_u64(1)
            }
            fn record(&self, _span: &span::Id, _values: &span::Record<'_>) {}
            fn record_follows_from(&self, _span: &span::Id, _follows: &span::Id) {}
            fn event(&self, event: &Event<'_>) {
                let mut matcher = MessageMatcher { matched: false };
                event.record(&mut matcher);
                if matcher.matched {
                    self.levels.lock().unwrap().push(*event.metadata().level());
                }
            }
            fn enter(&self, _span: &span::Id) {}
            fn exit(&self, _span: &span::Id) {}
        }

        let levels = Arc::new(Mutex::new(Vec::new()));
        let subscriber = ConnectFailureCollector {
            levels: Arc::clone(&levels),
        };

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap();

        // An unsubscribed sibling can register the WARN callsite first. Keep
        // two dispatchers live so tracing consults both, not just that thread.
        let _quiet = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
        tracing::subscriber::with_default(subscriber, || {
            rt.block_on(async {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();
                let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

                // First outage: two failed attempts, then a successful connect.
                let attempts = Arc::new(AtomicUsize::new(0));
                let stream = connect_with_reconnect_shutdown(
                    addr,
                    Duration::from_secs(2),
                    &mut shutdown_rx,
                    |target| {
                        let attempts = Arc::clone(&attempts);
                        async move {
                            if attempts.fetch_add(1, Ordering::SeqCst) < 2 {
                                Err(std::io::Error::new(
                                    std::io::ErrorKind::ConnectionRefused,
                                    "refused",
                                ))
                            } else {
                                TcpStream::connect(target).await
                            }
                        }
                    },
                )
                .await;
                assert!(stream.is_some());
                drop(stream);
                assert_eq!(*levels.lock().unwrap(), vec![Level::WARN, Level::DEBUG]);

                // Second outage after a successful connect: first failure warns again,
                // second stays debug, then shutdown terminates the loop.
                levels.lock().unwrap().clear();
                let attempts2 = Arc::new(AtomicUsize::new(0));
                let stream2 = connect_with_reconnect_shutdown(
                    addr,
                    Duration::from_secs(2),
                    &mut shutdown_rx,
                    |_target| {
                        let attempts2 = Arc::clone(&attempts2);
                        let shutdown_tx2 = shutdown_tx.clone();
                        async move {
                            let n = attempts2.fetch_add(1, Ordering::SeqCst);
                            if n >= 1 {
                                let _ = shutdown_tx2.send(true);
                            }
                            Err(std::io::Error::new(
                                std::io::ErrorKind::ConnectionRefused,
                                "refused again",
                            ))
                        }
                    },
                )
                .await;
                assert!(stream2.is_none());
                assert_eq!(*levels.lock().unwrap(), vec![Level::WARN, Level::DEBUG]);
            });
        });
    }

    struct BrokenFlush;

    impl AsyncWrite for BrokenFlush {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "injected flush failure",
            )))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn flush_with_timeout_propagates_flush_error() {
        let mut writer = BrokenFlush;
        let error = BmpClient::flush_with_timeout(&mut writer)
            .await
            .expect_err("flush failure was swallowed");
        assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
    }

    #[tokio::test(start_paused = true)]
    async fn reconnect_backoff_doubles_and_caps() {
        let addr = "127.0.0.1:9".parse().unwrap();
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let attempts = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&attempts);
        let handle = tokio::spawn(async move {
            connect_with_reconnect_shutdown(
                addr,
                Duration::from_secs(4),
                &mut shutdown_rx,
                move |_| {
                    counter.fetch_add(1, Ordering::SeqCst);
                    std::future::ready(Err::<TcpStream, _>(std::io::Error::new(
                        std::io::ErrorKind::ConnectionRefused,
                        "test refusal",
                    )))
                },
            )
            .await
        });
        while attempts.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
        tokio::time::advance(Duration::from_secs(1)).await;
        for _ in 0..2 {
            tokio::task::yield_now().await;
        }
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
        tokio::time::advance(Duration::from_secs(1)).await;
        for _ in 0..2 {
            tokio::task::yield_now().await;
        }
        assert_eq!(
            attempts.load(Ordering::SeqCst),
            2,
            "second retry must wait two seconds"
        );
        tokio::time::advance(Duration::from_secs(1)).await;
        for _ in 0..2 {
            tokio::task::yield_now().await;
        }
        assert_eq!(attempts.load(Ordering::SeqCst), 3);
        tokio::time::advance(Duration::from_secs(4)).await;
        for _ in 0..2 {
            tokio::task::yield_now().await;
        }
        assert_eq!(attempts.load(Ordering::SeqCst), 4);
        tokio::time::advance(Duration::from_secs(4)).await;
        for _ in 0..2 {
            tokio::task::yield_now().await;
        }
        assert_eq!(
            attempts.load(Ordering::SeqCst),
            5,
            "fifth attempt must wait the capped four seconds"
        );
        shutdown_tx.send(true).unwrap();
        tokio::task::yield_now().await;
        assert!(handle.is_finished());
        assert!(handle.await.unwrap().is_none());
    }

    #[tokio::test]
    async fn shutdown_clean_generation_drains_queue_then_terminates() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client_stream = TcpStream::connect(addr).await.unwrap();
        let (mut server, _) = listener.accept().await.unwrap();
        let (control_tx, mut control_rx) = mpsc::channel(8);
        let client = BmpClient::new(
            BmpClientConfig {
                collector_id: 7,
                collector_addr: addr,
                reconnect_interval: 1,
                version: BmpVersion::V3,
            },
            "rustbgpd".to_string(),
            "test".to_string(),
            control_tx,
            BgpMetrics::new(),
        );
        let (sender, rx) = mpsc::channel(4);
        sender
            .send(Bytes::from_static(b"queued-before-shutdown"))
            .await
            .unwrap();
        let (_shutdown_tx, mut shutdown) = watch::channel(true);
        let mut backoff = Duration::from_secs(1);
        assert!(
            client
                .close_generation_and_retry(
                    rx,
                    client_stream,
                    true,
                    5,
                    &mut shutdown,
                    &mut backoff,
                    Duration::from_secs(4),
                )
                .await
        );
        assert!(matches!(
            control_rx.try_recv(),
            Ok(BmpControlEvent::CollectorDisconnected { generation: 5, .. })
        ));
        let mut observed = Vec::new();
        tokio::time::timeout(Duration::from_secs(10), server.read_to_end(&mut observed))
            .await
            .unwrap()
            .unwrap();
        let mut expected = b"queued-before-shutdown".to_vec();
        expected.extend_from_slice(&codec::encode_termination(
            0,
            "daemon shutting down",
            BmpVersion::V3,
        ));
        assert_eq!(observed, expected);
    }

    #[tokio::test(start_paused = true)]
    async fn write_and_flush_timeouts_report_timed_out_errors() {
        let mut writer = StalledWriter;
        let write_error = BmpClient::write_all_with_timeout(&mut writer, b"frame")
            .await
            .expect_err("stalled write did not time out");
        assert_eq!(write_error.kind(), std::io::ErrorKind::TimedOut);
        assert_eq!(write_error.to_string(), "BMP collector write timed out");

        let flush_error = BmpClient::flush_with_timeout(&mut writer)
            .await
            .expect_err("stalled flush did not time out");
        assert_eq!(flush_error.kind(), std::io::ErrorKind::TimedOut);
        assert_eq!(flush_error.to_string(), "BMP collector flush timed out");
    }

    #[tokio::test]
    async fn dropped_bootstrap_ack_receiver_records_drop_and_reconnects() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (control_tx, mut control_rx) = mpsc::channel(8);
        let metrics = BgpMetrics::new();
        let client = BmpClient::new(
            BmpClientConfig {
                collector_id: 7,
                collector_addr: addr,
                reconnect_interval: 1,
                version: BmpVersion::V3,
            },
            "rustbgpd".to_string(),
            "test".to_string(),
            control_tx,
            metrics.clone(),
        );
        let handle = tokio::spawn(client.run());

        let (mut first, _) = listener.accept().await.unwrap();
        let initiation = codec::encode_initiation("rustbgpd", "test", BmpVersion::V3);
        let mut observed = vec![0; initiation.len()];
        first.read_exact(&mut observed).await.unwrap();
        let BmpControlEvent::CollectorConnected {
            sender, bootstrap, ..
        } = control_rx.recv().await.unwrap()
        else {
            panic!("expected connected");
        };
        drop(sender);
        drop(bootstrap);

        let _second = tokio::time::timeout(Duration::from_secs(10), listener.accept())
            .await
            .expect("client did not reconnect after dropped bootstrap acknowledgement")
            .unwrap();
        assert_eq!(
            control_drop_count(&metrics, "collector_connected", "channel_closed"),
            1.0
        );
        handle.abort();
    }

    /// A non-stop watch change during retry backoff must not end the connector;
    /// only a stop value or dropped sender stops it.
    #[tokio::test(start_paused = true)]
    async fn connect_ignores_non_stop_watch_changes_during_backoff() {
        let addr = "127.0.0.1:9".parse().unwrap();
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let attempts = Arc::new(AtomicUsize::new(0));
        let retry_attempts = Arc::clone(&attempts);
        let (attempt_tx, mut attempt_rx) = tokio::sync::mpsc::unbounded_channel();
        let task = tokio::spawn(async move {
            connect_with_reconnect_shutdown(
                addr,
                Duration::from_secs(30),
                &mut shutdown_rx,
                move |_| {
                    retry_attempts.fetch_add(1, Ordering::SeqCst);
                    let _ = attempt_tx.send(());
                    std::future::ready(Err::<TcpStream, _>(std::io::Error::new(
                        std::io::ErrorKind::ConnectionRefused,
                        "test refusal",
                    )))
                },
            )
            .await
        });
        attempt_rx.recv().await.expect("first attempt");
        shutdown_tx.send(false).unwrap();
        tokio::time::timeout(Duration::from_secs(10), attempt_rx.recv())
            .await
            .expect("non-stop watch change ended backoff without retrying")
            .expect("attempt channel closed");
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
        assert!(!task.is_finished(), "non-stop watch change ended connector");
        shutdown_tx.send(true).unwrap();
        let outcome = tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .expect("connector did not stop")
            .unwrap();
        assert!(outcome.is_none());
    }

    /// A collector close during shutdown returns without writing Termination to
    /// the unclean stream.
    #[tokio::test]
    async fn collector_close_during_shutdown_exits_without_termination() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (control_tx, mut control_rx) = mpsc::channel(8);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let client = BmpClient::new(
            BmpClientConfig {
                collector_id: 7,
                collector_addr: addr,
                reconnect_interval: 1,
                version: BmpVersion::V3,
            },
            "rustbgpd".to_string(),
            "test".to_string(),
            control_tx,
            BgpMetrics::new(),
        )
        .with_reconnect_shutdown(shutdown_rx);
        let handle = tokio::spawn(client.run());

        let (mut stream, _) = listener.accept().await.unwrap();
        let initiation = codec::encode_initiation("rustbgpd", "test", BmpVersion::V3);
        let mut observed = vec![0; initiation.len()];
        stream.read_exact(&mut observed).await.unwrap();
        let BmpControlEvent::CollectorConnected {
            sender, bootstrap, ..
        } = control_rx.recv().await.unwrap()
        else {
            panic!("expected connected");
        };
        bootstrap
            .send(crate::types::BmpCollectorBootstrap {
                generation: 25,
                messages: Vec::new(),
            })
            .unwrap();
        assert!(matches!(
            control_rx.recv().await,
            Some(BmpControlEvent::CollectorBootstrapComplete { generation: 25, .. })
        ));
        let (mut read_half, write_half) = stream.into_split();
        shutdown_tx.send(true).unwrap();
        drop(write_half);
        tokio::time::timeout(Duration::from_secs(10), handle)
            .await
            .unwrap()
            .unwrap();

        let mut tail = Vec::new();
        tokio::time::timeout(Duration::from_secs(10), read_half.read_to_end(&mut tail))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            tail.len(),
            0,
            "unclean stream received Termination: {tail:?}"
        );
        assert!(matches!(
            control_rx.recv().await,
            Some(BmpControlEvent::CollectorDisconnected { generation: 25, .. })
        ));
        drop(sender);
    }

    /// A live write failure clears connected and records the error in both
    /// the snapshot row and the gauge together.
    #[tokio::test]
    async fn write_failure_updates_status_and_gauge_together() {
        let addr = "192.0.2.1:11019".parse().unwrap();
        let metrics = BgpMetrics::new();
        let (handle, guard) = status_handle_with_guard(&metrics, 0, addr);
        guard.connected();
        assert_eq!(collector_gauge(&metrics, addr), Some(1.0));
        let (control_tx, _control_rx) = mpsc::channel::<BmpControlEvent>(4);
        let client = BmpClient::new(
            BmpClientConfig {
                collector_id: 0,
                collector_addr: addr,
                reconnect_interval: 1,
                version: BmpVersion::V3,
            },
            "rustbgpd".into(),
            "test".into(),
            control_tx,
            metrics.clone(),
        )
        .with_collector_status(guard);
        let outcome = client
            .send_live_or_retry(&mut BrokenWriter, b"payload")
            .await;
        assert_eq!(outcome, PostConnectWriteOutcome::Retry);
        let row = &handle.snapshot()[0];
        assert!(!row.connected);
        assert_eq!(
            row.last_error.as_deref(),
            Some("injected initiation failure")
        );
        assert_eq!(collector_gauge(&metrics, addr), Some(0.0));
    }

    /// A full control channel cannot stop a connection close from clearing
    /// the client-owned status row and gauge; the control-drop counter is
    /// recorded while the guard still owns the row.
    #[tokio::test]
    async fn full_control_channel_still_publishes_disconnect_and_records_drop() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client_stream = TcpStream::connect(addr).await.unwrap();
        let (_server_stream, _) = listener.accept().await.unwrap();
        let metrics = BgpMetrics::new();
        let (handle, guard) = status_handle_with_guard(&metrics, 0, addr);
        guard.connected();
        let (control_tx, _control_rx) = mpsc::channel::<BmpControlEvent>(1);
        control_tx.try_send(BmpControlEvent::Shutdown).unwrap();
        let client = BmpClient::new(
            BmpClientConfig {
                collector_id: 0,
                collector_addr: addr,
                reconnect_interval: 1,
                version: BmpVersion::V3,
            },
            "rustbgpd".into(),
            "test".into(),
            control_tx,
            metrics.clone(),
        )
        .with_collector_status(guard);
        let (_sender, receiver) = mpsc::channel::<Bytes>(1);
        let (_shutdown_tx, mut shutdown_rx) = watch::channel(true);
        let mut backoff = Duration::from_secs(1);
        let done = client
            .close_generation_and_retry(
                receiver,
                client_stream,
                false,
                1,
                &mut shutdown_rx,
                &mut backoff,
                Duration::from_secs(1),
            )
            .await;
        assert!(done);
        assert!(!handle.snapshot()[0].connected);
        assert_eq!(collector_gauge(&metrics, addr), Some(0.0));
        assert_eq!(
            control_drop_count(&metrics, "collector_disconnected", "channel_full"),
            1.0
        );
    }

    /// A bootstrap acknowledgement timeout leaves a disconnected row with its
    /// error; a later successful connection clears it and sets the gauge.
    #[tokio::test]
    async fn bootstrap_timeout_records_error_until_a_connection_succeeds() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let metrics = BgpMetrics::new();
        let (handle, guard) = status_handle_with_guard(&metrics, 0, addr);
        let (control_tx, _control_rx) = mpsc::channel::<BmpControlEvent>(1);
        control_tx.try_send(BmpControlEvent::Shutdown).unwrap();
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let client = BmpClient::new(
            BmpClientConfig {
                collector_id: 0,
                collector_addr: addr,
                reconnect_interval: 1,
                version: BmpVersion::V3,
            },
            "rustbgpd".into(),
            "test".into(),
            control_tx,
            metrics.clone(),
        )
        .with_collector_status(guard)
        .with_reconnect_shutdown(shutdown_rx);
        let run = tokio::spawn(client.run());
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 64];
        let _ = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        // The manager has not accepted the connection, so nothing is sent.
        for _ in 0..120 {
            assert!(!handle.snapshot()[0].connected);
            assert_eq!(collector_gauge(&metrics, addr), Some(0.0));
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let row = &handle.snapshot()[0];
        assert!(!row.connected, "timeout must clear connected");
        assert_eq!(
            row.last_error.as_deref(),
            Some("BMP control channel send timed out")
        );
        assert_eq!(collector_gauge(&metrics, addr), Some(0.0));
        run.abort();
    }
}
