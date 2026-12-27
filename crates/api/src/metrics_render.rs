//! Prometheus text rendering shared by the HTTP `/metrics` endpoint and the
//! `GetMetrics` RPC.

use std::time::Duration;

use prometheus::{Encoder, TextEncoder};
use rustbgpd_telemetry::BgpMetrics;

/// Bounds how long one caller waits: for the slot plus the render itself. On
/// expiry the render keeps running and holds the slot until it finishes. Far
/// above a normal render, below Prometheus's default 10 s scrape timeout.
pub const RENDER_DEADLINE: Duration = Duration::from_secs(5);

/// Gather and encode the whole registry as Prometheus text.
///
/// The render scales with peer count (tens of milliseconds and several MiB
/// at 1000 peers), so it runs off the async workers. Only the caller with
/// the registry's [`BgpMetrics::render_slot`] starts a thread.
///
/// # Errors
///
/// Returns an error if the renderer cannot start, encoding fails, the output
/// is not UTF-8, or the renderer panics. Returns [`std::io::ErrorKind::TimedOut`] when
/// the slot wait and render together exceed [`RENDER_DEADLINE`].
pub async fn render_text(metrics: &BgpMetrics) -> std::io::Result<String> {
    let metrics = metrics.clone();
    let render = async move {
        let permit = metrics
            .render_slot()
            .clone()
            .acquire_owned()
            .await
            .map_err(std::io::Error::other)?;
        // spawn_blocking can enqueue the permit and then panic if the OS
        // refuses the first worker. No later scrape can get the slot to
        // start another worker. A failed thread spawn drops the closure.
        let (tx, rx) = tokio::sync::oneshot::channel();
        std::thread::Builder::new()
            .name("metrics-render".into())
            .spawn(move || {
                // A caller timeout must not release the slot during gather.
                let result = encode(&metrics);
                drop(permit);
                let _ = tx.send(result);
            })
            .map_err(|e| std::io::Error::other(format!("cannot start metrics renderer: {e}")))?;
        rx.await.map_err(std::io::Error::other)?
    };
    tokio::time::timeout(RENDER_DEADLINE, render)
        .await
        .map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "metrics render deadline exceeded",
            )
        })?
}

fn encode(metrics: &BgpMetrics) -> std::io::Result<String> {
    metrics.publish_render_window_maxima();
    let families = metrics.registry().gather();
    let mut buf = Vec::new();
    TextEncoder::new()
        .encode(&families, &mut buf)
        .map_err(std::io::Error::other)?;
    String::from_utf8(buf).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc;

    /// Blocks `gather` until released, reporting on entry whether the test
    /// had already released the earlier render.
    struct GatedCollector {
        gauge: prometheus::IntGauge,
        released: Arc<AtomicBool>,
        entered: mpsc::Sender<bool>,
        release: std::sync::Mutex<mpsc::Receiver<()>>,
    }

    impl prometheus::core::Collector for GatedCollector {
        fn desc(&self) -> Vec<&prometheus::core::Desc> {
            prometheus::core::Collector::desc(&self.gauge)
        }

        fn collect(&self) -> Vec<prometheus::proto::MetricFamily> {
            let _ = self.entered.send(self.released.load(Ordering::SeqCst));
            // Bounded so a failing test cannot wedge the process.
            let _ = self
                .release
                .lock()
                .unwrap()
                .recv_timeout(std::time::Duration::from_secs(30));
            prometheus::core::Collector::collect(&self.gauge)
        }
    }

    /// Wait for the collector to enter before expiring the first caller.
    #[tokio::test(start_paused = true)]
    async fn timed_out_render_keeps_the_render_slot() {
        let metrics = BgpMetrics::new();
        let released = Arc::new(AtomicBool::new(false));
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        metrics
            .registry()
            .register(Box::new(GatedCollector {
                gauge: prometheus::IntGauge::new("test_gated_render", "test").unwrap(),
                released: released.clone(),
                entered: entered_tx,
                release: std::sync::Mutex::new(release_rx),
            }))
            .unwrap();
        let entered_rx = Arc::new(std::sync::Mutex::new(entered_rx));
        let next_entry = || {
            let entered_rx = entered_rx.clone();
            tokio::task::spawn_blocking(move || {
                entered_rx
                    .lock()
                    .unwrap()
                    .recv_timeout(std::time::Duration::from_secs(10))
                    .expect("render must enter gather")
            })
        };

        let first = tokio::spawn({
            let metrics = metrics.clone();
            async move { render_text(&metrics).await }
        });
        assert!(!next_entry().await.unwrap(), "first render enters gather");
        tokio::time::advance(RENDER_DEADLINE).await;
        let error = first.await.unwrap().unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);

        // The expired caller left; its render still owns the slot, so no
        // later render can reach gather until the first one finishes.
        assert!(
            metrics.render_slot().try_acquire().is_err(),
            "a timed-out render released the render slot while still running"
        );
        // The renderer is an OS thread, not a Tokio blocking task. Once the
        // first deadline has fired, don't let paused time jump past the
        // second caller's deadline while the renderer is running.
        tokio::time::resume();
        let second = tokio::spawn({
            let metrics = metrics.clone();
            async move { render_text(&metrics).await }
        });
        tokio::task::yield_now().await;
        released.store(true, Ordering::SeqCst);
        release_tx.send(()).unwrap();
        release_tx.send(()).unwrap();
        assert!(
            next_entry().await.unwrap(),
            "second render entered gather while the timed-out render held the slot"
        );
        let text = second.await.unwrap().unwrap();
        assert!(text.contains("test_gated_render 0\n"), "{text}");
    }

    /// The slot belongs to one metrics instance: a render held on one
    /// registry must not delay a render of another.
    #[tokio::test]
    async fn a_held_render_slot_does_not_block_another_registry() {
        let held = BgpMetrics::new();
        let _slot = held.render_slot().acquire().await.unwrap();
        let other = BgpMetrics::new();
        tokio::time::timeout(std::time::Duration::from_secs(1), render_text(&other))
            .await
            .expect("a render of another registry waited for the held slot")
            .unwrap();
    }

    /// Each render publishes the RIB slice maximum since the previous render.
    #[tokio::test]
    async fn render_publishes_and_resets_the_slice_maximum() {
        let metrics = BgpMetrics::new();
        let mut recorder = metrics.rib_actor_slice_recorder();
        recorder.observe(
            rustbgpd_telemetry::metrics::RibActorSliceStage::ActorPoll,
            std::time::Duration::from_millis(150),
        );
        recorder.flush();
        let series = "bgp_rib_actor_slice_max_microseconds{stage=\"actor_poll\"}";
        let first = render_text(&metrics).await.unwrap();
        assert!(first.contains(&format!("{series} 150000\n")), "{first}");
        let second = render_text(&metrics).await.unwrap();
        assert!(second.contains(&format!("{series} 0\n")), "{second}");
    }
}
