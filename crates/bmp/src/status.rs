//! Shared operator view of configured BMP collectors and their connections.
//!
//! The manager publishes the configured collector list in configuration
//! order. Each client task owns its collector's connection state and last
//! error through a guarded handle; that handle writes the snapshot row and
//! the `bmp_collector_connected` gauge together. A guard from a replaced or
//! removed collector can no longer write.

use std::fmt::Display;
use std::sync::{Arc, Mutex, MutexGuard};

use rustbgpd_telemetry::BgpMetrics;

/// Upper bound on a recorded connection error, in bytes, including the
/// ellipsis of a truncated message.
const MAX_LAST_ERROR_BYTES: usize = 512;
const ELLIPSIS: &str = "…";

#[derive(Debug, Clone)]
struct Entry {
    /// `None` while a live change has not installed this collector yet.
    id: Option<usize>,
    address: String,
    connected: bool,
    last_error: Option<String>,
    /// Token of the client task allowed to write this row.
    owner: Option<u64>,
}

#[derive(Debug, Default)]
struct StatusState {
    entries: Vec<Entry>,
    next_owner: u64,
}

#[derive(Debug)]
struct StatusInner {
    state: Mutex<StatusState>,
    metrics: BgpMetrics,
}

/// One configured BMP collector as reported by `rbgp bmp`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BmpCollectorStatus {
    /// Configured collector socket address, the same `collector` label the
    /// Prometheus BMP metrics use.
    pub address: String,
    /// Whether the daemon has an established collector connection.
    pub connected: bool,
    /// Why the last attempt failed or the last connection ended.
    pub last_error: Option<String>,
}

/// Cloneable handle to the shared collector status list.
#[derive(Debug, Clone)]
pub struct BmpCollectorStatusHandle {
    inner: Arc<StatusInner>,
}

/// Writer owned by one collector client task. Dropping it marks the
/// connection closed; writes are ignored after the row is replaced or
/// removed.
#[derive(Debug)]
pub struct BmpClientStatusGuard {
    inner: Arc<StatusInner>,
    id: usize,
    address: String,
    owner: u64,
}

impl BmpCollectorStatusHandle {
    /// Create the shared list backed by the daemon's metrics registry.
    #[must_use]
    pub fn new(metrics: BgpMetrics) -> Self {
        Self {
            inner: Arc::new(StatusInner {
                state: Mutex::new(StatusState::default()),
                metrics,
            }),
        }
    }

    fn lock(&self) -> MutexGuard<'_, StatusState> {
        self.inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Return one snapshot in configured collector order.
    #[must_use]
    pub fn snapshot(&self) -> Vec<BmpCollectorStatus> {
        self.lock()
            .entries
            .iter()
            .map(|entry| BmpCollectorStatus {
                address: entry.address.clone(),
                connected: entry.connected,
                last_error: entry.last_error.clone(),
            })
            .collect()
    }

    /// Publish the complete configured collector list in configuration order.
    ///
    /// Rows whose stable id and address survive keep their state and owner.
    /// A collector that is configured but not installed yet has no id.
    /// New rows start disconnected; removed rows are reaped. The replacement
    /// is reconciled under one lock after the input list is collected, so a
    /// concurrent snapshot never sees an empty list and a concurrent client
    /// write is either kept with its retained row or belongs to a removed row.
    pub fn replace_collectors<I>(&self, rows: I)
    where
        I: IntoIterator<Item = (Option<usize>, String)>,
    {
        let desired: Vec<(Option<usize>, String)> = rows.into_iter().collect();
        let mut state = self.lock();
        let mut old = std::mem::take(&mut state.entries);
        let mut entries = Vec::with_capacity(desired.len());
        for (id, address) in desired {
            if let Some(pos) = old
                .iter()
                .position(|entry| entry.id == id && entry.address == address)
            {
                entries.push(old.swap_remove(pos));
            } else {
                self.inner
                    .metrics
                    .set_bmp_collector_connected(&address, false);
                entries.push(Entry {
                    id,
                    address,
                    connected: false,
                    last_error: None,
                    owner: None,
                });
            }
        }
        for removed in old {
            if !entries.iter().any(|entry| entry.address == removed.address) {
                self.inner
                    .metrics
                    .reap_bmp_collector_series(&removed.address);
            }
        }
        state.entries = entries;
    }

    /// Assign a client task as the sole writer for one configured collector.
    /// Returns `None` when no row matches the id and address.
    #[must_use]
    pub fn claim_client(&self, id: usize, address: &str) -> Option<BmpClientStatusGuard> {
        let mut state = self.lock();
        let pos = state
            .entries
            .iter()
            .position(|entry| entry.id == Some(id) && entry.address == address)?;
        state.next_owner = state.next_owner.wrapping_add(1);
        let owner = state.next_owner;
        let entry = &mut state.entries[pos];
        entry.owner = Some(owner);
        if entry.connected {
            entry.connected = false;
            self.inner
                .metrics
                .set_bmp_collector_connected(address, false);
        }
        Some(BmpClientStatusGuard {
            inner: Arc::clone(&self.inner),
            id,
            address: address.to_string(),
            owner,
        })
    }

    /// Remove every row and its collector metrics. Used when the manager
    /// stops owning collectors.
    pub fn clear_collectors(&self) {
        let mut state = self.lock();
        let old = std::mem::take(&mut state.entries);
        for entry in old {
            self.inner.metrics.reap_bmp_collector_series(&entry.address);
        }
    }
}

impl BmpClientStatusGuard {
    fn matches(entry: &Entry, id: usize, address: &str, owner: u64) -> bool {
        entry.id == Some(id) && entry.address == address && entry.owner == Some(owner)
    }

    fn current_mut<'a>(
        state: &'a mut StatusState,
        id: usize,
        address: &str,
        owner: u64,
    ) -> Option<&'a mut Entry> {
        state
            .entries
            .iter_mut()
            .find(|entry| Self::matches(entry, id, address, owner))
    }

    /// Mark the TCP connection established and clear the last error.
    pub fn connected(&self) {
        let mut state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(entry) = Self::current_mut(&mut state, self.id, &self.address, self.owner) else {
            return;
        };
        entry.connected = true;
        entry.last_error = None;
        self.inner
            .metrics
            .set_bmp_collector_connected(&self.address, true);
    }

    /// Mark the connection failed with `error`, clearing connected state and
    /// recording the bounded reason in one step.
    pub fn failed(&self, error: impl Display) {
        let error = error.to_string();
        let mut state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(entry) = Self::current_mut(&mut state, self.id, &self.address, self.owner) else {
            return;
        };
        entry.connected = false;
        entry.last_error = Some(truncate_error(&error));
        self.inner
            .metrics
            .set_bmp_collector_connected(&self.address, false);
    }

    /// Mark the connection closed without replacing the last recorded error.
    pub fn disconnected(&self) {
        let mut state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(entry) = Self::current_mut(&mut state, self.id, &self.address, self.owner) else {
            return;
        };
        if entry.connected {
            entry.connected = false;
            self.inner
                .metrics
                .set_bmp_collector_connected(&self.address, false);
        }
    }

    /// Record a failed control-channel send only while this guard still owns
    /// the configured collector row, so a retired client cannot recreate a
    /// reaped control-drop series.
    pub fn record_control_drop(&self, kind: &str, reason: &str) {
        let state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state
            .entries
            .iter()
            .any(|entry| Self::matches(entry, self.id, &self.address, self.owner))
        {
            self.inner
                .metrics
                .record_bmp_control_event_drop(&self.address, kind, reason);
        }
    }
}

impl Drop for BmpClientStatusGuard {
    fn drop(&mut self) {
        self.disconnected();
    }
}

fn truncate_error(error: &str) -> String {
    if error.len() <= MAX_LAST_ERROR_BYTES {
        return error.to_string();
    }
    let mut end = MAX_LAST_ERROR_BYTES - ELLIPSIS.len();
    while !error.is_char_boundary(end) {
        end -= 1;
    }
    let mut truncated = String::with_capacity(end + ELLIPSIS.len());
    truncated.push_str(&error[..end]);
    truncated.push_str(ELLIPSIS);
    truncated
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gauge(metrics: &BgpMetrics, address: &str) -> Option<f64> {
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
                        metric
                            .get_label()
                            .iter()
                            .any(|label| label.name() == "collector" && label.value() == address)
                    })
                    .map(|metric| metric.get_gauge().get_value())
            })
    }

    fn status(address: &str, connected: bool, last_error: Option<&str>) -> BmpCollectorStatus {
        BmpCollectorStatus {
            address: address.into(),
            connected,
            last_error: last_error.map(str::to_string),
        }
    }

    #[test]
    fn replacement_never_exposes_an_empty_list_while_building() {
        let handle = BmpCollectorStatusHandle::new(BgpMetrics::new());
        handle.replace_collectors([(Some(0), "192.0.2.1:11019".to_string())]);
        let worker_handle = handle.clone();
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let worker = std::thread::spawn(move || {
            let rows = std::iter::once((Some(0), "192.0.2.1:11019".to_string())).chain(
                std::iter::from_fn(move || {
                    entered_tx.send(()).unwrap();
                    release_rx.recv().unwrap();
                    None
                }),
            );
            worker_handle.replace_collectors(rows);
        });
        entered_rx.recv().unwrap();
        assert_eq!(
            handle.snapshot(),
            vec![status("192.0.2.1:11019", false, None)],
            "replacement must not expose an empty list while iterating"
        );
        release_tx.send(()).unwrap();
        worker.join().unwrap();
    }

    /// An aborted or panicked client task cannot say that it stopped.
    #[test]
    fn a_dropped_guard_marks_its_collector_disconnected() {
        let metrics = BgpMetrics::new();
        let handle = BmpCollectorStatusHandle::new(metrics.clone());
        handle.replace_collectors([(Some(0), "192.0.2.1:11019".to_string())]);
        let client = handle.claim_client(0, "192.0.2.1:11019").unwrap();
        client.connected();
        drop(client);
        assert_eq!(handle.snapshot(), [status("192.0.2.1:11019", false, None)]);
        assert_eq!(gauge(&metrics, "192.0.2.1:11019"), Some(0.0));
    }

    #[test]
    fn guarded_writes_keep_snapshot_and_gauge_together_and_stale_guards_cannot_write() {
        let metrics = BgpMetrics::new();
        let handle = BmpCollectorStatusHandle::new(metrics.clone());
        handle.replace_collectors([
            (Some(0), "192.0.2.1:11019".to_string()),
            (Some(1), "192.0.2.2:11019".to_string()),
        ]);
        assert_eq!(gauge(&metrics, "192.0.2.1:11019"), Some(0.0));
        assert_eq!(gauge(&metrics, "192.0.2.2:11019"), Some(0.0));

        let first = handle.claim_client(0, "192.0.2.1:11019").unwrap();
        let second = handle.claim_client(1, "192.0.2.2:11019").unwrap();
        first.connected();
        assert_eq!(
            handle.snapshot(),
            vec![
                status("192.0.2.1:11019", true, None),
                status("192.0.2.2:11019", false, None),
            ]
        );
        assert_eq!(gauge(&metrics, "192.0.2.1:11019"), Some(1.0));

        first.failed("write timed out");
        assert_eq!(
            handle.snapshot()[0],
            status("192.0.2.1:11019", false, Some("write timed out"))
        );
        assert_eq!(gauge(&metrics, "192.0.2.1:11019"), Some(0.0));

        second.connected();
        second.failed("a later error");
        assert_eq!(
            handle.snapshot()[1],
            status("192.0.2.2:11019", false, Some("a later error"))
        );
        second.connected();
        assert_eq!(handle.snapshot()[1], status("192.0.2.2:11019", true, None));
        assert_eq!(gauge(&metrics, "192.0.2.2:11019"), Some(1.0));

        // Reordering keeps both rows' state and their guards.
        handle.replace_collectors([
            (Some(1), "192.0.2.2:11019".to_string()),
            (Some(0), "192.0.2.1:11019".to_string()),
        ]);
        assert_eq!(
            handle.snapshot(),
            vec![
                status("192.0.2.2:11019", true, None),
                status("192.0.2.1:11019", false, Some("write timed out")),
            ]
        );
        assert_eq!(gauge(&metrics, "192.0.2.2:11019"), Some(1.0));

        // A same-address replacement has a new id and starts clean; the old
        // guard can neither connect it nor overwrite it on drop.
        handle.replace_collectors([(Some(2), "192.0.2.1:11019".to_string())]);
        assert_eq!(
            handle.snapshot(),
            vec![status("192.0.2.1:11019", false, None)]
        );
        assert_eq!(gauge(&metrics, "192.0.2.1:11019"), Some(0.0));
        first.connected();
        first.failed("stale failure");
        assert_eq!(
            handle.snapshot(),
            vec![status("192.0.2.1:11019", false, None)]
        );
        assert_eq!(gauge(&metrics, "192.0.2.1:11019"), Some(0.0));

        let replacement = handle.claim_client(2, "192.0.2.1:11019").unwrap();
        replacement.connected();
        assert_eq!(gauge(&metrics, "192.0.2.1:11019"), Some(1.0));
        drop(first);
        assert_eq!(
            handle.snapshot(),
            vec![status("192.0.2.1:11019", true, None)]
        );
        assert_eq!(gauge(&metrics, "192.0.2.1:11019"), Some(1.0));

        // Removal reaps the row and gauge; an old guard cannot recreate them.
        handle.replace_collectors(Vec::new());
        assert_eq!(handle.snapshot(), Vec::new());
        assert_eq!(gauge(&metrics, "192.0.2.1:11019"), None);
        replacement.connected();
        assert_eq!(handle.snapshot(), Vec::new());
        assert_eq!(gauge(&metrics, "192.0.2.1:11019"), None);
    }

    #[test]
    fn replacement_keeps_an_error_recorded_while_it_waits_to_reconcile() {
        let metrics = BgpMetrics::new();
        let handle = BmpCollectorStatusHandle::new(metrics.clone());
        handle.replace_collectors([(Some(0), "192.0.2.1:11019".to_string())]);
        let guard = handle.claim_client(0, "192.0.2.1:11019").unwrap();
        guard.connected();
        let worker_handle = handle.clone();
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let worker = std::thread::spawn(move || {
            let rows = std::iter::once((Some(0), "192.0.2.1:11019".to_string())).chain(
                std::iter::from_fn(move || {
                    entered_tx.send(()).unwrap();
                    release_rx.recv().unwrap();
                    None
                }),
            );
            worker_handle.replace_collectors(rows);
        });
        entered_rx.recv().unwrap();
        guard.failed("recorded during replacement");
        release_tx.send(()).unwrap();
        worker.join().unwrap();
        assert_eq!(
            handle.snapshot()[0],
            status(
                "192.0.2.1:11019",
                false,
                Some("recorded during replacement")
            )
        );
        assert_eq!(gauge(&metrics, "192.0.2.1:11019"), Some(0.0));
    }

    #[test]
    fn retired_guard_cannot_recreate_reaped_control_drop_series() {
        let metrics = BgpMetrics::new();
        let handle = BmpCollectorStatusHandle::new(metrics.clone());
        handle.replace_collectors([(Some(0), "192.0.2.1:11019".to_string())]);
        let guard = handle.claim_client(0, "192.0.2.1:11019").unwrap();
        guard.record_control_drop("collector_connected", "channel_full");
        let series_exists = || {
            metrics.registry().gather().into_iter().any(|family| {
                family.name() == "bmp_control_event_drops_total"
                    && family.get_metric().iter().any(|metric| {
                        metric
                            .get_label()
                            .iter()
                            .any(|label| label.value() == "192.0.2.1:11019")
                    })
            })
        };
        assert!(series_exists());
        handle.replace_collectors(Vec::new());
        assert!(!series_exists(), "removed collector series were not reaped");
        guard.record_control_drop("collector_disconnected", "channel_full");
        assert!(!series_exists());
    }

    #[test]
    fn truncated_errors_fit_the_stated_bound_including_the_ellipsis() {
        let handle = BmpCollectorStatusHandle::new(BgpMetrics::new());
        handle.replace_collectors([(Some(0), "192.0.2.1:11019".to_string())]);
        let guard = handle.claim_client(0, "192.0.2.1:11019").unwrap();
        let long = format!("{}é", "e".repeat(MAX_LAST_ERROR_BYTES - 1));
        guard.failed(&long);
        let error = handle.snapshot()[0].last_error.clone().unwrap();
        assert!(error.len() <= MAX_LAST_ERROR_BYTES);
        assert!(error.ends_with(ELLIPSIS));
        let exact = "x".repeat(MAX_LAST_ERROR_BYTES);
        guard.failed(&exact);
        assert_eq!(
            handle.snapshot()[0].last_error.as_deref(),
            Some(exact.as_str())
        );
    }
}
