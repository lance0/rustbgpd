//! Which accepted connections are reported in the log. Without
//! `[inbound_admission]` nothing limits how often a configured neighbor, or a
//! source in a dynamic range, connects, and each connection has several lines.

use std::num::NonZeroUsize;
use std::time::Duration;

use lru::LruCache;
use rustbgpd_api::peer_types::PeerKey;
use tokio::time::Instant;
use tracing::{info, warn};

/// Connections of one source reported per [`WINDOW`]: enough for a collision,
/// a reconnect and some retries.
const REPORTED: u64 = 10;
const WINDOW: Duration = Duration::from_secs(10);
/// Sources counted at once; a new one replaces the one longest without a
/// connection.
const SOURCES: NonZeroUsize = NonZeroUsize::new(1024).unwrap();

/// A line about a connection from `$peer`: at debug when the source connects
/// too often for its connections to be reported, else at `$level`.
macro_rules! connection_log {
    ($manager:expr, $peer:expr, $level:ident, $($line:tt)*) => {
        if $manager.connection_log.quiet($peer) {
            $crate::peer_manager::connection_log::write(|| tracing::debug!($($line)*));
        } else {
            $crate::peer_manager::connection_log::write(|| tracing::$level!($($line)*));
        }
    };
}
pub(super) use connection_log;

/// Write a line in a stack frame of its own. In an unoptimized build each
/// line written in place keeps its slots in the caller's frame, also when it
/// is not written, and nested collisions poll those frames inside each other.
pub(super) fn write(line: impl FnOnce()) {
    line();
}

/// Counts each source's connections in its current window.
pub(super) struct ConnectionLog {
    /// The start of the window and the connections since then.
    sources: LruCache<PeerKey, (Instant, u64)>,
    /// When [`Self::report_ended`] has a source to report.
    pub(super) report_at: Option<Instant>,
}

impl Default for ConnectionLog {
    fn default() -> Self {
        Self {
            sources: LruCache::new(SOURCES),
            report_at: None,
        }
    }
}

impl ConnectionLog {
    /// Count a connection from `source`, whose lines follow.
    pub(super) fn accept(&mut self, source: &PeerKey) {
        let now = Instant::now();
        let ended = |(start, _): &(Instant, u64)| now >= *start + WINDOW;
        if self.sources.peek(source).is_some_and(ended)
            && let Some(window) = self.sources.pop(source)
        {
            report(source, window);
        }
        if !self.sources.contains(source)
            && let Some((replaced, window)) = self.sources.push(source.clone(), (now, 0))
        {
            report(&replaced, window);
        }
        let Some((start, count)) = self.sources.get_mut(source) else {
            return;
        };
        *count += 1;
        if *count == REPORTED + 1 {
            let end = *start + WINDOW;
            self.report_at = Some(self.report_at.map_or(end, |at| at.min(end)));
            warn!(
                peer = %source,
                connections = REPORTED,
                interval_seconds = WINDOW.as_secs(),
                "peer connects repeatedly; its further connections are logged at debug until the interval ends"
            );
        }
    }

    /// Whether the source's current connection gets debug lines only.
    pub(super) fn quiet(&self, source: &PeerKey) -> bool {
        self.sources
            .peek(source)
            .is_some_and(|(_, count)| *count > REPORTED)
    }

    /// Report the sources whose window ended with unreported connections, so
    /// that their number is known also if they do not connect again.
    pub(super) fn report_ended(&mut self) {
        let now = Instant::now();
        let mut next = None::<Instant>;
        for (source, (start, count)) in &mut self.sources {
            let end = *start + WINDOW;
            if now >= end {
                report(source, (*start, *count));
                *count = 0;
            } else if *count > REPORTED {
                next = Some(next.map_or(end, |at| at.min(end)));
            }
        }
        self.report_at = next;
    }
}

fn report(source: &PeerKey, (_, count): (Instant, u64)) {
    let suppressed = count.saturating_sub(REPORTED);
    if suppressed > 0 {
        info!(peer = %source, suppressed, "earlier connections of this peer were logged at debug only");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(address: &str, interface: Option<&str>) -> PeerKey {
        PeerKey::new(address.parse().unwrap(), interface.map(str::to_owned), None)
    }

    fn suppressed(log: &tempfile::NamedTempFile) -> Vec<(String, u64)> {
        crate::test_support::json_log_rows(log)
            .into_iter()
            .filter_map(|row| {
                let fields = &row["fields"];
                Some((
                    fields["peer"].as_str()?.into(),
                    fields["suppressed"].as_u64()?,
                ))
            })
            .collect()
    }

    #[tokio::test(start_paused = true)]
    async fn a_source_is_quiet_after_its_allowance_and_reported_again_later() {
        let (rows, _guard) = crate::test_support::capture_json_log();
        let mut log = ConnectionLog::default();
        // Two neighbors can have one link-local address.
        let [source, other] = ["eth0", "eth1"].map(|port| key("fe80::1", Some(port)));
        for _ in 0..REPORTED {
            log.accept(&source);
            assert!(!log.quiet(&source));
        }
        assert!(log.report_at.is_none());
        log.accept(&source);
        assert!(log.quiet(&source));
        assert_eq!(log.report_at, Some(Instant::now() + WINDOW));
        log.accept(&other);
        assert!(!log.quiet(&other), "one source does not hide another");

        tokio::time::advance(WINDOW).await;
        log.accept(&source);
        assert!(!log.quiet(&source));
        assert_eq!(suppressed(&rows), [(source.to_string(), 1)]);
    }

    #[tokio::test(start_paused = true)]
    async fn unreported_connections_are_counted_once_when_the_source_stops() {
        let (rows, _guard) = crate::test_support::capture_json_log();
        let mut log = ConnectionLog::default();
        let [first, second] = ["192.0.2.1", "192.0.2.2"].map(|address| key(address, None));
        for _ in 0..REPORTED + 5 {
            log.accept(&first);
        }
        tokio::time::advance(WINDOW / 2).await;
        for _ in 0..REPORTED + 7 {
            log.accept(&second);
        }
        let quiet = key("192.0.2.3", None);
        tokio::time::advance(WINDOW / 4).await;
        for _ in 0..REPORTED {
            log.accept(&quiet);
        }
        assert_eq!(suppressed(&rows), []);

        tokio::time::advance(WINDOW / 4).await;
        assert_eq!(log.report_at, Some(Instant::now()));
        log.report_ended();
        assert_eq!(suppressed(&rows), [("192.0.2.1".to_owned(), 5)]);
        tokio::time::advance(WINDOW / 2).await;
        assert_eq!(log.report_at, Some(Instant::now()));
        log.report_ended();
        assert_eq!(log.report_at, None);
        log.accept(&first);
        assert_eq!(suppressed(&rows)[1..], [("192.0.2.2".to_owned(), 7)]);
    }

    /// Many sources can connect: the table keeps its size, and a source it
    /// drops is still reported.
    #[tokio::test(start_paused = true)]
    async fn a_full_table_reports_the_source_it_drops() {
        let (rows, _guard) = crate::test_support::capture_json_log();
        let mut log = ConnectionLog::default();
        for _ in 0..REPORTED + 5 {
            log.accept(&key("192.0.2.1", None));
        }
        for host in 0..SOURCES.get() {
            log.accept(&key(&format!("2001:db8:0:{host:x}::1"), None));
        }
        assert_eq!(log.sources.len(), SOURCES.get());
        assert_eq!(suppressed(&rows), [("192.0.2.1".to_owned(), 5)]);
    }
}
