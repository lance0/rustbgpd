//! The daemon's log output: a bounded queue drained by one writer thread.
//!
//! Only that thread writes to stdout, so a reader that stops reading blocks
//! it and nothing else. Threads that log queue a whole line, or drop and
//! count it when the queue is full; they never wait for the reader. The few
//! messages a running daemon has for stderr take the same way through a
//! queue and thread of their own.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::io::Write;
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use crate::metrics::LOG_LINES_DROPPED;

/// How long an exit, or a startup message for stderr, waits for the queued
/// lines to be written.
pub const LOG_FLUSH_LIMIT: Duration = Duration::from_secs(1);

/// The queue behind the subscriber that `init_logging` installs. The bound is
/// the most memory the queued lines hold, each charged for its buffer and its
/// queue slot; the line being written still counts.
pub(crate) static LOG_QUEUE: LogQueue = LogQueue::new(8 * 1024 * 1024);

/// Messages for stderr: panics, and warnings that `RUST_LOG` could hide.
pub(crate) static STDERR_QUEUE: LogQueue = LogQueue::new(256 * 1024);

thread_local! {
    /// Set while a writer thread formats its report of lost lines: the report
    /// goes back to the writer and not through the queue.
    static REPORT: RefCell<Option<Vec<u8>>> = const { RefCell::new(None) };
}

pub(crate) struct LogQueue {
    state: Mutex<State>,
    max_bytes: usize,
    /// A line was queued while the writer was idle.
    queued: Condvar,
    /// The writer has written every line.
    idle: Condvar,
}

struct State {
    lines: VecDeque<Vec<u8>>,
    bytes: usize,
    /// Lines that found the queue full and are not reported yet.
    dropped: u64,
    /// The writer holds a line or a report.
    writing: bool,
}

fn charge(line: &Vec<u8>) -> usize {
    line.capacity() + size_of::<Vec<u8>>()
}

impl LogQueue {
    const fn new(max_bytes: usize) -> Self {
        Self {
            state: Mutex::new(State {
                lines: VecDeque::new(),
                bytes: 0,
                dropped: 0,
                writing: false,
            }),
            max_bytes,
            queued: Condvar::new(),
            idle: Condvar::new(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn push(&self, line: Vec<u8>) {
        let mut state = self.lock();
        let bytes = state.bytes + charge(&line);
        if bytes > self.max_bytes {
            state.dropped += 1;
            LOG_LINES_DROPPED.inc();
        } else {
            state.bytes = bytes;
            state.lines.push_back(line);
        }
        // Also for a dropped line, which the writer reports.
        let writer_idle = !state.writing;
        drop(state);
        if writer_idle {
            self.queued.notify_one();
        }
    }

    /// The writer thread: write each line to `out`, and once the queue is
    /// empty again report the lines lost meanwhile. Never returns.
    pub(crate) fn write_to(&self, mut out: impl Write) -> ! {
        // Lines lost and not reported yet.
        let mut lost = 0;
        let mut failing = false;
        let mut write = |line: &[u8], failing: &mut bool| {
            let result = out.write_all(line);
            if let Err(e) = &result
                && !*failing
                && !std::ptr::eq(self, &raw const STDERR_QUEUE)
            {
                // What `tracing-subscriber` prints when its writer fails, but
                // once until a write works again.
                write_stderr(format!(
                    "[tracing-subscriber] Unable to write an event to the Writer for this Subscriber! Error: {e}\n"
                ));
            }
            *failing = result.is_err();
            result.is_ok()
        };
        let mut state = self.lock();
        loop {
            if let Some(line) = state.lines.pop_front() {
                state.writing = true;
                drop(state);
                if !write(&line, &mut failing) {
                    lost += 1;
                    LOG_LINES_DROPPED.inc();
                }
                state = self.lock();
                state.bytes -= charge(&line);
                continue;
            }
            lost += std::mem::take(&mut state.dropped);
            if lost > 0 && !failing {
                state.writing = true;
                drop(state);
                if write(&report(lost), &mut failing) {
                    lost = 0;
                }
                state = self.lock();
            } else {
                state.writing = false;
                self.idle.notify_all();
                state = self
                    .queued
                    .wait(state)
                    .unwrap_or_else(PoisonError::into_inner);
            }
        }
    }

    /// Wait until the writer has nothing left, at most until `deadline`.
    fn flush(&self, deadline: Instant) {
        let limit = deadline.saturating_duration_since(Instant::now());
        let _ = self.idle.wait_timeout_while(self.lock(), limit, |state| {
            state.writing || state.dropped > 0 || !state.lines.is_empty()
        });
    }
}

/// The report of `lost` lines, in the format of every other line.
fn report(lost: u64) -> Vec<u8> {
    REPORT.set(Some(Vec::new()));
    // `init_logging` enables this target under every `RUST_LOG`.
    tracing::warn!(
        dropped = lost,
        "log lines were dropped because the log output could not be written"
    );
    REPORT.take().unwrap_or_default()
}

/// One record on its way to the queue: collects what the formatter writes
/// and queues it whole when dropped.
pub(crate) struct QueuedLine {
    queue: &'static LogQueue,
    line: Vec<u8>,
}

impl QueuedLine {
    pub(crate) const fn new(queue: &'static LogQueue) -> Self {
        Self {
            queue,
            line: Vec::new(),
        }
    }
}

impl Write for QueuedLine {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.line.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Drop for QueuedLine {
    fn drop(&mut self) {
        let mut line = std::mem::take(&mut self.line);
        // A thread can still log while its thread-locals are destroyed.
        let is_report = REPORT.try_with(|report| match &mut *report.borrow_mut() {
            Some(report) => {
                std::mem::swap(report, &mut line);
                true
            }
            None => false,
        });
        if is_report != Ok(true) && !line.is_empty() {
            self.queue.push(line);
        }
    }
}

/// Wait until every queued line for stdout and stderr is written, at most
/// `limit`: a stalled reader must not hold up an exit. Call it before the
/// process ends, and before a direct write that belongs after those lines.
pub fn flush_logs(limit: Duration) {
    let now = Instant::now();
    // A stalled stderr must leave time for the log.
    STDERR_QUEUE.flush(now + limit / 2);
    LOG_QUEUE.flush(now + limit);
}

/// Queue a message for stderr, without waiting for its reader. When the
/// reader has stalled and the queue is full, the message is dropped and
/// counted like a log line. Needs `init_logging`, which starts the writer.
pub fn write_stderr(message: String) {
    STDERR_QUEUE.push(message.into_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    /// Hands each line to the test and returns once the test takes it, as a
    /// pipe with no buffer would.
    struct Reader(mpsc::SyncSender<Vec<u8>>);

    impl Write for Reader {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.send(buf.to_vec()).unwrap();
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn line(text: &str) -> Vec<u8> {
        text.as_bytes().to_vec()
    }

    /// Run the writer of `queue` in a thread. `on_report` runs while the
    /// report of lost lines is being formatted.
    fn start_writer(
        queue: &'static LogQueue,
        out: impl Write + Send + 'static,
        on_report: impl Fn() + Send + Sync + 'static,
    ) {
        std::thread::spawn(move || {
            let subscriber = tracing_subscriber::fmt()
                .with_ansi(false)
                .with_writer(move || {
                    on_report();
                    QueuedLine::new(queue)
                })
                .finish();
            tracing::subscriber::with_default(subscriber, || queue.write_to(out));
        });
    }

    /// A stalled reader costs the threads that log no wait: lines beyond the
    /// bound are dropped, a flush gives up at its limit, and once the reader
    /// is back the queued lines arrive in order, whole, followed by one
    /// report with the count.
    #[test]
    fn a_full_queue_drops_lines_and_reports_the_count_once() {
        let slot = charge(&line("line 0\n"));
        let queue: &'static LogQueue = Box::leak(Box::new(LogQueue::new(3 * slot)));
        let (tx, rx) = mpsc::sync_channel(0);
        for i in 0..5 {
            queue.push(line(&format!("line {i}\n")));
        }
        assert_eq!(queue.lock().dropped, 2);
        assert_eq!(queue.lock().bytes, 3 * slot);

        start_writer(queue, Reader(tx), || {});
        // Returns although nothing has been read.
        queue.flush(Instant::now());

        for i in 0..3 {
            assert_eq!(rx.recv().unwrap(), line(&format!("line {i}\n")));
        }
        let report = String::from_utf8(rx.recv().unwrap()).unwrap();
        assert!(report.contains(" WARN "), "{report}");
        assert!(
            report.contains("log lines were dropped because the log output could not be written"),
            "{report}"
        );
        assert!(report.ends_with("dropped=2\n"), "{report}");
        queue.flush(Instant::now() + Duration::from_secs(60));
        let state = queue.lock();
        assert_eq!((state.bytes, state.dropped, state.writing), (0, 0, false));
        drop(state);

        // No second report, and the queue takes lines again.
        queue.push(line("after\n"));
        assert_eq!(rx.recv().unwrap(), line("after\n"));
        queue.flush(Instant::now() + Duration::from_secs(60));
        assert!(rx.try_recv().is_err());
    }

    /// The report must not open the queue to the threads that log meanwhile.
    #[test]
    fn the_bound_holds_while_the_report_is_written() {
        let slot = charge(&line("line 0\n"));
        let queue: &'static LogQueue = Box::leak(Box::new(LogQueue::new(3 * slot)));
        let (tx, rx) = mpsc::sync_channel(0);
        for _ in 0..4 {
            queue.push(line("line 0\n"));
        }
        let (queued_tx, queued_rx) = mpsc::channel();
        start_writer(queue, Reader(tx), move || {
            for _ in 0..10 {
                queue.push(line("line 1\n"));
            }
            let _ = queued_tx.send(queue.lock().bytes);
        });
        for _ in 0..3 {
            rx.recv().unwrap();
        }
        assert_eq!(queued_rx.recv().unwrap(), 3 * slot);
    }

    /// Fails its first writes, then works.
    struct Failing(usize, mpsc::Sender<Vec<u8>>);

    impl Write for Failing {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if self.0 > 0 {
                self.0 -= 1;
                return Err(std::io::ErrorKind::BrokenPipe.into());
            }
            self.1.send(buf.to_vec()).unwrap();
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// A line whose write fails is lost like a dropped one: it is counted,
    /// and reported once a write works again.
    #[test]
    fn a_failed_write_counts_as_a_dropped_line() {
        let queue: &'static LogQueue = Box::leak(Box::new(LogQueue::new(1024)));
        let before = LOG_LINES_DROPPED.get();
        for i in 0..3 {
            queue.push(line(&format!("line {i}\n")));
        }
        let (tx, rx) = mpsc::channel();
        start_writer(queue, Failing(2, tx), || {});
        assert_eq!(rx.recv().unwrap(), line("line 2\n"));
        let report = rx.recv_timeout(Duration::from_secs(60)).unwrap();
        let report = String::from_utf8(report).unwrap();
        assert!(report.ends_with("dropped=2\n"), "{report}");
        assert!(LOG_LINES_DROPPED.get() >= before + 2);
    }

    /// A dropped line wakes an idle writer, which has nothing else to write.
    #[test]
    fn a_line_above_the_bound_is_reported_at_once() {
        let queue: &'static LogQueue = Box::leak(Box::new(LogQueue::new(100)));
        let (tx, rx) = mpsc::channel();
        start_writer(queue, Failing(0, tx), || {});
        queue.push(line("first\n"));
        assert_eq!(rx.recv().unwrap(), line("first\n"));
        queue.flush(Instant::now() + Duration::from_secs(60));
        queue.push(vec![b'x'; 101]);
        let report = rx.recv_timeout(Duration::from_secs(60)).unwrap();
        assert!(report.ends_with(b"dropped=1\n"));
    }

    /// A failed report write keeps the lost count and retries once a later
    /// write works; the report is not lost and is not counted as a new line.
    #[test]
    fn a_failed_report_write_is_retried_before_the_next_report() {
        struct FailReport {
            failed: bool,
            tx: mpsc::Sender<Vec<u8>>,
        }
        impl Write for FailReport {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                if !self.failed && buf.ends_with(b"dropped=1\n") {
                    self.failed = true;
                    self.tx.send(b"report failed".to_vec()).unwrap();
                    return Err(std::io::ErrorKind::BrokenPipe.into());
                }
                self.tx.send(buf.to_vec()).unwrap();
                Ok(buf.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let slot = charge(&line("line 0\n"));
        let queue: &'static LogQueue = Box::leak(Box::new(LogQueue::new(3 * slot)));
        for i in 0..4 {
            queue.push(line(&format!("line {i}\n")));
        }
        let (tx, rx) = mpsc::channel();
        start_writer(queue, FailReport { failed: false, tx }, || {});
        for i in 0..3 {
            assert_eq!(
                rx.recv_timeout(Duration::from_secs(60)).unwrap(),
                line(&format!("line {i}\n"))
            );
        }
        let failed = rx.recv_timeout(Duration::from_secs(60)).unwrap();
        assert_eq!(failed, b"report failed");
        queue.push(line("after\n"));
        assert_eq!(
            rx.recv_timeout(Duration::from_secs(60)).unwrap(),
            line("after\n")
        );
        let report = rx.recv_timeout(Duration::from_secs(60)).unwrap();
        let report = String::from_utf8(report).unwrap();
        assert!(report.ends_with("dropped=1\n"), "{report}");
        queue.flush(Instant::now() + Duration::from_secs(60));
        let state = queue.lock();
        assert_eq!((state.bytes, state.dropped, state.writing), (0, 0, false));
    }
}
