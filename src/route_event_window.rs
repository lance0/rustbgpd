//! One pending wake covers a burst, even if changes never go quiet.

use std::pin::Pin;
use std::time::Duration;

use tokio::time::{Instant, Interval, Sleep};

pub(crate) const ROUTE_EVENT_DEBOUNCE: Duration = Duration::from_millis(200);

pub(crate) struct RouteEventWindow {
    timer: Pin<Box<Sleep>>,
    burst_due: Option<Instant>,
    not_before: Instant,
}

impl RouteEventWindow {
    pub(crate) fn new() -> Self {
        Self {
            timer: Box::pin(tokio::time::sleep(ROUTE_EVENT_DEBOUNCE)),
            burst_due: None,
            not_before: Instant::now(),
        }
    }

    /// Kernel notifications include our own deletes. Bypassing the gap
    /// for them would run scans back to back during withdrawals.
    pub(crate) fn changed(&mut self) {
        if self.burst_due.is_none() {
            let due = Instant::now() + ROUTE_EVENT_DEBOUNCE;
            self.burst_due = Some(due);
            self.timer.as_mut().reset(due.max(self.not_before));
        }
    }

    /// Only the event pass consumes the wake. Even a successful periodic
    /// plan can leave an unresolved row deferred by table churn.
    pub(crate) async fn ready(&mut self) {
        if self.burst_due.is_none() {
            std::future::pending::<()>().await;
        }
        self.timer.as_mut().await;
        self.burst_due = None;
    }

    /// True on the independent periodic backstop.
    pub(crate) async fn next(&mut self, interval: &mut Interval) -> bool {
        tokio::select! {
            biased;
            _ = interval.tick() => true,
            () = self.ready() => false,
        }
    }

    pub(crate) fn completed(&mut self, started: Instant) {
        let now = Instant::now();
        self.not_before = now + (now - started);
        if let Some(due) = self.burst_due {
            self.timer.as_mut().reset(due.max(self.not_before));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::{advance, interval_at};

    #[tokio::test(start_paused = true)]
    async fn periodic_pass_keeps_the_pending_wake_and_replaces_the_previous_gap() {
        let second = Duration::from_secs(1);
        for (first, periodic) in [(3 * second, second), (second, 3 * second)] {
            let start = Instant::now();
            let due = start + first + ROUTE_EVENT_DEBOUNCE / 2;
            let mut tick = interval_at(due, 30 * second);
            let mut window = RouteEventWindow::new();
            advance(first).await;
            window.completed(start);
            window.changed();
            assert!(window.next(&mut tick).await);
            advance(periodic).await;
            window.completed(due);
            assert!(!window.next(&mut tick).await);
            assert_eq!(Instant::now() - due, 2 * periodic);
            assert!(window.next(&mut tick).await);
            assert_eq!(Instant::now() - due, 30 * second);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn slow_pass_spaces_scans_without_adding_the_burst_window() {
        let start = Instant::now();
        let second = Duration::from_secs(1);
        let mut window = RouteEventWindow::new();
        advance(second).await;
        window.completed(start);
        window.changed();
        advance(9 * second / 10).await;
        window.changed();
        window.ready().await;
        assert_eq!(Instant::now() - start, 2 * second);
    }
}
