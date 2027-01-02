//! Notifications are only a reason to read. Never derive a verdict from a
//! message, and never queue a copy of the host's route churn in userspace.
use std::io;
use std::time::Duration;

use rtnetlink::sys::{AsyncSocket, AsyncSocketExt, TokioSocket, protocols::NETLINK_ROUTE};
use tokio::time::{Instant, sleep_until};

use crate::kernel_route_notify::subscribe_routes_and_links;

const BATCH: Duration = Duration::from_millis(25);
const MIN_REST: Duration = Duration::from_millis(100);
const POLL: Duration = Duration::from_millis(500);

fn subscribe() -> io::Result<TokioSocket> {
    let mut socket = TokioSocket::new(NETLINK_ROUTE)?;
    subscribe_routes_and_links(socket.socket_mut())?;
    // Object replacement can change the legs reported by a route dump.
    // Policy rules cannot: the reader enumerates tables by number.
    socket.socket_mut().add_membership(libc::RTNLGRP_NEXTHOP)?;
    Ok(socket)
}

pub(super) struct Schedule {
    events: Option<TokioSocket>,
    earliest: Instant,
    periodic: Instant,
}

impl Schedule {
    pub(super) fn new() -> Self {
        let now = Instant::now();
        Self {
            events: None,
            earliest: now,
            periodic: now,
        }
    }

    pub(super) fn watch(&mut self) {
        self.events = subscribe().map_err(|error| {
            tracing::warn!(%error, "cannot subscribe to next-hop changes; using periodic reads");
        }).ok();
    }

    pub(super) async fn wait(&mut self) {
        let Some(socket) = &self.events else {
            return sleep_until(self.periodic).await;
        };
        // A full receive queue needs the same fresh dump as a single event.
        // An error is not a failed *read* and must not invalidate the snapshot.
        let mut byte = [0u8; 1];
        let mut buf = byte.as_mut_slice();
        let result = tokio::select! {
            biased;
            () = sleep_until(self.periodic) => return,
            result = socket.recv(&mut buf) => result,
        };
        self.after_event(result).await;
    }

    async fn after_event(&mut self, result: io::Result<()>) {
        if let Err(error) = result
            && error.raw_os_error() != Some(libc::ENOBUFS)
        {
            tracing::warn!(%error, "next-hop notifications stopped; using periodic reads");
            self.events = None;
            return sleep_until(self.periodic).await;
        }
        sleep_until(self.periodic.min(Instant::now() + BATCH)).await;
    }

    pub(super) async fn before_read(&self) {
        if self.earliest > Instant::now() {
            sleep_until(self.earliest).await;
        }
        // Discard the rest of this batch *before* starting the dump. Leave
        // any excess readable for the next round. No drain-to-empty loop.
        if let Some(socket) = &self.events {
            for _ in 0..256 {
                if socket
                    .socket_ref()
                    .recv(&mut [0u8; 1].as_mut_slice(), libc::MSG_DONTWAIT)
                    .is_err()
                {
                    break;
                }
            }
        }
    }

    pub(super) fn completed(&mut self, elapsed: Duration, tracking: bool) {
        // A full table may take a second of one core. Even an event storm
        // must leave three times that much rest, within the expiry budget.
        let rest = (elapsed * 3).min(Duration::from_secs(4));
        let now = Instant::now();
        self.periodic = now + rest.max(POLL);
        if tracking {
            self.earliest = now + rest.max(MIN_REST);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn storm_cannot_starve_reads_or_run_them_continuously() {
        let mut schedule = Schedule::new();
        let start = Instant::now();
        schedule.completed(Duration::ZERO, true);
        for _ in 0..20 {
            schedule.after_event(Ok(())).await;
            schedule.before_read().await;
            schedule.completed(Duration::ZERO, true);
        }
        assert_eq!(start.elapsed(), Duration::from_secs(2));
        // For a slow dump the proportional rest wins over the rate limit.
        schedule.completed(Duration::from_millis(300), true);
        schedule.after_event(Ok(())).await;
        schedule.before_read().await;
        assert_eq!(start.elapsed(), Duration::from_millis(2_900));
    }

    #[tokio::test(start_paused = true)]
    async fn overrun_requests_a_complete_read_and_silence_still_polls() {
        let mut schedule = Schedule::new();
        schedule.completed(Duration::ZERO, true);
        tokio::time::advance(Duration::from_millis(200)).await;
        let start = Instant::now();
        schedule
            .after_event(Err(io::Error::from_raw_os_error(libc::ENOBUFS)))
            .await;
        schedule.before_read().await;
        assert_eq!(start.elapsed(), Duration::from_millis(25));
        schedule.completed(Duration::ZERO, true);
        schedule.wait().await;
        assert_eq!(start.elapsed(), Duration::from_millis(525));
        schedule.completed(Duration::ZERO, true);
        schedule
            .after_event(Err(io::Error::from_raw_os_error(libc::EBADF)))
            .await;
        assert_eq!(start.elapsed(), Duration::from_millis(1_025));
    }
}
