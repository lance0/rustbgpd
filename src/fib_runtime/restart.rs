//! A receipt authorizes a kernel comparison, not a route advertisement.
//! Only a missing best path may defer withdrawal. Never repair from a hold.

use std::time::Duration;

use rustbgpd_rib::FibRestartStatus;
use rustbgpd_telemetry::BgpMetrics;
use rustbgpd_wire::Prefix;
use tokio::sync::watch;
use tokio::time::Instant;
use tracing::{info, warn};

use super::{FibRuntimeConfig, persist_owned_state};
use crate::fib::{FibIntent, FibOwnedState, FibRecovery, FibRoute, FibRouteKey};
use crate::fib_common::table_allows_prefix;
use crate::gr_restart_marker::{GrRestartClockSample, sample_gr_restart_clock};

pub(crate) struct RestartWindow {
    status: watch::Receiver<FibRestartStatus>,
    deadline: Instant,
    dynamic: [bool; 2],
}

// Store time in the host clock domain even when a container sets an offset.
fn host_ms(clock: &GrRestartClockSample) -> Option<u64> {
    u64::try_from(
        i128::from(clock.boottime_ms)
            - i128::from(clock.boottime_offset_secs) * 1000
            - i128::from(clock.boottime_offset_nanos / 1_000_000),
    )
    .ok()
}

impl RestartWindow {
    pub(crate) fn new(status: watch::Receiver<FibRestartStatus>, deadline: Instant) -> Self {
        Self {
            status,
            deadline,
            dynamic: [false; 2],
        }
    }

    /// Static End-of-RIBs cannot account for dynamic clients. Keep their
    /// families pending until the bounded deadline.
    pub(crate) fn with_dynamic(mut self, dynamic: [bool; 2]) -> Self {
        self.dynamic = dynamic;
        self
    }

    fn resume(
        &mut self,
        now: Instant,
        boot_ms: u64,
        prior: Option<FibRecovery>,
        mut waiting: [bool; 2],
    ) -> FibRecovery {
        let remaining = self.deadline.saturating_duration_since(now);
        let mut until_boot_ms =
            boot_ms.saturating_add(u64::try_from(remaining.as_millis()).unwrap_or(u64::MAX));
        if let Some(prior) = prior {
            until_boot_ms = until_boot_ms.min(prior.until_boot_ms);
            for (current, old) in waiting.iter_mut().zip(prior.waiting) {
                *current &= old;
            }
        }
        self.deadline = now + Duration::from_millis(until_boot_ms.saturating_sub(boot_ms));
        FibRecovery {
            until_boot_ms,
            waiting,
        }
    }

    fn arm(&mut self, owned: &mut FibOwnedState, config: &FibRuntimeConfig, metrics: &BgpMetrics) {
        if owned.routes.is_empty() {
            return;
        }
        let now = Instant::now();
        let Some(boot_ms) = sample_gr_restart_clock().ok().as_ref().and_then(host_ms) else {
            warn!("no reliable boot clock; not holding general FIB withdrawals");
            owned.recovery = None;
            return;
        };
        let mut waiting = [false; 2];
        for route in owned
            .routes
            .values_mut()
            .chain(owned.in_flight.values_mut())
        {
            if configured(&route.key, config) {
                route.recovered = true;
                waiting[family(route.key.prefix)] = true;
            }
        }
        let mut recovery = self.resume(now, boot_ms, owned.recovery, waiting);
        let status = *self.status.borrow_and_update();
        let expired = self.deadline <= now;
        let dynamic = self.dynamic;
        for (i, held) in recovery.waiting.iter_mut().enumerate() {
            *held &= status.selecting[i] || (!expired && (status.waiting[i] || dynamic[i]));
        }
        if recovery.waiting == [false; 2] && owned.recovery.is_none() {
            return;
        }
        let changed = owned.recovery.replace(recovery) != Some(recovery);
        if changed && persist_owned_state(config, owned, metrics).is_err() {
            warn!("could not record restart limit; not holding general FIB withdrawals");
            owned.recovery = None;
            return;
        }
        info!(
            ipv4 = recovery.waiting[0],
            ipv6 = recovery.waiting[1],
            until_boot_ms = recovery.until_boot_ms,
            "general FIB restart withdrawal hold"
        );
    }
}

/// Whether a current table and family covers the key.
pub(super) fn configured(key: &FibRouteKey, config: &FibRuntimeConfig) -> bool {
    config.tables.iter().any(|table| {
        table.table_id == key.table_id
            && table.metric == key.metric
            && table_allows_prefix(table, key.prefix)
    })
}

fn family(prefix: Prefix) -> usize {
    usize::from(matches!(prefix, Prefix::V6(_)))
}

pub(super) fn held(row: &FibRoute, owned: &FibOwnedState) -> bool {
    row.recovered
        && owned
            .recovery
            .is_some_and(|r| r.waiting[family(row.key.prefix)])
}

pub(super) fn retain_missing(owned: &FibOwnedState, config: &FibRuntimeConfig, intent: &FibIntent) {
    if owned.recovery.is_none_or(|r| r.waiting == [false; 2]) {
        return;
    }
    // Changed/new targets live in routes; unchanged page and exact answers
    // use marks and retained keys. A frozen table admits no unowned keys.
    let current = owned.routes.iter().filter_map(|(key, row)| {
        (row.wanted() || intent.retained_keys.contains(key)).then_some(key)
    });
    let mut slots =
        crate::fib::FibSlots::after(&config.tables, intent.routes.keys().chain(current));
    for row in owned.routes.values() {
        if held(row, owned)
            && !row.wanted()
            && !intent.routes.contains_key(&row.key)
            && !intent.retained_keys.contains(&row.key)
            && configured(&row.key, config)
            && slots.reserve(row.key)
        {
            row.mark_held();
            if let Some(alternate) = owned.in_flight.get(&row.key) {
                alternate.mark_held();
            }
        }
    }
}

pub(super) fn begin(
    window: &mut Option<RestartWindow>,
    owned: &mut FibOwnedState,
    config: &FibRuntimeConfig,
    metrics: &BgpMetrics,
) {
    if let Some(window) = window {
        window.arm(owned, config, metrics);
    }
}

/// Deadline expiry can stop waiting for peers but cannot certify an
/// in-progress selection release. A closed sender is not an EOR either.
pub(super) async fn released(
    window: &mut Option<RestartWindow>,
    current: Option<FibRecovery>,
) -> FibRecovery {
    let (Some(window), Some(mut recovery)) = (window, current) else {
        return std::future::pending().await;
    };
    if recovery.waiting == [false; 2] {
        return std::future::pending().await;
    }
    let dynamic = window.dynamic;
    loop {
        let status = *window.status.borrow_and_update();
        let expired = Instant::now() >= window.deadline;
        let mut changed = false;
        for (i, waiting) in recovery.waiting.iter_mut().enumerate() {
            if *waiting && !status.selecting[i] && (expired || (!dynamic[i] && !status.waiting[i]))
            {
                *waiting = false;
                changed = true;
            }
        }
        if changed {
            return recovery;
        }
        tokio::select! {
            result = window.status.changed() => if result.is_err() {
                if expired {return std::future::pending().await;}
                tokio::time::sleep_until(window.deadline).await;
            },
            ()=tokio::time::sleep_until(window.deadline), if !expired => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn second_crash_keeps_original_absolute_limit_and_released_families() {
        let now = Instant::now();
        let status = FibRestartStatus {
            waiting: [true, true],
            selecting: [false, false],
        };
        let (_sender, rx) = watch::channel(status);
        let mut first = RestartWindow::new(rx.clone(), now + Duration::from_secs(120));
        let mut receipt = first.resume(now, 100_000, None, [true, true]);
        receipt.waiting[1] = false;
        tokio::time::advance(Duration::from_secs(100)).await;
        let later = Instant::now();
        let mut next = RestartWindow::new(rx, later + Duration::from_secs(120));
        let resumed = next.resume(later, 200_000, Some(receipt), [true, true]);
        assert_eq!(resumed, receipt);
        let released = released(&mut Some(next), Some(resumed)).await;
        assert_eq!(released.waiting, [false; 2]);
        assert_eq!(later.elapsed(), Duration::from_secs(20));
    }
}
