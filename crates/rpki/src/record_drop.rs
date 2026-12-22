//! Shared by the cache manager and `rbgp doctor`.

/// Strictly more than the allowed loss, relative to the larger reference set.
pub(crate) fn large_drop(previous: u128, current: u128) -> bool {
    // RIPE NCC daily exports, 15–22 Dec 2026: the largest absolute change
    // under any trust anchor was 0.987%. Allow ten times that, rounded up,
    // to leave room for ordinary churn while catching a lost large region.
    const DROP_PERCENT: u128 = 10;
    current * 100 < previous * (100 - DROP_PERCENT)
}
