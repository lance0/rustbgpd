//! Detect a sudden loss in one cache, not a difference between validators.

/// Strictly more than the allowed loss, relative to the larger reference set.
pub(crate) fn large_drop(previous: u128, current: u128) -> bool {
    // About 18 times the largest daily move of the union (0.112%), but
    // below even the smallest trust anchor's share (3.038%) in the sample.
    const DROP_PERCENT: u128 = 2;
    current * 100 < previous * (100 - DROP_PERCENT)
}

#[test]
fn losing_afrinic_exceeds_normal_daily_changes() {
    // RIPE NCC daily exports, 15–22 Dec 2026. The largest daily change
    // in distinct VRPs plus ASPA customers was from Dec 21 to Dec 22.
    let (before, after, afrinic) = (1_054_325, 1_055_505, 32_068);
    assert!(!large_drop(before, after));
    assert!(!large_drop(after, before));
    assert!(large_drop(after, after - afrinic));
}
