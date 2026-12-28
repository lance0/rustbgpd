//! Outbound prefix limits whose usage is unknown or whose stage is repeated.

use super::*;

/// A limit is refused while the peer's usage is unknown: the count must not
/// read as low.
#[test]
fn a_limit_is_refused_while_the_usage_is_unknown() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer = peer_v4(Ipv4Addr::new(10, 113, 0, 1));
    let _out = register_peer(&mut manager, peer);
    let session = manager.outbound_session_ids[&peer];
    let record = manager.newest_live_session_mut(peer, session).unwrap();
    record.selection_initial_pending = true;
    record.selection_initial_admitted = [0, 0, 0, 0, usize::MAX, usize::MAX, 0, 0];
    record.selection_initial_admitted_valid = true;
    let violations =
        prepare(&mut manager, 1, limit_config(&[(peer, Some(1), None)], &[])).unwrap_err();
    assert_eq!(violations.len(), 1);
    assert_eq!(
        (violations[0].usage, violations[0].requested),
        (u64::MAX, 1)
    );
}

/// Staging a generation twice keeps the limits that an abort restores.
#[test]
fn an_abort_after_a_repeated_stage_restores_the_old_limits() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    manager.test_force_ungrouped = true;
    let peer = peer_v4(Ipv4Addr::new(10, 113, 0, 5));
    let _out = register_peer(&mut manager, peer);
    prepare(&mut manager, 1, limit_config(&[(peer, Some(2), None)], &[])).unwrap();
    stage(&mut manager, 1).unwrap();
    stage(&mut manager, 1).unwrap();
    assert_eq!(ipv4_row(&manager, peer).limit, Some(2));
    apply(&mut manager, 1, false).unwrap();
    assert_eq!(ipv4_row(&manager, peer).limit, None);
}
