//! What stays owed when a gate, spent credit or a refused commit stops an
//! owed row, and when a refusal becomes a whole resync instead.

use super::*;
use crate::manager::outbound_owing::{CursorFloors, DrainScope, OwedKey, WholePass};
use crate::outbound_credit::OutboundCharge;

/// A manager with a source and one drained receiver of `families`, whose
/// credit is `credit` rows.
fn receiver(
    credit: usize,
    families: &[(Afi, Safi)],
) -> (
    RibManager,
    PeerId,
    mpsc::Receiver<OutboundRouteUpdate>,
    mpsc::Receiver<OutboundRouteUpdate>,
) {
    let mut manager = manager(credit).with_owing_theta_floor(1 << 30);
    let source = up(&mut manager, peer_v4(SOURCE), families.to_vec());
    let peer = peer_v4(Ipv4Addr::new(10, 0, 200, 1));
    let mut output = up(&mut manager, peer, families.to_vec());
    send_all(&mut output);
    (manager, peer, output, source)
}

/// A key is not settled while a helper restart or an unsent withdrawal still
/// owes it, or any other row of that family's recovery.
#[test]
fn an_owed_key_is_kept_while_another_record_covers_it() {
    let (mut manager, peer, _output, _source) = receiver(8, &[V4]);
    let kept = |manager: &RibManager, key| manager.owed_key_kept(peer, &key, &mut None, &mut None);
    let carried = route_prefix(7);
    manager.helper_stale_exempt.insert(
        peer,
        crate::manager::HelperStaleExempt {
            ended: mpsc::channel(1).0.downgrade(),
            keys: std::collections::BTreeSet::from([crate::manager::ExemptKey::Unicast(
                carried, 0,
            )]),
            after: None,
            settled: false,
            release_changed: [false; 2],
            orf_blocked: vec![],
            gate_blocked: vec![],
        },
    );
    assert!(kept(&manager, OwedKey::Unicast(carried)));
    assert!(!kept(&manager, OwedKey::Unicast(route_prefix(8))));

    let vpn = |index| super::typed_vpn_route(Afi::Ipv4, index).nlri.key();
    assert!(!kept(&manager, OwedKey::Vpn(vpn(2))));
    manager.pending_extra_withdraws.insert(
        peer,
        crate::manager::update_groups::ExtraWithdraws {
            unicast: HashSet::new(),
            vpn: HashSet::from([vpn(1)]),
        },
    );
    assert!(kept(&manager, OwedKey::Vpn(vpn(1))));
    assert!(kept(&manager, OwedKey::Vpn(vpn(2))));
}

/// Owed rows of a family whose prefix filter has not arrived are not picked
/// for sending, neither as owed rows nor as a first table.
#[test]
fn a_missing_prefix_filter_holds_owed_rows() {
    let (mut manager, peer, _output, _source) = receiver(64, &[V4]);
    manager.owe_whole_family(peer, OwedFamily::IPV4_UNICAST);
    manager.loc_rib.start_first_table_scan(peer, false);
    manager.peer_orf_pending.insert(peer, HashSet::from([V4]));
    assert!(!manager.owes_sendable_rows(peer));
    assert_eq!(manager.next_first_table(), None);
    manager.peer_orf_pending.remove(&peer);
    assert!(manager.owes_sendable_rows(peer));
    assert_eq!(manager.next_first_table(), Some(peer));
}

/// Owed rows that the session refuses for good become a resync.
#[test]
fn a_refused_owed_table_becomes_a_resync() {
    let (mut manager, peer, _output, _source) = receiver(64, &[V4]);
    manager.owe_whole_family(peer, OwedFamily::IPV4_UNICAST);
    received(&mut manager, vec![route(1, 0)], vec![], vec![], vec![]);
    assert!(manager.owes(peer, V4));
    manager.peer_export_encoders.remove(&peer);
    assert!(!manager.owing_peer_step(peer));
    assert!(manager.dirty_peers.contains(&peer));
    assert!(manager.owing(peer).is_none());
}

/// A peer whose owed table fell behind the change log's cut resyncs; one at
/// the cut keeps its place.
#[test]
fn a_cut_of_the_change_log_resyncs_only_the_peers_behind_it() {
    let job = crate::manager::initial_member_replay::PacedJob::InitialReplay;
    for (cut, behind) in [(0, false), (1, true)] {
        let (mut manager, peer, _output, _source) = receiver(64, &[V4]);
        manager.owe_whole_family(peer, OwedFamily::IPV4_UNICAST);
        let mut floors = CursorFloors::default();
        let capped = manager.cap_release_owed_peer(job, peer, [Some(cut), None], &mut floors);
        assert_eq!(capped, behind);
        assert_eq!(manager.dirty_peers.contains(&peer), behind);
        assert_eq!(manager.owes_whole(peer, OwedFamily::IPV4_UNICAST), !behind);
    }
}

/// A withdrawal taken for the last flush before a close is owed again when
/// the commit is refused.
#[test]
fn a_refused_close_flush_owes_its_withdrawal_again() {
    let (mut manager, peer, mut output, _source) = receiver(8, &[V4]);
    let row = route(1, 0);
    let key = (row.prefix, 0);
    received(&mut manager, vec![row], vec![], vec![], vec![]);
    send_all(&mut output);
    let charge = OutboundCharge::new(&manager.outbound_credit_handle(peer), 8);
    received(&mut manager, vec![], vec![key], vec![], vec![]);
    assert_eq!(owed(&manager, peer, V4), 1);
    drop(charge);
    manager.peer_export_encoders.remove(&peer);
    manager.owing_close_flush();
    assert_eq!(owed(&manager, peer, V4), 1);
}

/// A step toward a receiver without an Add-Path limit takes a page of keys,
/// sends its budget of rows and keeps the other keys owed.
#[test]
fn a_drain_step_keeps_the_rows_that_it_did_not_send() {
    let mut manager = manager(8).with_owing_theta_floor(1 << 30);
    let _source = up(&mut manager, peer_v4(SOURCE), vec![V4]);
    let peer = peer_v4(Ipv4Addr::new(10, 0, 200, 1));
    let (outbound_tx, mut output) = mpsc::channel(4096);
    let mut registration = peer_up_message(peer, vec![V4], outbound_tx);
    if let RibUpdate::PeerUp {
        add_path_send_families,
        ..
    } = &mut registration
    {
        *add_path_send_families = add_path_limits(vec![V4], u32::MAX);
    }
    manager.handle_update(registration);
    send_all(&mut output);
    let charge = OutboundCharge::new(&manager.outbound_credit_handle(peer), 8);
    let routes = (0..12).map(|index| route(index, 0)).collect();
    received(&mut manager, routes, vec![], vec![], vec![]);
    assert_eq!(owed(&manager, peer, V4), 12);
    drop(charge);
    manager.loc_rib.start_first_table_scan(peer, false);
    assert!(manager.owing_drain_step(peer, OwedFamily::IPV4_UNICAST, DrainScope::All, 4));
    let queued = held(&mut output);
    assert_eq!((rows(&queued), owed(&manager, peer, V4)), (4, 8));
}

/// A whole-table pass without credit owes the family instead of skipping it.
#[test]
fn a_whole_pass_without_credit_owes_the_family() {
    let (mut manager, peer, _output, _source) = receiver(8, &[V4]);
    let _charge = OutboundCharge::new(&manager.outbound_credit_handle(peer), 8);
    let pass = manager.owing_whole_pass(peer, &[OwedFamily::IPV4_UNICAST]);
    assert_eq!(pass, WholePass::Skip);
    assert!(manager.owes_whole(peer, OwedFamily::IPV4_UNICAST));
}

/// An owed table whose place in the change log is gone cannot be taken over
/// and stays owed. A commit refusal that cannot pass turns it into a resync.
#[test]
fn a_refused_takeover_of_an_owed_table_keeps_or_resyncs_it() {
    for evicted in [true, false] {
        let (mut manager, peer, _output, _source) = receiver(8, &[EVPN]);
        let charge = OutboundCharge::new(&manager.outbound_credit_handle(peer), 8);
        received(&mut manager, vec![], vec![], vec![evpn_route(1, 0)], vec![]);
        manager.owe_whole_family(peer, OwedFamily::EVPN);
        drop(charge);
        if evicted {
            manager.owed_row_evicted.insert(peer);
        } else {
            manager.peer_export_encoders.remove(&peer);
        }
        let mut operation = manager.begin_outbound_operation(peer, 1).unwrap();
        let taken = manager.absorb_owed_family(peer, EVPN, &mut operation);
        assert!(taken.is_err(), "evicted {evicted}");
        assert_eq!(manager.owes_whole(peer, OwedFamily::EVPN), evicted);
        assert_eq!(manager.dirty_peers.contains(&peer), !evicted);
    }
}
