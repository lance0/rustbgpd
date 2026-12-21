//! A refresh absorbs explicit keys and the cursor suffix in one operation.
//! Observe insert attempts, including a key present in both sources.
use std::sync::{
    Mutex,
    atomic::{AtomicUsize, Ordering},
};

use super::*;

fn watch_copy(
    manager: &mut RibManager,
    tx: mpsc::Sender<crate::RibReadinessQuery>,
) -> Arc<[AtomicUsize; 2]> {
    manager.flush_poll_budget = Duration::ZERO;
    let counts = Arc::new([AtomicUsize::new(0), AtomicUsize::new(0)]);
    manager.replacement_readiness_test_hook = Some(Arc::new({
        let counts = Arc::clone(&counts);
        let pending = Mutex::new(None);
        move |stage| {
            if stage != "before_barrier_insert" {
                return;
            }
            let row = counts[0].fetch_add(1, Ordering::Relaxed) + 1;
            if row.is_multiple_of(CHUNK_ROWS) {
                let (reply, response) = oneshot::channel();
                tx.try_send(crate::RibReadinessQuery::LocRibCount {
                    reply,
                    enqueued: Instant::now(),
                })
                .unwrap();
                *pending.lock().unwrap() = Some(response);
            } else if row > 1 && (row - 1).is_multiple_of(CHUNK_ROWS) {
                let mut response = pending.lock().unwrap().take().unwrap();
                if matches!(response.try_recv(), Ok(Ok(_))) {
                    counts[1].fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }));
    counts
}

#[derive(Clone, Copy, Debug)]
enum Debt {
    Explicit,
    Cursor,
    Overlap,
    Refused,
}

fn check_delivery(
    sent: &[OutboundRouteUpdate],
    (afi, safi): (Afi, Safi),
    unique: usize,
    total: usize,
) {
    use rustbgpd_wire::RouteRefreshSubtype::{BoRR, EoRR};
    let [absorbed, answer] = sent else {
        panic!("expected debt then answer, got {} envelopes", sent.len())
    };
    assert_eq!(absorbed.refresh_markers.len(), 0);
    assert_eq!(
        answer.refresh_markers,
        [(afi, safi, BoRR), (afi, safi, EoRR)]
    );
    let mut wire = TypedWire::new();
    assert_eq!(apply_typed_wire(&mut wire, &sent[..1]), (unique, 0));
    assert_eq!(wire.len(), unique);
    assert_eq!(apply_typed_wire(&mut wire, &sent[1..]), (total, 0));
    assert_eq!(wire.len(), total);
}

fn refresh(family: (Afi, Safi), debt: Debt, clients: u8) {
    let (mut manager, tx) = readiness_manager(1 << 20);
    let _source = up(&mut manager, peer_v4(SOURCE), vec![family]);
    let peer = peer_v4(Ipv4Addr::new(10, 0, 1, 1));
    let mut rx = up(&mut manager, peer, vec![family]);
    send_all(&mut rx);
    let mut others = Vec::new();
    for i in 2..=clients {
        let other = peer_v4(Ipv4Addr::new(10, 0, 1, i));
        let mut output = up_session(&mut manager, other, 0, vec![family], 4);
        send_all(&mut output);
        let sender = &manager.outbound_peers[&other];
        let held: Vec<_> = (0..4)
            .map(|_| sender.clone().try_reserve_owned().unwrap())
            .collect();
        others.push((output, held));
    }
    let changes = |manager: &mut RibManager, count: usize, med| {
        let rows: Vec<_> = (1..=u16::try_from(count).unwrap())
            .map(|key| (key, 0))
            .collect();
        typed_received(manager, family, &rows, &[], med);
    };
    let explicit = matches!(debt, Debt::Explicit);
    let remainder = 2 * CHUNK_ROWS + 1;
    let inventory = 9 * CHUNK_ROWS;
    if explicit {
        // A populated Loc-RIB and Adj-RIB-Out keep this set below its byte cap.
        changes(&mut manager, inventory, 0);
        send_all(&mut rx);
        assert!(!manager.owes(peer, family));
    }
    let sender = manager.outbound_peers[&peer].clone();
    let mut held = sender.try_reserve_many(sender.max_capacity()).unwrap();
    let kept = if explicit { remainder } else { 65 };
    changes(&mut manager, kept, 10);
    let cursor = match debt {
        Debt::Explicit => 0,
        // Just short of two pages of distinct keys: only counting the
        // repeated keys reaches the second checkpoint.
        Debt::Overlap => 2 * CHUNK_ROWS - 1,
        _ => remainder,
    };
    assert_eq!(
        manager.owes_whole(peer, OwedFamily::of(family).unwrap()),
        !explicit
    );
    if cursor != 0 {
        changes(&mut manager, cursor, 20);
    }
    assert!(manager.outbound_channel_full(peer));
    assert_eq!(owed(&manager, peer, family), kept);
    let refused = matches!(debt, Debt::Refused);
    drop(held.next());
    if !refused {
        drop(held.next());
    }
    let counts = watch_copy(&mut manager, tx);
    manager.handle_update(RibUpdate::RouteRefreshRequest {
        peer,
        session_id: 0,
        afi: family.0,
        safi: family.1,
        queued: Arc::new(std::sync::atomic::AtomicBool::new(true)),
    });
    drop(held);
    assert!(!manager.owes(peer, family));
    let mut sent = send_all(&mut rx);
    if refused {
        assert!(manager.pending_refresh[&peer].contains(&family));
        assert!(sent.iter().all(|update| update.refresh_markers.is_empty()));
        assert!(!manager.dirty_peers.contains(&peer));
        manager.resync_dirty_peers_bounded();
        sent.extend(send_all(&mut rx));
    }
    let unique = kept.max(cursor);
    check_delivery(
        &sent,
        family,
        unique,
        if explicit { inventory } else { unique },
    );
    assert_eq!(
        counts[0].load(Ordering::Relaxed),
        kept + cursor,
        "{family:?} {debt:?} insert attempts"
    );
    assert_eq!(
        counts[1].load(Ordering::Relaxed),
        (kept + cursor) / CHUNK_ROWS,
        "{family:?} {debt:?} K={clients}: readiness answered before next key"
    );
}

#[test]
fn unicast_cursor() {
    refresh(V4, Debt::Cursor, 1);
}

#[test]
fn unicast_explicit() {
    refresh(V4, Debt::Explicit, 1);
}

#[test]
fn vpn_cursor() {
    refresh((Afi::Ipv4, Safi::MplsVpn), Debt::Cursor, 1);
}

#[test]
fn vpn_explicit() {
    refresh((Afi::Ipv4, Safi::MplsVpn), Debt::Explicit, 1);
}

#[test]
fn evpn_cursor() {
    refresh(EVPN, Debt::Cursor, 1);
}

#[test]
fn evpn_explicit() {
    refresh(EVPN, Debt::Explicit, 1);
}

#[test]
fn labeled_cursor() {
    refresh((Afi::Ipv4, Safi::LabeledUnicast), Debt::Cursor, 1);
}

#[test]
fn labeled_explicit() {
    refresh((Afi::Ipv4, Safi::LabeledUnicast), Debt::Explicit, 1);
}

#[test]
fn overlap_crosses_stride() {
    refresh(V4, Debt::Overlap, 1);
}
#[test]
fn answer_refused_after_debt_commit() {
    refresh(V4, Debt::Refused, 1);
}
#[test]
fn unicast6_explicit() {
    refresh((Afi::Ipv6, Safi::Unicast), Debt::Explicit, 1);
}
#[test]
fn unicast6_cursor() {
    refresh((Afi::Ipv6, Safi::Unicast), Debt::Cursor, 1);
}
#[test]
fn vpn6_explicit() {
    refresh((Afi::Ipv6, Safi::MplsVpn), Debt::Explicit, 1);
}
#[test]
fn vpn6_cursor() {
    refresh((Afi::Ipv6, Safi::MplsVpn), Debt::Cursor, 1);
}
#[test]
fn labeled6_explicit() {
    refresh((Afi::Ipv6, Safi::LabeledUnicast), Debt::Explicit, 1);
}
#[test]
fn labeled6_cursor() {
    refresh((Afi::Ipv6, Safi::LabeledUnicast), Debt::Cursor, 1);
}
#[test]
fn one_request_among_eight_writers() {
    refresh(V4, Debt::Cursor, 8);
}
#[test]
fn one_request_among_thirty_two_writers() {
    refresh(V4, Debt::Cursor, 32);
}
