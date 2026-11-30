//! Count actual route destructors across normal actor polls with a full ingress FIFO.

use super::*;
use crate::loc_rib::REGISTRATION_PAGE_SIZE;

pub(super) fn member(index: u16) -> PeerId {
    peer_v4(Ipv4Addr::from(0xc000_0201 + u32::from(index)))
}

pub(super) fn fill_private(
    manager: &mut RibManager,
    peer: PeerId,
    rows: u32,
) -> std::sync::Weak<AttrSet> {
    let mut template = make_route(prefix(0), OTHER);
    let attrs = Arc::downgrade(&template.attributes);
    let table = manager
        .adj_ribs_out
        .entry(peer)
        .or_insert_with(|| AdjRibOut::new(peer));
    for index in 0..rows {
        template.prefix = Prefix::V4(prefix(index));
        table.insert(template.clone());
    }
    drop(template);
    assert_eq!(attrs.strong_count(), rows as usize);
    attrs
}

pub(super) fn down_member(index: u16, session_id: u64) -> RibUpdate {
    RibUpdate::PeerDown {
        peer: member(index),
        session_id,
    }
}

thread_local! {
    static CLEANED: Cell<bool> = const { Cell::new(false) };
    static SAW_APPLIED: Cell<bool> = const { Cell::new(false) };
}

#[tokio::test(start_paused = true)]
async fn private_departure_bounds_route_drops_in_each_actor_poll_under_ingest() {
    for receivers in [8, 32] {
        for rows in [4_096, 8_192] {
            Box::pin(check_busy_departure(receivers, rows)).await;
        }
    }
}

async fn check_busy_departure(receivers: u16, rows: u32) {
    let (tx, rx) = mpsc::channel(64);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    manager.parked.strict_fifo = true;
    register_test_peer(&mut manager, peer_v4(OTHER), 0);
    let _outputs: Vec<_> = (0..receivers)
        .map(|index| join(&mut manager, index, Shape::Private))
        .collect();
    let old = fill_private(&mut manager, member(0), rows);
    tx.try_send(down_member(0, 1)).unwrap();
    tx.try_send(announce(OTHER, probe_prefix())).unwrap();
    let mut producer = Some(tx);
    CLEANED.set(false);
    SAW_APPLIED.set(false);
    manager.actor_turn_check = Some(|manager| {
        if manager.current_session_id(member(0)).is_none() && manager.source_departure.is_none() {
            CLEANED.set(true);
        }
        if manager.source_departure.is_some()
            && manager.loc_rib.get(&Prefix::V4(probe_prefix())).is_some()
        {
            SAW_APPLIED.set(true);
        }
    });
    let mut actor = Box::pin(manager.run_actor());
    let (mut polls, mut peak_drops) = (0_usize, 0);
    let mut sent = 0_u32;
    let mut applied_before_last_drop = false;
    let end = poll_fn(|cx| {
        let before = old.strong_count();
        let result = actor.as_mut().poll(cx);
        let after = old.strong_count();
        applied_before_last_drop |= SAW_APPLIED.get() && after > 0;
        let dropped = before - after;
        peak_drops = peak_drops.max(dropped);
        assert!(
            dropped <= REGISTRATION_PAGE_SIZE,
            "K={receivers} rows={rows}: {dropped} detached route bodies freed in one actor poll"
        );
        polls += 1;
        if CLEANED.get() {
            producer.take();
        } else if let Some(tx) = &producer {
            // Submit new, disjoint UPDATEs faster than one can be dispatched per page.
            for _ in 0..2 {
                match tx.try_send(announce(OTHER, prefix(rows + sent))) {
                    Ok(()) => sent += 1,
                    Err(mpsc::error::TrySendError::Full(_)) => break,
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        panic!("actor closed during retirement")
                    }
                }
            }
            assert!(
                polls <= 16 * (rows as usize).div_ceil(REGISTRATION_PAGE_SIZE) + 16,
                "continuous ingress starved detached storage"
            );
        }
        result
    })
    .await;
    assert!(
        applied_before_last_drop,
        "probe was not selected while detached route bodies were still alive"
    );
    assert!(sent >= 2);
    assert!(end.source_departure.is_none());
    assert_eq!(old.strong_count(), 0);
    assert_eq!(peak_drops, REGISTRATION_PAGE_SIZE);
    eprintln!(
        "private departure K={receivers} rows={rows} peak_route_drops={peak_drops} polls={polls} churn_updates={sent}"
    );
}
