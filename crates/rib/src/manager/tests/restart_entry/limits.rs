//! A receiver with an outbound prefix limit, while a restarted table is
//! re-selected in pages.

use super::super::outbound_prefix_limits::{apply, limit_config, prepare};
use super::*;

const ROWS: u32 = 4096;
/// The only prefix of the restarting source the client may get: from
/// `OTHER`, once the source no longer wins it. Its page is the third.
const BACKUP: u32 = 3000;
/// A new prefix of `THIRD`, queued behind the end of the session.
const NEW: u32 = 60_000;

fn hidden(route: Route) -> Route {
    tagged(route, rustbgpd_wire::COMMUNITY_NO_ADVERTISE)
}

/// Read `rx` into the prefixes the client holds, and return the most at once.
fn read(rx: &mut mpsc::Receiver<OutboundRouteUpdate>, held: &mut BTreeSet<Prefix>) -> usize {
    let mut most = held.len();
    while let Ok(update) = rx.try_recv().map(delivered) {
        for (prefix, _) in update.unicast_withdrawals() {
            assert!(held.remove(prefix), "withdrawn but not held: {prefix}");
        }
        held.extend(update.announce.iter().map(|route| route.prefix));
        most = most.max(held.len());
    }
    most
}

/// With one free slot, an UPDATE that runs between two pages can take it
/// before the page with the backup, as it does when the session ends without
/// a restart. The client never exceeds its limit, ends with every slot in
/// use, and gets the backup when a slot frees.
#[tokio::test(start_paused = true)]
async fn an_update_between_pages_can_take_the_last_slot() {
    let down = || RibUpdate::PeerDown {
        peer: peer_v4(SOURCE),
        session_id: 1,
    };
    // Only LLGR changes the winner and opens the backup's slot.
    let entry = || llgr_end(SOURCE);
    for (case, full, end, first) in [
        ("one turn", true, entry(), BACKUP),
        ("pages", false, entry(), NEW),
        ("session down", false, down(), NEW),
    ] {
        let mut manager = new_manager();
        manager.full_restart_entry = full;
        let mut capped = join(&mut manager, 0, Receives::Winner);
        let mut free = join(&mut manager, 1, Receives::Winner);
        let limits = limit_config(&[(peer_v4(client(0)), Some(1), None)], &[]);
        prepare(&mut manager, 1, limits).unwrap();
        apply(&mut manager, 1, true).unwrap();
        let won = rows(SOURCE, ROWS, 200).into_iter().map(hidden).collect();
        announce(&mut manager, SOURCE, won);
        let mut backups: Vec<_> = rows(OTHER, ROWS, 100).into_iter().map(hidden).collect();
        backups[BACKUP as usize] = make_route_with_lp(prefix(BACKUP), OTHER, 100);
        announce(&mut manager, OTHER, backups);
        register_test_peer(&mut manager, peer_v4(THIRD), 1);
        let (tx, rx) = mpsc::channel(64);
        manager.rx = rx;
        let actor = tokio::spawn(manager.run());
        tx.send(end).await.unwrap();
        let new = Prefix::V4(prefix(NEW));
        let route = make_route(prefix(NEW), THIRD);
        tx.send(received(THIRD, 1, vec![route])).await.unwrap();
        let (mut held, mut all) = (BTreeSet::new(), BTreeSet::new());
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert_eq!(read(&mut capped, &mut held), 1, "{case}");
        assert_eq!(held, BTreeSet::from([Prefix::V4(prefix(first))]), "{case}");
        read(&mut free, &mut all);
        let both = BTreeSet::from([Prefix::V4(prefix(BACKUP)), new]);
        assert_eq!(all, both, "{case}");
        let mut update = received(THIRD, 1, Vec::new());
        let RibUpdate::RoutesReceived { withdrawn, .. } = &mut update else {
            unreachable!()
        };
        withdrawn.push((new, 0));
        tx.send(update).await.unwrap();
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert_eq!(read(&mut capped, &mut held), 1, "{case}");
        let backup = BTreeSet::from([Prefix::V4(prefix(BACKUP))]);
        assert_eq!(held, backup, "{case}: recovered without an UPDATE for it");
        drop(tx);
        actor.await.unwrap();
    }
}
