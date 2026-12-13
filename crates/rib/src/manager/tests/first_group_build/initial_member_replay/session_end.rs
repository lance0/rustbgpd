use super::*;
use crate::manager::tests::{lifecycle::test_session_routes_received, timer_cutoffs::restart};

#[tokio::test(start_paused = true)]
async fn gr_mid_replay_retains_only_input_and_restarts_the_initial_table() {
    let (mut m, tx, expected) = replay_fixture();
    let peer = receiver(1);
    let mut old = member(&mut m, peer, 1, false, false);
    let page = first_page(&mut m, &mut old);
    let key = prefixes(V4_ROWS)[0];
    m.handle_update(test_session_routes_received(
        peer,
        7,
        vec![route(key, MEMBER(1), 100)],
    ));
    drain_route_chunks(&mut m);
    assert!(m.is_initial_member_replay(peer));
    m.handle_update(restart(MEMBER(1), 7, 120, 360));
    assert_eq!(m.retained_stale_count(peer), 1);
    assert!(!m.is_initial_member_replay(peer));
    assert!(m.grouped_member_of(peer).is_none());
    assert!(!m.eor_pending(peer).contains(&FAMILY));
    let mut live = join(&mut m, peer, 8, &[FAMILY]);
    tx.try_send(RibUpdate::EndOfRib {
        peer,
        session_id: 8,
        afi: FAMILY.0,
        safi: FAMILY.1,
    })
    .unwrap();
    drop(page);
    let actor = tokio::spawn(m.run_actor());
    assert_initial(&mut live, &expected, &[FAMILY]).await;
    drop(tx);
    let m = actor.await.unwrap();
    assert!(old.is_empty() && live.is_empty());
    assert!(!m.is_initial_member_replay(peer));
    assert_eq!(m.current_session_id(peer), Some(8));
    assert!(m.loc_rib.get(&key).is_none());
    assert_eq!(m.retained_stale_count(peer), 0);
}

#[tokio::test(start_paused = true)]
async fn founder_without_capacity_cannot_block_a_joiner_at_publication() {
    for closed in [false, true] {
        let (mut m, tx, expected) = replay_fixture();
        let peer = receiver(1);
        let mut founder = member(&mut m, peer, 1, false, false);
        m.advance_first_group_build();
        assert!(m.first_group_build.is_some());
        let mut sibling = member(&mut m, receiver(2), 32, false, false);
        let sender = m.live_sessions[&peer].last().unwrap().outbound_tx.clone();
        // No synthetic envelope: the reservation occupies the channel through publication.
        let slot = sender.try_reserve_owned().unwrap();
        if closed {
            founder.close();
        }
        finish(&mut m);
        assert_eq!(m.grouped_member_of(peer), m.grouped_member_of(receiver(2)));
        assert!(m.grouped_member_of(receiver(2)).is_some());
        let actor = tokio::spawn(m.run_actor());
        assert_initial(&mut sibling, &expected, &[FAMILY]).await;
        assert!(founder.is_empty());
        drop(slot);
        if closed {
            tx.try_send(RibUpdate::PeerDown {
                peer,
                session_id: 7,
            })
            .unwrap();
        } else {
            assert_initial(&mut founder, &expected, &[FAMILY]).await;
        }
        drop(tx);
        let m = actor.await.unwrap();
        assert_eq!(m.current_session_id(peer), (!closed).then_some(7));
        assert!(!m.is_initial_member_replay(peer) && !m.dirty_peers.contains(&peer));
        assert!(founder.is_empty() && sibling.is_empty());
    }
}

#[tokio::test(start_paused = true)]
async fn losing_a_source_over_the_repair_cap_restarts_the_founder_without_stale_rows() {
    let (mut m, tx, expected) = fixture(2049);
    let keep = prefixes(3000)[0];
    m.handle_update(test_routes_received(
        peer_v4(OTHER),
        vec![route(keep, OTHER, 100)],
    ));
    drain_route_chunks(&mut m);
    let mut out = join(&mut m, receiver(1), 7, &DUAL);
    staged_keys(&mut m, &expected);
    tx.try_send(RibUpdate::PeerDown {
        peer: peer_v4(SOURCE),
        session_id: 0,
    })
    .unwrap();
    let actor = tokio::spawn(m.run_actor());
    assert_initial(
        &mut out,
        &Inventory::from([(keep, (peer_v4(OTHER), 100))]),
        &DUAL,
    )
    .await;
    drop(tx);
    let m = actor.await.unwrap();
    assert!(out.is_empty() && m.first_group_build.is_none() && m.source_departure.is_none());
    assert_eq!(m.loc_rib.len(), 1);
    crate::manager::tests::assert_paced_fallbacks_where(
        &m.metrics,
        |job| job == "first_group_build",
        &[("first_group_build", "scan_repair_limit", 1.0)],
    );
}
