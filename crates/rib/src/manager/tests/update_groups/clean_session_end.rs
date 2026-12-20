use super::*;
use crate::update::ExportPolicyCohortOutcome::{Committed, RequiresAuthoritativePerPeerApply};

const NEW: u32 = 0xfde8_1400;

#[tokio::test(start_paused = true)]
async fn a_writer_closing_before_validate_refuses_the_pair_then_retires_the_member() {
    let (mut m, peers, mut feeds) = direct_clean_transition_manager(4, 2, None);
    let (tx, rx) = mpsc::channel(8);
    m.rx = rx;
    let result = start_clean_transition(&mut m, &peers, &community_chain(NEW));
    for _ in 0..64 {
        if m.pending_clean_policy_transition
            .as_ref()
            .unwrap()
            .phase_name()
            == "validate"
        {
            break;
        }
        assert_eq!(step_parked_transition(&mut m).1, "continue");
    }
    assert_eq!(
        m.pending_clean_policy_transition
            .as_ref()
            .unwrap()
            .phase_name(),
        "validate"
    );
    let peer = peers[0];
    feeds[0].close();
    tx.try_send(RibUpdate::PeerDown {
        peer,
        session_id: 0,
    })
    .unwrap();
    let actor = tokio::spawn(m.run_actor());
    assert_eq!(
        result.await.unwrap(),
        Ok(RequiresAuthoritativePerPeerApply {
            prepared_batch: None
        })
    );
    drop(tx);
    let m = actor.await.unwrap();
    assert!(feeds.iter().all(mpsc::Receiver::is_empty));
    assert!(m.grouped_member_of(peer).is_none());
    assert!(!m.outbound_peers.contains_key(&peer));
    assert!(!m.dirty_peers.contains(&peer));
    assert!(m.pending_clean_policy_transition.is_none());
    for p in &peers[1..] {
        assert_eq!(m.neighbor_rib_snapshot(*p).advertised_count, 2);
    }
}

#[tokio::test(start_paused = true)]
async fn clean_command_after_a_reconnect_uses_the_current_writer() {
    let old = community_chain(0xfde8_0101);
    let (mut m, peers, mut feeds) = direct_clean_transition_manager_with_policy(&old, 4, 2, None);
    let peer = peers[0];
    let (tx, rx) = mpsc::channel(8);
    m.rx = rx;
    m.handle_update(RibUpdate::PeerDown {
        peer,
        session_id: 0,
    });
    m.handle_update(RibUpdate::SetPeerExportEncoder {
        peer,
        session_id: 1,
        encoder: Arc::new(CohortExactEncoder {
            owner: 44,
            profile: 42,
            max_len: 65535,
            generation: AtomicUsize::new(0),
            advance_generation: false,
            probes: Arc::new(AtomicUsize::new(0)),
            reuses: Arc::new(AtomicUsize::new(0)),
        }),
    });
    let (out, mut new) = mpsc::channel(8);
    let mut up = super::super::lifecycle::test_peer_up(peer, 1, out);
    if let RibUpdate::PeerUp {
        is_ebgp,
        route_reflector_client,
        export_policy,
        ..
    } = &mut up
    {
        *is_ebgp = false;
        *route_reflector_client = true;
        *export_policy = Some(old);
    }
    m.handle_update(up);
    assert_eq!(new.try_recv().map(delivered).unwrap().announce.len(), 2);
    assert_eq!(
        new.try_recv().map(delivered).unwrap().end_of_rib,
        ipv4_sendable()
    );
    let retired = std::mem::replace(&mut feeds[0], new);
    let result = start_clean_transition(&mut m, &peers, &community_chain(NEW));
    let actor = tokio::spawn(m.run_actor());
    assert_eq!(result.await.unwrap(), Ok(Committed));
    drop(tx);
    let m = actor.await.unwrap();
    assert_eq!(m.current_session_id(peer), Some(1));
    assert!(retired.is_empty());
    for feed in &mut feeds {
        let change = feed.try_recv().map(delivered).unwrap();
        assert_eq!(change.announce.len(), 2);
        assert!(
            change
                .announce
                .iter()
                .all(|row| row.communities().contains(&NEW))
        );
        assert!(change.end_of_rib.is_empty() && feed.is_empty());
    }
}
