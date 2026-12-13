//! Hold conflicting work across the last validation and the first batch.
use super::*;
use crate::manager::tests::{conditional_advertisement::absent_if, lifecycle::test_peer_up};

#[tokio::test(start_paused = true)]
async fn clean_transition_holds_rtc_cap_and_topology_input() {
    check_seam(true).await;
}

#[tokio::test(start_paused = true)]
async fn clean_transition_holds_conditional_settle_and_topology_input() {
    check_seam(false).await;
}

async fn check_seam(rtc: bool) {
    let (mut m, peers, _feeds) =
        direct_clean_transition_manager(2 * crate::manager::COMMIT_MEMBERS_PER_POLL, 1, None);
    let (tx, rx) = mpsc::channel(8);
    m.rx = rx;
    let outside = peer_v4(Ipv4Addr::new(10, 99, 0, 1));
    let (out, mut feed) = mpsc::channel(16);
    let mut up = test_peer_up(outside, 9, out);
    if rtc {
        if let RibUpdate::PeerUp {
            sendable_families, ..
        } = &mut up
        {
            *sendable_families = vpn_sendable();
            sendable_families.push((Afi::Ipv4, Safi::RtConstrain));
        }
    } else {
        let d = absent_if(Duration::from_secs(5));
        m = m.with_conditional_advertisements(crate::ConditionalAdvertisementSet {
            attachments: [(outside.addr().into(), vec![d.name.clone()])]
                .into_iter()
                .collect(),
            definitions: vec![d],
        });
    }
    m.handle_update(up);
    while feed.try_recv().is_ok() {}
    let deadline = |m: &RibManager| {
        if rtc {
            m.eor.next_rt_membership_cap()
        } else {
            m.next_conditional_advertisement_deadline()
        }
    };
    let due = deadline(&m).unwrap();
    let tick = crate::manager::FLUSH_POLL_BUDGET;
    let lead = (due - tokio::time::Instant::now())
        .checked_sub(tick)
        .unwrap();
    tokio::time::advance(lead).await;
    let reply = start_clean_transition(&mut m, &peers, &community_chain(0xFDE8_3100));
    let phase = |m: &RibManager| {
        m.pending_clean_policy_transition
            .as_ref()
            .unwrap()
            .phase_name()
    };
    while phase(&m) != "validate" {
        assert_eq!(step_parked_transition(&mut m).1, "continue");
    }
    tokio::time::advance(tick).await;
    // Sample the actual service hook with an empty FIFO, on both sides of Validate.
    loop {
        assert!(!m.offer_paced_service());
        assert_eq!(deadline(&m), Some(due));
        assert!(feed.is_empty());
        if phase(&m) == "commit" {
            break;
        }
        assert_eq!(step_parked_transition(&mut m).1, "continue");
    }
    // A policy command flushes any prior ORR debt. A BGP-LS head is the
    // only way to create new debt here and isn't a unicast seam window.
    let source = Ipv4Addr::new(192, 0, 2, 42);
    let peer = peer_v4(source);
    tx.try_send(RibUpdate::BgpLsRoutesReceived {
        peer,
        session_id: 0,
        announced: vec![crate::manager::tests::make_bgpls_route(source, 1, 100)],
        withdrawn: vec![],
    })
    .unwrap();
    assert!(!m.admit_clean_transition_seam());
    assert_eq!(step_parked_transition(&mut m), ("commit", "continue"));
    assert_eq!(m.orr_rebuild_owed_updates, 0);
    assert_eq!(m.ribs[&peer].bgpls_len(), 0);
    assert_eq!(deadline(&m), Some(due));
    assert!(feed.is_empty());
    let actor = tokio::spawn(m.run_actor());
    assert_eq!(
        reply.await.unwrap(),
        Ok(crate::update::ExportPolicyCohortOutcome::Committed)
    );
    drop(tx);
    let m = actor.await.unwrap();
    assert_eq!(m.ribs[&peer].bgpls_len(), 1);
    assert_eq!(m.orr_rebuild_owed_updates, 0);
    assert_eq!(deadline(&m), None);
    if rtc {
        assert_eq!(
            feed.try_recv().unwrap().end_of_rib,
            [(Afi::Ipv4, Safi::MplsVpn)]
        );
        assert!(feed.is_empty());
    }
}
