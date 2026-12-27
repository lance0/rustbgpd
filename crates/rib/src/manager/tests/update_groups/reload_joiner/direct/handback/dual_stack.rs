//! Both families share the same paged scan, change log and commit.
use super::*;

fn v6(i: u32) -> Prefix {
    Prefix::V6(Ipv6Prefix::new(
        Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, i.try_into().unwrap()),
        128,
    ))
}

fn route(prefix: Prefix, pref: u32) -> Route {
    let mut r = make_route_with_lp(row(0), OVERLAP_SOURCE, pref);
    r.prefix = prefix;
    if matches!(prefix, Prefix::V6(_)) {
        r.next_hop = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 1));
    }
    r
}

fn receivers_with_v6(k: usize, mixed: bool) -> (RibManager, Vec<Feed>, Wire) {
    let table = Table::all_rows(N);
    let (mut m, mut feeds) = grouped_receivers(&table, 0, k, Miss::Full, |i| {
        if mixed && i == 0 { 0 } else { 4 }
    });
    let mut want = table.wire(NEW, None);
    for start in (0..N).step_by(512) {
        let routes = (start..start + 512)
            .map(|i| {
                let r = route(v6(i), 100);
                want.insert(r.prefix, (r.peer, 0, r.next_hop, 100, vec![NEW]));
                r
            })
            .collect();
        churn_fixture_source(&mut m, routes, vec![]);
        feeds.iter_mut().for_each(Feed::read);
    }
    for f in &mut feeds {
        assert_eq!(
            f.wire.len(),
            if mixed && f.peer == joiner(0) {
                N as usize
            } else {
                want.len()
            }
        );
        f.sent = [0; 3];
    }
    (m, feeds, want)
}

/// One slow receiver moves groups after missing a withdrawal. Only its
/// admission proof still names the withdrawn route. Refuse growth in the
/// other family on the first catch-up page, before the next resync tick.
fn refused_page(afi: Afi) -> (RibManager, Vec<Feed>, Wire, Prefix) {
    let target = community_chain(NEW);
    let (mut m, mut feeds, mut want) = receivers_with_v6(2, false);
    let peers: Vec<_> = feeds.iter().map(|f| f.peer).collect();
    let reply = submit(&mut m, &peers, &target, false);
    m.advance_first_group_build();
    miss_during_build(&mut m, &mut feeds, 1, Miss::Full);
    assert_eq!(finish(&mut m, reply), peers[..1]);
    let peer = peers[0];
    let old = if afi == Afi::Ipv4 {
        v6(5)
    } else {
        Prefix::V4(row(5))
    };
    churn_fixture_source(&mut m, vec![], vec![old]);
    want.remove(&old);
    feeds.iter_mut().for_each(Feed::read);
    retry(&mut m, peer, &target, false);
    assert!(m.is_initial_member_replay(peer));
    let group = m.grouped_member_of(peer).unwrap();
    assert!(m.group_ribs[&group].dirty_members.contains(&peer));
    let fresh = (N..N + 600)
        .map(|i| {
            let prefix = if afi == Afi::Ipv4 {
                Prefix::V4(row(i))
            } else {
                v6(i)
            };
            let r = route(prefix, 100);
            want.insert(prefix, (r.peer, 0, r.next_hop, 100, vec![NEW]));
            r
        })
        .collect();
    churn_fixture_source(&mut m, fresh, vec![]);
    feeds.iter_mut().for_each(Feed::read);
    m.pending_group_admitted.set_test_daemon_limit(0);
    feeds[0].full = false;
    feeds[0].read();
    finish_replay(&mut m, &mut feeds, peer);
    assert!(m.dirty_peers.contains(&peer));
    assert!(m.group_recovery_fallback(peer).is_some());
    assert!(m.pending_group_admitted.contains_key(&peer));
    assert!(feeds[0].wire.contains_key(&old));
    (m, feeds, want, old)
}

/// Exercise both refusals: no writer capacity, then a previous whole-table
/// operation still in flight. Neither retry can spend the admission proof.
fn block_resync(m: &mut RibManager, peer: PeerId) {
    let writer = m.outbound_peers[&peer].clone();
    let slots = writer.try_reserve_many(writer.max_capacity()).unwrap();
    for _ in 0..2 {
        m.resync_dirty_peers_bounded();
        assert!(m.dirty_peers.contains(&peer));
    }
    drop(slots);
    let operation = m.begin_outbound_operation(peer, 1).unwrap();
    m.resync_dirty_peers_bounded();
    assert!(m.dirty_peers.contains(&peer));
    assert!(m.pending_group_admitted.contains_key(&peer));
    drop(operation);
}

fn refresh_after_refused_page(afi: Afi) {
    let (mut m, mut feeds, want, old) = refused_page(afi);
    let peer = feeds[0].peer;
    m.handle_update(RibUpdate::RouteRefreshRequest {
        peer,
        session_id: 0,
        afi,
        safi: Safi::Unicast,
        queued: Arc::new(std::sync::atomic::AtomicBool::new(true)),
    });
    block_resync(&mut m, peer);
    assert!(m.pending_refresh[&peer].contains(&(afi, Safi::Unicast)));
    m.resync_dirty_peers_bounded();
    let resync = delivered(feeds[0].rx.try_recv().unwrap());
    feeds[0].fold(&resync);
    assert!(!feeds[0].wire.contains_key(&old), "stale {old:?}");
    assert_eq!(resync.end_of_rib, [] as [(Afi, Safi); 0]);
    feeds[0].sent = [0; 3];
    feeds[0].read();
    m.resync_dirty_peers_bounded();
    feeds[0].read();
    assert_eq!(feeds[0].at_marker, want);
    assert_eq!(feeds[0].sent, [(N + 600) as usize, 0, 1]);
    assert!(!m.pending_refresh.contains_key(&peer));
}

#[tokio::test(start_paused = true)]
async fn ipv4_refresh_after_refused_page_preserves_ipv6_withdrawal() {
    refresh_after_refused_page(Afi::Ipv4);
}

#[tokio::test(start_paused = true)]
async fn ipv6_refresh_after_refused_page_preserves_ipv4_withdrawal() {
    refresh_after_refused_page(Afi::Ipv6);
}

#[tokio::test(start_paused = true)]
async fn selection_release_after_refused_page_keeps_the_marker_behind_resync() {
    use crate::manager::route_refresh::{FamilyReplayKind, FamilyReplayOutcome};
    let (mut m, mut feeds, want, old) = refused_page(Afi::Ipv4);
    let peer = feeds[0].peer;
    let family = (Afi::Ipv4, Safi::Unicast);
    m.owe_eor(peer, family);
    // Even without the release owner's dirty check, a single-family
    // replay cannot consume the resync's proof.
    assert_eq!(
        m.send_route_refresh_response_inner(
            peer,
            family.0,
            family.1,
            FamilyReplayKind::SelectionRelease
        ),
        FamilyReplayOutcome::Deferred
    );
    m.finish_selection_marker_peer(family, peer, false, true);
    assert!(feeds[0].rx.is_empty());
    assert!(m.eor.owes(peer, family));
    block_resync(&mut m, peer);
    settle(&mut m, &mut feeds);
    assert!(!feeds[0].wire.contains_key(&old));
    assert_eq!(feeds[0].at_marker, want);
    assert_eq!(feeds[0].sent[2], 1);
    assert!(!m.eor.owes(peer, family));
}

#[tokio::test(start_paused = true)]
async fn healthy_dirty_member_answers_refresh_before_resync() {
    let (mut m, mut feeds, _) = receivers_with_v6(2, false);
    let peer = feeds[0].peer;
    miss_during_build(&mut m, &mut feeds, 1, Miss::Behind);
    assert!(m.pending_group_admitted.contains_key(&peer));
    assert!(m.group_recovery_fallback(peer).is_none());
    m.send_route_refresh_response(peer, Afi::Ipv4, Safi::Unicast);
    feeds[0].read();
    assert!(m.dirty_peers.contains(&peer));
    assert_eq!(feeds[0].sent[2], 1);
    assert!(!m.pending_refresh.contains_key(&peer));
}

#[tokio::test(start_paused = true)]
async fn operator_replay_after_refused_page_preserves_ipv6_withdrawal() {
    let (mut m, mut feeds, want, old) = refused_page(Afi::Ipv4);
    let peer = feeds[0].peer;
    let (token, _done) = rustbgpd_bmp::BmpReplay::new(Duration::from_secs(5));
    let (reply, mut accepted) = oneshot::channel();
    m.handle_update(RibUpdate::ReplayPeerOutbound {
        peer,
        session_id: 0,
        families: vec![(Afi::Ipv4, Safi::Unicast)],
        replay: token,
        reply,
    });
    let outcome = accepted.try_recv().unwrap();
    feeds[0].read();
    settle(&mut m, &mut feeds);
    assert!(
        !feeds[0].wire.contains_key(&old),
        "stale {old:?}: {outcome:?}"
    );
    assert_eq!(feeds[0].wire, want);
    assert!(
        matches!(outcome, Err(crate::RibCommandError::Internal(message))
        if message.contains("outbound replay unavailable"))
    );
    assert_eq!(feeds[0].sent[2], 0, "no replay terminal after refusal");
}

#[tokio::test(start_paused = true)]
async fn limit_recovery_after_refused_page_preserves_ipv6_withdrawal() {
    use crate::manager::tests::outbound_prefix_limits::{apply, limit_config, prepare};
    let (mut m, mut feeds, want, old) = refused_page(Afi::Ipv4);
    let peer = feeds[0].peer;
    for (txn, cap) in [(1, Some(5000)), (2, None)] {
        prepare(&mut m, txn, limit_config(&[(peer, cap, None)], &[])).unwrap();
        apply(&mut m, txn, true).unwrap();
    }
    assert!(m.peer_has_outbound_limit_recovery(peer));
    assert!(!m.drain_outbound_limit_recovery());
    block_resync(&mut m, peer);
    assert!(m.peer_has_outbound_limit_recovery(peer));
    // The one resync withdraws the IPv6 route and sends every IPv4 route the
    // client still lacks, so nothing is left for a recovery to send.
    settle(&mut m, &mut feeds);
    assert!(!feeds[0].wire.contains_key(&old));
    assert_eq!(feeds[0].wire, want);
    assert!(!m.peer_has_outbound_limit_recovery(peer));
    assert!(!m.outbound_prefix_limits.contains_key(&peer));
    feeds[0].sent = [0; 3];
    m.resync_dirty_peers_bounded();
    feeds[0].read();
    assert_eq!(feeds[0].sent, [0; 3]);
}

#[tokio::test(start_paused = true)]
async fn one_build_repairs_both_families_without_synchronous_rows() {
    let target = community_chain(NEW);
    let mut counts = Vec::new();
    for k in [8, 32] {
        for restore in [false, true] {
            let (mut m, mut feeds, mut want) = receivers_with_v6(k, false);
            let peers: Vec<_> = feeds.iter().map(|f| f.peer).collect();
            let [pages, rows] = work();
            let mut reply = submit(&mut m, &peers, &target, restore);
            let back = reply.poll().unwrap_or_else(|| {
                // Shard order interleaves families. Change an already staged
                // winner of each while the other still has buckets to visit.
                m.advance_first_group_build();
                for ipv6 in [true, false] {
                    let prefix = *want
                        .keys()
                        .find(|&&p| matches!(p, Prefix::V6(_)) == ipv6 && m.first_group_contains(p))
                        .unwrap();
                    assert!(
                        want.keys()
                            .any(|&p| matches!(p, Prefix::V6(_)) != ipv6
                                && !m.first_group_contains(p))
                    );
                    want.get_mut(&prefix).unwrap().3 = 200;
                    churn_fixture_source(&mut m, vec![route(prefix, 200)], vec![]);
                    feeds.iter_mut().for_each(Feed::read);
                    m.advance_first_group_build();
                }
                finish(&mut m, reply)
            });
            assert_eq!(back, [] as [PeerId; 0]);
            feeds.iter_mut().for_each(Feed::read);
            exact(&feeds, &want, &[]);
            counts.push((
                k,
                restore,
                work()[0] - pages,
                work()[1] - rows,
                metrics(&m.metrics).contains_key("ineligible_shape/reload_build"),
            ));
        }
    }
    assert!(
        counts
            .iter()
            .all(|&(_, _, pages, rows, fallback)| pages > 2 && rows == 0 && !fallback),
        "(K, restore, pages, synchronous rows, fallback): {counts:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn different_sendable_sets_keep_the_multiple_group_fallback() {
    for k in [8, 32] {
        for restore in [false, true] {
            let (mut m, mut feeds, want) = receivers_with_v6(k, true);
            let peers: Vec<_> = feeds.iter().map(|f| f.peer).collect();
            assert_ne!(m.grouped_member_of(peers[0]), m.grouped_member_of(peers[1]));
            let [pages, rows] = work();
            let mut reply = submit(&mut m, &peers, &community_chain(NEW), restore);
            assert_eq!(reply.poll(), Some(vec![]));
            assert_eq!(work()[0], pages);
            assert!(work()[1] > rows);
            assert_eq!(
                metrics(&m.metrics).get("ineligible_shape/reload_build"),
                Some(&1.0)
            );
            feeds.iter_mut().for_each(Feed::read);
            exact(&feeds[1..], &want, &[]);
            exact(&feeds[..1], &Table::all_rows(N).wire(NEW, None), &[]);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_full_writer_retries_both_families_alone() {
    let target = community_chain(NEW);
    for k in [8, 32] {
        for restore in [false, true] {
            let (mut m, mut feeds, want) = receivers_with_v6(k, false);
            let peers: Vec<_> = feeds.iter().map(|f| f.peer).collect();
            let reply = submit(&mut m, &peers, &target, restore);
            m.advance_first_group_build();
            assert!(m.accepted_reload_build());
            miss_during_build(&mut m, &mut feeds, 1, Miss::Full);
            assert_eq!(finish(&mut m, reply), peers[..1]);
            feeds.iter_mut().for_each(Feed::read);
            exact(&feeds[1..], &want, &[]);
            retry(&mut m, peers[0], &target, restore);
            settle(&mut m, &mut feeds);
            exact(&feeds, &want, &[]);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_session_end_between_pages_spares_the_other_dual_members() {
    let target = community_chain(NEW);
    for k in [8, 32] {
        for restore in [false, true] {
            for reconnect in [false, true] {
                let (mut m, feeds, want) = receivers_with_v6(k, false);
                let targets: Vec<_> = feeds.iter().map(|f| f.peer).collect();
                let peer = targets[0];
                let (tx, rx) = mpsc::channel(128);
                m.rx = rx;
                let mut run = Run {
                    tx,
                    actor: Box::pin(m.run_actor()),
                    feeds,
                    targets,
                    limits: vec![],
                };
                let [pages, rows] = work();
                run.accept_policy(&target);
                let mut reply = run.batch(&target, restore);
                run.until("first page", |_| {
                    assert!(reply.poll().is_none());
                    (work()[0] > pages).then_some(())
                })
                .await;
                drop(run.feeds.remove(0));
                run.send(RibUpdate::PeerDown {
                    peer,
                    session_id: 0,
                });
                if reconnect {
                    let (up, feed) = session(peer, 1, &target, None);
                    for mut msg in up {
                        if let RibUpdate::PeerUp {
                            sendable_families, ..
                        } = &mut msg
                        {
                            *sendable_families = dual_stack_sendable();
                        }
                        run.send(msg);
                    }
                    run.feeds.insert(0, feed);
                }
                let at = work()[0];
                let back = run.until("commit", |_| reply.poll()).await;
                assert!(work()[0] > at);
                assert_eq!(work()[1], rows);
                assert_eq!(back, [peer]);
                assert!(run.paced(&back, &target, restore).await);
                run.until("both families", |feeds| {
                    (feeds.iter().all(|f| f.wire == want) && (!reconnect || feeds[0].sent[2] == 2))
                        .then_some(())
                })
                .await;
                drop(run.tx);
                let m = run.actor.await;
                assert_eq!(m.outbound_session_ids.get(&peer), reconnect.then_some(&1));
                exact(&run.feeds[usize::from(reconnect)..], &want, &[]);
                if reconnect {
                    assert_eq!(run.feeds[0].at_marker, want);
                }
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn either_family_can_veto_the_build_until_selection_release() {
    for family in dual_stack_sendable() {
        for (k, restore) in [(8, false), (8, true), (32, false), (32, true)] {
            let (m, mut feeds, want) = receivers_with_v6(k, false);
            let waiter = peer_v4(Ipv4Addr::new(192, 0, 2, 83));
            let mut m = m.with_selection_deferral(crate::SelectionDeferralConfig {
                timeout: Duration::from_secs(60),
                waiters: vec![crate::SelectionDeferralWaiterConfig {
                    peer: waiter.into(),
                    families: vec![family],
                }],
            });
            m.handle_update(RibUpdate::SetPeerGracefulRestartContext {
                peer: waiter,
                session_id: 1,
                peer_restart_state: false,
                peer_gr_helper: true,
                peer_restart_time: 120,
                peer_gr_families: preserved([family]),
                peer_enhanced_refresh: true,
                peer_llgr_families: vec![],
                local_llgr_stale_time: 0,
            });
            let (tx, _rx) = mpsc::channel(64);
            let mut up = test_peer_up(waiter, 1, tx);
            if let RibUpdate::PeerUp {
                sendable_families, ..
            } = &mut up
            {
                *sendable_families = vec![family];
            }
            m.first_group_build_min_routes = usize::MAX;
            m.handle_update(up);
            m.first_group_build_min_routes = N as usize;
            assert!(m.selection_deferred(family));
            let peers: Vec<_> = feeds.iter().map(|f| f.peer).collect();
            let target = community_chain(NEW);
            let mut reply = submit(&mut m, &peers, &target, restore);
            assert!(!m.accepted_reload_build());
            for peer in reply.poll().unwrap() {
                retry(&mut m, peer, &target, restore);
            }
            for f in &mut feeds {
                f.read();
                assert_eq!(f.wire.len(), want.len());
                for (p, value) in &f.wire {
                    if matches!(p, Prefix::V6(_)) == (family.0 == Afi::Ipv6) {
                        assert_eq!(value.4, [OLD]);
                    }
                }
            }
            m.expire_selection_deferral();
            for _ in 0..512 {
                if m.unicast_release_runnable() {
                    m.advance_unicast_release();
                } else if m.next_late_release_join().is_some() {
                    m.recover_late_release_join();
                } else {
                    break;
                }
                feeds.iter_mut().for_each(Feed::read);
            }
            settle(&mut m, &mut feeds);
            exact(&feeds, &want, &[]);
        }
    }
}
