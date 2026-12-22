//! Inject the same history after one page and after a synchronous force.
//! Compare what each writer saw, not the group's desired table.
use super::clean_force::request;
use super::*;
use crate::manager::tests::exportability::MockExactExportEncoder;
use crate::update::ExactExportKey;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Event {
    SecondForce,
    Refusal,
    Warm,
    Cold,
    Flap,
    Full,
    Update,
    Withdrawal,
    Departure,
}

#[derive(Default, PartialEq, Eq)]
struct View {
    rows: BTreeMap<Prefix, (PeerId, u32, IpAddr, Vec<u32>)>,
    withdrawals: BTreeSet<Prefix>,
    markers: usize,
}

impl View {
    fn read(&mut self, rx: &mut mpsc::Receiver<OutboundRouteUpdate>) {
        while let Ok(page) = rx.try_recv() {
            for &(key, _) in page.unicast_withdrawals() {
                assert!(self.rows.remove(&key).is_some(), "withdrew unsent {key}");
                assert!(self.withdrawals.insert(key), "duplicate withdrawal {key}");
            }
            for (i, row) in page.announce.iter().enumerate() {
                if page.announces(i) {
                    self.rows.insert(
                        row.prefix,
                        (
                            row.peer,
                            row.local_pref(),
                            row.next_hop,
                            row.communities().to_vec(),
                        ),
                    );
                }
            }
            self.markers += page.end_of_rib.len();
        }
    }
}

fn history(event: Event, mut seed: u64, reference: bool) -> View {
    let mut random_key = || {
        seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        prefixes(u16::try_from((seed >> 32) % u64::from(V4_ROWS)).unwrap())[0]
    };
    let (mut m, _tx, _) = replay_fixture();
    let peer = receiver(1);
    m.first_group_build_min_routes = usize::MAX;
    m.initial_member_replays.min_routes = Some(usize::MAX);
    m.initial_member_replays.resync_in_one_turn = reference;
    let mut rx = member(&mut m, peer, 64, false, false);
    let mut warm = (event == Event::Warm).then(|| member(&mut m, receiver(2), 64, true, false));
    let mut view = View::default();
    view.read(&mut rx);
    assert_eq!((view.rows.len(), view.markers), (usize::from(V4_ROWS), 1));
    // Random replacements and some rows unique to the departing source.
    let rows = (0..32)
        .map(|i| route(random_key(), OTHER, 200 + i))
        .chain((V4_ROWS..V4_ROWS + 8).map(|i| route(prefixes(i)[0], OTHER, 200)))
        .collect();
    m.handle_update(test_routes_received(peer_v4(OTHER), rows));
    drain_route_chunks(&mut m);
    view.read(&mut rx);
    if let Some(other) = &mut warm {
        while other.try_recv().is_ok() {}
    }
    m.initial_member_replays.min_routes = Some(1);
    let mut done = request(&mut m, peer);
    assert_eq!(m.is_initial_member_replay(peer), !reference);
    if !reference {
        for _ in 0..64 {
            m.advance_pending_initial_registration();
            if !rx.is_empty() {
                break;
            }
        }
        assert!(!rx.is_empty() && m.is_initial_member_replay(peer));
    }
    view.read(&mut rx);
    m.wake_initial_member_replay();
    let key = random_key();
    inject(event, &mut m, &mut rx, &mut view, key);
    if event == Event::SecondForce && !reference {
        assert!(matches!(
            done.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
    }
    drain_route_chunks(&mut m);
    for i in 0..256 {
        view.read(&mut rx);
        if i < 8 {
            let prefix = random_key();
            if prefix != key {
                m.handle_update(test_routes_received(
                    peer_v4(SOURCE),
                    vec![route(prefix, SOURCE, 500 + i)],
                ));
                drain_route_chunks(&mut m);
            }
        } else if !m.is_initial_member_replay(peer) && !m.dirty_peers.contains(&peer) {
            break;
        }
        m.wake_initial_member_replay();
        m.advance_pending_initial_registration();
        if m.dirty_peers.contains(&peer) {
            m.resync_dirty_peers_bounded();
        }
    }
    assert_eq!(done.try_recv(), Err(oneshot::error::TryRecvError::Closed));
    assert!(!m.is_initial_member_replay(peer) && !m.dirty_peers.contains(&peer));
    assert!(!m.force_outbound_peers.contains(&peer));
    assert_eq!(view.markers, 1 + usize::from(event == Event::Flap));
    if event == Event::Refusal {
        assert!(view.withdrawals.contains(&key));
    }
    if event == Event::Departure {
        assert_eq!(view.withdrawals.len(), 8);
    }
    if matches!(event, Event::Cold | Event::Warm) {
        assert!(view.rows.values().all(|row| row.3 == [TAG]));
    }
    view
}

fn inject(
    event: Event,
    m: &mut RibManager,
    rx: &mut mpsc::Receiver<OutboundRouteUpdate>,
    view: &mut View,
    key: Prefix,
) {
    let peer = receiver(1);
    match event {
        Event::SecondForce => assert_eq!(
            request(m, peer).try_recv(),
            Err(oneshot::error::TryRecvError::Closed)
        ),
        Event::Warm | Event::Cold => {
            let (reply, mut result) = oneshot::channel();
            m.handle_update(RibUpdate::ReplacePeerExportPolicy {
                peer,
                expected_registration: None,
                export_policy: Some(community_chain(TAG)),
                reply,
            });
            result.try_recv().unwrap().unwrap();
        }
        Event::Flap => {
            m.handle_update(RibUpdate::PeerDown {
                peer,
                session_id: 7,
            });
            drain_source_departure(m);
            assert!(rx.is_empty());
            view.rows.clear();
            *rx = member(m, peer, 64, false, false);
        }
        Event::Refusal | Event::Update => {
            if event == Event::Refusal {
                let encoder = MockExactExportEncoder::accepting(1);
                encoder.set_profile(2, [ExactExportKey::Unicast(key, 0)]);
                m.peer_export_encoders.insert(peer, encoder);
            }
            m.handle_update(test_routes_received(
                peer_v4(SOURCE),
                vec![route(key, SOURCE, 400)],
            ));
        }
        Event::Full | Event::Withdrawal => {
            let sender = m.outbound_peers[&peer].clone();
            let mut held = Vec::new();
            if event == Event::Full {
                held.extend(sender.try_reserve_many(sender.capacity()).unwrap());
            }
            let mut change = test_routes_received(peer_v4(SOURCE), vec![]);
            let RibUpdate::RoutesReceived { withdrawn, .. } = &mut change else {
                unreachable!()
            };
            withdrawn.push((key, 0));
            m.handle_update(change);
            drain_route_chunks(m);
            if event == Event::Full {
                m.advance_pending_initial_registration();
            }
        }
        Event::Departure => {
            m.handle_update(RibUpdate::PeerDown {
                peer: peer_v4(OTHER),
                session_id: 0,
            });
            drain_source_departure(m);
        }
    }
}

#[test]
fn clean_forces_match_synchronous_replay_under_churn() {
    use Event::{Cold, Departure, Flap, Full, Refusal, SecondForce, Update, Warm, Withdrawal};
    for event in [
        SecondForce,
        Refusal,
        Warm,
        Cold,
        Flap,
        Full,
        Update,
        Withdrawal,
        Departure,
    ] {
        for seed in [1, 7, 42] {
            let expected = history(event, seed, true);
            assert!(
                history(event, seed, false) == expected,
                "{event:?} seed={seed}"
            );
        }
    }
}
