//! Four RR clients and a transient eBGP sibling. The reference keeps every
//! (chain number, eBGP) key even when its policy payload retires.

use super::registry_history::join;
use super::*;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::TestRunner;

#[derive(Default)]
struct History {
    chains: Vec<Option<u32>>,
    keys: Vec<(Option<usize>, bool)>,
    members: [Option<usize>; 4],
}

impl History {
    fn group(&mut self, tag: Option<u32>, ebgp: bool) -> usize {
        let chain = tag.map(|value| {
            self.chains
                .iter()
                .position(|&c| c == Some(value))
                .unwrap_or_else(|| {
                    self.chains.push(Some(value));
                    self.chains.len() - 1
                })
        });
        self.keys
            .iter()
            .position(|&key| key == (chain, ebgp))
            .unwrap_or_else(|| {
                self.keys.push((chain, ebgp));
                self.keys.len() - 1
            })
    }

    fn retire_unused(&mut self) {
        for (id, payload) in self.chains.iter_mut().enumerate() {
            if !self
                .members
                .iter()
                .flatten()
                .any(|&gid| self.keys[gid].0 == Some(id))
            {
                *payload = None;
            }
        }
    }
}

// Give the preparation a second profile, then leave only the optional
// table holding its policy. No sweep runs between eviction and the check.
fn evict_with_sibling(
    manager: &mut RibManager,
    history: &mut History,
    tag: Option<u32>,
    policy: PolicyChain,
    session_id: u64,
) {
    let peer = peer_v4(Ipv4Addr::new(10, 48, 1, 1));
    let (tx, _rx) = mpsc::channel(8);
    let mut up = super::super::lifecycle::test_peer_up(peer, session_id, tx);
    let RibUpdate::PeerUp { export_policy, .. } = &mut up else {
        unreachable!()
    };
    *export_policy = Some(policy);
    manager.handle_update(up);
    let sibling = history.group(tag, true);
    assert_eq!(manager.grouped_member_of(peer), Some(sibling));
    manager.handle_update(RibUpdate::PeerDown { peer, session_id });
    assert!(manager.update_groups.group_key(sibling).is_some());
    assert!(!manager.claim_registration_slot(None));
    assert!(manager.update_groups.group_key(sibling).is_none());
}

fn drain(manager: &mut RibManager) {
    while manager.optional_destination_retirement_active() {
        manager.advance_optional_destination_retirement();
    }
}

fn actions() -> impl Iterator<Item = (usize, u8, u32)> {
    let mut runner = TestRunner::deterministic();
    let random = proptest::collection::vec((0..4_usize, 0..5_u8, 0..5_u32), 256)
        .new_tree(&mut runner)
        .unwrap()
        .current();
    // A matching return during retirement, a borrowed preparation, and
    // a peer leaving between eviction of a sibling and the final page.
    let prefix = [
        (0, 1, 1),
        (1, 1, 1),
        (0, 3, 2),
        (2, 1, 2),
        (0, 3, 2),
        (0, 4, 3),
        (1, 0, 0),
    ];
    prefix.into_iter().chain(random)
}

#[test]
fn group_ids_match_a_registry_that_never_drops_keys() {
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let mut history = History::default();
    let peers = [1, 2, 3, 4].map(|i| peer_v4(Ipv4Addr::new(10, 48, 0, i)));
    let mut sessions = [0; 4];
    let mut receivers = [None, None, None, None];
    let page = crate::loc_rib::TEST_PAGE_ROWS.replace(1);
    let mut retiring = None;
    for (step, (i, action, token)) in actions().enumerate() {
        let peer = peers[i];
        let tag = (token != 0).then_some(0xfde8_4000 + token);
        let policy = tag.map(community_chain);
        // Policy writers wait for the slot. Session changes can interleave.
        if history.members[i].is_some() && action != 0 {
            drain(&mut manager);
            retiring = None;
        }
        match (history.members[i], action, policy) {
            (None, _, policy) => {
                sessions[i] += 1;
                receivers[i] = Some(join(&mut manager, peer, sessions[i], None, policy));
                let waits = retiring.is_some_and(|(value, _)| tag == value);
                assert_eq!(
                    manager.registration_waits_for_optional_destination(peer),
                    waits
                );
                if waits {
                    manager.walk_pending_registrations(false);
                    assert_eq!(manager.grouped_member_of(peer), None);
                    drain(&mut manager);
                    manager.walk_pending_registrations(false);
                    retiring = None;
                }
                history.members[i] = Some(history.group(tag, false));
            }
            (Some(_), 0, _) => {
                manager.handle_update(RibUpdate::PeerDown {
                    peer,
                    session_id: sessions[i],
                });
                receivers[i] = None;
                history.members[i] = None;
            }
            (Some(current), 3 | 4, Some(policy)) => {
                let gid = history.group(tag, false);
                if current == gid {
                    continue;
                }
                let borrowed = history.members.contains(&Some(gid));
                let (_, destination) = complete_prestage(&mut manager, peer, &policy);
                assert_eq!(destination, gid, "prepare at step {step}");
                if action == 4 && !borrowed {
                    evict_with_sibling(
                        &mut manager,
                        &mut history,
                        tag,
                        policy,
                        u64::try_from(step + 1).unwrap(),
                    );
                } else {
                    manager.discard_prepared_export_destination();
                }
                if !borrowed {
                    retiring = Some((tag, gid));
                }
                assert_eq!(manager.group_ribs.contains_key(&gid), borrowed);
            }
            (Some(_), _, policy) => {
                manager
                    .replace_peer_export_policy_synchronously(peer, policy)
                    .unwrap();
                history.members[i] = Some(history.group(tag, false));
            }
        }
        history.retire_unused();
        if manager.optional_destination_retirement_active() {
            manager.advance_optional_destination_retirement();
        }
        if let Some((_, gid)) = retiring {
            let active = manager.optional_destination_retirement_active();
            assert_eq!(manager.update_groups.group_key(gid).is_some(), active);
            if !active {
                retiring = None;
            }
        }
        assert_eq!(
            peers.map(|p| manager.grouped_member_of(p)),
            history.members,
            "step {step}"
        );
    }
    drain(&mut manager);
    crate::loc_rib::TEST_PAGE_ROWS.set(page);
}
