//! All four peers have the same staging profile. Their group keys therefore
//! differ only by the interned chain number (including no chain at all).

use super::registry_history::join;
use super::*;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::TestRunner;

#[derive(Default)]
struct History {
    chains: Vec<Option<u32>>,
    keys: Vec<Option<usize>>,
    members: [Option<usize>; 4],
}

impl History {
    fn group(&mut self, tag: Option<u32>) -> usize {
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
            .position(|&key| key == chain)
            .unwrap_or_else(|| {
                self.keys.push(chain);
                self.keys.len() - 1
            })
    }

    fn retire_unused(&mut self) {
        for (id, payload) in self.chains.iter_mut().enumerate() {
            if !self
                .members
                .iter()
                .flatten()
                .any(|&gid| self.keys[gid] == Some(id))
            {
                *payload = None;
            }
        }
    }
}

#[test]
fn group_ids_match_a_registry_that_never_drops_keys() {
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let mut history = History::default();
    let peers = [1, 2, 3, 4].map(|i| peer_v4(Ipv4Addr::new(10, 48, 0, i)));
    let mut sessions = [0; 4];
    let mut receivers = [None, None, None, None];
    let mut runner = TestRunner::deterministic();
    let random = proptest::collection::vec((0..4_usize, 0..4_u8, 0..5_u32), 256)
        .new_tree(&mut runner)
        .unwrap()
        .current();
    // Start with a shared policy, an owned preparation, a reinstall after
    // discard and a borrowed preparation against the other live group.
    let prefix = [(0, 1, 1), (1, 1, 1), (0, 3, 2), (2, 1, 2), (0, 3, 2)];
    for (step, (i, action, token)) in prefix.into_iter().chain(random).enumerate() {
        let peer = peers[i];
        let tag = (token != 0).then_some(0xfde8_4000 + token);
        let policy = tag.map(community_chain);
        match (history.members[i], action, policy) {
            (None, _, policy) => {
                sessions[i] += 1;
                receivers[i] = Some(join(&mut manager, peer, sessions[i], None, policy));
                history.members[i] = Some(history.group(tag));
            }
            (Some(_), 0, _) => {
                manager.handle_update(RibUpdate::PeerDown {
                    peer,
                    session_id: sessions[i],
                });
                receivers[i] = None;
                history.members[i] = None;
            }
            (Some(current), 3, Some(policy)) => {
                let gid = history.group(tag);
                if current == gid {
                    continue;
                }
                let borrowed = history.members.contains(&Some(gid));
                let (_, destination) = complete_prestage(&mut manager, peer, &policy);
                assert_eq!(destination, gid, "prepare at step {step}");
                manager.discard_prepared_export_destination();
                while manager.optional_destination_retirement_active() {
                    manager.advance_optional_destination_retirement();
                }
                assert_eq!(manager.group_ribs.contains_key(&gid), borrowed);
            }
            (Some(_), _, policy) => {
                manager
                    .replace_peer_export_policy_synchronously(peer, policy)
                    .unwrap();
                history.members[i] = Some(history.group(tag));
            }
        }
        history.retire_unused();
        assert_eq!(
            peers.map(|p| manager.grouped_member_of(p)),
            history.members,
            "step {step}"
        );
    }
}
