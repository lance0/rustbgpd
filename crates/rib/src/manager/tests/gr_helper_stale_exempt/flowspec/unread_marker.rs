//! A session's End-of-RIB can be lost with it, so the key of a deleted
//! `FlowSpec` rule stays for the next session, without what an earlier
//! session recorded about its replacement.

use super::*;

const FAMILIES: [(Afi, bool); 4] = [
    (Afi::Ipv4, false),
    (Afi::Ipv6, false),
    (Afi::Ipv4, true),
    (Afi::Ipv6, true),
];

fn case(afi: Afi, vpn: bool, learned: bool, grouped: bool) -> Case {
    Case {
        afi,
        vpn,
        learned,
        grouped,
        ..PLAIN
    }
}

fn stale(rules: &mut Rules) {
    for (_, stale) in rules.values_mut() {
        *stale = true;
    }
}

/// The rule is deleted while the client is away; the next session ends
/// before the client reads its End-of-RIB; the third session is held.
#[tokio::test(start_paused = true)]
async fn deleted_rule_leaves_after_an_unread_end_of_rib() {
    let mut failed = Vec::new();
    for (afi, vpn) in FAMILIES {
        for learned in [false, true] {
            for grouped in [false, true] {
                let case = case(afi, vpn, learned, grouped);
                let injected = rule(case, 1, crate::PeerId::LOCAL);
                let (key, family) = (injected.selection_key(), injected.family());
                let mut manager = holding_manager(family);
                let _source = connect_waiter_for(&mut manager, SOURCE, &[family]);
                if learned {
                    learn(&mut manager, vec![rule(case, 1, peer_v4(SOURCE))]);
                }
                let mut a = connect(&mut manager, SESSION, family, grouped, false);
                inject(&mut manager, injected);
                let mut rules = Rules::new();
                settle(&mut manager, &mut a.1, &mut rules, family, &[]);
                assert_eq!(rules[&key].0, crate::PeerId::LOCAL);
                end_session_id(&mut manager, SESSION, family);
                stale(&mut rules);
                remove(&mut manager, case, key.clone()).await;
                let b = connect(&mut manager, SESSION + 1, family, grouped, false);
                for _ in 0..4 {
                    manager.resync_dirty_peers_bounded();
                }
                // Nothing of the second session is read.
                end_session_id(&mut manager, SESSION + 1, family);
                drop(b);
                let _waiter = connect_waiter_for(&mut manager, WAITER, &[family]);
                assert!(manager.selection_deferred(family));
                let mut c = connect(&mut manager, SESSION + 2, family, grouped, false);
                let markers = settle(&mut manager, &mut c.1, &mut rules, family, &[]);
                assert_eq!(markers, 0);
                // With a learned replacement queued but unread, the documented
                // exception keeps the stale rule until the release.
                if rules.contains_key(&key) != learned {
                    failed.push(format!("{case:?} {rules:?}"));
                }
                release(&mut manager, family);
                settle(&mut manager, &mut c.1, &mut rules, family, &[]);
                assert_eq!(rules.contains_key(&key), learned, "{case:?}");
                assert!(manager.helper_stale_exempt.is_empty());
                assert!(manager.hold_exempt_withdrawn.is_empty());
            }
        }
    }
    assert!(failed.is_empty(), "{} keep it: {failed:#?}", failed.len());
}

/// Session A last read the learned rule. Session B reads everything, its
/// End-of-RIB included, and then the rule injected again. That injected rule
/// is deleted while the client is away, before a hold: the learned rule of
/// session A must not keep it at the client.
#[tokio::test(start_paused = true)]
async fn reinjected_rule_drops_its_old_replacement_mark() {
    let mut failed = Vec::new();
    for (afi, vpn) in FAMILIES {
        for grouped in [false, true] {
            let case = case(afi, vpn, true, grouped);
            let injected = rule(case, 1, crate::PeerId::LOCAL);
            let (key, family) = (injected.selection_key(), injected.family());
            let mut manager = holding_manager(family);
            let _source = connect_waiter_for(&mut manager, SOURCE, &[family]);
            learn(&mut manager, vec![rule(case, 1, peer_v4(SOURCE))]);
            let mut a = connect(&mut manager, SESSION, family, grouped, false);
            let mut rules = Rules::new();
            inject(&mut manager, injected.clone());
            settle(&mut manager, &mut a.1, &mut rules, family, &[]);
            assert_eq!(rules[&key].0, crate::PeerId::LOCAL);
            remove(&mut manager, case, key.clone()).await;
            settle(&mut manager, &mut a.1, &mut rules, family, &[]);
            assert_eq!(rules[&key].0, peer_v4(SOURCE));
            end_session_id(&mut manager, SESSION, family);
            stale(&mut rules);

            let mut b = connect(&mut manager, SESSION + 1, family, grouped, false);
            let markers = settle(&mut manager, &mut b.1, &mut rules, family, &[]);
            assert_eq!(markers, 1, "the client read End-of-RIB");
            inject(&mut manager, injected);
            settle(&mut manager, &mut b.1, &mut rules, family, &[]);
            assert_eq!(rules[&key], (crate::PeerId::LOCAL, false));
            end_session_id(&mut manager, SESSION + 1, family);
            stale(&mut rules);
            remove(&mut manager, case, key.clone()).await;

            let _waiter = connect_waiter_for(&mut manager, WAITER, &[family]);
            assert!(manager.selection_deferred(family));
            let mut c = connect(&mut manager, SESSION + 2, family, grouped, false);
            let markers = settle(&mut manager, &mut c.1, &mut rules, family, &[]);
            assert_eq!(markers, 0);
            if rules
                .get(&key)
                .is_some_and(|(peer, _)| *peer == crate::PeerId::LOCAL)
            {
                failed.push(format!("{case:?}"));
            }
            release(&mut manager, family);
            settle(&mut manager, &mut c.1, &mut rules, family, &[]);
            assert_eq!(rules[&key], (peer_v4(SOURCE), false), "{case:?}");
        }
    }
    assert!(failed.is_empty(), "{} keep it: {failed:#?}", failed.len());
}
