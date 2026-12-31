use super::*;
use crate::manager::tests::outbound_prefix_limits::{apply, limit_config, prepare};

type Family = (Afi, Safi);

fn extra(held: Family, n: u32) -> Route {
    if held == V6 {
        make_indexed_route(n, SOURCE)
    } else {
        let mut row = make_v6_route(
            Ipv6Prefix::new(
                Ipv6Addr::from(0x2001_0db8_9900_u128 << 80 | u128::from(n)),
                128,
            ),
            Ipv6Addr::LOCALHOST,
        );
        set_peer(&mut row, peer_v4(SOURCE));
        row
    }
}

// The oracle is the two writers, not the group's (already changed) table.
struct Case {
    fleet: BatchedPcbFleet,
    wire: [Wire; 2],
    expected: HashSet<(Prefix, u32)>,
    held: Family,
    denied: Prefix,
    markers: usize,
    withdrawals: usize,
    events: Vec<(bool, Prefix)>,
    waiter_rx: Output,
}

impl Case {
    fn new(held: Family, rows: u32) -> Self {
        Self::with_holds(held, rows, &[held])
    }

    fn with_holds(held: Family, rows: u32, families: &[Family]) -> Self {
        Self::start(held, rows, families, None)
    }

    fn start(held: Family, rows: u32, families: &[Family], live: Option<Prefix>) -> Self {
        let (mut fleet, clients) = seed(rows, held == V6);
        let denied = if held == V6 {
            Prefix::V6(Ipv6Prefix::new("2001:db8:55::".parse().unwrap(), 48))
        } else {
            Prefix::V4(fleet.shared_prefix)
        };
        let next = match live {
            Some(other) => deny_prefixes_chain(&[denied, other]),
            None => deny_prefixes_chain(&[denied]),
        };
        replace(&mut fleet.manager, &fleet.members[3..], &next);
        configure(&mut fleet, &[(FIRST, families)]);
        let (messages, rx) = waiter(FIRST, 11, families);
        for message in messages {
            fleet.manager.handle_update(message);
        }
        let peer = fleet.members[0];
        fleet.manager.owe_eor(peer, held);
        replace(&mut fleet.manager, &[peer], &next);
        let wire = clients.map(|client| {
            client
                .routes
                .into_iter()
                .map(|(k, (_, tags))| (k, tags))
                .collect::<Wire>()
        });
        let mut case = Self {
            expected: wire[1].keys().copied().collect(),
            fleet,
            wire,
            held,
            denied,
            markers: 0,
            withdrawals: 0,
            events: Vec::new(),
            waiter_rx: rx,
        };
        case.read();
        assert!(case.wire[0].contains_key(&(denied, 0)));
        assert!(matches!(
            case.fleet
                .manager
                .held_policy_page(peer, usize::from(held == V6)),
            Some(crate::manager::distribution::HeldPolicyPage::Old(_))
        ));
        case
    }

    fn read(&mut self) {
        for rx in self.fleet.receivers[2..]
            .iter_mut()
            .chain([&mut self.waiter_rx])
        {
            while rx.try_recv().map(delivered).is_ok() {}
        }
        for (i, wire) in self.wire.iter_mut().enumerate() {
            while let Ok(update) = self.fleet.receivers[i].try_recv().map(delivered) {
                observe(wire, &update, |announce, p, id| {
                    if i == 0 {
                        self.events.push((announce, p));
                        if !announce && (p, id) == (self.denied, 0) {
                            self.withdrawals += 1;
                        }
                    }
                });
                if i == 0 {
                    self.markers += update
                        .end_of_rib
                        .iter()
                        .filter(|&&f| f == self.held)
                        .count();
                }
            }
        }
    }

    fn change(&mut self, announced: Vec<Route>, withdrawn: &[Prefix]) {
        for p in withdrawn {
            self.expected.remove(&(*p, 0));
        }
        self.expected
            .extend(announced.iter().map(|r| (r.prefix, r.path_id)));
        self.fleet
            .manager
            .handle_update(input(announced, withdrawn));
        drain_route_chunks(&mut self.fleet.manager);
        self.read();
    }

    // Only member 0 has a withdrawal outstanding from the first move.
    // Member 3 was already on that policy before selection closed.
    fn cohort(held: Family, rows: u32) -> Self {
        let added = extra(held, 0);
        let key = (added.prefix, 0);
        let mut case = Self::start(held, rows, &[held], Some(added.prefix));
        case.change(vec![added], &[]);
        assert!(!case.wire[0].contains_key(&key));
        assert!(case.wire[1].contains_key(&key));
        assert!(case.fleet.manager.dirty_peers.is_empty());
        case
    }

    fn move_pair(&mut self, policy: &PolicyChain) -> Vec<PeerId> {
        let pair = [self.fleet.members[0], self.fleet.members[3]];
        let m = &mut self.fleet.manager;
        let pending = m
            .apply_export_policy_replacements_deferring_residual(batch_replacements(&pair, policy))
            .unwrap();
        self.read();
        pending
    }

    fn complete_move(&mut self, policy: &PolicyChain) {
        let pending = self.move_pair(policy);
        finish_paced_replacements(&mut self.fleet.manager, pending, policy);
        self.read();
    }

    fn check_no_dirty_attempts(&mut self) {
        // Only the moved members can be dirty. The timer writes its
        // cursor before either a paged or a one-turn attempt.
        let m = &mut self.fleet.manager;
        let moved = [self.fleet.members[0], self.fleet.members[3]];
        assert!(m.dirty_peers.iter().all(|p| moved.contains(p)));
        let mut attempts = 0;
        for _ in 0..8 {
            m.dirty_resync_cursor = None;
            m.resync_dirty_peers(true);
            attempts += usize::from(m.dirty_resync_cursor.is_some());
        }
        assert_eq!(attempts, 0);
        self.read();
    }

    fn miss(&mut self) {
        let peer = self.fleet.members[0];
        let tx = self.fleet.manager.outbound_peers[&peer].clone();
        let slots: Vec<_> = (0..tx.capacity())
            .map(|_| tx.clone().try_reserve_owned().unwrap())
            .collect();
        self.change(vec![extra(self.held, 0)], &[]);
        drop(slots);
        assert!(self.fleet.manager.dirty_peers.contains(&peer));
    }

    fn retry(&mut self) {
        self.fleet.manager.resync_dirty_peers(true);
        self.read();
    }

    fn finish(self, permit: bool) -> Vec<(bool, Prefix)> {
        self.finish_except(permit.then_some(OLD), None)
    }

    fn finish_except(mut self, tag: Option<u32>, second: Option<Prefix>) -> Vec<(bool, Prefix)> {
        let permit = tag.is_some();
        // A policy reversal *after* release may legitimately follow a
        // withdrawal. Only a reversal inside the hold must be seamless.
        let kept_during_hold = permit && self.fleet.manager.selection_deferred(self.held);
        self.fleet.manager.expire_selection_deferral();
        self.read();
        for _ in 0..POLLS {
            let m = &mut self.fleet.manager;
            if m.unicast_release_runnable() {
                m.advance_unicast_release();
            } else if m.next_late_release_join().is_some() {
                m.recover_late_release_join();
            } else if m.resync_tick_pending() {
                m.resync_dirty_peers(true);
            } else {
                break;
            }
            self.read();
        }
        let m = &self.fleet.manager;
        assert!(
            !m.unicast_release_runnable() && !m.resync_tick_pending(),
            "dirty={:?} late={:?} tick={} release={}",
            m.dirty_peers,
            m.next_late_release_join(),
            m.resync_tick_pending(),
            m.unicast_release_runnable()
        );
        assert!(m.dirty_peers.is_empty());
        let check = |wire: &Wire, keys: &HashSet<_>, tags: &[u32]| {
            assert_eq!(wire.len(), keys.len());
            for key in keys {
                assert_eq!(wire.get(key).map(Vec::as_slice), Some(tags), "{key:?}");
            }
        };
        check(&self.wire[1], &self.expected, &[OLD]);
        if !permit {
            self.expected.remove(&(self.denied, 0));
        }
        if let Some(other) = second {
            assert!(self.expected.remove(&(other, 0)));
        }
        check(&self.wire[0], &self.expected, tag.as_slice());
        assert_eq!(self.markers, 1);
        if kept_during_hold {
            assert_eq!(self.withdrawals, 0, "re-permitted route must not flap");
        }
        self.events
    }
}

#[test]
fn filtered_advertised_page_ignores_the_other_family_hold() {
    use crate::update::{
        RoutePageError, RouteQueryFilter, RouteQueryScope, family_route_query_filter,
        ordered_route_query_filter,
    };

    for (held, open) in [(FAMILY, V6), (V6, FAMILY)] {
        let mut case = Case::new(held, 0);
        let peer = case.fleet.members[0];
        let m = &mut case.fleet.manager;
        assert!(m.selection_deferred(held));
        assert!(!m.dirty_peers.contains(&peer));
        let mut page = |filter: Option<RouteQueryFilter>| {
            let (tx, mut rx) = tokio::sync::oneshot::channel();
            m.handle_query_routes_page_versioned(
                RouteQueryScope::Advertised { peer },
                filter.as_ref(),
                None,
                None,
                8,
                tx,
            );
            rx.try_recv().unwrap()
        };
        let denied = case.denied;
        let blocked = family_route_query_filter(held.0, move |r| r.prefix == denied);
        for filter in [None, Some(blocked)] {
            assert_eq!(page(filter).unwrap_err(), RoutePageError::ResyncInProgress);
        }
        let ordered = page(Some(ordered_route_query_filter(Some(open.0), None))).unwrap();
        assert_eq!(ordered.releasing, [false; 2]);
        let prefix = ordered.routes[0].prefix;
        assert!(case.wire[0].contains_key(&(prefix, 0)));
        let matching = family_route_query_filter(open.0, move |r| r.prefix == prefix);
        let filtered = page(Some(matching)).unwrap();
        assert_eq!(filtered.total, 1);
        assert_eq!(filtered.routes.len(), 1);
        assert_eq!(filtered.routes[0].prefix, prefix);
    }
}

#[test]
fn timeout_release_withdraws_the_held_route_after_a_refused_partial_resync() {
    for held in [FAMILY, V6] {
        for cause in ["daemon_limit", "peer_limit", "allocation_failure"] {
            let mut case = Case::new(held, 0);
            case.miss();
            let ledger = &mut case.fleet.manager.pending_group_admitted;
            match cause {
                "daemon_limit" => ledger.set_test_daemon_limit(0),
                "peer_limit" => ledger.set_test_peer_limit(0),
                _ => ledger.fail_next_allocation_for_test(),
            }
            case.retry();
            let m = &case.fleet.manager;
            let peer = case.fleet.members[0];
            assert_eq!(m.group_recovery_fallback(peer).unwrap().as_str(), cause);
            assert!(!m.dirty_peers.contains(&case.fleet.members[1]));
            assert_eq!(case.markers, 0);
            case.finish(false);
        }
    }
}

#[test]
fn clean_delta_refusal_parks_until_old_is_fully_swept() {
    let mut case = Case::new(FAMILY, ROWS);
    let peer = case.fleet.members[0];
    case.fleet
        .manager
        .pending_group_admitted
        .set_test_peer_limit(0);
    case.change(vec![extra(FAMILY, 0)], &[]);
    let m = &case.fleet.manager;
    assert!(m.dirty_peers.contains(&peer));
    assert!(!m.dirty_unit_due(peer));
    assert!(m.pending_group_admitted.contains_key(&peer));
    assert_eq!(
        m.outbound_peers[&peer].capacity(),
        m.outbound_peers[&peer].max_capacity()
    );
    // 203.0.113.0/24 sorts after the full page of 10/8 hosts. The sweep
    // itself owes its withdrawal, not a later whole-table resync.
    case.fleet.manager.expire_selection_deferral();
    for _ in 0..POLLS {
        if !case.fleet.manager.unicast_release_runnable() {
            break;
        }
        case.fleet.manager.advance_unicast_release();
        case.read();
    }
    assert_eq!(case.withdrawals, 1);
    case.finish(false);
}

#[test]
fn standalone_withdrawal_passes_while_parked() {
    let mut case = Case::new(V6, 0);
    case.miss();
    case.fleet
        .manager
        .pending_group_admitted
        .set_test_daemon_limit(0);
    case.retry();
    let a = Prefix::V4(case.fleet.shared_prefix);
    assert!(!case.fleet.manager.resync_tick_pending());
    case.change(vec![], &[a]);
    assert!(!case.wire[0].contains_key(&(a, 0)));
    assert!(
        case.fleet
            .manager
            .dirty_peers
            .contains(&case.fleet.members[0])
    );
    case.finish(false);
}

#[test]
fn mixed_refusal_pays_both_duties_once_after_the_sweep() {
    let mut case = Case::new(V6, 0);
    let a = Prefix::V4(case.fleet.shared_prefix);
    let b = extra(V6, 1);
    let p = b.prefix;
    let peer = case.fleet.members[0];
    fill(&case.fleet.manager, peer);
    case.change(vec![b], &[a]);
    case.fleet
        .manager
        .pending_group_admitted
        .set_test_peer_limit(0);
    case.retry();
    assert!(!case.wire[1].contains_key(&(a, 0)));
    assert!(case.wire[0].contains_key(&(a, 0)));
    assert!(!case.wire[0].contains_key(&(p, 0)));
    let events = case.finish(false);
    for event in [(false, a), (true, p)] {
        assert_eq!(events.iter().filter(|&&e| e == event).count(), 1);
    }
}

#[test]
fn refused_deltas_warn_once_per_parked_writer() {
    let mut case = Case::new(FAMILY, 0);
    let peer = case.fleet.members[0];
    case.fleet
        .manager
        .pending_group_admitted
        .set_test_peer_limit(0);
    let events = Arc::new(std::sync::Mutex::new(Vec::new()));
    let subscriber = CaptureSubscriber {
        level: tracing::Level::WARN,
        events: Arc::clone(&events),
    };
    {
        let _scope = subscriber.scoped();
        tracing::callsite::rebuild_interest_cache();
        for n in 0..3 {
            case.change(vec![extra(FAMILY, n)], &[]);
        }
    }
    let events = events.lock().unwrap();
    let label = peer.to_string();
    let mut warnings = events.iter().filter(|e| e.0.get("peer") == Some(&label));
    let warning = warnings.next().unwrap();
    assert_eq!(warning.0["cause"], "peer_limit");
    assert!(warning.0.contains_key("attempted_peer_bytes"));
    assert!(warnings.next().is_none(), "{events:?}");
    assert!(case.fleet.manager.held_policy_retry_parked(peer));
    case.finish(false);
}

#[test]
fn later_delta_on_a_dirty_parked_member_stays_owed() {
    let mut case = Case::new(FAMILY, 0);
    case.miss();
    case.fleet
        .manager
        .pending_group_admitted
        .set_test_peer_limit(0);
    case.retry();
    let row = extra(FAMILY, 1);
    let p = row.prefix;
    case.change(vec![row], &[]);
    assert!(!case.wire[0].contains_key(&(p, 0)));
    assert!(!case.fleet.manager.dirty_unit_due(case.fleet.members[0]));
    case.finish(false);
}

#[test]
fn budget_freed_then_explicit_send_or_second_policy_move_on_a_limited_member() {
    for permit in [false, true] {
        let mut case = Case::new(FAMILY, 0);
        let peer = case.fleet.members[0];
        let m = &mut case.fleet.manager;
        prepare(m, 1, limit_config(&[(peer, Some(4), Some(3))], &[])).unwrap();
        apply(m, 1, true).unwrap();
        case.read();
        case.miss();
        case.fleet
            .manager
            .pending_group_admitted
            .set_test_peer_limit(0);
        case.retry();
        let m = &mut case.fleet.manager;
        assert!(m.pending_group_admitted.contains_key(&peer));
        m.pending_group_admitted.set_test_peer_limit(usize::MAX);
        if permit {
            m.apply_export_policy_replacements_synchronously(batch_replacements(
                &[peer],
                &community_chain(OLD),
            ))
            .unwrap();
        } else {
            m.distribute_scoped_resync([peer], HashMap::new(), false);
        }
        case.read();
        if !permit {
            assert!(case.wire[0].contains_key(&(extra(FAMILY, 0).prefix, 0)));
        }
        case.finish(permit);
    }
}

#[test]
fn prefix_limit_recovery_sleeps_with_the_refused_member_then_delivers() {
    let mut case = Case::new(FAMILY, 0);
    let peer = case.fleet.members[0];
    let set = |m: &mut RibManager, txn, cap| {
        prepare(m, txn, limit_config(&[(peer, None, Some(cap))], &[])).unwrap();
        apply(m, txn, true).unwrap();
    };
    set(&mut case.fleet.manager, 1, 2);
    case.change(vec![extra(FAMILY, 1)], &[]);
    assert!(case.fleet.manager.outbound_blocking(peer, V6.0));
    fill(&case.fleet.manager, peer);
    case.change((2..6).map(|i| extra(FAMILY, i)).collect(), &[]);
    case.fleet
        .manager
        .pending_group_admitted
        .set_test_peer_limit(0);
    case.retry();
    let m = &mut case.fleet.manager;
    assert!(m.pending_group_admitted.contains_key(&peer));
    set(m, 2, 7);
    assert_eq!(m.outbound_limit_recovery_for(peer), [V6.0]);
    assert!(!m.outbound_limit_recovery_runnable());
    assert!(!m.drain_outbound_limit_recovery());
    assert_eq!(m.outbound_limit_recovery_for(peer), [V6.0]);
    case.finish(false);
}

/// Member 0 lost its session to a second one and got it back after the hold.
/// The held family is done, and the open one still has a page to send.
fn returned_with_the_open_family_left() -> (Case, (Prefix, u32), Output) {
    use crate::manager::distribution::HeldPolicyPage;

    let mut case = Case::new(FAMILY, 0);
    let peer = case.fleet.members[0];
    let mut last = extra(FAMILY, 2 * ROWS - 1);
    let tail = (last.prefix, 0);
    last.attributes = AttrSet::new(vec![PathAttribute::Communities(vec![CHANGED])]);
    case.change(vec![last], &[]);
    let (up, rx) = session(peer, 2, &[FAMILY], Some(community_chain(OLD)));
    let m = &mut case.fleet.manager;
    m.handle_update(RibUpdate::SetPeerSessionExportPolicy {
        peer,
        session_id: 0,
        export_policy: Some(deny_prefixes_chain(&[case.denied])),
    });
    m.handle_update(up);
    // Only the displaced writer missed IPv6. Make its replay outlast
    // both IPv4 pages (the old-key sweep and the current table).
    case.change((0..2 * ROWS).map(|i| extra(FAMILY, i)).collect(), &[]);
    let m = &mut case.fleet.manager;
    m.handle_update(eor(FIRST, 11, FAMILY));
    for _ in 0..POLLS {
        if !m.unicast_release_runnable() {
            break;
        }
        m.advance_unicast_release();
    }
    m.handle_update(RibUpdate::PeerDown {
        peer,
        session_id: 2,
    });
    for _ in 0..POLLS {
        if m.held_policy_page(peer, 0).is_none() {
            break;
        }
        m.advance_unicast_release();
    }
    assert!(m.held_policy_page(peer, 0).is_none());
    assert!(matches!(
        m.held_policy_page(peer, 1),
        Some(HeldPolicyPage::CurrentUnheld(Some(_)))
    ));
    (case, tail, rx)
}

#[test]
fn a_policy_move_before_a_returned_session_is_done_keeps_its_record() {
    let (mut case, _, _rx) = returned_with_the_open_family_left();
    let peer = case.fleet.members[0];
    case.read();
    assert!(!case.wire[0].contains_key(&(case.denied, 0)));
    let m = &mut case.fleet.manager;
    assert!(m.initial_group_admitted(peer).is_some());
    // The new policy allows the denied route, and its source withdraws it.
    let policy = community_chain(OLD);
    let left = m
        .apply_export_policy_replacements_deferring_residual(batch_replacements(&[peer], &policy))
        .unwrap();
    assert_eq!(left, [peer], "it moves by itself");
    finish_paced_replacements(m, left, &policy);
    case.read();
    assert!(case.wire[0].contains_key(&(case.denied, 0)));
    case.change(vec![], &[case.denied]);
    case.finish(true);
}

#[test]
fn failback_with_only_the_open_family_left_cannot_seed_unsent_attributes() {
    let (mut case, tail, _rx) = returned_with_the_open_family_left();
    let peer = case.fleet.members[0];
    let m = &mut case.fleet.manager;
    // The admitted key is correct, but the last page still owes the
    // changed attributes. Isolation must not seed them as already sent.
    assert!(!m.dirty_peers.contains(&peer));
    m.handle_update(RibUpdate::PeerSlowState {
        peer,
        session_id: 0,
        slow: true,
    });
    assert!(m.grouped_member_of(peer).is_none());
    assert_eq!(case.wire[0][&tail], [CHANGED]);
    case.finish(false);
}

#[test]
fn reconnect_while_parked_does_not_transfer_the_refused_resync() {
    let mut case = Case::new(FAMILY, 0);
    case.miss();
    case.fleet
        .manager
        .pending_group_admitted
        .fail_next_allocation_for_test();
    case.retry();
    let m = &mut case.fleet.manager;
    let peer = case.fleet.members[0];
    assert!(m.pending_group_admitted.contains_key(&peer));
    let (up, rx) = session(
        peer,
        2,
        &[FAMILY, V6],
        Some(deny_prefixes_chain(&[case.denied])),
    );
    m.handle_update(up);
    m.handle_update(RibUpdate::PeerDown {
        peer,
        session_id: 0,
    });
    case.fleet.receivers[0] = rx;
    case.wire[0].clear();
    case.read();
    case.finish(false);
}

#[test]
fn post_selection_delta_cannot_spend_the_pending_sweep_record() {
    let mut case = Case::new(FAMILY, 0);
    case.fleet.manager.expire_selection_deferral();
    for _ in 0..POLLS {
        if !case.fleet.manager.owed_release_open(FAMILY) {
            break;
        }
        case.fleet.manager.advance_unicast_release();
        case.read();
    }
    assert!(!case.fleet.manager.owed_release_open(FAMILY));
    let peer = case.fleet.members[0];
    assert!(!case.fleet.manager.selection_resync_held(peer));
    case.fleet
        .manager
        .pending_group_admitted
        .set_test_peer_limit(0);
    case.change(vec![extra(FAMILY, 9)], &[]);
    assert!(
        case.fleet
            .manager
            .pending_group_admitted
            .contains_key(&peer)
    );
    case.finish(false);
}

#[test]
fn current_page_refusal_preserves_the_sibling_old_sweep() {
    let mut case = Case::with_holds(FAMILY, 0, &[FAMILY, V6]);
    let peer = case.fleet.members[0];
    case.change(vec![extra(FAMILY, 9)], &[]);
    case.fleet
        .manager
        .pending_group_admitted
        .set_test_peer_limit(0);
    case.fleet.manager.handle_update(eor(FIRST, 11, V6));
    for _ in 0..POLLS {
        let m = &mut case.fleet.manager;
        if !m.unicast_release_runnable() {
            break;
        }
        m.advance_unicast_release();
        case.read();
    }
    let m = &case.fleet.manager;
    assert!(m.selection_deferred(FAMILY));
    assert!(m.group_recovery_fallback(peer).is_some());
    assert!(m.pending_group_admitted.contains_key(&peer));
    assert!(m.held_policy_page(peer, 1).is_none());
    case.finish(false);
}

#[test]
fn refused_mover_parks_before_the_trailing_resync() {
    let mut case = Case::cohort(FAMILY, 0);
    let members = &case.fleet.members;
    let mover = members[0];
    let m = &mut case.fleet.manager;
    let source = m.grouped_member_of(mover).unwrap();
    let destination = m.grouped_member_of(members[1]).unwrap();
    m.pending_group_admitted.set_test_peer_limit(0);
    // The trailing resync can hit the same limit and mask an unrecorded
    // refusal. Check the cohort before that second attempt.
    let (applied, _) =
        m.apply_batched_group_transition_for_test(source, destination, &[mover, members[3]]);
    assert!(applied);
    assert_eq!(m.grouped_member_of(mover), Some(destination));
    assert!(m.dirty_peers.contains(&mover));
    assert_eq!(
        m.group_recovery_fallback(mover).unwrap().as_str(),
        "peer_limit"
    );
    assert!(m.held_policy_retry_parked(mover));
}

#[test]
fn refused_second_cohort_move_preserves_earlier_withdrawals() {
    for held in [FAMILY, V6] {
        for (permit, third) in [(false, false), (true, false), (false, true), (true, true)] {
            let mut case = Case::cohort(held, 0);
            let next = if permit {
                community_chain(NEW)
            } else {
                deny_prefixes_chain(&[case.denied])
            };
            case.fleet
                .manager
                .pending_group_admitted
                .set_test_peer_limit(0);
            assert_eq!(case.move_pair(&next), [] as [PeerId; 0]);
            let receipt = case
                .fleet
                .manager
                .authoritative_transition_receipts
                .last()
                .unwrap();
            assert_eq!(receipt.shared_members, 2);
            // Both lack space, but member 3 can use the original delta.
            assert_eq!(receipt.held_list_growth_refused, 2);
            assert_eq!(receipt.emits_degraded, 1);
            case.check_no_dirty_attempts();
            if third {
                let final_policy = if permit {
                    deny_prefixes_chain(&[case.denied])
                } else {
                    community_chain(CHANGED)
                };
                case.complete_move(&final_policy);
            }
            case.finish_except(
                (permit ^ third).then_some(if third { CHANGED } else { NEW }),
                None,
            );
        }
    }
}

#[test]
fn second_cohort_handback_keeps_the_first_sweep_on_the_source_until_retry() {
    for held in [FAMILY, V6] {
        let mut case = Case::cohort(held, 1100);
        let peer = case.fleet.members[0];
        let first = case.denied;
        let second = if held == V6 {
            Prefix::V6(Ipv6Prefix::new("2001:db8:54::".parse().unwrap(), 48))
        } else {
            make_indexed_route(0, SOURCE).prefix
        };
        let next = deny_prefixes_chain(&[first, second]);
        replace(&mut case.fleet.manager, &[case.fleet.members[2]], &next);
        case.read();
        let m = &mut case.fleet.manager;
        let source = m.grouped_member_of(peer);
        m.initial_member_replays.min_routes = Some(1);
        m.pending_group_admitted.set_test_peer_limit(0);
        assert!(m.loc_rib.len() >= m.initial_member_replay_min_routes());
        let pending = case.move_pair(&next);
        // The second member owes more than a page of held withdrawals, so it
        // cannot give up its record either.
        assert_eq!(pending, [peer, case.fleet.members[3]]);
        let m = &case.fleet.manager;
        let r = m.authoritative_transition_receipts.last().unwrap();
        assert_eq!(
            (
                r.deferred_members,
                r.emits_degraded,
                r.held_list_growth_refused
            ),
            (2, 2, 2)
        );
        assert_eq!(m.grouped_member_of(peer), source);
        assert!(!m.dirty_peers.contains(&peer));
        assert!(m.group_recovery_fallback(peer).is_none());
        assert!(m.pending_group_admitted.contains_key(&peer));
        case.check_no_dirty_attempts();

        let m = &mut case.fleet.manager;
        finish_paced_replacements(m, pending, &next);
        assert_ne!(m.grouped_member_of(peer), source);
        assert!(m.dirty_peers.contains(&peer));
        assert!(m.held_policy_retry_parked(peer));
        case.check_no_dirty_attempts();
        for key in [first, second] {
            assert!(case.wire[0].contains_key(&(key, 0)));
        }
        let events = case.finish_except(None, Some(second));
        for key in [first, second] {
            assert_eq!(events.iter().filter(|&&e| e == (false, key)).count(), 1);
        }
    }
}

#[test]
fn randomized_held_policy_writer_schedules() {
    for (seed, cohort) in (1..=200u32).flat_map(|seed| [(seed, false), (seed, true)]) {
        let held = if seed % 2 == 0 { FAMILY } else { V6 };
        let mut case = if cohort {
            Case::cohort(held, 0)
        } else {
            let mut case = Case::new(held, 0);
            case.miss();
            case
        };
        let mut state = seed;
        let mut permit = false;
        let peer = case.fleet.members[0];
        case.fleet
            .manager
            .pending_group_admitted
            .set_test_peer_limit(0);
        if cohort {
            assert_eq!(
                case.move_pair(&deny_prefixes_chain(&[case.denied])),
                [] as [PeerId; 0]
            );
        } else {
            case.retry();
        }
        for turn in 0..12 {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            // Vary the gate opening relative to the changes, including
            // deltas after selection opened but before this writer's sweep.
            if turn == seed % 16 {
                case.fleet.manager.handle_update(eor(FIRST, 11, held));
                case.read();
            }
            let row = extra(held, state >> 30);
            match (state >> 16) % 6 {
                0 | 1 => case.change(vec![row], &[]),
                2 => case.change(vec![], &[row.prefix]),
                3 => case.retry(),
                4 => {
                    let cap = if state & 1 == 0 { 0 } else { usize::MAX };
                    case.fleet
                        .manager
                        .pending_group_admitted
                        .set_test_peer_limit(cap);
                }
                _ => {
                    permit = !permit;
                    let policy = if permit {
                        community_chain(OLD)
                    } else {
                        deny_prefixes_chain(&[case.denied])
                    };
                    if cohort {
                        case.complete_move(&policy);
                    } else {
                        case.fleet
                            .manager
                            .apply_export_policy_replacements_synchronously(batch_replacements(
                                &[peer],
                                &policy,
                            ))
                            .unwrap();
                        case.read();
                    }
                }
            }
        }
        case.finish(permit);
    }
}

/// A client that owes the routes of its old policy and was sent a blackhole.
fn with_blackhole(families: &[Family]) -> (Case, (Prefix, u32)) {
    let mut case = Case::with_holds(FAMILY, 0, families);
    let rtbh = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 7), 32);
    let key = (Prefix::V4(rtbh), 0);
    super::super::super::super::gr_helper_stale_exempt::inject_rtbh(&mut case.fleet.manager, rtbh);
    case.read();
    assert!(case.wire[0].contains_key(&key));
    (case, key)
}

/// Inject a blackhole that wins over the learned route.
fn inject_over(case: &mut Case, mut route: Route) {
    set_peer(&mut route, PeerId::LOCAL);
    route.origin_type = crate::route::RouteOrigin::Local;
    route.attributes = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath { segments: vec![] }),
        PathAttribute::LocalPref(900),
        PathAttribute::Communities(vec![rustbgpd_wire::COMMUNITY_BLACKHOLE]),
    ]);
    let (reply, mut result) = oneshot::channel();
    case.fleet
        .manager
        .handle_update(RibUpdate::InjectRoute { route, reply });
    result.try_recv().unwrap().unwrap();
    case.read();
}

/// Delete the blackhole while the client's writer is full.
fn delete_behind_a_full_writer(case: &mut Case, key: (Prefix, u32)) {
    let writer = case.fleet.manager.outbound_peers[&case.fleet.members[0]].clone();
    while writer.try_send(OutboundRouteUpdate::default()).is_ok() {}
    delete_blackhole(case, key);
}

fn delete_blackhole(case: &mut Case, key: (Prefix, u32)) {
    let (reply, mut result) = oneshot::channel();
    case.fleet
        .manager
        .handle_update(RibUpdate::WithdrawInjected {
            prefix: key.0,
            path_id: key.1,
            allow_missing: false,
            owner: String::new(),
            override_owner: false,
            reply,
        });
    assert!(result.try_recv().unwrap().unwrap().removed);
}

fn fill_records(case: &mut Case) {
    case.fleet
        .manager
        .pending_group_admitted
        .set_test_peer_limit(0);
}

/// The client gets the withdrawal inside the hold. After that, its resync
/// waits for the old policy's routes again.
fn check_blackhole_leaves(mut case: Case, key: (Prefix, u32)) {
    case.read();
    assert!(case.wire[0].contains_key(&key), "the writer was full");
    for _ in 0..4 {
        case.retry();
    }
    assert!(case.fleet.manager.selection_deferred(FAMILY));
    assert!(!case.wire[0].contains_key(&key));
    case.check_no_dirty_attempts();
    case.finish(false);
}

#[test]
fn a_deleted_blackhole_leaves_a_client_whose_resync_is_refused() {
    let (mut case, key) = with_blackhole(&[FAMILY]);
    delete_behind_a_full_writer(&mut case, key);
    // The resync that names the deletion also has a route to announce.
    let added = extra(FAMILY, 0);
    case.expected.insert((added.prefix, 0));
    case.fleet.manager.handle_update(input(vec![added], &[]));
    drain_route_chunks(&mut case.fleet.manager);
    fill_records(&mut case);
    check_blackhole_leaves(case, key);
}

#[test]
fn a_deleted_blackhole_that_a_parked_client_missed_is_sent_again() {
    for slow in [false, true] {
        let (mut case, key) = with_blackhole(&[FAMILY]);
        case.miss();
        fill_records(&mut case);
        case.retry();
        let m = &mut case.fleet.manager;
        let peer = case.fleet.members[0];
        if slow {
            // A slow client leaves its group and keeps its record.
            let session_id = m.outbound_session_ids[&peer];
            m.handle_update(RibUpdate::PeerSlowState {
                peer,
                session_id,
                slow,
            });
        }
        assert_eq!(m.grouped_member_of(peer).is_none(), slow);
        assert!(m.held_policy_retry_parked(peer));
        delete_behind_a_full_writer(&mut case, key);
        check_blackhole_leaves(case, key);
    }
}

#[test]
fn a_refused_release_page_does_not_park_the_resync_of_a_deleted_blackhole() {
    let (mut case, key) = with_blackhole(&[FAMILY, V6]);
    // More routes than the slot that the withdrawal frees.
    case.change((6..10).map(|n| extra(FAMILY, n)).collect(), &[]);
    delete_behind_a_full_writer(&mut case, key);
    case.read();
    fill_records(&mut case);
    let peer = case.fleet.members[0];
    case.fleet.manager.handle_update(eor(FIRST, 11, V6));
    for _ in 0..POLLS {
        let m = &mut case.fleet.manager;
        if m.group_recovery_fallback(peer).is_some() || !m.unicast_release_runnable() {
            break;
        }
        m.advance_unicast_release();
    }
    assert!(case.fleet.manager.group_recovery_fallback(peer).is_some());
    // The next resync names the deletion. The page and the resync are both
    // refused then, and must not keep each other going.
    let mut resyncs = 0;
    for _ in 0..8 {
        let m = &mut case.fleet.manager;
        m.dirty_resync_cursor = None;
        m.resync_dirty_peers(true);
        resyncs += usize::from(m.dirty_resync_cursor == Some(peer));
        case.read();
        let m = &mut case.fleet.manager;
        m.recover_late_release_join();
        m.advance_unicast_release();
        case.read();
    }
    assert!(resyncs < 8, "the page and the resync take turns");
    assert!(case.fleet.manager.selection_deferred(FAMILY));
    assert!(!case.wire[0].contains_key(&key));
    case.finish(false);
}

/// The family is released, but the client's old routes are not withdrawn yet.
/// Its writer has room, and a learned route takes the blackhole's place.
#[test]
fn a_blackhole_that_a_learned_route_replaces_leaves_before_the_sweep() {
    let (mut case, key) = with_blackhole(&[FAMILY]);
    let mut learned = make_indexed_route(9, SOURCE);
    learned.prefix = key.0;
    case.change(vec![learned], &[]);
    case.fleet.manager.expire_selection_deferral();
    let peer = case.fleet.members[0];
    assert!(case.fleet.manager.held_policy_page(peer, 0).is_some());
    delete_blackhole(&mut case, key);
    case.read();
    assert!(!case.wire[0].contains_key(&key));
    case.finish(false);
}

/// A client owes rows of its old policy in IPv4 and its record is full. In
/// IPv6, which no hold covers, a learned route takes the place of a deleted
/// blackhole while the writer is full.
#[test]
fn a_blackhole_that_a_learned_route_replaces_leaves_a_client_whose_resync_is_refused() {
    for parked_first in [false, true] {
        let mut case = Case::new(FAMILY, 0);
        let peer = case.fleet.members[0];
        let learned = extra(FAMILY, 5);
        let key = (learned.prefix, 0);
        case.change(vec![learned.clone()], &[]);
        inject_over(&mut case, learned);
        if parked_first {
            case.miss();
            fill_records(&mut case);
            case.retry();
            assert!(case.fleet.manager.held_policy_retry_parked(peer));
        }
        // The next route finds no room in the record.
        delete_behind_a_full_writer(&mut case, key);
        case.fleet
            .manager
            .handle_update(input(vec![extra(FAMILY, 6)], &[]));
        drain_route_chunks(&mut case.fleet.manager);
        fill_records(&mut case);
        for _ in 0..6 {
            case.retry();
        }
        assert!(case.fleet.manager.selection_deferred(FAMILY));
        let row = case.wire[0].get(&key);
        assert!(
            row.is_none_or(|tags| !tags.contains(&rustbgpd_wire::COMMUNITY_BLACKHOLE)),
            "the client keeps the deleted blackhole, parked first {parked_first}"
        );
        case.expected.insert((extra(FAMILY, 6).prefix, 0));
        case.finish(false);
    }
}

/// One missed deletion gives a parked client one resync. The routes that found
/// no room do not repeat it.
#[test]
fn the_resync_of_a_missed_blackhole_runs_once() {
    let (mut case, key) = with_blackhole(&[FAMILY]);
    let peer = case.fleet.members[0];
    let tx = case.fleet.manager.outbound_peers[&peer].clone();
    let slots: Vec<_> = (0..tx.capacity())
        .map(|_| tx.clone().try_reserve_owned().unwrap())
        .collect();
    case.change((0..4).map(|n| extra(FAMILY, n)).collect(), &[]);
    drop(slots);
    fill_records(&mut case);
    case.retry();
    assert!(case.fleet.manager.held_policy_retry_parked(peer));
    delete_behind_a_full_writer(&mut case, key);
    case.read();
    case.retry();
    assert!(!case.wire[0].contains_key(&key));
    case.check_no_dirty_attempts();
    case.finish(false);
}

/// The deletion arrives while the other family is being released.
#[test]
fn a_blackhole_deleted_during_the_release_of_the_other_family_leaves_a_parked_client() {
    let (mut case, key) = with_blackhole(&[FAMILY, V6]);
    let peer = case.fleet.members[0];
    // Enough routes for a release of several turns.
    case.change((2..4_002).map(|n| extra(FAMILY, n)).collect(), &[]);
    // No room for another blackhole: its refusal parks the client.
    fill_records(&mut case);
    let second = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 8), 32);
    super::super::super::super::gr_helper_stale_exempt::inject_rtbh(
        &mut case.fleet.manager,
        second,
    );
    case.read();
    assert!(case.fleet.manager.held_policy_retry_parked(peer));
    case.fleet.manager.handle_update(eor(FIRST, 11, V6));
    for _ in 0..POLLS {
        if case.fleet.manager.unicast_release_partial() {
            break;
        }
        case.fleet.manager.advance_unicast_release();
        case.read();
    }
    let m = &case.fleet.manager;
    assert!(m.unicast_release_partial() && m.held_policy_retry_parked(peer));
    delete_blackhole(&mut case, key);
    case.read();
    for _ in 0..POLLS {
        let m = &mut case.fleet.manager;
        m.recover_late_release_join();
        if m.unicast_release_runnable() {
            m.advance_unicast_release();
        }
        m.resync_dirty_peers(true);
        case.read();
    }
    let m = &case.fleet.manager;
    assert!(!m.unicast_release_partial() && m.selection_deferred(FAMILY));
    assert!(
        !case.wire[0].contains_key(&key),
        "the client keeps the deleted blackhole"
    );
    delete_blackhole(&mut case, (Prefix::V4(second), 0));
    case.finish(false);
}

/// Other changes give a parked client no resync.
/// A slow client left its group. The other one is still in it.
#[test]
fn other_changes_do_not_resync_a_parked_client_that_was_sent_a_blackhole() {
    for slow in [false, true] {
        let (mut case, key) = with_blackhole(&[FAMILY]);
        case.miss();
        fill_records(&mut case);
        case.retry();
        let peer = case.fleet.members[0];
        let m = &mut case.fleet.manager;
        if slow {
            let session_id = m.outbound_session_ids[&peer];
            m.handle_update(RibUpdate::PeerSlowState {
                peer,
                session_id,
                slow: true,
            });
        }
        assert_eq!(m.grouped_member_of(peer).is_none(), slow);
        assert!(m.held_policy_retry_parked(peer));
        let writer = m.outbound_peers[&peer].clone();
        while writer.try_send(OutboundRouteUpdate::default()).is_ok() {}
        case.change(vec![extra(FAMILY, 7)], &[]);
        let mut resyncs = 0;
        for _ in 0..8 {
            let m = &mut case.fleet.manager;
            m.dirty_resync_cursor = None;
            m.resync_dirty_peers(true);
            resyncs += usize::from(m.dirty_resync_cursor == Some(peer));
            case.read();
        }
        assert_eq!(resyncs, 0, "slow {slow}");
        assert!(case.wire[0].contains_key(&key));
        delete_blackhole(&mut case, key);
        case.finish(false);
    }
}

/// The client itself announces the route that takes the blackhole's place, so
/// it gets the withdrawal and nothing in return.
#[test]
fn a_blackhole_that_the_clients_own_route_replaces_leaves_once() {
    for own_first in [false, true] {
        for parked_first in [false, true] {
            let mut case = Case::new(FAMILY, 0);
            let peer = case.fleet.members[0];
            let mut own = extra(FAMILY, 5);
            set_peer(&mut own, peer);
            let key = (own.prefix, 0);
            let session_id = case.fleet.manager.outbound_session_ids[&peer];
            let announce = |case: &mut Case| {
                let mut update = input(vec![own.clone()], &[]);
                if let RibUpdate::RoutesReceived {
                    peer: from,
                    session_id: id,
                    ..
                } = &mut update
                {
                    (*from, *id) = (peer, session_id);
                }
                case.fleet.manager.handle_update(update);
                drain_route_chunks(&mut case.fleet.manager);
                case.read();
            };
            if own_first {
                announce(&mut case);
                assert!(!case.wire[0].contains_key(&key) && case.wire[1].contains_key(&key));
            }
            inject_over(&mut case, own.clone());
            assert!(case.wire[0].contains_key(&key));
            if parked_first {
                case.miss();
                fill_records(&mut case);
                case.retry();
                assert!(case.fleet.manager.held_policy_retry_parked(peer));
            }
            delete_behind_a_full_writer(&mut case, key);
            case.read();
            assert!(case.wire[0].contains_key(&key), "the writer was full");
            case.change(vec![extra(FAMILY, 6)], &[]);
            if !own_first {
                announce(&mut case);
            }
            fill_records(&mut case);
            for _ in 0..6 {
                case.retry();
            }
            let context = format!("own route first {own_first}, parked first {parked_first}");
            assert!(case.fleet.manager.selection_deferred(FAMILY));
            assert!(!case.wire[0].contains_key(&key), "{context}");
            case.expected.insert(key);
            let events = case.finish_except(None, Some(key.0));
            let withdrawn = events.iter().filter(|&&e| e == (false, key.0)).count();
            assert_eq!(withdrawn, 1, "{context}");
        }
    }
}
