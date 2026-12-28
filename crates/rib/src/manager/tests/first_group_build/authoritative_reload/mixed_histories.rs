//! Mixed clients: compare each commit frontier with the synchronous group move.
use super::*;
use crate::loc_rib::TEST_PAGE_ROWS;
use crate::manager::first_group_build::authoritative_reload_build_pages;
use crate::manager::tests::outbound_prefix_limits::fill_writer;
use crate::manager::tests::paced_fallbacks;
use crate::route::{VpnRibRoute, VpnRibRouteKey};
use rustbgpd_wire::RtcNlri;

const MIXED: [(Afi, Safi); 2] = [DUAL[0], (Afi::Ipv4, Safi::MplsVpn)];

#[derive(Debug, PartialEq, Eq, Default)]
struct Changes {
    uc: Deltas,
    rtc: BTreeMap<RtcNlri, Vec<Delta>>,
    vpn: HashMap<VpnRibRouteKey, Vec<(Delta, Vec<MplsLabelEntry>)>>,
    markers: Vec<(Afi, Safi)>,
}

// Compare every row in order within a key, independent of hash order and packing.
fn changes(rx: &mut Feed) -> Changes {
    let mut seen = Changes::default();
    while let Ok(update) = rx.try_recv().map(delivered) {
        seen.markers.extend(update.end_of_rib.iter().copied());
        let own = |peer| update.announce_source_exclusion == Some(peer);
        for key in &update.rtc_withdraw {
            seen.rtc.entry(key.nlri).or_default().push(Delta::Withdraw);
        }
        for row in &update.rtc_announce {
            seen.rtc.entry(row.nlri).or_default().push(Delta::Announce(
                row.peer,
                row.next_hop,
                Arc::clone(&row.attributes),
            ));
        }
        for &(prefix, path) in update.unicast_withdrawals() {
            assert_eq!(path, 0);
            seen.uc.entry(prefix).or_default().push(Delta::Withdraw);
        }
        for row in update.announce.iter().filter(|r| !own(r.peer)) {
            assert_eq!(row.path_id, 0);
            seen.uc.entry(row.prefix).or_default().push(Delta::Announce(
                row.peer,
                row.next_hop,
                Arc::clone(&row.attributes),
            ));
        }
        for key in &update.vpn_withdraw {
            seen.vpn
                .entry(key.clone())
                .or_default()
                .push((Delta::Withdraw, vec![]));
        }
        for row in update.vpn_announce.iter().filter(|r| !own(r.peer)) {
            seen.vpn.entry(row.key()).or_default().push((
                Delta::Announce(row.peer, row.next_hop, Arc::clone(&row.attributes)),
                row.nlri.labels.clone(),
            ));
        }
    }
    seen
}

struct Side {
    manager: RibManager,
    tx: mpsc::Sender<RibUpdate>,
    feeds: Vec<Feed>,
    rtc: bool,
    held: Vec<BTreeMap<String, Row>>, // By client, for `look`.
}

type Row = (u32, Vec<u32>);

fn unicast_row(r: &Route) -> (String, Row) {
    let key = format!("{:?}", (r.prefix, r.path_id));
    (key, (r.local_pref(), r.communities().to_vec()))
}

fn vpn_row(r: &VpnRibRoute) -> (String, Row) {
    let pref = r.local_pref_attr().unwrap();
    (format!("{:?}", r.key()), (pref, r.communities().to_vec()))
}

/// A change by the source, or by one of the clients that move.
fn vpn_edit(from: u8, key: u8, lp: Option<u32>, label: u32) -> RibUpdate {
    let (peer, address, session_id) = match from {
        0 => (peer_v4(SOURCE), SOURCE, 0),
        n => (receiver(n), MEMBER(n), 1),
    };
    let mut row = make_vpn_rib_route(address, key, label, lp.unwrap_or(100));
    let targets = vec![rt(100 + u16::from(key) % 2)];
    AttrSet::edit(&mut row.attributes, |attrs| {
        attrs.push(PathAttribute::ExtendedCommunities(targets));
    });
    let (announced, withdrawn) = if lp.is_some() {
        (vec![row], vec![])
    } else {
        (vec![], vec![row.key()])
    };
    RibUpdate::VpnRoutesReceived {
        peer,
        session_id,
        announced,
        withdrawn,
    }
}

fn replacements(target: &PolicyChain) -> Vec<PeerExportPolicyReplacement> {
    MOVERS
        .map(|n| PeerExportPolicyReplacement {
            peer: receiver(n),
            original_registration: None,
            export_policy: Some(target.share()),
        })
        .into()
}

fn interest(n: u8, old: u16, new: u16) -> RibUpdate {
    let row = |admin| make_rtc_rib_route(MEMBER(n), admin, 100);
    let tags = |mask: u16| {
        (0..2)
            .filter(move |bit| mask & (1 << bit) != 0)
            .map(|bit| 100 + bit)
    };
    RibUpdate::RtcRoutesReceived {
        peer: receiver(n),
        session_id: 1,
        announced: tags(new & !old).map(row).collect(),
        withdrawn: tags(old & !new).map(|tag| row(tag).key()).collect(),
    }
}

impl Side {
    fn new(rtc: bool, masks: [u16; 2]) -> Self {
        let (mut manager, tx, _) = fixture(0);
        manager.cluster_id = Some(OTHER);
        let mut side = Self {
            manager,
            tx,
            feeds: vec![],
            rtc,
            held: vec![],
        };
        for n in MOVERS {
            let up = side.connect(n, OLD);
            side.manager.handle_update(up);
        }
        let rows = (0..10)
            .map(|i| route(prefixes(i)[0], SOURCE, 100 + 15 * u32::from(i % 8)))
            .collect();
        side.manager
            .handle_update(test_routes_received(peer_v4(SOURCE), rows));
        for (i, lp) in [100, 140, 170, 210].into_iter().enumerate() {
            side.manager
                .handle_update(vpn_edit(0, u8::try_from(i + 1).unwrap(), Some(lp), 100));
        }
        // Clients that are the source of a route and hold another's too.
        for (key, lp) in (2..).zip([110, 150, 180, 220, 120, 160]) {
            for from in MOVERS {
                let edit = vpn_edit(from, key + from, Some(lp + u32::from(from)), 200);
                side.manager.handle_update(edit);
            }
        }
        if rtc {
            side.manager.handle_update(RibUpdate::RtcRoutesReceived {
                peer: peer_v4(SOURCE),
                session_id: 0,
                announced: vec![
                    make_rtc_rib_route(SOURCE, 100, 180),
                    make_rtc_rib_route(SOURCE, 101, 120),
                ],
                withdrawn: vec![],
            });
            for (n, mask) in MOVERS.into_iter().zip(masks) {
                side.manager.handle_update(interest(n, 0, mask));
                side.manager.handle_update(RibUpdate::EndOfRib {
                    peer: receiver(n),
                    session_id: 1,
                    afi: Afi::Ipv4,
                    safi: Safi::RtConstrain,
                });
            }
        }
        side.settle();
        side
    }

    fn connect(&mut self, n: u8, tag: u32) -> RibUpdate {
        let (out, feed) = mpsc::channel(64);
        self.feeds.push(feed);
        let mut up = test_peer_up(receiver(n), 1, out);
        let RibUpdate::PeerUp {
            is_ebgp,
            route_reflector_client,
            sendable_families,
            export_policy,
            ..
        } = &mut up
        else {
            unreachable!()
        };
        *is_ebgp = false;
        *route_reflector_client = true;
        *sendable_families = MIXED.to_vec();
        if self.rtc {
            sendable_families.push((Afi::Ipv4, Safi::RtConstrain));
        }
        *export_policy = Some(policy(tag));
        up
    }

    fn settle(&mut self) {
        let manager = &mut self.manager;
        drain_route_chunks(manager);
        drain_source_departure(manager);
        while manager.optional_destination_retirement_active() {
            manager.advance_optional_destination_retirement();
        }
        super::super::finish(manager);
        while manager.advance_denial_scans() {}
    }

    fn compare(&mut self, reference: &mut Self, seed: u64, step: &str) {
        assert_eq!(self.feeds.len(), reference.feeds.len());
        let (actual, expected) = (&self.manager, &reference.manager);
        for (i, (feed, other)) in self.feeds.iter_mut().zip(&mut reference.feeds).enumerate() {
            let peer = receiver(u8::try_from(i + 1).unwrap());
            let delta = changes(feed);
            assert_eq!(delta, changes(other), "seed {seed} {step}: wire {peer}");
            if self.rtc && i < 2 && step == "commit" {
                assert_eq!(delta.rtc[&RtcNlri::DEFAULT].len(), 1);
                assert!(delta.rtc.keys().any(|key| !key.is_default()));
            }
            assert_eq!(
                retained_policy_rejection_keys(actual, peer),
                retained_policy_rejection_keys(expected, peer),
                "seed {seed} {step}: denials {peer}"
            );
            assert_eq!(
                actual.neighbor_rib_snapshot(peer).policy_stats,
                expected.neighbor_rib_snapshot(peer).policy_stats,
                "seed {seed} {step}: policy stats {peer}"
            );
            assert_eq!(
                actual.export_policy_for(peer).map(bank),
                expected.export_policy_for(peer).map(bank),
                "seed {seed} {step}: hits {peer}"
            );
            assert_eq!(
                actual.grouped_vpn_advertised_lens(peer),
                expected.grouped_vpn_advertised_lens(peer),
                "seed {seed} {step}: VPN counts {peer}"
            );
        }
    }

    /// Read every client. End-of-RIB follows each route that the policy
    /// permits, and a client that is not pending holds only what its policy
    /// sends now. Counts the clients that hold something else.
    fn look(&mut self) -> usize {
        let m = &self.manager;
        let (mut pending, mut behind) = (0, 0);
        self.held.resize_with(self.feeds.len(), BTreeMap::new);
        for (n, (feed, held)) in (1..).zip(self.feeds.iter_mut().zip(&mut self.held)) {
            let peer = receiver(n);
            let on = |tag: &u32| m.export_policy_for(peer) == Some(&policy(*tag));
            let tag = [OLD, NEW, THIRD].into_iter().find(on).unwrap();
            while let Ok(update) = feed.try_recv().map(delivered) {
                let gone = update.unicast_withdrawals().map(|k| format!("{k:?}"));
                let gone = gone.chain(update.vpn_withdraw.iter().map(|k| format!("{k:?}")));
                gone.for_each(|key| drop(held.remove(&key)));
                let own = |from| update.announce_source_exclusion == Some(from);
                held.extend(update.announce.iter().map(unicast_row));
                let rows = update.vpn_announce.iter().filter(|r| !own(r.peer));
                held.extend(rows.map(vpn_row));
                let mut due = vec![];
                if update.end_of_rib.contains(&MIXED[0]) {
                    due.extend(m.loc_rib.iter().map(unicast_row));
                }
                if update.end_of_rib.contains(&MIXED[1]) {
                    let rows = m.loc_rib.iter_vpn().filter(|r| r.peer != peer);
                    due.extend(rows.map(vpn_row));
                }
                due.retain(|(key, row)| row.0 < cutoff(tag) && !held.contains_key(key));
                // The first clients joined before the routes were there.
                assert!(
                    MOVERS.contains(&n) || due.is_empty(),
                    "End-of-RIB to {peer} before {due:?}"
                );
            }
            let waits = m.neighbor_rib_snapshot(peer).outbound_resync.pending;
            let current = |row: &Row| row.0 < cutoff(tag) && row.1 == [tag];
            let clean = held.values().all(current);
            assert!(waits || clean, "{peer} converged with {held:?}");
            pending += usize::from(waits);
            behind += usize::from(!clean);
        }
        assert_eq!(m.outbound_convergence().pending_peers, pending);
        behind
    }

    fn turn(&mut self) -> usize {
        let m = &mut self.manager;
        drain_route_chunks(m);
        m.wake_initial_member_replay();
        m.advance_pending_initial_registration();
        m.resync_dirty_peers_bounded();
        self.look()
    }

    fn full_step(&mut self, tag: u32, undo: bool) {
        let moves = replacements(&policy(tag));
        if undo {
            self.manager
                .restore_export_policy_replacements_synchronously(moves)
                .unwrap();
        } else {
            self.manager
                .apply_export_policy_replacements_synchronously(moves)
                .unwrap();
        }
        self.settle();
    }

    fn commit(&mut self, mut reply: Reply, blocked: Option<PeerId>, target: &PolicyChain) {
        let manager = &mut self.manager;
        let old = manager.grouped_member_of(receiver(1)).unwrap();
        let permits = blocked.map(|peer| fill_writer(manager, peer));
        let before = authoritative_reload_build_pages();
        for _ in 0..128 {
            if !manager.accepted_reload_build() {
                break;
            }
            manager.advance_first_group_build();
        }
        assert!(authoritative_reload_build_pages() > before);
        if let Some(peer) = blocked {
            let Reply::Forward(mut reply) = reply else {
                unreachable!()
            };
            assert_eq!(reply.try_recv().unwrap().unwrap(), [peer]);
            assert_eq!(manager.grouped_member_of(peer), Some(old));
            assert_eq!(manager.export_policy_for(peer), Some(&policy(OLD)));
            drop(permits);
            let mut retry = replacements(target);
            retry.retain(|r| r.peer == peer);
            assert_eq!(
                manager
                    .apply_paced_export_policies(retry, None, false)
                    .unwrap()
                    .applied,
                1
            );
        } else {
            assert!(reply.received());
        }
        self.settle();
    }
}

fn unicast_edit(prefix: Prefix, pref: Option<u32>) -> RibUpdate {
    let mut msg = test_routes_received(peer_v4(SOURCE), vec![]);
    let RibUpdate::RoutesReceived {
        announced,
        withdrawn,
        ..
    } = &mut msg
    else {
        unreachable!()
    };
    if let Some(pref) = pref {
        announced.push(route(prefix, SOURCE, pref));
    } else {
        withdrawn.push((prefix, 0));
    }
    msg
}

pub(super) fn draws(seed: u64) -> impl FnMut(u16) -> u16 {
    let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0x5775;
    move |n| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        u16::try_from(state % u64::from(n)).unwrap()
    }
}

fn history(seed: u64, rtc: bool) {
    let mut draw = draws(seed);
    let masks = if rtc { [draw(4), draw(4)] } else { [0; 2] };
    let (mut paged, mut reference) = (Side::new(rtc, masks), Side::new(rtc, masks));
    paged.compare(&mut reference, seed, "setup");
    let (first, second) = if draw(2) == 0 {
        (NEW, THIRD)
    } else {
        (THIRD, NEW)
    };
    let target = policy(first);
    let (op, reply) = command(&target, false, 2);
    paged.manager.handle_update(op);
    assert!(paged.manager.accepted_reload_build());
    for _ in 0..=draw(2) {
        paged.manager.advance_first_group_build();
        let prefix = prefixes(draw(12))[0];
        let pref = 90 + u32::from(draw(140));
        let pref = (draw(3) != 0).then_some(pref);
        let edit = || unicast_edit(prefix, pref);
        paged.tx.try_send(edit()).unwrap();
        let input = paged
            .manager
            .try_recv_primary()
            .expect("unicast during build");
        paged.manager.handle_update(input);
        reference.manager.handle_update(edit());
        for side in [&mut paged, &mut reference] {
            drain_route_chunks(&mut side.manager);
            while side.manager.advance_denial_scans() {}
        }
        paged.compare(&mut reference, seed, "old");
    }
    let event = draw(if rtc { 10 } else { 8 });
    let key = u8::try_from(1 + draw(6)).unwrap();
    let lp = (event != 0).then(|| 90 + u32::from(draw(140)));
    let label = 100 + u32::from(draw(50));
    let from = u8::try_from(draw(3)).unwrap();
    let client = receiver(1 + u8::try_from(draw(2)).unwrap());
    let next = if event == 6 { OLD } else { second };
    let member = u8::try_from(draw(2)).unwrap();
    let old = masks[usize::from(member)];
    let new = (old + 1 + draw(3)) % 4;
    let queued = |side: &mut Side| match event {
        0..=2 => (vpn_edit(from, key + 2, lp, label), None),
        3 => (side.connect(3, first), None),
        4 => (
            RibUpdate::PeerDown {
                peer: client,
                session_id: 1,
            },
            None,
        ),
        5 | 6 => {
            let (op, reply) = command(&policy(next), next == OLD, 2);
            (op, Some(reply))
        }
        8 | 9 => (interest(member + 1, old, new), None),
        _ => (
            RibUpdate::PeerDown {
                peer: peer_v4(SOURCE),
                session_id: 0,
            },
            None,
        ),
    };
    let (op, next_reply) = queued(&mut paged);
    paged.tx.try_send(op).unwrap();
    assert!(
        paged.manager.try_recv_primary().is_none(),
        "seed {seed}: event {event} passed reload"
    );
    let blocked = (draw(5) == 0).then_some(client);
    paged.commit(reply, blocked, &target);
    reference.full_step(first, false);
    // A queued join has no initial wire until its PeerUp is replayed.
    let (other, _) = queued(&mut reference);
    paged.compare(&mut reference, seed, "commit");
    let held = paged
        .manager
        .take_first_group_deferred_intent()
        .or_else(|| paged.manager.try_recv_primary())
        .expect("queued input");
    paged.manager.handle_update(held);
    if let Some(reply) = next_reply {
        paged.commit(reply, None, &policy(next));
        reference.full_step(next, next == OLD);
    } else {
        reference.manager.handle_update(other);
        paged.settle();
        reference.settle();
    }
    paged.compare(&mut reference, seed, "after queued input");
}

#[test]
fn mixed_vpn_authoritative_reload_histories_match_synchronous_oracle() {
    let histories = std::env::var("RUSTBGPD_MIXED_RELOAD_HISTORIES")
        .map_or(32, |value| value.parse::<u64>().unwrap());
    let old = TEST_PAGE_ROWS.replace(2);
    for seed in 0..histories {
        history(seed, false);
        history(seed, true);
    }
    TEST_PAGE_ROWS.set(old);
    eprintln!("{histories} mixed VPN reload histories each with and without RTC");
}

fn handed_back(manager: &RibManager) -> f64 {
    let all = paced_fallbacks(&manager.metrics).into_iter();
    all.filter(|f| f.0 == "authoritative_cohort")
        .map(|f| f.2)
        .sum()
}

/// Clients join and reload behind full writers. Fails when End-of-RIB does not
/// wait for the first table, and when a client that owes a resync does not
/// count as pending. When End-of-RIB does not wait for a resync, the assertion
/// in `eor_hold.rs` fails here.
#[test]
fn mixed_reloads_tell_what_clients_still_hold() {
    let old = TEST_PAGE_ROWS.replace(2);
    let mut behind = 0;
    for seed in 0..64 {
        eprintln!("seed {seed}");
        let mut draw = draws(seed);
        let mut side = Side::new(false, [0; 2]);
        side.manager.initial_member_replays.min_routes = (draw(2) == 0).then_some(1);
        for (tag, next) in [(OLD, NEW), (NEW, THIRD), (THIRD, OLD)] {
            let n = u8::try_from(side.feeds.len() + 1).unwrap();
            let up = side.connect(n, tag);
            side.manager.handle_update(up);
            let mut full = fill_writer(&side.manager, receiver(n));
            full.truncate(full.len().saturating_sub(draw(5).into()));
            behind += (0..draw(6)).map(|_| side.turn()).sum::<usize>();
            let mover = receiver(1 + u8::try_from(draw(2)).unwrap());
            full.extend(fill_writer(&side.manager, mover));
            let (op, Reply::Forward(mut reply)) = command(&policy(next), false, n) else {
                unreachable!()
            };
            side.manager.handle_update(op);
            let paged = side.manager.accepted_reload_build();
            let (before, mut live) = (handed_back(&side.manager), 0);
            while side.manager.first_group_build.is_some() {
                let m = &mut side.manager;
                let replays = (1..=n).filter(|&n| m.is_initial_member_replay(receiver(n)));
                live = replays.count();
                m.advance_first_group_build();
                behind += side.look();
            }
            let mut left = reply.try_recv().unwrap().unwrap();
            // A client in its first table goes on there, so it is no fallback.
            let counted = handed_back(&side.manager) - before;
            assert!(
                !paged || Some(counted) == u32::try_from(left.len() - live).ok().map(f64::from),
                "{counted} of {left:?}"
            );
            // These move although their writers stay full.
            while !left.is_empty() {
                behind += side.turn();
                let mut retry = replacements(&policy(next));
                retry.retain(|r| left.contains(&r.peer));
                let done = side.manager.apply_paced_export_policies(retry, None, false);
                left = done.unwrap().pending;
            }
            for _ in 0..draw(4) {
                let gone = unicast_edit(prefixes(draw(10))[0], None);
                side.manager.handle_update(gone);
                behind += side.turn();
            }
            full.clear();
            behind += (0..64).map(|_| side.turn()).sum::<usize>();
            assert_eq!(side.look(), 0);
        }
    }
    TEST_PAGE_ROWS.set(old);
    assert!(behind > 100, "clients were behind only {behind} times");
}
