//! Cold authoritative replacement: physical actor polls and the synchronous export oracle.
mod flowspec;
mod flowspec_histories;
mod flowspec_work;
mod grouped_limit_work;
mod hold_work;
mod memo_capacity;
mod mixed_events;
mod mixed_histories;
mod mixed_work;
mod timer_order;

use std::future::{Future, poll_fn};

use super::*;
use crate::manager::tests::update_groups::{community_chain, deny_statement};
use crate::update::{PeerExportPolicyReplacement, PeerExportPolicyRestoreReceipt, RibCommandError};
use rustbgpd_policy::PolicyChain;

const OLD: u32 = 0xFDE8_000B;
const NEW: u32 = 0xFDE8_000C;
const THIRD: u32 = 0xFDE8_000D;
const PAGE: usize = crate::loc_rib::REGISTRATION_PAGE_SIZE;
const MOVERS: [u8; 2] = [1, 2];

fn cutoff(tag: u32) -> u32 {
    if tag == NEW { 150 } else { 200 }
}

fn policy(tag: u32) -> PolicyChain {
    let mut policies = community_chain(tag).policies;
    let mut deny = deny_statement(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0));
    deny.prefix = None;
    deny.match_local_pref_ge = Some(cutoff(tag));
    policies[0].policy.entries.insert(0, deny);
    PolicyChain::from_named(policies)
}

type Feed = mpsc::Receiver<OutboundRouteUpdate>;
type Wire = BTreeMap<Prefix, (PeerId, u32, Vec<u32>)>;

// Envelope grouping and ordering of distinct prefixes may differ across hash seeds.
// Retain every announcement, withdrawal and their per-prefix order.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Delta {
    Withdraw,
    Announce(PeerId, IpAddr, Arc<crate::attr_set::AttrSet>),
}

type Deltas = BTreeMap<Prefix, Vec<Delta>>;

fn fold(rx: &mut Feed, wire: &mut Wire) -> Deltas {
    let mut deltas = Deltas::new();
    while let Ok(update) = rx.try_recv().map(delivered) {
        for &(prefix, path_id) in update.unicast_withdrawals() {
            assert_eq!(path_id, 0);
            wire.remove(&prefix);
            deltas.entry(prefix).or_default().push(Delta::Withdraw);
        }
        for row in update.announce.iter() {
            assert_eq!(row.path_id, 0);
            deltas.entry(row.prefix).or_default().push(Delta::Announce(
                row.peer,
                row.next_hop,
                Arc::clone(&row.attributes),
            ));
            wire.insert(
                row.prefix,
                (row.peer, row.local_pref(), row.communities().to_vec()),
            );
        }
    }
    deltas
}

struct Fleet {
    manager: RibManager,
    tx: mpsc::Sender<RibUpdate>,
    feeds: Vec<Feed>,
    wire: Vec<Wire>,
    last_deltas: Vec<Deltas>,
}

impl Fleet {
    fn new(rows: u16, sparse: bool, initial_tag: u32) -> Self {
        Self::with_members(rows, sparse, initial_tag, 2)
    }

    fn with_members(rows: u16, sparse: bool, initial_tag: u32, members: u8) -> Self {
        let (manager, tx, feeds) = Self::connect_members(rows, sparse, initial_tag, members);
        let mut f = Self {
            manager,
            tx,
            feeds,
            wire: vec![Wire::new(); usize::from(members)],
            last_deltas: Vec::new(),
        };
        f.read();
        let accepted = f
            .manager
            .loc_rib
            .iter()
            .filter(|r| r.local_pref() < cutoff(initial_tag))
            .count();
        assert!(f.wire.iter().all(|view| view.len() == accepted));
        f
    }

    fn connect_members(
        rows: u16,
        sparse: bool,
        initial_tag: u32,
        members: u8,
    ) -> (RibManager, mpsc::Sender<RibUpdate>, Vec<Feed>) {
        let (mut manager, tx, _) = fixture(0);
        manager.first_group_build_min_routes = usize::MAX;
        let all = (0..rows)
            .map(|i| {
                let pref = if i % 11 == 0 {
                    220
                } else if i % 5 == 0 {
                    170
                } else {
                    100
                };
                route(prefixes(i)[0], SOURCE, pref)
            })
            .collect();
        manager.handle_update(test_routes_received(peer_v4(SOURCE), all));
        drain_route_chunks(&mut manager);
        if sparse {
            let mut update = test_routes_received(peer_v4(SOURCE), vec![]);
            let RibUpdate::RoutesReceived { withdrawn, .. } = &mut update else {
                unreachable!()
            };
            withdrawn.extend(
                (0..rows)
                    .filter(|i| i % 2 != 0)
                    .map(|i| (prefixes(i)[0], 0)),
            );
            manager.handle_update(update);
            drain_route_chunks(&mut manager);
        }
        let mut feeds = Vec::new();
        for n in 1..=members {
            let peer = receiver(n);
            manager.handle_update(RibUpdate::SetPeerRsControl {
                peer,
                session_id: 1,
                rs_control_asn: Some(64512),
            });
            let (out, rx) = mpsc::channel(128);
            let mut up = test_peer_up(peer, 1, out);
            let RibUpdate::PeerUp { export_policy, .. } = &mut up else {
                unreachable!()
            };
            *export_policy = Some(policy(initial_tag));
            manager.handle_update(up);
            assert_eq!(manager.peer_rs_control[&peer], 64512);
            feeds.push(rx);
        }
        assert_eq!(
            manager.grouped_member_of(receiver(1)),
            manager.grouped_member_of(receiver(2))
        );
        (manager, tx, feeds)
    }

    fn read(&mut self) {
        self.last_deltas = self
            .feeds
            .iter_mut()
            .zip(&mut self.wire)
            .map(|(rx, wire)| fold(rx, wire))
            .collect();
    }
}

enum Reply {
    Forward(oneshot::Receiver<Result<Vec<PeerId>, RibCommandError>>),
    Restore(
        oneshot::Receiver<Result<Vec<PeerExportPolicyRestoreReceipt>, RibCommandError>>,
        u8,
    ),
}

impl Reply {
    // A shared forward leaves no residuals. Mandatory restore acknowledges each
    // member in reverse application order; neither outcome can pass on fallback.
    fn received(&mut self) -> bool {
        use oneshot::error::TryRecvError::Empty;
        match self {
            Self::Forward(rx) => match rx.try_recv() {
                Ok(Ok(deferred)) => assert!(deferred.is_empty(), "{deferred:?}"),
                Err(Empty) => return false,
                other => panic!("unexpected forward reply {other:?}"),
            },
            Self::Restore(rx, members) => match rx.try_recv() {
                Ok(Ok(actual)) => assert_eq!(
                    actual,
                    (1..=*members)
                        .rev()
                        .map(|n| PeerExportPolicyRestoreReceipt::Restored {
                            peer: receiver(n),
                            original_matched: false
                        })
                        .collect::<Vec<_>>()
                ),
                Err(Empty) => return false,
                other => panic!("unexpected restore reply {other:?}"),
            },
        }
        true
    }
}

fn command(target: &PolicyChain, restore: bool, members: u8) -> (RibUpdate, Reply) {
    // The live candidate bank is observable even while the staged policy is private.
    let replacements = (1..=members)
        .map(|n| PeerExportPolicyReplacement {
            original_registration: None,
            peer: receiver(n),
            export_policy: Some(target.share()),
        })
        .collect();
    if restore {
        let (reply, rx) = oneshot::channel();
        (
            RibUpdate::RestorePeerExportPoliciesAuthoritatively {
                replacements,
                reply,
            },
            Reply::Restore(rx, members),
        )
    } else {
        let (reply, rx) = oneshot::channel();
        (
            RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                replacements,
                reply,
            },
            Reply::Forward(rx),
        )
    }
}

#[test]
fn mixed_reload_refusal_keeps_both_families_on_old_until_retry() {
    use crate::manager::tests::{
        exportability::MockExactExportEncoder, outbound_prefix_limits::fill_writer,
    };
    use crate::update::ExactExportKey;

    for reject in [false, true] {
        let (mut manager, _tx, _) = fixture(4);
        manager.cluster_id = Some(OTHER);
        let peer = receiver(1);
        let encoder = MockExactExportEncoder::accepting(1);
        manager.handle_update(RibUpdate::SetPeerExportEncoder {
            peer,
            session_id: 1,
            encoder: encoder.clone(),
        });
        let families = [DUAL[0], (Afi::Ipv4, Safi::MplsVpn)];
        let mut refused = join(&mut manager, peer, 1, &families);
        let mut ready = join(&mut manager, receiver(2), 1, &families);
        let row = make_vpn_rib_route(SOURCE, 1, 100, 120);
        manager.handle_update(RibUpdate::VpnRoutesReceived {
            peer: peer_v4(SOURCE),
            session_id: 0,
            announced: vec![row.clone()],
            withdrawn: vec![],
        });
        drain_route_chunks(&mut manager);
        for feed in [&mut refused, &mut ready] {
            while feed.try_recv().is_ok() {}
        }
        let old = manager.vpn_grouped_member_of(peer).unwrap();
        let next = community_chain(NEW);
        let (op, Reply::Forward(mut reply)) = command(&next, false, 2) else {
            unreachable!()
        };
        manager.handle_update(op);
        assert!(manager.accepted_reload_build());
        let permits = if reject {
            encoder.set_profile(2, [ExactExportKey::Vpn(row.key())]);
            Vec::new()
        } else {
            let mut permits = fill_writer(&manager, peer);
            drop(permits.pop().unwrap());
            permits
        };
        for _ in 0..64 {
            if !manager.accepted_reload_build() {
                break;
            }
            manager.advance_first_group_build();
        }
        assert_eq!(reply.try_recv().unwrap().unwrap(), [peer]);
        assert_eq!(manager.vpn_grouped_member_of(peer), Some(old));
        assert!(manager.export_policy_for(peer).is_none());
        assert!(refused.is_empty());
        assert_eq!(ready.try_recv().unwrap().announce.len(), 4);
        let vpn = ready.try_recv().unwrap();
        assert_eq!(vpn.vpn_announce.len(), 1);
        assert!(vpn.vpn_announce[0].communities().contains(&NEW));
        assert!(ready.is_empty());

        drop(permits);
        encoder.set_profile(3, []);
        manager
            .apply_paced_export_policies(
                vec![PeerExportPolicyReplacement {
                    peer,
                    export_policy: Some(next),
                    original_registration: None,
                }],
                None,
                false,
            )
            .unwrap();
        let mut sent = (0, 0);
        while let Ok(update) = refused.try_recv().map(delivered) {
            assert_eq!(update.vpn_withdraw, []);
            assert_eq!(update.unicast_withdrawals().count(), 0);
            assert!(
                update
                    .announce
                    .iter()
                    .all(|r| r.communities().contains(&NEW))
            );
            assert!(
                update
                    .vpn_announce
                    .iter()
                    .all(|r| r.communities().contains(&NEW))
            );
            sent.0 += update.announce.len();
            sent.1 += update.vpn_announce.len();
        }
        assert_eq!(sent, (4, 1));
        assert_eq!(
            manager.vpn_grouped_member_of(peer),
            manager.vpn_grouped_member_of(receiver(2))
        );
        assert!(ready.is_empty());
    }
}

#[test]
fn mixed_reload_excludes_own_vpn_announcements_and_withdrawals() {
    let (mut manager, _tx, _) = fixture(4);
    manager.cluster_id = Some(OTHER);
    let families = [DUAL[0], (Afi::Ipv4, Safi::MplsVpn)];
    let mut feeds = MOVERS.map(|n| join(&mut manager, receiver(n), 1, &families));
    let rows = MOVERS.map(|n| {
        let keep = make_vpn_rib_route(MEMBER(n), n, 100, 100);
        let deny = make_vpn_rib_route(MEMBER(n), n + 10, 100, 170);
        manager.handle_update(RibUpdate::VpnRoutesReceived {
            peer: receiver(n),
            session_id: 1,
            announced: vec![keep.clone(), deny.clone()],
            withdrawn: vec![],
        });
        drain_route_chunks(&mut manager);
        (keep.key(), deny.key())
    });
    for feed in &mut feeds {
        let mut sent = 0;
        while let Ok(update) = feed.try_recv().map(delivered) {
            sent += update.vpn_announce.len();
        }
        assert_eq!(sent, 2);
    }
    let old = manager.vpn_grouped_member_of(receiver(1)).unwrap();
    let (op, mut reply) = command(&policy(NEW), false, 2);
    manager.handle_update(op);
    assert!(manager.accepted_reload_build());
    while manager.accepted_reload_build() {
        manager.advance_first_group_build();
    }
    assert!(reply.received());
    assert_eq!(manager.transition_source_retiring(), Some(old));
    for (feed, (keep, deny)) in feeds.iter_mut().zip(rows.into_iter().rev()) {
        assert_eq!(feed.try_recv().unwrap().announce.len(), 4);
        let update = feed.try_recv().unwrap();
        assert_eq!(update.vpn_withdraw, [deny]);
        let own = update.announce_source_exclusion.unwrap();
        let sent: Vec<_> = update
            .vpn_announce
            .iter()
            .filter(|r| r.peer != own)
            .collect();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].key(), keep);
        assert!(sent[0].communities().contains(&NEW));
        assert!(feed.is_empty());
    }
    while manager.optional_destination_retirement_active() {
        manager.advance_optional_destination_retirement();
    }
    assert!(!manager.group_ribs.contains_key(&old));
}

/// Clients with equal interest share one comparison. It must use the
/// received targets, and count each client's own rows apart by family.
#[test]
fn mixed_reload_matches_received_targets_and_counts_each_family() {
    let (mut manager, _tx, _) = fixture(4);
    manager.cluster_id = Some(OTHER);
    let families = [
        DUAL[0],
        (Afi::Ipv4, Safi::MplsVpn),
        (Afi::Ipv6, Safi::MplsVpn),
        (Afi::Ipv4, Safi::RtConstrain),
    ];
    let mut feeds = MOVERS.map(|n| join(&mut manager, receiver(n), 1, &families));
    for n in MOVERS {
        manager.handle_update(RibUpdate::RtcRoutesReceived {
            peer: receiver(n),
            session_id: 1,
            announced: vec![make_rtc_rib_route(MEMBER(n), 100, 100)],
            withdrawn: vec![],
        });
        manager.handle_update(RibUpdate::EndOfRib {
            peer: receiver(n),
            session_id: 1,
            afi: Afi::Ipv4,
            safi: Safi::RtConstrain,
        });
    }
    let row = |peer, at: u8, target, six| {
        let mut row = make_vpn_rib_route_with_rts(peer, at, vec![rt(target)]);
        if six {
            let addr = Ipv6Addr::new(0x2001, 0xdb8, at.into(), 0, 0, 0, 0, 0);
            row.nlri.prefix = rustbgpd_wire::VpnPrefix::v6(addr, 64).unwrap();
        }
        row
    };
    let source = [
        row(SOURCE, 1, 100, false),
        row(SOURCE, 2, 100, true),
        row(SOURCE, 3, 100, true),
        row(SOURCE, 4, 101, false),
    ];
    let own = [row(MEMBER(1), 5, 100, true)];
    for (peer, session_id, rows) in [
        (peer_v4(SOURCE), 0, source.to_vec()),
        (receiver(1), 1, own.to_vec()),
    ] {
        manager.handle_update(RibUpdate::VpnRoutesReceived {
            peer,
            session_id,
            announced: rows,
            withdrawn: vec![],
        });
    }
    drain_route_chunks(&mut manager);
    super::finish(&mut manager);
    for feed in &mut feeds {
        while feed.try_recv().is_ok() {}
    }
    // Every wanted row leaves with the unwanted target, and the other way
    // round.
    let mut swap = deny_statement(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0));
    swap.prefix = None;
    swap.action = rustbgpd_policy::PolicyAction::Permit;
    swap.modifications.extended_communities_add = vec![rt(101)];
    swap.modifications.extended_communities_remove = vec![rt(100)];
    let target = PolicyChain::new(vec![rustbgpd_policy::Policy {
        entries: vec![swap],
        default_action: rustbgpd_policy::PolicyAction::Permit,
    }]);
    let (op, mut reply) = command(&target, false, 2);
    manager.handle_update(op);
    assert!(manager.accepted_reload_build());
    while manager.accepted_reload_build() {
        manager.advance_first_group_build();
    }
    assert!(reply.received());
    for (n, feed, counts) in [(1, 0, [1, 2]), (2, 1, [1, 3])] {
        let mut sent = 0;
        while let Ok(update) = feeds[feed].try_recv() {
            assert_eq!(update.vpn_withdraw, [], "client {n}");
            let rows = update.vpn_announce.iter();
            sent += rows.filter(|row| row.peer != receiver(n)).count();
        }
        assert_eq!(sent, counts[0] + counts[1], "client {n}: VPN rows");
        assert_eq!(
            manager.grouped_vpn_advertised_lens(receiver(n)),
            Some(counts),
            "client {n}: VPN counts"
        );
    }
}

#[derive(Debug, Default)]
struct Counts {
    discovery: usize,
    repairs: usize,
    staged: usize,
    sync_rows: usize,
    retired_slots: usize,
    retired_sync: usize,
}

fn counters() -> Counts {
    use crate::manager::slice_timing::{checkpoints, group_work};
    let counts = group_work();
    let (discovery, repairs) = crate::loc_rib::REGISTRATION_VISITS.get();
    Counts {
        discovery,
        repairs,
        staged: counts.get("group_staged_key").copied().unwrap_or(0),
        retired_slots: counts
            .get("first_group_retired_slots")
            .copied()
            .unwrap_or(0),
        retired_sync: counts.get("group_table_retired_rows").copied().unwrap_or(0),
        sync_rows: checkpoints()
            .get(crate::manager::GROUP_TABLE_BUILD_ROW)
            .copied()
            .unwrap_or(0),
    }
}

#[derive(Debug, Default)]
struct Measurement {
    polls: usize,
    peak: usize,
    discovery: usize,
    repairs: usize,
    staged: usize,
    sync_rows: usize,
    retired_slots: usize,
    retired_sync: usize,
}

async fn physical_work(rows: u16, restore: bool) -> Measurement {
    let (initial, target) = if restore { (NEW, OLD) } else { (OLD, NEW) };
    let Fleet {
        mut manager,
        tx,
        mut feeds,
        mut wire,
        ..
    } = Fleet::new(rows, true, initial);
    manager.first_group_build_min_routes = 1;
    let (update, mut reply) = command(&policy(target), restore, 2);
    tx.try_send(update).unwrap();
    let source = manager.grouped_member_of(receiver(1)).unwrap();
    let old_rows = manager.group_ribs[&source].table.len();
    let mut acknowledged = false;
    let mut actor = Box::pin(manager.run_actor());
    let mut tx = Some(tx);
    let mut result = Measurement::default();
    let mut injected = false;
    poll_fn(|cx| {
        let before = counters();
        let polled = actor.as_mut().poll(cx);
        let after = counters();
        let discovery = after.discovery - before.discovery;
        let repairs = after.repairs - before.repairs;
        let sync = after.sync_rows - before.sync_rows;
        let retired = after.retired_slots - before.retired_slots;
        result.retired_slots += retired;
        result.retired_sync += after.retired_sync - before.retired_sync;
        let visits = discovery + repairs + sync + retired;
        result.peak = result.peak.max(visits);
        result.polls += usize::from(visits > 0);
        result.discovery += discovery;
        result.repairs += repairs;
        result.sync_rows += sync;
        result.staged += after.staged - before.staged;
        for (rx, view) in feeds.iter_mut().zip(&mut wire) {
            fold(rx, view);
        }
        if !acknowledged && reply.received() {
            acknowledged = true;
            assert_eq!(result.retired_sync, 0, "old source retired in the commit");
            assert_eq!(result.retired_slots, 0, "old source touched before reply");
        }
        if tx.is_some() && acknowledged && result.retired_slots >= old_rows {
            tx.take();
            cx.waker().wake_by_ref();
        } else if !injected
            && discovery > 0
            && let Some(tx) = &tx
        {
            tx.try_send(test_routes_received(
                peer_v4(OTHER),
                vec![route(prefixes(2)[0], OTHER, 140)],
            ))
            .unwrap();
            injected = true;
        }
        polled
    })
    .await;
    result
}

async fn check_physical_work(restore: bool) {
    let small = physical_work(4096, restore).await;
    let large = physical_work(8192, restore).await;
    eprintln!("restore={restore}; 2048 live: {small:?}; 4096 live: {large:?}");
    for (live, count) in [(2048, &small), (4096, &large)] {
        assert!(
            count.peak > 0 && count.peak <= PAGE,
            "{live} live: {count:?}"
        );
        assert_eq!(count.sync_rows, 0, "{count:?}");
        assert_eq!(count.retired_sync, 0, "{count:?}");
        assert!(count.retired_slots > 0, "{count:?}");
        assert!(
            count.discovery > live,
            "empty physical buckets must be charged: {count:?}"
        );
        assert!(count.repairs > 0 && count.staged >= live, "{count:?}");
    }
    assert!(large.polls > small.polls, "{small:?}, {large:?}");
}

#[tokio::test]
async fn authoritative_reload_bounds_discovery_and_repairs_per_physical_poll() {
    check_physical_work(false).await;
}

#[tokio::test]
async fn authoritative_restore_bounds_discovery_and_repairs_per_physical_poll() {
    check_physical_work(true).await;
}

fn start(fleet: &mut Fleet, target: &PolicyChain, restore: bool) -> Reply {
    let (command, reply) = command(target, restore, u8::try_from(fleet.feeds.len()).unwrap());
    fleet.manager.handle_update(command);
    reply
}

fn finish_reload(fleet: &mut Fleet, reply: &mut Reply) {
    for _ in 0..128 {
        if reply.received() {
            fleet.read();
            return;
        }
        fleet.manager.advance_first_group_build();
    }
    panic!("reload failed to reply");
}

fn walked(fleet: &mut Fleet) -> [Prefix; 3] {
    for _ in 0..32 {
        fleet.manager.advance_first_group_build();
        let keys: Vec<_> = fleet
            .manager
            .loc_rib
            .iter()
            .filter(|r| r.local_pref() == 100 && fleet.manager.first_group_contains(r.prefix))
            .map(|r| r.prefix)
            .take(3)
            .collect();
        if let Ok(keys) = keys.try_into() {
            return keys;
        }
    }
    panic!("no unpublished page of eligible destination rows");
}

fn writes(fleet: &mut Fleet, keys: [Prefix; 3], marker: Prefix) {
    let [removed, changed, denied] = keys;
    let mut withdrawn = test_routes_received(peer_v4(SOURCE), vec![]);
    let RibUpdate::RoutesReceived {
        withdrawn: keys, ..
    } = &mut withdrawn
    else {
        unreachable!()
    };
    keys.push((removed, 0));
    fleet.manager.handle_update(withdrawn);
    drain_route_chunks(&mut fleet.manager);
    fleet.manager.handle_update(test_routes_received(
        peer_v4(OTHER),
        vec![
            route(changed, OTHER, 130),
            route(denied, OTHER, 225),
            route(marker, OTHER, 120),
        ],
    ));
    drain_route_chunks(&mut fleet.manager);
    assert!(fleet.manager.loc_rib.get(&removed).is_none());
    for key in [changed, denied, marker] {
        assert_eq!(
            fleet.manager.loc_rib.get(&key).unwrap().peer,
            peer_v4(OTHER)
        );
    }
    fleet.read();
}

fn bank(chain: &PolicyChain) -> (u64, Vec<Vec<u64>>) {
    (
        chain.hit_counters().evals(),
        chain.hit_counters().snapshot(),
    )
}

fn expected_table(manager: &RibManager, tag: u32) -> Wire {
    manager
        .loc_rib
        .iter()
        .filter(|r| r.local_pref() < cutoff(tag))
        .map(|r| (r.prefix, (r.peer, r.local_pref(), vec![tag])))
        .collect()
}

fn check_group_and_wire(fleet: &Fleet, tag: u32, removed: Prefix) {
    let expected = expected_table(&fleet.manager, tag);
    for (n, view) in MOVERS.into_iter().zip(&fleet.wire) {
        let peer = receiver(n);
        assert_eq!(view, &expected, "remote admitted inventory for {peer}");
        let group = &fleet.manager.group_ribs[&fleet.manager.grouped_member_of(peer).unwrap()];
        let table: Wire = group
            .table
            .iter()
            .map(|r| (r.prefix, (r.peer, r.local_pref(), r.communities().to_vec())))
            .collect();
        assert_eq!(table, expected, "installed table for {peer}");
        let keys = fleet
            .manager
            .loc_rib
            .iter()
            .map(|r| r.prefix)
            .chain(std::iter::once(removed))
            .collect();
        let observed: HashSet<_> = group
            .policy_filtered_for_member(peer, &keys)
            .into_iter()
            .collect();
        let expected_denials: HashSet<_> = fleet
            .manager
            .loc_rib
            .iter()
            .filter(|r| r.local_pref() >= cutoff(tag))
            .map(|r| PolicyFilteredRouteKey {
                target_peer: peer,
                source_peer: r.peer,
                prefix: r.prefix,
                path_id: 0,
            })
            .collect();
        assert_eq!(
            observed, expected_denials,
            "denial source and prefix for {peer}"
        );
    }
}

#[test]
fn authoritative_reload_repairs_displaced_winners_and_withdrawals_behind_the_cursor() {
    for (initial, target, restore) in [(OLD, NEW, false), (NEW, OLD, true)] {
        let mut paced = Fleet::new(4096, false, initial);
        let mut synchronous = Fleet::new(4096, false, initial);
        paced.manager.first_group_build_min_routes = 1;
        let target_chain = policy(target);
        let mut pending = start(&mut paced, &target_chain, restore);
        let keys = walked(&mut paced);
        assert!(!pending.received());
        let marker = prefixes(60_000)[0];
        for fleet in [&mut paced, &mut synchronous] {
            writes(fleet, keys, marker);
            check_group_and_wire(fleet, initial, keys[0]);
            assert_eq!(fleet.wire[0][&marker].2, [initial]);
        }
        assert!(
            !pending.received(),
            "ordinary UPDATE installed and exported under OLD"
        );
        assert_eq!(
            paced.last_deltas, synchronous.last_deltas,
            "intervening OLD updates"
        );
        let mut immediate = start(&mut synchronous, &policy(target), restore);
        assert!(
            immediate.received(),
            "unpaced control must apply synchronously"
        );
        synchronous.read();
        finish_reload(&mut paced, &mut pending);
        assert_eq!(
            paced.last_deltas, synchronous.last_deltas,
            "per-prefix reload announcements and withdrawals"
        );
        for fleet in [&paced, &synchronous] {
            check_group_and_wire(fleet, target, keys[0]);
        }
        for fleet in [&mut paced, &mut synchronous] {
            while fleet.manager.advance_denial_scans() {}
        }
        for n in MOVERS {
            let peer = receiver(n);
            assert_eq!(
                retained_policy_rejection_keys(&paced.manager, peer),
                retained_policy_rejection_keys(&synchronous.manager, peer),
            );
            assert_eq!(
                paced.manager.neighbor_rib_snapshot(peer).policy_stats,
                synchronous.manager.neighbor_rib_snapshot(peer).policy_stats,
            );
            assert_eq!(
                bank(paced.manager.export_policy_for(peer).unwrap()),
                bank(synchronous.manager.export_policy_for(peer).unwrap()),
                "only the final winner per prefix contributes to published term counters",
            );
        }
    }
}

#[test]
fn authoritative_reload_keeps_policy_counters_private_until_commit() {
    let mut fleet = Fleet::new(4096, false, OLD);
    fleet.manager.first_group_build_min_routes = 1;
    let target = policy(NEW);
    let candidate_before = bank(&target);
    let old = fleet
        .manager
        .export_policy_for(receiver(1))
        .unwrap()
        .share();
    let old_before = bank(&old);
    let stats = fleet
        .manager
        .neighbor_rib_snapshot(receiver(1))
        .policy_stats;
    // Direct PeerUp in the fixture has no actor-loop publication boundary.
    fleet.manager.publish_export_roster();
    let reader = fleet.manager.export_roster();
    let before_roster = reader.load();
    let visible_before = MOVERS.map(|n| {
        let hits = before_roster.for_peer(receiver(n)).unwrap();
        (hits.id(), hits.evals(), hits.snapshot())
    });
    let mut pending = start(&mut fleet, &target, false);
    let before = counters();
    walked(&mut fleet);
    assert!(
        counters().staged > before.staged,
        "private rows actually evaluated"
    );
    assert!(!pending.received());
    assert_eq!(
        bank(&target),
        candidate_before,
        "uncommitted candidate term hits escaped"
    );
    assert_eq!(bank(&old), old_before, "staging charged OLD");
    // The normal actor loop can publish after any build page. The roster
    // reader lives off-actor and must still expose both OLD instances.
    fleet.manager.publish_export_roster();
    let during = reader.load();
    assert_eq!(during.version(), before_roster.version());
    assert_eq!(
        MOVERS.map(|n| {
            let hits = during.for_peer(receiver(n)).unwrap();
            (hits.id(), hits.evals(), hits.snapshot())
        }),
        visible_before
    );
    assert_eq!(
        fleet
            .manager
            .neighbor_rib_snapshot(receiver(1))
            .policy_stats,
        stats
    );
    assert_eq!(fleet.manager.export_policy_for(receiver(1)).unwrap(), &old);
    finish_reload(&mut fleet, &mut pending);
    // The terminal handler publishes before acknowledging; do not explicitly
    // publish here or the test would mask a missing acknowledgement barrier.
    let after = reader.load();
    assert!(after.version() > during.version());
    for n in MOVERS {
        let peer = receiver(n);
        let hits = after.for_peer(peer).unwrap();
        assert_ne!(hits.id(), before_roster.for_peer(peer).unwrap().id());
        assert!(Arc::ptr_eq(
            hits,
            fleet
                .manager
                .export_policy_for(peer)
                .unwrap()
                .hit_counters()
        ));
    }
    let group = &fleet.manager.group_ribs[&fleet.manager.grouped_member_of(receiver(1)).unwrap()];
    let committed = group.export_chain.as_ref().unwrap().hit_counters();
    assert_eq!(committed.evals(), 4096);
    let denied = fleet
        .manager
        .loc_rib
        .iter()
        .filter(|r| r.local_pref() >= cutoff(NEW))
        .count() as u64;
    assert_eq!(committed.term_hits(0, 0), Some(denied));
    assert_eq!(committed.term_hits(0, 1), Some(4096 - denied));
}

#[test]
fn paced_authoritative_commit_retires_the_old_source_after_reply_in_bounded_pages() {
    use crate::manager::slice_timing::group_work;

    for members in [8, 32] {
        for rows in [2048, 4096] {
            for (initial, target, restore) in [(OLD, NEW, false), (NEW, OLD, true)] {
                let mut fleet = Fleet::with_members(rows, false, initial, members);
                fleet.manager.first_group_build_min_routes = 1;
                let source = fleet.manager.grouped_member_of(receiver(1)).unwrap();
                let old_rows = fleet.manager.group_ribs[&source].table.len();
                let units = |key| group_work().get(key).copied().unwrap_or(0);
                let before = units("group_table_retired_rows");
                let slots = units("first_group_retired_slots");
                let mut reply = start(&mut fleet, &policy(target), restore);
                assert!(fleet.manager.first_group_build.is_some());
                finish_reload(&mut fleet, &mut reply);
                assert_eq!(
                    units("group_table_retired_rows") - before,
                    0,
                    "K={members} rows={rows} restore={restore}"
                );
                assert_eq!(units("first_group_retired_slots"), slots);
                assert_eq!(fleet.manager.transition_source_retiring(), Some(source));
                assert!(!fleet.manager.group_ribs.contains_key(&source));
                let expected = expected_table(&fleet.manager, target);
                assert!(fleet.wire.iter().all(|table| table == &expected));
                while fleet.manager.optional_destination_retirement_active() {
                    let before = units("first_group_retired_slots");
                    let charged = fleet.manager.advance_optional_destination_retirement();
                    assert!((1..=PAGE).contains(&charged));
                    assert!(units("first_group_retired_slots") - before <= charged);
                }
                assert!(units("first_group_retired_slots") - slots >= old_rows);
            }
        }
    }
}

/// A closed writer is handed back, so the last `PeerDown`, not the commit,
/// owns the old table. Queue its replacement between physical drops.
#[tokio::test(start_paused = true)]
async fn writers_closed_during_reload_leave_a_paged_departure() {
    use crate::manager::private_departure::take_retired_work;

    for rows in [4096, 8192] {
        for closed in [1, 2] {
            let mut fleet = Fleet::with_members(rows, false, OLD, 4);
            fleet.manager.first_group_build_min_routes = 1;
            let peer = receiver(1);
            let source = fleet.manager.grouped_member_of(peer).unwrap();
            let old_rows = fleet.manager.group_ribs[&source].table.len();
            let before = counters();
            let Reply::Forward(mut reply) = start(&mut fleet, &policy(NEW), false) else {
                unreachable!()
            };
            fleet.manager.advance_first_group_build();
            assert!(fleet.manager.accepted_reload_build());
            assert!(counters().discovery > before.discovery);
            for feed in &mut fleet.feeds[..closed] {
                feed.close();
            }
            while fleet.manager.first_group_build.is_some() {
                fleet.manager.advance_first_group_build();
            }
            let deferred = reply.try_recv().unwrap().unwrap();
            assert_eq!(deferred.len(), closed);
            assert_eq!(fleet.manager.group_ribs[&source].members.len(), closed);
            let expected = expected_table(&fleet.manager, NEW);
            fleet.read();
            assert!(fleet.wire[closed..].iter().all(|view| view == &expected));
            for member in (1..=closed).rev() {
                let leaving = receiver(u8::try_from(member).unwrap());
                assert!(deferred.contains(&leaving));
                assert_eq!(fleet.manager.grouped_member_of(leaving), Some(source));
                fleet
                    .tx
                    .try_send(RibUpdate::PeerDown {
                        peer: leaving,
                        session_id: 1,
                    })
                    .unwrap();
            }

            let (out, mut fresh) = mpsc::channel(128);
            let mut up = test_peer_up(peer, 2, out);
            let RibUpdate::PeerUp { export_policy, .. } = &mut up else {
                unreachable!()
            };
            *export_policy = Some(policy(NEW));
            let mut reconnect = Some((fleet.tx, up));
            fleet.manager.actor_turn_check = Some(|m| {
                if m.source_departure.is_some() {
                    assert_ne!(m.current_session_id(receiver(1)), Some(2));
                }
            });
            let mut actor = Box::pin(fleet.manager.run_actor());
            let mut slots = 0;
            let mut peak = 0;
            take_retired_work();
            let run = poll_fn(|cx| {
                let state = actor.as_mut().poll(cx);
                let work = take_retired_work();
                peak = peak.max(work);
                let now = counters();
                assert_eq!(now.retired_sync - before.retired_sync, 0);
                let total = now.retired_slots - before.retired_slots;
                assert!(total - slots <= work && work <= PAGE);
                slots = total;
                if slots > 0
                    && let Some((tx, up)) = reconnect.take()
                {
                    assert!(slots < old_rows);
                    tx.try_send(up).unwrap();
                }
                state
            });
            let end = tokio::time::timeout(std::time::Duration::from_secs(1), run)
                .await
                .expect("departure and reconnect must both finish");
            assert_eq!(peak, PAGE);
            assert!(slots >= old_rows);
            assert!(!end.group_ribs.contains_key(&source));
            assert_eq!(end.current_session_id(peer), Some(2));
            let mut returned = Wire::new();
            fold(&mut fresh, &mut returned);
            assert_eq!(returned, expected);
        }
    }
}

/// A collision `PeerUp` for a moving member, queued while the reload build
/// pages and its old session is still registered, waits for the commit. The
/// old session moves on the shared delta and the reply hands back nobody.
/// Then the new session replaces the old output and is sent the new table,
/// then one End-of-RIB.
#[tokio::test(start_paused = true)]
async fn a_collision_peer_up_waits_for_the_reload_build_commit() {
    let mut fleet = Fleet::new(4096, false, OLD);
    fleet.manager.first_group_build_min_routes = 1;
    let peer = receiver(1);
    let source = fleet.manager.grouped_member_of(peer).unwrap();
    let mut reply = start(&mut fleet, &policy(NEW), false);
    fleet.manager.advance_first_group_build();
    assert!(fleet.manager.accepted_reload_build());
    let (out, mut fresh) = mpsc::channel(128);
    let mut up = test_peer_up(peer, 2, out);
    let RibUpdate::PeerUp { export_policy, .. } = &mut up else {
        unreachable!()
    };
    *export_policy = Some(policy(NEW));
    fleet.tx.try_send(up).unwrap();
    fleet.manager.actor_turn_check = Some(|m| {
        if m.accepted_reload_build() {
            assert_eq!(
                m.current_session_id(receiver(1)),
                Some(1),
                "the collision PeerUp was applied mid-build"
            );
        }
    });
    let Fleet {
        manager,
        tx,
        mut feeds,
        mut wire,
        ..
    } = fleet;
    drop(tx);
    let manager = tokio::time::timeout(Duration::from_secs(1), Box::pin(manager.run_actor()))
        .await
        .expect("the reload and the PeerUp must both finish");
    assert!(reply.received(), "the reload replied");
    let expected = expected_table(&manager, NEW);
    for (rx, view) in feeds.iter_mut().zip(&mut wire) {
        fold(rx, view);
        assert_eq!(
            view, &expected,
            "the old sessions moved on the shared delta"
        );
    }
    let mut table = Wire::new();
    let mut markers = 0;
    while let Ok(update) = fresh.try_recv().map(delivered) {
        assert_eq!(update.unicast_withdrawals().count(), 0);
        for row in update.announce.iter() {
            assert_eq!(markers, 0, "row after the End-of-RIB");
            table.insert(
                row.prefix,
                (row.peer, row.local_pref(), row.communities().to_vec()),
            );
        }
        markers += update.end_of_rib.len();
    }
    assert_eq!(table, expected, "the new session's table");
    assert_eq!(markers, 1);
    assert_eq!(manager.current_session_id(peer), Some(2));
    let destination = manager.grouped_member_of(receiver(2));
    assert!(destination.is_some() && destination != Some(source));
    assert_eq!(manager.grouped_member_of(peer), destination);
    assert!(manager.first_group_build.is_none());
    assert!(manager.dirty_peers.is_empty());
    assert!(manager.eor_pending(peer).is_empty());
    crate::manager::tests::assert_paced_fallbacks(&manager.metrics, &[]);
}

/// A per-peer policy change that regroups a member arrives while an accepted
/// reload build is paging. It waits behind the reload (the old policy stays
/// in effect and mid-build UPDATEs carry OLD), then moves the member to its
/// new group after the reload commits; the two replies arrive in that order.
#[tokio::test(start_paused = true)]
#[expect(
    clippy::too_many_lines,
    reason = "covers mid-build wire order, final tables, one owed End-of-RIB and both replies"
)]
async fn queued_regroup_waits_for_accepted_reload_build_commit() {
    let mut fleet = Fleet::new(4096, false, OLD);
    fleet.manager.first_group_build_min_routes = 1;
    let marker_prefix = prefixes(60_000)[0];
    let (reload, mut reply) = command(&policy(NEW), false, 2);
    fleet.tx.try_send(reload).unwrap();
    // An ordinary UPDATE after the reload starts is admitted mid-build and
    // must be exported under OLD before the reload commits.
    fleet
        .tx
        .try_send(test_routes_received(
            peer_v4(OTHER),
            vec![route(marker_prefix, OTHER, 140)],
        ))
        .unwrap();
    let (policy_reply_tx, mut policy_reply) = oneshot::channel();
    fleet
        .tx
        .try_send(RibUpdate::ReplacePeerExportPolicy {
            expected_registration: None,
            peer: receiver(1),
            export_policy: Some(policy(THIRD)),
            reply: policy_reply_tx,
        })
        .unwrap();
    // A new session also waits behind the reload; once admitted it joins the
    // THIRD group and is owed its initial End-of-RIB.
    let joiner = receiver(3);
    let (out, joiner_feed) = mpsc::channel(128);
    let mut up = test_peer_up(joiner, 1, out);
    let RibUpdate::PeerUp { export_policy, .. } = &mut up else {
        unreachable!()
    };
    *export_policy = Some(policy(THIRD));
    fleet.feeds.push(joiner_feed);
    fleet.wire.push(Wire::new());
    fleet
        .tx
        .try_send(RibUpdate::SetPeerRsControl {
            peer: joiner,
            session_id: 1,
            rs_control_asn: Some(64512),
        })
        .unwrap();
    fleet.tx.try_send(up).unwrap();

    let Fleet {
        manager,
        tx,
        mut feeds,
        mut wire,
        ..
    } = fleet;
    let mut actor = Box::pin(manager.run_actor());
    let mut tx = Some(tx);
    let mut markers = [0usize; 3];
    let mut marker_versions: [Vec<Vec<u32>>; 3] = [Vec::new(), Vec::new(), Vec::new()];
    let mut reload_seen = false;
    let mut policy_seen = false;
    let manager = poll_fn(|cx| {
        let polled = actor.as_mut().poll(cx);
        for (index, (rx, view)) in feeds.iter_mut().zip(wire.iter_mut()).enumerate() {
            while let Ok(update) = rx.try_recv().map(delivered) {
                if !update.end_of_rib.is_empty() {
                    markers[index] += update.end_of_rib.len();
                }
                for &(prefix, path_id) in update.unicast_withdrawals() {
                    assert_eq!(path_id, 0);
                    view.remove(&prefix);
                }
                for row in update.announce.iter() {
                    assert_eq!(row.path_id, 0);
                    let communities = row.communities().to_vec();
                    if row.prefix == marker_prefix {
                        marker_versions[index].push(communities.clone());
                    }
                    view.insert(row.prefix, (row.peer, row.local_pref(), communities));
                }
            }
        }
        if !reload_seen {
            reload_seen = reply.received();
            if !reload_seen {
                match policy_reply.try_recv() {
                    Err(oneshot::error::TryRecvError::Empty) => {}
                    Ok(Ok(())) => panic!("policy replacement replied before the reload commit"),
                    Ok(Err(error)) => {
                        panic!("policy replacement failed before the reload commit: {error}")
                    }
                    Err(oneshot::error::TryRecvError::Closed) => {
                        panic!("policy replacement dropped its reply before the reload commit")
                    }
                }
            }
        }
        if reload_seen && !policy_seen {
            match policy_reply.try_recv() {
                Err(oneshot::error::TryRecvError::Empty) => {}
                Ok(Ok(())) => policy_seen = true,
                Ok(Err(error)) => panic!("policy replacement failed: {error}"),
                Err(oneshot::error::TryRecvError::Closed) => {
                    panic!("policy replacement dropped its reply")
                }
            }
        }
        if reload_seen
            && policy_seen
            && let Some(tx) = tx.take()
        {
            drop(tx);
            cx.waker().wake_by_ref();
        }
        polled
    })
    .await;

    assert!(reload_seen && policy_seen);
    assert_eq!(
        marker_versions[0],
        vec![vec![OLD], vec![NEW], vec![THIRD]],
        "member 1 wire order: OLD mid-build update, NEW reload, THIRD regroup"
    );
    assert_eq!(
        marker_versions[1],
        vec![vec![OLD], vec![NEW]],
        "member 2 wire order: OLD mid-build update, NEW reload only"
    );
    assert_eq!(
        marker_versions[2],
        vec![vec![THIRD]],
        "new session receives its initial table under THIRD"
    );
    assert_eq!(wire[0], expected_table(&manager, THIRD));
    assert_eq!(wire[1], expected_table(&manager, NEW));
    assert_eq!(wire[2], expected_table(&manager, THIRD));
    assert_eq!(
        markers,
        [0, 0, 1],
        "only the new session was owed one End-of-RIB"
    );
    assert_eq!(
        manager.grouped_member_of(joiner),
        manager.grouped_member_of(receiver(1)),
        "the new session joined the regrouped member's THIRD group"
    );
    assert_ne!(
        manager.grouped_member_of(receiver(1)),
        manager.grouped_member_of(receiver(2)),
        "member 1 moved to the THIRD policy group"
    );
    assert_eq!(manager.export_policy_for(receiver(1)), Some(&policy(THIRD)));
    assert_eq!(manager.export_policy_for(receiver(2)), Some(&policy(NEW)));
    crate::manager::tests::assert_paced_fallbacks(&manager.metrics, &[]);
}

fn apply_empty_clean_batch(manager: &mut RibManager) {
    let (reply, mut rx) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPolicies {
        preparation: None,
        replacements: Vec::new(),
        reply,
    });
    assert_eq!(
        rx.try_recv().unwrap().unwrap(),
        crate::update::ExportPolicyCohortOutcome::Committed
    );
}

fn assert_authoritative_batch_order(events: &[crate::manager::tests::CapturedFields]) {
    let position = |message| {
        events
            .iter()
            .position(|e| e.0.get("message").is_some_and(|s| s == message))
            .unwrap()
    };
    // The batch terminal follows registry reclamation and trailing distribution.
    assert!(position("policy source disposition") < position("authoritative_batch_phase"));
    assert!(position("authoritative_batch_phase") < position("policy source batch complete"));
}

#[test]
fn native_policy_source_trace_follows_the_disposed_source_through_its_last_page() {
    use crate::manager::tests::{CaptureSubscriber, CapturedFields};
    let events = Arc::new(std::sync::Mutex::new(Vec::<CapturedFields>::new()));
    let _subscriber = CaptureSubscriber {
        level: tracing::Level::INFO,
        events: Arc::clone(&events),
    }
    .scoped();
    let rows = |message: &str| {
        events
            .lock()
            .unwrap()
            .iter()
            .filter(|row| row.0.get("message").is_some_and(|s| s == message))
            .map(|row| row.0.clone())
            .collect::<Vec<_>>()
    };
    let disposition = "policy source disposition";
    let terminal = "policy source retirement complete";
    let batch_complete = "policy source batch complete";
    for (paced, movers, mode) in [
        (false, 8, "synchronous"),
        (true, 2, "retained"),
        (true, 8, "paged"),
    ] {
        let mut fleet = Fleet::with_members(2048, false, OLD, 8);
        if paced {
            fleet.manager.first_group_build_min_routes = 1;
        }
        let source = fleet.manager.grouped_member_of(receiver(1)).unwrap();
        events.lock().unwrap().clear();
        let (apply, mut reply) = command(&policy(NEW), false, movers);
        fleet.manager.handle_update(apply);
        finish_reload(&mut fleet, &mut reply);
        let target = fleet.manager.grouped_member_of(receiver(1)).unwrap();
        assert_ne!(source, target);
        let expected = expected_table(&fleet.manager, NEW);
        assert!(
            fleet.wire[..usize::from(movers)]
                .iter()
                .all(|view| view == &expected)
        );
        let changes = rows(disposition);
        assert_eq!(changes.len(), 1, "{mode}");
        let change = &changes[0];
        let id = fleet.manager.metrics.rib_policy_batch().to_string();
        assert_eq!(change["batch_id"], id);
        assert_eq!(change["mode"], mode);
        assert_eq!(change["source_group"], source.to_string());
        assert_eq!(change["destination_group"], target.to_string());
        assert_eq!(change["members"], movers.to_string());
        assert_eq!(change["source_remaining"], (8 - movers).to_string());
        let batches = rows(batch_complete);
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0]["batch_id"], id);
        assert_eq!(batches[0]["groups"], "1");
        assert_eq!(batches[0]["outcome"], "committed");
        assert_authoritative_batch_order(&events.lock().unwrap());
        assert_eq!(rows(terminal).len(), 0, "premature source release");
        if mode == "paged" {
            assert_eq!(fleet.manager.transition_source_retiring(), Some(source));
            fleet.manager.advance_optional_destination_retirement();
            assert_eq!(fleet.manager.transition_source_retiring(), Some(source));
            assert!(
                rows(terminal).is_empty(),
                "unfinished OLD cannot close its window"
            );
        }
        while fleet.manager.optional_destination_retirement_active() {
            fleet.manager.advance_optional_destination_retirement();
            if fleet.manager.optional_destination_retirement_active() {
                assert!(
                    rows(terminal).is_empty(),
                    "an intermediate page reported release"
                );
            }
        }
        let released = rows(terminal);
        if mode == "paged" {
            assert_eq!(released.len(), 1);
            assert_eq!(released[0]["batch_id"], id);
            assert_eq!(released[0]["source_group"], source.to_string());
        } else {
            assert!(
                released.is_empty(),
                "an unrelated or live owner was counted"
            );
        }
        assert_eq!(
            fleet.manager.group_ribs.contains_key(&source),
            mode == "retained"
        );

        apply_empty_clean_batch(&mut fleet.manager);
        let batches = rows(batch_complete);
        assert_eq!(batches.len(), 2);
        assert_ne!(batches[1]["batch_id"], id);
        assert_eq!(batches[1]["groups"], "0");
        assert_eq!(batches[1]["outcome"], "empty");
        assert_eq!(rows(disposition).len(), 1);
        assert_eq!(rows(terminal), released);
    }
}

/// A cold 2,049-row accepted reload builds the new table step by step. Shut the
/// actor down mid-build: an open reply may only acknowledge a table the members
/// actually received.
#[tokio::test(start_paused = true)]
async fn shutdown_during_an_accepted_reload_build() {
    use crate::manager::tests::{ShutdownSignal, run_shutdown};
    for rows in [2_049, 4_097] {
        for signal in [ShutdownSignal::ChannelClose, ShutdownSignal::BeginClose] {
            let mut fleet = Fleet::new(rows, true, OLD);
            fleet.manager.first_group_build_min_routes = 1;
            let mut reply = start(&mut fleet, &policy(NEW), false);
            assert!(
                fleet.manager.first_group_build.is_some(),
                "the build must run"
            );
            assert!(fleet.manager.accepted_reload_build());
            assert!(!reply.received(), "the reply waits for the build");
            let Fleet {
                manager,
                tx: _tx,
                mut feeds,
                mut wire,
                ..
            } = fleet;
            let end = run_shutdown(manager, signal, vec![]);
            assert!(end.manager.first_group_build.is_none());
            for (rx, view) in feeds.iter_mut().zip(&mut wire) {
                fold(rx, view);
            }
            let expected = expected_table(&end.manager, NEW);
            assert!(
                reply.received(),
                "rows={rows} {signal:?}: the accepted reload replies"
            );
            assert!(
                wire.iter().all(|view| view == &expected),
                "rows={rows} {signal:?}: the reply's members hold the new table"
            );
        }
    }
}

/// A reload that restarts after a repair overflow keeps its comparison, so its
/// commit publishes from the pages instead of walking the whole table again.
#[test]
fn reload_after_an_overflow_restart_commits_from_the_pages() {
    use crate::manager::slice_timing::checkpoints;
    fn shared_inventory_rows() -> usize {
        checkpoints().get("shared_inventory").copied().unwrap_or(0)
    }
    let mut fleet = Fleet::new(2_048, false, OLD);
    fleet.manager.first_group_build_min_routes = 1;
    let mut pending = start(&mut fleet, &policy(NEW), false);
    fleet.manager.advance_first_group_build();
    // One batch past the 4,096-prefix repair limit restarts the scan.
    let routes: Vec<_> = (10_000u16..14_097)
        .map(|i| route(prefixes(i)[0], OTHER, 140))
        .collect();
    assert_eq!(routes.len(), 4_097);
    fleet
        .manager
        .handle_update(test_routes_received(peer_v4(OTHER), routes));
    drain_route_chunks(&mut fleet.manager);
    fleet.read();
    let mut max_inventory_rows = 0;
    let mut replied = false;
    for _ in 0..256 {
        let before = shared_inventory_rows();
        fleet.manager.advance_first_group_build();
        max_inventory_rows = max_inventory_rows.max(shared_inventory_rows() - before);
        if pending.received() {
            replied = true;
            break;
        }
    }
    assert!(replied, "the restarted reload did not reply");
    fleet.read();
    assert!(
        max_inventory_rows <= 4_096,
        "a turn rewalked the table after the overflow restart: {max_inventory_rows} rows"
    );
    crate::manager::tests::assert_paced_fallbacks_where(
        &fleet.manager.metrics,
        |job| job == "reload_build",
        &[("reload_build", "scan_repair_limit", 1.0)],
    );
}

/// The caller is gone before the step-by-step reload finishes. The accepted
/// reload still commits for every member; only the reply is discarded.
#[tokio::test(start_paused = true)]
async fn shutdown_with_a_closed_reload_reply() {
    use crate::manager::tests::{ShutdownSignal, run_shutdown};
    for signal in [ShutdownSignal::ChannelClose, ShutdownSignal::BeginClose] {
        let mut fleet = Fleet::new(2_049, true, OLD);
        fleet.manager.first_group_build_min_routes = 1;
        let reply = start(&mut fleet, &policy(NEW), false);
        assert!(fleet.manager.first_group_build.is_some());
        drop(reply);
        let Fleet {
            manager,
            tx: _tx,
            mut feeds,
            mut wire,
            ..
        } = fleet;
        let end = run_shutdown(manager, signal, vec![]);
        assert!(end.manager.first_group_build.is_none());
        assert!(!end.manager.accepted_reload_build());
        for (rx, view) in feeds.iter_mut().zip(&mut wire) {
            fold(rx, view);
        }
        let expected = expected_table(&end.manager, NEW);
        assert!(
            wire.iter().all(|view| view == &expected),
            "an accepted reload commits even when the caller's reply is closed"
        );
    }
}
