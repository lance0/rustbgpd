//! A `FlowSpec` family owed whole drains from the shared row cursor and key
//! list, in charged steps, with its End-of-RIB after the last row. Every
//! contract runs over all four `FlowSpec` AFI/SAFI pairs.

use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};

use rustbgpd_wire::{
    Afi, AsPath, FlowSpecComponent, FlowSpecPrefix, Ipv4Prefix, Ipv6Prefix, Ipv6PrefixOffset,
    Origin, PathAttribute, RouteDistinguisher, Safi,
};

use super::*;
use crate::attr_set::AttrSet;
use crate::outbound_credit::{CHUNK_ROWS, OutboundCharge};
use crate::route::{FlowSpecKey, FlowSpecRoute};
use crate::test_support::{make_flowspec_route, peer_v4};

const SRC: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
pub(super) const FAMILIES: [(Afi, Safi); 4] = [
    (Afi::Ipv4, Safi::FlowSpec),
    (Afi::Ipv6, Safi::FlowSpec),
    (Afi::Ipv4, Safi::FlowSpecVpn),
    (Afi::Ipv6, Safi::FlowSpecVpn),
];

type Table = HashMap<FlowSpecKey, std::sync::Arc<AttrSet>>;

pub(super) fn rule(family: (Afi, Safi), index: u32, variant: u32) -> FlowSpecRoute {
    let mut route = make_flowspec_route(SRC);
    route.afi = family.0;
    route.peer = peer_v4(SRC);
    if family.0 == Afi::Ipv6 {
        let address = Ipv6Addr::from((0x2001_0db8_u128 << 96) | u128::from(index));
        route.rule.components = vec![FlowSpecComponent::DestinationPrefix(FlowSpecPrefix::V6(
            Ipv6PrefixOffset {
                prefix: Ipv6Prefix::new(address, 128),
                offset: 0,
            },
        ))];
    } else {
        route.rule.components = vec![FlowSpecComponent::DestinationPrefix(FlowSpecPrefix::V4(
            Ipv4Prefix::new(Ipv4Addr::from(0x0a00_0000_u32 + index), 32),
        ))];
    }
    if family.1 == Safi::FlowSpecVpn {
        route.rd = Some(RouteDistinguisher([0, 0, 0xfb, 0xf4, 0, 0, 0, 40]));
    }
    route.attributes = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath { segments: vec![] }),
        PathAttribute::LocalPref(100),
        PathAttribute::Med(variant),
    ]);
    route
}

fn all(rows: u32) -> Vec<(u32, u32)> {
    (0..rows).map(|index| (index, 0)).collect()
}

fn table(family: (Afi, Safi), rows: &[(u32, u32)]) -> Table {
    rows.iter()
        .map(|&(index, variant)| {
            let route = rule(family, index, variant);
            (route.selection_key(), route.attributes)
        })
        .collect()
}

/// One receiver's written view of one `FlowSpec` family.
struct Wire {
    family: (Afi, Safi),
    table: Table,
    announced: Vec<FlowSpecKey>,
    withdrawn: Vec<FlowSpecKey>,
    markers: usize,
    rows_after_marker: usize,
    uncharged: usize,
    latched: usize,
    envelope_rows_max: usize,
    envelopes_with_rows: usize,
}

impl Wire {
    fn new(family: (Afi, Safi)) -> Self {
        Self {
            family,
            table: Table::new(),
            announced: Vec::new(),
            withdrawn: Vec::new(),
            markers: 0,
            rows_after_marker: 0,
            uncharged: 0,
            latched: 0,
            envelope_rows_max: 0,
            envelopes_with_rows: 0,
        }
    }

    fn write(&mut self, rx: &mut mpsc::Receiver<OutboundRouteUpdate>) {
        while let Ok(update) = rx.try_recv() {
            self.apply(&update);
        }
    }

    fn apply(&mut self, update: &OutboundRouteUpdate) {
        let answer = !update.refresh_markers.is_empty();
        let rows = update.flowspec_announce.len() + update.flowspec_withdraw.len();
        if rows != 0 && !answer {
            self.uncharged += usize::from(update.credit.is_none());
            self.latched += usize::from(update.latch.is_some());
            self.envelope_rows_max = self.envelope_rows_max.max(rows);
            self.envelopes_with_rows += 1;
            if self.markers != 0 {
                self.rows_after_marker += rows;
            }
        }
        for key in &update.flowspec_withdraw {
            assert!(
                self.table.remove(key).is_some(),
                "withdrawal of {key:?}, which the receiver does not hold"
            );
            self.withdrawn.push(key.clone());
        }
        for route in &update.flowspec_announce {
            let key = route.selection_key();
            self.table.insert(key.clone(), route.attributes.clone());
            self.announced.push(key);
        }
        if !answer && update.end_of_rib.contains(&self.family) {
            self.markers += 1;
        }
    }

    fn count(&self, key: &FlowSpecKey) -> (usize, usize) {
        (
            self.announced.iter().filter(|known| *known == key).count(),
            self.withdrawn.iter().filter(|known| *known == key).count(),
        )
    }
}

struct Receiver {
    peer: PeerId,
    rx: mpsc::Receiver<OutboundRouteUpdate>,
    wire: Wire,
}

impl Receiver {
    fn write(&mut self) {
        self.wire.write(&mut self.rx);
    }
}

/// A manager with one receiver step per resync tick and a source that can
/// carry every `FlowSpec` family.
fn cursor_manager(credit: usize) -> RibManager {
    let mut manager = super::manager(credit);
    manager.flush_poll_budget = Duration::ZERO;
    super::super::register_test_peer(&mut manager, peer_v4(SRC), 0);
    manager
}

/// The receiver's session, with its empty initial table and End-of-RIB
/// consumed.
fn connect(manager: &mut RibManager, host: u8, family: (Afi, Safi)) -> Receiver {
    let peer = peer_v4(Ipv4Addr::new(10, 0, 60, host));
    let mut rx = super::up(manager, peer, vec![family]);
    while let Ok(update) = rx.try_recv() {
        assert!(
            update.flowspec_announce.is_empty() && update.flowspec_withdraw.is_empty(),
            "an empty initial table carries no FlowSpec rows"
        );
    }
    Receiver {
        peer,
        rx,
        wire: Wire::new(family),
    }
}

pub(super) fn send(
    manager: &mut RibManager,
    announced: Vec<FlowSpecRoute>,
    withdrawn: Vec<FlowSpecKey>,
) {
    manager.handle_update(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(SRC),
        announced: vec![],
        withdrawn: vec![],
        flowspec_announced: announced,
        flowspec_withdrawn: withdrawn,
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    super::drain_route_chunks(manager);
}

/// A receiver whose credit is spent, making it owe `rows` rules of
/// `family` whole, with its End-of-RIB owed behind them and credit restored.
fn start_owed(family: (Afi, Safi), rows: u32, credit: usize) -> (RibManager, Receiver) {
    let mut manager = cursor_manager(credit);
    let receiver = connect(&mut manager, 1, family);
    let peer = receiver.peer;
    let hold = OutboundCharge::new(&manager.outbound_credit_handle(peer), credit);
    send(
        &mut manager,
        (0..rows).map(|index| rule(family, index, 0)).collect(),
        vec![],
    );
    assert!(
        manager.owes(peer, family),
        "{family:?}: spent credit owes the family"
    );
    assert!(
        receiver.rx.is_empty(),
        "{family:?}: an owed family stages nothing"
    );
    manager.owe_eor(peer, family);
    assert!(
        manager.eor_pending(peer).contains(&family),
        "{family:?}: the End-of-RIB is owed"
    );
    drop(hold);
    (manager, receiver)
}

fn tick(manager: &mut RibManager, receiver: &mut Receiver) {
    manager.resync_dirty_peers_bounded();
    receiver.write();
}

fn drain(manager: &mut RibManager, receiver: &mut Receiver) {
    for _ in 0..16 {
        if !manager.owes(receiver.peer, receiver.wire.family) && !manager.resync_tick_pending() {
            receiver.write();
            return;
        }
        tick(manager, receiver);
    }
    panic!("{} still owes after 16 ticks", receiver.peer);
}

/// Steps recorded under `scope` by `bgp_rib_outbound_owed_drain_step_seconds`.
fn steps_of(manager: &RibManager, scope: &str) -> u64 {
    super::super::histogram_sample_counts_by_label(
        &manager.metrics,
        "bgp_rib_outbound_owed_drain_step_seconds",
        "scope",
    )
    .get(scope)
    .copied()
    .unwrap_or(0)
}

/// The shared cursor-drain assertions for a plain table of rules.
fn assert_settled(manager: &RibManager, receiver: &Receiver, expected: &Table, case: &str) {
    assert_eq!(receiver.wire.table, *expected, "{case}: exact rule set");
    assert_eq!(receiver.wire.markers, 1, "{case}: one End-of-RIB");
    assert_eq!(
        receiver.wire.rows_after_marker, 0,
        "{case}: End-of-RIB after the last row"
    );
    assert_eq!(receiver.wire.uncharged, 0, "{case}: every envelope charged");
    assert_eq!(receiver.wire.latched, 0, "{case}: no operation latch");
    assert!(
        receiver.wire.envelope_rows_max <= CHUNK_ROWS,
        "{case}: one envelope at most one chunk"
    );
    assert!(
        !manager.owes(receiver.peer, receiver.wire.family),
        "{case}: nothing owed"
    );
    assert!(
        !manager.dirty_peers.contains(&receiver.peer),
        "{case}: not dirty"
    );
    assert!(
        manager.owing(receiver.peer).is_none(),
        "{case}: no owed state left"
    );
    assert!(
        manager
            .owed_flowspec_rows
            .iter()
            .all(|rows| rows.len() == 0)
    );
}

#[test]
fn empty_flowspec_release_settles_the_marker_without_a_row() {
    for family in FAMILIES {
        let mut manager = cursor_manager(8);
        let mut receiver = connect(&mut manager, 1, family);
        // Release enrolls receivers before it knows whether there are any keys.
        manager.owe_whole_family(receiver.peer, OwedFamily::of(family).unwrap());
        manager.owe_eor(receiver.peer, family);
        drain(&mut manager, &mut receiver);
        assert_settled(&manager, &receiver, &Table::new(), "empty release");
        assert_eq!(receiver.wire.envelopes_with_rows, 0);
    }
}

// Selection removes all the winners before the first delivery page. A
// fresh cursor must still fit the entire departure, including the first
// page for a receiver whose credit refusal is in the last member slice.
#[test]
fn flowspec_departure_publishes_to_every_spent_receiver_before_the_marker() {
    use crate::manager::source_departure::MEMBERS_PER_PAGE;
    use crate::manager::tests::lifecycle::test_routes_received;

    const ROWS: u32 = 8192;
    let family = FAMILIES[0];
    let mut manager = cursor_manager(CHUNK_ROWS);
    let mut receivers: Vec<_> = (1..=u8::try_from(MEMBERS_PER_PAGE + 1).unwrap())
        .map(|host| connect(&mut manager, host, family))
        .collect();
    for start in (0..ROWS).step_by(CHUNK_ROWS) {
        let end = start + u32::try_from(CHUNK_ROWS).unwrap();
        let routes = (start..end).map(|i| rule(family, i, 0)).collect();
        send(&mut manager, routes, vec![]);
        for receiver in &mut receivers {
            receiver.write();
        }
    }
    let spent: Vec<_> = receivers
        .iter()
        .map(|receiver| {
            assert_eq!(receiver.wire.table.len(), ROWS as usize);
            assert!(manager.owing(receiver.peer).is_none());
            OutboundCharge::new(&manager.outbound_credit_handle(receiver.peer), CHUNK_ROWS)
        })
        .collect();

    let (tx, rx) = mpsc::channel(1);
    manager.rx = rx;
    manager.handle_update(RibUpdate::PeerDown {
        peer: peer_v4(SRC),
        session_id: 0,
    });
    assert_eq!(manager.loc_rib.flowspec_len(), 0);
    // An update arriving after selection keeps the first roster slice narrow.
    tx.try_send(test_routes_received(receivers[0].peer, vec![]))
        .unwrap();
    manager.advance_source_departure();
    assert!(manager.departure_page_open());
    assert!(manager.owes(receivers[0].peer, family));
    assert!(!manager.owes(receivers[MEMBERS_PER_PAGE].peer, family));
    assert_eq!(manager.owed_flowspec_rows[0].len(), 0);
    manager.advance_source_departure();
    assert!(!manager.departure_page_open());
    assert!(manager.owes(receivers[MEMBERS_PER_PAGE].peer, family));
    assert!(manager.owed_flowspec_rows[0].len() > 0);
    for receiver in &receivers {
        manager.owe_eor(receiver.peer, family);
    }
    drain_source_departure(&mut manager);
    assert!(manager.owed_row_evicted.is_empty(), "fresh cursor evicted");
    assert_eq!(manager.owed_flowspec_rows[0].len(), ROWS as usize);
    assert!(receivers.iter().all(|receiver| receiver.rx.is_empty()));

    drop(spent);
    for _ in 0..receivers.len() * (ROWS as usize / CHUNK_ROWS + 2) {
        manager.resync_dirty_peers_bounded();
        for receiver in &mut receivers {
            receiver.write();
        }
        if receivers.iter().all(|receiver| receiver.wire.markers != 0) {
            break;
        }
    }
    for receiver in &receivers {
        assert_eq!(receiver.wire.withdrawn.len(), ROWS as usize);
        assert_settled(&manager, receiver, &Table::new(), "departure");
    }
}

fn key_index(all_rules: &[FlowSpecRoute]) -> HashMap<FlowSpecKey, u32> {
    all_rules
        .iter()
        .enumerate()
        .map(|(index, route)| (route.selection_key(), u32::try_from(index).unwrap()))
        .collect()
}

/// Work and charge: 2,050 rules drain in ceil(2,050 / 1,024) = 3 steps,
/// no step reads more than 1,024 keys, every envelope is charged with no
/// operation latch, and one End-of-RIB follows the last row.
#[test]
fn flowspec_cursor_drains_in_chunks_charged_with_one_marker() {
    for family in FAMILIES {
        let rows = u32::try_from(2 * CHUNK_ROWS + 2).unwrap();
        let expected_steps = usize::try_from(rows).unwrap().div_ceil(CHUNK_ROWS);
        assert_eq!(expected_steps, 3);
        let (mut manager, mut receiver) = start_owed(family, rows, 2 * CHUNK_ROWS);
        let cursor_before = steps_of(&manager, "cursor");
        let whole_before = steps_of(&manager, "whole");
        let reads_before = manager.adj_rib_out_commit_stats.owed_drain_rows_read;
        let mut ticks = 0;
        while manager.owes(receiver.peer, family) || manager.resync_tick_pending() {
            tick(&mut manager, &mut receiver);
            ticks += 1;
            assert!(ticks <= 8, "{family:?}: drain did not finish");
        }
        let stats = &manager.adj_rib_out_commit_stats;
        assert_eq!(
            stats.owed_drain_rows_read - reads_before,
            usize::try_from(rows).unwrap(),
            "{family:?}: each key read once"
        );
        assert_eq!(
            stats.owed_drain_step_rows_max, CHUNK_ROWS,
            "{family:?}: no step read more than 1,024 keys"
        );
        assert_eq!(
            steps_of(&manager, "cursor") - cursor_before,
            expected_steps as u64,
            "{family:?}: ceil(N / 1,024) cursor steps"
        );
        assert_eq!(
            steps_of(&manager, "whole") - whole_before,
            0,
            "{family:?}: no whole-family step"
        );
        assert_eq!(
            receiver.wire.envelopes_with_rows, expected_steps,
            "{family:?}: one charged envelope per step"
        );
        assert_eq!(receiver.wire.envelope_rows_max, CHUNK_ROWS, "{family:?}");
        assert_settled(
            &manager,
            &receiver,
            &table(family, &all(rows)),
            "chunked drain",
        );
    }
}

/// Contract E5: a rule changed behind the cursor is revisited; one changed
/// ahead is sent once at its newest state; a rule withdrawn mid-walk is
/// withdrawn if the receiver holds it and never announced otherwise; and a
/// rule re-announced with the state the receiver holds is not sent again.
/// The keys chosen as behind/ahead come from what the receiver actually
/// received, not hash order.
#[test]
fn flowspec_changes_behind_and_ahead_withdrawals_and_reannounce() {
    for family in FAMILIES {
        let rows = 40u32;
        let (mut manager, mut receiver) = start_owed(family, rows, 8);
        let all_rules: Vec<_> = (0..rows).map(|index| rule(family, index, 0)).collect();
        let index_of = key_index(&all_rules);
        for _ in 0..8 {
            let delivered = receiver.wire.announced.len();
            if delivered >= 3 && delivered <= rows as usize - 3 {
                break;
            }
            tick(&mut manager, &mut receiver);
        }
        let behind: Vec<_> = receiver.wire.announced.clone();
        assert!(
            behind.len() >= 3 && behind.len() <= rows as usize - 3,
            "{family:?}: expected a partial walk, got {}",
            behind.len()
        );
        let behind_set: std::collections::HashSet<_> = behind.iter().cloned().collect();
        assert_eq!(
            behind_set.len(),
            behind.len(),
            "{family:?}: every delivered rule announced once"
        );
        let ahead: Vec<_> = all_rules
            .iter()
            .map(FlowSpecRoute::selection_key)
            .filter(|key| !behind_set.contains(key))
            .collect();
        let (changed_behind, withdrawn_behind, same_behind) =
            (behind[0].clone(), behind[1].clone(), behind[2].clone());
        let (changed_ahead, withdrawn_ahead) = (ahead[0].clone(), ahead[1].clone());
        let changed = [index_of[&changed_behind], index_of[&changed_ahead]];
        let withdrawn = [index_of[&withdrawn_behind], index_of[&withdrawn_ahead]];
        assert_eq!(receiver.wire.table.len(), behind.len());

        send(
            &mut manager,
            changed.map(|index| rule(family, index, 7)).into(),
            vec![withdrawn_behind.clone(), withdrawn_ahead.clone()],
        );
        send(&mut manager, vec![], vec![same_behind.clone()]);
        send(
            &mut manager,
            vec![rule(family, index_of[&same_behind], 0)],
            vec![],
        );
        assert!(
            receiver.rx.is_empty(),
            "{family:?}: an owing cursor stages nothing in ordinary passes"
        );
        drain(&mut manager, &mut receiver);

        let mut expected_rows: Vec<_> = all(rows);
        expected_rows.retain(|(index, _)| !withdrawn.contains(index));
        for (index, variant) in &mut expected_rows {
            if changed.contains(index) {
                *variant = 7;
            }
        }
        assert_settled(
            &manager,
            &receiver,
            &table(family, &expected_rows),
            "changes behind/ahead",
        );
        assert_eq!(
            receiver.wire.count(&changed_behind),
            (2, 0),
            "{family:?}: changed behind revisited once"
        );
        assert_eq!(
            receiver.wire.count(&changed_ahead),
            (1, 0),
            "{family:?}: changed ahead visited once at its newest state"
        );
        assert_eq!(
            receiver.wire.count(&withdrawn_behind),
            (1, 1),
            "{family:?}: withdrawn behind"
        );
        assert_eq!(
            receiver.wire.count(&withdrawn_ahead),
            (0, 0),
            "{family:?}: withdrawn ahead never announced"
        );
        assert_eq!(
            receiver.wire.count(&same_behind),
            (1, 0),
            "{family:?}: re-announced identical rule not sent again"
        );
    }
}

/// A second owe while the cursor is behind leaves it where it is: no rule
/// is skipped, whatever the pass that follows carries, and none is sent
/// twice.
#[test]
fn flowspec_second_owe_mid_walk_skips_and_repeats_nothing() {
    for family in FAMILIES {
        let rows = 40u32;
        let (mut manager, mut receiver) = start_owed(family, rows, 8);
        let all_rules: Vec<_> = (0..rows).map(|index| rule(family, index, 0)).collect();
        let index_of = key_index(&all_rules);
        for _ in 0..2 {
            tick(&mut manager, &mut receiver);
        }
        let behind = receiver.wire.announced.clone();
        assert!(
            !behind.is_empty() && behind.len() < rows as usize,
            "{family:?}: expected a partial walk"
        );
        let changed = behind[0].clone();
        let index = index_of[&changed];
        manager.owe_whole_family(receiver.peer, OwedFamily::of(family).unwrap());
        send(&mut manager, vec![rule(family, index, 5)], vec![]);
        assert!(receiver.rx.is_empty(), "{family:?}: nothing staged");
        drain(&mut manager, &mut receiver);

        let expected_rows: Vec<_> = (0..rows)
            .map(|i| (i, if i == index { 5 } else { 0 }))
            .collect();
        assert_settled(
            &manager,
            &receiver,
            &table(family, &expected_rows),
            "second owe",
        );
        assert_eq!(receiver.wire.count(&changed), (2, 0), "{family:?}");
        assert_eq!(
            receiver.wire.announced.len(),
            rows as usize + 1,
            "{family:?}: each rule once plus the changed rule"
        );
    }
}

/// A flap mid-walk drops the cursor with the session: the new session's
/// initial table is complete, one End-of-RIB after it, and the old session's
/// owed rule set is not replayed.
#[test]
fn flowspec_flap_mid_walk_drops_the_cursor() {
    for family in FAMILIES {
        let rows = 40u32;
        let (mut manager, mut receiver) = start_owed(family, rows, 8);
        tick(&mut manager, &mut receiver);
        assert!(
            !receiver.wire.announced.is_empty() && receiver.wire.table.len() < rows as usize,
            "{family:?}: expected a partial walk"
        );
        let peer = receiver.peer;
        drop(receiver);
        manager.handle_update(RibUpdate::PeerDown {
            peer,
            session_id: 0,
        });
        assert!(!manager.owes(peer, family), "{family:?}: debt dropped");
        assert!(
            manager
                .owed_flowspec_rows
                .iter()
                .all(|rows| rows.len() == 0)
        );
        assert!(manager.owing(peer).is_none(), "{family:?}");
        let mut rx = super::up_session(&mut manager, peer, 1, vec![family], 4096);
        let mut wire = Wire::new(family);
        for _ in 0..32 {
            wire.write(&mut rx);
            if wire.markers >= 1 && !manager.resync_tick_pending() {
                break;
            }
            manager.resync_dirty_peers_bounded();
        }
        assert_eq!(
            wire.table,
            table(family, &all(rows)),
            "{family:?}: exact initial table"
        );
        assert_eq!(wire.markers, 1, "{family:?}: one End-of-RIB");
        assert_eq!(
            wire.rows_after_marker, 0,
            "{family:?}: End-of-RIB after the last row"
        );
        assert!(!manager.owes(peer, family), "{family:?}");
        assert!(!manager.dirty_peers.contains(&peer), "{family:?}");
        assert!(manager.owing(peer).is_none(), "{family:?}");
    }
}

/// A receiver marked dirty mid-walk is resynced: the resync covers the
/// family, the cursor is dropped, and one End-of-RIB follows the resync.
#[test]
fn flowspec_dirty_receiver_mid_walk_is_resynced() {
    for family in FAMILIES {
        let rows = 40u32;
        let (mut manager, mut receiver) = start_owed(family, rows, 8);
        tick(&mut manager, &mut receiver);
        let peer = receiver.peer;
        assert!(
            !receiver.wire.announced.is_empty() && receiver.wire.table.len() < rows as usize,
            "{family:?}: expected a partial walk"
        );
        assert!(manager.mark_outbound_dirty(peer));
        assert!(manager.dirty_peers.contains(&peer));
        drain(&mut manager, &mut receiver);
        assert_eq!(
            receiver.wire.table,
            table(family, &all(rows)),
            "{family:?}: exact rule set"
        );
        assert_eq!(receiver.wire.markers, 1, "{family:?}: one End-of-RIB");
        assert_eq!(
            receiver.wire.rows_after_marker, 0,
            "{family:?}: End-of-RIB after the last row"
        );
        assert!(!manager.owes(peer, family), "{family:?}");
        assert!(!manager.dirty_peers.contains(&peer), "{family:?}");
        assert!(manager.owing(peer).is_none(), "{family:?}");
    }
}

#[test]
fn flowspec_reload_mid_walk_withdraws_only_delivered_rules() {
    use rustbgpd_policy::{Policy, PolicyAction, PolicyChain};

    for family in FAMILIES {
        let (mut manager, mut receiver) = start_owed(family, 40, 8);
        tick(&mut manager, &mut receiver);
        assert_eq!(receiver.wire.table.len(), 8);
        let (reply, mut result) = oneshot::channel();
        manager.handle_update(RibUpdate::ReplacePeerExportPolicy {
            peer: receiver.peer,
            expected_registration: None,
            export_policy: Some(PolicyChain::new(vec![Policy {
                entries: vec![],
                default_action: PolicyAction::Deny,
            }])),
            reply,
        });
        result.try_recv().unwrap().unwrap();
        drain(&mut manager, &mut receiver);
        assert_eq!(receiver.wire.announced.len(), 8);
        assert_eq!(receiver.wire.withdrawn.len(), 8);
        assert!(receiver.wire.table.is_empty());
        assert_eq!(receiver.wire.markers, 1);
        assert_eq!(receiver.wire.rows_after_marker, 0);
        assert!(manager.owing(receiver.peer).is_none());
        assert!(
            manager
                .owed_flowspec_rows
                .iter()
                .all(|rows| rows.len() == 0)
        );
    }
}

fn inject(manager: &mut RibManager, family: (Afi, Safi), index: u32) -> FlowSpecKey {
    let mut route = rule(family, index, 0);
    route.peer = PeerId::LOCAL;
    route.origin_type = crate::RouteOrigin::Local;
    let key = route.selection_key();
    let (reply, mut result) = oneshot::channel();
    manager.handle_update(RibUpdate::InjectFlowSpec { route, reply });
    result.try_recv().unwrap().unwrap();
    key
}

fn revoke(manager: &mut RibManager, key: FlowSpecKey) {
    let (reply, mut result) = oneshot::channel();
    manager.handle_update(RibUpdate::WithdrawFlowSpec {
        key,
        allow_missing: false,
        owner: String::new(),
        override_owner: false,
        reply,
    });
    result.try_recv().unwrap().unwrap();
}

/// A stalled reader loses its cursor while a GR waiter holds selection.
/// Recovery must retract its local rules now, not at the waiter's deadline.
#[test]
fn flowspec_cap_eviction_mid_walk_recovers_revocations_inside_the_hold() {
    check_held_eviction((Afi::Ipv4, Safi::FlowSpec), false);
    check_held_eviction((Afi::Ipv6, Safi::FlowSpecVpn), true);
}

fn check_held_eviction(family: (Afi, Safi), grouped: bool) {
    let mut manager = deferral_manager(vec![family], CHUNK_ROWS);
    manager.test_force_ungrouped = !grouped;
    manager.flush_poll_budget = Duration::ZERO;
    register_test_peer(&mut manager, peer_v4(SRC), 0);
    let peer = peer_v4(Ipv4Addr::new(10, 0, 60, 1));
    let mut rx = up(&mut manager, peer, vec![V4, family]);
    send_all(&mut rx);
    assert_eq!(manager.grouped_member_of(peer).is_some(), grouped);
    let mut receiver = Receiver {
        peer,
        rx,
        wire: Wire::new(family),
    };
    let mut waiter = connect_families(
        &mut manager,
        Ipv4Addr::new(192, 0, 2, 83),
        vec![family],
        true,
    );
    manager.owe_eor(peer, family);
    let credit = manager.outbound_credit_handle(peer);
    let partial = OutboundCharge::new(&credit, CHUNK_ROWS - 8);
    let hold = OutboundCharge::new(&credit, 8);
    let keys: Vec<_> = (0..9)
        .map(|index| {
            let key = inject(&mut manager, family, index);
            send_all(&mut waiter);
            key
        })
        .collect();
    drop(hold);
    tick(&mut manager, &mut receiver);
    assert_eq!(receiver.wire.table.len(), 8);
    assert!(manager.owes(peer, family));

    let hold = OutboundCharge::new(&credit, 8);
    for key in keys {
        revoke(&mut manager, key);
        send_all(&mut waiter);
    }
    // Rotate fresh keys through a one-rule table past the stalled reader.
    for index in 9..4300 {
        let key = inject(&mut manager, family, index);
        revoke(&mut manager, key);
        send_all(&mut waiter);
        if manager.owed_row_evicted.contains(&peer) {
            break;
        }
    }
    assert!(manager.owed_row_evicted.contains(&peer));
    assert_paced_fallbacks(&manager.metrics, &[("owed_rows", "owed_row_cap", 1.0)]);
    let remote = rule(family, 5000, 0);
    let expected = table(family, &[(5000, 0)]);
    send(&mut manager, vec![remote], vec![]);
    assert!(receiver.rx.is_empty());
    drop((partial, hold));
    tick(&mut manager, &mut receiver);
    assert!(manager.selection_deferred(family));
    assert_eq!(receiver.wire.withdrawn.len(), 8, "revoke before release");
    assert!(receiver.wire.table.is_empty(), "received rule still held");
    assert_eq!(receiver.wire.markers, 0);
    assert!(!manager.owes(peer, family), "no dead cursor after resync");
    manager.expire_selection_deferral();
    drain(&mut manager, &mut receiver);
    assert_eq!(receiver.wire.table, expected);
    assert_eq!(receiver.wire.markers, 1);
    assert_eq!(receiver.wire.rows_after_marker, 0);
    assert!(!manager.owed_row_evicted.contains(&peer));
    assert!(
        manager
            .owed_flowspec_rows
            .iter()
            .all(|rows| rows.len() == 0)
    );
}

/// A ROUTE-REFRESH mid-walk absorbs the rest of the walk into its own
/// operation: the owed rules, then the End-of-RIB that waited for them,
/// then the answer behind its `BoRR`. The cursor is gone afterwards.
#[test]
fn flowspec_refresh_mid_walk_absorbs_the_rest_of_the_walk() {
    for family in FAMILIES {
        let (mut manager, mut receiver) = start_owed(family, 32, 8);
        tick(&mut manager, &mut receiver);
        assert_eq!(receiver.wire.table.len(), 8);
        let peer = receiver.peer;
        manager.handle_update(RibUpdate::RouteRefreshRequest {
            peer,
            session_id: 0,
            afi: family.0,
            safi: family.1,
            queued: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true)),
        });
        let mut sent = super::held(&mut receiver.rx);
        let answer = sent.pop().expect("refresh answer");
        for update in &sent {
            assert_eq!(update.refresh_markers, []);
            receiver.wire.apply(update);
        }
        let expected = table(family, &all(32));
        assert_eq!(
            receiver.wire.table, expected,
            "{family:?}: complete before BoRR"
        );
        assert_eq!(receiver.wire.announced.len(), 32, "no repeated rule");
        assert_eq!(receiver.wire.withdrawn, []);
        assert_eq!(receiver.wire.markers, 1);
        assert_eq!(receiver.wire.rows_after_marker, 0);
        assert_eq!(
            answer.refresh_markers,
            [
                (family.0, family.1, rustbgpd_wire::RouteRefreshSubtype::BoRR),
                (family.0, family.1, rustbgpd_wire::RouteRefreshSubtype::EoRR),
            ]
        );
        assert_eq!(answer.end_of_rib, [family]);
        let mut refreshed = Wire::new(family);
        refreshed.apply(&answer);
        assert_eq!(refreshed.table, expected);
        assert_eq!(refreshed.announced.len(), 32);
        assert!(manager.owing(peer).is_none());
        assert!(manager.eor_pending(peer).is_empty());
        drop((sent, answer));
        manager.resync_dirty_peers_bounded();
        assert!(
            receiver.rx.is_empty(),
            "{family:?}: nothing follows the answer"
        );
    }
}

/// Each full page must answer its own query before the next rule is copied.
/// A checkpoint at either end of the refresh cannot serve these probes.
#[test]
fn flowspec_refresh_answers_readiness_before_distributing_the_remainder() {
    for family in FAMILIES {
        let rows = u32::try_from(3 * CHUNK_ROWS + 2).unwrap();
        let (mut manager, mut receiver) = start_owed(family, rows, CHUNK_ROWS);
        tick(&mut manager, &mut receiver);
        let delivered = receiver.wire.table.len();
        let remaining = usize::try_from(rows).unwrap() - delivered;
        assert!(
            delivered > 0 && remaining > 2 * CHUNK_ROWS,
            "{family:?}: expected more than two pages, delivered {delivered} of {rows}"
        );
        assert!(
            manager.owes(receiver.peer, family),
            "{family:?}: the remainder is still owed"
        );
        let peer = receiver.peer;
        let (readiness_tx, readiness_rx) = mpsc::channel(2);
        manager.readiness_rx = Some(readiness_rx);

        let answered = Arc::new(Mutex::new(0));
        manager.replacement_readiness_test_hook = Some(Arc::new({
            let answered = Arc::clone(&answered);
            let pending = Mutex::new(None);
            move |stage| match stage {
                "before_cursor_page_checkpoint" => {
                    let (reply, response) = oneshot::channel();
                    readiness_tx
                        .try_send(crate::RibReadinessQuery::LocRibCount {
                            reply,
                            enqueued: Instant::now(),
                        })
                        .unwrap();
                    *pending.lock().unwrap() = Some(response);
                }
                "after_cursor_page_checkpoint" => {
                    let mut response = pending.lock().unwrap().take().unwrap();
                    let mut pages = answered.lock().unwrap();
                    assert!(
                        matches!(response.try_recv(), Ok(Ok(_))),
                        "{family:?}: readiness unanswered at page {} inside cursor copy",
                        *pages + 1
                    );
                    *pages += 1;
                }
                _ => {}
            }
        }));
        manager.handle_update(RibUpdate::RouteRefreshRequest {
            peer,
            session_id: 0,
            afi: family.0,
            safi: family.1,
            queued: Arc::new(std::sync::atomic::AtomicBool::new(true)),
        });
        assert!(
            manager.owing(peer).is_none(),
            "{family:?}: refresh left debt"
        );
        assert_eq!(
            *answered.lock().unwrap(),
            remaining / CHUNK_ROWS,
            "{family:?}: expected a readiness reply at every full page"
        );
    }
}

#[test]
fn weighted_cursor_finishes_the_rule_that_reaches_or_crosses_credit() {
    for safi in [Safi::FlowSpec, Safi::FlowSpecVpn] {
        // Six units per rule: exact fit, partial remainder, oversized first rule.
        for limit in [12, 11, 5] {
            let family = (Afi::Ipv4, safi);
            let mut manager = cursor_manager(limit);
            let mut receiver = connect(&mut manager, 1, family);
            let credit = manager.outbound_credit_handle(receiver.peer);
            let hold = OutboundCharge::new(&credit, limit);
            let rules: Vec<_> = (0..5).map(|i| super::credit_rule(safi, i, 32)).collect();
            let expected: Table = rules
                .iter()
                .map(|r| (r.selection_key(), r.attributes.clone()))
                .collect();
            send(&mut manager, rules, vec![]);
            drop(hold);
            let mut remaining = expected.len();
            while remaining != 0 {
                let count = remaining.min(limit.div_ceil(6));
                manager.resync_dirty_peers_bounded();
                assert_eq!(credit.units(), 6 * count);
                assert_eq!(credit.rows(), count);
                receiver.write();
                remaining -= count;
            }
            assert_eq!(receiver.wire.table, expected);
            assert_eq!(receiver.wire.announced.len(), 5);
            assert!(manager.owing(receiver.peer).is_none());
        }
    }
}

#[test]
fn flowspec_marker_under_churn() {
    for family in FAMILIES {
        for width in [16, 17, 32] {
            let (mut manager, mut receiver) = start_owed(family, 32, 16);
            for list in manager.owed_flowspec_rows.as_mut() {
                list.sort_starting_log();
            }
            let rows = super::super::churn_until_marker(all(32), 16, width, |batch| {
                if !batch.is_empty() {
                    send(
                        &mut manager,
                        batch.iter().map(|&(i, v)| rule(family, i, v)).collect(),
                        vec![],
                    );
                }
                tick(&mut manager, &mut receiver);
                let wire = &receiver.wire;
                (wire.markers, wire.table.len(), wire.rows_after_marker)
            });
            drain(&mut manager, &mut receiver);
            assert_eq!(receiver.wire.table, table(family, &rows));
            assert_eq!(receiver.wire.markers, 1);
            assert_eq!((receiver.wire.uncharged, receiver.wire.latched), (0, 0));
            assert_eq!(receiver.wire.envelope_rows_max, 16);
            assert!(!manager.owes(receiver.peer, family));
        }
    }
}

#[test]
fn weighted_marker_under_churn() {
    let family = FAMILIES[0];
    let mut manager = cursor_manager(11);
    let mut receiver = connect(&mut manager, 1, family);
    let credit = manager.outbound_credit_handle(receiver.peer);
    let hold = OutboundCharge::new(&credit, 11);
    let weighted = |i, v| {
        let mut route = super::credit_rule(family.1, u8::try_from(i).unwrap(), 32);
        route.attributes = rule(family, i, v).attributes;
        route
    };
    send(
        &mut manager,
        (0..10).map(|i| weighted(i, 0)).collect(),
        vec![],
    );
    drop(hold);
    manager.owe_eor(receiver.peer, family);
    let rows = super::super::churn_until_marker(all(10), 2, 10, |batch| {
        if !batch.is_empty() {
            send(
                &mut manager,
                batch.iter().map(|&(i, v)| weighted(i, v)).collect(),
                vec![],
            );
        }
        manager.resync_dirty_peers_bounded();
        assert_eq!(credit.units(), 12, "two complete six-unit rules");
        receiver.write();
        let wire = &receiver.wire;
        (wire.markers, wire.table.len(), wire.rows_after_marker)
    });
    drain(&mut manager, &mut receiver);
    let expected: Table = rows
        .into_iter()
        .map(|(i, v)| {
            let r = weighted(i, v);
            (r.selection_key(), r.attributes)
        })
        .collect();
    assert_eq!(receiver.wire.table, expected);
    assert_eq!(receiver.wire.markers, 1);
}

/// The second page crosses the original head. The next two pages
/// visit the first sixteen keys even though every rule keeps moving.
fn mid_sweep(family: (Afi, Safi)) -> (RibManager, Receiver) {
    let (mut manager, mut receiver) = start_owed(family, 40, 8);
    for list in manager.owed_flowspec_rows.as_mut() {
        list.sort_starting_log();
    }
    tick(&mut manager, &mut receiver);
    for version in 1..=3 {
        for i in 0..40 {
            send(&mut manager, vec![rule(family, i, version)], vec![]);
        }
        tick(&mut manager, &mut receiver);
    }
    assert_eq!(receiver.wire.markers, 0);
    assert!(receiver.wire.table.len() >= 16 && receiver.wire.table.len() < 40);
    (manager, receiver)
}

#[test]
fn marker_under_churn_flap_during_key_sweep_drops_session() {
    for family in FAMILIES {
        let (mut manager, receiver) = mid_sweep(family);
        let peer = receiver.peer;
        drop(receiver);
        manager.handle_update(RibUpdate::PeerDown {
            peer,
            session_id: 0,
        });
        assert!(!manager.owes(peer, family), "{family:?}: debt dropped");
        assert!(
            manager
                .owed_flowspec_rows
                .iter()
                .all(|rows| rows.len() == 0),
            "{family:?}"
        );
        assert!(manager.owing(peer).is_none(), "{family:?}");
        let mut rx = super::up_session(&mut manager, peer, 1, vec![family], 4096);
        let mut wire = Wire::new(family);
        for _ in 0..64 {
            wire.write(&mut rx);
            if wire.markers >= 1 && !manager.resync_tick_pending() {
                break;
            }
            manager.resync_dirty_peers_bounded();
        }
        let expected = table(family, &(0..40).map(|i| (i, 3)).collect::<Vec<_>>());
        assert_eq!(wire.table, expected, "{family:?}: exact initial table");
        assert_eq!(wire.markers, 1, "{family:?}: one End-of-RIB");
        assert_eq!(wire.rows_after_marker, 0, "{family:?}");
        assert!(!manager.owes(peer, family), "{family:?}");
        assert!(!manager.dirty_peers.contains(&peer), "{family:?}");
        assert!(manager.owing(peer).is_none(), "{family:?}");
    }
}

#[test]
fn marker_under_churn_reload_during_key_sweep_withdraws_only_delivered() {
    use rustbgpd_policy::{Policy, PolicyAction, PolicyChain};

    for family in FAMILIES {
        let (mut manager, mut receiver) = mid_sweep(family);
        let delivered = receiver.wire.table.len();
        let announced = receiver.wire.announced.len();
        let (reply, mut result) = oneshot::channel();
        manager.handle_update(RibUpdate::ReplacePeerExportPolicy {
            peer: receiver.peer,
            expected_registration: None,
            export_policy: Some(PolicyChain::new(vec![Policy {
                entries: vec![],
                default_action: PolicyAction::Deny,
            }])),
            reply,
        });
        result.try_recv().unwrap().unwrap();
        drain(&mut manager, &mut receiver);
        assert_eq!(receiver.wire.announced.len(), announced, "{family:?}");
        assert_eq!(receiver.wire.withdrawn.len(), delivered, "{family:?}");
        assert!(receiver.wire.table.is_empty(), "{family:?}");
        assert_eq!(receiver.wire.markers, 1, "{family:?}");
        assert_eq!(receiver.wire.rows_after_marker, 0, "{family:?}");
        assert!(manager.owing(receiver.peer).is_none(), "{family:?}");
        assert!(
            manager
                .owed_flowspec_rows
                .iter()
                .all(|rows| rows.len() == 0),
            "{family:?}"
        );
    }
}

#[test]
fn marker_under_churn_cap_eviction_during_key_sweep_recovers() {
    for family in FAMILIES {
        let (mut manager, mut receiver) = mid_sweep(family);
        let peer = receiver.peer;
        let credit = manager.outbound_credit_handle(peer);
        let hold = OutboundCharge::new(&credit, 8);
        let mut evicted = false;
        for batch in 0..16u32 {
            let start = 10_000 + batch * 512;
            let routes: Vec<_> = (start..start + 512)
                .map(|index| rule(family, index, 0))
                .collect();
            let withdrawn: Vec<_> = routes.iter().map(FlowSpecRoute::selection_key).collect();
            send(&mut manager, routes, vec![]);
            send(&mut manager, vec![], withdrawn);
            if manager.owed_row_evicted.contains(&peer) {
                evicted = true;
                break;
            }
        }
        assert!(evicted, "{family:?}: no cap eviction during key sweep");
        assert_paced_fallbacks(&manager.metrics, &[("owed_rows", "owed_row_cap", 1.0)]);
        drop(hold);
        drain(&mut manager, &mut receiver);
        let expected = table(family, &(0..40).map(|i| (i, 3)).collect::<Vec<_>>());
        assert_eq!(receiver.wire.table, expected, "{family:?}");
        assert_eq!(receiver.wire.markers, 1, "{family:?}");
        assert_eq!(receiver.wire.rows_after_marker, 0, "{family:?}");
        assert!(!manager.owed_row_evicted.contains(&peer), "{family:?}");
        assert!(
            manager
                .owed_flowspec_rows
                .iter()
                .all(|rows| rows.len() == 0),
            "{family:?}"
        );
    }
}
