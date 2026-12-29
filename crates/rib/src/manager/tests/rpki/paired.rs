//! Every event a neighbor gets while the validation tables change, checked
//! against the pairs of tables that existed together.

use super::paged::{A, B, PAGE, path, routes, withdraw};
use super::*;
use crate::manager::vrp_validation::{ASPA_PREFIX_REFRESHES, VALIDATION_WORK};
use rustbgpd_policy::{Policy, PolicyAction, PolicyChain, PolicyStatement, RouteModifications};
use rustbgpd_rpki::{
    AspaRecord, AspaTable, AspaTableUpdate, RpkiTableUpdate, ValidationTableUpdate, VrpEntry,
};
use rustbgpd_wire::AspaValidation;
use std::collections::{BTreeMap, VecDeque};

const ORIGIN: u32 = 65003;
const PROVIDER: u32 = 65002;

/// The tables of one moment, as plain data.
#[derive(Clone, Default, PartialEq)]
struct Pair {
    vrps: Vec<VrpEntry>,
    /// Customer to its authorized providers.
    aspas: BTreeMap<u32, Vec<u32>>,
}

impl Pair {
    /// RFC 6811, and the one customer-to-provider hop of a two-AS path. Uses
    /// nothing of the code under test.
    fn judge(&self, route: &Route) -> (RpkiValidation, AspaValidation) {
        let Prefix::V4(prefix) = route.prefix else {
            unreachable!()
        };
        let asns: Vec<u32> = route.as_path().unwrap().asns().collect();
        let [neighbor, origin] = asns[..] else {
            unreachable!()
        };
        let mut rpki = RpkiValidation::NotFound;
        for vrp in &self.vrps {
            let IpAddr::V4(addr) = vrp.prefix else {
                unreachable!()
            };
            let shift = 32 - u32::from(vrp.prefix_len);
            let covers = vrp.prefix_len <= prefix.len
                && u32::from(addr).checked_shr(shift) == u32::from(prefix.addr).checked_shr(shift);
            if covers && vrp.origin_asn == origin && prefix.len <= vrp.max_len {
                rpki = RpkiValidation::Valid;
                break;
            } else if covers {
                rpki = RpkiValidation::Invalid;
            }
        }
        let aspa = match self.aspas.get(&origin) {
            None => AspaValidation::Unknown,
            Some(providers) if providers.contains(&neighbor) => AspaValidation::Valid,
            Some(_) => AspaValidation::Invalid,
        };
        (rpki, aspa)
    }

    fn aspa_table(&self) -> Arc<AspaTable> {
        Arc::new(AspaTable::new(
            self.aspas
                .iter()
                .map(|(&customer_asn, providers)| AspaRecord {
                    customer_asn,
                    provider_asns: providers.clone(),
                })
                .collect(),
        ))
    }
}

/// What the cache manager publishes when `old` becomes `new`: only the
/// tables that differ, in full or with what changed.
fn update(old: &Pair, new: &Pair, full: (bool, bool)) -> RibUpdate {
    let missing = |a: &[VrpEntry], b: &[VrpEntry]| {
        let missing = a.iter().filter(|vrp| !b.contains(vrp));
        missing.cloned().collect::<Vec<_>>()
    };
    let mut delta = missing(&old.vrps, &new.vrps);
    delta.extend(missing(&new.vrps, &old.vrps));
    let changed: std::collections::HashSet<u32> = old
        .aspas
        .keys()
        .chain(new.aspas.keys())
        .filter(|asn| old.aspas.get(asn) != new.aspas.get(asn))
        .copied()
        .collect();
    RibUpdate::ValidationTables {
        update: ValidationTableUpdate::new(
            (old.vrps != new.vrps)
                .then(|| RpkiTableUpdate::new(delta_table(&new.vrps), (!full.0).then_some(delta))),
            (old.aspas != new.aspas)
                .then(|| AspaTableUpdate::new(new.aspa_table(), (!full.1).then_some(changed))),
        ),
        admission: None,
    }
}

#[derive(Clone, Copy, Debug)]
enum Export {
    /// Denies a route if either verdict is Invalid.
    DenyEitherInvalid,
    /// Permits a route only if one of the verdicts is Valid.
    PermitEitherValid,
}

impl Export {
    fn chain(self) -> PolicyChain {
        let statement = |rpki, aspa, action| PolicyStatement {
            prefix: None,
            ge: None,
            le: None,
            action,
            match_community: vec![],
            match_as_path: None,
            match_neighbor_set: None,
            match_route_type: None,
            match_evpn_route_type: None,
            match_rpki_validation: rpki,
            match_aspa_validation: aspa,
            match_as_path_length_ge: None,
            match_as_path_length_le: None,
            match_local_pref_ge: None,
            match_local_pref_le: None,
            match_med_ge: None,
            match_med_le: None,
            match_next_hop: None,
            modifications: RouteModifications::default(),
        };
        let (rpki, aspa, action, default_action) = match self {
            Self::DenyEitherInvalid => (
                RpkiValidation::Invalid,
                AspaValidation::Invalid,
                PolicyAction::Deny,
                PolicyAction::Permit,
            ),
            Self::PermitEitherValid => (
                RpkiValidation::Valid,
                AspaValidation::Valid,
                PolicyAction::Permit,
                PolicyAction::Deny,
            ),
        };
        PolicyChain::new(vec![Policy {
            entries: vec![
                statement(Some(rpki), None, action),
                statement(None, Some(aspa), action),
            ],
            default_action,
        }])
    }

    fn permits(self, (rpki, aspa): (RpkiValidation, AspaValidation)) -> bool {
        match self {
            Self::DenyEitherInvalid => {
                rpki != RpkiValidation::Invalid && aspa != AspaValidation::Invalid
            }
            Self::PermitEitherValid => {
                rpki == RpkiValidation::Valid || aspa == AspaValidation::Valid
            }
        }
    }
}

#[derive(Debug)]
enum Event {
    Announce(Route),
    Withdraw((Prefix, u32)),
}

type Outbound = mpsc::Receiver<crate::update::OutboundRouteUpdate>;

fn sent(outbound: &mut Outbound) -> Vec<Event> {
    let mut events = Vec::new();
    while let Ok(update) = outbound.try_recv() {
        events.extend(
            update
                .shared_withdraw
                .iter()
                .chain(&update.withdraw)
                .copied()
                .map(Event::Withdraw),
        );
        events.extend(update.announce.iter().cloned().map(Event::Announce));
    }
    events
}

fn vrp(origin: u32) -> VrpEntry {
    delta_vrp(Ipv4Addr::new(10, 0, 0, 0), 8, 32, origin)
}

fn pair(origin: u32, provider: u32) -> Pair {
    Pair {
        vrps: vec![vrp(origin)],
        aspas: BTreeMap::from([(ORIGIN, vec![provider])]),
    }
}

/// Hand over one change and finish its walk, collecting every event.
fn step_through(m: &mut RibManager, outbound: &mut Outbound, update: RibUpdate) -> Vec<Event> {
    m.handle_update(update);
    let mut events = sent(outbound);
    while m.advance_validation_walk() {
        events.extend(sent(outbound));
    }
    events
}

/// One cache transfer turns the origin Invalid and authorizes the provider,
/// or the reverse. Export policy decides the same before and after, so the
/// neighbor must not hear of the routes at all.
#[test]
fn a_change_of_both_tables_shows_no_verdict_that_never_existed() {
    let n = u32::try_from(3 * PAGE).unwrap();
    let states = [pair(ORIGIN, 64999), pair(1, PROVIDER)];
    // The first denies both states, the second permits both.
    for export in [Export::DenyEitherInvalid, Export::PermitEitherValid] {
        for case in 0..16 {
            let bit = |b: u32| case >> b & 1 == 1;
            let (grouped, full) = (bit(0), (bit(1), bit(2)));
            let [old, new] = if bit(3) {
                [&states[1], &states[0]]
            } else {
                [&states[0], &states[1]]
            };
            let (mut m, _, mut outbound) =
                advertised_validation_fixture(grouped, Some(export.chain()));
            let first = update(&Pair::default(), old, (true, true));
            step_through(&mut m, &mut outbound, first);
            routes(&mut m, A, (0..n).map(|i| path(A, i, PROVIDER)).collect());
            let row = path(A, 0, PROVIDER);
            let announced = usize::from(export.permits(old.judge(&row))) * 3 * PAGE;
            assert_eq!(sent(&mut outbound).len(), announced);

            let events = step_through(&mut m, &mut outbound, update(old, new, full));
            assert!(
                events.is_empty(),
                "{export:?} grouped={grouped} full={full:?}: {} events, first {:?}",
                events.len(),
                events[0]
            );
            let verdicts = stored_verdicts(&m, peer_v4(A));
            assert_eq!(verdicts.len(), 3 * PAGE);
            for (_, rpki, aspa) in verdicts {
                assert_eq!((rpki, aspa), new.judge(&row));
            }
        }
    }
}

/// What the neighbor was told, and what the sources advertise.
#[derive(Default)]
struct Ledger {
    routes: BTreeMap<(Prefix, Ipv4Addr), Route>,
    /// By prefix and path ID. A grouped neighbor gets the best path only, the
    /// other one every path.
    held: BTreeMap<(Prefix, u32), Route>,
    best_only: bool,
    announced: usize,
    withdrawn: usize,
}

impl Ledger {
    /// Each event must follow from the pair before or the pair after the
    /// change under way. Call it after each action, while `routes` is what the
    /// events were decided on.
    fn check(&mut self, events: Vec<Event>, export: Export, window: &[Pair; 2], context: &str) {
        for event in events {
            match event {
                Event::Announce(row) => {
                    self.announced += 1;
                    let state = (row.validation_state, row.aspa_state);
                    let pairs = window.each_ref().map(|pair| pair.judge(&row));
                    assert!(
                        pairs.contains(&state) && export.permits(state),
                        "{context}: announced {} with {state:?}, the pairs say {pairs:?}",
                        row.prefix,
                    );
                    self.held.insert((row.prefix, row.path_id), row);
                }
                Event::Withdraw(key) => {
                    self.withdrawn += 1;
                    let row = self.held.remove(&key).expect("only what was announced");
                    let rows = [A, B].into_iter().filter_map(|source| {
                        let due = self.best_only || row.peer == peer_v4(source);
                        due.then(|| self.routes.get(&(key.0, source))).flatten()
                    });
                    let mut rows = rows.peekable();
                    let denies = |pair: &Pair, row| !export.permits(pair.judge(row));
                    assert!(
                        rows.peek().is_none()
                            || rows.any(|row| window.iter().any(|pair| denies(pair, row))),
                        "{context}: withdrew {}, which both pairs permit",
                        key.0,
                    );
                }
            }
        }
    }
}

/// Random table changes, also while earlier ones are walked, and random route
/// changes between the pages. Each step the neighbor sees must follow from
/// the pair before or the pair after the change under way.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one history: tables, routes, pages and the judge advance together"
)]
fn random_histories_publish_only_what_a_pair_that_existed_decides() {
    let n = 5 * u32::try_from(PAGE).unwrap() / 2;
    let (mut announced, mut withdrawn, mut waited) = (0, 0, 0);
    for seed in [0x2807_u32, 42] {
        for export in [Export::DenyEitherInvalid, Export::PermitEitherValid] {
            let mut rng = seed;
            let mut next = |below: u32| {
                rng = rng.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                (rng >> 8) % below
            };
            let route = |source, i, pick: u32| {
                let neighbor = PROVIDER + pick % 2;
                let mut route = make_route_with_as_path(
                    Ipv4Prefix::new(Ipv4Addr::from(0x0a00_0000 + i), 32),
                    source,
                    vec![neighbor, 65010 + pick / 2 % 3],
                );
                route.aspa_context = path(source, i, neighbor).aspa_context;
                route
            };
            let (mut m, _, mut outbound) =
                advertised_validation_fixture(seed % 2 == 0, Some(export.chain()));
            let mut ledger = Ledger {
                best_only: seed % 2 == 0,
                ..Ledger::default()
            };
            // The pair before the change under way, and the one it leads to.
            let mut window = [Pair::default(), Pair::default()];
            for (source, share) in [(A, 1), (B, 3)] {
                let rows: Vec<_> = (0..n)
                    .step_by(share)
                    .map(|i| route(source, i, next(6)))
                    .collect();
                let keyed = rows.iter().map(|row| ((row.prefix, source), row.clone()));
                ledger.routes.extend(keyed);
                routes(&mut m, source, rows);
                ledger.check(sent(&mut outbound), export, &window, "first routes");
            }
            let mut published = Pair::default();
            let mut waiting: VecDeque<(Pair, RibUpdate)> = VecDeque::new();
            for turn in 0.. {
                let context = format!("seed={seed} {export:?} turn={turn}");
                if turn < 60 && next(3) == 0 && waiting.len() < 3 {
                    let mut pair = published.clone();
                    let kinds = next(4);
                    if kinds != 1 {
                        let len = next(4) as usize;
                        pair.vrps = (0..3)
                            .map(|third| {
                                let base = Ipv4Addr::from(0x0a00_0000 + third * 1024);
                                delta_vrp(base, 22, 32, 65010 + next(4))
                            })
                            .take(len)
                            .collect();
                    }
                    if kinds != 2 {
                        pair.aspas = (65010..65013)
                            .filter_map(|asn| match next(3) {
                                0 => None,
                                pick => Some((asn, vec![PROVIDER + pick - 1])),
                            })
                            .collect();
                    }
                    let full = (next(3) == 0, next(3) == 0);
                    if pair != published {
                        waiting.push_back((pair.clone(), update(&published, &pair, full)));
                        published = pair;
                    }
                }
                if let Some((_, update)) = waiting.front() {
                    if m.validation_waits(update) {
                        waited += 1;
                    } else {
                        let (pair, update) = waiting.pop_front().unwrap();
                        window[1] = pair;
                        m.handle_update(update);
                        ledger.check(sent(&mut outbound), export, &window, &context);
                    }
                }
                for _ in 0..next(12) {
                    let (i, source) = (next(n), [A, B][next(2) as usize]);
                    let row = route(source, i, next(6));
                    if next(4) == 0 {
                        ledger.routes.remove(&(row.prefix, source));
                        withdraw(&mut m, source, row.prefix);
                    } else {
                        ledger.routes.insert((row.prefix, source), row.clone());
                        routes(&mut m, source, vec![row]);
                    }
                    ledger.check(sent(&mut outbound), export, &window, &context);
                }
                m.advance_validation_walk();
                ledger.check(sent(&mut outbound), export, &window, &context);
                if m.validation_walk.is_none() {
                    window[0] = window[1].clone();
                    if turn >= 60 && waiting.is_empty() {
                        break;
                    }
                }
            }
            // The end state is what the last pair decides.
            for (&(prefix, source), row) in &ledger.routes {
                let stored = m.ribs[&peer_v4(source)].get(&prefix, 0).unwrap();
                assert_eq!(
                    (stored.validation_state, stored.aspa_state),
                    published.judge(row)
                );
            }
            let due = |(&(prefix, source), row): (&(Prefix, Ipv4Addr), &Route)| {
                let best = m.loc_rib.get(&prefix).map(|best| best.peer);
                let sent = !ledger.best_only || best == Some(peer_v4(source));
                (sent && export.permits(published.judge(row))).then_some((prefix, peer_v4(source)))
            };
            let due: HashSet<_> = ledger.routes.iter().filter_map(due).collect();
            let held: HashSet<_> = ledger
                .held
                .values()
                .map(|row| (row.prefix, row.peer))
                .collect();
            assert_eq!(held, due, "seed={seed} {export:?}");
            announced += ledger.announced;
            withdrawn += ledger.withdrawn;
        }
    }
    assert!(announced > 1000 && withdrawn > 1000 && waited > 20);
}

/// The source's enhanced refresh overlaps both a policy replacement and a
/// paired cache change. One path per prefix lets the reference decide every
/// export from the last refresh window alone, without consulting the RIB.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one history orders a refresh, a policy change and a cache change"
)]
fn random_histories_of_refresh_and_reload_during_validation() {
    use crate::manager::tests::orr_and_held_first_table::{Rng, setting};

    let mut prior = pair(ORIGIN, PROVIDER);
    let new = pair(1, PROVIDER + 1);
    // Spend the first page withdrawing ranges with no routes.
    prior.vrps.splice(
        0..0,
        (0..PAGE).map(|i| {
            delta_vrp(
                Ipv4Addr::from(0xc000_0000 + u32::try_from(i).unwrap()),
                32,
                32,
                1,
            )
        }),
    );
    let tables = |from: &Pair, to: &Pair, full| {
        let RibUpdate::ValidationTables { update, .. } = update(from, to, (full, full)) else {
            unreachable!()
        };
        update
    };
    let initial = tables(&Pair::default(), &prior, true);
    let changes = tables(&prior, &new, false);
    for seed in 0..setting("VALIDATION_REFRESH_HISTORIES", 32) {
        let mut rng = Rng::new(seed);
        let export = Export::PermitEitherValid;
        let (mut m, target, mut rx) =
            advertised_validation_fixture(seed % 2 == 0, Some(Export::DenyEitherInvalid.chain()));
        m.start_validation_walk(initial.clone(), None);
        routes(&mut m, A, (0..8).map(|i| path(A, i, PROVIDER)).collect());
        let begin = || RibUpdate::BeginRouteRefresh {
            peer: peer_v4(A),
            session_id: 0,
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
        };
        m.handle_update(begin());
        m.start_validation_walk(changes.clone(), None);
        assert!(m.validation_walk.is_some());
        let mut live = BTreeMap::new();
        let reload = rng.next(9);
        let repeat = rng.next(10);
        let resume = rng.next(10);
        for turn in 0..9 {
            if turn >= resume {
                m.advance_validation_walk();
            }
            if turn == reload {
                let (reply, mut done) = oneshot::channel();
                m.handle_update(RibUpdate::ReplacePeerExportPolicy {
                    peer: target,
                    expected_registration: None,
                    export_policy: Some(export.chain()),
                    reply,
                });
                done.try_recv().unwrap().unwrap();
            }
            if turn == repeat {
                m.handle_update(begin());
                live.clear();
            }
            let key = u32::try_from(rng.next(12)).unwrap();
            let row = path(A, key, PROVIDER + u32::try_from(rng.next(2)).unwrap());
            if rng.next(4) == 0 {
                live.remove(&row.prefix);
                withdraw(&mut m, A, row.prefix);
            } else {
                live.insert(row.prefix, row.clone());
                routes(&mut m, A, vec![row]);
            }
        }
        m.handle_update(RibUpdate::EndRouteRefresh {
            peer: peer_v4(A),
            session_id: 0,
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
        });
        for _ in 0..4 {
            if !m.advance_validation_walk() {
                break;
            }
        }
        assert!(m.validation_walk.is_none(), "seed {seed}");
        let mut held = BTreeMap::new();
        for event in sent(&mut rx) {
            match event {
                Event::Announce(row) => {
                    held.insert((row.prefix, row.path_id), row.attributes);
                }
                Event::Withdraw(key) => {
                    held.remove(&key);
                }
            }
        }
        let got: Vec<_> = held.into_iter().map(|((p, _), attrs)| (p, attrs)).collect();
        let want: Vec<_> = live
            .into_iter()
            .filter(|(_, row)| export.permits(new.judge(row)))
            .map(|(p, row)| (p, row.attributes))
            .collect();
        assert_eq!(got, want, "seed {seed}");
    }
}

/// A manager with `old` installed and eight pages of routes from one source.
fn eight_pages(old: &Pair) -> RibManager {
    let n = u32::try_from(8 * PAGE).unwrap();
    let mut m = delta_manager();
    m.handle_update(update(&Pair::default(), old, (true, true)));
    insert_routes(&mut m, A, (0..n).map(|i| path(A, i, PROVIDER)).collect());
    m
}

/// RPKI lookups, ASPA filter visits, prefixes the ASPA pass refreshed, and
/// actor turns of one change.
fn work(old: &Pair, new: &Pair, full: (bool, bool)) -> (u64, u64, u64, u64) {
    let mut m = eight_pages(old);
    VALIDATION_WORK.set((0, 0));
    ASPA_PREFIX_REFRESHES.set(0);
    m.handle_update(update(old, new, full));
    let mut turns = 1;
    while m.advance_validation_walk() {
        turns += 1;
    }
    let (rpki, aspa) = VALIDATION_WORK.get();
    (rpki, aspa, ASPA_PREFIX_REFRESHES.get(), turns)
}

/// A change of one table costs what it did when each table had its own
/// message, and one walk serves a change of both. Only a VRP delta that names
/// a range twice, as one VRP for another does, brings the ASPA verdicts of the
/// first page current twice.
#[test]
fn one_update_costs_one_walk() {
    let old = pair(ORIGIN, 64999);
    let aspas = pair(ORIGIN, PROVIDER);
    // One more VRP, over the first page only.
    let part = |new: &Pair| Pair {
        vrps: vec![
            vrp(ORIGIN),
            delta_vrp(Ipv4Addr::new(10, 0, 0, 0), 22, 32, 1),
        ],
        ..new.clone()
    };
    for (new, vrp_delta, vrps_in_full) in [
        (pair(1, 64999), (16384, 0, 0, 17), (8192, 0, 0, 9)),
        (part(&old), (1024, 0, 0, 2), (8192, 0, 0, 9)),
        (aspas.clone(), (0, 16384, 8192, 9), (0, 16384, 8192, 9)),
        (
            pair(1, PROVIDER),
            (16384, 24576, 16384, 26),
            (8192, 16384, 8192, 9),
        ),
        (
            part(&aspas),
            (1024, 16384, 8192, 11),
            (8192, 16384, 8192, 9),
        ),
    ] {
        for aspas_in_full in [false, true] {
            assert_eq!(work(&old, &new, (false, aspas_in_full)), vrp_delta);
            assert_eq!(work(&old, &new, (true, aspas_in_full)), vrps_in_full);
        }
    }
}

/// Turns until a removal that arrives just after a change started is
/// installed, and until its own walk ends.
fn removal_delay(change: &Pair, full: (bool, bool), left: &Pair) -> (u32, u32) {
    let old = pair(ORIGIN, 64999);
    let mut m = eight_pages(&old);
    m.handle_update(update(&old, change, full));
    let removal = update(change, left, (true, true));
    let mut installed = 0;
    while m.validation_waits(&removal) {
        installed += 1;
        assert!(m.advance_validation_walk());
    }
    m.handle_update(removal);
    let mut done = installed + 1;
    while m.advance_validation_walk() {
        done += 1;
    }
    (installed, done)
}

/// Data that expires while a walk is open leaves when that walk ends: after
/// at most two passes over the VRP delta's ranges and one over the routes. Its
/// own walk is then one more pass.
#[test]
fn a_removal_waits_for_one_walk_at_most() {
    for (change, vrp_delta, vrps_in_full) in [
        (pair(1, 64999), 16, 8),
        (pair(ORIGIN, PROVIDER), 8, 8),
        (pair(1, PROVIDER), 25, 8),
    ] {
        let no_vrps = Pair {
            vrps: vec![],
            ..change.clone()
        };
        let no_aspas = Pair {
            aspas: BTreeMap::new(),
            ..change.clone()
        };
        for left in [no_vrps, no_aspas, Pair::default()] {
            for (full, wait) in [((false, false), vrp_delta), ((true, true), vrps_in_full)] {
                assert_eq!(removal_delay(&change, full, &left), (wait, wait + 9));
            }
        }
    }
}
