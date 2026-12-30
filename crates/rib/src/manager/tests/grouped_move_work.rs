//! Count fleet work during a physical RIB poll; setup and receiver oracles run outside the window.
use super::*;
use crate::export_roster::ExportRosterPeer;
use std::cell::RefCell;
use std::cmp::Ordering;

#[derive(Debug, Default)]
pub(crate) struct PollWork {
    units: BTreeMap<(&'static str, &'static str), usize>,
    roster_inputs: Vec<Vec<PeerId>>,
    pub(crate) offered: Vec<PeerId>,
    pub(crate) input_shapes: Vec<[(usize, usize); 6]>,
}
impl PollWork {
    pub(crate) fn verify_roster(&self) {
        let mut expected = 0;
        for keys in &self.roster_inputs {
            let mut input: Vec<ExportRosterPeer> = keys.iter().map(|peer| (*peer, None)).collect();
            input.sort_unstable_by(|left, right| {
                expected += 1;
                left.0.cmp(&right.0)
            });
        }
        assert_eq!(self.at("roster publication", "sort comparisons"), expected);
    }

    pub(crate) fn at(&self, phase: &'static str, unit: &'static str) -> usize {
        self.units.get(&(phase, unit)).copied().unwrap_or(0)
    }
    pub(crate) fn total(&self, unit: &str) -> usize {
        self.units
            .iter()
            .filter(|((_, name), _)| *name == unit)
            .map(|(_, value)| value)
            .sum()
    }
}
#[derive(Default)]
struct Observer {
    phase: &'static str,
    active: Option<PollWork>,
}
thread_local! {
    static OBSERVER: RefCell<Observer> = RefCell::default();
}
pub(crate) fn count(unit: &'static str, number: usize) {
    OBSERVER.with_borrow_mut(|observer| {
        if let Some(trace) = &mut observer.active {
            *trace.units.entry((observer.phase, unit)).or_default() += number;
        }
    });
}

/// N/G/B/E/C/X, each as (entries or historical slots, scan bound).
/// The ordered live table map visits its length, not a hash bucket array.
pub(crate) fn input_shape(manager: &RibManager) {
    OBSERVER.with_borrow_mut(|state| {
        if let Some(poll) = &mut state.active {
            let [groups, chains] = manager.update_groups.fleet_registry_shape();
            poll.input_shapes.push([
                (
                    manager.outbound_peers.len(),
                    manager.outbound_peers.capacity(),
                ),
                groups,
                (manager.group_ribs.len(), manager.group_ribs.len()),
                manager.export_chains.fleet_projection_shape(),
                chains,
                (
                    manager.pending_extra_withdraws.len(),
                    manager.pending_extra_withdraws.capacity(),
                ),
            ]);
        }
    });
}

pub(crate) fn offered(peer: PeerId) {
    OBSERVER.with_borrow_mut(|state| {
        if let Some(poll) = &mut state.active {
            poll.offered.push(peer);
        }
    });
}

pub(crate) struct Phase(&'static str);
pub(crate) fn enter(phase: &'static str) -> Phase {
    let previous = OBSERVER.with_borrow_mut(|state| std::mem::replace(&mut state.phase, phase));
    count("calls", 1);
    Phase(previous)
}
impl Drop for Phase {
    fn drop(&mut self) {
        OBSERVER.with_borrow_mut(|state| state.phase = self.0);
    }
}

#[repr(transparent)]
#[derive(Debug, Eq, PartialEq)]
struct CountedKey(PeerId);
impl Ord for CountedKey {
    fn cmp(&self, other: &Self) -> Ordering {
        count("sort comparisons", 1);
        self.0.cmp(&other.0)
    }
}
impl PartialOrd for CountedKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Preserve the production Vec sorting algorithm, input order and actual key comparator.
pub(crate) struct CountedRoster(pub(crate) Vec<ExportRosterPeer>);
impl CountedRoster {
    pub(crate) fn sort_unstable_by_key(
        &mut self,
        mut key: impl FnMut(&ExportRosterPeer) -> PeerId,
    ) {
        OBSERVER.with_borrow_mut(|state| {
            if let Some(trace) = &mut state.active {
                trace
                    .roster_inputs
                    .push(self.0.iter().map(|(peer, _)| *peer).collect());
            }
        });
        self.0.sort_unstable_by_key(|entry| CountedKey(key(entry)));
    }
}

pub(crate) fn measured<T>(work: impl FnOnce() -> T) -> (T, PollWork) {
    OBSERVER.with_borrow_mut(|state| {
        assert!(state.active.is_none());
        state.phase = "actor";
        state.active = Some(PollWork::default());
    });
    let result = work();
    let counts = OBSERVER.with_borrow_mut(|state| state.active.take().unwrap());
    (result, counts)
}

#[test]
fn material_roster_work_follows_publication_and_last_reader() {
    let mut publisher = crate::export_roster::ExportRosterPublisher::new();
    let peers: Vec<_> = (1..=32)
        .rev()
        .map(|n| (peer_v4(Ipv4Addr::new(192, 0, 2, n)), None))
        .collect();
    let expected = peers.iter().map(|(id, _)| *id).collect::<Vec<_>>();
    let ((), first) = measured(|| publisher.publish(peers, None));
    assert_eq!(
        first.roster_inputs.as_slice(),
        std::slice::from_ref(&expected)
    );
    assert_eq!(first.units[&("roster publication", "calls")], 1);
    // Compare against the same unordered source, independently using ordinary PeerId::cmp.
    let mut replay: Vec<ExportRosterPeer> = expected.into_iter().map(|peer| (peer, None)).collect();
    let mut comparisons = 0;
    replay.sort_unstable_by(|a, b| {
        comparisons += 1;
        a.0.cmp(&b.0)
    });
    assert_eq!(
        first.units[&("roster publication", "sort comparisons")],
        comparisons
    );
    let retained = publisher.published();
    let ((), replace) = measured(|| publisher.publish(Vec::new(), None));
    assert_eq!(
        replace
            .units
            .get(&("roster retirement", "rows released"))
            .copied()
            .unwrap_or(0),
        0
    );
    let ((), release) = measured(|| drop(retained));
    assert_eq!(release.units[&("roster retirement", "rows released")], 32);
}
