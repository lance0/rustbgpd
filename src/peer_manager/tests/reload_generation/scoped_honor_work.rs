use super::*;
use rustbgpd_api::peer_types::{
    HonorPolicyRow, HonorPolicyRows, PolicyStatementDefinition, SequentialHonor,
};
use std::cell::{Cell, RefCell};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(in crate::peer_manager) struct Counts {
    pub(in crate::peer_manager) commands: usize,
    pub(in crate::peer_manager) resolutions: usize,
    pub(in crate::peer_manager) addressed: usize,
    pub(in crate::peer_manager) bound: usize,
    pub(in crate::peer_manager) owner_queries: usize,
    pub(in crate::peer_manager) rows: usize,
    pub(in crate::peer_manager) conversions: usize,
    elements: usize,
    bytes: usize,
    rib: usize,
}

thread_local! {
    static COUNTS: Cell<Option<Counts>> = const { Cell::new(None) };
    static TARGETS: RefCell<Vec<(PeerKey,bool)>> = const { RefCell::new(Vec::new()) };
}
fn record(f: impl FnOnce(&mut Counts)) {
    if let Some(mut counts) = COUNTS.get() {
        f(&mut counts);
        COUNTS.set(Some(counts));
    }
}
pub(in crate::peer_manager) fn begin_counts() {
    TARGETS.with_borrow_mut(Vec::clear);
    assert!(COUNTS.replace(Some(Counts::default())).is_none());
}
pub(in crate::peer_manager) fn end_counts() -> Counts {
    COUNTS.take().unwrap()
}
pub(in crate::peer_manager) fn command() {
    record(|c| c.commands += 1);
}
pub(in crate::peer_manager) fn resolution() {
    record(|c| c.resolutions += 1);
}
pub(in crate::peer_manager) fn bound_owner() {
    record(|c| c.owner_queries += 1);
}
pub(in crate::peer_manager) fn rib_message(_: &RibUpdate) {
    record(|c| c.rib += 1);
}

pub(in crate::peer_manager) struct TracedRows<'a>(
    pub(in crate::peer_manager) &'a mut HonorPolicyRows,
    pub(in crate::peer_manager) &'a PeerKey,
);
impl TracedRows<'_> {
    pub(in crate::peer_manager) fn remove(
        &mut self,
        key: &rustbgpd_api::peer_types::HonorPolicyKey,
    ) -> Option<HonorPolicyRow> {
        record(|c| {
            let addressed = key.0.is_some();
            if addressed {
                c.addressed += 1;
            } else {
                c.bound += 1;
            }
            TARGETS.with_borrow_mut(|targets| targets.push((self.1.clone(), addressed)));
        });
        self.0.remove(key)
    }
}

pub(in crate::peer_manager) struct TracedStatements(
    pub(in crate::peer_manager) Vec<PolicyStatementDefinition>,
);
impl IntoIterator for TracedStatements {
    type Item = PolicyStatementDefinition;
    type IntoIter = std::iter::Inspect<std::vec::IntoIter<Self::Item>, fn(&Self::Item)>;
    fn into_iter(self) -> Self::IntoIter {
        self.0
            .into_iter()
            .inspect(|_| record(|c| c.conversions += 1))
    }
}

pub(in crate::peer_manager) fn consume(row: &HonorPolicyRow) {
    record(|c| {
        c.rows += 1;
        c.bytes += row.peer_group.as_ref().map_or(0, String::len);
        for names in [&row.import_names, &row.export_names] {
            c.elements += names.len();
            c.bytes += names.iter().map(String::len).sum::<usize>();
        }
        for s in row.import.iter().chain(&row.export) {
            c.elements += 1;
            c.bytes += s.action.len();
            for text in [
                &s.prefix,
                &s.match_as_path,
                &s.match_neighbor_set,
                &s.match_route_type,
                &s.match_next_hop,
                &s.match_rpki_validation,
                &s.match_aspa_validation,
                &s.set_next_hop,
            ]
            .into_iter()
            .flatten()
            {
                c.bytes += text.len();
            }
            for values in [
                &s.match_community,
                &s.set_community_add,
                &s.set_community_remove,
            ] {
                c.elements += values.len();
                c.bytes += values.iter().map(String::len).sum::<usize>();
            }
        }
    });
}

async fn dispatch(harness: &mut GenerationHarness, config: &Config, h: usize) {
    for ordinal in 0..h {
        let (reply, received) = oneshot::channel();
        let setting = if ordinal == 0 {
            SequentialHonor::GracefulShutdown(true)
        } else {
            SequentialHonor::Blackhole(true)
        };
        let _ = Box::pin(
            harness
                .mgr
                .dispatch_command(PeerManagerCommand::SequentialHonor {
                    setting,
                    rows: Box::new(crate::reload::scoped_honor_rows_for_test(config)),
                    reply,
                }),
        )
        .await;
        received.await.unwrap().unwrap();
    }
}

fn session_counts(harness: &GenerationHarness) -> (u32, u32, u32) {
    harness.counters.values().fold((0, 0, 0), |(i, e, r), c| {
        (
            i + c.import_installs.load(Ordering::SeqCst),
            e + c.export_installs.load(Ordering::SeqCst),
            r + c.route_refreshes.load(Ordering::SeqCst),
        )
    })
}

fn assert_cell(config: &Config, width: usize, commands: usize, counts: Counts) {
    let neighbors = config.neighbors.len();
    let eligible = neighbors - 1;
    // The last (inline-policy) neighbor is an ineligible iBGP peer.
    let statements = (neighbors / 2 - 1) * 2 * width;
    assert_eq!(counts.commands, commands);
    assert_eq!(
        (counts.addressed, counts.owner_queries, counts.bound),
        (commands * eligible, 0, 0)
    );
    assert_eq!(
        (counts.rows, counts.resolutions, counts.conversions),
        (
            commands * eligible,
            commands * eligible,
            commands * statements
        )
    );
    assert_eq!(
        counts.elements,
        commands * (neighbors / 2 * 4 + statements * (2 + 2 * width))
    );
    assert_eq!(
        counts.bytes,
        commands * (eligible * 5 + neighbors / 2 * 4 * 8 + statements * (15 + 24 * width))
    );
    let mut expected = BTreeMap::new();
    for neighbor in config.neighbors.iter().take(eligible) {
        if commands > 0 {
            expected.insert(key(neighbor.address.parse().unwrap()), commands);
        }
    }
    let mut observed = BTreeMap::new();
    TARGETS.with_borrow(|targets| {
        for (peer, addressed) in targets {
            assert!(*addressed);
            *observed.entry(peer.clone()).or_default() += 1usize;
        }
    });
    assert_eq!(expected, observed);
}

async fn run_cell(n: usize, h: usize, width: usize) {
    let mut config = crate::reload::scoped_honor::actor_fixture(n, width);
    config.neighbors[0].address = "192.0.2.201".into();
    config.neighbors[0].interface = None;
    config.neighbors[n - 1].remote_asn = config.global.asn.into();
    config.global.honor_blackhole = false;
    config.global.honor_graceful_shutdown = false;
    let mut harness = GenerationHarness::new(&config);
    begin_counts();
    Box::pin(dispatch(&mut harness, &config, h)).await;
    let first = end_counts();
    assert_cell(&config, width, h, first);
    let applied = session_counts(&harness);
    if h > 0 {
        assert!(applied.0 > 0);
    }
    begin_counts();
    Box::pin(dispatch(&mut harness, &config, h)).await;
    let retry = end_counts();
    assert_cell(&config, width, h, retry);
    assert_eq!(retry.rib, 0);
    assert_eq!(applied, session_counts(&harness));
    harness.shutdown().await;
}

#[tokio::test]
async fn scoped_honor_actor_work_uses_one_record_per_eligible_target_and_settles_retry() {
    for n in [8, 32] {
        for width in [1, 3] {
            for h in 0..=2 {
                Box::pin(run_cell(n, h, width)).await;
            }
        }
    }
}
