//! Outbound prefix limits (ADR-0113) across export-policy reloads.
//!
//! One route-server member has an IPv4 limit of one and its sibling has
//! none. The table holds two prefixes and the reload changes attributes
//! only. Each check asserts the correct result on one reload path: the
//! limited member holds the prefix it was admitted and nothing else, its
//! reported state matches what it was sent, and every prefix it was sent is
//! withdrawn when it leaves. The controls run the same checks without a
//! limit, and with a limit on the per-member path.
//!
//! An assertion prefixed `FIXTURE:` is a precondition, not a result.

mod below_limit;
mod changed_prefixes;

use super::exportability::MockExactExportEncoder;
use super::outbound_prefix_limits::{advertised_prefixes, apply, limit_config, prepare};
use super::update_groups::community_chain;
use super::*;
use crate::update::{ExactExportKey, ExportPolicyCohortOutcome, PeerExportPolicyReplacement};
use rustbgpd_policy::PolicyChain;

const OLD: u32 = 0xFDE8_0001;
const NEW: u32 = 0xFDE8_0002;
const NEWER: u32 = 0xFDE8_0003;
const SOURCE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 113);
/// Receiver indexes.
const LIMITED: usize = 0;
const SIBLING: usize = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Path {
    /// `PrepareExportPolicyDestination` then `ReplacePeerExportPolicies`, as
    /// the peer manager sends them, polled by the running actor.
    Clean,
    /// `ReplacePeerExportPoliciesAuthoritatively` on a single-best group.
    Batched,
    /// As `Batched`, on a per-client-best group.
    BatchedPerClientBest,
    /// As `Batched`, with the destination table built in pages first.
    PagedReload,
    /// One `ReplacePeerExportPolicy` per member.
    Ordinary,
    /// As `Ordinary`, on a per-client-best group.
    OrdinaryPerClientBest,
}

impl Path {
    fn per_client_best(self) -> bool {
        matches!(
            self,
            Self::BatchedPerClientBest | Self::OrdinaryPerClientBest
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Limit {
    None,
    /// Prepared and activated before the first session registers, as the
    /// daemon does at boot. `PeerUp` resolves it.
    AtStartup,
    /// Prepared and activated on the live sessions, as a reload does.
    Live,
}

/// What a member holds: each prefix with the communities it was sent.
type Held = BTreeMap<Prefix, Vec<u32>>;

fn prefix(n: u8) -> Prefix {
    Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, n, 0), 24))
}

struct Lab {
    manager: RibManager,
    peers: [PeerId; 2],
    receivers: Vec<mpsc::Receiver<OutboundRouteUpdate>>,
    held: [Held; 2],
    /// Every prefix a member was ever announced.
    announced: [BTreeSet<Prefix>; 2],
    /// Every prefix a member was ever sent a withdrawal for.
    withdrawn: [BTreeSet<Prefix>; 2],
    /// Announce payloads of the last read, for the shared-payload proof.
    payloads: [Vec<Arc<Vec<Route>>>; 2],
}

impl Lab {
    fn new(limit: Limit, per_client_best: bool, policy: &PolicyChain) -> Self {
        let (_tx, rx) = mpsc::channel(1);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        let peers = [1, 2].map(|n| peer_v4(Ipv4Addr::new(10, 113, 0, n)));
        let config = || limit_config(&[(peers[LIMITED], Some(1), None)], &[]);
        if limit == Limit::AtStartup {
            prepare(&mut manager, 1, config()).expect("FIXTURE: boot preflight");
            apply(&mut manager, 1, true).expect("FIXTURE: boot activation");
        }
        let mut receivers = Vec::new();
        for (n, peer) in (1..).zip(peers) {
            manager.handle_update(RibUpdate::SetPeerExportEncoder {
                peer,
                session_id: 0,
                encoder: MockExactExportEncoder::accepting(n),
            });
            let (outbound_tx, outbound_rx) = mpsc::channel(64);
            manager.handle_update(RibUpdate::PeerUp {
                supersedes: None,
                peer,
                session_id: 0,
                peer_asn: 65_000,
                peer_router_id: Ipv4Addr::UNSPECIFIED,
                outbound_tx,
                export_policy: Some(policy.clone()),
                sendable_families: ipv4_sendable(),
                is_ebgp: true,
                route_reflector_client: false,
                sole_neighbor: false,
                orr_vantage: None,
                per_client_best,
                interpret_rfc1997: true,
                add_path_send_families: vec![],
                negotiated_orf_recv: vec![],
                negotiated_llgr_families: vec![],
            });
            receivers.push(outbound_rx);
        }
        if limit == Limit::Live {
            prepare(&mut manager, 1, config()).expect("FIXTURE: live preflight");
            apply(&mut manager, 1, true).expect("FIXTURE: live activation");
        }
        let mut lab = Self {
            manager,
            peers,
            receivers,
            held: Default::default(),
            announced: Default::default(),
            withdrawn: Default::default(),
            payloads: Default::default(),
        };
        lab.read("registered");
        register_test_peer(&mut lab.manager, peer_v4(SOURCE), 0);
        let groups = peers.map(|peer| lab.manager.grouped_member_of(peer));
        assert!(
            groups[0].is_some() && groups[0] == groups[1],
            "FIXTURE: one group"
        );
        assert_eq!(
            lab.manager.group_ribs[&groups[0].unwrap()].per_client_best,
            per_client_best,
            "FIXTURE: group shape"
        );
        lab
    }

    fn announce(&mut self, step: &str, rows: &[(u8, u32)]) {
        println!("[{step}] source announces {rows:?} (prefix octet, local-pref)");
        let routes = rows
            .iter()
            .map(|&(n, pref)| {
                let Prefix::V4(v4) = prefix(n) else {
                    unreachable!()
                };
                make_route_with_lp(v4, SOURCE, pref)
            })
            .collect();
        self.source_update(routes, vec![]);
        self.read(step);
    }

    fn withdraw(&mut self, step: &str, gone: Prefix) {
        println!("[{step}] source withdraws {gone}");
        self.source_update(vec![], vec![(gone, 0)]);
        self.read(step);
    }

    fn source_update(&mut self, announced: Vec<Route>, withdrawn: Vec<(Prefix, u32)>) {
        self.manager.handle_update(RibUpdate::RoutesReceived {
            peer: peer_v4(SOURCE),
            session_id: 0,
            announced,
            withdrawn,
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        });
        drain_route_chunks(&mut self.manager);
    }

    /// Print and apply every message each member was sent, in order.
    fn read(&mut self, step: &str) {
        self.payloads = Default::default();
        for index in [LIMITED, SIBLING] {
            let name = ["limited", "sibling"][index];
            let mut none = true;
            while let Ok(update) = self.receivers[index].try_recv().map(delivered) {
                none = false;
                let withdrawals: Vec<_> = update.unicast_withdrawals().map(|row| row.0).collect();
                let rows: Vec<_> = update
                    .announce
                    .iter()
                    .filter(|row| update.announce_source_exclusion != Some(row.peer))
                    .map(|row| (row.prefix, row.communities().to_vec()))
                    .collect();
                println!(
                    "[{step}]   {name} <- withdraw {withdrawals:?} announce {:?} eor {:?} refresh {:?} shared_encode={}",
                    rows.iter()
                        .map(|(prefix, tags)| format!("{prefix} {tags:08x?}"))
                        .collect::<Vec<_>>(),
                    update.end_of_rib,
                    update.refresh_markers,
                    update.shared_group_encode.is_some(),
                );
                for prefix in withdrawals {
                    self.held[index].remove(&prefix);
                    self.withdrawn[index].insert(prefix);
                }
                for (prefix, tags) in rows {
                    self.held[index].insert(prefix, tags);
                    self.announced[index].insert(prefix);
                }
                if !update.announce.is_empty() {
                    self.payloads[index].push(Arc::clone(&update.announce));
                }
            }
            if none {
                println!("[{step}]   {name} <- nothing");
            }
        }
    }

    /// Resync ticks until none has work, at most eight.
    fn ticks(&mut self, step: &str) {
        let mut ran = 0;
        loop {
            let _ = self.manager.resync_dirty_peers_bounded();
            ran += 1;
            if ran >= 2 && !self.manager.resync_tick_pending() || ran == 8 {
                break;
            }
        }
        println!(
            "[{step}] ran {ran} resync ticks, pending={}",
            self.manager.resync_tick_pending()
        );
        self.read(step);
    }

    /// The member's reported usage, limit and blocking flag.
    fn row(&self, index: usize) -> (u64, Option<u32>, bool) {
        let row = self
            .manager
            .outbound_prefix_limit_rows(self.peers[index])
            .into_iter()
            .find(|row| row.family == "ipv4_unicast")
            .unwrap();
        (row.usage, row.limit, row.blocking)
    }

    /// The prefixes the advertised-route query lists.
    fn listed(&mut self, index: usize) -> BTreeSet<Prefix> {
        advertised_prefixes(&mut self.manager, self.peers[index])
            .into_iter()
            .collect()
    }

    fn holds(&self, index: usize) -> BTreeSet<Prefix> {
        self.held[index].keys().copied().collect()
    }

    fn assert_admitted(&self, index: usize, permitted: &BTreeSet<Prefix>) {
        if let Some(admission) = self.manager.outbound_prefix_limits.get(&self.peers[index]) {
            assert_eq!(admission.grouped_len(Afi::Ipv4), permitted.len());
            for key in permitted {
                assert!(
                    admission.grouped_contains(key),
                    "expected admitted prefix {key}"
                );
            }
        }
    }

    fn report(&mut self, step: &str) {
        for index in [LIMITED, SIBLING] {
            let peer = self.peers[index];
            let tracked = self
                .manager
                .outbound_prefix_limits
                .get(&peer)
                .map(|limits| limits.grouped_len(Afi::Ipv4));
            println!(
                "[{step}]   {} state: holds {:?} listed {:?} (usage, limit, blocking)={:?} admitted_set={tracked:?} group={:?} dirty={} forced={} recovery={:?}",
                ["limited", "sibling"][index],
                self.holds(index),
                self.listed(index),
                self.row(index),
                self.manager.grouped_member_of(peer),
                self.manager.dirty_peers.contains(&peer),
                self.manager.force_outbound_peers.contains(&peer),
                self.manager.outbound_limit_recovery_for(peer),
            );
        }
    }

    /// Reload both members to `policy`, and prove which path committed it.
    fn apply_returned(&mut self, mut pending: Vec<PeerId>, policy: &PolicyChain) {
        let mut cost = None;
        while !pending.is_empty() {
            let replacements = pending
                .iter()
                .map(|&peer| PeerExportPolicyReplacement {
                    original_registration: None,
                    peer,
                    export_policy: Some(policy.clone()),
                })
                .collect();
            let (reply, mut result) = oneshot::channel();
            self.manager
                .handle_update(RibUpdate::ApplyPacedExportPolicies {
                    replacements,
                    cost,
                    reply,
                });
            let applied = result
                .try_recv()
                .expect("paced reply")
                .expect("paced apply");
            assert!(applied.applied > 0);
            assert_eq!(applied.skipped, Vec::<PeerId>::new());
            assert_eq!(applied.pending, pending[applied.applied..]);
            cost = applied.cost;
            pending = applied.pending;
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "all reload paths use the same admission, receiver and completion assertions"
    )]
    async fn reload(&mut self, path: Path, policy: &PolicyChain) {
        let commits = || {
            crate::manager::slice_timing::group_work()
                .get("shared_transition_member_commits")
                .copied()
                .unwrap_or(0)
        };
        let replacements: Vec<_> = self
            .peers
            .iter()
            .map(|&peer| PeerExportPolicyReplacement {
                original_registration: None,
                peer,
                export_policy: Some(policy.clone()),
            })
            .collect();
        let (_, limit, blocked) = self.row(LIMITED);
        // Both fixture members have the same route source and export policy.
        // The sibling is unlimited and supplies the independent complete OLD set.
        let expected_return = limit.is_some()
            && match path {
                Path::Clean => blocked || self.holds(LIMITED) != self.holds(SIBLING),
                Path::Batched | Path::BatchedPerClientBest | Path::PagedReload => true,
                Path::Ordinary | Path::OrdinaryPerClientBest => false,
            };
        let deferred: Vec<_> = expected_return
            .then_some(self.peers[LIMITED])
            .into_iter()
            .collect();
        let eligible = self.peers.len() - deferred.len();
        let source = self.manager.grouped_member_of(self.peers[0]).unwrap();
        let (commits_before, stats_before) = (commits(), self.manager.policy_transition_stats);
        let pages_before = crate::manager::first_group_build::authoritative_reload_build_pages();
        let mut paged = false;
        println!("[reload] {path:?}");
        match path {
            Path::Clean => {
                let (tx, rx) = mpsc::channel(4);
                self.manager.rx = rx;
                // The peer manager prepares the destination first.
                let (reply, prepared) = oneshot::channel();
                tx.try_send(RibUpdate::PrepareExportPolicyDestination {
                    preparation: None,
                    peer: self.peers[0],
                    export_policy: Some(policy.clone()),
                    reply,
                })
                .unwrap();
                let (_tx, idle) = mpsc::channel(1);
                let spare = RibManager::new(idle, dummy_query_rx(), None, None, BgpMetrics::new());
                let actor = tokio::spawn(std::mem::replace(&mut self.manager, spare).run_actor());
                prepared.await.unwrap().expect("FIXTURE: prepare");
                let (reply, response) = oneshot::channel();
                tx.try_send(RibUpdate::ReplacePeerExportPolicies {
                    preparation: None,
                    replacements,
                    reply,
                })
                .unwrap();
                let outcome = response.await.unwrap();
                println!("[reload] reply {outcome:?}");
                drop(tx);
                self.manager = actor.await.unwrap();
                assert_eq!(
                    outcome,
                    Ok(if deferred.is_empty() {
                        ExportPolicyCohortOutcome::Committed
                    } else {
                        ExportPolicyCohortOutcome::CommittedExcept {
                            peers: deferred.clone(),
                            prepared_batch: None,
                        }
                    }),
                    "FIXTURE: clean commits the complete members"
                );
                self.apply_returned(deferred, policy);
            }
            Path::Batched | Path::BatchedPerClientBest | Path::PagedReload => {
                if path == Path::PagedReload {
                    self.manager.first_group_build_min_routes = 1;
                }
                let (reply, mut response) = oneshot::channel();
                self.manager
                    .handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                        replacements,
                        reply,
                    });
                for _ in 0..64 {
                    if !self.manager.accepted_reload_build() {
                        break;
                    }
                    paged = true;
                    self.manager.advance_first_group_build();
                }
                let outcome = response.try_recv();
                println!("[reload] reply {outcome:?}");
                assert_eq!(
                    outcome.expect("FIXTURE: batch reply").expect("applied"),
                    deferred,
                    "FIXTURE: only the configured limited member is returned"
                );
                self.apply_returned(deferred, policy);
            }
            Path::Ordinary | Path::OrdinaryPerClientBest => {
                for replacement in replacements {
                    let (reply, mut response) = oneshot::channel();
                    self.manager
                        .handle_update(RibUpdate::ReplacePeerExportPolicy {
                            expected_registration: None,
                            peer: replacement.peer,
                            export_policy: replacement.export_policy,
                            reply,
                        });
                    response.try_recv().unwrap().unwrap();
                }
            }
        }
        self.read("reload");
        let stats = self.manager.policy_transition_stats;
        let plans = stats.plan_builds - stats_before.plan_builds;
        let shared = stats.batched_authoritative_shared_members
            - stats_before.batched_authoritative_shared_members;
        let fallback = stats.batched_authoritative_fallback_members
            - stats_before.batched_authoritative_fallback_members;
        let commits = commits() - commits_before;
        let build_steps =
            crate::manager::first_group_build::authoritative_reload_build_pages() - pages_before;
        let committed_metric = counter_metric_value(
            &self.manager.metrics,
            "bgp_rib_policy_transition_total",
            &[("outcome", "committed")],
        );
        let shared_payload = matches!(
            (&self.payloads[LIMITED][..], &self.payloads[SIBLING][..]),
            ([a], [b]) if Arc::ptr_eq(a, b)
        );
        let destination = self.peers.map(|peer| self.manager.grouped_member_of(peer));
        println!(
            "[reload] path proof: clean plan_builds={plans} transition_total{{committed}}={committed_metric} batched shared_members={shared} fallback_members={fallback} commit_clean_policy_transition_member calls={commits} paged_build={paged} build_pages={build_steps} one_shared_payload={shared_payload} group {source} -> {destination:?}"
        );
        assert_paced_fallbacks(&self.manager.metrics, &[]);
        assert!(
            destination[0].is_some()
                && destination[0] == destination[1]
                && destination[0] != Some(source),
            "FIXTURE: both members must move to one new group"
        );
        let expected = match path {
            Path::Clean => (1, 0, eligible, false),
            Path::Batched | Path::BatchedPerClientBest => (0, eligible, eligible, false),
            Path::PagedReload => (0, eligible, eligible, true),
            Path::Ordinary | Path::OrdinaryPerClientBest => (0, 0, 0, false),
        };
        assert_eq!(
            (plans, shared, commits, paged && build_steps > 0),
            expected,
            "FIXTURE: the reload took another path"
        );
        assert_eq!(fallback, 0, "FIXTURE: no per-member batch fallback");
    }
}

/// A lab whose attribute-only reload has run.
struct Reloaded {
    lab: Lab,
    /// The prefixes the first member held before the reload.
    admitted: BTreeSet<Prefix>,
    /// A prefix to withdraw: the blocked one, or either without a limit.
    blocked: Prefix,
}

async fn reloaded(path: Path, limit: Limit) -> Reloaded {
    println!("== {path:?}, limit {limit:?}");
    let mut lab = Lab::new(limit, path.per_client_best(), &community_chain(OLD));
    lab.announce("initial", &[(1, 100), (2, 100)]);
    lab.report("initial");
    let admitted = lab.holds(LIMITED);
    let both = BTreeSet::from([prefix(1), prefix(2)]);
    assert_eq!(lab.holds(SIBLING), both, "FIXTURE: sibling holds both");
    let blocked = if limit == Limit::None {
        assert_eq!(admitted, both, "FIXTURE: no limit");
        prefix(2)
    } else {
        assert_eq!(admitted.len(), 1, "FIXTURE: the limit admits one");
        assert_eq!(lab.row(LIMITED), (1, Some(1), true), "FIXTURE: blocking");
        assert_eq!(lab.listed(LIMITED), admitted, "FIXTURE: listed");
        *both.difference(&admitted).next().unwrap()
    };
    println!("[initial] admitted {admitted:?}, withdrawal candidate {blocked}");
    lab.reload(path, &community_chain(NEW)).await;
    lab.assert_admitted(LIMITED, &admitted);
    lab.report("reload");
    lab.ticks("ticks");
    lab.report("ticks");
    assert_eq!(lab.holds(SIBLING), both, "FIXTURE: sibling holds both");
    assert!(
        lab.held[SIBLING].values().all(|tags| tags.contains(&NEW)),
        "FIXTURE: the sibling was sent the new attributes"
    );
    Reloaded {
        lab,
        admitted,
        blocked,
    }
}

async fn sends_only_admitted(path: Path, limit: Limit) {
    let Reloaded {
        lab,
        admitted,
        blocked,
    } = reloaded(path, limit).await;
    assert_eq!(
        lab.announced[LIMITED], admitted,
        "RESULT: the limited member was announced a prefix it was not admitted ({blocked})"
    );
    assert!(
        lab.held[LIMITED].values().all(|tags| tags.contains(&NEW)),
        "RESULT: the admitted prefix carries the new attributes"
    );
}

async fn state_matches_sent(path: Path, limit: Limit) {
    let Reloaded { mut lab, .. } = reloaded(path, limit).await;
    let held = lab.holds(LIMITED);
    let (usage, cap, blocking) = lab.row(LIMITED);
    assert_eq!(
        (
            lab.listed(LIMITED),
            usage,
            blocking,
            cap.is_none_or(|cap| held.len() <= cap as usize)
        ),
        (held.clone(), held.len() as u64, cap.is_some(), true),
        "RESULT: (listed, usage, blocking, within limit) does not match the held routes"
    );
}

async fn withdraws_what_was_sent(path: Path, limit: Limit) {
    let Reloaded {
        mut lab, blocked, ..
    } = reloaded(path, limit).await;
    let sent = lab.held[LIMITED].contains_key(&blocked);
    lab.withdraw("withdraw", blocked);
    lab.ticks("after withdraw");
    lab.report("after withdraw");
    println!(
        "[verdict] {blocked} was sent={sent} withdrawal received={}",
        lab.withdrawn[LIMITED].contains(&blocked)
    );
    assert!(
        lab.withdrawn[SIBLING].contains(&blocked),
        "FIXTURE: the sibling was sent the withdrawal"
    );
    assert_eq!(
        sent,
        lab.withdrawn[LIMITED].contains(&blocked),
        "RESULT: a sent prefix must be withdrawn, an unsent one need not be"
    );
    assert!(
        !lab.held[LIMITED].contains_key(&blocked),
        "RESULT: the limited member still holds a route that no longer exists"
    );
}

macro_rules! cases {
    ($($name:ident: $path:ident, $limit:ident;)*) => {$(
        mod $name {
            use super::{Limit, Path};

            #[tokio::test]
            async fn sends_only_admitted() {
                super::sends_only_admitted(Path::$path, Limit::$limit).await;
            }

            #[tokio::test]
            async fn state_matches_sent() {
                super::state_matches_sent(Path::$path, Limit::$limit).await;
            }

            #[tokio::test]
            async fn withdraws_what_was_sent() {
                super::withdraws_what_was_sent(Path::$path, Limit::$limit).await;
            }
        }
    )*};
}

cases! {
    f1a_clean_startup_limit: Clean, AtStartup;
    f1a_clean_live_limit: Clean, Live;
    f1b_batched_startup_limit: Batched, AtStartup;
    f1b_batched_live_limit: Batched, Live;
    f1b_batched_per_client_best: BatchedPerClientBest, AtStartup;
    f1c_paged_reload: PagedReload, AtStartup;
    control_clean_no_limit: Clean, None;
    control_batched_no_limit: Batched, None;
    control_batched_per_client_best_no_limit: BatchedPerClientBest, None;
    control_paged_reload_no_limit: PagedReload, None;
    control_ordinary_startup_limit: Ordinary, AtStartup;
    control_ordinary_live_limit: Ordinary, Live;
    control_ordinary_per_client_best: OrdinaryPerClientBest, AtStartup;
}

/// What might repair the limited member after the reload.
#[derive(Clone, Copy, Debug)]
enum Repair {
    /// The client's own `ROUTE-REFRESH`.
    RouteRefresh,
    /// The operator's forced outbound refresh.
    OperatorRefresh,
    /// A resync after the writer was full for one change.
    FullWriter,
    /// Another attribute-only reload on the per-member path.
    OrdinaryReload,
    /// Raising the limit to two, as a live configuration change.
    RaiseLimit,
}

/// Run `repair` after a clean reload, with the blocked prefix still in the
/// table or already withdrawn by its source.
async fn repaired(path: Path, repair: Repair, gone: bool) {
    let Reloaded {
        mut lab,
        admitted,
        blocked,
    } = reloaded(path, Limit::AtStartup).await;
    let kept = *admitted.first().unwrap();
    let Prefix::V4(kept_v4) = kept else {
        unreachable!()
    };
    if gone {
        lab.withdraw("withdraw", blocked);
    }
    println!("[repair] {repair:?}, blocked prefix gone={gone}");
    let peer = lab.peers[LIMITED];
    let mut expected = admitted.clone();
    match repair {
        Repair::RouteRefresh => {
            lab.manager.handle_update(RibUpdate::RouteRefreshRequest {
                peer,
                session_id: 0,
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
                queued: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            });
        }
        Repair::OperatorRefresh => {
            let (reply, mut response) = oneshot::channel();
            lab.manager.handle_update(RibUpdate::RefreshPeerOutbound {
                peer,
                reply,
                done: None,
            });
            println!("[repair] reply {:?}", response.try_recv());
        }
        Repair::FullWriter => {
            let sender = lab.manager.outbound_peers[&peer].clone();
            let full: Vec<_> =
                std::iter::from_fn(|| sender.clone().try_reserve_owned().ok()).collect();
            lab.announce("full writer", &[(kept_v4.addr.octets()[2], 200)]);
            assert!(
                lab.manager.dirty_peers.contains(&peer),
                "FIXTURE: the full writer made the member dirty"
            );
            drop(full);
        }
        Repair::OrdinaryReload => {
            lab.reload(Path::Ordinary, &community_chain(NEWER)).await;
        }
        Repair::RaiseLimit => {
            prepare(
                &mut lab.manager,
                2,
                limit_config(&[(peer, Some(2), None)], &[]),
            )
            .unwrap();
            apply(&mut lab.manager, 2, true).unwrap();
            if !gone {
                expected.insert(blocked);
            }
        }
    }
    lab.read("repair");
    lab.ticks("after repair");
    lab.report("after repair");
    if !gone {
        // Later, the source withdraws the blocked prefix.
        lab.withdraw("later withdraw", blocked);
        lab.ticks("after later withdraw");
        lab.report("after later withdraw");
        expected.remove(&blocked);
    }
    assert_eq!(
        lab.holds(LIMITED),
        expected,
        "RESULT: the repair left the limited member with a route that no longer exists"
    );
}

macro_rules! repairs {
    ($($name:ident: $repair:ident, $gone:literal;)*) => {$(
        #[tokio::test]
        async fn $name() {
            repaired(Path::Clean, Repair::$repair, $gone).await;
        }
    )*};
}

repairs! {
    f1_repair_route_refresh_while_present: RouteRefresh, false;
    f1_repair_route_refresh_after_gone: RouteRefresh, true;
    f1_repair_operator_refresh_while_present: OperatorRefresh, false;
    f1_repair_operator_refresh_after_gone: OperatorRefresh, true;
    f1_repair_full_writer_resync_while_present: FullWriter, false;
    f1_repair_full_writer_resync_after_gone: FullWriter, true;
    f1_repair_ordinary_reload_while_present: OrdinaryReload, false;
    f1_repair_ordinary_reload_after_gone: OrdinaryReload, true;
    f1_repair_raised_limit_while_present: RaiseLimit, false;
    f1_repair_raised_limit_after_gone: RaiseLimit, true;
}

/// Removing the admitted prefix frees its slot. With the blocked prefix
/// still in the table, recovery admits it.
#[tokio::test]
async fn f1_free_slot_while_the_blocked_prefix_exists() {
    let Reloaded {
        mut lab,
        admitted,
        blocked,
    } = reloaded(Path::Clean, Limit::AtStartup).await;
    lab.withdraw("free", *admitted.first().unwrap());
    lab.ticks("after free");
    lab.report("after free");
    assert_eq!(lab.holds(LIMITED), BTreeSet::from([blocked]));
    assert_eq!(lab.listed(LIMITED), lab.holds(LIMITED));
    assert_eq!(lab.row(LIMITED).0, 1);
    lab.withdraw("later withdraw", blocked);
    lab.ticks("after later withdraw");
    lab.report("after later withdraw");
    assert_eq!(
        lab.holds(LIMITED),
        BTreeSet::new(),
        "RESULT: the table is empty, so the member must hold nothing"
    );
}

/// As above, with the blocked prefix gone first. A new prefix then takes
/// the free slot.
#[tokio::test]
async fn f1_free_slot_after_the_blocked_prefix_is_gone() {
    let Reloaded {
        mut lab,
        admitted,
        blocked,
    } = reloaded(Path::Clean, Limit::AtStartup).await;
    lab.withdraw("blocked gone", blocked);
    lab.withdraw("free", *admitted.first().unwrap());
    lab.ticks("after free");
    lab.report("after free");
    let left = lab.holds(LIMITED);
    lab.announce("third prefix", &[(3, 100)]);
    lab.ticks("after third prefix");
    lab.report("after third prefix");
    assert_eq!(
        (left, lab.holds(LIMITED)),
        (BTreeSet::new(), BTreeSet::from([prefix(3)])),
        "RESULT: (held with an empty table, held with only the third prefix)"
    );
}

/// Report only: a batched reload that permits five more prefixes.
async fn widened(path: Path, limit: Limit) {
    println!("== widening, {path:?}, limit {limit:?}");
    let hidden: Vec<_> = (2..=6).map(prefix).collect();
    let mut lab = Lab::new(limit, path.per_client_best(), &deny_prefixes_chain(&hidden));
    let rows: Vec<_> = (1..=6).map(|n| (n, 100)).collect();
    lab.announce("initial", &rows);
    lab.report("initial");
    let first = BTreeSet::from([prefix(1)]);
    assert_eq!(lab.holds(LIMITED), first, "FIXTURE: one permitted");
    lab.reload(path, &deny_prefixes_chain(&[])).await;
    lab.ticks("ticks");
    lab.report("ticks");
    let all = (1..=6).map(prefix).collect();
    assert_eq!(lab.holds(SIBLING), all, "FIXTURE: the sibling holds six");
    let expected = if limit == Limit::None { all } else { first };
    assert_eq!(
        lab.holds(LIMITED),
        expected,
        "RESULT: the widened policy must not pass the limit"
    );
}

/// Report only: a batched reload that denies the admitted prefix.
async fn narrowed(path: Path, limit: Limit) {
    println!("== narrowing, {path:?}, limit {limit:?}");
    let mut lab = Lab::new(limit, path.per_client_best(), &deny_prefixes_chain(&[]));
    lab.announce("initial", &[(1, 100), (2, 100)]);
    lab.report("initial");
    let admitted = *lab.held[LIMITED].keys().next().unwrap();
    let other = if admitted == prefix(1) {
        prefix(2)
    } else {
        prefix(1)
    };
    lab.reload(path, &deny_prefixes_chain(&[admitted])).await;
    lab.ticks("ticks");
    lab.report("ticks");
    let expected = BTreeSet::from([other]);
    assert_eq!(lab.holds(SIBLING), expected, "FIXTURE: the sibling");
    assert_eq!(
        (lab.holds(LIMITED), lab.listed(LIMITED), lab.row(LIMITED).0),
        (expected.clone(), expected, 1),
        "RESULT: (held, listed, usage) once the freed slot is reused"
    );
}

#[tokio::test]
async fn f1_report_batched_widening() {
    widened(Path::Batched, Limit::AtStartup).await;
}

#[tokio::test]
async fn control_batched_widening_no_limit() {
    widened(Path::Batched, Limit::None).await;
}

#[tokio::test]
async fn control_ordinary_widening_limit() {
    widened(Path::Ordinary, Limit::AtStartup).await;
}

#[tokio::test]
async fn f1_report_batched_narrowing() {
    narrowed(Path::Batched, Limit::AtStartup).await;
}

#[tokio::test]
async fn control_batched_narrowing_no_limit() {
    narrowed(Path::Batched, Limit::None).await;
}

#[tokio::test]
async fn control_ordinary_narrowing_limit() {
    narrowed(Path::Ordinary, Limit::AtStartup).await;
}

#[tokio::test]
async fn clean_limit_proof_requires_complete_family_state_without_retained_work() {
    let mut lab = Lab::new(Limit::AtStartup, false, &community_chain(OLD));
    lab.announce("initial", &[(1, 100)]);
    let peer = lab.peers[LIMITED];
    let expected = BTreeSet::from([prefix(1)]);
    assert_eq!(lab.holds(LIMITED), expected);
    lab.assert_admitted(LIMITED, &expected);
    assert!(lab.manager.clean_admission_complete(peer));

    // Individual negative controls keep the complete OLD receiver state fixed.
    lab.manager
        .outbound_prefix_limits
        .get_mut(&peer)
        .unwrap()
        .family_mut(Afi::Ipv4)
        .unwrap()
        .blocking = true;
    assert!(
        !lab.manager.clean_admission_complete(peer),
        "blocking family cannot share"
    );
    lab.manager
        .outbound_prefix_limits
        .get_mut(&peer)
        .unwrap()
        .family_mut(Afi::Ipv4)
        .unwrap()
        .blocking = false;
    lab.manager
        .pending_group_admitted
        .insert_empty(peer)
        .unwrap();
    assert!(
        !lab.manager.clean_admission_complete(peer),
        "retained proof cannot share"
    );
    lab.manager.pending_group_admitted.remove(&peer);
    assert!(!lab.manager.set_aside_limited_mover(peer, true));
    lab.manager
        .outbound_prefix_limits
        .get_mut(&peer)
        .unwrap()
        .grouped_remove(&prefix(1));
    assert!(
        !lab.manager.clean_admission_complete(peer),
        "incomplete family cannot share"
    );
    // A refused route is not withheld by the limit, but no clean move takes a
    // client with refused routes.
    let refused = ExactExportKey::Unicast(prefix(1), 0);
    lab.manager.set_exact_export_rejection(peer, refused, true);
    assert!(lab.manager.clean_admission_complete(peer));
    assert!(lab.manager.set_aside_limited_mover(peer, true));
}

/// Resolve the limit from the peer-group config exactly as a grouped
/// member receives it on a reload, then drive it through the forward
/// policy move and the restore paths.
fn grouped_lab(group: &str, cap: u32, rows: &[(u8, u32)]) -> Lab {
    let mut lab = Lab::new(Limit::None, false, &community_chain(OLD));
    for peer in lab.peers {
        lab.manager.handle_update(RibUpdate::SetPeerPolicyContext {
            peer,
            session_id: 0,
            peer_group: Some(group.to_string()),
        });
    }
    prepare(
        &mut lab.manager,
        40,
        limit_config(&[], &[(group, Some(cap), None)]),
    )
    .expect("group limit preflight");
    apply(&mut lab.manager, 40, true).expect("group limit activation");
    lab.announce("group limit live", rows);
    lab
}

/// Forward authoritative move for grouped members, then drain the returned
/// deferred list through `ApplyPacedExportPolicies`.
fn forward_authoritative_and_paced(lab: &mut Lab, policy: &PolicyChain) {
    let replacements: Vec<_> = lab
        .peers
        .iter()
        .map(|&peer| PeerExportPolicyReplacement {
            original_registration: None,
            peer,
            export_policy: Some(policy.clone()),
        })
        .collect();
    let (reply, mut response) = oneshot::channel();
    lab.manager
        .handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements,
            reply,
        });
    let deferred = response
        .try_recv()
        .expect("authoritative forward reply")
        .expect("authoritative forward applied");
    assert_eq!(
        deferred,
        lab.peers.to_vec(),
        "both group-limited members defer to paced apply"
    );
    lab.apply_returned(deferred, policy);
}

/// Walk `RestorePacedExportPolicies` with the peer manager's initial
/// `window = 1` and tail-chaining contract (`policy.rs`), interleaved with
/// resync ticks until every deferred member settles.
fn restore_paced_like_peer_manager(
    lab: &mut Lab,
    mut paced: Vec<PeerId>,
    policy: &PolicyChain,
    step: &str,
) {
    let mut cost = None;
    let mut window = 1_usize;
    let mut rounds = 0_usize;
    while !paced.is_empty() {
        rounds += 1;
        assert!(rounds < 10, "{step}: restore walk must settle");
        let take = window.min(paced.len());
        let batch: Vec<_> = paced[..take]
            .iter()
            .map(|&peer| PeerExportPolicyReplacement {
                original_registration: None,
                peer,
                export_policy: Some(policy.clone()),
            })
            .collect();
        let (reply, mut result) = oneshot::channel();
        lab.manager
            .handle_update(RibUpdate::RestorePacedExportPolicies {
                replacements: batch,
                cost,
                reply,
            });
        let outcome = result
            .try_recv()
            .expect("paced restore reply")
            .expect("paced restore ok");
        assert!(outcome.applied > 0, "{step}: paced restore makes progress");
        assert!(outcome.skipped.is_empty(), "{step}: no member skipped");
        let rest = paced.split_off(take);
        paced = outcome.pending;
        paced.extend(rest);
        cost = outcome.cost;
        window = outcome.applied.saturating_mul(2).max(1);
        lab.ticks(step);
    }
}

/// Production rollback via `RestorePeerExportPolicies` (falling back to
/// `RestorePeerExportPoliciesAuthoritatively` if handed off), followed by
/// the paced restore walk for deferred members.
async fn restore_via_clean_and_paced(lab: &mut Lab, policy: &PolicyChain, step: &str) {
    let replacements: Vec<_> = lab
        .peers
        .iter()
        .map(|&peer| PeerExportPolicyReplacement {
            original_registration: None,
            peer,
            export_policy: Some(policy.clone()),
        })
        .collect();
    let (tx, rx) = mpsc::channel(4);
    lab.manager.rx = rx;
    let (_tx, idle) = mpsc::channel(1);
    let spare = RibManager::new(idle, dummy_query_rx(), None, None, BgpMetrics::new());
    let actor = tokio::spawn(std::mem::replace(&mut lab.manager, spare).run_actor());
    let (reply, response) = oneshot::channel();
    tx.try_send(RibUpdate::RestorePeerExportPolicies {
        replacements: replacements.clone(),
        reply,
    })
    .unwrap();
    let outcome = response
        .await
        .expect("clean restore reply")
        .expect("clean restore ok");
    drop(tx);
    lab.manager = actor.await.unwrap();
    let receipts = match outcome {
        crate::update::ExportPolicyRestoreOutcome::Committed(receipts) => receipts,
        crate::update::ExportPolicyRestoreOutcome::RequiresAuthoritativeRestore => {
            let (reply, mut auth_rx) = oneshot::channel();
            lab.manager
                .handle_update(RibUpdate::RestorePeerExportPoliciesAuthoritatively {
                    replacements,
                    reply,
                });
            auth_rx
                .try_recv()
                .expect("authoritative restore reply")
                .expect("authoritative restore ok")
        }
    };
    let paced: Vec<PeerId> = receipts
        .into_iter()
        .filter_map(|receipt| match receipt {
            crate::update::PeerExportPolicyRestoreReceipt::Deferred { peer } => Some(peer),
            _ => None,
        })
        .collect();
    assert_eq!(
        paced.len(),
        lab.peers.len(),
        "{step}: both group-limited members defer to paced restore"
    );
    restore_paced_like_peer_manager(lab, paced, policy, step);
}

/// Production rollback via `RestorePeerExportPoliciesAuthoritatively`
/// followed by the paced restore walk for deferred members.
fn restore_via_authoritative_and_paced(lab: &mut Lab, policy: &PolicyChain, step: &str) {
    let replacements: Vec<_> = lab
        .peers
        .iter()
        .map(|&peer| PeerExportPolicyReplacement {
            original_registration: None,
            peer,
            export_policy: Some(policy.clone()),
        })
        .collect();
    let (reply, mut auth_rx) = oneshot::channel();
    lab.manager
        .handle_update(RibUpdate::RestorePeerExportPoliciesAuthoritatively {
            replacements,
            reply,
        });
    let receipts = auth_rx
        .try_recv()
        .expect("authoritative restore reply")
        .expect("authoritative restore ok");
    let paced: Vec<PeerId> = receipts
        .into_iter()
        .filter_map(|receipt| match receipt {
            crate::update::PeerExportPolicyRestoreReceipt::Deferred { peer } => Some(peer),
            _ => None,
        })
        .collect();
    assert_eq!(
        paced.len(),
        lab.peers.len(),
        "{step}: both group-limited members defer to paced restore"
    );
    restore_paced_like_peer_manager(lab, paced, policy, step);
}

/// A peer-group-inherited limit stays with a grouped member through the
/// forward export-policy move and both Restore paths (`RestorePeerExportPolicies`
/// and `RestorePeerExportPoliciesAuthoritatively` -> `RestorePacedExportPolicies`):
/// the admitted set, wire routes, tags, and blocked state stay exact at every
/// step, and the cap keeps blocking the excess.
///
/// Red: skipping peer-group resolution (`resolve_outbound_limits`) leaves both
/// members unlimited and sends all three prefixes; skipping the limit deferral
/// guard in `apply_export_policy_replacements_synchronously_inner` lets the
/// shared transition advertise the blocked excess across the move.
#[tokio::test]
async fn peer_group_inherited_limit_survives_export_policy_move_and_restore() {
    let group = "clients";
    let mut lab = grouped_lab(group, 2, &[(1, 100), (2, 100), (3, 100)]);
    // The cap admits exactly two of the three prefixes; which two depends
    // on the paced build order, so the exact set is derived once and then
    // pinned through the move and both restore paths.
    let admitted = lab.holds(LIMITED);
    assert_eq!(admitted.len(), 2, "the group cap holds at two");
    for index in [LIMITED, SIBLING] {
        assert_eq!(lab.holds(index), admitted, "member {index} holds the cap");
        assert_eq!(lab.row(index).1, Some(2), "member {index} group cap");
        assert!(lab.row(index).2, "member {index} blocks the excess");
        lab.assert_admitted(index, &admitted);
        assert_eq!(lab.listed(index), admitted, "member {index} listed");
    }

    // Forward move + clean-entry restore path.
    forward_authoritative_and_paced(&mut lab, &community_chain(NEW));
    lab.read("forward-1");
    for index in [LIMITED, SIBLING] {
        assert_eq!(lab.holds(index), admitted, "forward-1: member {index}");
        assert_eq!(lab.row(index).1, Some(2), "forward-1: cap {index}");
        assert!(lab.row(index).2, "forward-1: blocking {index}");
        lab.assert_admitted(index, &admitted);
        assert_eq!(lab.listed(index), admitted, "forward-1: listed {index}");
        assert!(
            lab.held[index].values().all(|tags| tags.contains(&NEW)),
            "forward-1: member {index} carries the new attributes"
        );
    }

    restore_via_clean_and_paced(&mut lab, &community_chain(OLD), "restore-clean").await;
    lab.read("restored-clean");
    for index in [LIMITED, SIBLING] {
        assert_eq!(
            lab.manager.export_chains.get(&lab.peers[index]),
            Some(&Some(community_chain(OLD))),
            "restore-clean: member {index} chain restored"
        );
        assert_eq!(lab.holds(index), admitted, "restore-clean: member {index}");
        assert_eq!(lab.row(index).1, Some(2), "restore-clean: cap {index}");
        assert!(lab.row(index).2, "restore-clean: blocking {index}");
        lab.assert_admitted(index, &admitted);
        assert_eq!(lab.listed(index), admitted, "restore-clean: listed {index}");
        assert!(
            lab.held[index].values().all(|tags| tags.contains(&OLD)),
            "restore-clean: member {index} carries the old attributes"
        );
    }

    // Second forward move + authoritative-entry restore path.
    forward_authoritative_and_paced(&mut lab, &community_chain(NEW));
    lab.read("forward-2");
    restore_via_authoritative_and_paced(&mut lab, &community_chain(OLD), "restore-authoritative");
    lab.read("restored-authoritative");
    for index in [LIMITED, SIBLING] {
        assert_eq!(
            lab.manager.export_chains.get(&lab.peers[index]),
            Some(&Some(community_chain(OLD))),
            "restore-authoritative: member {index} chain restored"
        );
        assert_eq!(
            lab.holds(index),
            admitted,
            "restore-authoritative: member {index}"
        );
        assert_eq!(
            lab.row(index).1,
            Some(2),
            "restore-authoritative: cap {index}"
        );
        assert!(lab.row(index).2, "restore-authoritative: blocking {index}");
        lab.assert_admitted(index, &admitted);
        assert_eq!(
            lab.listed(index),
            admitted,
            "restore-authoritative: listed {index}"
        );
        assert!(
            lab.held[index].values().all(|tags| tags.contains(&OLD)),
            "restore-authoritative: member {index} carries the old attributes"
        );
    }
}

/// One reload transaction changes a grouped member's outbound limit and
/// its export policy together. On rollback, the export-policy move is
/// restored while the prepared limit is discarded, leaving the cap,
/// blocked state, and every member's routes unchanged. Forward, both
/// committed states move together: the raised cap admits the blocked
/// prefix and sends it under the new chain, clearing the blocked state.
///
/// Red: skipping peer-group resolution (`resolve_outbound_limits`) leaves
/// both members unlimited; skipping the limit deferral guard in
/// `apply_export_policy_replacements_synchronously_inner` advertises the
/// blocked excess during the export-policy move before activation.
#[tokio::test]
async fn one_reload_transaction_moves_the_limit_and_the_export_policy_together() {
    let group = "clients";
    let mut lab = grouped_lab(group, 1, &[(1, 100), (2, 100)]);
    let one = lab.holds(LIMITED);
    assert_eq!(one.len(), 1, "FIXTURE: the cap holds at one");
    for index in [LIMITED, SIBLING] {
        assert_eq!(lab.holds(index), one, "FIXTURE: member {index} at cap");
        assert_eq!(lab.row(index).1, Some(1), "FIXTURE: cap {index}");
        assert!(lab.row(index).2, "FIXTURE: member {index} blocking at cap");
        lab.assert_admitted(index, &one);
        assert_eq!(lab.listed(index), one, "FIXTURE: listed {index}");
    }

    // Rollback: prepare the limit raise, move the export policy, then roll
    // back both the policy and the prepared limit transaction.
    prepare(
        &mut lab.manager,
        41,
        limit_config(&[], &[(group, Some(2), None)]),
    )
    .expect("raise preflight");
    forward_authoritative_and_paced(&mut lab, &community_chain(NEW));
    lab.read("moved");
    for index in [LIMITED, SIBLING] {
        assert_eq!(lab.holds(index), one, "pre-rollback: cap still holds");
        assert!(
            lab.held[index].values().all(|tags| tags.contains(&NEW)),
            "pre-rollback: member {index} under new chain"
        );
    }
    restore_via_clean_and_paced(&mut lab, &community_chain(OLD), "rollback ticks").await;
    apply(&mut lab.manager, 41, false).expect("discard prepared limit on rollback");
    lab.read("rolled back");
    for index in [LIMITED, SIBLING] {
        assert_eq!(
            lab.manager.export_chains.get(&lab.peers[index]),
            Some(&Some(community_chain(OLD))),
            "rollback: member {index} chain restored"
        );
        assert_eq!(
            lab.holds(index),
            one,
            "rollback: member {index} keeps its route"
        );
        assert_eq!(lab.row(index).1, Some(1), "rollback: cap stays one");
        assert!(lab.row(index).2, "rollback: member {index} stays blocking");
        lab.assert_admitted(index, &one);
        assert_eq!(lab.listed(index), one, "rollback: listed {index}");
        assert!(
            lab.held[index].values().all(|tags| tags.contains(&OLD)),
            "rollback: member {index} restored to the old chain"
        );
    }
    assert!(
        apply(&mut lab.manager, 41, true).is_err(),
        "rollback discarded prepared transaction 41"
    );

    // Forward: prepare the raise, move the policy inside the same reload
    // transaction, then activate; the blocked prefix is admitted and
    // sent under the new chain, clearing the blocked flag.
    prepare(
        &mut lab.manager,
        42,
        limit_config(&[], &[(group, Some(2), None)]),
    )
    .expect("raise preflight");
    forward_authoritative_and_paced(&mut lab, &community_chain(NEW));
    lab.read("forward-moved");
    apply(&mut lab.manager, 42, true).expect("raise activation");
    lab.ticks("raise ticks");
    lab.read("raised");
    let both = BTreeSet::from([prefix(1), prefix(2)]);
    for index in [LIMITED, SIBLING] {
        assert_eq!(
            lab.manager.export_chains.get(&lab.peers[index]),
            Some(&Some(community_chain(NEW))),
            "forward: member {index} under new chain"
        );
        assert_eq!(lab.holds(index), both, "forward: member {index}");
        assert_eq!(lab.row(index).1, Some(2), "forward: cap {index}");
        assert!(
            !lab.row(index).2,
            "forward: member {index} no longer blocks"
        );
        lab.assert_admitted(index, &both);
        assert_eq!(lab.listed(index), both, "forward: listed {index}");
        assert!(
            lab.held[index].values().all(|tags| tags.contains(&NEW)),
            "forward: member {index} under the new chain"
        );
    }
}

/// A limit change queued behind a clean transition waits for its commit
/// (the run loop's fence) and replies after the cohort. It raises the
/// blocked member's limit and gives its unlimited sibling a first one. The
/// commit uses the limits in force when the transition began: it sets the
/// blocked member aside and moves the sibling. Then the raised member is
/// sent the prefix it was denied, its paced move gives it the new
/// attributes, and both members end admitted to both prefixes.
#[tokio::test]
async fn a_limit_change_queued_mid_clean_transition_waits_for_the_commit() {
    let mut lab = Lab::new(Limit::Live, false, &community_chain(OLD));
    lab.announce("initial", &[(1, 100), (2, 100)]);
    assert_eq!(lab.row(LIMITED), (1, Some(1), true), "FIXTURE: blocking");
    let both = BTreeSet::from([prefix(1), prefix(2)]);
    let policy = community_chain(NEW);
    let (tx, rx) = mpsc::channel(4);
    lab.manager.rx = rx;
    let (reply, prepared) = oneshot::channel();
    tx.try_send(RibUpdate::PrepareExportPolicyDestination {
        preparation: None,
        peer: lab.peers[0],
        export_policy: Some(policy.clone()),
        reply,
    })
    .unwrap();
    let (_idle_tx, idle) = mpsc::channel(1);
    let spare = RibManager::new(idle, dummy_query_rx(), None, None, BgpMetrics::new());
    let actor = tokio::spawn(std::mem::replace(&mut lab.manager, spare).run_actor());
    prepared.await.unwrap().expect("FIXTURE: prepare");
    let replacements = lab
        .peers
        .iter()
        .map(|&peer| PeerExportPolicyReplacement {
            original_registration: None,
            peer,
            export_policy: Some(policy.clone()),
        })
        .collect();
    let (reply, mut cohort) = oneshot::channel();
    let (prepare_reply, limit_prepared) = oneshot::channel();
    let (apply_reply, limit_applied) = oneshot::channel();
    for message in [
        RibUpdate::ReplacePeerExportPolicies {
            preparation: None,
            replacements,
            reply,
        },
        RibUpdate::PrepareOutboundPrefixLimits {
            txn: 2,
            config: limit_config(
                &[
                    (lab.peers[LIMITED], Some(2), None),
                    (lab.peers[SIBLING], Some(2), None),
                ],
                &[],
            ),
            reply: prepare_reply,
        },
        RibUpdate::ApplyOutboundPrefixLimits {
            txn: 2,
            activate: true,
            reply: apply_reply,
        },
    ] {
        tx.try_send(message).unwrap();
    }
    // The actor yields between transition polls, so a change applied at a
    // poll would reply while the cohort reply is still unsent.
    assert_eq!(limit_prepared.await.unwrap(), Ok(()));
    assert_eq!(
        cohort
            .try_recv()
            .expect("the limit change replied before the commit"),
        Ok(ExportPolicyCohortOutcome::CommittedExcept {
            peers: vec![lab.peers[LIMITED]],
            prepared_batch: None,
        }),
        "the commit read the limits in force when the transition began"
    );
    assert_eq!(limit_applied.await.unwrap(), Ok(()));
    drop(tx);
    lab.manager = actor.await.unwrap();
    lab.ticks("raised");
    assert_eq!(
        lab.holds(LIMITED),
        both,
        "the raise admits the denied prefix"
    );
    assert!(lab.held[LIMITED].values().all(|tags| tags.contains(&OLD)));
    assert!(lab.held[SIBLING].values().all(|tags| tags.contains(&NEW)));
    lab.apply_returned(vec![lab.peers[LIMITED]], &policy);
    lab.ticks("moved");
    for index in [LIMITED, SIBLING] {
        assert_eq!(lab.holds(index), both, "member {index}");
        assert!(
            lab.held[index].values().all(|tags| tags.contains(&NEW)),
            "member {index} under the new chain"
        );
        assert_eq!(lab.listed(index), both, "listed {index}");
    }
    for index in [LIMITED, SIBLING] {
        assert_eq!(lab.row(index), (2, Some(2), false), "limit {index}");
        lab.assert_admitted(index, &both);
    }
    assert_eq!(
        lab.manager.grouped_member_of(lab.peers[LIMITED]),
        lab.manager.grouped_member_of(lab.peers[SIBLING])
    );
    assert!(lab.manager.dirty_peers.is_empty());
    assert_paced_fallbacks(&lab.manager.metrics, &[]);
}
