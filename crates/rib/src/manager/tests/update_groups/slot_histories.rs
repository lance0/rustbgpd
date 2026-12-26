//! Random histories around the one slot for building a table.
//!
//! Reloads, undone and expired reloads and single policy changes run against
//! clients that join, leave and turn slow, while routes change. Each history
//! runs one real actor under a paused clock. In the end every command has its
//! answer, every client its End-of-RIB and the table of its policy, and the
//! actor is idle: one that polls without a pause stops the clock.
//!
//! `RUSTBGPD_BUILD_SLOT_SEEDS=first..end` runs other histories.
//!
//! Not modeled: other families, prefix limits, per-client best and how much
//! one turn does.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use super::*;
use crate::manager::tests::lifecycle::test_peer_up;
use crate::update::{
    CohortPreparation, ExportPolicyCohortOutcome as Cohort, ExportPolicyRestoreOutcome as Restore,
    PeerExportPolicyReplacement, PeerExportPolicyRestoreReceipt as Receipt,
};

const CLIENTS: usize = 8;
const ROWS: u32 = 300;
/// Polls without a pause that no history needs: the longest took 3,531.
const SPIN: u32 = 30_000;
/// The histories of a plain run. In the first six a policy change leaves a
/// table that no client takes, and a cold client waits for its slot.
const SEEDS: [u64; 6] = [327, 557, 676, 2142, 2189, 2335];
const MORE_SEEDS: std::ops::Range<u64> = 0..40;

/// splitmix64.
#[derive(Clone)]
struct Rng(u64);
impl Rng {
    fn below(&mut self, bound: u64) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        (z ^ (z >> 31)) % bound
    }
    async fn pause(&mut self) {
        match self.below(10) {
            0 => tokio::time::sleep(Duration::from_millis(1 + self.below(40))).await,
            1..=3 => {}
            _ => {
                for _ in 0..=self.below(24) {
                    tokio::task::yield_now().await;
                }
            }
        }
    }
}

/// Ends an actor that never pauses.
struct Watched<F> {
    inner: Pin<Box<F>>,
    since: Option<tokio::time::Instant>,
    polls: u32,
    spun: Arc<AtomicBool>,
}
impl<F: Future> Future for Watched<F> {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let now = tokio::time::Instant::now();
        if self.since == Some(now) {
            self.polls += 1;
        } else {
            self.since = Some(now);
            self.polls = 0;
        }
        if self.polls > SPIN {
            self.spun.store(true, Ordering::Relaxed);
            return Poll::Ready(());
        }
        self.inner.as_mut().poll(cx).map(|_| ())
    }
}

/// What one session was sent.
#[derive(Default)]
struct Seen {
    rows: BTreeMap<Prefix, (u32, Vec<u32>)>,
    ends: usize,
}

/// The configured policy and the live session of each client.
struct Shared {
    policy: [u8; CLIENTS],
    up: [Option<(u64, Arc<Mutex<Seen>>)>; CLIENTS],
    session: u64,
}
type Model = Arc<Mutex<Shared>>;

fn chain(policy: u8) -> Option<PolicyChain> {
    (policy != 0).then(|| community_chain(0xfde8_3000 + u32::from(policy)))
}
fn client(index: usize) -> PeerId {
    peer_v4(Ipv4Addr::new(10, 45, 0, u8::try_from(index + 1).unwrap()))
}
fn to(members: &[(usize, u8)]) -> Vec<PeerExportPolicyReplacement> {
    members
        .iter()
        .map(|&(index, policy)| PeerExportPolicyReplacement {
            original_registration: None,
            peer: client(index),
            export_policy: chain(policy),
        })
        .collect()
}
fn only(members: &[(usize, u8)], peers: &[PeerId]) -> Vec<(usize, u8)> {
    peers
        .iter()
        .map(|peer| *members.iter().find(|(i, _)| client(*i) == *peer).unwrap())
        .collect()
}

fn join(tx: &mpsc::Sender<RibUpdate>, model: &Model, index: usize, lag: u64) {
    let (out, mut rx) = mpsc::channel(if lag > 0 { 2 } else { 64 });
    let seen = Arc::new(Mutex::new(Seen::default()));
    // Send under the lock: the messages of one client keep their order.
    let mut m = model.lock().unwrap();
    m.session += 1;
    let session = m.session;
    let old = m.up[index].replace((session, Arc::clone(&seen)));
    let policy = m.policy[index];
    if let Some((session_id, _)) = old {
        tx.try_send(RibUpdate::PeerDown {
            peer: client(index),
            session_id,
        })
        .ok();
    }
    tx.try_send(RibUpdate::SetPeerExportEncoder {
        peer: client(index),
        session_id: session,
        encoder: Arc::new(CohortExactEncoder {
            owner: session,
            profile: 42,
            max_len: 65_535,
            generation: AtomicUsize::new(0),
            advance_generation: false,
            probes: Arc::default(),
            reuses: Arc::default(),
        }),
    })
    .ok();
    let mut up = test_peer_up(client(index), session, out);
    if let RibUpdate::PeerUp {
        is_ebgp,
        route_reflector_client,
        export_policy,
        ..
    } = &mut up
    {
        *is_ebgp = false;
        *route_reflector_client = index < 6;
        *export_policy = chain(policy);
    }
    tx.try_send(up).ok();
    drop(m);
    tokio::spawn(async move {
        while let Some(update) = rx.recv().await {
            if lag > 0 {
                tokio::time::sleep(Duration::from_millis(lag)).await;
            }
            let update = delivered(update);
            let mut seen = seen.lock().unwrap();
            for &(prefix, _) in update.unicast_withdrawals() {
                seen.rows.remove(&prefix);
            }
            for (i, row) in update.announce.iter().enumerate() {
                if update.announces(i) {
                    seen.rows
                        .insert(row.prefix, (row.local_pref(), row.communities().to_vec()));
                }
            }
            seen.ends += usize::from(!update.end_of_rib.is_empty());
        }
    });
}

fn leave(tx: &mpsc::Sender<RibUpdate>, model: &Model, index: usize) {
    let mut m = model.lock().unwrap();
    let old = m.up[index].take();
    if let Some((session_id, _)) = old {
        tx.try_send(RibUpdate::PeerDown {
            peer: client(index),
            session_id,
        })
        .ok();
    }
}

/// Send one command and wait for its answer, with patience only for so many
/// turns. `None`: the caller's time ran out, or the actor ended.
async fn ask<T>(
    tx: &mpsc::Sender<RibUpdate>,
    patience: Option<u64>,
    command: impl FnOnce(oneshot::Sender<T>) -> RibUpdate,
) -> Option<T> {
    let (reply, mut answer) = oneshot::channel();
    tx.send(command(reply)).await.ok()?;
    let Some(turns) = patience else {
        return answer.await.ok();
    };
    for _ in 0..turns {
        match answer.try_recv() {
            Ok(value) => return Some(value),
            Err(oneshot::error::TryRecvError::Closed) => return None,
            Err(oneshot::error::TryRecvError::Empty) => tokio::task::yield_now().await,
        }
    }
    None
}

async fn paced(
    tx: &mpsc::Sender<RibUpdate>,
    mut members: Vec<(usize, u8)>,
    restore: bool,
) -> Option<()> {
    let mut cost = None;
    while !members.is_empty() {
        let replacements = to(&members);
        let outcome = ask(tx, None, |reply| {
            if restore {
                RibUpdate::RestorePacedExportPolicies {
                    replacements,
                    cost,
                    reply,
                }
            } else {
                RibUpdate::ApplyPacedExportPolicies {
                    replacements,
                    cost,
                    reply,
                }
            }
        })
        .await?
        .unwrap();
        members = only(&members, &outcome.pending);
        cost = outcome.cost;
    }
    Some(())
}

async fn undo(tx: &mpsc::Sender<RibUpdate>, prior: &[(usize, u8)], rng: &mut Rng) -> Option<()> {
    let deferred = |receipts: Vec<Receipt>| -> Vec<PeerId> {
        receipts
            .iter()
            .filter(|r| matches!(r, Receipt::Deferred { .. }))
            .map(Receipt::peer)
            .collect()
    };
    rng.pause().await;
    let first = if prior.len() > 1 {
        ask(tx, None, |reply| RibUpdate::RestorePeerExportPolicies {
            replacements: to(prior),
            reply,
        })
        .await?
        .unwrap()
    } else {
        Restore::RequiresAuthoritativeRestore
    };
    rng.pause().await;
    let left = match first {
        Restore::Committed(receipts) => deferred(receipts),
        Restore::RequiresAuthoritativeRestore => deferred(
            ask(tx, None, |reply| {
                RibUpdate::RestorePeerExportPoliciesAuthoritatively {
                    replacements: to(prior),
                    reply,
                }
            })
            .await?
            .unwrap(),
        ),
    };
    rng.pause().await;
    paced(tx, only(prior, &left), true).await
}

fn patience(rng: &mut Rng) -> Option<u64> {
    (rng.below(3) == 0).then(|| rng.below(60))
}

#[expect(clippy::too_many_lines, reason = "one reload, step by step")]
async fn reload(tx: &mpsc::Sender<RibUpdate>, model: &Model, id: u64, rng: &mut Rng) -> Option<()> {
    let target = u8::try_from(rng.below(5)).unwrap();
    let mask = 1 + rng.below((1 << CLIENTS) - 1);
    let (members, prior): (Vec<_>, Vec<_>) = {
        let mut m = model.lock().unwrap();
        (0..CLIENTS)
            .filter(|i| mask & (1 << i) != 0 && m.policy[*i] != target)
            .collect::<Vec<_>>()
            .into_iter()
            .map(|i| {
                let old = std::mem::replace(&mut m.policy[i], target);
                ((i, target), (i, old))
            })
            .unzip()
    };
    if members.is_empty() {
        return Some(());
    }
    // Clients outside the change: one founds the new table and soon leaves,
    // one more needs another new table, and most of the members leave too.
    let others: Vec<_> = (0..CLIENTS)
        .filter(|i| members.iter().all(|(m, _)| m != i))
        .collect();
    if others.len() >= 2 && rng.below(3) != 0 {
        let (founder, cold) = (others[0], others[1]);
        {
            let mut m = model.lock().unwrap();
            m.policy[founder] = target;
            m.policy[cold] = 5 + u8::try_from(id).unwrap();
        }
        join(tx, model, founder, 0);
        // No shared move is possible with only one registered member.
        if rng.below(3) != 0 {
            for &(index, _) in &members[1..] {
                leave(tx, model, index);
            }
            if model.lock().unwrap().up[members[0].0].is_none() {
                join(tx, model, members[0].0, 0);
            }
        }
        let mut wait = rng.clone();
        let mut rng = Rng(rng.below(u64::MAX));
        let (tx, model) = (tx.clone(), Arc::clone(model));
        let members = members.clone();
        tokio::spawn(async move {
            for _ in 0..rng.below(30) {
                tokio::task::yield_now().await;
            }
            leave(&tx, &model, founder);
            for (index, _) in members {
                if rng.below(3) != 0 {
                    rng.pause().await;
                    leave(&tx, &model, index);
                }
            }
            rng.pause().await;
            join(&tx, &model, cold, 0);
        });
        for _ in 0..wait.below(12) {
            tokio::task::yield_now().await;
        }
    }
    if members.len() == 1 && rng.below(2) == 0 {
        let member = to(&members).pop().unwrap();
        ask(tx, None, |reply| RibUpdate::ReplacePeerExportPolicy {
            peer: member.peer,
            expected_registration: None,
            export_policy: member.export_policy,
            reply,
        })
        .await?
        .ok();
        return Some(());
    }
    let batch = std::num::NonZeroU64::new(id).unwrap();
    let exemplar = {
        let m = model.lock().unwrap();
        members.iter().find(|(i, _)| m.up[*i].is_some()).copied()
    };
    let mut prepared = false;
    if rng.below(3) != 0
        && let Some((index, policy)) = exemplar
    {
        let limit = patience(rng);
        let answer = ask(tx, limit, |reply| {
            RibUpdate::PrepareExportPolicyDestination {
                preparation: Some(batch),
                peer: client(index),
                export_policy: chain(policy),
                reply,
            }
        })
        .await;
        prepared = matches!(answer, Some(Ok(_)));
        rng.pause().await;
    }
    let mut undone = false;
    let mut authoritative = false;
    let mut rest = members.clone();
    let mut preparation = prepared.then_some(CohortPreparation::Initial(batch));
    loop {
        let limit = patience(rng);
        let outcome = ask(tx, limit, |reply| RibUpdate::ReplacePeerExportPolicies {
            preparation,
            replacements: to(&rest),
            reply,
        })
        .await;
        match outcome {
            None | Some(Err(_)) => {
                undone = true;
                break;
            }
            Some(Ok(Cohort::Committed)) => break,
            Some(Ok(Cohort::CommittedExcept { peers, .. })) => {
                rng.pause().await;
                paced(tx, only(&members, &peers), false).await?;
                break;
            }
            Some(Ok(Cohort::Yielded { first, .. })) => {
                let at = rest.iter().position(|(i, _)| client(*i) == first).unwrap();
                rest.drain(..at);
                preparation = Some(CohortPreparation::Resume(batch));
            }
            Some(Ok(Cohort::RequiresAuthoritativePerPeerApply { .. })) => {
                authoritative = true;
                break;
            }
        }
        rng.pause().await;
    }
    if authoritative {
        rng.pause().await;
        let limit = patience(rng);
        let answer = ask(tx, limit, |reply| {
            RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                replacements: to(&rest),
                reply,
            }
        })
        .await;
        match answer {
            Some(Ok(peers)) => {
                rng.pause().await;
                paced(tx, only(&members, &peers), false).await?;
            }
            _ => undone = true,
        }
    }
    if undone || rng.below(5) == 0 {
        {
            let mut m = model.lock().unwrap();
            for &(i, old) in &prior {
                m.policy[i] = old;
            }
        }
        undo(tx, &prior, rng).await?;
    }
    if prepared && let Some((index, policy)) = exemplar {
        tx.send(RibUpdate::DiscardPreparedExportPolicyDestination {
            peer: client(index),
            export_policy: chain(policy),
            prepared_batch: Some(batch),
        })
        .await
        .ok()?;
    }
    Some(())
}

#[expect(clippy::too_many_lines, reason = "one history from start to end")]
async fn history(seed: u64) -> Result<(), String> {
    let mut rng = Rng(seed.wrapping_mul(0x5851_f42d_4c95_7f2d));
    let (mut manager, _, _) = direct_clean_transition_manager(0, 0, None);
    let (tx, rx) = mpsc::channel(8192);
    manager.rx = rx;
    manager.outbound_row_credit_override = None;
    distribute_direct_routes(&mut manager, OVERLAP_SOURCE, (0..ROWS).map(overlap_prefix));
    crate::loc_rib::TEST_PAGE_ROWS.set(32);
    manager.first_group_build_min_routes = 1;
    manager.initial_dump_defer_min_routes = 1;
    manager.initial_member_replays.min_routes = Some(1);
    if rng.below(2) == 0 {
        manager.flush_poll_budget = Duration::MAX;
    }
    let spun = Arc::new(AtomicBool::new(false));
    let actor = tokio::spawn(Watched {
        inner: Box::pin(manager.run()),
        since: None,
        polls: 0,
        spun: Arc::clone(&spun),
    });
    let kinds = if rng.below(2) == 0 { 2 } else { 4 };
    let model: Model = Arc::new(Mutex::new(Shared {
        policy: std::array::from_fn(|_| u8::try_from(rng.below(kinds)).unwrap()),
        up: Default::default(),
        session: 0,
    }));
    for index in 0..CLIENTS {
        if rng.below(2) == 0 {
            join(&tx, &model, index, 0);
        }
    }
    rng.pause().await;
    let mut routes: BTreeMap<u32, u32> = (0..ROWS).map(|i| (i, 100)).collect();
    let reloads = {
        let (tx, model, mut rng) = (tx.clone(), Arc::clone(&model), Rng(seed ^ 0xabcd_ef01));
        tokio::spawn(async move {
            for n in 0..=rng.below(4) {
                rng.pause().await;
                reload(&tx, &model, n + 1, &mut rng).await?;
            }
            Some(())
        })
    };
    for _ in 0..6 + rng.below(20) {
        rng.pause().await;
        let index = usize::try_from(rng.below(CLIENTS as u64)).unwrap();
        match rng.below(12) {
            0..=3 => {
                let lag = if rng.below(4) == 0 {
                    1 + rng.below(20)
                } else {
                    0
                };
                join(&tx, &model, index, lag);
            }
            4..=7 => leave(&tx, &model, index),
            8 | 9 => {
                let session = model.lock().unwrap().up[index].as_ref().map(|s| s.0);
                if let Some(session_id) = session {
                    let slow = rng.below(2) == 0;
                    tx.send(RibUpdate::PeerSlowState {
                        peer: client(index),
                        session_id,
                        slow,
                    })
                    .await
                    .ok();
                }
            }
            _ => {
                let start = u32::try_from(rng.below(u64::from(ROWS))).unwrap();
                let mut announced = Vec::new();
                let mut withdrawn = Vec::new();
                for i in start..(start + 40).min(ROWS) {
                    if rng.below(3) == 0 {
                        routes.remove(&i);
                        withdrawn.push((Prefix::V4(overlap_prefix(i)), 0));
                    } else {
                        let pref = 101 + u32::try_from(rng.below(5)).unwrap();
                        routes.insert(i, pref);
                        announced.push(make_route_with_lp(overlap_prefix(i), OVERLAP_SOURCE, pref));
                    }
                }
                tx.send(RibUpdate::RoutesReceived {
                    peer: peer_v4(OVERLAP_SOURCE),
                    session_id: 0,
                    announced,
                    withdrawn,
                    flowspec_announced: vec![],
                    flowspec_withdrawn: vec![],
                    evpn_announced: vec![],
                    evpn_withdrawn: vec![],
                    validated_with: None,
                })
                .await
                .ok();
            }
        }
    }
    let ended = tokio::time::timeout(Duration::from_secs(600), reloads).await;
    tokio::time::sleep(Duration::from_secs(600)).await;
    if spun.load(Ordering::Relaxed) {
        return Err("the actor never pauses".into());
    }
    match ended {
        Err(_) => return Err("a policy command is never answered".into()),
        Ok(Err(e)) => return Err(format!("reload task: {e}")),
        Ok(Ok(None)) => return Err("the actor ended".into()),
        Ok(Ok(Some(()))) => {}
    }
    if actor.is_finished() {
        return Err("the actor ended".into());
    }
    let model = model.lock().unwrap();
    for index in 0..CLIENTS {
        let Some((_, session)) = &model.up[index] else {
            continue;
        };
        let sent = session.lock().unwrap();
        if sent.ends == 0 {
            return Err(format!("client {index} got no End-of-RIB"));
        }
        let policy = model.policy[index];
        let tag: Vec<u32> = (policy != 0)
            .then(|| 0xfde8_3000 + u32::from(policy))
            .into_iter()
            .collect();
        let want: BTreeMap<_, _> = routes
            .iter()
            .map(|(&i, &pref)| (Prefix::V4(overlap_prefix(i)), (pref, tag.clone())))
            .collect();
        if sent.rows != want {
            let bad = want.iter().find(|(p, r)| sent.rows.get(p) != Some(r));
            return Err(format!(
                "client {index} policy {policy}: {} rows, wants {}; {bad:?} is {:?}",
                sent.rows.len(),
                want.len(),
                bad.map(|(p, _)| sent.rows.get(p))
            ));
        }
    }
    actor.abort();
    Ok(())
}

#[test]
fn random_policy_changes_give_the_build_slot_back() {
    let seeds: Vec<u64> = match std::env::var("RUSTBGPD_BUILD_SLOT_SEEDS") {
        Ok(range) => {
            let (first, end) = range.split_once("..").expect("first..end");
            (first.parse().unwrap()..end.parse().unwrap()).collect()
        }
        Err(_) => SEEDS.into_iter().chain(MORE_SEEDS).collect(),
    };
    let mut failures = Vec::new();
    for seed in seeds {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap();
        // Names the history if one of its own steps panics.
        eprintln!("seed {seed}");
        if let Err(why) = runtime.block_on(history(seed)) {
            failures.push(format!("seed {seed}: {why}"));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}
