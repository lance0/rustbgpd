//! Admit Normal through the Established session. Stop the owner at a known
//! job boundary, not for a guessed duration, and grade only bytes on TCP.
use super::*;
use WireStep::{Announce, Begin, End, Eor, Withdraw};
use rustbgpd_rib::{
    ExportPolicyCohortOutcome, PeerExportPolicyReplacement, RibManager, SelectionDeferralConfig,
    SelectionDeferralWaiterConfig,
};
use rustbgpd_wire::RouteRefreshSubtype;
use std::sync::atomic::Ordering;

const LARGE: usize = 10_240;
const OLD: u32 = 0xfde8_0101;
const NEW: u32 = 0xfde8_0102;
const OTHER: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 14);
const AFIS: [Afi; 2] = [Afi::Ipv4, Afi::Ipv6];

fn policy(tag: u32) -> PolicyChain {
    PolicyChain::new(vec![Policy {
        entries: vec![statement(
            PolicyAction::Permit,
            None,
            None,
            RouteModifications {
                communities_add: vec![tag],
                ..RouteModifications::default()
            },
        )],
        default_action: PolicyAction::Permit,
    }])
}

fn key(afi: Afi, n: usize) -> Prefix {
    let index = u16::try_from(n).unwrap();
    if afi == Afi::Ipv4 {
        Prefix::V4(Ipv4Prefix::new(
            Ipv4Addr::from(0x0a40_0000 + u32::from(index)),
            32,
        ))
    } else {
        Prefix::V6(Ipv6Prefix::new(
            Ipv6Addr::new(0x2001, 0xdb8, 0, index, 0, 0, 0, 0),
            64,
        ))
    }
}

fn seed(m: &mut RibManager, afi: Afi, source: Ipv4Addr, range: std::ops::Range<usize>) {
    m.bench_seed_loc_rib(
        range
            .map(|n| route(source, key(afi, n), 100, vec![]))
            .collect(),
    );
}

async fn connect(
    run: &mut Run,
    addr: Ipv4Addr,
    id: u64,
    afi: Afi,
    enhanced: impl Into<Option<bool>>,
    tag: u32,
) {
    let enhanced = enhanced.into();
    connect_with_capabilities(
        run,
        addr,
        id,
        afi,
        enhanced.is_some(),
        enhanced.unwrap_or(false),
        tag,
    )
    .await;
}

async fn connect_with_capabilities(
    run: &mut Run,
    addr: Ipv4Addr,
    id: u64,
    afi: Afi,
    route_refresh: bool,
    enhanced_route_refresh: bool,
    tag: u32,
) {
    let mut peer = PeerConfig::new(LOCAL_ASN, 65_002, CLUSTER_ID);
    // The trailing fence is always IPv4, even for an IPv6 answer.
    peer.families = vec![(Afi::Ipv4, Safi::Unicast)];
    if afi == Afi::Ipv6 {
        peer.families.push((afi, Safi::Unicast));
    }
    let mut config = TransportConfig::new(peer, SocketAddr::new(addr.into(), 179));
    config.route_server_client = true;
    run.open_session(
        addr,
        config,
        policy(tag),
        SessionIdentity::primary(id),
        route_refresh,
        enhanced_route_refresh,
    )
    .await;
}

async fn request(r: &mut Receiver, afi: Afi) {
    buffer_route_refresh(
        &mut r.session,
        afi,
        Safi::Unicast,
        RouteRefreshSubtype::Normal,
    );
    r.session.process_read_buffer().await;
    assert!(r.session.route_refresh_queued[&(afi, Safi::Unicast)].load(Ordering::Acquire));
}

/// `rbgp neighbor ADDRESS refresh-out`, or a resend of our own.
async fn refresh_out(
    run: &Run,
    operator: bool,
) -> oneshot::Receiver<Result<(), rustbgpd_rib::RibCommandError>> {
    let (reply, accepted) = oneshot::channel();
    let peer = PeerId::from_ipv4(A);
    let command = if operator {
        RibUpdate::OperatorRefreshOutbound { peer, reply }
    } else {
        let done = None;
        RibUpdate::RefreshPeerOutbound { peer, reply, done }
    };
    run.rib_tx.send(command).await.unwrap();
    accepted
}

// As in the session loop, do not take the next envelope until the cursor
// has admitted the last slice (including its terminal marker) and retired.
async fn write_ready(r: &mut Receiver) -> usize {
    let s = &mut r.session;
    let mut pages = 0;
    for _ in 0..4096 {
        if let Some(pending) = &s.pending_outbound {
            pending.ready(s.writer_bulk_tx.as_ref()).await;
            s.advance_pending_outbound();
        } else if let Ok(update) = s.outbound_rx.try_recv() {
            pages += 1;
            s.handle_outbound_route_update(update).await;
        } else {
            return pages;
        }
    }
    panic!("{}: writer failed to drain in 4096 turns", r.addr);
}

async fn settle(run: &mut Run, m: &mut RibManager) {
    for _ in 0..1024 {
        for r in &mut run.receivers {
            write_ready(r).await;
        }
        if !m.bench_step_refresh_work() {
            for r in &run.receivers {
                let peer = PeerId::from_ipv4(r.addr);
                for &(afi, _) in &r.session.config.peer.families {
                    assert!(!m.bench_export_pending(peer, afi), "{peer} {afi:?}");
                }
                let mut queued = r.session.route_refresh_queued.values();
                assert!(queued.all(|q| !q.load(Ordering::Acquire)));
                assert!(r.session.outbound_rx.is_empty());
            }
            return;
        }
    }
    panic!("RIB still has export work after 1024 turns");
}

type Segment = (WireStep, std::ops::Range<usize>);
const EOR: Segment = (Eor, 0..0);
const BORR: Segment = (Begin, 0..0);
const EORR: Segment = (End, 0..0);

#[derive(Default)]
struct Capture {
    trace: WireTrace,
    order: BTreeMap<Family, Vec<(WireStep, Option<usize>)>>,
}

impl Capture {
    async fn read(r: &mut Receiver) -> Self {
        let mut wire = Self::default();
        for frame in r.collect_frames(true).await {
            wire.record_frame(frame);
        }
        wire
    }

    fn record_frame(&mut self, frame: Vec<u8>) {
        if frame[18] == 5 {
            let Message::RouteRefresh(rr) = rustbgpd_wire::decode_message(
                &mut Bytes::from(frame),
                rustbgpd_wire::MAX_MESSAGE_LEN,
            )
            .unwrap() else {
                unreachable!()
            };
            let step = match rr.subtype() {
                RouteRefreshSubtype::BoRR => Begin,
                RouteRefreshSubtype::EoRR => End,
                other => panic!("unexpected marker {other:?}"),
            };
            self.order
                .entry((rr.afi_raw, rr.safi_raw))
                .or_default()
                .push((step, None));
        } else {
            decode_updates(&mut self.trace, &[frame], |family, step, nlri| {
                // Inverse of key(): check the whole NLRI, not just its suffix.
                let index = match (family, nlri) {
                    (_, []) => None,
                    ((1, 1), [32, 10, 64, hi, lo])
                    | ((2, 1), [64, 0x20, 1, 0x0d, 0xb8, 0, 0, hi, lo]) => {
                        Some(usize::from(u16::from_be_bytes([*hi, *lo])))
                    }
                    _ => panic!("unexpected {family:?} NLRI {nlri:?}"),
                };
                self.order.entry(family).or_default().push((step, index));
            });
        }
    }

    fn check(&self, afi: Afi, expected: &[Segment]) {
        let family = (if afi == Afi::Ipv4 { 1 } else { 2 }, 1);
        let mut actual = self.order[&family].iter();
        for (step, keys) in expected {
            if keys.is_empty() {
                assert_eq!(actual.next(), Some(&(*step, None)), "{afi:?}");
                continue;
            }
            let mut seen = vec![false; keys.len()];
            for _ in keys.clone() {
                let &(got, index) = actual.next().expect("short wire segment");
                assert_eq!(got, *step, "{afi:?} {keys:?}");
                let index = index.unwrap();
                assert!(keys.contains(&index), "{afi:?} {index} outside {keys:?}");
                let hit = &mut seen[index - keys.start];
                assert!(!*hit, "duplicate NLRI {index} in {afi:?} {step:?} {keys:?}");
                *hit = true;
            }
        }
        assert_eq!(actual.next(), None, "extra {afi:?} output");
    }
}

#[test]
#[should_panic(expected = "duplicate NLRI")]
fn misplaced_routes_cannot_balance_across_markers() {
    let mut wire = Capture::default();
    wire.order.insert(
        (1, 1),
        vec![
            (Announce, Some(0)),
            (Announce, Some(0)),
            (Eor, None),
            (Begin, None),
            (Announce, Some(1)),
            (Announce, Some(1)),
            (End, None),
        ],
    );
    wire.check(
        Afi::Ipv4,
        &[(Announce, 0..2), EOR, BORR, (Announce, 0..2), EORR],
    );
}

async fn first_page(run: &mut Run, m: &mut RibManager) {
    for _ in 0..256 {
        assert!(m.bench_step_refresh_work(), "no initial replay");
        if write_ready(&mut run.receivers[0]).await != 0 {
            assert_eq!(
                m.bench_refresh_job(PeerId::from_ipv4(A), Afi::Ipv4),
                Some("replay")
            );
            return;
        }
    }
    panic!("no first data page after 256 turns");
}

async fn change_policy(
    run: &mut Run,
    m: &mut RibManager,
    clean: bool,
) -> impl Future<Output = ()> + use<> {
    let replacements = [A, B]
        .map(|addr| PeerExportPolicyReplacement {
            peer: PeerId::from_ipv4(addr),
            original_registration: None,
            export_policy: Some(policy(NEW)),
        })
        .into();
    let (reply, mut prepared) = oneshot::channel();
    let (commit, committed) = oneshot::channel();
    let (apply, applied) = oneshot::channel();
    let command = if clean {
        run.rib_tx
            .try_send(RibUpdate::PrepareExportPolicyDestination {
                preparation: None,
                peer: PeerId::from_ipv4(A),
                export_policy: Some(policy(NEW)),
                reply,
            })
            .unwrap();
        m.bench_drain_primary_updates();
        settle(run, m).await;
        prepared.try_recv().unwrap().unwrap();
        RibUpdate::ReplacePeerExportPolicies {
            preparation: None,
            replacements,
            reply: commit,
        }
    } else {
        RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements,
            reply: apply,
        }
    };
    run.rib_tx.try_send(command).unwrap();
    m.bench_drain_primary_updates();
    if clean {
        m.bench_reach_clean_seam();
    }
    async move {
        if clean {
            assert_eq!(
                committed.await.unwrap().unwrap(),
                ExportPolicyCohortOutcome::Committed
            );
        } else {
            assert_eq!(applied.await.unwrap().unwrap(), []);
        }
    }
}

// The reference is a fresh session after all input and policy changes,
// without any refresh. Compare the complete NLRI and wire attributes.
async fn reference(afi: Afi, range: std::ops::Range<usize>, src: Ipv4Addr, tag: u32) -> WireTrace {
    let (mut run, mut m) = Run::unstarted(true);
    seed(&mut m, afi, src, range);
    connect(&mut run, A, 1, afi, true, tag).await;
    m.bench_drain_primary_updates();
    settle(&mut run, &mut m).await;
    Capture::read(&mut run.receivers[0]).await.trace
}

async fn during(job: &str, afi: Afi, enhanced: bool, operator: bool, rows: usize) {
    let (mut run, mut m) = Run::unstarted(true);
    let peer = PeerId::from_ipv4(A);
    let waiter = PeerId::from_ipv4(B);
    let family = (afi, Safi::Unicast);
    if job == "release" {
        m = m.with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_secs(60),
            waiters: vec![SelectionDeferralWaiterConfig {
                peer: waiter.into(),
                families: vec![family],
            }],
        });
        run.register_waiter(waiter, family).await;
        m.bench_drain_primary_updates();
    }
    seed(&mut m, afi, C, 0..rows);
    if job == "departure" {
        seed(&mut m, afi, OTHER, rows..rows + 1);
    }
    connect(&mut run, A, 1, afi, enhanced, OLD).await;
    m.bench_drain_primary_updates();
    let mut policy_reply = None;
    match job {
        "founder" => assert!(m.bench_step_refresh_work()),
        "replay" => first_page(&mut run, &mut m).await,
        "release" => {
            run.send(RibUpdate::EndOfRib {
                peer: waiter,
                session_id: 1,
                afi,
                safi: family.1,
            })
            .await;
            m.bench_drain_primary_updates();
            assert!(m.bench_step_refresh_work());
        }
        "departure" => {
            settle(&mut run, &mut m).await;
            run.send(RibUpdate::PeerDown {
                peer: PeerId::from_ipv4(C),
                session_id: 0,
            })
            .await;
            m.bench_drain_primary_updates();
        }
        "resync" => {
            settle(&mut run, &mut m).await;
            let tx = run.receivers[0].session.outbound_tx.clone();
            let full = tx.try_reserve_many(tx.max_capacity()).unwrap();
            m.bench_withdraw_loc_rib(PeerId::from_ipv4(C), vec![(key(afi, 0), 0)]);
            drop(full);
            assert!(m.bench_step_refresh_work());
        }
        "reload" | "clean" => {
            settle(&mut run, &mut m).await;
            connect(&mut run, B, 1, afi, enhanced, OLD).await;
            m.bench_drain_primary_updates();
            settle(&mut run, &mut m).await;
            policy_reply = Some(change_policy(&mut run, &mut m, job == "clean").await);
        }
        _ => unreachable!(),
    }
    assert_eq!(m.bench_refresh_job(peer, afi), Some(job));
    let mut accepted = None;
    if operator {
        accepted = Some(refresh_out(&run, true).await);
    } else {
        request(&mut run.receivers[0], afi).await;
    }
    if matches!(job, "departure" | "reload" | "clean") {
        // A FIFO fence: do not dispatch straight to the refresh handler.
        m = Box::pin(m.bench_finish_refresh_fence()).await;
        if let Some(done) = policy_reply {
            done.await;
        }
    } else {
        m.bench_drain_primary_updates();
        if job == "founder" {
            m.bench_retry_refreshes();
        }
        assert!(m.bench_refresh_owed(peer, afi), "{job} lost the request");
        assert!(
            run.receivers[0].session.outbound_rx.is_empty(),
            "early answer during {job}"
        );
    }
    if let Some(mut accepted) = accepted {
        accepted.try_recv().unwrap().unwrap();
    }
    settle(&mut run, &mut m).await;
    let wire = Capture::read(&mut run.receivers[0]).await;
    if operator && afi == Afi::Ipv6 {
        // The command covers every family, also an empty one.
        wire.check(Afi::Ipv4, &[EOR, BORR, EORR]);
    }
    check_answer(wire, job, afi, enhanced, rows).await;
}

async fn check_answer(wire: Capture, job: &str, afi: Afi, enhanced: bool, rows: usize) {
    let mut expected = vec![(Announce, 0..rows + usize::from(job == "departure")), EOR];
    let (src, range, tag) = match job {
        "departure" => {
            expected.push((Withdraw, 0..rows));
            (OTHER, rows..rows + 1, OLD)
        }
        "resync" => {
            // Reconcile first replays the current table, then sweeps the
            // admitted keys. The answer must wait for both.
            expected.extend([(Announce, 1..rows), (Withdraw, 0..1)]);
            (C, 1..rows, OLD)
        }
        "reload" | "clean" => {
            expected.push((Announce, 0..rows));
            (C, 0..rows, NEW)
        }
        _ => (C, 0..rows, OLD),
    };
    if enhanced {
        expected.push(BORR);
    }
    // Even without BoRR, a policy change and its basic refresh are two passes.
    expected.push((Announce, range.clone()));
    // A basic request held through selection release shares the initial
    // End-of-RIB. A separate retry must not add a second marker.
    if enhanced || job != "release" {
        expected.push(if enhanced { EORR } else { EOR });
    }
    wire.check(afi, &expected);
    let control = Box::pin(reference(afi, range, src, tag)).await;
    assert_eq!(wire.trace.state, control.state);
    for (key, attrs) in control.state {
        let history = &wire.trace.events[&key];
        assert_eq!(
            history.len(),
            2 + usize::from(tag == NEW || job == "resync"),
            "missing or repeated answer for {key:?}"
        );
        for (_, row) in &history[1..] {
            assert_eq!(row.as_ref(), Some(&attrs));
        }
    }
}

#[tokio::test]
async fn normal_refresh_across_paced_jobs() {
    for (job, afi, enhanced, rows) in [
        ("founder", Afi::Ipv4, true, LARGE),
        ("replay", Afi::Ipv6, false, LARGE),
        ("reload", Afi::Ipv4, true, LARGE),
        ("reload", Afi::Ipv4, false, LARGE),
        ("clean", Afi::Ipv6, true, 64),
        ("release", Afi::Ipv4, false, 2048),
        ("departure", Afi::Ipv6, false, 2048),
        ("resync", Afi::Ipv4, true, LARGE),
    ] {
        tokio::time::timeout(
            Duration::from_secs(60),
            Box::pin(during(job, afi, enhanced, false, rows)),
        )
        .await
        .unwrap_or_else(|_| panic!("{job} never settled"));
    }
}

/// An operator's refresh gets the place that the peer's own request gets.
/// Before registration ("founder") the command is refused instead.
#[tokio::test]
async fn operator_refresh_across_paced_jobs() {
    for (job, afi, rows) in [
        ("replay", Afi::Ipv6, LARGE),
        ("reload", Afi::Ipv4, LARGE),
        ("clean", Afi::Ipv6, 64),
        ("release", Afi::Ipv4, 2048),
        ("departure", Afi::Ipv6, 2048),
        ("resync", Afi::Ipv4, LARGE),
    ] {
        tokio::time::timeout(
            Duration::from_secs(60),
            Box::pin(during(job, afi, true, true, rows)),
        )
        .await
        .unwrap_or_else(|_| panic!("{job} never settled"));
    }
}

#[tokio::test]
async fn replacing_a_requester_drops_the_queued_answer_and_the_unsent_tail() {
    const BORR_BYTES: u64 = 19 + 4;
    for (started, operator) in [(false, false), (true, false), (false, true), (true, true)] {
        let (mut run, mut m) = Run::unstarted(true);
        let peer = PeerId::from_ipv4(A);
        let afi = Afi::Ipv4;
        seed(&mut m, afi, C, 0..LARGE);
        connect(&mut run, A, 1, afi, true, OLD).await;
        m.bench_drain_primary_updates();
        settle(&mut run, &mut m).await;
        let mut old = run.receivers.pop().unwrap();
        Capture::read(&mut old)
            .await
            .check(afi, &[(Announce, 0..LARGE), EOR]);
        let sender = old.session.outbound_tx.clone();
        let held = (!started).then(|| sender.try_reserve_many(sender.max_capacity()).unwrap());
        if operator {
            refresh_out(&run, true).await;
        } else {
            request(&mut old, afi).await;
        }
        m.bench_drain_primary_updates();
        if started {
            if operator {
                m.bench_step_refresh_work();
            }
            let s = &mut old.session;
            let answer = s.outbound_rx.try_recv().unwrap();
            let before = s.writer_bulk_admitted;
            s.handle_outbound_route_update(answer).await;
            for turn in 0..32 {
                if s.writer_bulk_admitted - before > BORR_BYTES {
                    break;
                }
                assert!(turn < 31, "no first data slice after 32 turns");
                let pending = s.pending_outbound.as_ref().unwrap();
                pending.ready(s.writer_bulk_tx.as_ref()).await;
                s.advance_pending_outbound();
            }
            assert!(!s.pending_outbound.as_ref().unwrap().retiring());
            // Read exactly the admitted frames without advancing the cursor
            // (the usual sentinel would drive it through the unsent tail).
            let mut bytes = s.writer_bulk_admitted - before;
            let mut partial = Capture::default();
            while bytes > 0 {
                let frame = tokio::time::timeout(
                    Duration::from_secs(5),
                    read_single_raw_bgp_message(&mut old.wire),
                )
                .await
                .expect("old session did not write its first slice");
                bytes -= frame.len() as u64;
                partial.record_frame(frame);
            }
            let (first, data) = partial.order[&(1, 1)].split_first().unwrap();
            assert_eq!(*first, (Begin, None));
            assert!((1..LARGE).contains(&data.len()));
            let mut seen = vec![false; LARGE];
            for &(step, index) in data {
                assert_eq!(step, Announce);
                let hit = &mut seen[index.unwrap()];
                assert!(!*hit, "duplicate partial answer NLRI {index:?}");
                *hit = true;
            }
        } else {
            assert!(m.bench_refresh_owed(peer, afi));
        }
        old.session.close_tcp();
        let read = tokio::time::timeout(Duration::from_secs(5), old.wire.read(&mut [0]))
            .await
            .expect("old writer did not close")
            .unwrap();
        assert_eq!(read, 0, "old session sent a tail or EoRR after close");
        assert!(
            old.session
                .pending_outbound
                .as_ref()
                .is_none_or(crate::session::outbound::PendingOutbound::retiring)
        );
        drop(held);
        drop(old);
        run.rib_tx
            .try_send(RibUpdate::PeerDown {
                peer,
                session_id: 1,
            })
            .unwrap();
        m.bench_drain_primary_updates();
        connect(&mut run, A, 2, afi, true, NEW).await;
        m = Box::pin(m.bench_finish_refresh_fence()).await;
        settle(&mut run, &mut m).await;
        let fresh = Capture::read(&mut run.receivers[0]).await;
        fresh.check(afi, &[(Announce, 0..LARGE), EOR]);
        assert_eq!(
            fresh.trace.state,
            Box::pin(reference(afi, 0..LARGE, C, NEW)).await.state
        );
    }
}

#[tokio::test]
async fn full_channel_withdrawal_is_not_repeated_after_the_refresh() {
    let (mut run, mut m) = Run::unstarted(true);
    let afi = Afi::Ipv4;
    seed(&mut m, afi, C, 0..3);
    connect(&mut run, A, 1, afi, true, OLD).await;
    m.bench_drain_primary_updates();
    settle(&mut run, &mut m).await;
    let tx = run.receivers[0].session.outbound_tx.clone();
    let held = tx.try_reserve_many(tx.max_capacity()).unwrap();
    m.bench_withdraw_loc_rib(PeerId::from_ipv4(C), vec![(key(afi, 0), 0)]);
    assert!(m.bench_export_pending(PeerId::from_ipv4(A), afi));
    drop(held);
    // The request wins the race with the resync tick. The admitted table
    // proves exactly which withdrawal belongs inside this answer.
    request(&mut run.receivers[0], afi).await;
    m.bench_drain_primary_updates();
    settle(&mut run, &mut m).await;
    let wire = Capture::read(&mut run.receivers[0]).await;
    wire.check(
        afi,
        &[
            (Announce, 0..3),
            EOR,
            BORR,
            (Withdraw, 0..1),
            (Announce, 1..3),
            EORR,
            // The independent dirty resync re-advertises the survivors,
            // not the withdrawal that the refresh already delivered.
            (Announce, 1..3),
        ],
    );
    assert_eq!(
        wire.trace.state,
        Box::pin(reference(afi, 1..3, C, OLD)).await.state
    );
}

// RFC 7313 §4 brackets locally initiated full re-advertisements too.
#[tokio::test]
async fn rfc7313_operator_refresh_brackets_the_table_for_an_enhanced_peer() {
    let (mut run, mut m) = Run::unstarted(true);
    let afi = Afi::Ipv4;
    seed(&mut m, afi, C, 0..1);
    connect(&mut run, A, 1, afi, true, OLD).await;
    m.bench_drain_primary_updates();
    settle(&mut run, &mut m).await;
    Capture::read(&mut run.receivers[0])
        .await
        .check(afi, &[(Announce, 0..1), EOR]);

    let mut accepted = refresh_out(&run, true).await;
    m.bench_drain_primary_updates();
    accepted.try_recv().unwrap().unwrap();
    settle(&mut run, &mut m).await;
    Capture::read(&mut run.receivers[0])
        .await
        .check(afi, &[BORR, (Announce, 0..1), EORR]);
}

/// RFC 7313 section 4 applies when the peer advertised Enhanced Route Refresh
/// (capability 70), with or without basic Route Refresh (capability 2).
#[tokio::test]
async fn operator_refresh_markers_follow_enhanced_route_refresh_capability_alone() {
    for (route_refresh, enhanced_route_refresh) in
        [(false, false), (true, false), (false, true), (true, true)]
    {
        let (mut run, mut m) = Run::unstarted(true);
        let afi = Afi::Ipv4;
        seed(&mut m, afi, C, 0..1);
        connect_with_capabilities(
            &mut run,
            A,
            1,
            afi,
            route_refresh,
            enhanced_route_refresh,
            OLD,
        )
        .await;
        m.bench_drain_primary_updates();
        settle(&mut run, &mut m).await;
        Capture::read(&mut run.receivers[0])
            .await
            .check(afi, &[(Announce, 0..1), EOR]);

        let mut accepted = refresh_out(&run, true).await;
        m.bench_drain_primary_updates();
        accepted.try_recv().unwrap().unwrap();
        settle(&mut run, &mut m).await;
        let expected: Vec<Segment> = if enhanced_route_refresh {
            vec![BORR, (Announce, 0..1), EORR]
        } else {
            vec![(Announce, 0..1)]
        };
        Capture::read(&mut run.receivers[0])
            .await
            .check(afi, &expected);
    }
}

/// `EoRR` makes the peer delete what we did not send since `BoRR`, so it may
/// not pass a route that still waits for the writer.
#[tokio::test]
async fn operator_refresh_ends_behind_its_last_route() {
    let (mut run, mut m) = Run::unstarted(true);
    let afi = Afi::Ipv4;
    let peer = PeerId::from_ipv4(A);
    seed(&mut m, afi, C, 0..LARGE);
    connect(&mut run, A, 1, Afi::Ipv6, true, OLD).await;
    m.bench_drain_primary_updates();
    settle(&mut run, &mut m).await;

    // Two commands and a request of the peer itself meet a full channel.
    let tx = run.receivers[0].session.outbound_tx.clone();
    let full = tx.try_reserve_many(tx.max_capacity()).unwrap();
    let mut first = refresh_out(&run, true).await;
    let mut second = refresh_out(&run, true).await;
    request(&mut run.receivers[0], afi).await;
    m.bench_drain_primary_updates();
    first.try_recv().unwrap().unwrap();
    second.try_recv().unwrap().unwrap();
    m.bench_retry_refreshes();
    for afi in AFIS {
        assert!(m.bench_refresh_owed(peer, afi));
    }
    assert!(run.receivers[0].session.outbound_rx.is_empty());
    drop(full);
    assert!(m.bench_step_refresh_work());

    // A route leaves while the writer holds only a part of the answer.
    let s = &mut run.receivers[0].session;
    let mut answers = 0;
    while let Ok(update) = s.outbound_rx.try_recv() {
        answers += 1;
        let ipv4 = update.refresh_markers.iter().any(|m| m.0 == afi);
        s.handle_outbound_route_update(update).await;
        if ipv4 {
            break;
        }
        while let Some(pending) = &s.pending_outbound {
            pending.ready(s.writer_bulk_tx.as_ref()).await;
            s.advance_pending_outbound();
        }
    }
    assert!(answers > 0);
    assert!(
        s.pending_outbound.as_ref().is_some_and(|p| !p.retiring()),
        "the table must need more than one writer turn"
    );
    m.bench_withdraw_loc_rib(PeerId::from_ipv4(C), vec![(key(afi, 0), 0)]);
    settle(&mut run, &mut m).await;
    let wire = Capture::read(&mut run.receivers[0]).await;
    wire.check(
        afi,
        &[
            (Announce, 0..LARGE),
            EOR,
            BORR,
            (Announce, 0..LARGE),
            EORR,
            (Withdraw, 0..1),
        ],
    );
    wire.check(Afi::Ipv6, &[EOR, BORR, EORR]);
}

/// Without Enhanced Route Refresh, or for a resend of our own, the table goes
/// out once, with no marker of any kind.
#[tokio::test]
async fn other_resends_carry_no_refresh_markers() {
    for (enhanced, operator) in [(Some(true), false), (Some(false), true), (None, true)] {
        for rows in [3, LARGE] {
            let (mut run, mut m) = Run::unstarted(true);
            let afi = Afi::Ipv4;
            seed(&mut m, afi, C, 0..rows);
            connect(&mut run, A, 1, afi, enhanced, OLD).await;
            m.bench_drain_primary_updates();
            settle(&mut run, &mut m).await;
            Capture::read(&mut run.receivers[0])
                .await
                .check(afi, &[(Announce, 0..rows), EOR]);
            let mut accepted = refresh_out(&run, operator).await;
            m.bench_drain_primary_updates();
            accepted.try_recv().unwrap().unwrap();
            // A large table still goes out in pages.
            let paged = (rows == LARGE).then_some("resync");
            assert_eq!(m.bench_refresh_job(PeerId::from_ipv4(A), afi), paged);
            settle(&mut run, &mut m).await;
            Capture::read(&mut run.receivers[0])
                .await
                .check(afi, &[(Announce, 0..rows)]);
        }
    }
}

#[tokio::test]
async fn operator_replay_neither_preempts_initial_pages_nor_spends_the_peer_request() {
    Box::pin(replay_and_refresh(false)).await;
}

#[tokio::test]
async fn forced_pages_defer_peer_refresh_and_allow_operator_replay_on_retry() {
    Box::pin(replay_and_refresh(true)).await;
}

async fn replay_and_refresh(forced: bool) {
    use crate::session::replay::{ReplayProgress, poll_completion};
    let (mut run, mut m) = Run::unstarted(true);
    let afi = Afi::Ipv4;
    let peer = PeerId::from_ipv4(A);
    seed(&mut m, afi, C, 0..LARGE);
    connect(&mut run, A, 1, afi, true, OLD).await;
    m.bench_drain_primary_updates();
    if forced {
        settle(&mut run, &mut m).await;
        Capture::read(&mut run.receivers[0])
            .await
            .check(afi, &[(Announce, 0..LARGE), EOR]);
        let mut accepted = refresh_out(&run, false).await;
        m.bench_drain_primary_updates();
        accepted.try_recv().unwrap().unwrap();
        assert_eq!(m.bench_refresh_job(peer, afi), Some("resync"));
    } else {
        first_page(&mut run, &mut m).await;
    }
    let r = &mut run.receivers[0];
    request(r, afi).await;
    m.bench_drain_primary_updates();
    for live in [true, false] {
        assert!(m.bench_refresh_owed(peer, afi));
        let (token, _enrolled) = rustbgpd_bmp::BmpReplay::new(Duration::from_secs(60));
        let (reply, mut result) = oneshot::channel();
        run.rib_tx
            .try_send(RibUpdate::ReplayPeerOutbound {
                peer,
                session_id: 1,
                families: vec![(afi, Safi::Unicast)],
                replay: Arc::clone(&token),
                reply,
            })
            .unwrap();
        m.bench_drain_primary_updates();
        if live {
            assert!(result.try_recv().unwrap().is_err());
            assert!(r.session.outbound_rx.is_empty());
            assert!(!token.is_valid());
            // Stop at completion of the paged replay, before retrying
            // the waiting Normal. Leave capacity for the operator's table.
            for turn in 0..256 {
                assert!(m.bench_step_refresh_work());
                write_ready(r).await;
                if m.bench_refresh_job(peer, afi).is_none() {
                    break;
                }
                assert!(turn < 255, "paged replay did not finish in 256 turns");
            }
        } else {
            result.try_recv().unwrap().unwrap();
            r.session.pending_replay = Some(super::super::replay::pending(&r.session, token));
            write_ready(r).await;
            let s = &mut r.session;
            assert_eq!(
                s.pending_replay.as_ref().unwrap().target,
                Some(s.writer_bulk_admitted)
            );
            let progress = poll_completion(&mut s.pending_replay, &mut s.writer_completed).await;
            assert!(matches!(progress, ReplayProgress::Completed(true)));
            s.finish_outbound_replay(progress);
        }
        assert!(m.bench_refresh_owed(peer, afi));
    }
    settle(&mut run, &mut m).await;
    let mut expected = vec![(Announce, 0..LARGE)];
    if !forced {
        expected.push(EOR);
    }
    expected.extend([(Announce, 0..LARGE), EOR, BORR, (Announce, 0..LARGE), EORR]);
    Capture::read(&mut run.receivers[0])
        .await
        .check(afi, &expected);
}

#[tokio::test]
async fn duplicate_requests_coalesce_per_session_and_family_without_blocking_another_client() {
    let (mut run, mut m) = Run::unstarted(true);
    for afi in AFIS {
        seed(&mut m, afi, C, 0..3);
    }
    for addr in [A, B] {
        connect(&mut run, addr, 1, Afi::Ipv6, true, OLD).await;
        m.bench_drain_primary_updates();
    }
    settle(&mut run, &mut m).await;
    let slow = run.receivers[0].session.outbound_tx.clone();
    let held = slow.try_reserve_many(slow.max_capacity()).unwrap();
    for afi in AFIS {
        for r in &mut run.receivers {
            request(r, afi).await;
            request(r, afi).await;
        }
    }
    m.bench_drain_primary_updates();
    for _ in 0..8 {
        write_ready(&mut run.receivers[1]).await;
        if AFIS
            .iter()
            .all(|&afi| !m.bench_export_pending(PeerId::from_ipv4(B), afi))
        {
            break;
        }
        m.bench_step_refresh_work();
    }
    let healthy = Capture::read(&mut run.receivers[1]).await;
    let expected = [(Announce, 0..3), EOR, BORR, (Announce, 0..3), EORR];
    for afi in AFIS {
        healthy.check(afi, &expected);
        assert!(m.bench_refresh_owed(PeerId::from_ipv4(A), afi));
    }
    assert!(run.receivers[0].session.outbound_rx.is_empty());
    drop(held);
    settle(&mut run, &mut m).await;
    let recovered = Capture::read(&mut run.receivers[0]).await;
    for afi in AFIS {
        recovered.check(afi, &expected);
    }
    assert_eq!(healthy.trace, recovered.trace);
}
