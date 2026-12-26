//! Review: a client's real session changes how it encodes while the pages of
//! a reload encode the table for it. It ends with the routes and the wire
//! limits of a client that had changed before the reload.
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use rustbgpd_rib::PeerExportPolicyReplacement;
use rustbgpd_rib::update::{ExactExportCandidate, ExactExportSnapshot};

use super::*;

const ROWS: u16 = 10_500;
const LONG: u16 = 7;
const NEW: u32 = 0xFDE8_0002;
const GSHUT: [u8; 4] = [0xFF, 0xFF, 0, 0];

#[derive(Clone, Copy, Debug, PartialEq)]
enum Change {
    None,
    GracefulShutdown,
    /// The session ends and comes back without 4-octet AS numbers.
    TwoOctetAs,
    /// The session ends and comes back with extended messages.
    Extended,
    /// It comes back without the extended messages that all have.
    NotExtended,
}

fn chain(tag: u32) -> PolicyChain {
    let modifications = RouteModifications {
        communities_add: vec![tag],
        ..RouteModifications::default()
    };
    PolicyChain::new(vec![Policy {
        entries: vec![statement(PolicyAction::Permit, None, None, modifications)],
        default_action: PolicyAction::Deny,
    }])
}

fn member(n: usize) -> Ipv4Addr {
    Ipv4Addr::new(203, 0, 113, 61 + u8::try_from(n).unwrap())
}

fn row(i: u16, asns: usize, tag: Option<u32>) -> Route {
    let [high, low] = i.to_be_bytes();
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(20, high, low, 0), 24);
    let mut route = make_sourced_route(C, prefix, 4_200_000_000);
    AttrSet::edit(&mut route.attributes, |attrs| {
        attrs.retain(|attr| !matches!(attr, PathAttribute::AsPath(_)));
        let path: Vec<u32> = (0..u32::try_from(asns).unwrap())
            .map(|n| 4_200_000_000 + n)
            .collect();
        let segments = path.chunks(200);
        attrs.push(PathAttribute::AsPath(AsPath {
            segments: segments
                .map(|part| AsPathSegment::AsSequence(part.to_vec()))
                .collect(),
        }));
        attrs.extend(tag.map(|tag| PathAttribute::Communities(vec![tag])));
    });
    route
}

async fn open(run: &mut Run, n: usize, session: Option<PeerSession>, change: Change, all: bool) {
    let addr = member(n);
    let asn = 65_100 + u32::try_from(n).unwrap();
    let mut session = session.unwrap_or_else(|| {
        let mut peer = PeerConfig::new(LOCAL_ASN, asn, Ipv4Addr::new(10, 0, 0, 1));
        peer.connect_retry_secs = 30;
        peer.families = vec![(Afi::Ipv4, Safi::Unicast)];
        let mut config = TransportConfig::new(peer, SocketAddr::new(IpAddr::V4(addr), 179));
        config.route_server_client = true;
        config.per_client_best = true;
        let (_commands, cmd_rx) = mpsc::channel(8);
        PeerSession::new_with_identity_and_lifecycle(
            config,
            run.metrics.clone(),
            cmd_rx,
            run.rib_tx.clone(),
            None,
            Some(chain(0xFDE8_0001)),
            None,
            None,
            None,
            None,
            None,
            false,
            SessionIdentity::default(),
        )
    });
    let (client, wire) = connected_stream_pair().await;
    session.test_install_stream(client);
    session.drive_fsm(Event::ManualStart).await;
    let mut capabilities = vec![Capability::MultiProtocol {
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    }];
    if change != Change::TwoOctetAs {
        capabilities.push(Capability::FourOctetAs { asn });
    }
    if change == Change::Extended || (all && change != Change::NotExtended) {
        capabilities.push(Capability::ExtendedMessage);
    }
    session
        .drive_fsm(Event::OpenReceived(rustbgpd_wire::OpenMessage {
            version: 4,
            my_as: u16::try_from(asn).unwrap(),
            hold_time: 90,
            bgp_identifier: addr,
            capabilities,
        }))
        .await;
    session.drive_fsm(Event::KeepaliveReceived).await;
    assert_eq!(session.fsm.state(), SessionState::Established);
    let (commands, _) = mpsc::channel(1);
    let receiver = Receiver {
        addr,
        session,
        wire,
        _commands: commands,
    };
    run.receivers.insert(n.min(run.receivers.len()), receiver);
}

/// What the client's session does, and what its peer manager sends then.
async fn apply(run: &mut Run, change: Change, n: usize, all: bool, policy: u32) {
    match change {
        Change::None => {}
        Change::GracefulShutdown => {
            let session = &mut run.receivers[n].session;
            session.advertise_graceful_shutdown = true;
            session.publish_export_profile();
            let (reply, _) = oneshot::channel();
            let peer = PeerId::from_addr(IpAddr::V4(member(n)));
            run.send(RibUpdate::RefreshPeerOutbound {
                peer,
                reply,
                done: None,
            })
            .await;
        }
        _ => {
            let mut old = run.receivers.remove(n);
            old.session.drive_fsm(Event::TcpConnectionFails).await;
            assert_ne!(old.session.fsm.state(), SessionState::Established);
            old.session
                .drive_fsm(Event::ManualStop { reason: None })
                .await;
            old.session.export_policy = Some(chain(policy));
            open(run, n, Some(old.session), change, all).await;
        }
    }
}

type Actor = Pin<Box<dyn Future<Output = ()>>>;

async fn with<T>(actor: &mut Actor, body: impl Future<Output = T>) -> T {
    tokio::select! {
        () = actor.as_mut() => unreachable!("the RIB runs"),
        result = body => result,
    }
}

fn poll(actor: &mut Actor) {
    let mut context = Context::from_waker(Waker::noop());
    assert!(matches!(actor.as_mut().poll(&mut context), Poll::Pending));
}

type Table = BTreeMap<Vec<u8>, (bool, bool)>;

/// Tables, whether the pages did not suffice, and polls until the reply.
async fn reload(
    change: Change,
    n: usize,
    at: Option<usize>,
    all: bool,
) -> (Vec<Table>, f64, usize) {
    let (mut run, manager) = Run::unstarted(true);
    let mut actor: Actor = Box::pin(manager.run());
    for n in 0..4 {
        with(&mut actor, async {
            open(&mut run, n, None, Change::None, all).await;
            run.settle().await;
        })
        .await;
    }
    // The longest path that still fits with the new tag.
    let profile = run.receivers[0].session.publish_export_profile();
    let fits = |asns: &usize| {
        let route = row(LONG, *asns, Some(NEW));
        let candidate = ExactExportCandidate::Unicast {
            route: &route,
            next_hop_override: None,
        };
        let probe = ExactExportSnapshot::probe_announcement(&*profile, candidate);
        probe.is_ok_and(|probe| probe.encoded_len <= if all { 5000 } else { 4096 })
    };
    let asns = (1..1300).rev().find(fits).unwrap();
    let source = PeerId::from_addr(IpAddr::V4(C));
    with(&mut actor, async {
        register_test_source(&run.rib_tx, source, 0).await;
        for chunk in (0..ROWS).collect::<Vec<_>>().chunks(1000) {
            let rows = chunk
                .iter()
                .map(|&i| row(i, if i == LONG { asns } else { 3 }, None));
            run.routes(C, rows.collect(), vec![]).await;
            run.settle().await;
        }
        if at.is_none() {
            apply(&mut run, change, n, all, 0xFDE8_0001).await;
            run.settle().await;
        }
    })
    .await;
    let replacements = |peers: &[PeerId]| {
        let policy = chain(NEW);
        let peers = peers.iter();
        peers
            .map(|&peer| PeerExportPolicyReplacement {
                peer,
                export_policy: Some(policy.share()),
                original_registration: None,
            })
            .collect::<Vec<_>>()
    };
    let peers: Vec<_> = (0..4)
        .map(|n| PeerId::from_addr(IpAddr::V4(member(n))))
        .collect();
    let (reply, mut response) = oneshot::channel();
    run.send(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
        replacements: replacements(&peers),
        reply,
    })
    .await;
    let mut polls = 0;
    let mut pending = loop {
        if Some(polls) == at {
            apply(&mut run, change, n, all, NEW).await;
        }
        poll(&mut actor);
        polls += 1;
        assert!(polls < 10_000);
        if let Ok(result) = response.try_recv() {
            break result.unwrap();
        }
        tokio::task::yield_now().await;
    };
    assert!(at.is_none_or(|at| at + 1 < polls), "{at:?} {polls}");
    with(&mut actor, async {
        run.settle().await;
        while !pending.is_empty() {
            let (reply, response) = oneshot::channel();
            run.send(RibUpdate::ApplyPacedExportPolicies {
                replacements: replacements(&pending),
                cost: None,
                reply,
            })
            .await;
            pending = response.await.unwrap().unwrap().pending;
            run.settle().await;
        }
        for _ in 0..40 {
            tokio::time::sleep(Duration::from_millis(5)).await;
            run.settle().await;
        }
    })
    .await;
    let families = run.metrics.registry().gather();
    let counted = families
        .iter()
        .filter(|family| family.name() == "bgp_rib_paced_fallback_total")
        .flat_map(|family| family.get_metric())
        .filter(|metric| {
            let has = |value: &str| {
                metric
                    .get_label()
                    .iter()
                    .any(|label| label.value() == value)
            };
            has("reload_build") && metric.get_counter().get_value() > 0.0
        })
        .map(|metric| {
            eprintln!("{change:?} {at:?}: {metric:?}");
            metric.get_counter().get_value()
        })
        .sum();
    let mut tables = Vec::new();
    for receiver in &mut run.receivers {
        let (mut table, mut trace) = (Table::new(), WireTrace::default());
        for frame in receiver.collect_wire().await {
            let has = |bytes: &[u8]| frame.windows(4).any(|part| part == bytes);
            let row = (has(&NEW.to_be_bytes()), has(&GSHUT));
            decode_updates(
                &mut trace,
                std::slice::from_ref(&frame),
                |_, step, nlri| match step {
                    WireStep::Announce => {
                        table.insert(nlri.to_vec(), row);
                    }
                    WireStep::Withdraw => {
                        table.remove(nlri);
                    }
                    _ => {}
                },
            );
        }
        tables.push(table);
    }
    (tables, counted, polls)
}

#[tokio::test]
async fn review_a_session_that_changes_during_the_build_is_checked_as_it_is_now() {
    let rows = usize::from(ROWS);
    for (change, all, keeps) in [
        (Change::None, false, true),
        (Change::GracefulShutdown, false, false),
        (Change::TwoOctetAs, false, false),
        (Change::Extended, false, true),
        (Change::NotExtended, true, false),
    ] {
        for n in [0, 2] {
            let (before, _, polls) = reload(change, n, None, all).await;
            for (at, table) in before.iter().enumerate() {
                let kept = at != n || keeps;
                assert_eq!(table.len(), rows - usize::from(!kept), "{change:?} {at}");
                assert!(table.values().all(|row| row.0), "{change:?} {at}");
            }
            for at in [polls / 4, polls / 2, polls * 3 / 4] {
                let (after, counted, now) = reload(change, n, Some(at), all).await;
                eprintln!("{change:?} client {n} at {at} of {now}: counted {counted}");
                for (at, (after, before)) in after.iter().zip(&before).enumerate() {
                    assert!(
                        after == before,
                        "{change:?} client {n}: table {at}: {} {}",
                        after.len(),
                        before.len()
                    );
                }
            }
        }
    }
}
