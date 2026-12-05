//! Clean export-policy transitions fan common, variant and private envelopes
//! into every member at once. A shared transport admission window must bound
//! how many members begin the NEW generation: with two real grants available,
//! only two members may put their first NEW UPDATE on the wire before either
//! generation finishes. The fixture drives the real session cursor over real
//! loopback sockets and captures each controlled step through a FIFO Keepalive
//! marker, so a bound (or its absence) is read from decoded wire bytes.
use super::*;
use rustbgpd_rib::PeerExportPolicyRestoreReceipt;
use rustbgpd_wire::LargeCommunity;
use std::sync::Arc;
use tokio::sync::Semaphore;

const RS: u32 = 65_001;
/// Prefixes from `SOURCE` with no control community: every member's common
/// envelope carries them.
const COMMON: usize = 3;
/// Common, variant and private: one clean member generation.
const NEW_ENVELOPES: usize = 3;

fn address(index: usize) -> Ipv4Addr {
    Ipv4Addr::new(10, 0, 0, u8::try_from(index + 2).unwrap())
}

fn asn(index: usize) -> u32 {
    65_101 + u32::try_from(index).unwrap()
}

fn prefix(index: usize) -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::new(203, 0, u8::try_from(index).unwrap(), 0), 24)
}

fn variant_prefix(index: usize) -> Ipv4Prefix {
    prefix(COMMON + index)
}

fn private_prefix(members: usize, index: usize) -> Ipv4Prefix {
    prefix(COMMON + members + index)
}

fn large(rule: u32, target: u32) -> LargeCommunity {
    LargeCommunity {
        global_admin: RS,
        local_data1: rule,
        local_data2: target,
    }
}

fn policy(tag: u32) -> PolicyChain {
    let mut permit = retention_statement(None, PolicyAction::Permit);
    permit.modifications.communities_add.push(tag);
    PolicyChain::new(vec![Policy {
        entries: vec![permit],
        default_action: PolicyAction::Deny,
    }])
}

fn sourced(index: usize, communities: Vec<u32>, large_communities: Vec<LargeCommunity>) -> Route {
    let mut route = make_sourced_route(SOURCE, prefix(index), 65_009);
    AttrSet::edit(&mut route.attributes, |attrs| {
        if !communities.is_empty() {
            attrs.push(PathAttribute::Communities(communities));
        }
        if !large_communities.is_empty() {
            attrs.push(PathAttribute::LargeCommunities(large_communities));
        }
    });
    route
}

/// The one cohort window carried by the committed common envelopes.
fn cohort_window(first: &[OutboundRouteUpdate]) -> Arc<Semaphore> {
    fn common(out: &OutboundRouteUpdate) -> &Arc<Semaphore> {
        assert!(out.shared_group_encode.is_some() && out.announce_rule_exclusion.is_some());
        let stamp = out
            .clean_delivery
            .as_ref()
            .expect("stamped common envelope");
        assert!(!stamp.last);
        &stamp.window
    }
    let window = Arc::clone(common(&first[0]));
    assert!(first.iter().all(|out| Arc::ptr_eq(common(out), &window)));
    window
}

async fn register(primary: &mpsc::Sender<RibUpdate>, index: usize) -> Member {
    let (mut session, socket) = shared_group_member(RS).await;
    session.rib_tx = primary.clone();
    session.peer_ip = address(index).into();
    session.publish_export_profile();
    let peer = PeerId::from_ipv4(address(index));
    primary
        .send(RibUpdate::SetPeerRsControl {
            peer,
            session_id: 1,
            rs_control_asn: Some(RS),
        })
        .await
        .unwrap();
    primary
        .send(RibUpdate::SetPeerExportEncoder {
            peer,
            session_id: 1,
            encoder: session.export_encoder.clone(),
        })
        .await
        .unwrap();
    let (outbound_tx, mut exports) = mpsc::channel(16);
    primary
        .send(RibUpdate::PeerUp {
            supersedes: None,
            peer,
            session_id: 1,
            peer_asn: asn(index),
            peer_router_id: address(index),
            outbound_tx,
            export_policy: Some(policy(OLD)),
            sendable_families: vec![(Afi::Ipv4, Safi::Unicast)],
            is_ebgp: true,
            route_reflector_client: false,
            orr_vantage: None,
            per_client_best: false,
            interpret_rfc1997: true,
            add_path_send_families: vec![],
            add_path_send_max: 0,
            negotiated_orf_recv: vec![],
            negotiated_llgr_families: vec![],
        })
        .await
        .unwrap();
    assert_eq!(
        next_export(&mut exports).await.end_of_rib,
        [(Afi::Ipv4, Safi::Unicast)]
    );
    Member {
        session,
        socket,
        exports,
    }
}

async fn announce(primary: &mpsc::Sender<RibUpdate>, members: usize) {
    register_test_source(primary, PeerId::from_ipv4(SOURCE), 0).await;
    let mut announced = Vec::new();
    for index in 0..COMMON {
        announced.push(sourced(index, vec![], vec![]));
    }
    for index in 0..members {
        // `0:ASN_i` suppresses the route toward member i only.
        announced.push(sourced(COMMON + index, vec![asn(index)], vec![]));
    }
    for index in 0..members {
        // Prepend once toward everyone, twice toward member i. Member i takes
        // the row privately; every other member takes the generic rewrite.
        announced.push(sourced(
            COMMON + members + index,
            vec![],
            vec![large(101, 0), large(102, asn(index))],
        ));
    }
    primary
        .send(RibUpdate::RoutesReceived {
            peer: PeerId::from_ipv4(SOURCE),
            session_id: 0,
            announced,
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        })
        .await
        .unwrap();
    let (reply, count) = oneshot::channel();
    primary
        .send(RibUpdate::QueryLocRibCount { reply })
        .await
        .unwrap();
    assert_eq!(count.await.unwrap(), COMMON + 2 * members);
}

async fn pump(session: &mut PeerSession) {
    loop {
        let writer = session.writer_bulk_tx.clone();
        {
            let Some(pending) = session.pending_outbound.as_mut() else {
                break;
            };
            pending.ready(writer.as_ref()).await;
        }
        session.advance_pending_outbound();
    }
}

/// Complete every envelope currently queued for the member.
async fn complete_all(member: &mut Member) {
    pump(&mut member.session).await;
    while let Ok(update) = member.exports.try_recv() {
        member.session.handle_outbound_route_update(update).await;
        pump(&mut member.session).await;
    }
}

/// Complete exactly the clean generation's three envelopes; an overlapping
/// restore's OLD envelopes stay queued behind them on the same FIFO.
async fn complete_new(member: &mut Member, fed: &mut usize) {
    pump(&mut member.session).await;
    while *fed < NEW_ENVELOPES {
        let update = member
            .exports
            .try_recv()
            .expect("the remaining variant/private were committed");
        let last = *fed + 1 == NEW_ENVELOPES;
        assert_eq!(
            update
                .clean_delivery
                .as_ref()
                .expect("stamped generation")
                .last,
            last
        );
        assert_eq!(
            update.shared_group_encode.is_none(),
            last,
            "private tail, shared variant"
        );
        member.session.test_drain_outbound(update).await;
        *fed += 1;
    }
}

/// Capture each socket through one FIFO Keepalive marker. The marker is the
/// last envelope enqueued on that member's writer, so exactly the frames
/// admitted before this step are decoded. It uses the counted bulk writer
/// path; the fixture never advances the completion watermark itself.
async fn capture(members: &mut [Member]) -> Vec<Delta> {
    // Session cursors are advanced explicitly, so no member can submit
    // more frames while another member's marker is being read.
    let mut deltas = Vec::with_capacity(members.len());
    for member in members {
        deltas.push(member.capture_admitted().await);
    }
    deltas
}

fn has_new(delta: &Delta) -> bool {
    delta.announce.values().any(|attributes| {
        attributes.iter().any(|attribute| {
            matches!(attribute, PathAttribute::Communities(values) if values.contains(&NEW))
        })
    })
}

fn new_starts(deltas: &[Delta]) -> BTreeSet<usize> {
    deltas
        .iter()
        .enumerate()
        .filter(|(_, delta)| has_new(delta))
        .map(|(index, _)| index)
        .collect()
}

fn merge(into: &mut [Delta], deltas: Vec<Delta>) {
    for (target, source) in into.iter_mut().zip(deltas) {
        for (prefix, attributes) in source.announce {
            assert!(
                target.announce.insert(prefix, attributes).is_none(),
                "prefix announced in two captures"
            );
        }
        for prefix in source.withdraw {
            assert!(target.withdraw.insert(prefix), "duplicate withdrawal");
        }
    }
}

/// Drive the ordinary authoritative Restore, including any deferred work,
/// without advancing the sessions' already-committed NEW streams.
async fn restore_old(primary: &mpsc::Sender<RibUpdate>, peers: &[PeerId]) {
    let replacement = |peer| PeerExportPolicyReplacement {
        peer,
        original_registration: None,
        export_policy: Some(policy(OLD)),
    };
    let (reply, result) = oneshot::channel();
    primary
        .send(RibUpdate::RestorePeerExportPoliciesAuthoritatively {
            replacements: peers.iter().copied().map(replacement).collect(),
            reply,
        })
        .await
        .unwrap();
    let receipts = result.await.unwrap().unwrap();
    assert_eq!(receipts.len(), peers.len());
    let mut cost = None;
    for (&peer, receipt) in peers.iter().rev().zip(receipts) {
        assert_eq!(receipt.peer(), peer);
        match receipt {
            PeerExportPolicyRestoreReceipt::Restored {
                original_matched: false,
                ..
            } => {}
            PeerExportPolicyRestoreReceipt::Deferred { .. } => {
                let (reply, result) = oneshot::channel();
                primary
                    .send(RibUpdate::RestorePacedExportPolicies {
                        replacements: vec![replacement(peer)],
                        cost,
                        reply,
                    })
                    .await
                    .unwrap();
                let outcome = result.await.unwrap().unwrap();
                assert_eq!(outcome.applied, 1);
                assert!(outcome.pending.is_empty() && outcome.skipped.is_empty());
                assert!(
                    outcome.restored_sessions.is_empty(),
                    "no registration witness supplied"
                );
                cost = outcome.cost;
            }
            other => panic!("unexpected restore receipt: {other:?}"),
        }
    }
}

/// The prefixes member `index` must hold after the NEW clean commit, and its
/// RFC 7947 prepend count for each.
fn expected_view(index: usize, members: usize) -> BTreeMap<Ipv4Prefix, u8> {
    let mut expected = BTreeMap::new();
    for prefix in (0..COMMON).map(prefix) {
        expected.insert(prefix, 0);
    }
    for other in 0..members {
        if other != index {
            expected.insert(variant_prefix(other), 0);
        }
        expected.insert(
            private_prefix(members, other),
            if other == index { 2 } else { 1 },
        );
    }
    expected
}

fn check_attributes(attributes: &[PathAttribute], prepend: u8, tag: u32, context: &str) {
    let mut communities = Vec::new();
    let mut large_communities = Vec::new();
    let mut path = Vec::new();
    let mut origin = false;
    for attribute in attributes {
        match attribute {
            PathAttribute::Communities(values) => communities.extend_from_slice(values),
            PathAttribute::LargeCommunities(values) => {
                large_communities.extend_from_slice(values);
            }
            PathAttribute::AsPath(as_path) => {
                for segment in &as_path.segments {
                    match segment {
                        AsPathSegment::AsSequence(asns) => path.extend_from_slice(asns),
                        AsPathSegment::AsSet(_) => {
                            panic!("{context}: RFC 7947 rewrite must not create an AS_SET")
                        }
                    }
                }
            }
            PathAttribute::Origin(value) => origin = matches!(value, Origin::Igp),
            _ => {}
        }
    }
    assert_eq!(
        communities,
        [tag],
        "{context}: only the {tag:#x} policy tag"
    );
    assert!(
        large_communities.is_empty(),
        "{context}: every RS control large community is scrubbed"
    );
    assert!(origin, "{context}: origin survives the clean transition");
    assert_eq!(
        path,
        vec![65_009; usize::from(prepend) + 1],
        "{context}: prepend count"
    );
}

fn verify(index: usize, members: usize, delta: &Delta, tag: u32) {
    let expected = expected_view(index, members);
    assert_eq!(
        delta.announce.len(),
        expected.len(),
        "member {index}: exact {tag:#x} announcement count"
    );
    assert!(
        delta.withdraw.is_empty(),
        "member {index}: the retag stream has no withdrawals"
    );
    for (prefix, prepend) in expected {
        let attributes = delta
            .announce
            .get(&prefix)
            .unwrap_or_else(|| panic!("member {index}: missing {prefix:?}"));
        check_attributes(
            attributes,
            prepend,
            tag,
            &format!("member {index} {prefix:?}"),
        );
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "one end-to-end fixture keeps the commit, window steps, and exact stream in order"
)]
async fn transition(members: usize) {
    let (primary, rx) = mpsc::channel(64);
    let (query, queries) = mpsc::channel(8);
    let actor = tokio::spawn(
        rustbgpd_rib::RibManager::new(rx, queries, None, None, BgpMetrics::new()).run(),
    );
    let mut registered = Vec::with_capacity(members);
    for index in 0..members {
        registered.push(register(&primary, index).await);
    }
    let mut members = registered;
    let count = members.len();
    let peers = (0..members.len())
        .map(|index| PeerId::from_ipv4(address(index)))
        .collect::<Vec<_>>();
    let group_name = group(&primary, peers[0]).await.unwrap();
    for &peer in &peers {
        assert_eq!(
            group(&primary, peer).await.unwrap(),
            group_name,
            "all members share one update group"
        );
    }

    announce(&primary, count).await;
    // Consume the OLD view through a marker so the NEW capture starts clean.
    for member in &mut members {
        complete_all(member).await;
    }
    let _ = capture(&mut members).await;

    let replacements = peers
        .iter()
        .map(|&peer| PeerExportPolicyReplacement {
            original_registration: None,
            peer,
            export_policy: Some(policy(NEW)),
        })
        .collect::<Vec<_>>();
    let (reply, prepared) = oneshot::channel();
    primary
        .send(RibUpdate::PrepareExportPolicyDestination {
            preparation: None,
            peer: peers[0],
            export_policy: Some(policy(NEW)),
            reply,
        })
        .await
        .unwrap();
    prepared.await.unwrap().unwrap();
    let (reply, committed) = oneshot::channel();
    primary
        .send(RibUpdate::ReplacePeerExportPolicies {
            preparation: None,
            replacements,
            reply,
        })
        .await
        .unwrap();
    assert_eq!(
        committed.await.unwrap().unwrap(),
        rustbgpd_rib::ExportPolicyCohortOutcome::Committed,
        "the RIB must commit all {count} members before any consumer starts"
    );

    // One common envelope per member, in FIFO order.
    let first = members
        .iter_mut()
        .map(|member| {
            member
                .exports
                .try_recv()
                .expect("clean common envelope after Committed")
        })
        .collect::<Vec<_>>();
    let window = cohort_window(&first);
    assert_eq!(window.available_permits(), 8, "production window width");
    let held = Arc::clone(&window).acquire_many_owned(6).await.unwrap();
    assert_eq!(window.available_permits(), 2);
    for (member, update) in members.iter_mut().zip(first) {
        member.session.handle_outbound_route_update(update).await;
    }

    let mut fed = vec![1_usize; count];
    let mut aggregate = (0..members.len())
        .map(|_| Delta::default())
        .collect::<Vec<_>>();
    let phase = capture(&mut members).await;
    let started = new_starts(&phase);
    merge(&mut aggregate, phase);
    assert!(
        started.len() <= 2,
        "before either active generation finishes, at most 2 distinct members may start NEW \
         (K={count}, started={started:?})"
    );
    assert_eq!(
        started.len(),
        2,
        "two grants must start exactly two members (K={count})"
    );
    assert_eq!(
        window.available_permits(),
        0,
        "both active generations hold their grants"
    );

    // K=8 only: restore OLD while NEW is committed and two original writers
    // still own it. Restore envelopes append behind the NEW FIFO on every
    // receiver, so NEW must finish first and OLD must decode after it.
    let restore = count == 8;
    if restore {
        restore_old(&primary, &peers).await;
    }

    // Complete one active generation; its tail returns exactly one grant.
    let first_active = *started.iter().next().unwrap();
    complete_new(&mut members[first_active], &mut fed[first_active]).await;
    assert_eq!(
        window.available_permits(),
        1,
        "one completed generation returns one permit"
    );

    // Wake exactly one parked member, in FIFO order.
    let next = (0..members.len())
        .find(|index| !started.contains(index))
        .expect("a parked member must exist");
    pump(&mut members[next].session).await;
    let phase = capture(&mut members).await;
    let mut now = started.clone();
    now.extend(new_starts(&phase));
    merge(&mut aggregate, phase);
    assert!(
        now.contains(&next),
        "the parked member admitted with the returned grant must emit NEW"
    );
    assert_eq!(
        now.len(),
        3,
        "exactly one new member starts per returned grant (K={count})"
    );
    assert_eq!(
        window.available_permits(),
        0,
        "the next generation holds the returned grant"
    );

    drop(held);
    assert_eq!(
        window.available_permits(),
        6,
        "six test-held permits return; two active generations still hold one each"
    );
    for (index, member) in members.iter_mut().enumerate() {
        complete_new(member, &mut fed[index]).await;
    }
    let phase = capture(&mut members).await;
    merge(&mut aggregate, phase);
    assert_eq!(
        window.available_permits(),
        8,
        "every clean generation returned its permit"
    );
    for (index, delta) in aggregate.iter().enumerate() {
        verify(index, count, delta, NEW);
    }

    if restore {
        for member in &mut members {
            complete_all(member).await;
        }
        assert_eq!(
            window.available_permits(),
            8,
            "restored OLD delivery must not consume clean window permits"
        );
        let restored = capture(&mut members).await;
        for (index, delta) in restored.iter().enumerate() {
            verify(index, count, delta, OLD);
        }
        assert_eq!(
            window.available_permits(),
            8,
            "full window balance after the restored OLD stream"
        );
    }

    drop(members);
    drop(primary);
    drop(query);
    actor.await.unwrap();
}

#[tokio::test]
async fn clean_consumer_window_bounds_starts_at_k8() {
    transition(8).await;
}

#[tokio::test]
async fn clean_consumer_window_bounds_starts_at_k32() {
    transition(32).await;
}
