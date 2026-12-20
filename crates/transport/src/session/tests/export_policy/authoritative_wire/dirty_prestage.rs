//! Compare the full receiver byte stream when one route changes after Prepare.
use super::*;

const ADDRESSES: [Ipv4Addr; 2] = [Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(10, 0, 0, 3)];

fn tagged(tag: u32) -> PolicyChain {
    let mut permit = retention_statement(None, PolicyAction::Permit);
    permit.modifications.communities_add.push(tag);
    PolicyChain::new(vec![Policy {
        entries: vec![permit],
        default_action: PolicyAction::Deny,
    }])
}

#[derive(Clone, Copy)]
enum Event {
    None,
    Eor,
    Announce(u32, bool),
    Withdraw,
}

async fn register(primary: &mpsc::Sender<RibUpdate>, address: Ipv4Addr) -> Member {
    let (mut session, socket) = shared_group_member(65001).await;
    session.rib_tx = primary.clone();
    session.peer_ip = address.into();
    session.publish_export_profile();
    primary
        .send(RibUpdate::SetPeerRsControl {
            peer: PeerId::from_ipv4(address),
            session_id: 1,
            rs_control_asn: Some(65001),
        })
        .await
        .unwrap();
    let exports = register_export_session(&session, 1, Some(tagged(OLD))).await;
    Member {
        session,
        socket,
        exports,
    }
}

fn path(source: usize, long: bool) -> AsPath {
    let mut asns = vec![65100 + u32::try_from(source).unwrap()];
    if long {
        asns.push(65199);
    }
    AsPath {
        segments: vec![AsPathSegment::AsSequence(asns)],
    }
}

async fn write_rows(
    primary: &mpsc::Sender<RibUpdate>,
    source: usize,
    prefixes: &[u8],
    announce: Option<bool>,
) {
    let address = ADDRESSES[source];
    let (announced, withdrawn) = if let Some(long) = announce {
        let attributes = AttrSet::new(vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(path(source, long)),
            PathAttribute::NextHop(address),
        ]);
        let announced = prefixes
            .iter()
            .map(|&i| {
                let mut route = make_sourced_route(
                    address,
                    v4_prefix(i),
                    65100 + u32::try_from(source).unwrap(),
                );
                route.attributes = Arc::clone(&attributes);
                route
            })
            .collect();
        (announced, vec![])
    } else {
        (
            vec![],
            prefixes
                .iter()
                .map(|&i| (Prefix::V4(v4_prefix(i)), 0))
                .collect(),
        )
    };
    primary
        .send(RibUpdate::RoutesReceived {
            peer: PeerId::from_ipv4(address),
            session_id: 1,
            announced,
            withdrawn,
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        })
        .await
        .unwrap();
}

pub(super) async fn settle(primary: &mpsc::Sender<RibUpdate>, routes: usize) {
    let (reply, count) = oneshot::channel();
    primary
        .send(RibUpdate::QueryLocRibCount { reply })
        .await
        .unwrap();
    assert_eq!(count.await.unwrap(), routes);
}

async fn phase(members: &mut [Member; 2], expected: [Event; 2]) -> Vec<Vec<u8>> {
    let mut frames = Vec::new();
    for (i, (member, event)) in members.iter_mut().zip(expected).enumerate() {
        while let Ok(update) = member.exports.try_recv() {
            member.session.test_drain_outbound(update).await;
        }
        member.session.enqueue_bulk(&Message::Keepalive).unwrap();
        if !matches!(event, Event::None) {
            let frame = read_single_raw_bgp_message(&mut member.socket).await;
            let mut buf = Bytes::copy_from_slice(&frame);
            let Message::Update(update) =
                rustbgpd_wire::decode_message(&mut buf, rustbgpd_wire::MAX_MESSAGE_LEN).unwrap()
            else {
                panic!("expected an UPDATE before the marker, receiver {i}")
            };
            assert!(buf.is_empty());
            let parsed = update.parse(true, false, &[]).unwrap();
            let source = 1 - i;
            let nlri = [Ipv4NlriEntry {
                prefix: v4_prefix(u8::try_from(source).unwrap()),
                path_id: 0,
            }];
            match event {
                Event::Announce(tag, long) => {
                    assert_eq!(parsed.announced, nlri);
                    assert_eq!(parsed.withdrawn, [] as [rustbgpd_wire::Ipv4NlriEntry; 0]);
                    let attrs = [
                        PathAttribute::Origin(Origin::Igp),
                        PathAttribute::AsPath(path(source, long)),
                        PathAttribute::NextHop(ADDRESSES[source]),
                        PathAttribute::Communities(vec![tag]),
                    ];
                    assert_eq!(parsed.attributes.len(), attrs.len());
                    assert!(attrs.iter().all(|attr| parsed.attributes.contains(attr)));
                }
                Event::Withdraw => {
                    assert_eq!(parsed.withdrawn, nlri);
                    assert!(parsed.announced.is_empty() && parsed.attributes.is_empty());
                }
                Event::Eor => {
                    assert!(
                        parsed.withdrawn.is_empty()
                            && parsed.announced.is_empty()
                            && parsed.attributes.is_empty()
                    );
                }
                Event::None => unreachable!(),
            }
            frames.push(frame);
        }
        assert!(
            matches!(
                read_single_bgp_message(&mut member.socket).await,
                Message::Keepalive
            ),
            "unexpected extra UPDATE on receiver {i}"
        );
    }
    frames
}

pub(super) async fn prepare(
    primary: &mpsc::Sender<RibUpdate>,
    exemplar: PeerId,
    target: u32,
    clean: bool,
) {
    if clean {
        let (reply, result) = oneshot::channel();
        primary
            .send(RibUpdate::PrepareExportPolicyDestination {
                preparation: None,
                peer: exemplar,
                export_policy: Some(tagged(target)),
                reply,
            })
            .await
            .unwrap();
        result.await.unwrap().unwrap();
    }
}

pub(super) async fn replace(
    primary: &mpsc::Sender<RibUpdate>,
    peers: [PeerId; 2],
    target: u32,
    clean: bool,
) {
    let replacements = peers
        .map(|peer| PeerExportPolicyReplacement {
            original_registration: None,
            peer,
            export_policy: Some(tagged(target)),
        })
        .into();
    if clean {
        let (reply, result) = oneshot::channel();
        primary
            .send(RibUpdate::ReplacePeerExportPolicies {
                preparation: None,
                replacements,
                reply,
            })
            .await
            .unwrap();
        assert_eq!(
            result.await.unwrap().unwrap(),
            rustbgpd_rib::ExportPolicyCohortOutcome::Committed
        );
    } else if target == NEW {
        let (reply, result) = oneshot::channel();
        primary
            .send(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                replacements,
                reply,
            })
            .await
            .unwrap();
        assert_eq!(result.await.unwrap().unwrap(), [] as [PeerId; 0]);
    } else {
        let (reply, result) = oneshot::channel();
        primary
            .send(RibUpdate::RestorePeerExportPoliciesAuthoritatively {
                replacements,
                reply,
            })
            .await
            .unwrap();
        assert_eq!(
            result.await.unwrap().unwrap(),
            [peers[1], peers[0]].map(|peer| PeerExportPolicyRestoreReceipt::Restored {
                original_matched: false,
                peer
            })
        );
    }
}

async fn capture_dirty_prestage(clean: bool) -> Vec<Vec<Vec<u8>>> {
    let (primary, rx) = mpsc::channel(16);
    let (query, queries) = mpsc::channel(8);
    let actor = tokio::spawn(
        rustbgpd_rib::RibManager::new(rx, queries, None, None, BgpMetrics::new()).run(),
    );
    let peers = ADDRESSES.map(PeerId::from_ipv4);
    let mut members = [
        register(&primary, ADDRESSES[0]).await,
        register(&primary, ADDRESSES[1]).await,
    ];
    settle(&primary, 0).await;
    let mut phases = vec![phase(&mut members, [Event::Eor; 2]).await];
    write_rows(&primary, 0, &[0], Some(false)).await;
    write_rows(&primary, 1, &[1], Some(false)).await;
    settle(&primary, 2).await;
    phases.push(phase(&mut members, [Event::Announce(OLD, false); 2]).await);
    let mut prev = OLD;
    for (target, change) in [(NEW, Some(true)), (OLD, None), (NEW, Some(false))] {
        prepare(&primary, peers[0], target, clean).await;
        write_rows(&primary, 0, &[0], change).await;
        settle(&primary, 1 + usize::from(change.is_some())).await;
        phases.push(
            phase(
                &mut members,
                [
                    Event::None,
                    change.map_or(Event::Withdraw, |long| Event::Announce(prev, long)),
                ],
            )
            .await,
        );
        replace(&primary, peers, target, clean).await;
        phases.push(
            phase(
                &mut members,
                [
                    Event::Announce(target, false),
                    change.map_or(Event::None, |long| Event::Announce(target, long)),
                ],
            )
            .await,
        );
        prev = target;
    }
    for source in 0..2 {
        write_rows(&primary, source, &[u8::try_from(source).unwrap()], None).await;
    }
    settle(&primary, 0).await;
    phases.push(phase(&mut members, [Event::Withdraw; 2]).await);
    drop((members, primary, query));
    actor.await.unwrap();
    phases
}

#[tokio::test]
async fn dirty_prestaged_payload_matches_authoritative_receiver_stream() {
    let expected = Box::pin(capture_dirty_prestage(false)).await;
    let actual = Box::pin(capture_dirty_prestage(true)).await;
    assert_eq!(expected.iter().map(Vec::len).sum::<usize>(), 14);
    assert_eq!(expected, actual, "raw BGP frames by receiver and operation");
}

type History = BTreeMap<Ipv4Prefix, Vec<Option<Bytes>>>;

async fn read_held(member: &mut Member, source: usize) -> History {
    while let Ok(update) = member.exports.try_recv() {
        member.session.test_drain_outbound(update).await;
    }
    member.session.enqueue_bulk(&Message::Keepalive).unwrap();

    let mut bytes = History::new();
    let mut events = BTreeMap::<Ipv4Prefix, Vec<Option<(u32, bool)>>>::new();
    let mut packed = false;
    loop {
        let message = read_single_bgp_message(&mut member.socket).await;
        let Message::Update(update) = message else {
            assert!(matches!(message, Message::Keepalive));
            break;
        };
        let parsed = update.parse(true, false, &[]).unwrap();
        assert!(
            !parsed.announced.is_empty() || !parsed.withdrawn.is_empty(),
            "second EoR"
        );
        for nlri in parsed.withdrawn {
            assert_eq!(nlri.path_id, 0);
            bytes.entry(nlri.prefix).or_default().push(None);
            events.entry(nlri.prefix).or_default().push(None);
        }
        packed |= parsed.announced.len() > 1;
        if !parsed.announced.is_empty() {
            let long = parsed
                .attributes
                .contains(&PathAttribute::AsPath(path(source, true)));
            let tag = if parsed
                .attributes
                .contains(&PathAttribute::Communities(vec![NEW]))
            {
                NEW
            } else {
                OLD
            };
            let attrs = [
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::AsPath(path(source, long)),
                PathAttribute::NextHop(ADDRESSES[source]),
                PathAttribute::Communities(vec![tag]),
            ];
            assert_eq!(parsed.attributes.len(), attrs.len());
            assert!(attrs.iter().all(|attr| parsed.attributes.contains(attr)));
            for nlri in parsed.announced {
                assert_eq!(nlri.path_id, 0);
                bytes
                    .entry(nlri.prefix)
                    .or_default()
                    .push(Some(update.path_attributes.clone()));
                events
                    .entry(nlri.prefix)
                    .or_default()
                    .push(Some((tag, long)));
            }
        }
    }
    assert!(
        packed,
        "this receiver must actually decode a multi-NLRI frame"
    );
    let old = Some((OLD, false));
    let new = Some((NEW, false));
    let old_long = Some((OLD, true));
    let new_long = Some((NEW, true));
    let held: &[u8] = if source == 0 {
        &[0, 1, 2, 3]
    } else {
        &[4, 5, 6, 7]
    };
    let expected = held
        .iter()
        .map(|&i| {
            let sequence = match i {
                1 => vec![old, None, new_long, old_long, None],
                2 => vec![old, old_long, new_long, new, old, None],
                7 => vec![new_long, old_long, None],
                _ => vec![old, new, old, None],
            };
            (v4_prefix(i), sequence)
        })
        .collect::<BTreeMap<_, _>>();
    assert_eq!(events, expected);
    bytes
}

async fn held_stream(clean: bool) -> [History; 2] {
    let (primary, rx) = mpsc::channel(16);
    let (query, queries) = mpsc::channel(8);
    let actor = tokio::spawn(
        rustbgpd_rib::RibManager::new(rx, queries, None, None, BgpMetrics::new()).run(),
    );
    let mut members = [
        register(&primary, ADDRESSES[0]).await,
        register(&primary, ADDRESSES[1]).await,
    ];
    let peers = ADDRESSES.map(PeerId::from_ipv4);
    settle(&primary, 0).await;
    assert_eq!(phase(&mut members, [Event::Eor; 2]).await.len(), 2);

    // Keep the envelopes queued across both policy changes and subsequent
    // source writes. Each receiver must retain precisely what it was owed.
    write_rows(&primary, 0, &[0, 1, 2, 3], Some(false)).await;
    write_rows(&primary, 1, &[4, 5, 6], Some(false)).await;
    settle(&primary, 7).await;
    prepare(&primary, peers[0], NEW, clean).await;
    write_rows(&primary, 0, &[1], None).await;
    write_rows(&primary, 0, &[2], Some(true)).await;
    settle(&primary, 6).await;
    replace(&primary, peers, NEW, clean).await;

    prepare(&primary, peers[0], OLD, clean).await;
    write_rows(&primary, 0, &[1], Some(true)).await;
    write_rows(&primary, 0, &[2], Some(false)).await;
    write_rows(&primary, 1, &[7], Some(true)).await;
    settle(&primary, 8).await;
    replace(&primary, peers, OLD, clean).await;
    write_rows(&primary, 0, &[0, 1, 2, 3], None).await;
    write_rows(&primary, 1, &[4, 5, 6, 7], None).await;
    settle(&primary, 0).await;
    let [a, b] = &mut members;
    let (a, b) = tokio::join!(read_held(a, 1), read_held(b, 0));
    drop((members, primary, query));
    actor.await.unwrap();
    [a, b]
}

#[tokio::test]
async fn dirty_prestaged_held_multi_key_histories_match_authoritative() {
    let authoritative = Box::pin(held_stream(false)).await;
    let clean = Box::pin(held_stream(true)).await;
    assert_eq!(
        clean, authoritative,
        "wire attribute bytes and withdrawals in order per prefix and receiver"
    );
}

mod limited_clean_wire;
mod paged_walk;
