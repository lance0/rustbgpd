//! A clean reload and the authoritative batch carry RFC 7947 control-tagged
//! rows to route-server clients through rule classes. Every member's UPDATEs
//! must equal what the authoritative per-peer apply puts on its socket: the
//! same suppressions, the same scrub, the same prepends, split horizon, and a
//! stable denial.
use super::*;
use rustbgpd_wire::LargeCommunity;

const RS: u32 = 65_001;
const ADDRESSES: [Ipv4Addr; 4] = [
    Ipv4Addr::new(10, 0, 0, 2),
    Ipv4Addr::new(10, 0, 0, 3),
    Ipv4Addr::new(10, 0, 0, 4),
    Ipv4Addr::new(10, 0, 0, 5),
];
/// Members 0..3 are route-server clients with control on; member 3 has it off.
const ASNS: [u32; 4] = [65_101, 65_102, 65_103, 65_104];
const CONTROL_OFF: usize = 3;
/// Denied by both chains: a stable denial on a tagged key.
const DENIED: u8 = 7;
/// Announced by member 0 itself.
const FROM_MEMBER: u8 = 6;
/// Announced by member 0 and prepended three times toward it, so member 0's
/// private envelope carries its own route: split horizon must still hold.
const PRIVATE_FROM_MEMBER: u8 = 8;

fn large(local_data1: u32, local_data2: u32) -> LargeCommunity {
    LargeCommunity {
        global_admin: RS,
        local_data1,
        local_data2,
    }
}

/// Each prefix's control communities.
fn control(index: u8) -> (Vec<u32>, Vec<LargeCommunity>) {
    match index {
        // `0:X`: do not announce to member 0.
        1 => (vec![ASNS[0]], vec![]),
        // `RS:0:X`: do not announce to member 1.
        2 => (vec![], vec![large(0, ASNS[1])]),
        // `RS:0:0` + `RS:1:X`: announce to member 2 only.
        3 => (vec![], vec![large(0, 0), large(1, ASNS[2])]),
        // Prepend once to everyone, twice to member 1.
        4 => (vec![], vec![large(101, 0), large(102, ASNS[1])]),
        // The bare `RS:X` form: no verdict change, scrubbed.
        5 => (vec![(RS << 16) | ASNS[0]], vec![]),
        // Do not announce to member 1; member 0 is the source.
        FROM_MEMBER => (vec![ASNS[1]], vec![]),
        // Do not announce to member 2; every chain denies it anyway.
        DENIED => (vec![ASNS[2]], vec![]),
        // Prepend once to everyone, three times to member 0, its source.
        PRIVATE_FROM_MEMBER => (vec![], vec![large(101, 0), large(103, ASNS[0])]),
        _ => (vec![], vec![]),
    }
}

fn rules_policy(tag: u32) -> PolicyChain {
    let deny = retention_statement(Some(Prefix::V4(v4_prefix(DENIED))), PolicyAction::Deny);
    let mut permit = retention_statement(None, PolicyAction::Permit);
    permit.modifications.communities_add.push(tag);
    PolicyChain::new(vec![Policy {
        entries: vec![deny, permit],
        default_action: PolicyAction::Deny,
    }])
}

async fn register(
    primary: &mpsc::Sender<RibUpdate>,
    index: usize,
    per_client_best: bool,
) -> Member {
    let (mut session, socket) = shared_group_member(RS).await;
    session.rib_tx = primary.clone();
    session.peer_ip = ADDRESSES[index].into();
    session.publish_export_profile();
    let peer = PeerId::from_ipv4(ADDRESSES[index]);
    if index != CONTROL_OFF {
        primary
            .send(RibUpdate::SetPeerRsControl {
                peer,
                session_id: 1,
                rs_control_asn: Some(RS),
            })
            .await
            .unwrap();
    }
    let (outbound_tx, mut exports) = mpsc::channel(16);
    primary
        .send(RibUpdate::SetPeerExportEncoder {
            peer,
            session_id: 1,
            encoder: session.export_encoder.clone(),
        })
        .await
        .unwrap();
    primary
        .send(RibUpdate::PeerUp {
            supersedes: None,
            peer,
            session_id: 1,
            peer_asn: ASNS[index],
            peer_router_id: ADDRESSES[index],
            outbound_tx,
            export_policy: Some(rules_policy(OLD)),
            sendable_families: vec![(Afi::Ipv4, Safi::Unicast)],
            is_ebgp: true,
            route_reflector_client: false,
            sole_neighbor: false,
            orr_vantage: None,
            per_client_best,
            interpret_rfc1997: true,
            add_path_send_families: vec![],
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

async fn announce(primary: &mpsc::Sender<RibUpdate>) {
    register_test_source(primary, PeerId::from_ipv4(SOURCE), 0).await;
    let route = |source: Ipv4Addr, index: u8, asn: u32| {
        let mut route = make_sourced_route(source, v4_prefix(index), asn);
        let (communities, large_communities) = control(index);
        AttrSet::edit(&mut route.attributes, |attrs| {
            if !communities.is_empty() {
                attrs.push(PathAttribute::Communities(communities));
            }
            if !large_communities.is_empty() {
                attrs.push(PathAttribute::LargeCommunities(large_communities));
            }
        });
        route
    };
    let batches = [
        (
            SOURCE,
            0,
            (0..=DENIED)
                .filter(|&index| index != FROM_MEMBER)
                .map(|index| route(SOURCE, index, 65_009))
                .collect::<Vec<_>>(),
        ),
        (
            ADDRESSES[0],
            1,
            [FROM_MEMBER, PRIVATE_FROM_MEMBER]
                .map(|index| route(ADDRESSES[0], index, ASNS[0]))
                .into(),
        ),
    ];
    for (peer, session_id, announced) in batches {
        primary
            .send(RibUpdate::RoutesReceived {
                peer: PeerId::from_ipv4(peer),
                session_id,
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
    }
    let (reply, count) = oneshot::channel();
    primary
        .send(RibUpdate::QueryLocRibCount { reply })
        .await
        .unwrap();
    assert_eq!(count.await.unwrap(), usize::from(PRIVATE_FROM_MEMBER) + 1);
}

/// The prefixes member `index` must hold, and its `AS_PATH` prepend count for
/// each, from RFC 7947 alone.
fn owed(index: usize) -> BTreeMap<Ipv4Prefix, usize> {
    let mut owed = BTreeMap::new();
    for prefix in (0..=PRIVATE_FROM_MEMBER).filter(|&prefix| prefix != DENIED) {
        let suppressed = index != CONTROL_OFF
            && match prefix {
                1 => index == 0,
                2 | FROM_MEMBER => index == 1,
                3 => index != 2,
                _ => false,
            };
        let from_member = matches!(prefix, FROM_MEMBER | PRIVATE_FROM_MEMBER);
        if suppressed || (from_member && index == 0) {
            continue;
        }
        let prepend = match (prefix, index) {
            (_, CONTROL_OFF) => 0,
            (4, 1) => 2,
            (4 | PRIVATE_FROM_MEMBER, _) => 1,
            _ => 0,
        };
        owed.insert(v4_prefix(prefix), prepend);
    }
    owed
}

async fn capture(members: &mut [Member], tag: u32) -> Vec<Delta> {
    let mut deltas = Vec::new();
    for (index, member) in members.iter_mut().enumerate() {
        let delta = member.read_delta().await;
        assert!(delta.withdraw.is_empty(), "member {index}: no withdrawal");
        let owed = owed(index);
        assert_eq!(
            delta.announce.keys().copied().collect::<Vec<_>>(),
            owed.keys().copied().collect::<Vec<_>>(),
            "member {index}: owed prefixes"
        );
        for (prefix, attrs) in &delta.announce {
            let mut communities: Vec<u32> = Vec::new();
            let mut large_communities: Vec<LargeCommunity> = Vec::new();
            let mut path: Vec<u32> = Vec::new();
            for attr in attrs {
                match attr {
                    PathAttribute::Communities(values) => communities.extend(values),
                    PathAttribute::LargeCommunities(values) => large_communities.extend(values),
                    PathAttribute::AsPath(as_path) => {
                        for segment in &as_path.segments {
                            if let AsPathSegment::AsSequence(asns) = segment {
                                path.extend(asns);
                            }
                        }
                    }
                    _ => {}
                }
            }
            let index_of = (0..=PRIVATE_FROM_MEMBER)
                .find(|&i| v4_prefix(i) == *prefix)
                .unwrap();
            let (raw_communities, raw_large) = control(index_of);
            if index == CONTROL_OFF {
                let mut want = raw_communities;
                want.push(tag);
                assert_eq!(communities, want, "member {index} {prefix:?}");
                assert_eq!(large_communities, raw_large, "member {index} {prefix:?}");
            } else {
                assert_eq!(communities, [tag], "member {index} {prefix:?}: scrubbed");
                assert!(large_communities.is_empty(), "member {index} {prefix:?}");
            }
            let origin = if matches!(index_of, FROM_MEMBER | PRIVATE_FROM_MEMBER) {
                ASNS[0]
            } else {
                65_009
            };
            let prepends = path.iter().filter(|&&asn| asn == origin).count() - 1;
            assert_eq!(
                prepends, owed[prefix],
                "member {index} {prefix:?}: prepends"
            );
        }
        deltas.push(delta);
    }
    deltas
}

/// How the cohort's reload reaches the RIB.
#[derive(Clone, Copy)]
enum Reload {
    /// One `ReplacePeerExportPolicy` per member: the reference.
    PerMember,
    Clean,
    /// The authoritative batch, which must move every member together.
    Batch,
}

async fn rules_wire(reload: Reload, per_client_best: bool) -> Vec<Vec<Delta>> {
    let (primary, rx) = mpsc::channel(64);
    let (query, queries) = mpsc::channel(8);
    let actor = tokio::spawn(
        rustbgpd_rib::RibManager::new(rx, queries, None, None, BgpMetrics::new()).run(),
    );
    let peers = ADDRESSES.map(PeerId::from_ipv4);
    let mut members = Vec::new();
    for index in 0..ADDRESSES.len() {
        members.push(register(&primary, index, per_client_best).await);
    }
    let source = group(&primary, peers[0]).await.unwrap();
    for peer in peers {
        assert_eq!(group(&primary, peer).await.unwrap(), source, "one group");
    }
    announce(&primary).await;
    let mut phases = vec![capture(&mut members, OLD).await];
    let replacements: Vec<_> = peers
        .map(|peer| PeerExportPolicyReplacement {
            original_registration: None,
            peer,
            export_policy: Some(rules_policy(NEW)),
        })
        .into();
    if let Reload::Clean = reload {
        let (reply, result) = oneshot::channel();
        primary
            .send(RibUpdate::PrepareExportPolicyDestination {
                preparation: None,
                peer: peers[0],
                export_policy: Some(rules_policy(NEW)),
                reply,
            })
            .await
            .unwrap();
        result.await.unwrap().unwrap();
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
    } else if let Reload::Batch = reload {
        let (reply, result) = oneshot::channel();
        primary
            .send(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                replacements,
                reply,
            })
            .await
            .unwrap();
        assert_eq!(
            result.await.unwrap().unwrap(),
            Vec::<PeerId>::new(),
            "no member handed back"
        );
    } else {
        replace_individually(&primary, replacements).await;
    }
    phases.push(capture(&mut members, NEW).await);
    drop((members, primary, query));
    actor.await.unwrap();
    phases
}

async fn replace_individually(
    primary: &mpsc::Sender<RibUpdate>,
    replacements: Vec<PeerExportPolicyReplacement>,
) {
    for replacement in replacements {
        let (reply, result) = oneshot::channel();
        primary
            .send(RibUpdate::ReplacePeerExportPolicy {
                expected_registration: None,
                peer: replacement.peer,
                export_policy: replacement.export_policy,
                reply,
            })
            .await
            .unwrap();
        assert_eq!(result.await.unwrap(), Ok(()));
    }
}

// Member 0 supplies the winner but must receive the non-self lane.
// Each suppressed member needs the same alternate, because the winner's
// control tags name it. Any other member receives the winner with the control
// tags stripped. The batch corrects suppressed members inside its shared move
// for up to one visit per row of the two tables, which one of them uses up
// here; it hands a second one back, for the paced command to move.
async fn ranked_wire(batch: bool, suppressed: &[usize]) -> Vec<Delta> {
    let (primary, rx) = mpsc::channel(64);
    let (query, queries) = mpsc::channel(8);
    let actor = tokio::spawn(
        rustbgpd_rib::RibManager::new(rx, queries, None, None, BgpMetrics::new()).run(),
    );
    let peers = [0, 1, 2].map(|i| PeerId::from_ipv4(ADDRESSES[i]));
    let mut members = Vec::new();
    for i in 0..peers.len() {
        members.push(register(&primary, i, true).await);
    }
    register_test_source(&primary, PeerId::from_ipv4(SOURCE), 0).await;
    let prefix = v4_prefix(FROM_MEMBER);
    let mut winner = make_sourced_route(ADDRESSES[0], prefix, ASNS[0]);
    AttrSet::edit(&mut winner.attributes, |attrs| {
        attrs.push(PathAttribute::LocalPref(200));
        attrs.push(PathAttribute::Communities(
            suppressed.iter().map(|&i| ASNS[i]).collect(),
        ));
    });
    let alternate = make_sourced_route(SOURCE, prefix, 65_009);
    for (route, session_id) in [(winner, 1), (alternate, 0)] {
        primary
            .send(RibUpdate::RoutesReceived {
                peer: route.peer,
                session_id,
                announced: vec![route],
                withdrawn: vec![],
                flowspec_announced: vec![],
                flowspec_withdrawn: vec![],
                evpn_announced: vec![],
                evpn_withdrawn: vec![],
                validated_with: None,
            })
            .await
            .unwrap();
    }
    let source = group(&primary, peers[0]).await.unwrap();
    for (member, peer) in members.iter_mut().zip(peers) {
        assert_eq!(group(&primary, peer).await.unwrap(), source);
        let before = member.read_delta().await;
        assert!(before.announce[&prefix].contains(&PathAttribute::Communities(vec![OLD])));
    }
    let replacement = |peer| PeerExportPolicyReplacement {
        original_registration: None,
        peer,
        export_policy: Some(rules_policy(NEW)),
    };
    let replacements = peers.map(replacement).into();
    if batch {
        let (reply, result) = oneshot::channel();
        primary
            .send(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                replacements,
                reply,
            })
            .await
            .unwrap();
        let handed_back: Vec<_> = suppressed.iter().skip(1).map(|&i| peers[i]).collect();
        assert_eq!(result.await.unwrap().unwrap(), handed_back);
        for &i in suppressed.iter().skip(1) {
            assert_eq!(group(&primary, peers[i]).await.unwrap(), source);
            assert_eq!(members[i].read_delta().await, Delta::default());
            let (reply, result) = oneshot::channel();
            primary
                .send(RibUpdate::ApplyPacedExportPolicies {
                    replacements: vec![replacement(peers[i])],
                    cost: None,
                    reply,
                })
                .await
                .unwrap();
            assert_eq!(result.await.unwrap().unwrap().applied, 1);
        }
        let moved = group(&primary, peers[0]).await.unwrap();
        assert_ne!(moved, source);
        for peer in peers {
            assert_eq!(group(&primary, peer).await.unwrap(), moved);
        }
    } else {
        replace_individually(&primary, replacements).await;
    }
    let mut deltas = Vec::new();
    for (i, member) in members.iter_mut().enumerate() {
        let alternate = i == 0 || suppressed.contains(&i);
        let origin = if alternate { 65_009 } else { ASNS[0] };
        let delta = member.read_delta().await;
        assert!(delta.withdraw.is_empty());
        assert_eq!(delta.announce.len(), 1);
        let attrs = &delta.announce[&prefix];
        assert!(attrs.contains(&PathAttribute::Communities(vec![NEW])));
        assert!(attrs.contains(&PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![origin])],
        })));
        deltas.push(delta);
    }
    drop((members, primary, query));
    actor.await.unwrap();
    deltas
}

#[tokio::test]
async fn ranked_batch_and_paced_target_match_individual_tcp_updates() {
    for suppressed in [&[1][..], &[1, 2]] {
        let individual = Box::pin(ranked_wire(false, suppressed)).await;
        let batch = Box::pin(ranked_wire(true, suppressed)).await;
        assert_eq!(batch, individual, "suppressed members {suppressed:?}");
    }
}

#[tokio::test]
async fn rs_control_rules_reload_matches_authoritative_receiver_wire() {
    let authoritative = Box::pin(rules_wire(Reload::PerMember, false)).await;
    let clean = Box::pin(rules_wire(Reload::Clean, false)).await;
    assert_eq!(clean, authoritative, "every member's UPDATEs");
}

#[tokio::test]
async fn rs_control_rules_batch_matches_authoritative_receiver_wire() {
    for pcb in [false, true] {
        let authoritative = Box::pin(rules_wire(Reload::PerMember, pcb)).await;
        let batch = Box::pin(rules_wire(Reload::Batch, pcb)).await;
        assert_eq!(batch, authoritative, "every member's UPDATEs, pcb={pcb}");
    }
}

/// Two route-server clients: client A announces `RS:0:0` and `RS:0:PEER_B`
/// tagged with `[global].asn`, while client B peers with a `local_asn`
/// override. Client B's `SessionEstablished` path must register `RS`
/// (`global_asn`) in `SetPeerRsControl` so both tags suppress toward B and
/// untagged routes still pass.
#[tokio::test]
async fn rs_control_rs_0_0_and_rs_0_peer_suppress_toward_local_asn_client() {
    let (primary, rx) = mpsc::channel(64);
    let (query, queries) = mpsc::channel(8);
    let actor = tokio::spawn(
        rustbgpd_rib::RibManager::new(rx, queries, None, None, BgpMetrics::new()).run(),
    );

    let announcer_ip = ADDRESSES[0];
    let announcer_peer = PeerId::from_ipv4(announcer_ip);
    let target_ip = ADDRESSES[1];
    let target_asn = ASNS[1];

    // Target RS client uses `local_asn = 64499` while the route server's global ASN is `RS` (65001).
    let (mut target_session, _target_socket) = shared_group_member(RS).await;
    target_session.rib_tx = primary.clone();
    target_session.peer_ip = target_ip.into();
    target_session.config.peer =
        PeerConfig::new(RS, target_asn, Ipv4Addr::new(10, 0, 0, 1)).with_local_asn(64_499);
    target_session.config.route_server_client = true;
    target_session.config.rs_control_communities = true;
    target_session
        .execute_actions(vec![Action::SessionEstablished(Box::new(
            negotiated_session(target_asn, false),
        ))])
        .await;
    assert_eq!(
        next_export(&mut target_session.outbound_rx)
            .await
            .end_of_rib,
        [(Afi::Ipv4, Safi::Unicast)]
    );

    // Announcing client sends three routes: RS:0:0, RS:0:PEER, and one plain route.
    register_test_source(&primary, announcer_peer, 1).await;
    let tagged = |index: u8, lc: Option<LargeCommunity>| {
        let mut r = make_sourced_route(announcer_ip, v4_prefix(index), ASNS[0]);
        if let Some(lc) = lc {
            AttrSet::edit(&mut r.attributes, |attrs| {
                attrs.push(PathAttribute::LargeCommunities(vec![lc]));
            });
        }
        r
    };
    primary
        .send(RibUpdate::RoutesReceived {
            peer: announcer_peer,
            session_id: 1,
            announced: vec![
                tagged(1, Some(large(0, 0))),
                tagged(2, Some(large(0, target_asn))),
                tagged(3, None),
            ],
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        })
        .await
        .unwrap();

    let batch = next_export(&mut target_session.outbound_rx).await;
    let prefixes: Vec<Ipv4Prefix> = batch
        .announce
        .iter()
        .filter_map(|r| match r.prefix {
            Prefix::V4(p) => Some(p),
            Prefix::V6(_) => None,
        })
        .collect();
    assert_eq!(
        prefixes,
        vec![v4_prefix(3)],
        "RS:0:0 and RS:0:PEER must both suppress toward a local_asn RS client"
    );

    drop((target_session, primary, query));
    actor.await.unwrap();
}
