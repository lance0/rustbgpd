//! Each client supplies an ordinary route and receives only the other client's route.
use super::*;
use rustbgpd_rib::{OutboundPrefixLimitConfig, OutboundPrefixLimitPair};
use std::num::NonZeroU32;

fn prefix(afi: Afi, key: u8) -> Prefix {
    if afi == Afi::Ipv4 {
        Prefix::V4(v4_prefix(key))
    } else {
        Prefix::V6(v6_prefix(u16::from(key)))
    }
}

fn hop(afi: Afi, source: usize) -> IpAddr {
    if afi == Afi::Ipv4 {
        ADDRESSES[source].into()
    } else {
        Ipv6Addr::new(
            0x2001,
            0xdb8,
            1,
            0,
            0,
            0,
            0,
            u16::from(ADDRESSES[source].octets()[3]),
        )
        .into()
    }
}

async fn member(tx: &mpsc::Sender<RibUpdate>, source: usize, afi: Afi) -> Member {
    if afi == Afi::Ipv4 {
        return register(tx, ADDRESSES[source]).await;
    }
    let (mut session, socket) = shared_group_member(65001).await;
    session.rib_tx = tx.clone();
    session.peer_ip = ADDRESSES[source].into();
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![(afi, Safi::Unicast)];
    install_test_negotiated_session(&mut session, negotiated);
    session.publish_export_profile();
    let peer = PeerId::from_ipv4(ADDRESSES[source]);
    tx.send(RibUpdate::SetPeerRsControl {
        peer,
        session_id: 1,
        rs_control_asn: Some(65001),
    })
    .await
    .unwrap();
    tx.send(RibUpdate::SetPeerExportEncoder {
        peer,
        session_id: 1,
        encoder: session.export_encoder.clone(),
    })
    .await
    .unwrap();
    let (outbound_tx, exports) = mpsc::channel(16);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        peer,
        session_id: 1,
        peer_asn: 65002,
        peer_router_id: Ipv4Addr::new(10, 0, 0, 2),
        outbound_tx,
        export_policy: Some(tagged(OLD)),
        sendable_families: vec![(afi, Safi::Unicast)],
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: vec![],
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    })
    .await
    .unwrap();
    Member {
        session,
        socket,
        exports,
    }
}

async fn limits(tx: &mpsc::Sender<RibUpdate>, afi: Afi, txn: u64, caps: [Option<u32>; 2]) {
    let neighbors = ADDRESSES
        .into_iter()
        .zip(caps)
        .map(|(ip, cap)| {
            let cap = cap.and_then(NonZeroU32::new);
            let limits = OutboundPrefixLimitPair {
                ipv4: if afi == Afi::Ipv4 { cap } else { None },
                ipv6: if afi == Afi::Ipv6 { cap } else { None },
            };
            (PeerId::from_ipv4(ip).endpoint().unwrap(), limits)
        })
        .collect();
    let config = OutboundPrefixLimitConfig {
        neighbors,
        ..Default::default()
    };
    let (reply, prepared) = oneshot::channel();
    tx.send(RibUpdate::PrepareOutboundPrefixLimits { txn, config, reply })
        .await
        .unwrap();
    prepared.await.unwrap().unwrap();
    let (reply, applied) = oneshot::channel();
    tx.send(RibUpdate::ApplyOutboundPrefixLimits {
        txn,
        activate: true,
        reply,
    })
    .await
    .unwrap();
    applied.await.unwrap().unwrap();
}

async fn write(tx: &mpsc::Sender<RibUpdate>, afi: Afi, source: usize, key: u8, add: bool) {
    let ip = ADDRESSES[source];
    let mut route = make_sourced_route(ip, v4_prefix(key), 65100 + u32::try_from(source).unwrap());
    route.prefix = prefix(afi, key);
    route.next_hop = hop(afi, source);
    if afi == Afi::Ipv6 {
        AttrSet::edit(&mut route.attributes, |a| {
            a.retain(|v| !matches!(v, PathAttribute::NextHop(_)));
        });
    }
    let (announced, withdrawn) = if add {
        (vec![route], vec![])
    } else {
        (vec![], vec![(route.prefix, 0)])
    };
    tx.send(RibUpdate::RoutesReceived {
        peer: PeerId::from_ipv4(ip),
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

type Inventory = BTreeMap<Prefix, u32>;

/// Each step changes at most one key per receiver. The ordered KEEPALIVE also
/// proves that a mutation with no permitted effect generated no UPDATE.
async fn wire(
    member: &mut Member,
    afi: Afi,
    source: usize,
    old: &Inventory,
    new: &Inventory,
    eor: bool,
) {
    while let Ok(update) = member.exports.try_recv() {
        member.session.test_drain_outbound(update).await;
    }
    member.session.enqueue_bulk(&Message::Keepalive).unwrap();
    let mut held = old.clone();
    let mut frames = 0;
    loop {
        let raw = match read_single_bgp_message(&mut member.socket).await {
            Message::Keepalive => break,
            Message::Update(update) => update,
            other => panic!("unexpected message {other:?}"),
        };
        frames += 1;
        let parsed = raw.parse(true, false, &[]).unwrap();
        let mut adds: Vec<_> = parsed
            .announced
            .iter()
            .map(|r| (Prefix::V4(r.prefix), r.path_id))
            .collect();
        let mut drops: Vec<_> = parsed
            .withdrawn
            .iter()
            .map(|r| (Prefix::V4(r.prefix), r.path_id))
            .collect();
        let mut attrs = Vec::new();
        let mut next_hop = None;
        for a in parsed.attributes {
            match a {
                PathAttribute::MpReachNlri(f) => {
                    assert_eq!((f.afi, f.safi), (Afi::Ipv6, Safi::Unicast));
                    assert_eq!(f.link_local_next_hop, None);
                    assert!(next_hop.replace(f.next_hop).is_none());
                    adds.extend(f.announced.iter().map(|r| (r.prefix, r.path_id)));
                }
                PathAttribute::MpUnreachNlri(f) => {
                    assert_eq!((f.afi, f.safi), (Afi::Ipv6, Safi::Unicast));
                    drops.extend(f.withdrawn.iter().map(|r| (r.prefix, r.path_id)));
                }
                PathAttribute::NextHop(ip) => {
                    assert!(next_hop.replace(IpAddr::V4(ip)).is_none());
                }
                a => attrs.push(a),
            }
        }
        if eor {
            assert!(adds.is_empty() && drops.is_empty() && attrs.is_empty() && next_hop.is_none());
            if afi == Afi::Ipv6 {
                assert!(
                    !raw.path_attributes.is_empty(),
                    "IPv6 EoR requires MP_UNREACH"
                );
            } else {
                assert!(raw.path_attributes.is_empty(), "IPv4 EoR has no attributes");
            }
        } else {
            assert_eq!(adds.len() + drops.len(), 1);
            for (key, id) in drops {
                assert_eq!(id, 0);
                assert!(!new.contains_key(&key));
                assert!(held.remove(&key).is_some());
                assert!(attrs.is_empty() && next_hop.is_none());
            }
            for (key, id) in adds {
                let tag = new[&key];
                assert_eq!(id, 0);
                assert_ne!(held.insert(key, tag), Some(tag), "redundant announcement");
                assert_eq!(next_hop, Some(hop(afi, source)));
                assert_eq!(attrs.len(), 3);
                for a in [
                    PathAttribute::Origin(Origin::Igp),
                    PathAttribute::AsPath(path(source, false)),
                    PathAttribute::Communities(vec![tag]),
                ] {
                    assert!(attrs.contains(&a), "missing {a:?}");
                }
            }
            assert_eq!(&held, new);
        }
    }
    assert_eq!(frames, usize::from(eor || old != new));
    assert_eq!(&held, new);
}

async fn observe(
    tx: &mpsc::Sender<RibUpdate>,
    members: &mut [Member; 2],
    afi: Afi,
    old: &mut [Inventory; 2],
    caps: [Option<u32>; 2],
    expected: [Option<(u8, u32)>; 2],
    eor: bool,
) {
    let (reply, response) = oneshot::channel();
    tx.send(RibUpdate::QueryNeighborRibSnapshots {
        peers: ADDRESSES.map(PeerId::from_ipv4).to_vec(),
        comparison: None,
        include_retained: rustbgpd_rib::RetainedRows::None,
        reply,
    })
    .await
    .unwrap();
    let rows = response.await.unwrap().snapshots;
    assert_eq!(rows.len(), 2);
    for (i, row) in rows.iter().enumerate() {
        let new: Inventory = expected[i]
            .map(|(k, t)| (prefix(afi, k), t))
            .into_iter()
            .collect();
        assert_eq!(row.peer, PeerId::from_ipv4(ADDRESSES[i]));
        assert_eq!(row.advertised_count, new.len());
        let (reply, page) = oneshot::channel();
        tx.send(RibUpdate::QueryRoutesPage {
            scope: rustbgpd_rib::RouteQueryScope::Advertised { peer: row.peer },
            accept_releasing: false,
            live: false,
            filter: None,
            after: None,
            expected_version: None,
            page_size: 8,
            reply,
        })
        .await
        .unwrap();
        let page = page.await.unwrap().unwrap();
        assert!(!page.has_more);
        assert_eq!(page.total, u64::try_from(new.len()).unwrap());
        assert_eq!(
            page.routes
                .iter()
                .map(|route| (route.prefix, route.path_id))
                .collect::<BTreeSet<_>>(),
            new.keys().copied().map(|key| (key, 0)).collect()
        );
        for route in page.routes {
            assert_eq!(route.communities(), &[new[&route.prefix]]);
        }
        let limits = &row.outbound.outbound_prefix_limits;
        let family = if afi == Afi::Ipv4 {
            "ipv4_unicast"
        } else {
            "ipv6_unicast"
        };
        let info = limits.iter().find(|r| r.family == family).unwrap();
        assert_eq!(
            (info.limit, info.usage, info.blocking),
            (caps[i], u64::try_from(new.len()).unwrap(), false)
        );
        wire(&mut members[i], afi, 1 - i, &old[i], &new, eor).await;
        old[i] = new;
    }
}

async fn start_restore(tx: &mpsc::Sender<RibUpdate>, peers: [PeerId; 2]) {
    let replacements = |p: &[PeerId]| {
        p.iter()
            .map(|&peer| PeerExportPolicyReplacement {
                original_registration: None,
                peer,
                export_policy: Some(tagged(OLD)),
            })
            .collect()
    };
    let (reply, response) = oneshot::channel();
    tx.send(RibUpdate::RestorePeerExportPoliciesAuthoritatively {
        replacements: replacements(&peers),
        reply,
    })
    .await
    .unwrap();
    assert_eq!(
        response.await.unwrap().unwrap(),
        [
            PeerExportPolicyRestoreReceipt::Restored {
                original_matched: false,
                peer: peers[1]
            },
            PeerExportPolicyRestoreReceipt::Deferred { peer: peers[0] }
        ]
    );
}

async fn finish_restore(tx: &mpsc::Sender<RibUpdate>, peer: PeerId) {
    let replacements = |p: &[PeerId]| {
        p.iter()
            .map(|&peer| PeerExportPolicyReplacement {
                original_registration: None,
                peer,
                export_policy: Some(tagged(OLD)),
            })
            .collect()
    };
    let mut pending = vec![peer];
    let mut cost = None;
    while !pending.is_empty() {
        let (reply, response) = oneshot::channel();
        tx.send(RibUpdate::RestorePacedExportPolicies {
            replacements: replacements(&pending),
            cost,
            reply,
        })
        .await
        .unwrap();
        let state = response.await.unwrap().unwrap();
        assert!(state.skipped.is_empty() && state.applied > 0);
        assert_eq!(state.pending, pending[state.applied..]);
        pending = state.pending;
        cost = state.cost;
    }
}

#[tokio::test]
async fn limited_clean_restores_both_receiver_sets_and_reuses_the_freed_slot() {
    for afi in [Afi::Ipv4, Afi::Ipv6] {
        let (tx, rx) = mpsc::channel(32);
        let (query, queries) = mpsc::channel(8);
        let actor = tokio::spawn(
            rustbgpd_rib::RibManager::new(rx, queries, None, None, BgpMetrics::new()).run(),
        );
        let mut members = [
            Box::pin(member(&tx, 0, afi)).await,
            Box::pin(member(&tx, 1, afi)).await,
        ];
        let mut held = [Inventory::new(), Inventory::new()];
        let mut caps = [Some(1), Some(2)];
        limits(&tx, afi, 1, caps).await;
        observe(&tx, &mut members, afi, &mut held, caps, [None, None], true).await;
        write(&tx, afi, 0, 0, true).await;
        observe(
            &tx,
            &mut members,
            afi,
            &mut held,
            caps,
            [None, Some((0, OLD))],
            false,
        )
        .await;
        write(&tx, afi, 1, 1, true).await;
        observe(
            &tx,
            &mut members,
            afi,
            &mut held,
            caps,
            [Some((1, OLD)), Some((0, OLD))],
            false,
        )
        .await;
        let peers = ADDRESSES.map(PeerId::from_ipv4);
        prepare(&tx, peers[0], NEW, true).await;
        replace(&tx, peers, NEW, true).await;
        observe(
            &tx,
            &mut members,
            afi,
            &mut held,
            caps,
            [Some((1, NEW)), Some((0, NEW))],
            false,
        )
        .await;
        caps[1] = None;
        limits(&tx, afi, 2, caps).await;
        start_restore(&tx, peers).await;
        observe(
            &tx,
            &mut members,
            afi,
            &mut held,
            caps,
            [Some((1, NEW)), Some((0, OLD))],
            false,
        )
        .await;
        finish_restore(&tx, peers[0]).await;
        observe(
            &tx,
            &mut members,
            afi,
            &mut held,
            caps,
            [Some((1, OLD)), Some((0, OLD))],
            false,
        )
        .await;
        write(&tx, afi, 1, 1, false).await;
        observe(
            &tx,
            &mut members,
            afi,
            &mut held,
            caps,
            [None, Some((0, OLD))],
            false,
        )
        .await;
        write(&tx, afi, 1, 2, true).await;
        observe(
            &tx,
            &mut members,
            afi,
            &mut held,
            caps,
            [Some((2, OLD)), Some((0, OLD))],
            false,
        )
        .await;
        drop((members, tx, query));
        actor.await.unwrap();
    }
}
