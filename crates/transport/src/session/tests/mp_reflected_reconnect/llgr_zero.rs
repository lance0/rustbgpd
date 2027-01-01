//! A zero LLST sets the next retention period, not the fate of an old
//! timer or the receiver's ability to understand `LLGR_STALE`.
use super::*;
use rustbgpd_wire::{COMMUNITY_LLGR_STALE, COMMUNITY_NO_EXPORT};

const RR: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
const VPN: Family = (Afi::Ipv4, Safi::MplsVpn);
const IP: Family = (Afi::Ipv4, Safi::Unicast);

#[derive(Clone, Copy, Debug)]
enum Offer {
    NoLlgr,
    NoGr,
    Empty,
    Omitted,
    Positive,
    GrThenLlgr,
    ZeroWithPositiveSibling,
    AllZero,
}

async fn connect(
    tx: &mpsc::Sender<RibUpdate>,
    last: u8,
    generation: u64,
    asn: u16,
    family: Family,
    offer: Offer,
) -> (PeerSession, TcpStream) {
    let addr = Ipv4Addr::new(10, 0, 0, last);
    let mut config = PeerConfig::new(65001, u32::from(asn), RR);
    config.families = vec![IP, VPN];
    config.graceful_restart = true;
    config.llgr_stale_time = 600;
    let mut session = make_test_session_with_peer_config(config);
    session.peer_ip = addr.into();
    session.rib_tx = tx.clone();
    session.session_identity = SessionIdentity::primary(generation);
    session.config.cluster_id = Some(RR);
    session.config.route_reflector_client = asn == 65001;
    session.config.llgr_stale_time = 600;
    let (socket, remote) = connected_stream_pair().await;
    session.test_install_stream(socket);
    session.test_set_export_local_addr(Some(RR.into()));
    let restarting = generation == 2;
    let mut capabilities = vec![Capability::FourOctetAs {
        asn: u32::from(asn),
    }];
    for (afi, safi) in [IP, VPN] {
        capabilities.push(Capability::MultiProtocol { afi, safi });
    }
    if !matches!(offer, Offer::NoGr) {
        capabilities.push(Capability::GracefulRestart {
            restart_state: restarting,
            notification: false,
            restart_time: 120,
            families: if matches!(offer, Offer::GrThenLlgr) {
                vec![rustbgpd_wire::GracefulRestartFamily {
                    afi: family.0,
                    safi: family.1,
                    forwarding_preserved: restarting,
                }]
            } else {
                vec![]
            },
        });
    }
    let tuple = |(afi, safi), stale_time| LlgrFamily {
        afi,
        safi,
        forwarding_preserved: restarting,
        stale_time,
    };
    let other = if family == VPN { IP } else { VPN };
    let tuples = match offer {
        Offer::NoLlgr | Offer::Empty => vec![],
        Offer::NoGr | Offer::Positive | Offer::GrThenLlgr => vec![tuple(family, 600)],
        Offer::Omitted => vec![tuple(other, 600)],
        Offer::ZeroWithPositiveSibling => vec![tuple(family, 0), tuple(other, 600)],
        Offer::AllZero => vec![tuple(family, 0), tuple(other, 0)],
    };
    if !matches!(offer, Offer::NoLlgr) {
        capabilities.push(Capability::LongLivedGracefulRestart(tuples));
    }
    let open = rustbgpd_wire::OpenMessage {
        version: 4,
        my_as: asn,
        bgp_identifier: addr,
        hold_time: 90,
        capabilities,
    };
    session.drive_fsm(Event::ManualStart).await;
    session.drive_fsm(Event::OpenReceived(open)).await;
    session.drive_fsm(Event::KeepaliveReceived).await;
    assert_eq!(session.fsm.state(), SessionState::Established);
    let negotiated = session.negotiated.as_ref().unwrap();
    assert!(negotiated.negotiated_families.contains(&IP));
    assert!(negotiated.negotiated_families.contains(&VPN));
    (session, remote)
}

fn route(family: Family) -> UpdateMessage {
    if family == IP {
        return UpdateMessage::build(
            &[Ipv4NlriEntry {
                prefix: v4_prefix(101),
                path_id: 0,
            }],
            &[],
            &[
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::AsPath(AsPath { segments: vec![] }),
                PathAttribute::LocalPref(100),
                PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
            ],
            true,
            false,
            Ipv4UnicastMode::Body,
        );
    }
    let row = make_vpn_rib_route(101);
    let mut reach = empty_nonunicast_reach(VPN.0, VPN.1, row.next_hop);
    reach.vpn_announced.push(VpnNlriEntry {
        path_id: 0,
        nlri: row.nlri,
    });
    announcement(&reach, None)
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Change {
    Fresh,
    Backup,
    Stale,
    Rewritten,
    Withdrawn,
}

#[tokio::test]
async fn rfc_rule_zero_retention_still_sends_classic_and_mp_eor() {
    let (tx, rx) = mpsc::channel(32);
    let (_queries, qrx) = mpsc::channel(8);
    let manager = rustbgpd_rib::RibManager::new(rx, qrx, None, Some(RR), BgpMetrics::new());
    let actor = tokio::spawn(manager.run());
    let (mut sink, mut wire) = connect(&tx, 3, 7, 65001, IP, Offer::AllZero).await;
    let (reply, barrier) = oneshot::channel();
    tx.send(RibUpdate::QueryLocRibCount { reply })
        .await
        .unwrap();
    barrier.await.unwrap();
    while let Ok(update) = sink.outbound_rx.try_recv() {
        sink.send_route_update(update);
    }
    let mut markers = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), async {
        while markers.len() < 2 {
            if let Message::Update(msg) = read_single_bgp_message(&mut wire).await {
                assert!(msg.nlri.is_empty() && msg.withdrawn_routes.is_empty());
                markers.push(msg.path_attributes);
            }
        }
    })
    .await
    .expect("both EoRs on an empty table");
    assert!(markers.contains(&Bytes::new()));
    let mp = markers.into_iter().find(|attrs| !attrs.is_empty()).unwrap();
    let parsed = UpdateMessage {
        withdrawn_routes: Bytes::new(),
        path_attributes: mp,
        nlri: Bytes::new(),
    }
    .parse(true, false, &[])
    .unwrap();
    assert!(
        matches!(parsed.attributes.as_slice(), [PathAttribute::MpUnreachNlri(unreach)]
        if (unreach.afi, unreach.safi) == VPN && unreach.vpn_withdrawn.is_empty())
    );
    actor.abort();
}

#[tokio::test(start_paused = true)]
async fn rfc_rule_import_no_llgr_survives_gr_then_withdraws_or_reselects() {
    frozen_wire(Box::pin(no_llgr_promotion())).await;
}

async fn no_llgr_promotion() {
    for backup in [false, true] {
        let (tx, rx) = mpsc::channel(128);
        let (_queries, qrx) = mpsc::channel(8);
        let manager = rustbgpd_rib::RibManager::new(rx, qrx, None, Some(RR), BgpMetrics::new());
        let actor = tokio::spawn(manager.run());
        let mut sink = connect(&tx, 3, 7, 65001, IP, Offer::Positive).await;
        let (mut source, _socket) = connect(&tx, 2, 1, 65001, IP, Offer::GrThenLlgr).await;
        let mut permit = retention_statement(None, PolicyAction::Permit);
        permit.modifications.communities_add = vec![rustbgpd_wire::COMMUNITY_NO_LLGR];
        source.install_import_policy(Some(PolicyChain::new(vec![Policy {
            entries: vec![permit],
            default_action: PolicyAction::Deny,
        }])));
        source.process_update(route(IP)).await;
        assert_eq!(changes(&tx, &mut sink, IP).await, [Change::Fresh]);

        let (mut alternate, _remote) = connect(&tx, 4, 3, 65001, IP, Offer::Positive).await;
        if backup {
            let mut permit = retention_statement(None, PolicyAction::Permit);
            permit.modifications.set_local_pref = Some(50);
            alternate.install_import_policy(Some(PolicyChain::new(vec![Policy {
                entries: vec![permit],
                default_action: PolicyAction::Deny,
            }])));
            alternate.process_update(route(IP)).await;
        }
        source.drive_fsm(Event::TcpConnectionFails).await;
        assert_eq!(changes(&tx, &mut sink, IP).await, []);
        tokio::time::advance(Duration::from_secs(119)).await;
        let (reply, result) = oneshot::channel();
        tx.send(RibUpdate::QueryBestRoutes {
            deadline: tokio::time::Instant::now() + Duration::from_secs(5),
            reply,
        })
        .await
        .unwrap();
        let best = result.await.unwrap();
        assert_eq!(best.len(), 1);
        assert!(best[0].is_stale && !best[0].status.is_llgr_stale());
        assert!(
            best[0]
                .communities()
                .contains(&rustbgpd_wire::COMMUNITY_NO_LLGR)
        );
        assert_eq!(changes(&tx, &mut sink, IP).await, []);
        tokio::time::advance(Duration::from_secs(1)).await;
        let expected = if backup {
            Change::Backup
        } else {
            Change::Withdrawn
        };
        assert_eq!(timer_changes(&tx, &mut sink).await, [expected]);
        actor.abort();
    }
}

#[tokio::test(start_paused = true)]
async fn rfc_rule_local_llst_caps_longer_peer_offer() {
    frozen_wire(Box::pin(local_cap())).await;
}

async fn local_cap() {
    let (tx, rx) = mpsc::channel(128);
    let (_queries, qrx) = mpsc::channel(8);
    let manager = rustbgpd_rib::RibManager::new(rx, qrx, None, Some(RR), BgpMetrics::new());
    let actor = tokio::spawn(manager.run());
    let mut sink = connect(&tx, 3, 7, 65001, IP, Offer::Positive).await;
    let (mut source, _socket) = connect(&tx, 2, 1, 65001, IP, Offer::Positive).await;
    source.config.llgr_stale_time = 30;
    source.process_update(route(IP)).await;
    assert_eq!(changes(&tx, &mut sink, IP).await, [Change::Fresh]);
    source.drive_fsm(Event::TcpConnectionFails).await;
    assert_eq!(changes(&tx, &mut sink, IP).await, [Change::Stale]);
    tokio::time::advance(Duration::from_secs(29)).await;
    assert_eq!(changes(&tx, &mut sink, IP).await, []);
    tokio::time::advance(Duration::from_secs(1)).await;
    assert_eq!(timer_changes(&tx, &mut sink).await, [Change::Withdrawn]);
    actor.abort();
}

// An actor query can be selected before a simultaneously due timer.
// Keep the clock at the deadline while waiting for the outbound change.
async fn timer_changes(
    tx: &mpsc::Sender<RibUpdate>,
    sink: &mut (PeerSession, TcpStream),
) -> Vec<Change> {
    while sink.0.outbound_rx.is_empty() {
        tokio::task::yield_now().await;
    }
    changes(tx, sink, IP).await
}

// OPEN, accepts other sources' stale routes, lists this family on rejoin.
const OFFERS: [(Offer, bool, bool); 7] = [
    (Offer::NoLlgr, false, false),
    (Offer::NoGr, false, false),
    (Offer::Empty, true, false),
    (Offer::Omitted, true, false),
    (Offer::Positive, true, true),
    (Offer::ZeroWithPositiveSibling, true, true),
    (Offer::AllZero, true, true),
];

// One route in one family. The FIFO barrier separates the drop, PeerUp and
// EoR without a quiet-time assumption. Skip initial marker-only envelopes.
async fn changes(
    tx: &mpsc::Sender<RibUpdate>,
    receiver: &mut (PeerSession, TcpStream),
    family: Family,
) -> Vec<Change> {
    let (reply, barrier) = oneshot::channel();
    tx.send(RibUpdate::QueryLocRibCount { reply })
        .await
        .unwrap();
    barrier.await.unwrap();
    let (sink, wire) = receiver;
    let mut result = Vec::new();
    while let Ok(update) = sink.outbound_rx.try_recv() {
        let rows = update.announce.len()
            + update.unicast_withdrawals().count()
            + update.vpn_announce.len()
            + update.vpn_withdraw.len();
        if rows == 0 {
            continue;
        }
        assert_eq!(rows, 1);
        sink.send_route_update(update);
        let frame = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if let Message::Update(msg) = read_single_bgp_message(wire).await {
                    break msg.parse(true, false, &[]).unwrap();
                }
            }
        })
        .await
        .expect("receiver UPDATE");
        let attrs = &frame.attributes;
        let withdrawn = if family == IP {
            let entries = if frame.withdrawn.is_empty() {
                &frame.announced
            } else {
                &frame.withdrawn
            };
            assert_eq!(
                entries.as_slice(),
                &[Ipv4NlriEntry {
                    prefix: v4_prefix(101),
                    path_id: 0
                }]
            );
            !frame.withdrawn.is_empty()
        } else {
            let expected = make_vpn_rib_route(101).nlri;
            attrs
                .iter()
                .find_map(|attr| match attr {
                    PathAttribute::MpReachNlri(mp) => {
                        assert_eq!(mp.vpn_announced[0].nlri, expected);
                        Some(false)
                    }
                    PathAttribute::MpUnreachNlri(mp) => {
                        assert_eq!(mp.vpn_withdrawn[0].nlri.key(), expected.key());
                        Some(true)
                    }
                    _ => None,
                })
                .expect("VPNv4 UPDATE")
        };
        let communities = attrs
            .iter()
            .find_map(PathAttribute::communities)
            .unwrap_or_default();
        let change = if withdrawn {
            Change::Withdrawn
        } else if attrs.contains(&PathAttribute::LocalPref(50)) {
            Change::Backup
        } else if !communities.contains(&COMMUNITY_LLGR_STALE) {
            Change::Fresh
        } else {
            let pref = attrs.iter().find_map(|a| match a {
                PathAttribute::LocalPref(v) => Some(*v),
                _ => None,
            });
            if communities.contains(&COMMUNITY_NO_EXPORT) {
                assert_eq!(pref, Some(0));
                Change::Rewritten
            } else {
                assert_eq!(pref, (sink.config.peer.remote_asn == 65001).then_some(100));
                Change::Stale
            }
        };
        result.push(change);
    }
    result
}

async fn drop_source(
    family: Family,
    asn: u16,
    receiver: Offer,
    source: Offer,
) -> (
    mpsc::Sender<RibUpdate>,
    (PeerSession, TcpStream),
    tokio::task::JoinHandle<()>,
) {
    let (tx, rx) = mpsc::channel(128);
    let (_queries, qrx) = mpsc::channel(8);
    let manager = rustbgpd_rib::RibManager::new(rx, qrx, None, Some(RR), BgpMetrics::new());
    let actor = tokio::spawn(manager.run());
    let mut sink = connect(&tx, 3, 7, asn, family, receiver).await;
    let (mut source, _socket) = connect(&tx, 2, 1, 65001, family, source).await;
    source.process_update(route(family)).await;
    assert_eq!(changes(&tx, &mut sink, family).await, [Change::Fresh]);
    source.drive_fsm(Event::TcpConnectionFails).await;
    (tx, sink, actor)
}

#[tokio::test]
async fn zero_time_helper_receives_another_sources_stale_path() {
    for family in [VPN, IP] {
        for asn in [65001, 65002] {
            let fallback = if asn == 65001 {
                Change::Rewritten
            } else {
                Change::Withdrawn
            };
            for (offer, accepts, _) in OFFERS {
                let (tx, mut sink, actor) =
                    Box::pin(drop_source(family, asn, offer, Offer::Positive)).await;
                let expected = if accepts { Change::Stale } else { fallback };
                assert_eq!(
                    changes(&tx, &mut sink, family).await,
                    [expected],
                    "{family:?} AS{asn} {offer:?}"
                );
                actor.abort();
            }
        }
    }
}

#[tokio::test]
async fn zero_time_does_not_start_retention_on_drop() {
    for family in [VPN, IP] {
        for offer in [
            Offer::Empty,
            Offer::AllZero,
            Offer::ZeroWithPositiveSibling,
            Offer::NoGr,
        ] {
            let (tx, mut sink, actor) =
                Box::pin(drop_source(family, 65001, Offer::Positive, offer)).await;
            assert_eq!(
                changes(&tx, &mut sink, family).await,
                [Change::Withdrawn],
                "{family:?} {offer:?}"
            );
            actor.abort();
        }
    }
}

#[tokio::test]
async fn second_drop_before_eor_with_both_times_zero_ends_retention() {
    for family in [VPN, IP] {
        let (tx, mut sink, actor) =
            Box::pin(drop_source(family, 65001, Offer::Positive, Offer::Positive)).await;
        assert_eq!(changes(&tx, &mut sink, family).await, [Change::Stale]);
        let (mut source, _socket) = connect(&tx, 2, 2, 65001, family, Offer::AllZero).await;
        assert_eq!(changes(&tx, &mut sink, family).await, []);
        source.drive_fsm(Event::TcpConnectionFails).await;
        assert_eq!(changes(&tx, &mut sink, family).await, [Change::Withdrawn]);
        actor.abort();
    }
}

#[tokio::test]
async fn denied_replay_with_zero_llst_withdraws_the_retained_path_before_eor() {
    for family in [VPN, IP] {
        let (tx, mut sink, actor) =
            Box::pin(drop_source(family, 65001, Offer::Positive, Offer::Positive)).await;
        assert_eq!(changes(&tx, &mut sink, family).await, [Change::Stale]);
        let (mut source, _socket) = connect(&tx, 2, 2, 65001, family, Offer::AllZero).await;
        assert_eq!(changes(&tx, &mut sink, family).await, []);
        source.install_import_policy(Some(PolicyChain::new(vec![Policy {
            entries: vec![],
            default_action: PolicyAction::Deny,
        }])));
        source.process_update(route(family)).await;
        assert_eq!(
            changes(&tx, &mut sink, family).await,
            [Change::Withdrawn],
            "{family:?}"
        );
        actor.abort();
    }
}

#[tokio::test]
async fn listed_zero_on_rejoin_keeps_the_running_timer_until_eor() {
    for family in [VPN, IP] {
        for asn in [65001, 65002] {
            for (offer, _, listed) in OFFERS {
                let (tx, mut sink, actor) =
                    Box::pin(drop_source(family, asn, Offer::Positive, Offer::Positive)).await;
                assert_eq!(changes(&tx, &mut sink, family).await, [Change::Stale]);
                let (mut source, _socket) = connect(&tx, 2, 2, 65001, family, offer).await;
                let on_open = changes(&tx, &mut sink, family).await;
                let end = if family == VPN {
                    vec![PathAttribute::MpUnreachNlri(Box::new(
                        empty_nonunicast_unreach(VPN.0, VPN.1),
                    ))]
                } else {
                    vec![]
                };
                source
                    .process_update(UpdateMessage::build(
                        &[],
                        &[],
                        &end,
                        true,
                        false,
                        Ipv4UnicastMode::Body,
                    ))
                    .await;
                assert!(source.received_eor_families.contains(&family));
                let on_eor = changes(&tx, &mut sink, family).await;
                let expected = if listed {
                    (vec![], vec![Change::Withdrawn])
                } else {
                    (vec![Change::Withdrawn], vec![])
                };
                assert_eq!((on_open, on_eor), expected, "{family:?} AS{asn} {offer:?}");
                actor.abort();
            }
        }
    }
}
