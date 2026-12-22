//! One prefix slot, two received paths and two outbound ranks. A label
//! change replaces a path, and only the last withdrawal frees the slot.
use super::*;
use crate::session::tests::initial_eor_limits::barrier;
use rustbgpd_wire::AddPathFamily;

async fn connect(
    tx: &mpsc::Sender<RibUpdate>,
    family: PrefixLimitFamily,
    source: bool,
) -> (PeerSession, TcpStream) {
    let (afi, safi) = family.afi_safi();
    let last = if source { 2 } else { 3 };
    let addr = Ipv4Addr::new(10, 0, 0, last);
    let asn = 65000 + u16::from(last);
    let mut peer = PeerConfig::new(65001, asn.into(), Ipv4Addr::new(10, 0, 0, 1));
    peer.families = vec![(Afi::Ipv4, Safi::Unicast), (afi, safi)];
    peer.add_path_receive = source;
    peer.add_path_send = !source;
    peer.add_path_send_max = 2;
    let mut session = make_test_session_with_peer_config(peer);
    session.rib_tx = tx.clone();
    session.peer_ip = addr.into();
    if source {
        session.config.max_prefix_action = MaxPrefixAction::Block;
        session.config.max_prefixes_family.0[family as usize] = Some(1);
    }
    let (socket, wire) = connected_stream_pair().await;
    session.test_install_stream(socket);
    session.test_set_export_local_addr(Some(Ipv4Addr::new(10, 0, 0, 1).into()));
    let open = rustbgpd_wire::OpenMessage {
        version: 4,
        my_as: asn,
        bgp_identifier: addr,
        hold_time: 90,
        capabilities: vec![
            Capability::FourOctetAs { asn: asn.into() },
            Capability::RouteRefresh,
            Capability::MultiProtocol {
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
            },
            Capability::MultiProtocol { afi, safi },
            Capability::AddPath(vec![AddPathFamily {
                afi,
                safi,
                send_receive: if source {
                    AddPathMode::Send
                } else {
                    AddPathMode::Receive
                },
            }]),
        ],
    };
    session.drive_fsm(Event::ManualStart).await;
    session.drive_fsm(Event::OpenReceived(open)).await;
    session.drive_fsm(Event::KeepaliveReceived).await;
    assert_eq!(session.fsm.state(), SessionState::Established);
    (session, wire)
}

async fn check(family: PrefixLimitFamily) {
    let (tx, rx) = mpsc::channel(64);
    let (_query, queries) = mpsc::channel(1);
    let actor = tokio::spawn(
        rustbgpd_rib::RibManager::new(rx, queries, None, None, BgpMetrics::new()).run(),
    );
    let (mut source, mut wire) = connect(&tx, family, true).await;
    let (mut target, _socket) = connect(&tx, family, false).await;
    let (afi, safi) = family.afi_safi();
    let changed = MplsLabelEntry::try_new(333, 0, true).unwrap();
    let advertise = |path_id| advertisement(family, path_id, changed);
    source
        .process_update(ipv4_announce(v4_prefix(9), 0, false))
        .await;
    let mut vpn = HashMap::new();
    let mut labeled = HashMap::new();
    let mut unicast = Vec::new();
    for (step, update) in [
        family_update(family, &[(1, 11), (1, 22)], &[], true),
        advertise(33),
        advertise(22),
        family_update(family, &[], &[(1, 11)], true),
        family_update(family, &[], &[(1, 22)], true),
        advertise(33),
    ]
    .into_iter()
    .enumerate()
    {
        source.process_update(update).await;
        barrier(&tx).await;
        assert_eq!(
            source.max_prefix_scope_blocking(MaxPrefixScope::Family(family)),
            (1..=3).contains(&step),
            "{family:?} step {step}"
        );
        while let Ok(delta) = target.outbound_rx.try_recv() {
            assert!(delta.unicast_withdrawals().next().is_none());
            unicast.extend(delta.announce.iter().map(|r| r.prefix));
            for key in delta.vpn_withdraw {
                vpn.remove(&key);
            }
            for key in delta.labeled_withdraw {
                labeled.remove(&key);
            }
            vpn.extend(delta.vpn_announce.iter().map(|r| (r.key(), r.nlri.clone())));
            labeled.extend(
                delta
                    .labeled_announce
                    .iter()
                    .map(|r| (r.key(), r.nlri.clone())),
            );
        }
        assert_eq!(unicast, [Prefix::V4(v4_prefix(9))]);
        let ranks = [2, 2, 2, 1, 0, 1][step];
        assert_eq!(vpn.len() + labeled.len(), ranks, "{family:?} step {step}");
        let labels = vpn
            .values()
            .map(|n| &n.labels)
            .chain(labeled.values().map(|n| &n.labels));
        assert_eq!(
            labels.filter(|stack| stack.as_slice() == [changed]).count(),
            usize::from(matches!(step, 2 | 3))
        );
        if step == 4 {
            loop {
                if let Message::RouteRefresh(rr) = read_single_bgp_message(&mut wire).await {
                    assert_eq!((rr.afi_raw, rr.safi_raw), (afi as u16, safi as u8));
                    break;
                }
            }
        }
    }
    if safi == Safi::MplsVpn {
        let mut expected = family_vpn_nlri(afi, 1, true);
        expected.route_distinguisher = "65000:8".parse().unwrap();
        assert_eq!(vpn.into_values().collect::<Vec<_>>(), [expected]);
    } else {
        assert_eq!(
            labeled.into_values().collect::<Vec<_>>(),
            [family_labeled_nlri(afi, 2, true)]
        );
    }
    actor.abort();
}

fn advertisement(
    family: PrefixLimitFamily,
    path_id: u32,
    changed: MplsLabelEntry,
) -> UpdateMessage {
    let (afi, safi) = family.afi_safi();
    let mut reach = empty_nonunicast_reach(afi, safi, family_next_hop(family));
    if safi == Safi::MplsVpn {
        let mut nlri = family_vpn_nlri(afi, 1, true);
        if path_id == 33 {
            nlri.route_distinguisher = "65000:8".parse().unwrap();
        } else {
            nlri.labels[0] = changed;
        }
        reach.vpn_announced.push(VpnNlriEntry { path_id, nlri });
    } else {
        let mut nlri = family_labeled_nlri(afi, 2, true);
        if path_id == 22 {
            nlri.prefix = Prefix::V6(v6_prefix(1));
            nlri.labels[0] = changed;
        }
        reach
            .labeled_announced
            .push(LabeledNlriEntry { path_id, nlri });
    }
    nonunicast_update(nonunicast_accepted_attrs(), reach, None, true)
}

#[tokio::test]
async fn last_path_frees_one_family_slot_and_replays_only_that_family() {
    for family in [
        PrefixLimitFamily::L3vpnIpv6,
        PrefixLimitFamily::Ipv6LabeledUnicast,
    ] {
        tokio::time::timeout(Duration::from_secs(5), Box::pin(check(family)))
            .await
            .unwrap();
    }
}
