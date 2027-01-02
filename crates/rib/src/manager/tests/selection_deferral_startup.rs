use super::*;
use crate::update::{ExactExportKey, OutboundRouteUpdate};

const SOURCE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 4);
const SOURCE_SESSION: u64 = 14;
const WAITER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const EVPN: (Afi, Safi) = (Afi::L2Vpn, Safi::Evpn);
const RTC: (Afi, Safi) = (Afi::Ipv4, Safi::RtConstrain);

#[derive(Clone, Copy, Debug)]
enum Family {
    FlowSpec(Afi),
    Evpn,
    Vpn(Afi),
    Labeled(Afi),
    BgpLs,
    Rtc,
}

impl Family {
    fn afi_safi(self) -> (Afi, Safi) {
        match self {
            Self::FlowSpec(afi) => (afi, Safi::FlowSpec),
            Self::Evpn => EVPN,
            Self::Vpn(afi) => (afi, Safi::MplsVpn),
            Self::Labeled(afi) => (afi, Safi::LabeledUnicast),
            Self::BgpLs => (Afi::BgpLs, Safi::BgpLs),
            Self::Rtc => RTC,
        }
    }

    fn receive(self, manager: &mut RibManager) -> ExactExportKey {
        let peer = peer_v4(SOURCE);
        let (update, key) = match self {
            Self::FlowSpec(afi) => {
                let mut route = make_flowspec_route(SOURCE);
                if afi == Afi::Ipv6 {
                    route.afi = afi;
                    route.rule.components =
                        vec![rustbgpd_wire::FlowSpecComponent::DestinationPrefix(
                            rustbgpd_wire::FlowSpecPrefix::V6(rustbgpd_wire::Ipv6PrefixOffset {
                                prefix: Ipv6Prefix::new("2001:db8:44::".parse().unwrap(), 64),
                                offset: 0,
                            }),
                        )];
                }
                let key = ExactExportKey::FlowSpec(route.selection_key());
                (received(Vec::new(), vec![route]), key)
            }
            Self::Evpn => {
                let route = make_evpn_imet(SOURCE, 44);
                let key = ExactExportKey::Evpn(route.key());
                (received(vec![route], Vec::new()), key)
            }
            Self::Vpn(afi) => {
                let mut route = make_vpn_rib_route(SOURCE, 44, 100, 100);
                if afi == Afi::Ipv6 {
                    route.nlri.prefix =
                        VpnPrefix::v6("2001:db8:44::".parse().unwrap(), 64).unwrap();
                    route.next_hop = "2001:db8::4".parse().unwrap();
                }
                let key = ExactExportKey::Vpn(route.key());
                (
                    RibUpdate::VpnRoutesReceived {
                        peer,
                        session_id: SOURCE_SESSION,
                        announced: vec![route],
                        withdrawn: vec![],
                    },
                    key,
                )
            }
            Self::Labeled(afi) => {
                let mut route = make_labeled_rib_route(SOURCE, 44, 100, 100);
                if afi == Afi::Ipv6 {
                    route.nlri.prefix =
                        Prefix::V6(Ipv6Prefix::new("2001:db8:44::".parse().unwrap(), 64));
                    route.next_hop = "2001:db8::4".parse().unwrap();
                }
                let key = ExactExportKey::Labeled(route.key());
                (
                    RibUpdate::LabeledRoutesReceived {
                        peer,
                        session_id: SOURCE_SESSION,
                        announced: vec![route],
                        withdrawn: vec![],
                    },
                    key,
                )
            }
            Self::BgpLs => {
                let route = make_bgpls_route(SOURCE, 44, 100);
                let key = ExactExportKey::BgpLs(route.key());
                (
                    RibUpdate::BgpLsRoutesReceived {
                        peer,
                        session_id: SOURCE_SESSION,
                        announced: vec![route],
                        withdrawn: vec![],
                    },
                    key,
                )
            }
            Self::Rtc => {
                let route = make_rtc_rib_route(SOURCE, 44, 100);
                let key = ExactExportKey::Rtc(route.key());
                (
                    RibUpdate::RtcRoutesReceived {
                        peer,
                        session_id: SOURCE_SESSION,
                        announced: vec![route],
                        withdrawn: vec![],
                    },
                    key,
                )
            }
        };
        manager.handle_update(update);
        drain_route_chunks(manager);
        key
    }
}

fn received(
    evpn_announced: Vec<EvpnRibRoute>,
    flowspec_announced: Vec<FlowSpecRoute>,
) -> RibUpdate {
    RibUpdate::RoutesReceived {
        peer: peer_v4(SOURCE),
        session_id: SOURCE_SESSION,
        announced: vec![],
        withdrawn: vec![],
        flowspec_announced,
        flowspec_withdrawn: vec![],
        evpn_announced,
        evpn_withdrawn: vec![],
        validated_with: None,
    }
}

fn connect(
    manager: &mut RibManager,
    address: Ipv4Addr,
    session_id: u64,
    families: &[(Afi, Safi)],
    waiter: bool,
    private: bool,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let peer = peer_v4(address);
    let (outbound_tx, outbound_rx) = mpsc::channel(64);
    let export_policy = private.then(|| {
        let mut chain =
            deny_prefixes_chain(&[Prefix::V4(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0))]);
        let entry = &mut chain.policies[0].policy.entries[0];
        entry.prefix = None;
        entry.match_neighbor_set = Some(
            rustbgpd_policy::NeighborSetMatch {
                addresses: vec![],
                remote_asns: vec![u32::MAX],
                peer_groups: vec![],
            }
            .into(),
        );
        rustbgpd_policy::PolicyChain::from_named(chain.policies)
    });
    manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
        peer,
        session_id,
        peer_restart_state: false,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: if waiter {
            preserved(families.to_vec())
        } else {
            vec![]
        },
        peer_enhanced_refresh: false,
        peer_llgr_families: vec![],
        local_llgr_stale_time: 0,
    });
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        peer,
        session_id,
        peer_asn: 65000,
        peer_router_id: address,
        outbound_tx,
        export_policy,
        sendable_families: families.to_vec(),
        is_ebgp: false,
        route_reflector_client: true,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: vec![],
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    });
    outbound_rx
}

fn drain(rx: &mut mpsc::Receiver<OutboundRouteUpdate>) -> Vec<OutboundRouteUpdate> {
    std::iter::from_fn(|| rx.try_recv().map(delivered).ok()).collect()
}

fn announced(update: &OutboundRouteUpdate) -> Vec<ExactExportKey> {
    update
        .flowspec_announce
        .iter()
        .map(|route| ExactExportKey::FlowSpec(route.selection_key()))
        .chain(
            update
                .evpn_announce
                .iter()
                .map(|route| ExactExportKey::Evpn(route.key())),
        )
        .chain(
            update
                .vpn_announce
                .iter()
                .map(|route| ExactExportKey::Vpn(route.key())),
        )
        .chain(
            update
                .labeled_announce
                .iter()
                .map(|route| ExactExportKey::Labeled(route.key())),
        )
        .chain(
            update
                .bgpls_announce
                .iter()
                .map(|route| ExactExportKey::BgpLs(route.key())),
        )
        .chain(
            update
                .rtc_announce
                .iter()
                .map(|route| ExactExportKey::Rtc(route.key())),
        )
        .collect()
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one startup transcript pins identical late-join completion rules for every typed family"
)]
fn dormant_typed_selection_replays_unchanged_rows_before_late_initial_eor() {
    for family in [
        Family::FlowSpec(Afi::Ipv4),
        Family::FlowSpec(Afi::Ipv6),
        Family::Evpn,
        Family::Vpn(Afi::Ipv4),
        Family::Vpn(Afi::Ipv6),
        Family::Labeled(Afi::Ipv4),
        Family::Labeled(Afi::Ipv6),
        Family::BgpLs,
        Family::Rtc,
    ] {
        for private in [false, true] {
            let afi_safi = family.afi_safi();
            let (_tx, rx) = mpsc::channel(8);
            let mut manager = RibManager::new(
                rx,
                dummy_query_rx(),
                None,
                Some(Ipv4Addr::new(10, 255, 0, 254)),
                BgpMetrics::new(),
            )
            .with_selection_deferral(SelectionDeferralConfig {
                timeout: Duration::from_secs(60),
                waiters: vec![SelectionDeferralWaiterConfig {
                    peer: peer_v4(WAITER).into(),
                    families: vec![afi_safi],
                }],
            });
            let observer = Ipv4Addr::new(192, 0, 2, 5);
            let mut old_rx = connect(&mut manager, observer, 15, &[afi_safi], false, private);
            let initial = drain(&mut old_rx);
            assert_eq!(
                initial
                    .iter()
                    .filter(|update| update.end_of_rib.contains(&afi_safi))
                    .count(),
                1,
                "{family:?}, private={private}"
            );
            let mut expected: HashSet<_> = initial.iter().flat_map(announced).collect();
            let _source_rx = connect(
                &mut manager,
                SOURCE,
                SOURCE_SESSION,
                &[afi_safi],
                false,
                false,
            );
            let received_key = family.receive(&mut manager);
            let updates = drain(&mut old_rx);
            let received_keys: Vec<_> = updates.iter().flat_map(announced).collect();
            assert_eq!(
                received_keys,
                vec![received_key.clone()],
                "{family:?}, private={private}"
            );
            expected.extend(received_keys);
            assert_eq!(
                expected.len(),
                if matches!(family, Family::Rtc) { 2 } else { 1 }
            );
            assert!(!manager.selection_deferred(afi_safi));

            let _waiter_rx = connect(&mut manager, WAITER, 11, &[afi_safi], true, false);
            assert!(manager.selection_deferred(afi_safi));
            let late = Ipv4Addr::new(192, 0, 2, 6);
            let mut late_rx = connect(&mut manager, late, 16, &[afi_safi], false, private);
            assert!(
                drain(&mut late_rx).is_empty(),
                "the late initial table must wait: {family:?}, private={private}"
            );
            if matches!(family, Family::Evpn) {
                assert!(
                    manager.evpn_grouped_member_of(peer_v4(late)).is_none(),
                    "exercise production's private EVPN path"
                );
            }
            if matches!(family, Family::Vpn(_)) {
                assert_eq!(manager.grouped_member_of(peer_v4(late)).is_some(), !private);
            }
            drain(&mut old_rx);
            manager.handle_update(RibUpdate::EndOfRib {
                peer: peer_v4(WAITER),
                session_id: 11,
                afi: afi_safi.0,
                safi: afi_safi.1,
            });
            assert!(!manager.selection_convergence_held(afi_safi));
            drain_resync_ticks(&mut manager);
            let mut delivered = HashSet::new();
            let mut eors = 0;
            for update in drain(&mut late_rx) {
                for key in announced(&update) {
                    assert!(
                        delivered.insert(key),
                        "duplicate late announcement: {family:?}, private={private}"
                    );
                }
                if update.end_of_rib.contains(&afi_safi) {
                    eors += 1;
                    assert_eq!(
                        delivered, expected,
                        "EoR overtook frozen rows: {family:?}, private={private}"
                    );
                }
                assert!(
                    update.flowspec_withdraw.is_empty()
                        && update.evpn_withdraw.is_empty()
                        && update.vpn_withdraw.is_empty()
                        && update.labeled_withdraw.is_empty()
                        && update.bgpls_withdraw.is_empty()
                        && update.rtc_withdraw.is_empty()
                );
            }
            assert_eq!(delivered, expected, "{family:?}, private={private}");
            assert_eq!(eors, 1, "{family:?}, private={private}");
            assert!(
                drain(&mut old_rx).iter().all(|update| {
                    !update.end_of_rib.contains(&afi_safi) && announced(update).is_empty()
                }),
                "the older session already received its unchanged table and initial EoR"
            );
        }
    }
}

#[test]
fn refused_vpn_marker_resyncs_only_after_missing_rows_pass_export() {
    use super::exportability::MockExactExportEncoder;
    for accepted in [true, false] {
        let vpn = Family::Vpn(Afi::Ipv4);
        let family = vpn.afi_safi();
        let (_tx, rx) = mpsc::channel(8);
        let mut manager = RibManager::new(
            rx,
            dummy_query_rx(),
            None,
            Some(Ipv4Addr::new(10, 255, 0, 254)),
            BgpMetrics::new(),
        )
        .with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_mins(1),
            waiters: vec![SelectionDeferralWaiterConfig {
                peer: peer_v4(WAITER).into(),
                families: vec![family],
            }],
        });
        let _source = connect(
            &mut manager,
            SOURCE,
            SOURCE_SESSION,
            &[family],
            false,
            false,
        );
        let _observer = connect(
            &mut manager,
            Ipv4Addr::new(192, 0, 2, 5),
            15,
            &[family],
            false,
            false,
        );
        let key = vpn.receive(&mut manager);
        let _waiter = connect(&mut manager, WAITER, 11, &[family], true, false);
        let late = Ipv4Addr::new(192, 0, 2, 6);
        let mut output = connect(&mut manager, late, 16, &[family], false, false);
        assert!(drain(&mut output).is_empty());
        assert!(manager.vpn_grouped_member_of(peer_v4(late)).is_some());

        if !accepted {
            let encoder = MockExactExportEncoder::accepting(1);
            encoder.set_profile(2, [key.clone()]);
            manager.peer_export_encoders.insert(peer_v4(late), encoder);
        }
        // The missing-row replay takes the last slot even if exact export
        // strips the row. Only an admitted row needs the corrective resync.
        let writer = manager.outbound_peers[&peer_v4(late)].clone();
        let reserved = writer.try_reserve_many(writer.capacity() - 1).unwrap();
        manager.handle_update(RibUpdate::EndOfRib {
            peer: peer_v4(WAITER),
            session_id: 11,
            afi: family.0,
            safi: family.1,
        });
        let row = output.try_recv().map(delivered).unwrap();
        assert_eq!(
            announced(&row),
            accepted.then_some(key).into_iter().collect::<Vec<_>>()
        );
        assert_eq!(row.end_of_rib, [] as [(Afi, Safi); 0]);
        assert_eq!(manager.dirty_peers.contains(&peer_v4(late)), accepted);
        drop(reserved);

        let builds = manager.adj_rib_out_commit_stats.resync_builds;
        drain_resync_ticks(&mut manager);
        assert_eq!(
            manager.adj_rib_out_commit_stats.resync_builds - builds,
            usize::from(accepted)
        );
        assert_eq!(
            drain(&mut output)
                .iter()
                .filter(|update| update.end_of_rib.contains(&family))
                .count(),
            1
        );
        assert!(!manager.dirty_peers.contains(&peer_v4(late)));
    }
}

/// Labeled and `FlowSpec` receivers hold their table privately: a release
/// owes it whole to each of `receivers`, joined while the gate was armed.
fn private_release(
    family: Family,
    receivers: u8,
) -> (
    RibManager,
    ExactExportKey,
    Vec<(PeerId, mpsc::Receiver<OutboundRouteUpdate>)>,
) {
    let afi_safi = family.afi_safi();
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(
        rx,
        dummy_query_rx(),
        None,
        Some(Ipv4Addr::new(10, 255, 0, 254)),
        BgpMetrics::new(),
    )
    .with_selection_deferral(SelectionDeferralConfig {
        timeout: Duration::from_mins(1),
        waiters: vec![SelectionDeferralWaiterConfig {
            peer: peer_v4(WAITER).into(),
            families: vec![afi_safi],
        }],
    });
    let source = connect(
        &mut manager,
        SOURCE,
        SOURCE_SESSION,
        &[afi_safi],
        false,
        false,
    );
    drop(source);
    let key = family.receive(&mut manager);
    let waiter = connect(&mut manager, WAITER, 11, &[afi_safi], true, false);
    drop(waiter);
    let outputs = (0..receivers)
        .map(|n| {
            let address = Ipv4Addr::new(192, 0, 2, 100 + n);
            let mut output = connect(&mut manager, address, 16, &[afi_safi], false, false);
            assert!(drain(&mut output).is_empty(), "{family:?}");
            (peer_v4(address), output)
        })
        .collect();
    (manager, key, outputs)
}

fn release_waiter(manager: &mut RibManager, family: (Afi, Safi)) {
    manager.handle_update(RibUpdate::EndOfRib {
        peer: peer_v4(WAITER),
        session_id: 11,
        afi: family.0,
        safi: family.1,
    });
}

fn fill_writer(manager: &RibManager, peer: PeerId) {
    let writer = &manager.outbound_peers[&peer];
    while writer.try_send(OutboundRouteUpdate::default()).is_ok() {}
}

/// Each receiver's row, once, then its one marker, with no table rebuilt.
fn assert_row_then_marker(
    family: Family,
    received: Vec<OutboundRouteUpdate>,
    key: &ExactExportKey,
) {
    let afi_safi = family.afi_safi();
    let mut rows = Vec::new();
    let mut markers = 0;
    for update in received {
        rows.extend(announced(&update));
        if update.end_of_rib.contains(&afi_safi) {
            markers += 1;
            assert_eq!(
                rows,
                std::slice::from_ref(key),
                "marker before its row: {family:?}"
            );
        }
    }
    assert_eq!((rows.len(), markers), (1, 1), "{family:?}");
}

// The release visits only a bounded page of receivers per turn. A later
// receiver's owed drain sends its row first, while the pending visit still
// holds the marker. A full writer at that visit refuses only the marker.
#[test]
fn refused_private_release_marker_retries_after_its_drain() {
    for family in [Family::Labeled(Afi::Ipv4), Family::FlowSpec(Afi::Ipv4)] {
        let afi_safi = family.afi_safi();
        let (mut manager, key, mut outputs) = private_release(family, 17);
        // Every receiver's owed drain must finish in one resync tick so a
        // later marker visit follows it regardless of host speed.
        manager.flush_poll_budget = Duration::MAX;
        let builds = manager.adj_rib_out_commit_stats.resync_builds;
        release_waiter(&mut manager, afi_safi);
        let mut parked = HashSet::new();
        while outputs
            .iter()
            .any(|(peer, _)| manager.eor.release_pending(*peer, afi_safi))
        {
            assert!(manager.resync_tick_pending(), "{family:?}");
            manager.resync_dirty_peers_bounded();
            for (peer, _) in &outputs {
                if !manager.owes(*peer, afi_safi)
                    && manager.eor.release_pending(*peer, afi_safi)
                    && parked.insert(*peer)
                {
                    fill_writer(&manager, *peer);
                }
            }
        }
        assert!(!parked.is_empty(), "no visit followed a finished drain");
        for peer in &parked {
            assert!(manager.eor_pending(*peer).contains(&afi_safi));
            assert!(!manager.dirty_peers.contains(peer), "{family:?}");
        }
        let mut received: Vec<_> = outputs.iter_mut().map(|(_, rx)| drain(rx)).collect();
        drain_resync_ticks(&mut manager);
        for ((peer, rx), mut updates) in outputs.iter_mut().zip(received.drain(..)) {
            updates.extend(drain(rx));
            assert_row_then_marker(family, updates, &key);
            assert!(!manager.dirty_peers.contains(peer));
        }
        assert_eq!(manager.adj_rib_out_commit_stats.resync_builds, builds);
    }
}

// A receiver whose writer is full when the release reaches it still owes the
// whole family: the marker waits for the owed drain, which sends it behind
// the row once the writer has room.
#[test]
fn private_release_marker_waits_for_its_owed_drain() {
    for family in [Family::Labeled(Afi::Ipv4), Family::FlowSpec(Afi::Ipv4)] {
        let afi_safi = family.afi_safi();
        let (mut manager, key, mut outputs) = private_release(family, 1);
        let (peer, rx) = &mut outputs[0];
        let peer = *peer;
        fill_writer(&manager, peer);
        let builds = manager.adj_rib_out_commit_stats.resync_builds;
        release_waiter(&mut manager, afi_safi);
        drain_resync_ticks(&mut manager);
        assert!(manager.owes(peer, afi_safi), "{family:?}");
        assert!(manager.eor_pending(peer).contains(&afi_safi));
        assert!(!manager.dirty_peers.contains(&peer));
        let mut updates = drain(rx);
        assert!(
            updates.iter().all(
                |update| announced(update).is_empty() && !update.end_of_rib.contains(&afi_safi)
            )
        );
        drain_resync_ticks(&mut manager);
        updates.extend(drain(rx));
        assert_row_then_marker(family, updates, &key);
        assert!(!manager.owes(peer, afi_safi) && !manager.dirty_peers.contains(&peer));
        assert_eq!(manager.adj_rib_out_commit_stats.resync_builds, builds);
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one startup and RTC transcript checks the old advertised row and late initial marker together"
)]
fn dormant_private_evpn_membership_change_is_reconciled_at_selection_release() {
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(
        rx,
        dummy_query_rx(),
        None,
        Some(Ipv4Addr::new(10, 255, 0, 254)),
        BgpMetrics::new(),
    )
    .with_selection_deferral(SelectionDeferralConfig {
        timeout: Duration::from_secs(60),
        waiters: vec![SelectionDeferralWaiterConfig {
            peer: peer_v4(WAITER).into(),
            families: vec![EVPN],
        }],
    });
    let observer = Ipv4Addr::new(192, 0, 2, 5);
    let mut observer_rx = connect(&mut manager, observer, 15, &[EVPN, RTC], false, false);
    // The session sends its initial dump before the peer's RT membership.
    assert!(
        drain(&mut observer_rx)
            .iter()
            .all(|update| !update.end_of_rib.contains(&EVPN)),
        "the RT-Constrain hold keeps the EVPN End-of-RIB"
    );
    let membership = make_rtc_rib_route(observer, 100, 100);
    let membership_key = membership.key();
    manager.handle_update(RibUpdate::RtcRoutesReceived {
        peer: peer_v4(observer),
        session_id: 15,
        announced: vec![membership],
        withdrawn: vec![],
    });
    manager.handle_update(RibUpdate::EndOfRib {
        peer: peer_v4(observer),
        session_id: 15,
        afi: RTC.0,
        safi: RTC.1,
    });
    assert_eq!(
        drain(&mut observer_rx)
            .iter()
            .filter(|update| update.end_of_rib.contains(&EVPN))
            .count(),
        1
    );
    let _source_rx = connect(&mut manager, SOURCE, SOURCE_SESSION, &[EVPN], false, false);
    let mut route = make_evpn_imet(SOURCE, 100);
    AttrSet::edit(&mut route.attributes, |attrs| {
        attrs.push(PathAttribute::ExtendedCommunities(vec![rt(100)]));
    });
    let key = route.key();
    manager.handle_update(received(vec![route], Vec::new()));
    drain_route_chunks(&mut manager);
    assert_eq!(
        drain(&mut observer_rx)
            .iter()
            .flat_map(|update| update.evpn_announce.iter().map(EvpnRibRoute::key))
            .collect::<Vec<_>>(),
        vec![key]
    );
    assert_eq!(manager.adj_ribs_out[&peer_v4(observer)].evpn_len(), 1);
    assert!(manager.evpn_grouped_member_of(peer_v4(observer)).is_none());

    let _waiter_rx = connect(&mut manager, WAITER, 11, &[EVPN], true, false);
    let late = Ipv4Addr::new(192, 0, 2, 6);
    let mut late_rx = connect(&mut manager, late, 16, &[EVPN], false, false);
    assert!(drain(&mut late_rx).is_empty());
    manager.handle_update(RibUpdate::RtcRoutesReceived {
        peer: peer_v4(observer),
        session_id: 15,
        announced: vec![],
        withdrawn: vec![membership_key],
    });
    assert!(manager.selection_deferred(EVPN));
    assert!(
        drain(&mut observer_rx).is_empty(),
        "the existing advertised row remains frozen during the hold"
    );
    manager.handle_update(RibUpdate::EndOfRib {
        peer: peer_v4(WAITER),
        session_id: 11,
        afi: EVPN.0,
        safi: EVPN.1,
    });
    drain_resync_ticks(&mut manager);
    let old_updates = drain(&mut observer_rx);
    assert_eq!(
        old_updates
            .iter()
            .flat_map(|update| update.evpn_withdraw.iter().copied())
            .collect::<Vec<_>>(),
        vec![key]
    );
    assert!(
        old_updates
            .iter()
            .all(|update| update.evpn_announce.is_empty() && !update.end_of_rib.contains(&EVPN))
    );
    assert_eq!(manager.adj_ribs_out[&peer_v4(observer)].evpn_len(), 0);
    let mut late_keys = Vec::new();
    let mut eors = 0;
    for update in drain(&mut late_rx) {
        late_keys.extend(update.evpn_announce.iter().map(EvpnRibRoute::key));
        if update.end_of_rib.contains(&EVPN) {
            eors += 1;
            assert_eq!(
                late_keys,
                vec![key],
                "the unchanged row precedes the late peer's EoR"
            );
        }
        assert_eq!(update.evpn_withdraw, [] as [rustbgpd_wire::EvpnRouteKey; 0]);
    }
    assert_eq!(late_keys, vec![key]);
    assert_eq!(eors, 1);
}

/// Local VPN `FlowSpec` rules (ADR-0146) are deferral candidates, as local
/// SAFI 133 rules are: a peer that joins while (1, 134) selection is deferred
/// receives the injected rule at once, and its End-of-RIB waits.
///
/// Break-to-red: leaving SAFI 134 out of the deferral-eligible initial
/// families sends the late peer nothing.
#[test]
fn local_vpn_flowspec_is_eligible_during_selection_deferral() {
    let family = (Afi::Ipv4, Safi::FlowSpecVpn);
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(
        rx,
        dummy_query_rx(),
        None,
        Some(Ipv4Addr::new(10, 255, 0, 254)),
        BgpMetrics::new(),
    )
    .with_selection_deferral(SelectionDeferralConfig {
        timeout: Duration::from_secs(60),
        waiters: vec![SelectionDeferralWaiterConfig {
            peer: peer_v4(WAITER).into(),
            families: vec![family],
        }],
    });
    let _waiter_rx = connect(&mut manager, WAITER, 11, &[family], true, false);
    assert!(manager.selection_deferred(family));

    let mut route = make_flowspec_route(Ipv4Addr::UNSPECIFIED);
    route.peer = LOCAL_PEER;
    route.origin_type = crate::route::RouteOrigin::Local;
    route.peer_router_id = Ipv4Addr::UNSPECIFIED;
    route.rd = Some(rustbgpd_wire::RouteDistinguisher([
        0, 0, 0xfb, 0xf4, 0, 0, 0, 40,
    ]));
    route.attributes = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath { segments: vec![] }),
    ]);
    let (reply, mut response) = oneshot::channel();
    manager.handle_inject_flowspec(route.clone(), reply);
    response.try_recv().unwrap().unwrap();

    let late = Ipv4Addr::new(192, 0, 2, 6);
    let mut late_rx = connect(&mut manager, late, 16, &[family], false, false);
    let updates = drain(&mut late_rx);
    assert_eq!(
        updates.iter().flat_map(announced).collect::<Vec<_>>(),
        vec![ExactExportKey::FlowSpec(route.selection_key())]
    );
    assert!(
        updates
            .iter()
            .all(|update| !update.end_of_rib.contains(&family)),
        "End-of-RIB waits for the release"
    );
}

/// When a learned rule arrives for the injected rule's key.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Learned {
    Never,
    BeforeInjection,
    AfterRemoval,
}

#[derive(Clone, Copy, Debug)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each flag is an independent axis of the test matrix"
)]
struct RemovedFlowSpec {
    afi: Afi,
    vpn: bool,
    learned: Learned,
    private: bool,
    leased: bool,
    removed_in_hold: bool,
    /// Spent row credit blocks the client instead of a full writer.
    spent_credit: bool,
}

/// The rule a client holds, by its source, while the hold is on and after it.
#[expect(
    clippy::too_many_lines,
    reason = "one history from injection to release, read in order"
)]
async fn removed_flowspec_rule(case: RemovedFlowSpec) -> [Option<PeerId>; 2] {
    const CREDIT: usize = 8;
    fn read(rx: &mut mpsc::Receiver<OutboundRouteUpdate>, wire: &mut Option<PeerId>) {
        for update in drain(rx) {
            if !update.flowspec_withdraw.is_empty() {
                *wire = None;
            }
            if let Some(route) = update.flowspec_announce.first() {
                *wire = Some(route.peer);
            }
        }
    }
    fn settle(
        manager: &mut RibManager,
        rx: &mut mpsc::Receiver<OutboundRouteUpdate>,
        wire: &mut Option<PeerId>,
    ) {
        for _ in 0..8 {
            read(rx, wire);
            if !manager.resync_tick_pending() {
                break;
            }
            manager.resync_dirty_peers_bounded();
        }
        read(rx, wire);
    }

    let mut learned = make_flowspec_route(SOURCE);
    learned.afi = case.afi;
    if case.afi == Afi::Ipv6 {
        learned.rule.components = vec![rustbgpd_wire::FlowSpecComponent::DestinationPrefix(
            rustbgpd_wire::FlowSpecPrefix::V6(rustbgpd_wire::Ipv6PrefixOffset {
                prefix: Ipv6Prefix::new("2001:db8:44::".parse().unwrap(), 64),
                offset: 0,
            }),
        )];
    }
    learned.rd = case.vpn.then_some(rustbgpd_wire::RouteDistinguisher([
        0, 0, 0xfb, 0xf4, 0, 0, 0, 40,
    ]));
    let mut injected = learned.clone();
    injected.peer = LOCAL_PEER;
    injected.origin_type = crate::route::RouteOrigin::Local;
    injected.peer_router_id = Ipv4Addr::UNSPECIFIED;
    injected.attributes = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath { segments: vec![] }),
        PathAttribute::LocalPref(200),
    ]);
    let family = learned.family();
    // The unicast family gives the client an update group.
    let families = [(Afi::Ipv4, Safi::Unicast), family];
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(
        rx,
        dummy_query_rx(),
        None,
        Some(Ipv4Addr::new(10, 255, 0, 254)),
        BgpMetrics::new(),
    )
    .with_selection_deferral(SelectionDeferralConfig {
        timeout: Duration::from_secs(60),
        waiters: vec![SelectionDeferralWaiterConfig {
            peer: peer_v4(WAITER).into(),
            families: vec![family],
        }],
    })
    .with_outbound_row_credit(CREDIT);
    let client = Ipv4Addr::new(192, 0, 2, 5);
    let mut client_rx = connect(&mut manager, client, 15, &families, false, case.private);
    let grouped = manager.grouped_member_of(peer_v4(client)).is_some();
    assert_eq!(grouped, !case.private, "{case:?}");
    let _source_rx = connect(
        &mut manager,
        SOURCE,
        SOURCE_SESSION,
        &families,
        false,
        false,
    );
    let learn = |manager: &mut RibManager, at| {
        if case.learned == at {
            manager.handle_update(received(vec![], vec![learned.clone()]));
            drain_route_chunks(manager);
        }
    };
    let mut wire = None;
    learn(&mut manager, Learned::BeforeInjection);
    if case.leased {
        let (reply, mut response) = oneshot::channel();
        manager.handle_inject_leased_flowspec(injected.clone(), "owner", 5, reply);
        response.try_recv().unwrap().unwrap();
    } else {
        let (reply, mut response) = oneshot::channel();
        manager.handle_inject_flowspec(injected.clone(), reply);
        response.try_recv().unwrap().unwrap();
    }
    settle(&mut manager, &mut client_rx, &mut wire);
    assert_eq!(wire, Some(LOCAL_PEER), "{case:?}");

    let mut full = Vec::new();
    let charge = case.spent_credit.then(|| {
        let credit = manager.outbound_credit_handle(peer_v4(client));
        crate::outbound_credit::OutboundCharge::new(&credit, CREDIT)
    });
    if !case.spent_credit {
        let writer = manager.outbound_peers[&peer_v4(client)].clone();
        full.extend(std::iter::from_fn(|| {
            writer.clone().try_reserve_owned().ok()
        }));
    }
    let mut waiter_rx = None;
    if case.removed_in_hold {
        waiter_rx = Some(connect(&mut manager, WAITER, 11, &[family], true, false));
    }
    if case.leased {
        tokio::time::advance(Duration::from_secs(5)).await;
        let (expired, _) = manager.injection_leases().take_expired();
        assert_eq!(expired.len(), 1);
        manager.handle_expire_injection_leases(&expired);
    } else {
        let (reply, mut response) = oneshot::channel();
        let key = injected.selection_key();
        manager.handle_withdraw_flowspec(key, false, "", false, None, reply);
        response.try_recv().unwrap().unwrap();
    }
    learn(&mut manager, Learned::AfterRemoval);
    let _waiter_rx =
        waiter_rx.unwrap_or_else(|| connect(&mut manager, WAITER, 11, &[family], true, false));
    assert!(manager.selection_deferred(family));
    // Until the withdrawal is queued, the listing still shows the rule.
    let listed = manager.collect_advertised_flowspec(peer_v4(client), None, || false);
    assert_eq!(listed.unwrap()[0].peer, LOCAL_PEER, "{case:?}");

    drop((full, charge));
    settle(&mut manager, &mut client_rx, &mut wire);
    let in_hold = wire;
    manager.handle_update(RibUpdate::EndOfRib {
        peer: peer_v4(WAITER),
        session_id: 11,
        afi: family.0,
        safi: family.1,
    });
    assert!(!manager.selection_deferred(family));
    settle(&mut manager, &mut client_rx, &mut wire);
    [in_hold, wire]
}

/// A client with a full writer still holds an injected `FlowSpec` rule when
/// the rule is deleted, or its lease expires, before or during the hold. It
/// gets the withdrawal inside the hold even if a learned rule for the same key
/// waits there, and the learned rule at the release.
#[tokio::test(start_paused = true)]
async fn removed_flowspec_rule_leaves_a_slow_client_inside_the_hold() {
    let mut failed = Vec::new();
    for (afi, vpn) in [
        (Afi::Ipv4, false),
        (Afi::Ipv6, false),
        (Afi::Ipv4, true),
        (Afi::Ipv6, true),
    ] {
        for learned in [
            Learned::Never,
            Learned::BeforeInjection,
            Learned::AfterRemoval,
        ] {
            for bits in 0..16 {
                let case = RemovedFlowSpec {
                    afi,
                    vpn,
                    learned,
                    private: bits & 1 != 0,
                    leased: bits & 2 != 0,
                    removed_in_hold: bits & 4 != 0,
                    spent_credit: bits & 8 != 0,
                };
                let released = (learned != Learned::Never).then(|| peer_v4(SOURCE));
                let actual = removed_flowspec_rule(case).await;
                if actual != [None, released] {
                    failed.push(format!("{case:?}: {actual:?}"));
                }
            }
        }
    }
    assert!(failed.is_empty(), "{failed:#?}");
}
