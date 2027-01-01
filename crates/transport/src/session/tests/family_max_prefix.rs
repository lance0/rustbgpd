//! Non-unicast per-family max-prefix bounds (`max_prefixes_<family>`).

use super::max_prefix::{counter_value, mode_config, mode_runtime_update, notifying_session};
use super::*;
use crate::config::{MaxPrefixAction, PrefixLimitFamily};
use rustbgpd_wire::{
    EthernetSegmentIdentifier, EthernetTagId, EvpnMacIp, EvpnRoute, LabeledNlri, LabeledNlriEntry,
    MacAddress, MplsLabel, RtcNlri, VpnNlriEntry,
};

mod block_receiver;

fn family_next_hop(family: PrefixLimitFamily) -> IpAddr {
    match family.afi_safi() {
        (_, Safi::FlowSpec) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        (Afi::Ipv6, _) => IpAddr::V6("2001:db8::2".parse().unwrap()),
        _ => IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
    }
}

fn family_vpn_nlri(afi: Afi, index: u8, labels: bool) -> VpnNlri {
    VpnNlri {
        labels: if labels {
            vec![MplsLabelEntry::try_new(100, 0, true).unwrap()]
        } else {
            vec![]
        },
        route_distinguisher: RouteDistinguisher([0, 0, 0xfd, 0xe8, 0, 0, 0, 7]),
        prefix: match afi {
            Afi::Ipv6 => {
                VpnPrefix::v6(format!("2001:db8:{index:x}::").parse().unwrap(), 64).unwrap()
            }
            _ => VpnPrefix::v4(Ipv4Addr::new(10, index, 0, 0), 24).unwrap(),
        },
    }
}

fn family_labeled_nlri(afi: Afi, index: u8, labels: bool) -> LabeledNlri {
    LabeledNlri {
        labels: if labels {
            vec![MplsLabelEntry::try_new(200, 0, true).unwrap()]
        } else {
            vec![]
        },
        prefix: match afi {
            Afi::Ipv6 => Prefix::V6(v6_prefix(u16::from(index))),
            _ => Prefix::V4(v4_prefix(index)),
        },
    }
}

fn family_evpn_route(index: u8) -> EvpnRoute {
    EvpnRoute::MacIp(EvpnMacIp {
        rd: RouteDistinguisher([0, 0, 0xfd, 0xe8, 0, 0, 0, 100]),
        esi: EthernetSegmentIdentifier::ZERO,
        ethernet_tag: EthernetTagId(100),
        mac: MacAddress([0x02, 0x00, 0x00, 0xaa, 0xbb, index]),
        ip: None,
        label1: MplsLabel::new(10_000),
        label2: None,
    })
}

fn family_flowspec_rule(index: u8) -> FlowSpecRule {
    FlowSpecRule {
        components: vec![FlowSpecComponent::IpProtocol(vec![NumericMatch {
            end_of_list: true,
            and_bit: false,
            lt: false,
            gt: false,
            eq: true,
            value: u64::from(index),
        }])],
    }
}

fn family_bgpls_nlri(safi: Safi, index: u8) -> BgpLsNlri {
    let mut nlri = make_bgpls_route(index).nlri;
    if safi == Safi::BgpLsVpn {
        nlri.route_distinguisher = Some([0, 0, 0xfd, 0xe8, 0, 0, 0, 7]);
    }
    nlri
}

fn family_rtc_nlri(index: u8) -> RtcNlri {
    RtcNlri::new(65002, 0x0002_fdea_0000_0000 | u64::from(index), 96).unwrap()
}

/// One UPDATE announcing and withdrawing `(index, path_id)` routes of one
/// family.
fn family_update(
    family: PrefixLimitFamily,
    announce: &[(u8, u32)],
    withdraw: &[(u8, u32)],
    add_path: bool,
) -> UpdateMessage {
    let (afi, safi) = family.afi_safi();
    let mut reach = empty_nonunicast_reach(afi, safi, family_next_hop(family));
    let mut unreach = empty_nonunicast_unreach(afi, safi);
    for &(index, path_id) in announce {
        match safi {
            Safi::MplsVpn => reach.vpn_announced.push(VpnNlriEntry {
                path_id,
                nlri: family_vpn_nlri(afi, index, true),
            }),
            Safi::LabeledUnicast => reach.labeled_announced.push(LabeledNlriEntry {
                path_id,
                nlri: family_labeled_nlri(afi, index, true),
            }),
            Safi::Evpn => reach.evpn_announced.push(family_evpn_route(index)),
            Safi::FlowSpec => reach.flowspec_announced.push(family_flowspec_rule(index)),
            Safi::RtConstrain => reach.rtc_announced.push(family_rtc_nlri(index)),
            Safi::BgpLs | Safi::BgpLsVpn => {
                reach.bgpls_announced.push(family_bgpls_nlri(safi, index));
            }
            _ => unreachable!("fixture covers the bounded families"),
        }
    }
    for &(index, path_id) in withdraw {
        match safi {
            Safi::MplsVpn => unreach.vpn_withdrawn.push(VpnNlriEntry {
                path_id,
                nlri: family_vpn_nlri(afi, index, false),
            }),
            Safi::LabeledUnicast => unreach.labeled_withdrawn.push(LabeledNlriEntry {
                path_id,
                nlri: family_labeled_nlri(afi, index, false),
            }),
            Safi::Evpn => unreach.evpn_withdrawn.push(family_evpn_route(index)),
            Safi::FlowSpec => unreach.flowspec_withdrawn.push(family_flowspec_rule(index)),
            Safi::RtConstrain => unreach.rtc_withdrawn.push(family_rtc_nlri(index)),
            Safi::BgpLs | Safi::BgpLsVpn => {
                unreach.bgpls_withdrawn.push(family_bgpls_nlri(safi, index));
            }
            _ => unreachable!("fixture covers the bounded families"),
        }
    }
    let mut attrs = nonunicast_accepted_attrs();
    if !announce.is_empty() {
        attrs.push(PathAttribute::MpReachNlri(Box::new(reach)));
    }
    if !withdraw.is_empty() {
        attrs.push(PathAttribute::MpUnreachNlri(Box::new(unreach)));
    }
    UpdateMessage::build(&[], &[], &attrs, true, add_path, Ipv4UnicastMode::Body)
}

fn announce(family: PrefixLimitFamily, indexes: &[u8]) -> UpdateMessage {
    let routes: Vec<_> = indexes.iter().map(|&index| (index, 0)).collect();
    family_update(family, &routes, &[], false)
}

/// Negotiate exactly `family` (with route refresh, optionally Add-Path).
fn install_family_session(session: &mut PeerSession, family: PrefixLimitFamily, add_path: bool) {
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![family.afi_safi()];
    negotiated.peer_route_refresh = true;
    negotiated.peer_enhanced_route_refresh = true;
    if add_path {
        negotiated
            .add_path_families
            .insert(family.afi_safi(), AddPathMode::Both);
    }
    install_test_negotiated_session(session, negotiated);
}

fn family_config(
    family: PrefixLimitFamily,
    bound: u32,
    action: MaxPrefixAction,
) -> TransportConfig {
    let mut config = mode_config(action);
    config.max_prefixes_family.0[family as usize] = Some(bound);
    config
}

/// Announced non-unicast routes the RIB received, across every family
/// delivery shape.
fn drain_delivered_announcements(rib_rx: &mut mpsc::Receiver<RibUpdate>) -> usize {
    let mut delivered = 0;
    while let Ok(update) = rib_rx.try_recv() {
        delivered += match update {
            RibUpdate::RoutesReceived {
                flowspec_announced,
                evpn_announced,
                ..
            } => flowspec_announced.len() + evpn_announced.len(),
            RibUpdate::VpnRoutesReceived { announced, .. } => announced.len(),
            RibUpdate::LabeledRoutesReceived { announced, .. } => announced.len(),
            RibUpdate::RtcRoutesReceived { announced, .. } => announced.len(),
            RibUpdate::BgpLsRoutesReceived { announced, .. } => announced.len(),
            _ => 0,
        };
    }
    delivered
}

fn family_usage(session: &PeerSession, family: PrefixLimitFamily) -> usize {
    session
        .max_prefix_scope_usage(MaxPrefixScope::Family(family))
        .0
}

/// Mutant: dropping the per-family check keeps every session up past its
/// bound; counting a family into another family's bound, or encoding the wrong
/// AFI/SAFI/bound, corrupts the RFC 4486 Cease data; skipping the per-family
/// counter reset leaves usage after teardown.
#[tokio::test]
async fn family_limit_shutdown_sends_cease_with_family_afi_safi_and_bound() {
    for family in PrefixLimitFamily::ALL {
        let config = family_config(family, 2, MaxPrefixAction::Shutdown);
        let (mut session, mut rib_rx, mut notify_rx, mut server) = notifying_session(config).await;
        install_family_session(&mut session, family, false);

        session.process_update(announce(family, &[1, 2])).await;
        assert!(session.read_half.is_some(), "{family:?} at its bound");
        assert_eq!(family_usage(&session, family), 2, "{family:?}");
        assert_eq!(drain_delivered_announcements(&mut rib_rx), 2, "{family:?}");

        session.process_update(announce(family, &[3])).await;
        assert!(session.read_half.is_none(), "{family:?} over its bound");
        let (afi, safi) = family.afi_safi();
        assert!(
            matches!(
                notify_rx.try_recv(),
                Ok(SessionNotification::MaxPrefixExceeded {
                    count: 3,
                    bound: 2,
                    family: Some(tripped),
                    received: false,
                    path_limit: false,
                    ..
                }) if tripped == (afi, safi)
            ),
            "{family:?}: the manager latch names the family"
        );
        let notif = read_until_notification(&mut server).await;
        assert_eq!(notif.code, NotificationCode::Cease, "{family:?}");
        assert_eq!(notif.subcode, cease_subcode::MAX_PREFIXES, "{family:?}");
        assert_eq!(
            notif.data.as_ref(),
            max_prefix_cease_data(afi, safi, 2).as_slice(),
            "{family:?}: Cease/1 data carries AFI, SAFI, and the bound"
        );
        assert_eq!(family_usage(&session, family), 0, "{family:?} reset");
    }
}

/// Mutant: charging every family to one counter trips a family whose own
/// bound was never reached.
#[tokio::test]
async fn family_limits_do_not_share_budget_across_families() {
    // VPNv4 and VPNv6 share `known_vpn`; FlowSpec v4/v6 share
    // `known_flowspec`; labeled v4/v6 share `known_labeled`.
    for (bounded, other) in [
        (
            PrefixLimitFamily::LinkState,
            PrefixLimitFamily::LinkStateVpn,
        ),
        (
            PrefixLimitFamily::LinkStateVpn,
            PrefixLimitFamily::LinkState,
        ),
        (PrefixLimitFamily::L3vpnIpv4, PrefixLimitFamily::L3vpnIpv6),
        (
            PrefixLimitFamily::Ipv4LabeledUnicast,
            PrefixLimitFamily::Ipv6LabeledUnicast,
        ),
        (
            PrefixLimitFamily::Ipv6Flowspec,
            PrefixLimitFamily::Ipv4Flowspec,
        ),
    ] {
        let config = family_config(bounded, 1, MaxPrefixAction::Shutdown);
        let (mut session, _rib_rx, _notify_rx, _server) = notifying_session(config).await;
        let mut negotiated = negotiated_session(65002, false);
        negotiated.negotiated_families = vec![bounded.afi_safi(), other.afi_safi()];
        install_test_negotiated_session(&mut session, negotiated);

        session.process_update(announce(other, &[1, 2, 3])).await;
        session.process_update(announce(bounded, &[1])).await;
        assert!(
            session.read_half.is_some(),
            "{other:?} must not use {bounded:?}"
        );
        assert_eq!(family_usage(&session, bounded), 1);
        assert_eq!(family_usage(&session, other), 3);
        assert_eq!(
            session.known_prefix_count(),
            4,
            "aggregate still counts all"
        );
    }
}

/// Mutant: tearing down under `warning`, or dropping the per-scope latch,
/// breaks the alive/once assertions; a missing family scope label leaves the
/// counter absent.
#[tokio::test]
async fn family_limit_warning_reports_once_and_keeps_accepting() {
    for family in PrefixLimitFamily::ALL {
        let config = family_config(family, 2, MaxPrefixAction::Warning);
        let (mut session, mut rib_rx, mut notify_rx, _server) = notifying_session(config).await;
        install_family_session(&mut session, family, false);

        session.process_update(announce(family, &[1])).await;
        assert!(notify_rx.try_recv().is_err(), "{family:?} below the bound");
        session.process_update(announce(family, &[2, 3])).await;
        assert!(
            session.read_half.is_some(),
            "{family:?} warning never tears down"
        );
        assert_eq!(
            family_usage(&session, family),
            3,
            "{family:?} keeps accepting"
        );
        assert_eq!(drain_delivered_announcements(&mut rib_rx), 3, "{family:?}");
        assert!(
            matches!(
                notify_rx.try_recv(),
                Ok(SessionNotification::MaxPrefixWarning { family: label, stage: "accepted", usage: 3, bound: 2, .. })
                    if label == family.label()
            ),
            "{family:?}"
        );
        session.process_update(announce(family, &[4])).await;
        assert!(
            notify_rx.try_recv().is_err(),
            "{family:?} warns once per crossing"
        );
        assert_eq!(
            counter_value(
                &session.metrics,
                "bgp_max_prefix_warning_total",
                &session.peer_label,
                family.label()
            ),
            Some(1.0),
            "{family:?}"
        );
    }
}

#[tokio::test]
async fn linkstate_vpn_counts_distinct_rds_and_admits_replay_after_withdrawal() {
    let family = PrefixLimitFamily::LinkStateVpn;
    let (afi, safi) = family.afi_safi();
    let mut second = family_bgpls_nlri(safi, 1);
    second.route_distinguisher = Some([0, 0, 0xfd, 0xe8, 0, 0, 0, 8]);
    let mut reach = empty_nonunicast_reach(afi, safi, family_next_hop(family));
    reach.bgpls_announced.push(second.clone());
    let mut attrs = nonunicast_accepted_attrs();
    attrs.push(PathAttribute::MpReachNlri(Box::new(reach)));
    let announce_second =
        || UpdateMessage::build(&[], &[], &attrs, true, false, Ipv4UnicastMode::Body);

    for bound in [1, 2] {
        let config = family_config(family, bound, MaxPrefixAction::Block);
        let (mut session, mut rx, _notify, _wire) = notifying_session(config).await;
        install_family_session(&mut session, family, false);
        session.process_update(announce(family, &[1])).await;
        assert_eq!(drain_delivered_announcements(&mut rx), 1);

        // Same object, RD 65000:8 instead of 65000:7. This is not a replacement.
        session.process_update(announce_second()).await;
        assert_eq!(family_usage(&session, family), bound as usize);
        if bound == 1 {
            assert_eq!(drain_delivered_announcements(&mut rx), 0);
            session
                .process_update(family_update(family, &[], &[(1, 0)], false))
                .await;
            assert_eq!(family_usage(&session, family), 0);
            assert_eq!(drain_delivered_announcements(&mut rx), 0);
            session.process_update(announce_second()).await;
            assert_eq!(family_usage(&session, family), 1);
        }
        let RibUpdate::BgpLsRoutesReceived { announced, .. } = rx.try_recv().unwrap() else {
            panic!("expected the second RD to reach the RIB");
        };
        assert_eq!(announced.len(), 1);
        assert_eq!(announced[0].nlri, second);
    }
}

#[tokio::test]
async fn linkstate_refresh_frees_only_the_swept_safis_slots() {
    let plain = PrefixLimitFamily::LinkState;
    let vpn = PrefixLimitFamily::LinkStateVpn;
    let mut config = family_config(plain, 1, MaxPrefixAction::Block);
    config.max_prefixes_family.0[vpn as usize] = Some(1);
    let (mut session, mut rx, _notify, _wire) = notifying_session(config).await;
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![plain.afi_safi(), vpn.afi_safi()];
    install_test_negotiated_session(&mut session, negotiated);
    for family in [plain, vpn] {
        session.process_update(announce(family, &[1, 2])).await;
        assert_eq!(drain_delivered_announcements(&mut rx), 1);
    }
    session.begin_refresh_accounting(Afi::BgpLs, Safi::BgpLsVpn);
    session.end_refresh_accounting(Afi::BgpLs, Safi::BgpLsVpn);
    assert_eq!(family_usage(&session, plain), 1);
    assert_eq!(family_usage(&session, vpn), 0);
    session.process_update(announce(plain, &[2])).await;
    assert_eq!(drain_delivered_announcements(&mut rx), 0);
    session.process_update(announce(vpn, &[2])).await;
    assert_eq!(drain_delivered_announcements(&mut rx), 1);
    assert_eq!(session.known_prefix_count(), 2);
}

fn enable_replay(session: &mut PeerSession, family: PrefixLimitFamily) {
    let (afi, safi) = family.afi_safi();
    session.config.peer.graceful_restart = true;
    let n = Arc::make_mut(session.negotiated.as_mut().unwrap());
    n.peer_restart_state = true;
    n.peer_gr_capable = true;
    n.peer_gr_families
        .push(rustbgpd_wire::GracefulRestartFamily {
            afi,
            safi,
            forwarding_preserved: true,
        });
}

#[tokio::test]
async fn gr_replay_flowspec_deny_withdraws_only_before_family_eor() {
    let family = PrefixLimitFamily::Ipv4Flowspec;
    let (mut session, mut rx) = make_test_session_with_rib(65001, 65002);
    install_family_session(&mut session, family, false);
    enable_replay(&mut session, family);
    session.install_import_policy(Some(PolicyChain::new(vec![Policy {
        entries: vec![],
        default_action: PolicyAction::Deny,
    }])));
    session.process_update(announce(family, &[2])).await;
    let RibUpdate::RoutesReceived {
        flowspec_withdrawn, ..
    } = rx.try_recv().unwrap()
    else {
        panic!("expected a FlowSpec withdrawal");
    };
    assert_eq!(
        flowspec_withdrawn,
        [FlowSpecKey {
            afi: Afi::Ipv4,
            rd: None,
            rule: family_flowspec_rule(2),
        }]
    );
    session.received_eor_families.insert(family.afi_safi());
    session.process_update(announce(family, &[2])).await;
    assert!(matches!(
        rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
}

#[tokio::test]
async fn gr_replay_family_block_withdraws_the_unadmitted_key_once() {
    let family = PrefixLimitFamily::Ipv4Flowspec;
    let config = family_config(family, 1, MaxPrefixAction::Block);
    let (mut session, mut rx, _notify, _wire) = notifying_session(config).await;
    install_family_session(&mut session, family, false);
    enable_replay(&mut session, family);
    session.process_update(announce(family, &[1, 2, 2])).await;
    let RibUpdate::RoutesReceived {
        flowspec_announced,
        flowspec_withdrawn,
        ..
    } = rx.try_recv().unwrap()
    else {
        panic!("expected FlowSpec delivery");
    };
    assert_eq!(flowspec_announced.len(), 1);
    assert_eq!(family_usage(&session, family), 1);
    assert_eq!(
        flowspec_withdrawn,
        [FlowSpecKey {
            afi: Afi::Ipv4,
            rd: None,
            rule: family_flowspec_rule(2),
        }]
    );
}

/// `warning` let a path past `receive_max`. Switching to `shutdown` closes the
/// session for it, in every family but unicast (tested with its own limits).
#[tokio::test]
async fn switching_to_shutdown_enforces_the_path_limit_of_vpn_and_labeled_families() {
    for family in PrefixLimitFamily::ALL {
        if !matches!(family.afi_safi().1, Safi::MplsVpn | Safi::LabeledUnicast) {
            continue;
        }
        for paths in [1, 2] {
            let config = mode_config(MaxPrefixAction::Warning);
            let (mut session, _rx, mut notify, _wire) = notifying_session(config).await;
            install_family_session(&mut session, family, true);
            session.config.peer.paths_limit_receive_max = 1;
            let announced: Vec<_> = (1..=paths).map(|path_id| (1, path_id)).collect();
            session
                .process_update(family_update(family, &announced, &[], true))
                .await;
            let update = mode_runtime_update(&session, None, MaxPrefixAction::Shutdown);
            let (reply, done) = oneshot::channel();
            let _ = session
                .handle_command(PeerCommand::UpdateRuntimeConfig {
                    refusable: true,
                    config: Box::new(update),
                    ticket: crate::CommandTicket::default(),
                    reply,
                })
                .await;
            done.await.unwrap().unwrap();
            let stopped = notify.try_recv();
            if paths == 1 {
                assert!(stopped.is_err(), "{family:?} is within the limit");
                continue;
            }
            let Ok(SessionNotification::MaxPrefixExceeded {
                family: over,
                path_limit,
                ..
            }) = stopped
            else {
                panic!("{family:?} is over the limit");
            };
            assert_eq!((over, path_limit), (Some(family.afi_safi()), true));
        }
    }
}

/// `block` withheld a path that `warning` lets in. These families keep no
/// routes, so the peer is asked for the family.
#[tokio::test]
async fn leaving_block_asks_for_withheld_vpn_and_labeled_paths() {
    for family in PrefixLimitFamily::ALL {
        let (afi, safi) = family.afi_safi();
        if !matches!(safi, Safi::MplsVpn | Safi::LabeledUnicast) {
            continue;
        }
        for (paths, receive_max, asks) in [(1, 1, false), (2, 1, true), (2, 0, false)] {
            let config = mode_config(MaxPrefixAction::Block);
            let (mut session, _rx, _notify, _wire) = notifying_session(config).await;
            install_family_session(&mut session, family, true);
            session.config.peer.paths_limit_receive_max = receive_max;
            let (priority, mut frames) = mpsc::unbounded_channel();
            session.writer_priority_tx = Some(priority);
            session.writer_refresh_pending = Some(super::writer::RefreshPending::default());
            let announced: Vec<_> = (1..=paths).map(|path_id| (1, path_id)).collect();
            session
                .process_update(family_update(family, &announced, &[], true))
                .await;
            for _repeat in 0..2 {
                let update = mode_runtime_update(&session, None, MaxPrefixAction::Warning);
                let (reply, done) = oneshot::channel();
                let _ = session
                    .handle_command(PeerCommand::UpdateRuntimeConfig {
                        refusable: true,
                        config: Box::new(update),
                        ticket: crate::CommandTicket::default(),
                        reply,
                    })
                    .await;
                done.await.unwrap().unwrap();
            }
            let asked: Vec<_> = std::iter::from_fn(|| frames.try_recv().ok())
                .map(|frame| frame[19..23].to_vec())
                .collect();
            let request = vec![0, u8::try_from(afi as u16).unwrap(), 0, safi as u8];
            let expected = if asks { vec![request] } else { vec![] };
            assert_eq!(asked, expected, "{family:?} {paths} of {receive_max}");
        }
    }
}

#[tokio::test]
async fn gr_replay_vpn_path_block_preserves_the_admitted_sibling() {
    let family = PrefixLimitFamily::L3vpnIpv4;
    let config = mode_config(MaxPrefixAction::Block);
    let (mut session, mut rx, _notify, _wire) = notifying_session(config).await;
    install_family_session(&mut session, family, true);
    enable_replay(&mut session, family);
    session.config.peer.paths_limit_receive_max = 1;
    session
        .process_update(family_update(family, &[(1, 1), (1, 2)], &[], true))
        .await;
    let RibUpdate::VpnRoutesReceived {
        announced,
        withdrawn,
        ..
    } = rx.try_recv().unwrap()
    else {
        panic!("expected VPN delivery");
    };
    assert_eq!(announced.len(), 1);
    let mut key = announced[0].key();
    assert_eq!(key.path_id, 1);
    key.path_id = 2;
    assert_eq!(withdrawn, [key]);
}

/// Mutant: a family whose withheld keys do not reach its withdrawals keeps the
/// previous connection's stale path until End-of-RIB.
#[tokio::test]
async fn gr_replay_block_withdraws_withheld_keys_of_every_family() {
    for family in PrefixLimitFamily::ALL {
        let labeled_or_vpn = matches!(family.afi_safi().1, Safi::MplsVpn | Safi::LabeledUnicast);
        for path_cap in [false, true] {
            if path_cap && !labeled_or_vpn {
                continue;
            }
            let config = if path_cap {
                mode_config(MaxPrefixAction::Block)
            } else {
                family_config(family, 1, MaxPrefixAction::Block)
            };
            let (mut session, mut rx, _notify, _wire) = notifying_session(config).await;
            install_family_session(&mut session, family, path_cap);
            enable_replay(&mut session, family);
            let update = if path_cap {
                session.config.peer.paths_limit_receive_max = 1;
                family_update(family, &[(1, 1), (1, 2)], &[], true)
            } else {
                announce(family, &[1, 2])
            };
            session.process_update(update).await;
            let counts = match rx.try_recv().unwrap() {
                RibUpdate::RoutesReceived {
                    flowspec_announced,
                    flowspec_withdrawn,
                    evpn_announced,
                    evpn_withdrawn,
                    ..
                } => (
                    flowspec_announced.len() + evpn_announced.len(),
                    flowspec_withdrawn.len() + evpn_withdrawn.len(),
                ),
                RibUpdate::VpnRoutesReceived {
                    announced,
                    withdrawn,
                    ..
                } => (announced.len(), withdrawn.len()),
                RibUpdate::LabeledRoutesReceived {
                    announced,
                    withdrawn,
                    ..
                } => (announced.len(), withdrawn.len()),
                RibUpdate::RtcRoutesReceived {
                    announced,
                    withdrawn,
                    ..
                } => (announced.len(), withdrawn.len()),
                RibUpdate::BgpLsRoutesReceived {
                    announced,
                    withdrawn,
                    ..
                } => (announced.len(), withdrawn.len()),
                _ => panic!("{family:?}: expected a route delivery"),
            };
            assert_eq!(counts, (1, 1), "{family:?} path_cap={path_cap}");
        }
    }
}

/// Mutant: skipping the family admission seam installs the over-limit route
/// (usage 3, delivered to the RIB); blocking already-accepted identities drops
/// the attribute change; never ending the episode sends no ROUTE-REFRESH.
#[tokio::test]
async fn family_limit_block_withholds_net_new_routes_without_reset() {
    for family in PrefixLimitFamily::ALL {
        let config = family_config(family, 2, MaxPrefixAction::Block);
        let (mut session, mut rib_rx, mut notify_rx, mut server) = notifying_session(config).await;
        install_family_session(&mut session, family, false);
        let scope = MaxPrefixScope::Family(family);

        session.process_update(announce(family, &[1, 2])).await;
        assert_eq!(drain_delivered_announcements(&mut rib_rx), 2, "{family:?}");

        // Net-new third route is withheld; an attribute refresh of an
        // accepted route in the same UPDATE still passes.
        session.process_update(announce(family, &[1, 3])).await;
        assert_eq!(family_usage(&session, family), 2, "{family:?} withheld");
        assert_eq!(
            drain_delivered_announcements(&mut rib_rx),
            1,
            "{family:?}: only the accepted identity reaches the RIB"
        );
        assert!(session.read_half.is_some(), "{family:?} block never resets");
        assert!(
            notify_rx.try_recv().is_err(),
            "{family:?} block never latches"
        );
        assert!(session.max_prefix_scope_blocking(scope), "{family:?}");
        assert_max_prefix_gauge(
            &session,
            "bgp_max_prefix_blocking",
            family.label(),
            Some(1.0),
        );
        assert_eq!(
            counter_value(
                &session.metrics,
                "bgp_max_prefix_blocked_total",
                &session.peer_label,
                family.label()
            ),
            Some(1.0),
            "{family:?}"
        );

        // A withdrawal frees the slot: the episode ends with one refresh for
        // this family and the replayed route is admitted.
        session
            .process_update(family_update(family, &[], &[(1, 0)], false))
            .await;
        assert!(!session.max_prefix_scope_blocking(scope), "{family:?}");
        let refresh = loop {
            if let Message::RouteRefresh(rr) = read_single_bgp_message(&mut server).await {
                break rr;
            }
        };
        let (afi, safi) = family.afi_safi();
        assert_eq!(
            (refresh.afi_raw, refresh.safi_raw),
            (afi as u16, safi as u8),
            "{family:?}"
        );
        session.process_update(announce(family, &[3])).await;
        assert_eq!(
            family_usage(&session, family),
            2,
            "{family:?} replay admitted"
        );
        assert_eq!(drain_delivered_announcements(&mut rib_rx), 1, "{family:?}");
    }
}

/// Mutant: counting Add-Path paths (the aggregate's VPN/labeled rule) trips
/// the bound on the second path of one route and blocks it under `block`;
/// dropping the identity refcount releases the slot on the first withdrawal.
#[tokio::test]
async fn family_limit_counts_unique_routes_under_add_path() {
    for family in [
        PrefixLimitFamily::L3vpnIpv4,
        PrefixLimitFamily::L3vpnIpv6,
        PrefixLimitFamily::Ipv4LabeledUnicast,
        PrefixLimitFamily::Ipv6LabeledUnicast,
    ] {
        for action in [MaxPrefixAction::Shutdown, MaxPrefixAction::Block] {
            let config = family_config(family, 1, action);
            let (mut session, mut rib_rx, _notify_rx, _server) = notifying_session(config).await;
            install_family_session(&mut session, family, true);

            session
                .process_update(family_update(family, &[(1, 11), (1, 22)], &[], true))
                .await;
            assert!(session.read_half.is_some(), "{family:?} {action:?}");
            assert_eq!(family_usage(&session, family), 1, "{family:?} {action:?}");
            assert_eq!(session.known_prefix_count(), 2, "aggregate counts paths");
            assert_eq!(drain_delivered_announcements(&mut rib_rx), 2);

            session
                .process_update(family_update(family, &[], &[(1, 11)], true))
                .await;
            assert_eq!(
                family_usage(&session, family),
                1,
                "{family:?} one path left"
            );
            session
                .process_update(family_update(family, &[], &[(1, 22)], true))
                .await;
            assert_eq!(
                family_usage(&session, family),
                0,
                "{family:?} last path gone"
            );
        }
    }
}

/// Mutant: skipping the family bounds in the runtime-apply enforcement keeps
/// a quiet session above a lowered bound; leaving the removed bound's series
/// publishes a stale limit.
#[tokio::test]
async fn runtime_family_limit_lowering_enforces_and_removal_drops_series() {
    let family = PrefixLimitFamily::L2vpnEvpn;
    let config = family_config(family, 10, MaxPrefixAction::Shutdown);
    let (mut session, _rib_rx, _notify_rx, mut server) = notifying_session(config).await;
    install_family_session(&mut session, family, false);
    session.process_update(announce(family, &[1, 2, 3])).await;
    assert_max_prefix_gauge(&session, "bgp_max_prefix_limit", "l2vpn_evpn", Some(10.0));
    assert_max_prefix_gauge(&session, "bgp_max_prefix_usage", "l2vpn_evpn", Some(3.0));

    let update = |session: &PeerSession, limit: Option<u32>| {
        let mut limits = session.config.max_prefixes_family;
        limits.0[family as usize] = limit;
        crate::handle::PeerRuntimeConfigUpdate {
            max_prefixes: None,
            max_prefixes_ipv4: None,
            max_prefixes_ipv6: None,
            max_prefixes_received_ipv4: None,
            max_prefixes_received_ipv6: None,
            max_prefixes_family: limits,
            max_prefix_action: session.config.max_prefix_action,
            max_prefix_warning_percent: None,
            gr_stale_routes_time: session.config.gr_stale_routes_time,
            gr_peer_restart_time_max: session.config.gr_peer_restart_time_max,
            local_ipv6_nexthop: session.config.local_ipv6_nexthop,
            remove_private_as: session.config.remove_private_as,
            retain_pre_policy: session.config.retain_pre_policy,
        }
    };

    let (reply, _done) = oneshot::channel();
    let config = Box::new(update(&session, None));
    assert_eq!(
        session
            .handle_command(PeerCommand::UpdateRuntimeConfig {
                refusable: true,
                config,
                ticket: crate::CommandTicket::default(),
                reply
            })
            .await,
        ControlFlow::Continue(())
    );
    assert_max_prefix_gauge(&session, "bgp_max_prefix_limit", "l2vpn_evpn", None);
    assert_max_prefix_gauge(&session, "bgp_max_prefix_usage", "l2vpn_evpn", None);

    let (reply, _done) = oneshot::channel();
    let config = Box::new(update(&session, Some(2)));
    assert_eq!(
        session
            .handle_command(PeerCommand::UpdateRuntimeConfig {
                refusable: true,
                config,
                ticket: crate::CommandTicket::default(),
                reply
            })
            .await,
        ControlFlow::Continue(())
    );
    assert!(
        session.read_half.is_none(),
        "lowering below the count enforces on apply"
    );
    let notif = read_until_notification(&mut server).await;
    assert_eq!(
        notif.data.as_ref(),
        max_prefix_cease_data(Afi::L2Vpn, Safi::Evpn, 2).as_slice()
    );
}

/// Open all refresh windows together. An omitted key releases just its own
/// slot, not the same prefix or rule in the other AFI or SAFI.
#[tokio::test]
async fn simultaneous_family_blocks_recover_in_refresh_completion_order() {
    use PrefixLimitFamily::{
        Ipv4Flowspec, Ipv4LabeledUnicast, Ipv6Flowspec, Ipv6LabeledUnicast, L2vpnEvpn, L3vpnIpv4,
        L3vpnIpv6,
    };
    let families = [
        Ipv6Flowspec,
        L3vpnIpv4,
        Ipv6LabeledUnicast,
        L2vpnEvpn,
        Ipv4Flowspec,
        L3vpnIpv6,
        Ipv4LabeledUnicast,
    ];
    let mut config = mode_config(MaxPrefixAction::Block);
    for family in families {
        config.max_prefixes_family.0[family as usize] = Some(1);
    }
    let (mut session, mut rx, _notify, mut wire) = notifying_session(config).await;
    install_enhanced_refresh_session(
        &mut session,
        families
            .into_iter()
            .map(PrefixLimitFamily::afi_safi)
            .collect(),
        false,
    );
    for family in families.into_iter().rev() {
        session.process_update(announce(family, &[1, 2])).await;
        assert_eq!(drain_delivered_announcements(&mut rx), 1, "{family:?}");
        let (afi, safi) = family.afi_safi();
        buffer_route_refresh(&mut session, afi, safi, RouteRefreshSubtype::BoRR);
        session.process_read_buffer().await;
        assert!(matches!(
            rx.try_recv(),
            Ok(RibUpdate::BeginRouteRefresh { .. })
        ));
    }
    for (index, family) in families.into_iter().enumerate() {
        let (afi, safi) = family.afi_safi();
        buffer_route_refresh(&mut session, afi, safi, RouteRefreshSubtype::EoRR);
        session.process_read_buffer().await;
        assert!(matches!(
            rx.try_recv(),
            Ok(RibUpdate::EndRouteRefresh { .. })
        ));
        for (other_index, other) in families.into_iter().enumerate() {
            assert_eq!(
                family_usage(&session, other),
                usize::from(other != family),
                "{family:?} swept {other:?}"
            );
            assert_eq!(
                session.max_prefix_scope_blocking(MaxPrefixScope::Family(other)),
                other_index > index,
                "{family:?} released {other:?}"
            );
        }
        // Normal refreshes and KEEPALIVEs share the writer's priority FIFO.
        // Read through the fence before completing another family.
        session.enqueue_priority(&Message::Keepalive).unwrap();
        tokio::time::timeout(Duration::from_secs(3), async {
            let replay = loop {
                if let Message::RouteRefresh(rr) = read_single_bgp_message(&mut wire).await {
                    break rr;
                }
            };
            assert_eq!(replay.subtype(), RouteRefreshSubtype::Normal);
            assert_eq!((replay.afi_raw, replay.safi_raw), (afi as u16, safi as u8));
            let next = read_single_bgp_message(&mut wire).await;
            assert!(
                matches!(next, Message::Keepalive),
                "{family:?}: extra frame {next:?}"
            );
        })
        .await
        .expect("expected one replay followed by the keepalive");
        session.process_update(announce(family, &[2])).await;
        assert_eq!(drain_delivered_announcements(&mut rx), 1, "{family:?}");
        assert_eq!(session.known_prefix_count(), families.len());
    }
}

/// Mutant: sweeping `known_vpn` directly at `EoRR` (bypassing the per-family
/// counter) leaves VPN-IPv4 usage at 2 and trips the bound on the next route.
#[tokio::test]
async fn eorr_reconciles_family_accounting_before_later_check() {
    let family = PrefixLimitFamily::L3vpnIpv4;
    let config = family_config(family, 2, MaxPrefixAction::Shutdown);
    let (mut session, _rib_rx, _notify_rx, _server) = notifying_session(config).await;
    install_family_session(&mut session, family, false);

    session.process_update(announce(family, &[1, 2])).await;
    session.begin_refresh_accounting(Afi::Ipv4, Safi::MplsVpn);
    session.process_update(announce(family, &[1])).await;
    session.end_refresh_accounting(Afi::Ipv4, Safi::MplsVpn);
    assert_eq!(family_usage(&session, family), 1, "omitted route swept");
    assert_max_prefix_gauge(&session, "bgp_max_prefix_usage", family.label(), Some(1.0));

    session.process_update(announce(family, &[3])).await;
    assert!(
        session.read_half.is_some(),
        "the swept slot is free: two routes fit a bound of two"
    );
    assert_eq!(family_usage(&session, family), 2);
}

/// Mutant: sending bare Cease/1 under the negotiated N-bit lets the peer keep
/// the over-limit routes as stale; dropping the encapsulated RFC 4486 data
/// loses the family that tripped.
#[tokio::test]
async fn family_limit_under_notification_gr_sends_hard_reset_wrapping_cease_data() {
    let mut peer_config = PeerConfig::new(65001, 65002, Ipv4Addr::new(10, 0, 0, 1));
    peer_config.connect_retry_secs = 1;
    peer_config.families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::L2Vpn, Safi::Evpn)];
    peer_config.graceful_restart = true;
    let mut config = TransportConfig::new(peer_config, "10.0.0.2:179".parse().unwrap());
    config.max_prefixes_family.0[PrefixLimitFamily::L2vpnEvpn as usize] = Some(1);
    let (_cmd_tx, cmd_rx) = mpsc::channel(8);
    let (rib_tx, mut rib_rx) = mpsc::channel(64);
    let mut session = PeerSession::new_with_identity_and_lifecycle(
        config,
        BgpMetrics::new(),
        cmd_rx,
        rib_tx,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        false,
        SessionIdentity::primary(81),
    );
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    session.drive_fsm(Event::ManualStart).await;
    let mut open = notification_gr_open(false);
    open.capabilities.push(Capability::MultiProtocol {
        afi: Afi::L2Vpn,
        safi: Safi::Evpn,
    });
    session.drive_fsm(Event::OpenReceived(open)).await;
    session.drive_fsm(Event::KeepaliveReceived).await;
    assert_eq!(session.fsm.state(), SessionState::Established);
    let negotiated = session.negotiated.as_ref().unwrap();
    assert!(negotiated.peer_notification_gr);
    assert!(
        negotiated
            .negotiated_families
            .contains(&(Afi::L2Vpn, Safi::Evpn))
    );
    while rib_rx.try_recv().is_ok() {}

    let family = PrefixLimitFamily::L2vpnEvpn;
    session.process_update(announce(family, &[1])).await;
    assert!(session.read_half.is_some(), "at the bound");
    session.process_update(announce(family, &[2])).await;

    let notification = read_until_notification(&mut server).await;
    assert_eq!(notification.code, NotificationCode::Cease);
    assert_eq!(notification.subcode, cease_subcode::HARD_RESET);
    // Cease (6), Maximum Number of Prefixes Reached (1), AFI 25, SAFI 70,
    // bound 1.
    assert_eq!(
        notification.data.as_ref(),
        [6, 1, 0x00, 0x19, 0x46, 0x00, 0x00, 0x00, 0x01].as_slice()
    );
    let mut down = None;
    while let Ok(update) = rib_rx.try_recv() {
        if matches!(
            update,
            RibUpdate::PeerDown { .. } | RibUpdate::PeerGracefulRestart { .. }
        ) {
            down = Some(update);
        }
    }
    assert!(
        matches!(down, Some(RibUpdate::PeerDown { .. })),
        "Hard Reset must not retain the over-limit routes through GR"
    );
}

/// Mutant: leaving RFC 7606 treat-as-withdraw outside the family accounting
/// keeps EVPN usage at the bound, so the block episode never ends and the
/// family is never refreshed.
#[tokio::test]
async fn evpn_treat_as_withdraw_releases_family_slots_and_ends_block() {
    let family = PrefixLimitFamily::L2vpnEvpn;
    let config = family_config(family, 2, MaxPrefixAction::Block);
    let (mut session, mut rib_rx, _notify_rx, mut server) = notifying_session(config).await;
    install_family_session(&mut session, family, false);
    let scope = MaxPrefixScope::Family(family);
    let good = make_smet_route(0xf2).route;
    let sibling = EvpnRoute::Imet(rustbgpd_wire::EvpnImet {
        rd: "65000:100".parse().unwrap(),
        ethernet_tag: EthernetTagId(100),
        originator_ip: "192.0.2.10".parse().unwrap(),
    });

    session
        .process_update(smet_update(vec![good, sibling.clone()]))
        .await;
    assert_eq!(family_usage(&session, family), 2);
    session.process_update(announce(family, &[3])).await;
    assert!(
        session.max_prefix_scope_blocking(scope),
        "third route withheld"
    );
    rfc7606_drain(&mut rib_rx);

    // IPv6 (S,G) flags 0xf1 are invalid: the whole UPDATE is treated as a
    // withdrawal of both previously accepted keys.
    session
        .process_update(smet_update(vec![make_smet_route(0xf1).route, sibling]))
        .await;
    assert_single_malformed_disposition(&session, "treat_as_withdraw");
    assert_eq!(session.fsm.state(), SessionState::Established);
    assert_eq!(family_usage(&session, family), 0, "both slots released");
    assert_max_prefix_gauge(&session, "bgp_max_prefix_usage", "l2vpn_evpn", Some(0.0));
    assert!(!session.max_prefix_scope_blocking(scope), "episode ended");
    let refresh = loop {
        if let Message::RouteRefresh(rr) = read_single_bgp_message(&mut server).await {
            break rr;
        }
    };
    assert_eq!(
        (refresh.afi_raw, refresh.safi_raw),
        (Afi::L2Vpn as u16, Safi::Evpn as u8)
    );
}

/// RFC 2918: a peer that did not offer Route Refresh must not receive one.
#[tokio::test]
async fn a_new_bound_asks_only_a_refresh_capable_peer_to_reannounce() {
    let family = (Afi::Ipv4, Safi::Unicast);
    for capable in [false, true] {
        let (mut session, _rib) = make_test_session_with_rib(65001, 65002);
        let mut negotiated = negotiated_session(65002, false);
        negotiated.negotiated_families = vec![family];
        negotiated.peer_route_refresh = capable;
        install_test_negotiated_session(&mut session, negotiated);
        enter_test_fsm_established(&mut session);
        let (priority, mut frames) = mpsc::unbounded_channel();
        session.writer_priority_tx = Some(priority);
        session.writer_refresh_pending = Some(super::writer::RefreshPending::default());
        session.request_family_reannouncement(family, "received-prefix bound enabled");
        assert_eq!(frames.try_recv().is_ok(), capable);
        assert_eq!(session.fsm.state(), SessionState::Established);
    }
}
