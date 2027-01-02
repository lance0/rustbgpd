use super::*;
use crate::injection_service::vpn_flowspec_validation_tests::reject_add_modes;
use proto::AddressFamily::{Ipv4Flowspec, Ipv6Flowspec, L3vpnIpv4Flowspec, L3vpnIpv6Flowspec};
use rustbgpd_policy::{Policy, PolicyAction, PolicyChain, PolicyStatement, RouteModifications};

fn rule(family: proto::AddressFamily, terms: &[(u32, &str)]) -> proto::AddFlowSpecRequest {
    let mut components = vec![proto::FlowSpecComponent {
        r#type: 1,
        prefix: if matches!(family, Ipv6Flowspec | L3vpnIpv6Flowspec) {
            "2001:db8::/64".into()
        } else {
            "192.0.2.0/24".into()
        },
        ..Default::default()
    }];
    components.extend(terms.iter().map(|&(kind, value)| proto::FlowSpecComponent {
        r#type: kind,
        value: value.into(),
        ..Default::default()
    }));
    let mut request = proto::AddFlowSpecRequest {
        afi_safi: family as i32,
        components,
        ..Default::default()
    };
    if matches!(family, L3vpnIpv4Flowspec | L3vpnIpv6Flowspec) {
        request.rd = "65000:1".into();
        request.route_targets.push("65000:100".into());
    }
    request
}

// A stripped constraint would enqueue a broader rule for retention and export.
async fn refuse(family: proto::AddressFamily, terms: &[(u32, &str)]) {
    let (service, mut rx) = make_service_with_rx();
    reject_add_modes(&service, &rule(family, terms)).await;
    assert!(matches!(
        rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
}

#[tokio::test(start_paused = true)]
async fn rfc_rule_unknown_flowspec_constraint_never_becomes_prefix_only() {
    for family in [Ipv4Flowspec, Ipv6Flowspec] {
        build_injected_flowspec(rule(family, &[])).unwrap();
        refuse(family, &[(14, "1")]).await;
    }
}

#[tokio::test(start_paused = true)]
async fn rfc_rule_flowspec_alternatives_belong_in_one_component() {
    for family in [Ipv4Flowspec, Ipv6Flowspec] {
        let route = build_injected_flowspec(rule(family, &[(5, "80,443")])).unwrap();
        let FlowSpecComponent::DestinationPort(ports) = &route.rule.components[1] else {
            panic!("missing destination port");
        };
        assert_eq!(ports.len(), 2);
        assert_eq!((ports[0].value, ports[1].value), (80, 443));
        assert!(!ports[1].and_bit);
        refuse(family, &[(5, "80"), (5, "443")]).await;
    }
}

#[tokio::test(start_paused = true)]
async fn rfc_rule_flowspec_numeric_components_need_an_operand() {
    for (family, kind) in [(Ipv4Flowspec, 5), (Ipv6Flowspec, 5), (Ipv6Flowspec, 13)] {
        let route = build_injected_flowspec(rule(family, &[(kind, "0")])).unwrap();
        assert!(matches!(
            &route.rule.components[1],
            FlowSpecComponent::DestinationPort(values) | FlowSpecComponent::FlowLabel(values)
                if values.len() == 1 && values[0].value == 0
        ));
        for empty in ["", " \t "] {
            refuse(family, &[(kind, empty)]).await;
        }
    }
}

#[tokio::test(start_paused = true)]
async fn rfc_rule_flowspec_bitmask_components_need_a_mask() {
    for family in [Ipv4Flowspec, Ipv6Flowspec] {
        for kind in [9, 12] {
            let route = build_injected_flowspec(rule(family, &[(kind, "0x02")])).unwrap();
            assert!(matches!(
                &route.rule.components[1],
                FlowSpecComponent::TcpFlags(values) | FlowSpecComponent::Fragment(values)
                    if values.len() == 1 && values[0].value == 2
            ));
            for empty in ["", " \t "] {
                refuse(family, &[(kind, empty)]).await;
            }
        }
    }
}

fn remove_rate(rate: u64) -> PolicyChain {
    PolicyChain::new(vec![Policy {
        entries: vec![PolicyStatement {
            prefix: None,
            ge: None,
            le: None,
            action: PolicyAction::Permit,
            match_community: vec![],
            match_as_path: None,
            match_neighbor_set: None,
            match_route_type: None,
            match_evpn_route_type: None,
            match_rpki_validation: None,
            match_aspa_validation: None,
            match_as_path_length_ge: None,
            match_as_path_length_le: None,
            match_local_pref_ge: None,
            match_local_pref_le: None,
            match_med_ge: None,
            match_med_le: None,
            match_next_hop: None,
            modifications: RouteModifications {
                extended_communities_remove: vec![ExtendedCommunity::new(rate)],
                ..Default::default()
            },
        }],
        default_action: PolicyAction::Deny,
    }])
}

async fn inject_and_export(
    request: proto::AddFlowSpecRequest,
    export_policy: Option<PolicyChain>,
) -> (proto::FlowSpecRouteEntry, FlowSpecRoute) {
    let (tx, rx) = mpsc::channel(16);
    let manager = rustbgpd_rib::RibManager::new(
        rx,
        mpsc::channel(1).1,
        None,
        None,
        rustbgpd_telemetry::BgpMetrics::new(),
    );
    let service = InjectionService::new(
        tx.clone(),
        AuthTier::OperatorOnly,
        manager.injection_leases(),
    );
    let task = tokio::spawn(manager.run());
    let peer = PeerId::from_addr("192.0.2.1".parse().unwrap());
    let (outbound_tx, _outbound_rx) = mpsc::channel(16);
    tx.send(RibUpdate::SetPeerExportEncoder {
        peer,
        session_id: 0,
        encoder: Arc::new(AcceptAllEncoder),
    })
    .await
    .unwrap();
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        peer,
        session_id: 0,
        peer_asn: 65_010,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx,
        export_policy,
        sendable_families: vec![(Afi::Ipv6, rustbgpd_wire::Safi::FlowSpec)],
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
    service.add_flow_spec(Request::new(request)).await.unwrap();
    let rib = crate::rib_service::RibService::new(tx.clone());
    let mut local = list_local_flowspec(&rib).await.received_routes;
    assert_eq!(local.len(), 1);
    let (reply, result) = oneshot::channel();
    tx.send(RibUpdate::QueryAdvertisedFlowSpecRoutes {
        peer,
        filter: None,
        reply,
    })
    .await
    .unwrap();
    let mut committed = result.await.unwrap().routes;
    assert_eq!(committed.len(), 1);
    drop((service, rib, tx));
    task.await.unwrap();
    (
        local.pop().unwrap().route.unwrap(),
        committed.pop().unwrap(),
    )
}

#[tokio::test]
async fn rfc_rule_flowspec_unused_traffic_action_bits_are_raw_only() {
    let raw = 0x8007_8000_0000_0004;
    let mut request = rule(Ipv6Flowspec, &[]);
    request.extended_communities = vec![raw];
    let (local, _) = inject_and_export(request, None).await;
    assert_eq!(local.extended_communities, [raw]);
    assert_eq!(
        local.actions,
        [proto::FlowSpecAction {
            action: Some(proto::flow_spec_action::Action::TrafficAction(
                proto::FlowSpecTrafficAction {
                    sample: false,
                    terminal: false,
                }
            )),
        }]
    );
}

#[tokio::test]
async fn rfc_rule_flowspec_only_policy_selects_between_raw_rates() {
    let rates = [0x8006_0000_3f80_0000, 0x8006_0000_4000_0000];
    for (policy, expected) in [
        (None, &rates[..]),
        (Some(remove_rate(rates[0])), &rates[1..]),
    ] {
        let mut request = rule(Ipv6Flowspec, &[]);
        request.extended_communities = rates.to_vec();
        let (local, committed) = inject_and_export(request, policy).await;
        assert_eq!(local.extended_communities, rates);
        let exported: Vec<_> = committed
            .attributes
            .iter()
            .filter_map(PathAttribute::extended_communities)
            .flatten()
            .map(|ec| ec.as_u64())
            .collect();
        assert_eq!(exported, expected);
    }
}

#[tokio::test]
async fn rfc_rule_flowspec_ipv6_rt_is_not_a_direct_redirect() {
    let mut raw = [0; 20];
    raw[1] = 0x0d;
    raw[2..18].copy_from_slice(&"2001:db8::42".parse::<Ipv6Addr>().unwrap().octets());
    raw[18..].copy_from_slice(&[0x12, 0x34]);
    let mut request = rule(Ipv6Flowspec, &[]);
    request.ipv6_extended_communities = vec![raw.to_vec()];
    let (local, committed) = inject_and_export(request, None).await;
    assert_eq!(local.actions, []);
    assert_eq!(local.ipv6_extended_communities, [raw]);
    assert_eq!(committed.afi, Afi::Ipv6);
    assert_eq!(committed.rd, None);
    let redirects = committed
        .attributes
        .iter()
        .find_map(PathAttribute::ipv6_extended_communities)
        .unwrap();
    assert_eq!(redirects, [Ipv6ExtendedCommunity::new(raw)]);
}

#[tokio::test(start_paused = true)]
async fn rfc_rule_incompatible_headers_are_refused_on_all_adds() {
    for family in [
        Ipv4Flowspec,
        Ipv6Flowspec,
        L3vpnIpv4Flowspec,
        L3vpnIpv6Flowspec,
    ] {
        for transport in [4, 5, 6, 9] {
            for icmp in [7, 8] {
                let mut pair = [(transport, "2"), (icmp, "3")];
                pair.sort_unstable();
                let request = rule(family, &pair);
                let error = build_injected_flowspec(request).unwrap_err();
                assert!(error.message().contains("ICMP"), "{error}");
                refuse(family, &pair).await;
            }
        }
    }
    for (family, terms, reason) in [
        (Ipv4Flowspec, [(3, "!=6 & !=17"), (5, "80")], "port"),
        (Ipv6Flowspec, [(3, "17"), (9, "2")], "TCP flags"),
        (L3vpnIpv4Flowspec, [(3, "58"), (7, "8")], "protocol 1"),
        (L3vpnIpv6Flowspec, [(3, "1"), (8, "0")], "protocol 58"),
        (Ipv4Flowspec, [(6, "80"), (12, "0x02,0x08")], "fragment"),
        (Ipv6Flowspec, [(7, "128"), (12, "0x0a/any")], "fragment"),
        (Ipv4Flowspec, [(9, "2"), (12, "0x02 & !0x04")], "fragment"),
    ] {
        let error = build_injected_flowspec(rule(family, &terms)).unwrap_err();
        assert!(error.message().contains(reason), "{error}");
        refuse(family, &terms).await;
    }
}

#[test]
fn rfc_rule_transport_alternatives_remain_valid() {
    for (family, terms) in [
        (Ipv4Flowspec, [(3, "6, >10 & <15"), (9, "2")]),
        (Ipv6Flowspec, [(3, ">=17 & <=17"), (5, "53")]),
        (L3vpnIpv4Flowspec, [(3, "1"), (7, "8")]),
        (L3vpnIpv6Flowspec, [(3, "58"), (8, "0")]),
        (Ipv4Flowspec, [(4, "80"), (12, "0x01")]),
        (Ipv6Flowspec, [(7, "128"), (12, "0x06/any")]),
        (Ipv4Flowspec, [(9, "2"), (12, "!0x02 & !0x08")]),
    ] {
        build_injected_flowspec(rule(family, &terms)).unwrap();
    }
}

// Seed intent below the add check, as if installed before that check existed.
fn legacy_flowspec() -> (proto::AddFlowSpecRequest, FlowSpecRoute) {
    let old = rule(Ipv4Flowspec, &[(4, "443"), (7, "3")]);
    let mut route = build_injected_flowspec(rule(Ipv4Flowspec, &[])).unwrap();
    route.rule.components = parse_flowspec_components(&old.components, Afi::Ipv4).unwrap();
    (old, route)
}

#[tokio::test]
async fn rfc_rule_impossible_saved_key_still_deletes_local_but_not_received_intent() {
    use prost::Message as _;

    let rig = GuardedRig::start();
    let (old, local) = legacy_flowspec();
    let saved = proto::DeleteFlowSpecRequest {
        afi_safi: old.afi_safi,
        components: old.components,
        allow_missing: true,
        ..Default::default()
    }
    .encode_to_vec();
    let delete = || Request::new(proto::DeleteFlowSpecRequest::decode(saved.as_slice()).unwrap());

    // The same NLRI from a neighbor survives the local withdrawal.
    let source = receive_flowspec(&rig.rib_tx, local.rule.clone()).await;
    let (reply, result) = oneshot::channel();
    rig.rib_tx
        .send(RibUpdate::InjectFlowSpec {
            route: local,
            reply,
        })
        .await
        .unwrap();
    assert_eq!(result.await.unwrap().unwrap(), InjectOutcome::Created);
    for expected in [
        proto::FlowSpecDeleteOutcome::Deleted,
        proto::FlowSpecDeleteOutcome::NotPresent,
    ] {
        let response = rig
            .svc
            .delete_flow_spec(delete())
            .await
            .unwrap()
            .into_inner();
        assert_eq!(response.outcome(), expected);
    }
    let selected = list_flowspec_page(&rig.rib, proto::ListFlowSpecRequest::default())
        .await
        .unwrap();
    assert_eq!(selected.routes[0].peer_address, source.to_string());
    assert_eq!(selected.routes[0].components[1].r#type, 4);
    assert_eq!(selected.routes[0].components[2].r#type, 7);
    rig.stop().await;
}

#[tokio::test]
async fn rfc_rule_impossible_saved_key_still_deletes_owner_scoped() {
    let rig = GuardedRig::start();
    let (old, route) = legacy_flowspec();
    let (reply, result) = oneshot::channel();
    rig.rib_tx
        .send(RibUpdate::InjectLeasedFlowSpec {
            route,
            owner: "legacy".into(),
            lease_seconds: 60,
            reply,
        })
        .await
        .unwrap();
    let (outcome, _generation) = result.await.unwrap().unwrap();
    assert_eq!(outcome, InjectOutcome::Created);

    for expected in [
        proto::FlowSpecDeleteOutcome::Deleted,
        proto::FlowSpecDeleteOutcome::NotPresent,
    ] {
        let response = rig
            .svc
            .delete_flow_spec(Request::new(proto::DeleteFlowSpecRequest {
                afi_safi: old.afi_safi,
                components: old.components.clone(),
                allow_missing: true,
                owner: "legacy".into(),
                ..Default::default()
            }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(response.outcome(), expected);
    }
    rig.stop().await;
}

#[tokio::test]
async fn rfc_rule_impossible_saved_key_still_deletes_guarded() {
    let rig = GuardedRig::start();
    let (old, route) = legacy_flowspec();
    let window = rig.window("ctl").await;
    let revision = NonZeroU64::new(7).unwrap();
    let (reply, result) = oneshot::channel();
    rig.rib_tx
        .send(RibUpdate::InjectGuardedFlowSpec {
            route,
            owner: "ctl".into(),
            lease_seconds: 60,
            fence: GuardedFence {
                window: parse_window(Some(window)).unwrap(),
                revision,
            },
            reply,
        })
        .await
        .unwrap();
    let (outcome, _generation) = result.await.unwrap().unwrap();
    assert_eq!(outcome, InjectOutcome::Created);

    for expected in [
        proto::FlowSpecDeleteOutcome::Deleted,
        proto::FlowSpecDeleteOutcome::NotPresent,
    ] {
        let response = rig
            .svc
            .delete_guarded_flow_spec(Request::new(proto::DeleteGuardedFlowSpecRequest {
                afi_safi: old.afi_safi,
                components: old.components.clone(),
                owner: "ctl".into(),
                admission_revision: revision.get(),
                rd: String::new(),
            }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(response.outcome(), expected);
    }
    rig.stop().await;
}
