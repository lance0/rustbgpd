//! Send raw EVPN advertisements through the source session, RIB and client
//! encoder. Each wire fence includes every UPDATE, not only the expected key.
use super::*;

const RD: [u8; 8] = [0, 0, 0xfd, 0xe9, 0, 0, 0, 1];
const ESI: [u8; 10] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9];
const RT: [u8; 8] = [0, 2, 0xfd, 0xe9, 0, 0, 0x13, 0x88];
const VXLAN: [u8; 8] = encap(8);

const fn encap(id: u8) -> [u8; 8] {
    [3, 0x0c, 0, 0, 0, 0, 0, id]
}

fn nlri(kind: u8, fields: &[&[u8]]) -> Vec<u8> {
    let mut bytes = vec![kind, 0];
    bytes.extend(RD);
    for field in fields {
        bytes.extend_from_slice(field);
    }
    bytes[1] = u8::try_from(bytes.len() - 2).unwrap();
    bytes
}

fn mac_ip() -> Vec<u8> {
    let ip = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
    nlri(
        2,
        &[
            &[0; 10],
            &[0; 4],
            &[48, 2, 1, 2, 3, 4, 5, 128],
            &ip.octets(),
            &[0, 0x13, 0x88],
        ],
    )
}

fn reach(route: &[u8], extra: &[u8], looped: bool) -> UpdateMessage {
    let mut attrs = vec![0x40, 1, 1, 0, 0x40, 2];
    if looped {
        attrs.extend([6, 2, 1]);
        attrs.extend(LOCAL_ASN.to_be_bytes());
    } else {
        attrs.push(0);
    }
    attrs.extend([0x40, 5, 4, 0, 0, 0, 100]);
    attrs.extend_from_slice(extra);
    attrs.extend([
        0x80,
        14,
        u8::try_from(9 + route.len()).unwrap(),
        0,
        25,
        70,
        4,
    ]);
    attrs.extend(A.octets());
    attrs.push(0);
    attrs.extend_from_slice(route);
    rfc7606_update(attrs, &[])
}

fn unreach(route: &[u8]) -> UpdateMessage {
    let mut attrs = vec![0x80, 15, u8::try_from(3 + route.len()).unwrap(), 0, 25, 70];
    attrs.extend_from_slice(route);
    rfc7606_update(attrs, &[])
}

async fn reflector() -> Run {
    let mut run = Run::start(false);
    run.peer_up(A).await;
    run.peer_up(B).await;
    run
}

async fn reflect(run: &mut Run, route: &[u8], communities: &[[u8; 8]], pmsi: &[u8]) {
    let mut extra = vec![0xc0, 16, u8::try_from(8 * communities.len()).unwrap()];
    extra.extend_from_slice(communities.as_flattened());
    let ec_len = extra.len();
    extra.extend_from_slice(pmsi);
    run.receivers[0]
        .session
        .process_update(reach(route, &extra, false))
        .await;
    run.settle().await;
    let output = trace(&run.receivers[1].collect_wire().await);
    assert_eq!(output.events.len(), 1, "{output:?}");
    let events = &output.events[&nlri_key((25, 70), route)];
    let [(received, Some((attrs, next_hop)))] = events.as_slice() else {
        panic!("expected one reflected announcement: {events:?}");
    };
    assert_eq!(received, route);
    assert_eq!(next_hop, &A.octets());
    for attr in [&extra[..ec_len], pmsi] {
        if !attr.is_empty() {
            assert!(
                attrs.windows(attr.len()).any(|v| v == attr),
                "{attrs:?} missing {attr:?}"
            );
        }
    }
}

async fn live_routes(run: &mut Run) -> Vec<EvpnRibRoute> {
    let (reply, routes) = oneshot::channel();
    run.send(RibUpdate::QueryEvpnRoutes {
        filter: None,
        reply,
    })
    .await;
    routes.await.unwrap()
}

fn prefix(esi: &[u8; 10], gateway: [u8; 4]) -> Vec<u8> {
    nlri(5, &[esi, &[0; 4], &[24, 10, 58, 1, 0], &gateway, &[0; 3]])
}

#[tokio::test]
async fn rfc_family_evpn_tagged_mac_ip_preserves_both_labels_and_targets() {
    let mut run = reflector().await;
    let mac = nlri(
        2,
        &[
            &[0; 10],
            &100_u32.to_be_bytes(),
            &[48, 2, 1, 2, 3, 4, 5, 32],
            &[192, 0, 2, 42],
            &[0, 0x13, 0x88, 0, 0x13, 0x89],
        ],
    );
    let ip_rt = [0, 2, 0xfd, 0xe9, 0, 0, 0x13, 0x89];
    let router_mac = [6, 3, 2, 0x50, 0, 0, 0, 1];
    reflect(&mut run, &mac, &[RT, ip_rt, VXLAN, router_mac], &[]).await;
    let mut v6 = mac_ip();
    v6.extend([0, 0x13, 0x89]);
    v6[1] += 3;
    assert_eq!(v6[1], 52);
    reflect(&mut run, &v6, &[RT, ip_rt, VXLAN, router_mac], &[]).await;
    run.finish().await;
}

#[tokio::test]
async fn rfc_family_evpn_unsupported_multicast_routes_never_reach_clients() {
    let mut run = reflector().await;
    for kind in 7..=11 {
        let route = nlri(kind, &[&[0; 4], &[32], &A.octets()]);
        for update in [reach(&route, &[], false), unreach(&route)] {
            run.receivers[0].session.process_update(update).await;
            run.settle().await;
            assert!(live_routes(&mut run).await.is_empty());
        }
    }
    let session = &run.receivers[0].session;
    assert_eq!(session.fsm.state(), SessionState::Established);
    let samples = counter_samples(&session.metrics, "bgp_evpn_nlri_discarded_by_type_total");
    for kind in 7..=11 {
        assert!(
            samples.iter().any(|(labels, count)| {
                labels["route_type"] == kind.to_string() && (*count - 2.0).abs() < f64::EPSILON
            }),
            "{samples:?}"
        );
    }
    let output = run.finish().await;
    assert!(trace(&output.frames[&B]).events.is_empty());
}

#[tokio::test]
async fn rfc_rule_evpn_gateway_replaces_one_remote_prefix() {
    let mut run = reflector().await;
    let initial = prefix(&[0; 10], [192, 0, 2, 1]);
    let changed = prefix(&[0; 10], [192, 0, 2, 2]);
    for route in [&initial, &changed] {
        run.receivers[0]
            .session
            .process_update(reach(route, &[], false))
            .await;
        run.settle().await;
        let live = live_routes(&mut run).await;
        assert_eq!(live.len(), 1);
        assert_eq!(
            live[0].route,
            rustbgpd_wire::decode_evpn_nlri(route).unwrap()[0]
        );
    }
    // A withdrawal carrying the old payload must still remove the new one.
    run.receivers[0]
        .session
        .process_update(unreach(&initial))
        .await;
    run.settle().await;
    assert!(live_routes(&mut run).await.is_empty());
    let output = run.finish().await;
    let client = trace(&output.frames[&B]);
    assert_eq!(client.events.len(), 1);
    let events = &client.events[&nlri_key((25, 70), &initial)];
    let [(old, Some(_)), (new, Some(_)), (_, None)] = events.as_slice() else {
        panic!("expected replacement followed by one withdrawal: {events:?}");
    };
    assert_eq!(old, &initial);
    assert_eq!(new, &changed);
    assert!(client.state.is_empty());
}

#[tokio::test]
async fn rfc_rule_evpn_zero_label_overlay_indices() {
    let mut run = reflector().await;
    let esi = prefix(&ESI, [0; 4]);
    let gw = prefix(&[0; 10], [192, 0, 2, 1]);
    let router_mac = [6, 3, 2, 0x50, 0, 0, 0, 1];
    reflect(&mut run, &esi, &[RT, VXLAN], &[]).await;
    reflect(&mut run, &gw, &[RT, VXLAN], &[]).await;
    reflect(&mut run, &gw, &[RT, VXLAN, router_mac], &[]).await;
    run.finish().await;
}

/// RFC 8214 §4: a single-homed VPWS per-EVI route has an all-zero ESI.
#[tokio::test]
async fn zero_esi_per_evi_on_the_wire() {
    let mut run = reflector().await;
    let ad = nlri(1, &[&[0; 10], &100_u32.to_be_bytes(), &[0, 0x06, 0x41]]);
    for update in [reach(&ad, &[], false), unreach(&ad)] {
        run.receivers[0].session.process_update(update).await;
        run.settle().await;
    }
    let output = run.finish().await;
    let client = trace(&output.frames[&B]);
    assert_eq!(client.events.len(), 1);
    let events = &client.events[&nlri_key((25, 70), &ad)];
    let [(received, Some(_)), (_, None)] = events.as_slice() else {
        panic!("expected an announcement and its withdrawal: {events:?}");
    };
    assert_eq!(received, &ad);
}

/// RFC 9135 §9.1.1: the zero-length MAC has no usable key. Treat-as-withdraw
/// applies to its sibling, not to the existing 48-bit MAC with the same bytes.
#[tokio::test]
async fn zero_mac_sibling_on_the_wire() {
    let mut run = reflector().await;
    let mac = |len, last| {
        nlri(
            2,
            &[
                &[0; 10],
                &[0; 4],
                &[len, 2, 1, 2, 3, 4, last, 0],
                &[0, 0x06, 0x41],
            ],
        )
    };
    let original = mac(48, 5);
    let sibling = mac(48, 6);
    let mut client = WireTrace::default();
    for (update, remaining) in [
        (
            reach(&[original.as_slice(), &sibling].concat(), &[], false),
            2,
        ),
        (reach(&[mac(0, 5), sibling.clone()].concat(), &[], false), 1),
        (unreach(&original), 0),
    ] {
        run.receivers[0].session.process_update(update).await;
        assert_eq!(
            run.receivers[0].session.fsm.state(),
            SessionState::Established
        );
        run.settle().await;
        let frames = run.receivers[1].collect_wire().await;
        decode_updates(&mut client, &frames, |_, _, _| {});
        assert_eq!(client.state.len(), remaining, "{client:?}");
        if remaining == 1 {
            assert!(client.state.contains_key(&nlri_key((25, 70), &original)));
        }
    }
    assert_eq!(client.events.len(), 2);
    for route in [&original, &sibling] {
        let events = &client.events[&nlri_key((25, 70), route)];
        assert!(
            matches!(events.as_slice(), [(_, Some(_)), (_, None)]),
            "{events:?}"
        );
    }
    run.finish().await;
}

#[tokio::test]
async fn rfc_rule_evpn_per_es_label_and_encapsulation() {
    let mut run = reflector().await;
    let ad = nlri(1, &[&ESI, &[0xff; 4], &[0; 3]]);
    let second_rt = [0, 2, 0xfd, 0xe9, 0, 0, 0x13, 0x89];
    // RFC 9746: SHT 10 (label filtering) with MPLS-in-GRE; single-active
    // with default SHT on VXLAN. Neither signal belongs in the NLRI label.
    for (tunnel, flags) in [(encap(11), 0x80), (VXLAN, 1)] {
        let label = [6, 1, flags, 0, 0, 0x12, 0x34, 0x50];
        reflect(&mut run, &ad, &[RT, second_rt, tunnel, label], &[]).await;
    }
    run.finish().await;
}

#[tokio::test]
async fn rfc_rule_evpn_es_import_df_election_and_carving_time() {
    let mut run = reflector().await;
    let es = nlri(4, &[&ESI, &[32], &A.octets()]);
    let import = [6, 2, 2, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];
    let hrw_ac_df = [6, 6, 1, 0x40, 0, 0, 0, 0];
    let preference = [6, 6, 2, 0, 0, 0, 0x12, 0x34];
    let synchronized = [6, 6, 1, 0x50, 0, 0, 0, 0];
    let sct = [6, 0x0f, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc];
    for election in [hrw_ac_df, preference] {
        reflect(&mut run, &es, &[RT, import, election], &[]).await;
    }
    reflect(&mut run, &es, &[RT, import, synchronized, sct], &[]).await;
    run.finish().await;
}

#[tokio::test]
async fn rfc_rule_evpn_mac_binding_flags_and_tunnels() {
    let mut run = reflector().await;
    let mac = mac_ip();
    let mobility = [6, 0, 0, 0, 0, 0, 0, 7];
    let binding = |flags| [6, 8, flags, 0, 0, 0, 0, 0];
    let default_gateway = [3, 0x0d, 0, 0, 0, 0, 0, 0];
    let reserved = [3, 0x0d, 1, 2, 3, 4, 5, 6];
    for gateway in [default_gateway, reserved] {
        reflect(&mut run, &mac, &[RT, gateway, VXLAN], &[]).await;
    }
    // Flip only Immutable. Router and Override remain set, Sticky stays clear.
    for flags in [0x0b, 0x03] {
        reflect(&mut run, &mac, &[RT, mobility, binding(flags), VXLAN], &[]).await;
    }
    for pair in [[8, 9], [10, 11]] {
        reflect(&mut run, &mac, &[RT, encap(pair[0]), encap(pair[1])], &[]).await;
    }
    run.finish().await;
}

#[tokio::test]
async fn rfc_rule_evpn_imet_leaf_flag_and_pim_trees() {
    let mut run = reflector().await;
    let imet = nlri(3, &[&[0; 4], &[32], &A.octets()]);
    let local = rustbgpd_wire::PmsiTunnel::for_evpn_ingress_replication(5000, A.into());
    let mut encoded = Vec::new();
    local.encode(&mut encoded);
    assert_eq!(encoded[0] & 1, 0);
    // Same SSM tree with and without L, then distinct SM and BIDIR-PIM RPs.
    for (flags, kind, root, group) in [
        (0, 3, A.octets(), [232, 1, 2, 3]),
        (1, 3, A.octets(), [232, 1, 2, 3]),
        (0, 4, [192, 0, 2, 4], [239, 1, 2, 4]),
        (0, 5, [192, 0, 2, 5], [239, 1, 2, 5]),
    ] {
        let mut pmsi = vec![0xc0, 22, 13, flags, kind, 0, 0x13, 0x88];
        pmsi.extend(root);
        pmsi.extend(group);
        reflect(&mut run, &imet, &[RT, VXLAN], &pmsi).await;
    }
    let output = run.finish().await;
    assert!(trace(&output.frames[&A]).events.is_empty());
}

#[tokio::test]
async fn rfc_rule_evpn_requires_mutual_mp_capability() {
    let route = mac_ip();
    let key = rustbgpd_wire::decode_evpn_nlri(&route).unwrap()[0].key();
    for mutual in [false, true] {
        let mut config = initial_dump_config(None);
        config.peer.remote_asn = LOCAL_ASN;
        config.peer.families.push((Afi::L2Vpn, Safi::Evpn));
        let (tx, mut rx) = mpsc::channel(64);
        let mut session = initial_dump_session(config, tx);
        let (client, _server) = connected_stream_pair().await;
        session.test_install_stream(client);
        let mut capabilities = vec![
            Capability::FourOctetAs { asn: LOCAL_ASN },
            Capability::MultiProtocol {
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
            },
        ];
        if mutual {
            capabilities.push(Capability::MultiProtocol {
                afi: Afi::L2Vpn,
                safi: Safi::Evpn,
            });
        }
        session.drive_fsm(Event::ManualStart).await;
        session
            .drive_fsm(Event::OpenReceived(rustbgpd_wire::OpenMessage {
                version: 4,
                my_as: u16::try_from(LOCAL_ASN).unwrap(),
                hold_time: 90,
                bgp_identifier: A,
                capabilities,
            }))
            .await;
        session.drive_fsm(Event::KeepaliveReceived).await;
        assert_eq!(session.fsm.state(), SessionState::Established);
        rfc7606_drain(&mut rx);
        for removal in [unreach(&route), reach(&route, &[], true)] {
            for (update, announce) in [(reach(&route, &[], false), true), (removal, false)] {
                session.process_update(update).await;
                assert_eq!(session.fsm.state(), SessionState::Established);
                let mut added = Vec::new();
                let mut removed = Vec::new();
                while let Ok(msg) = rx.try_recv() {
                    if let RibUpdate::RoutesReceived {
                        evpn_announced,
                        evpn_withdrawn,
                        ..
                    } = msg
                    {
                        added.extend(evpn_announced.into_iter().map(|r| r.route.key()));
                        removed.extend(evpn_withdrawn);
                    }
                }
                assert_eq!(added, (mutual && announce).then_some(key).as_slice());
                assert_eq!(removed, (mutual && !announce).then_some(key).as_slice());
            }
        }
    }
}
