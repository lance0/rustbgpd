use super::*;
use rustbgpd_wire::{ExtendedCommunity, Ipv6ExtendedCommunity};

#[tokio::test]
async fn rfc_rule_flowspec_export_preserves_rate_set_and_ipv6_rt() {
    let (mut session, _rib_rx) = make_test_session_with_rib(65_001, 65_002);
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    let mut negotiated = negotiated_session(65_002, false);
    negotiated.negotiated_families = vec![(Afi::Ipv6, Safi::FlowSpec)];
    install_test_negotiated_session(&mut session, negotiated);

    let rates = [
        ExtendedCommunity::new(0x8006_0000_3f80_0000),
        ExtendedCommunity::new(0x8006_0000_4000_0000),
    ];
    let mut raw = [0; 20];
    raw[1] = 0x0d;
    raw[2..18].copy_from_slice(&"2001:db8::42".parse::<Ipv6Addr>().unwrap().octets());
    raw[18..].copy_from_slice(&[0x12, 0x34]);
    let redirect = Ipv6ExtendedCommunity::new(raw);
    // The second export models a policy removing only the first rate.
    for retained in [&rates[..], &rates[1..]] {
        let mut route = make_flowspec_route();
        route.afi = Afi::Ipv6;
        route.origin_type = rustbgpd_rib::RouteOrigin::Local;
        route.peer = PeerId::LOCAL;
        route.rule.components = vec![FlowSpecComponent::DestinationPrefix(FlowSpecPrefix::V6(
            Ipv6PrefixOffset {
                prefix: Ipv6Prefix::new("2001:db8::".parse().unwrap(), 64),
                offset: 0,
            },
        ))];
        let expected = [
            PathAttribute::ExtendedCommunities(retained.to_vec()),
            PathAttribute::Ipv6ExtendedCommunities(vec![redirect]),
        ];
        AttrSet::edit(&mut route.attributes, |attrs| {
            attrs.push(PathAttribute::AsPath(AsPath { segments: vec![] }));
            attrs.extend_from_slice(&expected);
        });
        session.send_route_update(OutboundRouteUpdate {
            exact_export_snapshot: Some(session.publish_export_profile()),
            flowspec_announce: vec![route],
            ..empty_outbound_update()
        });
        let raw = tokio::time::timeout(
            Duration::from_secs(1),
            read_single_raw_bgp_message(&mut server),
        )
        .await
        .expect("missing FlowSpec UPDATE");
        let mut buf = Bytes::from(raw);
        let Message::Update(update) =
            rustbgpd_wire::decode_message(&mut buf, rustbgpd_wire::MAX_MESSAGE_LEN).unwrap()
        else {
            panic!("expected UPDATE");
        };
        let parsed = update.parse(true, false, &[]).unwrap();
        assert!(parsed.attributes.iter().any(|attr| matches!(
            attr,
            PathAttribute::MpReachNlri(mp)
                if mp.afi == Afi::Ipv6 && mp.safi == Safi::FlowSpec && mp.flowspec_announced.len() == 1
        )));
        for (code, attribute) in [16, 25].into_iter().zip(&expected) {
            assert_eq!(
                parsed
                    .attributes
                    .iter()
                    .find(|attr| attr.type_code() == code),
                Some(attribute)
            );
        }
    }
}
