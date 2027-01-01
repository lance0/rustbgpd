//! Per-neighbor session options on the receive path.

use super::*;
use rustbgpd_telemetry::reason_labels::ImportRejectReason;

fn path_update(asns: &[u32], octet: u8, extra: &[PathAttribute]) -> UpdateMessage {
    let mut attrs = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(asns.to_vec())],
        }),
        PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
        PathAttribute::LocalPref(100),
    ];
    attrs.extend_from_slice(extra);
    UpdateMessage::build(
        &[rustbgpd_wire::Ipv4NlriEntry {
            path_id: 0,
            prefix: Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, octet), 32),
        }],
        &[],
        &attrs,
        true,
        false,
        Ipv4UnicastMode::Body,
    )
}

/// Each of our AS numbers may appear up to `allow_own_as` times. The stored
/// path is the received one, and one more occurrence is a loop as before.
#[tokio::test]
async fn allow_own_as_counts_each_of_our_ases_up_to_the_limit() {
    for (limit, local_asn, path, accepted) in [
        (None, 65001, vec![65002, 65001], false),
        (Some(1), 65001, vec![65002, 65001], true),
        (Some(1), 65001, vec![65002, 65001, 65001], false),
        (Some(1), 65001, vec![65002, 65001, 65003, 65001], false),
        (Some(3), 65001, vec![65002, 65001, 65001, 65001], true),
        (
            Some(3),
            65001,
            [vec![65002], vec![65001; 4]].concat(),
            false,
        ),
        (
            Some(10),
            65001,
            [vec![65002], vec![65001; 10]].concat(),
            true,
        ),
        (
            Some(10),
            65001,
            [vec![65002], vec![65001; 11]].concat(),
            false,
        ),
        // `local_asn` and `[global].asn` have separate counts.
        (None, 65100, vec![65002, 65100], false),
        (None, 65100, vec![65002, 65001], false),
        (Some(1), 65100, vec![65002, 65100, 65001], true),
        (Some(1), 65100, vec![65002, 65100, 65100], false),
        (Some(1), 65100, vec![65002, 65001, 65001], false),
    ] {
        let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
        session.config.peer = session.config.peer.clone().with_local_asn(local_asn);
        session.config.session_options.allow_own_as = limit;
        session.config.reject_retention_enabled = true;
        install_test_negotiated_session(&mut session, negotiated_session(65002, false));
        session.process_update(path_update(&path, 1, &[])).await;

        let rejected = session.rejected_routes.snapshot();
        let case = format!("limit {limit:?}, local_asn {local_asn}, path {path:?}");
        if accepted {
            let RibUpdate::RoutesReceived { announced, .. } = rib_rx.try_recv().expect(&case)
            else {
                panic!("{case}: expected RoutesReceived");
            };
            assert!(
                announced[0].attributes.iter().any(|attr| matches!(
                    attr,
                    PathAttribute::AsPath(stored)
                        if stored.segments == [AsPathSegment::AsSequence(path.clone())]
                )),
                "{case}: the stored path is the received one"
            );
            assert!(rejected.is_empty(), "{case}");
        } else {
            assert!(rib_rx.try_recv().is_err(), "{case}");
            assert_eq!(rejected.len(), 1, "{case}");
            assert_eq!(
                rejected[0].1.reason,
                ImportRejectReason::AsPathLoop,
                "{case}"
            );
        }
    }
}

/// An accepted route that comes back over the limit replaces nothing: the old
/// one is withdrawn.
#[tokio::test]
async fn allow_own_as_withdraws_a_route_that_goes_over_the_limit() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    session.config.session_options.allow_own_as = Some(1);
    install_test_negotiated_session(&mut session, negotiated_session(65002, false));
    session
        .process_update(path_update(&[65002, 65001], 1, &[]))
        .await;
    assert!(matches!(
        rib_rx.try_recv().unwrap(),
        RibUpdate::RoutesReceived { announced, .. } if announced.len() == 1
    ));
    session
        .process_update(path_update(&[65002, 65001, 65001], 1, &[]))
        .await;
    assert!(matches!(
        rib_rx.try_recv().unwrap(),
        RibUpdate::RoutesReceived { announced, withdrawn, .. }
            if announced.is_empty() && withdrawn.len() == 1
    ));
}

/// The reflection loop checks (RFC 4456 §8) do not depend on the option.
#[tokio::test]
async fn allow_own_as_keeps_the_reflection_loop_checks() {
    let cluster = Ipv4Addr::new(10, 0, 0, 9);
    for (extra, accepted) in [
        (vec![], true),
        (vec![PathAttribute::ClusterList(vec![cluster])], false),
        (
            vec![PathAttribute::OriginatorId(Ipv4Addr::new(10, 0, 0, 1))],
            false,
        ),
    ] {
        let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65001);
        session.config.session_options.allow_own_as = Some(10);
        session.config.cluster_id = Some(cluster);
        session.config.peer.local_router_id = Ipv4Addr::new(10, 0, 0, 1);
        session.config.reject_retention_enabled = true;
        install_test_negotiated_session(&mut session, negotiated_session(65001, false));
        session
            .process_update(path_update(&[65002, 65001], 1, &extra))
            .await;
        assert_eq!(rib_rx.try_recv().is_ok(), accepted, "{extra:?}");
        let reasons: Vec<_> = (session.rejected_routes.snapshot().iter())
            .map(|(_, entry)| entry.reason)
            .collect();
        let expected = [ImportRejectReason::RrLoop];
        assert_eq!(reasons, expected[usize::from(accepted)..], "{extra:?}");
    }
}
