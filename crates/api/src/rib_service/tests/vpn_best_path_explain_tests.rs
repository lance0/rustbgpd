//! `ExplainBestPath` with `rd`: VPN identity routing and response echo.

use super::*;
use rustbgpd_wire::VpnPrefix;

#[tokio::test]
async fn explain_best_path_rd_uses_vpn_command_and_echoes_rd() {
    let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 1, 0, 0), 24));
    let (tx, mut rx) = mpsc::channel(8);
    let actor = tokio::spawn(async move {
        let update = rx.recv().await.expect("vpn explain command");
        let RibUpdate::ExplainVpnBestPath { nlri_key, reply } = update else {
            panic!("rd must use the VPN best-path command");
        };
        assert_eq!(
            nlri_key.route_distinguisher,
            parse_rd("0x00020000fde80064").unwrap()
        );
        assert_eq!(
            nlri_key.prefix,
            VpnPrefix::v4(Ipv4Addr::new(10, 1, 0, 0), 24).unwrap()
        );
        reply
            .send(Some(rustbgpd_rib::ExplainBestPath {
                best_aspa_invalid_hop: None,
                peer_scope: rustbgpd_rib::PeerScope::default(),
                prefix,
                best: Some(test_route(prefix, vec![PathAttribute::LocalPref(200)])),
                candidates: vec![],
                peer: None,
                orr_vantage: None,
                add_path_send_max: 0,
                best_reason: Some(rustbgpd_rib::BestPathReason::HigherLocalPref),
                best_reason_detail: "local_pref 200 > 100".to_string(),
                validation_ranking: rustbgpd_rib::ValidationRanking::Off,
            }))
            .unwrap();
    });
    let svc = RibService::new(tx);
    let resp = svc
        .explain_best_path(Request::new(proto::ExplainBestPathRequest {
            vrf: None,
            prefix: "10.1.0.0".to_string(),
            prefix_length: 24,
            peer_address: String::new(),
            rd: "0X00020000FDE80064".to_string(),
        }))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(resp.route_distinguisher, "0x00020000fde80064");
    assert_eq!(resp.prefix, "10.1.0.0");
    assert_eq!(resp.prefix_length, 24);
    assert_eq!(resp.best_reason, "higher_local_pref");
    actor.await.unwrap();
}

#[tokio::test]
async fn explain_best_path_rd_rejects_peer_scope_and_bad_rd() {
    let svc = make_service();
    let err = svc
        .explain_best_path(Request::new(proto::ExplainBestPathRequest {
            rd: "65000:1".to_string(),
            peer_address: "192.0.2.1".to_string(),
            ..explain_best_path_request()
        }))
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::InvalidArgument);
    let err = svc
        .explain_best_path(Request::new(proto::ExplainBestPathRequest {
            rd: "bad".to_string(),
            ..explain_best_path_request()
        }))
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::InvalidArgument);
}
