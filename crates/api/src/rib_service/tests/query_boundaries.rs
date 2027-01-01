//! Focused coverage for API RIB projection branches that operator, tool and
//! peer traffic can reach.

use super::*;

use std::net::Ipv6Addr;

use rustbgpd_wire::{LargeCommunity, PathAttribute};

#[tokio::test]
async fn fib_snapshot_reader_maps_closed_slot_and_panicking_build_to_status() {
    let rows = || {
        vec![
            fib_status(
                "a",
                "192.0.2.0",
                24,
                "198.51.100.1",
                proto::FibRouteState::Installed,
                "owned",
            ),
            fib_status(
                "b",
                "192.0.2.0",
                24,
                "198.51.100.1",
                proto::FibRouteState::Installed,
                "owned",
            ),
        ]
    };
    let request = proto::ListFibRoutesRequest {
        table_name: "b".to_string(),
        ..Default::default()
    };

    let reader = FibRouteSnapshotReader::new(
        tokio::sync::watch::channel(FibRouteSnapshot::new(Arc::new(FibStatusRows::from(rows())))).1,
    );
    reader.build_slot.close();
    let error = reader
        .list(FibRouteFilters::from_request(&request, None).unwrap(), None)
        .await
        .unwrap_err();
    assert_eq!(error.code(), tonic::Code::Unavailable);
    assert_eq!(error.message(), "FIB index preparation unavailable");

    let (gate_tx, gate_rx) = std::sync::mpsc::channel::<()>();
    drop(gate_tx);
    let mut snapshot = FibRouteSnapshot::new(Arc::new(FibStatusRows::from(rows())));
    snapshot.build_gate = Some(Arc::new(FibIndexBuildGate {
        entered: tokio::sync::Notify::new(),
        release: std::sync::Mutex::new(gate_rx),
    }));
    let reader = FibRouteSnapshotReader::new(tokio::sync::watch::channel(snapshot).1);
    let error = reader
        .list(FibRouteFilters::from_request(&request, None).unwrap(), None)
        .await
        .unwrap_err();
    assert_eq!(error.code(), tonic::Code::Internal);
    assert!(
        error
            .message()
            .starts_with("FIB index preparation failed: "),
        "{}",
        error.message()
    );
}

#[tokio::test]
async fn query_routes_page_generation_exhausted_maps_to_unavailable() {
    let (tx, mut rx) = mpsc::channel(1);
    let task = tokio::spawn(async move {
        let Some(RibUpdate::QueryRoutesPage { reply, .. }) = rx.recv().await else {
            panic!("expected route page query");
        };
        reply
            .send(Err(RoutePageError::GenerationExhausted))
            .unwrap();
    });
    let error = RibService::new(tx)
        .list_best_routes(Request::new(list_routes_request()))
        .await
        .unwrap_err();
    assert_eq!(error.code(), tonic::Code::Unavailable);
    assert_eq!(
        error.message(),
        "route pagination unavailable because its process-local generation is exhausted"
    );
    task.await.unwrap();
}

#[test]
fn route_filters_and_prefix_contains_cover_remaining_edges() {
    let error = RouteFilters::from_request(&proto::ListRoutesRequest {
        prefix_filter: "not-an-ip".to_string(),
        ..list_routes_request()
    })
    .err()
    .expect("invalid prefix_filter must be rejected");
    assert_eq!(error.code(), tonic::Code::InvalidArgument);
    assert!(
        error.message().contains("invalid prefix_filter address"),
        "{}",
        error.message()
    );

    assert_eq!(parse_canonical_large_community("65001:100:200:300"), None);
    let route = test_route(
        Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24)),
        vec![PathAttribute::LargeCommunities(vec![LargeCommunity::new(
            65001, 100, 200,
        )])],
    );
    let filters = RouteFilters::from_request(&proto::ListRoutesRequest {
        large_community_filter: vec!["65001:100:200:300".to_string()],
        ..list_routes_request()
    })
    .unwrap();
    assert!(!filters.matches(&route));

    let default_v6 = Prefix::V6(Ipv6Prefix::new(Ipv6Addr::UNSPECIFIED, 0));
    let inside = Prefix::V6(Ipv6Prefix::new("2001:db8::".parse().unwrap(), 32));
    assert!(prefix_contains(&default_v6, &inside));
    assert!(prefix_contains(&default_v6, &default_v6));
    assert!(!prefix_contains(&inside, &default_v6));
}
