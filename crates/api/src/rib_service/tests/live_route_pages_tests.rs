//! Unicast route walks against a real RIB actor: a request without
//! `live_paging` keeps the version fence that released consumers rely on,
//! and `live_paging` walks the live table to the end.

use super::*;
use std::collections::{BTreeSet, HashMap};

const ROWS_PER_FAMILY: u16 = 250;
/// prefixd's blackhole reconciliation page size.
const PREFIXD_PAGE_SIZE: u32 = 100;

fn prefix(family: proto::AddressFamily, i: u16) -> Prefix {
    let [hi, lo] = i.to_be_bytes();
    if family == proto::AddressFamily::Ipv4Unicast {
        Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, hi, lo, 0), 24))
    } else {
        Prefix::V6(Ipv6Prefix::new(
            Ipv6Addr::new(0x2001, 0xdb8, i, 0, 0, 0, 0, 0),
            48,
        ))
    }
}

async fn inject(tx: &mpsc::Sender<RibUpdate>, prefix: Prefix) {
    let (reply, rx) = tokio::sync::oneshot::channel();
    tx.send(RibUpdate::InjectRoute {
        route: Route {
            peer: PeerId::LOCAL,
            origin_type: rustbgpd_rib::RouteOrigin::Local,
            ..test_route(prefix, vec![])
        },
        reply,
    })
    .await
    .unwrap();
    rx.await.unwrap().unwrap();
}

/// A real RIB holding `ROWS_PER_FAMILY` locally injected routes per family.
async fn local_table() -> (RibService, mpsc::Sender<RibUpdate>) {
    let (tx, rx) = mpsc::channel(64);
    let manager = rustbgpd_rib::RibManager::new(
        rx,
        mpsc::channel(1).1,
        None,
        None,
        rustbgpd_telemetry::BgpMetrics::new(),
    );
    tokio::spawn(manager.run());
    for family in [
        proto::AddressFamily::Ipv4Unicast,
        proto::AddressFamily::Ipv6Unicast,
    ] {
        for i in 0..ROWS_PER_FAMILY {
            inject(&tx, prefix(family, i)).await;
        }
    }
    (RibService::new(tx.clone()), tx)
}

#[derive(Clone, Copy, Debug)]
enum Rpc {
    Received,
    Best,
}

async fn page(
    svc: &RibService,
    rpc: Rpc,
    req: proto::ListRoutesRequest,
) -> Result<proto::ListRoutesResponse, Status> {
    let req = Request::new(req);
    Ok(match rpc {
        Rpc::Received => svc.list_received_routes(req).await?,
        Rpc::Best => svc.list_best_routes(req).await?,
    }
    .into_inner())
}

/// Walk every page of `first`, injecting one route that sorts after every
/// existing row before each continuation. Returns how often each prefix
/// appeared, or the first failed page.
async fn walk_with_churn(
    svc: &RibService,
    tx: &mpsc::Sender<RibUpdate>,
    rpc: Rpc,
    family: proto::AddressFamily,
    first: proto::ListRoutesRequest,
) -> Result<HashMap<String, usize>, Status> {
    let mut seen = HashMap::new();
    let mut req = first;
    for added in (ROWS_PER_FAMILY..).take(100) {
        let response = page(svc, rpc, req.clone()).await?;
        for route in response.routes {
            *seen
                .entry(format!("{}/{}", route.prefix, route.prefix_length))
                .or_default() += 1;
        }
        if response.next_page_token.is_empty() {
            return Ok(seen);
        }
        inject(tx, prefix(family, added)).await;
        req.page_token = response.next_page_token;
    }
    panic!("{rpc:?} walk did not finish in 100 pages");
}

fn prefixd_request(family: proto::AddressFamily) -> proto::ListRoutesRequest {
    // The exact shape released prefixd v0.28.0 sends: no live_paging.
    proto::ListRoutesRequest {
        neighbor_address: "0.0.0.0".into(),
        afi_safi: family as i32,
        page_size: PREFIXD_PAGE_SIZE,
        ..Default::default()
    }
}

/// prefixd compares `page_version` within each family walk; the daemon must
/// keep refusing a continuation after any table change.
#[tokio::test]
async fn prefixd_request_shape_still_aborts_when_the_table_changes_mid_walk() {
    for family in [
        proto::AddressFamily::Ipv4Unicast,
        proto::AddressFamily::Ipv6Unicast,
    ] {
        let (svc, tx) = local_table().await;
        let error = walk_with_churn(&svc, &tx, Rpc::Received, family, prefixd_request(family))
            .await
            .expect_err("the fenced walk must refuse a changed table");
        assert_eq!(error.code(), tonic::Code::Aborted, "{family:?}: {error}");
    }
}

#[tokio::test]
async fn live_paging_walks_finish_under_churn_and_return_every_lasting_row_once() {
    for rpc in [Rpc::Received, Rpc::Best] {
        for family in [
            proto::AddressFamily::Ipv4Unicast,
            proto::AddressFamily::Ipv6Unicast,
        ] {
            for accept_releasing in [false, true] {
                let (svc, tx) = local_table().await;
                let mut fenced = prefixd_request(family);
                fenced.accept_releasing = accept_releasing;
                if matches!(rpc, Rpc::Best) {
                    fenced.neighbor_address.clear();
                }
                let error = walk_with_churn(&svc, &tx, rpc, family, fenced.clone())
                    .await
                    .expect_err("without live_paging the walk stays fenced");
                assert_eq!(error.code(), tonic::Code::Aborted);

                let live = proto::ListRoutesRequest {
                    live_paging: true,
                    ..fenced
                };
                let seen = walk_with_churn(&svc, &tx, rpc, family, live)
                    .await
                    .unwrap_or_else(|error| {
                        panic!("{rpc:?} {family:?} releasing={accept_releasing}: {error}")
                    });
                assert!(
                    seen.values().all(|&count| count == 1),
                    "{rpc:?} {family:?}: a row appeared twice"
                );
                for i in 0..ROWS_PER_FAMILY {
                    let p = prefix(family, i);
                    let (addr, len) = match p {
                        Prefix::V4(p) => (p.addr.to_string(), p.len),
                        Prefix::V6(p) => (p.addr.to_string(), p.len),
                    };
                    assert_eq!(
                        seen.get(&format!("{addr}/{len}")),
                        Some(&1),
                        "{rpc:?} {family:?}: lasting row {addr}/{len} missing"
                    );
                }
            }
        }
    }
}

/// The token binds the paging mode: continuing in the other mode is a
/// different request, not a resumed walk.
#[tokio::test]
async fn a_page_token_does_not_continue_in_the_other_paging_mode() {
    let (svc, _tx) = local_table().await;
    for live_paging in [false, true] {
        let first = proto::ListRoutesRequest {
            live_paging,
            ..prefixd_request(proto::AddressFamily::Ipv4Unicast)
        };
        let response = page(&svc, Rpc::Received, first.clone()).await.unwrap();
        assert_ne!(response.next_page_token, "");
        let same_mode = proto::ListRoutesRequest {
            page_token: response.next_page_token.clone(),
            ..first.clone()
        };
        page(&svc, Rpc::Received, same_mode).await.unwrap();
        let error = page(
            &svc,
            Rpc::Received,
            proto::ListRoutesRequest {
                page_token: response.next_page_token,
                live_paging: !live_paging,
                ..first
            },
        )
        .await
        .unwrap_err();
        assert_eq!(error.code(), tonic::Code::InvalidArgument);
        assert!(error.message().contains("live_paging"), "{error}");
    }
}

/// A live walk reports the table's current total on every page, while a
/// fenced walk keeps the total its first page captured.
#[tokio::test]
async fn a_live_walk_reports_the_current_total() {
    let (svc, tx) = local_table().await;
    let family = proto::AddressFamily::Ipv4Unicast;
    let first = proto::ListRoutesRequest {
        live_paging: true,
        ..prefixd_request(family)
    };
    let response = page(&svc, Rpc::Received, first.clone()).await.unwrap();
    assert_eq!(response.total_count, u64::from(ROWS_PER_FAMILY));
    inject(&tx, prefix(family, ROWS_PER_FAMILY)).await;
    let next = page(
        &svc,
        Rpc::Received,
        proto::ListRoutesRequest {
            page_token: response.next_page_token,
            ..first
        },
    )
    .await
    .unwrap();
    assert_eq!(next.total_count, u64::from(ROWS_PER_FAMILY) + 1);
    let versions: BTreeSet<_> = [response.page_version, next.page_version]
        .into_iter()
        .map(|version| version.map(|v| (v.epoch, v.generation)))
        .collect();
    assert_eq!(
        versions.len(),
        2,
        "the page still reports the changed version"
    );
}

/// Another peer announces host route `n` of 203.0.113.0/24; returns once
/// the RIB holds `n` of its routes, so the change lands between two pages.
async fn announce_from(svc: &RibService, tx: &mpsc::Sender<RibUpdate>, peer: PeerId, n: u8) {
    let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, n), 32));
    tx.send(RibUpdate::RoutesReceived {
        session_id: 1,
        peer,
        announced: vec![Route {
            peer,
            ..test_route(prefix, vec![])
        }],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    let request = proto::ListRoutesRequest {
        neighbor_address: peer.addr().to_string(),
        page_size: 1,
        ..Default::default()
    };
    for _ in 0..1_000 {
        if page(svc, Rpc::Received, request.clone())
            .await
            .unwrap()
            .total_count
            == u64::from(n)
        {
            return;
        }
        tokio::task::yield_now().await;
    }
    panic!("the RIB never applied the other peer's UPDATE");
}

/// prefixd's read of local intent (`0.0.0.0`, page size 100, no
/// `live_paging`) is fenced on local intent only: it finishes in three
/// requests per family, with one version and total per walk, while another
/// peer's UPDATE lands before every continuation. A change to local intent
/// still aborts it.
#[tokio::test]
async fn prefixd_read_of_local_intent_finishes_under_another_peers_churn() {
    let (svc, tx) = local_table().await;
    let other = PeerId::from_addr("192.0.2.9".parse().unwrap());
    let _outbound = super::family_pages::register_peer(&tx, other, 1).await;
    let mut announced = 0;
    for family in [
        proto::AddressFamily::Ipv4Unicast,
        proto::AddressFamily::Ipv6Unicast,
    ] {
        let mut req = prefixd_request(family);
        let mut requests = 0;
        let mut rows = BTreeSet::new();
        let mut pair = None;
        loop {
            let response = page(&svc, Rpc::Received, req.clone())
                .await
                .unwrap_or_else(|error| panic!("{family:?} page {requests}: {error}"));
            requests += 1;
            let observed = (
                response.page_version.map(|v| (v.epoch, v.generation)),
                response.total_count,
            );
            assert_eq!(*pair.get_or_insert(observed), observed, "{family:?}");
            for route in response.routes {
                assert!(rows.insert(format!("{}/{}", route.prefix, route.prefix_length)));
            }
            if response.next_page_token.is_empty() {
                break;
            }
            announced += 1;
            announce_from(&svc, &tx, other, announced).await;
            req.page_token = response.next_page_token;
        }
        assert_eq!(
            (requests, rows.len()),
            (3, usize::from(ROWS_PER_FAMILY)),
            "{family:?}"
        );
    }

    let family = proto::AddressFamily::Ipv4Unicast;
    let first = page(&svc, Rpc::Received, prefixd_request(family))
        .await
        .unwrap();
    inject(&tx, prefix(family, ROWS_PER_FAMILY)).await;
    let error = page(
        &svc,
        Rpc::Received,
        proto::ListRoutesRequest {
            page_token: first.next_page_token,
            ..prefixd_request(family)
        },
    )
    .await
    .expect_err("a change to local intent aborts the read");
    assert_eq!(error.code(), tonic::Code::Aborted);
}

/// Advertised route pages forward the request's paging mode, abort a fenced
/// continuation when the RIB reports invalidation, and keep a live walk live.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "compare fenced and live requests against the same actor and continuation"
)]
async fn advertised_route_pages_forward_live_mode_and_map_invalidated() {
    let (tx, mut rx) = mpsc::channel(8);
    let svc = RibService::new(tx);
    let target = PeerId::from_addr("192.0.2.2".parse().unwrap());
    let version = RoutePageVersion {
        epoch: 7,
        generation: 9,
    };
    let route = test_route(
        Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24)),
        vec![],
    );
    let actor = tokio::spawn(async move {
        let Some(RibUpdate::QueryRoutesPage {
            scope,
            live,
            after,
            expected_version,
            reply,
            ..
        }) = rx.recv().await
        else {
            panic!("expected the first advertised page");
        };
        assert_eq!(scope, RouteQueryScope::Advertised { peer: target });
        assert!(!live, "first page must forward live_paging=false");
        assert!(expected_version.is_none());
        assert!(after.is_none());
        reply
            .send(Ok(RoutePage {
                releasing: [false; 2],
                peer_scope: rustbgpd_rib::PeerScope::default(),
                routes: vec![route.clone()],
                total: 2,
                has_more: true,
                version,
                injection: Vec::new(),
            }))
            .unwrap();

        let Some(RibUpdate::QueryRoutesPage {
            scope,
            live,
            after,
            expected_version,
            reply,
            ..
        }) = rx.recv().await
        else {
            panic!("expected the fenced continuation");
        };
        assert_eq!(scope, RouteQueryScope::Advertised { peer: target });
        assert!(!live);
        assert!(after.is_some());
        assert_eq!(expected_version, Some(version));
        reply.send(Err(RoutePageError::Invalidated)).unwrap();

        let Some(RibUpdate::QueryRoutesPage {
            scope,
            live,
            after,
            expected_version,
            reply,
            ..
        }) = rx.recv().await
        else {
            panic!("expected the live walk");
        };
        assert_eq!(scope, RouteQueryScope::Advertised { peer: target });
        assert!(live, "live_paging must reach the actor");
        assert!(expected_version.is_none());
        assert!(after.is_none());
        reply
            .send(Ok(RoutePage {
                releasing: [false; 2],
                peer_scope: rustbgpd_rib::PeerScope::default(),
                routes: vec![route],
                total: 1,
                has_more: false,
                version,
                injection: Vec::new(),
            }))
            .unwrap();
    });

    let request = proto::ListRoutesRequest {
        neighbor_address: target.to_string(),
        afi_safi: proto::AddressFamily::Ipv4Unicast as i32,
        page_size: 1,
        ..Default::default()
    };
    let first = svc
        .list_advertised_routes(Request::new(request.clone()))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(first.total_count, 2);
    assert_ne!(first.next_page_token, "");
    let error = svc
        .list_advertised_routes(Request::new(proto::ListRoutesRequest {
            page_token: first.next_page_token,
            ..request.clone()
        }))
        .await
        .unwrap_err();
    assert_eq!(error.code(), tonic::Code::Aborted);
    let live = svc
        .list_advertised_routes(Request::new(proto::ListRoutesRequest {
            live_paging: true,
            ..request
        }))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(live.total_count, 1);
    actor.await.unwrap();
}
