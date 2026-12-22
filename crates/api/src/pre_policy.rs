//! Reads of the input `retain_pre_policy` keeps, for `PolicyService`.

use std::time::Duration;

use rustbgpd_transport::handle::SessionQueryOutcome;
use rustbgpd_transport::{
    PRE_POLICY_MAX_PAGE_SIZE, PrePolicyAction, PrePolicyFamily, PrePolicyGap, PrePolicyPage,
    PrePolicyReader,
};
use rustbgpd_wire::{Afi, Prefix};
use tokio::sync::mpsc;
use tonic::Status;

use crate::actor_read::peer_manager_read;
use crate::peer_types::{PeerKey, PeerManagerCommand};
use crate::policy_service::{decode_rejected_route_page_key, encode_rejected_route_page_key};
use crate::proto;

/// One page's bound. A session in a long turn answers after it, so this is
/// above the longest turn, not above the cost of a page.
const PAGE_TIMEOUT: Duration = Duration::from_secs(2);

/// Find the session to read. The peer manager is asked once per request.
pub(crate) async fn reader(
    peer_mgr_tx: &mpsc::Sender<PeerManagerCommand>,
    peer: &PeerKey,
) -> Result<PrePolicyReader, Status> {
    peer_manager_read(peer_mgr_tx, |reply| {
        PeerManagerCommand::GetPrePolicyReader {
            peer: peer.clone(),
            reply,
        }
    })
    .await?
    .ok_or_else(|| Status::not_found(format!("no session for neighbor {peer}")))
}

/// Read the page after `after`.
pub(crate) async fn read_page(
    reader: &PrePolicyReader,
    peer: &PeerKey,
    afi: Option<Afi>,
    after: Option<(Prefix, u32)>,
    page_size: usize,
) -> Result<PrePolicyPage, Status> {
    match reader.page(afi, after, page_size, PAGE_TIMEOUT).await {
        SessionQueryOutcome::Reply(page) => Ok(page),
        SessionQueryOutcome::SessionGone => Err(Status::not_found(format!(
            "the session for neighbor {peer} ended"
        ))),
        SessionQueryOutcome::TimedOut => Err(Status::deadline_exceeded(format!(
            "neighbor {peer} did not answer the pre-policy route query in time"
        ))),
    }
}

fn family_to_proto(afi: Afi) -> proto::AddressFamily {
    match afi {
        Afi::Ipv4 => proto::AddressFamily::Ipv4Unicast,
        _ => proto::AddressFamily::Ipv6Unicast,
    }
}

/// Why a family is incomplete and the one thing that completes it, for an
/// operator. `None` when it is complete.
pub(crate) fn gap_detail(peer: &PeerKey, family: &PrePolicyFamily) -> Option<String> {
    let (gap, action) = family.gap?;
    let reason = match gap {
        PrePolicyGap::StartedLate => {
            "retention started after the session came up, so earlier routes are missing".to_string()
        }
        PrePolicyGap::Refreshing => "the neighbor is re-sending its routes".to_string(),
        PrePolicyGap::RefreshTimedOut => {
            "the last route refresh did not finish before its deadline".to_string()
        }
        PrePolicyGap::LimitWithheld => {
            "a prefix or path limit withheld at least one route; raise that limit first".to_string()
        }
        PrePolicyGap::CeilingExceeded => format!(
            "the neighbor sent more than the {} routes kept for the family, so they were \
             dropped; raise the received-prefix limit first",
            family.ceiling
        ),
        PrePolicyGap::GracefulRestart => {
            "the RIB still holds routes from before the neighbor's graceful restart".to_string()
        }
    };
    let afi = match family.afi {
        Afi::Ipv4 => "ipv4_unicast",
        _ => "ipv6_unicast",
    };
    let action = match action {
        PrePolicyAction::RouteRefresh => {
            format!("request a route refresh: rbgp neighbor {peer} refresh-in --family {afi}")
        }
        PrePolicyAction::SessionReset => format!(
            "reset the session, because the neighbor cannot mark the end of a route refresh: \
             rbgp neighbor {peer} reset"
        ),
        PrePolicyAction::Wait => "wait until the neighbor has sent all its routes".to_string(),
    };
    Some(format!("{reason}; {action}"))
}

/// `PolicyService.ListPrePolicyRoutes`.
pub(crate) async fn list(
    peer_mgr_tx: &mpsc::Sender<PeerManagerCommand>,
    peer: &PeerKey,
    req: &proto::ListPrePolicyRoutesRequest,
) -> Result<proto::ListPrePolicyRoutesResponse, Status> {
    let afi = match proto::AddressFamily::try_from(req.afi_safi) {
        Ok(proto::AddressFamily::Unspecified) => None,
        Ok(proto::AddressFamily::Ipv4Unicast) => Some(Afi::Ipv4),
        Ok(proto::AddressFamily::Ipv6Unicast) => Some(Afi::Ipv6),
        _ => {
            return Err(Status::invalid_argument(
                "ListPrePolicyRoutes supports IPv4-unicast and IPv6-unicast only",
            ));
        }
    };
    let scope = format!("{peer}|{}", req.afi_safi);
    let page_size = match req.page_size {
        0 => u32::try_from(PRE_POLICY_MAX_PAGE_SIZE).unwrap_or(u32::MAX),
        size => size,
    };
    let (limit, after) = crate::list_page::parse_list_page_params(
        page_size,
        &req.page_token,
        "pre_policy_routes",
        &scope,
        decode_rejected_route_page_key,
    )?
    .unwrap_or((PRE_POLICY_MAX_PAGE_SIZE, None));
    let after = after.map(|key| (key.prefix, key.path_id));

    let page = read_page(&reader(peer_mgr_tx, peer).await?, peer, afi, after, limit).await?;
    let mut has_more = page.has_more;
    let mut routes = Vec::with_capacity(page.routes.len());
    let mut bytes = 0_usize;
    let mut last = None;
    for row in &page.routes {
        let route = proto::PrePolicyRoute {
            route: Some(proto::Route {
                peer_address: peer.address.to_string(),
                ..crate::rib_service::route_to_proto(&row.route, false)
            }),
            accepted: row.accepted,
        };
        bytes = bytes.saturating_add(crate::list_page::repeated_message_encoded_len(&route));
        if !routes.is_empty() && bytes > crate::list_page::LIST_PAGE_MAX_BYTES {
            has_more = true;
            break;
        }
        last = Some(&row.route);
        routes.push(route);
    }
    let next_page_token = last
        .filter(|_| has_more)
        .map(|route| {
            let key = rustbgpd_transport::ImportDecisionKey {
                afi: match route.prefix {
                    Prefix::V4(_) => Afi::Ipv4,
                    Prefix::V6(_) => Afi::Ipv6,
                },
                safi: rustbgpd_wire::Safi::Unicast,
                prefix: route.prefix,
                path_id: route.path_id,
            };
            crate::list_page::encode_list_page_token(
                "pre_policy_routes",
                &scope,
                &encode_rejected_route_page_key(&key),
            )
        })
        .unwrap_or_default();
    let families = page
        .families
        .iter()
        .filter(|family| afi.is_none_or(|afi| afi == family.afi))
        .map(|family| proto::PrePolicyFamily {
            afi_safi: family_to_proto(family.afi).into(),
            complete: family.gap.is_none(),
            reason: family
                .gap
                .map(|(gap, _)| gap.as_str().to_string())
                .unwrap_or_default(),
            action: family
                .gap
                .map(|(_, action)| action.as_str().to_string())
                .unwrap_or_default(),
            detail: gap_detail(peer, family).unwrap_or_default(),
            routes: u64::try_from(family.routes).unwrap_or(u64::MAX),
            ceiling: u64::try_from(family.ceiling).unwrap_or(u64::MAX),
            end_of_rib_received: family.end_of_rib,
        })
        .collect();
    Ok(proto::ListPrePolicyRoutesResponse {
        peer_address: crate::peer_selector::address_echo(&req.peer_address, peer),
        peer_interface: crate::peer_selector::interface_of(Some(peer)),
        retention_enabled: page.enabled,
        session_established: page.enabled && page.established,
        families,
        routes,
        next_page_token,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::{Arc, Mutex};

    use rustbgpd_transport::{PeerCommand, PrePolicyRoute, PrePolicyVersion};
    use rustbgpd_wire::{Ipv4Prefix, Ipv6Prefix, PathAttribute};
    use tonic::{Code, Request};

    use super::*;
    use crate::authz::AuthTier;
    use crate::policy_service::PolicyService;
    use crate::proto::policy_service_server::PolicyService as Rpc;

    pub(crate) const PEER: &str = "192.0.2.1";

    pub(crate) fn v4(last: u8) -> Prefix {
        Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, last, 0), 24))
    }

    pub(crate) fn v6(last: u16) -> Prefix {
        let addr = std::net::Ipv6Addr::new(0x2001, 0xdb8, last, 0, 0, 0, 0, 0);
        Prefix::V6(Ipv6Prefix::new(addr, 48))
    }

    pub(crate) fn row(
        prefix: Prefix,
        accepted: bool,
        attributes: Vec<PathAttribute>,
    ) -> PrePolicyRoute {
        let peer: IpAddr = PEER.parse().unwrap();
        PrePolicyRoute {
            route: rustbgpd_rib::Route {
                attributes: rustbgpd_rib::AttrSet::new(attributes),
                ..crate::test_support::unicast_route(prefix, peer)
            },
            accepted,
        }
    }

    pub(crate) fn family(afi: Afi) -> PrePolicyFamily {
        PrePolicyFamily {
            afi,
            gap: None,
            routes: 3,
            ceiling: 100,
            end_of_rib: true,
        }
    }

    pub(crate) fn whole_page(routes: Vec<PrePolicyRoute>) -> PrePolicyPage {
        PrePolicyPage {
            enabled: true,
            established: true,
            families: vec![family(Afi::Ipv4), family(Afi::Ipv6)],
            routes,
            has_more: false,
            version: PrePolicyVersion::new((1, 1), None),
            peer_asn: Some(65_002),
            peer_group: None,
            chain: None,
        }
    }

    /// A service whose one neighbor's session serves `state` page by page.
    /// The peer manager is asked for the reader and nothing else.
    pub(crate) fn service(state: &Arc<Mutex<PrePolicyPage>>) -> PolicyService {
        let (session_tx, mut session_rx) = mpsc::channel(4);
        let (peer_tx, mut peer_rx) = mpsc::channel(4);
        let state = Arc::clone(state);
        tokio::spawn(async move {
            while let Some(command) = session_rx.recv().await {
                let PeerCommand::ListPrePolicyRoutes {
                    afi,
                    after,
                    page_size,
                    reply,
                } = command
                else {
                    panic!("unexpected session command");
                };
                let mut page = state.lock().unwrap().clone();
                page.routes.retain(|row| {
                    let family = match row.route.prefix {
                        Prefix::V4(_) => Afi::Ipv4,
                        Prefix::V6(_) => Afi::Ipv6,
                    };
                    afi.is_none_or(|afi| afi == family)
                        && after.is_none_or(|after| (row.route.prefix, row.route.path_id) > after)
                });
                page.has_more = page.routes.len() > page_size;
                page.routes.truncate(page_size);
                let _ = reply.send(page);
            }
        });
        tokio::spawn(async move {
            while let Some(command) = peer_rx.recv().await {
                match command {
                    PeerManagerCommand::GetPrePolicyReader { peer, reply } => {
                        let known = peer.to_string() == PEER;
                        let _ = reply.send(known.then(|| PrePolicyReader::new(&session_tx)));
                    }
                    _ => panic!("unexpected peer-manager command"),
                }
            }
        });
        PolicyService::new(AuthTier::SensitiveRead, peer_tx, None, None)
    }

    async fn call(
        svc: &PolicyService,
        req: proto::ListPrePolicyRoutesRequest,
    ) -> Result<proto::ListPrePolicyRoutesResponse, Status> {
        Rpc::list_pre_policy_routes(svc, Request::new(req))
            .await
            .map(tonic::Response::into_inner)
    }

    fn request(page_size: u32, page_token: &str) -> proto::ListPrePolicyRoutesRequest {
        proto::ListPrePolicyRoutesRequest {
            peer_address: PEER.into(),
            page_size,
            page_token: page_token.into(),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn pages_join_into_the_whole_listing_and_tokens_are_bound() {
        let rows = vec![
            row(v4(1), true, vec![PathAttribute::Med(7)]),
            row(v4(2), false, vec![]),
            row(v6(1), true, vec![]),
        ];
        let svc = service(&Arc::new(Mutex::new(whole_page(rows))));
        let mut token = String::new();
        let mut first_token = String::new();
        let mut listed = Vec::new();
        loop {
            let page = call(&svc, request(1, &token)).await.unwrap();
            assert_eq!(page.routes.len(), 1);
            assert_eq!(page.families.len(), 2);
            assert_eq!(page.peer_address, PEER);
            for row in page.routes {
                let route = row.route.unwrap();
                assert_eq!(route.peer_address, PEER);
                listed.push((route.prefix, row.accepted, route.med_attr));
            }
            token = page.next_page_token;
            if token.is_empty() {
                break;
            }
            if first_token.is_empty() {
                first_token.clone_from(&token);
            }
        }
        let expected = [
            ("203.0.1.0".to_string(), true, Some(7)),
            ("203.0.2.0".to_string(), false, None),
            ("2001:db8:1::".to_string(), true, None),
        ];
        assert_eq!(listed, expected);
        assert_eq!(call(&svc, request(0, "")).await.unwrap().routes.len(), 3);

        let v6_only = proto::ListPrePolicyRoutesRequest {
            afi_safi: proto::AddressFamily::Ipv6Unicast.into(),
            ..request(0, "")
        };
        let page = call(&svc, v6_only.clone()).await.unwrap();
        assert_eq!((page.routes.len(), page.families.len()), (1, 1));
        let bad = [
            proto::ListPrePolicyRoutesRequest {
                page_token: first_token,
                ..v6_only
            },
            request(1, "not-a-token"),
            proto::ListPrePolicyRoutesRequest {
                afi_safi: proto::AddressFamily::L2vpnEvpn.into(),
                ..request(0, "")
            },
        ];
        for req in bad {
            let error = call(&svc, req.clone()).await.unwrap_err();
            assert_eq!(error.code(), Code::InvalidArgument, "{req:?}");
        }
        let unknown = proto::ListPrePolicyRoutesRequest {
            peer_address: "192.0.2.9".into(),
            ..request(0, "")
        };
        let error = call(&svc, unknown).await.unwrap_err();
        assert_eq!(error.code(), Code::NotFound);
    }

    /// The operator reads the reason and one command to run.
    #[tokio::test]
    async fn an_incomplete_family_reports_its_reason_and_fix() {
        let mut page = whole_page(vec![row(v4(1), true, vec![])]);
        page.families[0].gap = Some((PrePolicyGap::StartedLate, PrePolicyAction::RouteRefresh));
        page.families[1].gap = Some((PrePolicyGap::CeilingExceeded, PrePolicyAction::SessionReset));
        let svc = service(&Arc::new(Mutex::new(page)));
        let families = call(&svc, request(0, "")).await.unwrap().families;
        let brief = |family: &proto::PrePolicyFamily| {
            let tokens = (family.reason.clone(), family.action.clone());
            (family.complete, tokens)
        };
        let expected = ("started_late".to_string(), "route_refresh".to_string());
        assert_eq!(brief(&families[0]), (false, expected));
        let fix = "rbgp neighbor 192.0.2.1 refresh-in --family ipv4_unicast";
        assert!(families[0].detail.ends_with(fix), "{families:?}");
        let expected = ("ceiling_exceeded".to_string(), "session_reset".to_string());
        assert_eq!(brief(&families[1]), (false, expected));
        assert!(families[1].detail.contains("more than the 100 routes"));
        assert!(
            families[1]
                .detail
                .ends_with("rbgp neighbor 192.0.2.1 reset")
        );
    }

    /// Rows too large for one response are cut at the byte budget, and the
    /// token resumes at the first row left out.
    #[tokio::test]
    async fn a_page_stops_at_the_byte_budget() {
        let wide = || vec![PathAttribute::Communities((0..16_000).collect())];
        let rows = (0..100).map(|i| row(v4(i), true, wide())).collect();
        let svc = service(&Arc::new(Mutex::new(whole_page(rows))));
        let mut token = String::new();
        let (mut pages, mut listed) = (0, 0);
        loop {
            let page = call(&svc, request(0, &token)).await.unwrap();
            assert!(prost::Message::encoded_len(&page) < 4 * 1024 * 1024);
            pages += 1;
            listed += page.routes.len();
            token = page.next_page_token;
            if token.is_empty() {
                break;
            }
        }
        assert_eq!(listed, 100);
        assert!(pages > 1);
    }
}
