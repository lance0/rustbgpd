//! Reads of the input `retain_pre_policy` keeps, for `PolicyService`.

use std::time::Duration;

use rustbgpd_transport::handle::SessionQueryOutcome;
use rustbgpd_transport::{
    ImportDecisionKey, PRE_POLICY_MAX_PAGE_SIZE, PrePolicyAction, PrePolicyFamily, PrePolicyGap,
    PrePolicyPage, PrePolicyReader, PrePolicyVersion,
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

fn family_name(afi: Afi) -> &'static str {
    match afi {
        Afi::Ipv4 => "ipv4_unicast",
        _ => "ipv6_unicast",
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
        PrePolicyGap::Sweeping => {
            "a route refresh ended, and the routes the neighbor did not send again are being \
             removed"
                .to_string()
        }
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
    let afi = family_name(family.afi);
    let action = match action {
        PrePolicyAction::RouteRefresh => {
            format!("request a route refresh: rbgp neighbor {peer} refresh-in --family {afi}")
        }
        PrePolicyAction::SessionReset => format!(
            "reset the session, because the neighbor cannot mark the end of a route refresh: \
             rbgp neighbor {peer} reset"
        ),
        PrePolicyAction::Wait if gap == PrePolicyGap::Sweeping => {
            "wait until that is done".to_string()
        }
        PrePolicyAction::Wait => "wait until the neighbor has sent all its routes".to_string(),
    };
    Some(format!("{reason}; {action}"))
}

/// A `ComparePolicy` walk over one session's complete input.
pub(crate) struct Walk {
    reader: PrePolicyReader,
    peer: PeerKey,
    afi: Option<Afi>,
    version: PrePolicyVersion,
}

impl Walk {
    /// Read the first page. Refused unless everything it will read is there.
    pub(crate) async fn start(
        peer_mgr_tx: &mpsc::Sender<PeerManagerCommand>,
        peer: &PeerKey,
        afi: Option<Afi>,
    ) -> Result<(Self, PrePolicyPage), Status> {
        let reader = reader(peer_mgr_tx, peer).await?;
        let page = read_page(&reader, peer, afi, None, PRE_POLICY_MAX_PAGE_SIZE).await?;
        require_complete(peer, afi, &page)?;
        let walk = Self {
            reader,
            peer: peer.clone(),
            afi,
            version: page.version.clone(),
        };
        Ok((walk, page))
    }

    /// Read the page after `after`, from the same input as the first.
    pub(crate) async fn page_after(&self, after: (Prefix, u32)) -> Result<PrePolicyPage, Status> {
        let page = read_page(
            &self.reader,
            &self.peer,
            self.afi,
            Some(after),
            PRE_POLICY_MAX_PAGE_SIZE,
        )
        .await?;
        if page.version != self.version {
            return Err(crate::injection_service::walk_invalidated(format!(
                "the routes of neighbor {} or their validation states changed during \
                 ComparePolicy; retry the whole RPC from the beginning",
                self.peer
            )));
        }
        // Completeness can end without a kept route changing: a limit can
        // withhold a new one.
        require_complete(&self.peer, self.afi, &page)?;
        Ok(page)
    }
}

/// Refuse a comparison that would miss routes.
fn require_complete(peer: &PeerKey, afi: Option<Afi>, page: &PrePolicyPage) -> Result<(), Status> {
    let refuse = |reason: &str| {
        Err(Status::failed_precondition(format!(
            "an import comparison needs every route neighbor {peer} announced \
             (retain_pre_policy): {reason}"
        )))
    };
    if !page.enabled {
        return refuse("the setting is off for this neighbor; turn it on first");
    }
    if !page.established {
        return refuse("the session is not established; retry once it is");
    }
    let mut requested = 0;
    for family in &page.families {
        if afi.is_some_and(|afi| afi != family.afi) {
            continue;
        }
        requested += 1;
        if let Some(detail) = gap_detail(peer, family) {
            let name = family_name(family.afi);
            return refuse(&format!("{name} is incomplete: {detail}"));
        }
    }
    if requested == 0 {
        return refuse(
            "the session has not negotiated the requested unicast family; compare a negotiated one",
        );
    }
    Ok(())
}

/// Compared families whose End-of-RIB has not arrived on this session: they
/// hold what the neighbor has sent so far.
pub(crate) fn families_without_end_of_rib(afi: Option<Afi>, page: &PrePolicyPage) -> Vec<i32> {
    page.families
        .iter()
        .filter(|family| !family.end_of_rib && afi.is_none_or(|afi| afi == family.afi))
        .map(|family| family_to_proto(family.afi).into())
        .collect()
}

/// The page in the form a dry run evaluates, keeping the neighbor table the
/// page was read with and applying the session's `local_asn_mode =
/// "prepend-both"` inbound prepend through the same helper as the live path.
pub(crate) fn dry_run_page(page: PrePolicyPage) -> rustbgpd_rib::RoutePage {
    let mut prepended = std::collections::HashMap::<
        *const rustbgpd_rib::AttrSet,
        std::sync::Arc<rustbgpd_rib::AttrSet>,
    >::new();
    let routes = page
        .routes
        .into_iter()
        .map(|mut row| {
            if let Some(local_asn) = page.import_local_asn_prepend {
                let key = std::sync::Arc::as_ptr(&row.route.attributes);
                let attrs = prepended.entry(key).or_insert_with(|| {
                    let mut attrs = row.route.attributes.to_vec();
                    let _ =
                        rustbgpd_transport::prepend_local_asn_to_route_attrs(&mut attrs, local_asn);
                    rustbgpd_rib::AttrSet::new(attrs)
                });
                row.route.attributes = std::sync::Arc::clone(attrs);
            }
            row.route
        })
        .collect();
    rustbgpd_rib::RoutePage {
        routes,
        has_more: page.has_more,
        peer_scope: page.peer_scope,
        ..Default::default()
    }
}

/// Where the next page starts, bound to the store the page came from: after a
/// session reset the same position belongs to another listing.
pub(crate) fn encode_page_key(store: u64, key: &ImportDecisionKey) -> String {
    format!("{store}@{}", encode_rejected_route_page_key(key))
}

pub(crate) fn decode_page_key(value: &str) -> Result<(u64, ImportDecisionKey), Status> {
    let invalid = || Status::invalid_argument("invalid page_token");
    let (store, key) = value.split_once('@').ok_or_else(invalid)?;
    let store = store.parse().map_err(|_| invalid())?;
    Ok((store, decode_rejected_route_page_key(key)?))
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
        decode_page_key,
    )?
    .unwrap_or((PRE_POLICY_MAX_PAGE_SIZE, None));
    let (listed, after) = after
        .map(|(store, key)| (store, (key.prefix, key.path_id)))
        .unzip();

    let page = read_page(&reader(peer_mgr_tx, peer).await?, peer, afi, after, limit).await?;
    let store = page.version.store_instance();
    if listed.is_some_and(|listed| listed != store) {
        return Err(crate::injection_service::walk_invalidated(format!(
            "the session with neighbor {peer} or its retain_pre_policy setting restarted \
             during the listing; list again from the first page"
        )));
    }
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
            let key = ImportDecisionKey {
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
                &encode_page_key(store, &key),
            )
        })
        .unwrap_or_default();
    Ok(proto::ListPrePolicyRoutesResponse {
        peer_address: crate::peer_selector::address_echo(&req.peer_address, peer),
        peer_interface: crate::peer_selector::interface_of(Some(peer)),
        retention_enabled: page.enabled,
        session_established: page.enabled && page.established,
        families: families_to_proto(peer, afi, &page.families),
        routes,
        next_page_token,
    })
}

fn families_to_proto(
    peer: &PeerKey,
    afi: Option<Afi>,
    families: &[PrePolicyFamily],
) -> Vec<proto::PrePolicyFamily> {
    families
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
        .collect()
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::{Arc, Mutex};

    use rustbgpd_transport::{PeerCommand, PrePolicyRoute};
    use rustbgpd_wire::{Ipv4Prefix, Ipv6Prefix, PathAttribute};
    use tonic::{Code, Request};

    use super::*;
    use crate::authz::AuthTier;
    use crate::policy_service::PolicyService;
    use crate::proto::policy_service_server::PolicyService as Rpc;
    use crate::test_support::installed_rpol_chain;

    const PEER: &str = "192.0.2.1";

    fn v4(last: u8) -> Prefix {
        Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, last, 0), 24))
    }

    fn v6(last: u16) -> Prefix {
        let addr = std::net::Ipv6Addr::new(0x2001, 0xdb8, last, 0, 0, 0, 0, 0);
        Prefix::V6(Ipv6Prefix::new(addr, 48))
    }

    fn row(prefix: Prefix, accepted: bool, attributes: Vec<PathAttribute>) -> PrePolicyRoute {
        let peer: IpAddr = PEER.parse().unwrap();
        PrePolicyRoute {
            route: rustbgpd_rib::Route {
                attributes: rustbgpd_rib::AttrSet::new(attributes),
                ..crate::test_support::unicast_route(prefix, peer)
            },
            accepted,
        }
    }

    fn family(afi: Afi) -> PrePolicyFamily {
        PrePolicyFamily {
            afi,
            gap: None,
            routes: 3,
            ceiling: 100,
            end_of_rib: true,
        }
    }

    fn whole_page(routes: Vec<PrePolicyRoute>) -> PrePolicyPage {
        PrePolicyPage {
            enabled: true,
            established: true,
            families: vec![family(Afi::Ipv4), family(Afi::Ipv6)],
            routes,
            has_more: false,
            peer_scope: rustbgpd_rib::PeerScope::capture(),
            version: PrePolicyVersion::new((1, 1), None),
            peer_asn: Some(65_002),
            peer_group: None,
            next_hop_self: rustbgpd_transport::PrePolicyNextHopSelf {
                ipv4: Some("198.51.100.1".parse().unwrap()),
                ipv6: None,
            },
            import_local_asn_prepend: None,
            chain: None,
        }
    }

    /// A service whose one neighbor's session serves `state` page by page.
    /// `later` answers every page after the first instead.
    fn service(state: &Arc<Mutex<PrePolicyPage>>, later: Option<PrePolicyPage>) -> PolicyService {
        service_for_neighbor(PEER, state, later)
    }

    /// A service whose neighbor `neighbor` has one session serving `state`
    /// page by page. `later` answers every page after the first instead.
    fn service_for_neighbor(
        neighbor: &'static str,
        state: &Arc<Mutex<PrePolicyPage>>,
        later: Option<PrePolicyPage>,
    ) -> PolicyService {
        let (session_tx, mut session_rx) = mpsc::channel(4);
        let reader = PrePolicyReader::new(&session_tx);
        let state = Arc::clone(state);
        tokio::spawn(async move {
            let _open = session_tx;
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
                let mut page = match &later {
                    Some(later) if after.is_some() => later.clone(),
                    _ => state.lock().unwrap().clone(),
                };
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
        service_for(neighbor, reader)
    }

    /// A service with one neighbor. The peer manager is asked for the reader
    /// and nothing else.
    fn service_for(neighbor: &'static str, reader: PrePolicyReader) -> PolicyService {
        let (peer_tx, mut peer_rx) = mpsc::channel(4);
        tokio::spawn(async move {
            while let Some(command) = peer_rx.recv().await {
                match command {
                    PeerManagerCommand::GetPrePolicyReader { peer, reply } => {
                        let known = peer.to_string() == neighbor;
                        let _ = reply.send(known.then(|| reader.clone()));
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
        let svc = service(&Arc::new(Mutex::new(whole_page(rows))), None);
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

    /// A page of another session cannot continue this listing: rows before the
    /// token would be missing and rows of the old session would stay. Routes
    /// that come and go on one session do not end it.
    #[tokio::test]
    async fn a_listing_ends_when_the_session_restarts() {
        let rows = || (1..4).map(|last| row(v4(last), true, vec![])).collect();
        let state = Arc::new(Mutex::new(whole_page(rows())));
        let svc = service(&state, None);
        let first = call(&svc, request(1, "")).await.unwrap();

        state.lock().unwrap().version = PrePolicyVersion::new((1, 2), None);
        let second = call(&svc, request(1, &first.next_page_token)).await;
        assert_eq!(second.unwrap().routes.len(), 1);

        state.lock().unwrap().version = PrePolicyVersion::new((2, 0), None);
        let error = call(&svc, request(1, &first.next_page_token)).await;
        let error = error.unwrap_err();
        assert_eq!(error.code(), Code::Aborted);
        assert!(error.message().contains("list again"), "{error}");
    }

    /// The operator reads the reason and one command to run.
    #[tokio::test]
    async fn an_incomplete_family_reports_its_reason_and_fix() {
        let mut page = whole_page(vec![row(v4(1), true, vec![])]);
        page.families[0].gap = Some((PrePolicyGap::StartedLate, PrePolicyAction::RouteRefresh));
        page.families[1].gap = Some((PrePolicyGap::CeilingExceeded, PrePolicyAction::SessionReset));
        let svc = service(&Arc::new(Mutex::new(page)), None);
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
        let svc = service(&Arc::new(Mutex::new(whole_page(rows))), None);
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

    const INSTALLED: &str = r"
prefix-set blocked { 203.0.2.0/24 }
policy hygiene { term block { if route.prefix in blocked { reject } } term rest { accept } }
policy member { term rest { set local-pref 200; accept } }
";

    fn installed() -> rustbgpd_policy::PolicyChain {
        installed_rpol_chain(INSTALLED, &["hygiene", "member"])
    }

    /// Compare a whole candidate chain with the installed import chain.
    fn import_request(source: &str, policies: &[&str]) -> proto::ComparePolicyRequest {
        proto::ComparePolicyRequest {
            rpol_source: source.to_string(),
            policies: policies.iter().map(ToString::to_string).collect(),
            peer: PEER.to_string(),
            max_samples: 1000,
            direction: "import".to_string(),
            ..Default::default()
        }
    }

    async fn compare(
        svc: PolicyService,
        request: proto::ComparePolicyRequest,
    ) -> Result<proto::ComparePolicyResponse, Status> {
        // Import never asks the RIB.
        let (rib_tx, _rib_rx) = mpsc::channel(1);
        Rpc::compare_policy(&svc.with_rib_query(rib_tx), Request::new(request))
            .await
            .map(tonic::Response::into_inner)
    }

    fn prefixes(routes: &[proto::ComparePolicyRoute]) -> Vec<&str> {
        routes.iter().map(|route| route.prefix.as_str()).collect()
    }

    /// A route the installed chain rejects is compared like any other, over
    /// every page, and the baseline is the session's import chain.
    #[tokio::test]
    async fn import_comparison_sees_rejected_routes_on_every_page() {
        let mut rows: Vec<_> = (0..=250)
            .flat_map(|last| (0..5).map(move |path| (last, path)))
            .map(|(last, path_id)| {
                let mut row = row(v4(last), last != 2, vec![]);
                row.route.path_id = path_id;
                row
            })
            .collect();
        assert!(rows.len() > PRE_POLICY_MAX_PAGE_SIZE);
        rows.push(row(v6(1), true, vec![]));
        let mut page = whole_page(rows);
        page.chain = Some(installed().compiled_shared());
        let svc = service(&Arc::new(Mutex::new(page)), None);

        let candidate = INSTALLED.replace("203.0.2.0/24", "203.0.250.0/24");
        let response = compare(svc, import_request(&candidate, &["hygiene", "member"]))
            .await
            .unwrap();
        assert!(response.compiled, "{}", response.diagnostics);
        assert_eq!(response.direction, "import");
        assert_eq!(response.installed_chain, ["hygiene", "member"]);
        assert_eq!(response.routes_evaluated, 1256);
        assert_eq!(response.newly_accepted, 5);
        assert_eq!(response.newly_rejected, 5);
        assert_eq!(response.attributes_changed, 0);
        assert_eq!(prefixes(&response.newly_accepted_routes), ["203.0.2.0"; 5]);
        assert_eq!(
            prefixes(&response.newly_rejected_routes),
            ["203.0.250.0"; 5]
        );
        assert_eq!(response.newly_accepted_routes[0].peer, PEER);
    }

    #[tokio::test]
    async fn import_comparison_replaces_one_installed_member() {
        let mut page = whole_page(vec![
            row(v4(1), true, vec![]),
            row(v4(2), false, vec![]),
            row(v6(1), true, vec![]),
        ]);
        page.chain = Some(installed().compiled_shared());
        let svc = service(&Arc::new(Mutex::new(page)), None);
        let request = proto::ComparePolicyRequest {
            replace_member: "member".into(),
            afi_safi: proto::AddressFamily::Ipv4Unicast.into(),
            ..import_request("policy new { term t { accept } }", &["new"])
        };
        let response = compare(svc, request).await.unwrap();
        assert_eq!(response.candidate_chain, ["hygiene", "new"]);
        assert_eq!(response.routes_evaluated, 2);
        assert_eq!(response.newly_accepted, 0);
        assert_eq!(prefixes(&response.attributes_changed_routes), ["203.0.1.0"]);
    }

    /// `next-hop self` means the address live import installs: the received
    /// one when an IPv6 route has no local IPv6 address, and the same as a
    /// chain that names that address.
    #[tokio::test]
    async fn import_comparison_resolves_next_hop_self() {
        let member = |set: &str| format!("policy member {{ term t {{ {set} accept }} }}");
        let to_self = member("set next-hop self;");
        let cases = [
            (v6(1), member(""), None, 0),
            (v6(1), member(""), Some("2001:db8::1"), 1),
            (v4(1), member("set next-hop 198.51.100.1;"), None, 0),
            (v4(1), member("set next-hop 198.51.100.2;"), None, 1),
        ];
        for (prefix, installed, ipv6, changed) in cases {
            let mut page = whole_page(vec![row(prefix, true, vec![])]);
            page.chain = Some(installed_rpol_chain(&installed, &["member"]).compiled_shared());
            page.next_hop_self.ipv6 = ipv6.map(|address| address.parse().unwrap());
            let svc = service(&Arc::new(Mutex::new(page)), None);
            let response = compare(svc, import_request(&to_self, &["member"])).await;
            let response = response.unwrap();
            assert_eq!(response.routes_evaluated, 1);
            assert_eq!(response.attributes_changed, changed, "{installed} {ipv6:?}");
        }
    }

    /// A sample keeps the endpoint its page was read with when the neighbor
    /// rebinds before the comparison converts and evaluates the page; the
    /// peer context still matches the source key and the interface.
    #[tokio::test]
    async fn import_comparison_samples_keep_the_page_endpoint_across_a_rebind() {
        let moving = rustbgpd_rib::PeerId::allocate(rustbgpd_rib::PeerEndpoint::new(
            "fe80::1".parse().unwrap(),
            Some("eth0"),
            None,
        ));
        let mut route = row(v4(1), true, vec![]);
        route.route.peer = moving;
        route.route.aspa_context = rustbgpd_rib::route::AspaContextId::intern_scoped(
            rustbgpd_wire::AspaValidationContext::default(),
            Some("eth0"),
        );
        let mut page = whole_page(vec![route]);
        page.chain =
            Some(installed_rpol_chain("policy p { term t { accept } }", &["p"]).compiled_shared());
        let state = Arc::new(Mutex::new(page));
        let svc = service_for_neighbor("fe80::1%eth0", &state, None);
        assert!(moving.rebind(rustbgpd_rib::PeerEndpoint::new(
            "fe80::99".parse().unwrap(),
            Some("eth1"),
            None,
        )));
        let mut request = import_request(
            "policy new { term t { if peer.asn == 65002 { reject } } \
             term rest { accept } }",
            &["new"],
        );
        request.peer = "fe80::1%eth0".into();
        let response = compare(svc, request).await.unwrap();
        assert!(response.compiled, "{}", response.diagnostics);
        assert_eq!(response.routes_evaluated, 1);
        assert_eq!(response.newly_rejected, 1);
        let sample = &response.newly_rejected_routes[0];
        assert_eq!(sample.peer, "fe80::1");
        assert_eq!(sample.peer_interface, "eth0");
        assert!(moving.release());
    }

    /// Paths of one prefix are told apart by their path ID.
    #[tokio::test]
    async fn import_comparison_samples_name_the_path() {
        let paths = [(1, 10), (2, 20)].map(|(path_id, med)| {
            let mut row = row(v4(1), true, vec![PathAttribute::Med(med)]);
            row.route.path_id = path_id;
            row
        });
        let svc = service(&Arc::new(Mutex::new(whole_page(paths.into()))), None);
        let candidate = "policy new { term t { if route.med == 20 { reject } } \
                         term rest { accept } }";
        let response = compare(svc, import_request(candidate, &["new"])).await;
        let rejected = response.unwrap().newly_rejected_routes;
        let paths: Vec<_> = rejected.iter().map(|route| route.path_id).collect();
        assert_eq!(paths, [2]);
    }

    /// Samples are cut before the response outgrows a client's default 4 MiB
    /// message limit, and the counts still cover every route.
    #[tokio::test]
    async fn import_comparison_cuts_samples_at_the_byte_budget() {
        let run = async |communities: u32| {
            let rows = (0..=249)
                .flat_map(|last| (0..4).map(move |path| (last, path)))
                .map(|(last, path_id)| {
                    let mut row = row(v4(last), true, vec![]);
                    row.route.path_id = path_id;
                    row
                })
                .collect();
            let svc = service(&Arc::new(Mutex::new(whole_page(rows))), None);
            let mut source = String::from("policy new { term t { ");
            for value in 0..communities {
                use std::fmt::Write;
                let _ = write!(source, "add community 65001:{value}; ");
            }
            source.push_str("accept } }");
            compare(svc, import_request(&source, &["new"]))
                .await
                .unwrap()
        };
        let cut = run(256).await;
        assert!(prost::Message::encoded_len(&cut) < 4 * 1024 * 1024);
        assert_eq!(cut.attributes_changed, 1000);
        assert!(cut.samples_truncated);
        assert!(cut.attributes_changed_routes.len() > 100);
        let whole = run(1).await;
        assert_eq!(whole.attributes_changed_routes.len(), 1000);
        assert!(!whole.samples_truncated);
    }

    /// A family still filling is compared, and the answer says so.
    #[tokio::test]
    async fn import_comparison_names_families_without_end_of_rib() {
        let mut page = whole_page(vec![row(v4(1), true, vec![])]);
        page.families[1].end_of_rib = false;
        let state = Arc::new(Mutex::new(page));
        for (family, expected) in [
            (proto::AddressFamily::Unspecified, true),
            (proto::AddressFamily::Ipv6Unicast, true),
            (proto::AddressFamily::Ipv4Unicast, false),
        ] {
            let request = proto::ComparePolicyRequest {
                afi_safi: family.into(),
                ..import_request(INSTALLED, &["member"])
            };
            let response = compare(service(&state, None), request).await.unwrap();
            let ipv6 = i32::from(proto::AddressFamily::Ipv6Unicast);
            let pending: Vec<i32> = expected.then_some(ipv6).into_iter().collect();
            assert_eq!(response.families_without_end_of_rib, pending, "{family:?}");
        }
    }

    /// A comparison that would miss routes is refused with the setting, the
    /// reason and the fix. Another family's gap does not matter.
    #[tokio::test]
    async fn import_comparison_refuses_incomplete_input() {
        let run = async |edit: fn(&mut PrePolicyPage), family| {
            let mut page = whole_page(vec![row(v4(1), true, vec![])]);
            edit(&mut page);
            let request = proto::ComparePolicyRequest {
                afi_safi: proto::AddressFamily::into(family),
                ..import_request(INSTALLED, &["member"])
            };
            compare(service(&Arc::new(Mutex::new(page)), None), request).await
        };
        let any = proto::AddressFamily::Unspecified;
        let late = |page: &mut PrePolicyPage| {
            page.families[1].gap = Some((PrePolicyGap::StartedLate, PrePolicyAction::RouteRefresh));
        };
        let refusals: [(fn(&mut PrePolicyPage), _, _); 6] = [
            (
                |page| {
                    page.families[0].gap = Some((PrePolicyGap::Sweeping, PrePolicyAction::Wait));
                },
                any,
                "did not send again are being removed; wait until that is done",
            ),
            (|page| page.enabled = false, any, "off"),
            (|page| page.established = false, any, "not established"),
            (late, any, "refresh-in --family ipv6_unicast"),
            (
                |page| {
                    page.families[0].gap =
                        Some((PrePolicyGap::RefreshTimedOut, PrePolicyAction::SessionReset));
                },
                proto::AddressFamily::Ipv4Unicast,
                "rbgp neighbor 192.0.2.1 reset",
            ),
            (
                |page| page.families.truncate(1),
                proto::AddressFamily::Ipv6Unicast,
                "not negotiated",
            ),
        ];
        for (edit, family, expected) in refusals {
            let error = run(edit, family).await.unwrap_err();
            assert_eq!(error.code(), Code::FailedPrecondition, "{expected}");
            for part in ["retain_pre_policy", expected] {
                assert!(error.message().contains(part), "{}", error.message());
            }
        }
        let response = run(late, proto::AddressFamily::Ipv4Unicast).await;
        assert_eq!(response.unwrap().routes_evaluated, 1);

        let request = proto::ComparePolicyRequest {
            direction: "both".into(),
            ..import_request(INSTALLED, &["member"])
        };
        let svc = service(&Arc::new(Mutex::new(whole_page(vec![]))), None);
        let error = compare(svc, request).await.unwrap_err();
        assert_eq!(error.code(), Code::InvalidArgument);
    }

    /// Routes, validation data or completeness that change between two pages
    /// end the walk without a result.
    #[tokio::test]
    async fn import_comparison_reads_one_state() {
        let rows = || {
            (0..=250)
                .flat_map(|last| (0..5).map(move |path| (last, path)))
                .map(|(last, path_id)| {
                    let mut row = row(v4(last), true, vec![]);
                    row.route.path_id = path_id;
                    row
                })
                .collect()
        };
        let validated = |page: &mut PrePolicyPage| {
            let tables = rustbgpd_rpki::ValidationSnapshot::new(
                Some(Arc::new(rustbgpd_rpki::VrpTable::new(vec![]))),
                None,
            );
            page.version = PrePolicyVersion::new((1, 1), Some(tables));
        };
        let withheld = |page: &mut PrePolicyPage| {
            page.families[0].gap =
                Some((PrePolicyGap::LimitWithheld, PrePolicyAction::RouteRefresh));
        };
        let changes: [(fn(&mut PrePolicyPage), _); 4] = [
            (
                |page| page.version = PrePolicyVersion::new((1, 2), None),
                Some(Code::Aborted),
            ),
            (validated, Some(Code::Aborted)),
            (withheld, Some(Code::FailedPrecondition)),
            (|_| {}, None),
        ];
        for (change, expected) in changes {
            let mut later = whole_page(rows());
            change(&mut later);
            let svc = service(&Arc::new(Mutex::new(whole_page(rows()))), Some(later));
            let result = compare(svc, import_request(INSTALLED, &["member"])).await;
            assert_eq!(result.err().map(|error| error.code()), expected);
        }
    }

    async fn read_message(
        stream: &mut tokio::net::TcpStream,
        buffer: &mut bytes::BytesMut,
    ) -> rustbgpd_wire::Message {
        use tokio::io::AsyncReadExt;
        let max = rustbgpd_wire::MAX_MESSAGE_LEN;
        loop {
            if let Ok(Some(len)) = rustbgpd_wire::peek_message_length(buffer, max)
                && buffer.len() >= usize::from(len)
            {
                let mut frame = buffer.split_to(usize::from(len)).freeze();
                return rustbgpd_wire::decode_message(&mut frame, max).unwrap();
            }
            assert!(stream.read_buf(buffer).await.unwrap() > 0, "session closed");
        }
    }

    /// A session that keeps its input, with a peer group, one VRP that makes
    /// 203.0.11.0/24 Invalid and an ASPA record that makes its paths Valid. Keep the validation sender alive.
    fn retaining_session(
        addr: std::net::SocketAddr,
        source: &str,
    ) -> (
        rustbgpd_transport::PeerHandle,
        tokio::sync::watch::Sender<rustbgpd_rpki::ValidationSnapshot>,
    ) {
        let mut peer = rustbgpd_fsm::PeerConfig::new(65_001, 65_002, Ipv4Addr::new(10, 0, 0, 1));
        peer.connect_retry_secs = 5;
        let mut config = rustbgpd_transport::TransportConfig::new(peer, addr);
        config.retain_pre_policy = true;
        config.peer_group = Some("members".into());
        let vrps = rustbgpd_rpki::VrpTable::new(vec![rustbgpd_rpki::VrpEntry {
            prefix: "203.0.11.0".parse().unwrap(),
            prefix_len: 24,
            max_len: 24,
            origin_asn: 1,
        }]);
        // The path 65002 65010 is Valid: 65002 is 65010's provider.
        let snapshot = rustbgpd_rpki::ValidationSnapshot::new(
            Some(Arc::new(vrps)),
            Some(Arc::new(rustbgpd_rpki::AspaTable::new(vec![
                rustbgpd_rpki::AspaRecord {
                    customer_asn: 65_010,
                    provider_asns: vec![65_002],
                },
            ]))),
        );
        let (validation_tx, validation_rx) = tokio::sync::watch::channel(snapshot);
        let (rib_tx, mut rib_rx) = mpsc::channel(64);
        let handle = rustbgpd_transport::PeerHandle::spawn(
            config,
            rustbgpd_telemetry::BgpMetrics::new(),
            rib_tx,
            Some(installed_rpol_chain(source, &["session"])),
            None,
            None,
            None,
            Some(validation_rx),
            false,
        );
        tokio::spawn(async move { while rib_rx.recv().await.is_some() {} });
        (handle, validation_tx)
    }

    /// What the neighbor sends: OPEN, KEEPALIVE and `routes` announcements,
    /// each with its index as MED and third prefix octet.
    fn peer_output(routes: u8) -> Vec<u8> {
        use rustbgpd_wire::{AsPath, AsPathSegment, Capability, Message, Origin, UpdateMessage};
        let open = Message::Open(rustbgpd_wire::OpenMessage {
            version: 4,
            my_as: 65_002,
            hold_time: 90,
            bgp_identifier: Ipv4Addr::new(10, 0, 0, 2),
            capabilities: vec![
                Capability::MultiProtocol {
                    afi: Afi::Ipv4,
                    safi: rustbgpd_wire::Safi::Unicast,
                },
                Capability::FourOctetAs { asn: 65_002 },
            ],
        });
        let mut out = Vec::new();
        for message in [open, Message::Keepalive] {
            out.extend_from_slice(&rustbgpd_wire::encode_message(&message).unwrap());
        }
        for last in 0..routes {
            let attributes = [
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::AsPath(AsPath {
                    segments: vec![AsPathSegment::AsSequence(vec![65_002, 65_010])],
                }),
                PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
                PathAttribute::Med(last.into()),
                // Discarded on an eBGP session before import policy.
                PathAttribute::LocalPref(700),
                PathAttribute::Communities(vec![(65_002 << 16) | 7]),
            ];
            let entry = rustbgpd_wire::Ipv4NlriEntry {
                path_id: 0,
                prefix: Ipv4Prefix::new(Ipv4Addr::new(203, 0, last, 0), 24),
            };
            let update = UpdateMessage::build(
                &[entry],
                &[],
                &attributes,
                true,
                false,
                rustbgpd_wire::Ipv4UnicastMode::Body,
            );
            out.extend_from_slice(
                &rustbgpd_wire::encode_message(&Message::Update(update)).unwrap(),
            );
        }
        out
    }

    /// The comparison gives policy what the session's import evaluation gave
    /// it. Each guard below rejects one announced route by a different field;
    /// a field the comparison lost would accept the route on the installed
    /// side and leave it out of `newly_accepted`.
    #[tokio::test]
    async fn import_comparison_evaluates_what_the_session_evaluated() {
        use tokio::io::AsyncWriteExt;

        const GUARDS: [&str; 14] = [
            "peer.asn == 65002",
            "peer.address == 127.0.0.1",
            "peer.group == \"members\"",
            "route.next-hop == 10.0.0.2",
            "route.route-type == external",
            "route.family == ipv4-unicast",
            "route.as-path.len == 2",
            "route.as-path matches \"^65002 65010$\"",
            "route.as-path.first == 65002",
            "route.origin-as == 65010",
            "route.communities has 65002:7",
            "route.rpki == invalid",
            "route.aspa == valid",
            "!(exists route.local-pref)",
        ];
        let mut source = String::from("policy session {\n");
        for (index, guard) in GUARDS.iter().enumerate() {
            use std::fmt::Write;
            let _ = writeln!(
                source,
                "term t{index} {{ if route.med == {index} && {guard} {{ reject }} }}"
            );
        }
        source.push_str("term rest { accept }\n}\npolicy open { term t { accept } }\n");

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (handle, _validation) = retaining_session(addr, &source);
        handle.start().await.unwrap();
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buffer = bytes::BytesMut::new();
        let received = read_message(&mut stream, &mut buffer).await;
        assert!(matches!(received, rustbgpd_wire::Message::Open(_)));
        let routes = u8::try_from(GUARDS.len() + 1).unwrap();
        stream.write_all(&peer_output(routes)).await.unwrap();

        let svc = || service_for("127.0.0.1", handle.pre_policy_reader());
        let listing = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let request = proto::ListPrePolicyRoutesRequest {
                    peer_address: "127.0.0.1".into(),
                    ..Default::default()
                };
                let listing = call(&svc(), request).await.unwrap();
                if listing.routes.len() > GUARDS.len() {
                    break listing;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        assert!(listing.families[0].complete, "{listing:?}");
        let rejected: Vec<_> = listing
            .routes
            .iter()
            .filter(|row| !row.accepted)
            .map(|row| row.route.as_ref().unwrap().prefix.as_str())
            .collect();
        assert_eq!(rejected.len(), GUARDS.len(), "every guard matched live");

        let request = |policy: &str| proto::ComparePolicyRequest {
            peer: "127.0.0.1".into(),
            ..import_request(&source, &[policy])
        };
        let open = compare(svc(), request("open")).await.unwrap();
        assert_eq!(open.routes_evaluated, u64::from(routes));
        assert_eq!(prefixes(&open.newly_accepted_routes), rejected);
        assert_eq!((open.newly_rejected, open.attributes_changed), (0, 0));
        let same = compare(svc(), request("session")).await.unwrap();
        assert_eq!(
            (same.newly_rejected, same.newly_accepted),
            (0, 0),
            "{same:?}"
        );
    }

    /// A session that ended and a session that stalls must read differently
    /// to the operator, and neither is an empty listing.
    #[tokio::test(start_paused = true)]
    async fn pre_policy_session_gone_and_timeout_are_distinct() {
        let (session_tx, _session_rx) = mpsc::channel(1);
        let gone = PrePolicyReader::new(&session_tx);
        drop(session_tx);
        let svc = service_for(PEER, gone);
        let error = call(&svc, request(0, "")).await.unwrap_err();
        assert_eq!(error.code(), Code::NotFound);
        assert_eq!(
            error.message(),
            format!("the session for neighbor {PEER} ended")
        );

        let (session_tx, mut session_rx) = mpsc::channel::<PeerCommand>(4);
        let reader = PrePolicyReader::new(&session_tx);
        let held = tokio::spawn(async move {
            let mut replies = Vec::new();
            while let Some(command) = session_rx.recv().await {
                match command {
                    PeerCommand::ListPrePolicyRoutes { reply, .. } => replies.push(reply),
                    _ => panic!("unexpected session command"),
                }
            }
        });
        let timed_out = service_for(PEER, reader);
        let error = call(&timed_out, request(0, "")).await.unwrap_err();
        assert_eq!(error.code(), Code::DeadlineExceeded);
        assert_eq!(
            error.message(),
            format!("neighbor {PEER} did not answer the pre-policy route query in time")
        );
        held.abort();
        drop(session_tx);
    }

    /// The IPv4 family filter reaches the session request, and a page whose
    /// last row is IPv6 binds the continuation token to the IPv6 key.
    #[tokio::test]
    async fn list_filters_ipv4_and_binds_v6_continuation_tokens() {
        let rows = vec![
            row(v4(1), true, vec![]),
            row(v6(1), true, vec![]),
            row(v6(2), true, vec![]),
        ];
        let svc = service(&Arc::new(Mutex::new(whole_page(rows))), None);

        let ipv4 = proto::ListPrePolicyRoutesRequest {
            afi_safi: proto::AddressFamily::Ipv4Unicast.into(),
            ..request(0, "")
        };
        let page = call(&svc, ipv4).await.unwrap();
        assert_eq!(
            page.routes
                .iter()
                .map(|row| row.route.as_ref().unwrap().prefix.as_str())
                .collect::<Vec<_>>(),
            ["203.0.1.0"]
        );
        assert_eq!(page.families.len(), 1);
        assert_eq!(
            page.families[0].afi_safi,
            proto::AddressFamily::Ipv4Unicast as i32
        );

        let v6_request = |token: &str| proto::ListPrePolicyRoutesRequest {
            afi_safi: proto::AddressFamily::Ipv6Unicast.into(),
            ..request(1, token)
        };
        let first = call(&svc, v6_request("")).await.unwrap();
        assert_eq!(first.routes.len(), 1);
        assert_eq!(
            first.routes[0].route.as_ref().unwrap().prefix,
            "2001:db8:1::"
        );
        assert_ne!(first.next_page_token, "");
        let second = call(&svc, v6_request(&first.next_page_token))
            .await
            .unwrap();
        assert_eq!(second.routes.len(), 1);
        assert_eq!(
            second.routes[0].route.as_ref().unwrap().prefix,
            "2001:db8:2::"
        );
        assert_eq!(second.next_page_token, "");
    }

    #[tokio::test]
    async fn import_comparison_applies_local_asn_prepend_while_list_keeps_wire_path() {
        let wire_as_path = rustbgpd_wire::AsPath {
            segments: vec![rustbgpd_wire::AsPathSegment::AsSequence(vec![
                65_002, 65_010,
            ])],
        };
        let mut page = whole_page(vec![row(
            v4(1),
            true,
            vec![PathAttribute::AsPath(wire_as_path)],
        )]);
        let require_local_as = r#"policy member { term t { if route.as-path matches "^65100 " { accept } } term d { reject } }"#;
        page.chain = Some(installed_rpol_chain(require_local_as, &["member"]).compiled_shared());
        page.import_local_asn_prepend = Some(65_100);
        let state = Arc::new(Mutex::new(page));

        // ComparePolicy sees [65100, 65002, 65010], so installed permits and
        // a deny-all candidate reports newly_rejected == 1.
        let svc = service(&state, None);
        let deny_all = "policy member { term d { reject } }";
        let response = compare(svc, import_request(deny_all, &["member"]))
            .await
            .unwrap();
        assert_eq!(response.routes_evaluated, 1);
        assert_eq!(response.newly_rejected, 1);
        assert_eq!(response.newly_accepted, 0);
        assert_eq!(response.attributes_changed, 0);

        // Comparing against the identical policy produces an empty diff.
        let svc = service(&state, None);
        let same = compare(svc, import_request(require_local_as, &["member"]))
            .await
            .unwrap();
        assert_eq!(same.routes_evaluated, 1);
        assert_eq!(same.newly_rejected, 0);
        assert_eq!(same.newly_accepted, 0);
        assert_eq!(same.attributes_changed, 0);

        // ListPrePolicyRoutes stays on the raw wire path without 65100.
        let svc = service(&state, None);
        let listed = call(&svc, request(0, "")).await.unwrap();
        assert_eq!(listed.routes.len(), 1);
        assert_eq!(
            listed.routes[0].route.as_ref().unwrap().as_path,
            vec![65_002, 65_010]
        );
    }
}
