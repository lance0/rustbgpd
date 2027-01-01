//! Bounded RPKI origin and ASPA path diagnostics.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};

use rustbgpd_rpki::{
    CacheQueryHandle, MAX_COVERING_VRPS, ValidationSnapshot, VrpEntry, VrpListMatch,
};
use rustbgpd_wire::{
    AsPath, AsPathSegment, AspaValidation, BgpRole, Ipv4Prefix, Ipv6Prefix, Prefix, RpkiValidation,
};
use tonic::{Request, Response, Status};

use crate::proto::rpki_service_server::RpkiService as RpkiServiceTrait;
use crate::proto::{
    AcceptedRpkiCacheState, AspaInvalidHop, AspaLocalRole, AspaSegmentKind, CoveringVrp,
    ListRpkiCachesRequest, ListRpkiCachesResponse, ListVrpsRequest, ListVrpsResponse, ListedVrp,
    LookupAspaRequest, LookupAspaResponse, RouteAspaValidation, RouteOriginValidation,
    RpkiCacheState, ValidateRouteOriginRequest, ValidateRouteOriginResponse, VerifyAsPathRequest,
    VerifyAsPathResponse,
};

/// Synchronous daemon-owned reader for the latest authoritative validation snapshot.
///
/// Implementations clone the current [`ValidationSnapshot`] and release any watch
/// borrow before returning. Response construction therefore never retains a
/// borrow of the live snapshot channel.
pub type ValidationSnapshotFn = Arc<dyn Fn() -> ValidationSnapshot + Send + Sync>;

/// One configured RTR cache endpoint and its last dial failure.
#[derive(Debug)]
pub struct CacheEndpoint {
    /// Host name and port as configured, or the canonical numeric endpoint.
    pub address: String,
    /// Last failed connection attempt reason, cleared on a successful connection.
    pub last_error: Mutex<Option<String>>,
    /// Peer address of the latest successful connection, when dialed by name.
    pub connected_address: Mutex<Option<SocketAddr>>,
}

/// RTR cache inventory handle plus endpoint identity and dial failure state.
#[derive(Clone)]
pub struct CacheQueries {
    /// Actor-owned inventory query lane.
    pub handle: CacheQueryHandle,
    /// Inventory cache socket-address keys (not resolved dial addresses) to their
    /// configured endpoint.
    pub endpoints: Arc<BTreeMap<SocketAddr, CacheEndpoint>>,
}

/// RPKI diagnostic service backed by the daemon's current validation snapshot.
#[derive(Clone)]
pub struct RpkiService {
    snapshot: ValidationSnapshotFn,
    cache_queries: Option<CacheQueries>,
}

impl From<rustbgpd_rpki::AspaInvalidHop> for AspaInvalidHop {
    fn from(hop: rustbgpd_rpki::AspaInvalidHop) -> Self {
        Self {
            customer_asn: hop.customer_asn,
            provider_asn: hop.provider_asn,
        }
    }
}

impl RpkiService {
    /// Construct a service from the daemon's narrow synchronous snapshot read.
    #[must_use]
    pub fn new(snapshot: ValidationSnapshotFn) -> Self {
        Self {
            snapshot,
            cache_queries: None,
        }
    }

    #[must_use]
    pub fn with_cache_queries(mut self, cache_queries: Option<CacheQueries>) -> Self {
        self.cache_queries = cache_queries;
        self
    }

    /// The refusal of a check without a `kind` table: a configured cache can
    /// still deliver one, so only then is a retry of use.
    fn no_snapshot(&self, kind: &str) -> Status {
        if self.cache_queries.is_some() {
            Status::unavailable(format!("no authoritative {kind} snapshot is available yet"))
        } else {
            Status::failed_precondition(format!(
                "no authoritative {kind} snapshot: no RPKI cache is configured"
            ))
        }
    }
}

fn parse_prefix(request: &ValidateRouteOriginRequest) -> Result<Prefix, Status> {
    if request.prefix.contains('/') {
        return Err(Status::invalid_argument(
            "prefix must be a bare IP address; provide prefix_length separately",
        ));
    }
    let address = request
        .prefix
        .parse::<IpAddr>()
        .map_err(|_| Status::invalid_argument("prefix must be a valid IPv4 or IPv6 address"))?;
    let length = request
        .prefix_length
        .ok_or_else(|| Status::invalid_argument("prefix_length is required"))?;
    match address {
        IpAddr::V4(address) if length <= 32 => Ok(Prefix::V4(Ipv4Prefix::new(
            address,
            u8::try_from(length).expect("validated IPv4 prefix length fits u8"),
        ))),
        IpAddr::V6(address) if length <= 128 => Ok(Prefix::V6(Ipv6Prefix::new(
            address,
            u8::try_from(length).expect("validated IPv6 prefix length fits u8"),
        ))),
        IpAddr::V4(_) => Err(Status::invalid_argument(
            "prefix_length must be between 0 and 32 for IPv4",
        )),
        IpAddr::V6(_) => Err(Status::invalid_argument(
            "prefix_length must be between 0 and 128 for IPv6",
        )),
    }
}

const fn validation_to_proto(validation: RpkiValidation) -> RouteOriginValidation {
    match validation {
        RpkiValidation::Valid => RouteOriginValidation::Valid,
        RpkiValidation::Invalid => RouteOriginValidation::Invalid,
        RpkiValidation::NotFound => RouteOriginValidation::NotFound,
    }
}

const MAX_ASPA_PROVIDERS: usize = 256;
const MAX_ASPA_PATH_ASNS: usize = 4096;

fn parse_aspa_context(request: &VerifyAsPathRequest) -> Result<Option<BgpRole>, Status> {
    if request.neighbor_asn == 0 {
        return Err(Status::invalid_argument("neighbor_asn must be nonzero"));
    }
    match AspaLocalRole::try_from(request.local_role) {
        Ok(AspaLocalRole::None) => Ok(None),
        Ok(AspaLocalRole::Provider) => Ok(Some(BgpRole::Provider)),
        Ok(AspaLocalRole::Customer) => Ok(Some(BgpRole::Customer)),
        Ok(AspaLocalRole::Peer) => Ok(Some(BgpRole::Peer)),
        Ok(AspaLocalRole::RouteServer) => Ok(Some(BgpRole::RouteServer)),
        Ok(AspaLocalRole::RsClient) => Ok(Some(BgpRole::RouteServerClient)),
        _ => Err(Status::invalid_argument(
            "local_role must be explicitly selected",
        )),
    }
}

fn parse_aspa_path(request: &VerifyAsPathRequest) -> Result<AsPath, Status> {
    if request.segments.len() > MAX_ASPA_PATH_ASNS {
        return Err(Status::invalid_argument("AS_PATH exceeds 4096 segments"));
    }
    let mut count = 0_usize;
    let mut segments = Vec::with_capacity(request.segments.len());
    for segment in &request.segments {
        if segment.asns.len() > MAX_ASPA_PATH_ASNS - count {
            return Err(Status::invalid_argument("AS_PATH exceeds 4096 ASNs"));
        }
        if segment.asns.is_empty() || segment.asns.contains(&0) {
            return Err(Status::invalid_argument(
                "AS_PATH segments must contain nonzero ASNs",
            ));
        }
        count += segment.asns.len();
        segments.push(match AspaSegmentKind::try_from(segment.kind) {
            Ok(AspaSegmentKind::Sequence) => AsPathSegment::AsSequence(segment.asns.clone()),
            Ok(AspaSegmentKind::Set) => AsPathSegment::AsSet(segment.asns.clone()),
            _ => {
                return Err(Status::invalid_argument(
                    "AS_PATH segment kind must be SEQUENCE or SET",
                ));
            }
        });
    }
    Ok(AsPath { segments })
}

const VRP_LIST_KIND: &str = "vrps";
const DEFAULT_VRP_PAGE_SIZE: u32 = 100;
const MAX_VRP_PAGE_SIZE: u32 = 1000;

struct VrpPageToken {
    version: u64,
    after: VrpEntry,
}

fn parse_list_vrps_filter(
    request: &ListVrpsRequest,
) -> Result<Option<(Prefix, VrpListMatch)>, Status> {
    if request.prefix.is_empty() {
        if request.prefix_length.is_some() {
            return Err(Status::invalid_argument("prefix_length requires prefix"));
        }
        if request.below {
            return Err(Status::invalid_argument("below requires prefix"));
        }
        return Ok(None);
    }
    if request.prefix.contains('/') {
        return Err(Status::invalid_argument(
            "prefix must be a bare IP address; provide prefix_length separately",
        ));
    }
    let address = request
        .prefix
        .parse::<IpAddr>()
        .map_err(|_| Status::invalid_argument("prefix must be a valid IPv4 or IPv6 address"))?;
    let length = request
        .prefix_length
        .ok_or_else(|| Status::invalid_argument("prefix_length is required"))?;
    let prefix = match address {
        IpAddr::V4(address) if length <= 32 => Prefix::V4(Ipv4Prefix::new(
            address,
            u8::try_from(length).expect("validated IPv4 prefix length fits u8"),
        )),
        IpAddr::V6(address) if length <= 128 => Prefix::V6(Ipv6Prefix::new(
            address,
            u8::try_from(length).expect("validated IPv6 prefix length fits u8"),
        )),
        IpAddr::V4(_) => {
            return Err(Status::invalid_argument(
                "prefix_length must be between 0 and 32 for IPv4",
            ));
        }
        IpAddr::V6(_) => {
            return Err(Status::invalid_argument(
                "prefix_length must be between 0 and 128 for IPv6",
            ));
        }
    };
    let mode = if request.below {
        VrpListMatch::Below
    } else {
        VrpListMatch::Covering
    };
    Ok(Some((prefix, mode)))
}

fn vrp_list_scope(filter: Option<&(Prefix, VrpListMatch)>, origin_asn: Option<u32>) -> String {
    let filter = match filter {
        None => "all".to_string(),
        Some((prefix, VrpListMatch::Covering)) => format!("cover:{prefix}"),
        Some((prefix, VrpListMatch::Below)) => format!("below:{prefix}"),
    };
    match origin_asn {
        Some(asn) => format!("{filter}|origin:{asn}"),
        None => format!("{filter}|origin:any"),
    }
}

fn encode_vrp_cursor(entry: &VrpEntry) -> String {
    format!(
        "{}/{}/{}/{}",
        entry.prefix, entry.prefix_len, entry.origin_asn, entry.max_len
    )
}

fn decode_vrp_cursor(cursor: &str) -> Result<VrpEntry, Status> {
    let invalid = || Status::invalid_argument("invalid page_token");
    let mut parts = cursor.split('/');
    let (Some(addr), Some(prefix_len), Some(origin_asn), Some(max_len), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return Err(invalid());
    };
    let prefix = addr.parse::<IpAddr>().map_err(|_| invalid())?;
    let prefix_len = prefix_len.parse::<u8>().map_err(|_| invalid())?;
    let origin_asn = origin_asn.parse::<u32>().map_err(|_| invalid())?;
    let max_len = max_len.parse::<u8>().map_err(|_| invalid())?;
    let valid_len = match prefix {
        IpAddr::V4(_) => prefix_len <= 32,
        IpAddr::V6(_) => prefix_len <= 128,
    };
    if !valid_len {
        return Err(invalid());
    }
    Ok(VrpEntry {
        prefix,
        prefix_len,
        max_len,
        origin_asn,
    })
}

fn encode_vrp_page_token(version: u64, scope: &str, after: &VrpEntry) -> String {
    let key = format!("{version:x}:{}", encode_vrp_cursor(after));
    crate::list_page::encode_list_page_token(VRP_LIST_KIND, scope, &key)
}

fn decode_vrp_page_token(token: &str, scope: &str) -> Result<VrpPageToken, Status> {
    let invalid = || Status::invalid_argument("invalid page_token");
    if token.len() > crate::list_page::LIST_PAGE_TOKEN_MAX_LEN {
        return Err(invalid());
    }
    let payload = crate::rib_service::verified_page_token_payload(token).ok_or_else(invalid)?;
    let mut parts = payload.splitn(4, '|');
    let (Some("lp1"), Some(kind), Some(scope_hex), Some(key)) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(invalid());
    };
    if kind != VRP_LIST_KIND || scope_hex != crate::list_page::hex_encode(scope.as_bytes()) {
        return Err(Status::invalid_argument(
            "page_token belongs to a different VRP filter",
        ));
    }
    let (version_hex, cursor) = key.split_once(':').ok_or_else(invalid)?;
    let version = u64::from_str_radix(version_hex, 16).map_err(|_| invalid())?;
    let after = decode_vrp_cursor(cursor)?;
    Ok(VrpPageToken { version, after })
}

#[tonic::async_trait]
impl RpkiServiceTrait for RpkiService {
    async fn list_vrps(
        &self,
        request: Request<ListVrpsRequest>,
    ) -> Result<Response<ListVrpsResponse>, Status> {
        let request = request.into_inner();
        let filter = parse_list_vrps_filter(&request)?;
        let scope = vrp_list_scope(filter.as_ref(), request.origin_asn);
        let token = (!request.page_token.is_empty())
            .then(|| decode_vrp_page_token(&request.page_token, &scope))
            .transpose();
        let page_size = if request.page_size == 0 {
            DEFAULT_VRP_PAGE_SIZE
        } else {
            request.page_size.min(MAX_VRP_PAGE_SIZE)
        } as usize;
        let origin_asn = request.origin_asn;
        // A canceled RPC leaves its blocking job queued. Queue the reader,
        // not a table that might be retired before the worker starts.
        let snapshot = Arc::clone(&self.snapshot);
        let (version, page) = tokio::task::spawn_blocking(move || {
            let Some(table) = snapshot().vrp_table else {
                return Ok(None);
            };
            let version = table.version();
            let token = token?;
            if token.as_ref().is_some_and(|token| token.version != version) {
                return Err(crate::injection_service::walk_invalidated(
                    "VRP table changed during pagination; restart with an empty page_token",
                ));
            }
            let after = token.as_ref().map(|token| &token.after);
            Ok(Some((
                version,
                table.list_page(filter, origin_asn, after, page_size),
            )))
        })
        .await
        .map_err(|_| Status::internal("VRP listing task failed"))??
        .ok_or_else(|| self.no_snapshot("VRP"))?;
        let next_page_token = page
            .next
            .as_ref()
            .map(|next| encode_vrp_page_token(version, &scope, next))
            .unwrap_or_default();
        let vrps = page
            .rows
            .into_iter()
            .map(|row| ListedVrp {
                prefix: row.prefix.to_string(),
                prefix_length: u32::from(row.prefix_len),
                max_length: u32::from(row.max_len),
                origin_asn: row.origin_asn,
            })
            .collect();
        Ok(Response::new(ListVrpsResponse {
            vrps,
            next_page_token,
        }))
    }

    async fn lookup_aspa(
        &self,
        request: Request<LookupAspaRequest>,
    ) -> Result<Response<LookupAspaResponse>, Status> {
        let customer_asn = request.into_inner().customer_asn;
        if customer_asn == 0 {
            return Err(Status::invalid_argument("customer_asn must be nonzero"));
        }
        let table = (self.snapshot)()
            .aspa_table
            .ok_or_else(|| self.no_snapshot("ASPA"))?;
        let providers = table.providers(customer_asn);
        let rows = providers.unwrap_or_default();
        let omitted = rows.len().saturating_sub(MAX_ASPA_PROVIDERS);
        Ok(Response::new(LookupAspaResponse {
            customer_asn,
            found: providers.is_some(),
            provider_asns: rows[..rows.len().min(MAX_ASPA_PROVIDERS)].to_vec(),
            complete: omitted == 0,
            omitted: u64::try_from(omitted).unwrap_or(u64::MAX),
        }))
    }

    async fn verify_as_path(
        &self,
        request: Request<VerifyAsPathRequest>,
    ) -> Result<Response<VerifyAsPathResponse>, Status> {
        let request = request.into_inner();
        let role = parse_aspa_context(&request)?;
        let path = parse_aspa_path(&request)?;
        let table = (self.snapshot)()
            .aspa_table
            .ok_or_else(|| self.no_snapshot("ASPA"))?;
        let context = rustbgpd_rpki::aspa_verify::validation_context(request.neighbor_asn, role);
        let result = rustbgpd_rpki::aspa_verify::verify_detailed(&path, &table, context);
        let validation = match result.state {
            AspaValidation::Valid => RouteAspaValidation::Valid,
            AspaValidation::Invalid => RouteAspaValidation::Invalid,
            AspaValidation::Unknown => RouteAspaValidation::Unknown,
            _ => RouteAspaValidation::Unspecified,
        };
        Ok(Response::new(VerifyAsPathResponse {
            validation: validation as i32,
            invalid_hop: result.invalid_hop.map(Into::into),
        }))
    }

    async fn list_caches(
        &self,
        _request: Request<ListRpkiCachesRequest>,
    ) -> Result<Response<ListRpkiCachesResponse>, Status> {
        let Some(queries) = self.cache_queries.as_ref() else {
            return Ok(Response::new(ListRpkiCachesResponse {
                caches: Vec::new(),
                complete: true,
                omitted: 0,
            }));
        };
        let list = tokio::time::timeout(std::time::Duration::from_secs(2), queries.handle.list())
            .await
            .map_err(|_| Status::deadline_exceeded("RPKI cache inventory query timed out"))?
            .map_err(|_| Status::unavailable("RPKI cache inventory actor is unavailable"))?;
        let caches = list
            .rows
            .into_iter()
            .map(|row| {
                let endpoint = queries.endpoints.get(&row.server);
                let address = endpoint.map_or_else(
                    || row.server.to_string(),
                    |endpoint| endpoint.address.clone(),
                );
                let last_error = endpoint.and_then(|endpoint| {
                    endpoint
                        .last_error
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .clone()
                });
                RpkiCacheState {
                    address,
                    connected: row.connected,
                    accepted: row.accepted.map(|accepted| AcceptedRpkiCacheState {
                        protocol_version: accepted.protocol_version.map(u32::from),
                        session_id: accepted.session_id.map(u32::from),
                        serial: accepted.serial,
                        vrp_v4_count: u64::try_from(accepted.vrp_v4_count).unwrap_or(u64::MAX),
                        vrp_v6_count: u64::try_from(accepted.vrp_v6_count).unwrap_or(u64::MAX),
                        aspa_count: u64::try_from(accepted.aspa_count).unwrap_or(u64::MAX),
                        age_seconds: accepted.age_seconds,
                        effective_expire_seconds: accepted.effective_expire_seconds,
                    }),
                    last_error,
                }
            })
            .collect();
        Ok(Response::new(ListRpkiCachesResponse {
            caches,
            complete: list.omitted == 0,
            omitted: list.omitted,
        }))
    }

    async fn validate_route_origin(
        &self,
        request: Request<ValidateRouteOriginRequest>,
    ) -> Result<Response<ValidateRouteOriginResponse>, Status> {
        let request = request.into_inner();
        let prefix = parse_prefix(&request)?;
        if request.origin_asn == 0 {
            return Err(Status::invalid_argument("origin_asn must be nonzero"));
        }

        // This is the sole snapshot read. The daemon closure clones the Arc and
        // drops its watch borrow before any table walk or response construction.
        let table = (self.snapshot)()
            .vrp_table
            .ok_or_else(|| self.no_snapshot("VRP"))?;

        // Compute the complete-table verdict independently of the bounded
        // diagnostic rows. Truncation can never affect this value.
        let validation = table.validate(&prefix, request.origin_asn);
        let covering = table.covering_vrps(&prefix, request.origin_asn, MAX_COVERING_VRPS);
        let covering_vrps = covering
            .rows
            .into_iter()
            .map(|row| CoveringVrp {
                prefix: row.prefix.to_string(),
                prefix_length: u32::from(row.prefix_len),
                max_length: u32::from(row.max_len),
                origin_asn: row.origin_asn,
                authorizes: row.authorizes,
            })
            .collect();

        Ok(Response::new(ValidateRouteOriginResponse {
            prefix: prefix.to_string(),
            origin_asn: request.origin_asn,
            validation: validation_to_proto(validation) as i32,
            covering_vrps,
            complete: covering.omitted == 0,
            omitted: covering.omitted,
        }))
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::atomic::{AtomicUsize, Ordering};

    use rustbgpd_rpki::{VrpEntry, VrpTable};
    use tonic::Code;

    use super::*;

    fn cache_queries(handle: CacheQueryHandle) -> CacheQueries {
        CacheQueries {
            handle,
            endpoints: Arc::new(BTreeMap::new()),
        }
    }

    fn aspa_service(table: rustbgpd_rpki::AspaTable) -> RpkiService {
        let table = Arc::new(table);
        RpkiService::new(Arc::new(move || {
            ValidationSnapshot::new(None, Some(Arc::clone(&table)))
        }))
    }

    fn path_request(asns: Vec<u32>, role: AspaLocalRole) -> VerifyAsPathRequest {
        VerifyAsPathRequest {
            segments: vec![crate::proto::AspaPathSegment {
                kind: AspaSegmentKind::Sequence as i32,
                asns,
            }],
            neighbor_asn: 65_001,
            local_role: role as i32,
        }
    }

    #[tokio::test]
    async fn aspa_lookup_bounds_the_union_after_removing_mixed_as0() {
        use rustbgpd_rpki::{AspaRecord, AspaTable};
        let absent = RpkiService::new(Arc::new(ValidationSnapshot::default));
        assert_eq!(
            absent
                .lookup_aspa(Request::new(LookupAspaRequest { customer_asn: 1 }))
                .await
                .unwrap_err()
                .code(),
            Code::FailedPrecondition
        );
        let service = aspa_service(AspaTable::new(vec![
            AspaRecord {
                customer_asn: 1,
                provider_asns: (0..300).rev().collect(),
            },
            AspaRecord {
                customer_asn: 1,
                provider_asns: vec![2, 300],
            },
            AspaRecord {
                customer_asn: 2,
                provider_asns: vec![],
            },
        ]));
        let response = service
            .lookup_aspa(Request::new(LookupAspaRequest { customer_asn: 1 }))
            .await
            .unwrap()
            .into_inner();
        assert!(response.found);
        assert_eq!(response.provider_asns, (1..=256).collect::<Vec<_>>());
        assert!(!response.complete);
        assert_eq!(response.omitted, 44);
        // Provider 300 is outside the displayed slice but still authorizes.
        let mut request = path_request(vec![300, 1], AspaLocalRole::Peer);
        request.neighbor_asn = 300;
        assert_eq!(
            service
                .verify_as_path(Request::new(request))
                .await
                .unwrap()
                .into_inner()
                .validation,
            RouteAspaValidation::Valid as i32
        );

        for (customer_asn, found) in [(2, true), (3, false)] {
            let response = service
                .lookup_aspa(Request::new(LookupAspaRequest { customer_asn }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(response.found, found);
            assert_eq!(response.provider_asns.len(), 0);
            assert!(response.complete);
            assert_eq!(response.omitted, 0);
        }
        assert_eq!(
            service
                .lookup_aspa(Request::new(LookupAspaRequest { customer_asn: 0 }))
                .await
                .unwrap_err()
                .code(),
            Code::InvalidArgument
        );
        let empty = aspa_service(AspaTable::new(vec![]));
        assert!(
            !empty
                .lookup_aspa(Request::new(LookupAspaRequest { customer_asn: 1 }))
                .await
                .unwrap()
                .into_inner()
                .found
        );
    }

    #[tokio::test]
    async fn aspa_verification_matches_shared_verifier_for_every_role_and_verdict() {
        use rustbgpd_rpki::{AspaRecord, AspaTable};
        let records = vec![
            AspaRecord {
                customer_asn: 65_003,
                provider_asns: vec![65_002],
            },
            AspaRecord {
                customer_asn: 65_002,
                provider_asns: vec![65_001],
            },
        ];
        let table = AspaTable::new(records.clone());
        let service = aspa_service(AspaTable::new(records));
        for (role, wire_role) in [
            (AspaLocalRole::None, None),
            (AspaLocalRole::Provider, Some(BgpRole::Provider)),
            (AspaLocalRole::Customer, Some(BgpRole::Customer)),
            (AspaLocalRole::Peer, Some(BgpRole::Peer)),
            (AspaLocalRole::RouteServer, Some(BgpRole::RouteServer)),
            (AspaLocalRole::RsClient, Some(BgpRole::RouteServerClient)),
        ] {
            for asns in [
                vec![65_001, 65_002, 65_003],
                vec![65_001, 65_003],
                vec![65_001, 65_004],
                vec![65_001, 65_001, 65_002, 65_003],
            ] {
                let request = path_request(asns.clone(), role);
                let expected = rustbgpd_rpki::aspa_verify::verify_detailed(
                    &AsPath {
                        segments: vec![AsPathSegment::AsSequence(asns)],
                    },
                    &table,
                    rustbgpd_rpki::aspa_verify::validation_context(65_001, wire_role),
                );
                let response = service
                    .verify_as_path(Request::new(request))
                    .await
                    .unwrap()
                    .into_inner();
                let state = match expected.state {
                    AspaValidation::Valid => RouteAspaValidation::Valid,
                    AspaValidation::Invalid => RouteAspaValidation::Invalid,
                    AspaValidation::Unknown => RouteAspaValidation::Unknown,
                    _ => RouteAspaValidation::Unspecified,
                };
                assert_eq!(response.validation, state as i32, "{role:?}");
                assert_eq!(
                    response
                        .invalid_hop
                        .map(|hop| (hop.customer_asn, hop.provider_asn)),
                    expected
                        .invalid_hop
                        .map(|hop| (hop.customer_asn, hop.provider_asn))
                );
            }
        }
        for (path, state, hop) in [
            (
                vec![65_001, 65_002, 65_003],
                RouteAspaValidation::Valid,
                None,
            ),
            (
                vec![65_001, 65_003],
                RouteAspaValidation::Invalid,
                Some((65_003, 65_001)),
            ),
            (vec![65_001, 65_004], RouteAspaValidation::Unknown, None),
        ] {
            let response = service
                .verify_as_path(Request::new(path_request(path, AspaLocalRole::Peer)))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(response.validation, state as i32);
            assert_eq!(
                response
                    .invalid_hop
                    .map(|hop| (hop.customer_asn, hop.provider_asn)),
                hop
            );
        }
    }

    #[tokio::test]
    async fn aspa_preconditions_and_absent_empty_data_are_distinct() {
        let absent = RpkiService::new(Arc::new(ValidationSnapshot::default));
        assert_eq!(
            absent
                .verify_as_path(Request::new(path_request(
                    vec![65_001],
                    AspaLocalRole::Peer
                )))
                .await
                .unwrap_err()
                .code(),
            Code::FailedPrecondition
        );
        let service = aspa_service(rustbgpd_rpki::AspaTable::new(vec![]));
        for role in [
            AspaLocalRole::None,
            AspaLocalRole::Provider,
            AspaLocalRole::Customer,
            AspaLocalRole::Peer,
            AspaLocalRole::RouteServer,
            AspaLocalRole::RsClient,
        ] {
            let response = service
                .verify_as_path(Request::new(path_request(vec![65_999], role)))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(
                response.validation,
                if role == AspaLocalRole::RsClient {
                    RouteAspaValidation::Valid
                } else {
                    RouteAspaValidation::Invalid
                } as i32
            );
            assert!(response.invalid_hop.is_none());
        }
        let mut empty = path_request(vec![65_001], AspaLocalRole::Peer);
        empty.segments.clear();
        let mut as_set = path_request(vec![65_001], AspaLocalRole::Peer);
        as_set.segments[0].kind = AspaSegmentKind::Set as i32;
        for request in [empty, as_set] {
            let response = service
                .verify_as_path(Request::new(request))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(response.validation, RouteAspaValidation::Invalid as i32);
            assert!(response.invalid_hop.is_none());
        }
        let response = service
            .verify_as_path(Request::new(path_request(
                vec![65_001, 65_002],
                AspaLocalRole::Peer,
            )))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(response.validation, RouteAspaValidation::Unknown as i32);
    }

    #[tokio::test]
    async fn aspa_invalid_requests_fail_before_snapshot_and_limits_are_exact() {
        let service = RpkiService::new(Arc::new(|| {
            panic!("invalid request must not read snapshot")
        }));
        let valid = path_request(vec![65_001], AspaLocalRole::Peer);
        let mut requests = Vec::new();
        for role in [0, 99] {
            let mut request = valid.clone();
            request.local_role = role;
            requests.push(request);
        }
        for kind in [0, 99] {
            let mut request = valid.clone();
            request.segments[0].kind = kind;
            requests.push(request);
        }
        for asns in [vec![], vec![0], vec![1; 4097]] {
            let mut request = valid.clone();
            request.segments[0].asns = asns;
            requests.push(request);
        }
        let mut request = valid.clone();
        request.neighbor_asn = 0;
        requests.push(request);
        let mut request = valid.clone();
        request.segments = vec![request.segments[0].clone(); 4097];
        requests.push(request);
        for request in requests {
            assert_eq!(
                service
                    .verify_as_path(Request::new(request))
                    .await
                    .unwrap_err()
                    .code(),
                Code::InvalidArgument
            );
        }
        let service = aspa_service(rustbgpd_rpki::AspaTable::new(vec![]));
        let mut request = valid.clone();
        request.segments[0].asns = vec![65_001; 4096];
        assert_eq!(
            service
                .verify_as_path(Request::new(request))
                .await
                .unwrap()
                .into_inner()
                .validation,
            RouteAspaValidation::Valid as i32
        );
        let mut request = valid;
        request.segments = vec![request.segments[0].clone(); 4096];
        assert_eq!(
            service
                .verify_as_path(Request::new(request))
                .await
                .unwrap()
                .into_inner()
                .validation,
            RouteAspaValidation::Valid as i32
        );
    }

    #[tokio::test]
    async fn aspa_queries_take_one_fresh_snapshot_per_result() {
        use rustbgpd_rpki::{AspaRecord, AspaTable};
        let (tx, rx) = tokio::sync::watch::channel(ValidationSnapshot::default());
        let calls = Arc::new(AtomicUsize::new(0));
        let service = RpkiService::new({
            let calls = Arc::clone(&calls);
            Arc::new(move || {
                calls.fetch_add(1, Ordering::SeqCst);
                rx.borrow().clone()
            })
        });
        for (providers, expected) in [
            (vec![65_001], RouteAspaValidation::Valid),
            (vec![65_003], RouteAspaValidation::Invalid),
        ] {
            tx.send_modify(|snapshot| {
                snapshot.aspa_table = Some(Arc::new(AspaTable::new(vec![AspaRecord {
                    customer_asn: 65_002,
                    provider_asns: providers.clone(),
                }])));
            });
            let before = calls.load(Ordering::SeqCst);
            let lookup = service
                .lookup_aspa(Request::new(LookupAspaRequest {
                    customer_asn: 65_002,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(calls.load(Ordering::SeqCst), before + 1);
            assert_eq!(lookup.provider_asns, providers);
            let result = service
                .verify_as_path(Request::new(path_request(
                    vec![65_001, 65_002],
                    AspaLocalRole::Peer,
                )))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(calls.load(Ordering::SeqCst), before + 2);
            assert_eq!(result.validation, expected as i32);
        }
    }

    fn request(
        prefix: &str,
        prefix_length: Option<u32>,
        origin_asn: u32,
    ) -> Request<ValidateRouteOriginRequest> {
        Request::new(ValidateRouteOriginRequest {
            prefix: prefix.to_string(),
            prefix_length,
            origin_asn,
        })
    }

    fn table(entries: Vec<VrpEntry>) -> Arc<VrpTable> {
        Arc::new(VrpTable::new(entries))
    }

    fn v4(prefix: Ipv4Addr, prefix_len: u8, max_len: u8, origin_asn: u32) -> VrpEntry {
        VrpEntry {
            prefix: IpAddr::V4(prefix),
            prefix_len,
            max_len,
            origin_asn,
        }
    }

    #[tokio::test]
    async fn rejects_malformed_missing_overflow_cidr_and_asn_zero() {
        let service = RpkiService::new(Arc::new(|| {
            ValidationSnapshot::new(Some(table(Vec::new())), None)
        }));
        for (prefix, length, asn) in [
            ("not-an-ip", Some(24), 64496),
            ("192.0.2.1", None, 64496),
            ("192.0.2.1", Some(33), 64496),
            ("2001:db8::1", Some(129), 64496),
            ("192.0.2.0/24", Some(24), 64496),
            ("192.0.2.1", Some(24), 0),
        ] {
            let error = service
                .validate_route_origin(request(prefix, length, asn))
                .await
                .unwrap_err();
            assert_eq!(error.code(), Code::InvalidArgument, "{prefix}/{length:?}");
        }
    }

    #[tokio::test]
    async fn distinguishes_absent_and_authoritative_empty_snapshots() {
        let absent = RpkiService::new(Arc::new(ValidationSnapshot::default));
        let error = absent
            .validate_route_origin(request("192.0.2.1", Some(24), 64496))
            .await
            .unwrap_err();
        assert_eq!(error.code(), Code::FailedPrecondition);

        let empty = RpkiService::new(Arc::new(|| {
            ValidationSnapshot::new(Some(table(Vec::new())), None)
        }));
        let response = empty
            .validate_route_origin(request("192.0.2.1", Some(24), 64496))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(response.prefix, "192.0.2.0/24");
        assert_eq!(response.validation, RouteOriginValidation::NotFound as i32);
        assert_eq!(response.covering_vrps.len(), 0);
        assert!(response.complete);
        assert_eq!(response.omitted, 0);
    }

    #[tokio::test]
    async fn unconfigured_cache_inventory_is_empty_and_complete() {
        let service = RpkiService::new(Arc::new(ValidationSnapshot::default));
        let response = service
            .list_caches(Request::new(ListRpkiCachesRequest {}))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(response.caches.len(), 0);
        assert!(response.complete);
        assert_eq!(response.omitted, 0);
    }

    #[tokio::test]
    async fn closed_cache_inventory_actor_is_unavailable() {
        let (attachment, updates, queries) = rustbgpd_rpki::CacheInventoryAttachment::new([]);
        drop(attachment);
        drop(updates);
        let service = RpkiService::new(Arc::new(ValidationSnapshot::default))
            .with_cache_queries(Some(cache_queries(queries)));
        let error = service
            .list_caches(Request::new(ListRpkiCachesRequest {}))
            .await
            .unwrap_err();
        assert_eq!(error.code(), Code::Unavailable);
    }

    #[tokio::test(start_paused = true)]
    async fn cache_inventory_whole_query_timeout_is_deadline_exceeded() {
        let (_attachment, _updates, queries) =
            rustbgpd_rpki::CacheInventoryAttachment::new(["192.0.2.1:3323".parse().unwrap()]);
        let service = RpkiService::new(Arc::new(ValidationSnapshot::default))
            .with_cache_queries(Some(cache_queries(queries)));
        let error = service
            .list_caches(Request::new(ListRpkiCachesRequest {}))
            .await
            .unwrap_err();
        assert_eq!(error.code(), Code::DeadlineExceeded);
    }

    #[tokio::test]
    async fn configured_initial_cache_is_present_without_accepted_epoch() {
        let (rib_tx, _rib_rx) = tokio::sync::mpsc::channel(1);
        let (attachment, updates, queries) =
            rustbgpd_rpki::CacheInventoryAttachment::new(["192.0.2.1:3323".parse().unwrap()]);
        let manager = tokio::spawn(rustbgpd_rpki::VrpManager::new(attachment, rib_tx).run());
        let service = RpkiService::new(Arc::new(ValidationSnapshot::default))
            .with_cache_queries(Some(cache_queries(queries)));
        let response = service
            .list_caches(Request::new(ListRpkiCachesRequest {}))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(response.caches.len(), 1);
        assert_eq!(response.caches[0].address, "192.0.2.1:3323");
        assert!(!response.caches[0].connected);
        assert!(response.caches[0].accepted.is_none());
        // With a cache to wait for, the missing tables are a retry.
        for error in [
            service
                .validate_route_origin(request("192.0.2.1", Some(24), 64496))
                .await
                .unwrap_err(),
            service
                .lookup_aspa(Request::new(LookupAspaRequest { customer_asn: 1 }))
                .await
                .unwrap_err(),
            service
                .verify_as_path(Request::new(path_request(
                    vec![65_001],
                    AspaLocalRole::Peer,
                )))
                .await
                .unwrap_err(),
        ] {
            assert_eq!(error.code(), Code::Unavailable, "{error:?}");
        }
        drop(updates);
        manager.await.unwrap();
    }

    #[tokio::test]
    async fn cache_rows_use_configured_text_and_report_last_error() {
        let addr: SocketAddr = "192.0.2.1:3323".parse().unwrap();
        let (rib_tx, _rib_rx) = tokio::sync::mpsc::channel(1);
        let (attachment, updates, handle) = rustbgpd_rpki::CacheInventoryAttachment::new([addr]);
        let manager = tokio::spawn(rustbgpd_rpki::VrpManager::new(attachment, rib_tx).run());
        let mut endpoints = BTreeMap::new();
        endpoints.insert(
            addr,
            CacheEndpoint {
                address: "rtr.example.net:3323".to_string(),
                last_error: Mutex::new(Some("DNS lookup failed: no such host".to_string())),
                connected_address: Mutex::new(None),
            },
        );
        let service = RpkiService::new(Arc::new(ValidationSnapshot::default)).with_cache_queries(
            Some(CacheQueries {
                handle,
                endpoints: Arc::new(endpoints),
            }),
        );
        let response = service
            .list_caches(Request::new(ListRpkiCachesRequest {}))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(response.caches.len(), 1);
        assert_eq!(response.caches[0].address, "rtr.example.net:3323");
        assert_eq!(
            response.caches[0].last_error.as_deref(),
            Some("DNS lookup failed: no such host")
        );

        *service
            .cache_queries
            .as_ref()
            .unwrap()
            .endpoints
            .get(&addr)
            .unwrap()
            .last_error
            .lock()
            .unwrap() = None;
        let response = service
            .list_caches(Request::new(ListRpkiCachesRequest {}))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(response.caches[0].address, "rtr.example.net:3323");
        assert!(response.caches[0].last_error.is_none());
        drop(updates);
        manager.await.unwrap();
    }

    #[tokio::test]
    async fn reads_one_fresh_snapshot_and_normalizes_host_bits() {
        let (tx, rx) = tokio::sync::watch::channel(ValidationSnapshot::default());
        let calls = Arc::new(AtomicUsize::new(0));
        let service = RpkiService::new({
            let calls = Arc::clone(&calls);
            Arc::new(move || {
                calls.fetch_add(1, Ordering::SeqCst);
                // The cloned Arc is the return value, so the watch borrow ends
                // at this statement before validation begins.
                rx.borrow().clone()
            })
        });

        let error = service
            .validate_route_origin(request("192.0.2.129", Some(24), 64496))
            .await
            .unwrap_err();
        assert_eq!(error.code(), Code::FailedPrecondition);
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        tx.send_modify(|snapshot| {
            snapshot.vrp_table = Some(table(vec![
                v4(Ipv4Addr::new(192, 0, 2, 0), 24, 24, 64496),
                v4(Ipv4Addr::new(192, 0, 2, 0), 24, 24, 0),
            ]));
        });
        let response = service
            .validate_route_origin(request("192.0.2.129", Some(24), 64496))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(response.prefix, "192.0.2.0/24");
        assert_eq!(response.validation, RouteOriginValidation::Valid as i32);
        assert_eq!(response.covering_vrps.len(), 2);
        assert!(response.covering_vrps[0].authorizes);
        assert_eq!(response.covering_vrps[1].origin_asn, 0);
        assert!(!response.covering_vrps[1].authorizes);
    }

    #[tokio::test]
    async fn verdict_is_independent_of_diagnostic_bound() {
        let entries: Vec<VrpEntry> = (1..=300)
            .map(|origin_asn| v4(Ipv4Addr::new(10, 0, 0, 0), 8, 24, origin_asn))
            .chain(std::iter::once(v4(
                Ipv4Addr::new(10, 0, 0, 0),
                8,
                24,
                65_000,
            )))
            .collect();
        let service = RpkiService::new(Arc::new(move || {
            ValidationSnapshot::new(Some(table(entries.clone())), None)
        }));
        let response = service
            .validate_route_origin(request("10.1.2.3", Some(24), 65_000))
            .await
            .unwrap()
            .into_inner();

        assert_eq!(response.validation, RouteOriginValidation::Valid as i32);
        assert_eq!(response.covering_vrps.len(), MAX_COVERING_VRPS);
        assert!(response.covering_vrps[0].authorizes);
        assert!(!response.complete);
        assert_eq!(response.omitted, 45);
    }

    #[tokio::test]
    async fn validates_bare_ipv6_prefix_and_normalizes_host_bits() {
        let entries = vec![VrpEntry {
            prefix: IpAddr::V6("2001:db8::".parse().unwrap()),
            prefix_len: 48,
            max_len: 64,
            origin_asn: 64_496,
        }];
        let service = RpkiService::new(Arc::new(move || {
            ValidationSnapshot::new(Some(table(entries.clone())), None)
        }));
        let response = service
            .validate_route_origin(request("2001:db8::1", Some(64), 64_496))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(response.prefix, "2001:db8::/64");
        assert_eq!(response.validation, RouteOriginValidation::Valid as i32);
        assert_eq!(response.covering_vrps.len(), 1);
        assert!(response.covering_vrps[0].authorizes);
    }

    fn vrp_service(entries: Vec<VrpEntry>) -> RpkiService {
        let table = table(entries);
        RpkiService::new(Arc::new(move || {
            ValidationSnapshot::new(Some(Arc::clone(&table)), None)
        }))
    }

    fn list_request(
        prefix: &str,
        prefix_length: Option<u32>,
        below: bool,
        origin_asn: Option<u32>,
        page_size: u32,
        page_token: &str,
    ) -> ListVrpsRequest {
        ListVrpsRequest {
            prefix: prefix.to_string(),
            prefix_length,
            below,
            origin_asn,
            page_size,
            page_token: page_token.to_string(),
        }
    }

    async fn collect_vrps(
        service: &RpkiService,
        mut request: ListVrpsRequest,
    ) -> Result<Vec<(String, u32, u32, u32)>, Status> {
        let mut rows = Vec::new();
        loop {
            let page = service
                .list_vrps(Request::new(request.clone()))
                .await?
                .into_inner();
            rows.extend(page.vrps.into_iter().map(|row| {
                (
                    row.prefix,
                    row.prefix_length,
                    row.max_length,
                    row.origin_asn,
                )
            }));
            if page.next_page_token.is_empty() {
                return Ok(rows);
            }
            request.page_token = page.next_page_token;
        }
    }

    fn listing_service() -> RpkiService {
        vrp_service(vec![
            v4(Ipv4Addr::new(10, 0, 0, 0), 8, 16, 1),
            v4(Ipv4Addr::new(10, 0, 0, 0), 8, 24, 1),
            v4(Ipv4Addr::new(10, 0, 0, 0), 8, 24, 0),
            v4(Ipv4Addr::new(192, 0, 2, 0), 24, 24, 64_500),
            v4(Ipv4Addr::new(192, 0, 2, 0), 24, 32, 64_500),
            VrpEntry {
                prefix: IpAddr::V6("2001:db8::".parse().unwrap()),
                prefix_len: 32,
                max_len: 48,
                origin_asn: 64_500,
            },
            VrpEntry {
                prefix: IpAddr::V6("::".parse().unwrap()),
                prefix_len: 0,
                max_len: 128,
                origin_asn: 0,
            },
        ])
    }

    #[tokio::test]
    async fn list_vrps_orders_and_filters_effective_rows() {
        let service = listing_service();
        let all = collect_vrps(&service, list_request("", None, false, None, 1, ""))
            .await
            .unwrap();
        assert_eq!(
            all,
            vec![
                ("10.0.0.0".to_string(), 8, 24, 0),
                ("10.0.0.0".to_string(), 8, 24, 1),
                ("192.0.2.0".to_string(), 24, 32, 64_500),
                ("::".to_string(), 0, 128, 0),
                ("2001:db8::".to_string(), 32, 48, 64_500),
            ]
        );
        let default_page = service
            .list_vrps(Request::new(list_request("", None, false, None, 0, "")))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(default_page.vrps.len(), 5);
        assert_eq!(default_page.next_page_token, "");

        let covering = collect_vrps(
            &service,
            list_request("10.1.2.3", Some(24), false, None, 1, ""),
        )
        .await
        .unwrap();
        assert_eq!(
            covering,
            vec![
                ("10.0.0.0".to_string(), 8, 24, 0),
                ("10.0.0.0".to_string(), 8, 24, 1),
            ]
        );
        let as0 = collect_vrps(
            &service,
            list_request("10.1.2.3", Some(24), false, Some(0), 1, ""),
        )
        .await
        .unwrap();
        assert_eq!(as0, vec![("10.0.0.0".to_string(), 8, 24, 0)]);
    }

    #[tokio::test]
    async fn list_vrps_below_and_covering_edges() {
        let service = listing_service();
        let below_edges = collect_vrps(
            &service,
            list_request("0.0.0.0", Some(0), true, None, 1, ""),
        )
        .await
        .unwrap();
        assert_eq!(
            below_edges,
            vec![
                ("10.0.0.0".to_string(), 8, 24, 0),
                ("10.0.0.0".to_string(), 8, 24, 1),
                ("192.0.2.0".to_string(), 24, 32, 64_500),
            ]
        );
        let below_slash32 = collect_vrps(
            &service,
            list_request("192.0.2.5", Some(32), true, None, 1, ""),
        )
        .await
        .unwrap();
        assert_eq!(below_slash32.len(), 0);
        assert_eq!(
            collect_vrps(
                &service,
                list_request("2001:db8::", Some(0), true, Some(64_500), 1, ""),
            )
            .await
            .unwrap(),
            vec![("2001:db8::".to_string(), 32, 48, 64_500)]
        );
        assert_eq!(
            collect_vrps(
                &service,
                list_request("2001:db8::1", Some(128), false, None, 1, ""),
            )
            .await
            .unwrap(),
            vec![
                ("::".to_string(), 0, 128, 0),
                ("2001:db8::".to_string(), 32, 48, 64_500),
            ]
        );
    }

    #[tokio::test]
    async fn list_vrps_page_size_changes_between_pages_and_clamps() {
        let entries: Vec<VrpEntry> = (1..=1005u32)
            .map(|asn| v4(Ipv4Addr::new(10, 0, 0, 0), 8, 24, asn))
            .collect();
        let service = vrp_service(entries);
        let first = service
            .list_vrps(Request::new(list_request("", None, false, None, 5000, "")))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(first.vrps.len(), 1000);
        assert_ne!(first.next_page_token, "");
        let second = service
            .list_vrps(Request::new(list_request(
                "",
                None,
                false,
                None,
                10,
                &first.next_page_token,
            )))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(second.vrps.len(), 5);
        assert_eq!(second.next_page_token, "");
        assert_eq!(second.vrps[0].origin_asn, 1001);
        assert_eq!(second.vrps[4].origin_asn, 1005);
    }

    #[tokio::test]
    async fn list_vrps_requires_a_snapshot_and_distinguishes_an_empty_table() {
        let absent = RpkiService::new(Arc::new(ValidationSnapshot::default));
        let error = absent
            .list_vrps(Request::new(list_request("", None, false, None, 10, "")))
            .await
            .unwrap_err();
        assert_eq!(error.code(), Code::FailedPrecondition);
        assert!(error.message().contains("no authoritative VRP snapshot"));

        let (_attachment, _updates, queries) =
            rustbgpd_rpki::CacheInventoryAttachment::new(["192.0.2.1:3323".parse().unwrap()]);
        let waiting = RpkiService::new(Arc::new(ValidationSnapshot::default))
            .with_cache_queries(Some(cache_queries(queries)));
        let error = waiting
            .list_vrps(Request::new(list_request("", None, false, None, 10, "")))
            .await
            .unwrap_err();
        assert_eq!(error.code(), Code::Unavailable);
        assert!(error.message().contains("no authoritative VRP snapshot"));

        let empty = vrp_service(Vec::new());
        let page = empty
            .list_vrps(Request::new(list_request("", None, false, None, 10, "")))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(page.vrps.len(), 0);
        assert_eq!(page.next_page_token, "");
    }

    #[tokio::test]
    async fn list_vrps_rejects_invalid_filters_and_tokens() {
        let service = vrp_service(vec![
            v4(Ipv4Addr::new(10, 0, 0, 0), 8, 24, 1),
            v4(Ipv4Addr::new(10, 0, 0, 0), 8, 24, 2),
        ]);
        for request in [
            list_request("10.0.0.0/8", Some(8), false, None, 10, ""),
            list_request("10.0.0.1", None, false, None, 10, ""),
            list_request("10.0.0.1", Some(33), false, None, 10, ""),
            list_request("2001:db8::1", Some(129), false, None, 10, ""),
            list_request("not-an-ip", Some(8), false, None, 10, ""),
            list_request("", Some(0), false, None, 10, ""),
            list_request("", None, true, None, 10, ""),
            list_request("", None, false, None, 10, "garbage"),
        ] {
            let error = service
                .list_vrps(Request::new(request.clone()))
                .await
                .unwrap_err();
            assert_eq!(error.code(), Code::InvalidArgument, "{request:?}");
        }
        let page = service
            .list_vrps(Request::new(list_request("", None, false, None, 1, "")))
            .await
            .unwrap()
            .into_inner();
        let token = page.next_page_token;
        assert_ne!(token, "");
        let tampered = format!("{token}x");
        for (request, message) in [
            (
                list_request("", None, false, None, 1, &tampered),
                "invalid page_token",
            ),
            (
                list_request("", None, false, Some(1), 1, &token),
                "different VRP filter",
            ),
        ] {
            let error = service.list_vrps(Request::new(request)).await.unwrap_err();
            assert_eq!(error.code(), Code::InvalidArgument);
            assert!(error.message().contains(message), "{error:?}");
        }
    }

    #[tokio::test]
    async fn list_vrps_token_names_the_table_version() {
        let (tx, rx) = tokio::sync::watch::channel(ValidationSnapshot::new(
            Some(table(vec![
                v4(Ipv4Addr::new(10, 0, 0, 0), 8, 24, 1),
                v4(Ipv4Addr::new(10, 0, 0, 0), 8, 24, 2),
            ])),
            None,
        ));
        let service = RpkiService::new(Arc::new(move || rx.borrow().clone()));
        let first = service
            .list_vrps(Request::new(list_request("", None, false, None, 1, "")))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(first.vrps.len(), 1);
        let token = first.next_page_token;
        assert_ne!(token, "");

        tx.send_modify(|snapshot| {
            snapshot.vrp_table = Some(table(vec![v4(Ipv4Addr::new(10, 0, 0, 0), 8, 24, 3)]));
        });
        let error = service
            .list_vrps(Request::new(list_request("", None, false, None, 1, &token)))
            .await
            .unwrap_err();
        assert_eq!(error.code(), Code::Aborted);
        assert!(
            !error.details().is_empty(),
            "ABORTED from a paged listing has no google.rpc.ErrorInfo: {error:?}"
        );
        assert_eq!(
            crate::injection_service::error_info_reason(&error, Code::Aborted),
            "WALK_INVALIDATED"
        );
        assert!(
            error
                .message()
                .contains("VRP table changed during pagination; restart with an empty page_token")
        );
        let fresh = service
            .list_vrps(Request::new(list_request("", None, false, None, 1, "")))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(fresh.vrps.len(), 1);
        assert_eq!(fresh.vrps[0].origin_asn, 3);
    }

    #[test]
    fn list_vrps_queued_reads_do_not_pin_retired_tables() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        runtime.block_on(async {
            let old = table(vec![
                v4(Ipv4Addr::UNSPECIFIED, 0, 32, 1),
                v4(Ipv4Addr::UNSPECIFIED, 0, 32, 2),
            ]);
            let retired = Arc::downgrade(&old);
            let (tx, rx) = tokio::sync::watch::channel(ValidationSnapshot::new(Some(old), None));
            let service = RpkiService::new(Arc::new(move || rx.borrow().clone()));
            let page = |token: &str| {
                service.list_vrps(Request::new(list_request("", None, false, None, 1, token)))
            };
            let token = page("").await.unwrap().into_inner().next_page_token;
            assert_ne!(token, "");

            // Occupy the only worker until both RPCs have queued their jobs.
            let (ready, started) = tokio::sync::oneshot::channel();
            let (release, wait) = tokio::sync::oneshot::channel();
            let blocker = tokio::task::spawn_blocking(move || {
                ready.send(()).unwrap();
                let _ = wait.blocking_recv();
            });
            started.await.unwrap();
            let mut canceled = page("");
            assert!(futures::poll!(&mut canceled).is_pending());
            drop(canceled);
            let mut continuation = page(&token);
            assert!(futures::poll!(&mut continuation).is_pending());
            tx.send_modify(|snapshot| {
                snapshot.vrp_table = Some(table(vec![v4(Ipv4Addr::UNSPECIFIED, 0, 32, 3)]));
            });
            assert!(retired.upgrade().is_none());
            release.send(()).unwrap();
            blocker.await.unwrap();
            assert_eq!(continuation.await.unwrap_err().code(), Code::Aborted);
        });
    }
}
