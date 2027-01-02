//! gRPC injection service — unicast, `FlowSpec`, and EVPN route add/delete RPCs.

use rustbgpd_rib::PeerId;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use tokio::sync::{mpsc, oneshot};
use tonic::{Request, Response, Status};

use crate::actor_read::rib_manager_read;
use crate::audit::{
    GrpcAuditHandle, GrpcRequestSummary, audit_field, safe_summary_value, set_request_summary,
    set_request_target,
};
use crate::authz::AuthTier;
use crate::proto;
use crate::route_distinguisher::{format_rd, parse_originated_rd, parse_rd};
use crate::server::read_only_rejection;
use rustbgpd_rib::AttrSet;
use rustbgpd_rib::injection_lease::{
    GUARDED_OWNER_PREFIX, GuardedFence, InjectedKey, InjectedKeyCursor, InjectionLeases,
    LeaseConflict, LeaseGeneration, LeasedKeyRow, LeasedKeysPage, LeasedKeysResume,
    MAX_KEYS_PER_OWNER, MAX_LIVE_OWNERS, MAX_LIVE_WINDOWS, MAX_LIVE_WINDOWS_PER_OWNER,
    MutationWindowId, guarded_owner, validate_lease, validate_owner, validate_window,
};
use rustbgpd_rib::manager::{LOCAL_ROUTE_EXPORT_MAX_KEYS, ROUTE_QUERY_MAX_PAGE_SIZE};
use rustbgpd_rib::update::{
    ExportDestination, InjectionLimit, PeerRouteExport, RouteExportCursor, RouteExportDisposition,
    RouteExportPage, RouteExportPageError, RouteExportVersion,
};
use rustbgpd_rib::{
    EvpnRibRoute, FlowSpecRoute, InjectOutcome, LocalEvpnOrigin, ReplayComplete, RibCommandError,
    RibUpdate, Route, RouteOrigin,
};
use rustbgpd_wire::{
    Afi, AsPath, AsPathSegment, BitmaskMatch, EthernetSegmentIdentifier, EthernetTagId, EvpnImet,
    EvpnIpPrefixRoute, EvpnIpPrefixValue, EvpnMacIp, EvpnRoute, EvpnRouteKey, ExtendedCommunity,
    FlowSpecComponent, FlowSpecPrefix, FlowSpecRule, Ipv4Prefix, Ipv6ExtendedCommunity, Ipv6Prefix,
    Ipv6PrefixOffset, LargeCommunity, MacAddress, MplsLabel, NumericMatch, Origin, PathAttribute,
    Prefix, RouteDistinguisher,
};
use std::num::NonZeroU64;

/// gRPC service for injecting and withdrawing locally-originated routes.
pub struct InjectionService {
    max_tier: AuthTier,
    rib_tx: mpsc::Sender<RibUpdate>,
    rib_query_tx: mpsc::Sender<RibUpdate>,
    leases: Arc<InjectionLeases>,
    /// Published managed-peer roster, for `include_configured` export reads.
    roster: Option<crate::import_roster::ImportRosterReader>,
}

impl InjectionService {
    /// Create an injection service backed by the given RIB channel and the
    /// daemon-wide lease table that RIB manager owns
    /// ([`rustbgpd_rib::RibManager::injection_leases`], ADR-0141). Requiring
    /// the table here means a service that accepts leased adds can always
    /// renew and list them.
    pub fn new(
        rib_tx: mpsc::Sender<RibUpdate>,
        max_tier: AuthTier,
        leases: Arc<InjectionLeases>,
    ) -> Self {
        Self {
            max_tier,
            rib_query_tx: rib_tx.clone(),
            rib_tx,
            leases,
            roster: None,
        }
    }

    /// Route export-disposition reads through the daemon's priority query
    /// channel, keeping a flood of fenced RPCs off the primary mutation FIFO.
    pub(crate) fn with_export_queries(mut self, queries: mpsc::Sender<RibUpdate>) -> Self {
        self.rib_query_tx = queries;
        self
    }

    /// List managed peers from this roster for `include_configured`.
    pub(crate) fn with_peer_roster(
        mut self,
        roster: crate::import_roster::ImportRosterReader,
    ) -> Self {
        self.roster = Some(roster);
        self
    }

    /// Every managed peer of the global table, as an export destination, for
    /// `include_configured`.
    fn managed_export_destinations(&self) -> Result<Vec<ExportDestination>, Status> {
        let reader = self
            .roster
            .as_ref()
            .ok_or_else(|| Status::unavailable("managed peer roster unavailable"))?;
        let roster = reader.load();
        if reader.is_closed() {
            return Err(Status::unavailable("peer manager stopped"));
        }
        Ok(roster
            .peers()
            .iter()
            .filter(|peer| peer.key.vrf.is_none())
            .map(|peer| {
                (
                    peer.key.address,
                    peer.key.interface.as_deref().map(Arc::from),
                )
            })
            .collect())
    }

    /// [`Self::export_walk_page_for`] over local unicast route keys, under the
    /// token `binding`; a `None` key holds the place of one that did not
    /// parse.
    async fn path_export_walk_page(
        &self,
        kind: &str,
        binding: u64,
        keys: Vec<Option<(Prefix, u32)>>,
        include_configured: bool,
        page_size: u32,
        page_token: &str,
    ) -> Result<(RouteExportPage, String), Status> {
        let key_count = keys.len();
        self.export_walk_page_for(
            kind,
            (binding, key_count),
            include_configured,
            page_size,
            page_token,
            |managed, resume, page_size, reply| RibUpdate::QueryLocalRouteExport {
                keys,
                managed,
                resume,
                page_size,
                reply,
            },
        )
        .await
    }

    /// [`Self::export_walk_page_for`] over local `FlowSpec` rule keys, under the
    /// token `binding`; a `None` key holds the place of one that did not
    /// parse.
    async fn flowspec_export_walk_page(
        &self,
        kind: &str,
        binding: u64,
        keys: Vec<Option<rustbgpd_rib::FlowSpecKey>>,
        include_configured: bool,
        page_size: u32,
        page_token: &str,
    ) -> Result<(RouteExportPage, String), Status> {
        let key_count = keys.len();
        self.export_walk_page_for(
            kind,
            (binding, key_count),
            include_configured,
            page_size,
            page_token,
            |managed, resume, page_size, reply| RibUpdate::QueryLocalFlowSpecExport {
                keys,
                managed,
                resume,
                page_size,
                reply,
            },
        )
        .await
    }

    /// Common page worker for any walk the RIB answers with a
    /// [`RouteExportPage`]: `kind` tags the token, the tuple is the token
    /// binding and key count, and `query` builds the RIB request.
    async fn export_walk_page_for(
        &self,
        kind: &str,
        (binding, key_count): (u64, usize),
        include_configured: bool,
        page_size: u32,
        page_token: &str,
        query: impl FnOnce(
            Option<Vec<ExportDestination>>,
            Option<(RouteExportCursor, RouteExportVersion)>,
            usize,
            oneshot::Sender<Result<RouteExportPage, RouteExportPageError>>,
        ) -> RibUpdate,
    ) -> Result<(RouteExportPage, String), Status> {
        let resume = if page_token.is_empty() {
            None
        } else {
            Some(decode_export_page_token(
                page_token, kind, binding, key_count,
            )?)
        };
        let page_size = match page_size {
            0 => DEFAULT_EXPORT_PAGE_SIZE,
            size => usize::try_from(size)
                .unwrap_or(usize::MAX)
                .min(ROUTE_QUERY_MAX_PAGE_SIZE),
        };
        let managed = if include_configured {
            Some(self.managed_export_destinations()?)
        } else {
            None
        };
        let page = rib_manager_read(&self.rib_query_tx, |reply| {
            query(managed, resume, page_size, reply)
        })
        .await?
        .map_err(|RouteExportPageError::Invalidated| {
            walk_invalidated(
                "a listed local route or FlowSpec rule, the Established or managed peer set \
                 or their export policy changed during pagination; restart with an empty \
                 page_token",
            )
        })?;
        let next_page_token = page.next.as_ref().map_or_else(String::new, |cursor| {
            encode_export_page_token(kind, binding, cursor, page.version)
        });
        Ok((page, next_page_token))
    }
}

/// Validate a request's lease and return its owner and duration.
fn parse_lease(lease: Option<proto::InjectionLease>) -> Result<(String, u32), Status> {
    let lease = lease.ok_or_else(|| Status::invalid_argument("lease is required"))?;
    validate_lease(&lease.owner, lease.lease_seconds).map_err(Status::invalid_argument)?;
    Ok((lease.owner, lease.lease_seconds))
}

/// Validate a delete's expected owner; `""` means unowned.
fn parse_delete_owner(owner: &str) -> Result<(), Status> {
    if owner.is_empty() {
        return Ok(());
    }
    validate_owner(owner).map_err(Status::invalid_argument)
}

/// Validate an owner a read names: a lease owner, or a guarded owner as
/// read-back reports it, `guarded:<owner>` (ADR-0144 §4). Only reads accept
/// the guarded form; no legacy mutation can name it.
fn validate_listed_owner(owner: &str) -> Result<(), Status> {
    validate_owner(owner.strip_prefix(GUARDED_OWNER_PREFIX).unwrap_or(owner))
        .map_err(Status::invalid_argument)
}

/// A required mutation window (ADR-0144 §2).
fn parse_window(window: Option<proto::MutationWindow>) -> Result<MutationWindowId, Status> {
    window
        .map(|window| MutationWindowId {
            incarnation: window.incarnation,
            sequence: window.sequence,
        })
        .ok_or_else(|| Status::invalid_argument("window is required"))
}

/// A required, nonzero admission revision (ADR-0144 §3).
fn parse_revision(revision: u64) -> Result<NonZeroU64, Status> {
    NonZeroU64::new(revision)
        .ok_or_else(|| Status::invalid_argument("admission_revision must be nonzero"))
}

/// Audit summary of a guarded call: the stored guarded owner, plus the
/// window, revision and generation it names.
fn guarded_summary(
    owner: &str,
    window: Option<MutationWindowId>,
    revision: Option<NonZeroU64>,
    generation: Option<LeaseGeneration>,
) -> GrpcRequestSummary {
    let mut summary = lease_summary(&guarded_owner(owner), generation, false)
        .as_str()
        .to_string();
    if let Some(window) = window {
        let _ = write!(
            summary,
            " window={}:{}",
            window.incarnation, window.sequence
        );
    }
    if let Some(revision) = revision {
        let _ = write!(summary, " revision={revision}");
    }
    GrpcRequestSummary::new(summary)
}

fn window_to_proto(window: MutationWindowId) -> proto::MutationWindow {
    proto::MutationWindow {
        incarnation: window.incarnation,
        sequence: window.sequence,
    }
}

fn generation_to_proto(generation: LeaseGeneration) -> proto::LeaseGeneration {
    proto::LeaseGeneration {
        incarnation: generation.incarnation,
        sequence: generation.sequence,
    }
}

/// Keys per `ListLeasedKeys` page when the request leaves it 0.
const DEFAULT_LEASED_KEYS_PAGE_SIZE: usize = 100;

/// The page token resuming a walk after `cursor`, bound to the walk's
/// daemon incarnation and owner generation:
/// `t1:<incarnation>:<sequence, or w<watermark> without a live lease>:<key>`,
/// where the key is
/// `u:<addr>/<len>:<path_id>` or `f:<afi>:<hex NLRI>`, with `:r<hex RD>`
/// appended for a VPN `FlowSpec` key. Clients treat it as opaque.
fn leased_keys_token(owner: &str, page: &LeasedKeysPage, cursor: &InjectedKeyCursor) -> String {
    let sequence = page.generation.map_or_else(
        || format!("w{}", page.watermark),
        |generation| generation.sequence.to_string(),
    );
    // A guarded owner (`guarded:<owner>`) holds one separator; parsing
    // matches the whole expected owner, so that is unambiguous.
    let mut token = format!("t1:{owner}:{}:{sequence}:", page.incarnation);
    match cursor {
        InjectedKeyCursor::Unicast(prefix, path_id) => {
            let _ = write!(
                token,
                "u:{}/{}:{path_id}",
                prefix.addr_string(),
                prefix.prefix_len()
            );
        }
        InjectedKeyCursor::FlowSpec(afi, rd, nlri) => {
            let _ = write!(token, "f:{afi}:");
            for byte in nlri {
                let _ = write!(token, "{byte:02x}");
            }
            if let Some(rd) = rd {
                let _ = write!(token, ":r");
                for byte in rd.0 {
                    let _ = write!(token, "{byte:02x}");
                }
            }
        }
    }
    token
}

fn parse_leased_keys_token(token: &str, owner: &str) -> Result<LeasedKeysResume, Status> {
    let invalid = || Status::invalid_argument("invalid page_token");
    let rest = token.strip_prefix("t1:").ok_or_else(invalid)?;
    // Two owners without a live lease share the same binding, so a token is
    // only valid for the owner whose walk produced it. A guarded owner's
    // name holds one ':', so match the whole expected owner rather than
    // splitting at the first separator.
    let Some(rest) = rest
        .strip_prefix(owner)
        .and_then(|rest| rest.strip_prefix(':'))
    else {
        return Err(Status::invalid_argument(
            "page_token belongs to a different owner",
        ));
    };
    let (incarnation, rest) = rest.split_once(':').ok_or_else(invalid)?;
    let (sequence, key) = rest.split_once(':').ok_or_else(invalid)?;
    let incarnation: u64 = incarnation.parse().map_err(|_| invalid())?;
    let (generation, watermark) = match sequence.strip_prefix('w') {
        Some(watermark) => (None, watermark.parse().map_err(|_| invalid())?),
        None => (
            Some(LeaseGeneration {
                incarnation,
                sequence: sequence.parse().map_err(|_| invalid())?,
            }),
            0,
        ),
    };
    Ok(LeasedKeysResume {
        incarnation,
        generation,
        watermark,
        after: parse_leased_key_cursor(key)?,
    })
}

fn parse_leased_key_cursor(token: &str) -> Result<InjectedKeyCursor, Status> {
    let invalid = || Status::invalid_argument("invalid page_token");
    if let Some(rest) = token.strip_prefix("u:") {
        let (prefix, path_id) = rest.rsplit_once(':').ok_or_else(invalid)?;
        let (addr, len) = prefix.rsplit_once('/').ok_or_else(invalid)?;
        let len: u32 = len.parse().map_err(|_| invalid())?;
        let prefix = parse_route_key_prefix(addr, len).map_err(|_| invalid())?;
        let path_id = path_id.parse().map_err(|_| invalid())?;
        return Ok(InjectedKeyCursor::Unicast(prefix, path_id));
    }
    let rest = token.strip_prefix("f:").ok_or_else(invalid)?;
    let (afi, hex) = rest.split_once(':').ok_or_else(invalid)?;
    // A VPN rule's cursor appends `:r` and its 8-octet Route Distinguisher.
    let (hex, rd) = match hex.split_once(":r") {
        Some((hex, rd)) => {
            if rd.len() != 16 {
                return Err(invalid());
            }
            let rd: [u8; 8] = crate::list_page::hex_decode(rd)
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or_else(invalid)?;
            let rd = RouteDistinguisher(rd);
            if rd.rd_type() > 2 {
                return Err(invalid());
            }
            (hex, Some(rd))
        }
        None => (hex, None),
    };
    // A listing's cursor is one rule: at most 4,095 bytes plus a 2-byte
    // length prefix. Refuse anything longer before decoding it.
    if hex.len() > 2 * 4097 {
        return Err(invalid());
    }
    let nlri = crate::list_page::hex_decode(hex).ok_or_else(invalid)?;
    // Only a cursor a listing could have produced: a FlowSpec AFI and exactly
    // one complete rule. Anything else would silently skip or repeat keys.
    let afi = match (afi.parse::<u16>().map_err(|_| invalid())?, rd) {
        (1, _) => Afi::Ipv4,
        (2, _) => Afi::Ipv6,
        _ => return Err(invalid()),
    };
    match rustbgpd_wire::flowspec::decode_flowspec_nlri(&nlri, afi) {
        Ok(rules) if rules.len() == 1 => {
            validate_flowspec_rule_encoded_len(&rules[0], afi, rd.is_some())
                .map_err(|_| invalid())?;
            Ok(InjectedKeyCursor::FlowSpec(afi as u16, rd, nlri))
        }
        _ => Err(invalid()),
    }
}

fn leased_key_to_proto(row: &LeasedKeyRow) -> proto::LeasedKey {
    let key = match &row.key {
        InjectedKey::Unicast(prefix, path_id) => {
            proto::leased_key::Key::Path(proto::LeasedPathKey {
                prefix: prefix.addr_string(),
                prefix_length: u32::from(prefix.prefix_len()),
                path_id: *path_id,
            })
        }
        InjectedKey::FlowSpec(key) => proto::leased_key::Key::FlowSpec(proto::LeasedFlowSpecKey {
            afi_safi: if key.rd.is_some() && key.afi == Afi::Ipv6 {
                proto::AddressFamily::L3vpnIpv6Flowspec
            } else if key.rd.is_some() {
                proto::AddressFamily::L3vpnIpv4Flowspec
            } else if key.afi == Afi::Ipv6 {
                proto::AddressFamily::Ipv6Flowspec
            } else {
                proto::AddressFamily::Ipv4Flowspec
            } as i32,
            components: crate::rib_service::flowspec_components_to_proto(&key.rule),
            rd: key.rd.map_or_else(String::new, format_rd),
        }),
    };
    proto::LeasedKey {
        key: Some(key),
        generation: Some(generation_to_proto(row.generation)),
        lease_remaining_ms: millis(row.remaining),
        admission_revision: row.revision.map(NonZeroU64::get),
    }
}

/// Lease time left in whole milliseconds, rounded up: 0 only once the
/// deadline has passed, when a renewal is refused, never for a sub-millisecond
/// remainder that can still renew.
pub(crate) fn millis(duration: std::time::Duration) -> u32 {
    u32::try_from(duration.as_nanos().div_ceil(1_000_000)).unwrap_or(u32::MAX)
}

/// Audit summary of a completed delete, naming the owner and generation the
/// removed entry held rather than the requested owner, so an override names
/// the owner it bypassed (ADR-0141 §8). A nonempty requested owner that
/// differs is kept as `requested_owner`. An unowned entry deleted without an owner or
/// override leaves the summary unset.
fn finish_delete_summary(
    audit: Option<&GrpcAuditHandle>,
    requested_owner: &str,
    override_owner: bool,
    removal: &rustbgpd_rib::InjectedRemoval,
) {
    let Some(audit) = audit else { return };
    let (owner, generation) = removal
        .tag
        .as_ref()
        .map_or(("", None), |tag| (&*tag.owner, Some(tag.generation)));
    if owner.is_empty() && requested_owner.is_empty() && !override_owner {
        return;
    }
    let mut summary = lease_summary(owner, generation, override_owner)
        .as_str()
        .to_string();
    if !requested_owner.is_empty() && requested_owner != owner {
        let _ = write!(
            summary,
            " {}",
            audit_field("requested_owner", requested_owner)
        );
    }
    audit.set_summary(GrpcRequestSummary::new(summary));
}

fn lease_summary(
    owner: &str,
    generation: Option<LeaseGeneration>,
    override_owner: bool,
) -> GrpcRequestSummary {
    let mut summary = audit_field("owner", owner);
    if let Some(generation) = generation {
        let _ = write!(
            summary,
            " generation={}:{}",
            generation.incarnation, generation.sequence
        );
    }
    if override_owner {
        summary.push_str(" override_owner=true");
    }
    GrpcRequestSummary::new(summary)
}

/// Sentinel peer address for locally-injected routes.
pub(crate) const LOCAL_PEER: std::net::IpAddr = std::net::IpAddr::V4(Ipv4Addr::UNSPECIFIED);

/// Parse a prefix address + length + next-hop from a gRPC request.
///
/// An unspecified next hop of either family means next-hop self; it is
/// stored as the prefix family's unspecified address, which export resolves
/// per session.
/// The prefix of a local unicast route key, as `DeletePath` and
/// `ListPathExportDispositions` name it.
fn parse_route_key_prefix(prefix: &str, prefix_length: u32) -> Result<Prefix, Status> {
    let addr: IpAddr = prefix
        .parse()
        .map_err(|e| Status::invalid_argument(format!("invalid prefix address: {e}")))?;
    match addr {
        IpAddr::V4(v4) => {
            let len = u8::try_from(prefix_length)
                .ok()
                .filter(|&l| l <= 32)
                .ok_or_else(|| Status::invalid_argument("prefix_length must be 0..=32"))?;
            Ok(Prefix::V4(Ipv4Prefix::new(v4, len)))
        }
        IpAddr::V6(v6) => {
            let len = u8::try_from(prefix_length)
                .ok()
                .filter(|&l| l <= 128)
                .ok_or_else(|| Status::invalid_argument("prefix_length must be 0..=128"))?;
            Ok(Prefix::V6(Ipv6Prefix::new(v6, len)))
        }
    }
}

/// Peers per `ListPathExportDispositions` page when the request leaves it 0.
const DEFAULT_EXPORT_PAGE_SIZE: usize = 100;

/// Longest export-disposition page token this process issues, with room to
/// spare.
const EXPORT_PAGE_TOKEN_MAX_LEN: usize = 512;

/// Token kind of a `ListPathExportDispositions` walk.
const SINGLE_EXPORT_WALK: &str = "pe2";
/// Token kind of a `BatchListPathExportDispositions` walk.
const BATCH_EXPORT_WALK: &str = "pb1";
/// Token kind of a `ListFlowSpecExportDispositions` walk.
const FLOWSPEC_EXPORT_WALK: &str = "pf1";
/// Token kind of a `BatchListFlowSpecExportDispositions` walk.
const BATCH_FLOWSPEC_EXPORT_WALK: &str = "fb1";

/// A batch export walk names 1 to [`LOCAL_ROUTE_EXPORT_MAX_KEYS`] keys.
fn check_export_batch_len(len: usize) -> Result<(), Status> {
    if len == 0 || len > LOCAL_ROUTE_EXPORT_MAX_KEYS {
        return Err(Status::invalid_argument(format!(
            "keys must name 1 to {LOCAL_ROUTE_EXPORT_MAX_KEYS} route keys, got {len}"
        )));
    }
    Ok(())
}

/// A `FlowSpec` key as error messages name it.
fn flowspec_key_text(key: &rustbgpd_rib::FlowSpecKey) -> String {
    format!(
        "family {:?}, RD {}, {}",
        key.family(),
        key.rd.map_or_else(|| "none".to_owned(), format_rd),
        key.rule
    )
}

/// A requested `FlowSpec` rule that did not parse, keeping the family, RD
/// and first supplied destination or source prefix so a rejected rule can
/// still be identified in the audit record.
fn flowspec_fallback_text(
    family: i32,
    rd: &str,
    components: &[proto::FlowSpecComponent],
) -> String {
    let family_text = match proto::AddressFamily::try_from(family) {
        Ok(proto::AddressFamily::Ipv4Flowspec) => "family (Ipv4, FlowSpec)".to_owned(),
        Ok(proto::AddressFamily::Ipv6Flowspec) => "family (Ipv6, FlowSpec)".to_owned(),
        Ok(proto::AddressFamily::L3vpnIpv4Flowspec) => "family (Ipv4, FlowSpecVpn)".to_owned(),
        Ok(proto::AddressFamily::L3vpnIpv6Flowspec) => "family (Ipv6, FlowSpecVpn)".to_owned(),
        _ => format!("family {family}"),
    };
    let rd_text = if rd.is_empty() {
        "RD none".to_owned()
    } else {
        format!(
            "RD {}",
            parse_originated_rd(rd).map_or_else(|_| safe_summary_value(rd), format_rd)
        )
    };
    let mut text = format!("{family_text}, {rd_text}");
    if let Some(component) = components
        .iter()
        .find(|component| matches!(component.r#type, 1 | 2) && !component.prefix.is_empty())
    {
        let label = if component.r#type == 1 { "dst" } else { "src" };
        let prefix = cidr_text(&component.prefix);
        let _ = write!(text, ", {label} {prefix}");
    }
    text
}

/// A prefix in the canonical `addr/len` form the RIB acts on, or bounded raw
/// text when the request's prefix does not parse; empty when the request has
/// none.
fn prefix_text(prefix: &str, length: u32) -> String {
    if prefix.is_empty() {
        return String::new();
    }
    if let Ok(prefix) = parse_route_key_prefix(prefix, length) {
        return prefix.to_string();
    }
    let mut raw = safe_summary_value(prefix);
    let _ = write!(raw, "/{length}");
    raw
}

/// Canonical `addr/len` audit text for a single CIDR string, or bounded raw
/// text when it does not parse.
pub(crate) fn cidr_text(cidr: &str) -> String {
    let parsed = cidr
        .split_once('/')
        .and_then(|(addr, len)| len.parse::<u32>().ok().map(|len| (addr, len)))
        .and_then(|(addr, len)| parse_route_key_prefix(addr, len).ok());
    parsed.map_or_else(|| safe_summary_value(cidr), |prefix| prefix.to_string())
}

/// Name the unicast route of an injection or deletion in the audit record.
fn set_path_target<T>(request: &Request<T>, prefix: &str, length: u32, path_id: u32) {
    let prefix = prefix_text(prefix, length);
    set_request_target(request, &[("prefix", &prefix), ("path_id", &path_id)]);
}

/// Name the `FlowSpec` rule of an injection or deletion in the audit record,
/// falling back to the bounded request fields when the rule does not parse.
fn set_flowspec_target<T>(
    request: &Request<T>,
    family: i32,
    rd: &str,
    components: &[proto::FlowSpecComponent],
) {
    let rule = parse_flowspec_key(family, rd, components).map_or_else(
        |_| flowspec_fallback_text(family, rd, components),
        |key| flowspec_key_text(&key),
    );
    set_request_target(request, &[("flowspec", &rule)]);
}

/// What a walk's token is bound to besides its kind: the key list, in
/// order, and whether managed peers are listed.
fn export_walk_binding<K: std::hash::Hash>(keys: &[K], include_configured: bool) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    (keys, include_configured).hash(&mut hasher);
    hasher.finish()
}

/// The opaque continuation of an export-disposition walk: its kind and
/// binding, the walk version the RIB reported and the cursor, with a scoped
/// destination's interface hex-encoded, signed so that only this process's
/// tokens resume.
fn encode_export_page_token(
    kind: &str,
    binding: u64,
    cursor: &RouteExportCursor,
    version: RouteExportVersion,
) -> String {
    let (peer, scope) = cursor.after.as_ref().map_or_else(
        || ("-".to_string(), String::new()),
        |(peer, scope)| {
            (
                peer.to_string(),
                scope.as_deref().unwrap_or_default().bytes().fold(
                    String::new(),
                    |mut hex, byte| {
                        let _ = write!(hex, "{byte:02x}");
                        hex
                    },
                ),
            )
        },
    );
    crate::rib_service::sign_page_token(&format!(
        "{kind}|{:016x}|{:016x}|{:016x}|{:016x}|{binding:016x}|{}|{peer}|{scope}",
        version.roster, version.route, version.policy, version.managed, cursor.key
    ))
}

/// Where an export-disposition page resumes. A token this process did not
/// issue, one for the other RPC, or one bound to another key list or
/// `include_configured` is `INVALID_ARGUMENT`.
fn decode_export_page_token(
    token: &str,
    kind: &str,
    binding: u64,
    key_count: usize,
) -> Result<(RouteExportCursor, RouteExportVersion), Status> {
    let invalid = || Status::invalid_argument("invalid page_token");
    if token.len() > EXPORT_PAGE_TOKEN_MAX_LEN {
        return Err(invalid());
    }
    let payload = crate::rib_service::verified_page_token_payload(token).ok_or_else(invalid)?;
    let parts: Vec<_> = payload.split('|').collect();
    let [
        token_kind,
        roster,
        route,
        policy,
        managed,
        token_binding,
        key,
        peer,
        scope,
    ] = parts.as_slice()
    else {
        return Err(invalid());
    };
    let hex = |field: &str| u64::from_str_radix(field, 16).map_err(|_| invalid());
    if *token_kind != kind || hex(token_binding)? != binding {
        return Err(Status::invalid_argument(
            "page_token belongs to another request: its route keys or \
             include_configured differ",
        ));
    }
    let key: usize = key.parse().map_err(|_| invalid())?;
    if key >= key_count {
        return Err(invalid());
    }
    let after = if *peer == "-" {
        None
    } else {
        let scope = (0..scope.len())
            .step_by(2)
            .map(|at| {
                scope
                    .get(at..at + 2)
                    .and_then(|byte| u8::from_str_radix(byte, 16).ok())
            })
            .collect::<Option<Vec<u8>>>()
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .ok_or_else(invalid)?;
        Some((
            peer.parse().map_err(|_| invalid())?,
            (!scope.is_empty()).then(|| Arc::from(scope)),
        ))
    };
    let version = RouteExportVersion {
        roster: hex(roster)?,
        route: hex(route)?,
        policy: hex(policy)?,
        managed: hex(managed)?,
    };
    Ok((RouteExportCursor { key, after }, version))
}

fn export_disposition_to_proto(row: PeerRouteExport) -> proto::PathExportDispositionEntry {
    let disposition = match row.disposition {
        RouteExportDisposition::Committed => proto::PathExportDisposition::Committed,
        RouteExportDisposition::Withheld => proto::PathExportDisposition::Withheld,
        RouteExportDisposition::Pending => proto::PathExportDisposition::Pending,
        RouteExportDisposition::NotEstablished => proto::PathExportDisposition::NotEstablished,
    };
    proto::PathExportDispositionEntry {
        peer_address: row.peer.to_string(),
        peer_interface: row
            .peer_interface
            .as_deref()
            .unwrap_or_default()
            .to_string(),
        disposition: disposition as i32,
        reason: row.reason,
        explain_code: row.explain_code.to_string(),
        detail: row.detail,
        advertised_path_id: row.advertised_path_id,
        deny_validation: row.deny_validation,
    }
}

fn parse_prefix_and_nexthop(
    prefix_str: &str,
    prefix_length: u32,
    next_hop_str: &str,
) -> Result<(Prefix, IpAddr), Status> {
    let addr: IpAddr = prefix_str
        .parse()
        .map_err(|e| Status::invalid_argument(format!("invalid prefix address: {e}")))?;
    let nh: IpAddr = next_hop_str
        .parse()
        .map_err(|e| Status::invalid_argument(format!("invalid next_hop: {e}")))?;
    let nh = if nh.is_unspecified() {
        match addr {
            IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        }
    } else {
        parse_unicast_nexthop(next_hop_str)?
    };
    match addr {
        IpAddr::V4(v4) => {
            let len = u8::try_from(prefix_length)
                .ok()
                .filter(|&l| l <= 32)
                .ok_or_else(|| Status::invalid_argument("prefix_length must be 0..=32"))?;
            Ok((Prefix::V4(Ipv4Prefix::new(v4, len)), nh))
        }
        IpAddr::V6(v6) => {
            let len = u8::try_from(prefix_length)
                .ok()
                .filter(|&l| l <= 128)
                .ok_or_else(|| Status::invalid_argument("prefix_length must be 0..=128"))?;
            // IPv6 unicast MP_REACH carries a 16- or 32-octet next hop
            // (RFC 2545); RFC 8950 covers only IPv4 NLRI over an IPv6 next hop.
            if nh.is_ipv4() {
                return Err(Status::invalid_argument(
                    "an IPv6 prefix requires an IPv6 next_hop",
                ));
            }
            Ok((Prefix::V6(Ipv6Prefix::new(v6, len)), nh))
        }
    }
}

/// Parse the Type 5 prefix fields from the injection API.
fn parse_evpn_ip_prefix(prefix_str: &str, prefix_length: u32) -> Result<EvpnIpPrefixValue, Status> {
    if prefix_str.is_empty() {
        return Err(Status::invalid_argument("prefix is required for Type 5"));
    }
    let addr: IpAddr = prefix_str
        .parse()
        .map_err(|e| Status::invalid_argument(format!("invalid Type 5 prefix address: {e}")))?;
    match addr {
        IpAddr::V4(v4) => {
            let len = u8::try_from(prefix_length)
                .ok()
                .filter(|&l| l <= 32)
                .ok_or_else(|| {
                    Status::invalid_argument("prefix_length must be 0..=32 for Type 5 IPv4")
                })?;
            Ok(EvpnIpPrefixValue::V4(Ipv4Prefix::new(v4, len)))
        }
        IpAddr::V6(v6) => {
            let len = u8::try_from(prefix_length)
                .ok()
                .filter(|&l| l <= 128)
                .ok_or_else(|| {
                    Status::invalid_argument("prefix_length must be 0..=128 for Type 5 IPv6")
                })?;
            Ok(EvpnIpPrefixValue::V6(Ipv6Prefix::new(v6, len)))
        }
    }
}

const fn evpn_prefix_family_matches(prefix: EvpnIpPrefixValue, ip: IpAddr) -> bool {
    matches!(
        (prefix, ip),
        (EvpnIpPrefixValue::V4(_), IpAddr::V4(_)) | (EvpnIpPrefixValue::V6(_), IpAddr::V6(_))
    )
}

const fn zero_gateway_for_prefix(prefix: EvpnIpPrefixValue) -> IpAddr {
    match prefix {
        EvpnIpPrefixValue::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        EvpnIpPrefixValue::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    }
}

fn parse_type5_gateway(
    gateway_str: &str,
    prefix: EvpnIpPrefixValue,
    next_hop: IpAddr,
) -> Result<IpAddr, Status> {
    if !evpn_prefix_family_matches(prefix, next_hop) {
        return Err(Status::invalid_argument(
            "Type 5 prefix and next_hop must use the same IP family",
        ));
    }
    if gateway_str.is_empty() {
        return Ok(zero_gateway_for_prefix(prefix));
    }
    let gateway: IpAddr = gateway_str
        .parse()
        .map_err(|e| Status::invalid_argument(format!("invalid Type 5 gateway: {e}")))?;
    if gateway.is_unspecified() {
        return Err(Status::invalid_argument(
            "gateway must not be zero; omit gateway for interface-less Type 5",
        ));
    }
    let is_broadcast = matches!(gateway, IpAddr::V4(v4) if v4.is_broadcast());
    if gateway.is_multicast() || is_broadcast {
        return Err(Status::invalid_argument(
            "Type 5 gateway must be a unicast address",
        ));
    }
    if !evpn_prefix_family_matches(prefix, gateway) {
        return Err(Status::invalid_argument(
            "Type 5 gateway and prefix must use the same IP family",
        ));
    }
    Ok(gateway)
}

/// Parse a unicast next-hop string and reject unspecified / multicast /
/// broadcast values. Shared by `AddPath` and `AddEvpnRoute` so all
/// next-hop-carrying injection surfaces apply the same guardrails.
fn parse_unicast_nexthop(s: &str) -> Result<IpAddr, Status> {
    let nh: IpAddr = s
        .parse()
        .map_err(|e| Status::invalid_argument(format!("invalid next_hop: {e}")))?;
    match nh {
        IpAddr::V4(v4) => {
            if v4.is_unspecified() {
                return Err(Status::invalid_argument("next_hop must not be 0.0.0.0"));
            }
            if v4.is_multicast() {
                return Err(Status::invalid_argument("next_hop must not be multicast"));
            }
            if v4.is_broadcast() {
                return Err(Status::invalid_argument(
                    "next_hop must not be 255.255.255.255",
                ));
            }
        }
        IpAddr::V6(v6) => {
            if v6.is_unspecified() {
                return Err(Status::invalid_argument("next_hop must not be ::"));
            }
            if v6.is_multicast() {
                return Err(Status::invalid_argument("next_hop must not be multicast"));
            }
        }
    }
    Ok(nh)
}

/// `ErrorInfo.domain` of every reason the daemon sends.
pub(crate) const ERROR_DOMAIN: &str = "rustbgpd";

/// `google.rpc.Status`, the payload of the `grpc-status-details-bin`
/// trailer. Declared here so the existing `prost` encodes it.
#[derive(Clone, PartialEq, prost::Message)]
pub(crate) struct RpcStatus {
    #[prost(int32, tag = "1")]
    pub(crate) code: i32,
    #[prost(string, tag = "2")]
    pub(crate) message: String,
    #[prost(message, repeated, tag = "3")]
    pub(crate) details: Vec<prost_types::Any>,
}

/// `google.rpc.ErrorInfo`. Only resource limits populate `metadata`.
#[derive(Clone, PartialEq, prost::Message)]
pub(crate) struct ErrorInfo {
    #[prost(string, tag = "1")]
    pub(crate) reason: String,
    #[prost(string, tag = "2")]
    pub(crate) domain: String,
    #[prost(map = "string, string", tag = "3")]
    metadata: std::collections::HashMap<String, String>,
}

/// `FAILED_PRECONDITION` for an ADR-0141 ownership or generation refusal,
/// with a `google.rpc.ErrorInfo` detail whose `reason` names the conflict.
/// The reason is contract; the message is not.
fn lease_conflict_status(conflict: LeaseConflict, message: String) -> Status {
    status_with_reason(tonic::Code::FailedPrecondition, conflict.reason(), message)
}

/// `ErrorInfo.reason` of a `ListLeasedKeys` page whose walk crossed a daemon
/// restart or an owner generation change.
const WALK_INVALIDATED: &str = "WALK_INVALIDATED";

pub(crate) fn walk_invalidated(message: impl Into<String>) -> Status {
    status_with_reason(tonic::Code::Aborted, WALK_INVALIDATED, message.into())
}

/// `code` with a `google.rpc.ErrorInfo` detail naming `reason` in the
/// `rustbgpd` domain.
///
/// The detail repeats the message, and standard clients refuse the detail when
/// the two differ, so a long message is cut here for both.
pub(crate) fn status_with_reason(code: tonic::Code, reason: &str, message: String) -> Status {
    status_with_metadata(code, reason, message, std::collections::HashMap::new())
}

pub(crate) fn limit_exhausted(reason: &str, limit: usize, message: String) -> Status {
    status_with_metadata(
        tonic::Code::ResourceExhausted,
        reason,
        message,
        [("limit".to_string(), limit.to_string())].into(),
    )
}

fn status_with_metadata(
    code: tonic::Code,
    reason: &str,
    message: String,
    metadata: std::collections::HashMap<String, String>,
) -> Status {
    use prost::Message as _;
    let message = crate::authz_runtime::cut_error_message(message);
    let info = ErrorInfo {
        reason: reason.to_string(),
        domain: ERROR_DOMAIN.to_string(),
        metadata,
    };
    let details = RpcStatus {
        code: code as i32,
        message: message.clone(),
        details: vec![prost_types::Any {
            type_url: "type.googleapis.com/google.rpc.ErrorInfo".to_string(),
            value: info.encode_to_vec(),
        }],
    };
    Status::with_details(code, message, details.encode_to_vec().into())
}

/// Map a RIB-side command error into the right gRPC status code.
fn map_rib_command_error(operation: &str, error: RibCommandError) -> Status {
    match error {
        RibCommandError::NotFound(message) => Status::not_found(message),
        RibCommandError::FailedPrecondition(conflict, message) => {
            lease_conflict_status(conflict, message)
        }
        RibCommandError::PreconditionFailed(message) => Status::failed_precondition(message),
        RibCommandError::ResourceExhausted(resource, message) => {
            let (reason, limit) = match resource {
                InjectionLimit::Owners => ("LEASE_OWNER_LIMIT", MAX_LIVE_OWNERS),
                InjectionLimit::KeysPerOwner => ("LEASE_KEY_LIMIT", MAX_KEYS_PER_OWNER),
                InjectionLimit::WindowsPerOwner => {
                    ("OWNER_WINDOW_LIMIT", MAX_LIVE_WINDOWS_PER_OWNER)
                }
                InjectionLimit::Windows => ("GLOBAL_WINDOW_LIMIT", MAX_LIVE_WINDOWS),
            };
            limit_exhausted(reason, limit, message)
        }
        RibCommandError::Internal(message) => Status::internal(format!("{operation}: {message}")),
    }
}

/// Parse a Large Community string in `"global:local1:local2"` format.
fn parse_large_community(s: &str) -> Result<LargeCommunity, String> {
    let parts: Vec<&str> = s.splitn(3, ':').collect();
    if parts.len() != 3 {
        return Err("expected format global:local1:local2".to_string());
    }
    let global_admin: u32 = parts[0]
        .parse()
        .map_err(|_| format!("invalid global_admin {:?}", parts[0]))?;
    let local_data1: u32 = parts[1]
        .parse()
        .map_err(|_| format!("invalid local_data1 {:?}", parts[1]))?;
    let local_data2: u32 = parts[2]
        .parse()
        .map_err(|_| format!("invalid local_data2 {:?}", parts[2]))?;
    Ok(LargeCommunity::new(global_admin, local_data1, local_data2))
}

/// Refuse the path ID that marks the routes of the configuration: only the
/// configuration adds, changes or removes those.
fn reject_configured_path_id(path_id: u32) -> Result<(), Status> {
    if path_id == rustbgpd_rib::route::CONFIGURED_PATH_ID {
        return Err(Status::invalid_argument(format!(
            "path_id {path_id} is reserved for [[networks]] in the configuration"
        )));
    }
    Ok(())
}

/// Build the local route an `AddPath` request describes.
///
/// # Errors
///
/// `INVALID_ARGUMENT` naming the field that is not valid.
pub fn build_injected_route(req: proto::AddPathRequest) -> Result<Route, Status> {
    let (prefix, next_hop_ip) =
        parse_prefix_and_nexthop(&req.prefix, req.prefix_length, &req.next_hop)?;

    let origin = match req.origin {
        0 => Origin::Igp,
        1 => Origin::Egp,
        2 => Origin::Incomplete,
        other => {
            return Err(Status::invalid_argument(format!(
                "origin must be 0 (igp), 1 (egp), or 2 (incomplete); got {other}"
            )));
        }
    };

    let mut attributes = vec![PathAttribute::Origin(origin)];

    // NEXT_HOP attribute only for an IPv4 next hop, which parsing allows
    // only on an IPv4 prefix; any IPv6 next hop uses MP_REACH_NLRI.
    if let IpAddr::V4(nh) = next_hop_ip {
        attributes.push(PathAttribute::NextHop(nh));
    }

    // RFC 7607: the encoder refuses AS 0, so the route would never advertise.
    if req.as_path.contains(&0) {
        return Err(Status::invalid_argument(
            "as_path must not contain AS 0 (RFC 7607)",
        ));
    }
    if req.as_path.is_empty() {
        attributes.push(PathAttribute::AsPath(AsPath { segments: vec![] }));
    } else {
        attributes.push(PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(req.as_path)],
        }));
    }

    if let Some(local_pref) = req.local_pref {
        attributes.push(PathAttribute::LocalPref(local_pref));
    }
    if let Some(med) = req.med {
        attributes.push(PathAttribute::Med(med));
    }
    if !req.communities.is_empty() {
        attributes.push(PathAttribute::Communities(req.communities));
    }
    if !req.extended_communities.is_empty() {
        attributes.push(PathAttribute::ExtendedCommunities(
            req.extended_communities
                .iter()
                .map(|&v| ExtendedCommunity::new(v))
                .collect(),
        ));
    }
    if !req.large_communities.is_empty() {
        let mut lcs = Vec::with_capacity(req.large_communities.len());
        for s in &req.large_communities {
            let lc = parse_large_community(s).map_err(|e| {
                Status::invalid_argument(format!("invalid large_community {s:?}: {e}"))
            })?;
            lcs.push(lc);
        }
        attributes.push(PathAttribute::LargeCommunities(lcs));
    }
    if let (Prefix::V4(v4), IpAddr::V4(_)) = (prefix, next_hop_ip) {
        let nlri = rustbgpd_wire::Ipv4NlriEntry {
            path_id: req.path_id,
            prefix: v4,
        };
        validate_update_encoded_len(&attributes, &[nlri], None)?;
    } else {
        let afi = match prefix {
            Prefix::V4(_) => Afi::Ipv4,
            Prefix::V6(_) => Afi::Ipv6,
        };
        let mut reach = empty_mp_reach(afi, rustbgpd_wire::Safi::Unicast, next_hop_ip);
        reach.announced = vec![rustbgpd_wire::NlriEntry {
            path_id: req.path_id,
            prefix,
        }];
        validate_update_encoded_len(&attributes, &[], Some(reach))?;
    }

    Ok(Route {
        prefix,
        next_hop: next_hop_ip,
        link_local_next_hop: None,
        next_hop_scope: None,
        peer: PeerId::LOCAL,
        attributes: AttrSet::new(attributes),
        received_at: rustbgpd_rib::route::ReceivedAt::now(),
        origin_type: RouteOrigin::Local,
        peer_router_id: std::net::Ipv4Addr::UNSPECIFIED,
        is_stale: false,
        status: rustbgpd_rib::route::PathStatus::default(),
        path_id: req.path_id,
        validation_state: rustbgpd_wire::RpkiValidation::NotFound,
        aspa_state: rustbgpd_wire::AspaValidation::Unknown,
        received_as_path: None,
        aspa_context: rustbgpd_rib::route::AspaContextId::DEFAULT,
    })
}

/// Build the local rule an `AddFlowSpec` request describes.
pub(crate) fn build_injected_flowspec(
    req: proto::AddFlowSpecRequest,
) -> Result<FlowSpecRoute, Status> {
    let key = parse_flowspec_key(req.afi_safi, &req.rd, &req.components)?;
    let (_, safi) = key.family();
    let rustbgpd_rib::FlowSpecKey { afi, rd, rule } = key;
    reject_impossible_flowspec_rule(&rule, afi)?;
    if rd.is_none() && !req.route_targets.is_empty() {
        return Err(Status::invalid_argument(
            "route_targets require a VPN FlowSpec family",
        ));
    }

    let mut attributes: Vec<PathAttribute> = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath { segments: vec![] }),
    ];

    // Build extended communities from FlowSpec actions
    let mut ecs: Vec<ExtendedCommunity> = req
        .extended_communities
        .iter()
        .map(|&v| ExtendedCommunity::new(v))
        .collect();
    let mut ipv6_ecs = req
        .ipv6_extended_communities
        .iter()
        .map(|value| {
            let octets: [u8; 20] = value.as_slice().try_into().map_err(|_| {
                Status::invalid_argument(
                    "each IPv6 extended community must contain exactly 20 octets",
                )
            })?;
            Ok(Ipv6ExtendedCommunity::new(octets))
        })
        .collect::<Result<Vec<_>, Status>>()?;
    for &ec in &ecs {
        reject_raw_negative_rate(ec)?;
    }
    let has_typed_redirect = req.actions.iter().any(|action| {
        matches!(
            action.action,
            Some(proto::flow_spec_action::Action::RedirectIp(_))
        )
    });
    if has_typed_redirect
        && (ecs.iter().any(|ec| {
            matches!(
                ec.as_flowspec_action(),
                Some(rustbgpd_wire::FlowSpecAction::RedirectToIp { .. })
            )
        }) || ipv6_ecs
            .iter()
            .any(|ec| ec.as_flowspec_redirect_to_ip().is_some()))
    {
        return Err(Status::invalid_argument(
            "redirect_ip must not also be supplied as a raw target-IP action",
        ));
    }
    reject_repeated_flowspec_actions(&req.actions)?;
    push_typed_flowspec_actions(&req.actions, &mut ecs, &mut ipv6_ecs)?;
    if rd.is_some() {
        merge_flowspec_scope_targets(&mut ecs, &req.route_targets)?;
    }
    if !ecs.is_empty() {
        attributes.push(PathAttribute::ExtendedCommunities(ecs));
    }
    if !ipv6_ecs.is_empty() {
        attributes.push(PathAttribute::Ipv6ExtendedCommunities(ipv6_ecs));
    }
    if !req.communities.is_empty() {
        attributes.push(PathAttribute::Communities(req.communities));
    }
    let mut reach = empty_mp_reach(afi, safi, Ipv4Addr::UNSPECIFIED.into());
    if let Some(rd) = rd {
        reach.vpn_flowspec_announced = vec![rustbgpd_wire::VpnFlowSpecRule {
            rd,
            rule: rule.clone(),
        }];
    } else {
        reach.flowspec_announced = vec![rule.clone()];
    }
    validate_update_encoded_len(&attributes, &[], Some(reach))?;

    Ok(FlowSpecRoute {
        rule,
        afi,
        rd,
        peer: PeerId::LOCAL,
        attributes: AttrSet::new(attributes),
        received_at: std::time::Instant::now(),
        origin_type: RouteOrigin::Local,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        is_stale: false,
        is_llgr_stale: false,
        path_id: 0,
        received_as_path: None,
    })
}

#[tonic::async_trait]
impl proto::injection_service_server::InjectionService for InjectionService {
    async fn add_path(
        &self,
        request: Request<proto::AddPathRequest>,
    ) -> Result<Response<proto::AddPathResponse>, Status> {
        if let Some(status) = read_only_rejection(self.max_tier) {
            return Err(status);
        }
        let req = request.get_ref();
        set_path_target(&request, &req.prefix, req.prefix_length, req.path_id);
        reject_configured_path_id(req.path_id)?;
        let route = build_injected_route(request.into_inner())?;

        let (reply_tx, reply_rx) = oneshot::channel();
        self.rib_tx
            .send(RibUpdate::InjectRoute {
                route,
                reply: reply_tx,
            })
            .await
            .map_err(|_| Status::unavailable("RIB manager unavailable"))?;

        let outcome = match reply_rx
            .await
            .map_err(|_| Status::internal("RIB manager dropped reply"))?
            .map_err(|error| map_rib_command_error("inject failed", error))?
        {
            InjectOutcome::Created => proto::PathInjectOutcome::Created,
            InjectOutcome::Replaced => proto::PathInjectOutcome::Replaced,
            InjectOutcome::Unchanged => proto::PathInjectOutcome::Unchanged,
        };

        Ok(Response::new(proto::AddPathResponse {
            outcome: outcome as i32,
        }))
    }

    async fn delete_path(
        &self,
        request: Request<proto::DeletePathRequest>,
    ) -> Result<Response<proto::DeletePathResponse>, Status> {
        if let Some(status) = read_only_rejection(self.max_tier) {
            return Err(status);
        }
        let req = request.get_ref();
        set_path_target(&request, &req.prefix, req.prefix_length, req.path_id);
        reject_configured_path_id(req.path_id)?;
        parse_delete_owner(&req.owner)?;
        if !req.owner.is_empty() || req.override_owner {
            set_request_summary(
                &request,
                lease_summary(&req.owner, None, req.override_owner),
            );
        }
        let audit = request.extensions().get::<GrpcAuditHandle>().cloned();
        let req = request.into_inner();
        let (requested_owner, override_owner) = (req.owner.clone(), req.override_owner);

        let prefix = parse_route_key_prefix(&req.prefix, req.prefix_length)?;

        let (reply_tx, reply_rx) = oneshot::channel();
        self.rib_tx
            .send(RibUpdate::WithdrawInjected {
                prefix,
                path_id: req.path_id,
                allow_missing: req.allow_missing,
                owner: req.owner,
                override_owner: req.override_owner,
                reply: reply_tx,
            })
            .await
            .map_err(|_| Status::unavailable("RIB manager unavailable"))?;

        let removal = reply_rx
            .await
            .map_err(|_| Status::internal("RIB manager dropped reply"))?
            .map_err(|error| map_rib_command_error("withdraw failed", error))?;
        finish_delete_summary(audit.as_ref(), &requested_owner, override_owner, &removal);
        let outcome = if removal.removed {
            proto::PathDeleteOutcome::Deleted
        } else {
            proto::PathDeleteOutcome::NotPresent
        };

        Ok(Response::new(proto::DeletePathResponse {
            outcome: outcome as i32,
        }))
    }

    async fn add_flow_spec(
        &self,
        request: Request<proto::AddFlowSpecRequest>,
    ) -> Result<Response<proto::AddFlowSpecResponse>, Status> {
        if let Some(status) = read_only_rejection(self.max_tier) {
            return Err(status);
        }
        let req = request.get_ref();
        set_flowspec_target(&request, req.afi_safi, &req.rd, &req.components);
        let route = build_injected_flowspec(request.into_inner())?;

        let (reply_tx, reply_rx) = oneshot::channel();
        self.rib_tx
            .send(RibUpdate::InjectFlowSpec {
                route,
                reply: reply_tx,
            })
            .await
            .map_err(|_| Status::unavailable("RIB manager unavailable"))?;

        let outcome = reply_rx
            .await
            .map_err(|_| Status::internal("RIB manager dropped reply"))?
            .map_err(|error| map_rib_command_error("FlowSpec inject failed", error))?;
        let outcome = match outcome {
            InjectOutcome::Created => proto::FlowSpecInjectOutcome::Created,
            InjectOutcome::Replaced => proto::FlowSpecInjectOutcome::Replaced,
            InjectOutcome::Unchanged => proto::FlowSpecInjectOutcome::Unchanged,
        };

        Ok(Response::new(proto::AddFlowSpecResponse {
            outcome: outcome as i32,
        }))
    }

    async fn delete_flow_spec(
        &self,
        request: Request<proto::DeleteFlowSpecRequest>,
    ) -> Result<Response<proto::DeleteFlowSpecResponse>, Status> {
        if let Some(status) = read_only_rejection(self.max_tier) {
            return Err(status);
        }
        let req = request.get_ref();
        set_flowspec_target(&request, req.afi_safi, &req.rd, &req.components);
        parse_delete_owner(&req.owner)?;
        if !req.owner.is_empty() || req.override_owner {
            set_request_summary(
                &request,
                lease_summary(&req.owner, None, req.override_owner),
            );
        }
        let audit = request.extensions().get::<GrpcAuditHandle>().cloned();
        let req = request.into_inner();
        let (requested_owner, override_owner) = (req.owner.clone(), req.override_owner);
        let key = parse_flowspec_key(req.afi_safi, &req.rd, &req.components)?;

        let (reply_tx, reply_rx) = oneshot::channel();
        self.rib_tx
            .send(RibUpdate::WithdrawFlowSpec {
                key,
                allow_missing: req.allow_missing,
                owner: req.owner,
                override_owner: req.override_owner,
                reply: reply_tx,
            })
            .await
            .map_err(|_| Status::unavailable("RIB manager unavailable"))?;

        let removal = reply_rx
            .await
            .map_err(|_| Status::internal("RIB manager dropped reply"))?
            .map_err(|error| map_rib_command_error("FlowSpec withdraw failed", error))?;
        finish_delete_summary(audit.as_ref(), &requested_owner, override_owner, &removal);

        let outcome = if removal.removed {
            proto::FlowSpecDeleteOutcome::Deleted
        } else {
            proto::FlowSpecDeleteOutcome::NotPresent
        };

        Ok(Response::new(proto::DeleteFlowSpecResponse {
            outcome: outcome as i32,
        }))
    }

    async fn add_leased_path(
        &self,
        request: Request<proto::AddLeasedPathRequest>,
    ) -> Result<Response<proto::AddLeasedPathResponse>, Status> {
        if let Some(status) = read_only_rejection(self.max_tier) {
            return Err(status);
        }
        let (prefix, length, path_id) = match &request.get_ref().path {
            Some(path) => (path.prefix.as_str(), path.prefix_length, path.path_id),
            None => ("", 0, 0),
        };
        set_path_target(&request, prefix, length, path_id);
        let (owner, lease_seconds) = parse_lease(request.get_ref().lease.clone())?;
        set_request_summary(&request, lease_summary(&owner, None, false));
        let audit = request.extensions().get::<GrpcAuditHandle>().cloned();
        let path = request
            .into_inner()
            .path
            .ok_or_else(|| Status::invalid_argument("path is required"))?;
        reject_configured_path_id(path.path_id)?;
        let route = build_injected_route(path)?;

        let (reply_tx, reply_rx) = oneshot::channel();
        self.rib_tx
            .send(RibUpdate::InjectLeasedRoute {
                route,
                owner: owner.clone(),
                lease_seconds,
                reply: reply_tx,
            })
            .await
            .map_err(|_| Status::unavailable("RIB manager unavailable"))?;
        let (outcome, generation) = reply_rx
            .await
            .map_err(|_| Status::internal("RIB manager dropped reply"))?
            .map_err(|error| map_rib_command_error("leased inject failed", error))?;
        if let Some(audit) = audit {
            audit.set_summary(lease_summary(&owner, Some(generation), false));
        }
        let outcome = match outcome {
            InjectOutcome::Created => proto::PathInjectOutcome::Created,
            InjectOutcome::Replaced => proto::PathInjectOutcome::Replaced,
            InjectOutcome::Unchanged => proto::PathInjectOutcome::Unchanged,
        };
        Ok(Response::new(proto::AddLeasedPathResponse {
            result: Some(proto::AddPathResponse {
                outcome: outcome as i32,
            }),
            generation: Some(generation_to_proto(generation)),
        }))
    }

    async fn add_leased_flow_spec(
        &self,
        request: Request<proto::AddLeasedFlowSpecRequest>,
    ) -> Result<Response<proto::AddLeasedFlowSpecResponse>, Status> {
        if let Some(status) = read_only_rejection(self.max_tier) {
            return Err(status);
        }
        let (family, rd, components) = match &request.get_ref().rule {
            Some(rule) => (rule.afi_safi, rule.rd.as_str(), &rule.components[..]),
            None => (0, "", &[][..]),
        };
        set_flowspec_target(&request, family, rd, components);
        let (owner, lease_seconds) = parse_lease(request.get_ref().lease.clone())?;
        set_request_summary(&request, lease_summary(&owner, None, false));
        let audit = request.extensions().get::<GrpcAuditHandle>().cloned();
        let rule = request
            .into_inner()
            .rule
            .ok_or_else(|| Status::invalid_argument("rule is required"))?;
        let route = build_injected_flowspec(rule)?;

        let (reply_tx, reply_rx) = oneshot::channel();
        self.rib_tx
            .send(RibUpdate::InjectLeasedFlowSpec {
                route,
                owner: owner.clone(),
                lease_seconds,
                reply: reply_tx,
            })
            .await
            .map_err(|_| Status::unavailable("RIB manager unavailable"))?;
        let (outcome, generation) = reply_rx
            .await
            .map_err(|_| Status::internal("RIB manager dropped reply"))?
            .map_err(|error| map_rib_command_error("leased FlowSpec inject failed", error))?;
        if let Some(audit) = audit {
            audit.set_summary(lease_summary(&owner, Some(generation), false));
        }
        let outcome = match outcome {
            InjectOutcome::Created => proto::FlowSpecInjectOutcome::Created,
            InjectOutcome::Replaced => proto::FlowSpecInjectOutcome::Replaced,
            InjectOutcome::Unchanged => proto::FlowSpecInjectOutcome::Unchanged,
        };
        Ok(Response::new(proto::AddLeasedFlowSpecResponse {
            result: Some(proto::AddFlowSpecResponse {
                outcome: outcome as i32,
            }),
            generation: Some(generation_to_proto(generation)),
        }))
    }

    async fn renew_lease(
        &self,
        request: Request<proto::RenewLeaseRequest>,
    ) -> Result<Response<proto::RenewLeaseResponse>, Status> {
        if let Some(status) = read_only_rejection(self.max_tier) {
            return Err(status);
        }
        let req = request.get_ref();
        set_request_summary(&request, lease_summary(&req.owner, None, false));
        validate_lease(&req.owner, req.lease_seconds).map_err(Status::invalid_argument)?;
        let generation = req
            .generation
            .as_ref()
            .map(|generation| LeaseGeneration {
                incarnation: generation.incarnation,
                sequence: generation.sequence,
            })
            .ok_or_else(|| Status::invalid_argument("generation is required"))?;
        set_request_summary(&request, lease_summary(&req.owner, Some(generation), false));
        let remaining = self
            .leases
            .renew(&req.owner, generation, req.lease_seconds)
            .ok_or_else(|| {
                tracing::debug!(owner = %req.owner, "injection lease renewal rejected");
                lease_conflict_status(
                    LeaseConflict::GenerationNotLive,
                    "lease generation is not live; re-add the owner's desired state".to_string(),
                )
            })?;
        Ok(Response::new(proto::RenewLeaseResponse {
            generation: Some(generation_to_proto(generation)),
            lease_remaining_ms: millis(remaining),
        }))
    }

    async fn issue_mutation_window(
        &self,
        request: Request<proto::IssueMutationWindowRequest>,
    ) -> Result<Response<proto::IssueMutationWindowResponse>, Status> {
        if let Some(status) = read_only_rejection(self.max_tier) {
            return Err(status);
        }
        let req = request.get_ref();
        set_request_summary(&request, guarded_summary(&req.owner, None, None, None));
        validate_window(&req.owner, req.window_seconds).map_err(Status::invalid_argument)?;
        let (window, lifetime) = self
            .leases
            .issue_window(&req.owner, req.window_seconds)
            .map_err(|error| map_rib_command_error("IssueMutationWindow", error.into()))?;
        if let Some(audit) = request.extensions().get::<GrpcAuditHandle>() {
            audit.set_summary(guarded_summary(&req.owner, Some(window), None, None));
        }
        Ok(Response::new(proto::IssueMutationWindowResponse {
            window: Some(window_to_proto(window)),
            window_remaining_ms: millis(lifetime),
        }))
    }

    async fn add_guarded_flow_spec(
        &self,
        request: Request<proto::AddGuardedFlowSpecRequest>,
    ) -> Result<Response<proto::AddGuardedFlowSpecResponse>, Status> {
        if let Some(status) = read_only_rejection(self.max_tier) {
            return Err(status);
        }
        let (family, rd, components) = match &request.get_ref().rule {
            Some(rule) => (rule.afi_safi, rule.rd.as_str(), &rule.components[..]),
            None => (0, "", &[][..]),
        };
        set_flowspec_target(&request, family, rd, components);
        let req = request.get_ref();
        let (owner, lease_seconds) = parse_lease(req.lease.clone())?;
        let fence = GuardedFence {
            window: parse_window(req.window)?,
            revision: parse_revision(req.admission_revision)?,
        };
        set_request_summary(
            &request,
            guarded_summary(&owner, Some(fence.window), Some(fence.revision), None),
        );
        let audit = request.extensions().get::<GrpcAuditHandle>().cloned();
        let rule = request
            .into_inner()
            .rule
            .ok_or_else(|| Status::invalid_argument("rule is required"))?;
        let route = build_injected_flowspec(rule)?;

        let (reply_tx, reply_rx) = oneshot::channel();
        self.rib_tx
            .send(RibUpdate::InjectGuardedFlowSpec {
                route,
                owner: owner.clone(),
                lease_seconds,
                fence,
                reply: reply_tx,
            })
            .await
            .map_err(|_| Status::unavailable("RIB manager unavailable"))?;
        let (outcome, generation) = reply_rx
            .await
            .map_err(|_| Status::internal("RIB manager dropped reply"))?
            .map_err(|error| map_rib_command_error("guarded FlowSpec inject failed", error))?;
        if let Some(audit) = audit {
            audit.set_summary(guarded_summary(
                &owner,
                Some(fence.window),
                Some(fence.revision),
                Some(generation),
            ));
        }
        let outcome = match outcome {
            InjectOutcome::Created => proto::FlowSpecInjectOutcome::Created,
            InjectOutcome::Replaced => proto::FlowSpecInjectOutcome::Replaced,
            InjectOutcome::Unchanged => proto::FlowSpecInjectOutcome::Unchanged,
        };
        Ok(Response::new(proto::AddGuardedFlowSpecResponse {
            result: Some(proto::AddFlowSpecResponse {
                outcome: outcome as i32,
            }),
            generation: Some(generation_to_proto(generation)),
        }))
    }

    async fn delete_guarded_flow_spec(
        &self,
        request: Request<proto::DeleteGuardedFlowSpecRequest>,
    ) -> Result<Response<proto::DeleteGuardedFlowSpecResponse>, Status> {
        if let Some(status) = read_only_rejection(self.max_tier) {
            return Err(status);
        }
        let req = request.get_ref();
        set_flowspec_target(&request, req.afi_safi, &req.rd, &req.components);
        validate_owner(&req.owner).map_err(Status::invalid_argument)?;
        let revision = parse_revision(req.admission_revision)?;
        set_request_summary(
            &request,
            guarded_summary(&req.owner, None, Some(revision), None),
        );
        let audit = request.extensions().get::<GrpcAuditHandle>().cloned();
        let req = request.into_inner();
        let key = parse_flowspec_key(req.afi_safi, &req.rd, &req.components)?;

        let (reply_tx, reply_rx) = oneshot::channel();
        self.rib_tx
            .send(RibUpdate::WithdrawGuardedFlowSpec {
                key,
                owner: req.owner.clone(),
                revision,
                reply: reply_tx,
            })
            .await
            .map_err(|_| Status::unavailable("RIB manager unavailable"))?;
        let removal = reply_rx
            .await
            .map_err(|_| Status::internal("RIB manager dropped reply"))?
            .map_err(|error| map_rib_command_error("guarded FlowSpec withdraw failed", error))?;
        if let (Some(audit), Some(tag)) = (audit, removal.tag.as_ref()) {
            audit.set_summary(guarded_summary(
                &req.owner,
                None,
                Some(revision),
                Some(tag.generation),
            ));
        }
        let outcome = if removal.removed {
            proto::FlowSpecDeleteOutcome::Deleted
        } else {
            proto::FlowSpecDeleteOutcome::NotPresent
        };
        Ok(Response::new(proto::DeleteGuardedFlowSpecResponse {
            outcome: outcome as i32,
        }))
    }

    async fn renew_guarded_lease(
        &self,
        request: Request<proto::RenewGuardedLeaseRequest>,
    ) -> Result<Response<proto::RenewGuardedLeaseResponse>, Status> {
        if let Some(status) = read_only_rejection(self.max_tier) {
            return Err(status);
        }
        let req = request.get_ref();
        set_request_summary(&request, guarded_summary(&req.owner, None, None, None));
        validate_lease(&req.owner, req.lease_seconds).map_err(Status::invalid_argument)?;
        let generation = req
            .generation
            .as_ref()
            .map(|generation| LeaseGeneration {
                incarnation: generation.incarnation,
                sequence: generation.sequence,
            })
            .ok_or_else(|| Status::invalid_argument("generation is required"))?;
        let window = parse_window(req.window)?;
        set_request_summary(
            &request,
            guarded_summary(&req.owner, Some(window), None, Some(generation)),
        );
        let remaining = self
            .leases
            .renew_guarded(&req.owner, generation, req.lease_seconds, window)
            .map_err(|conflict| {
                tracing::debug!(owner = %req.owner, reason = conflict.reason(), "guarded lease renewal rejected");
                let message = match conflict {
                    LeaseConflict::WindowNotLive => {
                        "the mutation window is not live for this owner"
                    }
                    _ => "lease generation is not live; re-add the owner's desired state",
                };
                lease_conflict_status(conflict, message.to_string())
            })?;
        Ok(Response::new(proto::RenewGuardedLeaseResponse {
            generation: Some(generation_to_proto(generation)),
            lease_remaining_ms: millis(remaining),
        }))
    }

    async fn list_path_export_dispositions(
        &self,
        request: Request<proto::ListPathExportDispositionsRequest>,
    ) -> Result<Response<proto::ListPathExportDispositionsResponse>, Status> {
        let req = request.into_inner();
        let prefix = parse_route_key_prefix(&req.prefix, req.prefix_length)?;
        let (page, next_page_token) = self
            .path_export_walk_page(
                SINGLE_EXPORT_WALK,
                export_walk_binding(
                    std::slice::from_ref(&(prefix, req.path_id)),
                    req.include_configured,
                ),
                vec![Some((prefix, req.path_id))],
                req.include_configured,
                req.page_size,
                &req.page_token,
            )
            .await?;
        // A resumed walk whose route is gone was refused above, so a key
        // without a route here is one the first page found missing.
        if page.routes.iter().any(|route| !route.found) {
            return Err(Status::not_found(format!(
                "no local route {}/{} with path_id {}",
                req.prefix, req.prefix_length, req.path_id
            )));
        }
        Ok(Response::new(proto::ListPathExportDispositionsResponse {
            peers: page
                .routes
                .into_iter()
                .flat_map(|route| route.peers)
                .map(export_disposition_to_proto)
                .collect(),
            next_page_token,
        }))
    }

    async fn batch_list_path_export_dispositions(
        &self,
        request: Request<proto::BatchListPathExportDispositionsRequest>,
    ) -> Result<Response<proto::BatchListPathExportDispositionsResponse>, Status> {
        let req = request.into_inner();
        check_export_batch_len(req.keys.len())?;
        // A key that does not parse keeps its place with an error instead of
        // failing the batch; only parsed keys can be duplicates.
        let mut seen = std::collections::HashSet::with_capacity(req.keys.len());
        let mut keys = Vec::with_capacity(req.keys.len());
        let mut errors = Vec::with_capacity(req.keys.len());
        for (index, key) in req.keys.iter().enumerate() {
            match parse_route_key_prefix(&key.prefix, key.prefix_length) {
                Ok(prefix) => {
                    let parsed = (prefix, key.path_id);
                    if !seen.insert(parsed) {
                        return Err(Status::invalid_argument(format!(
                            "keys[{index}] names route key {}/{} path_id {} again",
                            parsed.0, key.prefix_length, key.path_id
                        )));
                    }
                    keys.push(Some(parsed));
                    errors.push(None);
                }
                Err(error) => {
                    keys.push(None);
                    errors.push(Some(proto::PathKeyError {
                        code: "invalid_key".to_owned(),
                        message: format!("keys[{index}]: {}", error.message()),
                    }));
                }
            }
        }
        // Bound to the keys as sent, so a token cannot resume a walk whose
        // malformed keys differ.
        let encoded: Vec<_> = req.keys.iter().map(prost::Message::encode_to_vec).collect();
        let (page, next_page_token) = self
            .path_export_walk_page(
                BATCH_EXPORT_WALK,
                export_walk_binding(&encoded, req.include_configured),
                keys,
                req.include_configured,
                req.page_size,
                &req.page_token,
            )
            .await?;
        let routes = page
            .routes
            .into_iter()
            .map(|route| proto::PathExportDispositions {
                key: req.keys.get(route.key).cloned(),
                found: route.found,
                peers: route
                    .peers
                    .into_iter()
                    .map(export_disposition_to_proto)
                    .collect(),
                error: errors.get(route.key).cloned().flatten(),
            })
            .collect();
        Ok(Response::new(
            proto::BatchListPathExportDispositionsResponse {
                routes,
                next_page_token,
            },
        ))
    }

    async fn list_flow_spec_export_dispositions(
        &self,
        request: Request<proto::ListFlowSpecExportDispositionsRequest>,
    ) -> Result<Response<proto::ListPathExportDispositionsResponse>, Status> {
        let req = request.into_inner();
        let key = parse_flowspec_key(req.afi_safi, &req.rd, &req.components)?;
        let rule_text = flowspec_key_text(&key);
        let (page, next_page_token) = self
            .flowspec_export_walk_page(
                FLOWSPEC_EXPORT_WALK,
                export_walk_binding(std::slice::from_ref(&key), req.include_configured),
                vec![Some(key)],
                req.include_configured,
                req.page_size,
                &req.page_token,
            )
            .await?;
        // As for ListPathExportDispositions: a resumed walk whose rule is
        // gone was refused above.
        if page.routes.iter().any(|route| !route.found) {
            return Err(Status::not_found(format!(
                "no local FlowSpec rule {rule_text}"
            )));
        }
        Ok(Response::new(proto::ListPathExportDispositionsResponse {
            peers: page
                .routes
                .into_iter()
                .flat_map(|route| route.peers)
                .map(export_disposition_to_proto)
                .collect(),
            next_page_token,
        }))
    }

    async fn batch_list_flow_spec_export_dispositions(
        &self,
        request: Request<proto::BatchListFlowSpecExportDispositionsRequest>,
    ) -> Result<Response<proto::BatchListFlowSpecExportDispositionsResponse>, Status> {
        let req = request.into_inner();
        check_export_batch_len(req.keys.len())?;
        // A key that does not parse keeps its place with an error instead of
        // failing the batch; only parsed keys can be duplicates.
        let mut seen = std::collections::HashSet::with_capacity(req.keys.len());
        let mut keys = Vec::with_capacity(req.keys.len());
        let mut errors = Vec::with_capacity(req.keys.len());
        for (index, key) in req.keys.iter().enumerate() {
            match parse_flowspec_key(key.afi_safi, &key.rd, &key.components) {
                Ok(parsed) => {
                    if !seen.insert(parsed.clone()) {
                        return Err(Status::invalid_argument(format!(
                            "keys[{index}] names FlowSpec key {} again",
                            flowspec_key_text(&parsed)
                        )));
                    }
                    keys.push(Some(parsed));
                    errors.push(None);
                }
                Err(error) => {
                    keys.push(None);
                    errors.push(Some(proto::FlowSpecKeyError {
                        code: "invalid_key".to_owned(),
                        message: format!("keys[{index}]: {}", error.message()),
                    }));
                }
            }
        }
        // Bound to the keys as sent, so a token cannot resume a walk whose
        // malformed keys differ.
        let encoded: Vec<_> = req.keys.iter().map(prost::Message::encode_to_vec).collect();
        let (page, next_page_token) = self
            .flowspec_export_walk_page(
                BATCH_FLOWSPEC_EXPORT_WALK,
                export_walk_binding(&encoded, req.include_configured),
                keys,
                req.include_configured,
                req.page_size,
                &req.page_token,
            )
            .await?;
        let rules = page
            .routes
            .into_iter()
            .map(|rule| proto::FlowSpecExportDispositions {
                key: req.keys.get(rule.key).cloned(),
                found: rule.found,
                peers: rule
                    .peers
                    .into_iter()
                    .map(export_disposition_to_proto)
                    .collect(),
                error: errors.get(rule.key).cloned().flatten(),
            })
            .collect();
        Ok(Response::new(
            proto::BatchListFlowSpecExportDispositionsResponse {
                rules,
                next_page_token,
            },
        ))
    }

    async fn list_leased_keys(
        &self,
        request: Request<proto::ListLeasedKeysRequest>,
    ) -> Result<Response<proto::ListLeasedKeysResponse>, Status> {
        let req = request.into_inner();
        validate_listed_owner(&req.owner)?;
        let resume = if req.page_token.is_empty() {
            None
        } else {
            Some(parse_leased_keys_token(&req.page_token, &req.owner)?)
        };
        let page_size = match req.page_size {
            0 => DEFAULT_LEASED_KEYS_PAGE_SIZE,
            size => usize::try_from(size)
                .unwrap_or(usize::MAX)
                .min(ROUTE_QUERY_MAX_PAGE_SIZE),
        };
        let page = rib_manager_read(&self.rib_tx, |reply| RibUpdate::QueryLeasedKeys {
            owner: req.owner.clone(),
            resume,
            page_size,
            reply,
        })
        .await?
        .ok_or_else(|| {
            walk_invalidated(
                "the daemon restarted or the owner's lease generation changed since this \
                 listing began; restart it with an empty page_token",
            )
        })?;
        let next_page_token = if page.more {
            page.rows
                .last()
                .map(|row| leased_keys_token(&req.owner, &page, &row.cursor))
                .unwrap_or_default()
        } else {
            String::new()
        };
        Ok(Response::new(proto::ListLeasedKeysResponse {
            keys: page.rows.iter().map(leased_key_to_proto).collect(),
            next_page_token,
            generation: page.generation.map(generation_to_proto),
        }))
    }

    async fn list_injection_leases(
        &self,
        request: Request<proto::ListInjectionLeasesRequest>,
    ) -> Result<Response<proto::ListInjectionLeasesResponse>, Status> {
        let owner = request.into_inner().owner;
        if !owner.is_empty() {
            validate_listed_owner(&owner)?;
        }
        let leases = self
            .leases
            .list((!owner.is_empty()).then_some(owner.as_str()))
            .into_iter()
            .map(|row| proto::InjectionLeaseEntry {
                owner: row.owner.to_string(),
                generation: Some(generation_to_proto(row.generation)),
                lease_seconds: row.lease_seconds,
                lease_remaining_ms: millis(row.remaining),
            })
            .collect();
        Ok(Response::new(proto::ListInjectionLeasesResponse { leases }))
    }

    async fn mark_replay_complete(
        &self,
        request: Request<proto::MarkReplayCompleteRequest>,
    ) -> Result<Response<proto::MarkReplayCompleteResponse>, Status> {
        if let Some(status) = read_only_rejection(self.max_tier) {
            return Err(status);
        }
        let req = request.get_ref();
        set_request_summary(
            &request,
            GrpcRequestSummary::new(format!(
                "{} incarnation={}",
                audit_field("owner", &req.owner),
                req.incarnation
            )),
        );
        validate_owner(&req.owner).map_err(Status::invalid_argument)?;
        let req = request.into_inner();
        // The primary channel, not the query lane: the signal must follow
        // the controller's earlier injections through the RIB queue.
        let (reply_tx, reply_rx) = oneshot::channel();
        self.rib_tx
            .send(RibUpdate::MarkReplayComplete {
                owner: req.owner,
                incarnation: req.incarnation,
                reply: reply_tx,
            })
            .await
            .map_err(|_| Status::unavailable("RIB manager unavailable"))?;
        let result = reply_rx
            .await
            .map_err(|_| Status::internal("RIB manager dropped reply"))?
            .map_err(|error| map_rib_command_error("replay-complete signal failed", error))?;
        let (outcome, awaiting) = match result {
            ReplayComplete::Released => (proto::ReplayCompleteOutcome::Released, vec![]),
            ReplayComplete::Recorded { awaiting } => {
                (proto::ReplayCompleteOutcome::Recorded, awaiting)
            }
            ReplayComplete::NotExpected => (proto::ReplayCompleteOutcome::NotExpected, vec![]),
            ReplayComplete::NotHolding => (proto::ReplayCompleteOutcome::NotHolding, vec![]),
        };
        Ok(Response::new(proto::MarkReplayCompleteResponse {
            outcome: outcome as i32,
            awaiting,
        }))
    }

    async fn add_evpn_route(
        &self,
        request: Request<proto::AddEvpnRouteRequest>,
    ) -> Result<Response<proto::AddEvpnRouteResponse>, Status> {
        if let Some(status) = read_only_rejection(self.max_tier) {
            return Err(status);
        }
        let req = request.get_ref();
        let prefix = prefix_text(&req.prefix, req.prefix_length);
        set_request_target(
            &request,
            &[
                ("route_type", &req.route_type),
                ("rd", &req.rd),
                ("ethernet_tag", &req.ethernet_tag),
                ("mac", &req.mac),
                ("ip", &req.ip),
                ("prefix", &prefix),
            ],
        );
        let req = request.into_inner();

        let rd = parse_rd(&req.rd)?;
        let next_hop = parse_unicast_nexthop(&req.next_hop)?;

        let (evpn_route, attributes) = match req.route_type {
            2 => build_type2(&req, rd)?,
            3 => build_type3(&req, rd)?,
            5 => build_type5(&req, rd, next_hop)?,
            other => {
                return Err(Status::invalid_argument(format!(
                    "route_type {other} not supported for injection (supported: 2, 3, 5)"
                )));
            }
        };
        let mut reach = empty_mp_reach(Afi::L2Vpn, rustbgpd_wire::Safi::Evpn, next_hop);
        reach.evpn_announced = vec![evpn_route.clone()];
        validate_update_encoded_len(&attributes, &[], Some(reach))?;

        let router_id = match next_hop {
            IpAddr::V4(v4) => v4,
            IpAddr::V6(_) => Ipv4Addr::UNSPECIFIED,
        };
        let rib_route = EvpnRibRoute {
            route: evpn_route,
            next_hop,
            link_local_next_hop: None,
            peer: PeerId::LOCAL,
            attributes: AttrSet::new(attributes),
            received_at: std::time::Instant::now(),
            origin_type: RouteOrigin::Local,
            peer_router_id: router_id,
            is_stale: false,
            is_llgr_stale: false,
        };

        let (reply_tx, reply_rx) = oneshot::channel();
        self.rib_tx
            .send(RibUpdate::InjectEvpn {
                route: rib_route,
                origin: LocalEvpnOrigin::Api,
                reply: reply_tx,
            })
            .await
            .map_err(|_| Status::unavailable("RIB manager unavailable"))?;

        reply_rx
            .await
            .map_err(|_| Status::internal("RIB manager dropped reply"))?
            .map_err(|error| map_rib_command_error("EVPN inject failed", error))?;

        Ok(Response::new(proto::AddEvpnRouteResponse {}))
    }

    async fn delete_evpn_route(
        &self,
        request: Request<proto::DeleteEvpnRouteRequest>,
    ) -> Result<Response<proto::DeleteEvpnRouteResponse>, Status> {
        if let Some(status) = read_only_rejection(self.max_tier) {
            return Err(status);
        }
        let req = request.get_ref();
        let prefix = prefix_text(&req.prefix, req.prefix_length);
        set_request_target(
            &request,
            &[
                ("route_type", &req.route_type),
                ("rd", &req.rd),
                ("ethernet_tag", &req.ethernet_tag),
                ("mac", &req.mac),
                ("ip", &req.ip),
                ("prefix", &prefix),
            ],
        );
        let req = request.into_inner();
        let rd = parse_rd(&req.rd)?;

        let key = match req.route_type {
            2 => {
                reject_delete_type5_only_fields(&req, 2)?;
                let mac = parse_mac(&req.mac)?;
                EvpnRouteKey::MacIp {
                    rd,
                    ethernet_tag: EthernetTagId(req.ethernet_tag),
                    mac,
                    ip: parse_optional_ip(&req.ip)?,
                }
            }
            3 => {
                reject_delete_type5_only_fields(&req, 3)?;
                if !req.mac.is_empty() {
                    return Err(Status::invalid_argument(
                        "mac is Type 2 only; must be empty for Type 3 IMET withdrawal",
                    ));
                }
                let ip = parse_ip_required(&req.ip, "ip (originator_ip)")?;
                EvpnRouteKey::Imet {
                    rd,
                    ethernet_tag: EthernetTagId(req.ethernet_tag),
                    originator_ip: ip,
                }
            }
            5 => {
                if req.ethernet_tag != 0 {
                    return Err(Status::invalid_argument(
                        "ethernet_tag must be 0 for Type 5 IP Prefix withdrawal",
                    ));
                }
                if !req.mac.is_empty() {
                    return Err(Status::invalid_argument(
                        "mac is Type 2 only; must be empty for Type 5 IP Prefix withdrawal",
                    ));
                }
                if !req.ip.is_empty() {
                    return Err(Status::invalid_argument(
                        "ip is Type 2/3 only; must be empty for Type 5 IP Prefix withdrawal",
                    ));
                }
                let prefix = parse_evpn_ip_prefix(&req.prefix, req.prefix_length)?;
                EvpnRouteKey::IpPrefix {
                    rd,
                    ethernet_tag: EthernetTagId(req.ethernet_tag),
                    prefix,
                }
            }
            other => {
                return Err(Status::invalid_argument(format!(
                    "route_type {other} not supported for withdrawal (supported: 2, 3, 5)"
                )));
            }
        };

        let (reply_tx, reply_rx) = oneshot::channel();
        self.rib_tx
            .send(RibUpdate::WithdrawEvpn {
                key,
                origin: LocalEvpnOrigin::Api,
                reply: reply_tx,
            })
            .await
            .map_err(|_| Status::unavailable("RIB manager unavailable"))?;

        reply_rx
            .await
            .map_err(|_| Status::internal("RIB manager dropped reply"))?
            .map_err(|error| map_rib_command_error("EVPN withdraw failed", error))?;

        Ok(Response::new(proto::DeleteEvpnRouteResponse {}))
    }
}

/// Validate the complete key before any mutation or lease admission.
fn parse_flowspec_key(
    family: i32,
    rd: &str,
    components: &[proto::FlowSpecComponent],
) -> Result<rustbgpd_rib::FlowSpecKey, Status> {
    let (afi, rd) = match proto::AddressFamily::try_from(family) {
        Ok(proto::AddressFamily::Ipv4Flowspec) if rd.is_empty() => (Afi::Ipv4, None),
        Ok(proto::AddressFamily::Ipv6Flowspec) if rd.is_empty() => (Afi::Ipv6, None),
        Ok(proto::AddressFamily::L3vpnIpv4Flowspec) => (Afi::Ipv4, Some(parse_originated_rd(rd)?)),
        Ok(proto::AddressFamily::L3vpnIpv6Flowspec) => (Afi::Ipv6, Some(parse_originated_rd(rd)?)),
        _ => {
            return Err(Status::invalid_argument(
                "afi_safi must be a FlowSpec family; only VPN FlowSpec accepts an RD",
            ));
        }
    };
    let rule = FlowSpecRule {
        components: parse_flowspec_components(components, afi)?,
    };
    rule.validate()
        .map_err(|e| Status::invalid_argument(format!("invalid FlowSpec rule: {e}")))?;
    validate_flowspec_rule_encoded_len(&rule, afi, rd.is_some())?;
    Ok(rustbgpd_rib::FlowSpecKey { afi, rd, rule })
}

/// RFC 8955 §§4.2, 4.2.2.4–9 and RFC 8956 §§3.3–6. These combinations
/// are valid NLRI, so check only new local adds, never a read or delete key.
fn reject_impossible_flowspec_rule(rule: &FlowSpecRule, afi: Afi) -> Result<(), Status> {
    let mut port = false;
    let mut icmp = false;
    let mut tcp_flags = false;
    let mut protocol = None;
    let mut fragment = None;
    for component in &rule.components {
        match component {
            FlowSpecComponent::IpProtocol(terms) => protocol = Some(terms),
            FlowSpecComponent::Port(_)
            | FlowSpecComponent::DestinationPort(_)
            | FlowSpecComponent::SourcePort(_) => port = true,
            FlowSpecComponent::IcmpType(_) | FlowSpecComponent::IcmpCode(_) => icmp = true,
            FlowSpecComponent::TcpFlags(_) => tcp_flags = true,
            FlowSpecComponent::Fragment(terms) => fragment = Some(terms),
            _ => {}
        }
    }
    if !(port || icmp || tcp_flags) {
        return Ok(());
    }

    let impossible = |reason: &str| {
        Status::invalid_argument(format!("no packet can match this FlowSpec rule: {reason}"))
    };
    if icmp && (port || tcp_flags) {
        return Err(impossible(
            "ICMP type or code cannot match a port or TCP flags",
        ));
    }
    // An operator list is an OR of AND groups (RFC 8955 §4.2.1).
    let accepts = |value: u64| {
        protocol.is_none_or(|terms| {
            terms.chunk_by(|_, next| next.and_bit).any(|group| {
                group.iter().all(|term| {
                    (term.lt && value < term.value)
                        || (term.gt && value > term.value)
                        || (term.eq && value == term.value)
                })
            })
        })
    };
    if icmp {
        if afi == Afi::Ipv4 && !accepts(1) {
            return Err(impossible("ICMP type or code requires protocol 1"));
        }
        if afi == Afi::Ipv6 && !accepts(58) {
            return Err(impossible("ICMPv6 type or code requires protocol 58"));
        }
    } else if !accepts(6) {
        if tcp_flags {
            return Err(impossible("TCP flags require protocol 6"));
        }
        if !accepts(17) {
            return Err(impossible("a port requires TCP (6) or UDP (17)"));
        }
    }

    // A transport header needs offset zero: neither IsF nor LF. Test
    // unfragmented packets and first fragments, allowing IPv4 DF independently.
    if let Some(terms) = fragment {
        let admits = |bits: u16| {
            terms.chunk_by(|_, next| next.and_bit).any(|group| {
                group.iter().all(|term| {
                    let masked = bits & term.value;
                    let matches = if term.match_bit {
                        masked == term.value
                    } else {
                        masked != 0
                    };
                    matches != term.not_bit
                })
            })
        };
        if ![0, 0x04, 0x01, 0x05].into_iter().any(admits) {
            return Err(impossible(
                "fragment excludes unfragmented packets and first fragments required by ports, TCP flags or ICMP",
            ));
        }
    }
    Ok(())
}

/// Refuse a field that the component's type does not use: without it, the
/// rule would match more traffic than the request says.
fn reject_unused_flowspec_fields(c: &proto::FlowSpecComponent) -> Result<(), Status> {
    let is_prefix = matches!(c.r#type, 1 | 2);
    if !is_prefix && c.offset != 0 {
        return Err(Status::invalid_argument(format!(
            "offset is only valid for destination/source prefix components (type 1/2), got type {}",
            c.r#type
        )));
    }
    let (unused, text, used) = if is_prefix {
        ("value", &c.value, "prefix")
    } else {
        ("prefix", &c.prefix, "value")
    };
    if text.is_empty() {
        return Ok(());
    }
    Err(Status::invalid_argument(format!(
        "FlowSpec component type {} does not use {unused}, only {used}: leave {unused} empty",
        c.r#type
    )))
}

/// Convert proto `FlowSpecComponent` messages into wire types.
fn parse_flowspec_components(
    components: &[proto::FlowSpecComponent],
    afi: Afi,
) -> Result<Vec<FlowSpecComponent>, Status> {
    if components.is_empty() {
        return Err(Status::invalid_argument(
            "at least one FlowSpec component is required",
        ));
    }
    let mut result = Vec::with_capacity(components.len());
    for c in components {
        let comp = match c.r#type {
            1 => {
                // Destination prefix
                let prefix = parse_flowspec_prefix(&c.prefix, afi, "destination prefix", c.offset)?;
                FlowSpecComponent::DestinationPrefix(prefix)
            }
            2 => {
                // Source prefix
                let prefix = parse_flowspec_prefix(&c.prefix, afi, "source prefix", c.offset)?;
                FlowSpecComponent::SourcePrefix(prefix)
            }
            3 => FlowSpecComponent::IpProtocol(parse_numeric_value(
                &c.value,
                "ip_protocol",
                u8::MAX.into(),
            )?),
            4 => FlowSpecComponent::Port(parse_numeric_value(&c.value, "port", u16::MAX.into())?),
            5 => FlowSpecComponent::DestinationPort(parse_numeric_value(
                &c.value,
                "dst_port",
                u16::MAX.into(),
            )?),
            6 => FlowSpecComponent::SourcePort(parse_numeric_value(
                &c.value,
                "src_port",
                u16::MAX.into(),
            )?),
            7 => FlowSpecComponent::IcmpType(parse_numeric_value(
                &c.value,
                "icmp_type",
                u8::MAX.into(),
            )?),
            8 => FlowSpecComponent::IcmpCode(parse_numeric_value(
                &c.value,
                "icmp_code",
                u8::MAX.into(),
            )?),
            9 => FlowSpecComponent::TcpFlags(parse_bitmask_value(&c.value, "tcp_flags")?),
            10 => FlowSpecComponent::PacketLength(parse_numeric_value(
                &c.value,
                "packet_length",
                u16::MAX.into(),
            )?),
            11 => FlowSpecComponent::Dscp(parse_numeric_value(&c.value, "dscp", 63)?),
            12 => {
                let values = parse_bitmask_value(&c.value, "fragment")?;
                // Masking here would turn an IPv4-only bit into value 0, which matches
                // every packet. RFC 8956 §3.6 masking is a receive-side rule only.
                if afi == Afi::Ipv6 && values.iter().any(|v| v.value & !0x0e != 0) {
                    return Err(Status::invalid_argument(
                        "fragment: IPv6 FlowSpec accepts only IsF (0x02), FF (0x04) and \
                         LF (0x08); 0x01 (DF) is IPv4-only",
                    ));
                }
                // RFC 8955 §4.2.2.12: one octet whose upper four bits are reserved.
                if values.iter().any(|v| v.value & !0x0f != 0) {
                    return Err(Status::invalid_argument(
                        "fragment: accepts only DF (0x01), IsF (0x02), FF (0x04) and LF (0x08)",
                    ));
                }
                FlowSpecComponent::Fragment(values)
            }
            13 => {
                if afi != Afi::Ipv6 {
                    return Err(Status::invalid_argument(
                        "FlowLabel (type 13) is only valid for IPv6 FlowSpec",
                    ));
                }
                FlowSpecComponent::FlowLabel(parse_numeric_value(
                    &c.value,
                    "flow_label",
                    0x000F_FFFF,
                )?)
            }
            other => {
                return Err(Status::invalid_argument(format!(
                    "unsupported FlowSpec component type {other}"
                )));
            }
        };
        reject_unused_flowspec_fields(c)?;
        result.push(comp);
    }
    Ok(result)
}

fn validate_flowspec_rule_encoded_len(
    rule: &FlowSpecRule,
    afi: Afi,
    vpn: bool,
) -> Result<(), Status> {
    let len = rule.encoded_len(afi) + if vpn { 8 } else { 0 };
    if len > rustbgpd_wire::flowspec::MAX_FLOWSPEC_NLRI_RULE_LEN {
        let error = rustbgpd_wire::EncodeError::ValueOutOfRange {
            field: "FlowSpec NLRI rule length",
            value: len.to_string(),
        };
        return Err(Status::invalid_argument(format!(
            "invalid FlowSpec rule: {error}"
        )));
    }
    Ok(())
}

/// Refuse a route whose complete UPDATE, its own NLRI included, exceeds the
/// RFC 8654 Extended Message limit: export would refuse it for every peer
/// while the RIB still lists it. The size uses 4-octet AS encoding, no
/// Add-Path path identifier and the route's own next hop. A 2-octet-AS peer
/// (`AS_PATH` plus `AS4_PATH`), an Add-Path peer, what export adds per peer (a
/// prepended AS, `LOCAL_PREF`, a rewritten next hop, policy) and smaller peer
/// limits stay per-peer export results.
fn validate_update_encoded_len(
    attributes: &[PathAttribute],
    body_nlri: &[rustbgpd_wire::Ipv4NlriEntry],
    mp_reach: Option<rustbgpd_wire::MpReachNlri>,
) -> Result<(), Status> {
    let reach = mp_reach.map(|reach| PathAttribute::MpReachNlri(Box::new(reach)));
    let update = rustbgpd_wire::UpdateMessage::try_build_from_attribute_iter(
        body_nlri,
        &[],
        attributes.iter().chain(reach.as_ref()),
        true,
        false,
        rustbgpd_wire::Ipv4UnicastMode::Body,
    )
    .map_err(|e| match e {
        // One attribute over the 16-bit length field is already over the
        // UPDATE limit, so name that limit rather than the encoder's field.
        rustbgpd_wire::EncodeError::ValueOutOfRange {
            field: "attribute length",
            value,
        } => Status::invalid_argument(format!(
            "route needs a {value}-octet path attribute; one UPDATE carries at most {} octets",
            rustbgpd_wire::EXTENDED_MAX_MESSAGE_LEN
        )),
        e => Status::invalid_argument(format!("invalid path attributes: {e}")),
    })?;
    let len = update.encoded_len();
    if len > usize::from(rustbgpd_wire::EXTENDED_MAX_MESSAGE_LEN) {
        return Err(Status::invalid_argument(format!(
            "route needs a {len}-octet UPDATE; one UPDATE carries at most {} octets",
            rustbgpd_wire::EXTENDED_MAX_MESSAGE_LEN
        )));
    }
    Ok(())
}

fn empty_mp_reach(
    afi: Afi,
    safi: rustbgpd_wire::Safi,
    next_hop: IpAddr,
) -> rustbgpd_wire::MpReachNlri {
    rustbgpd_wire::MpReachNlri {
        afi,
        safi,
        next_hop,
        link_local_next_hop: None,
        announced: vec![],
        flowspec_announced: vec![],
        evpn_announced: vec![],
        bgpls_announced: vec![],
        labeled_announced: vec![],
        vpn_announced: vec![],
        rtc_announced: vec![],
        vpn_flowspec_announced: vec![],
    }
}

/// Parse a prefix string (e.g., "10.0.0.0/24") into a `FlowSpecPrefix`.
fn parse_flowspec_prefix(
    s: &str,
    afi: Afi,
    label: &str,
    offset: u32,
) -> Result<FlowSpecPrefix, Status> {
    let parts: Vec<&str> = s.splitn(2, '/').collect();
    if parts.len() != 2 {
        return Err(Status::invalid_argument(format!(
            "{label}: expected format \"addr/len\""
        )));
    }
    let addr: IpAddr = parts[0]
        .parse()
        .map_err(|e| Status::invalid_argument(format!("{label}: invalid address: {e}")))?;
    let len: u8 = parts[1]
        .parse()
        .map_err(|e| Status::invalid_argument(format!("{label}: invalid prefix length: {e}")))?;

    match (afi, addr) {
        (Afi::Ipv4, IpAddr::V4(v4)) => {
            if offset != 0 {
                return Err(Status::invalid_argument(format!(
                    "{label}: offset is only valid for IPv6 FlowSpec"
                )));
            }
            if len > 32 {
                return Err(Status::invalid_argument(format!(
                    "{label}: IPv4 prefix length exceeds 32"
                )));
            }
            Ok(FlowSpecPrefix::V4(Ipv4Prefix::new(v4, len)))
        }
        (Afi::Ipv6, IpAddr::V6(v6)) => {
            if len > 128 || !((len == 0 && offset == 0) || offset < u32::from(len)) {
                return Err(Status::invalid_argument(format!(
                    "{label}: IPv6 prefix requires 0/0 or offset < length <= 128"
                )));
            }
            let offset = u8::try_from(offset).expect("offset is less than 128");
            // Skipped bits are not part of the match or its scoped identity.
            let pattern = u128::from(v6) & (u128::MAX >> offset);
            Ok(FlowSpecPrefix::V6(Ipv6PrefixOffset {
                prefix: Ipv6Prefix::new(Ipv6Addr::from(pattern), len),
                offset,
            }))
        }
        _ => Err(Status::invalid_argument(format!(
            "{label}: address family mismatch"
        ))),
    }
}

fn split_match_terms(s: &str, label: &str) -> Result<Vec<(String, bool)>, Status> {
    let mut terms = Vec::new();
    let mut current = String::new();
    let mut and_bit_for_current = false;

    for ch in s.chars() {
        match ch {
            ',' | '&' => {
                let token = current.trim();
                if token.is_empty() {
                    return Err(Status::invalid_argument(format!(
                        "{label}: empty term at position {}",
                        terms.len() + 1
                    )));
                }
                terms.push((token.to_string(), and_bit_for_current));
                current.clear();
                and_bit_for_current = ch == '&';
            }
            _ => current.push(ch),
        }
    }

    let token = current.trim();
    if token.is_empty() {
        return Err(Status::invalid_argument(format!(
            "{label}: empty term at position {}",
            terms.len() + 1
        )));
    }
    terms.push((token.to_string(), and_bit_for_current));
    Ok(terms)
}

/// Parse a numeric operator expression into one or more `NumericMatch` terms.
///
/// Supports comma-separated OR terms and `&`-separated AND terms. Each term may
/// start with any combination of `=`, `<`, `>` (e.g. `=80`, `>=1024`, `<4096`).
/// A bare integer is treated as an exact match for backwards compatibility.
/// Each value must fit `max`, the component's RFC 8955/8956 field width; the
/// encoder sizes the operand from the value, so a wider value would go out
/// as an operand longer than the field.
fn parse_numeric_value(s: &str, label: &str, max: u64) -> Result<Vec<NumericMatch>, Status> {
    let terms = split_match_terms(s, label)?;
    let len = terms.len();
    let mut result = Vec::with_capacity(len);

    for (idx, (token, and_bit)) in terms.into_iter().enumerate() {
        let op_len = token
            .chars()
            .take_while(|c| matches!(c, '=' | '<' | '>' | '!'))
            .count();
        let (ops, value_part) = token.split_at(op_len);
        // `!=` is the not-equal form the read-back renders (`<>` spelled out).
        let (lt, gt, eq) = match ops {
            "!=" => (true, true, false),
            ops if ops.contains('!') => {
                return Err(Status::invalid_argument(format!(
                    "{label}: invalid operator in term {}",
                    idx + 1
                )));
            }
            ops => (ops.contains('<'), ops.contains('>'), ops.contains('=')),
        };
        let value_str = value_part.trim();
        let value: u64 = value_str.parse().map_err(|e| {
            Status::invalid_argument(format!("{label}: invalid value in term {}: {e}", idx + 1))
        })?;
        if value > max {
            return Err(Status::invalid_argument(format!(
                "{label}: value {value} exceeds the field maximum {max}"
            )));
        }
        result.push(NumericMatch {
            end_of_list: idx + 1 == len,
            and_bit,
            lt,
            gt,
            eq: if ops.is_empty() { true } else { eq },
            value,
        });
    }

    Ok(result)
}

/// Parse a bitmask operator expression into one or more `BitmaskMatch` terms.
///
/// Supports comma-separated OR terms and `&`-separated AND terms. Each term is
/// a decimal or hex mask. Bare masks retain the historical all-bits test;
/// `format_bitmask_ops` always spells out the RFC 8955 §4.2.1.2 M bit.
fn parse_bitmask_value(s: &str, label: &str) -> Result<Vec<BitmaskMatch>, Status> {
    let terms = split_match_terms(s, label)?;
    let len = terms.len();
    let mut result = Vec::with_capacity(len);

    for (idx, (token, and_bit)) in terms.into_iter().enumerate() {
        let mut trimmed = token.trim_start_matches('=').trim();
        let not_bit = if let Some(rest) = trimmed.strip_prefix('!') {
            trimmed = rest.trim_start();
            true
        } else {
            false
        };
        let (mask, match_bit) = match trimmed.split_once('/') {
            None => (trimmed, true),
            Some((mask, "match")) => (mask.trim_end(), true),
            Some((mask, "any")) => (mask.trim_end(), false),
            Some(_) => {
                return Err(Status::invalid_argument(format!(
                    "{label}: expected at most one /any or /match suffix in term {}",
                    idx + 1
                )));
            }
        };
        let hex = mask.strip_prefix("0x").or_else(|| mask.strip_prefix("0X"));
        let value: u16 = if let Some(hex) = hex {
            let invalid = || {
                Status::invalid_argument(format!("{label}: invalid hex value in term {}", idx + 1))
            };
            if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(invalid());
            }
            u16::from_str_radix(hex, 16).map_err(|_| invalid())?
        } else {
            mask.parse().map_err(|e| {
                Status::invalid_argument(format!("{label}: invalid value in term {}: {e}", idx + 1))
            })?
        };
        result.push(BitmaskMatch {
            end_of_list: idx + 1 == len,
            and_bit,
            not_bit,
            match_bit,
            value,
        });
    }

    Ok(result)
}

/// Convert a proto `FlowSpecAction` into a wire `ExtendedCommunity`.
fn flowspec_action_to_ec(
    action: &proto::FlowSpecAction,
    index: usize,
) -> Result<ExtendedCommunity, Status> {
    use rustbgpd_wire::flowspec::FlowSpecAction;
    let inner = action.action.as_ref().ok_or_else(|| {
        Status::invalid_argument(format!(
            "actions[{index}]: action is not set or is not supported by this daemon"
        ))
    })?;
    let wire_action = match inner {
        proto::flow_spec_action::Action::TrafficRate(r) => FlowSpecAction::TrafficRateBytes {
            asn: 0,
            rate: parse_flowspec_rate(r.rate, "traffic_rate.rate")?,
        },
        proto::flow_spec_action::Action::TrafficAction(a) => FlowSpecAction::TrafficAction {
            sample: a.sample,
            terminal: a.terminal,
        },
        proto::flow_spec_action::Action::TrafficMarking(m) => FlowSpecAction::TrafficMarking {
            // RFC 8955 §7.5: the DSCP is six bits and the encoder zeroes the two
            // reserved bits above it, so a larger value would be advertised as
            // a different marking.
            dscp: u8::try_from(m.dscp)
                .ok()
                .filter(|dscp| *dscp <= 63)
                .ok_or_else(|| {
                    Status::invalid_argument(format!(
                        "traffic_marking.dscp must be 0..=63, got {}",
                        m.dscp
                    ))
                })?,
        },
        proto::flow_spec_action::Action::TrafficRatePackets(r) => {
            FlowSpecAction::TrafficRatePackets {
                asn: 0,
                rate: parse_flowspec_rate(r.rate, "traffic_rate_packets.rate")?,
            }
        }
        proto::flow_spec_action::Action::Redirect(r) => {
            return parse_redirect(&r.route_target);
        }
        proto::flow_spec_action::Action::RedirectIp(_) => {
            return Err(Status::invalid_argument(
                "redirect_ip requires family-aware community construction",
            ));
        }
    };
    Ok(ExtendedCommunity::from_flowspec_action(&wire_action))
}

/// RFC 8955 §7.1/§7.2: a rate MUST NOT be encoded negative, and the encoder
/// turns a negative or NaN rate into 0, which discards all matching traffic.
/// Zero stays an explicit discard; positive infinity encodes as given.
fn parse_flowspec_rate(rate: f32, label: &str) -> Result<f32, Status> {
    if rate.is_nan() || rate < 0.0 {
        return Err(Status::invalid_argument(format!(
            "{label} must be 0 (discard) or positive, got {rate}"
        )));
    }
    Ok(rate)
}

/// A raw traffic-rate community is held to the typed rule: the receiver
/// treats a negative or NaN rate as discard-all.
fn reject_raw_negative_rate(ec: ExtendedCommunity) -> Result<(), Status> {
    let bytes = ec.as_u64().to_be_bytes();
    let label = match bytes[..2] {
        [0x80, 0x06] => "raw traffic-rate-bytes community rate",
        [0x80, 0x0c] => "raw traffic-rate-packets community rate",
        _ => return Ok(()),
    };
    parse_flowspec_rate(
        f32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
        label,
    )
    .map(drop)
}

/// Append the typed actions' communities. Repeated redirects are
/// meaningful, but an identical typed action twice is a client error.
fn push_typed_flowspec_actions(
    actions: &[proto::FlowSpecAction],
    ecs: &mut Vec<ExtendedCommunity>,
    ipv6_ecs: &mut Vec<Ipv6ExtendedCommunity>,
) -> Result<(), Status> {
    let mut typed_ecs = std::collections::HashSet::new();
    let mut typed_ipv6_ecs = std::collections::HashSet::new();
    for (index, action) in actions.iter().enumerate() {
        let fresh = if let Some(proto::flow_spec_action::Action::RedirectIp(target)) =
            &action.action
        {
            match parse_redirect_ip(&target.address)? {
                IpAddr::V4(addr) => {
                    let ec = ExtendedCommunity::from_flowspec_action(
                        &rustbgpd_wire::FlowSpecAction::RedirectToIp {
                            addr,
                            copy: target.copy,
                        },
                    );
                    ecs.push(ec);
                    typed_ecs.insert(ec)
                }
                IpAddr::V6(addr) => {
                    let ec = Ipv6ExtendedCommunity::from_flowspec_redirect_to_ip(addr, target.copy);
                    ipv6_ecs.push(ec);
                    typed_ipv6_ecs.insert(ec)
                }
            }
        } else {
            let ec = flowspec_action_to_ec(action, index)?;
            ecs.push(ec);
            typed_ecs.insert(ec)
        };
        if !fresh {
            return Err(Status::invalid_argument(
                "actions: the same action appears more than once",
            ));
        }
    }
    Ok(())
}

/// RFC 8955 §7.7: two actions of one type interfere, and a receiver picks
/// one of them. Redirects are exempt: RFC 10085 §2.2 load-shares across
/// several target-IP actions and picks the highest-valued of several VRF
/// redirects.
fn reject_repeated_flowspec_actions(actions: &[proto::FlowSpecAction]) -> Result<(), Status> {
    let mut seen = 0_u8;
    for (index, action) in actions.iter().enumerate() {
        let inner = action.action.as_ref().ok_or_else(|| {
            Status::invalid_argument(format!(
                "actions[{index}]: action is not set or is not supported by this daemon"
            ))
        })?;
        let (bit, name) = flowspec_action_kind(inner);
        if seen & bit != 0 {
            return Err(Status::invalid_argument(format!(
                "actions: {name} appears more than once; send each action type at most once"
            )));
        }
        seen |= bit;
    }
    Ok(())
}

/// A distinct bit and the field name for each single-valued typed action;
/// redirects take bit 0 and may repeat.
const fn flowspec_action_kind(action: &proto::flow_spec_action::Action) -> (u8, &'static str) {
    use proto::flow_spec_action::Action;
    match action {
        Action::TrafficRate(_) => (1 << 0, "traffic_rate"),
        Action::TrafficAction(_) => (1 << 1, "traffic_action"),
        Action::TrafficMarking(_) => (1 << 2, "traffic_marking"),
        Action::Redirect(_) => (0, "redirect"),
        Action::TrafficRatePackets(_) => (1 << 4, "traffic_rate_packets"),
        Action::RedirectIp(_) => (0, "redirect_ip"),
    }
}

fn parse_redirect_ip(address: &str) -> Result<IpAddr, Status> {
    let address: IpAddr = address.parse().map_err(|_| {
        Status::invalid_argument("redirect_ip.address must be a unicast IP literal")
    })?;
    if address.is_unspecified()
        || address.is_multicast()
        || matches!(address, IpAddr::V4(ip) if ip.is_broadcast())
    {
        return Err(Status::invalid_argument(
            "redirect_ip.address must be a unicast IP literal",
        ));
    }
    Ok(address)
}

/// Parse `FlowSpecRedirect.route_target` into one of the RFC 8955 §7.4 /
/// RFC 7674 redirect communities. The Route Target grammar picks the form;
/// RFC 5396 asdot (`high.low:value`) selects the 4-octet-AS form for any ASN,
/// which is how a listing renders one whose ASN fits in 16 bits.
fn parse_redirect(s: &str) -> Result<ExtendedCommunity, Status> {
    // RFC 7674 keeps the RT layout under types 0x80-0x82 and subtype 0x08.
    let mut bytes = parse_flowspec_route_target(s)?.as_u64().to_be_bytes();
    bytes[0] |= 0x80;
    bytes[1] = 0x08;
    Ok(ExtendedCommunity::new(u64::from_be_bytes(bytes)))
}

fn parse_flowspec_route_target(s: &str) -> Result<ExtendedCommunity, Status> {
    if let Some((admin, value)) = s.split_once(':')
        && let Some((high, low)) = admin.split_once('.')
        && !low.contains('.')
    {
        let invalid = || {
            Status::invalid_argument(format!(
                "route_target {s:?}: asdot form is \"high.low:value\" with 16-bit parts"
            ))
        };
        let high: u16 = high.parse().map_err(|_| invalid())?;
        let low: u16 = low.parse().map_err(|_| invalid())?;
        let value: u16 = value.parse().map_err(|_| invalid())?;
        let asn = (u32::from(high) << 16) | u32::from(low);
        let a = asn.to_be_bytes();
        let v = value.to_be_bytes();
        return Ok(ExtendedCommunity::new(u64::from_be_bytes([
            0x02, 0x02, a[0], a[1], a[2], a[3], v[0], v[1],
        ])));
    }
    parse_route_target(s)
}

fn merge_flowspec_scope_targets(
    ecs: &mut Vec<ExtendedCommunity>,
    route_targets: &[String],
) -> Result<(), Status> {
    if !route_targets.is_empty() {
        let mut seen: std::collections::HashSet<_> = ecs.iter().copied().collect();
        for target in route_targets {
            let target = parse_flowspec_route_target(target)?;
            if !seen.insert(target) {
                return Err(Status::invalid_argument(
                    "duplicate typed or typed/raw route_target",
                ));
            }
            ecs.push(target);
        }
    }
    // Canonicalize only scope RTs so typed/raw reinjection has one payload.
    let mut targets: Vec<_> = ecs
        .iter()
        .copied()
        .filter(|target| is_flowspec_scope_rt(*target))
        .collect();
    if targets.is_empty() {
        return Err(Status::invalid_argument(
            "VPN FlowSpec requires a transitive route_target",
        ));
    }
    targets.sort_unstable_by_key(|target| target.as_u64());
    ecs.retain(|community| !is_flowspec_scope_rt(*community));
    ecs.extend(targets);
    Ok(())
}

pub(crate) fn is_flowspec_scope_rt(community: ExtendedCommunity) -> bool {
    let bytes = community.as_u64().to_be_bytes();
    matches!(bytes[0], 0x00..=0x02) && bytes[1] == 0x02
}

/// Parse a request MAC through the grammar shared with the configuration
/// loader, reporting a refusal as `INVALID_ARGUMENT` with the offending
/// input.
pub(crate) fn parse_mac(s: &str) -> Result<MacAddress, Status> {
    rustbgpd_evpn::parse_mac_address(s)
        .map_err(|e| Status::invalid_argument(format!("invalid MAC {s:?}: {e}")))
}

fn parse_router_mac(s: &str) -> Result<MacAddress, Status> {
    let mac = parse_mac(s)?;
    let octets = mac.octets();
    if octets.iter().all(|&b| b == 0) {
        return Err(Status::invalid_argument(
            "router_mac must be a unicast non-zero MAC",
        ));
    }
    if (octets[0] & 0x01) != 0 {
        return Err(Status::invalid_argument(
            "router_mac must be a unicast non-zero MAC",
        ));
    }
    Ok(mac)
}

fn parse_optional_ip(s: &str) -> Result<Option<IpAddr>, Status> {
    if s.is_empty() {
        return Ok(None);
    }
    s.parse()
        .map(Some)
        .map_err(|e| Status::invalid_argument(format!("invalid IP: {e}")))
}

fn parse_ip_required(s: &str, field: &str) -> Result<IpAddr, Status> {
    if s.is_empty() {
        return Err(Status::invalid_argument(format!("{field} is required")));
    }
    s.parse()
        .map_err(|e| Status::invalid_argument(format!("invalid {field}: {e}")))
}

/// Reject Type-5-only inputs on Type 2/3 requests so controller mistakes
/// don't look like successful injections.
fn reject_type5_only_fields(
    req: &proto::AddEvpnRouteRequest,
    route_type: u32,
) -> Result<(), Status> {
    if !req.prefix.is_empty() {
        return Err(Status::invalid_argument(format!(
            "prefix is Type 5 only; must be empty for Type {route_type}"
        )));
    }
    if req.prefix_length != 0 {
        return Err(Status::invalid_argument(format!(
            "prefix_length is Type 5 only; must be 0 for Type {route_type}"
        )));
    }
    if !req.router_mac.is_empty() {
        return Err(Status::invalid_argument(format!(
            "router_mac is Type 5 only; must be empty for Type {route_type}"
        )));
    }
    if !req.gateway.is_empty() {
        return Err(Status::invalid_argument(format!(
            "gateway is Type 5 only; must be empty for Type {route_type}"
        )));
    }
    Ok(())
}

/// Reject Type-5-only withdrawal key fields on Type 2/3 deletes so stale
/// controller payload fields cannot hide a mismatched route identity.
fn reject_delete_type5_only_fields(
    req: &proto::DeleteEvpnRouteRequest,
    route_type: u32,
) -> Result<(), Status> {
    if !req.prefix.is_empty() {
        return Err(Status::invalid_argument(format!(
            "prefix is Type 5 only; must be empty for Type {route_type} withdrawal"
        )));
    }
    if req.prefix_length != 0 {
        return Err(Status::invalid_argument(format!(
            "prefix_length is Type 5 only; must be 0 for Type {route_type} withdrawal"
        )));
    }
    Ok(())
}

/// Assemble a Type 2 MAC/IP route + its path attributes from the request.
fn build_type2(
    req: &proto::AddEvpnRouteRequest,
    rd: RouteDistinguisher,
) -> Result<(EvpnRoute, Vec<PathAttribute>), Status> {
    reject_type5_only_fields(req, 2)?;
    let mac = parse_mac(&req.mac)?;
    let ip = parse_optional_ip(&req.ip)?;
    if req.label == 0 {
        return Err(Status::invalid_argument(
            "label (VNI) is required for Type 2",
        ));
    }
    // The wire format reserves 24 bits for label / VNI per RFC 7432 §7.2;
    // `MplsLabel::new` masks silently, so reject out-of-range inputs at
    // the API boundary instead of letting the controller-supplied value
    // round-trip differently than it sent.
    if req.label > 0x00FF_FFFF {
        return Err(Status::invalid_argument(
            "label must fit in 24 bits (0..=16777215)",
        ));
    }
    if req.label2 > 0x00FF_FFFF {
        return Err(Status::invalid_argument(
            "label2 must fit in 24 bits (0..=16777215)",
        ));
    }
    let label2 = (req.label2 != 0).then(|| MplsLabel::new(req.label2));
    let route = EvpnRoute::MacIp(EvpnMacIp {
        rd,
        esi: EthernetSegmentIdentifier::ZERO,
        ethernet_tag: EthernetTagId(req.ethernet_tag),
        mac,
        ip,
        label1: MplsLabel::new(req.label),
        label2,
    });
    Ok((route, build_common_attrs(req)?))
}

/// Assemble a Type 3 IMET route + attributes. IMET carries no MAC/label —
/// just RD, ethernet-tag, and originator-IP (taken from `ip`).
fn build_type3(
    req: &proto::AddEvpnRouteRequest,
    rd: RouteDistinguisher,
) -> Result<(EvpnRoute, Vec<PathAttribute>), Status> {
    reject_type5_only_fields(req, 3)?;
    // Reject Type-2-only fields explicitly — silently ignoring them
    // makes controller mistakes look like successful injects.
    if !req.mac.is_empty() {
        return Err(Status::invalid_argument(
            "mac is Type 2 only; must be empty for Type 3 IMET",
        ));
    }
    if req.label != 0 {
        return Err(Status::invalid_argument(
            "label is Type 2 only; must be 0 for Type 3 IMET",
        ));
    }
    if req.label2 != 0 {
        return Err(Status::invalid_argument(
            "label2 is Type 2 only; must be 0 for Type 3 IMET",
        ));
    }
    let originator_ip = parse_ip_required(&req.ip, "ip (originator_ip for Type 3)")?;
    let route = EvpnRoute::Imet(EvpnImet {
        rd,
        ethernet_tag: EthernetTagId(req.ethernet_tag),
        originator_ip,
    });
    Ok((route, build_common_attrs(req)?))
}

/// Assemble a Type 5 IP Prefix route + attributes.
///
/// Empty `gateway` keeps the original interface-less shape. A non-empty
/// gateway enables controller-injected overlay-index Type 5 while keeping ESI
/// zero; native IP-VRF local origination still uses gateway zero.
fn build_type5(
    req: &proto::AddEvpnRouteRequest,
    rd: RouteDistinguisher,
    next_hop: IpAddr,
) -> Result<(EvpnRoute, Vec<PathAttribute>), Status> {
    if req.ethernet_tag != 0 {
        return Err(Status::invalid_argument(
            "ethernet_tag must be 0 for Type 5 IP Prefix",
        ));
    }
    if !req.mac.is_empty() {
        return Err(Status::invalid_argument(
            "mac is Type 2 only; must be empty for Type 5 IP Prefix",
        ));
    }
    if !req.ip.is_empty() {
        return Err(Status::invalid_argument(
            "ip is Type 2/3 only; must be empty for Type 5 IP Prefix",
        ));
    }
    if req.label2 != 0 {
        return Err(Status::invalid_argument(
            "label2 is Type 2 only; must be 0 for Type 5 IP Prefix",
        ));
    }
    if req.label == 0 {
        return Err(Status::invalid_argument(
            "label (L3VNI) is required for Type 5 IP Prefix",
        ));
    }
    if req.label > 0x00FF_FFFF {
        return Err(Status::invalid_argument(
            "label must fit in 24 bits (0..=16777215)",
        ));
    }
    if req.route_targets.is_empty() {
        return Err(Status::invalid_argument(
            "at least one route_targets entry is required for Type 5 IP Prefix",
        ));
    }
    if !req.disable_vxlan_encap && req.router_mac.is_empty() {
        return Err(Status::invalid_argument(
            "router_mac is required for Type 5 VXLAN injection",
        ));
    }
    if req.disable_vxlan_encap && !req.router_mac.is_empty() {
        return Err(Status::invalid_argument(
            "router_mac requires VXLAN encapsulation; omit router_mac when disable_vxlan_encap is true",
        ));
    }

    let prefix = parse_evpn_ip_prefix(&req.prefix, req.prefix_length)?;
    let gateway = parse_type5_gateway(&req.gateway, prefix, next_hop)?;

    let route = EvpnRoute::IpPrefix(EvpnIpPrefixRoute {
        rd,
        esi: EthernetSegmentIdentifier::ZERO,
        ethernet_tag: EthernetTagId(req.ethernet_tag),
        prefix,
        gateway,
        label: MplsLabel::new(req.label),
    });

    let mut attrs = build_common_attrs(req)?;
    if !req.router_mac.is_empty() {
        push_extended_community(
            &mut attrs,
            ExtendedCommunity::router_mac(parse_router_mac(&req.router_mac)?.octets()),
        );
    }

    Ok((route, attrs))
}

/// Build the per-route attribute vector shared by Type 2, Type 3, and Type 5:
/// Origin=IGP, empty `AS_PATH`, LocalPref=100, and optional RTs +
/// VXLAN Encapsulation ext communities.
fn build_common_attrs(req: &proto::AddEvpnRouteRequest) -> Result<Vec<PathAttribute>, Status> {
    let mut attrs = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath { segments: vec![] }),
        PathAttribute::LocalPref(100),
    ];
    let mut ecs: Vec<ExtendedCommunity> = Vec::new();
    for rt in &req.route_targets {
        ecs.push(parse_route_target(rt)?);
    }
    // Default-false (proto3) → encap community attached, matching the
    // VXLAN-EVPN deployment target. The field is inverted so SDN
    // controllers that omit it still get the right behavior.
    if !req.disable_vxlan_encap {
        ecs.push(ExtendedCommunity::bgp_encapsulation(8));
    }
    if !ecs.is_empty() {
        attrs.push(PathAttribute::ExtendedCommunities(ecs));
    }
    Ok(attrs)
}

fn push_extended_community(attrs: &mut Vec<PathAttribute>, community: ExtendedCommunity) {
    if let Some(PathAttribute::ExtendedCommunities(ecs)) = attrs
        .iter_mut()
        .find(|attr| matches!(attr, PathAttribute::ExtendedCommunities(_)))
    {
        ecs.push(community);
    } else {
        attrs.push(PathAttribute::ExtendedCommunities(vec![community]));
    }
}

pub(crate) fn parse_route_target(s: &str) -> Result<ExtendedCommunity, Status> {
    let (admin, val) = s.split_once(':').ok_or_else(|| {
        Status::invalid_argument(format!("route_target must be \"admin:value\"; got {s:?}"))
    })?;
    let value: u32 = val
        .parse()
        .map_err(|_| Status::invalid_argument("route_target value must be u32"))?;

    // RFC 4360 Type 0x01: IPv4-admin RT — `dotted.quad.ipv4:u16`.
    // Recognized when the admin part parses as an IPv4 address and the
    // value fits in 16 bits. EVPN deployments commonly use this form for
    // RTs whose admin ID is a router-id (loopback) rather than an ASN.
    if let Ok(ipv4) = admin.parse::<std::net::Ipv4Addr>() {
        let v16 = u16::try_from(value).map_err(|_| {
            Status::invalid_argument("IPv4-admin route_target value must fit in u16")
        })?;
        let a = ipv4.octets();
        let v = v16.to_be_bytes();
        // Type=0x01 (transitive IPv4-admin), Subtype=0x02 (RT).
        return Ok(ExtendedCommunity::new(u64::from_be_bytes([
            0x01, 0x02, a[0], a[1], a[2], a[3], v[0], v[1],
        ])));
    }

    let admin_num: u64 = admin.parse().map_err(|_| {
        Status::invalid_argument("route_target admin must be numeric ASN or dotted IPv4 address")
    })?;
    if let Ok(admin16) = u16::try_from(admin_num) {
        // Type=0x00 (transitive 2-octet AS), Subtype=0x02 (RT).
        let a = admin16.to_be_bytes();
        let v = value.to_be_bytes();
        Ok(ExtendedCommunity::new(u64::from_be_bytes([
            0x00, 0x02, a[0], a[1], v[0], v[1], v[2], v[3],
        ])))
    } else {
        // Type=0x02 (transitive 4-octet AS), Subtype=0x02 (RT).
        let admin32 =
            u32::try_from(admin_num).map_err(|_| Status::invalid_argument("RT ASN > 32 bits"))?;
        let v16 = u16::try_from(value)
            .map_err(|_| Status::invalid_argument("RT 4-octet ASN takes u16 value"))?;
        let a = admin32.to_be_bytes();
        let v = v16.to_be_bytes();
        Ok(ExtendedCommunity::new(u64::from_be_bytes([
            0x02, 0x02, a[0], a[1], a[2], a[3], v[0], v[1],
        ])))
    }
}

/// The `ErrorInfo` reason of a status with code `code`, decoded as a
/// client reads it.
#[cfg(test)]
pub(crate) fn error_info_reason(status: &Status, code: tonic::Code) -> String {
    error_info(status, code).reason
}

#[cfg(test)]
pub(crate) fn assert_limit(status: &Status, reason: &str, limit: &str) {
    let info = error_info(status, tonic::Code::ResourceExhausted);
    assert_eq!(info.reason, reason);
    assert_eq!(info.metadata.get("limit").map(String::as_str), Some(limit));
}

#[cfg(test)]
fn error_info(status: &Status, code: tonic::Code) -> ErrorInfo {
    use prost::Message as _;
    assert_eq!(status.code(), code, "{status:?}");
    let details = RpcStatus::decode(status.details()).expect("google.rpc.Status");
    assert_eq!(details.code, code as i32);
    assert_eq!(details.message, status.message());
    let [any] = details.details.as_slice() else {
        panic!("one detail expected: {details:?}");
    };
    assert_eq!(any.type_url, "type.googleapis.com/google.rpc.ErrorInfo");
    let info = ErrorInfo::decode(any.value.as_slice()).expect("google.rpc.ErrorInfo");
    assert_eq!(info.domain, "rustbgpd");
    info
}

#[cfg(test)]
mod tests {
    use super::*;
    use proto::injection_service_server::InjectionService as _;
    use rustbgpd_rib::PeerId;
    use rustbgpd_wire::flowspec::FlowSpecAction;

    mod flowspec_histories;
    mod rfc_flowspec;

    fn make_service() -> InjectionService {
        let (tx, _rx) = mpsc::channel(16);
        InjectionService::new(tx, AuthTier::OperatorOnly, Arc::new(InjectionLeases::new()))
    }

    fn make_service_with_rx() -> (InjectionService, mpsc::Receiver<RibUpdate>) {
        let (tx, rx) = mpsc::channel(16);
        (
            InjectionService::new(tx, AuthTier::OperatorOnly, Arc::new(InjectionLeases::new())),
            rx,
        )
    }

    fn add_path_request(origin: u32, next_hop: &str) -> Request<proto::AddPathRequest> {
        Request::new(proto::AddPathRequest {
            prefix: "10.0.0.0".into(),
            prefix_length: 24,
            next_hop: next_hop.into(),
            origin,
            as_path: vec![],
            local_pref: None,
            med: None,
            communities: vec![],
            extended_communities: vec![],
            large_communities: vec![],
            path_id: 0,
        })
    }

    fn oversized_flowspec_component() -> proto::FlowSpecComponent {
        let value = (0..2_200)
            .map(|i| format!("={i}"))
            .collect::<Vec<_>>()
            .join(" & ");
        proto::FlowSpecComponent {
            r#type: 4,
            prefix: String::new(),
            value,
            offset: 0,
        }
    }

    fn oversized_flowspec_rule() -> FlowSpecRule {
        let mut ops: Vec<NumericMatch> = (0..2_200)
            .map(|i| NumericMatch {
                end_of_list: false,
                and_bit: i != 0,
                lt: false,
                gt: false,
                eq: true,
                value: i,
            })
            .collect();
        ops.last_mut().expect("non-empty test rule").end_of_list = true;
        FlowSpecRule {
            components: vec![FlowSpecComponent::Port(ops)],
        }
    }

    #[test]
    fn rib_command_error_maps_not_found_without_string_matching() {
        let err = map_rib_command_error(
            "withdraw failed",
            RibCommandError::NotFound("missing route".to_string()),
        );
        assert_eq!(err.code(), tonic::Code::NotFound);
        assert_eq!(err.message(), "missing route");
    }

    #[test]
    fn rib_command_error_maps_internal_without_string_matching() {
        let err = map_rib_command_error(
            "inject failed",
            RibCommandError::Internal("storage not found during lookup".to_string()),
        );
        assert_eq!(err.code(), tonic::Code::Internal);
        assert_eq!(
            err.message(),
            "inject failed: storage not found during lookup"
        );
    }

    /// Load-bearing: a closed RIB command channel means the mutation was
    /// never accepted, which the documented status contract reports as
    /// `UNAVAILABLE`; only a reply lost after acceptance stays `INTERNAL`.
    #[tokio::test]
    async fn add_path_send_failure_is_unavailable() {
        let (tx, rx) = mpsc::channel(1);
        drop(rx);
        let svc =
            InjectionService::new(tx, AuthTier::OperatorOnly, Arc::new(InjectionLeases::new()));
        let err = svc
            .add_path(add_path_request(0, "192.0.2.1"))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unavailable);
        assert_eq!(err.message(), "RIB manager unavailable");
    }

    /// An unspecified next hop of either family is next-hop self: it reaches
    /// the RIB as the prefix family's unspecified address, with a stored
    /// `NEXT_HOP` only for an IPv4 prefix. EVPN injection still rejects it.
    /// The read is served on a read-only listener, maps the RIB's page to
    /// the wire, resumes after the token's cursor (a scoped destination's
    /// interface included), clamps the page size, and reports a missing
    /// local route as `NOT_FOUND`. The first page carries no cursor; a stale
    /// token is `ABORTED`, and a forged, legacy, other-key, other-RPC or
    /// other-`include_configured` token is `INVALID_ARGUMENT` without reaching
    /// the RIB. `include_configured` without a roster is `UNAVAILABLE`.
    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "one paged exchange drives the mapping, resume, clamp, not-found and token checks"
    )]
    async fn list_path_export_dispositions_pages_and_maps_rows() {
        use rustbgpd_rib::update::{LocalRouteExports, PeerRouteExport, RouteExportDisposition};

        type Seen = (
            Vec<Option<(Prefix, u32)>>,
            bool,
            Option<(RouteExportCursor, RouteExportVersion)>,
            usize,
        );
        let version = RouteExportVersion {
            roster: 5,
            route: 0xfeed,
            policy: 0xbeef,
            managed: 0,
        };
        let prefix = Prefix::V6(Ipv6Prefix::new("2001:db8::7".parse().unwrap(), 128));
        let peer2 = PeerId::from_addr("192.0.2.2".parse().unwrap());
        let cursor = RouteExportCursor {
            key: 0,
            after: Some((peer2.addr(), Some(Arc::from("eth0")))),
        };
        let (query_tx, mut rx) = mpsc::channel(16);
        let (primary_tx, primary_rx) = mpsc::channel(1);
        drop(primary_rx);
        let svc = InjectionService::new(
            primary_tx,
            AuthTier::SensitiveRead,
            Arc::new(InjectionLeases::new()),
        )
        .with_export_queries(query_tx);
        let responder_cursor = cursor.clone();
        let responder = tokio::spawn(async move {
            let mut seen: Vec<Seen> = Vec::new();
            while let Some(update) = rx.recv().await {
                let RibUpdate::QueryLocalRouteExport {
                    keys,
                    managed,
                    resume,
                    page_size,
                    reply,
                } = update
                else {
                    panic!("expected QueryLocalRouteExport");
                };
                seen.push((keys.clone(), managed.is_some(), resume.clone(), page_size));
                let page = if keys[0].as_ref().expect("valid key").1 != 7 {
                    Ok(RouteExportPage {
                        routes: vec![LocalRouteExports {
                            key: 0,
                            found: false,
                            peers: vec![],
                        }],
                        next: None,
                        version,
                    })
                } else if resume.as_ref().is_some_and(|(_, seen)| *seen != version) {
                    Err(RouteExportPageError::Invalidated)
                } else {
                    Ok(RouteExportPage {
                        routes: vec![LocalRouteExports {
                            key: 0,
                            found: true,
                            peers: vec![
                                PeerRouteExport {
                                    peer: "192.0.2.1".parse().unwrap(),
                                    peer_interface: None,
                                    disposition: RouteExportDisposition::Withheld,
                                    reason: "family_suppressed:missing_ipv6_next_hop".to_string(),
                                    explain_code: "family_not_sendable",
                                    detail: "withheld".to_string(),
                                    advertised_path_id: 0,
                                    deny_validation: vec![],
                                },
                                PeerRouteExport {
                                    peer: peer2.addr(),
                                    peer_interface: Some("eth0".into()),
                                    disposition: RouteExportDisposition::Withheld,
                                    reason: "export_policy".to_string(),
                                    explain_code: "policy_denied",
                                    detail: "denied".to_string(),
                                    advertised_path_id: 0,
                                    deny_validation: vec!["rpki_invalid".to_string()],
                                },
                            ],
                        }],
                        next: resume.is_none().then(|| responder_cursor.clone()),
                        version,
                    })
                };
                reply.send(page).ok();
            }
            seen
        });
        let request = |page_size, page_token: &str, path_id, include_configured| {
            Request::new(proto::ListPathExportDispositionsRequest {
                prefix: "2001:db8::7".into(),
                prefix_length: 128,
                path_id,
                page_size,
                page_token: page_token.into(),
                include_configured,
            })
        };
        let binding = export_walk_binding(&[(prefix, 7)], false);

        let first = svc
            .list_path_export_dispositions(request(0, "", 7, false))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            decode_export_page_token(&first.next_page_token, SINGLE_EXPORT_WALK, binding, 1)
                .unwrap(),
            (cursor.clone(), version)
        );
        let row = &first.peers[0];
        assert_eq!(row.peer_address, "192.0.2.1");
        assert_eq!(
            row.disposition,
            proto::PathExportDisposition::Withheld as i32
        );
        assert_eq!(row.reason, "family_suppressed:missing_ipv6_next_hop");
        assert_eq!(row.explain_code, "family_not_sendable");
        assert_eq!(first.peers[1].deny_validation, ["rpki_invalid"]);
        // The scope of a link-local destination travels beside its address.
        assert_eq!(
            (
                row.peer_interface.as_str(),
                first.peers[1].peer_interface.as_str()
            ),
            ("", "eth0")
        );
        let last = svc
            .list_path_export_dispositions(request(5000, &first.next_page_token, 7, false))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(last.next_page_token, "");
        let missing = svc
            .list_path_export_dispositions(request(1, "", 8, false))
            .await
            .unwrap_err();
        assert_eq!(missing.code(), tonic::Code::NotFound);
        // A token this process issued for an older walk version.
        let stale_version = RouteExportVersion {
            roster: 4,
            ..version
        };
        let stale = encode_export_page_token(SINGLE_EXPORT_WALK, binding, &cursor, stale_version);
        let aborted = svc
            .list_path_export_dispositions(request(1, &stale, 7, false))
            .await
            .unwrap_err();
        assert_eq!(aborted.code(), tonic::Code::Aborted);
        // Rejected before the RIB: a bare peer address (the earliest token
        // form), a token with an altered field, another key's token, the
        // token under another include_configured, and a batch token.
        let altered = first.next_page_token.replacen("pe2|", "pe2|1", 1);
        let batch = encode_export_page_token(BATCH_EXPORT_WALK, binding, &cursor, version);
        for (token, path_id, include_configured) in [
            ("not-an-address", 7, false),
            ("192.0.2.2", 7, false),
            (altered.as_str(), 7, false),
            (first.next_page_token.as_str(), 8, false),
            (first.next_page_token.as_str(), 7, true),
            (batch.as_str(), 7, false),
        ] {
            let error = svc
                .list_path_export_dispositions(request(1, token, path_id, include_configured))
                .await
                .unwrap_err();
            assert_eq!(error.code(), tonic::Code::InvalidArgument, "{token}");
        }
        // Listing managed peers needs the roster this service was built
        // without.
        let unavailable = svc
            .list_path_export_dispositions(request(1, "", 7, true))
            .await
            .unwrap_err();
        assert_eq!(unavailable.code(), tonic::Code::Unavailable);

        drop(svc);
        let key = vec![Some((prefix, 7))];
        assert_eq!(
            responder.await.unwrap(),
            vec![
                (key.clone(), false, None, DEFAULT_EXPORT_PAGE_SIZE),
                (
                    key.clone(),
                    false,
                    Some((cursor.clone(), version)),
                    ROUTE_QUERY_MAX_PAGE_SIZE
                ),
                (vec![Some((prefix, 8))], false, None, 1),
                (key, false, Some((cursor, stale_version)), 1),
            ]
        );
    }

    /// Batch requests that fail before the RIB: an empty or oversized key
    /// list and a parsed key named twice (also after host bits are masked)
    /// are `INVALID_ARGUMENT`. Malformed keys keep their positions and reach
    /// the RIB as `None` entries; they are never duplicates, even of each
    /// other.
    #[tokio::test]
    async fn batch_export_dispositions_validate_keys_before_the_rib() {
        // A closed RIB channel: a request that reached it would fail as
        // UNAVAILABLE instead.
        let svc = InjectionService::new(
            mpsc::channel(1).0,
            AuthTier::SensitiveRead,
            Arc::new(InjectionLeases::new()),
        );
        let key = |prefix: &str, prefix_length, path_id| proto::LeasedPathKey {
            prefix: prefix.into(),
            prefix_length,
            path_id,
        };
        let too_many = (0..=LOCAL_ROUTE_EXPORT_MAX_KEYS)
            .map(|path_id| key("203.0.113.7", 32, u32::try_from(path_id).unwrap()))
            .collect();
        for (keys, expected) in [
            (vec![], "1 to 1000"),
            (too_many, "1 to 1000"),
            (
                vec![key("203.0.113.7", 32, 1), key("203.0.113.7", 32, 1)],
                "keys[1] names",
            ),
            (
                vec![key("10.0.0.0", 24, 0), key("10.0.0.5", 24, 0)],
                "keys[1] names",
            ),
        ] {
            let error = svc
                .batch_list_path_export_dispositions(Request::new(
                    proto::BatchListPathExportDispositionsRequest {
                        keys,
                        ..Default::default()
                    },
                ))
                .await
                .unwrap_err();
            assert_eq!(error.code(), tonic::Code::InvalidArgument);
            assert!(error.message().contains(expected), "{}", error.message());
        }
        // Exactly the limit is accepted and reaches the RIB.
        let (tx, mut rx) = mpsc::channel(1);
        let svc = InjectionService::new(
            tx,
            AuthTier::SensitiveRead,
            Arc::new(InjectionLeases::new()),
        );
        let at_limit = (0..LOCAL_ROUTE_EXPORT_MAX_KEYS)
            .map(|path_id| key("203.0.113.7", 32, u32::try_from(path_id).unwrap()))
            .collect();
        let call = tokio::spawn(async move {
            svc.batch_list_path_export_dispositions(Request::new(
                proto::BatchListPathExportDispositionsRequest {
                    keys: at_limit,
                    ..Default::default()
                },
            ))
            .await
        });
        let Some(RibUpdate::QueryLocalRouteExport { keys, .. }) = rx.recv().await else {
            panic!("expected QueryLocalRouteExport");
        };
        assert_eq!(keys.len(), LOCAL_ROUTE_EXPORT_MAX_KEYS);
        drop(rx);
        assert!(call.await.unwrap().is_err());

        // Malformed keys hold their positions, and identical malformed keys
        // are not duplicates.
        let (tx, mut rx) = mpsc::channel(1);
        let svc = InjectionService::new(
            tx,
            AuthTier::SensitiveRead,
            Arc::new(InjectionLeases::new()),
        );
        let malformed_keys = vec![
            key("203.0.113.7", 32, 0),
            key("not-an-ip", 32, 0),
            key("203.0.113.7", 33, 0),
            key("not-an-ip", 32, 0),
        ];
        let call = tokio::spawn(async move {
            svc.batch_list_path_export_dispositions(Request::new(
                proto::BatchListPathExportDispositionsRequest {
                    keys: malformed_keys,
                    ..Default::default()
                },
            ))
            .await
        });
        let Some(RibUpdate::QueryLocalRouteExport { keys, .. }) = rx.recv().await else {
            panic!("expected QueryLocalRouteExport");
        };
        assert_eq!(keys.len(), 4);
        assert_eq!(
            keys.iter().filter(|key| key.is_none()).count(),
            3,
            "malformed keys hold empty places and are never duplicates"
        );
        assert!(keys[0].is_some());
        drop(rx);
        assert!(call.await.unwrap().is_err());
    }

    /// The paged walk against a real RIB, mutated between page calls: a
    /// route deleted mid-walk is `ABORTED` where a never-added key is
    /// `NOT_FOUND`, and a peer flap between pages is `ABORTED` rather than
    /// a resumed walk that silently skips or repeats a peer.
    #[tokio::test]
    async fn export_disposition_walk_aborts_on_mid_walk_changes() {
        let (rib_tx, rib_rx) = mpsc::channel(64);
        let manager = rustbgpd_rib::RibManager::new(
            rib_rx,
            mpsc::channel(1).1,
            None,
            None,
            rustbgpd_telemetry::BgpMetrics::new(),
        );
        let manager_task = tokio::spawn(manager.run());
        let svc = InjectionService::new(
            rib_tx.clone(),
            AuthTier::OperatorOnly,
            Arc::new(InjectionLeases::new()),
        );
        let mut outbound = Vec::new();
        let mut peer_up = |octet: u8| {
            let (outbound_tx, outbound_rx) = mpsc::channel(64);
            outbound.push(outbound_rx);
            RibUpdate::PeerUp {
                supersedes: None,
                peer: PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, octet))),
                session_id: 0,
                peer_asn: 65_010,
                peer_router_id: Ipv4Addr::UNSPECIFIED,
                outbound_tx,
                export_policy: None,
                sendable_families: vec![(Afi::Ipv4, rustbgpd_wire::Safi::Unicast)],
                is_ebgp: true,
                route_reflector_client: false,
                sole_neighbor: false,
                orr_vantage: None,
                per_client_best: false,
                interpret_rfc1997: true,
                add_path_send_families: vec![],
                negotiated_orf_recv: vec![],
                negotiated_llgr_families: vec![],
            }
        };
        for update in [peer_up(1), peer_up(2), peer_up(3)] {
            rib_tx.send(update).await.unwrap();
        }
        let add = |path_id| {
            svc.add_path(Request::new(proto::AddPathRequest {
                prefix: "203.0.113.7".into(),
                prefix_length: 32,
                next_hop: "0.0.0.0".into(),
                path_id,
                ..Default::default()
            }))
        };
        let list = |path_id, page_token: String| {
            svc.list_path_export_dispositions(Request::new(
                proto::ListPathExportDispositionsRequest {
                    prefix: "203.0.113.7".into(),
                    prefix_length: 32,
                    path_id,
                    page_size: 2,
                    page_token,
                    include_configured: false,
                },
            ))
        };
        add(1).await.unwrap();

        // Peer flap between pages: down then up again leaves the same
        // peer set, but the first page described the previous session.
        let first = list(1, String::new()).await.unwrap().into_inner();
        assert_eq!(first.peers.len(), 2);
        rib_tx
            .send(RibUpdate::PeerDown {
                peer: PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
                session_id: 0,
            })
            .await
            .unwrap();
        rib_tx.send(peer_up(1)).await.unwrap();
        let flapped = list(1, first.next_page_token).await.unwrap_err();
        assert_eq!(flapped.code(), tonic::Code::Aborted);

        // A restarted walk completes when nothing moves between pages.
        let first = list(1, String::new()).await.unwrap().into_inner();
        let rest = list(1, first.next_page_token.clone())
            .await
            .unwrap()
            .into_inner();
        assert_eq!(rest.peers.len(), 1);
        assert_eq!(rest.next_page_token, "");

        // Route deleted between pages.
        svc.delete_path(Request::new(proto::DeletePathRequest {
            prefix: "203.0.113.7".into(),
            prefix_length: 32,
            path_id: 1,
            ..Default::default()
        }))
        .await
        .unwrap();
        let deleted = list(1, first.next_page_token).await.unwrap_err();
        assert_eq!(deleted.code(), tonic::Code::Aborted);
        let never = list(2, String::new()).await.unwrap_err();
        assert_eq!(never.code(), tonic::Code::NotFound);
        let restarted = list(1, String::new()).await.unwrap_err();
        assert_eq!(restarted.code(), tonic::Code::NotFound);

        drop((svc, rib_tx, outbound));
        manager_task.await.unwrap();
    }

    /// A managed-peer roster naming 10.0.0.1..=n, as the peer manager
    /// publishes it.
    pub(super) fn publish_managed(
        publisher: &mut crate::import_roster::ImportRosterPublisher,
        n: u8,
    ) {
        // The neighbor of a VRF is never an export destination here.
        let peers = (1..=n)
            .map(|octet| (octet, None))
            .chain([(1, Some("blue".into()))])
            .map(|(octet, vrf)| crate::import_roster::ImportRosterPeer {
                key: crate::peer_types::PeerKey::new(
                    IpAddr::V4(Ipv4Addr::new(10, 0, 0, octet)),
                    None,
                    vrf,
                ),
                session_id: u64::from(octet),
                publication: tokio::sync::watch::channel(None).1,
                rib_peer: rustbgpd_transport::RibPeerSlot::default(),
            })
            .collect();
        publisher.publish(peers, Arc::new([]));
    }

    /// An exact export encoder that accepts every announcement.
    pub(super) struct AcceptAllEncoder;

    impl rustbgpd_rib::update::ExactExportEncoder for AcceptAllEncoder {
        fn owner_id(&self) -> u64 {
            1
        }
        fn snapshot(&self) -> Arc<dyn rustbgpd_rib::update::ExactExportSnapshot> {
            Arc::new(Self)
        }
    }

    impl rustbgpd_rib::update::ExactExportSnapshot for AcceptAllEncoder {
        fn owner_id(&self) -> u64 {
            1
        }
        fn generation(&self) -> u64 {
            1
        }
        fn probe_announcement(
            &self,
            _candidate: rustbgpd_rib::update::ExactExportCandidate<'_>,
        ) -> Result<rustbgpd_rib::update::ExactExportResult, rustbgpd_rib::update::ExactExportError>
        {
            Ok(rustbgpd_rib::update::ExactExportResult {
                encoded_len: 0,
                max_len: usize::MAX,
                generation: 1,
            })
        }
        fn as_any(&self) -> &dyn std::any::Any {
            self
        }
    }

    /// The `FlowSpec` walk against a real RIB and a published roster: a key
    /// is validated before the RIB, a missing rule is `NOT_FOUND`, each peer
    /// gets its own disposition across pages, a unicast walk's token is
    /// refused, and deleting the rule between pages is `ABORTED`.
    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "one RIB and roster drive validation, the walk and the mid-walk delete"
    )]
    async fn flowspec_export_dispositions_against_a_real_rib() {
        let (rib_tx, rib_rx) = mpsc::channel(64);
        let manager = rustbgpd_rib::RibManager::new(
            rib_rx,
            mpsc::channel(1).1,
            None,
            None,
            rustbgpd_telemetry::BgpMetrics::new(),
        );
        let manager_task = tokio::spawn(manager.run());
        let mut roster = crate::import_roster::ImportRosterPublisher::new();
        publish_managed(&mut roster, 3);
        let svc = InjectionService::new(
            rib_tx.clone(),
            AuthTier::OperatorOnly,
            Arc::new(InjectionLeases::new()),
        )
        .with_peer_roster(roster.reader());
        let mut outbound = Vec::new();
        for (octet, safi) in [
            (1, rustbgpd_wire::Safi::FlowSpec),
            (2, rustbgpd_wire::Safi::Unicast),
        ] {
            let (outbound_tx, outbound_rx) = mpsc::channel(64);
            outbound.push(outbound_rx);
            // A session stages its encoder before PeerUp; without one,
            // announcements fail closed and the peer stays resynchronizing.
            rib_tx
                .send(RibUpdate::SetPeerExportEncoder {
                    peer: PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, octet))),
                    session_id: 0,
                    encoder: Arc::new(AcceptAllEncoder),
                })
                .await
                .unwrap();
            rib_tx
                .send(RibUpdate::PeerUp {
                    supersedes: None,
                    peer: PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, octet))),
                    session_id: 0,
                    peer_asn: 65_010,
                    peer_router_id: Ipv4Addr::UNSPECIFIED,
                    outbound_tx,
                    export_policy: None,
                    sendable_families: vec![(Afi::Ipv4, safi)],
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
        }
        let components = vec![proto::FlowSpecComponent {
            r#type: 1,
            prefix: "192.0.2.0/24".into(),
            ..Default::default()
        }];
        let list = |afi_safi: proto::AddressFamily,
                    components: Vec<proto::FlowSpecComponent>,
                    page_size,
                    token: &str| {
            svc.list_flow_spec_export_dispositions(Request::new(
                proto::ListFlowSpecExportDispositionsRequest {
                    afi_safi: afi_safi as i32,
                    components,
                    page_size,
                    page_token: token.into(),
                    include_configured: true,
                    ..Default::default()
                },
            ))
        };
        let ipv4 = proto::AddressFamily::Ipv4Flowspec;

        // Malformed keys never reach the RIB.
        for (afi_safi, components) in [
            (proto::AddressFamily::Ipv4Unicast, components.clone()),
            (ipv4, vec![]),
        ] {
            let err = list(afi_safi, components, 0, "").await.unwrap_err();
            assert_eq!(err.code(), tonic::Code::InvalidArgument);
        }
        let missing = list(ipv4, components.clone(), 0, "").await.unwrap_err();
        assert_eq!(missing.code(), tonic::Code::NotFound);

        svc.add_flow_spec(Request::new(proto::AddFlowSpecRequest {
            afi_safi: ipv4 as i32,
            components: components.clone(),
            ..Default::default()
        }))
        .await
        .unwrap();
        let first = list(ipv4, components.clone(), 2, "")
            .await
            .unwrap()
            .into_inner();
        let second = list(ipv4, components.clone(), 2, &first.next_page_token)
            .await
            .unwrap()
            .into_inner();
        assert_eq!(second.next_page_token, "");
        let rows: Vec<_> = first
            .peers
            .iter()
            .chain(&second.peers)
            .map(|row| {
                (
                    row.peer_address.as_str(),
                    row.disposition,
                    row.reason.as_str(),
                )
            })
            .collect();
        assert_eq!(
            rows,
            vec![
                (
                    "10.0.0.1",
                    proto::PathExportDisposition::Committed as i32,
                    ""
                ),
                (
                    "10.0.0.2",
                    proto::PathExportDisposition::Withheld as i32,
                    "family_not_negotiated"
                ),
                (
                    "10.0.0.3",
                    proto::PathExportDisposition::NotEstablished as i32,
                    "not_established"
                ),
            ]
        );

        // A unicast walk's token does not resume a FlowSpec walk.
        let unicast_token = encode_export_page_token(
            SINGLE_EXPORT_WALK,
            0,
            &RouteExportCursor::default(),
            RouteExportVersion::default(),
        );
        let foreign = list(ipv4, components.clone(), 2, &unicast_token)
            .await
            .unwrap_err();
        assert_eq!(foreign.code(), tonic::Code::InvalidArgument);

        svc.delete_flow_spec(Request::new(proto::DeleteFlowSpecRequest {
            afi_safi: ipv4 as i32,
            components: components.clone(),
            ..Default::default()
        }))
        .await
        .unwrap();
        let deleted = list(ipv4, components, 2, &first.next_page_token)
            .await
            .unwrap_err();
        assert_eq!(deleted.code(), tonic::Code::Aborted);

        drop(svc);
        drop(rib_tx);
        manager_task.await.unwrap();
    }

    /// `FlowSpec` batch requests that never reach the RIB: an empty or
    /// oversized key list and a parsed key named twice are
    /// `INVALID_ARGUMENT` naming the problem. Exactly the limit reaches the
    /// RIB: the same components globally and under two RDs are three keys,
    /// and two identical malformed keys are not duplicates but hold their
    /// places for per-key errors.
    #[tokio::test]
    async fn batch_flowspec_export_dispositions_validate_keys_before_the_rib() {
        // A closed RIB channel: a request that reached it would fail as
        // UNAVAILABLE instead.
        let svc = InjectionService::new(
            mpsc::channel(1).0,
            AuthTier::SensitiveRead,
            Arc::new(InjectionLeases::new()),
        );
        let key =
            |afi_safi: proto::AddressFamily, rd: &str, source: String| proto::LeasedFlowSpecKey {
                afi_safi: afi_safi as i32,
                components: vec![proto::FlowSpecComponent {
                    r#type: 2,
                    prefix: source,
                    ..Default::default()
                }],
                rd: rd.into(),
            };
        let ipv4 = |index: usize| {
            key(
                proto::AddressFamily::Ipv4Flowspec,
                "",
                format!("10.{}.{}.1/32", index / 256, index % 256),
            )
        };
        let vpn = |rd: &str| {
            key(
                proto::AddressFamily::L3vpnIpv4Flowspec,
                rd,
                "10.0.0.1/32".into(),
            )
        };
        for (keys, expected) in [
            (vec![], "1 to 1000"),
            (
                (0..=LOCAL_ROUTE_EXPORT_MAX_KEYS).map(ipv4).collect(),
                "1 to 1000",
            ),
            (
                vec![ipv4(0), ipv4(1), ipv4(0)],
                "keys[2] names FlowSpec key",
            ),
            (
                vec![vpn("65000:1"), vpn("65000:1")],
                "keys[1] names FlowSpec key",
            ),
        ] {
            let error = svc
                .batch_list_flow_spec_export_dispositions(Request::new(
                    proto::BatchListFlowSpecExportDispositionsRequest {
                        keys,
                        ..Default::default()
                    },
                ))
                .await
                .unwrap_err();
            assert_eq!(error.code(), tonic::Code::InvalidArgument, "{expected}");
            assert!(error.message().contains(expected), "{}", error.message());
        }
        let (tx, mut rx) = mpsc::channel(1);
        let svc = InjectionService::new(
            tx,
            AuthTier::SensitiveRead,
            Arc::new(InjectionLeases::new()),
        );
        // ipv4(0) has the VPN keys' components: the same components in global
        // scope and under two RDs are three keys, not duplicates. A VPN key
        // without an RD is malformed; named twice, it is still no duplicate.
        let mut at_limit: Vec<_> = (0..LOCAL_ROUTE_EXPORT_MAX_KEYS - 4).map(ipv4).collect();
        assert_eq!(at_limit[0].components, vpn("65000:1").components);
        at_limit.extend([vpn("65000:1"), vpn("65000:2"), vpn(""), vpn("")]);
        let call = tokio::spawn(async move {
            svc.batch_list_flow_spec_export_dispositions(Request::new(
                proto::BatchListFlowSpecExportDispositionsRequest {
                    keys: at_limit,
                    ..Default::default()
                },
            ))
            .await
        });
        let Some(RibUpdate::QueryLocalFlowSpecExport { keys, .. }) = rx.recv().await else {
            panic!("expected QueryLocalFlowSpecExport");
        };
        assert_eq!(keys.len(), LOCAL_ROUTE_EXPORT_MAX_KEYS);
        assert_eq!(
            keys.iter().filter(|key| key.is_none()).count(),
            2,
            "only the malformed keys hold an empty place"
        );
        drop(rx);
        assert!(call.await.unwrap().is_err());
    }

    /// The `FlowSpec` batch walk against a real RIB: global, destination-less
    /// and VPN keys in request order, absent keys as `found = false`
    /// (including the same components under another RD), malformed keys as
    /// row-less entries with a per-key error at page boundaries, the same rows
    /// whole or across pages, a token bound to its RPC and key list, and
    /// `ABORTED` when an absent key's rule appears or a later key's rule is
    /// deleted between pages.
    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "one RIB and roster drive the listing, paging and mid-walk change"
    )]
    async fn batch_flowspec_export_dispositions_against_a_real_rib() {
        // Each rule as (key, found, error, rows as (peer, disposition, reason)).
        type Listed = Vec<(
            proto::LeasedFlowSpecKey,
            bool,
            Option<proto::FlowSpecKeyError>,
            Vec<(String, i32, String)>,
        )>;
        let (rib_tx, rib_rx) = mpsc::channel(64);
        let manager = rustbgpd_rib::RibManager::new(
            rib_rx,
            mpsc::channel(1).1,
            None,
            None,
            rustbgpd_telemetry::BgpMetrics::new(),
        );
        let manager_task = tokio::spawn(manager.run());
        let mut roster = crate::import_roster::ImportRosterPublisher::new();
        publish_managed(&mut roster, 3);
        let svc = InjectionService::new(
            rib_tx.clone(),
            AuthTier::OperatorOnly,
            Arc::new(InjectionLeases::new()),
        )
        .with_peer_roster(roster.reader());
        let mut outbound = Vec::new();
        for (octet, families) in [
            (
                1,
                vec![
                    (Afi::Ipv4, rustbgpd_wire::Safi::FlowSpec),
                    (Afi::Ipv4, rustbgpd_wire::Safi::FlowSpecVpn),
                ],
            ),
            (2, vec![(Afi::Ipv4, rustbgpd_wire::Safi::Unicast)]),
        ] {
            let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, octet)));
            let (outbound_tx, outbound_rx) = mpsc::channel(64);
            outbound.push(outbound_rx);
            rib_tx
                .send(RibUpdate::SetPeerExportEncoder {
                    peer,
                    session_id: 0,
                    encoder: Arc::new(AcceptAllEncoder),
                })
                .await
                .unwrap();
            rib_tx
                .send(RibUpdate::PeerUp {
                    supersedes: None,
                    peer,
                    session_id: 0,
                    peer_asn: 65_010,
                    peer_router_id: Ipv4Addr::UNSPECIFIED,
                    outbound_tx,
                    export_policy: None,
                    sendable_families: families,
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
        }
        let prefix = |kind: u32, prefix: &str| proto::FlowSpecComponent {
            r#type: kind,
            prefix: prefix.into(),
            ..Default::default()
        };
        let key = |afi_safi: proto::AddressFamily, rd: &str, components| proto::LeasedFlowSpecKey {
            afi_safi: afi_safi as i32,
            components,
            rd: rd.into(),
        };
        let ipv4 = proto::AddressFamily::Ipv4Flowspec;
        let vpn = proto::AddressFamily::L3vpnIpv4Flowspec;
        let destination = key(ipv4, "", vec![prefix(1, "192.0.2.0/24")]);
        // Source host and protocol only: no destination component.
        let source_only = key(
            ipv4,
            "",
            vec![
                prefix(2, "198.51.100.7/32"),
                proto::FlowSpecComponent {
                    r#type: 3,
                    value: "=6".into(),
                    ..Default::default()
                },
            ],
        );
        let absent = key(ipv4, "", vec![prefix(1, "192.0.2.128/25")]);
        let scoped = key(vpn, "65000:1", vec![prefix(1, "192.0.2.0/24")]);
        let other_rd = key(vpn, "65000:2", vec![prefix(1, "192.0.2.0/24")]);
        for rule in [&destination, &source_only, &scoped] {
            svc.add_flow_spec(Request::new(proto::AddFlowSpecRequest {
                afi_safi: rule.afi_safi,
                components: rule.components.clone(),
                rd: rule.rd.clone(),
                route_targets: if rule.rd.is_empty() {
                    vec![]
                } else {
                    vec!["65000:1".into()]
                },
                ..Default::default()
            }))
            .await
            .unwrap();
        }
        // A VPN key without an RD, named twice, and a global key with an RD.
        let no_rd = key(vpn, "", vec![prefix(1, "192.0.2.0/24")]);
        let global_rd = key(ipv4, "65000:1", vec![prefix(1, "192.0.2.0/24")]);
        let keys = vec![
            destination,
            no_rd.clone(),
            source_only.clone(),
            absent.clone(),
            scoped,
            other_rd,
            no_rd,
            global_rd,
        ];
        let invalid = |message: &str| {
            Some(proto::FlowSpecKeyError {
                code: "invalid_key".into(),
                message: message.into(),
            })
        };
        let no_rd_error = |index: usize| {
            invalid(&format!(
                "keys[{index}]: invalid RD: expected RD in form `<asn|ipv4>:<assigned>`, \
                 missing `:`"
            ))
        };
        let errors = [
            None,
            no_rd_error(1),
            None,
            None,
            None,
            None,
            no_rd_error(6),
            invalid("keys[7]: afi_safi must be a FlowSpec family; only VPN FlowSpec accepts an RD"),
        ];
        let list = |keys: Vec<proto::LeasedFlowSpecKey>, page_size, token: &str| {
            svc.batch_list_flow_spec_export_dispositions(Request::new(
                proto::BatchListFlowSpecExportDispositionsRequest {
                    keys,
                    page_size,
                    page_token: token.into(),
                    include_configured: true,
                },
            ))
        };
        let summary = |response: proto::BatchListFlowSpecExportDispositionsResponse| -> Listed {
            response
                .rules
                .into_iter()
                .map(|rule| {
                    (
                        rule.key.unwrap(),
                        rule.found,
                        rule.error,
                        rule.peers
                            .into_iter()
                            .map(|row| (row.peer_address, row.disposition, row.reason))
                            .collect(),
                    )
                })
                .collect()
        };
        let rows = vec![
            (
                "10.0.0.1".to_string(),
                proto::PathExportDisposition::Committed as i32,
                String::new(),
            ),
            (
                "10.0.0.2".to_string(),
                proto::PathExportDisposition::Withheld as i32,
                "family_not_negotiated".to_string(),
            ),
            (
                "10.0.0.3".to_string(),
                proto::PathExportDisposition::NotEstablished as i32,
                "not_established".to_string(),
            ),
        ];

        // One page: every key in request order, absent and malformed keys
        // without rows, and only malformed keys with an error.
        let whole = list(keys.clone(), 0, "").await.unwrap().into_inner();
        assert_eq!(whole.next_page_token, "");
        let whole = summary(whole);
        assert_eq!(
            whole,
            keys.iter()
                .zip([true, false, true, false, true, false, false, false])
                .zip(errors)
                .map(|((key, found), error)| (
                    key.clone(),
                    found,
                    error,
                    if found { rows.clone() } else { vec![] }
                ))
                .collect::<Listed>()
        );

        // Two entries per page: 3 + 1 + 3 + 1 + 3 + 1 + 1 + 1 entries take
        // seven pages. The first malformed key ends page 2 and the second
        // starts page 7, and a key split across pages continues where it
        // stopped.
        let mut paged: Listed = Vec::new();
        let mut token = String::new();
        let mut page_count = 0;
        loop {
            let page = list(keys.clone(), 2, &token).await.unwrap().into_inner();
            page_count += 1;
            token.clone_from(&page.next_page_token);
            let page = summary(page);
            assert!(
                page.iter()
                    .map(|(_, _, _, rows)| rows.len().max(1))
                    .sum::<usize>()
                    <= 2,
                "{page:?}"
            );
            for (key, found, error, rows) in page {
                match paged.last_mut() {
                    Some(previous) if previous.0 == key => previous.3.extend(rows),
                    _ => paged.push((key, found, error, rows)),
                }
            }
            if token.is_empty() {
                break;
            }
        }
        assert_eq!(page_count, 7);
        assert_eq!(paged, whole);

        // The token is bound to the key list and to this RPC.
        let first = list(keys.clone(), 2, "").await.unwrap().into_inner();
        let reordered: Vec<_> = keys.iter().rev().cloned().collect();
        let other_list = list(reordered, 2, &first.next_page_token)
            .await
            .unwrap_err();
        assert_eq!(other_list.code(), tonic::Code::InvalidArgument);
        let single = svc
            .list_flow_spec_export_dispositions(Request::new(
                proto::ListFlowSpecExportDispositionsRequest {
                    afi_safi: keys[0].afi_safi,
                    components: keys[0].components.clone(),
                    page_size: 1,
                    include_configured: true,
                    ..Default::default()
                },
            ))
            .await
            .unwrap()
            .into_inner();
        let foreign = list(keys[..1].to_vec(), 1, &single.next_page_token)
            .await
            .unwrap_err();
        assert_eq!(foreign.code(), tonic::Code::InvalidArgument);

        // A rule appearing for an absent key between pages also aborts the
        // resumed walk; removing it again restores the first page's state.
        svc.add_flow_spec(Request::new(proto::AddFlowSpecRequest {
            afi_safi: absent.afi_safi,
            components: absent.components.clone(),
            ..Default::default()
        }))
        .await
        .unwrap();
        let appeared = list(keys.clone(), 2, &first.next_page_token)
            .await
            .unwrap_err();
        assert_eq!(appeared.code(), tonic::Code::Aborted);
        svc.delete_flow_spec(Request::new(proto::DeleteFlowSpecRequest {
            afi_safi: absent.afi_safi,
            components: absent.components.clone(),
            ..Default::default()
        }))
        .await
        .unwrap();
        list(keys.clone(), 2, &first.next_page_token).await.unwrap();

        // Deleting the destination-less rule, which the walk has not
        // reached yet, aborts the resumed walk; a restart lists it absent.
        svc.delete_flow_spec(Request::new(proto::DeleteFlowSpecRequest {
            afi_safi: source_only.afi_safi,
            components: source_only.components.clone(),
            ..Default::default()
        }))
        .await
        .unwrap();
        let deleted = list(keys.clone(), 2, &first.next_page_token)
            .await
            .unwrap_err();
        assert_eq!(deleted.code(), tonic::Code::Aborted);
        let restarted = list(keys, 0, "").await.unwrap().into_inner();
        assert_eq!(
            restarted
                .rules
                .iter()
                .map(|rule| rule.found)
                .collect::<Vec<_>>(),
            [true, false, false, false, true, false, false, false]
        );

        drop((svc, rib_tx, outbound, roster));
        manager_task.await.unwrap();
    }

    /// The batch walk and `include_configured` against a real RIB and a
    /// published roster: keys in request order with a per-key not-found
    /// entry, configured peers listed as `NOT_ESTABLISHED` only when asked,
    /// and `ABORTED` when, between pages, a key not yet listed is deleted, a
    /// configured peer becomes Established or the configured set changes. A
    /// token for another key list is `INVALID_ARGUMENT`.
    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "one RIB and roster drive the listing and each mid-walk change"
    )]
    async fn batch_export_dispositions_against_a_real_rib() {
        let (rib_tx, rib_rx) = mpsc::channel(64);
        let manager = rustbgpd_rib::RibManager::new(
            rib_rx,
            mpsc::channel(1).1,
            None,
            None,
            rustbgpd_telemetry::BgpMetrics::new(),
        );
        let manager_task = tokio::spawn(manager.run());
        let mut roster = crate::import_roster::ImportRosterPublisher::new();
        publish_managed(&mut roster, 3);
        let svc = InjectionService::new(
            rib_tx.clone(),
            AuthTier::OperatorOnly,
            Arc::new(InjectionLeases::new()),
        )
        .with_peer_roster(roster.reader());
        let mut outbound = Vec::new();
        let mut peer_up = |octet: u8| {
            let (outbound_tx, outbound_rx) = mpsc::channel(64);
            outbound.push(outbound_rx);
            RibUpdate::PeerUp {
                supersedes: None,
                peer: PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, octet))),
                session_id: 0,
                peer_asn: 65_010,
                peer_router_id: Ipv4Addr::UNSPECIFIED,
                outbound_tx,
                export_policy: None,
                sendable_families: vec![(Afi::Ipv4, rustbgpd_wire::Safi::Unicast)],
                is_ebgp: true,
                route_reflector_client: false,
                sole_neighbor: false,
                orr_vantage: None,
                per_client_best: false,
                interpret_rfc1997: true,
                add_path_send_families: vec![],
                negotiated_orf_recv: vec![],
                negotiated_llgr_families: vec![],
            }
        };
        for update in [peer_up(1), peer_up(2)] {
            rib_tx.send(update).await.unwrap();
        }
        let key = |octet: u8| proto::LeasedPathKey {
            prefix: format!("203.0.113.{octet}"),
            prefix_length: 32,
            path_id: 1,
        };
        for octet in [7, 9] {
            let key = key(octet);
            svc.add_path(Request::new(proto::AddPathRequest {
                prefix: key.prefix,
                prefix_length: 32,
                next_hop: "0.0.0.0".into(),
                path_id: 1,
                ..Default::default()
            }))
            .await
            .unwrap();
        }
        let keys = vec![key(7), key(8), key(9)];
        let list = |keys: Vec<proto::LeasedPathKey>, page_size, include_configured, token: &str| {
            svc.batch_list_path_export_dispositions(Request::new(
                proto::BatchListPathExportDispositionsRequest {
                    keys,
                    page_size,
                    page_token: token.into(),
                    include_configured,
                },
            ))
        };
        let summary = |response: &proto::BatchListPathExportDispositionsResponse| {
            response
                .routes
                .iter()
                .map(|route| {
                    (
                        route.key.as_ref().unwrap().prefix.clone(),
                        route.found,
                        route
                            .peers
                            .iter()
                            .map(|row| {
                                (
                                    row.peer_address.clone(),
                                    row.disposition
                                        == proto::PathExportDisposition::NotEstablished as i32,
                                )
                            })
                            .collect::<Vec<_>>(),
                    )
                })
                .collect::<Vec<_>>()
        };
        // Each row as (peer, whether it is NOT_ESTABLISHED).
        let rows = |configured: bool| {
            let mut rows = vec![
                ("10.0.0.1".to_string(), false),
                ("10.0.0.2".to_string(), false),
            ];
            if configured {
                rows.push(("10.0.0.3".to_string(), true));
            }
            rows
        };

        // One page: per-key rows, the never-added key as found = false.
        for configured in [false, true] {
            let page = list(keys.clone(), 0, configured, "")
                .await
                .unwrap()
                .into_inner();
            assert_eq!(
                summary(&page),
                vec![
                    ("203.0.113.7".to_string(), true, rows(configured)),
                    ("203.0.113.8".to_string(), false, vec![]),
                    ("203.0.113.9".to_string(), true, rows(configured)),
                ]
            );
            assert_eq!(page.next_page_token, "");
        }
        let not_established_row = list(keys.clone(), 0, true, "").await.unwrap().into_inner();
        let row = &not_established_row.routes[0].peers[2];
        assert_eq!(
            (row.reason.as_str(), row.explain_code.as_str()),
            ("not_established", "")
        );

        // A walk completes across pages when nothing moves.
        let first = list(keys.clone(), 2, true, "").await.unwrap().into_inner();
        assert_eq!(
            summary(&first),
            vec![("203.0.113.7".to_string(), true, rows(true)[..2].to_vec())]
        );
        let second = list(keys.clone(), 2, true, &first.next_page_token)
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            summary(&second),
            vec![
                ("203.0.113.7".to_string(), true, rows(true)[2..].to_vec()),
                ("203.0.113.8".to_string(), false, vec![]),
            ]
        );
        // The token is bound to the key list.
        let other_list = list(keys[..2].to_vec(), 2, true, &first.next_page_token)
            .await
            .unwrap_err();
        assert_eq!(other_list.code(), tonic::Code::InvalidArgument);

        // The configured set changes between pages.
        publish_managed(&mut roster, 4);
        let changed = list(keys.clone(), 2, true, &second.next_page_token)
            .await
            .unwrap_err();
        assert_eq!(changed.code(), tonic::Code::Aborted);
        publish_managed(&mut roster, 3);

        // A configured peer becomes Established between pages.
        let first = list(keys.clone(), 2, true, "").await.unwrap().into_inner();
        rib_tx.send(peer_up(3)).await.unwrap();
        let joined = list(keys.clone(), 2, true, &first.next_page_token)
            .await
            .unwrap_err();
        assert_eq!(joined.code(), tonic::Code::Aborted);

        // A key the walk has not reached yet is deleted between pages.
        let first = list(keys.clone(), 2, false, "").await.unwrap().into_inner();
        svc.delete_path(Request::new(proto::DeletePathRequest {
            prefix: "203.0.113.9".into(),
            prefix_length: 32,
            path_id: 1,
            ..Default::default()
        }))
        .await
        .unwrap();
        let deleted = list(keys.clone(), 2, false, &first.next_page_token)
            .await
            .unwrap_err();
        assert_eq!(deleted.code(), tonic::Code::Aborted);
        let restarted = list(keys, 0, false, "").await.unwrap().into_inner();
        assert_eq!(
            restarted
                .routes
                .iter()
                .map(|route| route.found)
                .collect::<Vec<_>>(),
            [true, false, false]
        );

        // Malformed keys keep their positions and errors at page
        // boundaries, and the token binds their exact bytes.
        let malformed = proto::LeasedPathKey {
            prefix: "not-an-ip".into(),
            prefix_length: 24,
            path_id: 0,
        };
        let bad_length = proto::LeasedPathKey {
            prefix: "203.0.113.7".into(),
            prefix_length: 33,
            path_id: 1,
        };
        let malformed_keys = vec![
            key(7),
            malformed.clone(),
            key(8),
            bad_length.clone(),
            malformed.clone(),
        ];
        let detailed = |response: &proto::BatchListPathExportDispositionsResponse| {
            response
                .routes
                .iter()
                .map(|route| {
                    (
                        route.key.as_ref().unwrap().prefix.clone(),
                        route.found,
                        route
                            .error
                            .as_ref()
                            .map(|error| (error.code.clone(), error.message.clone())),
                        route.peers.len(),
                    )
                })
                .collect::<Vec<_>>()
        };
        let first_mixed = list(malformed_keys.clone(), 3, false, "")
            .await
            .unwrap()
            .into_inner();
        let first_mixed_rows = detailed(&first_mixed);
        assert_eq!(first_mixed_rows.len(), 1);
        assert_eq!(
            (
                first_mixed_rows[0].0.as_str(),
                first_mixed_rows[0].1,
                first_mixed_rows[0].3
            ),
            ("203.0.113.7", true, 3)
        );
        let second_mixed = list(
            malformed_keys.clone(),
            3,
            false,
            &first_mixed.next_page_token,
        )
        .await
        .unwrap()
        .into_inner();
        let second_mixed_rows = detailed(&second_mixed);
        assert_eq!(second_mixed_rows.len(), 3);
        assert_eq!(
            second_mixed_rows
                .iter()
                .map(|(prefix, found, error, peers)| (
                    prefix.as_str(),
                    *found,
                    error.as_ref().map(|(code, _)| code.as_str()),
                    *peers
                ))
                .collect::<Vec<_>>(),
            [
                ("not-an-ip", false, Some("invalid_key"), 0),
                ("203.0.113.8", false, None, 0),
                ("203.0.113.7", false, Some("invalid_key"), 0),
            ]
        );
        assert!(
            second_mixed_rows[0]
                .2
                .as_ref()
                .unwrap()
                .1
                .starts_with("keys[1]: invalid prefix address:")
        );
        assert!(
            second_mixed_rows[2]
                .2
                .as_ref()
                .unwrap()
                .1
                .starts_with("keys[3]: prefix_length must be 0..=32")
        );
        let third_mixed = list(
            malformed_keys.clone(),
            3,
            false,
            &second_mixed.next_page_token,
        )
        .await
        .unwrap()
        .into_inner();
        let third_mixed_rows = detailed(&third_mixed);
        assert_eq!(third_mixed_rows.len(), 1);
        assert_eq!(
            (
                third_mixed_rows[0].0.as_str(),
                third_mixed_rows[0].1,
                third_mixed_rows[0].3
            ),
            ("not-an-ip", false, 0)
        );
        assert!(
            third_mixed_rows[0]
                .2
                .as_ref()
                .unwrap()
                .1
                .starts_with("keys[4]: invalid prefix address:")
        );
        let mut changed_malformed = malformed_keys.clone();
        changed_malformed[1].prefix = "also-not-an-ip".into();
        let binding_error = list(changed_malformed, 3, false, &first_mixed.next_page_token)
            .await
            .unwrap_err();
        assert_eq!(binding_error.code(), tonic::Code::InvalidArgument);
        svc.delete_path(Request::new(proto::DeletePathRequest {
            prefix: "203.0.113.7".into(),
            prefix_length: 32,
            path_id: 1,
            ..Default::default()
        }))
        .await
        .unwrap();
        let fenced = list(malformed_keys, 3, false, &first_mixed.next_page_token)
            .await
            .unwrap_err();
        assert_eq!(fenced.code(), tonic::Code::Aborted);

        // An all-invalid key list still pages by position, with no rows and
        // one error per key.
        let all_invalid = vec![malformed.clone(), bad_length.clone(), malformed, bad_length];
        let all_first = list(all_invalid.clone(), 2, false, "")
            .await
            .unwrap()
            .into_inner();
        let all_first_rows = detailed(&all_first);
        assert_eq!(all_first_rows.len(), 2);
        assert!(all_first_rows.iter().all(|(_, found, error, peers)| {
            !*found
                && error
                    .as_ref()
                    .is_some_and(|(code, _)| code == "invalid_key")
                && *peers == 0
        }));
        assert!(
            all_first_rows[0]
                .2
                .as_ref()
                .unwrap()
                .1
                .starts_with("keys[0]: invalid prefix address:")
        );
        assert!(
            all_first_rows[1]
                .2
                .as_ref()
                .unwrap()
                .1
                .starts_with("keys[1]: prefix_length must be 0..=32")
        );
        let all_second = list(all_invalid, 2, false, &all_first.next_page_token)
            .await
            .unwrap()
            .into_inner();
        let all_second_rows = detailed(&all_second);
        assert_eq!(all_second_rows.len(), 2);
        assert_eq!(all_second.next_page_token, "");
        assert!(
            all_second_rows[0]
                .2
                .as_ref()
                .unwrap()
                .1
                .starts_with("keys[2]: invalid prefix address:")
        );
        assert!(
            all_second_rows[1]
                .2
                .as_ref()
                .unwrap()
                .1
                .starts_with("keys[3]: prefix_length must be 0..=32")
        );

        drop((svc, rib_tx, outbound, roster));
        manager_task.await.unwrap();
    }

    #[tokio::test]
    async fn add_path_accepts_unspecified_next_hop_as_self() {
        let (svc, mut rx) = make_service_with_rx();
        let responder = tokio::spawn(async move {
            let mut routes = Vec::new();
            while let Some(update) = rx.recv().await {
                let RibUpdate::InjectRoute { route, reply } = update else {
                    panic!("expected InjectRoute");
                };
                reply.send(Ok(InjectOutcome::Created)).ok();
                routes.push(route);
            }
            routes
        });
        let cases = [
            ("10.0.0.0", 24, "0.0.0.0", "0.0.0.0"),
            ("10.0.0.0", 24, "::", "0.0.0.0"),
            ("2001:db8:ff::", 48, "::", "::"),
            ("2001:db8:ff::", 48, "0.0.0.0", "::"),
        ];
        for (prefix, prefix_length, next_hop, _) in cases {
            svc.add_path(Request::new(proto::AddPathRequest {
                prefix: prefix.into(),
                prefix_length,
                next_hop: next_hop.into(),
                ..Default::default()
            }))
            .await
            .unwrap_or_else(|error| panic!("{prefix} via {next_hop}: {error}"));
        }
        let evpn = svc
            .add_evpn_route(Request::new(proto::AddEvpnRouteRequest {
                route_type: 2,
                rd: "65000:100".into(),
                mac: "02:00:00:00:00:01".into(),
                next_hop: "0.0.0.0".into(),
                ..Default::default()
            }))
            .await
            .unwrap_err();
        assert_eq!(evpn.code(), tonic::Code::InvalidArgument);
        drop(svc);
        let routes = responder.await.unwrap();
        assert_eq!(routes.len(), cases.len());
        for (route, (prefix, _, next_hop, stored)) in routes.iter().zip(cases) {
            let stored: IpAddr = stored.parse().unwrap();
            assert_eq!(route.next_hop, stored, "{prefix} via {next_hop}");
            let body = route
                .attributes
                .iter()
                .find_map(|attribute| match attribute {
                    PathAttribute::NextHop(next_hop) => Some(IpAddr::V4(*next_hop)),
                    _ => None,
                });
            let expected_body = stored.is_ipv4().then_some(stored);
            assert_eq!(body, expected_body, "{prefix} via {next_hop}");
        }
    }

    /// The configuration owns this path ID: no call may add, replace or delete
    /// a row under it, and none reaches the RIB.
    #[tokio::test]
    async fn configured_path_id_is_refused_before_the_rib() {
        let (svc, mut rx) = make_service_with_rx();
        let path_id = rustbgpd_rib::route::CONFIGURED_PATH_ID;
        let path = proto::AddPathRequest {
            prefix: "192.0.2.0".into(),
            prefix_length: 24,
            next_hop: "0.0.0.0".into(),
            path_id,
            ..Default::default()
        };
        let mut errors = vec![svc.add_path(Request::new(path.clone())).await.unwrap_err()];
        errors.push(
            svc.add_leased_path(Request::new(proto::AddLeasedPathRequest {
                path: Some(path),
                lease: Some(proto::InjectionLease {
                    owner: "ctl".into(),
                    lease_seconds: 30,
                }),
            }))
            .await
            .unwrap_err(),
        );
        for override_owner in [false, true] {
            errors.push(
                svc.delete_path(Request::new(proto::DeletePathRequest {
                    prefix: "192.0.2.0".into(),
                    prefix_length: 24,
                    path_id,
                    override_owner,
                    ..Default::default()
                }))
                .await
                .unwrap_err(),
            );
        }
        for error in errors {
            assert_eq!(error.code(), tonic::Code::InvalidArgument);
            assert!(error.message().contains("networks"), "{error}");
        }
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn add_flow_spec_rejects_oversized_rule_before_rib_update() {
        let (svc, mut rx) = make_service_with_rx();
        let err = svc
            .add_flow_spec(Request::new(proto::AddFlowSpecRequest {
                afi_safi: proto::AddressFamily::Ipv4Flowspec as i32,
                components: vec![oversized_flowspec_component()],
                actions: vec![],
                communities: vec![],
                extended_communities: vec![],
                ipv6_extended_communities: vec![],
                ..Default::default()
            }))
            .await
            .unwrap_err();

        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("FlowSpec NLRI rule length"));
        assert!(matches!(
            rx.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Empty)
        ));
    }

    #[tokio::test]
    async fn delete_flow_spec_rejects_oversized_rule_before_rib_update() {
        let (svc, mut rx) = make_service_with_rx();
        let err = svc
            .delete_flow_spec(Request::new(proto::DeleteFlowSpecRequest {
                afi_safi: proto::AddressFamily::Ipv4Flowspec as i32,
                components: vec![oversized_flowspec_component()],
                allow_missing: false,
                owner: String::new(),
                override_owner: false,
                ..Default::default()
            }))
            .await
            .unwrap_err();

        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("FlowSpec NLRI rule length"));
        assert!(matches!(
            rx.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Empty)
        ));
    }

    #[tokio::test]
    async fn add_path_rejects_multicast_next_hop() {
        let svc = make_service();
        let req = Request::new(proto::AddPathRequest {
            prefix: "10.0.0.0".into(),
            prefix_length: 24,
            next_hop: "224.0.0.1".into(),
            origin: 0,
            as_path: vec![],
            local_pref: None,
            med: None,
            communities: vec![],
            extended_communities: vec![],
            large_communities: vec![],
            path_id: 0,
        });
        let err = svc.add_path(req).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("multicast"));
    }

    #[tokio::test]
    async fn add_path_rejects_origin_above_two() {
        let svc = make_service();
        for origin in [3u32, 255] {
            let err = svc
                .add_path(add_path_request(origin, "10.0.0.1"))
                .await
                .unwrap_err();
            assert_eq!(err.code(), tonic::Code::InvalidArgument, "origin {origin}");
            assert!(
                err.message().contains("origin"),
                "message must name the field: {}",
                err.message()
            );
        }
    }

    /// An IPv6 prefix has no encoding for an IPv4 next hop: IPv6 unicast
    /// `MP_REACH` needs 16 or 32 octets, and a stored `NEXT_HOP` would sit
    /// beside `MP_REACH`. The reverse pairing (RFC 8950) stays accepted.
    #[tokio::test]
    async fn add_path_rejects_ipv6_prefix_with_ipv4_next_hop() {
        let (svc, mut rx) = make_service_with_rx();
        let responder = tokio::spawn(async move {
            let mut routes = Vec::new();
            while let Some(update) = rx.recv().await {
                let RibUpdate::InjectRoute { route, reply } = update else {
                    panic!("expected InjectRoute");
                };
                reply.send(Ok(InjectOutcome::Created)).ok();
                routes.push(route);
            }
            routes
        });
        let err = svc
            .add_path(Request::new(proto::AddPathRequest {
                prefix: "2001:db8:ff::".into(),
                prefix_length: 48,
                next_hop: "192.0.2.1".into(),
                ..Default::default()
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("IPv6 next_hop"), "{}", err.message());

        // IPv4 prefix, IPv6 next hop: accepted, with no stored NEXT_HOP.
        svc.add_path(add_path_request(0, "2001:db8::1"))
            .await
            .unwrap();
        drop(svc);
        let routes = responder.await.unwrap();
        assert_eq!(routes.len(), 1, "only the RFC 8950 route reaches the RIB");
        assert_eq!(routes[0].next_hop, "2001:db8::1".parse::<IpAddr>().unwrap());
        assert!(
            !routes[0]
                .attributes
                .iter()
                .any(|a| matches!(a, PathAttribute::NextHop(_)))
        );
    }

    #[tokio::test]
    async fn add_path_accepts_valid_origins() {
        for (origin, expected) in [
            (0u32, Origin::Igp),
            (1, Origin::Egp),
            (2, Origin::Incomplete),
        ] {
            let (svc, mut rx) = make_service_with_rx();
            let reply_task = tokio::spawn(async move {
                match rx.recv().await.expect("one RibUpdate") {
                    RibUpdate::InjectRoute { route, reply } => {
                        reply.send(Ok(InjectOutcome::Created)).ok();
                        route
                    }
                    _ => panic!("expected InjectRoute"),
                }
            });
            svc.add_path(add_path_request(origin, "10.0.0.1"))
                .await
                .unwrap();
            let route = reply_task.await.unwrap();
            assert!(
                route
                    .attributes
                    .iter()
                    .any(|a| matches!(a, PathAttribute::Origin(o) if *o == expected)),
                "origin {origin} must map to {expected:?}"
            );
        }
    }

    #[tokio::test]
    async fn add_path_rejects_broadcast_next_hop() {
        let svc = make_service();
        let err = svc
            .add_path(add_path_request(0, "255.255.255.255"))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("255.255.255.255"));
    }

    #[tokio::test]
    async fn add_evpn_route_rejects_broadcast_next_hop() {
        let svc = make_service();
        let req = Request::new(proto::AddEvpnRouteRequest {
            route_type: 2,
            rd: "65000:100".into(),
            ethernet_tag: 0,
            mac: "02:00:00:aa:bb:cc".into(),
            ip: String::new(),
            label: 100,
            label2: 0,
            next_hop: "255.255.255.255".into(),
            route_targets: vec![],
            disable_vxlan_encap: false,
            prefix: String::new(),
            prefix_length: 0,
            router_mac: String::new(),
            gateway: String::new(),
        });
        let err = svc.add_evpn_route(req).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("255.255.255.255"));
    }

    #[tokio::test]
    async fn add_path_rejected_on_read_only_listener() {
        let (tx, mut rx) = mpsc::channel(16);
        let svc = InjectionService::new(
            tx,
            AuthTier::SensitiveRead,
            Arc::new(InjectionLeases::new()),
        );
        let req = Request::new(proto::AddPathRequest {
            prefix: "10.0.0.0".into(),
            prefix_length: 24,
            next_hop: "10.0.0.1".into(),
            origin: 0,
            as_path: vec![],
            local_pref: None,
            med: None,
            communities: vec![],
            extended_communities: vec![],
            large_communities: vec![],
            path_id: 0,
        });
        let err = svc.add_path(req).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);
        assert!(matches!(
            rx.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Empty)
        ));
    }

    #[tokio::test]
    async fn non_evpn_mutations_rejected_on_read_only_listener() {
        let (tx, mut rx) = mpsc::channel(16);
        let svc = InjectionService::new(
            tx,
            AuthTier::SensitiveRead,
            Arc::new(InjectionLeases::new()),
        );

        let err = svc
            .delete_path(Request::new(proto::DeletePathRequest {
                prefix: "10.0.0.0".into(),
                prefix_length: 24,
                path_id: 0,
                allow_missing: false,
                owner: String::new(),
                override_owner: false,
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);

        let err = svc
            .add_flow_spec(Request::new(proto::AddFlowSpecRequest {
                afi_safi: proto::AddressFamily::Ipv4Flowspec as i32,
                components: Vec::new(),
                actions: Vec::new(),
                communities: Vec::new(),
                extended_communities: Vec::new(),
                ipv6_extended_communities: vec![],
                ..Default::default()
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);

        let err = svc
            .delete_flow_spec(Request::new(proto::DeleteFlowSpecRequest {
                afi_safi: proto::AddressFamily::Ipv4Flowspec as i32,
                components: Vec::new(),
                allow_missing: false,
                owner: String::new(),
                override_owner: false,
                ..Default::default()
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);

        assert!(matches!(
            rx.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Empty)
        ));
    }

    /// Every numeric operator the injection API accepts renders, in the
    /// read-back, as a value it accepts again with the same flags, so a
    /// listed `FlowSpec` key deletes unchanged.
    ///
    /// Break-to-red: rendering not-equal-or-equal as `?`, or rejecting the
    /// rendered `!=`, fails here.
    #[test]
    fn rendered_numeric_operators_parse_back_to_the_same_flags() {
        for (lt, gt, eq) in [
            (false, false, true),
            (true, false, false),
            (false, true, false),
            (true, false, true),
            (false, true, true),
            (true, true, false),
            (true, true, true),
        ] {
            let op = NumericMatch {
                end_of_list: true,
                and_bit: false,
                lt,
                gt,
                eq,
                value: 80,
            };
            let rendered = crate::rib_service::format_numeric_ops(std::slice::from_ref(&op));
            let parsed = parse_numeric_value(&rendered, "port", u16::MAX.into())
                .unwrap_or_else(|error| panic!("{rendered:?}: {error}"));
            assert_eq!(parsed, vec![op], "{rendered:?}");
        }
        assert_eq!(
            parse_numeric_value("!80", "port", u16::MAX.into())
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
    }

    #[test]
    fn parse_numeric_value_supports_multiple_terms() {
        let ops = parse_numeric_value(">=1024 & <=65535", "port", u16::MAX.into()).unwrap();
        assert_eq!(ops.len(), 2);
        assert!(!ops[0].and_bit);
        assert!(ops[0].gt);
        assert!(ops[0].eq);
        assert_eq!(ops[0].value, 1024);
        assert!(ops[1].and_bit);
        assert!(ops[1].lt);
        assert!(ops[1].eq);
        assert_eq!(ops[1].value, 65535);
        assert!(ops[1].end_of_list);
    }

    #[test]
    fn hex_masks_reject_signs_and_bound_parse_errors() {
        for mask in ["0x+1", "!0X+2/any", "0x", "0x10000"] {
            let err = parse_bitmask_value(mask, "tcp_flags").unwrap_err();
            assert_eq!(err.code(), tonic::Code::InvalidArgument);
        }
        let long = "z".repeat(8192);
        for mask in [
            format!("0x{long}"),
            format!("{long}/bad"),
            format!("{long},"),
        ] {
            let err = parse_bitmask_value(&mask, "tcp_flags").unwrap_err();
            assert!(err.message().starts_with("tcp_flags:"));
            assert!(err.message().len() < 128);
        }
        let ops = parse_bitmask_value("0XaBcd/any", "tcp_flags").unwrap();
        assert_eq!(ops[0].value, 0xabcd);
    }

    #[test]
    fn parse_bitmask_value_supports_multiple_terms() {
        let ops = parse_bitmask_value("0x02 & 0x04", "tcp_flags").unwrap();
        assert_eq!(ops.len(), 2);
        assert_eq!(ops[0].value, 0x0002);
        assert!(!ops[0].and_bit);
        assert_eq!(ops[1].value, 0x0004);
        assert!(ops[1].and_bit);
        assert!(ops[1].end_of_list);
    }

    #[test]
    fn parse_bitmask_value_supports_not_and_match_suffix() {
        let ops = parse_bitmask_value("!0x02/match", "fragment").unwrap();
        assert_eq!(ops.len(), 1);
        assert!(ops[0].not_bit);
        assert!(ops[0].match_bit);
        assert_eq!(ops[0].value, 0x0002);
    }

    #[test]
    fn bitmask_suffix_selects_the_wire_match_bit_per_term() {
        for (kind, mask) in [(9_u8, 0x12_u8), (12, 0x06)] {
            for (suffix, operator) in [("", 0x81), ("/match", 0x81), ("/any", 0x80)] {
                let component = proto::FlowSpecComponent {
                    r#type: kind.into(),
                    value: format!("{mask}{suffix}"),
                    ..Default::default()
                };
                let components = parse_flowspec_components(&[component], Afi::Ipv4).unwrap();
                let mut encoded = Vec::new();
                rustbgpd_wire::flowspec::try_encode_flowspec_nlri(
                    &[FlowSpecRule { components }],
                    &mut encoded,
                    Afi::Ipv4,
                )
                .unwrap();
                assert_eq!(encoded, [3, kind, operator, mask], "{suffix}");
            }
        }
    }

    #[test]
    fn bitmask_rejects_multiple_suffixes_and_identifies_the_term() {
        for term in [
            "0x12/any/match",
            "0x12/match/any",
            "!0x12/any/any",
            "18/match/match",
        ] {
            let err = parse_bitmask_value(&format!("0x04 & {term}"), "tcp_flags").unwrap_err();
            assert_eq!(err.code(), tonic::Code::InvalidArgument);
            assert!(err.message().contains("term 2"), "{err}");
        }
    }

    #[test]
    fn parse_flowspec_components_rejects_offset_on_non_prefix() {
        let err = parse_flowspec_components(
            &[proto::FlowSpecComponent {
                r#type: 3,
                prefix: String::new(),
                value: "6".into(),
                offset: 12,
            }],
            Afi::Ipv4,
        )
        .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("offset is only valid"));
    }

    #[test]
    fn parse_flowspec_prefix_rejects_ipv4_offset() {
        let err =
            parse_flowspec_prefix("192.0.2.0/24", Afi::Ipv4, "destination prefix", 4).unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("IPv6 FlowSpec"));
    }

    #[test]
    fn validate_flowspec_rule_encoded_len_rejects_oversized_rule() {
        let err = validate_flowspec_rule_encoded_len(&oversized_flowspec_rule(), Afi::Ipv4, false)
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("FlowSpec NLRI rule length"));
    }

    #[test]
    fn parse_rd_type0_ibgp() {
        let rd = parse_rd("65000:100").unwrap();
        assert_eq!(rd.rd_type(), 0);
        assert_eq!(rd.octets()[2..4], [0xFD, 0xE8]); // 65000 big-endian
        assert_eq!(rd.octets()[4..8], [0, 0, 0, 100]);
    }

    #[test]
    fn parse_rd_type1_ipv4() {
        let rd = parse_rd("10.0.0.1:100").unwrap();
        assert_eq!(rd.rd_type(), 1);
        assert_eq!(rd.octets()[2..6], [10, 0, 0, 1]);
        assert_eq!(rd.octets()[6..8], [0, 100]);
    }

    #[test]
    fn parse_rd_type2_asn32() {
        let rd = parse_rd("4200000000:100").unwrap();
        assert_eq!(rd.rd_type(), 2);
        // 4_200_000_000 = 0xFA56_EA00
        assert_eq!(rd.octets()[2..6], [0xFA, 0x56, 0xEA, 0x00]);
        assert_eq!(rd.octets()[6..8], [0, 100]);
    }

    #[test]
    fn parse_rd_rejects_malformed() {
        assert!(parse_rd("not-an-rd").is_err());
        assert!(parse_rd("65000").is_err());
        assert!(parse_rd("99999999999999:1").is_err()); // ASN > 32 bits
    }

    #[test]
    fn parse_mac_roundtrip() {
        let mac = parse_mac("aa:bb:cc:dd:ee:ff").unwrap();
        assert_eq!(mac.octets(), [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
    }

    #[test]
    fn parse_mac_rejects_malformed() {
        assert!(parse_mac("aa:bb:cc").is_err());
        assert!(parse_mac("aa:bb:cc:dd:ee:gg").is_err());
        // Same grammar as the configuration parser: exactly two hex
        // digits per octet, so short groups and signed groups (which
        // `u8::from_str_radix` would otherwise accept) are rejected.
        assert!(parse_mac("2:0:0:0:0:1").is_err());
        assert!(parse_mac("+2:+0:+0:+0:+0:+1").is_err());
        assert!(parse_mac("00f:00:00:00:00:01").is_err());
    }

    #[tokio::test]
    async fn raw_rd_round_trips_add_and_delete_evpn_route() {
        let rd = RouteDistinguisher([0, 2, 0, 0, 0xfd, 0xe8, 0, 100]);
        let (tx, mut rx) = mpsc::channel(2);
        let service =
            InjectionService::new(tx, AuthTier::OperatorOnly, Arc::new(InjectionLeases::new()));
        let actor = tokio::spawn(async move {
            let Some(RibUpdate::InjectEvpn { route, reply, .. }) = rx.recv().await else {
                panic!("expected injection");
            };
            let key = route.key();
            assert_eq!(rustbgpd_rib::event::evpn_key_rd(&key), Some(rd));
            let output = crate::rib_service::evpn_route_to_proto(&route);
            assert_eq!(output.rd, "0x00020000fde80064");
            reply.send(Ok(())).unwrap();
            let Some(RibUpdate::WithdrawEvpn {
                key: removed,
                reply,
                ..
            }) = rx.recv().await
            else {
                panic!("expected withdrawal");
            };
            assert_eq!(removed, key);
            reply.send(Ok(())).unwrap();
        });
        service
            .add_evpn_route(Request::new(proto::AddEvpnRouteRequest {
                route_type: 2,
                rd: "0X00020000FDE80064".into(),
                mac: "02:00:00:00:00:01".into(),
                label: 100,
                next_hop: "192.0.2.1".into(),
                ..Default::default()
            }))
            .await
            .unwrap();
        service
            .delete_evpn_route(Request::new(proto::DeleteEvpnRouteRequest {
                route_type: 2,
                rd: crate::route_distinguisher::format_rd(rd),
                mac: "02:00:00:00:00:01".into(),
                ..Default::default()
            }))
            .await
            .unwrap();
        actor.await.unwrap();
    }

    #[tokio::test]
    async fn add_evpn_type2_reaches_rib_channel() {
        let (tx, mut rx) = mpsc::channel::<RibUpdate>(16);
        let svc =
            InjectionService::new(tx, AuthTier::OperatorOnly, Arc::new(InjectionLeases::new()));

        // Drive the reply side: accept one InjectEvpn, reply Ok(()).
        let reply_task = tokio::spawn(async move {
            let update = rx.recv().await.expect("service should send one RibUpdate");
            match update {
                RibUpdate::InjectEvpn { route, reply, .. } => {
                    assert_eq!(route.route.route_type(), 2);
                    reply.send(Ok(())).ok();
                    Some(route.key())
                }
                _ => panic!("expected InjectEvpn"),
            }
        });

        let req = Request::new(proto::AddEvpnRouteRequest {
            route_type: 2,
            rd: "65000:100".into(),
            ethernet_tag: 0,
            mac: "02:00:00:aa:bb:cc".into(),
            ip: String::new(),
            label: 100,
            label2: 0,
            next_hop: "10.0.0.2".into(),
            route_targets: vec!["65000:200".into()],
            disable_vxlan_encap: false,
            prefix: String::new(),
            prefix_length: 0,
            router_mac: String::new(),
            gateway: String::new(),
        });
        svc.add_evpn_route(req).await.unwrap();
        let key = reply_task.await.unwrap().unwrap();
        // Round-trip the key's wire form to confirm field propagation.
        let EvpnRouteKey::MacIp { mac, .. } = key else {
            panic!("expected MacIp key");
        };
        assert_eq!(mac.0, [0x02, 0x00, 0x00, 0xAA, 0xBB, 0xCC]);
    }

    /// Regression: a controller that omits `disable_vxlan_encap` (proto3
    /// default-false) MUST get the RFC 8365 §5.1.2 VXLAN Encapsulation
    /// ext community attached. The earlier field name (`vxlan_encap`)
    /// inverted the semantics — proto3 default-false meant "no encap"
    /// for clients that didn't know to set it, silently breaking VXLAN
    /// fabrics. The rename to `disable_vxlan_encap` aligns proto3
    /// default-false with the operationally-correct behavior.
    #[tokio::test]
    async fn add_evpn_default_request_attaches_vxlan_encap_community() {
        let (tx, mut rx) = mpsc::channel::<RibUpdate>(16);
        let svc =
            InjectionService::new(tx, AuthTier::OperatorOnly, Arc::new(InjectionLeases::new()));

        let reply_task = tokio::spawn(async move {
            let update = rx.recv().await.expect("service should send one RibUpdate");
            match update {
                RibUpdate::InjectEvpn { route, reply, .. } => {
                    reply.send(Ok(())).ok();
                    route
                }
                _ => panic!("expected InjectEvpn"),
            }
        });

        // disable_vxlan_encap left at its proto3 default (false) — same
        // shape any non-CLI gRPC client would produce by omitting the
        // field. The fix means the default attaches the encap community.
        let req = Request::new(proto::AddEvpnRouteRequest {
            route_type: 2,
            rd: "65000:100".into(),
            ethernet_tag: 0,
            mac: "02:00:00:aa:bb:cc".into(),
            ip: String::new(),
            label: 100,
            label2: 0,
            next_hop: "10.0.0.2".into(),
            route_targets: vec![],
            disable_vxlan_encap: false,
            prefix: String::new(),
            prefix_length: 0,
            router_mac: String::new(),
            gateway: String::new(),
        });
        svc.add_evpn_route(req).await.unwrap();
        let route = reply_task.await.unwrap();

        let has_vxlan_encap = route.attributes.iter().any(|a| {
            if let PathAttribute::ExtendedCommunities(ecs) = a {
                ecs.iter().any(|ec| ec.as_bgp_encapsulation() == Some(8))
            } else {
                false
            }
        });
        assert!(
            has_vxlan_encap,
            "default-constructed AddEvpnRouteRequest must yield a route \
             carrying the RFC 8365 VXLAN encap ext community"
        );
    }

    /// Regression: setting `disable_vxlan_encap = true` actually
    /// suppresses the community.
    #[tokio::test]
    async fn add_evpn_disable_vxlan_encap_suppresses_community() {
        let (tx, mut rx) = mpsc::channel::<RibUpdate>(16);
        let svc =
            InjectionService::new(tx, AuthTier::OperatorOnly, Arc::new(InjectionLeases::new()));

        let reply_task = tokio::spawn(async move {
            let update = rx.recv().await.expect("service should send one RibUpdate");
            match update {
                RibUpdate::InjectEvpn { route, reply, .. } => {
                    reply.send(Ok(())).ok();
                    route
                }
                _ => panic!("expected InjectEvpn"),
            }
        });

        let req = Request::new(proto::AddEvpnRouteRequest {
            route_type: 2,
            rd: "65000:100".into(),
            ethernet_tag: 0,
            mac: "02:00:00:aa:bb:cc".into(),
            ip: String::new(),
            label: 100,
            label2: 0,
            next_hop: "10.0.0.2".into(),
            route_targets: vec![],
            disable_vxlan_encap: true,
            prefix: String::new(),
            prefix_length: 0,
            router_mac: String::new(),
            gateway: String::new(),
        });
        svc.add_evpn_route(req).await.unwrap();
        let route = reply_task.await.unwrap();

        let has_vxlan_encap = route.attributes.iter().any(|a| {
            if let PathAttribute::ExtendedCommunities(ecs) = a {
                ecs.iter().any(|ec| ec.as_bgp_encapsulation() == Some(8))
            } else {
                false
            }
        });
        assert!(
            !has_vxlan_encap,
            "disable_vxlan_encap=true must suppress the encap community"
        );
    }

    #[tokio::test]
    async fn add_evpn_type2_rejects_zero_vni() {
        let svc = make_service();
        let req = Request::new(proto::AddEvpnRouteRequest {
            route_type: 2,
            rd: "65000:100".into(),
            ethernet_tag: 0,
            mac: "aa:bb:cc:dd:ee:ff".into(),
            ip: String::new(),
            label: 0,
            label2: 0,
            next_hop: "10.0.0.2".into(),
            route_targets: vec![],
            disable_vxlan_encap: false,
            prefix: String::new(),
            prefix_length: 0,
            router_mac: String::new(),
            gateway: String::new(),
        });
        let err = svc.add_evpn_route(req).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("VNI"));
    }

    #[tokio::test]
    async fn add_evpn_rejects_type5_only_fields_on_type2_and_type3() {
        let svc = make_service();

        let type2_with_prefix = Request::new(proto::AddEvpnRouteRequest {
            route_type: 2,
            rd: "65000:100".into(),
            ethernet_tag: 0,
            mac: "02:00:00:aa:bb:cc".into(),
            ip: String::new(),
            label: 100,
            label2: 0,
            next_hop: "10.0.0.2".into(),
            route_targets: vec![],
            disable_vxlan_encap: false,
            prefix: "10.50.0.0".into(),
            prefix_length: 24,
            router_mac: String::new(),
            gateway: String::new(),
        });
        let err = svc.add_evpn_route(type2_with_prefix).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("prefix"));

        let type2_with_router_mac = Request::new(proto::AddEvpnRouteRequest {
            route_type: 2,
            rd: "65000:100".into(),
            ethernet_tag: 0,
            mac: "02:00:00:aa:bb:cc".into(),
            ip: String::new(),
            label: 100,
            label2: 0,
            next_hop: "10.0.0.2".into(),
            route_targets: vec![],
            disable_vxlan_encap: false,
            prefix: String::new(),
            prefix_length: 0,
            router_mac: "02:00:00:00:50:00".into(),
            gateway: String::new(),
        });
        let err = svc.add_evpn_route(type2_with_router_mac).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("router_mac"));

        let type2_with_gateway = Request::new(proto::AddEvpnRouteRequest {
            route_type: 2,
            rd: "65000:100".into(),
            ethernet_tag: 0,
            mac: "02:00:00:aa:bb:cc".into(),
            ip: String::new(),
            label: 100,
            label2: 0,
            next_hop: "10.0.0.2".into(),
            route_targets: vec![],
            disable_vxlan_encap: false,
            prefix: String::new(),
            prefix_length: 0,
            router_mac: String::new(),
            gateway: "192.0.2.10".into(),
        });
        let err = svc.add_evpn_route(type2_with_gateway).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("gateway"));

        let type3_with_prefix = Request::new(proto::AddEvpnRouteRequest {
            route_type: 3,
            rd: "65000:300".into(),
            ethernet_tag: 0,
            mac: String::new(),
            ip: "10.0.0.3".into(),
            label: 0,
            label2: 0,
            next_hop: "10.0.0.3".into(),
            route_targets: vec![],
            disable_vxlan_encap: false,
            prefix: "10.50.0.0".into(),
            prefix_length: 24,
            router_mac: String::new(),
            gateway: String::new(),
        });
        let err = svc.add_evpn_route(type3_with_prefix).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("prefix"));
    }

    #[tokio::test]
    async fn add_evpn_type5_reaches_rib_channel() {
        let (tx, mut rx) = mpsc::channel::<RibUpdate>(16);
        let svc =
            InjectionService::new(tx, AuthTier::OperatorOnly, Arc::new(InjectionLeases::new()));

        let reply_task = tokio::spawn(async move {
            let update = rx.recv().await.expect("service should send one RibUpdate");
            match update {
                RibUpdate::InjectEvpn { route, reply, .. } => {
                    assert_eq!(route.route.route_type(), 5);
                    reply.send(Ok(())).ok();
                    route
                }
                _ => panic!("expected InjectEvpn"),
            }
        });

        let req = Request::new(proto::AddEvpnRouteRequest {
            route_type: 5,
            rd: "65000:5000".into(),
            ethernet_tag: 0,
            mac: String::new(),
            ip: String::new(),
            label: 5000,
            label2: 0,
            next_hop: "192.0.2.10".into(),
            route_targets: vec!["65000:5000".into()],
            disable_vxlan_encap: false,
            prefix: "10.50.0.0".into(),
            prefix_length: 24,
            router_mac: "02:00:00:00:50:00".into(),
            gateway: String::new(),
        });
        svc.add_evpn_route(req).await.unwrap();
        let route = reply_task.await.unwrap();

        assert_eq!(route.next_hop, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)));
        let EvpnRoute::IpPrefix(t5) = route.route else {
            panic!("expected Type 5 IP Prefix route");
        };
        assert_eq!(t5.ethernet_tag, EthernetTagId(0));
        assert_eq!(t5.label.value(), 5000);
        assert_eq!(t5.gateway, IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        assert!(
            matches!(t5.prefix, EvpnIpPrefixValue::V4(p) if p.addr == Ipv4Addr::new(10, 50, 0, 0) && p.len == 24)
        );

        let ext_comms: Vec<ExtendedCommunity> = route
            .attributes
            .iter()
            .filter_map(|a| match a {
                PathAttribute::ExtendedCommunities(ecs) => Some(ecs.as_slice()),
                _ => None,
            })
            .flatten()
            .copied()
            .collect();
        assert!(
            ext_comms
                .iter()
                .any(|ec| ec.as_bgp_encapsulation() == Some(8)),
            "Type 5 VXLAN injection should keep the default encap community"
        );
        assert!(
            ext_comms
                .iter()
                .any(|ec| ec.as_router_mac() == Some([0x02, 0, 0, 0, 0x50, 0])),
            "Type 5 VXLAN injection should attach Router MAC"
        );
        assert!(
            ext_comms
                .iter()
                .any(|ec| *ec == parse_route_target("65000:5000").unwrap()),
            "Type 5 injection should attach requested route targets"
        );
    }

    #[tokio::test]
    async fn add_evpn_type5_overlay_gateway_reaches_rib_channel() {
        let (tx, mut rx) = mpsc::channel::<RibUpdate>(16);
        let svc =
            InjectionService::new(tx, AuthTier::OperatorOnly, Arc::new(InjectionLeases::new()));

        let reply_task = tokio::spawn(async move {
            let update = rx.recv().await.expect("service should send one RibUpdate");
            match update {
                RibUpdate::InjectEvpn { route, reply, .. } => {
                    assert_eq!(route.route.route_type(), 5);
                    reply.send(Ok(())).ok();
                    route
                }
                _ => panic!("expected InjectEvpn"),
            }
        });

        let req = Request::new(proto::AddEvpnRouteRequest {
            route_type: 5,
            rd: "65000:5000".into(),
            ethernet_tag: 0,
            mac: String::new(),
            ip: String::new(),
            label: 5000,
            label2: 0,
            next_hop: "192.0.2.10".into(),
            route_targets: vec!["65000:5000".into()],
            disable_vxlan_encap: false,
            prefix: "10.50.0.0".into(),
            prefix_length: 24,
            router_mac: "02:00:00:00:50:00".into(),
            gateway: "192.0.2.254".into(),
        });
        svc.add_evpn_route(req).await.unwrap();
        let route = reply_task.await.unwrap();

        let EvpnRoute::IpPrefix(t5) = route.route else {
            panic!("expected Type 5 IP Prefix route");
        };
        assert_eq!(t5.esi, EthernetSegmentIdentifier::ZERO);
        assert_eq!(t5.ethernet_tag, EthernetTagId(0));
        assert_eq!(t5.label.value(), 5000);
        assert_eq!(t5.gateway, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 254)));
        assert!(
            matches!(t5.prefix, EvpnIpPrefixValue::V4(p) if p.addr == Ipv4Addr::new(10, 50, 0, 0) && p.len == 24)
        );
    }

    #[tokio::test]
    async fn add_evpn_type5_ipv6_reaches_rib_channel() {
        let (tx, mut rx) = mpsc::channel::<RibUpdate>(16);
        let svc =
            InjectionService::new(tx, AuthTier::OperatorOnly, Arc::new(InjectionLeases::new()));

        let reply_task = tokio::spawn(async move {
            let update = rx.recv().await.expect("service should send one RibUpdate");
            match update {
                RibUpdate::InjectEvpn { route, reply, .. } => {
                    assert_eq!(route.route.route_type(), 5);
                    reply.send(Ok(())).ok();
                    route
                }
                _ => panic!("expected InjectEvpn"),
            }
        });

        let req = Request::new(proto::AddEvpnRouteRequest {
            route_type: 5,
            rd: "65000:5000".into(),
            ethernet_tag: 0,
            mac: String::new(),
            ip: String::new(),
            label: 5000,
            label2: 0,
            next_hop: "2001:db8::10".into(),
            route_targets: vec!["65000:5000".into()],
            disable_vxlan_encap: false,
            prefix: "2001:db8:50::".into(),
            prefix_length: 48,
            router_mac: "02:00:00:00:50:00".into(),
            gateway: String::new(),
        });
        svc.add_evpn_route(req).await.unwrap();
        let route = reply_task.await.unwrap();

        assert_eq!(route.next_hop, IpAddr::V6("2001:db8::10".parse().unwrap()));
        let EvpnRoute::IpPrefix(t5) = route.route else {
            panic!("expected Type 5 IP Prefix route");
        };
        assert_eq!(t5.gateway, IpAddr::V6(Ipv6Addr::UNSPECIFIED));
        assert!(
            matches!(t5.prefix, EvpnIpPrefixValue::V6(p) if p.addr == "2001:db8:50::".parse::<Ipv6Addr>().unwrap() && p.len == 48)
        );
    }

    #[tokio::test]
    async fn add_evpn_type5_requires_router_mac_for_vxlan() {
        let svc = make_service();
        let req = Request::new(proto::AddEvpnRouteRequest {
            route_type: 5,
            rd: "65000:5000".into(),
            ethernet_tag: 0,
            mac: String::new(),
            ip: String::new(),
            label: 5000,
            label2: 0,
            next_hop: "192.0.2.10".into(),
            route_targets: vec!["65000:5000".into()],
            disable_vxlan_encap: false,
            prefix: "10.50.0.0".into(),
            prefix_length: 24,
            router_mac: String::new(),
            gateway: String::new(),
        });
        let err = svc.add_evpn_route(req).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("router_mac"));
    }

    #[tokio::test]
    async fn add_evpn_type5_rejects_router_mac_without_vxlan() {
        let svc = make_service();
        let req = Request::new(proto::AddEvpnRouteRequest {
            route_type: 5,
            rd: "65000:5000".into(),
            ethernet_tag: 0,
            mac: String::new(),
            ip: String::new(),
            label: 5000,
            label2: 0,
            next_hop: "192.0.2.10".into(),
            route_targets: vec!["65000:5000".into()],
            disable_vxlan_encap: true,
            prefix: "10.50.0.0".into(),
            prefix_length: 24,
            router_mac: "02:00:00:00:50:00".into(),
            gateway: String::new(),
        });
        let err = svc.add_evpn_route(req).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("disable_vxlan_encap"));
    }

    #[tokio::test]
    async fn add_evpn_type5_rejects_nonzero_ethernet_tag() {
        let svc = make_service();
        let req = Request::new(proto::AddEvpnRouteRequest {
            route_type: 5,
            rd: "65000:5000".into(),
            ethernet_tag: 100,
            mac: String::new(),
            ip: String::new(),
            label: 5000,
            label2: 0,
            next_hop: "192.0.2.10".into(),
            route_targets: vec!["65000:5000".into()],
            disable_vxlan_encap: false,
            prefix: "10.50.0.0".into(),
            prefix_length: 24,
            router_mac: "02:00:00:00:50:00".into(),
            gateway: String::new(),
        });
        let err = svc.add_evpn_route(req).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("ethernet_tag"));
    }

    #[tokio::test]
    async fn add_evpn_type5_rejects_zero_l3vni() {
        let svc = make_service();
        let req = Request::new(proto::AddEvpnRouteRequest {
            route_type: 5,
            rd: "65000:5000".into(),
            ethernet_tag: 0,
            mac: String::new(),
            ip: String::new(),
            label: 0,
            label2: 0,
            next_hop: "192.0.2.10".into(),
            route_targets: vec!["65000:5000".into()],
            disable_vxlan_encap: false,
            prefix: "10.50.0.0".into(),
            prefix_length: 24,
            router_mac: "02:00:00:00:50:00".into(),
            gateway: String::new(),
        });
        let err = svc.add_evpn_route(req).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("L3VNI"));
    }

    #[tokio::test]
    async fn add_evpn_type5_rejects_prefix_next_hop_family_mismatch() {
        let svc = make_service();
        let req = Request::new(proto::AddEvpnRouteRequest {
            route_type: 5,
            rd: "65000:5000".into(),
            ethernet_tag: 0,
            mac: String::new(),
            ip: String::new(),
            label: 5000,
            label2: 0,
            next_hop: "2001:db8::1".into(),
            route_targets: vec!["65000:5000".into()],
            disable_vxlan_encap: false,
            prefix: "10.50.0.0".into(),
            prefix_length: 24,
            router_mac: "02:00:00:00:50:00".into(),
            gateway: String::new(),
        });
        let err = svc.add_evpn_route(req).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("same IP family"));
    }

    #[tokio::test]
    async fn add_evpn_type5_rejects_gateway_family_mismatch() {
        let svc = make_service();
        let req = Request::new(proto::AddEvpnRouteRequest {
            route_type: 5,
            rd: "65000:5000".into(),
            ethernet_tag: 0,
            mac: String::new(),
            ip: String::new(),
            label: 5000,
            label2: 0,
            next_hop: "192.0.2.10".into(),
            route_targets: vec!["65000:5000".into()],
            disable_vxlan_encap: false,
            prefix: "10.50.0.0".into(),
            prefix_length: 24,
            router_mac: "02:00:00:00:50:00".into(),
            gateway: "2001:db8::1".into(),
        });
        let err = svc.add_evpn_route(req).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("gateway and prefix"));
    }

    #[tokio::test]
    async fn add_evpn_type5_rejects_explicit_zero_gateway() {
        let svc = make_service();
        let req = Request::new(proto::AddEvpnRouteRequest {
            route_type: 5,
            rd: "65000:5000".into(),
            ethernet_tag: 0,
            mac: String::new(),
            ip: String::new(),
            label: 5000,
            label2: 0,
            next_hop: "192.0.2.10".into(),
            route_targets: vec!["65000:5000".into()],
            disable_vxlan_encap: false,
            prefix: "10.50.0.0".into(),
            prefix_length: 24,
            router_mac: "02:00:00:00:50:00".into(),
            gateway: "0.0.0.0".into(),
        });
        let err = svc.add_evpn_route(req).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("omit gateway"));
    }

    #[tokio::test]
    async fn add_evpn_type5_rejects_multicast_gateway() {
        let svc = make_service();
        let req = Request::new(proto::AddEvpnRouteRequest {
            route_type: 5,
            rd: "65000:5000".into(),
            ethernet_tag: 0,
            mac: String::new(),
            ip: String::new(),
            label: 5000,
            label2: 0,
            next_hop: "192.0.2.10".into(),
            route_targets: vec!["65000:5000".into()],
            disable_vxlan_encap: false,
            prefix: "10.50.0.0".into(),
            prefix_length: 24,
            router_mac: "02:00:00:00:50:00".into(),
            gateway: "224.0.0.1".into(),
        });
        let err = svc.add_evpn_route(req).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("unicast"));
    }

    #[tokio::test]
    async fn add_evpn_type5_rejects_broadcast_gateway() {
        let svc = make_service();
        let req = Request::new(proto::AddEvpnRouteRequest {
            route_type: 5,
            rd: "65000:5000".into(),
            ethernet_tag: 0,
            mac: String::new(),
            ip: String::new(),
            label: 5000,
            label2: 0,
            next_hop: "192.0.2.10".into(),
            route_targets: vec!["65000:5000".into()],
            disable_vxlan_encap: false,
            prefix: "10.50.0.0".into(),
            prefix_length: 24,
            router_mac: "02:00:00:00:50:00".into(),
            gateway: "255.255.255.255".into(),
        });
        let err = svc.add_evpn_route(req).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("unicast"));
    }

    #[tokio::test]
    async fn delete_evpn_type5_reaches_rib_channel() {
        let (tx, mut rx) = mpsc::channel::<RibUpdate>(16);
        let svc =
            InjectionService::new(tx, AuthTier::OperatorOnly, Arc::new(InjectionLeases::new()));

        let reply_task = tokio::spawn(async move {
            let update = rx.recv().await.expect("service should send one RibUpdate");
            match update {
                RibUpdate::WithdrawEvpn { key, reply, .. } => {
                    reply.send(Ok(())).ok();
                    key
                }
                _ => panic!("expected WithdrawEvpn"),
            }
        });

        let req = Request::new(proto::DeleteEvpnRouteRequest {
            route_type: 5,
            rd: "65000:5000".into(),
            ethernet_tag: 0,
            mac: String::new(),
            ip: String::new(),
            prefix: "10.50.0.0".into(),
            prefix_length: 24,
        });
        svc.delete_evpn_route(req).await.unwrap();
        let key = reply_task.await.unwrap();
        assert!(matches!(
            key,
            EvpnRouteKey::IpPrefix {
                ethernet_tag: EthernetTagId(0),
                prefix: EvpnIpPrefixValue::V4(p),
                ..
            } if p.addr == Ipv4Addr::new(10, 50, 0, 0) && p.len == 24
        ));
    }

    #[tokio::test]
    async fn delete_evpn_type5_rejects_nonzero_ethernet_tag() {
        let svc = make_service();
        let req = Request::new(proto::DeleteEvpnRouteRequest {
            route_type: 5,
            rd: "65000:5000".into(),
            ethernet_tag: 100,
            mac: String::new(),
            ip: String::new(),
            prefix: "10.50.0.0".into(),
            prefix_length: 24,
        });
        let err = svc.delete_evpn_route(req).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("ethernet_tag"));
    }

    #[tokio::test]
    async fn delete_evpn_rejects_cross_type_key_fields() {
        let svc = make_service();

        let type2_with_prefix = Request::new(proto::DeleteEvpnRouteRequest {
            route_type: 2,
            rd: "65000:100".into(),
            ethernet_tag: 0,
            mac: "02:00:00:aa:bb:cc".into(),
            ip: String::new(),
            prefix: "10.50.0.0".into(),
            prefix_length: 24,
        });
        let err = svc.delete_evpn_route(type2_with_prefix).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("prefix"));

        let type3_with_mac = Request::new(proto::DeleteEvpnRouteRequest {
            route_type: 3,
            rd: "65000:100".into(),
            ethernet_tag: 0,
            mac: "02:00:00:aa:bb:cc".into(),
            ip: "192.0.2.10".into(),
            prefix: String::new(),
            prefix_length: 0,
        });
        let err = svc.delete_evpn_route(type3_with_mac).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("mac"));

        let type5_with_ip = Request::new(proto::DeleteEvpnRouteRequest {
            route_type: 5,
            rd: "65000:5000".into(),
            ethernet_tag: 0,
            mac: String::new(),
            ip: "192.0.2.10".into(),
            prefix: "10.50.0.0".into(),
            prefix_length: 24,
        });
        let err = svc.delete_evpn_route(type5_with_ip).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("ip"));
    }

    #[tokio::test]
    async fn add_evpn_rejects_unsupported_route_type() {
        let svc = make_service();
        let req = Request::new(proto::AddEvpnRouteRequest {
            route_type: 4,
            rd: "65000:100".into(),
            ethernet_tag: 0,
            mac: String::new(),
            ip: String::new(),
            label: 0,
            label2: 0,
            next_hop: "10.0.0.2".into(),
            route_targets: vec![],
            disable_vxlan_encap: false,
            prefix: String::new(),
            prefix_length: 0,
            router_mac: String::new(),
            gateway: String::new(),
        });
        let err = svc.add_evpn_route(req).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    #[tokio::test]
    async fn add_evpn_rejected_on_read_only_listener() {
        let (tx, _rx) = mpsc::channel(16);
        let svc = InjectionService::new(
            tx,
            AuthTier::SensitiveRead,
            Arc::new(InjectionLeases::new()),
        );
        let req = Request::new(proto::AddEvpnRouteRequest {
            route_type: 2,
            rd: "65000:100".into(),
            ethernet_tag: 0,
            mac: "aa:bb:cc:dd:ee:ff".into(),
            ip: String::new(),
            label: 100,
            label2: 0,
            next_hop: "10.0.0.2".into(),
            route_targets: vec![],
            disable_vxlan_encap: false,
            prefix: String::new(),
            prefix_length: 0,
            router_mac: String::new(),
            gateway: String::new(),
        });
        let err = svc.add_evpn_route(req).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);
    }

    #[tokio::test]
    async fn delete_evpn_rejected_on_read_only_listener() {
        let (tx, mut rx) = mpsc::channel(16);
        let svc = InjectionService::new(
            tx,
            AuthTier::SensitiveRead,
            Arc::new(InjectionLeases::new()),
        );
        let req = Request::new(proto::DeleteEvpnRouteRequest {
            route_type: 2,
            rd: "65000:100".into(),
            ethernet_tag: 0,
            mac: "aa:bb:cc:dd:ee:ff".into(),
            ip: String::new(),
            prefix: String::new(),
            prefix_length: 0,
        });
        let err = svc.delete_evpn_route(req).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);
        assert!(matches!(
            rx.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Empty)
        ));
    }

    pub(super) fn flowspec_rate(rate: f32) -> proto::FlowSpecAction {
        proto::FlowSpecAction {
            action: Some(proto::flow_spec_action::Action::TrafficRate(
                proto::FlowSpecTrafficRate { rate },
            )),
        }
    }

    pub(super) fn flowspec_rule_components() -> Vec<proto::FlowSpecComponent> {
        vec![
            proto::FlowSpecComponent {
                r#type: 1,
                prefix: "203.0.113.0/24".into(),
                value: String::new(),
                offset: 0,
            },
            proto::FlowSpecComponent {
                r#type: 4,
                prefix: String::new(),
                value: "=80".into(),
                offset: 0,
            },
        ]
    }

    async fn add_rate(svc: &InjectionService, rate: f32) -> proto::FlowSpecInjectOutcome {
        let response = svc
            .add_flow_spec(Request::new(proto::AddFlowSpecRequest {
                rd: String::new(),
                route_targets: Vec::new(),
                afi_safi: proto::AddressFamily::Ipv4Flowspec as i32,
                components: flowspec_rule_components(),
                actions: vec![flowspec_rate(rate)],
                communities: vec![],
                extended_communities: vec![],
                ipv6_extended_communities: vec![],
            }))
            .await
            .expect("add accepted")
            .into_inner();
        response.outcome()
    }

    async fn delete_rule(
        svc: &InjectionService,
        allow_missing: bool,
    ) -> Result<proto::DeleteFlowSpecResponse, Status> {
        svc.delete_flow_spec(Request::new(proto::DeleteFlowSpecRequest {
            rd: String::new(),
            afi_safi: proto::AddressFamily::Ipv4Flowspec as i32,
            components: flowspec_rule_components(),
            allow_missing,
            owner: String::new(),
            override_owner: false,
        }))
        .await
        .map(Response::into_inner)
    }

    fn rate_ec(rate: f32) -> Vec<ExtendedCommunity> {
        vec![flowspec_action_to_ec(&flowspec_rate(rate), 0).unwrap()]
    }

    /// A read service holding a one-peer managed roster, as the daemon's
    /// does. Keep the publisher alive: dropping it closes the roster.
    pub(super) fn rib_service_with_roster(
        rib_tx: mpsc::Sender<RibUpdate>,
    ) -> (
        crate::rib_service::RibService,
        crate::import_roster::ImportRosterPublisher,
    ) {
        use crate::import_roster::test_support::{peer, publisher};
        let roster = publisher(
            vec![peer("10.0.0.1", tokio::sync::watch::channel(None).1)],
            Vec::new(),
        );
        let mut known = crate::actor_read::mock_known_peer_queries(
            "10.0.0.1".parse().unwrap(),
            "10.0.0.2".parse().unwrap(),
        );
        known.roster = Some(roster.reader());
        let rib = crate::rib_service::RibService::new(rib_tx).with_known_peer_queries(known);
        (rib, roster)
    }

    async fn list_local_flowspec(
        rib: &crate::rib_service::RibService,
    ) -> proto::ListFlowSpecResponse {
        use proto::rib_service_server::RibService as _;
        rib.list_flow_spec_routes(Request::new(proto::ListFlowSpecRequest {
            afi_safi: 0,
            received_peer_address: "0.0.0.0".into(),
            advertised_peer_address: String::new(),
            ..Default::default()
        }))
        .await
        .unwrap()
        .into_inner()
    }

    /// Delete present, missing by default, missing with `allow_missing`, and
    /// present with `allow_missing`; leaves no local rule behind.
    async fn assert_delete_outcomes(svc: &InjectionService) {
        assert_eq!(
            delete_rule(svc, false).await.unwrap().outcome(),
            proto::FlowSpecDeleteOutcome::Deleted
        );
        assert_eq!(
            delete_rule(svc, false).await.unwrap_err().code(),
            tonic::Code::NotFound
        );
        assert_eq!(
            delete_rule(svc, true).await.unwrap().outcome(),
            proto::FlowSpecDeleteOutcome::NotPresent
        );
        assert_eq!(
            add_rate(svc, 0.0).await,
            proto::FlowSpecInjectOutcome::Created
        );
        assert_eq!(
            delete_rule(svc, true).await.unwrap().outcome(),
            proto::FlowSpecDeleteOutcome::Deleted
        );
    }

    /// The controller contract against a real RIB: add reports created /
    /// replaced / unchanged from the local Adj-RIB-In, a received rule that
    /// out-selects the local one does not mask a real replacement, the
    /// 0.0.0.0 received view lists exactly the injected rules, and a missing
    /// delete is `NOT_FOUND` unless `allow_missing` is set. The read service
    /// holds a managed-peer roster, as the daemon's does: `0.0.0.0` names the
    /// synthetic local peer, which no roster lists.
    #[tokio::test]
    async fn flowspec_injection_reports_local_outcomes_and_reconciles() {
        use proto::rib_service_server::RibService as _;

        let (rib_tx, rib_rx) = mpsc::channel(64);
        let manager = rustbgpd_rib::RibManager::new(
            rib_rx,
            mpsc::channel(1).1,
            None,
            None,
            rustbgpd_telemetry::BgpMetrics::new(),
        );
        let manager_task = tokio::spawn(manager.run());
        let svc = InjectionService::new(
            rib_tx.clone(),
            AuthTier::OperatorOnly,
            Arc::new(InjectionLeases::new()),
        );
        let (rib, _roster) = rib_service_with_roster(rib_tx.clone());

        assert_eq!(
            add_rate(&svc, 0.0).await,
            proto::FlowSpecInjectOutcome::Created
        );
        assert_eq!(
            add_rate(&svc, 0.0).await,
            proto::FlowSpecInjectOutcome::Unchanged
        );
        assert_eq!(
            add_rate(&svc, 1000.0).await,
            proto::FlowSpecInjectOutcome::Replaced
        );

        // A received rule with the same key and a higher LOCAL_PREF now owns
        // Loc-RIB, so a local replacement no longer changes selection.
        let components = parse_flowspec_components(&flowspec_rule_components(), Afi::Ipv4)
            .expect("valid test rule");
        let source = receive_flowspec(&rib_tx, FlowSpecRule { components }).await;
        assert_eq!(
            add_rate(&svc, 2000.0).await,
            proto::FlowSpecInjectOutcome::Replaced
        );
        assert_eq!(
            add_rate(&svc, 2000.0).await,
            proto::FlowSpecInjectOutcome::Unchanged
        );

        let selected = rib
            .list_flow_spec_routes(Request::new(proto::ListFlowSpecRequest::default()))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(selected.routes.len(), 1);
        assert_eq!(selected.routes[0].peer_address, source.to_string());
        assert_eq!(selected.routes[0].actions, vec![flowspec_rate(5000.0)]);

        let local = list_local_flowspec(&rib).await;
        assert!(local.received_view);
        assert_eq!(local.received_routes.len(), 1, "{local:?}");
        let row = &local.received_routes[0];
        assert!(!row.selected, "the received rule out-selects the local one");
        let route = row.route.as_ref().unwrap();
        assert_eq!(route.peer_address, "0.0.0.0");
        assert_eq!(route.actions, vec![flowspec_rate(2000.0)]);
        assert_eq!(
            row.validation,
            proto::FlowSpecValidationStatus::Disabled as i32
        );

        assert_delete_outcomes(&svc).await;
        let local = list_local_flowspec(&rib).await;
        assert!(local.received_view);
        assert_eq!(local.received_routes.len(), 0);
        let after = rib
            .list_flow_spec_routes(Request::new(proto::ListFlowSpecRequest::default()))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            after.routes, selected.routes,
            "the received winner survives"
        );

        drop((svc, rib, rib_tx));
        manager_task.await.unwrap();
    }

    async fn receive_flowspec(rib_tx: &mpsc::Sender<RibUpdate>, rule: FlowSpecRule) -> PeerId {
        let source = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let (outbound_tx, _outbound_rx) = mpsc::channel(1);
        rib_tx
            .send(RibUpdate::PeerUp {
                supersedes: None,
                peer: source,
                session_id: 0,
                peer_asn: 65001,
                peer_router_id: Ipv4Addr::UNSPECIFIED,
                outbound_tx,
                export_policy: None,
                sendable_families: vec![],
                is_ebgp: false,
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
        rib_tx
            .send(RibUpdate::RoutesReceived {
                session_id: 0,
                peer: source,
                announced: vec![],
                withdrawn: vec![],
                flowspec_announced: vec![FlowSpecRoute {
                    rule,
                    afi: Afi::Ipv4,
                    rd: None,
                    peer: source,
                    attributes: AttrSet::new(vec![
                        PathAttribute::Origin(Origin::Igp),
                        PathAttribute::AsPath(AsPath { segments: vec![] }),
                        PathAttribute::LocalPref(200),
                        PathAttribute::ExtendedCommunities(rate_ec(5000.0)),
                    ]),
                    received_at: std::time::Instant::now(),
                    origin_type: RouteOrigin::Ibgp,
                    peer_router_id: Ipv4Addr::new(10, 0, 0, 1),
                    is_stale: false,
                    is_llgr_stale: false,
                    path_id: 0,
                    received_as_path: None,
                }],
                flowspec_withdrawn: vec![],
                evpn_announced: vec![],
                evpn_withdrawn: vec![],
                validated_with: None,
            })
            .await
            .unwrap();
        source
    }

    #[tokio::test]
    async fn received_bitmasks_keep_their_nlri_when_listed_and_added() {
        use proto::rib_service_server::RibService as _;
        use rustbgpd_wire::flowspec::{decode_flowspec_nlri, try_encode_flowspec_nlri};

        for nlri in [
            &[3, 9, 0x80, 0x12][..],
            &[3, 9, 0x82, 0x12],
            &[3, 12, 0x80, 0x06],
            &[3, 12, 0x82, 0x06],
            // Any SYN/ACK and not all FIN/RST, or either PSH/URG.
            &[7, 9, 0, 0x12, 0x43, 0x05, 0x80, 0x28],
        ] {
            let rig = GuardedRig::start();
            let rule = decode_flowspec_nlri(nlri, Afi::Ipv4).unwrap().remove(0);
            let source = receive_flowspec(&rig.rib_tx, rule).await;
            let (rib, _roster) = rib_service_with_roster(rig.rib_tx.clone());
            let mut listed = rib
                .list_flow_spec_routes(Request::new(proto::ListFlowSpecRequest {
                    received_peer_address: source.to_string(),
                    ..Default::default()
                }))
                .await
                .unwrap()
                .into_inner();
            let row = listed.received_routes.remove(0).route.unwrap();
            rig.svc
                .add_flow_spec(Request::new(proto::AddFlowSpecRequest {
                    afi_safi: row.afi_safi,
                    components: row.components,
                    actions: row.actions,
                    ..Default::default()
                }))
                .await
                .unwrap();

            // Inspect the injected candidate, not the still-selected peer rule.
            let (reply, rx) = oneshot::channel();
            rig.rib_tx
                .send(RibUpdate::QueryReceivedFlowSpecRoutes {
                    peer: PeerId::from_addr(LOCAL_PEER),
                    filter: None,
                    reply,
                })
                .await
                .unwrap();
            let local = rx.await.unwrap().routes;
            let mut encoded = Vec::new();
            try_encode_flowspec_nlri(
                std::slice::from_ref(&local[0].route.rule),
                &mut encoded,
                Afi::Ipv4,
            )
            .unwrap();
            assert_eq!(encoded, nlri);
            drop(rib);
            rig.stop().await;
        }
    }

    async fn add_port_rule(svc: &InjectionService, family: proto::AddressFamily, port: u32) {
        let vpn = family == proto::AddressFamily::L3vpnIpv4Flowspec;
        let (prefix, rd) = match family {
            proto::AddressFamily::Ipv6Flowspec => ("2001:db8:ff::/64", ""),
            proto::AddressFamily::L3vpnIpv4Flowspec => ("198.51.100.0/24", "65000:1"),
            _ => ("198.51.100.0/24", ""),
        };
        svc.add_flow_spec(Request::new(proto::AddFlowSpecRequest {
            rd: rd.into(),
            afi_safi: family as i32,
            components: vec![
                proto::FlowSpecComponent {
                    r#type: 1,
                    prefix: prefix.into(),
                    value: String::new(),
                    // A nonzero IPv6 offset exercises the cursor's rule bytes.
                    offset: u32::from(family == proto::AddressFamily::Ipv6Flowspec) * 8,
                },
                proto::FlowSpecComponent {
                    r#type: 5,
                    prefix: String::new(),
                    value: format!("={port}"),
                    offset: 0,
                },
            ],
            actions: vec![flowspec_rate(0.0)],
            route_targets: if vpn { vec!["65000:1".into()] } else { vec![] },
            ..Default::default()
        }))
        .await
        .expect("add accepted");
    }

    /// Identity of one listed rule, as a controller reconciles it.
    fn listed_rule(route: &proto::FlowSpecRouteEntry) -> String {
        format!(
            "{}|{}|{:?}|{}",
            route.afi_safi, route.rd, route.components, route.peer_address
        )
    }

    async fn list_flowspec_page(
        rib: &crate::rib_service::RibService,
        request: proto::ListFlowSpecRequest,
    ) -> Result<proto::ListFlowSpecResponse, Status> {
        use proto::rib_service_server::RibService as _;
        rib.list_flow_spec_routes(Request::new(request))
            .await
            .map(Response::into_inner)
    }

    /// Follow every continuation of `request`, checking the page bound, the
    /// stable total and the single version of the walk.
    async fn walk_flowspec_pages(
        rib: &crate::rib_service::RibService,
        mut request: proto::ListFlowSpecRequest,
    ) -> Vec<String> {
        let mut rows = Vec::new();
        let mut first: Option<(u64, proto::RoutePageVersion)> = None;
        loop {
            let page = list_flowspec_page(rib, request.clone()).await.unwrap();
            let rows_in_page = page.routes.len() + page.received_routes.len();
            assert!(rows_in_page <= request.page_size as usize, "{page:?}");
            let fence = (page.total_count, page.page_version.unwrap());
            assert_eq!(*first.get_or_insert(fence), fence);
            rows.extend(page.routes.iter().map(listed_rule));
            rows.extend(
                page.received_routes
                    .iter()
                    .map(|row| listed_rule(row.route.as_ref().unwrap())),
            );
            if page.next_page_token.is_empty() {
                assert_eq!(rows.len() as u64, fence.0);
                return rows;
            }
            request.page_token = page.next_page_token;
        }
    }

    #[tokio::test]
    async fn advertised_flowspec_pages_follow_export_order_and_abort_after_commit() {
        let rig = GuardedRig::start();
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let (outbound_tx, _outbound_rx) = mpsc::channel(16);
        for update in [
            RibUpdate::SetPeerExportEncoder {
                peer,
                session_id: 0,
                encoder: Arc::new(AcceptAllEncoder),
            },
            RibUpdate::PeerUp {
                supersedes: None,
                peer,
                session_id: 0,
                peer_asn: 65_010,
                peer_router_id: Ipv4Addr::UNSPECIFIED,
                outbound_tx,
                export_policy: None,
                sendable_families: vec![(Afi::Ipv4, rustbgpd_wire::Safi::FlowSpec)],
                is_ebgp: true,
                route_reflector_client: false,
                sole_neighbor: false,
                orr_vantage: None,
                per_client_best: false,
                interpret_rfc1997: true,
                add_path_send_families: vec![],
                negotiated_orf_recv: vec![],
                negotiated_llgr_families: vec![],
            },
        ] {
            rig.rib_tx.send(update).await.unwrap();
        }
        let ipv4 = proto::AddressFamily::Ipv4Flowspec;
        for port in [80, 443, 22] {
            add_port_rule(&rig.svc, ipv4, port).await;
        }
        // In the Loc-RIB, but not negotiated with this destination.
        add_port_rule(&rig.svc, proto::AddressFamily::Ipv6Flowspec, 53).await;
        let request = |page_token: String| proto::ListFlowSpecRequest {
            advertised_peer_address: "10.0.0.1".into(),
            page_size: 2,
            page_token,
            ..Default::default()
        };
        let first = list_flowspec_page(&rig.rib, request(String::new()))
            .await
            .unwrap();
        assert_ne!(first.next_page_token, "");
        assert!(first.page_version.is_some());
        let more = request(first.next_page_token.clone());
        let last = list_flowspec_page(&rig.rib, more.clone()).await.unwrap();
        assert_eq!(last.next_page_token, "");
        assert_eq!(first.page_version, last.page_version);
        for (page, ports) in [(&first, &["==22", "==80"][..]), (&last, &["==443"][..])] {
            assert!(page.advertised_view && !page.received_view);
            assert_eq!(
                page.received_routes,
                [] as [proto::ReceivedFlowSpecRouteEntry; 0]
            );
            assert_eq!(page.total_count, 3);
            assert_eq!(page.routes.len(), ports.len());
            for (route, &port) in page.routes.iter().zip(ports) {
                assert_eq!(route.afi_safi, ipv4 as i32);
                assert_eq!(route.peer_address, "0.0.0.0");
                assert_eq!(route.components[1].value, port);
            }
        }
        add_port_rule(&rig.svc, ipv4, 25).await;
        assert_eq!(
            list_flowspec_page(&rig.rib, more).await.unwrap_err().code(),
            tonic::Code::Aborted
        );
        rig.stop().await;
    }
    /// Small pages of `ListFlowSpecRoutes` join into exactly the default
    /// page, with no row repeated or missing, in the selected, local and
    /// VPN views. A change between pages refuses the continuation, and an
    /// invalid, tampered or foreign token is refused.
    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "one real RIB fixture walks every view and every refusal of the token contract"
    )]
    async fn flowspec_listing_pages_join_into_the_default_page() {
        let (rib_tx, rib_rx) = mpsc::channel(64);
        let manager = rustbgpd_rib::RibManager::new(
            rib_rx,
            mpsc::channel(1).1,
            None,
            None,
            rustbgpd_telemetry::BgpMetrics::new(),
        );
        let manager_task = tokio::spawn(manager.run());
        let svc = InjectionService::new(
            rib_tx.clone(),
            AuthTier::OperatorOnly,
            Arc::new(InjectionLeases::new()),
        );
        let (rib, _roster) = rib_service_with_roster(rib_tx.clone());
        // An empty view: zero rows and no continuation.
        let empty = list_flowspec_page(
            &rib,
            proto::ListFlowSpecRequest {
                page_size: 4,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert!(empty.routes.is_empty() && empty.next_page_token.is_empty());
        assert_eq!(empty.total_count, 0);
        for port in 0..23 {
            add_port_rule(&svc, proto::AddressFamily::Ipv4Flowspec, port).await;
        }
        for port in 0..4 {
            add_port_rule(&svc, proto::AddressFamily::Ipv6Flowspec, port).await;
            add_port_rule(&svc, proto::AddressFamily::L3vpnIpv4Flowspec, port).await;
        }

        let views = [
            proto::ListFlowSpecRequest::default(),
            proto::ListFlowSpecRequest {
                received_peer_address: "0.0.0.0".into(),
                ..Default::default()
            },
            proto::ListFlowSpecRequest {
                afi_safi: proto::AddressFamily::L3vpnIpv4Flowspec as i32,
                ..Default::default()
            },
        ];
        for (view, expected_rows) in views.iter().zip([27, 27, 4]) {
            let whole = list_flowspec_page(&rib, view.clone()).await.unwrap();
            assert_eq!(whole.next_page_token, "");
            assert!(whole.page_version.is_some());
            assert_eq!(whole.total_count, expected_rows as u64);
            let mut whole: Vec<_> = whole
                .routes
                .iter()
                .chain(
                    whole
                        .received_routes
                        .iter()
                        .filter_map(|row| row.route.as_ref()),
                )
                .map(listed_rule)
                .collect();
            assert_eq!(whole.len(), expected_rows);
            let mut walked = walk_flowspec_pages(
                &rib,
                proto::ListFlowSpecRequest {
                    page_size: 4,
                    ..view.clone()
                },
            )
            .await;
            let in_order = walked.clone();
            walked.sort();
            walked.dedup();
            assert_eq!(walked.len(), in_order.len(), "a row repeated: {in_order:?}");
            whole.sort();
            assert_eq!(walked, whole);
        }

        let paged = proto::ListFlowSpecRequest {
            page_size: 5,
            ..Default::default()
        };
        let first = list_flowspec_page(&rib, paged.clone()).await.unwrap();
        assert_eq!(first.routes.len(), 5);
        let token = first.next_page_token.clone();
        let next = |token: &str, request: &proto::ListFlowSpecRequest| proto::ListFlowSpecRequest {
            page_token: token.into(),
            ..request.clone()
        };

        let mut tampered = token.clone();
        let last = tampered.pop().unwrap();
        tampered.push(if last == '0' { '1' } else { '0' });
        // A continuation can switch back to the default page size.
        let rest = list_flowspec_page(&rib, next(&token, &proto::ListFlowSpecRequest::default()))
            .await
            .unwrap();
        assert_eq!(rest.routes.len(), 22);
        assert_eq!(rest.next_page_token, "");
        assert_eq!(rest.page_version, first.page_version);

        // Refused: a garbled or tampered token, or another family or view.
        let refused = [
            next("garbage", &paged),
            next(&tampered, &paged),
            next(
                &token,
                &proto::ListFlowSpecRequest {
                    afi_safi: proto::AddressFamily::Ipv4Flowspec as i32,
                    ..paged.clone()
                },
            ),
            next(
                &token,
                &proto::ListFlowSpecRequest {
                    received_peer_address: "0.0.0.0".into(),
                    ..paged.clone()
                },
            ),
        ];
        for request in refused {
            assert_eq!(
                list_flowspec_page(&rib, request.clone())
                    .await
                    .unwrap_err()
                    .code(),
                tonic::Code::InvalidArgument,
                "{request:?}"
            );
        }

        // A rule added or withdrawn between pages refuses the continuation;
        // a fresh walk then sees the change.
        add_port_rule(&svc, proto::AddressFamily::Ipv4Flowspec, 99).await;
        assert_eq!(
            list_flowspec_page(&rib, next(&token, &paged))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::Aborted
        );
        let first = list_flowspec_page(&rib, paged.clone()).await.unwrap();
        assert_eq!(first.total_count, 28);
        svc.delete_flow_spec(Request::new(proto::DeleteFlowSpecRequest {
            afi_safi: proto::AddressFamily::Ipv4Flowspec as i32,
            components: vec![
                proto::FlowSpecComponent {
                    r#type: 1,
                    prefix: "198.51.100.0/24".into(),
                    ..Default::default()
                },
                proto::FlowSpecComponent {
                    r#type: 5,
                    value: "=99".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }))
        .await
        .unwrap();
        assert_eq!(
            list_flowspec_page(&rib, next(&first.next_page_token, &paged))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::Aborted
        );
        assert_eq!(walk_flowspec_pages(&rib, paged).await.len(), 27);

        drop((svc, rib, rib_tx));
        manager_task.await.unwrap();
    }

    /// Omitted sizes use the same fenced walk as explicit sizes, even when
    /// the table holds more rules than the largest page.
    #[tokio::test]
    async fn flowspec_default_pages_match_explicit_hundred_row_pages() {
        let (rib_tx, rib_rx) = mpsc::channel(64);
        let manager = rustbgpd_rib::RibManager::new(
            rib_rx,
            mpsc::channel(1).1,
            None,
            None,
            rustbgpd_telemetry::BgpMetrics::new(),
        );
        let manager_task = tokio::spawn(manager.run());
        let svc = InjectionService::new(
            rib_tx.clone(),
            AuthTier::OperatorOnly,
            Arc::new(InjectionLeases::new()),
        );
        let (rib, _roster) = rib_service_with_roster(rib_tx.clone());
        let rules = ROUTE_QUERY_MAX_PAGE_SIZE + 1;
        for port in 0..u32::try_from(rules).unwrap() {
            add_port_rule(&svc, proto::AddressFamily::Ipv4Flowspec, port).await;
        }
        for view in [
            proto::ListFlowSpecRequest::default(),
            proto::ListFlowSpecRequest {
                afi_safi: proto::AddressFamily::Ipv4Flowspec as i32,
                received_peer_address: "0.0.0.0".into(),
                ..Default::default()
            },
        ] {
            let reply = list_flowspec_page(&rib, view.clone()).await.unwrap();
            assert_eq!(reply.routes.len() + reply.received_routes.len(), 100);
            assert_eq!(reply.total_count, 1001);
            assert_ne!(reply.next_page_token, "");
            assert!(reply.page_version.is_some());
            let explicit = proto::ListFlowSpecRequest {
                page_size: 100,
                ..view.clone()
            };
            assert_eq!(reply, list_flowspec_page(&rib, explicit).await.unwrap());
            let mut request = proto::ListFlowSpecRequest {
                page_size: u32::MAX,
                ..view
            };
            let first = list_flowspec_page(&rib, request.clone()).await.unwrap();
            assert_eq!(first.routes.len() + first.received_routes.len(), 1000);
            assert_eq!(first.total_count, 1001);
            assert_ne!(first.next_page_token, "");
            request.page_token = first.next_page_token;
            let last = list_flowspec_page(&rib, request).await.unwrap();
            assert_eq!(last.routes.len() + last.received_routes.len(), 1);
            assert_eq!(last.next_page_token, "");
        }

        drop((svc, rib, rib_tx));
        manager_task.await.unwrap();
    }

    /// With receive-side validation enabled, the reconciliation read reports
    /// every injected rule as LOCAL, complete and not pending, whatever its
    /// shape: a rule with no covering unicast route and a rule with no
    /// destination (both infeasible for a received candidate) are trusted
    /// local origination.
    #[tokio::test]
    async fn flowspec_reconciliation_reports_local_when_validation_enabled() {
        let (rib_tx, rib_rx) = mpsc::channel(64);
        let manager = rustbgpd_rib::RibManager::new(
            rib_rx,
            mpsc::channel(1).1,
            None,
            None,
            rustbgpd_telemetry::BgpMetrics::new(),
        )
        .with_flowspec_validation(65000);
        let manager_task = tokio::spawn(manager.run());
        let svc = InjectionService::new(
            rib_tx.clone(),
            AuthTier::OperatorOnly,
            Arc::new(InjectionLeases::new()),
        );
        let rib = crate::rib_service::RibService::new(rib_tx.clone());

        assert_eq!(
            add_rate(&svc, 0.0).await,
            proto::FlowSpecInjectOutcome::Created
        );
        let destinationless = svc
            .add_flow_spec(Request::new(proto::AddFlowSpecRequest {
                rd: String::new(),
                route_targets: Vec::new(),
                afi_safi: proto::AddressFamily::Ipv4Flowspec as i32,
                components: vec![proto::FlowSpecComponent {
                    r#type: 3,
                    prefix: String::new(),
                    value: "=17".into(),
                    offset: 0,
                }],
                actions: vec![flowspec_rate(0.0)],
                communities: vec![],
                extended_communities: vec![],
                ipv6_extended_communities: vec![],
            }))
            .await
            .expect("add accepted")
            .into_inner();
        assert_eq!(
            destinationless.outcome(),
            proto::FlowSpecInjectOutcome::Created
        );

        let local = list_local_flowspec(&rib).await;
        assert!(local.received_view);
        assert_eq!(local.received_routes.len(), 2, "{local:?}");
        for row in &local.received_routes {
            assert_eq!(
                row.validation,
                proto::FlowSpecValidationStatus::Local as i32,
                "{row:?}"
            );
            assert!(row.reason.is_empty(), "{row:?}");
            assert!(!row.pending, "{row:?}");
            assert!(row.selected, "{row:?}");
            assert_eq!(row.route.as_ref().unwrap().peer_address, "0.0.0.0");
        }

        drop((svc, rib, rib_tx));
        manager_task.await.unwrap();
    }

    fn flowspec_redirect(route_target: &str) -> proto::FlowSpecAction {
        proto::FlowSpecAction {
            action: Some(proto::flow_spec_action::Action::Redirect(
                proto::FlowSpecRedirect {
                    route_target: route_target.into(),
                },
            )),
        }
    }

    fn redirect_action(route_target: &str) -> Result<FlowSpecAction, Status> {
        Ok(flowspec_action_to_ec(&flowspec_redirect(route_target), 0)?
            .as_flowspec_action()
            .expect("a redirect community"))
    }

    /// Each RFC 8955 §7.4 / RFC 7674 redirect form, at its field bounds. An
    /// ASN above 65535 selects the 4-octet form instead of truncating into
    /// the 2-octet one; asdot selects the 4-octet form for a 16-bit ASN.
    #[test]
    fn redirect_route_target_selects_each_form() {
        let ipv4 = Ipv4Addr::new(192, 0, 2, 1);
        for (route_target, expected) in [
            (
                "65535:4294967295",
                FlowSpecAction::Redirect2Octet {
                    asn: 65535,
                    value: u32::MAX,
                },
            ),
            ("0:0", FlowSpecAction::Redirect2Octet { asn: 0, value: 0 }),
            (
                "192.0.2.1:65535",
                FlowSpecAction::RedirectIpv4 {
                    addr: ipv4,
                    value: 65535,
                },
            ),
            (
                "65536:7",
                FlowSpecAction::Redirect4Octet {
                    asn: 65536,
                    value: 7,
                },
            ),
            (
                "4294967295:65535",
                FlowSpecAction::Redirect4Octet {
                    asn: u32::MAX,
                    value: 65535,
                },
            ),
            (
                "0.65001:100",
                FlowSpecAction::Redirect4Octet {
                    asn: 65001,
                    value: 100,
                },
            ),
            (
                "1.10:5",
                FlowSpecAction::Redirect4Octet {
                    asn: 65546,
                    value: 5,
                },
            ),
        ] {
            assert_eq!(
                redirect_action(route_target).unwrap(),
                expected,
                "{route_target}"
            );
        }
    }

    #[test]
    fn redirect_route_target_rejects_malformed_forms() {
        for route_target in [
            "",
            "65001",
            ":100",
            "65001:",
            "asn:100",
            "-1:100",
            "65001:4294967296",
            "4294967296:1",
            "65536:65536",
            "192.0.2.1:65536",
            "192.0.2.256:1",
            "192.0.2:1",
            "0.65536:1",
            "65536.0:1",
            "0.1:65536",
            "1.:1",
            ".1:1",
            "65001:100:1",
        ] {
            let err = redirect_action(route_target).unwrap_err();
            assert_eq!(err.code(), tonic::Code::InvalidArgument, "{route_target}");
        }
    }

    /// Every typed action form survives `AddFlowSpec` → `ListFlowSpecRoutes`
    /// unchanged, and each action community is also echoed raw.
    #[tokio::test]
    async fn flowspec_typed_actions_round_trip_through_injection() {
        let (rib_tx, rib_rx) = mpsc::channel(64);
        let manager = rustbgpd_rib::RibManager::new(
            rib_rx,
            mpsc::channel(1).1,
            None,
            None,
            rustbgpd_telemetry::BgpMetrics::new(),
        );
        let manager_task = tokio::spawn(manager.run());
        let svc = InjectionService::new(
            rib_tx.clone(),
            AuthTier::OperatorOnly,
            Arc::new(InjectionLeases::new()),
        );
        let rib = crate::rib_service::RibService::new(rib_tx.clone());

        let actions = vec![
            proto::FlowSpecAction {
                action: Some(proto::flow_spec_action::Action::TrafficRatePackets(
                    proto::FlowSpecTrafficRatePackets { rate: 500.0 },
                )),
            },
            flowspec_redirect("65001:100"),
            flowspec_redirect("192.0.2.1:200"),
            flowspec_redirect("4200000000:300"),
            flowspec_redirect("0.65001:400"),
        ];
        svc.add_flow_spec(Request::new(proto::AddFlowSpecRequest {
            rd: String::new(),
            route_targets: Vec::new(),
            afi_safi: proto::AddressFamily::Ipv4Flowspec as i32,
            components: flowspec_rule_components(),
            actions: actions.clone(),
            communities: vec![],
            extended_communities: vec![],
            ipv6_extended_communities: vec![],
        }))
        .await
        .expect("add accepted");

        let local = list_local_flowspec(&rib).await;
        assert_eq!(local.received_routes.len(), 1, "{local:?}");
        let route = local.received_routes[0].route.as_ref().unwrap();
        assert_eq!(route.actions, actions);
        let raw: Vec<u64> = actions
            .iter()
            .map(|action| flowspec_action_to_ec(action, 0).unwrap().as_u64())
            .collect();
        assert_eq!(route.extended_communities, raw);

        drop((svc, rib, rib_tx));
        manager_task.await.unwrap();
    }

    #[test]
    fn rfc_rule_injection_rejects_both_link_state_families() {
        // The injection request with an explicit family selector must not
        // turn an LS consumer into an originator (RFC 9552 §3).
        use proto::AddressFamily::{BgpLs, BgpLsVpn, Ipv4Flowspec, L3vpnIpv4Flowspec};
        for (control, family) in [(Ipv4Flowspec, BgpLs), (L3vpnIpv4Flowspec, BgpLsVpn)] {
            let mut request = redirect_ip_request("192.0.2.7", false);
            request.afi_safi = control as i32;
            if control == L3vpnIpv4Flowspec {
                request.rd = "65000:100".into();
                request.route_targets = vec!["65000:1".into()];
            }
            build_injected_flowspec(request.clone()).unwrap();
            request.afi_safi = family as i32;
            let error = build_injected_flowspec(request).unwrap_err();
            assert_eq!(error.code(), tonic::Code::InvalidArgument);
        }
    }

    /// `TrafficAction` (`sample`, `terminal`) round-trips in both directions and
    /// both raw community lists preserve unknown values, reserved
    /// bits, order, and duplicates through `AddFlowSpec` -> `ListFlowSpecRoutes`.
    #[tokio::test]
    async fn flowspec_traffic_action_and_global_raw_ecs_round_trip() {
        let (rib_tx, rib_rx) = mpsc::channel(64);
        let manager = rustbgpd_rib::RibManager::new(
            rib_rx,
            mpsc::channel(1).1,
            None,
            None,
            rustbgpd_telemetry::BgpMetrics::new(),
        );
        let manager_task = tokio::spawn(manager.run());
        let svc = InjectionService::new(
            rib_tx.clone(),
            AuthTier::OperatorOnly,
            Arc::new(InjectionLeases::new()),
        );
        let rib = crate::rib_service::RibService::new(rib_tx.clone());

        // Unknown non-action opaque extended community + raw marking with
        // reserved bits (0x8009 with upper bits set) + duplicate to verify
        // order, unknown values, reserved bits, and duplicates survive.
        let unknown_ec: u64 = 0x030c_0000_1234_5678;
        let reserved_marking_ec: u64 = 0x8009_0000_0000_00c0 | 0x2e;
        let raw_extras = vec![unknown_ec, unknown_ec, reserved_marking_ec];
        let raw_ipv6 = vec![vec![0xff; 20], vec![0x7f; 20], vec![0x7f; 20]];

        for (family, prefix, expected_rows) in [
            (proto::AddressFamily::Ipv4Flowspec, "203.0.113.0/24", 1),
            (proto::AddressFamily::Ipv6Flowspec, "2001:db8::/64", 2),
        ] {
            for (sample, terminal) in [(true, false), (false, true), (true, true), (false, false)] {
                let mut components = flowspec_rule_components();
                components[0].prefix = prefix.into();
                let actions = vec![proto::FlowSpecAction {
                    action: Some(proto::flow_spec_action::Action::TrafficAction(
                        proto::FlowSpecTrafficAction { sample, terminal },
                    )),
                }];
                svc.add_flow_spec(Request::new(proto::AddFlowSpecRequest {
                    rd: String::new(),
                    route_targets: Vec::new(),
                    afi_safi: family as i32,
                    components,
                    actions: actions.clone(),
                    communities: vec![],
                    extended_communities: raw_extras.clone(),
                    ipv6_extended_communities: raw_ipv6.clone(),
                }))
                .await
                .expect("add accepted");

                let local = list_local_flowspec(&rib).await;
                // Replacing the actions must not leave a second copy of the rule.
                assert_eq!(local.received_routes.len(), expected_rows);
                let mut matching = local
                    .received_routes
                    .iter()
                    .filter_map(|row| row.route.as_ref())
                    .filter(|route| route.afi_safi == family as i32);
                let route = matching.next().unwrap();
                assert!(matching.next().is_none(), "{local:?}");
                assert_eq!(route.ipv6_extended_communities, raw_ipv6);
                let expected_actions = vec![
                    proto::FlowSpecAction {
                        action: Some(proto::flow_spec_action::Action::TrafficMarking(
                            proto::FlowSpecTrafficMarking { dscp: 46 },
                        )),
                    },
                    actions[0].clone(),
                ];
                assert_eq!(route.actions, expected_actions);
                let mut expected_raw = raw_extras.clone();
                expected_raw.extend(
                    actions
                        .iter()
                        .map(|action| flowspec_action_to_ec(action, 0).unwrap().as_u64()),
                );
                assert_eq!(route.extended_communities, expected_raw);
            }
        }

        drop((svc, rib, rib_tx));
        manager_task.await.unwrap();
    }

    fn redirect_ip_request(address: &str, copy: bool) -> proto::AddFlowSpecRequest {
        proto::AddFlowSpecRequest {
            afi_safi: proto::AddressFamily::Ipv4Flowspec as i32,
            components: flowspec_rule_components(),
            actions: vec![proto::FlowSpecAction {
                action: Some(proto::flow_spec_action::Action::RedirectIp(
                    proto::FlowSpecRedirectIp {
                        address: address.into(),
                        copy,
                    },
                )),
            }],
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn redirect_ip_rejects_invalid_targets_and_raw_conflicts_before_mutation() {
        let (svc, mut rx) = make_service_with_rx();
        for address in [
            "",
            "scrubber.example",
            "192.0.2.1/32",
            "fe80::1%eth0",
            "0.0.0.0",
            "::",
            "224.0.0.1",
            "ff02::1",
            "255.255.255.255",
        ] {
            let error = svc
                .add_flow_spec(Request::new(redirect_ip_request(address, false)))
                .await
                .unwrap_err();
            assert_eq!(error.code(), tonic::Code::InvalidArgument, "{address}");
            assert!(rx.try_recv().is_err());
        }
        for length in [0, 8, 19, 21, 40] {
            let mut request = redirect_ip_request("2001:db8::10", false);
            request.ipv6_extended_communities = vec![vec![0; length]];
            assert_eq!(
                svc.add_flow_spec(Request::new(request))
                    .await
                    .unwrap_err()
                    .code(),
                tonic::Code::InvalidArgument
            );
            assert!(rx.try_recv().is_err());
        }
        for address in ["192.0.2.10", "2001:db8::10"] {
            for raw_ipv6 in [false, true] {
                let mut request = redirect_ip_request(address, false);
                if raw_ipv6 {
                    request.ipv6_extended_communities = vec![
                        Ipv6ExtendedCommunity::from_flowspec_redirect_to_ip(
                            "2001:db8::99".parse().unwrap(),
                            true,
                        )
                        .as_bytes()
                        .to_vec(),
                    ];
                } else {
                    request.extended_communities = vec![0x010c_c000_0263_0001];
                }
                assert_eq!(
                    svc.add_flow_spec(Request::new(request))
                        .await
                        .unwrap_err()
                        .code(),
                    tonic::Code::InvalidArgument
                );
                assert!(rx.try_recv().is_err());
            }
        }
    }

    fn assert_redirect_ip_raw(route: &proto::FlowSpecRouteEntry, copy: bool) {
        if route.afi_safi == proto::AddressFamily::Ipv4Flowspec as i32 {
            assert_eq!(
                route.extended_communities,
                vec![0x010c_c000_020a_0000 | u64::from(copy)]
            );
            assert_eq!(route.ipv6_extended_communities, Vec::<Vec<u8>>::new());
        } else {
            assert_eq!(route.extended_communities, Vec::<u64>::new());
            let mut expected = vec![
                0x00, 0x0c, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10, 0, 0,
            ];
            expected[19] = u8::from(copy);
            assert_eq!(route.ipv6_extended_communities, vec![expected]);
        }
    }

    #[tokio::test]
    async fn redirect_ip_round_trips_both_families_through_leased_and_unleased_injection() {
        for leased in [false, true] {
            let (rib_tx, rib_rx) = mpsc::channel(64);
            let manager = rustbgpd_rib::RibManager::new(
                rib_rx,
                mpsc::channel(1).1,
                None,
                None,
                rustbgpd_telemetry::BgpMetrics::new(),
            );
            let leases = manager.injection_leases();
            let manager_task = tokio::spawn(manager.run());
            let svc =
                InjectionService::new(rib_tx.clone(), AuthTier::OperatorOnly, Arc::clone(&leases));
            let rib =
                crate::rib_service::RibService::new(rib_tx.clone()).with_injection_leases(leases);
            for (family, target, destination) in [
                (
                    proto::AddressFamily::Ipv4Flowspec,
                    "192.0.2.10",
                    "203.0.113.10/32",
                ),
                (
                    proto::AddressFamily::Ipv6Flowspec,
                    "2001:db8::10",
                    "2001:db8:1::10/128",
                ),
            ] {
                for copy in [false, true] {
                    let mut request = redirect_ip_request(target, copy);
                    request.afi_safi = family as i32;
                    request.components[0].prefix = destination.into();
                    let actions = request.actions.clone();
                    for expected in [
                        if copy {
                            proto::FlowSpecInjectOutcome::Replaced
                        } else {
                            proto::FlowSpecInjectOutcome::Created
                        },
                        proto::FlowSpecInjectOutcome::Unchanged,
                    ] {
                        let outcome = if leased {
                            svc.add_leased_flow_spec(Request::new(
                                proto::AddLeasedFlowSpecRequest {
                                    rule: Some(request.clone()),
                                    lease: Some(proto::InjectionLease {
                                        owner: "redirect-test".into(),
                                        lease_seconds: 30,
                                    }),
                                },
                            ))
                            .await
                            .unwrap()
                            .into_inner()
                            .result
                            .unwrap()
                            .outcome()
                        } else {
                            svc.add_flow_spec(Request::new(request.clone()))
                                .await
                                .unwrap()
                                .into_inner()
                                .outcome()
                        };
                        assert_eq!(outcome, expected);
                    }
                    let local = list_local_flowspec(&rib).await;
                    let route = local
                        .received_routes
                        .iter()
                        .filter_map(|row| row.route.as_ref())
                        .find(|route| route.afi_safi == family as i32)
                        .unwrap();
                    assert_eq!(route.actions, actions);
                    assert_eq!(
                        route.injection_owner,
                        if leased { "redirect-test" } else { "" }
                    );
                    assert_redirect_ip_raw(route, copy);
                }
            }
            drop((svc, rib, rib_tx));
            manager_task.await.unwrap();
        }
    }

    async fn add_unicast(
        svc: &InjectionService,
        next_hop: &str,
        communities: Vec<u32>,
    ) -> proto::PathInjectOutcome {
        svc.add_path(Request::new(proto::AddPathRequest {
            prefix: "203.0.113.0".into(),
            prefix_length: 24,
            next_hop: next_hop.into(),
            communities,
            ..Default::default()
        }))
        .await
        .expect("add accepted")
        .into_inner()
        .outcome()
    }

    async fn delete_unicast(
        svc: &InjectionService,
        allow_missing: bool,
    ) -> Result<proto::PathDeleteOutcome, Status> {
        svc.delete_path(Request::new(proto::DeletePathRequest {
            prefix: "203.0.113.0".into(),
            prefix_length: 24,
            path_id: 0,
            allow_missing,
            owner: String::new(),
            override_owner: false,
        }))
        .await
        .map(|response| response.into_inner().outcome())
    }

    /// The unicast controller contract against a real RIB: add reports
    /// created / replaced / unchanged, an unspecified next hop is a distinct
    /// payload from a specific one, and a missing delete is `NOT_FOUND`
    /// unless `allow_missing` is set.
    #[tokio::test]
    async fn unicast_injection_reports_local_outcomes() {
        let (rib_tx, rib_rx) = mpsc::channel(64);
        let manager = rustbgpd_rib::RibManager::new(
            rib_rx,
            mpsc::channel(1).1,
            None,
            None,
            rustbgpd_telemetry::BgpMetrics::new(),
        );
        let manager_task = tokio::spawn(manager.run());
        let svc = InjectionService::new(
            rib_tx.clone(),
            AuthTier::OperatorOnly,
            Arc::new(InjectionLeases::new()),
        );

        assert_eq!(
            add_unicast(&svc, "0.0.0.0", vec![1]).await,
            proto::PathInjectOutcome::Created
        );
        assert_eq!(
            add_unicast(&svc, "::", vec![1]).await,
            proto::PathInjectOutcome::Unchanged,
            "both unspecified forms are the same next-hop-self route"
        );
        assert_eq!(
            add_unicast(&svc, "0.0.0.0", vec![2]).await,
            proto::PathInjectOutcome::Replaced
        );
        assert_eq!(
            add_unicast(&svc, "192.0.2.1", vec![2]).await,
            proto::PathInjectOutcome::Replaced
        );

        assert_eq!(
            delete_unicast(&svc, false).await.unwrap(),
            proto::PathDeleteOutcome::Deleted
        );
        assert_eq!(
            delete_unicast(&svc, false).await.unwrap_err().code(),
            tonic::Code::NotFound
        );
        assert_eq!(
            delete_unicast(&svc, true).await.unwrap(),
            proto::PathDeleteOutcome::NotPresent
        );
        assert_eq!(
            add_unicast(&svc, "0.0.0.0", vec![]).await,
            proto::PathInjectOutcome::Created
        );
        assert_eq!(
            delete_unicast(&svc, true).await.unwrap(),
            proto::PathDeleteOutcome::Deleted
        );

        drop((svc, rib_tx));
        manager_task.await.unwrap();
    }

    #[tokio::test]
    async fn deleting_one_local_path_preserves_its_sibling_in_both_families() {
        let rig = GuardedRig::start();
        for (prefix, prefix_length, next_hop) in [
            ("203.0.113.0", 24, "192.0.2.1"),
            ("2001:db8::", 64, "2001:db8::1"),
        ] {
            for path_id in [0, 7] {
                let added = rig
                    .svc
                    .add_path(Request::new(proto::AddPathRequest {
                        prefix: prefix.into(),
                        prefix_length,
                        next_hop: next_hop.into(),
                        path_id,
                        ..Default::default()
                    }))
                    .await
                    .unwrap()
                    .into_inner();
                assert_eq!(added.outcome(), proto::PathInjectOutcome::Created);
            }
            for (path_id, expected) in [(7, true), (7, false), (0, true)] {
                let deleted = rig
                    .svc
                    .delete_path(Request::new(proto::DeletePathRequest {
                        prefix: prefix.into(),
                        prefix_length,
                        path_id,
                        ..Default::default()
                    }))
                    .await;
                if expected {
                    assert_eq!(
                        deleted.unwrap().into_inner().outcome(),
                        proto::PathDeleteOutcome::Deleted
                    );
                } else {
                    assert_eq!(deleted.unwrap_err().code(), tonic::Code::NotFound);
                }
            }
        }
        rig.stop().await;
    }

    /// `ListLeasedKeys` maps an owner's unicast and `FlowSpec` keys to the
    /// keys `DeletePath` and `DeleteFlowSpec` take, with the generation the
    /// leased adds returned; its token resumes after the last key; a bad
    /// owner or token is `INVALID_ARGUMENT`. Served on read-only listeners.
    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "one controller session: add, page, resume, delete the listed keys and reject bad input"
    )]
    async fn list_leased_keys_returns_delete_keys_and_resumes_by_token() {
        let (rib_tx, rib_rx) = mpsc::channel(64);
        let manager = rustbgpd_rib::RibManager::new(
            rib_rx,
            mpsc::channel(1).1,
            None,
            None,
            rustbgpd_telemetry::BgpMetrics::new(),
        );
        let leases = manager.injection_leases();
        let manager_task = tokio::spawn(manager.run());
        let svc =
            InjectionService::new(rib_tx.clone(), AuthTier::OperatorOnly, Arc::clone(&leases));
        let generation = svc
            .add_leased_path(Request::new(leased_path("ctl", 30)))
            .await
            .unwrap()
            .into_inner()
            .generation;
        svc.add_leased_flow_spec(Request::new(proto::AddLeasedFlowSpecRequest {
            rule: Some(proto::AddFlowSpecRequest {
                rd: String::new(),
                route_targets: Vec::new(),
                afi_safi: proto::AddressFamily::Ipv4Flowspec as i32,
                components: flowspec_rule_components(),
                actions: vec![flowspec_rate(0.0)],
                communities: vec![],
                extended_communities: vec![],
                ipv6_extended_communities: vec![],
            }),
            lease: Some(proto::InjectionLease {
                owner: "ctl".into(),
                lease_seconds: 30,
            }),
        }))
        .await
        .unwrap();
        let reader =
            InjectionService::new(rib_tx.clone(), AuthTier::SensitiveRead, Arc::clone(&leases));
        let list = |page_token: String, owner: &str| {
            reader.list_leased_keys(Request::new(proto::ListLeasedKeysRequest {
                owner: owner.into(),
                page_size: 1,
                page_token,
            }))
        };

        let first = list(String::new(), "ctl").await.unwrap().into_inner();
        assert_eq!(first.keys.len(), 1);
        assert_eq!(
            first.keys[0].key,
            Some(proto::leased_key::Key::Path(proto::LeasedPathKey {
                prefix: "198.51.100.7".into(),
                prefix_length: 32,
                path_id: 0,
            }))
        );
        assert_eq!(first.keys[0].generation, generation);
        assert!((25_000..=30_000).contains(&first.keys[0].lease_remaining_ms));
        assert!(first.next_page_token.contains(":u:198.51.100.7/32:0"));
        assert_eq!(first.generation, generation, "the walk's generation");

        // The token is bound to the owner whose walk produced it.
        assert_eq!(
            list(first.next_page_token.clone(), "other")
                .await
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
        let second = list(first.next_page_token, "ctl")
            .await
            .unwrap()
            .into_inner();
        let Some(proto::leased_key::Key::FlowSpec(rule)) = second.keys[0].key.clone() else {
            panic!("the second key is the FlowSpec rule");
        };
        assert_eq!(rule.afi_safi, proto::AddressFamily::Ipv4Flowspec as i32);
        assert_eq!(second.keys[0].generation, generation);
        assert_eq!(second.next_page_token, "");
        assert_eq!(first.keys[0].admission_revision, None);
        assert_eq!(second.keys[0].admission_revision, None);

        // The listed keys are exactly what the deletes take.
        let Some(proto::leased_key::Key::Path(path)) = first.keys[0].key.clone() else {
            panic!("the first key is the path");
        };
        svc.delete_path(Request::new(proto::DeletePathRequest {
            prefix: path.prefix,
            prefix_length: path.prefix_length,
            path_id: path.path_id,
            owner: "ctl".into(),
            ..Default::default()
        }))
        .await
        .unwrap();
        svc.delete_flow_spec(Request::new(proto::DeleteFlowSpecRequest {
            afi_safi: rule.afi_safi,
            components: rule.components,
            owner: "ctl".into(),
            ..Default::default()
        }))
        .await
        .unwrap();
        assert_eq!(
            list(String::new(), "ctl").await.unwrap().into_inner().keys,
            []
        );

        for (token, owner) in [
            ("u:198.51.100.7/32:0", "ctl"),
            ("t1:ctl:1:w1:u:198.51.100.7/33:0", "ctl"),
            ("t1:ctl:1:-:u:198.51.100.7/32:0", "ctl"),
            ("t1:ctl:1:x:u:198.51.100.7/32:0", "ctl"),
            ("t1:ctl:1:w1:f:1:abc", "ctl"),
            ("t1:ctl:1:w1:f:65535:", "ctl"),
            ("t1:ctl:1:w1:f:1:", "ctl"),
            ("t1:ctl:1:w1:f:1:030481", "ctl"),
            (&*format!("t1:ctl:1:w1:f:1:{}", "00".repeat(4098)), "ctl"),
            ("x", "ctl"),
            ("", ""),
            ("", "bad owner"),
        ] {
            let error = list(token.into(), owner).await.unwrap_err();
            assert_eq!(
                error.code(),
                tonic::Code::InvalidArgument,
                "{token:?} {owner:?}"
            );
        }
        let other = list(String::new(), "other").await.unwrap().into_inner();
        assert_eq!(other.keys, []);
        assert_eq!(other.next_page_token, "");
        assert_eq!(
            other.generation, None,
            "no lease: the walk has no generation"
        );

        drop((svc, reader));
        drop(rib_tx);
        manager_task.await.unwrap();
    }

    /// Leased rules using the not-equal operators list as keys that
    /// `DeleteFlowSpec` accepts unchanged: add, list, delete as listed.
    #[tokio::test]
    async fn listed_not_equal_flowspec_keys_delete_as_listed() {
        let (rib_tx, rib_rx) = mpsc::channel(64);
        let manager = rustbgpd_rib::RibManager::new(
            rib_rx,
            mpsc::channel(1).1,
            None,
            None,
            rustbgpd_telemetry::BgpMetrics::new(),
        );
        let leases = manager.injection_leases();
        let manager_task = tokio::spawn(manager.run());
        let svc =
            InjectionService::new(rib_tx.clone(), AuthTier::OperatorOnly, Arc::clone(&leases));
        for (octet, port) in [(1, "<>80"), (2, "<>=80")] {
            svc.add_leased_flow_spec(Request::new(proto::AddLeasedFlowSpecRequest {
                rule: Some(proto::AddFlowSpecRequest {
                    rd: String::new(),
                    route_targets: Vec::new(),
                    afi_safi: proto::AddressFamily::Ipv4Flowspec as i32,
                    components: vec![
                        proto::FlowSpecComponent {
                            r#type: 1,
                            prefix: format!("203.0.113.{octet}/32"),
                            value: String::new(),
                            offset: 0,
                        },
                        proto::FlowSpecComponent {
                            r#type: 4,
                            prefix: String::new(),
                            value: port.into(),
                            offset: 0,
                        },
                    ],
                    actions: vec![flowspec_rate(0.0)],
                    communities: vec![],
                    extended_communities: vec![],
                    ipv6_extended_communities: vec![],
                }),
                lease: Some(proto::InjectionLease {
                    owner: "ctl".into(),
                    lease_seconds: 30,
                }),
            }))
            .await
            .unwrap();
        }
        let list = || {
            svc.list_leased_keys(Request::new(proto::ListLeasedKeysRequest {
                owner: "ctl".into(),
                ..Default::default()
            }))
        };
        let listed = list().await.unwrap().into_inner().keys;
        assert_eq!(listed.len(), 2);
        // A FlowSpec cursor resumes: one rule per page, then the other.
        let first = svc
            .list_leased_keys(Request::new(proto::ListLeasedKeysRequest {
                owner: "ctl".into(),
                page_size: 1,
                page_token: String::new(),
            }))
            .await
            .unwrap()
            .into_inner();
        assert!(first.next_page_token.contains(":f:1:"));
        let rest = svc
            .list_leased_keys(Request::new(proto::ListLeasedKeysRequest {
                owner: "ctl".into(),
                page_size: 1,
                page_token: first.next_page_token,
            }))
            .await
            .unwrap()
            .into_inner();
        // Compare the keys: lease_remaining_ms moves between reads.
        let keys =
            |rows: &[proto::LeasedKey]| rows.iter().map(|row| row.key.clone()).collect::<Vec<_>>();
        assert_eq!(
            keys(&[first.keys, rest.keys].concat()),
            keys(&listed),
            "two pages hold both rules in order"
        );
        for key in listed {
            let Some(proto::leased_key::Key::FlowSpec(rule)) = key.key else {
                panic!("a FlowSpec key");
            };
            svc.delete_flow_spec(Request::new(proto::DeleteFlowSpecRequest {
                afi_safi: rule.afi_safi,
                components: rule.components.clone(),
                owner: "ctl".into(),
                ..Default::default()
            }))
            .await
            .unwrap_or_else(|error| panic!("{:?}: {error}", rule.components));
        }
        assert_eq!(list().await.unwrap().into_inner().keys, []);
        drop(svc);
        drop(rib_tx);
        manager_task.await.unwrap();
    }

    /// After lease expiry or daemon restart, a continuation returns
    /// `ABORTED`, never an empty page that would
    /// read as "this owner holds nothing more".
    #[tokio::test(start_paused = true)]
    async fn a_leased_key_token_from_a_previous_process_is_aborted() {
        fn request(page_token: String) -> Request<proto::ListLeasedKeysRequest> {
            Request::new(proto::ListLeasedKeysRequest {
                owner: "ctl".into(),
                page_size: 1,
                page_token,
            })
        }

        let before = GuardedRig::start();
        for octet in [7, 8] {
            let mut add = leased_path("ctl", 30);
            add.path.as_mut().unwrap().prefix = format!("198.51.100.{octet}");
            before.svc.add_leased_path(Request::new(add)).await.unwrap();
        }
        let first = before
            .svc
            .list_leased_keys(request(String::new()))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(first.keys.len(), 1);
        assert!(first.generation.is_some());
        assert_ne!(first.next_page_token, "");

        let resume = || request(first.next_page_token.clone());
        tokio::time::advance(std::time::Duration::from_secs(30)).await;
        let expired = before.svc.list_leased_keys(resume()).await.unwrap_err();
        assert_eq!(
            error_info_reason(&expired, tonic::Code::Aborted),
            "WALK_INVALIDATED"
        );
        before.stop().await;

        let after = GuardedRig::start();
        let restarted = after.svc.list_leased_keys(resume()).await.unwrap_err();
        assert_eq!(
            error_info_reason(&restarted, tonic::Code::Aborted),
            "WALK_INVALIDATED"
        );
        after.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn local_route_walk_reports_live_remaining_time_across_renewal() {
        use proto::rib_service_server::RibService as _;

        let rig = GuardedRig::start();
        for octet in 1..=3 {
            let mut add = leased_path("ctl", 30);
            add.path.as_mut().unwrap().prefix = format!("198.51.100.{octet}");
            rig.svc.add_leased_path(Request::new(add)).await.unwrap();
        }
        let mut token = String::new();
        let mut generation = None;
        for (octet, remaining) in [(1, 30_000), (2, 29_000), (3, 59_000)] {
            let page = rig
                .rib
                .list_received_routes(Request::new(proto::ListRoutesRequest {
                    neighbor_address: "0.0.0.0".into(),
                    page_size: 1,
                    page_token: token,
                    ..Default::default()
                }))
                .await
                .unwrap()
                .into_inner();
            let [row] = page.routes.as_slice() else {
                panic!("expected one local route")
            };
            assert_eq!(row.prefix, format!("198.51.100.{octet}"));
            assert_eq!(row.lease_remaining_ms, Some(remaining));
            let first = *generation.get_or_insert_with(|| row.lease_generation.unwrap());
            assert_eq!(row.lease_generation, Some(first));
            token = page.next_page_token;
            assert_eq!(token.is_empty(), octet == 3);
            if octet == 2 {
                rig.svc
                    .renew_lease(Request::new(proto::RenewLeaseRequest {
                        owner: "ctl".into(),
                        generation,
                        lease_seconds: 60,
                    }))
                    .await
                    .unwrap();
            }
            tokio::time::advance(std::time::Duration::from_secs(1)).await;
        }
        rig.stop().await;
    }

    fn leased_path(owner: &str, lease_seconds: u32) -> proto::AddLeasedPathRequest {
        proto::AddLeasedPathRequest {
            path: Some(proto::AddPathRequest {
                prefix: "198.51.100.7".into(),
                prefix_length: 32,
                next_hop: "0.0.0.0".into(),
                communities: vec![0xFFFF_029A],
                ..Default::default()
            }),
            lease: Some(proto::InjectionLease {
                owner: owner.into(),
                lease_seconds,
            }),
        }
    }

    /// ADR-0141 §3: a leased add creates leased state or no state. Both
    /// leased adds reach the RIB as owned intent, never as a permanent
    /// `InjectRoute` or `InjectFlowSpec`. A leased method the server does not
    /// serve, as on a daemon that predates leases, answers `UNIMPLEMENTED`
    /// from the generated service's fallback before any handler or RIB work.
    ///
    /// Break-to-red: a leased add forwarded as a plain injection fails the
    /// owned-intent match.
    #[tokio::test]
    async fn leased_adds_never_fall_back_to_permanent_injection() {
        let (tx, mut rx) = mpsc::channel(4);
        let svc = Arc::new(InjectionService::new(
            tx,
            AuthTier::OperatorOnly,
            Arc::new(InjectionLeases::new()),
        ));
        let path = tokio::spawn({
            let svc = Arc::clone(&svc);
            async move {
                svc.add_leased_path(Request::new(leased_path("ctl", 30)))
                    .await
            }
        });
        let RibUpdate::InjectLeasedRoute {
            owner,
            lease_seconds,
            ..
        } = rx.recv().await.unwrap()
        else {
            panic!("a leased path add must reach the RIB as owned intent");
        };
        assert_eq!((owner.as_str(), lease_seconds), ("ctl", 30));
        assert_eq!(
            path.await.unwrap().unwrap_err().code(),
            tonic::Code::Internal
        );
        let rule = tokio::spawn({
            let svc = Arc::clone(&svc);
            async move {
                svc.add_leased_flow_spec(Request::new(proto::AddLeasedFlowSpecRequest {
                    rule: Some(proto::AddFlowSpecRequest {
                        rd: String::new(),
                        route_targets: Vec::new(),
                        afi_safi: proto::AddressFamily::Ipv4Flowspec as i32,
                        components: flowspec_rule_components(),
                        actions: vec![flowspec_rate(0.0)],
                        communities: vec![],
                        extended_communities: vec![],
                        ipv6_extended_communities: vec![],
                    }),
                    lease: Some(proto::InjectionLease {
                        owner: "ctl".into(),
                        lease_seconds: 30,
                    }),
                }))
                .await
            }
        });
        let RibUpdate::InjectLeasedFlowSpec { owner, .. } = rx.recv().await.unwrap() else {
            panic!("a leased FlowSpec add must reach the RIB as owned intent");
        };
        assert_eq!(owner, "ctl");
        assert_eq!(
            rule.await.unwrap().unwrap_err().code(),
            tonic::Code::Internal
        );

        let mut client = older_client(
            Arc::into_inner(svc).unwrap(),
            &[
                "/rustbgpd.v1.InjectionService/AddLeasedPath",
                "/rustbgpd.v1.InjectionService/AddLeasedFlowSpec",
            ],
        )
        .await;
        let path = leased_path("ctl", 30);
        let rule = proto::AddLeasedFlowSpecRequest {
            rule: Some(guarded_rule("=80", 0.0)),
            lease: path.lease.clone(),
        };
        tokio::select! {
            () = async {
                assert_eq!(client.add_leased_path(path).await.unwrap_err().code(), tonic::Code::Unimplemented);
                assert_eq!(client.add_leased_flow_spec(rule).await.unwrap_err().code(), tonic::Code::Unimplemented);
            } => {}
            _ = rx.recv() => panic!("an unserved leased add reached the RIB"),
        }
        assert!(rx.try_recv().is_err(), "nothing reached the RIB");
    }

    /// Malformed leases are `INVALID_ARGUMENT` before anything reaches the
    /// RIB: no lease, a bad owner, and a duration outside 5..=3600.
    #[tokio::test]
    async fn leased_add_validation_rejects_before_the_rib() {
        let (svc, mut rx) = make_service_with_rx();
        let mut missing = leased_path("ctl", 30);
        missing.lease = None;
        for (request, field) in [
            (missing, "lease"),
            (leased_path("", 30), "owner"),
            (leased_path(&"x".repeat(65), 30), "owner"),
            (leased_path("ctl/a", 30), "owner"),
            (leased_path("ctl", 0), "lease_seconds"),
            (leased_path("ctl", 4), "lease_seconds"),
            (leased_path("ctl", 3601), "lease_seconds"),
        ] {
            // Bounded: a request that wrongly passes validation waits for a
            // RIB reply that never comes.
            let error = tokio::time::timeout(
                std::time::Duration::from_secs(1),
                svc.add_leased_path(Request::new(request)),
            )
            .await
            .unwrap_or_else(|_| panic!("{field}: reached the RIB"))
            .unwrap_err();
            assert_eq!(error.code(), tonic::Code::InvalidArgument, "{field}");
            assert!(error.message().contains(field), "{}", error.message());
        }
        let error = svc
            .renew_lease(Request::new(proto::RenewLeaseRequest {
                owner: "ctl".into(),
                generation: Some(proto::LeaseGeneration::default()),
                lease_seconds: 0,
            }))
            .await
            .unwrap_err();
        assert_eq!(error.code(), tonic::Code::InvalidArgument);
        assert!(matches!(
            rx.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Empty)
        ));
    }

    /// A service built from the RIB manager's lease table renews and lists
    /// the leases its own leased adds create: there is no configuration in
    /// which a leased add succeeds but its renewal is unavailable.
    ///
    /// Break-to-red: a constructor that keeps its own table instead of the
    /// one it is given refuses the renewal with `FAILED_PRECONDITION`.
    #[tokio::test]
    async fn a_service_renews_the_leases_its_adds_create() {
        let (rib_tx, rib_rx) = mpsc::channel(16);
        let manager = rustbgpd_rib::RibManager::new(
            rib_rx,
            mpsc::channel(1).1,
            None,
            None,
            rustbgpd_telemetry::BgpMetrics::new(),
        );
        let svc = InjectionService::new(
            rib_tx.clone(),
            AuthTier::OperatorOnly,
            manager.injection_leases(),
        );
        let manager_task = tokio::spawn(manager.run());
        let generation = svc
            .add_leased_path(Request::new(leased_path("ctl", 30)))
            .await
            .unwrap()
            .into_inner()
            .generation;
        let renewed = svc
            .renew_lease(Request::new(proto::RenewLeaseRequest {
                owner: "ctl".into(),
                generation,
                lease_seconds: 30,
            }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(renewed.generation, generation);
        let listed = svc
            .list_injection_leases(Request::new(proto::ListInjectionLeasesRequest::default()))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            listed
                .leases
                .iter()
                .map(|row| row.owner.as_str())
                .collect::<Vec<_>>(),
            ["ctl"]
        );
        drop(svc);
        drop(rib_tx);
        manager_task.await.unwrap();
    }

    /// Renewal and listing are served from the lease table and never wait
    /// behind the RIB: they complete with the RIB channel full and unread.
    #[tokio::test]
    async fn renewal_never_waits_behind_the_rib() {
        let (tx, _rx) = mpsc::channel(1);
        tx.try_send(RibUpdate::ExpireInjectionLeases { leases: vec![] })
            .unwrap();
        let leases = Arc::new(InjectionLeases::new());
        let generation = leases.admit("ctl", 30).unwrap().generation;
        let svc = InjectionService::new(tx, AuthTier::OperatorOnly, Arc::clone(&leases));
        let renewed = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            svc.renew_lease(Request::new(proto::RenewLeaseRequest {
                owner: "ctl".into(),
                generation: Some(generation_to_proto(generation)),
                lease_seconds: 10,
            })),
        )
        .await
        .expect("renewal does not wait for the RIB")
        .unwrap();
        assert_eq!(renewed.into_inner().lease_remaining_ms, 10_000);
    }

    /// How the audit record names the route of [`leased_path`] and the rule of
    /// [`flowspec_rule_components`].
    const PATH_TARGET: &str = "prefix=198.51.100.7/32 path_id=0";
    const RULE_TARGET: &str =
        "flowspec=\"family (Ipv4, FlowSpec), RD none, dst 203.0.113.0/24 && port ==80\"";

    #[test]
    fn audit_regression_lease_and_guarded_summaries_quote_the_owner_and_keep_window_fields() {
        let generation = LeaseGeneration {
            incarnation: 11,
            sequence: 22,
        };
        assert_eq!(
            lease_summary("ctl x=1", Some(generation), true).as_str(),
            "owner=\"ctl x=1\" generation=11:22 override_owner=true"
        );
        let window = MutationWindowId {
            incarnation: 33,
            sequence: 44,
        };
        assert_eq!(
            guarded_summary(
                "ctl x=1",
                Some(window),
                NonZeroU64::new(5),
                Some(generation),
            )
            .as_str(),
            "owner=\"guarded:ctl x=1\" generation=11:22 window=33:44 revision=5"
        );
    }

    /// Leased adds of both families and `RenewLease` record the owner and the
    /// generation they ended with in the audit summary; a refused renewal
    /// records the owner and the generation it asked for.
    ///
    /// Break-to-red: an add that records only the requested owner loses the
    /// generation.
    #[tokio::test]
    async fn leased_add_and_renew_audits_name_owner_and_generation() {
        let (rib_tx, rib_rx) = mpsc::channel(64);
        let manager = rustbgpd_rib::RibManager::new(
            rib_rx,
            mpsc::channel(1).1,
            None,
            None,
            rustbgpd_telemetry::BgpMetrics::new(),
        );
        let leases = manager.injection_leases();
        let manager_task = tokio::spawn(manager.run());
        let svc =
            InjectionService::new(rib_tx.clone(), AuthTier::OperatorOnly, Arc::clone(&leases));
        let audited = |audit: &GrpcAuditHandle| {
            audit
                .summary()
                .map(|summary| summary.as_str().to_string())
                .unwrap_or_default()
        };
        let with_audit = |message| {
            let audit = GrpcAuditHandle::default();
            let mut request = Request::new(message);
            request.extensions_mut().insert(audit.clone());
            (request, audit)
        };

        let (request, audit) = with_audit(leased_path("ctl", 30));
        let generation = svc
            .add_leased_path(request)
            .await
            .unwrap()
            .into_inner()
            .generation
            .unwrap();
        let expected = format!(
            "owner=ctl generation={}:{}",
            generation.incarnation, generation.sequence
        );
        assert_eq!(audited(&audit), format!("{PATH_TARGET} {expected}"));

        let audit = GrpcAuditHandle::default();
        let mut request = Request::new(proto::AddLeasedFlowSpecRequest {
            rule: Some(proto::AddFlowSpecRequest {
                rd: String::new(),
                route_targets: Vec::new(),
                afi_safi: proto::AddressFamily::Ipv4Flowspec as i32,
                components: flowspec_rule_components(),
                actions: vec![flowspec_rate(0.0)],
                communities: vec![],
                extended_communities: vec![],
                ipv6_extended_communities: vec![],
            }),
            lease: Some(proto::InjectionLease {
                owner: "ctl".into(),
                lease_seconds: 30,
            }),
        });
        request.extensions_mut().insert(audit.clone());
        svc.add_leased_flow_spec(request).await.unwrap();
        assert_eq!(audited(&audit), format!("{RULE_TARGET} {expected}"));

        let renew = |generation| proto::RenewLeaseRequest {
            owner: "ctl".into(),
            generation: Some(generation),
            lease_seconds: 30,
        };
        let audit = GrpcAuditHandle::default();
        let mut request = Request::new(renew(generation));
        request.extensions_mut().insert(audit.clone());
        svc.renew_lease(request).await.unwrap();
        assert_eq!(audited(&audit), expected);

        let stale = proto::LeaseGeneration {
            sequence: generation.sequence + 1,
            ..generation
        };
        let audit = GrpcAuditHandle::default();
        let mut request = Request::new(renew(stale));
        request.extensions_mut().insert(audit.clone());
        assert_eq!(
            svc.renew_lease(request).await.unwrap_err().code(),
            tonic::Code::FailedPrecondition
        );
        assert_eq!(
            audited(&audit),
            format!(
                "owner=ctl generation={}:{}",
                stale.incarnation, stale.sequence
            )
        );

        drop((svc, rib_tx));
        manager_task.await.unwrap();
    }

    /// A delete's audit names the owner and generation the removed entry held,
    /// for both families: an override with no requested owner names the
    /// owner it bypassed, and an override with a different requested owner
    /// keeps that as `requested_owner` beside the real one.
    ///
    /// Break-to-red: building the summary from the request logs `owner=`
    /// and `owner=other`.
    #[tokio::test]
    async fn delete_audit_names_the_removed_entry_owner() {
        let (rib_tx, rib_rx) = mpsc::channel(64);
        let manager = rustbgpd_rib::RibManager::new(
            rib_rx,
            mpsc::channel(1).1,
            None,
            None,
            rustbgpd_telemetry::BgpMetrics::new(),
        );
        let manager_task = tokio::spawn(manager.run());
        let svc = InjectionService::new(
            rib_tx.clone(),
            AuthTier::OperatorOnly,
            Arc::new(InjectionLeases::new()),
        );
        let generation = svc
            .add_leased_path(Request::new(leased_path("ctl", 30)))
            .await
            .unwrap()
            .into_inner()
            .generation
            .unwrap();
        svc.add_leased_flow_spec(Request::new(proto::AddLeasedFlowSpecRequest {
            rule: Some(proto::AddFlowSpecRequest {
                rd: String::new(),
                route_targets: Vec::new(),
                afi_safi: proto::AddressFamily::Ipv4Flowspec as i32,
                components: flowspec_rule_components(),
                actions: vec![flowspec_rate(0.0)],
                communities: vec![],
                extended_communities: vec![],
                ipv6_extended_communities: vec![],
            }),
            lease: Some(proto::InjectionLease {
                owner: "ctl".into(),
                lease_seconds: 30,
            }),
        }))
        .await
        .unwrap();
        let held = format!(
            "owner=ctl generation={}:{} override_owner=true",
            generation.incarnation, generation.sequence
        );
        let audited = |audit: &GrpcAuditHandle| {
            audit
                .summary()
                .map(|summary| summary.as_str().to_string())
                .unwrap_or_default()
        };

        let audit = GrpcAuditHandle::default();
        let mut request = Request::new(proto::DeletePathRequest {
            prefix: "198.51.100.7".into(),
            prefix_length: 32,
            path_id: 0,
            allow_missing: false,
            owner: String::new(),
            override_owner: true,
        });
        request.extensions_mut().insert(audit.clone());
        assert_eq!(
            svc.delete_path(request)
                .await
                .unwrap()
                .into_inner()
                .outcome(),
            proto::PathDeleteOutcome::Deleted
        );
        assert_eq!(audited(&audit), format!("{PATH_TARGET} {held}"));

        let audit = GrpcAuditHandle::default();
        let mut request = Request::new(proto::DeleteFlowSpecRequest {
            rd: String::new(),
            afi_safi: proto::AddressFamily::Ipv4Flowspec as i32,
            components: flowspec_rule_components(),
            allow_missing: false,
            owner: "other".into(),
            override_owner: true,
        });
        request.extensions_mut().insert(audit.clone());
        assert_eq!(
            svc.delete_flow_spec(request)
                .await
                .unwrap()
                .into_inner()
                .outcome(),
            proto::FlowSpecDeleteOutcome::Deleted
        );
        assert_eq!(
            audited(&audit),
            format!("{RULE_TARGET} {held} requested_owner=other")
        );

        drop((svc, rib_tx));
        manager_task.await.unwrap();
    }

    /// A lease with less than a millisecond left is listed as 1 ms, not 0,
    /// because it can still renew; 0 is reserved for a passed deadline.
    ///
    /// Break-to-red: truncating to whole milliseconds lists it as 0.
    #[tokio::test(start_paused = true)]
    async fn remaining_zero_means_the_renewal_is_refused() {
        let (rib_tx, _rib_rx) = mpsc::channel(1);
        let leases = Arc::new(InjectionLeases::new());
        let generation = leases.admit("ctl", 5).unwrap().generation;
        let svc = InjectionService::new(rib_tx, AuthTier::OperatorOnly, Arc::clone(&leases));
        let listed = || async {
            svc.list_injection_leases(Request::new(proto::ListInjectionLeasesRequest::default()))
                .await
                .unwrap()
                .into_inner()
                .leases[0]
                .lease_remaining_ms
        };
        tokio::time::advance(
            std::time::Duration::from_secs(5) - std::time::Duration::from_micros(500),
        )
        .await;
        assert_eq!(listed().await, 1);
        assert_eq!(millis(std::time::Duration::ZERO), 0);
        tokio::time::advance(std::time::Duration::from_micros(500)).await;
        assert_eq!(listed().await, 0);
        let refused = svc
            .renew_lease(Request::new(proto::RenewLeaseRequest {
                owner: "ctl".into(),
                generation: Some(generation_to_proto(generation)),
                lease_seconds: 5,
            }))
            .await
            .unwrap_err();
        assert_eq!(lease_conflict_reason(&refused), "GENERATION_NOT_LIVE");
    }

    /// The `ErrorInfo` reason of a lease conflict, decoded from the status
    /// details exactly as a client reads the `grpc-status-details-bin`
    /// trailer.
    pub(super) fn lease_conflict_reason(status: &Status) -> String {
        error_info_reason(status, tonic::Code::FailedPrecondition)
    }

    /// `MarkReplayComplete` through a running RIB holding one grace window
    /// for two listed controllers: each outcome maps to its enum value, the
    /// partial signal lists who is still awaited, and a stale incarnation is
    /// `FAILED_PRECONDITION` with reason `INCARNATION_MISMATCH`.
    #[tokio::test]
    async fn mark_replay_complete_maps_every_outcome() {
        let (rib_tx, rib_rx) = mpsc::channel(64);
        let manager = rustbgpd_rib::RibManager::new(
            rib_rx,
            mpsc::channel(1).1,
            None,
            None,
            rustbgpd_telemetry::BgpMetrics::new(),
        )
        .with_eor_grace(rustbgpd_rib::EorGraceConfig {
            peers: vec![rustbgpd_rib::EorGracePeerConfig {
                peer: PeerId::from_addr("192.0.2.2".parse().unwrap()).into(),
                deadline: tokio::time::Instant::now() + std::time::Duration::from_secs(600),
                families: vec![(Afi::Ipv4, rustbgpd_wire::Safi::Unicast)],
            }],
            replay_owners: vec!["ctl-a".into(), "ctl-b".into()],
        });
        let leases = manager.injection_leases();
        let incarnation = leases.incarnation();
        let manager_task = tokio::spawn(manager.run());
        let svc = InjectionService::new(rib_tx.clone(), AuthTier::OperatorOnly, leases);
        let mark = |owner: &str, incarnation: u64| {
            Request::new(proto::MarkReplayCompleteRequest {
                owner: owner.into(),
                incarnation,
            })
        };
        let outcome =
            |response: proto::MarkReplayCompleteResponse| (response.outcome(), response.awaiting);

        let response = svc
            .mark_replay_complete(mark("ctl-a", incarnation))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            outcome(response),
            (
                proto::ReplayCompleteOutcome::Recorded,
                vec!["ctl-b".to_string()]
            )
        );
        let stale = svc
            .mark_replay_complete(mark("ctl-b", incarnation ^ 1))
            .await
            .unwrap_err();
        assert_eq!(lease_conflict_reason(&stale), "INCARNATION_MISMATCH");
        let response = svc
            .mark_replay_complete(mark("unlisted", incarnation))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            outcome(response),
            (proto::ReplayCompleteOutcome::NotExpected, vec![])
        );
        let invalid = svc
            .mark_replay_complete(mark("bad owner", incarnation))
            .await
            .unwrap_err();
        assert_eq!(invalid.code(), tonic::Code::InvalidArgument);
        let response = svc
            .mark_replay_complete(mark("ctl-b", incarnation))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            outcome(response),
            (proto::ReplayCompleteOutcome::Released, vec![])
        );
        let response = svc
            .mark_replay_complete(mark("ctl-a", incarnation))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            outcome(response),
            (proto::ReplayCompleteOutcome::NotHolding, vec![])
        );

        let read_only = InjectionService::new(
            rib_tx.clone(),
            AuthTier::SensitiveRead,
            Arc::new(InjectionLeases::new()),
        );
        assert!(
            read_only
                .mark_replay_complete(mark("ctl-a", incarnation))
                .await
                .is_err()
        );
        drop((svc, read_only, rib_tx));
        manager_task.await.unwrap();
    }

    /// Every lease-ownership refusal carries its `ErrorInfo` reason through
    /// the RIB-to-API boundary, on every RPC that can raise it:
    /// `OWNER_MISMATCH` for a key another owner holds, `KEY_UNOWNED` for a key
    /// no owner holds, and `GENERATION_NOT_LIVE` for a refused renewal.
    ///
    /// Break-to-red: mapping `KeyUnowned` to `OWNER_MISMATCH` fails the
    /// unowned cases.
    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "one table of every lease conflict across the six mutating RPCs and renewal"
    )]
    async fn lease_conflicts_carry_a_machine_readable_reason() {
        let (rib_tx, rib_rx) = mpsc::channel(64);
        let manager = rustbgpd_rib::RibManager::new(
            rib_rx,
            mpsc::channel(1).1,
            None,
            None,
            rustbgpd_telemetry::BgpMetrics::new(),
        );
        let leases = manager.injection_leases();
        let manager_task = tokio::spawn(manager.run());
        let svc = InjectionService::new(rib_tx.clone(), AuthTier::OperatorOnly, leases);

        let lease = |owner: &str| {
            Some(proto::InjectionLease {
                owner: owner.into(),
                lease_seconds: 30,
            })
        };
        let owned_path = || leased_path("ctl", 30).path.unwrap();
        let unowned_path = || proto::AddPathRequest {
            prefix: "203.0.113.0".into(),
            prefix_length: 24,
            next_hop: "0.0.0.0".into(),
            ..Default::default()
        };
        let rule = |port: &str| {
            let mut components = flowspec_rule_components();
            components[1].value = port.into();
            proto::AddFlowSpecRequest {
                rd: String::new(),
                route_targets: Vec::new(),
                afi_safi: proto::AddressFamily::Ipv4Flowspec as i32,
                components,
                actions: vec![flowspec_rate(0.0)],
                communities: vec![],
                extended_communities: vec![],
                ipv6_extended_communities: vec![],
            }
        };
        let delete_path = |path: proto::AddPathRequest, owner: &str| proto::DeletePathRequest {
            prefix: path.prefix,
            prefix_length: path.prefix_length,
            path_id: 0,
            allow_missing: false,
            owner: owner.into(),
            override_owner: false,
        };
        let delete_rule = |port: &str, owner: &str| proto::DeleteFlowSpecRequest {
            rd: String::new(),
            afi_safi: proto::AddressFamily::Ipv4Flowspec as i32,
            components: rule(port).components,
            allow_missing: false,
            owner: owner.into(),
            override_owner: false,
        };

        // "ctl" owns a route and the =80 rule; the /24 and the =443 rule are
        // unowned.
        let generation = svc
            .add_leased_path(Request::new(leased_path("ctl", 30)))
            .await
            .unwrap()
            .into_inner()
            .generation;
        svc.add_leased_flow_spec(Request::new(proto::AddLeasedFlowSpecRequest {
            rule: Some(rule("=80")),
            lease: lease("ctl"),
        }))
        .await
        .unwrap();
        svc.add_path(Request::new(unowned_path())).await.unwrap();
        svc.add_flow_spec(Request::new(rule("=443"))).await.unwrap();

        let leased_path_add = |path, owner| {
            svc.add_leased_path(Request::new(proto::AddLeasedPathRequest {
                path: Some(path),
                lease: lease(owner),
            }))
        };
        let leased_rule_add = |port, owner| {
            svc.add_leased_flow_spec(Request::new(proto::AddLeasedFlowSpecRequest {
                rule: Some(rule(port)),
                lease: lease(owner),
            }))
        };
        let cases = [
            (
                "AddLeasedPath onto another owner's key",
                leased_path_add(owned_path(), "other").await.unwrap_err(),
                "OWNER_MISMATCH",
            ),
            (
                "AddLeasedPath onto an unowned key",
                leased_path_add(unowned_path(), "ctl").await.unwrap_err(),
                "KEY_UNOWNED",
            ),
            (
                "AddLeasedFlowSpec onto another owner's key",
                leased_rule_add("=80", "other").await.unwrap_err(),
                "OWNER_MISMATCH",
            ),
            (
                "AddLeasedFlowSpec onto an unowned key",
                leased_rule_add("=443", "ctl").await.unwrap_err(),
                "KEY_UNOWNED",
            ),
            (
                "AddPath onto an owned key",
                svc.add_path(Request::new(owned_path())).await.unwrap_err(),
                "OWNER_MISMATCH",
            ),
            (
                "AddFlowSpec onto an owned key",
                svc.add_flow_spec(Request::new(rule("=80")))
                    .await
                    .unwrap_err(),
                "OWNER_MISMATCH",
            ),
            (
                "DeletePath by the wrong owner",
                svc.delete_path(Request::new(delete_path(owned_path(), "")))
                    .await
                    .unwrap_err(),
                "OWNER_MISMATCH",
            ),
            (
                "DeletePath of an unowned key by an owner",
                svc.delete_path(Request::new(delete_path(unowned_path(), "ctl")))
                    .await
                    .unwrap_err(),
                "KEY_UNOWNED",
            ),
            (
                "DeleteFlowSpec by the wrong owner",
                svc.delete_flow_spec(Request::new(delete_rule("=80", "other")))
                    .await
                    .unwrap_err(),
                "OWNER_MISMATCH",
            ),
            (
                "DeleteFlowSpec of an unowned key by an owner",
                svc.delete_flow_spec(Request::new(delete_rule("=443", "ctl")))
                    .await
                    .unwrap_err(),
                "KEY_UNOWNED",
            ),
            (
                "RenewLease of a generation that is not live",
                svc.renew_lease(Request::new(proto::RenewLeaseRequest {
                    owner: "other".into(),
                    generation,
                    lease_seconds: 30,
                }))
                .await
                .unwrap_err(),
                "GENERATION_NOT_LIVE",
            ),
        ];
        for (case, status, reason) in &cases {
            assert_eq!(lease_conflict_reason(status), *reason, "{case}");
        }

        drop((svc, rib_tx));
        manager_task.await.unwrap();
    }

    /// The controller contract against a real RIB: a leased add returns the
    /// owner's generation, renewal of that generation succeeds and of any
    /// other is `FAILED_PRECONDITION`, the lease table lists it, and the
    /// local read-back carries owner, generation and remaining lease.
    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "one controller session: add, renew, stale renewals, list, read-back and delete"
    )]
    async fn leased_injection_renewal_and_read_back() {
        use proto::rib_service_server::RibService as _;

        let (rib_tx, rib_rx) = mpsc::channel(64);
        let manager = rustbgpd_rib::RibManager::new(
            rib_rx,
            mpsc::channel(1).1,
            None,
            None,
            rustbgpd_telemetry::BgpMetrics::new(),
        );
        let leases = manager.injection_leases();
        let manager_task = tokio::spawn(manager.run());
        let svc =
            InjectionService::new(rib_tx.clone(), AuthTier::OperatorOnly, Arc::clone(&leases));
        let rib = crate::rib_service::RibService::new(rib_tx.clone())
            .with_injection_leases(Arc::clone(&leases));

        let added = svc
            .add_leased_path(Request::new(leased_path("ctl", 30)))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            added.result.unwrap().outcome(),
            proto::PathInjectOutcome::Created
        );
        let generation = added.generation.unwrap();
        assert_eq!(generation.incarnation, leases.incarnation());

        let renewed = svc
            .renew_lease(Request::new(proto::RenewLeaseRequest {
                owner: "ctl".into(),
                generation: Some(generation),
                lease_seconds: 60,
            }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(renewed.generation, Some(generation));
        assert_eq!(renewed.lease_remaining_ms, 60_000);

        for (owner, stale) in [
            (
                "ctl",
                proto::LeaseGeneration {
                    sequence: generation.sequence + 1,
                    ..generation
                },
            ),
            (
                "ctl",
                proto::LeaseGeneration {
                    incarnation: generation.incarnation ^ 1,
                    ..generation
                },
            ),
            ("other", generation),
        ] {
            let error = svc
                .renew_lease(Request::new(proto::RenewLeaseRequest {
                    owner: owner.into(),
                    generation: Some(stale),
                    lease_seconds: 60,
                }))
                .await
                .unwrap_err();
            assert_eq!(error.code(), tonic::Code::FailedPrecondition);
        }

        let listed = svc
            .list_injection_leases(Request::new(proto::ListInjectionLeasesRequest::default()))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(listed.leases.len(), 1);
        assert_eq!(listed.leases[0].owner, "ctl");
        assert_eq!(listed.leases[0].lease_seconds, 60);

        let local = rib
            .list_received_routes(Request::new(proto::ListRoutesRequest {
                neighbor_address: "0.0.0.0".into(),
                ..Default::default()
            }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(local.routes.len(), 1);
        let row = &local.routes[0];
        assert_eq!(row.injection_owner, "ctl");
        assert_eq!(row.lease_generation, Some(generation));
        assert!(
            row.lease_remaining_ms
                .is_some_and(|ms| ms > 0 && ms <= 60_000)
        );

        // A leased rule joins the owner's generation. The locally injected
        // view reports its lease; the selected view does not.
        let rule = svc
            .add_leased_flow_spec(Request::new(proto::AddLeasedFlowSpecRequest {
                rule: Some(proto::AddFlowSpecRequest {
                    rd: String::new(),
                    route_targets: Vec::new(),
                    afi_safi: proto::AddressFamily::Ipv4Flowspec as i32,
                    components: flowspec_rule_components(),
                    actions: vec![flowspec_rate(0.0)],
                    communities: vec![],
                    extended_communities: vec![],
                    ipv6_extended_communities: vec![],
                }),
                lease: Some(proto::InjectionLease {
                    owner: "ctl".into(),
                    lease_seconds: 30,
                }),
            }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(rule.generation, Some(generation));
        let list_rules = |received: &str| proto::ListFlowSpecRequest {
            afi_safi: proto::AddressFamily::Ipv4Flowspec as i32,
            received_peer_address: received.into(),
            ..Default::default()
        };
        let local = rib
            .list_flow_spec_routes(Request::new(list_rules("0.0.0.0")))
            .await
            .unwrap()
            .into_inner();
        let entry = local.received_routes[0].route.as_ref().unwrap();
        assert_eq!(entry.injection_owner, "ctl");
        assert_eq!(entry.lease_generation, Some(generation));
        assert!(
            entry
                .lease_remaining_ms
                .is_some_and(|ms| ms > 0 && ms <= 60_000)
        );
        let selected = rib
            .list_flow_spec_routes(Request::new(list_rules("")))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(selected.routes.len(), 1);
        assert_eq!(selected.routes[0].injection_owner, "");
        assert_eq!(selected.routes[0].lease_remaining_ms, None);

        // An unowned delete of the owned route is refused; the owner's works.
        let delete = |owner: &str| proto::DeletePathRequest {
            prefix: "198.51.100.7".into(),
            prefix_length: 32,
            path_id: 0,
            allow_missing: false,
            owner: owner.into(),
            override_owner: false,
        };
        assert_eq!(
            svc.delete_path(Request::new(delete("")))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::FailedPrecondition
        );
        assert_eq!(
            svc.delete_path(Request::new(delete("ctl")))
                .await
                .unwrap()
                .into_inner()
                .outcome(),
            proto::PathDeleteOutcome::Deleted
        );

        drop((svc, rib, rib_tx));
        manager_task.await.unwrap();
    }

    /// A real RIB, its lease table and an injection service over it.
    struct GuardedRig {
        svc: InjectionService,
        rib: crate::rib_service::RibService,
        leases: Arc<InjectionLeases>,
        rib_tx: mpsc::Sender<RibUpdate>,
        manager_task: tokio::task::JoinHandle<()>,
    }

    impl GuardedRig {
        fn start() -> Self {
            let (rib_tx, rib_rx) = mpsc::channel(64);
            let manager = rustbgpd_rib::RibManager::new(
                rib_rx,
                mpsc::channel(1).1,
                None,
                None,
                rustbgpd_telemetry::BgpMetrics::new(),
            );
            let leases = manager.injection_leases();
            let manager_task = tokio::spawn(manager.run());
            let svc =
                InjectionService::new(rib_tx.clone(), AuthTier::OperatorOnly, Arc::clone(&leases));
            let rib = crate::rib_service::RibService::new(rib_tx.clone())
                .with_injection_leases(Arc::clone(&leases));
            Self {
                svc,
                rib,
                leases,
                rib_tx,
                manager_task,
            }
        }

        async fn stop(self) {
            drop((self.svc, self.rib, self.rib_tx));
            self.manager_task.await.unwrap();
        }

        async fn window(&self, owner: &str) -> proto::MutationWindow {
            self.svc
                .issue_mutation_window(Request::new(proto::IssueMutationWindowRequest {
                    owner: owner.into(),
                    window_seconds: 120,
                }))
                .await
                .unwrap()
                .into_inner()
                .window
                .unwrap()
        }

        async fn add(
            &self,
            port: &str,
            rate: f32,
            owner: &str,
            window: Option<proto::MutationWindow>,
            revision: u64,
        ) -> Result<proto::AddGuardedFlowSpecResponse, Status> {
            self.svc
                .add_guarded_flow_spec(Request::new(proto::AddGuardedFlowSpecRequest {
                    rule: Some(guarded_rule(port, rate)),
                    lease: Some(proto::InjectionLease {
                        owner: owner.into(),
                        lease_seconds: 60,
                    }),
                    window,
                    admission_revision: revision,
                }))
                .await
                .map(Response::into_inner)
        }

        async fn delete(
            &self,
            port: &str,
            owner: &str,
            revision: u64,
        ) -> Result<proto::DeleteGuardedFlowSpecResponse, Status> {
            self.svc
                .delete_guarded_flow_spec(Request::new(proto::DeleteGuardedFlowSpecRequest {
                    rd: String::new(),
                    afi_safi: proto::AddressFamily::Ipv4Flowspec as i32,
                    components: guarded_rule(port, 0.0).components,
                    owner: owner.into(),
                    admission_revision: revision,
                }))
                .await
                .map(Response::into_inner)
        }

        /// The local rules, by destination port, with owner, revision and
        /// payload rate.
        async fn local_rules(
            &self,
        ) -> Vec<(String, String, Option<u64>, Vec<proto::FlowSpecAction>)> {
            use proto::rib_service_server::RibService as _;
            let mut rules: Vec<_> = self
                .rib
                .list_flow_spec_routes(Request::new(proto::ListFlowSpecRequest {
                    afi_safi: proto::AddressFamily::Ipv4Flowspec as i32,
                    received_peer_address: "0.0.0.0".into(),
                    ..Default::default()
                }))
                .await
                .unwrap()
                .into_inner()
                .received_routes
                .into_iter()
                .filter_map(|row| row.route)
                .map(|route| {
                    (
                        route.components[1].value.clone(),
                        route.injection_owner,
                        route.admission_revision,
                        route.actions,
                    )
                })
                .collect();
            rules.sort_by(|a, b| a.0.cmp(&b.0));
            rules
        }
    }

    fn guarded_rule(port: &str, rate: f32) -> proto::AddFlowSpecRequest {
        let mut components = flowspec_rule_components();
        components[1].value = port.into();
        proto::AddFlowSpecRequest {
            rd: String::new(),
            route_targets: Vec::new(),
            afi_safi: proto::AddressFamily::Ipv4Flowspec as i32,
            components,
            actions: vec![flowspec_rate(rate)],
            communities: vec![],
            extended_communities: vec![],
            ipv6_extended_communities: vec![],
        }
    }

    #[tokio::test(start_paused = true)]
    async fn guarded_add_reports_the_live_owner_limit() {
        let rig = GuardedRig::start();
        for i in 0..MAX_LIVE_OWNERS {
            let owner = format!("owner{i}");
            let window = rig.window(&owner).await;
            rig.add(&format!("={}", i + 1), 0.0, &owner, Some(window), 1)
                .await
                .unwrap();
        }
        let before = rig.local_rules().await;
        let window = rig.window("late").await;
        let error = rig
            .add("=443", 0.0, "late", Some(window), 1)
            .await
            .unwrap_err();
        assert_limit(&error, "LEASE_OWNER_LIMIT", "64");
        assert_eq!(rig.local_rules().await, before);
        assert_eq!(rig.leases.list(Some("guarded:late")).len(), 0);
        rig.stop().await;
    }

    #[test]
    fn key_limit_is_distinct_from_the_owner_limit() {
        let error = RibCommandError::ResourceExhausted(
            InjectionLimit::KeysPerOwner,
            "no space".to_string(),
        );
        assert_limit(
            &map_rib_command_error("AddLeasedFlowSpec", error),
            "LEASE_KEY_LIMIT",
            "16384",
        );
    }

    #[tokio::test(start_paused = true)]
    async fn mutation_windows_report_the_global_limit() {
        let rig = GuardedRig::start();
        for i in 0..MAX_LIVE_WINDOWS {
            rig.window(&format!("owner{}", i / MAX_LIVE_WINDOWS_PER_OWNER))
                .await;
        }
        let error = rig
            .svc
            .issue_mutation_window(Request::new(proto::IssueMutationWindowRequest {
                owner: "late".into(),
                window_seconds: 30,
            }))
            .await
            .unwrap_err();
        assert_limit(&error, "GLOBAL_WINDOW_LIMIT", "4096");
        rig.stop().await;
    }

    /// Every ADR-0144 §1 definitive refusal of the four guarded RPCs, at the
    /// API boundary, against a real RIB: `INVALID_ARGUMENT` for malformed
    /// input, `FAILED_PRECONDITION` with `WINDOW_NOT_LIVE`,
    /// `REVISION_MISMATCH`, `OWNER_MISMATCH`, `KEY_UNOWNED` or
    /// `GENERATION_NOT_LIVE`, and `RESOURCE_EXHAUSTED` for the window cap.
    /// None changes the guarded rule, its revision or the lease.
    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "one table of every status across the four guarded RPCs"
    )]
    async fn guarded_rpcs_map_every_definitive_refusal() {
        let rig = GuardedRig::start();
        let window = rig.window("ctl").await;
        let added = rig.add("=80", 0.0, "ctl", Some(window), 1).await.unwrap();
        assert_eq!(
            added.result.unwrap().outcome(),
            proto::FlowSpecInjectOutcome::Created
        );
        let generation = added.generation.unwrap();
        // A legacy owner holds =443; =8080 is unowned.
        rig.svc
            .add_leased_flow_spec(Request::new(proto::AddLeasedFlowSpecRequest {
                rule: Some(guarded_rule("=443", 0.0)),
                lease: Some(proto::InjectionLease {
                    owner: "ctl".into(),
                    lease_seconds: 30,
                }),
            }))
            .await
            .unwrap();
        rig.svc
            .add_flow_spec(Request::new(guarded_rule("=8080", 0.0)))
            .await
            .unwrap();
        let foreign = rig.window("other").await;
        let elsewhere = proto::MutationWindow {
            incarnation: window.incarnation ^ 1,
            ..window
        };
        let before = rig.local_rules().await;
        let lease_before = rig.leases.list(Some("guarded:ctl"));

        let issue = |owner: &str, window_seconds| {
            rig.svc
                .issue_mutation_window(Request::new(proto::IssueMutationWindowRequest {
                    owner: owner.into(),
                    window_seconds,
                }))
        };
        let renew = |window, generation, lease_seconds| {
            rig.svc
                .renew_guarded_lease(Request::new(proto::RenewGuardedLeaseRequest {
                    owner: "ctl".into(),
                    generation,
                    lease_seconds,
                    window,
                }))
        };
        let invalid = [
            (
                "issue: malformed owner",
                issue("bad owner", 30).await.unwrap_err(),
            ),
            (
                "issue: guarded-form owner",
                issue("guarded:ctl", 30).await.unwrap_err(),
            ),
            ("issue: zero window", issue("ctl", 0).await.unwrap_err()),
            (
                "issue: oversized window",
                issue("ctl", 121).await.unwrap_err(),
            ),
            (
                "add: revision 0",
                rig.add("=80", 0.0, "ctl", Some(window), 0)
                    .await
                    .unwrap_err(),
            ),
            (
                "add: no window",
                rig.add("=80", 0.0, "ctl", None, 1).await.unwrap_err(),
            ),
            (
                "add: malformed owner",
                rig.add("=80", 0.0, "a:b", Some(window), 1)
                    .await
                    .unwrap_err(),
            ),
            (
                "delete: revision 0",
                rig.delete("=80", "ctl", 0).await.unwrap_err(),
            ),
            (
                "delete: malformed owner",
                rig.delete("=80", "guarded:ctl", 1).await.unwrap_err(),
            ),
            (
                "renew: no window",
                renew(None, Some(generation), 60).await.unwrap_err(),
            ),
            (
                "renew: no generation",
                renew(Some(window), None, 60).await.unwrap_err(),
            ),
            (
                "renew: lease below 5 s",
                renew(Some(window), Some(generation), 4).await.unwrap_err(),
            ),
        ];
        for (case, status) in &invalid {
            assert_eq!(status.code(), tonic::Code::InvalidArgument, "{case}");
            if case.ends_with("revision 0") {
                // Writes and reads share the field name admission_revision.
                assert_eq!(
                    status.message(),
                    "admission_revision must be nonzero",
                    "{case}"
                );
            }
        }
        let missing_rule = rig
            .svc
            .add_guarded_flow_spec(Request::new(proto::AddGuardedFlowSpecRequest {
                rule: None,
                lease: Some(proto::InjectionLease {
                    owner: "ctl".into(),
                    lease_seconds: 60,
                }),
                window: Some(window),
                admission_revision: 1,
            }))
            .await
            .unwrap_err();
        assert_eq!(missing_rule.code(), tonic::Code::InvalidArgument);

        let conflicts = [
            (
                "add: another owner's window",
                rig.add("=80", 0.0, "ctl", Some(foreign), 1)
                    .await
                    .unwrap_err(),
                "WINDOW_NOT_LIVE",
            ),
            (
                "add: another process's window",
                rig.add("=80", 0.0, "ctl", Some(elsewhere), 1)
                    .await
                    .unwrap_err(),
                "WINDOW_NOT_LIVE",
            ),
            (
                "add: same revision, another payload",
                rig.add("=80", 1.0, "ctl", Some(window), 1)
                    .await
                    .unwrap_err(),
                "REVISION_MISMATCH",
            ),
            (
                "add: another revision",
                rig.add("=80", 0.0, "ctl", Some(window), 2)
                    .await
                    .unwrap_err(),
                "REVISION_MISMATCH",
            ),
            (
                "add: a legacy owner's key",
                rig.add("=443", 0.0, "ctl", Some(window), 1)
                    .await
                    .unwrap_err(),
                "OWNER_MISMATCH",
            ),
            (
                "add: an unowned key",
                rig.add("=8080", 0.0, "ctl", Some(window), 1)
                    .await
                    .unwrap_err(),
                "KEY_UNOWNED",
            ),
            (
                "delete: another revision",
                rig.delete("=80", "ctl", 2).await.unwrap_err(),
                "REVISION_MISMATCH",
            ),
            (
                "delete: another guarded owner",
                rig.delete("=80", "other", 1).await.unwrap_err(),
                "OWNER_MISMATCH",
            ),
            (
                "delete: a legacy owner's key",
                rig.delete("=443", "ctl", 1).await.unwrap_err(),
                "OWNER_MISMATCH",
            ),
            (
                "delete: an unowned key",
                rig.delete("=8080", "ctl", 1).await.unwrap_err(),
                "KEY_UNOWNED",
            ),
            (
                "renew: another owner's window",
                renew(Some(foreign), Some(generation), 60)
                    .await
                    .unwrap_err(),
                "WINDOW_NOT_LIVE",
            ),
            (
                "renew: a generation that is not live",
                renew(
                    Some(window),
                    Some(proto::LeaseGeneration {
                        sequence: generation.sequence + 7,
                        ..generation
                    }),
                    60,
                )
                .await
                .unwrap_err(),
                "GENERATION_NOT_LIVE",
            ),
        ];
        for (case, status, reason) in &conflicts {
            assert_eq!(lease_conflict_reason(status), *reason, "{case}");
        }
        assert_eq!(rig.local_rules().await, before, "no refusal changed a rule");
        assert_eq!(rig.leases.list(Some("guarded:ctl")).len(), 1);
        assert_eq!(
            rig.leases.list(Some("guarded:ctl"))[0].generation,
            lease_before[0].generation
        );

        // "ctl" holds one live window; 63 more fill its allowance.
        for _ in 1..MAX_LIVE_WINDOWS_PER_OWNER {
            issue("ctl", 30).await.unwrap();
        }
        let exhausted = issue("ctl", 30).await.unwrap_err();
        assert_limit(&exhausted, "OWNER_WINDOW_LIMIT", "64");

        // An absent rule is NOT_PRESENT; the guarded rule deletes at its
        // revision.
        assert_eq!(
            rig.delete("=81", "ctl", 1).await.unwrap().outcome(),
            proto::FlowSpecDeleteOutcome::NotPresent
        );
        assert_eq!(
            rig.delete("=80", "ctl", 1).await.unwrap().outcome(),
            proto::FlowSpecDeleteOutcome::Deleted
        );
        rig.stop().await;
    }

    /// A window that expired while the add was in flight is refused at
    /// commit with `WINDOW_NOT_LIVE`, as is a renewal through it; nothing
    /// starts. A renewal through a live window is capped at its expiry.
    #[tokio::test(start_paused = true)]
    async fn an_expired_window_is_refused_and_a_live_one_caps_renewal() {
        let rig = GuardedRig::start();
        let short = rig
            .svc
            .issue_mutation_window(Request::new(proto::IssueMutationWindowRequest {
                owner: "ctl".into(),
                window_seconds: 5,
            }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(short.window_remaining_ms, 5_000);
        let long = rig.window("ctl").await;
        let generation = rig
            .add("=80", 0.0, "ctl", Some(long), 1)
            .await
            .unwrap()
            .generation;
        tokio::time::advance(std::time::Duration::from_secs(5)).await;
        let late = rig
            .add("=81", 0.0, "ctl", short.window, 1)
            .await
            .unwrap_err();
        assert_eq!(lease_conflict_reason(&late), "WINDOW_NOT_LIVE");
        let renewal = rig
            .svc
            .renew_guarded_lease(Request::new(proto::RenewGuardedLeaseRequest {
                owner: "ctl".into(),
                generation,
                lease_seconds: 60,
                window: short.window,
            }))
            .await
            .unwrap_err();
        assert_eq!(lease_conflict_reason(&renewal), "WINDOW_NOT_LIVE");
        assert_eq!(rig.local_rules().await.len(), 1);
        let renewed = rig
            .svc
            .renew_guarded_lease(Request::new(proto::RenewGuardedLeaseRequest {
                owner: "ctl".into(),
                generation,
                lease_seconds: 3600,
                window: Some(long),
            }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(renewed.generation, generation);
        assert!(renewed.lease_remaining_ms <= 115_000, "{renewed:?}");
        rig.stop().await;
    }

    /// The guarded read-back: the local `FlowSpec` view and the guarded
    /// owner's key listing report the owner as `guarded:<owner>` with the
    /// admission revision, and the lease listing filters on that name. A
    /// legacy leased rule reports no revision.
    #[tokio::test]
    async fn guarded_read_back_reports_owner_and_revision() {
        let rig = GuardedRig::start();
        let window = rig.window("ctl").await;
        let generation = rig
            .add("=80", 0.0, "ctl", Some(window), 7)
            .await
            .unwrap()
            .generation;
        rig.add("=81", 0.0, "ctl", Some(window), 8).await.unwrap();
        rig.svc
            .add_leased_flow_spec(Request::new(proto::AddLeasedFlowSpecRequest {
                rule: Some(guarded_rule("=443", 0.0)),
                lease: Some(proto::InjectionLease {
                    owner: "ctl".into(),
                    lease_seconds: 30,
                }),
            }))
            .await
            .unwrap();
        let rules = rig.local_rules().await;
        assert_eq!(
            rules
                .iter()
                .map(|(port, owner, revision, _)| (port.as_str(), owner.as_str(), *revision))
                .collect::<Vec<_>>(),
            [
                ("==443", "ctl", None),
                ("==80", "guarded:ctl", Some(7)),
                ("==81", "guarded:ctl", Some(8))
            ]
        );
        // A one-key page walk of the guarded owner resumes by its token,
        // whose owner field holds the guarded name's ':'.
        let mut revisions = Vec::new();
        let mut page_token = String::new();
        loop {
            let page = rig
                .svc
                .list_leased_keys(Request::new(proto::ListLeasedKeysRequest {
                    owner: "guarded:ctl".into(),
                    page_size: 1,
                    page_token,
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(page.generation, generation);
            revisions.extend(page.keys.iter().map(|key| key.admission_revision));
            if page.next_page_token.is_empty() {
                break;
            }
            page_token = page.next_page_token;
        }
        assert_eq!(revisions, [Some(7), Some(8)]);
        let leases = rig
            .svc
            .list_injection_leases(Request::new(proto::ListInjectionLeasesRequest {
                owner: "guarded:ctl".into(),
            }))
            .await
            .unwrap()
            .into_inner()
            .leases;
        assert_eq!(leases.len(), 1);
        assert_eq!(leases[0].generation, generation);
        let malformed = rig
            .svc
            .list_injection_leases(Request::new(proto::ListInjectionLeasesRequest {
                owner: "bad owner".into(),
            }))
            .await
            .unwrap_err();
        assert_eq!(malformed.code(), tonic::Code::InvalidArgument);
        // A guarded name is a read-only form: malformed after the prefix is
        // still refused.
        let malformed = rig
            .svc
            .list_leased_keys(Request::new(proto::ListLeasedKeysRequest {
                owner: "guarded:bad owner".into(),
                ..Default::default()
            }))
            .await
            .unwrap_err();
        assert_eq!(malformed.code(), tonic::Code::InvalidArgument);
        rig.stop().await;
    }

    /// `admission_revision` is part of the lease read-back: it is set, with
    /// `injection_owner`, `lease_generation` and `lease_remaining_ms`, on a
    /// guarded rule in the local-intent view, and nowhere else. A legacy
    /// leased rule reports its owner without a revision, and the selected
    /// view reports neither.
    #[tokio::test]
    async fn admission_revision_reads_back_only_on_guarded_local_intent() {
        use proto::rib_service_server::RibService as _;

        let rig = GuardedRig::start();
        let window = rig.window("ctl").await;
        rig.add("=80", 0.0, "ctl", Some(window), 9).await.unwrap();
        rig.svc
            .add_leased_flow_spec(Request::new(proto::AddLeasedFlowSpecRequest {
                rule: Some(guarded_rule("=443", 0.0)),
                lease: Some(proto::InjectionLease {
                    owner: "legacy".into(),
                    lease_seconds: 30,
                }),
            }))
            .await
            .unwrap();
        let view = |received: &str| proto::ListFlowSpecRequest {
            afi_safi: proto::AddressFamily::Ipv4Flowspec as i32,
            received_peer_address: received.into(),
            ..Default::default()
        };
        let local = rig
            .rib
            .list_flow_spec_routes(Request::new(view("0.0.0.0")))
            .await
            .unwrap()
            .into_inner();
        let mut local: Vec<_> = local
            .received_routes
            .into_iter()
            .filter_map(|row| row.route)
            .map(|route| {
                (
                    route.components[1].value.clone(),
                    route.injection_owner,
                    route.lease_generation.is_some(),
                    route.lease_remaining_ms.is_some(),
                    route.admission_revision,
                )
            })
            .collect();
        local.sort();
        assert_eq!(
            local,
            [
                ("==443".to_string(), "legacy".to_string(), true, true, None),
                (
                    "==80".to_string(),
                    "guarded:ctl".to_string(),
                    true,
                    true,
                    Some(9)
                ),
            ]
        );
        let selected = rig
            .rib
            .list_flow_spec_routes(Request::new(view("")))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(selected.routes.len(), 2);
        for route in &selected.routes {
            assert_no_lease(route);
        }
        rig.stop().await;
    }

    fn assert_no_lease(route: &proto::FlowSpecRouteEntry) {
        assert_eq!(route.injection_owner, "");
        assert_eq!(route.lease_generation, None);
        assert_eq!(route.lease_remaining_ms, None);
        assert_eq!(route.admission_revision, None);
    }

    /// The legacy leased add, `RenewLease` and owner-scoped `DeleteFlowSpec`
    /// cannot reach a guarded owner's rule or lease: each is refused, and the
    /// rule keeps its owner and revision.
    ///
    /// Break-to-red: without the guarded owner namespace, all three succeed.
    #[tokio::test]
    async fn legacy_rpcs_cannot_reach_a_guarded_owner() {
        let rig = GuardedRig::start();
        let window = rig.window("ctl").await;
        let generation = rig
            .add("=80", 0.0, "ctl", Some(window), 1)
            .await
            .unwrap()
            .generation;
        let add = rig
            .svc
            .add_leased_flow_spec(Request::new(proto::AddLeasedFlowSpecRequest {
                rule: Some(guarded_rule("=80", 0.0)),
                lease: Some(proto::InjectionLease {
                    owner: "ctl".into(),
                    lease_seconds: 3600,
                }),
            }))
            .await;
        let renew = rig
            .svc
            .renew_lease(Request::new(proto::RenewLeaseRequest {
                owner: "ctl".into(),
                generation,
                lease_seconds: 3600,
            }))
            .await;
        let delete = rig
            .svc
            .delete_flow_spec(Request::new(proto::DeleteFlowSpecRequest {
                rd: String::new(),
                afi_safi: proto::AddressFamily::Ipv4Flowspec as i32,
                components: guarded_rule("=80", 0.0).components,
                allow_missing: false,
                owner: "ctl".into(),
                override_owner: false,
            }))
            .await;
        assert_eq!(
            [
                add.as_ref().map(|_| ()).map_err(Status::code),
                renew.as_ref().map(|_| ()).map_err(Status::code),
                delete.as_ref().map(|_| ()).map_err(Status::code),
            ],
            [Err(tonic::Code::FailedPrecondition); 3],
            "legacy add, renew and delete must all be refused"
        );
        assert_eq!(lease_conflict_reason(&add.unwrap_err()), "OWNER_MISMATCH");
        assert_eq!(
            lease_conflict_reason(&renew.unwrap_err()),
            "GENERATION_NOT_LIVE"
        );
        assert_eq!(
            lease_conflict_reason(&delete.unwrap_err()),
            "OWNER_MISMATCH"
        );
        let rules = rig.local_rules().await;
        assert_eq!(rules.len(), 1);
        assert_eq!((rules[0].1.as_str(), rules[0].2), ("guarded:ctl", Some(1)));
        let removed = rig
            .svc
            .delete_flow_spec(Request::new(proto::DeleteFlowSpecRequest {
                afi_safi: proto::AddressFamily::Ipv4Flowspec as i32,
                components: guarded_rule("=80", 0.0).components,
                override_owner: true,
                ..Default::default()
            }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(removed.outcome(), proto::FlowSpecDeleteOutcome::Deleted);
        assert_eq!(rig.local_rules().await.len(), 0);
        rig.stop().await;
    }

    /// A delete of revision 1 delivered again after the rule was deleted and
    /// re-added at revision 2 is refused with `REVISION_MISMATCH`: the newer
    /// admission stays, at revision 2 and with its own payload.
    ///
    /// Break-to-red: without the revision check, the late delete removes the
    /// newer admission.
    #[tokio::test]
    async fn a_delayed_guarded_delete_spares_a_newer_admission() {
        let rig = GuardedRig::start();
        let window = rig.window("ctl").await;
        rig.add("=80", 0.0, "ctl", Some(window), 1).await.unwrap();
        assert_eq!(
            rig.delete("=80", "ctl", 1).await.unwrap().outcome(),
            proto::FlowSpecDeleteOutcome::Deleted
        );
        assert_eq!(
            rig.add("=80", 2.0, "ctl", Some(window), 2)
                .await
                .unwrap()
                .result
                .unwrap()
                .outcome(),
            proto::FlowSpecInjectOutcome::Created
        );
        let late = rig.delete("=80", "ctl", 1).await;
        assert_eq!(
            late.as_ref()
                .map_err(lease_conflict_reason)
                .err()
                .as_deref(),
            Some("REVISION_MISMATCH"),
            "{late:?}"
        );
        let rules = rig.local_rules().await;
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].2, Some(2));
        assert_eq!(rules[0].3, vec![flowspec_rate(2.0)]);
        rig.stop().await;
    }

    /// An export policy that denies every IPv4 destination prefix, then
    /// permits only routes carrying `community`. A `FlowSpec` rule without
    /// a destination component has no prefix, so only the community decides.
    fn permit_community_chain(community: u32) -> rustbgpd_policy::PolicyChain {
        use rustbgpd_policy::{CommunityMatch, Policy, PolicyAction, PolicyStatement};
        let statement = |prefix, le, action, match_community| PolicyStatement {
            prefix,
            ge: None,
            le,
            action,
            match_community,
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
            modifications: rustbgpd_policy::RouteModifications::default(),
        };
        rustbgpd_policy::PolicyChain::new(vec![Policy {
            entries: vec![
                statement(
                    Some(Prefix::V4(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0))),
                    Some(32),
                    PolicyAction::Deny,
                    vec![],
                ),
                statement(
                    None,
                    None,
                    PolicyAction::Permit,
                    vec![CommunityMatch::Standard { value: community }],
                ),
            ],
            default_action: PolicyAction::Deny,
        }])
    }

    /// A guarded return-leg rule without a destination component: a source
    /// host, protocol 6, source ports, TCP flags SYN+ACK, a typed
    /// redirect-to-IP and a standard community. It is admitted, renewed and
    /// read back exactly; it is exported only to the peer whose export
    /// policy permits its community; and its delete is fenced by its
    /// admission revision.
    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "one guarded rule's admission, renewal, read-back, export and delete"
    )]
    async fn guarded_destinationless_return_leg_rule_qualifies() {
        // 65000:100 and 65000:999.
        const TAG: u32 = 0xfde8_0064;
        const OTHER_TAG: u32 = 0xfde8_03e7;
        let rig = GuardedRig::start();
        // 10.0.0.1 exports only TAG and 10.0.0.2 only OTHER_TAG.
        let mut outbound = Vec::new();
        for (octet, community) in [(1, TAG), (2, OTHER_TAG)] {
            let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, octet)));
            let (outbound_tx, outbound_rx) = mpsc::channel(64);
            outbound.push(outbound_rx);
            rig.rib_tx
                .send(RibUpdate::SetPeerExportEncoder {
                    peer,
                    session_id: 0,
                    encoder: Arc::new(AcceptAllEncoder),
                })
                .await
                .unwrap();
            rig.rib_tx
                .send(RibUpdate::PeerUp {
                    supersedes: None,
                    peer,
                    session_id: 0,
                    peer_asn: 65_010,
                    peer_router_id: Ipv4Addr::UNSPECIFIED,
                    outbound_tx,
                    export_policy: Some(permit_community_chain(community)),
                    sendable_families: vec![(Afi::Ipv4, rustbgpd_wire::Safi::FlowSpec)],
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
        }
        let component = |kind: u32, prefix: &str, value: &str| proto::FlowSpecComponent {
            r#type: kind,
            prefix: prefix.into(),
            value: value.into(),
            offset: 0,
        };
        // Components in the form read-back renders them, so equality is exact.
        let rule = proto::AddFlowSpecRequest {
            afi_safi: proto::AddressFamily::Ipv4Flowspec as i32,
            components: vec![
                component(2, "198.51.100.7/32", ""),
                component(3, "", "==6"),
                component(6, "", "==80, ==443"),
                component(9, "", "0x0012/match"),
            ],
            actions: vec![proto::FlowSpecAction {
                action: Some(proto::flow_spec_action::Action::RedirectIp(
                    proto::FlowSpecRedirectIp {
                        address: "192.0.2.10".into(),
                        copy: false,
                    },
                )),
            }],
            communities: vec![TAG],
            ..Default::default()
        };
        let window = rig.window("ctl").await;
        let add = |revision| {
            rig.svc
                .add_guarded_flow_spec(Request::new(proto::AddGuardedFlowSpecRequest {
                    rule: Some(rule.clone()),
                    lease: Some(proto::InjectionLease {
                        owner: "ctl".into(),
                        lease_seconds: 60,
                    }),
                    window: Some(window),
                    admission_revision: revision,
                }))
        };
        let added = add(1).await.unwrap().into_inner();
        assert_eq!(
            added.result.unwrap().outcome(),
            proto::FlowSpecInjectOutcome::Created
        );
        let generation = added.generation.unwrap();
        // The same admission again at its revision changes nothing.
        assert_eq!(
            add(1).await.unwrap().into_inner().result.unwrap().outcome(),
            proto::FlowSpecInjectOutcome::Unchanged
        );
        let renewed = rig
            .svc
            .renew_guarded_lease(Request::new(proto::RenewGuardedLeaseRequest {
                owner: "ctl".into(),
                generation: Some(generation),
                lease_seconds: 90,
                window: Some(window),
            }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(renewed.generation, Some(generation));
        assert!(
            renewed.lease_remaining_ms > 60_000 && renewed.lease_remaining_ms <= 90_000,
            "{renewed:?}"
        );

        // Read-back preserves the components, community and redirect
        // exactly, under the guarded owner and revision.
        let local = || async {
            use proto::rib_service_server::RibService as _;
            rig.rib
                .list_flow_spec_routes(Request::new(proto::ListFlowSpecRequest {
                    afi_safi: proto::AddressFamily::Ipv4Flowspec as i32,
                    received_peer_address: "0.0.0.0".into(),
                    ..Default::default()
                }))
                .await
                .unwrap()
                .into_inner()
                .received_routes
                .into_iter()
                .filter_map(|row| row.route)
                .collect::<Vec<_>>()
        };
        let routes = local().await;
        assert_eq!(routes.len(), 1);
        let route = &routes[0];
        assert_eq!(route.components, rule.components);
        assert_eq!(route.communities, rule.communities);
        assert_eq!(route.actions, rule.actions);
        assert_eq!(
            (route.injection_owner.as_str(), route.admission_revision),
            ("guarded:ctl", Some(1))
        );
        // The guarded owner's key listing echoes the same key for a delete.
        let keys = rig
            .svc
            .list_leased_keys(Request::new(proto::ListLeasedKeysRequest {
                owner: "guarded:ctl".into(),
                ..Default::default()
            }))
            .await
            .unwrap()
            .into_inner()
            .keys;
        assert_eq!(keys.len(), 1);
        assert_eq!(
            keys[0].key,
            Some(proto::leased_key::Key::FlowSpec(proto::LeasedFlowSpecKey {
                afi_safi: rule.afi_safi,
                components: rule.components.clone(),
                rd: String::new(),
            }))
        );
        assert_eq!(keys[0].admission_revision, Some(1));

        {
            use proto::rib_service_server::RibService as _;
            let advertised = rig
                .rib
                .list_flow_spec_routes(Request::new(proto::ListFlowSpecRequest {
                    advertised_peer_address: "10.0.0.1".into(),
                    ..Default::default()
                }))
                .await
                .unwrap()
                .into_inner();
            assert!(advertised.advertised_view);
            assert_eq!(advertised.routes.len(), 1);
            assert_no_lease(&advertised.routes[0]);
        }

        // Export policy reads the community of a rule without a destination
        // prefix: committed to the peer that permits it, withheld from the
        // other.
        let export = rig
            .svc
            .list_flow_spec_export_dispositions(Request::new(
                proto::ListFlowSpecExportDispositionsRequest {
                    afi_safi: rule.afi_safi,
                    components: rule.components.clone(),
                    ..Default::default()
                },
            ))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(export.next_page_token, "");
        assert_eq!(
            export
                .peers
                .iter()
                .map(|row| (
                    row.peer_address.as_str(),
                    row.disposition,
                    row.reason.as_str(),
                    row.explain_code.as_str()
                ))
                .collect::<Vec<_>>(),
            [
                (
                    "10.0.0.1",
                    proto::PathExportDisposition::Committed as i32,
                    "",
                    ""
                ),
                (
                    "10.0.0.2",
                    proto::PathExportDisposition::Withheld as i32,
                    "export_policy",
                    "policy_denied"
                ),
            ]
        );

        // The delete is fenced by the admission revision.
        let delete = |revision| {
            rig.svc
                .delete_guarded_flow_spec(Request::new(proto::DeleteGuardedFlowSpecRequest {
                    rd: String::new(),
                    afi_safi: rule.afi_safi,
                    components: rule.components.clone(),
                    owner: "ctl".into(),
                    admission_revision: revision,
                }))
        };
        let stale = delete(2).await.unwrap_err();
        assert_eq!(lease_conflict_reason(&stale), "REVISION_MISMATCH");
        assert_eq!(local().await.len(), 1, "a refused delete keeps the rule");
        assert_eq!(
            delete(1).await.unwrap().into_inner().outcome(),
            proto::FlowSpecDeleteOutcome::Deleted
        );
        assert_eq!(local().await.len(), 0);
        let gone = rig
            .svc
            .list_flow_spec_export_dispositions(Request::new(
                proto::ListFlowSpecExportDispositionsRequest {
                    afi_safi: rule.afi_safi,
                    components: rule.components.clone(),
                    ..Default::default()
                },
            ))
            .await
            .unwrap_err();
        assert_eq!(gone.code(), tonic::Code::NotFound);
        drop(outbound);
        rig.stop().await;
    }

    // Emulate the older generated router by sending only the specified
    // client paths to its unknown-method fallback.
    async fn older_client(
        svc: InjectionService,
        missing: &'static [&'static str],
    ) -> proto::injection_service_client::InjectionServiceClient<tonic::transport::Channel> {
        use hyper_util::rt::TokioIo;
        use proto::injection_service_server::InjectionServiceServer;
        use tonic::codegen::http;
        use tonic::transport::{Endpoint, Server, Uri};

        let older_router = tower::util::MapRequestLayer::new(
            move |mut request: http::Request<tonic::body::Body>| {
                if missing.contains(&request.uri().path()) {
                    let removed = format!("{}Removed", request.uri().path());
                    *request.uri_mut() = removed.parse().unwrap();
                }
                request
            },
        );
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        tokio::spawn(
            Server::builder()
                .layer(older_router)
                .add_service(InjectionServiceServer::new(svc))
                .serve_with_incoming(tokio_stream::once(Ok::<_, std::io::Error>(server_io))),
        );
        let mut client_io = Some(client_io);
        let channel = Endpoint::from_static("http://older-daemon.test")
            .connect_with_connector(tower::service_fn(move |_: Uri| {
                let io = client_io.take();
                async move {
                    io.map(TokioIo::new)
                        .ok_or_else(|| std::io::Error::other("reused"))
                }
            }))
            .await
            .unwrap();
        proto::injection_service_client::InjectionServiceClient::new(channel)
    }

    #[tokio::test]
    async fn an_older_daemon_refuses_every_guarded_method_and_changes_nothing() {
        let rig = GuardedRig::start();
        let svc = InjectionService::new(
            rig.rib_tx.clone(),
            AuthTier::OperatorOnly,
            Arc::clone(&rig.leases),
        );
        let mut client = older_client(
            svc,
            &[
                "/rustbgpd.v1.InjectionService/IssueMutationWindow",
                "/rustbgpd.v1.InjectionService/AddGuardedFlowSpec",
                "/rustbgpd.v1.InjectionService/DeleteGuardedFlowSpec",
                "/rustbgpd.v1.InjectionService/RenewGuardedLease",
            ],
        )
        .await;
        let window = proto::MutationWindow {
            incarnation: rig.leases.incarnation(),
            sequence: 1,
        };
        let codes = [
            client
                .issue_mutation_window(proto::IssueMutationWindowRequest {
                    owner: "ctl".into(),
                    window_seconds: 120,
                })
                .await
                .map(|_| ())
                .map_err(|status| status.code()),
            client
                .add_guarded_flow_spec(proto::AddGuardedFlowSpecRequest {
                    rule: Some(guarded_rule("=80", 0.0)),
                    lease: Some(proto::InjectionLease {
                        owner: "ctl".into(),
                        lease_seconds: 60,
                    }),
                    window: Some(window),
                    admission_revision: 1,
                })
                .await
                .map(|_| ())
                .map_err(|status| status.code()),
            client
                .delete_guarded_flow_spec(proto::DeleteGuardedFlowSpecRequest {
                    afi_safi: proto::AddressFamily::Ipv4Flowspec as i32,
                    components: guarded_rule("=80", 0.0).components,
                    owner: "ctl".into(),
                    admission_revision: 1,
                    ..Default::default()
                })
                .await
                .map(|_| ())
                .map_err(|status| status.code()),
            client
                .renew_guarded_lease(proto::RenewGuardedLeaseRequest {
                    owner: "ctl".into(),
                    generation: Some(proto::LeaseGeneration {
                        incarnation: rig.leases.incarnation(),
                        sequence: 1,
                    }),
                    lease_seconds: 60,
                    window: Some(window),
                })
                .await
                .map(|_| ())
                .map_err(|status| status.code()),
        ];
        assert_eq!(codes, [Err(tonic::Code::Unimplemented); 4]);
        // The legacy methods on the same server still work, so the router
        // was serving.
        assert!(
            client
                .list_injection_leases(proto::ListInjectionLeasesRequest::default())
                .await
                .unwrap()
                .into_inner()
                .leases
                .is_empty(),
            "no lease started"
        );
        assert_eq!(rig.local_rules().await, Vec::new(), "no rule added");
        // The first window this table issues is still sequence 1: none was
        // issued through the older router.
        assert_eq!(rig.window("ctl").await, window);
        drop(client);
        rig.stop().await;
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "covers Type 2, Type 3, and Type 5 add/delete refusals against native routes"
    )]
    async fn delete_and_add_evpn_route_refuse_daemon_originated_routes_all_types() {
        let (rib_tx, rib_rx) = mpsc::channel(32);
        let (_query_tx, query_rx) = mpsc::channel(8);
        let manager = rustbgpd_rib::RibManager::new(
            rib_rx,
            query_rx,
            None,
            None,
            rustbgpd_telemetry::BgpMetrics::new(),
        );
        let leases = manager.injection_leases();
        let rib_handle = tokio::spawn(manager.run());
        let service = InjectionService::new(rib_tx.clone(), AuthTier::OperatorOnly, leases);

        let inject_native = |route: EvpnRoute| {
            let rib_tx = rib_tx.clone();
            async move {
                let rib_route = EvpnRibRoute {
                    route,
                    next_hop: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
                    link_local_next_hop: None,
                    peer: PeerId::LOCAL,
                    attributes: AttrSet::new(vec![
                        PathAttribute::Origin(Origin::Igp),
                        PathAttribute::AsPath(AsPath { segments: vec![] }),
                    ]),
                    received_at: std::time::Instant::now(),
                    origin_type: RouteOrigin::Local,
                    peer_router_id: Ipv4Addr::new(192, 0, 2, 10),
                    is_stale: false,
                    is_llgr_stale: false,
                };
                let (reply_tx, reply_rx) = oneshot::channel();
                rib_tx
                    .send(RibUpdate::InjectEvpn {
                        route: rib_route,
                        origin: LocalEvpnOrigin::Native,
                        reply: reply_tx,
                    })
                    .await
                    .unwrap();
                reply_rx.await.unwrap().unwrap();
            }
        };

        let rd2 = parse_rd("65000:100").unwrap();
        let mac = parse_mac("02:00:00:aa:bb:cc").unwrap();
        inject_native(EvpnRoute::MacIp(EvpnMacIp {
            rd: rd2,
            esi: EthernetSegmentIdentifier::ZERO,
            ethernet_tag: EthernetTagId(0),
            mac,
            ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))),
            label1: MplsLabel::new(100),
            label2: None,
        }))
        .await;

        let rd3 = parse_rd("65000:101").unwrap();
        inject_native(EvpnRoute::Imet(EvpnImet {
            rd: rd3,
            ethernet_tag: EthernetTagId(0),
            originator_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
        }))
        .await;

        let rd5 = parse_rd("65000:5000").unwrap();
        inject_native(EvpnRoute::IpPrefix(EvpnIpPrefixRoute {
            rd: rd5,
            esi: EthernetSegmentIdentifier::ZERO,
            ethernet_tag: EthernetTagId(0),
            prefix: EvpnIpPrefixValue::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 50, 0, 0), 24)),
            gateway: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            label: MplsLabel::new(5000),
        }))
        .await;

        let assert_plain_daemon_refusal = |err: Status, expected_key_fragment: &str| {
            assert_eq!(err.code(), tonic::Code::FailedPrecondition);
            assert!(
                err.details().is_empty(),
                "expected plain FAILED_PRECONDITION without ErrorInfo details"
            );
            assert!(
                err.message().contains("originated by the daemon"),
                "unexpected message: {}",
                err.message()
            );
            assert!(
                err.message().contains(expected_key_fragment)
                    && !err.message().contains("RouteDistinguisher(["),
                "expected readable route key containing {expected_key_fragment:?}: {}",
                err.message()
            );
        };

        // Type 2: API delete and API add refused without changing ownership.
        assert_plain_daemon_refusal(
            service
                .delete_evpn_route(Request::new(proto::DeleteEvpnRouteRequest {
                    route_type: 2,
                    rd: "65000:100".into(),
                    ethernet_tag: 0,
                    mac: "02:00:00:aa:bb:cc".into(),
                    ip: "10.0.0.5".into(),
                    ..Default::default()
                }))
                .await
                .unwrap_err(),
            "mac=02:00:00:aa:bb:cc",
        );
        assert_plain_daemon_refusal(
            service
                .add_evpn_route(Request::new(proto::AddEvpnRouteRequest {
                    route_type: 2,
                    rd: "65000:100".into(),
                    ethernet_tag: 0,
                    mac: "02:00:00:aa:bb:cc".into(),
                    ip: "10.0.0.5".into(),
                    label: 100,
                    next_hop: "192.0.2.99".into(),
                    ..Default::default()
                }))
                .await
                .unwrap_err(),
            "mac=02:00:00:aa:bb:cc",
        );

        // Type 3 IMET: API delete and API add refused.
        assert_plain_daemon_refusal(
            service
                .delete_evpn_route(Request::new(proto::DeleteEvpnRouteRequest {
                    route_type: 3,
                    rd: "65000:101".into(),
                    ethernet_tag: 0,
                    ip: "192.0.2.10".into(),
                    ..Default::default()
                }))
                .await
                .unwrap_err(),
            "originator_ip=192.0.2.10",
        );
        assert_plain_daemon_refusal(
            service
                .add_evpn_route(Request::new(proto::AddEvpnRouteRequest {
                    route_type: 3,
                    rd: "65000:101".into(),
                    ethernet_tag: 0,
                    ip: "192.0.2.10".into(),
                    next_hop: "192.0.2.99".into(),
                    ..Default::default()
                }))
                .await
                .unwrap_err(),
            "originator_ip=192.0.2.10",
        );

        // Type 5 IP Prefix: API delete and API add refused.
        assert_plain_daemon_refusal(
            service
                .delete_evpn_route(Request::new(proto::DeleteEvpnRouteRequest {
                    route_type: 5,
                    rd: "65000:5000".into(),
                    ethernet_tag: 0,
                    prefix: "10.50.0.0".into(),
                    prefix_length: 24,
                    ..Default::default()
                }))
                .await
                .unwrap_err(),
            "prefix=10.50.0.0/24",
        );
        assert_plain_daemon_refusal(
            service
                .add_evpn_route(Request::new(proto::AddEvpnRouteRequest {
                    route_type: 5,
                    rd: "65000:5000".into(),
                    ethernet_tag: 0,
                    prefix: "10.50.0.0".into(),
                    prefix_length: 24,
                    label: 5000,
                    next_hop: "192.0.2.99".into(),
                    router_mac: "02:00:00:00:50:00".into(),
                    route_targets: vec!["65000:5000".into()],
                    ..Default::default()
                }))
                .await
                .unwrap_err(),
            "prefix=10.50.0.0/24",
        );

        // A second Type 3 delete still gets FailedPrecondition, proving the
        // refused adds/deletes did not alter ownership or remove the routes.
        assert_plain_daemon_refusal(
            service
                .delete_evpn_route(Request::new(proto::DeleteEvpnRouteRequest {
                    route_type: 3,
                    rd: "65000:101".into(),
                    ethernet_tag: 0,
                    ip: "192.0.2.10".into(),
                    ..Default::default()
                }))
                .await
                .unwrap_err(),
            "originator_ip=192.0.2.10",
        );

        drop(service);
        drop(rib_tx);
        rib_handle.await.unwrap();
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "covers API add, validation failure, native handoff, and re-add lifecycle"
    )]
    async fn evpn_api_and_native_ownership_handoff_lifecycle() {
        let (rib_tx, rib_rx) = mpsc::channel(32);
        let (_query_tx, query_rx) = mpsc::channel(8);
        let manager = rustbgpd_rib::RibManager::new(
            rib_rx,
            query_rx,
            None,
            None,
            rustbgpd_telemetry::BgpMetrics::new(),
        );
        let leases = manager.injection_leases();
        let rib_handle = tokio::spawn(manager.run());
        let service = InjectionService::new(rib_tx.clone(), AuthTier::OperatorOnly, leases);

        let add_api = || {
            service.add_evpn_route(Request::new(proto::AddEvpnRouteRequest {
                route_type: 3,
                rd: "65000:200".into(),
                ethernet_tag: 0,
                ip: "192.0.2.20".into(),
                next_hop: "192.0.2.20".into(),
                ..Default::default()
            }))
        };
        let delete_api = || {
            service.delete_evpn_route(Request::new(proto::DeleteEvpnRouteRequest {
                route_type: 3,
                rd: "65000:200".into(),
                ethernet_tag: 0,
                ip: "192.0.2.20".into(),
                ..Default::default()
            }))
        };

        // API injects a Type 3 IMET route.
        add_api().await.unwrap();

        // A malformed API add at the same key fails validation and does not
        // alter API ownership (native withdraw still sees NOT_FOUND, API delete
        // still works).
        let invalid = service
            .add_evpn_route(Request::new(proto::AddEvpnRouteRequest {
                route_type: 3,
                rd: "65000:200".into(),
                ethernet_tag: 0,
                ip: "192.0.2.20".into(),
                next_hop: "not-an-ip".into(),
                ..Default::default()
            }))
            .await
            .unwrap_err();
        assert_eq!(invalid.code(), tonic::Code::InvalidArgument);

        let rd = parse_rd("65000:200").unwrap();
        let originator_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 20));
        let native_route = EvpnRibRoute {
            route: EvpnRoute::Imet(EvpnImet {
                rd,
                ethernet_tag: EthernetTagId(0),
                originator_ip,
            }),
            next_hop: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99)),
            link_local_next_hop: None,
            peer: PeerId::LOCAL,
            attributes: AttrSet::new(vec![
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::AsPath(AsPath { segments: vec![] }),
            ]),
            received_at: std::time::Instant::now(),
            origin_type: RouteOrigin::Local,
            peer_router_id: Ipv4Addr::new(192, 0, 2, 99),
            is_stale: false,
            is_llgr_stale: false,
        };
        let key = native_route.key();

        // Native withdraw on an API-owned key returns NotFound and leaves it intact.
        let (reply_tx, reply_rx) = oneshot::channel();
        rib_tx
            .send(RibUpdate::WithdrawEvpn {
                key,
                origin: LocalEvpnOrigin::Native,
                reply: reply_tx,
            })
            .await
            .unwrap();
        assert!(matches!(
            reply_rx.await.unwrap(),
            Err(RibCommandError::NotFound(_))
        ));

        // Native inject replaces the API route and takes native ownership.
        let (reply_tx, reply_rx) = oneshot::channel();
        rib_tx
            .send(RibUpdate::InjectEvpn {
                route: native_route,
                origin: LocalEvpnOrigin::Native,
                reply: reply_tx,
            })
            .await
            .unwrap();
        reply_rx.await.unwrap().unwrap();

        // API delete is now refused with plain FAILED_PRECONDITION.
        let err = delete_api().await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::FailedPrecondition);
        assert_eq!(err.details(), b"");

        // Native withdraw removes the native-owned route.
        let (reply_tx, reply_rx) = oneshot::channel();
        rib_tx
            .send(RibUpdate::WithdrawEvpn {
                key,
                origin: LocalEvpnOrigin::Native,
                reply: reply_tx,
            })
            .await
            .unwrap();
        reply_rx.await.unwrap().unwrap();

        // After native withdraw, API add works again and API delete removes it.
        add_api().await.unwrap();
        delete_api().await.unwrap();
        assert_eq!(
            delete_api().await.unwrap_err().code(),
            tonic::Code::NotFound
        );

        drop(service);
        drop(rib_tx);
        rib_handle.await.unwrap();
    }
}

#[cfg(test)]
mod vpn_flowspec_validation_tests;

#[cfg(test)]
mod vpn_flowspec_tests;

#[cfg(test)]
mod input_validation_tests;

#[cfg(test)]
mod injection_boundaries;
