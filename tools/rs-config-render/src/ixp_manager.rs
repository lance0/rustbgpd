//! Strict, manual IXP Manager v7.4 and v7.5 candidate rendering.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::process::Command;

use serde::{Deserialize, Deserializer};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::Exit;
use crate::ixp_manager_host::RenderBinding;

#[cfg(unix)]
use std::fs::OpenOptions;
#[cfg(unix)]
use std::io::Write as _;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

const SCHEMA_V1: &str = "rustbgpd.ixp-manager.router-config/v1";
const SCHEMA_V2: &str = "rustbgpd.ixp-manager.router-config/v2";
const MAX_FILTERS_PER_CLIENT: usize = 256;
const MAX_FILTERS_TOTAL: usize = 4096;
const MAX_COMPILED_RECEIVE_CELLS: usize = 4096;
const MAX_PROTOCOL_ALIASES: usize = 4096;
const BASE_HYGIENE: &str = include_str!("../../../examples/route-server/hygiene.rpol");

/// IXP Manager 7.4 and 7.5, with a canonical decimal patch release no larger
/// than `u64::MAX` (at most 20 digits). The bounded text keeps the version
/// copied into the render receipt (1 MiB bound) and the lifecycle journal
/// (64 KiB bound) far inside both limits. A new minor release can change the
/// data behind the export, so it is refused until it was tried.
pub(crate) fn is_supported_ixp_version(version: &str) -> bool {
    ["7.4.", "7.5."].iter().any(|minor| {
        version
            .strip_prefix(minor)
            .is_some_and(|patch| patch.parse::<u64>().is_ok_and(|n| n.to_string() == patch))
    })
}

/// The IXP Manager version that an export names, if this renderer supports it.
#[cfg(unix)]
pub(crate) fn supported_version(input: &[u8]) -> Option<String> {
    let export: serde_json::Value = serde_json::from_slice(input).ok()?;
    let version = export.pointer("/ixp_manager/version")?.as_str()?;
    is_supported_ixp_version(version).then(|| version.to_owned())
}

/// The prefixes `avoid_martians` in IXP Manager v7.4's BIRD templates rejects,
/// in the same order. Its `0.0.0.0/32-` (0.0.0.0 at every length) is written as
/// all of 0.0.0.0/8, which `reject-special-purpose` rejects anyway.
const MARTIANS_V4: &[&str] = &[
    "0.0.0.0/8 le 32",
    "0.0.0.0/0 le 7",
    "10.0.0.0/8 le 32",
    "100.64.0.0/10 le 32",
    "127.0.0.0/8 le 32",
    "169.254.0.0/16 le 32",
    "172.16.0.0/12 le 32",
    "192.0.0.0/24 le 32",
    "192.0.2.0/24 le 32",
    "192.168.0.0/16 le 32",
    "198.18.0.0/15 le 32",
    "198.51.100.0/24 le 32",
    "203.0.113.0/24 le 32",
    "224.0.0.0/4 le 32",
    "240.0.0.0/4 le 32",
];
const MARTIANS_V6: &[&str] = &[
    "::/0",
    "::/96",
    "::/128",
    "::1/128",
    "::ffff:0:0/96 le 128",
    "::e000:0/100 le 128",
    "::7f00:0/104 le 128",
    "::/104 le 128",
    "::ff00:0/104 le 128",
    "::/8 le 128",
    "200::/7 le 128",
    "3ffe::/16 le 128",
    "2001:db8::/32 le 128",
    "2002:e000::/20 le 128",
    "2002:7f00::/24 le 128",
    "2002::/24 le 128",
    "2002:ff00::/24 le 128",
    "2002:a00::/24 le 128",
    "2002:ac10::/28 le 128",
    "2002:c0a8::/32 le 128",
    "fc00::/7 le 128",
    "fe80::/10 le 128",
    "fec0::/10 le 128",
    "ff00::/8 le 128",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SchemaVersion {
    V1,
    V2,
}

impl SchemaVersion {
    const fn schema(self) -> &'static str {
        match self {
            Self::V1 => SCHEMA_V1,
            Self::V2 => SCHEMA_V2,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Refused(&'static str),
    Input,
    /// The output directory exists but is not an empty private directory.
    Output,
    /// Creating or writing `path` failed with an OS error.
    Write {
        action: &'static str,
        path: std::path::PathBuf,
        kind: std::io::ErrorKind,
        cause: String,
    },
    /// The checker binary could not run (`--version` or `--check` failed to
    /// spawn, `--version` exited nonzero or printed an unrecognised line): an
    /// unmet precondition, not a verdict on the candidate.
    CheckerUnavailable,
    /// The checker ran `--check --strict` and rejected the candidate.
    Checker,
}

impl Error {
    pub const fn exit_code(&self) -> Exit {
        match self {
            Self::Input => Exit::InvalidInput,
            Self::Refused(_) | Self::CheckerUnavailable => Exit::Refused,
            Self::Output | Self::Write { .. } => Exit::OutputUnusable,
            Self::Checker => Exit::StrictCheckFailed,
        }
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused(reason) => write!(f, "IXP Manager input refused: {reason}"),
            Self::Input => f.write_str("IXP Manager input is invalid or has an unknown field"),
            Self::Output => {
                f.write_str("candidate output must be an absent or empty private directory")
            }
            Self::Write {
                action,
                path,
                cause,
                ..
            } => write!(f, "cannot {action} {}: {cause}", path.display()),
            Self::CheckerUnavailable => {
                f.write_str("strict checker is unavailable; candidate has no receipt")
            }
            Self::Checker => {
                f.write_str("strict checker rejected the candidate; candidate has no receipt")
            }
        }
    }
}

impl std::error::Error for Error {}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    schema: String,
    ixp_manager: IxpManager,
    router: Router,
    policy: Policy,
    clients: Vec<Client>,
    #[serde(default)]
    ui_filters: Option<Vec<UiFilter>>,
    unsupported: Unsupported,
    complete: Complete,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct IxpManager {
    version: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Router {
    handle: String,
    #[serde(rename = "type")]
    kind: String,
    protocol: u8,
    asn: u32,
    router_id: String,
    peering_ip: String,
    vlan_id: u64,
    quarantine: bool,
    bgp_lc: bool,
    rfc1997_passthru: bool,
    rpki: bool,
    skip_md5: bool,
    #[serde(default)]
    listen_port: Option<u16>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    minimum_prefix_length: u8,
    rtr_caches: Vec<String>,
    no_transit: NoTransit,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct NoTransit {
    source: String,
    asns: Vec<u32>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Client {
    customer_id: u64,
    vlan_interface_id: u64,
    name: String,
    asn: u32,
    address: String,
    peering_ips: Vec<String>,
    max_prefix: u32,
    auth: Auth,
    irr_filter: bool,
    more_specifics: bool,
    origins: Vec<u32>,
    prefixes: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
enum Auth {
    None,
    Md5 { value: String },
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Unsupported {
    active_ui_filters: Vec<ActiveFilter>,
    route_server_skin_files: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ActiveFilter {
    customer_id: u64,
    filter_ids: Vec<u64>,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum FilterAction {
    AsIs,
    NoAdvertise,
    PrependOnce,
    PrependTwice,
    PrependThrice,
}

impl FilterAction {
    const fn prepend_count(self) -> Option<u8> {
        match self {
            Self::PrependOnce => Some(1),
            Self::PrependTwice => Some(2),
            Self::PrependThrice => Some(3),
            Self::AsIs | Self::NoAdvertise => None,
        }
    }

    const fn advertise_function(self) -> Option<u32> {
        match self {
            Self::AsIs => None,
            Self::NoAdvertise => Some(0),
            Self::PrependOnce => Some(101),
            Self::PrependTwice => Some(102),
            Self::PrependThrice => Some(103),
        }
    }

    const fn terminates_receive(self) -> bool {
        matches!(self, Self::AsIs | Self::NoAdvertise)
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FilterPeer {
    customer_id: u64,
    asn: Option<u32>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct UiFilter {
    id: u64,
    customer_id: u64,
    #[serde(deserialize_with = "required_nullable")]
    peer: Option<FilterPeer>,
    #[serde(deserialize_with = "required_nullable")]
    received_prefix: Option<String>,
    #[serde(deserialize_with = "required_nullable")]
    advertised_prefix: Option<String>,
    #[serde(deserialize_with = "required_nullable")]
    protocol: Option<u8>,
    action_advertise: FilterAction,
    action_receive: FilterAction,
    order_by: u32,
}

fn required_nullable<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Complete {
    handle: String,
    client_count: usize,
    #[serde(default)]
    ui_filter_count: Option<usize>,
    marker: String,
}

#[derive(Debug)]
pub struct Candidate {
    pub files: BTreeMap<String, String>,
    pub metadata: Value,
}

fn quoted(value: &str) -> String {
    format!("\"{}\"", crate::toml_escape(value))
}

fn sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .fold(String::with_capacity(64), |mut out, byte| {
            write!(out, "{byte:02x}").expect("String writes cannot fail");
            out
        })
}

fn strictly_sorted<T: Ord>(items: &[T]) -> bool {
    items.windows(2).all(|pair| pair[0] < pair[1])
}

fn prefix_key(raw: &str, family: u8) -> Option<(u128, u8)> {
    let (address, length) = raw.split_once('/')?;
    if address.contains('/') {
        return None;
    }
    let address: IpAddr = address.parse().ok()?;
    let length: u8 = length.parse().ok()?;
    let (bits, width) = match (family, address) {
        (4, IpAddr::V4(ip)) => Some((u128::from(u32::from(ip)), 32)),
        (6, IpAddr::V6(ip)) => Some((u128::from(ip), 128)),
        _ => None,
    }?;
    if length > width {
        return None;
    }
    let host = width - length;
    let host_mask = if host == 128 {
        u128::MAX
    } else {
        (1u128 << host) - 1
    };
    (bits & host_mask == 0).then_some((bits, length))
}

fn canonical_filter_prefix(raw: &str, family: u8) -> bool {
    let Some((address, raw_length)) = raw.split_once('/') else {
        return false;
    };
    let Ok(address) = address.parse::<IpAddr>() else {
        return false;
    };
    let Ok(length) = raw_length.parse::<u8>() else {
        return false;
    };
    prefix_key(raw, family).is_some() && raw == format!("{address}/{length}")
}

#[derive(Clone, Copy)]
struct FilterScope<'a> {
    peer: Option<u32>,
    prefix: Option<&'a str>,
}

fn intersect_axis<T: Copy + Eq>(left: Option<T>, right: Option<T>) -> Option<Option<T>> {
    match (left, right) {
        (Some(left), Some(right)) if left != right => None,
        (Some(value), _) | (_, Some(value)) => Some(Some(value)),
        (None, None) => Some(None),
    }
}

fn scope(filter: &UiFilter) -> FilterScope<'_> {
    FilterScope {
        peer: filter.peer.as_ref().and_then(|peer| peer.asn),
        prefix: filter.received_prefix.as_deref(),
    }
}

fn intersection<'a>(left: &'a UiFilter, right: &'a UiFilter) -> Option<FilterScope<'a>> {
    Some(FilterScope {
        peer: intersect_axis(scope(left).peer, scope(right).peer)?,
        prefix: intersect_axis(scope(left).prefix, scope(right).prefix)?,
    })
}

fn scope_covers(filter: &UiFilter, covered: FilterScope<'_>) -> bool {
    let candidate = scope(filter);
    (candidate.peer.is_none() || candidate.peer == covered.peer)
        && (candidate.prefix.is_none() || candidate.prefix == covered.prefix)
}

#[derive(Debug)]
struct ReceiveCell {
    peer: Option<u32>,
    prefix: Option<String>,
    prepend: u8,
    reject: bool,
}

struct CompiledReceive {
    cells: Vec<ReceiveCell>,
    peers: Vec<u32>,
    prefixes: Vec<String>,
}

fn reachable_receive_overlap(filters: &[&UiFilter]) -> bool {
    filters.iter().enumerate().any(|(right_index, right)| {
        right.action_receive.prepend_count().is_some()
            && filters[..right_index].iter().any(|left| {
                left.action_receive.prepend_count().is_some()
                    && intersection(left, right).is_some_and(|overlap| {
                        !filters[..right_index].iter().rev().any(|filter| {
                            filter.action_receive.terminates_receive()
                                && scope_covers(filter, overlap)
                        })
                    })
            })
    })
}

fn reachable_receive_filters<'a>(filters: &[&'a UiFilter]) -> Vec<&'a UiFilter> {
    filters
        .iter()
        .enumerate()
        .filter_map(|(index, filter)| {
            (!filters[..index].iter().any(|earlier| {
                earlier.action_receive.terminates_receive() && scope_covers(earlier, scope(filter))
            }))
            .then_some(*filter)
        })
        .collect()
}

fn compile_receive_cells(filters: &[&UiFilter]) -> Result<CompiledReceive, Error> {
    let peers = filters
        .iter()
        .filter_map(|filter| scope(filter).peer)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    let prefixes = filters
        .iter()
        .filter_map(|filter| filter.received_prefix.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    let count = (peers.len() + 1)
        .checked_mul(prefixes.len() + 1)
        .filter(|count| *count <= MAX_COMPILED_RECEIVE_CELLS)
        .ok_or(Error::Refused("receive UI-filter cell cap exceeded"))?;
    let mut cells = Vec::with_capacity(count);
    for peer in peers.iter().copied().map(Some).chain(std::iter::once(None)) {
        for prefix in prefixes
            .iter()
            .cloned()
            .map(Some)
            .chain(std::iter::once(None))
        {
            let mut prepend = 0_u8;
            let mut reject = false;
            for filter in filters {
                let candidate = scope(filter);
                if candidate.peer.is_some() && candidate.peer != peer
                    || candidate.prefix.is_some() && candidate.prefix != prefix.as_deref()
                {
                    continue;
                }
                match filter.action_receive {
                    FilterAction::AsIs => {
                        reject = false;
                        break;
                    }
                    FilterAction::NoAdvertise => {
                        reject = true;
                        break;
                    }
                    action => {
                        prepend = prepend
                            .checked_add(action.prepend_count().expect("PREPEND action"))
                            .ok_or(Error::Refused("receive prepend accumulation exceeds 255"))?;
                    }
                }
            }
            cells.push(ReceiveCell {
                peer,
                prefix,
                prepend,
                reject,
            });
        }
    }
    Ok(CompiledReceive {
        cells,
        peers,
        prefixes,
    })
}

fn valid_handle(handle: &str) -> bool {
    !handle.is_empty()
        && handle.len() <= 128
        && handle
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

fn validate(
    document: &Document,
    expected: SchemaVersion,
    ui_filters_present: bool,
    ui_filter_count_present: bool,
) -> Result<Vec<Vec<String>>, Error> {
    if document.schema != expected.schema()
        || !is_supported_ixp_version(&document.ixp_manager.version)
    {
        return Err(Error::Refused("unsupported schema or IXP Manager version"));
    }
    match expected {
        SchemaVersion::V1 if ui_filters_present || ui_filter_count_present => {
            return Err(Error::Refused("router-config/v2 fields require v2"));
        }
        SchemaVersion::V2
            if !ui_filters_present
                || !ui_filter_count_present
                || document.ui_filters.is_none()
                || document.complete.ui_filter_count
                    != document.ui_filters.as_ref().map(Vec::len) =>
        {
            return Err(Error::Refused("incomplete UI-filter export"));
        }
        SchemaVersion::V1 | SchemaVersion::V2 => {}
    }
    let router = &document.router;
    if !valid_handle(&router.handle)
        || router.kind != "route-server"
        || !matches!(router.protocol, 4 | 6)
        || router.asn == 0
        || router.vlan_id == 0
        || router
            .router_id
            .parse::<Ipv4Addr>()
            .map_or(true, |id| id.is_unspecified())
        || router.listen_port == Some(0)
    {
        return Err(Error::Refused("invalid route-server identity"));
    }
    if router.quarantine || !router.bgp_lc {
        return Err(Error::Refused("unsupported route-server mode"));
    }
    let local: IpAddr = router
        .peering_ip
        .parse()
        .map_err(|_| Error::Refused("invalid addressing"))?;
    if (router.protocol == 4) != local.is_ipv4() || !crate::usable_address(&local) {
        return Err(Error::Refused("invalid addressing"));
    }
    if document.policy.no_transit.source != "IXP_NO_TRANSIT_ASNS_OVERRIDE"
        && !(expected == SchemaVersion::V2
            && document.policy.no_transit.source == "IXP_MANAGER_EFFECTIVE_DEFAULT")
    {
        return Err(Error::Refused("unsupported no-transit source"));
    }
    if !strictly_sorted(&document.policy.no_transit.asns)
        || document.policy.no_transit.asns.contains(&0)
    {
        return Err(Error::Refused("invalid no-transit data"));
    }
    if let Some(filter) = document.unsupported.active_ui_filters.first() {
        let _validated_shape = (filter.customer_id, &filter.filter_ids);
        return Err(Error::Refused(
            "active production UI filters are unsupported",
        ));
    }
    if !document.unsupported.route_server_skin_files.is_empty() {
        return Err(Error::Refused(
            "active BIRD skin customization is unsupported",
        ));
    }
    let maximum = if router.protocol == 4 { 32 } else { 128 };
    if document.policy.minimum_prefix_length == 0
        || document.policy.minimum_prefix_length > maximum
        || !strictly_sorted(&document.policy.rtr_caches)
        || document
            .policy
            .rtr_caches
            .iter()
            .any(|cache| match cache.parse::<SocketAddr>() {
                Ok(address) => address.port() == 0,
                Err(_) => true,
            })
        || (router.rpki && document.policy.rtr_caches.is_empty())
    {
        return Err(Error::Refused("invalid RPKI or prefix-length policy"));
    }
    if document.complete.handle != router.handle
        || document.complete.client_count != document.clients.len()
        || document.complete.marker
            != format!("END_OF_RUSTBGPD_IXP_MANAGER_CONFIG_{}", router.handle)
    {
        return Err(Error::Refused("incomplete export marker"));
    }
    if document.clients.len() > MAX_PROTOCOL_ALIASES {
        return Err(Error::Refused("Birdwatcher protocol alias cap exceeded"));
    }
    let mut customers = BTreeMap::new();
    let mut vlis = BTreeSet::new();
    let mut asns = BTreeMap::new();
    let mut addresses = BTreeSet::new();
    // IXP Manager keeps `irrdbfilter` and `rsmorespecifics` per VLAN
    // interface but its BIRD template filters every session of an ASN by the
    // first interface's flags; refuse a member whose interfaces disagree.
    let mut flags = BTreeMap::new();
    // `peering_ips` must be exactly the member's own interface addresses.
    let mut member_addresses = BTreeMap::<u32, BTreeSet<IpAddr>>::new();
    let mut peering = Vec::new();
    let mut effective = Vec::new();
    for client in &document.clients {
        let address: IpAddr = client
            .address
            .parse()
            .map_err(|_| Error::Refused("invalid addressing"))?;
        let peering_ips: Vec<IpAddr> = client
            .peering_ips
            .iter()
            .map(|ip| ip.parse())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| Error::Refused("invalid addressing"))?;
        if client.asn == router.asn {
            return Err(Error::Refused("a member uses the route server's AS number"));
        }
        if client.customer_id == 0
            || client.vlan_interface_id == 0
            || client.asn == 0
            || client.max_prefix == 0
            || (router.protocol == 4) != address.is_ipv4()
            || !crate::usable_address(&address)
            || customers
                .insert(client.customer_id, client.asn)
                .is_some_and(|asn| asn != client.asn)
            || asns
                .insert(client.asn, client.customer_id)
                .is_some_and(|cust| cust != client.customer_id)
            || !vlis.insert(client.vlan_interface_id)
            || !addresses.insert(address)
            || !member_addresses
                .entry(client.asn)
                .or_default()
                .insert(address)
            || peering_ips.is_empty()
            || !strictly_sorted(&peering_ips)
            || !peering_ips.contains(&address)
            || peering_ips
                .iter()
                .any(|ip| (router.protocol == 4) != ip.is_ipv4())
        {
            return Err(Error::Refused("invalid or duplicate client data"));
        }
        if flags
            .insert(
                client.customer_id,
                (client.irr_filter, client.more_specifics),
            )
            .is_some_and(|previous| previous != (client.irr_filter, client.more_specifics))
        {
            return Err(Error::Refused(
                "member interfaces disagree on IRR filtering or more-specifics",
            ));
        }
        peering.push((client.asn, peering_ips.into_iter().collect::<BTreeSet<_>>()));
        let prefixes = if client.irr_filter {
            if client.origins.is_empty()
                || client.origins.contains(&0)
                || !strictly_sorted(&client.origins)
            {
                return Err(Error::Refused("effective IRR origins are unavailable"));
            }
            let keys = client
                .prefixes
                .iter()
                .map(|prefix| prefix_key(prefix, router.protocol))
                .collect::<Option<Vec<_>>>()
                .ok_or(Error::Refused("invalid addressing"))?;
            if keys.is_empty() || !strictly_sorted(&keys) {
                return Err(Error::Refused("effective IRR prefixes are unavailable"));
            }
            let prefixes = client
                .prefixes
                .iter()
                .zip(keys)
                .filter_map(|(prefix, (_, length))| {
                    if client.more_specifics && length > document.policy.minimum_prefix_length {
                        None
                    } else if client.more_specifics
                        && length < document.policy.minimum_prefix_length
                    {
                        Some(format!(
                            "{prefix} le {}",
                            document.policy.minimum_prefix_length
                        ))
                    } else {
                        Some(prefix.clone())
                    }
                })
                .collect::<Vec<_>>();
            if prefixes.is_empty() {
                return Err(Error::Refused("effective IRR prefixes are unavailable"));
            }
            prefixes
        } else {
            Vec::new()
        };
        match &client.auth {
            Auth::None => {}
            Auth::Md5 { .. } if router.skip_md5 => {
                return Err(Error::Refused("MD5 present while skip_md5 is active"));
            }
            Auth::Md5 { value }
                if value.is_empty() || value.len() > 80 || is_placeholder(value) =>
            {
                return Err(Error::Refused("invalid MD5 secret"));
            }
            Auth::Md5 { .. } => {}
        }
        effective.push(prefixes);
    }
    if peering
        .iter()
        .any(|(asn, peering_ips)| Some(peering_ips) != member_addresses.get(asn))
    {
        return Err(Error::Refused("invalid or duplicate client data"));
    }
    validate_ui_filters(document, expected, &customers)?;
    Ok(effective)
}

fn validate_ui_filters(
    document: &Document,
    expected: SchemaVersion,
    customers: &BTreeMap<u64, u32>,
) -> Result<(), Error> {
    let Some(filters) = document.ui_filters.as_deref() else {
        return Ok(());
    };
    if expected != SchemaVersion::V2 || filters.len() > MAX_FILTERS_TOTAL {
        return Err(Error::Refused("UI-filter schema or total cap exceeded"));
    }
    let mut ids = BTreeSet::new();
    let mut per_customer = BTreeMap::<u64, usize>::new();
    let mut previous = None;
    for filter in filters {
        let order_key = (filter.customer_id, filter.order_by);
        let count = per_customer.entry(filter.customer_id).or_default();
        *count += 1;
        if filter.id == 0
            || filter.order_by == 0
            || !ids.insert(filter.id)
            || previous.is_some_and(|previous| previous >= order_key)
            || *count > MAX_FILTERS_PER_CLIENT
            || !customers.contains_key(&filter.customer_id)
            || filter
                .protocol
                .is_some_and(|value| value != document.router.protocol)
            || filter
                .advertised_prefix
                .as_deref()
                .is_some_and(|prefix| !canonical_filter_prefix(prefix, document.router.protocol))
            || filter
                .received_prefix
                .as_deref()
                .is_some_and(|prefix| !canonical_filter_prefix(prefix, document.router.protocol))
        {
            return Err(Error::Refused(
                "invalid UI-filter identity, order, prefix, or cap",
            ));
        }
        if let Some(peer) = &filter.peer
            && (peer.customer_id == 0 || peer.asn.is_none_or(|asn| asn == 0))
        {
            return Err(Error::Refused("UI-filter peer identity is missing"));
        }
        previous = Some(order_key);
    }
    Ok(())
}

fn is_placeholder(secret: &str) -> bool {
    matches!(
        secret.trim().to_ascii_lowercase().as_str(),
        "changeme" | "placeholder" | "<redacted>" | "redacted" | "todo"
    )
}

pub fn render_document(
    input: &[u8],
    restart_seconds: u32,
    binding: &RenderBinding,
    expected: SchemaVersion,
) -> Result<Candidate, Error> {
    if !binding.valid() {
        return Err(Error::Refused("invalid router host binding"));
    }
    if restart_seconds == 0 {
        return Err(Error::Refused("max-prefix restart must be positive"));
    }
    let input_value: Value = serde_json::from_slice(input).map_err(|_| Error::Input)?;
    let ui_filters_present = input_value
        .as_object()
        .is_some_and(|object| object.contains_key("ui_filters"));
    let ui_filter_count_present = input_value
        .get("complete")
        .and_then(Value::as_object)
        .is_some_and(|object| object.contains_key("ui_filter_count"));
    let document: Document = serde_json::from_value(input_value).map_err(|_| Error::Input)?;
    let effective = validate(
        &document,
        expected,
        ui_filters_present,
        ui_filter_count_present,
    )?;
    if document.router.handle != binding.router_handle {
        return Err(Error::Refused("router handle does not match host binding"));
    }
    let runtime = binding
        .runtime_state_dir
        .to_str()
        .ok_or(Error::Refused("runtime state directory must be UTF-8"))?;
    let mut files = BTreeMap::new();
    let mut filters = BTreeMap::<u64, Vec<&UiFilter>>::new();
    for filter in document.ui_filters.as_deref().unwrap_or_default() {
        filters.entry(filter.customer_id).or_default().push(filter);
    }
    files.insert("policy/ixp-hygiene.rpol".into(), render_hygiene(&document));
    let mut irrdb_disabled_clients = Vec::new();
    let mut warnings = Vec::new();
    for (client, prefixes) in document.clients.iter().zip(&effective) {
        let slug = client.vlan_interface_id;
        if !client.irr_filter {
            // Debug-quote the exported name: control characters escape
            // (including C1, which JSON quoting leaves raw), so the receipt
            // warning and the stderr line printed from it cannot forge lines.
            warnings.push(format!(
                "member {:?} (ASN {}, VLI {slug}) has IRR filtering disabled; rendering policy without IRR terms",
                client.name, client.asn
            ));
            irrdb_disabled_clients.push(json!({
                "customer_id": client.customer_id,
                "vlan_interface_id": client.vlan_interface_id,
                "name": client.name,
                "asn": client.asn,
                "address": client.address,
            }));
        }
        files.insert(
            format!("policy/client-{slug}.rpol"),
            render_client(
                client,
                filters.get(&client.customer_id).map_or(&[], Vec::as_slice),
                document.router.asn,
                document.router.rpki,
            )?,
        );
        if client.irr_filter {
            files.insert(
                format!("datasets/client-{slug}-origins.list"),
                render_ixp_asn_dataset(&client.origins),
            );
            files.insert(
                format!("datasets/client-{slug}-prefixes.list"),
                render_ixp_prefix_dataset(prefixes),
            );
        }
    }
    files.insert(
        "birdwatcher-protocol-aliases.conf".into(),
        render_protocol_aliases(&document),
    );
    files.insert(
        "config.toml".into(),
        render_config(&document, restart_seconds, runtime, expected),
    );
    let metadata = json!({
        "input": {"schema": expected.schema(), "ixp_manager_version": document.ixp_manager.version,
            "router_handle": document.router.handle, "sha256": sha256(input)},
        "counts": {"clients": document.clients.len(),
            "prefixes": effective.iter().map(Vec::len).sum::<usize>(),
            "origins": document.clients.iter().filter(|c| c.irr_filter).map(|c| c.origins.len()).sum::<usize>()},
        "refusals": {"status": "passed", "active_ui_filters": 0,
            "route_server_skin_files": 0, "multi_address_clients": 0},
        "host": binding,
        "irrdb_disabled_clients": irrdb_disabled_clients,
        "warnings": warnings,
    });
    Ok(Candidate { files, metadata })
}

fn render_protocol_aliases(document: &Document) -> String {
    let mut clients = document.clients.iter().collect::<Vec<_>>();
    clients.sort_unstable_by_key(|client| client.vlan_interface_id);
    clients.into_iter().fold(String::new(), |mut out, client| {
        writeln!(
            out,
            "pb_{:04}_as{}={}@master{}",
            client.vlan_interface_id, client.asn, client.address, document.router.protocol
        )
        .expect("String writes cannot fail");
        out
    })
}

fn render_config(
    document: &Document,
    restart_seconds: u32,
    runtime: &str,
    expected: SchemaVersion,
) -> String {
    let router = &document.router;
    let mut out = format!(
        "# GENERATED candidate from IXP Manager {}.\n[global]\nasn = {}\nrouter_id = {}\nruntime_state_dir = {}\nlisten_port = {}\nlisten_addresses = [{}]\nebgp_requires_policy = true\n\n[global.telemetry]\nlog_format = \"json\"\n\n[global.telemetry.grpc_uds]\npath = {}\nmode = 0o600\n",
        document.ixp_manager.version,
        router.asn,
        quoted(&router.router_id),
        quoted(runtime),
        router.listen_port.unwrap_or(179),
        quoted(&router.peering_ip),
        quoted(&format!("{runtime}/grpc.sock"))
    );
    if router.rpki {
        out.push_str("\n[rpki]\n");
        for cache in &document.policy.rtr_caches {
            let _ = writeln!(out, "[[rpki.cache_servers]]\naddress = {}", quoted(cache));
        }
    }
    out.push_str("\n[policy.definitions.ixp-transparent-export]\ndefault_action = \"permit\"\n\n[policy]\nrpol_files = [\n    \"policy/ixp-hygiene.rpol\",\n");
    for client in &document.clients {
        let _ = writeln!(
            out,
            "    \"policy/client-{}.rpol\",",
            client.vlan_interface_id
        );
    }
    out.push_str(
        "]\nexport_chain = [\"ixp-transparent-export\", \"ixp-manager-own-as-export-scrub\"]\n",
    );
    for client in &document.clients {
        if !client.irr_filter {
            continue;
        }
        let slug = client.vlan_interface_id;
        let _ = write!(
            out,
            "\n[policy.datasets.client-{slug}-origins]\npath = \"datasets/client-{slug}-origins.list\"\n\
             \n[policy.datasets.client-{slug}-prefixes]\npath = \"datasets/client-{slug}-prefixes.list\"\n"
        );
    }
    for client in &document.clients {
        let family = if router.protocol == 4 {
            "ipv4_unicast"
        } else {
            "ipv6_unicast"
        };
        let _ = write!(
            out,
            "\n[[neighbors]]\naddress = {}\nremote_asn = {}\ndescription = {}\nfamilies = [{}]\nroute_server_client = true\nrole = \"route_server\"\nnext_hop_ownership = \"strict_peer\"\nper_client_best = true\nrs_control_communities = true\ninterpret_rfc1997 = {}\nmax_prefixes_{} = {}\nmax_prefix_restart_seconds = {}\nimport_policy_chain = [\"reject-special-purpose\", \"ixp-hygiene\", \"ixp-manager-hygiene\", \"client-{}\"]\n",
            quoted(&client.address),
            client.asn,
            quoted(&client.name),
            quoted(family),
            !router.rfc1997_passthru,
            if router.protocol == 4 {
                "ipv4_unicast"
            } else {
                "ipv6_unicast"
            },
            client.max_prefix,
            restart_seconds,
            client.vlan_interface_id
        );
        if expected == SchemaVersion::V2
            && document
                .ui_filters
                .as_ref()
                .is_some_and(|filters| filters.iter().any(|f| f.customer_id == client.customer_id))
        {
            let _ = writeln!(
                out,
                "export_policy_chain = [\"ixp-transparent-export\", \"client-{}-receive\", \"ixp-manager-own-as-export-scrub\"]",
                client.vlan_interface_id
            );
        }
        if let Auth::Md5 { value } = &client.auth {
            let _ = writeln!(out, "md5_password = {}", quoted(value));
        }
    }
    out
}

fn render_hygiene(document: &Document) -> String {
    let mut out = BASE_HYGIENE.to_owned();
    out.push_str("\n# IXP Manager effective policy additions.\n");
    let no_transit = &document.policy.no_transit.asns;
    if !no_transit.is_empty() {
        let values = no_transit
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        let regex = no_transit
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join("|");
        let _ = writeln!(out, "asn-set ixp-manager-no-transit-asns {{ {values} }}");
        let _ = writeln!(
            out,
            "policy ixp-manager-hygiene {{\n    term reject-transit-leak {{ if route.as-path matches \"_({regex})_\" {{ reject }} }}"
        );
    } else {
        out.push_str("policy ixp-manager-hygiene {\n");
    }
    let root = if document.router.protocol == 4 {
        "0.0.0.0/0"
    } else {
        "::/0"
    };
    let maximum = if document.router.protocol == 4 {
        32
    } else {
        128
    };
    if document.policy.minimum_prefix_length < maximum {
        let _ = writeln!(
            out,
            "    term reject-too-specific {{ if route.prefix in ixp-manager-too-specific {{ reject }} }}"
        );
    }
    out.push_str(
        "    # IXP Manager's own list, also for members without registry filtering.\n    term reject-bogon { if route.prefix in ixp-manager-martians { reject } }\n",
    );
    out.push_str("    term reject-as-path-too-short { if route.as-path.len == 0 { reject } }\n");
    out.push_str("    term reject-as-path-too-long { if route.as-path.len >= 65 { reject } }\n");
    if document.router.rpki {
        out.push_str("    term reject-rpki-invalid { if route.rpki == invalid { reject } }\n");
    }
    out.push_str("}\n");
    if document.policy.minimum_prefix_length < maximum {
        let _ = writeln!(
            out,
            "prefix-set ixp-manager-too-specific {{ {root} ge {} }}",
            document.policy.minimum_prefix_length + 1
        );
    }
    let _ = writeln!(
        out,
        "prefix-set ixp-manager-martians {{\n    {},\n}}",
        if document.router.protocol == 4 {
            MARTIANS_V4
        } else {
            MARTIANS_V6
        }
        .join(",\n    ")
    );
    let _ = writeln!(
        out,
        "policy ixp-manager-own-as-export-scrub {{\n    term remove-own-as-large-communities {{ remove large-community {}:*:* }}\n    term accept-unmatched {{ accept }}\n}}",
        document.router.asn
    );
    out
}

fn write_filter_term(out: &mut String, name: &str, guards: &[String], action: &str) {
    if guards.is_empty() {
        let _ = writeln!(out, "    term {name} {{ {action} }}");
    } else {
        let _ = writeln!(
            out,
            "    term {name} {{ if {} {{ {action} }} }}",
            guards.join(" && ")
        );
    }
}

fn render_client(
    client: &Client,
    filters: &[&UiFilter],
    router_asn: u32,
    rpki: bool,
) -> Result<String, Error> {
    let slug = client.vlan_interface_id;
    let reachable_receive = reachable_receive_filters(filters);
    // The `.rpol` prepend bound counts fall-through prepend terms as if
    // every guard matched, so when the filters' prepends sum past 255 they
    // render as cells, each prepending its total and accepting, even where
    // no two filters overlap.
    let summed_prepends: u32 = reachable_receive
        .iter()
        .filter_map(|filter| filter.action_receive.prepend_count())
        .map(u32::from)
        .sum();
    let compiled_receive = (reachable_receive_overlap(&reachable_receive)
        || summed_prepends > u32::try_from(rustbgpd_policy::MAX_PREPEND_ASNS).unwrap_or(u32::MAX))
    .then(|| compile_receive_cells(&reachable_receive))
    .transpose()?;
    let mut out = if client.irr_filter {
        format!(
            "# GENERATED IXP Manager IRR policy.\ndataset asn-set client-{slug}-origins\ndataset prefix-set client-{slug}-prefixes\n"
        )
    } else {
        "# GENERATED IXP Manager client policy (IRR filtering disabled).\n".to_owned()
    };
    if let Some(compiled) = &compiled_receive
        && !compiled.prefixes.is_empty()
    {
        let _ = writeln!(out, "prefix-set client-{slug}-ui-receive-prefixes {{");
        for prefix in &compiled.prefixes {
            let _ = writeln!(out, "    {prefix},");
        }
        out.push_str("}\n");
    }
    // IXP Manager accepts an RPKI-valid route after the origin check and
    // before the IRRDB prefix filter (`filter_rpki()` in neighbors.foil.php).
    let rpki_valid_bypass = if rpki { " && route.rpki != valid" } else { "" };
    if client.irr_filter {
        let _ = write!(
            out,
            "policy client-{slug} {{\n    term reject-first-as-not-peer-as {{ if route.as-path.len >= 1 && !(route.as-path matches \"^{}_\") {{ reject }} }}\n    term reject-irrdb-origin-as-filtered {{ if !(route.origin-as in client-{slug}-origins) {{ reject }} }}\n    term reject-irrdb-prefix-filtered {{ if !(route.prefix in client-{slug}-prefixes){rpki_valid_bypass} {{ reject }} }}\n",
            client.asn
        );
    } else {
        let _ = write!(
            out,
            "policy client-{slug} {{\n    term reject-first-as-not-peer-as {{ if route.as-path.len >= 1 && !(route.as-path matches \"^{}_\") {{ reject }} }}\n",
            client.asn
        );
    }
    for filter in filters {
        let Some(function) = filter.action_advertise.advertise_function() else {
            continue;
        };
        let target = filter.peer.as_ref().and_then(|peer| peer.asn).unwrap_or(0);
        let guards = filter
            .advertised_prefix
            .as_ref()
            .map(|prefix| vec![format!("route.prefix == {prefix}")])
            .unwrap_or_default();
        write_filter_term(
            &mut out,
            &format!("ui-advertise-{}", filter.id),
            &guards,
            &format!("add large-community {router_asn}:{function}:{target}"),
        );
    }
    render_informational_terms(&mut out, client.irr_filter, router_asn, rpki);
    out.push_str("    term accept-authorized { accept }\n}\n");
    if filters.is_empty() {
        if client.irr_filter {
            render_ixp_client_tests(&mut out, slug, client.asn, router_asn, rpki);
        } else {
            render_ixp_irr_disabled_client_tests(&mut out, slug, client.asn, router_asn, rpki);
        }
        return Ok(out);
    }
    let _ = writeln!(out, "policy client-{slug}-receive {{");
    if let Some(compiled) = compiled_receive {
        let other_peers = (!compiled.peers.is_empty()).then(|| {
            format!(
                "!(route.as-path matches \"^({})_\")",
                compiled
                    .peers
                    .iter()
                    .map(u32::to_string)
                    .collect::<Vec<_>>()
                    .join("|")
            )
        });
        for (index, cell) in compiled.cells.iter().enumerate() {
            let mut guards = Vec::new();
            match cell.peer {
                Some(peer) => guards.push(format!("route.as-path matches \"^{peer}_\"")),
                None => guards.extend(other_peers.iter().cloned()),
            }
            match &cell.prefix {
                Some(prefix) => guards.push(format!("route.prefix == {prefix}")),
                None if !compiled.prefixes.is_empty() => guards.push(format!(
                    "!(route.prefix in client-{slug}-ui-receive-prefixes)"
                )),
                None => {}
            }
            let action = if cell.reject {
                "reject".to_owned()
            } else if cell.prepend == 0 {
                "accept".to_owned()
            } else {
                format!(
                    "prepend as {} {}; accept",
                    cell.peer
                        .map_or_else(|| "path-first".to_owned(), |peer| peer.to_string()),
                    cell.prepend
                )
            };
            write_filter_term(
                &mut out,
                &format!("ui-receive-cell-{index:04}"),
                &guards,
                &action,
            );
        }
    } else {
        for (index, filter) in filters.iter().enumerate() {
            if filters[..index].iter().any(|earlier| {
                earlier.action_receive.terminates_receive() && scope_covers(earlier, scope(filter))
            }) {
                continue;
            }
            let mut guards = Vec::new();
            if let Some(peer) = &filter.peer {
                guards.push(format!(
                    "route.as-path matches \"^{}_\"",
                    peer.asn.expect("validated peer ASN")
                ));
            }
            if let Some(prefix) = &filter.received_prefix {
                guards.push(format!("route.prefix == {prefix}"));
            }
            let action = match filter.action_receive {
                FilterAction::AsIs => "accept".to_owned(),
                FilterAction::NoAdvertise => "reject".to_owned(),
                action => format!(
                    "prepend as {} {}",
                    filter
                        .peer
                        .as_ref()
                        .and_then(|peer| peer.asn)
                        .map_or_else(|| "path-first".to_owned(), |asn| asn.to_string()),
                    action.prepend_count().expect("PREPEND action")
                ),
            };
            write_filter_term(
                &mut out,
                &format!("ui-receive-{}", filter.id),
                &guards,
                &action,
            );
        }
    }
    out.push_str("    term accept-unmatched { accept }\n}\n");
    if client.irr_filter {
        render_ixp_client_tests(&mut out, slug, client.asn, router_asn, rpki);
    } else {
        render_ixp_irr_disabled_client_tests(&mut out, slug, client.asn, router_asn, rpki);
    }
    Ok(out)
}

/// IXP Manager v7.4's informational large communities on accepted routes
/// (`community-filtering-definitions.foil.php`, set in `neighbors.foil.php`
/// and `rpki.foil.php`). An RPKI-valid route is accepted by `filter_rpki()`
/// before the IRRDB prefix check, so it carries `RS:1000:1` and no `RS:1001:*`.
/// The export scrub removes them toward members, as `f_export_as*` does.
fn render_informational_terms(out: &mut String, irr_filter: bool, router_asn: u32, rpki: bool) {
    let (irrdb, irrdb_value) = if irr_filter {
        ("info-irrdb-valid", 1)
    } else {
        ("info-irrdb-not-checked", 2)
    };
    out.push_str("    # IXP Manager informational communities; the export scrub removes them.\n");
    if rpki {
        let _ = write!(
            out,
            "    term info-rpki-valid {{ if route.rpki == valid {{ add large-community {router_asn}:1000:1 }} }}\n\
             \x20   term info-rpki-unknown {{ if route.rpki == not-found {{ add large-community {router_asn}:1000:2 }} }}\n\
             \x20   term {irrdb} {{ if route.rpki != valid {{ add large-community {router_asn}:1001:{irrdb_value} }} }}\n"
        );
    } else {
        let _ = write!(
            out,
            "    term info-rpki-not-checked {{ add large-community {router_asn}:1000:3 }}\n\
             \x20   term {irrdb} {{ add large-community {router_asn}:1001:{irrdb_value} }}\n"
        );
    }
}

/// The informational communities an accepted RPKI-not-found (or unchecked)
/// route carries, as an `expect ... with` list.
fn informational_with(router_asn: u32, rpki: bool, irrdb_value: u8) -> String {
    let rpki_value = if rpki { 2 } else { 3 };
    format!(
        "with large-community {router_asn}:1000:{rpki_value}, large-community {router_asn}:1001:{irrdb_value}"
    )
}

fn render_ixp_client_tests(
    out: &mut String,
    slug: u64,
    peer_asn: u32,
    router_asn: u32,
    rpki: bool,
) {
    let info = informational_with(router_asn, rpki, 1);
    let _ = write!(
        out,
        "\ntest client-{slug}-synthetic-authorized-route {{\n\
         \x20   dataset client-{slug}-origins {{ 64496 }}\n\
         \x20   dataset client-{slug}-prefixes {{ 192.0.2.0/24 }}\n\
         \x20   route {{ prefix 192.0.2.0/24; as-path \"{peer_asn} 64496\" }}\n\
         \x20   expect client-{slug} == accept {info}\n\
         }}\n\
         \ntest client-{slug}-synthetic-unregistered-origin {{\n\
         \x20   dataset client-{slug}-origins {{ 64498 }}\n\
         \x20   dataset client-{slug}-prefixes {{ 192.0.2.0/24 }}\n\
         \x20   route {{ prefix 192.0.2.0/24; as-path \"{peer_asn} 64497\" }}\n\
         \x20   expect client-{slug} == reject\n\
         }}\n"
    );
    if !rpki {
        return;
    }
    let _ = write!(
        out,
        "\ntest client-{slug}-synthetic-rpki-valid-without-route-object {{\n\
         \x20   dataset client-{slug}-origins {{ 64496 }}\n\
         \x20   dataset client-{slug}-prefixes {{ 192.0.2.0/24 }}\n\
         \x20   route {{ prefix 198.51.100.0/24; as-path \"{peer_asn} 64496\"; rpki valid }}\n\
         \x20   expect client-{slug} == accept with large-community {router_asn}:1000:1\n\
         }}\n\
         \ntest client-{slug}-synthetic-rpki-not-found-without-route-object {{\n\
         \x20   dataset client-{slug}-origins {{ 64496 }}\n\
         \x20   dataset client-{slug}-prefixes {{ 192.0.2.0/24 }}\n\
         \x20   route {{ prefix 198.51.100.0/24; as-path \"{peer_asn} 64496\"; rpki not-found }}\n\
         \x20   expect client-{slug} == reject\n\
         }}\n\
         \ntest client-{slug}-synthetic-rpki-valid-unregistered-origin {{\n\
         \x20   dataset client-{slug}-origins {{ 64498 }}\n\
         \x20   dataset client-{slug}-prefixes {{ 192.0.2.0/24 }}\n\
         \x20   route {{ prefix 198.51.100.0/24; as-path \"{peer_asn} 64497\"; rpki valid }}\n\
         \x20   expect client-{slug} == reject\n\
         }}\n"
    );
}

fn render_ixp_irr_disabled_client_tests(
    out: &mut String,
    slug: u64,
    peer_asn: u32,
    router_asn: u32,
    rpki: bool,
) {
    let wrong_asn = if peer_asn == 64496 { 64497 } else { 64496 };
    let info = informational_with(router_asn, rpki, 2);
    let _ = write!(
        out,
        "\ntest client-{slug}-synthetic-unregistered-origin-accepted {{\n\
         \x20   route {{ prefix 192.0.2.0/24; as-path \"{peer_asn} 64498\" }}\n\
         \x20   expect client-{slug} == accept {info}\n\
         }}\n\
         \ntest client-{slug}-synthetic-first-as-mismatch {{\n\
         \x20   route {{ prefix 192.0.2.0/24; as-path \"{wrong_asn} {peer_asn}\" }}\n\
         \x20   expect client-{slug} == reject\n\
         }}\n"
    );
    if rpki {
        let _ = write!(
            out,
            "\ntest client-{slug}-synthetic-rpki-valid-accepted {{\n\
             \x20   route {{ prefix 192.0.2.0/24; as-path \"{peer_asn} 64498\"; rpki valid }}\n\
             \x20   expect client-{slug} == accept with large-community {router_asn}:1000:1\n\
             }}\n"
        );
    }
}

fn render_ixp_asn_dataset(origins: &[u32]) -> String {
    let mut values = origins.to_vec();
    values.sort_unstable();
    values.dedup();
    values
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join("\n")
        + "\n"
}

fn render_ixp_prefix_dataset(prefixes: &[String]) -> String {
    let mut values = prefixes.to_vec();
    values.sort_unstable();
    values.dedup();
    values.join("\n") + "\n"
}

#[cfg(unix)]
fn private_file(path: &Path, mode: u32) -> bool {
    fs::symlink_metadata(path)
        .is_ok_and(|m| m.file_type().is_file() && m.permissions().mode() & 0o777 == mode)
}

#[cfg(not(unix))]
fn private_file(_: &Path, _: u32) -> bool {
    false
}

#[cfg(unix)]
fn private_dir(path: &Path, mode: u32) -> bool {
    fs::symlink_metadata(path)
        .is_ok_and(|m| m.file_type().is_dir() && m.permissions().mode() & 0o777 == mode)
}

#[cfg(not(unix))]
fn private_dir(_: &Path, _: u32) -> bool {
    false
}

#[cfg(unix)]
fn create_private_dir(path: &Path) -> std::io::Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
}

#[cfg(not(unix))]
fn create_private_dir(_: &Path) -> std::io::Result<()> {
    Err(std::io::ErrorKind::Unsupported.into())
}

#[cfg(unix)]
fn write_private(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(contents)
}

#[cfg(not(unix))]
fn write_private(_: &Path, _: &[u8]) -> std::io::Result<()> {
    Err(std::io::ErrorKind::Unsupported.into())
}

impl Error {
    fn write(action: &'static str, path: &Path) -> impl FnOnce(std::io::Error) -> Self {
        move |error| Self::Write {
            action,
            path: path.to_path_buf(),
            kind: error.kind(),
            cause: error.to_string(),
        }
    }
}

fn prepare_output(out: &Path) -> Result<(), Error> {
    if out.exists() {
        if !out.is_dir()
            || !private_dir(out, 0o700)
            || fs::read_dir(out)
                .map_err(Error::write("read", out))?
                .next()
                .is_some()
        {
            return Err(Error::Output);
        }
    } else {
        create_private_dir(out).map_err(Error::write("create", out))?;
    }
    Ok(())
}

/// Write `files` (relative path, contents) into `out`, which is created mode
/// 0700 or must already be an empty mode-0700 directory; every file is created
/// new with mode 0600 and every parent directory mode 0700. Rendered
/// `config.toml` files can carry MD5 keys, so both input modes write this way.
pub fn write_private_tree(out: &Path, files: &[(&str, &[u8])]) -> Result<(), Error> {
    prepare_output(out)?;
    for (relative, contents) in files {
        let path = out.join(relative);
        if let Some(parent) = path.parent() {
            create_private_dir(parent).map_err(Error::write("create", parent))?;
        }
        write_private(&path, contents).map_err(Error::write("write", &path))?;
    }
    Ok(())
}

fn safe_version(output: &[u8]) -> Result<String, Error> {
    let text = std::str::from_utf8(output).map_err(|_| Error::CheckerUnavailable)?;
    let mut words = text
        .lines()
        .next()
        .ok_or(Error::CheckerUnavailable)?
        .split_ascii_whitespace();
    let name = words.next().ok_or(Error::CheckerUnavailable)?;
    let version = words.next().ok_or(Error::CheckerUnavailable)?;
    if name != "rustbgpd"
        || !version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".+-_".contains(&b))
    {
        return Err(Error::CheckerUnavailable);
    }
    Ok(format!("rustbgpd {version}"))
}

pub fn write_checked_candidate(
    context: &Path,
    out: &Path,
    restart_seconds: u32,
    checker: &Path,
    binding: &RenderBinding,
    expected: SchemaVersion,
) -> Result<usize, Error> {
    if !private_file(context, 0o600) {
        return Err(Error::Refused("input capture must be mode 0600"));
    }
    let input = fs::read(context).map_err(|_| Error::Input)?;
    write_checked_candidate_for(&input, out, restart_seconds, checker, binding, expected)
}

/// Render and strictly validate a private in-memory IXP Manager capture.
///
/// This is the authenticated-lifecycle entry point: callers retain ownership
/// of the fetched secret-bearing bytes and never need to persist a raw capture.
pub fn write_checked_candidate_bytes(
    input: &[u8],
    out: &Path,
    restart_seconds: u32,
    checker: &Path,
    binding: &RenderBinding,
) -> Result<usize, Error> {
    write_checked_candidate_for(
        input,
        out,
        restart_seconds,
        checker,
        binding,
        SchemaVersion::V2,
    )
}

fn write_checked_candidate_for(
    input: &[u8],
    out: &Path,
    restart_seconds: u32,
    checker: &Path,
    binding: &RenderBinding,
    expected: SchemaVersion,
) -> Result<usize, Error> {
    let candidate = render_document(input, restart_seconds, binding, expected)?;
    // Probe the checker before writing anything so an unavailable checker is a
    // trace-free refusal.
    let version = Command::new(checker)
        .arg("--version")
        .output()
        .map_err(|_| Error::CheckerUnavailable)?;
    if !version.status.success() {
        return Err(Error::CheckerUnavailable);
    }
    let mut version_bytes = version.stdout;
    version_bytes.extend(version.stderr);
    let version = safe_version(&version_bytes)?;
    let files: Vec<(&str, &[u8])> = candidate
        .files
        .iter()
        .map(|(path, contents)| (path.as_str(), contents.as_bytes()))
        .collect();
    write_private_tree(out, &files)?;
    let checked = match Command::new(checker)
        .arg("--check")
        .arg("--strict")
        .arg(out.join("config.toml"))
        .output()
    {
        Ok(checked) => checked,
        Err(_) => {
            // The checker vanished between the probe and the check: take the
            // written files back so the refusal leaves the empty directory.
            let _ = fs::remove_dir_all(out).and_then(|()| create_private_dir(out));
            return Err(Error::CheckerUnavailable);
        }
    };
    if !checked.status.success() {
        return Err(Error::Checker);
    }
    let hashes = candidate
        .files
        .iter()
        .map(|(path, contents)| (path.clone(), sha256(contents.as_bytes())))
        .collect::<BTreeMap<_, _>>();
    let mut receipt = candidate.metadata;
    receipt["generated_files"] = serde_json::to_value(hashes).expect("hash map serializes");
    receipt["strict_check"] = json!({"binary_version": version, "passed": true});
    let mut encoded = serde_json::to_vec_pretty(&receipt).expect("receipt serializes");
    encoded.push(b'\n');
    let receipt = out.join("render-receipt.json");
    write_private(&receipt, &encoded).map_err(Error::write("write", &receipt))?;
    Ok(candidate.files.len())
}
