//! Validation and resolution of `[[networks]]`, the IPv4 and IPv6
//! prefixes this daemon originates from its configuration.

use std::collections::HashMap;
use std::net::IpAddr;

use rustbgpd_rib::route::{CONFIGURED_PATH_ID, Route};
use rustbgpd_rib::{CONFIGURED_ROUTES_PAGE, RibUpdate};
use rustbgpd_wire::Prefix;

use super::parse::parse_community_values;
use super::validation::parse_exact_unicast_prefix;
use super::{Config, ConfigError, NetworkConfig};

/// Most prefixes all `[[networks]]` entries may list together. At startup
/// one RIB turn stores the whole list.
pub const MAX_NETWORK_PREFIXES: usize = 4096;

/// What a new configuration does to the own prefixes. Entry order and how
/// prefixes are grouped into entries make no difference.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct NetworkDiff {
    /// Prefixes originated in addition.
    pub added: Vec<String>,
    /// Prefixes whose next hop or attributes change.
    pub changed: Vec<String>,
    /// Prefixes no longer originated.
    pub removed: Vec<String>,
}

impl NetworkDiff {
    /// True when the same routes are originated.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.changed.is_empty() && self.removed.is_empty()
    }
}

/// Compare the routes two validated configurations originate.
pub(super) fn diff_networks(old: &Config, new: &Config) -> NetworkDiff {
    if old.networks == new.networks {
        return NetworkDiff::default();
    }
    let change = route_change(&old.networks, &new.networks);
    let names = |routes: &[Route]| {
        routes
            .iter()
            .map(|route| route.prefix.to_string())
            .collect()
    };
    NetworkDiff {
        added: names(&change.added),
        changed: names(&change.changed),
        removed: change.removed.iter().map(ToString::to_string).collect(),
    }
}

/// The routes that differ between two lists, in the order of the new list and
/// then by prefix.
#[derive(Default)]
struct RouteChange {
    added: Vec<Route>,
    changed: Vec<Route>,
    removed: Vec<Prefix>,
}

/// Both lists passed validation, which resolves the same routes.
fn route_change(old: &[NetworkConfig], new: &[NetworkConfig]) -> RouteChange {
    let routes = |entries| resolve(entries).unwrap_or_default();
    let mut old: HashMap<Prefix, Route> = routes(old)
        .into_iter()
        .map(|route| (route.prefix, route))
        .collect();
    let mut change = RouteChange::default();
    for route in routes(new) {
        match old.remove(&route.prefix) {
            None => change.added.push(route),
            Some(previous)
                if previous.next_hop != route.next_hop
                    || previous.attributes != route.attributes =>
            {
                change.changed.push(route);
            }
            Some(_) => {}
        }
    }
    change.removed = old.into_keys().collect();
    change.removed.sort();
    change
}

/// What the RIB is told when `new` replaces `old`, in messages small enough
/// for one RIB turn each. All are queued at once: reads get in between them,
/// later route changes wait for the last one.
///
/// Removed prefixes go first, so that a neighbor with a prefix limit does not
/// count both lists. Only one that overlaps a new prefix stays until that is
/// announced: a split or a merge leaves no address uncovered.
pub(crate) fn rib_updates(old: &[NetworkConfig], new: &[NetworkConfig]) -> Vec<RibUpdate> {
    let RouteChange {
        mut added,
        changed,
        removed,
    } = route_change(old, new);
    let (replaced, unrelated) = split_overlapping(removed, &added);
    added.extend(changed);
    let withdraw = |prefixes: Vec<Prefix>| -> Vec<RibUpdate> {
        (prefixes.chunks(CONFIGURED_ROUTES_PAGE))
            .map(|withdrawn| RibUpdate::UpdateConfiguredRoutes {
                routes: Vec::new(),
                withdrawn: withdrawn.to_vec(),
            })
            .collect()
    };
    let mut updates = withdraw(unrelated);
    updates.extend(added.chunks(CONFIGURED_ROUTES_PAGE).map(|routes| {
        RibUpdate::UpdateConfiguredRoutes {
            routes: routes.to_vec(),
            withdrawn: Vec::new(),
        }
    }));
    updates.extend(withdraw(replaced));
    updates
}

/// The removed prefixes that contain an added one or lie inside one, and the
/// others.
fn split_overlapping(removed: Vec<Prefix>, added: &[Route]) -> (Vec<Prefix>, Vec<Prefix>) {
    let mut spans: Vec<_> = added.iter().map(|route| span(route.prefix)).collect();
    // Two prefixes are nested or apart, so the outermost ones are enough.
    spans.sort_by_key(|&(first, last)| (first, std::cmp::Reverse(last)));
    spans.dedup_by(|inner, outer| inner.0 <= outer.1);
    removed.into_iter().partition(|prefix| {
        let (first, last) = span(*prefix);
        let next = spans.partition_point(|added| added.1 < first);
        spans.get(next).is_some_and(|added| added.0 <= last)
    })
}

/// The first and last address, with IPv4 before IPv6.
fn span(prefix: Prefix) -> ((bool, u128), (bool, u128)) {
    let (v6, first, host) = match prefix {
        Prefix::V4(p) => (
            false,
            u32::from(p.addr).into(),
            u32::MAX.checked_shr(p.len.into()).unwrap_or(0).into(),
        ),
        Prefix::V6(p) => (
            true,
            u128::from(p.addr),
            u128::MAX.checked_shr(p.len.into()).unwrap_or(0),
        ),
    };
    ((v6, first), (v6, first | host))
}

impl Config {
    /// The local routes `[[networks]]` describes, in file order.
    ///
    /// # Errors
    ///
    /// [`ConfigError::InvalidNetworks`] naming the entry and the problem.
    pub fn resolve_networks(&self) -> Result<Vec<Route>, ConfigError> {
        resolve(&self.networks)
    }
}

fn resolve(entries: &[NetworkConfig]) -> Result<Vec<Route>, ConfigError> {
    let mut routes = Vec::new();
    let mut listed = HashMap::new();
    for (index, entry) in entries.iter().enumerate() {
        resolve_entry(index, entry, &mut listed, &mut routes).map_err(|reason| {
            ConfigError::InvalidNetworks {
                reason: format!("networks[{index}]: {reason}"),
            }
        })?;
    }
    Ok(routes)
}

fn resolve_entry(
    index: usize,
    entry: &NetworkConfig,
    listed: &mut HashMap<(IpAddr, u8), usize>,
    routes: &mut Vec<Route>,
) -> Result<(), String> {
    if entry.prefixes.is_empty() {
        return Err("prefixes must list at least one prefix".to_string());
    }
    if routes.len() + entry.prefixes.len() > MAX_NETWORK_PREFIXES {
        return Err(format!(
            "more than {MAX_NETWORK_PREFIXES} prefixes in total"
        ));
    }
    let communities = parse_community_values(&entry.communities).map_err(|error| match error {
        ConfigError::InvalidPolicyEntry { reason } => format!("communities: {reason}"),
        other => other.to_string(),
    })?;
    // The unspecified address means next-hop self, resolved for each session
    // when the route is exported.
    let next_hop = match &entry.next_hop {
        None => None,
        Some(address) => {
            let parsed: IpAddr = address
                .parse()
                .map_err(|_| format!("next_hop {address:?} is not an IP address"))?;
            if parsed.is_unspecified() {
                return Err("omit next_hop to announce this daemon's own address".to_string());
            }
            Some(parsed)
        }
    };
    for prefix in &entry.prefixes {
        let key = parse_exact_unicast_prefix(prefix)?;
        if let Some(first) = listed.insert(key, index) {
            return Err(format!(
                "prefix {prefix} is already listed in networks[{first}]"
            ));
        }
        let (address, length) = key;
        let request = rustbgpd_api::proto::AddPathRequest {
            prefix: address.to_string(),
            prefix_length: u32::from(length),
            next_hop: next_hop
                .unwrap_or(match address {
                    IpAddr::V4(_) => std::net::Ipv4Addr::UNSPECIFIED.into(),
                    IpAddr::V6(_) => std::net::Ipv6Addr::UNSPECIFIED.into(),
                })
                .to_string(),
            as_path: Vec::new(),
            origin: 0,
            local_pref: entry.local_pref,
            med: entry.med,
            communities: communities.standard.clone(),
            extended_communities: communities
                .extended
                .iter()
                .map(|community| community.as_u64())
                .collect(),
            large_communities: communities
                .large
                .iter()
                .map(|community| {
                    format!(
                        "{}:{}:{}",
                        community.global_admin, community.local_data1, community.local_data2
                    )
                })
                .collect(),
            path_id: 0,
        };
        let mut route = rustbgpd_api::build_injected_route(request)
            .map_err(|status| format!("prefix {prefix}: {}", status.message()))?;
        route.path_id = CONFIGURED_PATH_ID;
        routes.push(route);
    }
    Ok(())
}
