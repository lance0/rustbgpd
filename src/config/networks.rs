//! Validation and resolution of `[[networks]]`, the IPv4 and IPv6
//! prefixes this daemon originates from its configuration.

use std::collections::HashMap;
use std::net::IpAddr;

use rustbgpd_rib::route::{CONFIGURED_PATH_ID, Route};
use rustbgpd_wire::Prefix;

use super::parse::parse_community_values;
use super::validation::parse_exact_unicast_prefix;
use super::{Config, ConfigError, NetworkConfig};

/// Most prefixes all `[[networks]]` entries may list together. One RIB
/// turn originates the whole list.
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
    // Both sides passed validation, which resolves the same list.
    let routes = |config: &Config| config.resolve_networks().unwrap_or_default();
    let mut old: HashMap<Prefix, Route> = routes(old)
        .into_iter()
        .map(|route| (route.prefix, route))
        .collect();
    let mut diff = NetworkDiff::default();
    for route in routes(new) {
        match old.remove(&route.prefix) {
            None => diff.added.push(route.prefix.to_string()),
            Some(previous)
                if previous.next_hop != route.next_hop
                    || previous.attributes != route.attributes =>
            {
                diff.changed.push(route.prefix.to_string());
            }
            Some(_) => {}
        }
    }
    diff.removed = old.keys().map(ToString::to_string).collect();
    diff.removed.sort();
    diff
}

impl Config {
    /// The local routes `[[networks]]` describes, in file order.
    ///
    /// # Errors
    ///
    /// [`ConfigError::InvalidNetworks`] naming the entry and the problem.
    pub fn resolve_networks(&self) -> Result<Vec<Route>, ConfigError> {
        let mut routes = Vec::new();
        let mut listed = HashMap::new();
        for (index, entry) in self.networks.iter().enumerate() {
            resolve_entry(index, entry, &mut listed, &mut routes).map_err(|reason| {
                ConfigError::InvalidNetworks {
                    reason: format!("networks[{index}]: {reason}"),
                }
            })?;
        }
        Ok(routes)
    }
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
