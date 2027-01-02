//! Interface-only unnumbered neighbor configuration (ADR-0142).
//!
//! The configuration shape lives here: the `remote_asn` matching mode
//! ([`RemoteAsn`]), the `[global.unnumbered]` settings
//! ([`UnnumberedConfig`]), and [`NeighborList`], which keeps
//! `[[neighbors]]` entries that name an interface and no address apart from
//! the addressed ones. Code that walks `config.neighbors` sees only addressed
//! neighbors; interface-only ones are reached through
//! [`NeighborList::interface_only`].

use std::borrow::Cow;
use std::collections::HashSet;
use std::fmt;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Arc;

use schemars::{JsonSchema, Schema, SchemaGenerator};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use rustbgpd_api::peer_types::PeerKey;
use rustbgpd_policy::PolicyChain;
use rustbgpd_policy::sets::SetStore;

use super::{Config, ConfigError, Neighbor, ResolvedNeighbor};

/// RFC 4861 §6.2.1 `MaxRtrAdvInterval` bounds for `ra_interval_secs`; the
/// discovery engine enforces the same range.
const RA_INTERVAL_SECS: std::ops::RangeInclusive<u16> = 4..=1800;

/// Stand-in learned address for resolving an interface-only neighbor before
/// it binds. It must be link-local: resolution then takes the given scope
/// instead of looking up an interface that may not exist yet.
const LINK_LOCAL_PLACEHOLDER: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);

/// A neighbor's `remote_asn`: a number, `"external"` (any ASN except
/// `global.asn`) or `"internal"` (`global.asn`). Both string forms are
/// checked against the ASN the peer actually sends in OPEN.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum RemoteAsn {
    Asn(u32),
    External,
    Internal,
}

impl Default for RemoteAsn {
    fn default() -> Self {
        Self::Asn(0)
    }
}

impl From<u32> for RemoteAsn {
    fn from(asn: u32) -> Self {
        Self::Asn(asn)
    }
}

impl RemoteAsn {
    /// The numeric ASN the runtime compares and classifies with: the number,
    /// `local_asn` for `internal`, and `0` for `external`. `0` never means
    /// "any" for `external`: the OPEN check is [`Self::is_external`].
    #[must_use]
    pub fn resolve(self, local_asn: u32) -> u32 {
        match self {
            Self::Asn(asn) => asn,
            Self::Internal => local_asn,
            Self::External => 0,
        }
    }

    /// `remote_asn = "external"`.
    #[must_use]
    pub fn is_external(self) -> bool {
        self == Self::External
    }

    /// `remote_asn = "internal"`.
    #[must_use]
    pub fn is_internal(self) -> bool {
        self == Self::Internal
    }

    /// `numeric`, `external` or `internal`, as `--diff` and the API name it.
    #[must_use]
    pub fn mode(self) -> &'static str {
        match self {
            Self::Asn(_) => "numeric",
            Self::External => "external",
            Self::Internal => "internal",
        }
    }

    /// The configured number, if this is the numeric form.
    #[must_use]
    pub fn numeric(self) -> Option<u32> {
        match self {
            Self::Asn(asn) => Some(asn),
            Self::External | Self::Internal => None,
        }
    }
}

impl fmt::Display for RemoteAsn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Asn(asn) => write!(f, "{asn}"),
            Self::External => f.write_str("external"),
            Self::Internal => f.write_str("internal"),
        }
    }
}

impl Serialize for RemoteAsn {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Asn(asn) => serializer.serialize_u32(*asn),
            Self::External => serializer.serialize_str("external"),
            Self::Internal => serializer.serialize_str("internal"),
        }
    }
}

impl<'de> Deserialize<'de> for RemoteAsn {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;

        impl serde::de::Visitor<'_> for Visitor {
            type Value = RemoteAsn;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(r#"an ASN, "external" or "internal""#)
            }

            fn visit_u64<E: serde::de::Error>(self, value: u64) -> Result<RemoteAsn, E> {
                u32::try_from(value)
                    .map(RemoteAsn::Asn)
                    .map_err(|_| E::invalid_value(serde::de::Unexpected::Unsigned(value), &self))
            }

            fn visit_i64<E: serde::de::Error>(self, value: i64) -> Result<RemoteAsn, E> {
                u32::try_from(value)
                    .map(RemoteAsn::Asn)
                    .map_err(|_| E::invalid_value(serde::de::Unexpected::Signed(value), &self))
            }

            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<RemoteAsn, E> {
                match value {
                    "external" => Ok(RemoteAsn::External),
                    "internal" => Ok(RemoteAsn::Internal),
                    _ => Err(E::invalid_value(serde::de::Unexpected::Str(value), &self)),
                }
            }
        }

        deserializer.deserialize_any(Visitor)
    }
}

impl JsonSchema for RemoteAsn {
    fn inline_schema() -> bool {
        true
    }

    fn schema_name() -> Cow<'static, str> {
        Cow::Borrowed("RemoteAsn")
    }

    fn json_schema(_generator: &mut SchemaGenerator) -> Schema {
        schemars::json_schema!({
            "anyOf": [
                { "type": "integer", "format": "uint32", "minimum": 1 },
                { "type": "string", "enum": ["external", "internal"] }
            ]
        })
    }
}

/// `[global.unnumbered]`: Router Advertisement settings for interface-only
/// neighbors. Restart-required.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UnnumberedConfig {
    /// Send Router Advertisements and the link-up Router Solicitation on
    /// interface-only neighbors' interfaces. `false` disables sending only;
    /// reception stays on, so `CAP_NET_RAW` is still required. Default: true.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(extend("default" = true))]
    pub router_advertisements: Option<bool>,
    /// RFC 4861 `MaxRtrAdvInterval` in seconds, 4..=1800. The advertised
    /// Router Lifetime is three times this value. Default: 10.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 4, max = 1800), extend("default" = 10))]
    pub ra_interval_secs: Option<u16>,
}

/// `[[neighbors]]`, split into addressed neighbors (the `Vec` this derefs
/// to) and interface-only neighbors. It serializes back as one array, with
/// each interface-only entry after the addressed entries that preceded it
/// when it was loaded, so a runtime rewrite keeps the operator's order.
#[derive(Debug, Clone, Default)]
pub struct NeighborList {
    addressed: Vec<Neighbor>,
    interface_only: Vec<Neighbor>,
    /// Per interface-only entry: how many addressed entries preceded it.
    anchors: Vec<usize>,
}

/// Position is presentation, not configuration: two lists with the same
/// entries are equal however they interleave.
impl PartialEq for NeighborList {
    fn eq(&self, other: &Self) -> bool {
        self.addressed == other.addressed && self.interface_only == other.interface_only
    }
}

impl NeighborList {
    /// Neighbors with `interface` and no `address`.
    #[must_use]
    pub fn interface_only(&self) -> &[Neighbor] {
        &self.interface_only
    }

    /// Addressed neighbors, then interface-only ones: for inventories that
    /// apply to every configured neighbor.
    pub fn all(&self) -> impl Iterator<Item = &Neighbor> {
        self.addressed.iter().chain(&self.interface_only)
    }

    /// Mutable [`Self::all`].
    pub fn all_mut(&mut self) -> impl Iterator<Item = &mut Neighbor> {
        self.addressed.iter_mut().chain(&mut self.interface_only)
    }

    /// Replace the interface-only entries in place (tests).
    #[cfg(test)]
    pub(crate) fn set_interface_only_for_test(&mut self, neighbors: Vec<Neighbor>) {
        assert_eq!(neighbors.len(), self.interface_only.len());
        self.interface_only = neighbors;
    }

    /// The `index`th entry of [`Self::all`], without walking the list.
    pub fn nth_of_all_mut(&mut self, index: usize) -> Option<&mut Neighbor> {
        match index.checked_sub(self.addressed.len()) {
            None => self.addressed.get_mut(index),
            Some(index) => self.interface_only.get_mut(index),
        }
    }

    /// The interface-only neighbor on `interface`.
    #[must_use]
    pub fn interface_only_on(&self, interface: &str) -> Option<&Neighbor> {
        self.interface_only
            .iter()
            .find(|neighbor| neighbor.interface.as_deref() == Some(interface))
    }

    /// Replace, add or (with `None`) remove the interface-only neighbor on
    /// `interface`. An added entry goes after every addressed entry.
    pub fn set_interface_only(&mut self, interface: &str, neighbor: Option<Neighbor>) {
        let index = self
            .interface_only
            .iter()
            .position(|entry| entry.interface.as_deref() == Some(interface));
        match (index, neighbor) {
            (Some(index), Some(neighbor)) => self.interface_only[index] = neighbor,
            (Some(index), None) => {
                self.interface_only.remove(index);
                self.anchors.remove(index);
            }
            (None, Some(neighbor)) => {
                self.anchors.push(self.addressed.len());
                self.interface_only.push(neighbor);
            }
            (None, None) => {}
        }
    }

    /// Every entry in configuration order.
    fn in_order(&self) -> Vec<&Neighbor> {
        let mut ordered = Vec::with_capacity(self.addressed.len() + self.interface_only.len());
        let mut pending = self.anchors.iter().zip(&self.interface_only).peekable();
        for (index, neighbor) in self.addressed.iter().enumerate() {
            while let Some((_, interface_only)) = pending.next_if(|(anchor, _)| **anchor <= index) {
                ordered.push(interface_only);
            }
            ordered.push(neighbor);
        }
        ordered.extend(pending.map(|(_, interface_only)| interface_only));
        ordered
    }
}

impl From<Vec<Neighbor>> for NeighborList {
    fn from(neighbors: Vec<Neighbor>) -> Self {
        let mut list = Self::default();
        for neighbor in neighbors {
            if neighbor.is_interface_only() {
                list.anchors.push(list.addressed.len());
                list.interface_only.push(neighbor);
            } else {
                list.addressed.push(neighbor);
            }
        }
        list
    }
}

impl FromIterator<Neighbor> for NeighborList {
    fn from_iter<I: IntoIterator<Item = Neighbor>>(iter: I) -> Self {
        Self::from(iter.into_iter().collect::<Vec<_>>())
    }
}

impl std::ops::Deref for NeighborList {
    type Target = Vec<Neighbor>;

    fn deref(&self) -> &Vec<Neighbor> {
        &self.addressed
    }
}

impl std::ops::DerefMut for NeighborList {
    fn deref_mut(&mut self) -> &mut Vec<Neighbor> {
        &mut self.addressed
    }
}

impl<'a> IntoIterator for &'a NeighborList {
    type Item = &'a Neighbor;
    type IntoIter = std::slice::Iter<'a, Neighbor>;

    fn into_iter(self) -> Self::IntoIter {
        self.addressed.iter()
    }
}

impl<'a> IntoIterator for &'a mut NeighborList {
    type Item = &'a mut Neighbor;
    type IntoIter = std::slice::IterMut<'a, Neighbor>;

    fn into_iter(self) -> Self::IntoIter {
        self.addressed.iter_mut()
    }
}

impl Serialize for NeighborList {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.in_order())
    }
}

impl<'de> Deserialize<'de> for NeighborList {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Vec::<Neighbor>::deserialize(deserializer).map(Self::from)
    }
}

impl JsonSchema for NeighborList {
    fn inline_schema() -> bool {
        Vec::<Neighbor>::inline_schema()
    }

    fn schema_name() -> Cow<'static, str> {
        Vec::<Neighbor>::schema_name()
    }

    fn json_schema(generator: &mut SchemaGenerator) -> Schema {
        Vec::<Neighbor>::json_schema(generator)
    }
}

/// Interface-only neighbors whose own record is unchanged but whose resolved
/// bind-time settings differ, through a peer-group edit for example
/// (transport knobs, `admin_down`, max-prefix restart). A bound peer takes
/// them only when it binds, so the port reconcile rebinds it; policy chains
/// still follow live.
#[must_use]
pub fn interface_only_session_changes<'a>(old: &Config, new: &'a Config) -> Vec<&'a str> {
    let session = |config: &Config, neighbor: &Neighbor| config.bind_time_settings(neighbor);
    new.neighbors
        .interface_only()
        .iter()
        .filter_map(|neighbor| {
            let interface = neighbor.interface.as_deref()?;
            let prior = old.neighbors.interface_only_on(interface)?;
            (prior == neighbor && session(old, prior) != session(new, neighbor))
                .then_some(interface)
        })
        .collect()
}

/// Everything a bound peer takes from its resolution only when it binds:
/// all of it except the policy chains and the description, which follow a
/// reload live.
/// Destructured without `..`, so a new resolved field must be classified
/// here before it compiles.
pub(crate) type BindTimeProjection = (
    rustbgpd_transport::TransportConfig,
    Option<String>,
    Option<u32>,
    Option<String>,
    bool,
);

/// GTSM is enforced on the learned endpoint (the listener's learned selector
/// and the inbound match); the peer is directly connected, so it is one hop
/// away.
fn validate_interface_only_gtsm(
    neighbor: &Neighbor,
    group: Option<&super::PeerGroupConfig>,
) -> Result<(), ConfigError> {
    if neighbor
        .ttl_security
        .or_else(|| group.and_then(|group| group.ttl_security))
        .unwrap_or(false)
        && neighbor
            .ttl_security_hops
            .or_else(|| group.and_then(|group| group.ttl_security_hops))
            .is_some_and(|hops| hops.get() > 1)
    {
        return Err(invalid(
            neighbor,
            "ttl_security_hops",
            "an interface-only neighbor is directly connected: ttl_security_hops must be 1",
        ));
    }
    Ok(())
}

fn bind_time_projection(resolved: ResolvedNeighbor) -> BindTimeProjection {
    let ResolvedNeighbor {
        mut transport_config,
        local_address: _,
        local_asn: _,
        local_asn_mode: _,
        admin_down,
        max_prefix_restart_seconds,
        label: _,
        import_policy: _,
        export_policy: _,
        peer_group,
        rfc8212_external,
    } = resolved;
    // Live-owned forwarding state (the configured kernel families of
    // `[[fib_tables]]`) follows a reload without a rebind, as
    // `compute_effective_neighbor_impact` treats it.
    transport_config.local_forwarding_state = None;
    // `[policy.explain]` and `[policy.reject_retention]` apply to sessions
    // created after the reload and leave live ones untouched, as for a
    // static neighbor; a rebind for another reason takes them.
    transport_config.explain_enabled = false;
    transport_config.explain_cache_size = 0;
    transport_config.reject_retention_enabled = false;
    transport_config.reject_retention_capacity = 0;
    (
        transport_config,
        admin_down,
        max_prefix_restart_seconds,
        peer_group,
        rfc8212_external,
    )
}

/// Interface-only neighbors (compared by interface, so reordering is not a
/// change) or their resolved session settings differ. Reload, transactions
/// and the peer manager apply these live.
#[must_use]
pub fn interface_only_neighbors_changed(old: &Config, new: &Config) -> bool {
    fn by_interface(config: &Config) -> std::collections::BTreeMap<Option<&str>, &Neighbor> {
        config
            .neighbors
            .interface_only()
            .iter()
            .map(|neighbor| (neighbor.interface.as_deref(), neighbor))
            .collect()
    }
    by_interface(old) != by_interface(new) || !interface_only_session_changes(old, new).is_empty()
}

/// How many interface-only neighbors `new` adds, changes and removes, by their
/// own records.
pub(super) fn interface_only_counts(old: &Config, new: &Config) -> [usize; 3] {
    let (before, after) = (&old.neighbors, &new.neighbors);
    let prior = |neighbor: &Neighbor| before.interface_only_on(neighbor.interface.as_deref()?);
    let kept = (after.interface_only().iter()).filter_map(|next| Some((prior(next)?, next)));
    let count = kept.clone().count();
    [
        after.interface_only().len() - count,
        kept.filter(|(prior, next)| prior != next).count(),
        before.interface_only().len() - count,
    ]
}

/// `[global.unnumbered]` differs. The discovery actor takes its RA template
/// and timing when it starts, so this stays restart-required.
#[must_use]
pub fn unnumbered_settings_changed(old: &Config, new: &Config) -> bool {
    old.global.unnumbered != new.global.unnumbered
}

/// Interface-only neighbors that a reload from `old` to `new` rebinds: kept
/// by the candidate, with different bind-time settings, directly or through
/// their peer group. Each ends its session and starts a new one, so the
/// diff counts it as a session reset. Pass the `tcp_mss`-pinned candidate.
#[must_use]
pub fn interface_only_rebinds(old: &Config, new: &Config) -> Vec<String> {
    new.neighbors
        .interface_only()
        .iter()
        .filter_map(|neighbor| {
            let interface = neighbor.interface.as_deref()?;
            let prior = old.neighbors.interface_only_on(interface)?;
            (old.bind_time_settings(prior) != new.bind_time_settings(neighbor))
                .then(|| neighbor.label())
        })
        .collect()
}

/// Pin every startup-only `tcp_mss` of a reload candidate, as SIGHUP and
/// `--diff` both see it. Returns whether the static pin applied and the
/// interfaces whose interface-only neighbor was kept at its running record.
///
/// The interface-only differences are read first: the static pin holds every
/// peer group's clamp at its running value, which would hide a clamp that a
/// new or edited group gives an interface-only member. A kept neighbor's
/// running peer group is restored when the candidate drops it, as the static
/// pin does, so the pinned candidate still validates.
pub(crate) fn pin_reload_tcp_mss(new: &mut Config, current: &Config) -> (bool, Vec<String>) {
    let mut pinned = interface_only_tcp_mss_differences(current, new);
    let static_pinned = super::pin_tcp_mss_startup_only_runtime(new, current);
    // And after it: a move to a new group with the same clamp differs only
    // once the static pin clears that group's clamp.
    pinned.extend(interface_only_tcp_mss_differences(current, new));
    pinned.sort();
    pinned.dedup();
    for interface in &pinned {
        let running = current.neighbors.interface_only_on(interface).cloned();
        if let Some(name) = running.as_ref().and_then(|n| n.peer_group.as_ref())
            && let Some(group) = current.peer_groups.get(name)
        {
            new.peer_groups
                .entry(name.clone())
                .or_insert_with(|| group.clone());
        }
        new.neighbors.set_interface_only(interface, running);
    }
    (static_pinned, pinned)
}

/// An interface-only neighbor's effective `tcp_mss`: its own, else its peer
/// group's.
fn interface_only_tcp_mss(config: &Config, interface: &str) -> Option<u16> {
    let neighbor = config.neighbors.interface_only_on(interface)?;
    neighbor.tcp_mss.or_else(|| {
        neighbor
            .peer_group
            .as_ref()
            .and_then(|name| config.peer_groups.get(name))
            .and_then(|group| group.tcp_mss)
    })
}

/// Interfaces whose interface-only neighbor's effective `tcp_mss` differs,
/// including one added or removed with a clamp.
fn interface_only_tcp_mss_differences(old: &Config, new: &Config) -> Vec<String> {
    let interfaces: std::collections::BTreeSet<String> = old
        .neighbors
        .interface_only()
        .iter()
        .chain(new.neighbors.interface_only())
        .filter_map(|neighbor| neighbor.interface.clone())
        .collect();
    interfaces
        .into_iter()
        .filter(|interface| {
            interface_only_tcp_mss(old, interface) != interface_only_tcp_mss(new, interface)
        })
        .collect()
}

/// Part of the shared `tcp_mss` restart-required comparison, so `--diff`
/// and config transactions see an interface-only clamp change as SIGHUP does.
pub(super) fn interface_only_tcp_mss_changed(old: &Config, new: &Config) -> bool {
    !interface_only_tcp_mss_differences(old, new).is_empty()
}

fn invalid(neighbor: &Neighbor, field: &str, reason: &str) -> ConfigError {
    ConfigError::InvalidNeighborConfig {
        address: neighbor.label(),
        field: field.to_string(),
        reason: reason.to_string(),
    }
}

impl Config {
    /// ADR-0142 rules for interface-only neighbors and `[global.unnumbered]`.
    /// Their ordinary per-neighbor fields are checked with every other
    /// neighbor's.
    pub(super) fn validate_interface_only_neighbors(&self) -> Result<(), ConfigError> {
        if let Some(interval) = self
            .global
            .unnumbered
            .as_ref()
            .and_then(|unnumbered| unnumbered.ra_interval_secs)
            && !RA_INTERVAL_SECS.contains(&interval)
        {
            return Err(ConfigError::InvalidUnnumbered {
                reason: format!(
                    "ra_interval_secs {interval} is outside 4..=1800 (RFC 4861 section 6.2.1)"
                ),
            });
        }
        let neighbors = self.neighbors.interface_only();
        let Some(first) = neighbors.first() else {
            return Ok(());
        };
        if self.global.listen_addresses.is_some() {
            return Err(ConfigError::InvalidListenAddresses {
                reason: format!(
                    "{} is a scoped IPv6 link-local peer, which is not supported with explicit \
                     listen_addresses",
                    first.label()
                ),
            });
        }
        let mut seen = HashSet::new();
        for neighbor in neighbors {
            let interface = neighbor.interface.as_deref().unwrap_or_default();
            if interface.trim().is_empty() {
                return Err(invalid(
                    neighbor,
                    "interface",
                    "interface must not be empty",
                ));
            }
            // As for a static link-local neighbor: discovery and the
            // selectors would never match a padded name.
            if interface.contains(char::is_whitespace) {
                return Err(invalid(
                    neighbor,
                    "interface",
                    "interface must not contain whitespace",
                ));
            }
            if let Err(reason) = rustbgpd_evpn::validate_kernel_ifname(interface) {
                return Err(invalid(
                    neighbor,
                    "interface",
                    &format!("interface {reason}"),
                ));
            }
            if !seen.insert(interface) {
                return Err(invalid(
                    neighbor,
                    "interface",
                    "only one interface-only neighbor is allowed per interface",
                ));
            }
            if self
                .neighbors
                .iter()
                .any(|other| other.interface.as_deref() == Some(interface))
            {
                return Err(invalid(
                    neighbor,
                    "interface",
                    "the interface already has a static link-local neighbor",
                ));
            }
            self.validate_interface_only_fields(neighbor)?;
        }
        Ok(())
    }

    /// Fields an interface-only neighbor may not set, directly or through
    /// its peer group.
    fn validate_interface_only_fields(&self, neighbor: &Neighbor) -> Result<(), ConfigError> {
        let group = self.peer_group_for_neighbor(neighbor)?;
        if neighbor.local_address.is_some()
            || group.is_some_and(|group| group.local_address.is_some())
        {
            return Err(invalid(
                neighbor,
                "local_address",
                "local_address is not supported on unnumbered (interface-only) neighbors",
            ));
        }
        if neighbor.md5_password.is_some()
            || group.is_some_and(|group| group.md5_password.is_some())
        {
            return Err(invalid(
                neighbor,
                "md5_password",
                "TCP MD5 is not supported on interface-only neighbors yet; these sessions \
                 have no TCP-layer authentication (ADR-0142)",
            ));
        }
        if neighbor.tcp_ao.is_some() {
            return Err(invalid(
                neighbor,
                "tcp_ao",
                "TCP-AO is not supported on interface-only neighbors yet; these sessions \
                 have no TCP-layer authentication (ADR-0142)",
            ));
        }
        validate_interface_only_gtsm(neighbor, group)?;
        // The shared profile-reference check walks addressed neighbors only.
        if let Some(bfd) = &neighbor.bfd
            && !self
                .bfd_profiles
                .iter()
                .any(|profile| profile.name == bfd.profile)
        {
            return Err(invalid(
                neighbor,
                "bfd.profile",
                "the BFD profile is not defined in [[bfd_profiles]]",
            ));
        }
        // Single-hop BFD runs against the learned link-local address; RFC
        // 5883 multihop needs a global peer address.
        if neighbor
            .bfd
            .as_ref()
            .or_else(|| group.and_then(|group| group.bfd.as_ref()))
            .is_some_and(|bfd| bfd.enabled && bfd.multihop)
        {
            return Err(invalid(
                neighbor,
                "bfd.multihop",
                "multihop BFD is not supported on an interface-only neighbor (RFC 5883 needs \
                 a global peer address)",
            ));
        }
        if neighbor
            .fast_external_failover
            .or_else(|| group.and_then(|group| group.fast_external_failover))
            == Some(false)
        {
            return Err(invalid(
                neighbor,
                "fast_external_failover",
                "cannot be disabled on an interface-only neighbor: confirmed carrier loss \
                 always ends its session",
            ));
        }
        Ok(())
    }

    /// The configured record of a managed peer: its static `[[neighbors]]`
    /// entry, or, for a peer an interface-only neighbor bound on
    /// `peer.interface`, that neighbor with the learned address filled in.
    /// Every peer-to-record lookup goes through this, so a bound peer is
    /// never mistaken for a static neighbor whose record went missing.
    #[must_use]
    pub fn neighbor_record(&self, peer: &PeerKey) -> Option<Cow<'_, Neighbor>> {
        let address = peer.address.to_string();
        if let Some(neighbor) = self
            .neighbors
            .iter()
            .find(|neighbor| neighbor.is_peer(peer, &address))
        {
            return Some(Cow::Borrowed(neighbor));
        }
        let IpAddr::V6(learned) = peer.address else {
            return None;
        };
        if !learned.is_unicast_link_local() {
            return None;
        }
        let mut bound = self
            .neighbors
            .interface_only_on(peer.interface.as_deref()?)?
            .clone();
        bound.address = address;
        Some(Cow::Owned(bound))
    }

    /// The import and export chains a bound peer of `neighbor` runs.
    pub(crate) fn interface_only_policy_chains(
        &self,
        neighbor: &Neighbor,
    ) -> Option<(Option<PolicyChain>, Option<PolicyChain>)> {
        self.resolve_bound_interface_neighbor(neighbor, LINK_LOCAL_PLACEHOLDER, 0)
            .ok()
            .map(|resolved| (resolved.import_policy, resolved.export_policy))
    }

    /// What a bound peer of `neighbor` takes from its resolution only when it
    /// binds, independent of the learned address. `None` when the neighbor
    /// does not resolve.
    pub(crate) fn bind_time_settings(&self, neighbor: &Neighbor) -> Option<BindTimeProjection> {
        self.resolve_bound_interface_neighbor(neighbor, LINK_LOCAL_PLACEHOLDER, 0)
            .ok()
            .map(bind_time_projection)
    }

    /// One interface-only neighbor's settings, resolved with a placeholder
    /// link-local address and no scope, for reporting an unbound neighbor.
    /// No policy is compiled, so the result carries no chains: the report
    /// reads policy presence from [`Config::explicit_policy_presence`].
    pub(crate) fn resolve_unbound_interface_neighbor(
        &self,
        neighbor: &Neighbor,
    ) -> Result<ResolvedNeighbor, ConfigError> {
        let mut bound = neighbor.clone();
        bound.address = LINK_LOCAL_PLACEHOLDER.to_string();
        let mut resolved = self.resolve_neighbor_pinned_with_store(
            &bound,
            false,
            None,
            super::resolution::LinkLocalScopeMode::Retain(Some(0)),
        )?;
        resolved.transport_config.fast_external_failover = true;
        Ok(resolved)
    }

    /// Interface-only neighbors resolved with a placeholder link-local
    /// address and no scope: for startup inventories that need only their
    /// settings (listener MSS clamp, Graceful Restart timing), never for a
    /// transport.
    pub(crate) fn interface_only_resolved_for_comparison(
        &self,
    ) -> Result<Vec<ResolvedNeighbor>, ConfigError> {
        self.neighbors
            .interface_only()
            .iter()
            .map(|neighbor| {
                self.resolve_bound_interface_neighbor(neighbor, LINK_LOCAL_PLACEHOLDER, 0)
            })
            .collect()
    }

    /// Resolve an interface-only neighbor bound to `address%ifindex`: the
    /// neighbor as if configured with that address, scoped to that index,
    /// with fast external failover always on (ADR-0142 lifecycle).
    pub(crate) fn resolve_bound_interface_neighbor(
        &self,
        neighbor: &Neighbor,
        address: Ipv6Addr,
        ifindex: u32,
    ) -> Result<ResolvedNeighbor, ConfigError> {
        let mut bound = neighbor.clone();
        bound.address = address.to_string();
        let mut resolved = self.resolve_neighbor_pinned_with_store(
            &bound,
            false,
            Some(&mut SetStore::new()),
            super::resolution::LinkLocalScopeMode::Retain(Some(ifindex)),
        )?;
        resolved.transport_config.fast_external_failover = true;
        resolved.transport_config.interface_only = true;
        Ok(resolved)
    }
}

impl Neighbor {
    /// The address that selects default families: the configured one, or an
    /// IPv6 link-local placeholder for an interface-only neighbor.
    pub(crate) fn family_address(&self) -> Result<IpAddr, ConfigError> {
        if self.is_interface_only() {
            return Ok(IpAddr::V6(LINK_LOCAL_PLACEHOLDER));
        }
        self.address
            .parse()
            .map_err(
                |error: std::net::AddrParseError| ConfigError::InvalidNeighborAddress {
                    value: self.label(),
                    reason: error.to_string(),
                },
            )
    }

    /// `interface` set and `address` omitted: an interface-only neighbor.
    #[must_use]
    pub fn is_interface_only(&self) -> bool {
        self.address.is_empty() && self.interface.is_some()
    }

    /// Name of the neighbor's VRF, `None` for the global table.
    pub(crate) fn vrf_name(&self) -> Option<&str> {
        self.vrf.as_deref()
    }

    /// [`Self::vrf_name`], as a runtime neighbor key holds it.
    pub(crate) fn vrf(&self) -> Option<Arc<str>> {
        self.vrf_name().map(Arc::from)
    }

    /// Owned [`super::neighbor_key`].
    pub(crate) fn identity(&self) -> super::StaticNeighborKey {
        (self.address.clone(), self.interface.clone(), self.vrf())
    }

    /// Whether this entry configures `peer`, whose address reads `address`.
    pub(crate) fn is_peer(&self, peer: &PeerKey, address: &str) -> bool {
        super::neighbor_key(self) == (address, peer.interface.as_deref(), peer.vrf.as_deref())
    }

    /// How log lines name the neighbor in their `peer` field, as
    /// [`PeerKey::log_name`](rustbgpd_api::peer_types::PeerKey::log_name).
    pub(crate) fn log_name(&self) -> std::borrow::Cow<'_, str> {
        match self.vrf_name() {
            None => self.address.as_str().into(),
            Some(_) => self.label().into(),
        }
    }

    /// Operator name for messages: the scoped address, or `interface <name>`.
    #[must_use]
    pub fn label(&self) -> String {
        match (&self.interface, self.address.is_empty()) {
            (Some(interface), true) => format!("interface {interface}"),
            _ => super::scoped_neighbor_label(super::neighbor_key(self)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn neighbor_labels_match_the_runtime_ones() {
        for (address, interface, vrf) in [
            ("192.0.2.2", None, None),
            ("fe80::1", Some("eth0"), None),
            ("192.0.2.2", None, Some("blue")),
            ("fe80::1", Some("eth0"), Some("blue")),
        ] {
            let peer = PeerKey::new(
                address.parse().unwrap(),
                interface.map(str::to_string),
                vrf.map(Arc::from),
            );
            assert_eq!(
                super::super::scoped_neighbor_label((address, interface, vrf)),
                peer.label()
            );
        }
    }

    #[test]
    fn remote_asn_round_trips_every_form() {
        for (toml, expected) in [
            ("remote_asn = 65001", RemoteAsn::Asn(65001)),
            ("remote_asn = \"external\"", RemoteAsn::External),
            ("remote_asn = \"internal\"", RemoteAsn::Internal),
        ] {
            #[derive(Serialize, Deserialize)]
            struct Row {
                remote_asn: RemoteAsn,
            }
            let row: Row = toml::from_str(toml).unwrap();
            assert_eq!(row.remote_asn, expected);
            assert_eq!(toml::to_string(&row).unwrap().trim(), toml);
        }
    }

    #[test]
    fn remote_asn_rejects_other_strings_and_out_of_range_numbers() {
        #[derive(Debug, Deserialize)]
        #[expect(dead_code, reason = "only the parse outcome is asserted")]
        struct Row {
            remote_asn: RemoteAsn,
        }
        for toml in [
            "remote_asn = \"ebgp\"",
            "remote_asn = -1",
            "remote_asn = 4294967296",
        ] {
            let error = toml::from_str::<Row>(toml).unwrap_err().to_string();
            assert!(
                error.contains(r#"an ASN, "external" or "internal""#),
                "{toml}: {error}"
            );
        }
    }

    #[test]
    fn remote_asn_resolution() {
        assert_eq!(RemoteAsn::Asn(65002).resolve(65001), 65002);
        assert_eq!(RemoteAsn::Internal.resolve(65001), 65001);
        assert_eq!(RemoteAsn::External.resolve(65001), 0);
        assert!(RemoteAsn::External.is_external());
        assert!(!RemoteAsn::Asn(0).is_external());
    }
}
