//! Helpers for policy CRUD config mutations and conversions.

use std::net::IpAddr;

use rustbgpd_api::peer_types::{
    AddPathDefinition, CatalogMutationError, ConfigEvent, FibTableSnapshot,
    NamedNeighborSetSnapshot, NamedPeerGroupSnapshot, NamedPolicyDefinition, NamedPolicySnapshot,
    NeighborSetDefinition, PeerGroupDefinition, PeerKey, PolicyAsPathPrependConfig,
    PolicyChainAssignment, PolicyStatementDefinition, PresenceAwareNeighborCreate,
};

use crate::config::{
    AddPathConfig, AsPathPrependConfig, BgpRoleConfig, Config, ConfigError, FibTableConfig,
    NamedPolicyConfig, Neighbor, NeighborSetConfig, NextHopOwnershipConfig, PeerGroupConfig,
    PolicyStatementConfig, TcpAoConfig, TcpAoKeyringConfig,
};

/// `None` for a registry role this build has no config form for
/// (`BgpRole` is non-exhaustive): the snapshot omits the role rather
/// than fabricating one.
const fn wire_role_to_config(role: rustbgpd_wire::BgpRole) -> Option<BgpRoleConfig> {
    match role {
        rustbgpd_wire::BgpRole::Provider => Some(BgpRoleConfig::Provider),
        rustbgpd_wire::BgpRole::RouteServer => Some(BgpRoleConfig::RouteServer),
        rustbgpd_wire::BgpRole::RouteServerClient => Some(BgpRoleConfig::RouteServerClient),
        rustbgpd_wire::BgpRole::Customer => Some(BgpRoleConfig::Customer),
        rustbgpd_wire::BgpRole::Peer => Some(BgpRoleConfig::Peer),
        _ => None,
    }
}

fn api_prepend_to_config(
    prepend: Option<PolicyAsPathPrependConfig>,
) -> Option<AsPathPrependConfig> {
    prepend.map(|prepend| AsPathPrependConfig {
        asn: prepend.asn,
        count: prepend.count,
    })
}

fn config_prepend_to_api(
    prepend: Option<&AsPathPrependConfig>,
) -> Option<PolicyAsPathPrependConfig> {
    prepend.map(|prepend| PolicyAsPathPrependConfig {
        asn: prepend.asn,
        count: prepend.count,
    })
}

fn api_add_path_to_config(add_path: Option<AddPathDefinition>) -> Option<AddPathConfig> {
    add_path.map(|add_path| AddPathConfig {
        receive: add_path.receive,
        send: add_path.send,
        send_max: add_path.send_max,
        receive_max: add_path.receive_max,
    })
}

fn transport_tcp_ao_to_config(tcp_ao: &rustbgpd_transport::TcpAoKeyring) -> TcpAoKeyringConfig {
    TcpAoKeyringConfig(
        tcp_ao
            .iter()
            .map(|key| TcpAoConfig {
                key: key.key.as_ref().to_owned(),
                send_id: key.send_id,
                recv_id: key.recv_id,
                algorithm: key.algorithm.linux_name().to_string(),
                preferred: key.preferred,
                deprecated: key.deprecated,
            })
            .collect(),
    )
}

fn config_add_path_to_api(add_path: Option<&AddPathConfig>) -> Option<AddPathDefinition> {
    add_path.map(|add_path| AddPathDefinition {
        receive: add_path.receive,
        send: add_path.send,
        send_max: add_path.send_max,
        receive_max: add_path.receive_max,
    })
}

pub fn api_statement_to_config(statement: PolicyStatementDefinition) -> PolicyStatementConfig {
    PolicyStatementConfig {
        action: statement.action,
        prefix: statement.prefix,
        ge: statement.ge,
        le: statement.le,
        match_community: statement.match_community,
        match_as_path: statement.match_as_path,
        match_neighbor_set: statement.match_neighbor_set,
        match_route_type: statement.match_route_type,
        match_evpn_route_type: statement.match_evpn_route_type,
        match_as_path_length_ge: statement.match_as_path_length_ge,
        match_as_path_length_le: statement.match_as_path_length_le,
        match_local_pref_ge: statement.match_local_pref_ge,
        match_local_pref_le: statement.match_local_pref_le,
        match_med_ge: statement.match_med_ge,
        match_med_le: statement.match_med_le,
        match_next_hop: statement.match_next_hop,
        match_rpki_validation: statement.match_rpki_validation,
        match_aspa_validation: statement.match_aspa_validation,
        set_local_pref: statement.set_local_pref,
        set_med: statement.set_med,
        set_next_hop: statement.set_next_hop,
        set_community_add: statement.set_community_add,
        set_community_remove: statement.set_community_remove,
        set_as_path_prepend: api_prepend_to_config(statement.set_as_path_prepend),
    }
}

pub fn config_statement_to_api(statement: &PolicyStatementConfig) -> PolicyStatementDefinition {
    PolicyStatementDefinition {
        action: statement.action.clone(),
        prefix: statement.prefix.clone(),
        ge: statement.ge,
        le: statement.le,
        match_community: statement.match_community.clone(),
        match_as_path: statement.match_as_path.clone(),
        match_neighbor_set: statement.match_neighbor_set.clone(),
        match_route_type: statement.match_route_type.clone(),
        match_evpn_route_type: statement.match_evpn_route_type,
        match_as_path_length_ge: statement.match_as_path_length_ge,
        match_as_path_length_le: statement.match_as_path_length_le,
        match_local_pref_ge: statement.match_local_pref_ge,
        match_local_pref_le: statement.match_local_pref_le,
        match_med_ge: statement.match_med_ge,
        match_med_le: statement.match_med_le,
        match_next_hop: statement.match_next_hop.clone(),
        match_rpki_validation: statement.match_rpki_validation.clone(),
        match_aspa_validation: statement.match_aspa_validation.clone(),
        set_local_pref: statement.set_local_pref,
        set_med: statement.set_med,
        set_next_hop: statement.set_next_hop.clone(),
        set_community_add: statement.set_community_add.clone(),
        set_community_remove: statement.set_community_remove.clone(),
        set_as_path_prepend: config_prepend_to_api(statement.set_as_path_prepend.as_ref()),
    }
}

fn api_definition_to_config(definition: NamedPolicyDefinition) -> NamedPolicyConfig {
    NamedPolicyConfig {
        default_action: definition.default_action,
        statements: definition
            .statements
            .into_iter()
            .map(api_statement_to_config)
            .collect(),
    }
}

fn config_definition_to_api(definition: &NamedPolicyConfig) -> NamedPolicyDefinition {
    NamedPolicyDefinition {
        default_action: definition.default_action.clone(),
        statements: definition
            .statements
            .iter()
            .map(config_statement_to_api)
            .collect(),
    }
}

fn api_neighbor_set_to_config(definition: NeighborSetDefinition) -> NeighborSetConfig {
    NeighborSetConfig {
        addresses: definition.addresses,
        remote_asns: definition.remote_asns,
        peer_groups: definition.peer_groups,
    }
}

fn config_neighbor_set_to_api(definition: &NeighborSetConfig) -> NeighborSetDefinition {
    NeighborSetDefinition {
        addresses: definition.addresses.clone(),
        remote_asns: definition.remote_asns.clone(),
        peer_groups: definition.peer_groups.clone(),
    }
}

/// Apply a `SetPeerGroup` definition to a peer group.
///
/// The definition replaces every field the peer-group API expresses. Fields
/// the API does not carry are owned by the config file and keep the
/// `existing` group's values (see
/// [`crate::config::copy_peer_group_file_only_fields`]); a new group starts
/// from the schema defaults. The definition is destructured exhaustively so a
/// new API field fails to compile until it is mapped here.
pub(crate) fn apply_peer_group_definition(
    existing: Option<&PeerGroupConfig>,
    definition: PeerGroupDefinition,
) -> PeerGroupConfig {
    let PeerGroupDefinition {
        hold_time,
        min_hold_time,
        send_hold_time,
        max_prefixes,
        max_prefix_restart_seconds,
        md5_password,
        ttl_security,
        ttl_security_hops,
        families,
        required_families,
        graceful_restart,
        gr_restart_time,
        gr_peer_restart_time_max,
        gr_stale_routes_time,
        llgr_stale_time,
        local_ipv6_nexthop,
        route_reflector_client,
        orr_vantage,
        route_server_client,
        per_client_best,
        remove_private_as,
        discard_path_attributes,
        add_path,
        import_policy,
        export_policy,
        import_policy_chain,
        export_policy_chain,
    } = definition;
    let mut group = PeerGroupConfig {
        hold_time,
        min_hold_time,
        send_hold_time,
        max_prefixes,
        max_prefix_restart_seconds: max_prefix_restart_seconds.and_then(std::num::NonZeroU32::new),
        md5_password: md5_password
            .as_ref()
            .map(|secret| secret.as_ref().to_owned()),
        ttl_security,
        ttl_security_hops,
        families,
        required_families,
        graceful_restart,
        gr_restart_time,
        gr_peer_restart_time_max,
        gr_stale_routes_time,
        llgr_stale_time,
        local_ipv6_nexthop,
        route_reflector_client,
        orr_vantage,
        route_server_client,
        per_client_best,
        remove_private_as,
        discard_path_attributes: (!discard_path_attributes.is_empty())
            .then(|| discard_path_attributes.into_iter().collect()),
        add_path: api_add_path_to_config(add_path),
        import_policy: import_policy
            .into_iter()
            .map(api_statement_to_config)
            .collect(),
        export_policy: export_policy
            .into_iter()
            .map(api_statement_to_config)
            .collect(),
        import_policy_chain,
        export_policy_chain,
        ..PeerGroupConfig::default()
    };
    if let Some(existing) = existing {
        crate::config::copy_peer_group_file_only_fields(&mut group, existing);
    }
    group
}

pub(crate) fn config_peer_group_to_api(definition: &PeerGroupConfig) -> PeerGroupDefinition {
    PeerGroupDefinition {
        hold_time: definition.hold_time,
        min_hold_time: definition.min_hold_time,
        send_hold_time: definition.send_hold_time,
        max_prefixes: definition.max_prefixes,
        max_prefix_restart_seconds: definition
            .max_prefix_restart_seconds
            .map(std::num::NonZeroU32::get),
        md5_password: definition.md5_password.as_deref().map(Into::into),
        ttl_security: definition.ttl_security,
        ttl_security_hops: definition.ttl_security_hops,
        families: definition.families.clone(),
        required_families: definition.required_families.clone(),
        graceful_restart: definition.graceful_restart,
        gr_restart_time: definition.gr_restart_time,
        gr_peer_restart_time_max: definition.gr_peer_restart_time_max,
        gr_stale_routes_time: definition.gr_stale_routes_time,
        llgr_stale_time: definition.llgr_stale_time,
        local_ipv6_nexthop: definition.local_ipv6_nexthop.clone(),
        route_reflector_client: definition.route_reflector_client,
        orr_vantage: definition.orr_vantage.clone(),
        route_server_client: definition.route_server_client,
        per_client_best: definition.per_client_best,
        remove_private_as: definition.remove_private_as.clone(),
        discard_path_attributes: definition
            .discard_path_attributes
            .as_ref()
            .map(|codes| codes.iter().copied().collect())
            .unwrap_or_default(),
        add_path: config_add_path_to_api(definition.add_path.as_ref()),
        import_policy: definition
            .import_policy
            .iter()
            .map(config_statement_to_api)
            .collect(),
        export_policy: definition
            .export_policy
            .iter()
            .map(config_statement_to_api)
            .collect(),
        import_policy_chain: definition.import_policy_chain.clone(),
        export_policy_chain: definition.export_policy_chain.clone(),
    }
}

pub(crate) const NEIGHBOR_NOT_FOUND_REASON: &str = "neighbor not found";

fn neighbor_mut<'a>(
    config: &'a mut Config,
    address: IpAddr,
    interface: Option<&String>,
) -> Result<&'a mut Neighbor, ConfigError> {
    let addr = address.to_string();
    // A scoped link-local selector also names the interface-only stanza;
    // addressed records come first, so an exact static match wins.
    let interface_only = address.is_unspecified()
        || matches!(address, IpAddr::V6(address) if address.is_unicast_link_local());
    config
        .neighbors
        .all_mut()
        .find(|neighbor| {
            neighbor.interface.as_ref() == interface
                && (neighbor.address == addr || (interface_only && neighbor.address.is_empty()))
        })
        .ok_or_else(|| ConfigError::InvalidNeighborAddress {
            value: addr,
            reason: NEIGHBOR_NOT_FOUND_REASON.to_string(),
        })
}

/// Return all global, peer-group, per-neighbor, and conditional-advertisement
/// references to the named policy.
#[must_use]
pub fn policy_references(config: &Config, name: &str) -> Vec<String> {
    let mut refs = Vec::new();
    if config.policy.import_chain.iter().any(|entry| entry == name) {
        refs.push("global import_chain".to_string());
    }
    if config.policy.export_chain.iter().any(|entry| entry == name) {
        refs.push("global export_chain".to_string());
    }
    let mut peer_groups: Vec<_> = config.peer_groups.iter().collect();
    peer_groups.sort_by(|left, right| left.0.cmp(right.0));
    for (group_name, group) in peer_groups {
        if group.import_policy_chain.iter().any(|entry| entry == name) {
            refs.push(format!("peer_group {group_name} import_policy_chain"));
        }
        if group.export_policy_chain.iter().any(|entry| entry == name) {
            refs.push(format!("peer_group {group_name} export_policy_chain"));
        }
    }
    for neighbor in config.neighbors.all() {
        if neighbor
            .import_policy_chain
            .iter()
            .any(|entry| entry == name)
        {
            refs.push(format!("neighbor {} import_policy_chain", neighbor.label()));
        }
        if neighbor
            .export_policy_chain
            .iter()
            .any(|entry| entry == name)
        {
            refs.push(format!("neighbor {} export_policy_chain", neighbor.label()));
        }
    }
    let mut conditional: Vec<_> = config.policy.conditional_advertisements.iter().collect();
    conditional.sort_by(|left, right| left.0.cmp(right.0));
    for (definition_name, definition) in conditional {
        if definition.advertise_policy == name {
            refs.push(format!(
                "conditional_advertisement {definition_name} advertise_policy"
            ));
        }
        if definition.condition_policy.as_deref() == Some(name) {
            refs.push(format!(
                "conditional_advertisement {definition_name} condition_policy"
            ));
        }
    }
    refs
}

/// Return all policy statements that reference the named neighbor set.
#[must_use]
pub fn neighbor_set_references(config: &Config, name: &str) -> Vec<String> {
    let mut refs = Vec::new();

    let mut definitions: Vec<_> = config.policy.definitions.iter().collect();
    definitions.sort_by(|left, right| left.0.cmp(right.0));
    for (policy_name, definition) in definitions {
        if definition
            .statements
            .iter()
            .any(|statement| statement.match_neighbor_set.as_deref() == Some(name))
        {
            refs.push(format!("policy definition {policy_name}"));
        }
    }

    for neighbor in config.neighbors.all() {
        if neighbor
            .import_policy
            .iter()
            .any(|statement| statement.match_neighbor_set.as_deref() == Some(name))
        {
            refs.push(format!("neighbor {} import_policy", neighbor.label()));
        }
        if neighbor
            .export_policy
            .iter()
            .any(|statement| statement.match_neighbor_set.as_deref() == Some(name))
        {
            refs.push(format!("neighbor {} export_policy", neighbor.label()));
        }
    }

    let mut peer_groups: Vec<_> = config.peer_groups.iter().collect();
    peer_groups.sort_by(|left, right| left.0.cmp(right.0));
    for (group_name, group) in peer_groups {
        if group
            .import_policy
            .iter()
            .any(|statement| statement.match_neighbor_set.as_deref() == Some(name))
        {
            refs.push(format!("peer_group {group_name} import_policy"));
        }
        if group
            .export_policy
            .iter()
            .any(|statement| statement.match_neighbor_set.as_deref() == Some(name))
        {
            refs.push(format!("peer_group {group_name} export_policy"));
        }
    }

    refs
}

/// Return all references to the named peer group.
#[must_use]
pub fn peer_group_references(config: &Config, name: &str) -> Vec<String> {
    let mut refs = Vec::new();
    for neighbor in config.neighbors.all() {
        if neighbor.peer_group.as_deref() == Some(name) {
            refs.push(format!("neighbor {}", neighbor.label()));
        }
    }
    for range in &config.dynamic_neighbors {
        if range.peer_group == name {
            refs.push(format!("dynamic_neighbors {}", range.prefix));
        }
    }
    let mut neighbor_sets: Vec<_> = config.policy.neighbor_sets.iter().collect();
    neighbor_sets.sort_by(|left, right| left.0.cmp(right.0));
    for (set_name, set) in neighbor_sets {
        if set.peer_groups.iter().any(|group| group == name) {
            refs.push(format!("neighbor_set {set_name}"));
        }
    }
    for table in &config.fib_tables {
        if table.allowed_peer_groups.iter().any(|group| group == name) {
            refs.push(format!("fib_table {}", table.name));
        }
    }
    refs
}

pub(crate) fn fib_table_snapshot_to_config(snapshot: &FibTableSnapshot) -> FibTableConfig {
    FibTableConfig {
        name: snapshot.name.clone(),
        table_id: snapshot.table_id,
        metric: snapshot.metric,
        families: snapshot.families.clone(),
        allowed_peer_groups: snapshot.allowed_peer_groups.clone(),
        allowed_neighbors: snapshot.allowed_neighbors.clone(),
        max_routes: snapshot.max_routes,
        maximum_paths: snapshot.maximum_paths,
        maximum_paths_ebgp: snapshot.maximum_paths_ebgp,
        maximum_paths_ibgp: snapshot.maximum_paths_ibgp,
    }
}

/// Map a config validation failure onto the typed catalog error surface.
///
/// Shared by the runtime catalog mutators and the config bridge: both fold an
/// event onto a candidate config and validate it, and both must answer with
/// the same gRPC code for the same bad request.
pub(crate) fn catalog_config_error(error: ConfigError) -> CatalogMutationError {
    match error {
        ConfigError::InvalidNeighborAddress { value, reason }
            if reason == NEIGHBOR_NOT_FOUND_REASON =>
        {
            CatalogMutationError::not_found(format!("neighbor {value} not found"))
        }
        ConfigError::UndefinedPolicy { name } => {
            CatalogMutationError::not_found(format!("policy {name} not found"))
        }
        ConfigError::UndefinedPeerGroup { name, context } => {
            let place = context.map_or_else(String::new, |place| format!("{place}: "));
            CatalogMutationError::not_found(format!("{place}peer group {name} not found"))
        }
        other => CatalogMutationError::invalid(other.to_string()),
    }
}

fn configured_family_labels(
    address: &str,
    field: &str,
    families: &[(rustbgpd_wire::Afi, rustbgpd_wire::Safi)],
) -> Result<Vec<String>, ConfigError> {
    families
        .iter()
        .map(|(afi, safi)| {
            rustbgpd_wire::family_label(*afi, *safi)
                .map(str::to_string)
                .ok_or_else(|| ConfigError::InvalidNeighborConfig {
                    address: address.to_owned(),
                    field: field.to_string(),
                    reason: format!("unsupported AFI/SAFI pair {afi:?}/{safi:?}"),
                })
        })
        .collect()
}

/// The stored `address` of a create, empty for an interface-only neighbor
/// (ADR-0142), and the name its validation errors use.
fn raw_identity(raw: &PresenceAwareNeighborCreate) -> (String, String) {
    match (raw.address, raw.interface.as_deref()) {
        (None, Some(interface)) => (String::new(), format!("interface {interface}")),
        (address, _) => {
            let address = address
                .map(|address| address.to_string())
                .unwrap_or_default();
            (address.clone(), address)
        }
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "one literal names every neighbor field"
)]
fn raw_neighbor(raw: &PresenceAwareNeighborCreate) -> Result<Neighbor, ConfigError> {
    let (address, context) = raw_identity(raw);
    Ok(Neighbor {
        tcp_mss: None,
        address,
        interface: raw.interface.clone(),
        remote_asn: match raw.remote_asn_mode {
            rustbgpd_api::peer_types::RemoteAsnMode::Numeric => raw.remote_asn.into(),
            rustbgpd_api::peer_types::RemoteAsnMode::External => crate::config::RemoteAsn::External,
            rustbgpd_api::peer_types::RemoteAsnMode::Internal => crate::config::RemoteAsn::Internal,
        },
        description: raw.description.clone(),
        peer_group: raw.peer_group.clone(),
        // Runtime neighbor creation has no admin-state field; the peer
        // starts enabled unless its peer group is configured down.
        admin_down: None,
        admin_down_reason: None,
        hold_time: raw.hold_time,
        min_hold_time: raw.min_hold_time,
        send_hold_time: raw.send_hold_time,
        slow_peer_threshold_pct: None,
        slow_peer_duration: None,
        slow_peer_isolation: None,
        fast_external_failover: None,
        max_prefixes: raw.max_prefixes,
        max_prefixes_ipv4_unicast: None,
        max_prefixes_ipv6_unicast: None,
        max_prefixes_received_ipv4_unicast: None,
        max_prefixes_received_ipv6_unicast: None,
        max_prefixes_l3vpn_ipv4_unicast: None,
        max_prefixes_l3vpn_ipv6_unicast: None,
        max_prefixes_ipv4_labeled_unicast: None,
        max_prefixes_ipv6_labeled_unicast: None,
        max_prefixes_l2vpn_evpn: None,
        max_prefixes_ipv4_flowspec: None,
        max_prefixes_ipv6_flowspec: None,
        max_prefixes_rtc: None,
        max_prefixes_linkstate: None,
        max_prefixes_linkstate_vpn: None,
        max_prefix_action: None,
        max_prefix_warning_percent: None,
        max_prefixes_out_ipv4_unicast: None,
        max_prefixes_out_ipv6_unicast: None,
        max_prefix_restart_seconds: raw
            .max_prefix_restart_seconds
            .and_then(std::num::NonZeroU32::new),
        md5_password: None,
        tcp_ao: None,
        bfd: None,
        ttl_security: None,
        ttl_security_hops: None,
        families: raw
            .families
            .as_ref()
            .map(|families| configured_family_labels(&context, "families", families))
            .transpose()?
            .unwrap_or_default(),
        required_families: raw
            .required_families
            .as_ref()
            .map(|families| configured_family_labels(&context, "required_families", families))
            .transpose()?
            .unwrap_or_default(),
        graceful_restart: None,
        gr_restart_time: None,
        gr_peer_restart_time_max: None,
        gr_stale_routes_time: None,
        gr_eor_grace_time: None,
        llgr_stale_time: None,
        local_ipv6_nexthop: None,
        route_reflector_client: None,
        orr_vantage: None,
        route_server_client: raw.route_server_client,
        send_non_transitive_extended_communities: None,
        per_client_best: raw.per_client_best,
        next_hop_ownership: None,
        interpret_rfc1997: None,
        accept_origin_validation_state: None,
        retain_pre_policy: None,
        rs_control_communities: None,
        role: raw.local_role.and_then(wire_role_to_config),
        strict_role: raw.strict_role,
        prefix_orf_receive: None,
        disable_ipv4_unicast: None,
        link_local_next_hop: None,
        remove_private_as: raw.remove_private_as.clone(),
        discard_path_attributes: raw
            .discard_path_attributes
            .as_ref()
            .map(|codes| codes.iter().copied().collect()),
        add_path: raw.add_path.as_ref().map(|add_path| AddPathConfig {
            receive: add_path.receive,
            send: add_path.send,
            send_max: add_path.send_max,
            receive_max: add_path.receive_max,
        }),
        log_level: None,
        import_policy: Vec::new(),
        export_policy: Vec::new(),
        import_policy_chain: Vec::new(),
        export_policy_chain: Vec::new(),
        conditional_advertisements: Vec::new(),
        route_flap_dampening: None,
    })
}

/// A deletion in the reverse-dependency phase of a sequential reload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CatalogKind {
    Group,
    Policy,
    NeighborSet,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CatalogDeletion {
    pub(crate) kind: CatalogKind,
    pub(crate) name: String,
    pub(crate) affected: usize,
}

impl CatalogKind {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Group => "peer group",
            Self::Policy => "policy",
            Self::NeighborSet => "neighbor set",
        }
    }

    pub(crate) fn exists(self, config: &Config, name: &str) -> bool {
        match self {
            Self::Group => config.peer_groups.contains_key(name),
            Self::Policy => config.policy.definitions.contains_key(name),
            Self::NeighborSet => config.policy.neighbor_sets.contains_key(name),
        }
    }

    pub(crate) fn check_references(
        self,
        config: &Config,
        name: &str,
    ) -> Result<(), CatalogMutationError> {
        let references = match self {
            Self::Group => peer_group_references(config, name),
            // During a sequential reload moving a policy from TOML into an
            // `.rpol` file under the same name, `.rpol` sync lands before the
            // TOML definition is deleted; references still resolve to the
            // `.rpol` policy and `validate_without!` verifies arity/direction.
            Self::Policy if config.policy.rpol.policies.contains_key(name) => Vec::new(),
            Self::Policy => policy_references(config, name),
            Self::NeighborSet => neighbor_set_references(config, name),
        };
        if references.is_empty() {
            Ok(())
        } else {
            Err(CatalogMutationError::StillReferenced {
                kind: self.label(),
                name: name.into(),
                references,
            })
        }
    }

    /// Pre-check a catalog delete against a snapshot: an absent name returns
    /// `NotFound`, and a referenced object returns `StillReferenced`.
    pub(crate) fn check_delete(
        self,
        config: &Config,
        name: &str,
    ) -> Result<(), CatalogMutationError> {
        if !self.exists(config, name) {
            return Err(CatalogMutationError::not_found(format!(
                "{} {name} not found",
                self.label()
            )));
        }
        self.check_references(config, name)
    }

    /// Validate all configured owners, not just live sessions, before the
    /// actor can produce an effect. Restore the same entry, without copying
    /// a configuration; only the acknowledged outcome advances this view.
    pub(crate) fn validate_delete(
        self,
        config: &mut Config,
        name: &str,
    ) -> Result<(), CatalogMutationError> {
        self.check_delete(config, name)?;
        macro_rules! validate_without {
            ($table:expr) => {{
                let entry = $table.remove_entry(name);
                let result = config.validate_structure();
                if let Some((key, val)) = entry {
                    $table.insert(key, val);
                }
                result
            }};
        }
        match self {
            Self::Group => validate_without!(config.peer_groups),
            Self::Policy => validate_without!(config.policy.definitions),
            Self::NeighborSet => validate_without!(config.policy.neighbor_sets),
        }
        .map_err(catalog_config_error)
    }

    pub(crate) fn bucket(self) -> &'static str {
        match self {
            Self::Group => "peer_group.delete",
            Self::Policy => "policy.delete",
            Self::NeighborSet => "neighbor_set.delete",
        }
    }

    pub(crate) fn delete_event(self, name: String) -> ConfigEvent {
        match self {
            Self::Group => ConfigEvent::DeletePeerGroup { name, ack: None },
            Self::Policy => ConfigEvent::DeletePolicy { name, ack: None },
            Self::NeighborSet => ConfigEvent::DeleteNeighborSet { name, ack: None },
        }
    }

    pub(crate) fn remove(self, config: &mut Config, name: &str) {
        match self {
            Self::Group => {
                config.peer_groups.remove(name);
            }
            Self::Policy => {
                config.policy.definitions.remove(name);
            }
            Self::NeighborSet => {
                config.policy.neighbor_sets.remove(name);
            }
        }
    }
}

/// Pre-check catalog delete events against the current snapshot before
/// `apply_config_event` runs structural validation: an absent name returns
/// `NotFound`, and an in-use object returns `StillReferenced`.
///
/// Shared by the config bridge and the peer-manager actor so both paths return
/// identical typed errors whether or not config persistence is attached.
pub(crate) fn precheck_catalog_delete(
    config: &Config,
    event: &ConfigEvent,
) -> Result<(), CatalogMutationError> {
    let deletion = match event {
        ConfigEvent::DeletePeerGroup { name, .. } => Some((CatalogKind::Group, name.as_str())),
        ConfigEvent::DeletePolicy { name, .. } => Some((CatalogKind::Policy, name.as_str())),
        ConfigEvent::DeleteNeighborSet { name, .. } => {
            Some((CatalogKind::NeighborSet, name.as_str()))
        }
        _ => None,
    };
    if let Some((kind, name)) = deletion {
        kind.check_delete(config, name)?;
    }
    Ok(())
}

/// Apply a config event to a config snapshot and validate the result.
pub fn apply_config_event(config: &mut Config, event: &ConfigEvent) -> Result<(), ConfigError> {
    apply_config_event_unvalidated(config, event)?;
    // These events preserve listener credentials; full transaction documents
    // above still pass through the production loader before reaching this check.
    config.validate_structure()
}

/// Apply a batch of config events before validating the final snapshot once.
///
/// Cross-event invariants (notably the policy-chain ASN budget) must be judged
/// on the snapshot the batch produces, not on intermediate states while its
/// members are still being replaced.
pub fn apply_config_events(config: &mut Config, events: &[ConfigEvent]) -> Result<(), ConfigError> {
    for event in events {
        apply_config_event_unvalidated(config, event)?;
    }
    config.validate_structure()
}

#[expect(
    clippy::too_many_lines,
    reason = "config mutation application keeps all persisted policy/admin event mappings in one place"
)]
fn apply_config_event_unvalidated(
    config: &mut Config,
    event: &ConfigEvent,
) -> Result<(), ConfigError> {
    match event {
        ConfigEvent::NeighborAdded { config: cfg, .. } => {
            if !config.neighbors.iter().any(|neighbor| {
                neighbor.address == cfg.address.to_string() && neighbor.interface == cfg.interface
            }) {
                let address = cfg.address.to_string();
                let families = configured_family_labels(&address, "families", &cfg.families)?;
                let required_families = configured_family_labels(
                    &address,
                    "required_families",
                    &cfg.required_families,
                )?;
                config.neighbors.push(Neighbor {
                    tcp_mss: cfg.tcp_mss,
                    address: cfg.address.to_string(),
                    interface: cfg.interface.clone(),
                    remote_asn: if cfg.remote_asn_external {
                        crate::config::RemoteAsn::External
                    } else {
                        cfg.remote_asn.into()
                    },
                    description: Some(cfg.description.clone()),
                    peer_group: cfg.peer_group.clone(),
                    admin_down: cfg.admin_down.is_some().then_some(true),
                    admin_down_reason: cfg.admin_down.clone().filter(|reason| !reason.is_empty()),
                    hold_time: cfg.hold_time,
                    min_hold_time: cfg.min_hold_time,
                    send_hold_time: cfg.send_hold_time,
                    // Not carried on the runtime neighbor-add surface:
                    // persist as unset so resolution re-applies the
                    // compiled-in detection defaults (LAN-470).
                    slow_peer_threshold_pct: None,
                    slow_peer_duration: None,
                    slow_peer_isolation: None,
                    fast_external_failover: None,
                    max_prefixes: cfg.max_prefixes,
                    max_prefixes_ipv4_unicast: cfg.max_prefixes_ipv4,
                    max_prefixes_ipv6_unicast: cfg.max_prefixes_ipv6,
                    // Pre-policy received bounds are config-file knobs like
                    // the per-family accepted bounds above.
                    max_prefixes_received_ipv4_unicast: None,
                    max_prefixes_received_ipv6_unicast: None,
                    max_prefixes_l3vpn_ipv4_unicast: None,
                    max_prefixes_l3vpn_ipv6_unicast: None,
                    max_prefixes_ipv4_labeled_unicast: None,
                    max_prefixes_ipv6_labeled_unicast: None,
                    max_prefixes_l2vpn_evpn: None,
                    max_prefixes_ipv4_flowspec: None,
                    max_prefixes_ipv6_flowspec: None,
                    max_prefixes_rtc: None,
                    max_prefixes_linkstate: None,
                    max_prefixes_linkstate_vpn: None,
                    max_prefix_action: None,
                    max_prefix_warning_percent: None,
                    // Also absent from the runtime neighbor-add surface:
                    // outbound maxima are edited through the config
                    // transaction / SIGHUP path (ADR-0113).
                    max_prefixes_out_ipv4_unicast: None,
                    max_prefixes_out_ipv6_unicast: None,
                    max_prefix_restart_seconds: cfg
                        .max_prefix_restart_seconds
                        .and_then(std::num::NonZeroU32::new),
                    md5_password: cfg
                        .md5_password
                        .as_ref()
                        .map(|secret| secret.as_ref().to_owned()),
                    tcp_ao: cfg.tcp_ao.as_ref().map(transport_tcp_ao_to_config),
                    bfd: None,
                    ttl_security: Some(cfg.ttl_security_hops.is_some()),
                    ttl_security_hops: cfg.ttl_security_hops,
                    families,
                    required_families,
                    graceful_restart: Some(cfg.graceful_restart),
                    gr_restart_time: Some(cfg.gr_restart_time),
                    gr_peer_restart_time_max: Some(cfg.gr_peer_restart_time_max),
                    gr_stale_routes_time: Some(cfg.gr_stale_routes_time),
                    gr_eor_grace_time: None,
                    llgr_stale_time: if cfg.llgr_stale_time > 0 {
                        Some(cfg.llgr_stale_time)
                    } else {
                        None
                    },
                    local_ipv6_nexthop: cfg.local_ipv6_nexthop.map(|addr| addr.to_string()),
                    route_reflector_client: Some(cfg.route_reflector_client),
                    // `cfg` is a resolved TransportConfig, so this is already
                    // a concrete IGP location — render it literally.
                    orr_vantage: cfg.orr_vantage.map(|addr| addr.to_string()),
                    route_server_client: Some(cfg.route_server_client),
                    send_non_transitive_extended_communities: Some(
                        cfg.send_non_transitive_extended_communities,
                    ),
                    per_client_best: Some(cfg.per_client_best),
                    next_hop_ownership: cfg
                        .next_hop_ownership_strict_peer
                        .then_some(NextHopOwnershipConfig::StrictPeer),
                    interpret_rfc1997: None,
                    accept_origin_validation_state: None,
                    retain_pre_policy: None,
                    rs_control_communities: None,
                    role: cfg.local_role.and_then(wire_role_to_config),
                    strict_role: Some(cfg.strict_role),
                    prefix_orf_receive: Some(cfg.prefix_orf_receive),
                    disable_ipv4_unicast: Some(cfg.disable_ipv4_unicast),
                    link_local_next_hop: Some(cfg.link_local_next_hop),
                    remove_private_as: match cfg.remove_private_as {
                        rustbgpd_transport::RemovePrivateAs::Disabled => None,
                        rustbgpd_transport::RemovePrivateAs::Remove => Some("remove".to_string()),
                        rustbgpd_transport::RemovePrivateAs::All => Some("all".to_string()),
                        rustbgpd_transport::RemovePrivateAs::Replace => Some("replace".to_string()),
                    },
                    discard_path_attributes: (!cfg.discard_path_attributes.is_empty())
                        .then(|| cfg.discard_path_attributes.iter().copied().collect()),
                    add_path: if cfg.add_path_receive || cfg.add_path_send {
                        Some(crate::config::AddPathConfig {
                            receive: cfg.add_path_receive,
                            send: cfg.add_path_send,
                            send_max: if cfg.add_path_send_max > 0 {
                                Some(cfg.add_path_send_max)
                            } else {
                                None
                            },
                            receive_max: if cfg.paths_limit_receive_max > 0 {
                                Some(cfg.paths_limit_receive_max)
                            } else {
                                None
                            },
                        })
                    } else {
                        None
                    },
                    import_policy: Vec::new(),
                    export_policy: Vec::new(),
                    import_policy_chain: Vec::new(),
                    export_policy_chain: Vec::new(),
                    conditional_advertisements: Vec::new(),
                    route_flap_dampening: None,
                    log_level: None,
                });
            }
        }
        ConfigEvent::PresenceAwareNeighborAdded { spec, .. } => {
            let neighbor = raw_neighbor(spec)?;
            if let (None, Some(interface)) = (spec.address, spec.interface.as_deref()) {
                if config.neighbors.interface_only_on(interface).is_none() {
                    config
                        .neighbors
                        .set_interface_only(interface, Some(neighbor));
                }
            } else if !config.neighbors.iter().any(|configured| {
                configured.address == neighbor.address && configured.interface == neighbor.interface
            }) {
                config.neighbors.push(neighbor);
            }
        }
        ConfigEvent::NeighborDeleted { peer, .. } => {
            let addr = peer.address.to_string();
            config.neighbors.retain(|neighbor| {
                !(neighbor.address == addr && neighbor.interface == peer.interface)
            });
        }
        ConfigEvent::InterfaceOnlyNeighborDeleted { interface, .. } => {
            config.neighbors.set_interface_only(interface, None);
        }
        ConfigEvent::DynamicNeighborAdded {
            prefix,
            peer_group,
            remote_asn,
            description,
            ..
        } => {
            // Fail fast on an unparseable prefix rather than mutating the
            // snapshot and tripping `validate()` later — the config-event loop
            // does not roll back a partially-applied event. (The runtime add
            // path validates before emitting this, so this is defensive.)
            let Some(key) = crate::config::effective_prefix_str(prefix) else {
                return Err(ConfigError::InvalidDynamicNeighbor {
                    reason: format!("invalid dynamic neighbor prefix {prefix:?}"),
                });
            };
            let exists = config
                .dynamic_neighbors
                .iter()
                .any(|dn| crate::config::effective_prefix_str(&dn.prefix) == Some(key));
            if !exists {
                config
                    .dynamic_neighbors
                    .push(crate::config::DynamicNeighborConfig {
                        prefix: prefix.clone(),
                        peer_group: peer_group.clone(),
                        remote_asn: *remote_asn,
                        description: description.clone(),
                        tcp_ao: None,
                        bfd: None,
                    });
            }
        }
        ConfigEvent::DynamicNeighborDeleted { prefix, .. } => {
            let Some(key) = crate::config::effective_prefix_str(prefix) else {
                return Err(ConfigError::InvalidDynamicNeighbor {
                    reason: format!("invalid dynamic neighbor prefix {prefix:?}"),
                });
            };
            config
                .dynamic_neighbors
                .retain(|dn| crate::config::effective_prefix_str(&dn.prefix) != Some(key));
        }
        ConfigEvent::SetPolicy {
            name, definition, ..
        } => {
            config
                .policy
                .definitions
                .insert(name.clone(), api_definition_to_config(definition.clone()));
        }
        ConfigEvent::DeletePolicy { name, .. } => {
            CatalogKind::Policy.remove(config, name);
        }
        ConfigEvent::SetNeighborSet {
            name, definition, ..
        } => {
            config
                .policy
                .neighbor_sets
                .insert(name.clone(), api_neighbor_set_to_config(definition.clone()));
        }
        ConfigEvent::DeleteNeighborSet { name, .. } => {
            CatalogKind::NeighborSet.remove(config, name);
        }
        ConfigEvent::SetGlobalImportChain { policy_names, .. } => {
            config.policy.import_chain.clone_from(policy_names);
        }
        ConfigEvent::SetGlobalExportChain { policy_names, .. } => {
            config.policy.export_chain.clone_from(policy_names);
        }
        ConfigEvent::ClearGlobalImportChain { .. } => {
            config.policy.import_chain.clear();
        }
        ConfigEvent::ClearGlobalExportChain { .. } => {
            config.policy.export_chain.clear();
        }
        ConfigEvent::SetNeighborImportChain {
            address,
            interface,
            policy_names,
            ..
        } => {
            let neighbor = neighbor_mut(config, *address, interface.as_ref())?;
            neighbor.import_policy_chain.clone_from(policy_names);
            neighbor.import_policy.clear();
        }
        ConfigEvent::SetNeighborExportChain {
            address,
            interface,
            policy_names,
            ..
        } => {
            let neighbor = neighbor_mut(config, *address, interface.as_ref())?;
            neighbor.export_policy_chain.clone_from(policy_names);
            neighbor.export_policy.clear();
        }
        ConfigEvent::ClearNeighborImportChain {
            address, interface, ..
        } => {
            neighbor_mut(config, *address, interface.as_ref())?
                .import_policy_chain
                .clear();
        }
        ConfigEvent::ClearNeighborExportChain {
            address, interface, ..
        } => {
            neighbor_mut(config, *address, interface.as_ref())?
                .export_policy_chain
                .clear();
        }
        ConfigEvent::SetPeerGroup {
            name, definition, ..
        } => {
            let group =
                apply_peer_group_definition(config.peer_groups.get(name), definition.clone());
            config.peer_groups.insert(name.clone(), group);
        }
        ConfigEvent::DeletePeerGroup { name, .. } => {
            CatalogKind::Group.remove(config, name);
        }
        ConfigEvent::SetNeighborPeerGroup {
            address,
            interface,
            peer_group,
            ..
        } => {
            neighbor_mut(config, *address, interface.as_ref())?.peer_group =
                Some(peer_group.clone());
        }
        ConfigEvent::ClearNeighborPeerGroup {
            address, interface, ..
        } => {
            neighbor_mut(config, *address, interface.as_ref())?.peer_group = None;
        }
        ConfigEvent::FibTablesReplaced {
            tables: snapshots, ..
        } => {
            // The full accepted set the FIB reconciler acknowledged. The
            // trailing structural validation re-checks it (`validate_fib_tables`)
            // before the caller commits the snapshot, so a malformed event
            // cannot poison the persisted config.
            config.fib_tables = snapshots.iter().map(fib_table_snapshot_to_config).collect();
        }
        ConfigEvent::ConfigTransactionCommitted { candidate_toml, .. } => {
            *config =
                Config::load_toml_with_diagnostics(candidate_toml, "committed config transaction")
                    .map_err(|reason| ConfigError::InvalidGrpcConfig { reason })?;
        }
    }
    Ok(())
}

/// Convert all named policy definitions from config schema to API payloads.
#[must_use]
pub fn named_policies_from_config(config: &Config) -> Vec<NamedPolicySnapshot> {
    let mut policies: Vec<_> = config
        .policy
        .definitions
        .iter()
        .map(|(name, definition)| NamedPolicySnapshot {
            name: name.clone(),
            definition: config_definition_to_api(definition),
        })
        .collect();
    policies.sort_by(|a, b| a.name.cmp(&b.name));
    policies
}

/// Convert a config named policy definition to the API payload.
pub fn named_policy_from_config(config: &Config, name: &str) -> Option<NamedPolicyDefinition> {
    config
        .policy
        .definitions
        .get(name)
        .map(config_definition_to_api)
}

/// Convert all named neighbor-set definitions from config schema to API payloads.
#[must_use]
pub fn named_neighbor_sets_from_config(config: &Config) -> Vec<NamedNeighborSetSnapshot> {
    let mut neighbor_sets: Vec<_> = config
        .policy
        .neighbor_sets
        .iter()
        .map(|(name, definition)| NamedNeighborSetSnapshot {
            name: name.clone(),
            definition: config_neighbor_set_to_api(definition),
        })
        .collect();
    neighbor_sets.sort_by(|a, b| a.name.cmp(&b.name));
    neighbor_sets
}

/// Convert one named neighbor set from config schema to API payload.
pub fn named_neighbor_set_from_config(
    config: &Config,
    name: &str,
) -> Option<NeighborSetDefinition> {
    config
        .policy
        .neighbor_sets
        .get(name)
        .map(config_neighbor_set_to_api)
}

/// Convert all peer-group definitions from config schema to API payloads.
#[must_use]
pub fn named_peer_groups_from_config(config: &Config) -> Vec<NamedPeerGroupSnapshot> {
    let mut peer_groups: Vec<_> = config
        .peer_groups
        .iter()
        .map(|(name, definition)| NamedPeerGroupSnapshot {
            name: name.clone(),
            definition: config_peer_group_to_api(definition),
        })
        .collect();
    peer_groups.sort_by(|a, b| a.name.cmp(&b.name));
    peer_groups
}

/// Convert one peer-group definition from config schema to API payload.
pub fn named_peer_group_from_config(config: &Config, name: &str) -> Option<PeerGroupDefinition> {
    config.peer_groups.get(name).map(config_peer_group_to_api)
}

/// Return the configured global named policy chains.
#[must_use]
pub fn global_policy_chains_from_config(config: &Config) -> PolicyChainAssignment {
    PolicyChainAssignment {
        import_policy_names: config.policy.import_chain.clone(),
        export_policy_names: config.policy.export_chain.clone(),
    }
}

/// Return the configured per-neighbor named policy chains.
pub fn neighbor_policy_chains_from_config(
    config: &Config,
    peer: &PeerKey,
) -> Option<PolicyChainAssignment> {
    let neighbor = config.neighbor_record(peer)?;
    Some(PolicyChainAssignment {
        import_policy_names: neighbor.import_policy_chain.clone(),
        export_policy_names: neighbor.export_policy_chain.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{
        assert_tier_authorized_test_config, tier_authorized_uds_test_config,
    };

    #[test]
    fn dynamic_range_with_an_unknown_peer_group_is_not_found() {
        let error = ConfigError::UndefinedPeerGroup {
            name: "gone".to_string(),
            context: Some("dynamic_neighbors[0] (10.0.0.0/24)".to_string()),
        };
        assert!(matches!(
            catalog_config_error(error),
            CatalogMutationError::NotFound(message)
                if message == "dynamic_neighbors[0] (10.0.0.0/24): peer group gone not found"
        ));
    }

    fn minimal_config() -> Config {
        let toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "127.0.0.1:9179"
log_format = "json"

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
"#;
        let config = toml::from_str(&tier_authorized_uds_test_config(toml)).unwrap();
        assert_tier_authorized_test_config(&config);
        config
    }

    #[test]
    fn chain_node_budget_config_error_maps_to_invalid_catalog_request() {
        let error = ConfigError::PolicyChainTooLarge {
            reason: "chain exceeds node budget".to_string(),
        };
        assert!(matches!(
            catalog_config_error(error),
            CatalogMutationError::Invalid(message)
                if message == "policy chain too large: chain exceeds node budget"
        ));
    }

    #[test]
    fn raw_neighbor_persists_canonical_family_labels() {
        let families = rustbgpd_wire::CONFIGURED_FAMILIES
            .iter()
            .map(|(_, afi, safi)| (*afi, *safi))
            .collect::<Vec<_>>();
        let raw = PresenceAwareNeighborCreate {
            address: Some("192.0.2.1".parse().unwrap()),
            interface: None,
            remote_asn: 65_001,
            remote_asn_mode: rustbgpd_api::peer_types::RemoteAsnMode::Numeric,
            description: None,
            peer_group: None,
            hold_time: None,
            min_hold_time: None,
            send_hold_time: None,
            max_prefixes: None,
            max_prefix_restart_seconds: None,
            remove_private_as: None,
            discard_path_attributes: None,
            local_role: None,
            families: Some(families.clone()),
            required_families: Some(families),
            route_server_client: None,
            per_client_best: None,
            strict_role: None,
            add_path: None,
        };
        let expected = rustbgpd_wire::CONFIGURED_FAMILIES
            .iter()
            .map(|(label, _, _)| (*label).to_string())
            .collect::<Vec<_>>();

        let neighbor = raw_neighbor(&raw).unwrap();
        assert_eq!(neighbor.families, expected);
        assert_eq!(neighbor.required_families, expected);

        for (wire, role) in [
            (rustbgpd_wire::BgpRole::Provider, BgpRoleConfig::Provider),
            (
                rustbgpd_wire::BgpRole::RouteServer,
                BgpRoleConfig::RouteServer,
            ),
            (
                rustbgpd_wire::BgpRole::RouteServerClient,
                BgpRoleConfig::RouteServerClient,
            ),
            (rustbgpd_wire::BgpRole::Customer, BgpRoleConfig::Customer),
            (rustbgpd_wire::BgpRole::Peer, BgpRoleConfig::Peer),
        ] {
            let raw = PresenceAwareNeighborCreate {
                local_role: Some(wire),
                discard_path_attributes: Some(vec![4, 8]),
                ..raw.clone()
            };
            let neighbor = raw_neighbor(&raw).unwrap();
            assert_eq!(neighbor.role, Some(role));
            assert_eq!(neighbor.discard_path_attributes, Some([4, 8].into()));
        }

        // ADR-0142: a create without an address persists an interface-only
        // stanza, and its delete event removes exactly that stanza.
        let mut config = minimal_config();
        let addressed = config.neighbors.len();
        let interface_only = PresenceAwareNeighborCreate {
            address: None,
            interface: Some("swp1".to_string()),
            remote_asn: 0,
            remote_asn_mode: rustbgpd_api::peer_types::RemoteAsnMode::External,
            families: None,
            required_families: None,
            ..raw
        };
        // Mutation-red: pushing it as an addressed neighbor leaves no
        // interface-only stanza.
        apply_config_event(
            &mut config,
            &ConfigEvent::PresenceAwareNeighborAdded {
                spec: Box::new(interface_only),
                ack: None,
            },
        )
        .unwrap();
        let stanza = config.neighbors.interface_only_on("swp1").expect("stanza");
        assert_eq!(stanza.address, "");
        assert_eq!(stanza.remote_asn, crate::config::RemoteAsn::External);
        assert_eq!(config.neighbors.len(), addressed, "no addressed neighbor");
        apply_config_event(
            &mut config,
            &ConfigEvent::InterfaceOnlyNeighborDeleted {
                interface: "swp1".to_string(),
                ack: None,
            },
        )
        .unwrap();
        assert_eq!(config.neighbors.interface_only(), []);
        assert_eq!(config.neighbors.len(), addressed);
    }

    #[test]
    fn runtime_events_use_the_same_slow_peer_isolation_check() {
        let mut config = minimal_config();
        config.peer_groups.insert(
            "slow".to_string(),
            toml::from_str("slow_peer_duration = 0\nslow_peer_isolation = true\n").unwrap(),
        );
        let error = apply_config_event(
            &mut config,
            &ConfigEvent::SetNeighborPeerGroup {
                address: "10.0.0.2".parse().unwrap(),
                interface: None,
                peer_group: "slow".to_string(),
                ack: None,
            },
        )
        .unwrap_err()
        .to_string();
        assert!(
            error.contains("10.0.0.2")
                && error.contains("slow_peer_isolation")
                && error.contains("slow_peer_duration"),
            "{error}"
        );

        let mut config = minimal_config();
        config.peer_groups.insert(
            "slow".to_string(),
            toml::from_str("slow_peer_duration = 0\nslow_peer_isolation = true\n").unwrap(),
        );
        let error = apply_config_event(
            &mut config,
            &ConfigEvent::DynamicNeighborAdded {
                prefix: "192.0.2.0/24".to_string(),
                peer_group: "slow".to_string(),
                remote_asn: 65002,
                description: None,
                ack: None,
            },
        )
        .unwrap_err()
        .to_string();
        assert!(
            error.contains("192.0.2.0/24")
                && error.contains("slow_peer_isolation")
                && error.contains("slow_peer_duration"),
            "{error}"
        );
    }

    /// ADR-0142: a membership event naming the unspecified address with an
    /// interface edits that interface's interface-only stanza.
    #[test]
    fn membership_events_edit_the_interface_only_stanza() {
        let mut config = minimal_config();
        let stanza: Neighbor =
            toml::from_str("interface = \"swp1\"\nremote_asn = \"external\"\n").unwrap();
        config.neighbors.set_interface_only("swp1", Some(stanza));
        config.peer_groups.insert(
            "fabric".to_string(),
            toml::from_str("hold_time = 30\n").unwrap(),
        );
        let address = IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED);
        let interface = Some("swp1".to_string());
        // Mutation-red: matching the address text finds no neighbor.
        apply_config_event(
            &mut config,
            &ConfigEvent::SetNeighborPeerGroup {
                address,
                interface: interface.clone(),
                peer_group: "fabric".to_string(),
                ack: None,
            },
        )
        .unwrap();
        let group = |config: &Config| {
            config
                .neighbors
                .interface_only_on("swp1")
                .unwrap()
                .peer_group
                .clone()
        };
        assert_eq!(group(&config).as_deref(), Some("fabric"));
        apply_config_event(
            &mut config,
            &ConfigEvent::ClearNeighborPeerGroup {
                address,
                interface,
                ack: None,
            },
        )
        .unwrap();
        assert_eq!(group(&config), None);
    }

    #[test]
    fn set_policy_event_round_trips_named_definition() {
        let mut config = minimal_config();
        apply_config_event(
            &mut config,
            &ConfigEvent::SetPolicy {
                name: "tag-internal".to_string(),
                definition: NamedPolicyDefinition {
                    default_action: "permit".to_string(),
                    statements: vec![PolicyStatementDefinition {
                        action: "permit".to_string(),
                        prefix: Some("10.0.0.0/8".to_string()),
                        ge: None,
                        le: Some(16),
                        match_community: Vec::new(),
                        match_as_path: None,
                        match_neighbor_set: None,
                        match_route_type: None,
                        match_evpn_route_type: None,
                        match_as_path_length_ge: None,
                        match_as_path_length_le: None,
                        match_local_pref_ge: None,
                        match_local_pref_le: None,
                        match_med_ge: None,
                        match_med_le: None,
                        match_next_hop: None,
                        match_rpki_validation: None,
                        match_aspa_validation: None,
                        set_local_pref: Some(200),
                        set_med: None,
                        set_next_hop: None,
                        set_community_add: vec!["65001:100".to_string()],
                        set_community_remove: Vec::new(),
                        set_as_path_prepend: None,
                    }],
                },
                ack: None,
            },
        )
        .unwrap();

        let snapshot = named_policy_from_config(&config, "tag-internal").unwrap();
        assert_eq!(snapshot.default_action, "permit");
        assert_eq!(snapshot.statements.len(), 1);
        assert_eq!(snapshot.statements[0].set_community_add, vec!["65001:100"]);
    }

    /// An API policy edit that would make a VPN peer's export chain set the
    /// next hop fails the candidate's validation, before it can commit.
    #[test]
    fn set_policy_event_refuses_set_next_hop_bound_to_a_vpn_peer() {
        let mut config = minimal_config();
        config.neighbors[0].families = vec!["l3vpn_ipv6_unicast".to_string()];
        config.neighbors[0].export_policy_chain = vec!["shared".to_string()];
        config.policy.definitions.insert(
            "shared".to_string(),
            crate::config::NamedPolicyConfig {
                default_action: "permit".to_string(),
                statements: Vec::new(),
            },
        );
        config.validate().expect("a permit-all policy is legal");

        let mut definition = config_definition_to_api(&config.policy.definitions["shared"]);
        definition.statements.push(PolicyStatementDefinition {
            action: "permit".to_string(),
            prefix: Some("2001:db8::/32".to_string()),
            ge: None,
            le: Some(64),
            match_community: Vec::new(),
            match_as_path: None,
            match_neighbor_set: None,
            match_route_type: None,
            match_evpn_route_type: None,
            match_as_path_length_ge: None,
            match_as_path_length_le: None,
            match_local_pref_ge: None,
            match_local_pref_le: None,
            match_med_ge: None,
            match_med_le: None,
            match_next_hop: None,
            match_rpki_validation: None,
            match_aspa_validation: None,
            set_local_pref: None,
            set_med: None,
            set_next_hop: Some("2001:db8::9".to_string()),
            set_community_add: Vec::new(),
            set_community_remove: Vec::new(),
            set_as_path_prepend: None,
        });
        let error = apply_config_event(
            &mut config.clone(),
            &ConfigEvent::SetPolicy {
                name: "shared".to_string(),
                definition,
                ack: None,
            },
        )
        .expect_err("VPN export set_next_hop must not validate");
        let error = error.to_string();
        assert!(error.contains("l3vpn_ipv6_unicast"), "{error}");
        assert!(error.contains("export policy \"shared\""), "{error}");
    }

    /// API policy edits refuse `set_next_hop` (`self` or IP) on EVPN peers and
    /// `set_next_hop = "self"` on RTC/BGP-LS peers, while allowing explicit IP
    /// next-hop overrides on RTC.
    #[test]
    fn set_policy_event_refuses_evpn_and_rtc_self_set_next_hop() {
        let statement = |next_hop: &str| PolicyStatementDefinition {
            action: "permit".to_string(),
            prefix: None,
            ge: None,
            le: None,
            match_community: Vec::new(),
            match_as_path: None,
            match_neighbor_set: None,
            match_route_type: None,
            match_evpn_route_type: None,
            match_as_path_length_ge: Some(0),
            match_as_path_length_le: None,
            match_local_pref_ge: None,
            match_local_pref_le: None,
            match_med_ge: None,
            match_med_le: None,
            match_next_hop: None,
            match_rpki_validation: None,
            match_aspa_validation: None,
            set_local_pref: None,
            set_med: None,
            set_next_hop: Some(next_hop.to_string()),
            set_community_add: Vec::new(),
            set_community_remove: Vec::new(),
            set_as_path_prepend: None,
        };
        for (family, next_hop, should_err) in [
            ("l2vpn_evpn", "self", true),
            ("l2vpn_evpn", "192.0.2.9", true),
            ("rtc", "self", true),
            ("linkstate", "self", true),
            ("rtc", "192.0.2.9", false),
        ] {
            let mut config = minimal_config();
            config.neighbors[0].families = vec!["ipv4_unicast".to_string(), family.to_string()];
            config.neighbors[0].export_policy_chain = vec!["shared".to_string()];
            config.policy.definitions.insert(
                "shared".to_string(),
                crate::config::NamedPolicyConfig {
                    default_action: "permit".to_string(),
                    statements: Vec::new(),
                },
            );
            config.validate().expect("a permit-all policy is legal");

            let mut definition = config_definition_to_api(&config.policy.definitions["shared"]);
            definition.statements.push(statement(next_hop));
            let res = apply_config_event(
                &mut config.clone(),
                &ConfigEvent::SetPolicy {
                    name: "shared".to_string(),
                    definition,
                    ack: None,
                },
            );
            if should_err {
                let error = res
                    .expect_err(&format!("{family} {next_hop} must fail API validation"))
                    .to_string();
                assert!(error.contains(family), "{error}");
                assert!(error.contains("export policy \"shared\""), "{error}");
            } else {
                res.unwrap_or_else(|err| panic!("{family} {next_hop} should succeed: {err}"));
            }
        }
    }

    /// An API policy edit with an unspecified next hop fails the candidate's
    /// validation and names the value; a normal address still applies.
    #[test]
    fn set_policy_event_refuses_unspecified_set_next_hop() {
        let config = minimal_config();
        let statement = |next_hop: &str| PolicyStatementDefinition {
            action: "permit".to_string(),
            prefix: Some("0.0.0.0/0".to_string()),
            ge: None,
            le: Some(32),
            match_community: Vec::new(),
            match_as_path: None,
            match_neighbor_set: None,
            match_route_type: None,
            match_evpn_route_type: None,
            match_as_path_length_ge: None,
            match_as_path_length_le: None,
            match_local_pref_ge: None,
            match_local_pref_le: None,
            match_med_ge: None,
            match_med_le: None,
            match_next_hop: None,
            match_rpki_validation: None,
            match_aspa_validation: None,
            set_local_pref: None,
            set_med: None,
            set_next_hop: Some(next_hop.to_string()),
            set_community_add: Vec::new(),
            set_community_remove: Vec::new(),
            set_as_path_prepend: None,
        };
        let event = |next_hop: &str| ConfigEvent::SetPolicy {
            name: "nh".to_string(),
            definition: NamedPolicyDefinition {
                default_action: "permit".to_string(),
                statements: vec![statement(next_hop)],
            },
            ack: None,
        };
        for next_hop in ["0.0.0.0", "::"] {
            let error = apply_config_event(&mut config.clone(), &event(next_hop))
                .expect_err("an unspecified set_next_hop must not validate");
            assert!(
                matches!(error, ConfigError::InvalidPolicyEntry { .. }),
                "{error}"
            );
            let error = error.to_string();
            assert!(
                error.contains(&format!("invalid set_next_hop \"{next_hop}\"")),
                "{error}"
            );
        }
        for next_hop in ["self", "192.0.2.9"] {
            apply_config_event(&mut config.clone(), &event(next_hop))
                .unwrap_or_else(|error| panic!("{next_hop} must apply: {error}"));
        }
    }

    #[test]
    fn policy_references_find_global_and_neighbor_chains() {
        let mut config = minimal_config();
        config.policy.import_chain = vec!["shared".to_string()];
        config.neighbors[0].export_policy_chain = vec!["shared".to_string()];

        let refs = policy_references(&config, "shared");
        assert!(refs.contains(&"global import_chain".to_string()));
        assert!(refs.contains(&"neighbor 10.0.0.2 export_policy_chain".to_string()));
    }

    /// A delete is refused only for the owners these lists name, so each one
    /// left out would let a policy or set disappear under its user.
    #[test]
    fn references_name_every_owner_of_a_policy_and_a_neighbor_set() {
        let mut config = minimal_config();
        let chain = vec!["shared".to_string()];
        config.policy.import_chain.clone_from(&chain);
        config.policy.export_chain.clone_from(&chain);
        config.neighbors[0].import_policy_chain.clone_from(&chain);
        config.neighbors[0].export_policy_chain.clone_from(&chain);
        let rule: PolicyStatementConfig =
            toml::from_str("action = \"permit\"\nmatch_neighbor_set = \"shared\"").unwrap();
        config.neighbors[0].import_policy.push(rule.clone());
        config.neighbors[0].export_policy.push(rule.clone());
        config.peer_groups.insert(
            "edge".to_string(),
            PeerGroupConfig {
                import_policy_chain: chain.clone(),
                export_policy_chain: chain,
                import_policy: vec![rule.clone()],
                export_policy: vec![rule],
                ..PeerGroupConfig::default()
            },
        );
        config.policy.definitions.insert(
            "by-set".to_string(),
            toml::from_str(
                "[[statements]]\naction = \"permit\"\nmatch_neighbor_set = \"shared\"\n",
            )
            .unwrap(),
        );
        assert_eq!(
            policy_references(&config, "shared"),
            [
                "global import_chain",
                "global export_chain",
                "peer_group edge import_policy_chain",
                "peer_group edge export_policy_chain",
                "neighbor 10.0.0.2 import_policy_chain",
                "neighbor 10.0.0.2 export_policy_chain",
            ]
        );
        assert_eq!(
            neighbor_set_references(&config, "shared"),
            [
                "policy definition by-set",
                "neighbor 10.0.0.2 import_policy",
                "neighbor 10.0.0.2 export_policy",
                "peer_group edge import_policy",
                "peer_group edge export_policy",
            ]
        );
        assert_eq!(neighbor_set_references(&config, "other").len(), 0);
    }

    #[test]
    fn dynamic_neighbor_events_add_a_range_once_and_delete_it_by_its_network() {
        let mut config = minimal_config();
        config.peer_groups.insert(
            "edge".to_string(),
            toml::from_str("hold_time = 30").unwrap(),
        );
        for prefix in ["192.0.2.0/24", "192.0.2.7/24", "198.51.100.0/24"] {
            let added = ConfigEvent::DynamicNeighborAdded {
                prefix: prefix.to_string(),
                peer_group: "edge".to_string(),
                remote_asn: 65002,
                description: None,
                ack: None,
            };
            apply_config_event(&mut config, &added).unwrap();
        }
        let ranges = |config: &Config| {
            config
                .dynamic_neighbors
                .iter()
                .map(|range| range.prefix.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(ranges(&config), ["192.0.2.0/24", "198.51.100.0/24"]);
        let deleted = ConfigEvent::DynamicNeighborDeleted {
            prefix: "192.0.2.99/24".to_string(),
            ack: None,
        };
        apply_config_event(&mut config, &deleted).unwrap();
        assert_eq!(ranges(&config), ["198.51.100.0/24"]);
    }

    #[test]
    fn clearing_a_global_chain_leaves_the_other_direction() {
        for clear_import in [true, false] {
            let mut config = minimal_config();
            config.policy.definitions.insert(
                "shared".to_string(),
                toml::from_str("default_action = \"permit\"").unwrap(),
            );
            config.policy.import_chain = vec!["shared".to_string()];
            config.policy.export_chain = vec!["shared".to_string()];
            let event = if clear_import {
                ConfigEvent::ClearGlobalImportChain { ack: None }
            } else {
                ConfigEvent::ClearGlobalExportChain { ack: None }
            };
            apply_config_event(&mut config, &event).unwrap();
            assert_eq!(config.policy.import_chain.is_empty(), clear_import);
            assert_eq!(config.policy.export_chain.is_empty(), !clear_import);
        }
    }

    fn conditional_advertisement_config() -> Config {
        let toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "127.0.0.1:9179"
log_format = "json"

[policy.definitions.backup-routes]
default_action = "deny"

[policy.definitions.transit-a]
default_action = "permit"

[policy.definitions.other]
default_action = "permit"

[policy.conditional_advertisements.backup]
advertise_policy = "backup-routes"
advertise_if = "absent"
condition_prefixes = ["0.0.0.0/0"]
condition_policy = "transit-a"

[peer_groups.edge]
hold_time = 90

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
conditional_advertisements = ["backup"]
"#;
        let config: Config = toml::from_str(&tier_authorized_uds_test_config(toml)).unwrap();
        config.validate().unwrap();
        config
    }

    #[test]
    fn policy_references_include_conditional_advertisement_predicates() {
        let config = conditional_advertisement_config();
        assert_eq!(
            policy_references(&config, "backup-routes"),
            ["conditional_advertisement backup advertise_policy"]
        );
        assert_eq!(
            policy_references(&config, "transit-a"),
            ["conditional_advertisement backup condition_policy"]
        );
        assert_eq!(policy_references(&config, "other"), Vec::<String>::new());

        // Validation backs the reference check: a folded delete of a
        // referenced predicate cannot produce a committable snapshot.
        let mut deleted = config.clone();
        let error = apply_config_event(
            &mut deleted,
            &ConfigEvent::DeletePolicy {
                name: "backup-routes".to_string(),
                ack: None,
            },
        )
        .unwrap_err();
        assert!(
            matches!(&error, ConfigError::UndefinedPolicy { name } if name == "backup-routes"),
            "{error}"
        );
    }

    /// A neighbor mutation for one of several neighbors sharing a link-local
    /// address folds into that neighbor's record only.
    #[test]
    fn neighbor_events_select_the_scoped_record_among_same_address_neighbors() {
        let toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "127.0.0.1:9179"
log_format = "json"

[peer_groups.edge]
[peer_groups.core]

[[neighbors]]
address = "fe80::1"
interface = "eth0"
remote_asn = 65002
peer_group = "edge"

[[neighbors]]
address = "fe80::1"
interface = "eth1"
remote_asn = 65002
peer_group = "edge"
"#;
        let mut config = Config::load_toml_with_diagnostics(
            &tier_authorized_uds_test_config(toml),
            "same-address neighbor events",
        )
        .unwrap();
        let address: IpAddr = "fe80::1".parse().unwrap();
        let groups = |config: &Config| {
            config
                .neighbors
                .iter()
                .map(|neighbor| neighbor.peer_group.clone())
                .collect::<Vec<_>>()
        };

        apply_config_event(
            &mut config,
            &ConfigEvent::ClearNeighborPeerGroup {
                address,
                interface: Some("eth1".to_string()),
                ack: None,
            },
        )
        .unwrap();
        assert_eq!(groups(&config), [Some("edge".to_string()), None]);

        apply_config_event(
            &mut config,
            &ConfigEvent::SetNeighborPeerGroup {
                address,
                interface: Some("eth0".to_string()),
                peer_group: "core".to_string(),
                ack: None,
            },
        )
        .unwrap();
        assert_eq!(groups(&config), [Some("core".to_string()), None]);

        for interface in [None, Some("eth2".to_string())] {
            let error = apply_config_event(
                &mut config,
                &ConfigEvent::ClearNeighborPeerGroup {
                    address,
                    interface,
                    ack: None,
                },
            )
            .unwrap_err();
            assert!(
                error.to_string().contains(NEIGHBOR_NOT_FOUND_REASON),
                "{error}"
            );
        }
        assert_eq!(groups(&config), [Some("core".to_string()), None]);
    }

    /// Runtime catalog and neighbor mutations fold into the running config
    /// in place. None of them carries the ADR-0137 attachments or
    /// definitions, so every one must leave them as configured.
    #[test]
    fn neighbor_and_policy_events_preserve_conditional_advertisements() {
        let address: IpAddr = "10.0.0.2".parse().unwrap();
        let names = |names: &[&str]| names.iter().map(ToString::to_string).collect::<Vec<_>>();
        let events = [
            (
                "SetNeighborExportChain",
                ConfigEvent::SetNeighborExportChain {
                    address,
                    interface: None,
                    policy_names: names(&["other"]),
                    ack: None,
                },
            ),
            (
                "ClearNeighborExportChain",
                ConfigEvent::ClearNeighborExportChain {
                    address,
                    interface: None,
                    ack: None,
                },
            ),
            (
                "SetNeighborImportChain",
                ConfigEvent::SetNeighborImportChain {
                    address,
                    interface: None,
                    policy_names: names(&["other"]),
                    ack: None,
                },
            ),
            (
                "ClearNeighborImportChain",
                ConfigEvent::ClearNeighborImportChain {
                    address,
                    interface: None,
                    ack: None,
                },
            ),
            (
                "SetNeighborPeerGroup",
                ConfigEvent::SetNeighborPeerGroup {
                    address,
                    interface: None,
                    peer_group: "edge".to_string(),
                    ack: None,
                },
            ),
            (
                "ClearNeighborPeerGroup",
                ConfigEvent::ClearNeighborPeerGroup {
                    address,
                    interface: None,
                    ack: None,
                },
            ),
            (
                "SetGlobalExportChain",
                ConfigEvent::SetGlobalExportChain {
                    policy_names: names(&["other"]),
                    ack: None,
                },
            ),
            (
                "DeletePolicy",
                ConfigEvent::DeletePolicy {
                    name: "other".to_string(),
                    ack: None,
                },
            ),
        ];
        let original = conditional_advertisement_config();
        let mut config = original.clone();
        for (label, event) in &events {
            if let ConfigEvent::DeletePolicy { .. } = event {
                config.policy.export_chain.clear();
            }
            apply_config_event(&mut config, event).unwrap();
            assert_eq!(
                config.neighbors[0].conditional_advertisements,
                ["backup"],
                "{label} dropped the neighbor attachment"
            );
            assert_eq!(
                config.policy.conditional_advertisements,
                original.policy.conditional_advertisements,
                "{label} changed the definitions"
            );
        }
    }

    #[test]
    fn peer_group_references_include_fib_table_allow_lists() {
        let mut config = minimal_config();
        config.fib_tables.push(FibTableConfig {
            name: "edge".to_string(),
            table_id: 1000,
            metric: 200,
            families: vec!["ipv4_unicast".to_string(), "ipv6_unicast".to_string()],
            allowed_peer_groups: vec!["fabric".to_string()],
            allowed_neighbors: Vec::new(),
            max_routes: None,
            maximum_paths: None,
            maximum_paths_ebgp: None,
            maximum_paths_ibgp: None,
        });

        let refs = peer_group_references(&config, "fabric");
        assert_eq!(refs, vec!["fib_table edge"]);
    }

    #[test]
    fn peer_group_references_include_dynamic_neighbor_ranges() {
        // A group referenced only by a [[dynamic_neighbors]] range must
        // still count as referenced: DeletePeerGroup / SIGHUP refuse the
        // delete iff this list is non-empty, and deleting it would drop
        // every future dynamic peer from the range at accept time.
        let mut config = minimal_config();
        config
            .dynamic_neighbors
            .push(crate::config::DynamicNeighborConfig {
                prefix: "192.0.2.0/24".to_string(),
                peer_group: "fabric".to_string(),
                remote_asn: 0,
                description: None,
                tcp_ao: None,
                bfd: None,
            });

        let refs = peer_group_references(&config, "fabric");
        assert_eq!(refs, vec!["dynamic_neighbors 192.0.2.0/24"]);
    }

    #[test]
    fn neighbor_lookup_matches_noncanonical_config_spelling() {
        // The lookup compares the config string against
        // `IpAddr::to_string()`; a non-canonical on-disk spelling must
        // still resolve to the same neighbor.
        let toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "127.0.0.1:9179"
log_format = "json"

[peer_groups.fabric]

[[neighbors]]
address = "2001:DB8:0:0:0:0:0:1"
remote_asn = 65002
peer_group = "fabric"
"#;
        let config = Config::load_toml_with_diagnostics(
            &tier_authorized_uds_test_config(toml),
            "noncanonical spelling test",
        )
        .unwrap();
        let address: IpAddr = "2001:db8::1".parse().unwrap();
        assert_eq!(
            config
                .neighbor_record(&PeerKey::new(address, None))
                .as_deref()
                .and_then(|neighbor| neighbor.peer_group.as_deref()),
            Some("fabric")
        );
        assert!(
            neighbor_policy_chains_from_config(&config, &PeerKey::new(address, None)).is_some()
        );
    }

    fn test_neighbor_config(
        address: IpAddr,
    ) -> rustbgpd_api::peer_types::PeerManagerNeighborConfig {
        rustbgpd_api::peer_types::PeerManagerNeighborConfig {
            admin_down: None,
            restore_admin_enabled: None,
            restore_graceful_shutdown: false,
            restore_max_prefix_countdown: None,
            restore_deleted_incidents: None,
            min_hold_time: Some(30),
            address,
            interface: None,
            scope_id: None,
            remote_asn: 65003,
            remote_asn_external: false,
            description: "protected".to_string(),
            peer_group: None,
            hold_time: None,
            send_hold_time: None,
            max_prefixes: None,
            max_prefixes_ipv4: None,
            max_prefixes_ipv6: None,
            max_prefixes_received_ipv4: None,
            max_prefixes_received_ipv6: None,
            max_prefixes_family: rustbgpd_transport::FamilyPrefixLimits::default(),
            max_prefix_action: rustbgpd_transport::MaxPrefixAction::Shutdown,
            max_prefix_warning_percent: None,
            max_prefix_restart_seconds: None,
            md5_password: None,
            tcp_ao: Some(
                rustbgpd_transport::TcpAoConfig {
                    key: "ao-secret".into(),
                    send_id: 7,
                    recv_id: 9,
                    algorithm: rustbgpd_transport::TcpAoAlgorithm::HmacSha256,
                    preferred: true,
                    deprecated: false,
                }
                .into(),
            ),
            tcp_mss: None,
            ttl_security_hops: None,
            families: vec![(rustbgpd_wire::Afi::Ipv4, rustbgpd_wire::Safi::Unicast)],
            required_families: Vec::new(),
            graceful_restart: true,
            gr_restart_time: 120,
            gr_peer_restart_time_max: 4095,
            gr_stale_routes_time: 360,
            llgr_stale_time: 0,
            gr_restart_eligible: false,
            local_ipv6_nexthop: None,
            route_reflector_client: false,
            orr_vantage: None,
            route_server_client: false,
            send_non_transitive_extended_communities: false,
            per_client_best: false,
            next_hop_ownership_strict_peer: false,
            slow_peer_threshold_pct: rustbgpd_transport::DEFAULT_SLOW_PEER_THRESHOLD_PCT,
            slow_peer_duration: rustbgpd_transport::DEFAULT_SLOW_PEER_DURATION_SECS,
            slow_peer_isolation: false,
            fast_external_failover: true,
            interpret_rfc1997: true,
            accept_origin_validation_state: false,
            retain_pre_policy: false,
            rs_control_communities: false,
            remove_private_as: rustbgpd_transport::RemovePrivateAs::Disabled,
            discard_path_attributes: std::sync::Arc::from([]),
            add_path_receive: false,
            add_path_send: false,
            add_path_send_max: 0,
            paths_limit_receive_max: 0,
            local_role: None,
            strict_role: false,
            prefix_orf_receive: false,
            disable_ipv4_unicast: false,
            link_local_next_hop: false,
            import_policy: None,
            export_policy: None,
        }
    }

    #[test]
    fn neighbor_added_event_persists_canonical_family_labels_that_parse_back() {
        let mut config = minimal_config();
        let families = rustbgpd_wire::CONFIGURED_FAMILIES
            .iter()
            .map(|(_, afi, safi)| (*afi, *safi))
            .collect::<Vec<_>>();
        let expected_labels = rustbgpd_wire::CONFIGURED_FAMILIES
            .iter()
            .map(|(label, _, _)| (*label).to_string())
            .collect::<Vec<_>>();
        let mut neighbor_config = test_neighbor_config("10.0.0.3".parse().unwrap());
        neighbor_config.families.clone_from(&families);
        neighbor_config.required_families.clone_from(&families);

        apply_config_event(
            &mut config,
            &ConfigEvent::NeighborAdded {
                config: neighbor_config,
                ack: None,
            },
        )
        .unwrap();

        let persisted = config
            .neighbors
            .iter()
            .find(|neighbor| neighbor.address == "10.0.0.3")
            .unwrap();
        assert_eq!(persisted.families, expected_labels);
        assert_eq!(persisted.required_families, expected_labels);
        for labels in [&persisted.families, &persisted.required_families] {
            assert_eq!(
                labels
                    .iter()
                    .map(|label| rustbgpd_wire::parse_family(label).unwrap())
                    .collect::<Vec<_>>(),
                families
            );
        }
    }

    #[test]
    fn neighbor_added_event_rejects_an_unconfigured_family_without_mutating() {
        let mut config = minimal_config();
        let mut neighbor_config = test_neighbor_config("10.0.0.3".parse().unwrap());
        neighbor_config.families = vec![(rustbgpd_wire::Afi::Ipv4, rustbgpd_wire::Safi::Evpn)];

        let error = apply_config_event(
            &mut config,
            &ConfigEvent::NeighborAdded {
                config: neighbor_config,
                ack: None,
            },
        )
        .unwrap_err();

        assert!(matches!(
            error,
            ConfigError::InvalidNeighborConfig { ref field, .. } if field == "families"
        ));
        assert!(
            !config
                .neighbors
                .iter()
                .any(|neighbor| neighbor.address == "10.0.0.3")
        );
    }

    #[test]
    fn neighbor_added_event_preserves_session_fields() {
        // Mutation-red for min_hold_time: deleting persistence projection
        // leaves the inserted neighbor at None instead of 30.
        let mut config = minimal_config();
        let mut neighbor_config = test_neighbor_config("10.0.0.3".parse().unwrap());
        neighbor_config.send_non_transitive_extended_communities = true;
        neighbor_config.tcp_mss = Some(1234);

        apply_config_event(
            &mut config,
            &ConfigEvent::NeighborAdded {
                config: neighbor_config,
                ack: None,
            },
        )
        .unwrap();

        let neighbor = config
            .neighbors
            .iter()
            .find(|neighbor| neighbor.address == "10.0.0.3")
            .unwrap();
        let tcp_ao = neighbor.tcp_ao.as_ref().expect("tcp_ao preserved");
        assert_eq!(neighbor.min_hold_time, Some(30));
        assert_eq!(neighbor.tcp_mss, Some(1234));
        assert_eq!(
            neighbor.send_non_transitive_extended_communities,
            Some(true)
        );
        let tcp_ao = &tcp_ao.0[0];
        assert_eq!(tcp_ao.key, "ao-secret");
        assert_eq!(tcp_ao.send_id, 7);
        assert_eq!(tcp_ao.recv_id, 9);
        assert_eq!(tcp_ao.algorithm, "hmac(sha256)");
        assert!(tcp_ao.preferred);
        assert!(!tcp_ao.deprecated);
    }

    fn config_with_peer_group_dependencies() -> crate::config::Config {
        let mut config = minimal_config();
        let attached = conditional_advertisement_config();
        config.policy.definitions = attached.policy.definitions;
        config.policy.conditional_advertisements = attached.policy.conditional_advertisements;
        config.bfd_profiles.push(crate::config::BfdProfileConfig {
            name: "fast".into(),
            min_tx_interval: 300,
            min_rx_interval: 300,
            multiplier: 3,
        });
        config
    }

    #[test]
    fn peer_group_event_preserves_every_config_file_only_field() {
        let mut config = config_with_peer_group_dependencies();
        let bfd = crate::config::BfdConfig {
            profile: "fast".into(),
            enabled: true,
            strict: true,
            multihop: false,
        };
        config.peer_groups.insert(
            "tunnel".to_string(),
            PeerGroupConfig {
                admin_down: None,
                admin_down_reason: None,
                hold_time: Some(90),
                families: vec!["ipv4_unicast".into(), "ipv6_unicast".into()],
                route_server_client: Some(true),
                // Every field the peer-group API does not express.
                tcp_mss: Some(1360),
                bfd: Some(bfd),
                slow_peer_threshold_pct: Some(80),
                slow_peer_duration: Some(30),
                slow_peer_isolation: Some(true),
                fast_external_failover: None,
                max_prefixes_ipv4_unicast: Some(1000),
                max_prefixes_ipv6_unicast: Some(500),
                max_prefixes_received_ipv4_unicast: Some(2000),
                max_prefixes_received_ipv6_unicast: Some(1000),
                max_prefixes_l3vpn_ipv4_unicast: Some(100),
                max_prefixes_l3vpn_ipv6_unicast: Some(101),
                max_prefixes_ipv4_labeled_unicast: Some(102),
                max_prefixes_ipv6_labeled_unicast: Some(103),
                max_prefixes_l2vpn_evpn: Some(104),
                max_prefixes_ipv4_flowspec: Some(105),
                max_prefixes_ipv6_flowspec: Some(106),
                max_prefixes_rtc: Some(107),
                max_prefixes_linkstate: Some(108),
                max_prefixes_linkstate_vpn: Some(109),
                max_prefix_action: Some("warning".into()),
                max_prefix_warning_percent: Some(90),
                max_prefixes_out_ipv4_unicast: std::num::NonZeroU32::new(100),
                max_prefixes_out_ipv6_unicast: std::num::NonZeroU32::new(50),
                send_non_transitive_extended_communities: Some(true),
                next_hop_ownership: Some(NextHopOwnershipConfig::StrictPeer),
                interpret_rfc1997: Some(false),
                accept_origin_validation_state: Some(true),
                retain_pre_policy: Some(true),
                rs_control_communities: Some(false),
                role: Some(BgpRoleConfig::RouteServer),
                strict_role: Some(true),
                prefix_orf_receive: Some(true),
                disable_ipv4_unicast: Some(true),
                link_local_next_hop: Some(true),
                log_level: Some("debug".into()),
                conditional_advertisements: vec!["backup".into()],
                route_flap_dampening: Some(false),
                // API-owned fields. No `..Default::default()`: a new
                // field must be added here before this test compiles.
                min_hold_time: None,
                send_hold_time: None,
                max_prefixes: None,
                max_prefix_restart_seconds: None,
                md5_password: None,
                ttl_security: None,
                ttl_security_hops: None,
                required_families: Vec::new(),
                graceful_restart: None,
                gr_restart_time: None,
                gr_peer_restart_time_max: None,
                gr_stale_routes_time: None,
                gr_eor_grace_time: None,
                llgr_stale_time: None,
                local_ipv6_nexthop: None,
                route_reflector_client: None,
                orr_vantage: None,
                per_client_best: None,
                remove_private_as: None,
                discard_path_attributes: None,
                add_path: None,
                import_policy: Vec::new(),
                export_policy: Vec::new(),
                import_policy_chain: Vec::new(),
                export_policy_chain: Vec::new(),
            },
        );
        let mut expected = config.peer_groups["tunnel"].clone();
        expected.hold_time = Some(45);
        let mut definition = config_peer_group_to_api(&config.peer_groups["tunnel"]);
        definition.hold_time = Some(45);

        apply_config_event(
            &mut config,
            &ConfigEvent::SetPeerGroup {
                name: "tunnel".to_string(),
                definition,
                ack: None,
            },
        )
        .unwrap();

        assert_eq!(config.peer_groups["tunnel"], expected);
    }

    struct RealBridgeCatalogHarness {
        _tempdir: tempfile::TempDir,
        config_path: std::path::PathBuf,
        policy_svc: rustbgpd_api::PolicyService,
        peer_group_svc: rustbgpd_api::PeerGroupService,
        policy_svc_no_bridge: rustbgpd_api::PolicyService,
        peer_group_svc_no_bridge: rustbgpd_api::PeerGroupService,
        accepted_rx:
            tokio::sync::watch::Receiver<std::sync::Arc<crate::config::AcceptedConfigSnapshot>>,
        policy_events:
            tokio::sync::broadcast::Receiver<std::sync::Arc<rustbgpd_api::peer_types::PolicyEvent>>,
        _internal_tx: tokio::sync::mpsc::Sender<crate::peer_manager::InternalCommand>,
        _rib_query_tx: tokio::sync::mpsc::Sender<rustbgpd_rib::RibUpdate>,
        _bridge_replace_tx: tokio::sync::mpsc::Sender<crate::reload::AcceptedBridgeReplacement>,
        tasks: Vec<tokio::task::JoinHandle<()>>,
    }

    impl RealBridgeCatalogHarness {
        fn make_services(
            pm_tx: &tokio::sync::mpsc::Sender<rustbgpd_api::peer_types::PeerManagerCommand>,
            config_tx: Option<tokio::sync::mpsc::Sender<ConfigEvent>>,
        ) -> (rustbgpd_api::PolicyService, rustbgpd_api::PeerGroupService) {
            (
                rustbgpd_api::PolicyService::with_runtime_config_coordinator(
                    rustbgpd_api::authz::AuthTier::OperatorOnly,
                    pm_tx.clone(),
                    config_tx.clone(),
                    None,
                    crate::RuntimeConfigCoordinator::new(),
                ),
                rustbgpd_api::PeerGroupService::with_runtime_config_coordinator(
                    rustbgpd_api::authz::AuthTier::OperatorOnly,
                    pm_tx.clone(),
                    config_tx,
                    None,
                    crate::RuntimeConfigCoordinator::new(),
                ),
            )
        }

        async fn new(toml_body: &str) -> Self {
            use std::sync::Arc;
            use tokio::sync::{mpsc, oneshot, watch};

            let tempdir = tempfile::tempdir().expect("tempdir");
            let config_path = tempdir.path().join("rustbgpd.toml");
            let rendered = tier_authorized_uds_test_config(toml_body);
            std::fs::write(&config_path, &rendered).expect("write initial config");

            let config = Config::load_toml_with_diagnostics(&rendered, "real-bridge-catalog-test")
                .expect("test config must load");
            assert_tier_authorized_test_config(&config);
            let snapshot =
                crate::config::AcceptedConfigSnapshot::from_config_for_test(config.clone());

            let (pm_tx, pm_rx) = mpsc::channel(32);
            let (internal_tx, internal_rx) = mpsc::channel(8);
            let (rib_tx, rib_rx) = mpsc::channel(32);
            let (rib_query_tx, rib_query_rx) = mpsc::channel(8);
            let metrics = rustbgpd_telemetry::BgpMetrics::new();
            let rib_task = tokio::spawn(
                rustbgpd_rib::RibManager::new(rib_rx, rib_query_rx, None, None, metrics.clone())
                    .run(),
            );
            let mgr = crate::peer_manager::PeerManager::new_with_config(
                pm_rx,
                internal_rx,
                config.global.asn,
                config.global.router_id.parse().expect("router_id"),
                None,
                None,
                metrics,
                rib_tx,
                None,
                None,
                config,
            );
            let mgr_task = tokio::spawn(mgr.run());

            let (policy_events_tx, policy_events_rx) = oneshot::channel();
            pm_tx
                .send(
                    rustbgpd_api::peer_types::PeerManagerCommand::SubscribePolicyEvents {
                        reply: policy_events_tx,
                    },
                )
                .await
                .expect("subscribe policy events");
            let policy_events = policy_events_rx.await.expect("policy events rx");

            let (event_tx, event_rx) = mpsc::channel(16);
            let (bridge_replace_tx, bridge_replace_rx) = mpsc::channel(4);
            let (mutation_tx, mutation_rx) = mpsc::channel(16);
            let (accepted_tx, accepted_rx) = watch::channel(Arc::clone(&snapshot));
            let persister = crate::config_persister::ConfigPersister::new_accepted(
                mutation_rx,
                config_path.clone(),
                snapshot,
                None,
            );
            let boot_permit = crate::RuntimeConfigCoordinator::new()
                .try_acquire()
                .expect("fresh coordinator");
            let persister_task = tokio::spawn(persister.run(boot_permit));
            let bridge_task = tokio::spawn(crate::reload::run_config_bridge_accepted(
                event_rx,
                bridge_replace_rx,
                mutation_tx,
                accepted_tx,
            ));

            let (policy_svc, peer_group_svc) = Self::make_services(&pm_tx, Some(event_tx));
            let (policy_svc_no_bridge, peer_group_svc_no_bridge) =
                Self::make_services(&pm_tx, None);

            Self {
                _tempdir: tempdir,
                config_path,
                policy_svc,
                peer_group_svc,
                policy_svc_no_bridge,
                peer_group_svc_no_bridge,
                accepted_rx,
                policy_events,
                _internal_tx: internal_tx,
                _rib_query_tx: rib_query_tx,
                _bridge_replace_tx: bridge_replace_tx,
                tasks: vec![rib_task, mgr_task, persister_task, bridge_task],
            }
        }

        fn file_fingerprint(&self) -> (Vec<u8>, u64) {
            use std::os::unix::fs::MetadataExt;
            let bytes = std::fs::read(&self.config_path).expect("read config file");
            let ino = std::fs::metadata(&self.config_path)
                .expect("stat config file")
                .ino();
            (bytes, ino)
        }

        async fn delete_via_bridge(
            &self,
            kind: CatalogKind,
            name: &str,
        ) -> Result<(), tonic::Status> {
            use rustbgpd_api::proto;
            use rustbgpd_api::proto::peer_group_service_server::PeerGroupService as PeerGroupServiceRpc;
            use rustbgpd_api::proto::policy_service_server::PolicyService as PolicyServiceRpc;
            use tonic::Request;

            match kind {
                CatalogKind::Policy => PolicyServiceRpc::delete_policy(
                    &self.policy_svc,
                    Request::new(proto::DeletePolicyRequest {
                        name: name.to_string(),
                    }),
                )
                .await
                .map(|_| ()),
                CatalogKind::NeighborSet => PolicyServiceRpc::delete_neighbor_set(
                    &self.policy_svc,
                    Request::new(proto::DeleteNeighborSetRequest {
                        name: name.to_string(),
                    }),
                )
                .await
                .map(|_| ()),
                CatalogKind::Group => PeerGroupServiceRpc::delete_peer_group(
                    &self.peer_group_svc,
                    Request::new(proto::DeletePeerGroupRequest {
                        name: name.to_string(),
                    }),
                )
                .await
                .map(|_| ()),
            }
        }

        fn assert_no_trace(&mut self, before: &(Vec<u8>, u64)) {
            assert_eq!(
                &self.file_fingerprint(),
                before,
                "rejected delete must not rewrite the config file"
            );
            assert!(
                !self.accepted_rx.has_changed().expect("accepted_rx alive"),
                "rejected delete must not advance the accepted config snapshot"
            );
            assert!(
                matches!(
                    self.policy_events.try_recv(),
                    Err(tokio::sync::broadcast::error::TryRecvError::Empty)
                ),
                "rejected delete must not publish a policy/config event"
            );
        }
    }

    impl Drop for RealBridgeCatalogHarness {
        fn drop(&mut self) {
            for task in &self.tasks {
                task.abort();
            }
        }
    }

    const CATALOG_DELETE_FIXTURE: &str = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "127.0.0.1:9179"
log_format = "json"

[policy]
import_chain = ["in-global-import"]

[policy.neighbor_sets.used-set]
addresses = ["10.0.0.2"]

[policy.neighbor_sets.spare-set]
addresses = ["10.0.0.9"]

[policy.definitions.in-global-import]
default_action = "permit"

[[policy.definitions.in-global-import.statements]]
action = "permit"
match_neighbor_set = "used-set"

[policy.definitions.in-group-import]
default_action = "permit"

[policy.definitions.spare-policy]
default_action = "permit"

[peer_groups.used-by-neighbor]
import_policy_chain = ["in-group-import"]

[peer_groups.used-by-dynamic]
hold_time = 90

[peer_groups.used-by-fib]
hold_time = 90

[peer_groups.spare-group]
hold_time = 90

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
peer_group = "used-by-neighbor"

[[dynamic_neighbors]]
prefix = "10.1.0.0/24"
peer_group = "used-by-dynamic"
remote_asn = 65003

[[fib_tables]]
name = "edge"
table_id = 1000
metric = 200
families = ["ipv4_unicast"]
allowed_peer_groups = ["used-by-fib"]
"#;

    #[tokio::test]
    async fn catalog_deletes_absent_names_return_not_found_with_no_trace() {
        use rustbgpd_api::proto;
        use rustbgpd_api::proto::peer_group_service_server::PeerGroupService as PeerGroupServiceRpc;
        use rustbgpd_api::proto::policy_service_server::PolicyService as PolicyServiceRpc;
        use tonic::Request;

        let mut harness = RealBridgeCatalogHarness::new(CATALOG_DELETE_FIXTURE).await;
        let before = harness.file_fingerprint();

        // Real-bridge path: absent policy, neighbor set, and peer group all
        // return NOT_FOUND with zero persistence or event trace.
        let err = PolicyServiceRpc::delete_policy(
            &harness.policy_svc,
            Request::new(proto::DeletePolicyRequest {
                name: "absent-policy".to_string(),
            }),
        )
        .await
        .expect_err("deleting an absent policy must fail with NOT_FOUND");
        assert_eq!(err.code(), tonic::Code::NotFound, "msg={}", err.message());
        assert!(
            err.message().contains("policy absent-policy not found"),
            "msg={}",
            err.message()
        );
        harness.assert_no_trace(&before);

        let err = PolicyServiceRpc::delete_neighbor_set(
            &harness.policy_svc,
            Request::new(proto::DeleteNeighborSetRequest {
                name: "absent-set".to_string(),
            }),
        )
        .await
        .expect_err("deleting an absent neighbor set must fail with NOT_FOUND");
        assert_eq!(err.code(), tonic::Code::NotFound, "msg={}", err.message());
        assert!(
            err.message().contains("neighbor set absent-set not found"),
            "msg={}",
            err.message()
        );
        harness.assert_no_trace(&before);

        let err = PeerGroupServiceRpc::delete_peer_group(
            &harness.peer_group_svc,
            Request::new(proto::DeletePeerGroupRequest {
                name: "absent-group".to_string(),
            }),
        )
        .await
        .expect_err("deleting an absent peer group must fail with NOT_FOUND");
        assert_eq!(err.code(), tonic::Code::NotFound, "msg={}", err.message());
        assert!(
            err.message().contains("peer group absent-group not found"),
            "msg={}",
            err.message()
        );
        harness.assert_no_trace(&before);

        // No-bridge (actor-only) path must match identically.
        let err = PolicyServiceRpc::delete_policy(
            &harness.policy_svc_no_bridge,
            Request::new(proto::DeletePolicyRequest {
                name: "absent-policy".to_string(),
            }),
        )
        .await
        .expect_err("actor-only absent policy delete must fail with NOT_FOUND");
        assert_eq!(err.code(), tonic::Code::NotFound, "msg={}", err.message());

        let err = PolicyServiceRpc::delete_neighbor_set(
            &harness.policy_svc_no_bridge,
            Request::new(proto::DeleteNeighborSetRequest {
                name: "absent-set".to_string(),
            }),
        )
        .await
        .expect_err("actor-only absent neighbor set delete must fail with NOT_FOUND");
        assert_eq!(err.code(), tonic::Code::NotFound, "msg={}", err.message());

        let err = PeerGroupServiceRpc::delete_peer_group(
            &harness.peer_group_svc_no_bridge,
            Request::new(proto::DeletePeerGroupRequest {
                name: "absent-group".to_string(),
            }),
        )
        .await
        .expect_err("actor-only absent peer group delete must fail with NOT_FOUND");
        assert_eq!(err.code(), tonic::Code::NotFound, "msg={}", err.message());
        harness.assert_no_trace(&before);
    }

    #[tokio::test]
    async fn catalog_deletes_in_use_return_failed_precondition_with_references_and_no_trace() {
        let mut harness = RealBridgeCatalogHarness::new(CATALOG_DELETE_FIXTURE).await;
        let before = harness.file_fingerprint();

        let cases = [
            (
                CatalogKind::Policy,
                "in-global-import",
                "global import_chain",
            ),
            (
                CatalogKind::Policy,
                "in-group-import",
                "peer_group used-by-neighbor import_policy_chain",
            ),
            (
                CatalogKind::NeighborSet,
                "used-set",
                "policy definition in-global-import",
            ),
            (CatalogKind::Group, "used-by-neighbor", "neighbor 10.0.0.2"),
            (
                CatalogKind::Group,
                "used-by-dynamic",
                "dynamic_neighbors 10.1.0.0/24",
            ),
            (CatalogKind::Group, "used-by-fib", "fib_table edge"),
        ];
        for (kind, name, expected_ref) in cases {
            let err = harness
                .delete_via_bridge(kind, name)
                .await
                .expect_err("deleting an in-use catalog object must fail");
            assert_eq!(
                err.code(),
                tonic::Code::FailedPrecondition,
                "{kind:?} {name}: msg={}",
                err.message()
            );
            assert!(
                err.message().contains(expected_ref),
                "{kind:?} {name}: expected {expected_ref:?} in {:?}",
                err.message()
            );
            harness.assert_no_trace(&before);
        }

        // No-bridge (actor-only) path must also reject a policy referenced only
        // by a peer-group chain with FAILED_PRECONDITION and no event trace.
        {
            use rustbgpd_api::proto;
            use rustbgpd_api::proto::policy_service_server::PolicyService as PolicyServiceRpc;
            use tonic::Request;

            let err = PolicyServiceRpc::delete_policy(
                &harness.policy_svc_no_bridge,
                Request::new(proto::DeletePolicyRequest {
                    name: "in-group-import".to_string(),
                }),
            )
            .await
            .expect_err("actor-only peer-group-chain policy delete must fail");
            assert_eq!(
                err.code(),
                tonic::Code::FailedPrecondition,
                "msg={}",
                err.message()
            );
            assert!(
                err.message()
                    .contains("peer_group used-by-neighbor import_policy_chain"),
                "msg={}",
                err.message()
            );
            harness.assert_no_trace(&before);
        }

        // Sanity check: deleting each unused object succeeds through the real
        // bridge, persists the change, advances the snapshot, and publishes a
        // policy/config event (positive control for assert_no_trace above).
        for (kind, name) in [
            (CatalogKind::Policy, "spare-policy"),
            (CatalogKind::NeighborSet, "spare-set"),
            (CatalogKind::Group, "spare-group"),
        ] {
            harness
                .delete_via_bridge(kind, name)
                .await
                .unwrap_or_else(|err| panic!("deleting unused {kind:?} {name} failed: {err}"));
            let event = harness.policy_events.try_recv().unwrap_or_else(|err| {
                panic!("deleting unused {kind:?} {name} must publish a policy event: {err}")
            });
            assert_eq!(event.operation, "delete");
            assert_eq!(
                event.target, name,
                "expected policy event for {name:?}, got {:?}",
                event.target
            );
        }

        assert!(
            harness
                .accepted_rx
                .has_changed()
                .expect("accepted_rx alive"),
            "valid deletes must advance the accepted config snapshot"
        );
        let persisted = std::fs::read_to_string(&harness.config_path).expect("read persisted");
        assert!(!persisted.contains("spare-policy"));
        assert!(!persisted.contains("spare-set"));
        assert!(!persisted.contains("spare-group"));
    }

    #[test]
    fn toml_to_rpol_validate_delete_refuses_incompatible_rpol_replacement() {
        let dir = tempfile::tempdir().expect("tempdir");
        let rpol_path = dir.path().join("foo.rpol");
        std::fs::write(
            &rpol_path,
            "policy foo(lp: u32) {\n  term set-lp { set local-pref lp; accept }\n}\n",
        )
        .unwrap();

        let toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[policy.definitions.foo]
default_action = "permit"

[peer_groups.G]
import_policy_chain = ["foo"]

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
peer_group = "G"
"#;
        let mut working =
            Config::load_toml_with_diagnostics(toml, "working.toml").expect("parse working config");
        // Simulate mid-sequential-reload state after SyncRpolPolicies: both the
        // TOML definition and an incompatible parameterized .rpol policy share
        // the name `foo`.
        let rpol_only_toml = format!(
            "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n\
             [global.telemetry]\nlog_format = \"json\"\n\
             [policy]\nrpol_files = [{:?}]\n",
            rpol_path.display().to_string()
        );
        let rpol_cfg =
            Config::load_toml_with_diagnostics_at(&rpol_only_toml, "rpol.toml", Some(dir.path()))
                .expect("parse rpol config");
        working.policy.rpol_files = rpol_cfg.policy.rpol_files;
        working.policy.rpol = rpol_cfg.policy.rpol;

        let err = CatalogKind::Policy
            .validate_delete(&mut working, "foo")
            .expect_err("incompatible .rpol replacement must be refused");
        match err {
            CatalogMutationError::Invalid(message) => {
                assert!(
                    message.contains("takes 1 parameter(s), 0 given"),
                    "expected arity mismatch from validate_structure, got: {message}"
                );
            }
            other => panic!("expected Invalid arity error from validate_structure, got {other:?}"),
        }
        assert!(
            working.policy.definitions.contains_key("foo"),
            "refused validate_delete must leave working TOML definitions intact"
        );
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "bridge pre-check test covers absent and in-use catalog delete events in one loop"
    )]
    async fn config_bridge_directly_rejects_absent_and_in_use_catalog_deletes() {
        use rustbgpd_api::peer_types::{ConfigEvent, ConfigPersistAck, ConfigPersistError};
        use std::sync::Arc;
        use tokio::sync::mpsc;

        let dir = tempfile::tempdir().expect("tempdir");
        let config_path = dir.path().join("config.toml");
        std::fs::write(&config_path, CATALOG_DELETE_FIXTURE).unwrap();
        let initial =
            Arc::new(crate::config::AcceptedConfigSnapshot::load(&config_path, None).unwrap());

        let (event_tx, event_rx) = mpsc::channel(16);
        let (_replace_tx, replace_rx) = mpsc::channel(4);
        let (mutation_tx, mut mutation_rx) = mpsc::channel(16);
        let (accepted_tx, accepted_rx) = tokio::sync::watch::channel(initial);
        let bridge = tokio::spawn(crate::reload::run_config_bridge_accepted(
            event_rx,
            replace_rx,
            mutation_tx,
            accepted_tx,
        ));

        for (event, expected_msg) in [
            (
                CatalogKind::Policy,
                "absent-policy",
                "policy absent-policy not found",
            ),
            (
                CatalogKind::NeighborSet,
                "absent-set",
                "neighbor set absent-set not found",
            ),
            (
                CatalogKind::Group,
                "absent-group",
                "peer group absent-group not found",
            ),
        ]
        .into_iter()
        .map(|(kind, name, expected)| {
            let (staged_tx, staged_rx) = tokio::sync::oneshot::channel();
            let (_commit_tx, commit_rx) = tokio::sync::oneshot::channel();
            let ack = Some(ConfigPersistAck::Staged {
                staged: staged_tx,
                commit: commit_rx,
            });
            let event = match kind {
                CatalogKind::Policy => ConfigEvent::DeletePolicy {
                    name: name.to_string(),
                    ack,
                },
                CatalogKind::NeighborSet => ConfigEvent::DeleteNeighborSet {
                    name: name.to_string(),
                    ack,
                },
                CatalogKind::Group => ConfigEvent::DeletePeerGroup {
                    name: name.to_string(),
                    ack,
                },
            };
            ((event, staged_rx), expected)
        }) {
            let (event, staged_rx) = event;
            event_tx.send(event).await.unwrap();
            let result = tokio::select! {
                res = staged_rx => res.expect("bridge replied"),
                mutation = mutation_rx.recv() => {
                    panic!(
                        "rejected delete must not reach persister (received={})",
                        mutation.is_some()
                    );
                }
            };
            match result {
                Err(ConfigPersistError::Rejected(CatalogMutationError::NotFound(msg))) => {
                    assert!(
                        msg.contains(expected_msg),
                        "expected {expected_msg:?} in {msg:?}"
                    );
                }
                other => panic!("expected Rejected(NotFound), got {other:?}"),
            }
            assert!(
                matches!(
                    mutation_rx.try_recv(),
                    Err(tokio::sync::mpsc::error::TryRecvError::Empty)
                ),
                "rejected bridge event must not enqueue a persistence mutation"
            );
            assert!(
                !accepted_rx.has_changed().expect("accepted_rx alive"),
                "rejected bridge event must not advance accepted_rx"
            );
        }

        // Also pin in-use rejection directly at the bridge.
        let (staged_tx, staged_rx) = tokio::sync::oneshot::channel();
        let (_commit_tx, commit_rx) = tokio::sync::oneshot::channel();
        event_tx
            .send(ConfigEvent::DeletePolicy {
                name: "in-group-import".to_string(),
                ack: Some(ConfigPersistAck::Staged {
                    staged: staged_tx,
                    commit: commit_rx,
                }),
            })
            .await
            .unwrap();
        let result = tokio::select! {
            res = staged_rx => res.expect("bridge replied"),
            mutation = mutation_rx.recv() => {
                panic!(
                    "in-use delete must not reach persister (received={})",
                    mutation.is_some()
                );
            }
        };
        assert!(
            matches!(
                result,
                Err(ConfigPersistError::Rejected(
                    CatalogMutationError::StillReferenced { .. }
                ))
            ),
            "expected Rejected(StillReferenced), got {result:?}"
        );
        assert!(matches!(
            mutation_rx.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Empty)
        ));

        drop(event_tx);
        bridge.abort();
    }

    #[test]
    fn set_global_import_chain_refuses_chain_over_the_step_limit() {
        use std::fmt::Write as _;

        let mut source = String::from("asn-set deny_asns { 65501 }\nasn-set s { ");
        for asn in 1..=4096u32 {
            if asn > 1 {
                source.push_str(", ");
            }
            write!(source, "{asn}").unwrap();
        }
        source.push_str(" }\npolicy p {\n");
        for i in 0..81 {
            writeln!(
                source,
                "  term t{i} {{ for a in s {{ if a in deny_asns {{ reject }} }} }}"
            )
            .unwrap();
        }
        source.push_str("}\n");

        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir(dir.path().join("policies")).expect("mkdir");
        std::fs::write(dir.path().join("policies/core.rpol"), source).expect("write rpol");
        let toml = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[policy]
rpol_files = ["policies/core.rpol"]

[[neighbors]]
address = "192.0.2.1"
remote_asn = 65002
"#;
        std::fs::write(
            dir.path().join("config.toml"),
            tier_authorized_uds_test_config(toml),
        )
        .expect("write config");
        let mut config =
            Config::load_with_diagnostics(dir.path().join("config.toml").to_str().unwrap())
                .unwrap();

        // Four members: 4 * 81 * 4096 = 1,327,104 > MAX_EVAL_COST.
        let err = apply_config_event(
            &mut config,
            &rustbgpd_api::peer_types::ConfigEvent::SetGlobalImportChain {
                policy_names: vec!["p".to_string(); 4],
                ack: None,
            },
        )
        .unwrap_err();
        assert!(
            matches!(err, ConfigError::PolicyChainTooLarge { .. }),
            "expected PolicyChainTooLarge for SetGlobalImportChain, got {err:?}"
        );
        assert!(
            err.to_string().contains("MAX_EVAL_COST"),
            "SetGlobalImportChain: {err}"
        );
    }

    #[test]
    fn set_policy_refuses_names_that_look_like_calls() {
        let mut config = minimal_config();
        let err = apply_config_event(
            &mut config,
            &rustbgpd_api::peer_types::ConfigEvent::SetPolicy {
                name: "customer-in(200)".to_string(),
                definition: rustbgpd_api::peer_types::NamedPolicyDefinition {
                    default_action: "permit".to_string(),
                    statements: Vec::new(),
                },
                ack: None,
            },
        )
        .unwrap_err();
        assert!(
            matches!(err, ConfigError::InvalidPolicyEntry { .. }),
            "expected InvalidPolicyEntry from SetPolicy, got {err:?}"
        );
    }
}
