use std::sync::Arc;

use super::{
    Afi, CommunityMatch, ConfigError, ExtendedCommunity, HashMap, IpAddr, Ipv4Addr, Ipv4Prefix,
    Ipv6Addr, Ipv6Prefix, LargeCommunity, NamedPolicyConfig, Neighbor, NeighborSetConfig,
    NextHopAction, PeerGroupConfig, Policy, PolicyAction, PolicyChain, PolicyStatement,
    PolicyStatementConfig, Prefix, RouteModifications, Safi, parse_community_match,
};
use rustbgpd_policy::sets::{NeighborSet, check_length_bounds, check_neighbor_address};
use rustbgpd_policy::{
    NeighborSetMatch, RouteExtendedCommunityAdmin, RouteExtendedCommunityKind, RouteType,
    encode_route_extended_community,
};
use rustbgpd_wire::{CONFIGURED_FAMILIES, parse_family};

/// Parse and validate a single CIDR prefix string with optional ge/le bounds.
fn parse_prefix_entry(
    prefix_str: &str,
    ge: Option<u8>,
    le: Option<u8>,
) -> Result<Prefix, ConfigError> {
    let parts: Vec<&str> = prefix_str.split('/').collect();
    if parts.len() != 2 {
        return Err(ConfigError::InvalidPolicyEntry {
            reason: format!(
                "invalid prefix {prefix_str:?}, expected CIDR notation (e.g. 10.0.0.0/8 or 2001:db8::/32)"
            ),
        });
    }
    let len: u8 = parts[1]
        .parse()
        .map_err(|_| ConfigError::InvalidPolicyEntry {
            reason: format!("invalid prefix length in {prefix_str:?}"),
        })?;

    let (prefix, max_len) = if let Ok(v4) = parts[0].parse::<Ipv4Addr>() {
        if len > 32 {
            return Err(ConfigError::InvalidPolicyEntry {
                reason: format!("prefix length {len} exceeds 32 in {prefix_str:?}"),
            });
        }
        (Prefix::V4(Ipv4Prefix::new(v4, len)), 32u8)
    } else if let Ok(v6) = parts[0].parse::<Ipv6Addr>() {
        if len > 128 {
            return Err(ConfigError::InvalidPolicyEntry {
                reason: format!("prefix length {len} exceeds 128 in {prefix_str:?}"),
            });
        }
        (Prefix::V6(Ipv6Prefix::new(v6, len)), 128u8)
    } else {
        return Err(ConfigError::InvalidPolicyEntry {
            reason: format!("invalid address in prefix {prefix_str:?}"),
        });
    };

    check_length_bounds(len, max_len, ge, le).map_err(|reason| {
        ConfigError::InvalidPolicyEntry {
            reason: format!("{reason} in {prefix_str:?}"),
        }
    })?;
    Ok(prefix)
}

/// Prefix the reason of a policy entry error with the place that holds the entry.
pub(super) fn policy_entry_context(error: ConfigError, context: &str) -> ConfigError {
    match error {
        ConfigError::InvalidPolicyEntry { reason } => ConfigError::InvalidPolicyEntry {
            reason: format!("{context}: {reason}"),
        },
        ConfigError::UndefinedNeighborSet {
            name,
            context: inner,
        } => ConfigError::UndefinedNeighborSet {
            name,
            context: format!("{context}: {inner}"),
        },
        other => other,
    }
}

/// Parse a list of statement configs into `PolicyStatement`s.
fn parse_policy_statements(
    entries: &[PolicyStatementConfig],
    neighbor_sets: &HashMap<String, NeighborSetConfig>,
    peer_groups: &HashMap<String, PeerGroupConfig>,
) -> Result<Vec<PolicyStatement>, ConfigError> {
    entries
        .iter()
        .enumerate()
        .map(|(index, entry)| {
            parse_policy_statement(entry, neighbor_sets, peer_groups)
                .map_err(|error| policy_entry_context(error, &format!("statements[{index}]")))
        })
        .collect()
}

#[expect(
    clippy::too_many_lines,
    reason = "maps the full policy statement config surface into runtime matches"
)]
fn parse_policy_statement(
    e: &PolicyStatementConfig,
    neighbor_sets: &HashMap<String, NeighborSetConfig>,
    peer_groups: &HashMap<String, PeerGroupConfig>,
) -> Result<PolicyStatement, ConfigError> {
    let action = match e.action.as_str() {
        "permit" => PolicyAction::Permit,
        "deny" => PolicyAction::Deny,
        other => {
            return Err(ConfigError::InvalidPolicyEntry {
                reason: format!("unknown action {other:?}, expected `permit` or `deny`"),
            });
        }
    };

    let match_community: Vec<_> = e
        .match_community
        .iter()
        .map(|s| {
            parse_community_match(s).map_err(|reason| ConfigError::InvalidPolicyEntry { reason })
        })
        .collect::<Result<_, _>>()?;

    let prefix = if let Some(ref prefix_str) = e.prefix {
        Some(parse_prefix_entry(prefix_str, e.ge, e.le)?)
    } else {
        if e.ge.is_some() || e.le.is_some() {
            return Err(ConfigError::InvalidPolicyEntry {
                reason: "ge/le cannot be set without a prefix".to_string(),
            });
        }
        None
    };

    let match_as_path = if let Some(ref pat) = e.match_as_path {
        Some(
            rustbgpd_policy::AsPathRegex::new(pat)
                .map_err(|reason| ConfigError::InvalidPolicyEntry { reason })?,
        )
    } else {
        None
    };

    let match_rpki_validation = if let Some(ref s) = e.match_rpki_validation {
        Some(s.parse::<rustbgpd_wire::RpkiValidation>().map_err(|_| {
            ConfigError::InvalidPolicyEntry {
                reason: format!(
                    "invalid match_rpki_validation {s:?}: expected `valid`, `invalid`, or `not_found`"
                ),
            }
        })?)
    } else {
        None
    };

    let match_aspa_validation = if let Some(ref s) = e.match_aspa_validation {
        Some(s.parse::<rustbgpd_wire::AspaValidation>().map_err(|_| {
            ConfigError::InvalidPolicyEntry {
                reason: format!(
                    "invalid match_aspa_validation {s:?}: expected `valid`, `invalid`, or `unknown`"
                ),
            }
        })?)
    } else {
        None
    };

    let match_neighbor_set = if let Some(ref name) = e.match_neighbor_set {
        Some(resolve_neighbor_set(name, neighbor_sets, peer_groups)?)
    } else {
        None
    };

    let match_route_type = if let Some(ref value) = e.match_route_type {
        Some(parse_route_type(value)?)
    } else {
        None
    };

    let match_next_hop = if let Some(ref value) = e.match_next_hop {
        Some(parse_match_next_hop(value)?)
    } else {
        None
    };

    // Supported EVPN route types are 1..=6 (RFC 7432 §7 / RFC 9136 /
    // RFC 9251). 0 is out of range: a term whose only condition is 0
    // would never match, so it is rejected rather than silently dead.
    // Shared by TOML parsing and the runtime gRPC policy surface.
    if let Some(route_type) = e.match_evpn_route_type
        && !(1..=6).contains(&route_type)
    {
        return Err(ConfigError::InvalidPolicyEntry {
            reason: format!(
                "match_evpn_route_type ({route_type}) is outside the supported range 1-6"
            ),
        });
    }

    if let (Some(ge), Some(le)) = (e.match_as_path_length_ge, e.match_as_path_length_le)
        && ge > le
    {
        return Err(ConfigError::InvalidPolicyEntry {
            reason: format!(
                "match_as_path_length_ge ({ge}) exceeds match_as_path_length_le ({le})"
            ),
        });
    }

    if let (Some(ge), Some(le)) = (e.match_local_pref_ge, e.match_local_pref_le)
        && ge > le
    {
        return Err(ConfigError::InvalidPolicyEntry {
            reason: format!("match_local_pref_ge ({ge}) exceeds match_local_pref_le ({le})"),
        });
    }

    if let (Some(ge), Some(le)) = (e.match_med_ge, e.match_med_le)
        && ge > le
    {
        return Err(ConfigError::InvalidPolicyEntry {
            reason: format!("match_med_ge ({ge}) exceeds match_med_le ({le})"),
        });
    }

    if prefix.is_none()
        && match_community.is_empty()
        && match_as_path.is_none()
        && match_neighbor_set.is_none()
        && match_route_type.is_none()
        && e.match_evpn_route_type.is_none()
        && e.match_as_path_length_ge.is_none()
        && e.match_as_path_length_le.is_none()
        && e.match_local_pref_ge.is_none()
        && e.match_local_pref_le.is_none()
        && e.match_med_ge.is_none()
        && e.match_med_le.is_none()
        && match_next_hop.is_none()
        && match_rpki_validation.is_none()
        && match_aspa_validation.is_none()
    {
        return Err(ConfigError::InvalidPolicyEntry {
            reason: "entry must have at least one match condition".to_string(),
        });
    }

    // Build route modifications from set_* fields
    let modifications = parse_modifications(e, action)?;
    Ok(PolicyStatement {
        prefix,
        ge: e.ge,
        le: e.le,
        action,
        match_community,
        match_as_path,
        match_neighbor_set,
        match_route_type,
        match_evpn_route_type: e.match_evpn_route_type,
        match_rpki_validation,
        match_aspa_validation,
        match_as_path_length_ge: e.match_as_path_length_ge,
        match_as_path_length_le: e.match_as_path_length_le,
        match_local_pref_ge: e.match_local_pref_ge,
        match_local_pref_le: e.match_local_pref_le,
        match_med_ge: e.match_med_ge,
        match_med_le: e.match_med_le,
        match_next_hop,
        modifications,
    })
}

/// Parse inline policy entries into a single `Policy` with `default_action=Permit`.
pub(super) fn parse_policy(
    entries: &[PolicyStatementConfig],
    neighbor_sets: &HashMap<String, NeighborSetConfig>,
    peer_groups: &HashMap<String, PeerGroupConfig>,
) -> Result<Option<Policy>, ConfigError> {
    if entries.is_empty() {
        return Ok(None);
    }
    let parsed = parse_policy_statements(entries, neighbor_sets, peer_groups)?;
    Ok(Some(Policy {
        entries: parsed,
        default_action: PolicyAction::Permit,
    }))
}

/// Parse a named policy definition with configurable default action.
pub(super) fn parse_named_policy(
    name: &str,
    cfg: &NamedPolicyConfig,
    neighbor_sets: &HashMap<String, NeighborSetConfig>,
    peer_groups: &HashMap<String, PeerGroupConfig>,
) -> Result<Policy, ConfigError> {
    if name.trim().is_empty() {
        return Err(ConfigError::InvalidPolicyEntry {
            reason: "policy definitions must have a non-empty name \
                     (the empty name is reserved for inline policies)"
                .to_string(),
        });
    }
    if name.contains(['(', ')']) {
        return Err(ConfigError::InvalidPolicyEntry {
            reason: format!(
                "policy {name:?}: definition names must not contain '(' or ')' \
                 (reserved for parameterized .rpol policy calls)"
            ),
        });
    }
    let default_action = match cfg.default_action.as_str() {
        "permit" => PolicyAction::Permit,
        "deny" => PolicyAction::Deny,
        other => {
            return Err(ConfigError::InvalidPolicyEntry {
                reason: format!(
                    "policy {name:?}: unknown default_action {other:?}, expected `permit` or `deny`"
                ),
            });
        }
    };
    let entries = parse_policy_statements(&cfg.statements, neighbor_sets, peer_groups)
        .map_err(|error| policy_entry_context(error, &format!("policy {name:?}")))?;
    Ok(Policy {
        entries,
        default_action,
    })
}

/// Which direction a policy chain is being bound to. Direction is
/// knowable at every attachment site (the global / peer-group /
/// neighbor import vs export config keys), so direction legality is
/// enforced once at attach time — never discovered per route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ChainDirection {
    /// Inbound policy (`import_policy_chain` / `[policy] import_chain`).
    Import,
    /// Outbound policy (`export_policy_chain` / `[policy] export_chain`).
    Export,
}

/// Resolve a list of policy names to a `PolicyChain`. Each entry is
/// tagged with its configured name so the chain-eval attribution path
/// (used by `bgp_policy_routes_total` and the explain surface) can
/// report which named policy made the decision.
///
/// Names resolve against the combined namespace: `[policy.definitions]`
/// TOML policies and `.rpol` policies from `[policy] rpol_files`
/// (ADR-0096). Parameterized `.rpol` policies are referenced by
/// call-form — `"customer-in(200)"` — and monomorphized here; the
/// resulting chain member carries its pre-compiled IR, so evaluation
/// and the ADR-0076 planner's structural diff both see the compiled
/// content. Direct chain callers compile each chain through one local
/// `SetStore`. Standalone effective-policy / neighbor resolution shares one
/// store across that single neighbor's inherited chains, while
/// `Config::validate`, the resolved-neighbor roster and the reload planning
/// passes use [`resolve_chain_with_store`] with one fresh store per bounded
/// 32-neighbor chunk.
///
/// LAN-296: every `.rpol` member is stamped with `local_asn` (the
/// `[global] asn`, backing `prepend as self`), and an export-bound
/// chain is rejected when any member carries the import-only
/// `prepend as peer` action. Every install path — initial load, SIGHUP
/// reload, the rpol overlay, config transactions, and the gRPC policy
/// admin — resolves through these entry points, so the direction check
/// holds everywhere by construction.
#[expect(
    clippy::too_many_arguments,
    reason = "the chain resolver threads every policy namespace; a params struct would just rename them"
)]
pub(super) fn resolve_chain(
    names: &[String],
    definitions: &HashMap<String, NamedPolicyConfig>,
    rpol: &rustbgpd_policy::rpol::RpolPolicySet,
    datasets: &rustbgpd_policy::datasets::DatasetBindings,
    neighbor_sets: &HashMap<String, NeighborSetConfig>,
    peer_groups: &HashMap<String, PeerGroupConfig>,
    direction: ChainDirection,
    local_asn: u32,
) -> Result<Option<PolicyChain>, ConfigError> {
    let mut store = rustbgpd_policy::sets::SetStore::new();
    resolve_chain_with_store(
        names,
        definitions,
        rpol,
        datasets,
        neighbor_sets,
        peer_groups,
        direction,
        local_asn,
        &mut store,
    )
}

/// Resolve one chain through a caller-owned store. Effective-policy and
/// standalone-neighbor resolution scope the store to one neighbor call; roster
/// resolution, `Config::validate` and reload planning scope it to one bounded
/// 32-neighbor chunk. Direct chain resolution uses [`resolve_chain`] and
/// retains one store per chain.
#[expect(
    clippy::too_many_arguments,
    reason = "the chain resolver threads every policy namespace; a params struct would just rename them"
)]
pub(super) fn resolve_chain_with_store(
    names: &[String],
    definitions: &HashMap<String, NamedPolicyConfig>,
    rpol: &rustbgpd_policy::rpol::RpolPolicySet,
    datasets: &rustbgpd_policy::datasets::DatasetBindings,
    neighbor_sets: &HashMap<String, NeighborSetConfig>,
    peer_groups: &HashMap<String, PeerGroupConfig>,
    direction: ChainDirection,
    local_asn: u32,
    store: &mut rustbgpd_policy::sets::SetStore,
) -> Result<Option<PolicyChain>, ConfigError> {
    if names.is_empty() {
        return Ok(None);
    }
    let mut budget = rustbgpd_policy::compile::ChainNodeBudget::default();
    let policies = names
        .iter()
        .map(|name| {
            let member = if let Some(cfg) = definitions.get(name.as_str()) {
                rustbgpd_policy::NamedPolicy {
                    name: Some(name.clone()),
                    policy: parse_named_policy(name, cfg, neighbor_sets, peer_groups)?,
                    rpol: None,
                    honor_tail: false,
                }
            } else {
                resolve_rpol_chain_ref(name, rpol, datasets, store, local_asn)?
            };
            budget.add_named(&member, store).map_err(|reason| {
                ConfigError::PolicyChainTooLarge {
                    reason: format!(
                        "{} chain member {name:?}: {reason}",
                        match direction {
                            ChainDirection::Import => "import",
                            ChainDirection::Export => "export",
                        }
                    ),
                }
            })?;
            Ok(member)
        })
        .collect::<Result<Vec<_>, ConfigError>>()?;
    // LAN-296 direction legality: `prepend as peer` on an export chain
    // would prepend the RECEIVING peer's own ASN — rejected by the
    // receiver as an own-AS loop (RFC 4271 §9.1.2) — so it is refused
    // at attach time, not discovered per route. TOML members cannot
    // carry computed operands, so only `.rpol` members are probed.
    if direction == ChainDirection::Export {
        for named in &policies {
            if let Some(compiled) = named.rpol.as_deref()
                && let Some((_, term)) = compiled.peer_prepend_action()
            {
                return Err(ConfigError::InvalidPolicyEntry {
                    reason: format!(
                        "export policy chain member {:?} (term {:?}) uses `prepend as peer`: \
                         on export this prepends the receiving peer's own ASN, which the \
                         receiver rejects as an own-AS loop (RFC 4271 §9.1.2); \
                         `prepend as peer` is import-only — use `prepend as self` or \
                         a literal ASN on export",
                        named.name.as_deref().unwrap_or("<inline>"),
                        term.unwrap_or("<unnamed>"),
                    ),
                });
            }
        }
    }
    Ok(Some(PolicyChain::from_named(policies)))
}

/// Resolve one `.rpol` chain reference — `"name"` or a call-form
/// `"name(arg, ...)"` — into a pre-compiled chain member. Arity and each
/// argument's type (an integer, a standard community, an IP address, or the
/// name of a set or dataset of the parameter's kind) are checked against
/// the policy's declaration.
fn resolve_rpol_chain_ref(
    reference: &str,
    rpol: &rustbgpd_policy::rpol::RpolPolicySet,
    datasets: &rustbgpd_policy::datasets::DatasetBindings,
    store: &mut rustbgpd_policy::sets::SetStore,
    local_asn: u32,
) -> Result<rustbgpd_policy::NamedPolicy, ConfigError> {
    let (base, args) = rustbgpd_policy::rpol::parse_call_args(reference).map_err(|detail| {
        ConfigError::InvalidPolicyEntry {
            reason: format!("invalid chain reference {reference:?}: {detail:?}"),
        }
    })?;
    let Some(entry) = rpol.policies.get(base) else {
        return Err(ConfigError::UndefinedPolicy {
            name: reference.to_string(),
            context: "chain".to_string(),
        });
    };
    if args.len() != entry.params {
        return Err(ConfigError::InvalidPolicyEntry {
            reason: format!(
                "chain reference {reference:?}: policy {base:?} (defined in {:?}) takes {} \
                 parameter(s), {} given",
                entry.path,
                entry.params,
                args.len()
            ),
        });
    }
    let args =
        entry
            .file
            .resolve_call(base, &args)
            .map_err(|reason| ConfigError::InvalidPolicyEntry {
                reason: format!(
                    "chain reference {reference:?} (policy defined in {:?}): {reason}",
                    entry.path
                ),
            })?;
    let mut compiled = entry
        .file
        .compile_policy_args(base, &args, store, datasets, true)
        .expect("registry entry names a policy defined in its file")
        .map_err(|reason| ConfigError::InvalidPolicyEntry {
            reason: format!("chain reference {reference:?}: {reason}"),
        })?
        .map_err(|missing| ConfigError::InvalidPolicyEntry {
            // Unreachable through `Config::load` (bind_datasets runs
            // before validation and covers every declaration), kept
            // as a real error for direct callers.
            reason: format!("chain reference {reference:?}: {missing}"),
        })?;
    // Attach-time stamp backing `prepend as self` (LAN-296): the
    // daemon's `[global] asn`. Deterministic from config, so reloads
    // of an unchanged file still diff as no-ops.
    compiled.local_asn = Some(local_asn);
    Ok(rustbgpd_policy::NamedPolicy::from_rpol(
        reference.to_string(),
        std::sync::Arc::new(compiled),
    ))
}

fn resolve_neighbor_set(
    name: &str,
    neighbor_sets: &HashMap<String, NeighborSetConfig>,
    peer_groups: &HashMap<String, PeerGroupConfig>,
) -> Result<Arc<NeighborSet>, ConfigError> {
    let set = neighbor_sets
        .get(name)
        .ok_or_else(|| ConfigError::UndefinedNeighborSet {
            name: name.to_owned(),
            context: String::new(),
        })?;
    parse_neighbor_set(name, set, peer_groups).map(NeighborSet::shared)
}

pub(super) fn parse_neighbor_set(
    name: &str,
    set: &NeighborSetConfig,
    peer_groups: &HashMap<String, PeerGroupConfig>,
) -> Result<NeighborSetMatch, ConfigError> {
    if name.trim().is_empty() {
        return Err(ConfigError::InvalidNeighborSet {
            reason: format!(
                "[policy.neighbor_sets.{name:?}]: give the neighbor set a name containing a \
                 non-whitespace character"
            ),
        });
    }
    if set.addresses.is_empty() && set.remote_asns.is_empty() && set.peer_groups.is_empty() {
        return Err(ConfigError::InvalidNeighborSet {
            reason: format!("neighbor_set {name:?} must not be empty"),
        });
    }

    let addresses = set
        .addresses
        .iter()
        .map(|value| {
            let invalid = |why: &str| ConfigError::InvalidNeighborSet {
                reason: format!("neighbor_set {name:?}: invalid address {value:?}: {why}"),
            };
            let addr = value
                .parse::<IpAddr>()
                .map_err(|e| invalid(&e.to_string()))?;
            check_neighbor_address(addr).map_err(invalid)?;
            Ok::<_, ConfigError>(addr)
        })
        .collect::<Result<Vec<_>, _>>()?;

    for group in &set.peer_groups {
        if !peer_groups.contains_key(group) {
            return Err(ConfigError::UndefinedPeerGroup {
                name: group.clone(),
                context: None,
            });
        }
    }

    Ok(NeighborSetMatch {
        addresses,
        remote_asns: set.remote_asns.clone(),
        peer_groups: set.peer_groups.clone(),
    })
}

fn parse_route_type(value: &str) -> Result<RouteType, ConfigError> {
    match value {
        "local" => Ok(RouteType::Local),
        "internal" => Ok(RouteType::Internal),
        "external" => Ok(RouteType::External),
        other => Err(ConfigError::InvalidPolicyEntry {
            reason: format!(
                "invalid match_route_type {other:?}: expected `local`, `internal`, or `external`"
            ),
        }),
    }
}

fn parse_match_next_hop(value: &str) -> Result<IpAddr, ConfigError> {
    value.parse().map_err(|_| ConfigError::InvalidPolicyEntry {
        reason: format!("invalid match_next_hop {value:?}: expected an IP address"),
    })
}

/// Parse the `set_*` fields into `RouteModifications`, with validation.
fn parse_modifications(
    e: &PolicyStatementConfig,
    action: PolicyAction,
) -> Result<RouteModifications, ConfigError> {
    let has_set_fields = e.set_local_pref.is_some()
        || e.set_med.is_some()
        || e.set_next_hop.is_some()
        || !e.set_community_add.is_empty()
        || !e.set_community_remove.is_empty()
        || e.set_as_path_prepend.is_some();

    if has_set_fields && action == PolicyAction::Deny {
        return Err(ConfigError::InvalidPolicyEntry {
            reason: "set_* fields cannot be used with action = \"deny\"".to_string(),
        });
    }

    if !has_set_fields {
        return Ok(RouteModifications::default());
    }

    // Parse next-hop action
    let set_next_hop = if let Some(ref nh) = e.set_next_hop {
        match nh.as_str() {
            "self" => Some(NextHopAction::Self_),
            other => {
                let addr: IpAddr = other.parse().map_err(|_| ConfigError::InvalidPolicyEntry {
                    reason: format!(
                        "invalid set_next_hop {other:?}: expected `self` or an IP address"
                    ),
                })?;
                NextHopAction::check_specific(addr).map_err(|why| {
                    ConfigError::InvalidPolicyEntry {
                        reason: format!("invalid set_next_hop {other:?}: {why}"),
                    }
                })?;
                Some(NextHopAction::Specific(addr))
            }
        }
    } else {
        None
    };

    // Parse AS_PATH prepend
    let as_path_prepend = if let Some(pp) = &e.set_as_path_prepend {
        if pp.asn == 0 {
            return Err(ConfigError::InvalidPolicyEntry {
                reason: "set_as_path_prepend ASN cannot be 0 (RFC 7607)".into(),
            });
        }
        if pp.count == 0 || pp.count > 10 {
            return Err(ConfigError::InvalidPolicyEntry {
                reason: format!("set_as_path_prepend count must be 1-10, got {}", pp.count),
            });
        }
        Some((pp.asn, pp.count))
    } else {
        None
    };

    // Parse community add/remove values
    let add = parse_community_values(&e.set_community_add)?;
    let remove = parse_community_values(&e.set_community_remove)?;

    Ok(RouteModifications {
        set_local_pref: e.set_local_pref,
        set_med: e.set_med,
        set_next_hop,
        communities_add: add.standard,
        communities_remove: remove.standard,
        extended_communities_add: add.extended,
        extended_communities_remove: remove.extended,
        large_communities_add: add.large,
        large_communities_remove: remove.large,
        // Computed operands (LAN-296 prepend, LAN-299 set values) are
        // an `.rpol`-only surface; the TOML frontend stays literal-only.
        set_local_pref_computed: None,
        set_med_computed: None,
        as_path_prepend: as_path_prepend
            .map(|(asn, count)| rustbgpd_policy::AsPathPrepend::asn(asn, count))
            .into_iter()
            .collect(),
    })
}

/// Classified community values parsed from config strings.
pub(super) struct CommunityValues {
    pub(super) standard: Vec<u32>,
    pub(super) extended: Vec<ExtendedCommunity>,
    pub(super) large: Vec<LargeCommunity>,
}

/// Parse community strings and classify into standard, extended, and large buckets.
pub(super) fn parse_community_values(strings: &[String]) -> Result<CommunityValues, ConfigError> {
    let mut standard = Vec::new();
    let mut extended = Vec::new();
    let mut large = Vec::new();
    for s in strings {
        let cm = parse_community_match(s)
            .map_err(|reason| ConfigError::InvalidPolicyEntry { reason })?;
        match cm {
            CommunityMatch::Standard { value } => standard.push(value),
            CommunityMatch::RouteTarget { global, local } => {
                extended.push(encode_config_route_community(
                    s,
                    RouteExtendedCommunityKind::Target,
                    global,
                    local,
                )?);
            }
            CommunityMatch::RouteOrigin { global, local } => {
                extended.push(encode_config_route_community(
                    s,
                    RouteExtendedCommunityKind::Origin,
                    global,
                    local,
                )?);
            }
            CommunityMatch::LargeCommunity {
                global_admin,
                local_data1,
                local_data2,
            } => {
                large.push(LargeCommunity::new(global_admin, local_data1, local_data2));
            }
            // Well-known extended communities (RFC 8097 OV_* states):
            // the exact raw wire value is the identity.
            CommunityMatch::ExactExt(raw) => extended.push(ExtendedCommunity::new(raw)),
        }
    }
    Ok(CommunityValues {
        standard,
        extended,
        large,
    })
}

/// Encode an RT/RO config action without losing whether its administrator was
/// written as a numeric ASN or a dotted IPv4 address. `CommunityMatch` stays
/// encoding-agnostic, so this action-only path recovers the spelling from the
/// already validated config literal.
fn encode_config_route_community(
    spelling: &str,
    kind: RouteExtendedCommunityKind,
    global: u32,
    local: u32,
) -> Result<ExtendedCommunity, ConfigError> {
    let admin_spelling = spelling
        .split(':')
        .nth(1)
        .expect("validated RT/RO literal has a global administrator");
    let admin = if let Ok(address) = admin_spelling.parse::<Ipv4Addr>() {
        debug_assert_eq!(u32::from(address), global);
        RouteExtendedCommunityAdmin::Ipv4(address)
    } else {
        RouteExtendedCommunityAdmin::Asn(global)
    };

    encode_route_extended_community(kind, admin, local)
        .map_err(|reason| ConfigError::InvalidPolicyEntry { reason })
}

/// Parse a list of address family strings into `(Afi, Safi)` pairs.
pub(super) fn parse_families(families: &[String]) -> Result<Vec<(Afi, Safi)>, String> {
    let mut result = Vec::with_capacity(families.len());
    for f in families {
        let family = parse_family(f).ok_or_else(|| {
            format!(
                "unknown address family {f:?}, expected one of: {}",
                CONFIGURED_FAMILIES
                    .iter()
                    .map(|(label, _, _)| format!("{label:?}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        })?;
        if !result.contains(&family) {
            result.push(family);
        }
    }
    Ok(result)
}

/// Attach a family-list failure to the record and field that declared it.
pub(super) fn family_config_error(
    address: impl Into<String>,
    field: &str,
    reason: String,
) -> ConfigError {
    ConfigError::InvalidNeighborConfig {
        address: address.into(),
        field: field.to_string(),
        reason,
    }
}

/// The record that declares a neighbor's inherited peer-group fields.
pub(super) fn peer_group_record(neighbor: &Neighbor) -> String {
    neighbor
        .peer_group
        .as_deref()
        .map_or_else(|| neighbor.label(), |name| format!("peer_group.{name}"))
}
