//! Neighbor, effective-policy, and inherited per-peer configuration resolution.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};

use rustbgpd_fsm::PeerConfig;
use rustbgpd_policy::ir::{ValidationDimension, ValidationDisposition};
use rustbgpd_policy::sets::SetStore;
use rustbgpd_policy::{
    CommunityMatch, NamedPolicy, Policy, PolicyAction, PolicyChain, PolicyStatement,
    RouteModifications,
};
use rustbgpd_transport::{
    MaxPrefixAction, RemovePrivateAs, SessionOptions, TcpAoAlgorithm,
    TcpAoConfig as TransportTcpAoConfig, TcpAoKeyring, TransportConfig,
};
use rustbgpd_wire::{Afi, Safi};

use super::parse::{
    ChainDirection, family_config_error, parse_families, parse_policy, peer_group_record,
    resolve_chain, resolve_chain_with_store,
};
use super::schema::{
    BGP_PORT, BmpMonitorView, DEFAULT_CONNECT_RETRY_TIME, DEFAULT_DYNAMIC_NEIGHBOR_LIMIT,
    DEFAULT_HOLD_TIME, DIAL_PORT, OrrVantage, parse_orr_vantage, validate_orr_vantage_address,
};
use super::{
    AddPathConfig, BgpRoleConfig, Config, ConfigError, Neighbor, NextHopOwnershipConfig,
    PeerGroupConfig, RFC8212_MISSING_EXPORT_POLICY, RFC8212_MISSING_IMPORT_POLICY,
};

/// Bound the resolution store's canonical policy-set key retention while
/// still sharing common sets across the dominant contiguous roster shape.
/// Scope note: `.rpol` set data no longer flows through this store — the
/// compiled unit interns it once and every chain shares those `Arc`s
/// regardless of chunk (LAN-788) — so this bounds only TOML-defined set
/// and regex retention during a resolution sweep.
const RESOLVED_NEIGHBOR_SET_STORE_CHUNK_SIZE: usize = 32;

/// One [`SetStore`] reused for up to [`RESOLVED_NEIGHBOR_SET_STORE_CHUNK_SIZE`]
/// consecutive neighbors of one validation or planning pass. Sharing the store
/// lets each AS-path regex compile once per chunk instead of once per chain,
/// with the same retention bound as the resolved-neighbor roster.
#[derive(Default)]
pub(crate) struct ChunkedSetStore {
    store: SetStore,
    neighbors: usize,
}

impl ChunkedSetStore {
    /// The store for the pass's next neighbor (or other resolution unit).
    pub(crate) fn next_store(&mut self) -> &mut SetStore {
        if self.neighbors == RESOLVED_NEIGHBOR_SET_STORE_CHUNK_SIZE {
            self.store = SetStore::new();
            self.neighbors = 0;
        }
        self.neighbors += 1;
        &mut self.store
    }
}

/// Keep only a chain-budget failure; other resolution errors stay with the
/// caller's ordinary validation or attachment path.
fn chain_budget_only(error: Option<ConfigError>) -> Result<(), ConfigError> {
    match error {
        Some(error @ ConfigError::PolicyChainTooLarge { .. }) => Err(error),
        _ => Ok(()),
    }
}

/// Whether a compiled policy can change route attributes anywhere.
fn fib_policy_modifies_route(chain: &PolicyChain) -> bool {
    use rustbgpd_policy::ir::{Term, TermAction};
    let modifies = |term: &Term| match &term.action {
        TermAction::Permit(mods) | TermAction::Done(mods) | TermAction::Continue(mods) => {
            !mods.is_empty()
        }
        TermAction::CommunityVar { .. }
        | TermAction::RemoveLargeCommunityAdmin { .. }
        | TermAction::RemoveAllCommunities { .. }
        | TermAction::RemoveCommunitiesInSet { .. } => true,
        TermAction::Deny
        | TermAction::Bind { .. }
        | TermAction::ForEach(_)
        | TermAction::Break
        | TermAction::ContinueLoop => false,
    };
    chain
        .compiled()
        .policies
        .iter()
        .flat_map(|policy| &policy.terms)
        .any(|term| term.any_term(&modifies))
}

/// How IPv6 link-local interface scope resolution behaves for a static
/// neighbor.
#[derive(Clone, Copy, Debug)]
pub(super) enum LinkLocalScopeMode {
    /// Resolve live via `if_nametoindex`; fail if the interface is absent.
    /// Used by reload, runtime API peer creation, and forward config
    /// transactions.
    Strict,
    /// Resolve live via `if_nametoindex`; if absent, leave `peer_scope_id`
    /// as `None` and `remote_addr` scope as `0`, logging a warning so startup
    /// or the undo of a transaction can defer the peer and follow the
    /// interface by name.
    DeferMissing,
    /// Retain an already-accepted peer's scope (including `None` while still
    /// deferred, or `Some(0)` for scope-independent comparison inventories).
    Retain(Option<u32>),
}

impl Neighbor {
    pub(crate) fn effective_admin_down(&self, group: Option<&PeerGroupConfig>) -> bool {
        self.admin_down
            .or_else(|| group.and_then(|group| group.admin_down))
            .unwrap_or(false)
    }

    /// The session options this neighbor writes at their default, which the
    /// resolved options no longer tell from unset.
    pub(crate) fn written_session_defaults(&self) -> SessionOptions {
        SessionOptions {
            allow_own_as: self.allow_own_as.filter(|&times| times == 0),
            as_override: self.as_override.filter(|&on| !on),
            remote_port: self.remote_port.filter(|&port| port == BGP_PORT),
            passive: self.passive.filter(|&on| !on),
            connect_retry_time: (self.connect_retry_time)
                .filter(|&secs| secs == DEFAULT_CONNECT_RETRY_TIME),
        }
    }
}

impl Config {
    fn interface_index(interface: &str) -> Result<u32, String> {
        nix::net::if_::if_nametoindex(interface)
            .map_err(|err| format!("interface {interface:?} does not exist or is invalid: {err}"))
    }

    /// Check a sequential reshape's existing interface without resolving its
    /// policies against a later candidate snapshot. Group edits run before
    /// neighbor removals and policy deletion, so those snapshots can differ.
    pub(crate) fn validate_neighbor_interface(neighbor: &Neighbor) -> Result<(), String> {
        if let Some(interface) = neighbor.interface.as_deref() {
            Self::interface_index(interface)
                .map_err(|error| format!("neighbor {:?}: {error}", neighbor.address))?;
        }
        Ok(())
    }

    /// Resolve the effective cluster ID.
    ///
    /// Returns `Some` if explicitly configured, or if any neighbor is an RR client
    /// (defaults to `router_id`). Returns `None` when not acting as a route reflector.
    pub fn cluster_id(&self) -> Option<Ipv4Addr> {
        if let Some(ref cid) = self.global.cluster_id {
            return Some(cid.parse().expect("validated in Config::load"));
        }
        let static_rr = self.neighbors.all().any(|n| {
            #[cfg(test)]
            CLUSTER_ID_NEIGHBOR_VISITS.with(|count| count.set(count.get() + 1));
            n.route_reflector_client.unwrap_or_else(|| {
                n.peer_group
                    .as_deref()
                    .and_then(|name| self.peer_groups.get(name))
                    .and_then(|group| group.route_reflector_client)
                    .unwrap_or(false)
            })
        });
        let dynamic_rr = self.dynamic_neighbors.iter().any(|range| {
            range.remote_asn == self.global.asn
                && self
                    .peer_groups
                    .get(&range.peer_group)
                    .and_then(|group| group.route_reflector_client)
                    .unwrap_or(false)
        });
        if static_rr || dynamic_rr {
            let router_id: Ipv4Addr = self
                .global
                .router_id
                .parse()
                .expect("validated in Config::load");
            return Some(router_id);
        }
        None
    }

    /// Resolve the process-wide cap for accepted dynamic neighbors.
    #[must_use]
    pub(crate) fn effective_dynamic_neighbor_limit(&self) -> u32 {
        self.global
            .dynamic_neighbor_limit
            .unwrap_or(DEFAULT_DYNAMIC_NEIGHBOR_LIMIT)
    }

    /// ADR-0112 RFC 8212 external classification for a configured remote ASN.
    ///
    /// `0` is the accept-any dynamic sentinel, not AS 0 and never an iBGP
    /// match, so it always classifies external.
    #[must_use]
    pub fn rfc8212_external_asn(&self, remote_asn: u32) -> bool {
        remote_asn == 0 || remote_asn != self.global.asn
    }

    /// Every eBGP neighbor that resolves no explicit operator policy in at
    /// least one direction, with the direction(s) named.
    ///
    /// Both outcomes are reportable, and which one applies is
    /// `[global] ebgp_requires_policy`: off, the direction is permit-all and
    /// the session accepts and re-advertises everything; on, the direction
    /// runs the RFC 8212 reserved deny and carries nothing. Neither is an
    /// error — a permit-all route server is a legitimate configuration and a
    /// fail-closed one is the documented effect of the knob — but a config
    /// gate that says nothing about either lets both ship unnoticed.
    ///
    /// Neighbors whose chains fail to resolve are skipped: validation already
    /// rejects those, so this is only reachable on an already-valid config.
    #[must_use]
    pub fn unpoliced_ebgp_neighbors(&self) -> Vec<UnpolicedEbgpNeighbor> {
        self.neighbors
            .all()
            .filter_map(|neighbor| {
                let resolved = self.effective_policy_for_neighbor(neighbor, false).ok()?;
                (resolved.external && !(resolved.import_explicit && resolved.export_explicit)).then(
                    || UnpolicedEbgpNeighbor {
                        address: neighbor.label(),
                        remote_asn: neighbor.remote_asn,
                        import_missing: !resolved.import_explicit,
                        export_missing: !resolved.export_explicit,
                    },
                )
            })
            .collect()
    }

    pub(crate) fn unpoliced_ebgp_boundaries(&self) -> Vec<UnpolicedEbgpBoundary> {
        let static_neighbors =
            self.unpoliced_ebgp_neighbors()
                .into_iter()
                .map(|neighbor| UnpolicedEbgpBoundary {
                    import_missing: neighbor.import_missing,
                    export_missing: neighbor.export_missing,
                    subject: UnpolicedEbgpSubject::StaticNeighbor(neighbor),
                });
        let dynamic_ranges = self.dynamic_neighbors.iter().filter_map(|range| {
            let addr = super::dynamic_range_representative_addr(&range.prefix)?;
            let neighbor = Self::synthetic_dynamic_neighbor(
                addr,
                range.remote_asn,
                range.description.as_deref().unwrap_or(&range.peer_group),
                &range.peer_group,
            );
            let resolved = self.effective_policy_for_neighbor(&neighbor, false).ok()?;
            (resolved.external && !(resolved.import_explicit && resolved.export_explicit)).then(
                || UnpolicedEbgpBoundary {
                    subject: UnpolicedEbgpSubject::DynamicRange {
                        prefix: range.prefix.clone(),
                        peer_group: range.peer_group.clone(),
                        remote_asn: std::num::NonZeroU32::new(range.remote_asn),
                    },
                    import_missing: !resolved.import_explicit,
                    export_missing: !resolved.export_explicit,
                },
            )
        });
        static_neighbors.chain(dynamic_ranges).collect()
    }

    /// Resolve the global import policy chain (named policies referenced
    /// by `[policy] import_chain`). `None` when no chain is configured.
    #[allow(
        dead_code,
        reason = "direct global-chain probe used by config/reload tests; retained to keep per-chain resolution lifetimes explicit"
    )]
    pub fn import_chain(&self) -> Result<Option<PolicyChain>, ConfigError> {
        if self.policy.import_chain.is_empty() {
            return Ok(None);
        }
        resolve_chain(
            &self.policy.import_chain,
            &self.policy.definitions,
            &self.policy.rpol,
            &self.policy.dataset_bindings,
            &self.policy.neighbor_sets,
            &self.peer_groups,
            ChainDirection::Import,
            self.global.asn,
        )
    }

    fn import_chain_with_store(
        &self,
        store: &mut SetStore,
    ) -> Result<Option<PolicyChain>, ConfigError> {
        if self.policy.import_chain.is_empty() {
            return Ok(None);
        }
        resolve_chain_with_store(
            &self.policy.import_chain,
            &self.policy.definitions,
            &self.policy.rpol,
            &self.policy.dataset_bindings,
            &self.policy.neighbor_sets,
            &self.peer_groups,
            ChainDirection::Import,
            self.global.asn,
            store,
        )
    }

    /// Resolve the global export policy chain.
    pub fn export_chain(&self) -> Result<Option<PolicyChain>, ConfigError> {
        if self.policy.export_chain.is_empty() {
            return Ok(None);
        }
        resolve_chain(
            &self.policy.export_chain,
            &self.policy.definitions,
            &self.policy.rpol,
            &self.policy.dataset_bindings,
            &self.policy.neighbor_sets,
            &self.peer_groups,
            ChainDirection::Export,
            self.global.asn,
        )
    }

    fn export_chain_with_store(
        &self,
        store: &mut SetStore,
    ) -> Result<Option<PolicyChain>, ConfigError> {
        if self.policy.export_chain.is_empty() {
            return Ok(None);
        }
        resolve_chain_with_store(
            &self.policy.export_chain,
            &self.policy.definitions,
            &self.policy.rpol,
            &self.policy.dataset_bindings,
            &self.policy.neighbor_sets,
            &self.peer_groups,
            ChainDirection::Export,
            self.global.asn,
            store,
        )
    }

    /// Resolve the decision-only `.rpol` policy bound to a `[[fib_tables]]`
    /// entry.
    ///
    /// `name` must be a bare, parameterless named `.rpol` policy from
    /// `[policy] rpol_files`. TOML `[policy.definitions]` entries, call-form
    /// references, and policies that change route attributes are refused:
    /// a FIB table policy only decides whether the selected best route is
    /// installed. The chain resolves against this config snapshot's compiled
    /// rpol registry and dataset bindings.
    pub fn fib_policy(&self, table: &str, name: &str) -> Result<PolicyChain, ConfigError> {
        let invalid = |reason: String| ConfigError::InvalidPolicyEntry {
            reason: format!("FIB table policy {name:?}: {reason}"),
        };
        if name.is_empty() || name.trim() != name {
            return Err(invalid(
                "must be a non-empty .rpol policy name without surrounding whitespace".to_string(),
            ));
        }
        let (base, args) = rustbgpd_policy::rpol::parse_call_args(name)
            .map_err(|detail| invalid(format!("invalid policy reference: {detail:?}")))?;
        if base != name || !args.is_empty() {
            return Err(invalid(
                "only a bare named .rpol policy is accepted; parameterized calls are not"
                    .to_string(),
            ));
        }
        let Some(entry) = self.policy.rpol.policies.get(base) else {
            if self.policy.definitions.contains_key(name) {
                return Err(invalid(
                    "names a TOML [policy.definitions] policy; only a .rpol policy is accepted"
                        .to_string(),
                ));
            }
            return Err(ConfigError::UndefinedPolicy {
                name: name.to_string(),
                context: format!("fib_tables[{table}].policy"),
            });
        };
        if entry.params != 0 {
            return Err(invalid(format!(
                "policy takes {} parameter(s); only a parameterless named .rpol policy is accepted",
                entry.params
            )));
        }
        let owned = name.to_string();
        let chain = resolve_chain(
            std::slice::from_ref(&owned),
            &std::collections::HashMap::new(),
            &self.policy.rpol,
            &self.policy.dataset_bindings,
            &self.policy.neighbor_sets,
            &self.peer_groups,
            ChainDirection::Import,
            self.global.asn,
        )?
        .expect("non-empty FIB policy chain resolves to some chain");
        if fib_policy_modifies_route(&chain) {
            return Err(invalid(
                "changes route attributes; a FIB table policy may only accept or reject"
                    .to_string(),
            ));
        }
        Ok(chain)
    }

    /// Build the implicit RFC 8326 chain-tail import rule:
    /// `match community = GRACEFUL_SHUTDOWN → permit, set local_pref = 0`.
    ///
    /// **Runs LAST in the resolved chain**, not first. `PolicyChain::evaluate`
    /// short-circuits on `Deny` but accumulates modifications across `Permit`
    /// matches with last-writer-wins semantics on scalar fields like
    /// `set_local_pref`. If the implicit rule ran at index 0 and a later
    /// operator policy explicitly set `local_pref = 200` on the same route,
    /// the operator's value would overwrite the `GShut` demotion — silently
    /// breaking the RFC 8326 §4 receiver guarantee. Running at the chain
    /// tail flips the precedence: operator policy still gets to deny
    /// (short-circuits), but any route that survives the chain as `Permit`
    /// has the canonical `local_pref = 0` in the accumulated modifications.
    /// Pushed as a [`NamedPolicy::honor_tail`], so a `GRACEFUL_SHUTDOWN`
    /// added by earlier import policy is honored too.
    fn build_implicit_gshut_policy() -> Policy {
        Policy {
            entries: vec![PolicyStatement {
                prefix: None,
                ge: None,
                le: None,
                action: PolicyAction::Permit,
                match_community: vec![CommunityMatch::Standard {
                    value: rustbgpd_wire::COMMUNITY_GRACEFUL_SHUTDOWN,
                }],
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
                modifications: RouteModifications {
                    set_local_pref: Some(0),
                    ..Default::default()
                },
            }],
            default_action: PolicyAction::Permit,
        }
    }

    /// Build the implicit RFC 7999 chain-tail import rule:
    /// `match community = BLACKHOLE → permit, add BLACKHOLE + NO_ADVERTISE`.
    ///
    /// RFC 7999 leaves honoring semantics to explicit operator policy. This
    /// built-in receiver rule does the safe control-plane half only: it keeps
    /// the `BLACKHOLE` marker present even if an earlier policy tried to
    /// remove it, and adds `NO_ADVERTISE` so the request stays local. RFC 1997
    /// egress enforcement runs before export policy, so a policy cannot make
    /// the scoped route exportable by removing `NO_ADVERTISE`. Kernel discard
    /// route installation is a separate `install_blackhole_discard` opt-in.
    /// Pushed as a [`NamedPolicy::honor_tail`], so a `BLACKHOLE` added by
    /// earlier import policy is scoped too: the discard reconciler reads the
    /// post-policy route, so it would otherwise install a discard for a
    /// route still exported without `NO_ADVERTISE`.
    fn build_implicit_blackhole_policy() -> Policy {
        Policy {
            entries: vec![PolicyStatement {
                prefix: None,
                ge: None,
                le: None,
                action: PolicyAction::Permit,
                match_community: vec![CommunityMatch::Standard {
                    value: rustbgpd_wire::COMMUNITY_BLACKHOLE,
                }],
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
                modifications: RouteModifications {
                    communities_add: vec![
                        rustbgpd_wire::COMMUNITY_BLACKHOLE,
                        rustbgpd_wire::COMMUNITY_NO_ADVERTISE,
                    ],
                    ..Default::default()
                },
            }],
            default_action: PolicyAction::Permit,
        }
    }

    /// Resolve the effective import/export policy chains for one neighbor,
    /// discarding the ADR-0112 provenance metadata.
    ///
    /// Test-only: every production resolution site either needs the RFC 8212
    /// verdict or resolves a peer whose external classification is pinned
    /// rather than derived from the record's `remote_asn`, so they all call
    /// [`Self::effective_policy_for_neighbor`] directly.
    ///
    /// # Errors
    /// Propagates any [`ConfigError`] from
    /// [`Self::effective_policy_for_neighbor`].
    #[cfg(test)]
    pub fn effective_policy_chains_for_neighbor(
        &self,
        neighbor: &Neighbor,
    ) -> Result<(Option<PolicyChain>, Option<PolicyChain>), ConfigError> {
        let resolved = self.effective_policy_for_neighbor(neighbor, false)?;
        Ok((resolved.import, resolved.export))
    }

    /// Resolve the effective import/export policy chains for one neighbor,
    /// together with the ADR-0112 directional explicit-policy provenance.
    ///
    /// Per-neighbor named chain overrides per-neighbor inline policy, which
    /// overrides the corresponding peer-group source, which overrides the
    /// corresponding global named chain.
    ///
    /// When `[global] honor_graceful_shutdown = true` and/or
    /// `[global] honor_blackhole = true` AND the neighbor is EBGP, the
    /// resolved import chain is appended with the corresponding implicit
    /// receiver rule. iBGP is intentionally exempt — these are EBGP-edge
    /// receiver behaviors, and re-applying them per iBGP hop would overwrite
    /// values or scoping set legitimately upstream at the EBGP edge.
    ///
    /// `external_pinned` forces the RFC 8212 external classification on. It
    /// exists for one case: a child accepted by an accept-any (`remote_asn =
    /// 0`) dynamic range. The peer manager replaces that sentinel with the ASN
    /// learned from OPEN, so a later re-resolution would otherwise be able to
    /// reclassify a live session as iBGP and drop its enforcement and its
    /// implicit receiver rules.
    ///
    /// # Errors
    /// Returns [`ConfigError`] when the neighbor references an undefined peer
    /// group, or when any referenced policy/chain fails to resolve or parse.
    pub fn effective_policy_for_neighbor(
        &self,
        neighbor: &Neighbor,
        external_pinned: bool,
    ) -> Result<EffectivePolicyChains, ConfigError> {
        self.effective_policy_for_neighbor_in(neighbor, external_pinned, &mut SetStore::new())
    }

    /// [`Self::effective_policy_for_neighbor`] through a caller-owned store,
    /// for passes that resolve many neighbors (see [`ChunkedSetStore`]).
    ///
    /// # Errors
    /// As [`Self::effective_policy_for_neighbor`].
    pub(crate) fn effective_policy_for_neighbor_in(
        &self,
        neighbor: &Neighbor,
        external_pinned: bool,
        store: &mut SetStore,
    ) -> Result<EffectivePolicyChains, ConfigError> {
        let group = self.peer_group_for_neighbor(neighbor)?;
        self.effective_policy_for_neighbor_with_store(
            neighbor,
            group,
            external_pinned,
            store,
            false,
        )
    }

    /// A sequential rename can leave an export or a shadowed global import
    /// unresolved. Neither affects the routes of an idle dynamic member.
    pub(crate) fn retained_dynamic_import(
        &self,
        addr: IpAddr,
        asn: u32,
        name: &str,
    ) -> Result<Option<PolicyChain>, ConfigError> {
        let neighbor = Self::synthetic_dynamic_neighbor(addr, asn, "", name);
        self.effective_policy_for_neighbor_with_store(
            &neighbor,
            self.peer_groups.get(name),
            false,
            &mut SetStore::new(),
            true,
        )
        .map(|chains| chains.import)
    }

    /// Whether validation state may affect best-path selection
    /// (`[rpki] rank_by_validation`, read once at startup).
    pub(crate) fn validation_ranking(&self) -> rustbgpd_rib::ValidationRanking {
        if (self.rpki.as_ref()).is_some_and(|rpki| rpki.rank_by_validation) {
            rustbgpd_rib::ValidationRanking::On
        } else {
            rustbgpd_rib::ValidationRanking::Off
        }
    }

    #[cfg(target_os = "linux")]
    /// Watched next-hop ranges from `[global.next_hop_tracking]`, IPv4 list
    /// first then IPv6, in configured order. Validation has already accepted
    /// every CIDR and its address family.
    ///
    /// # Panics
    /// If called before validating the configuration.
    #[must_use]
    pub fn next_hop_ranges(&self) -> Vec<rustbgpd_wire::Prefix> {
        super::validation::next_hop_tracking_ranges(&self.global.next_hop_tracking)
            .expect("validated [global.next_hop_tracking] ranges")
    }

    /// An RPKI cache is configured, nothing acts on what it says, and routes
    /// are passed on: no neighbor's or range's policy matches validation state,
    /// selection does not rank by it, and some export policy may permit a
    /// route. A collector that exports nothing is not reported.
    pub(crate) fn validation_state_is_unused(&self) -> bool {
        if (self.rpki.as_ref()).is_none_or(|r| r.cache_servers.is_empty() || r.rank_by_validation) {
            return false;
        }
        let ranges = self.dynamic_neighbors.iter().filter_map(|range| {
            let addr = super::dynamic_range_representative_addr(&range.prefix)?;
            let group = &range.peer_group;
            Some(Self::synthetic_dynamic_neighbor(
                addr,
                range.remote_asn,
                "",
                group,
            ))
        });
        let neighbors = self.neighbors.all().map(std::borrow::Cow::Borrowed);
        let mut stores = ChunkedSetStore::default();
        let mut exports = false;
        for neighbor in neighbors.chain(ranges.map(std::borrow::Cow::Owned)) {
            let Ok(chains) =
                self.effective_policy_for_neighbor_in(&neighbor, false, stores.next_store())
            else {
                continue;
            };
            let policies = [&chains.import, &chains.export];
            if (policies.into_iter().flatten()).any(PolicyChain::requires_validation_state) {
                return false;
            }
            // A chain that ignores the state denies every Invalid route only
            // if it denies every route.
            exports |= chains.export.is_none_or(|chain| {
                let compiled = chain.compiled();
                compiled.invalid_validation_disposition(ValidationDimension::Rpki, &mut 0, 100_000)
                    != ValidationDisposition::Enforced
            });
        }
        if !exports || self.policy.conditional_advertisements.is_empty() {
            return exports;
        }
        // Only effective attachments become gates. Both predicates can
        // change exports independently of the ordinary policy chains.
        self.conditional_advertisement_set().is_ok_and(|set| {
            !set.definitions.iter().any(|gate| {
                gate.advertise_policy.requires_validation_state()
                    || gate
                        .condition_policy
                        .as_ref()
                        .is_some_and(PolicyChain::requires_validation_state)
            })
        })
    }

    /// Check only structural chain budgets for a candidate snapshot. Registry
    /// reloads can temporarily leave references unresolved before later chain
    /// edits; those retain their existing validation/attachment behavior.
    ///
    /// # Errors
    /// Returns only [`ConfigError::PolicyChainTooLarge`]. General config
    /// validation remains responsible for all other errors.
    pub(crate) fn validate_policy_chain_nodes(&self) -> Result<(), ConfigError> {
        let named = [
            (&self.policy.import_chain, ChainDirection::Import),
            (&self.policy.export_chain, ChainDirection::Export),
        ]
        .into_iter()
        .chain(self.peer_groups.values().flat_map(|group| {
            [
                (&group.import_policy_chain, ChainDirection::Import),
                (&group.export_policy_chain, ChainDirection::Export),
            ]
        }))
        .chain(self.neighbors.all().flat_map(|neighbor| {
            [
                (&neighbor.import_policy_chain, ChainDirection::Import),
                (&neighbor.export_policy_chain, ChainDirection::Export),
            ]
        }));
        for (names, direction) in named {
            chain_budget_only(
                resolve_chain(
                    names,
                    &self.policy.definitions,
                    &self.policy.rpol,
                    &self.policy.dataset_bindings,
                    &self.policy.neighbor_sets,
                    &self.peer_groups,
                    direction,
                    self.global.asn,
                )
                .err(),
            )?;
        }
        for table in &self.fib_tables {
            let Some(name) = table.policy.as_deref() else {
                continue;
            };
            chain_budget_only(self.fib_policy(&table.name, name).err())?;
        }
        for (name, group) in &self.peer_groups {
            if let Some(las) = group.local_asn
                && let Ok(Some(export)) = resolve_chain(
                    &group.export_policy_chain,
                    &self.policy.definitions,
                    &self.policy.rpol,
                    &self.policy.dataset_bindings,
                    &self.policy.neighbor_sets,
                    &self.peer_groups,
                    ChainDirection::Export,
                    self.global.asn,
                )
                && let Some((policy, term)) = export.self_prepend_action()
            {
                return Err(ConfigError::InvalidPolicyEntry {
                    reason: super::validation::format_local_asn_self_prepend_error(
                        &format!("peer_group {name:?}"),
                        policy,
                        term,
                        las,
                        self.global.asn,
                        "be combined with",
                    ),
                });
            }
        }
        self.validate_effective_policy_chain_nodes()
    }

    /// The effective-chain half of [`Self::validate_policy_chain_nodes`]:
    /// every static neighbor's and every dynamic range's inherited chain,
    /// including the implicit receiver tails and RFC 8212 substitution.
    /// Callers that already resolved every named chain through
    /// [`resolve_chain`] (which charges the same budget) need only this half.
    ///
    /// # Errors
    /// Returns only [`ConfigError::PolicyChainTooLarge`].
    pub(crate) fn validate_effective_policy_chain_nodes(&self) -> Result<(), ConfigError> {
        self.validate_effective_policy_chains(false)
    }

    /// [`Self::validate_effective_policy_chain_nodes`], plus, with
    /// `export_families`, the family-aware export check: an effective export
    /// chain whose `set_next_hop` can reach a labeled-unicast, L3VPN or EVPN
    /// family the binding carries is refused (the rewrite would keep received
    /// labels or VNIs valid only at the received next hop per RFC 8277 §3.2.2,
    /// RFC 7432 §7 and RFC 8365 §5.1.3), and `set_next_hop = "self"` is
    /// refused where it can reach RTC or BGP-LS (which resolve only explicit IP
    /// overrides on export). `Config::validate` runs this form, so startup,
    /// SIGHUP and API-driven commits all refuse it.
    pub(crate) fn validate_effective_policy_chains(
        &self,
        export_families: bool,
    ) -> Result<(), ConfigError> {
        let mut stores = ChunkedSetStore::default();
        for neighbor in self.neighbors.all() {
            let binding = || match &neighbor.peer_group {
                Some(group) => format!("neighbor {} (peer_group {group:?})", neighbor.label()),
                None => format!("neighbor {}", neighbor.label()),
            };
            self.validate_effective_chains_of(
                neighbor,
                binding,
                export_families,
                stores.next_store(),
            )?;
        }
        for range in &self.dynamic_neighbors {
            if let Some(addr) = super::dynamic_range_representative_addr(&range.prefix) {
                let neighbor = Self::synthetic_dynamic_neighbor(
                    addr,
                    range.remote_asn,
                    range.description.as_deref().unwrap_or(&range.peer_group),
                    &range.peer_group,
                );
                let binding = || {
                    format!(
                        "dynamic_neighbors range {} (peer_group {:?})",
                        range.prefix, range.peer_group
                    )
                };
                self.validate_effective_chains_of(
                    &neighbor,
                    binding,
                    export_families,
                    stores.next_store(),
                )?;
            }
        }
        Ok(())
    }

    /// One binding of [`Self::validate_effective_policy_chains`]. Resolution
    /// errors other than the node budget are left to the named-chain checks;
    /// `binding` (present only for the family check) labels the error.
    fn validate_effective_chains_of(
        &self,
        neighbor: &Neighbor,
        binding: impl FnOnce() -> String,
        export_families: bool,
        store: &mut SetStore,
    ) -> Result<(), ConfigError> {
        let chains = match self.effective_policy_for_neighbor_in(neighbor, false, store) {
            Ok(chains) => chains,
            Err(error) => return chain_budget_only(Some(error)),
        };
        let Some(export) = chains.export.as_ref() else {
            return Ok(());
        };
        let group = self.peer_group_for_neighbor(neighbor)?;
        let effective_local_asn = neighbor
            .local_asn
            .or_else(|| group.and_then(|g| g.local_asn));
        if let Some(las) = effective_local_asn
            && let Some((policy, term)) = export.self_prepend_action()
        {
            return Err(ConfigError::InvalidPolicyEntry {
                reason: super::validation::format_local_asn_self_prepend_error(
                    &binding(),
                    policy,
                    term,
                    las,
                    self.global.asn,
                    "be combined with",
                ),
            });
        }
        if !export_families {
            return Ok(());
        }
        let Ok(peer_addr) = neighbor.family_address() else {
            return Ok(());
        };
        for (afi, safi) in Self::resolved_families(neighbor, group, peer_addr)? {
            let Some(family) = rustbgpd_policy::RouteFamily::from_afi_safi(afi, safi) else {
                continue;
            };
            let support = family.export_next_hop_support();
            let hit = match support {
                rustbgpd_policy::ExportNextHopSupport::Allowed => None,
                rustbgpd_policy::ExportNextHopSupport::Refused => {
                    export.set_next_hop_reaching(family)
                }
                rustbgpd_policy::ExportNextHopSupport::ExplicitOnly => {
                    export.set_next_hop_self_reaching(family)
                }
            };
            if let Some((policy, term)) = hit {
                let policy = policy.map_or_else(
                    || "inline export_policy".to_string(),
                    |name| format!("export policy {name:?}"),
                );
                let family_label =
                    rustbgpd_wire::family_label(afi, safi).unwrap_or(family.as_str());
                let reason = match support {
                    rustbgpd_policy::ExportNextHopSupport::Refused => format!(
                        "{}: {policy} ({term}) can apply set_next_hop to {family_label} routes; a \
                         labeled-unicast, L3VPN or EVPN route keeps its received labels or VNIs, \
                         which are valid only at the received next hop (RFC 8277 §3.2.2, \
                         RFC 7432 §7, RFC 8365 §5.1.3), so set_next_hop is refused for \
                         ipv4_labeled_unicast, ipv6_labeled_unicast, l3vpn_ipv4_unicast, \
                         l3vpn_ipv6_unicast and l2vpn_evpn. Bind the policy only to unicast \
                         peers, or in .rpol guard the action with `route.family == ipv4-unicast` \
                         or `route.family == ipv6-unicast`",
                        binding(),
                    ),
                    rustbgpd_policy::ExportNextHopSupport::ExplicitOnly => format!(
                        "{}: {policy} ({term}) can apply set_next_hop = \"self\" to {family_label} \
                         routes; next-hop self is not resolved on export for rtc, linkstate or \
                         linkstate_vpn (use an explicit IP address if you intend to override the \
                         next hop). Bind the policy only to unicast peers, or in .rpol guard the \
                         action with `route.family == ipv4-unicast` or \
                         `route.family == ipv6-unicast`",
                        binding(),
                    ),
                    rustbgpd_policy::ExportNextHopSupport::Allowed => unreachable!(),
                };
                return Err(ConfigError::InvalidPolicyEntry { reason });
            }
        }
        Ok(())
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one linear inheritance resolution (global, group, neighbor, implicit tails); splitting would hide the precedence order"
    )]
    fn effective_policy_for_neighbor_with_store(
        &self,
        neighbor: &Neighbor,
        group: Option<&PeerGroupConfig>,
        external_pinned: bool,
        store: &mut SetStore,
        import_only: bool,
    ) -> Result<EffectivePolicyChains, ConfigError> {
        #[cfg(test)]
        POLICY_RESOLUTIONS.with(|count| count.set(count.get() + 1));
        // Live validation still resolves both global references up front.
        let (global_import, global_export) = if import_only {
            (None, None)
        } else {
            (
                self.import_chain_with_store(store)?,
                self.export_chain_with_store(store)?,
            )
        };
        let group_import = if let Some(group) = group {
            if group.import_policy_chain.is_empty() {
                let policy = parse_policy(
                    &group.import_policy,
                    &self.policy.neighbor_sets,
                    &self.peer_groups,
                )?;

                policy.map(|p| PolicyChain::new(vec![p]))
            } else {
                resolve_chain_with_store(
                    &group.import_policy_chain,
                    &self.policy.definitions,
                    &self.policy.rpol,
                    &self.policy.dataset_bindings,
                    &self.policy.neighbor_sets,
                    &self.peer_groups,
                    ChainDirection::Import,
                    self.global.asn,
                    store,
                )?
            }
        } else {
            None
        };
        let group_export = if let Some(group) = group.filter(|_| !import_only) {
            if group.export_policy_chain.is_empty() {
                parse_policy(
                    &group.export_policy,
                    &self.policy.neighbor_sets,
                    &self.peer_groups,
                )?
                .map(|p| PolicyChain::new(vec![p]))
            } else {
                resolve_chain_with_store(
                    &group.export_policy_chain,
                    &self.policy.definitions,
                    &self.policy.rpol,
                    &self.policy.dataset_bindings,
                    &self.policy.neighbor_sets,
                    &self.peer_groups,
                    ChainDirection::Export,
                    self.global.asn,
                    store,
                )?
            }
        } else {
            None
        };

        let import = if neighbor.import_policy_chain.is_empty() {
            if neighbor.import_policy.is_empty() {
                group_import
            } else {
                let policy = parse_policy(
                    &neighbor.import_policy,
                    &self.policy.neighbor_sets,
                    &self.peer_groups,
                )?;
                policy.map(|p| PolicyChain::new(vec![p]))
            }
        } else {
            resolve_chain_with_store(
                &neighbor.import_policy_chain,
                &self.policy.definitions,
                &self.policy.rpol,
                &self.policy.dataset_bindings,
                &self.policy.neighbor_sets,
                &self.peer_groups,
                ChainDirection::Import,
                self.global.asn,
                store,
            )?
        };
        let import = if import_only && import.is_none() {
            self.import_chain_with_store(store)?
        } else {
            import.or(global_import)
        };
        let export = if neighbor.export_policy_chain.is_empty() {
            if neighbor.export_policy.is_empty() {
                group_export
            } else {
                parse_policy(
                    &neighbor.export_policy,
                    &self.policy.neighbor_sets,
                    &self.peer_groups,
                )?
                .map(|p| PolicyChain::new(vec![p]))
            }
        } else {
            resolve_chain_with_store(
                &neighbor.export_policy_chain,
                &self.policy.definitions,
                &self.policy.rpol,
                &self.policy.dataset_bindings,
                &self.policy.neighbor_sets,
                &self.peer_groups,
                ChainDirection::Export,
                self.global.asn,
                store,
            )?
        }
        .or(global_export);

        // ADR-0112 explicit-policy provenance, decided HERE — before the
        // implicit tails below can manufacture a chain. Every source that
        // counts as operator provenance (neighbor named, neighbor inline,
        // group named, group inline, global named) is the only thing that can
        // have produced a `Some` at this point: `parse_policy` returns `None`
        // for an empty inline policy and `resolve_chain` returns `None` for an
        // empty name list, so an empty field that fell through to the next
        // level never counts. A permit-all chain still counts — RFC 8212 wants
        // a deliberate policy, not a particular filtering strategy.
        let (import_explicit, export_explicit) = self.explicit_policy_in(neighbor, group);
        let export_explicit = !import_only && export_explicit;
        debug_assert_eq!(
            (import_explicit, export_explicit),
            (import.is_some(), export.is_some()),
            "presence read from configuration matches the resolved chains"
        );

        // RFC 8326 §4 / RFC 7999 receiver behavior: append implicit rules to
        // the end of the EBGP import chain when the corresponding honor knob
        // is on. Running LAST guarantees the implicit modification wins over
        // earlier operator policy modifications. Operator denies still
        // short-circuit.
        //
        // FUTURE: when confederation support lands, `external` must know
        // about confederation sub-AS topology rather than compare
        // `remote_asn` with `global.asn`. Tracked in ROADMAP under
        // "RFC 8326 confederation gating".
        //
        // ADR-0112 external classification, the one input to both these
        // rules and the RFC 8212 deny below. `remote_asn = 0` is the
        // accept-any dynamic sentinel, never AS 0 and never a real iBGP match,
        // so it is always external; `external_pinned` keeps a session that was
        // accepted through such a range external after OPEN overwrote the
        // sentinel with a learned ASN.
        let external = external_pinned
            || self.rfc8212_external_asn(neighbor.remote_asn.resolve(self.global.asn));
        let import =
            if (self.global.honor_graceful_shutdown || self.global.honor_blackhole) && external {
                let mut chain = import.unwrap_or_default();
                if self.global.honor_graceful_shutdown {
                    chain
                        .policies
                        .push(NamedPolicy::honor_tail(Self::build_implicit_gshut_policy()));
                }
                if self.global.honor_blackhole {
                    chain.policies.push(NamedPolicy::honor_tail(
                        Self::build_implicit_blackhole_policy(),
                    ));
                }
                Some(chain)
            } else {
                import
            };

        let enforced = self.rfc8212_posture().policy_effective && external;
        // Substituting the whole direction (rather than prepending) keeps the
        // reserved deny unambiguous: nothing an operator can name or configure
        // is left in a denied direction, and the implicit GSHUT/BLACKHOLE
        // import tails cannot make a missing import policy look satisfied.
        let import = if enforced && !import_explicit {
            Some(reserved_rfc8212_deny_chain(RFC8212_MISSING_IMPORT_POLICY))
        } else {
            import
        };
        let export = if enforced && !export_explicit {
            Some(reserved_rfc8212_deny_chain(RFC8212_MISSING_EXPORT_POLICY))
        } else {
            export
        };

        for (direction, chain) in [("import", &import), ("export", &export)] {
            let mut budget = rustbgpd_policy::compile::ChainNodeBudget::default();
            for named in chain.iter().flat_map(|chain| &chain.policies) {
                budget.add_named(named, store).map_err(|reason| {
                    ConfigError::PolicyChainTooLarge {
                        reason: format!(
                            "neighbor {} effective {direction} chain: {reason}",
                            neighbor.address
                        ),
                    }
                })?;
            }
        }

        Ok(EffectivePolicyChains {
            import,
            export,
            import_explicit,
            export_explicit,
            external,
        })
    }

    /// Whether an operator policy is configured in each direction (import,
    /// export): on the neighbor, its peer group, or globally, read from the
    /// configuration without compiling a chain. A non-empty chain or inline
    /// policy always resolves to a chain, so this is the ADR-0112 explicit
    /// provenance the resolved chains report.
    pub(crate) fn explicit_policy_presence(
        &self,
        neighbor: &Neighbor,
    ) -> Result<(bool, bool), ConfigError> {
        let group = self.peer_group_for_neighbor(neighbor)?;
        Ok(self.explicit_policy_in(neighbor, group))
    }

    fn explicit_policy_in(
        &self,
        neighbor: &Neighbor,
        group: Option<&PeerGroupConfig>,
    ) -> (bool, bool) {
        let import = !neighbor.import_policy_chain.is_empty()
            || !neighbor.import_policy.is_empty()
            || group.is_some_and(|group| {
                !group.import_policy_chain.is_empty() || !group.import_policy.is_empty()
            })
            || !self.policy.import_chain.is_empty();
        let export = !neighbor.export_policy_chain.is_empty()
            || !neighbor.export_policy.is_empty()
            || group.is_some_and(|group| {
                !group.export_policy_chain.is_empty() || !group.export_policy.is_empty()
            })
            || !self.policy.export_chain.is_empty();
        (import, export)
    }

    pub(super) fn resolved_families(
        neighbor: &Neighbor,
        group: Option<&PeerGroupConfig>,
        peer_addr: IpAddr,
    ) -> Result<Vec<(Afi, Safi)>, ConfigError> {
        if !neighbor.families.is_empty() {
            return parse_families(&neighbor.families)
                .map_err(|reason| family_config_error(neighbor.label(), "families", reason));
        }
        Self::group_families_for_address(group, peer_addr)
            .map_err(|reason| family_config_error(peer_group_record(neighbor), "families", reason))
    }

    pub(super) fn group_families_for_address(
        group: Option<&PeerGroupConfig>,
        peer_addr: IpAddr,
    ) -> Result<Vec<(Afi, Safi)>, String> {
        if let Some(group) = group
            && !group.families.is_empty()
        {
            return parse_families(&group.families);
        }

        let mut f = vec![(Afi::Ipv4, Safi::Unicast)];
        if peer_addr.is_ipv6() {
            f.push((Afi::Ipv6, Safi::Unicast));
        }
        Ok(f)
    }

    pub(super) fn resolved_required_families(
        neighbor: &Neighbor,
        group: Option<&PeerGroupConfig>,
    ) -> Result<Vec<(Afi, Safi)>, ConfigError> {
        if !neighbor.required_families.is_empty() {
            return parse_families(&neighbor.required_families).map_err(|reason| {
                family_config_error(neighbor.label(), "required_families", reason)
            });
        }
        group
            .filter(|group| !group.required_families.is_empty())
            .map_or_else(
                || Ok(Vec::new()),
                |group| {
                    parse_families(&group.required_families).map_err(|reason| {
                        family_config_error(
                            peer_group_record(neighbor),
                            "required_families",
                            reason,
                        )
                    })
                },
            )
    }

    fn resolved_remove_private_as(
        neighbor: &Neighbor,
        group: Option<&PeerGroupConfig>,
    ) -> RemovePrivateAs {
        match neighbor
            .remove_private_as
            .as_deref()
            .or_else(|| group.and_then(|g| g.remove_private_as.as_deref()))
        {
            Some("remove") => RemovePrivateAs::Remove,
            Some("all") => RemovePrivateAs::All,
            Some("replace") => RemovePrivateAs::Replace,
            _ => RemovePrivateAs::Disabled,
        }
    }

    fn resolved_add_path(
        neighbor: &Neighbor,
        group: Option<&PeerGroupConfig>,
    ) -> Option<AddPathConfig> {
        neighbor
            .add_path
            .clone()
            .or_else(|| group.and_then(|g| g.add_path.clone()))
    }

    fn resolved_role(
        neighbor: &Neighbor,
        group: Option<&PeerGroupConfig>,
    ) -> Option<rustbgpd_wire::BgpRole> {
        neighbor
            .role
            .or_else(|| group.and_then(|g| g.role))
            .map(BgpRoleConfig::to_wire)
    }

    pub(crate) fn resolve_neighbor(
        &self,
        neighbor: &Neighbor,
    ) -> Result<ResolvedNeighbor, ConfigError> {
        self.resolve_neighbor_pinned(neighbor, false)
    }

    /// Resolve a neighbor that a config transaction adds or replaces. An undo
    /// accepts a missing link-local interface as a start with the same config
    /// does; a forward change does not.
    pub(crate) fn resolve_transaction_neighbor(
        &self,
        neighbor: &Neighbor,
        undo: bool,
    ) -> Result<ResolvedNeighbor, ConfigError> {
        let scope_mode = if undo {
            LinkLocalScopeMode::DeferMissing
        } else {
            LinkLocalScopeMode::Strict
        };
        self.resolve_neighbor_pinned_with_store(
            neighbor,
            false,
            Some(&mut SetStore::new()),
            scope_mode,
        )
    }

    /// [`Self::resolve_neighbor`] with the ADR-0112 external classification
    /// pinned on — see [`Self::effective_policy_for_neighbor`] for when that
    /// is required.
    pub(crate) fn resolve_neighbor_pinned(
        &self,
        neighbor: &Neighbor,
        external_pinned: bool,
    ) -> Result<ResolvedNeighbor, ConfigError> {
        let mut store = SetStore::new();
        self.resolve_neighbor_pinned_with_store(
            neighbor,
            external_pinned,
            Some(&mut store),
            LinkLocalScopeMode::Strict,
        )
    }

    /// Configuration comparison only: the placeholder scope must never be
    /// installed in a transport. Interface names remain part of peer identity.
    pub(super) fn resolve_neighbor_for_comparison(
        &self,
        neighbor: &Neighbor,
        store: &mut SetStore,
    ) -> Result<ResolvedNeighbor, ConfigError> {
        self.resolve_neighbor_pinned_with_store(
            neighbor,
            false,
            Some(store),
            LinkLocalScopeMode::Retain(Some(0)),
        )
    }

    /// Project fields for a `HotUpdatePeer` payload only. A hot update never
    /// installs socket identity; do not expose the comparison scope to it.
    pub(crate) fn resolve_neighbor_hot_fields(
        &self,
        neighbor: &Neighbor,
    ) -> Result<ResolvedNeighbor, ConfigError> {
        let mut resolved = self.resolve_neighbor_for_comparison(neighbor, &mut SetStore::new())?;
        resolved.transport_config.peer_scope_id = None;
        Ok(resolved)
    }

    /// Hot updates retain the existing transport's accepted interface scope
    /// (including `None` when a startup-deferred link-local interface is still
    /// absent); additions and replacements must use the normal, checked
    /// resolver.
    pub(crate) fn resolve_neighbor_for_hot_update(
        &self,
        neighbor: &Neighbor,
        accepted: &TransportConfig,
    ) -> Result<ResolvedNeighbor, ConfigError> {
        if neighbor.address.parse::<IpAddr>().ok() != Some(accepted.remote_addr.ip())
            || neighbor.interface != accepted.peer_interface
            || neighbor.vrf() != accepted.vrf
        {
            return Err(ConfigError::InvalidNeighborConfig {
                address: neighbor.label(),
                field: "interface".to_string(),
                reason: "hot update does not match the accepted peer identity".to_string(),
            });
        }
        self.resolve_neighbor_pinned_with_store(
            neighbor,
            false,
            Some(&mut SetStore::new()),
            LinkLocalScopeMode::Retain(accepted.peer_scope_id),
        )
    }

    /// With no `store`, no policy is compiled: the result carries the
    /// neighbor's settings and RFC 8212 classification but no chains, for a
    /// report that needs only [`Self::explicit_policy_presence`].
    pub(super) fn resolve_neighbor_pinned_with_store(
        &self,
        neighbor: &Neighbor,
        external_pinned: bool,
        store: Option<&mut SetStore>,
        scope_mode: LinkLocalScopeMode,
    ) -> Result<ResolvedNeighbor, ConfigError> {
        let (mut resolved, selector) =
            self.resolve_before_orr(neighbor, external_pinned, store, scope_mode)?;
        if let Some(selector) = selector {
            let vantage = match selector {
                OrrVantage::PeerAddress => resolved.transport_config.remote_addr.ip(),
                OrrVantage::Address(addr) => addr,
            };
            validate_orr_vantage_address(vantage, &self.global.router_id, &neighbor.address)
                .map_err(|reason| ConfigError::InvalidOrrVantage { reason })?;
            resolved.transport_config.orr_vantage = Some(vantage);
        }
        Ok(resolved)
    }

    // A dynamic range has an ORR selector but no peer address yet. Only
    // comparison may use this projection without resolving the selector.
    #[expect(
        clippy::too_many_lines,
        reason = "neighbor resolution centralizes inheritance, validation, and transport projection"
    )]
    fn resolve_before_orr(
        &self,
        neighbor: &Neighbor,
        external_pinned: bool,
        store: Option<&mut SetStore>,
        scope_mode: LinkLocalScopeMode,
    ) -> Result<(ResolvedNeighbor, Option<OrrVantage>), ConfigError> {
        let router_id: Ipv4Addr = self
            .global
            .router_id
            .parse()
            .expect("validated in Config::load");
        let peer_addr: IpAddr = neighbor.address.parse().expect("validated in Config::load");
        let group = self.peer_group_for_neighbor(neighbor)?;
        let llgr_stale_time = neighbor
            .llgr_stale_time
            .or_else(|| group.and_then(|g| g.llgr_stale_time))
            .unwrap_or(0);
        let families = Self::resolved_families(neighbor, group, peer_addr)?;
        let add_path = Self::resolved_add_path(neighbor, group);

        let configured_local_asn = neighbor
            .local_asn
            .or_else(|| group.and_then(|g| g.local_asn));
        let configured_local_asn_mode = if configured_local_asn.is_some() {
            let mode = neighbor
                .local_asn_mode
                .as_deref()
                .or_else(|| group.and_then(|g| g.local_asn_mode.as_deref()))
                .map(|raw| super::validation::parse_local_asn_mode(&neighbor.label(), raw))
                .transpose()?
                .unwrap_or_default();
            Some(mode)
        } else {
            None
        };
        let effective_local_asn = configured_local_asn.unwrap_or(self.global.asn);
        let mut peer = PeerConfig::new(
            effective_local_asn,
            neighbor.remote_asn.resolve(self.global.asn),
            router_id,
        );
        peer.global_asn = self.global.asn;
        peer.local_asn_mode = configured_local_asn_mode.unwrap_or_default();
        peer.remote_asn_external = neighbor.remote_asn.is_external();
        peer.hold_time = neighbor
            .hold_time
            .or_else(|| group.and_then(|g| g.hold_time))
            .unwrap_or(DEFAULT_HOLD_TIME);
        peer.min_hold_time = neighbor
            .min_hold_time
            .or_else(|| group.and_then(|g| g.min_hold_time));
        // RFC 9687 §6 default: greater of 8 minutes or 2× hold time.
        peer.send_hold_time = neighbor
            .send_hold_time
            .or_else(|| group.and_then(|g| g.send_hold_time))
            .unwrap_or_else(|| rustbgpd_fsm::default_send_hold_time(peer.hold_time));
        peer.families = families;
        peer.required_families = Self::resolved_required_families(neighbor, group)?;
        peer.graceful_restart = neighbor
            .graceful_restart
            .or_else(|| group.and_then(|g| g.graceful_restart))
            .unwrap_or(true);
        peer.gr_restart_time = neighbor
            .gr_restart_time
            .or_else(|| group.and_then(|g| g.gr_restart_time))
            .unwrap_or(120);
        peer.llgr_stale_time = llgr_stale_time;
        peer.add_path_receive = add_path.as_ref().is_some_and(|c| c.receive);
        peer.add_path_send = add_path.as_ref().is_some_and(|c| c.send);
        peer.add_path_send_max = add_path.as_ref().and_then(|c| c.send_max).unwrap_or(0);
        peer.paths_limit_receive_max = add_path.as_ref().and_then(|c| c.receive_max).unwrap_or(0);
        peer.local_role = Self::resolved_role(neighbor, group);
        peer.strict_role = neighbor
            .strict_role
            .or_else(|| group.and_then(|g| g.strict_role))
            .unwrap_or(false);
        peer.prefix_orf_receive = neighbor
            .prefix_orf_receive
            .or_else(|| group.and_then(|g| g.prefix_orf_receive))
            .unwrap_or(false);
        peer.disable_ipv4_unicast = neighbor
            .disable_ipv4_unicast
            .or_else(|| group.and_then(|g| g.disable_ipv4_unicast))
            .unwrap_or(false);
        peer.link_local_next_hop = neighbor
            .link_local_next_hop
            .or_else(|| group.and_then(|g| g.link_local_next_hop))
            .unwrap_or(false);

        let session_options = Self::resolved_session_options(neighbor, group);
        peer.passive = session_options.passive == Some(true);
        peer.connect_retry_secs = (session_options.connect_retry_time)
            .unwrap_or(DEFAULT_CONNECT_RETRY_TIME)
            .into();
        let port = session_options.remote_port.unwrap_or(DIAL_PORT);
        let (remote_addr, peer_interface, peer_scope_id) = if let (
            IpAddr::V6(v6),
            Some(interface),
        ) =
            (peer_addr, neighbor.interface.as_ref())
        {
            let scope_id = if v6.is_unicast_link_local() {
                match scope_mode {
                    LinkLocalScopeMode::Retain(scope) => scope,
                    LinkLocalScopeMode::Strict => {
                        Some(Self::interface_index(interface).map_err(|err| {
                            ConfigError::InvalidNeighborConfig {
                                address: neighbor.label(),
                                field: "interface".to_string(),
                                reason: err,
                            }
                        })?)
                    }
                    LinkLocalScopeMode::DeferMissing => match Self::interface_index(interface) {
                        Ok(scope) => Some(scope),
                        Err(err) => {
                            tracing::warn!(
                                peer = %neighbor.label(),
                                interface = %interface,
                                error = %err,
                                "link-local neighbor interface is not present; deferring until it appears"
                            );
                            None
                        }
                    },
                }
            } else {
                Some(Self::interface_index(interface).map_err(|err| {
                    ConfigError::InvalidNeighborConfig {
                        address: neighbor.label(),
                        field: "interface".to_string(),
                        reason: err,
                    }
                })?)
            };
            (
                SocketAddr::V6(SocketAddrV6::new(v6, port, 0, scope_id.unwrap_or(0))),
                Some(interface.clone()),
                scope_id,
            )
        } else {
            (SocketAddr::new(peer_addr, port), None, None)
        };
        let mut transport = TransportConfig::new(peer, remote_addr);
        let bmp_monitor = |view: BmpMonitorView| {
            self.bmp.as_ref().is_some_and(|bmp| {
                bmp.collectors
                    .iter()
                    .any(|collector| collector.monitor.contains(&view))
            })
        };
        transport.bmp_rib_in_pre = bmp_monitor(BmpMonitorView::RibInPre);
        transport.bmp_rib_in_post = bmp_monitor(BmpMonitorView::RibInPost);
        transport.bmp_rib_out = bmp_monitor(BmpMonitorView::RibOutPost);
        transport.local_forwarding_state =
            Some(rustbgpd_transport::ForwardingStateSource::Configured(
                self.kernel_families_of(neighbor.vrf_name()),
            ));
        let configured_local_address = neighbor
            .local_address
            .as_ref()
            .or_else(|| group.and_then(|g| g.local_address.as_ref()))
            .map(|s| s.parse::<IpAddr>().expect("validated in Config::load"));
        transport.local_address = configured_local_address
            .or_else(|| self.active_source_in(neighbor.vrf_name(), peer_addr));
        transport.session_options = session_options;
        transport.peer_interface = peer_interface;
        transport.vrf = neighbor.vrf();
        transport.vrf_device = self.vrf_device(neighbor.vrf_name());
        transport.peer_scope_id = peer_scope_id;
        transport.max_prefixes = neighbor
            .max_prefixes
            .or_else(|| group.and_then(|g| g.max_prefixes));
        transport.max_prefixes_ipv4 = neighbor
            .max_prefixes_ipv4_unicast
            .or_else(|| group.and_then(|g| g.max_prefixes_ipv4_unicast));
        transport.max_prefixes_ipv6 = neighbor
            .max_prefixes_ipv6_unicast
            .or_else(|| group.and_then(|g| g.max_prefixes_ipv6_unicast));
        transport.max_prefixes_received_ipv4 = neighbor
            .max_prefixes_received_ipv4_unicast
            .or_else(|| group.and_then(|g| g.max_prefixes_received_ipv4_unicast));
        transport.max_prefixes_received_ipv6 = neighbor
            .max_prefixes_received_ipv6_unicast
            .or_else(|| group.and_then(|g| g.max_prefixes_received_ipv6_unicast));
        // Indexed by `PrefixLimitFamily`, in `PrefixLimitFamily::ALL` order.
        transport.max_prefixes_family = rustbgpd_transport::FamilyPrefixLimits([
            neighbor
                .max_prefixes_l3vpn_ipv4_unicast
                .or_else(|| group.and_then(|g| g.max_prefixes_l3vpn_ipv4_unicast)),
            neighbor
                .max_prefixes_l3vpn_ipv6_unicast
                .or_else(|| group.and_then(|g| g.max_prefixes_l3vpn_ipv6_unicast)),
            neighbor
                .max_prefixes_ipv4_labeled_unicast
                .or_else(|| group.and_then(|g| g.max_prefixes_ipv4_labeled_unicast)),
            neighbor
                .max_prefixes_ipv6_labeled_unicast
                .or_else(|| group.and_then(|g| g.max_prefixes_ipv6_labeled_unicast)),
            neighbor
                .max_prefixes_l2vpn_evpn
                .or_else(|| group.and_then(|g| g.max_prefixes_l2vpn_evpn)),
            neighbor
                .max_prefixes_ipv4_flowspec
                .or_else(|| group.and_then(|g| g.max_prefixes_ipv4_flowspec)),
            neighbor
                .max_prefixes_ipv6_flowspec
                .or_else(|| group.and_then(|g| g.max_prefixes_ipv6_flowspec)),
            neighbor
                .max_prefixes_rtc
                .or_else(|| group.and_then(|g| g.max_prefixes_rtc)),
            neighbor
                .max_prefixes_linkstate
                .or_else(|| group.and_then(|g| g.max_prefixes_linkstate)),
            neighbor
                .max_prefixes_linkstate_vpn
                .or_else(|| group.and_then(|g| g.max_prefixes_linkstate_vpn)),
        ]);
        // Spelling and cross-field rules are enforced in `Config::validate`;
        // an unparseable value cannot reach a loaded configuration.
        transport.max_prefix_action = neighbor
            .max_prefix_action
            .as_deref()
            .or_else(|| group.and_then(|g| g.max_prefix_action.as_deref()))
            .and_then(MaxPrefixAction::parse)
            .unwrap_or_default();
        transport.max_prefix_warning_percent = neighbor
            .max_prefix_warning_percent
            .or_else(|| group.and_then(|g| g.max_prefix_warning_percent));
        transport.peer_group.clone_from(&neighbor.peer_group);
        transport.md5_password = neighbor
            .md5_password
            .clone()
            .or_else(|| group.and_then(|g| g.md5_password.clone()))
            .map(Into::into);
        transport.tcp_ao = neighbor.tcp_ao.as_ref().map(transport_tcp_ao_keyring);
        transport.tcp_mss = neighbor.tcp_mss.or_else(|| group.and_then(|g| g.tcp_mss));
        let ttl_security = neighbor
            .ttl_security
            .or_else(|| group.and_then(|g| g.ttl_security))
            .unwrap_or(false);
        transport.ttl_security_hops = ttl_security.then(|| {
            neighbor
                .ttl_security_hops
                .or_else(|| group.and_then(|g| g.ttl_security_hops))
                .unwrap_or(std::num::NonZeroU8::MIN)
        });
        transport.local_ipv6_nexthop = neighbor
            .local_ipv6_nexthop
            .as_ref()
            .or_else(|| group.and_then(|g| g.local_ipv6_nexthop.as_ref()))
            .map(|s| s.parse::<Ipv6Addr>().expect("validated in Config::load"));
        transport.gr_stale_routes_time = neighbor
            .gr_stale_routes_time
            .or_else(|| group.and_then(|g| g.gr_stale_routes_time))
            .unwrap_or(360);
        transport.gr_peer_restart_time_max = neighbor
            .gr_peer_restart_time_max
            .or_else(|| group.and_then(|g| g.gr_peer_restart_time_max))
            .unwrap_or(4095);
        transport.gr_eor_grace_time = neighbor
            .gr_eor_grace_time
            .or_else(|| group.and_then(|g| g.gr_eor_grace_time))
            .unwrap_or(0);
        transport.llgr_stale_time = llgr_stale_time;
        transport.route_server_client = neighbor
            .route_server_client
            .or_else(|| group.and_then(|g| g.route_server_client))
            .unwrap_or(false);
        transport.send_non_transitive_extended_communities = neighbor
            .send_non_transitive_extended_communities
            .or_else(|| group.and_then(|g| g.send_non_transitive_extended_communities))
            .unwrap_or(false);
        transport.per_client_best = neighbor
            .per_client_best
            .or_else(|| group.and_then(|g| g.per_client_best))
            .unwrap_or(false);
        // ADR-0107: strict-peer NEXT_HOP ownership for route-server
        // clients; the single shipped mode resolves to a bool here.
        transport.next_hop_ownership_strict_peer = matches!(
            neighbor
                .next_hop_ownership
                .or_else(|| group.and_then(|g| g.next_hop_ownership)),
            Some(NextHopOwnershipConfig::StrictPeer)
        );
        transport.slow_peer_threshold_pct = neighbor
            .slow_peer_threshold_pct
            .or_else(|| group.and_then(|g| g.slow_peer_threshold_pct))
            .unwrap_or(rustbgpd_transport::DEFAULT_SLOW_PEER_THRESHOLD_PCT);
        transport.slow_peer_duration = neighbor
            .slow_peer_duration
            .or_else(|| group.and_then(|g| g.slow_peer_duration))
            .unwrap_or(rustbgpd_transport::DEFAULT_SLOW_PEER_DURATION_SECS);
        transport.slow_peer_isolation = neighbor
            .slow_peer_isolation
            .or_else(|| group.and_then(|g| g.slow_peer_isolation))
            .unwrap_or(false);
        transport.fast_external_failover = neighbor
            .fast_external_failover
            .or_else(|| group.and_then(|g| g.fast_external_failover))
            .or(self.global.fast_external_failover)
            .unwrap_or(true);
        // RFC 1997 egress enforcement defaults to on, except for
        // route-server clients (transparent pass-through unless the
        // operator opts in explicitly).
        transport.interpret_rfc1997 = neighbor
            .interpret_rfc1997
            .or_else(|| group.and_then(|g| g.interpret_rfc1997))
            .unwrap_or(!transport.route_server_client);
        transport.accept_origin_validation_state = neighbor
            .accept_origin_validation_state
            .or_else(|| group.and_then(|g| g.accept_origin_validation_state))
            .unwrap_or(false);
        transport.retain_pre_policy = neighbor
            .retain_pre_policy
            .or_else(|| group.and_then(|g| g.retain_pre_policy))
            .unwrap_or(false);
        // RFC 7947 §2.3.2 control communities default on for
        // route-server clients (the standard IXP posture) and off for
        // everyone else; set explicitly to override either default.
        // Safe to default on since the route-granular emit-time filter
        // (ADR-0101 Decision 3): enabled sessions stay in shared
        // update-groups, and only routes actually carrying a
        // control-form community pay per-target divergence at emit.
        transport.rs_control_communities = neighbor
            .rs_control_communities
            .or_else(|| group.and_then(|g| g.rs_control_communities))
            .unwrap_or(transport.route_server_client);
        transport.route_reflector_client = neighbor
            .route_reflector_client
            .or_else(|| group.and_then(|g| g.route_reflector_client))
            .unwrap_or(false);
        let selector = neighbor
            .orr_vantage
            .as_deref()
            .or_else(|| group.and_then(|g| g.orr_vantage.as_deref()))
            .map(parse_orr_vantage)
            .transpose()
            .map_err(|reason| ConfigError::InvalidOrrVantage {
                reason: format!("neighbor {}: {reason}", neighbor.address),
            })?;
        transport.remove_private_as = Self::resolved_remove_private_as(neighbor, group);
        transport.discard_path_attributes = neighbor
            .discard_path_attributes
            .as_ref()
            .or_else(|| group.and_then(|group| group.discard_path_attributes.as_ref()))
            .map_or_else(
                || std::sync::Arc::from([]),
                |codes| std::sync::Arc::from(codes.iter().copied().collect::<Vec<_>>()),
            );
        transport.max_as_path_length = self.global.max_as_path_length;
        // ADR-0073: this is the second transport-construction path (the
        // resolved-neighbor one used by snapshot-sync gRPC peer adds);
        // it must thread the explain knobs just like
        // PeerManager::build_transport_config, or a gRPC-added peer
        // silently gets the `TransportConfig::new` defaults regardless
        // of `[policy.explain]`.
        transport.explain_enabled = self.policy.explain.enabled;
        transport.explain_cache_size = self.policy.explain.cache_size;
        // LAN-472: same threading hazard for the rejected-route
        // retention knobs — both construction paths must see them.
        transport.reject_retention_enabled = self.policy.reject_retention.enabled;
        transport.reject_retention_capacity = self.policy.reject_retention.capacity;
        transport.local_revalidation = self
            .rpki
            .as_ref()
            .is_some_and(|rpki| rpki.local_revalidation);

        let policy = match store {
            Some(store) => self.effective_policy_for_neighbor_with_store(
                neighbor,
                group,
                external_pinned,
                store,
                false,
            )?,
            None => EffectivePolicyChains {
                import: None,
                export: None,
                import_explicit: false,
                export_explicit: false,
                external: external_pinned
                    || self.rfc8212_external_asn(neighbor.remote_asn.resolve(self.global.asn)),
            },
        };

        let admin_down = neighbor.effective_admin_down(group).then(|| {
            neighbor
                .admin_down_reason
                .clone()
                .or_else(|| group.and_then(|group| group.admin_down_reason.clone()))
                .unwrap_or_default()
        });

        let resolved = ResolvedNeighbor {
            transport_config: transport,
            local_address: configured_local_address,
            local_asn: configured_local_asn,
            local_asn_mode: configured_local_asn_mode,
            admin_down,
            max_prefix_restart_seconds: neighbor
                .max_prefix_restart_seconds
                .or_else(|| group.and_then(|group| group.max_prefix_restart_seconds))
                .map(std::num::NonZeroU32::get),
            label: neighbor
                .description
                .clone()
                .unwrap_or_else(|| neighbor.address.clone()),
            import_policy: policy.import,
            export_policy: policy.export,
            peer_group: neighbor.peer_group.clone(),
            rfc8212_external: policy.external,
        };
        Ok((resolved, selector))
    }

    /// Resolve a dynamic neighbor config from a peer group.
    /// Builds a synthetic `Neighbor` inheriting all settings from the group.
    ///
    /// `remote_asn` is the accepting range's configured value at accept time —
    /// including the `0` accept-any sentinel, which classifies the child as
    /// external per ADR-0112. A caller that instead passes the ASN learned from
    /// OPEN must set `external_pinned` from the session's pinned
    /// classification, or a wildcard-accepted child could be re-resolved as
    /// iBGP mid-session.
    fn synthetic_dynamic_neighbor(
        addr: IpAddr,
        remote_asn: u32,
        description: &str,
        peer_group_name: &str,
    ) -> Neighbor {
        Neighbor {
            admin_down: None,
            admin_down_reason: None,
            tcp_mss: None,
            min_hold_time: None,
            address: addr.to_string(),
            interface: None,
            vrf: None,
            remote_asn: super::RemoteAsn::Asn(remote_asn),
            description: Some(description.to_string()),
            peer_group: Some(peer_group_name.to_string()),
            hold_time: None,
            send_hold_time: None,
            slow_peer_threshold_pct: None,
            slow_peer_duration: None,
            slow_peer_isolation: None,
            fast_external_failover: None,
            max_prefixes: None,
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
            max_prefix_restart_seconds: None,
            md5_password: None,
            tcp_ao: None,
            bfd: None,
            ttl_security: None,
            ttl_security_hops: None,
            families: Vec::new(),
            required_families: Vec::new(),
            graceful_restart: None,
            gr_restart_time: None,
            gr_peer_restart_time_max: None,
            gr_stale_routes_time: None,
            gr_eor_grace_time: None,
            llgr_stale_time: None,
            local_address: None,
            local_asn: None,
            local_asn_mode: None,
            allow_own_as: None,
            as_override: None,
            remote_port: None,
            passive: None,
            connect_retry_time: None,
            local_ipv6_nexthop: None,
            route_reflector_client: None,
            orr_vantage: None,
            route_server_client: None,
            send_non_transitive_extended_communities: None,
            per_client_best: None,
            next_hop_ownership: None,
            interpret_rfc1997: None,
            accept_origin_validation_state: None,
            retain_pre_policy: None,
            rs_control_communities: None,
            role: None,
            strict_role: None,
            prefix_orf_receive: None,
            disable_ipv4_unicast: None,
            link_local_next_hop: None,
            remove_private_as: None,
            discard_path_attributes: None,
            add_path: None,
            log_level: None,
            import_policy: Vec::new(),
            export_policy: Vec::new(),
            import_policy_chain: Vec::new(),
            export_policy_chain: Vec::new(),
            conditional_advertisements: Vec::new(),
            route_flap_dampening: None,
        }
    }

    pub(crate) fn resolve_dynamic_neighbor(
        &self,
        addr: IpAddr,
        remote_asn: u32,
        description: &str,
        group: &PeerGroupConfig,
        peer_group_name: &str,
        external_pinned: bool,
    ) -> Result<ResolvedNeighbor, ConfigError> {
        let neighbor = Self::dynamic_member(addr, remote_asn, description, group, peer_group_name);
        self.resolve_neighbor_pinned(&neighbor, external_pinned)
    }

    /// Resolve only the accepting group's settings at this member's address.
    /// The policy walk owns chain compilation and its shared set store.
    pub(crate) fn dynamic_member_transport(
        &self,
        addr: IpAddr,
        remote_asn: u32,
        group_name: &str,
    ) -> Option<TransportConfig> {
        let group = self.peer_groups.get(group_name)?;
        let member = Self::dynamic_member(addr, remote_asn, "", group, group_name);
        self.resolve_neighbor_pinned_with_store(&member, false, None, LinkLocalScopeMode::Strict)
            .ok()
            .map(|resolved| resolved.transport_config)
    }

    pub(crate) fn resolve_dynamic_range_for_comparison(
        &self,
        addr: IpAddr,
        range: &super::DynamicNeighborConfig,
        group: &PeerGroupConfig,
    ) -> Result<(ResolvedNeighbor, Option<OrrVantage>), ConfigError> {
        let neighbor = Self::dynamic_member(
            addr,
            range.remote_asn,
            range.description.as_deref().unwrap_or_default(),
            group,
            &range.peer_group,
        );
        self.resolve_before_orr(
            &neighbor,
            false,
            Some(&mut SetStore::new()),
            LinkLocalScopeMode::Strict,
        )
    }

    /// The neighbor's session options, else its group's. A written default is
    /// the same as none.
    fn resolved_session_options(
        neighbor: &Neighbor,
        group: Option<&PeerGroupConfig>,
    ) -> SessionOptions {
        SessionOptions {
            allow_own_as: (neighbor.allow_own_as)
                .or_else(|| group.and_then(|g| g.allow_own_as))
                .filter(|&times| times != 0),
            as_override: (neighbor.as_override)
                .or_else(|| group.and_then(|g| g.as_override))
                .filter(|&on| on),
            remote_port: (neighbor.remote_port)
                .or_else(|| group.and_then(|g| g.remote_port))
                .filter(|&port| port != BGP_PORT),
            passive: (neighbor.passive)
                .or_else(|| group.and_then(|g| g.passive))
                .filter(|&on| on),
            connect_retry_time: (neighbor.connect_retry_time)
                .or_else(|| group.and_then(|g| g.connect_retry_time))
                .filter(|&secs| secs != DEFAULT_CONNECT_RETRY_TIME),
        }
    }

    fn dynamic_member(
        addr: IpAddr,
        remote_asn: u32,
        description: &str,
        group: &PeerGroupConfig,
        peer_group_name: &str,
    ) -> Neighbor {
        let mut neighbor =
            Self::synthetic_dynamic_neighbor(addr, remote_asn, description, peer_group_name);
        neighbor.remote_asn = Self::dynamic_remote_asn(remote_asn, group);
        // A member is never dialed. Leave out what the group says about
        // dialing, so that changing it is no change to the member's session.
        neighbor.remote_port = Some(BGP_PORT);
        neighbor.passive = Some(false);
        neighbor.connect_retry_time = Some(DEFAULT_CONNECT_RETRY_TIME);
        neighbor
    }

    /// The AS numbers a range with this `remote_asn` accepts into `group`.
    fn dynamic_remote_asn(remote_asn: u32, group: &PeerGroupConfig) -> super::RemoteAsn {
        // Only wildcard ranges need an OPEN-time eBGP check. A fixed ASN
        // must still match exactly, even when the group requires eBGP.
        if remote_asn == 0
            && (group.route_server_client == Some(true)
                || group.role.is_some()
                || group.next_hop_ownership.is_some()
                || group.remove_private_as.is_some()
                || group.as_override == Some(true)
                || group.local_asn.is_some())
        {
            super::RemoteAsn::External
        } else {
            super::RemoteAsn::Asn(remote_asn)
        }
    }

    /// Whether a range with this `remote_asn` accepts an OPEN from `peer_asn`
    /// into `group_name`. A `peer_asn` of 0 is one not known yet: only a
    /// range that takes every AS accepts it.
    pub(crate) fn dynamic_range_accepts_asn(
        &self,
        remote_asn: u32,
        group_name: &str,
        peer_asn: u32,
    ) -> bool {
        self.peer_groups.get(group_name).is_some_and(|group| {
            if Self::dynamic_remote_asn(remote_asn, group).is_external() {
                peer_asn != 0
                    && peer_asn != self.global.asn
                    && group.local_asn.is_none_or(|las| peer_asn != las)
            } else {
                remote_asn == 0 || remote_asn == peer_asn
            }
        })
    }

    #[cfg(any(test, feature = "bench-internals"))]
    pub fn resolved_neighbors(&self) -> Result<Vec<ResolvedNeighbor>, ConfigError> {
        self.resolved_neighbors_with_scope(LinkLocalScopeMode::Strict)
    }

    /// Startup projection: static link-local neighbors whose interface is not
    /// present yet are deferred (`peer_scope_id = None`, scope 0 on
    /// `remote_addr`) so other peers come up and the session follows the
    /// interface by name once it appears.
    pub fn resolved_neighbors_for_startup(&self) -> Result<Vec<ResolvedNeighbor>, ConfigError> {
        self.resolved_neighbors_with_scope(LinkLocalScopeMode::DeferMissing)
    }

    /// Scope-independent projection for configuration inventories only.
    pub(crate) fn resolved_neighbors_for_comparison(
        &self,
    ) -> Result<Vec<ResolvedNeighbor>, ConfigError> {
        self.resolved_neighbors_with_scope(LinkLocalScopeMode::Retain(Some(0)))
    }

    fn resolved_neighbors_with_scope(
        &self,
        scope_mode: LinkLocalScopeMode,
    ) -> Result<Vec<ResolvedNeighbor>, ConfigError> {
        let mut resolved = Vec::with_capacity(self.neighbors.len());
        for chunk in self
            .neighbors
            .chunks(RESOLVED_NEIGHBOR_SET_STORE_CHUNK_SIZE)
        {
            let mut store = SetStore::new();
            for neighbor in chunk {
                resolved.push(self.resolve_neighbor_pinned_with_store(
                    neighbor,
                    false,
                    Some(&mut store),
                    scope_mode,
                )?);
            }
        }
        Ok(resolved)
    }

    /// Returns `(TransportConfig, label, import_chain, export_chain)` per neighbor.
    ///
    /// Per-neighbor policy overrides global; if neighbor has no policy entries,
    /// the corresponding value is `None` (caller falls back to global).
    #[expect(
        clippy::type_complexity,
        reason = "the return preserves peer configuration and validation diagnostics together"
    )]
    #[cfg(test)]
    pub fn to_peer_configs(
        &self,
    ) -> Result<
        Vec<(
            TransportConfig,
            String,
            Option<PolicyChain>,
            Option<PolicyChain>,
        )>,
        ConfigError,
    > {
        self.resolved_neighbors().map(|neighbors| {
            neighbors
                .into_iter()
                .map(|neighbor| {
                    (
                        neighbor.transport_config,
                        neighbor.label,
                        neighbor.import_policy,
                        neighbor.export_policy,
                    )
                })
                .collect()
        })
    }
    /// Per-peer log level overrides as `(peer key, level)` pairs for
    /// `rustbgpd_telemetry`: the key a session's `peer` span carries. That
    /// is an interface-only neighbor's stable `interface:<name>` label, so
    /// the level follows every address it binds; otherwise the neighbor's
    /// address in the canonical form the span records as `peer_addr`. A
    /// group's own level is listed too, for the members of a dynamic range.
    pub fn per_peer_log_levels(&self) -> Vec<(String, String)> {
        let mut levels: Vec<_> = self
            .peer_groups
            .iter()
            .filter_map(|(name, group)| {
                let level = group.log_level.clone()?;
                Some((rustbgpd_telemetry::peer_group_level_key(name), level))
            })
            .collect();
        for neighbor in self.neighbors.all() {
            let level = neighbor.log_level.as_deref().or_else(|| {
                neighbor
                    .peer_group
                    .as_deref()
                    .and_then(|name| self.peer_groups.get(name))
                    .and_then(|g| g.log_level.as_deref())
            });
            let Some(level) = level else { continue };
            let key = if neighbor.is_interface_only() {
                rustbgpd_telemetry::interface_peer_label(
                    neighbor.interface.as_deref().unwrap_or_default(),
                )
            } else if neighbor.vrf.is_some() {
                neighbor.label()
            } else {
                neighbor
                    .address
                    .parse::<std::net::IpAddr>()
                    .map_or_else(|_| neighbor.address.clone(), |addr| addr.to_string())
            };
            levels.push((key, level.to_owned()));
        }
        levels
    }

    /// Resolver tables for the ADR-0113 outbound unicast prefix maxima.
    ///
    /// The RIB manager owns the inheritance walk so an accepted dynamic
    /// child — which has no `[[neighbors]]` row — resolves the same
    /// effective values as a static member of the same group. These tables
    /// carry the configuration as written; absence at both levels is
    /// unlimited.
    #[must_use]
    pub fn outbound_prefix_limits(&self) -> rustbgpd_rib::OutboundPrefixLimitConfig {
        use rustbgpd_rib::{OutboundPrefixLimitConfig, OutboundPrefixLimitPair};

        let pair = |ipv4, ipv6| OutboundPrefixLimitPair { ipv4, ipv6 };
        OutboundPrefixLimitConfig {
            neighbors: self
                .neighbors
                .iter()
                .filter(|neighbor| {
                    neighbor.max_prefixes_out_ipv4_unicast.is_some()
                        || neighbor.max_prefixes_out_ipv6_unicast.is_some()
                })
                .filter_map(|neighbor| {
                    Some((
                        rustbgpd_rib::PeerEndpoint::new(
                            neighbor.address.parse().ok()?,
                            neighbor.interface.as_deref(),
                            neighbor.vrf().as_deref(),
                        ),
                        pair(
                            neighbor.max_prefixes_out_ipv4_unicast,
                            neighbor.max_prefixes_out_ipv6_unicast,
                        ),
                    ))
                })
                .collect(),
            interfaces: self
                .neighbors
                .interface_only()
                .iter()
                .filter(|neighbor| {
                    neighbor.max_prefixes_out_ipv4_unicast.is_some()
                        || neighbor.max_prefixes_out_ipv6_unicast.is_some()
                })
                .filter_map(|neighbor| {
                    Some((
                        neighbor.interface.clone()?,
                        pair(
                            neighbor.max_prefixes_out_ipv4_unicast,
                            neighbor.max_prefixes_out_ipv6_unicast,
                        ),
                    ))
                })
                .collect(),
            groups: self
                .peer_groups
                .iter()
                .filter(|(_, group)| {
                    group.max_prefixes_out_ipv4_unicast.is_some()
                        || group.max_prefixes_out_ipv6_unicast.is_some()
                })
                .map(|(name, group)| {
                    (
                        name.clone(),
                        pair(
                            group.max_prefixes_out_ipv4_unicast,
                            group.max_prefixes_out_ipv6_unicast,
                        ),
                    )
                })
                .collect(),
        }
    }
}

/// Whether reverting from `candidate` to `rollback` would have to LOWER an
/// outbound prefix maximum (ADR-0113).
///
/// A commit-confirmed transaction may tighten a maximum at or above current
/// usage, because its automatic undo only ever loosens. It must reject a
/// raise or removal, whose undo could become an invalid lowering once the
/// new capacity has admitted routes; an operator makes that change through
/// an ordinary committed transaction instead.
#[must_use]
pub fn outbound_prefix_limits_loosen(rollback: &Config, candidate: &Config) -> bool {
    fn looser(from: Option<std::num::NonZeroU32>, to: Option<std::num::NonZeroU32>) -> bool {
        match (from, to) {
            (Some(_), None) => true,
            (Some(from), Some(to)) => to > from,
            (None, _) => false,
        }
    }

    // Dynamic children have no `[[neighbors]]` row, so group defaults are
    // compared directly as well as through each static member.
    let groups_loosen = candidate.peer_groups.iter().any(|(name, group)| {
        let prior = rollback.peer_groups.get(name);
        looser(
            prior.and_then(|prior| prior.max_prefixes_out_ipv4_unicast),
            group.max_prefixes_out_ipv4_unicast,
        ) || looser(
            prior.and_then(|prior| prior.max_prefixes_out_ipv6_unicast),
            group.max_prefixes_out_ipv6_unicast,
        )
    });
    let neighbor_loosens = |prior: Option<&Neighbor>, neighbor: &Neighbor| {
        let Some(prior) = prior else {
            return false;
        };
        let (prior_v4, prior_v6) = effective_outbound_limits(rollback, prior);
        let (v4, v6) = effective_outbound_limits(candidate, neighbor);
        looser(prior_v4, v4) || looser(prior_v6, v6)
    };
    groups_loosen
        || candidate.neighbors.iter().any(|neighbor| {
            neighbor_loosens(
                rollback.neighbors.iter().find(|prior| {
                    super::neighbor_key(prior) == super::neighbor_key(neighbor)
                }),
                neighbor,
            )
        })
        // Interface-only neighbors are matched by interface (ADR-0142).
        || candidate
            .neighbors
            .interface_only()
            .iter()
            .any(|neighbor| {
                neighbor_loosens(
                    neighbor
                        .interface
                        .as_deref()
                        .and_then(|interface| rollback.neighbors.interface_only_on(interface)),
                    neighbor,
                )
            })
}

pub(super) fn effective_outbound_limits(
    config: &Config,
    neighbor: &Neighbor,
) -> (Option<std::num::NonZeroU32>, Option<std::num::NonZeroU32>) {
    let group = neighbor
        .peer_group
        .as_deref()
        .and_then(|name| config.peer_groups.get(name));
    (
        neighbor
            .max_prefixes_out_ipv4_unicast
            .or_else(|| group.and_then(|group| group.max_prefixes_out_ipv4_unicast)),
        neighbor
            .max_prefixes_out_ipv6_unicast
            .or_else(|| group.and_then(|group| group.max_prefixes_out_ipv6_unicast)),
    )
}

#[derive(Clone, PartialEq)]
pub struct ResolvedNeighbor {
    /// `cluster_id` is always `None` here. The daemon takes
    /// [`Config::cluster_id`] once at startup, RFC 4456 reflection mode is
    /// fixed from then on, and the peer manager gives every session that
    /// running value. Looking it up per neighbor would read the whole
    /// neighbor list each time.
    pub transport_config: TransportConfig,
    /// Explicitly configured or peer-group-inherited per-neighbor `local_address`.
    /// `None` when neither the neighbor nor its peer group sets `local_address`
    /// (even if `global.listen_addresses` supplies an active source on `transport_config`).
    pub local_address: Option<IpAddr>,
    /// Explicitly configured or peer-group-inherited per-neighbor `local_asn`.
    /// `None` when neither the neighbor nor its peer group overrides `[global].asn`.
    pub local_asn: Option<u32>,
    /// Effective `local_asn_mode` when `local_asn` is set.
    pub local_asn_mode: Option<rustbgpd_fsm::LocalAsnMode>,
    /// Config-owned administrative-down boot state: `Some(reason)` when the
    /// resolved `admin_down` is true (an empty reason sends no RFC 9003
    /// shutdown communication), `None` when the peer may run.
    pub admin_down: Option<String>,
    pub max_prefix_restart_seconds: Option<u32>,
    pub label: String,
    pub import_policy: Option<PolicyChain>,
    pub export_policy: Option<PolicyChain>,
    pub peer_group: Option<String>,
    /// ADR-0112 RFC 8212 external classification, decided from the neighbor
    /// record that produced this resolution (accept-any dynamic ranges
    /// included). The peer manager pins it for the session's lifetime because
    /// the record's `remote_asn` is overwritten with the ASN learned from OPEN.
    pub rfc8212_external: bool,
}

/// Build the ADR-0112 reserved internal deny-all chain for one direction.
///
/// Constructed directly rather than looked up in `[policy] definitions`, so no
/// configured name can reference or replace it. It denies by `default_action`
/// with no statements: `evaluate_chain(Some(..))` still runs, which is what
/// keeps `evaluate_chain(None, ..)` permit-all semantics untouched for every
/// session RFC 8212 enforcement does not govern.
pub(crate) fn reserved_rfc8212_deny_chain(name: &str) -> PolicyChain {
    PolicyChain::from_named(vec![NamedPolicy {
        name: Some(name.to_string()),
        policy: Policy {
            entries: Vec::new(),
            default_action: PolicyAction::Deny,
        },
        rpol: None,
        honor_tail: false,
    }])
}

/// True when `chain` is exactly the reserved RFC 8212 deny for `name`
/// (ADR-0112).
///
/// This is the whole directional status derivation: the operator surface asks
/// the *installed* chain what is installed instead of storing a second verdict
/// beside it. That is deliberate. A stored `present` bool has to be threaded
/// through every resolution, live-apply, and rollback path in lockstep with
/// the chain it describes, and the moment one path advances without it the
/// surface reports `present` while the deny is live — which is worse than no
/// surface at all in a fail-closed feature. Reading the chain cannot drift
/// from the chain.
///
/// This does not reconstruct the *provenance* verdict ADR-0112 forbids
/// rebuilding from compiled content, and it could not: the reserved deny
/// replaces the whole direction, so there is no operator policy or implicit
/// tail left to tell apart. It is an identity test against the one chain
/// `reserved_rfc8212_deny_chain` builds, and `Config::validate` refuses
/// both reserved names to operator policies, so nothing configurable compares
/// equal to it.
#[must_use]
pub fn is_reserved_rfc8212_deny(chain: Option<&PolicyChain>, name: &str) -> bool {
    chain.is_some_and(|chain| *chain == reserved_rfc8212_deny_chain(name))
}

/// One eBGP neighbor with no explicit operator policy in at least one
/// direction. Produced by [`Config::unpoliced_ebgp_neighbors`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnpolicedEbgpNeighbor {
    /// The address, or `interface <name>` for an interface-only neighbor.
    pub address: String,
    pub remote_asn: super::RemoteAsn,
    pub import_missing: bool,
    pub export_missing: bool,
}

impl UnpolicedEbgpNeighbor {
    /// The missing direction(s) as a report phrase.
    #[must_use]
    pub fn missing_phrase(&self) -> &'static str {
        match (self.import_missing, self.export_missing) {
            (true, true) => "no import policy and no export policy",
            (true, false) => "no import policy",
            (false, true) => "no export policy",
            // Not constructed: the resolver only yields a record when at
            // least one direction is missing.
            (false, false) => "",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum UnpolicedEbgpSubject {
    StaticNeighbor(UnpolicedEbgpNeighbor),
    DynamicRange {
        prefix: String,
        peer_group: String,
        /// `None` is the configured wildcard, rendered as `any AS`.
        remote_asn: Option<std::num::NonZeroU32>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct UnpolicedEbgpBoundary {
    subject: UnpolicedEbgpSubject,
    import_missing: bool,
    export_missing: bool,
}

impl UnpolicedEbgpBoundary {
    pub(crate) fn is_dynamic_range(&self) -> bool {
        matches!(self.subject, UnpolicedEbgpSubject::DynamicRange { .. })
    }

    pub(crate) fn identity_phrase(&self) -> String {
        match &self.subject {
            UnpolicedEbgpSubject::StaticNeighbor(neighbor) => {
                format!("{} (AS {})", neighbor.address, neighbor.remote_asn)
            }
            UnpolicedEbgpSubject::DynamicRange {
                prefix,
                peer_group,
                remote_asn,
            } => {
                let asn =
                    remote_asn.map_or_else(|| "any AS".to_string(), |asn| format!("AS {asn}"));
                format!("dynamic range {prefix} via peer group {peer_group:?} ({asn})")
            }
        }
    }

    pub(crate) fn missing_phrase(&self) -> &'static str {
        if let UnpolicedEbgpSubject::StaticNeighbor(neighbor) = &self.subject {
            return neighbor.missing_phrase();
        }
        match (self.import_missing, self.export_missing) {
            (true, true) => "no import policy and no export policy",
            (true, false) => "no import policy",
            (false, true) => "no export policy",
            // Not constructed: the resolver only yields a record when at
            // least one direction is missing.
            (false, false) => "",
        }
    }
}

#[cfg(test)]
thread_local! {
    /// Effective-policy resolutions (chain compilations) on this thread.
    pub(crate) static POLICY_RESOLUTIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// Neighbors read by [`Config::cluster_id`] on this thread.
    pub(crate) static CLUSTER_ID_NEIGHBOR_VISITS: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

/// Resolved policy chains for one neighbor plus the ADR-0112 directional
/// explicit-policy provenance they were resolved with.
///
/// The provenance verdict is attached to the direction at resolution time. It
/// is never reconstructed by inspecting a compiled [`PolicyChain`]: compiled
/// content cannot tell an operator policy apart from a daemon-owned implicit
/// tail or from the reserved deny.
#[derive(Clone, Debug, PartialEq)]
pub struct EffectivePolicyChains {
    /// Effective import chain, including any implicit RFC 8326 / RFC 7999
    /// tails and any RFC 8212 reserved deny substitution.
    pub import: Option<PolicyChain>,
    /// Effective export chain, including any RFC 8212 reserved deny
    /// substitution.
    pub export: Option<PolicyChain>,
    /// Explicit operator import policy resolved, decided before the implicit
    /// tails were appended and before any reserved deny substitution.
    pub import_explicit: bool,
    /// Explicit operator export policy resolved.
    pub export_explicit: bool,
    /// RFC 8212 external (eBGP) classification for this resolution.
    pub external: bool,
}

/// Convert a validated schema keyring into the transport keyring installed
/// on sockets, preserving declaration order and metadata.
pub(crate) fn transport_tcp_ao_keyring(tcp_ao: &super::TcpAoKeyringConfig) -> TcpAoKeyring {
    TcpAoKeyring(
        tcp_ao
            .iter()
            .map(|key| TransportTcpAoConfig {
                key: key.key.clone().into(),
                send_id: key.send_id,
                recv_id: key.recv_id,
                algorithm: TcpAoAlgorithm::from_linux_name(&key.algorithm)
                    .expect("validated in Config::load"),
                preferred: key.preferred,
                deprecated: key.deprecated,
            })
            .collect(),
    )
}

impl Config {
    /// A static neighbor's effective conditional-advertisement attachments
    /// (ADR-0137): its own list when non-empty, else its peer group's. The
    /// same override rule as `export_policy_chain`.
    pub(crate) fn effective_conditional_advertisements<'a>(
        &'a self,
        neighbor: &'a Neighbor,
    ) -> &'a [String] {
        if !neighbor.conditional_advertisements.is_empty() {
            return &neighbor.conditional_advertisements;
        }
        neighbor
            .peer_group
            .as_ref()
            .and_then(|group| self.peer_groups.get(group))
            .map_or(&[][..], |group| group.conditional_advertisements.as_slice())
    }

    /// Resolve the complete conditional-advertisement install (ADR-0137):
    /// every definition a static or interface-only neighbor attaches,
    /// directly or through its peer group, with both predicates compiled,
    /// and each attaching static neighbor's names in configured order (an
    /// interface-only neighbor's attach at its bindings). Unattached
    /// definitions are not installed. Validation has already accepted every reference, so an
    /// error here means a broken candidate.
    pub(crate) fn conditional_advertisement_set(
        &self,
    ) -> Result<rustbgpd_rib::ConditionalAdvertisementSet, ConfigError> {
        self.conditional_advertisement_set_with_bindings(&[])
    }

    /// Every definition name an interface-only neighbor attaches, own or
    /// inherited.
    fn interface_only_conditional_names(&self) -> std::collections::BTreeSet<String> {
        self.neighbors
            .interface_only()
            .iter()
            .flat_map(|neighbor| self.effective_conditional_advertisements(neighbor))
            .cloned()
            .collect()
    }

    /// Each binding's endpoint with its interface-only neighbor's attached
    /// definition names, for the bindings that attach any.
    fn binding_conditional_attachments<'a>(
        &'a self,
        bindings: &'a [(IpAddr, String)],
    ) -> impl Iterator<Item = (rustbgpd_rib::PeerEndpoint, &'a [String])> + 'a {
        bindings.iter().filter_map(|(address, interface)| {
            let neighbor = self.neighbors.interface_only_on(interface)?;
            let effective = self.effective_conditional_advertisements(neighbor);
            (!effective.is_empty()).then(|| {
                (
                    rustbgpd_rib::PeerEndpoint::new(*address, Some(interface), None),
                    effective,
                )
            })
        })
    }

    /// [`Self::conditional_advertisement_set`] plus the attachments of
    /// interface-only neighbors at their live bindings, each given as the
    /// learned address and the neighbor's interface (ADR-0142).
    pub(crate) fn conditional_advertisement_set_with_bindings(
        &self,
        bindings: &[(IpAddr, String)],
    ) -> Result<rustbgpd_rib::ConditionalAdvertisementSet, ConfigError> {
        let mut set = rustbgpd_rib::ConditionalAdvertisementSet::default();
        // An interface-only neighbor's definitions are installed whether or
        // not it is bound, so startup settle and debounce state never wait
        // for a binding and survive its retirement.
        let mut attached = self.interface_only_conditional_names();
        for (endpoint, effective) in self.binding_conditional_attachments(bindings) {
            attached.extend(effective.iter().cloned());
            set.attachments.insert(
                endpoint,
                effective
                    .iter()
                    .map(|name| std::sync::Arc::from(name.as_str()))
                    .collect(),
            );
        }
        for neighbor in &self.neighbors {
            let effective = self.effective_conditional_advertisements(neighbor);
            if effective.is_empty() {
                continue;
            }
            let address: IpAddr =
                neighbor
                    .address
                    .parse()
                    .map_err(|_| ConfigError::InvalidNeighborConfig {
                        address: neighbor.label(),
                        field: "address".to_string(),
                        reason: "not an IP address".to_string(),
                    })?;
            let names: Vec<std::sync::Arc<str>> = effective
                .iter()
                .map(|name| std::sync::Arc::from(name.as_str()))
                .collect();
            attached.extend(effective.iter().cloned());
            set.attachments.insert(
                rustbgpd_rib::PeerEndpoint::new(
                    address,
                    neighbor.interface.as_deref(),
                    neighbor.vrf().as_deref(),
                ),
                names,
            );
        }
        let mut store = SetStore::new();
        for name in attached {
            let config = self
                .policy
                .conditional_advertisements
                .get(&name)
                .ok_or_else(|| ConfigError::InvalidPolicyEntry {
                    reason: format!("undefined conditional advertisement {name:?}"),
                })?;
            let resolve = |policy: &String, direction, store: &mut SetStore| {
                resolve_chain_with_store(
                    std::slice::from_ref(policy),
                    &self.policy.definitions,
                    &self.policy.rpol,
                    &self.policy.dataset_bindings,
                    &self.policy.neighbor_sets,
                    &self.peer_groups,
                    direction,
                    self.global.asn,
                    store,
                )
                .map(Option::unwrap_or_default)
            };
            let advertise_policy =
                resolve(&config.advertise_policy, ChainDirection::Export, &mut store)?;
            let condition_policy = config
                .condition_policy
                .as_ref()
                .map(|policy| resolve(policy, ChainDirection::Import, &mut store))
                .transpose()?;
            let condition_prefixes = config
                .condition_prefixes
                .iter()
                .map(|entry| {
                    super::validation::parse_condition_prefix(entry).map_err(|reason| {
                        ConfigError::InvalidPolicyEntry {
                            reason: format!("conditional advertisement {name:?}: {reason}"),
                        }
                    })
                })
                .collect::<Result<Vec<_>, ConfigError>>()?;
            set.definitions
                .push(rustbgpd_rib::ConditionalAdvertisement {
                    name: std::sync::Arc::from(name.as_str()),
                    advertise_policy,
                    advertise_if: match config.advertise_if {
                        super::ConditionalAdvertiseIf::Present => {
                            rustbgpd_rib::ConditionalAdvertiseIf::Present
                        }
                        super::ConditionalAdvertiseIf::Absent => {
                            rustbgpd_rib::ConditionalAdvertiseIf::Absent
                        }
                    },
                    condition_prefixes,
                    condition_policy,
                    settle_time: std::time::Duration::from_secs(u64::from(config.settle_time)),
                    retiring: false,
                });
        }
        Ok(set)
    }
}
