use std::net::IpAddr;

use tracing::{info, warn};

use rustbgpd_api::peer_types::{DynamicRangeError, PeerKey};
use rustbgpd_transport::{TcpAoAlgorithm, TcpAoConfig as TransportTcpAoConfig, TcpAoKeyring};

use crate::config::Config;

use super::ManagedPeerState;
use super::PeerManager;

/// Resolved dynamic neighbor range used for prefix matching at connection time.
pub(super) struct DynamicRange {
    pub(super) addr: IpAddr,
    pub(super) prefix_len: u8,
    pub(super) peer_group: String,
    pub(super) remote_asn: u32,
    pub(super) description: Option<String>,
    /// Exact keyring for this direct listener owner. This is seeded into an
    /// accepted dynamic session's transport config; it is not inferred from a
    /// covering-owner socket inventory.
    pub(super) tcp_ao: Option<TcpAoKeyring>,
}

pub(super) use rustbgpd_rib::update::AcceptedDynamicRange;

impl DynamicRange {
    /// True when `addr` falls within this range's prefix.
    fn covers(&self, addr: IpAddr) -> bool {
        match (addr, self.addr) {
            (IpAddr::V4(peer), IpAddr::V4(net)) => {
                if self.prefix_len > 32 {
                    return false;
                }
                let mask = if self.prefix_len == 0 {
                    0u32
                } else {
                    u32::MAX << (32 - self.prefix_len)
                };
                (u32::from(peer) & mask) == (u32::from(net) & mask)
            }
            (IpAddr::V6(peer), IpAddr::V6(net)) => {
                if self.prefix_len > 128 {
                    return false;
                }
                let mask = if self.prefix_len == 0 {
                    0u128
                } else {
                    u128::MAX << (128 - self.prefix_len)
                };
                (u128::from(peer) & mask) == (u128::from(net) & mask)
            }
            _ => false, // IPv4/IPv6 mismatch
        }
    }

    pub(super) fn accepted_attribution(&self) -> AcceptedDynamicRange {
        let (addr, prefix_len) = crate::config::effective_prefix(self.addr, self.prefix_len);
        AcceptedDynamicRange {
            addr,
            prefix_len,
            peer_group: self.peer_group.clone(),
        }
    }
}

/// Select the most-specific (longest-prefix) dynamic range covering `addr`.
///
/// Overlapping ranges resolve by prefix length, not declaration order, so a
/// `/24` wins over a `/16` regardless of TOML order — the longest-prefix-match
/// behavior operators expect from FRR/GoBGP. Among equal-length matches (an
/// exact-duplicate prefix, which is a config-level concern) the last declared
/// wins, per `Iterator::max_by_key`.
fn select_dynamic_range(ranges: &[DynamicRange], addr: IpAddr) -> Option<&DynamicRange> {
    ranges
        .iter()
        .filter(|r| r.covers(addr))
        .max_by_key(|r| r.prefix_len)
}

/// Whether `config` accepts connections from `addr` through a dynamic range.
pub(crate) fn in_dynamic_range(config: &Config, addr: IpAddr) -> bool {
    select_dynamic_range(&PeerManager::parse_dynamic_ranges(config), addr).is_some()
}

/// Parse an `addr/len` dynamic-range prefix with the same bounds as
/// config-load validation. Returns the unmasked address + length.
fn parse_dynamic_prefix(prefix: &str) -> Result<(IpAddr, u8), String> {
    let (addr_s, len_s) = prefix
        .split_once('/')
        .ok_or_else(|| format!("invalid prefix {prefix:?}: expected addr/len"))?;
    let addr: IpAddr = addr_s
        .parse()
        .map_err(|e| format!("invalid prefix {prefix:?}: {e}"))?;
    let len: u8 = len_s
        .parse()
        .map_err(|e| format!("invalid prefix {prefix:?}: {e}"))?;
    match addr {
        IpAddr::V4(_) if len > 32 => Err(format!(
            "invalid prefix {prefix:?}: IPv4 prefix length must be 0..=32"
        )),
        IpAddr::V6(_) if len > 128 => Err(format!(
            "invalid prefix {prefix:?}: IPv6 prefix length must be 0..=128"
        )),
        _ => Ok((addr, len)),
    }
}

/// Snapshot of a removed dynamic peer's unfired hot-apply intent. Carried
/// across the auto-removal that fires when a dynamic peer goes back to
/// Idle so a re-establishing peer at the same address inherits the retry.
/// Without this, a transient TCP drop on a `[[dynamic_neighbors]]` peer
/// that was mid-`pending_refresh` would silently drop the unfired Route
/// Refresh / export-apply — same correctness risk that
/// `ManagedPeer::pending_refresh` / `pending_export_apply` exist to close.
/// The RFC 8326 initiator toggle lives here too: dynamic auto-removal drops
/// the whole `ManagedPeer`, so this side table is the only place to preserve
/// an operator's maintenance-window `GShut` toggle across re-establishment.
#[expect(
    clippy::struct_excessive_bools,
    reason = "three independent operator requests and whether they still count"
)]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct DeadLetteredPending {
    pub(super) refresh: bool,
    pub(super) export_apply: bool,
    pub(super) graceful_shutdown: bool,
    accepted_range: Option<AcceptedDynamicRange>,
    remote_asn: u32,
    /// Since the transaction on trial, another neighbor had the address: a
    /// static one that it deleted, or a member of another range. Its commit
    /// ends this intent; until then no session inherits it.
    ends_with_trial: bool,
}

impl DeadLetteredPending {
    /// Stored intent belongs to the range that accepted the retired peer.
    /// A different range that accepts the next connection must not inherit
    /// it. Comparing with that connection's accepted range and configured
    /// ASN avoids clearing side-table state from every range-removal path,
    /// including staged transactions that can still roll back.
    pub(super) fn applies_to(
        &self,
        accepted_range: Option<&AcceptedDynamicRange>,
        configured_asn: u32,
        restoring: bool,
    ) -> bool {
        // Unmatched admission is closed while a snapshot is staged. Once
        // rollback reopens it, the old range owns its saved work again,
        // even before the controller finishes settling the trial limits.
        (!self.ends_with_trial || restoring)
            && self.accepted_range.as_ref() == accepted_range
            && (configured_asn == 0 || configured_asn == self.remote_asn)
    }
}

impl PeerManager {
    pub(super) fn parse_dynamic_ranges(config: &Config) -> Vec<DynamicRange> {
        config
            .dynamic_neighbors
            .iter()
            .filter_map(|dn| {
                let parts: Vec<&str> = dn.prefix.split('/').collect();
                let addr: IpAddr = parts.first()?.parse().ok()?;
                let prefix_len: u8 = parts.get(1)?.parse().ok()?;
                Some(DynamicRange {
                    addr,
                    prefix_len,
                    peer_group: dn.peer_group.clone(),
                    remote_asn: dn.remote_asn,
                    description: dn.description.clone(),
                    tcp_ao: dn.tcp_ao.as_ref().map(|tcp_ao| {
                        TcpAoKeyring(
                            tcp_ao
                                .iter()
                                .map(|key| TransportTcpAoConfig {
                                    key: key.key.clone().into(),
                                    send_id: key.send_id,
                                    recv_id: key.recv_id,
                                    algorithm: TcpAoAlgorithm::from_linux_name(&key.algorithm)
                                        .expect("validated dynamic TCP-AO algorithm"),
                                    preferred: key.preferred,
                                    deprecated: key.deprecated,
                                })
                                .collect(),
                        )
                    }),
                })
            })
            .collect()
    }

    /// Find the dynamic neighbor range covering `addr`, preferring the
    /// **most specific** (longest-prefix) match when ranges overlap — so a
    /// `/24` wins over a `/16` regardless of TOML declaration order. This is
    /// the longest-prefix-match behavior operators expect from FRR/GoBGP;
    /// first-match-by-declaration-order would make the winning peer-group
    /// depend on config ordering, which surprises operators.
    pub(super) fn match_dynamic_range(&self, addr: IpAddr) -> Option<&DynamicRange> {
        select_dynamic_range(&self.dynamic_ranges, addr)
    }

    /// Add a dynamic neighbor range at runtime. Validates identically to
    /// config-load (peer-group exists, peer-group not BFD-enabled, prefix
    /// bounds, no exact-duplicate effective prefix), then updates both the
    /// live `dynamic_ranges` and the `current_config` snapshot so a later
    /// `ConfigEvent` persists it. Overlapping ranges of different lengths are
    /// allowed — longest-prefix-match resolves them at accept time.
    #[expect(
        clippy::too_many_lines,
        reason = "dynamic range admission keeps all validation ahead of both live and persisted state updates"
    )]
    pub(super) fn add_dynamic_range(
        &mut self,
        prefix: String,
        peer_group: String,
        remote_asn: u32,
        description: Option<String>,
    ) -> Result<(), DynamicRangeError> {
        let (addr, prefix_len) =
            parse_dynamic_prefix(&prefix).map_err(DynamicRangeError::Invalid)?;

        let Some(group) = self.current_config.peer_groups.get(&peer_group) else {
            return Err(DynamicRangeError::NotFound(format!(
                "peer_group {peer_group:?} not defined"
            )));
        };
        self.current_config
            .validate_dynamic_peer_modes(&prefix, remote_asn, group)
            .map_err(|reason| {
                DynamicRangeError::Invalid(format!(
                    "dynamic range {prefix:?} via peer_group {peer_group:?}: {reason}"
                ))
            })?;
        self.current_config
            .validate_dynamic_route_flap_dampening(remote_asn, group)
            .map_err(|reason| {
                DynamicRangeError::Invalid(format!(
                    "route_flap_dampening via peer_group {peer_group:?}: {reason}"
                ))
            })?;
        crate::config::Config::validate_dynamic_range_families(addr, group).map_err(|reason| {
            DynamicRangeError::Invalid(format!(
                "dynamic range {prefix:?} via peer_group {peer_group:?}: {reason}"
            ))
        })?;
        if group.bfd.as_ref().is_some_and(|b| b.enabled) {
            return Err(DynamicRangeError::Precondition(format!(
                "peer_group {peer_group:?} enables BFD, but dynamic ranges do not inherit \
                 BFD from their peer group; configure `bfd` on the range in the config file"
            )));
        }
        if group.tcp_mss.is_some() {
            return Err(DynamicRangeError::Precondition(format!(
                "peer_group {peer_group:?} sets tcp_mss, which is supported for static \
                 neighbors only"
            )));
        }
        // Inbound MD5 and GTSM for dynamic ranges are enforced on the BGP
        // listener (prefix MD5 key, accept-time TTL selector), which only
        // the startup bind and SIGHUP reload paths can update. Accepting
        // this range here would report the group's authentication as
        // configured while enforcing it on no socket.
        if group.md5_password.is_some() || group.ttl_security == Some(true) {
            return Err(DynamicRangeError::Precondition(format!(
                "peer_group {peer_group:?} sets md5_password or ttl_security, which only a \
                 config reload can install on the BGP listener; add the range to the config \
                 file and reload it (SIGHUP)"
            )));
        }

        // RFC 4456: a range whose group makes its members RR clients cannot
        // start reflecting without a restart.
        let mut probe = self.current_config.clone();
        probe
            .dynamic_neighbors
            .push(crate::config::DynamicNeighborConfig {
                prefix: prefix.clone(),
                peer_group: peer_group.clone(),
                remote_asn,
                description: description.clone(),
                tcp_ao: None,
                bfd: None,
            });
        if let Some(message) = self.refuse_derived_rr_enable(&probe) {
            return Err(DynamicRangeError::RestartRequired(message));
        }

        let key = crate::config::effective_prefix(addr, prefix_len);
        if self.current_config.dynamic_neighbors.iter().any(|range| {
            range.tcp_ao.is_some()
                && crate::config::effective_prefix_str(&range.prefix).is_some_and(|protected| {
                    crate::config::dynamic_prefixes_intersect(key, protected)
                })
        }) {
            return Err(DynamicRangeError::Precondition(format!(
                "dynamic range {}/{} overlaps a startup-pinned TCP-AO range; restart \
                 rustbgpd with an updated configuration instead",
                key.0, key.1
            )));
        }
        if self.current_config.dynamic_neighbors.iter().any(|range| {
            range.tcp_ao.is_none()
                && self
                    .current_config
                    .peer_groups
                    .get(&range.peer_group)
                    .is_some_and(|existing| existing.md5_password.is_some())
                && crate::config::effective_prefix_str(&range.prefix).is_some_and(|protected| {
                    crate::config::dynamic_prefixes_intersect(key, protected)
                })
        }) {
            return Err(DynamicRangeError::Precondition(format!(
                "dynamic range {}/{} overlaps a startup-pinned MD5-protected range; restart \
                 rustbgpd with an updated configuration instead",
                key.0, key.1
            )));
        }
        if self.current_config.neighbors.iter().any(|neighbor| {
            neighbor.vrf.is_none()
                && neighbor.tcp_ao.is_some()
                && neighbor.address.parse::<IpAddr>().is_ok_and(|address| {
                    crate::config::dynamic_prefixes_intersect(
                        key,
                        (address, if address.is_ipv4() { 32 } else { 128 }),
                    )
                })
        }) {
            return Err(DynamicRangeError::Precondition(format!(
                "dynamic range {}/{} contains a startup-pinned static TCP-AO neighbor; \
                 restart rustbgpd with an updated configuration instead",
                key.0, key.1
            )));
        }
        if self
            .dynamic_ranges
            .iter()
            .any(|r| crate::config::effective_prefix(r.addr, r.prefix_len) == key)
        {
            return Err(DynamicRangeError::AlreadyExists(format!(
                "dynamic range {}/{} already exists",
                key.0, key.1
            )));
        }

        self.dynamic_ranges.push(DynamicRange {
            addr,
            prefix_len,
            peer_group: peer_group.clone(),
            remote_asn,
            description: description.clone(),
            tcp_ao: None,
        });
        self.current_config
            .dynamic_neighbors
            .push(crate::config::DynamicNeighborConfig {
                prefix,
                peer_group,
                remote_asn,
                description,
                tcp_ao: None,
                bfd: None,
            });
        Ok(())
    }

    /// Remove a dynamic neighbor range at runtime, matched by effective prefix
    /// (so a host-bit or formatting variant of the same network still removes
    /// the right entry). Does **not** tear down already-established dynamic
    /// peers — they keep running and auto-remove when they next hit Idle; the
    /// removal stops *future* accepts. Its admin-disabled members, already
    /// idle, are released by the run loop once the change is committed.
    /// Returns the removed range's config so a failed persist can roll the
    /// mutation back by re-adding the exact range.
    pub(super) fn delete_dynamic_range(
        &mut self,
        prefix: &str,
    ) -> Result<crate::config::DynamicNeighborConfig, DynamicRangeError> {
        let (addr, prefix_len) =
            parse_dynamic_prefix(prefix).map_err(DynamicRangeError::Invalid)?;
        let key = crate::config::effective_prefix(addr, prefix_len);

        if self.current_config.dynamic_neighbors.iter().any(|range| {
            range.tcp_ao.is_some()
                && crate::config::effective_prefix_str(&range.prefix) == Some(key)
        }) {
            return Err(DynamicRangeError::Precondition(format!(
                "dynamic TCP-AO range {}/{} is startup-pinned; restart rustbgpd to remove it",
                key.0, key.1
            )));
        }
        // The range's BFD sessions are opened and removed by startup and
        // SIGHUP, which own the socket preflight and the acknowledged
        // membership change; runtime range CRUD carries no BFD.
        if self.current_config.dynamic_neighbors.iter().any(|range| {
            crate::config::effective_prefix_str(&range.prefix) == Some(key)
                && range.bfd.as_ref().is_some_and(|bfd| bfd.enabled)
        }) {
            return Err(DynamicRangeError::Precondition(format!(
                "dynamic range {}/{} runs BFD; runtime range CRUD cannot change BFD \
                 membership — remove it from the config file and reload",
                key.0, key.1
            )));
        }
        // The range's inherited MD5 prefix key, GTSM selector, and TCP MSS
        // clamp live on the BGP listener. A runtime delete would leave stale
        // listener state installed
        // (fail-closed, but a delete-then-re-add wedges the re-added range's
        // inbound half until SIGHUP).
        if self.current_config.dynamic_neighbors.iter().any(|range| {
            crate::config::effective_prefix_str(&range.prefix) == Some(key)
                && self
                    .current_config
                    .peer_groups
                    .get(&range.peer_group)
                    .is_some_and(|group| {
                        group.md5_password.is_some()
                            || group.ttl_security == Some(true)
                            || group.tcp_mss.is_some()
                    })
        }) {
            return Err(DynamicRangeError::Precondition(format!(
                "dynamic range {}/{} inherits md5_password, ttl_security, or tcp_mss; runtime \
                 range CRUD cannot change inbound listener enforcement — use the config file; \
                 tcp_mss requires a daemon restart",
                key.0, key.1
            )));
        }

        // Snapshot the config entry being removed (owned) before mutating, so
        // rollback can restore the exact range. dynamic_ranges and
        // current_config.dynamic_neighbors are kept in lockstep by add/delete,
        // so this is Some whenever the matcher held the range.
        let removed = self
            .current_config
            .dynamic_neighbors
            .iter()
            .find(|dn| {
                parse_dynamic_prefix(&dn.prefix)
                    .is_ok_and(|(a, l)| crate::config::effective_prefix(a, l) == key)
            })
            .cloned()
            .ok_or_else(|| {
                DynamicRangeError::NotFound(format!("dynamic range {}/{} not found", key.0, key.1))
            })?;

        let before = self.dynamic_ranges.len();
        self.dynamic_ranges
            .retain(|r| crate::config::effective_prefix(r.addr, r.prefix_len) != key);
        if self.dynamic_ranges.len() == before {
            return Err(DynamicRangeError::NotFound(format!(
                "dynamic range {}/{} not found",
                key.0, key.1
            )));
        }

        self.current_config.dynamic_neighbors.retain(|dn| {
            parse_dynamic_prefix(&dn.prefix)
                .map_or(true, |(a, l)| crate::config::effective_prefix(a, l) != key)
        });
        // A retained idle neighbor of the range goes, as an idle one would.
        self.retention.admission_dirty = true;
        let affected: Vec<PeerKey> = self
            .peers
            .iter()
            .filter(|(_, managed)| {
                managed.is_dynamic
                    && managed
                        .accepted_dynamic_range
                        .as_ref()
                        .is_some_and(|accepted| {
                            accepted.addr == key.0 && accepted.prefix_len == key.1
                        })
            })
            .map(|(peer, _)| peer.clone())
            .collect();
        for peer in affected {
            self.invalidate_max_prefix_restart(&peer);
        }
        Ok(removed)
    }

    pub(super) fn dynamic_peer_still_allowed_by_current_ranges(
        &self,
        managed: &ManagedPeerState,
    ) -> bool {
        managed
            .carry_over_range()
            .is_some_and(|accepted| self.dynamic_range_admits(accepted, managed.remote_asn))
    }

    pub(super) fn dynamic_range_admits(
        &self,
        accepted: &AcceptedDynamicRange,
        remote_asn: u32,
    ) -> bool {
        self.dynamic_ranges.iter().any(|range| {
            // `accepted` is masked via `effective_prefix` (see
            // `accepted_attribution`), but `DynamicRange` keeps the raw
            // configured addr/len. Normalize the range side the same way the
            // live-policy targeter and the dynamic-range matchers do, so a
            // host-bit-bearing prefix (`192.0.2.5/24`) still matches its masked
            // attribution (`192.0.2.0/24`) and isn't wrongly reaped on rollback.
            let (range_addr, range_len) =
                crate::config::effective_prefix(range.addr, range.prefix_len);
            range_addr == accepted.addr
                && range_len == accepted.prefix_len
                && range.peer_group == accepted.peer_group
                && (range.remote_asn == 0 || range.remote_asn == remote_asn)
        })
    }

    /// The configured range that would accept a new connection from the
    /// dynamic member `peer` into the peer group it is in now. The AS of a
    /// member of an any-AS range is unknown (0) until its session's OPEN
    /// notice is handled, which can be after it is Established. Only a range
    /// that takes every AS is then sure to accept it, or an any-AS range if
    /// the session itself already refuses the local AS.
    pub(super) fn readmitting_range(
        &self,
        peer: &PeerKey,
        managed: &ManagedPeerState,
    ) -> Option<AcceptedDynamicRange> {
        Self::readmitting_range_in(&self.current_config, &self.dynamic_ranges, peer, managed)
    }

    pub(super) fn readmitting_range_in(
        config: &Config,
        ranges: &[DynamicRange],
        peer: &PeerKey,
        managed: &ManagedPeerState,
    ) -> Option<AcceptedDynamicRange> {
        let accepted = managed.accepted_dynamic_range.as_ref()?;
        select_dynamic_range(ranges, peer.address)
            .filter(|range| {
                range.peer_group == accepted.peer_group
                    && (config.dynamic_range_accepts_asn(
                        range.remote_asn,
                        &range.peer_group,
                        managed.remote_asn,
                    ) || (managed.remote_asn == 0
                        && range.remote_asn == 0
                        && managed.transport_config.peer.remote_asn_external))
            })
            .map(DynamicRange::accepted_attribution)
    }

    pub(super) fn reconcile_stale_dynamic_max_prefix_restarts(&mut self) {
        let mut unmatched: Vec<PeerKey> = Vec::new();
        let mut policy_changed: Vec<PeerKey> = Vec::new();
        for (peer, latch) in &self.max_prefix_latches {
            if latch.deadline.is_none() {
                continue;
            }
            let Some(managed) = self.peers.get(peer) else {
                continue;
            };
            if !managed.is_dynamic {
                continue;
            }
            if !self.dynamic_peer_still_allowed_by_current_ranges(managed) {
                unmatched.push(peer.clone());
            } else if !self.dynamic_restart_policy_still_current(managed) {
                policy_changed.push(peer.clone());
            }
        }
        // A peer no longer matched by any current range loses its countdown
        // outright — the accepting policy it would restart under is gone. It
        // waits instead while a transaction can still bring the range back.
        if self.limit_trial.is_none() {
            for peer in unmatched {
                self.invalidate_max_prefix_restart(&peer);
            }
        }
        // A still-matched peer whose group edited the duration follows the
        // same contract as a static hot edit: an armed countdown reschedules
        // to now + new (or cancels when the duration was removed), and the
        // managed copy syncs so the due-time policy check passes.
        for peer in policy_changed {
            let restart_seconds = self
                .peers
                .get(&peer)
                .and_then(|managed| managed.accepted_dynamic_range.as_ref())
                .and_then(|accepted| self.current_config.peer_groups.get(&accepted.peer_group))
                .and_then(|group| group.max_prefix_restart_seconds)
                .map(std::num::NonZeroU32::get);
            self.rearm_max_prefix_restart(&peer, restart_seconds);
            if let Some(managed) = self.peers.get_mut(&peer) {
                managed.max_prefix_restart_seconds = restart_seconds;
            }
        }
    }

    /// A dynamic member disabled after its range left is idle like one
    /// disabled before: let the next idle-member pass release it. The range
    /// change's own pass ran while it was still enabled.
    pub(super) fn mark_unadmitted_disabled_dynamic(&mut self, peer: &PeerKey) {
        if self.peers.get(peer).is_some_and(|managed| {
            managed.is_dynamic
                && !managed.enabled
                && !self.dynamic_peer_still_allowed_by_current_ranges(managed)
        }) {
            self.retention.admission_dirty = true;
        }
    }

    /// After a range change, release the idle members no range admits any
    /// more: retained neighbors and admin-disabled peers. An enabled member
    /// keeps its session and goes when that session next falls to Idle; a
    /// disabled one is already idle, and `BackToIdle` never reaps it.
    pub(super) async fn release_unadmitted_idle_dynamic(&mut self) -> usize {
        let batch = self.peers.begin_batch();
        let result = Box::pin(self.reap_dynamic_peers_unbatched()).await;
        self.peers.end_batch(batch);
        result
    }

    /// Remove admin-disabled dynamic peers and retained dynamic neighbors
    /// whose accepting range is absent from the current runtime snapshot.
    /// A disabled peer held as a dampening recovery target stays with its
    /// owner.
    async fn reap_dynamic_peers_unbatched(&mut self) -> usize {
        let mut stale: Vec<PeerKey> = self
            .peers
            .iter()
            .filter(|(_, managed)| {
                managed.is_dynamic
                    && !managed.enabled
                    && !managed
                        .transport_config
                        .dampening_admission
                        .as_ref()
                        .is_some_and(rustbgpd_rib::dampening::DampeningAdmission::is_blocked)
                    && !self.dynamic_peer_still_allowed_by_current_ranges(managed)
            })
            .map(|(key, _)| key.clone())
            .collect();
        stale.sort();

        let mut reaped = Vec::with_capacity(stale.len());
        let mut shutdowns = Vec::with_capacity(stale.len());
        for peer_key in stale {
            let Some(mut managed) = self.peers.remove(&peer_key) else {
                continue;
            };
            let late_stop = managed.take_late_stop();
            let (handle, session_id, mut managed) = managed.into_parts();
            // A reconnect of a retained neighbor: the live peer's deletion
            // releases the retained identity too.
            self.take_dormant_retained_dynamic(
                &peer_key,
                managed.transport_config.rib_peer.clone(),
            );
            self.remove_max_prefix_latch(&peer_key);
            self.clear_session_crashes(&peer_key);
            let pending = managed.pending_inbound.take().map(|pending| {
                self.unregister_session(pending.session_id);
                pending.handle
            });
            let address = peer_key.address;
            shutdowns.push(async move {
                if let Some(pending) = pending {
                    let _ = Self::shutdown_handle_bounded_owned(
                        address,
                        "disabled dynamic release pending inbound",
                        pending,
                    )
                    .await;
                }
                // No range admits the peer any more: it is de-configured,
                // so its session ends for good, as a deleted peer's does.
                let _ = Self::stop_and_shutdown_handle_until(
                    address,
                    "disabled dynamic release primary",
                    handle,
                    late_stop,
                    Some(rustbgpd_transport::handle::FinalStop::PeerDeconfigured),
                    false,
                    tokio::time::Instant::now() + super::PEER_LIFECYCLE_COMMAND_TIMEOUT,
                )
                .await;
            });
            reaped.push((peer_key, session_id));
        }
        // Every reaped peer's sessions stop at once; a peer's metric series
        // go only after its sessions' last emission.
        self.await_session_sweep(super::bounded_fan_out(shutdowns))
            .await;
        for (peer_key, session_id) in &reaped {
            // Not before its shutdown: a disable does not wait for its stop,
            // so this session may not have reported its loss until now.
            self.unregister_session(*session_id);
            self.reap_deleted_peer_metric_series_for_key(peer_key);
            self.release_dynamic_bfd(peer_key);
            self.dynamic_peer_count = self.dynamic_peer_count.saturating_sub(1);
            self.refresh_dynamic_neighbor_capacity_metrics();
            info!(
                peer = %peer_key,
                "removed disabled dynamic peer whose accepting range is no longer present"
            );
        }
        reaped.len() + self.release_unadmitted_retained_dynamic()
    }

    /// Snapshot any unfired hot-apply / Route Refresh intent for a peer
    /// about to be auto-removed, so a re-establishing peer at the same
    /// address inherits the retry. No-op if neither flag is set.
    /// Bounded at `dynamic_neighbor_limit` — over-cap evicts the oldest
    /// live entry with `warn!` to surface pathological churn.
    pub(super) fn dead_letter_pending_for(
        &mut self,
        peer_addr: IpAddr,
        managed: &ManagedPeerState,
    ) {
        if !managed.pending_refresh
            && !managed.pending_export_apply
            && !managed.advertise_graceful_shutdown
        {
            return;
        }
        let entry = DeadLetteredPending {
            refresh: managed.pending_refresh,
            export_apply: managed.pending_export_apply,
            graceful_shutdown: managed.advertise_graceful_shutdown,
            accepted_range: managed.carry_over_range().cloned(),
            remote_asn: managed.remote_asn,
            ends_with_trial: false,
        };
        let cap = self.dynamic_neighbor_limit as usize;
        let is_new = !self.dead_lettered_pending.contains_key(&peer_addr);
        if cap > 0 && is_new && self.dead_lettered_pending.len() >= cap {
            while let Some(victim) = self.dead_lettered_pending_order.pop_front() {
                if self.dead_lettered_pending.remove(&victim).is_some() {
                    warn!(
                        peer = %peer_addr,
                        evicted = %victim,
                        cap,
                        "dead-letter pending table at cap, evicting oldest existing entry — \
                         dynamic peers churning faster than they re-establish"
                    );
                    break;
                }
            }
        }
        if is_new {
            self.dead_lettered_pending_order.push_back(peer_addr);
        }
        self.dead_lettered_pending.insert(peer_addr, entry);
    }

    /// Remove the intent saved for the dynamic neighbor at `peer_addr`. It also
    /// ends when a static neighbor that had the address since is deleted, but
    /// not when the add of that neighbor is undone.
    pub(super) fn take_dead_lettered_pending(
        &mut self,
        peer: &PeerKey,
    ) -> Option<DeadLetteredPending> {
        // Every dynamic neighbor is in the global table.
        if peer.vrf.is_some() {
            return None;
        }
        let peer_addr = peer.address;
        let saved = self.dead_lettered_pending.remove(&peer_addr)?;
        self.dead_lettered_pending_order
            .retain(|candidate| *candidate != peer_addr);
        Some(saved)
    }

    /// A runtime delete of the static neighbor at `peer_addr`, or a member
    /// that another range accepted there, ends the intent saved there, or marks
    /// it while a transaction can still be undone.
    pub(super) fn end_dead_lettered_pending(&mut self, peer: &PeerKey) {
        if self.limit_trial.is_none() || peer.vrf.is_some() {
            self.take_dead_lettered_pending(peer);
        } else if let Some(saved) = self.dead_lettered_pending.get_mut(&peer.address) {
            saved.ends_with_trial = true;
        }
    }

    /// The trial is over: its deletions are final, or `undone`.
    pub(super) fn settle_dead_lettered_pending(&mut self, undone: bool) {
        self.dead_lettered_pending
            .retain(|_, saved| undone || !saved.ends_with_trial);
        for saved in self.dead_lettered_pending.values_mut() {
            saved.ends_with_trial = false;
        }
        let kept = &self.dead_lettered_pending;
        self.dead_lettered_pending_order
            .retain(|address| kept.contains_key(address));
    }

    /// Drain any dead-lettered hot-apply / Route Refresh intent for a
    /// freshly accepted dynamic peer at this address and apply it to the
    /// new `ManagedPeer`. No-op if no entry exists.
    pub(super) fn restore_dead_lettered_pending(&mut self, peer_addr: IpAddr) {
        let Some(prev) = self.dead_lettered_pending.get(&peer_addr) else {
            return;
        };
        let Some(peer_key) = self.unique_peer_key_for_address(peer_addr) else {
            return;
        };
        let Some(managed) = self.peers.get(&peer_key) else {
            return;
        };
        if !prev.applies_to(
            managed.accepted_dynamic_range.as_ref(),
            managed.remote_asn,
            self.undoing_trial().is_some(),
        ) {
            self.end_dead_lettered_pending(&peer_key);
            return;
        }
        (managed.handle()).set_desired_graceful_shutdown(prev.graceful_shutdown);
        let Some(prev) = self.take_dead_lettered_pending(&peer_key) else {
            return;
        };
        let Some(managed) = self.peers.get_mut(&peer_key) else {
            return;
        };
        managed.pending_refresh = prev.refresh;
        managed.pending_export_apply = prev.export_apply;
        managed.advertise_graceful_shutdown = prev.graceful_shutdown;
        info!(
            peer = %peer_addr,
            pending_refresh = prev.refresh,
            pending_export_apply = prev.export_apply,
            advertise_graceful_shutdown = prev.graceful_shutdown,
            "restored dead-lettered hot-apply intent on dynamic peer re-establishment"
        );
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::{AcceptedDynamicRange, DynamicRange, select_dynamic_range};

    fn range(prefix: &str, group: &str) -> DynamicRange {
        let (addr, len) = prefix.split_once('/').expect("prefix has a '/'");
        DynamicRange {
            addr: addr.parse().expect("valid IP"),
            prefix_len: len.parse().expect("valid prefix length"),
            peer_group: group.to_string(),
            remote_asn: 65000,
            description: None,
            tcp_ao: None,
        }
    }

    fn matched_group(ranges: &[DynamicRange], addr: &str) -> Option<String> {
        select_dynamic_range(ranges, addr.parse::<IpAddr>().expect("valid IP"))
            .map(|r| r.peer_group.clone())
    }

    fn matched_attribution(ranges: &[DynamicRange], addr: &str) -> Option<AcceptedDynamicRange> {
        select_dynamic_range(ranges, addr.parse::<IpAddr>().expect("valid IP"))
            .map(DynamicRange::accepted_attribution)
    }

    #[test]
    fn most_specific_range_wins_when_wide_declared_first() {
        // /16 declared before the more-specific /24.
        let ranges = vec![range("10.0.0.0/16", "wide"), range("10.0.5.0/24", "narrow")];
        assert_eq!(
            matched_group(&ranges, "10.0.5.7").as_deref(),
            Some("narrow")
        );
        // An address inside the /16 but outside the /24 falls to the wider range.
        assert_eq!(matched_group(&ranges, "10.0.9.7").as_deref(), Some("wide"));
    }

    #[test]
    fn most_specific_range_wins_when_narrow_declared_first() {
        // Reversed declaration order — the result must not depend on it.
        let ranges = vec![range("10.0.5.0/24", "narrow"), range("10.0.0.0/16", "wide")];
        assert_eq!(
            matched_group(&ranges, "10.0.5.7").as_deref(),
            Some("narrow")
        );
        assert_eq!(matched_group(&ranges, "10.0.9.7").as_deref(), Some("wide"));
    }

    #[test]
    fn catch_all_default_route_loses_to_a_more_specific_range() {
        let ranges = vec![range("0.0.0.0/0", "any"), range("192.0.2.0/24", "doc")];
        assert_eq!(matched_group(&ranges, "192.0.2.1").as_deref(), Some("doc"));
        assert_eq!(
            matched_group(&ranges, "203.0.113.9").as_deref(),
            Some("any")
        );
    }

    #[test]
    fn accepted_attribution_uses_effective_prefix_key() {
        let ranges = vec![range("10.0.0.9/24", "ix-members")];
        assert_eq!(
            matched_attribution(&ranges, "10.0.0.77"),
            Some(AcceptedDynamicRange {
                addr: "10.0.0.0".parse().unwrap(),
                prefix_len: 24,
                peer_group: "ix-members".to_string(),
            })
        );
    }

    #[test]
    fn no_match_returns_none_and_v4_v6_do_not_cross() {
        let ranges = vec![range("10.0.0.0/8", "v4"), range("2001:db8::/32", "v6")];
        assert_eq!(matched_group(&ranges, "192.168.1.1"), None);
        // A v6 peer must not match a v4 range, and vice versa.
        assert_eq!(matched_group(&ranges, "2001:db8::1").as_deref(), Some("v6"));
        assert_eq!(matched_group(&ranges, "10.1.2.3").as_deref(), Some("v4"));
    }

    #[test]
    fn a_default_ipv6_range_covers_every_address() {
        let ranges = vec![range("::/0", "any")];
        assert_eq!(
            matched_group(&ranges, "2001:db8::1").as_deref(),
            Some("any")
        );
        assert_eq!(matched_group(&ranges, "10.1.2.3"), None);
    }
}
