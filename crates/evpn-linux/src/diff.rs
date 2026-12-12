//! Pure diff function — the heart of the EVPN Linux reconciler.
//!
//! [`compute_diff`] takes desired intent + kernel snapshot + previously-
//! applied set + per-instance probe results, and returns a [`Plan`] of
//! [`crate::DataplaneOp`]s the actor should attempt to apply. The
//! function is pure: no I/O or clocks. That makes the entire
//! reconciliation contract unit-testable without touching netlink.
//!
//! ## Foreign-entry preservation (ADR-0054 §5/§6/§7)
//!
//! The function structurally cannot emit a delete for an FDB entry
//! rustbgpd never programmed. The delete pass iterates [`OwnedSet`],
//! not [`KernelSnapshot`], so:
//!
//! - kernel-learned local MACs (dynamic, no `extern_learn`),
//! - operator-static FDB entries (`permanent` / `noarp`),
//! - entries owned by other agents,
//!
//! are all invisible to the delete logic. They are visible to the
//! create/update pass — but only for the purpose of *skipping* a
//! competing operation, never for overwriting.
//!
//! ## Mobility update path
//!
//! When the same `(VNI, MAC)` shows up in both `desired` and
//! `last_applied` but with a different VTEP IP, an
//! [`crate::DataplaneOp::UpdateRemoteFdb`] is emitted. Mobility
//! sequence is not the trigger — the dst change is. The sequence is
//! recorded on apply (in [`crate::OwnedEntry::last_applied_seq`]) so a
//! later snapshot whose seq is *lower* than what we believe we
//! applied flags a stale race for the next reconcile.
//!
//! The kernel may have an entry under `(VNI, MAC)` with a different
//! `dst` but no `extern_learn` flag — that's a foreign entry the
//! operator placed by hand. Skip; never overwrite.

use std::collections::{BTreeMap, BTreeSet, btree_map::Entry};

use rustbgpd_evpn::{
    EvpnInstanceId, EvpnInstanceTable, MacAddress, RemoteMacEntry, RemoteMacTable, group_members,
};

use crate::dataplane::DataplaneOp;
use crate::group_state::{AliasGroupKey, GroupOwnedMap};
use crate::snapshot::{
    ForeignFdbEntries, InstanceProbes, KernelFdbEntry, KernelSnapshot, OwnedEntry, OwnedEntryKind,
    OwnedSet, peer_sync_vlan_members,
};

/// Output of a single diff pass.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Plan {
    /// Operations to attempt, in deterministic order: deletes first
    /// (including transition removes pushed from Pass 1/1b — e.g.,
    /// `SingleDst → FdbNhg` emits `RemoveRemoteFdb` here), then
    /// creates (sorted by `(VNI, MAC)`), then updates. This ordering
    /// makes transition pairs (`Remove → Install`) safe within a
    /// single plan even though the per-MAC ops target the same
    /// kernel row. The actor applies serially with per-op backoff on
    /// failure, and runs FDB writes that failed before last.
    pub ops: Vec<DataplaneOp>,
    /// `(VNI, MAC)` keys whose multi-homed Type 2 entry contains at
    /// least one IPv6 alias and therefore fell back to the single-dst
    /// path this pass. ADR-0059 slice 3b emits one warn per
    /// *transition into fallback* — the reconcile actor compares this
    /// set against the previous pass to suppress steady-state spam.
    /// Empty when no entries fall back.
    pub ipv6_alias_fallback_keys: BTreeSet<(EvpnInstanceId, MacAddress)>,
    /// `(VNI, MAC)` keys whose operation was withheld this pass
    /// because a same-key FOREIGN kernel row (not `extern_learn` /
    /// not ours) occupies the slot — a netlink `replace` would
    /// silently adopt-and-overwrite another agent's state, and a
    /// delete would tear down a row we no longer own. Fail closed:
    /// nothing is emitted for these keys; the reconcile actor logs a
    /// warning on the transition into blocked, bumps the
    /// foreign-state counters, and relinquishes stale ownership.
    /// Level-triggered: once the foreign row goes away the next pass
    /// emits normally.
    pub foreign_blocked_keys: BTreeSet<(EvpnInstanceId, MacAddress)>,
    /// VNIs whose ingress-replication flood list was withheld this pass
    /// because their kernel zero-MAC entry is foreign (an operator or
    /// another agent wrote it without `extern_learn`). Same fail-closed,
    /// level-triggered contract as [`Self::foreign_blocked_keys`]: no
    /// append or removal touches the entry until it goes away.
    pub foreign_blocked_flood_vnis: BTreeSet<EvpnInstanceId>,
}

impl Plan {
    /// `true` if no operations are scheduled — i.e., the kernel is
    /// already in the desired state.
    #[must_use]
    pub fn is_noop(&self) -> bool {
        self.ops.is_empty()
    }

    /// Number of scheduled operations.
    #[must_use]
    pub fn len(&self) -> usize {
        self.ops.len()
    }

    /// Alias of [`Self::is_noop`] satisfying clippy's
    /// `len-without-is-empty` lint. Prefer [`Self::is_noop`] in
    /// reconciliation code; the empty plan and a no-op pass are the
    /// same thing semantically.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ops.is_empty()
    }
}

/// Compute the operations needed to bring `snapshot` (kernel state)
/// into agreement with `desired` (the intent), using `last_applied`
/// to identify rustbgpd-owned entries and `probes` to scope work to
/// Ready instances. `instances` carries the per-VNI policy bits
/// (currently `apply_aliasing_ecmp`); VNIs absent from the table
/// default to the production posture (aliasing enabled) — the
/// `probes` readiness gate is the real install/no-install boundary.
///
/// See module docs for the foreign-entry preservation invariant.
#[must_use]
#[expect(
    clippy::too_many_lines,
    reason = "the diff keeps all dataplane object classes in dependency order"
)]
pub fn compute_diff(
    desired: &RemoteMacTable,
    snapshot: &KernelSnapshot,
    last_applied: &OwnedSet,
    probes: &InstanceProbes,
    groups: &GroupOwnedMap,
    instances: &EvpnInstanceTable,
) -> Plan {
    let foreign = ForeignFdbEntries::new(snapshot.iter_fdb());
    let mut creates: Vec<DataplaneOp> = Vec::new();
    let mut updates: Vec<DataplaneOp> = Vec::new();
    let mut deletes: Vec<DataplaneOp> = Vec::new();
    // Row-shape conversion pairs (ADR-0083 hazard: the kernel rejects
    // in-place dst↔nhid conversion with -EOPNOTSUPP). Each conversion
    // contributes its Remove and its Add/Install as ADJACENT ops so
    // the per-MAC forwarding gap spans one op, never a batch — the
    // plan-level deletes→creates split would batch all removes ahead
    // of all adds across MACs. dst→nhid conversions ride the
    // `InstallFdbNhg::convert_from_dst` flag (delete→add inside one
    // op); the pairs staged here are the directions that need a
    // distinct remove op for refcount / ownership bookkeeping
    // (nhid→dst via `RemoveFdbNhg`, marker-row nhid→dst via
    // `RemoveRemoteFdb`, and group-key drift).
    let mut conversions: Vec<DataplaneOp> = Vec::new();

    peer_sync_pass(
        desired,
        snapshot,
        last_applied,
        probes,
        instances,
        &mut creates,
        &mut deletes,
    );

    // Pass 1b helpers — track which (VNI, ESI, EthTag) groups have
    // already been considered for member-set diff, so two MACs
    // sharing the same group_key produce at most one
    // `UpdateFdbNhgMembers` op per pass.
    let mut group_seen: BTreeSet<AliasGroupKey> = BTreeSet::new();

    // Collect every (VNI, MAC) that hit the IPv6-fallback arm this
    // pass. The reconcile actor diffs this against the previous
    // pass's set so the warn fires once per *transition into
    // fallback*, not once per reconcile. Empty when no entries fall
    // back.
    let mut ipv6_alias_fallback_keys: BTreeSet<(EvpnInstanceId, MacAddress)> = BTreeSet::new();

    // LAN-283: keys withheld because a foreign kernel row occupies
    // the exact slot. See `Plan::foreign_blocked_keys`.
    let mut foreign_blocked: BTreeSet<(EvpnInstanceId, MacAddress)> = BTreeSet::new();

    // A foreign-blocked owner retains its current group reference, including
    // during withdrawal or a desired group/VLAN change. Freeze that group's
    // setup and member updates so another MAC cannot retarget the retained row.
    let mut frozen_groups = BTreeSet::new();
    for (&(vni, mac), owned) in last_applied.iter() {
        if let OwnedEntryKind::FdbNhg { group_key } = owned.kind
            && (foreign.contains(vni, mac, owned.vlan)
                || (desired.get(vni, mac).is_some()
                    && foreign.contains(vni, mac, desired_vlan(instances, vni))))
        {
            frozen_groups.insert(group_key);
            foreign_blocked.insert((vni, mac));
        }
    }

    // A segment key is shareable only when every eligible MAC agrees on
    // membership and standby. In particular, single-active MACs can name
    // different advertising PEs (RFC 7432 §14.1.1); neither MAC may replace
    // the other's destination. Detect conflicts before emitting any group op.
    let mut group_intents = BTreeMap::new();
    let mut conflicting_groups = BTreeSet::new();
    for (&(vni, mac), entry) in desired.iter() {
        let Some((esi, tag)) = entry.alias_group_key else {
            continue;
        };
        if !probes.is_ready(vni)
            || !all_same_family(entry)
            || instances.get(vni).is_some_and(|i| !i.apply_aliasing_ecmp)
        {
            continue;
        }
        // Match the NHG emission ownership gate, including the old slot
        // during VLAN conversion. A blocked MAC cannot contribute new intent;
        // its retained current group is frozen separately above.
        let vlan = desired_vlan(instances, vni);
        if foreign.contains(vni, mac, vlan)
            || last_applied
                .get(vni, mac)
                .is_some_and(|owned| owned.vlan != vlan && foreign.contains(vni, mac, owned.vlan))
        {
            continue;
        }
        let key = AliasGroupKey::new(vni, esi, tag);
        let intent = (group_members(entry), entry.single_active_backup_vtep_ip);
        match group_intents.entry(key) {
            Entry::Vacant(slot) => {
                slot.insert(intent);
            }
            Entry::Occupied(slot) if slot.get() != &intent => {
                conflicting_groups.insert(key);
            }
            Entry::Occupied(_) => {}
        }
    }

    // Pass 1 + 1b — creates / updates. Scoped to Ready instances;
    // entries for NotReady / Unbound instances contribute zero ops.
    for (&(vni, mac), entry) in desired.iter() {
        if !probes.is_ready(vni) {
            continue;
        }
        let vlan = desired_vlan(instances, vni);

        // Decide single-dst vs FDB-NHG path on three dimensions:
        //   - `alias_group_key`: Some(_) when the wire intent
        //     carries a multi-homed `(ESI, EthernetTag)` group key
        //     (slice 1).
        //   - `all_same_family`: false when the entry mixes v4 and
        //     v6 across primary + aliases. Homogeneous v4 OR v6
        //     both program through the FDB-NHG path (slice 3.5
        //     PR 3 enabled IPv6 alias members; projection
        //     normally drops mismatched aliases before the diff
        //     sees them, so the false arm here is mostly defensive).
        //     Records the key so the reconcile actor can warn once
        //     per enter-fallback transition.
        //   - `aliasing_enabled`: false when the operator set
        //     `apply_aliasing_ecmp = false` for this VNI (slice
        //     3.5 PR 1 off-switch). When the operator turned it
        //     off, there's no mixed-family fallback to warn about —
        //     the dispatch is just "go to single-dst", same as
        //     single-homed.
        let aliasing_enabled = instances.get(vni).is_none_or(|i| i.apply_aliasing_ecmp);
        match (
            entry.alias_group_key,
            all_same_family(entry),
            aliasing_enabled,
        ) {
            (Some(portable_key), true, true)
                if !conflicting_groups.contains(&AliasGroupKey::new(
                    vni,
                    portable_key.0,
                    portable_key.1,
                )) =>
            {
                // FDB-NHG path — all-active aliasing groups and
                // ADR-0083 single-active one-member groups (the
                // latter distinguished by
                // `single_active_backup_vtep_ip`).
                let linux_key = AliasGroupKey::new(vni, portable_key.0, portable_key.1);
                if frozen_groups.contains(&linux_key) {
                    continue;
                }
                emit_fdb_nhg_pass(
                    vni,
                    mac,
                    vlan,
                    entry,
                    linux_key,
                    last_applied,
                    snapshot,
                    &foreign,
                    groups,
                    &mut group_seen,
                    &mut creates,
                    &mut updates,
                    &mut conversions,
                    &mut foreign_blocked,
                );
            }
            (Some(_), false, true) => {
                // Mixed-family fallback — alias-aware *and*
                // aliasing is enabled, but the entry mixes v4 and
                // v6. Projection (`crates/evpn/src/projection.rs`)
                // normally drops mismatched aliases before the
                // diff sees them, so this arm is a defensive
                // safety net for hand-rolled / operator-static
                // entries that bypassed projection. Records the
                // key so the reconcile actor can warn once on the
                // transition into fallback. NOT reached when
                // `aliasing_enabled = false` (the off-switch arm
                // handles all multi-homed entries on that VNI
                // regardless of family — no misleading warn when
                // the operator intentionally disabled aliasing).
                // The `ipv6_alias_fallback_keys` field name is
                // retained for one release — the keys now
                // identify entries that *fell back* to single-dst,
                // regardless of the family-mix shape that
                // triggered it.
                ipv6_alias_fallback_keys.insert((vni, mac));
                emit_single_dst_pass(
                    vni,
                    mac,
                    vlan,
                    entry,
                    snapshot,
                    &foreign,
                    last_applied,
                    groups,
                    &mut creates,
                    &mut updates,
                    &mut conversions,
                    &mut foreign_blocked,
                );
            }
            _ => {
                // Catch-all single-dst:
                //   - Conflicting same-key group intent: preserve each MAC's
                //     primary. Existing group refs are removed by the usual
                //     conversion path; agreement restores sharing next pass.
                //   - (None, _, _) — single-homed entry, slice 1 shape.
                //   - (Some(_), _, false) — multi-homed entry on a VNI
                //     with the operator off-switch flipped. Same path
                //     as single-homed; no fallback record. The
                //     `FdbNhg → SingleDst` transition (when last_applied
                //     carries FdbNhg) is handled inside
                //     `emit_single_dst_pass` via `last_applied` lookup,
                //     so the diff converges cleanly *if* the instance
                //     table ever mutates at runtime. Today the table
                //     is pinned at startup (`[[evpn_instances]]`
                //     reload reverts edits) — the transition only
                //     fires across a daemon restart that takes the
                //     flip via the startup config snapshot.
                emit_single_dst_pass(
                    vni,
                    mac,
                    vlan,
                    entry,
                    snapshot,
                    &foreign,
                    last_applied,
                    groups,
                    &mut creates,
                    &mut updates,
                    &mut conversions,
                    &mut foreign_blocked,
                );
            }
        }
    }

    // Pass 2 — deletes. Iterate `last_applied`, NEVER the kernel
    // snapshot. This makes foreign-entry preservation a structural
    // property of the algorithm, not a runtime check.
    for (&(vni, mac), owned) in last_applied.iter() {
        let still_desired = desired.get(vni, mac).is_some();
        let instance_ready = probes.is_ready(vni);

        if still_desired && instance_ready {
            continue;
        }

        if foreign.contains(vni, mac, owned.vlan) {
            foreign_blocked.insert((vni, mac));
            continue;
        }
        match owned.kind {
            OwnedEntryKind::SingleDst { .. } => {
                // Existing single-dst delete: check kernel snapshot,
                // emit RemoveRemoteFdb only if the kernel still has
                // *our* row. Interface flap / manual `bridge fdb del`
                // is a no-op for this pass — the actor's OwnedSet
                // drift self-heals on the next successful reconcile.
                // A same-key row that is NOT extern_learned means a
                // foreign writer replaced ours (LAN-283): never emit
                // the delete — the foreign row must survive our
                // withdrawal / NotReady drain.
                match snapshot.find_fdb_in_vlan(vni, mac, owned.vlan) {
                    Some(kernel) if kernel.is_owned_remote() => {
                        deletes.push(DataplaneOp::RemoveRemoteFdb {
                            vni,
                            mac,
                            vlan: owned.vlan,
                        });
                    }
                    Some(_) => {
                        foreign_blocked.insert((vni, mac));
                    }
                    None => {}
                }
            }
            OwnedEntryKind::FdbNhg { group_key } => {
                // FDB-NHG delete: emit even when the snapshot has no
                // row (the coordinator is idempotent — slice 3a
                // `apply_remove_fdb_nhg_row` uses
                // `classify_remove_apply_error` → ENOENT-as-ACK, and
                // nhid-row drift detection from RTNLGRP_NEIGH is
                // incomplete per research §8) — but never when the
                // row present at the key is foreign (LAN-283).
                deletes.push(DataplaneOp::RemoveFdbNhg {
                    vni,
                    mac,
                    vlan: owned.vlan,
                    group_key,
                });
            }
        }
    }

    // Order: deletes (Pass 2 withdrawals) → conversions (adjacent
    // per-MAC Remove→Add/Install pairs from Pass 1/1b row-shape
    // transitions — `FdbNhg → SingleDst`, marker-row nhid→dst,
    // group-key drift) → creates → updates. Keeping each
    // conversion's Remove immediately before its Add bounds the
    // forwarding gap to one op per MAC (the ADR-0083 row-shape
    // hazard); the `SingleDst → FdbNhg` direction needs no pair at
    // all — its delete→add runs inside one `InstallFdbNhg` via
    // `convert_from_dst`. Mobility-style `UpdateRemoteFdb` ops stay
    // in `updates` because they're atomic netlink REPLACE calls, no
    // remove needed.
    // De-dupe redundant `UpdateFdbNhgMembers` ops: if the same plan
    // also carries an `InstallFdbNhg` for the same `group_key`
    // (whether in `creates` or inside a conversion pair), the
    // Install path's REPLACE branch in `apply_nhg_op` already covers
    // the member-set update, so emitting the Update would be a second
    // REPLACE on the same NHID — wasted netlink churn and a more
    // complicated failure-classification surface.
    let install_group_keys: BTreeSet<AliasGroupKey> = creates
        .iter()
        .chain(conversions.iter())
        .filter_map(|op| match op {
            DataplaneOp::InstallFdbNhg { group_key, .. } => Some(*group_key),
            _ => None,
        })
        .collect();
    if !install_group_keys.is_empty() {
        updates.retain(|op| match op {
            DataplaneOp::UpdateFdbNhgMembers { group_key, .. } => {
                !install_group_keys.contains(group_key)
            }
            _ => true,
        });
    }

    let foreign_blocked_flood_vnis = flood_pass(
        desired,
        snapshot,
        last_applied,
        probes,
        &mut creates,
        &mut deletes,
    );

    let mut ops = deletes;
    ops.append(&mut conversions);
    ops.append(&mut creates);
    ops.append(&mut updates);
    Plan {
        ops,
        ipv6_alias_fallback_keys,
        foreign_blocked_keys: foreign_blocked,
        foreign_blocked_flood_vnis,
    }
}

/// Resolve desired peer-sync attachment using the same readiness gates as apply planning.
pub(crate) fn peer_sync_target(
    desired: &RemoteMacTable,
    snapshot: &KernelSnapshot,
    probes: &InstanceProbes,
    instances: &EvpnInstanceTable,
    vni: EvpnInstanceId,
    mac: MacAddress,
) -> Option<(Option<u16>, u32)> {
    if !probes.is_ready(vni) {
        return None;
    }
    let interface = desired.peer_sync_fdb().get(&(vni, mac))?;
    let port = snapshot.bridge_ports.get(interface)?;
    let bridge = snapshot.links.get(instances.get(vni)?.bridge.as_ref()?)?;
    bridge
        .ce_port_ifindexes
        .contains(&port.ifindex)
        .then_some((desired_vlan(instances, vni), port.ifindex))
}

/// Local learns and foreign static rows always take precedence over peer sync.
#[expect(
    clippy::too_many_lines,
    reason = "peer-sync repair validates complete scoped ownership before ordering guarded removal and replacement"
)]
fn peer_sync_pass(
    desired: &RemoteMacTable,
    snapshot: &KernelSnapshot,
    owned: &OwnedSet,
    probes: &InstanceProbes,
    instances: &EvpnInstanceTable,
    creates: &mut Vec<DataplaneOp>,
    deletes: &mut Vec<DataplaneOp>,
) {
    let target = |vni, mac| peer_sync_target(desired, snapshot, probes, instances, vni, mac);
    for (&(vni, vlan, mac), &ifindex) in &owned.peer_sync {
        if target(vni, mac) != Some((vlan, ifindex)) {
            deletes.push(DataplaneOp::RemovePeerSyncFdb {
                vni,
                mac,
                vlan,
                ifindex,
            });
        }
    }
    if desired.peer_sync_fdb().is_empty() {
        return;
    }
    // Local dynamic learns take precedence over peer sync, but must stay out
    // of the ordinary remote index so remote MAC mobility can still converge.
    let mut foreign = ForeignFdbEntries::new(snapshot.iter_fdb());
    let mut memberships = BTreeMap::new();
    let mut local_rows = BTreeMap::<_, Vec<_>>::new();
    for (&(vni, vlan, mac), (port, row)) in &snapshot.local_fdb {
        if !row.is_extern_learned() {
            foreign.insert(vni, vlan, mac);
        }
        local_rows
            .entry((vni, mac))
            .or_default()
            .push((vlan, *port, row));
    }
    for &(vni, mac) in desired.peer_sync_fdb().keys() {
        let Some((vlan, ifindex)) = target(vni, mac) else {
            continue;
        };
        let key = (vni, vlan, mac);
        if let Some((port, row)) = snapshot.local_fdb.get(&key)
            && (!row.is_extern_learned() || *port != ifindex)
        {
            continue;
        }
        // Unscoped bridge removal can affect every VLAN sibling. Preserve
        // foreign rows across that entire scope before planning a conversion.
        if foreign.contains(vni, mac, vlan) {
            continue;
        }
        // Unsupported overlay conversion must also preserve a partial local
        // set: validate it before queuing any peer-sync repair removal.
        let adopted_overlay = snapshot
            .find_fdb_in_vlan(vni, mac, vlan)
            .filter(|_| owned.get(vni, mac).is_none_or(|entry| entry.vlan != vlan));
        if adopted_overlay.is_some_and(|row| row.dst.is_none() || row.nh_id.is_some()) {
            continue;
        }
        let canonical_present = snapshot.local_fdb.contains_key(&key);
        if vlan.is_none() {
            let members = memberships.entry((vni, ifindex)).or_insert_with(|| {
                instances
                    .get(vni)
                    .and_then(|instance| instance.bridge.as_ref())
                    .and_then(|name| snapshot.links.get(name))
                    .and_then(|bridge| peer_sync_vlan_members(bridge, ifindex))
            });
            if let Some(members) = members {
                // Do not dismantle a partial set when an unrecognized row would
                // prevent its replacement. Group observations once per pass.
                if local_rows.get(&(vni, mac)).is_some_and(|rows| {
                    rows.iter().any(|(row_vlan, port, row)| {
                        *port != ifindex
                            || !row.is_extern_learned()
                            || row_vlan.is_some_and(|member| !members.contains(&member))
                    })
                }) {
                    continue;
                }
                let complete = canonical_present
                    && members.iter().all(|&member| {
                        snapshot
                            .local_fdb
                            .get(&(vni, Some(member), mac))
                            .is_some_and(|(port, row)| *port == ifindex && row.is_extern_learned())
                    });
                if !complete {
                    if canonical_present {
                        deletes.push(DataplaneOp::RemovePeerSyncFdb {
                            vni,
                            mac,
                            vlan,
                            ifindex,
                        });
                    } else {
                        // Without canonical ownership an unscoped delete is a
                        // no-op. Remove only observed, validated marked siblings.
                        for &member in members.iter() {
                            if owned.peer_sync.get(&(vni, Some(member), mac)) != Some(&ifindex)
                                && snapshot
                                    .local_fdb
                                    .get(&(vni, Some(member), mac))
                                    .is_some_and(|(port, row)| {
                                        *port == ifindex && row.is_extern_learned()
                                    })
                            {
                                deletes.push(DataplaneOp::RemovePeerSyncFdb {
                                    vni,
                                    mac,
                                    vlan: Some(member),
                                    ifindex,
                                });
                            }
                        }
                    }
                } else if owned.peer_sync.get(&key) == Some(&ifindex) {
                    continue;
                }
            } else if canonical_present && owned.peer_sync.get(&key) == Some(&ifindex) {
                continue;
            }
        } else if canonical_present && owned.peer_sync.get(&key) == Some(&ifindex) {
            continue;
        }
        // Ordinary ownership withdrawal already removes its overlay row.
        // A marked single-dst row adopted at startup must convert immediately,
        // without waiting for the orphan-reap grace. Untracked NHG rows need
        // their group ownership path and must not use single-dst removal.
        if adopted_overlay.is_some() {
            deletes.push(DataplaneOp::RemoveRemoteFdb { vni, mac, vlan });
        }
        creates.push(DataplaneOp::AddPeerSyncFdb {
            vni,
            mac,
            vlan,
            ifindex,
        });
    }
}

/// Ingress-replication flood rows: append each desired remote VTEP on a
/// Ready instance that is not already both in the kernel entry and
/// owned, and remove each owned destination that is no longer desired
/// (or whose instance left Ready). Deletes iterate the owned set, never
/// the kernel entry. A foreign zero-MAC entry withholds the whole VNI;
/// see [`Plan::foreign_blocked_flood_vnis`].
fn flood_pass(
    desired: &RemoteMacTable,
    snapshot: &KernelSnapshot,
    last_applied: &OwnedSet,
    probes: &InstanceProbes,
    creates: &mut Vec<DataplaneOp>,
    deletes: &mut Vec<DataplaneOp>,
) -> BTreeSet<EvpnInstanceId> {
    let foreign = |vni| snapshot.flood(vni).is_some_and(|entry| !entry.owned);
    let mut blocked = BTreeSet::new();
    for (vni, vteps) in desired.iter_flood_vteps() {
        if !probes.is_ready(vni) {
            continue;
        }
        if foreign(vni) {
            blocked.insert(vni);
            continue;
        }
        let kernel = snapshot.flood(vni);
        for &dst in vteps {
            let present = kernel.is_some_and(|entry| entry.dsts.contains(&dst));
            if !(present && last_applied.owns_flood(vni, dst)) {
                creates.push(DataplaneOp::AddFloodFdb { vni, dst });
            }
        }
    }
    for (vni, dst) in last_applied.iter_flood() {
        let still_desired = probes.is_ready(vni)
            && desired
                .flood_vteps(vni)
                .is_some_and(|vteps| vteps.contains(&dst));
        if still_desired {
            continue;
        }
        if foreign(vni) {
            blocked.insert(vni);
            continue;
        }
        // Emitted even when the row already vanished: removal of a
        // missing destination is success and clears the stale claim.
        deletes.push(DataplaneOp::RemoveFloodFdb { vni, dst });
    }
    blocked
}

/// `true` when `entry.remote_vtep_ip` and every `alias_vtep_ips`
/// member share the same address family (all IPv4 or all IPv6).
/// Slice 1's projection enforces same-family-per-`(ESI,
/// EthernetTag)` so mixed-family entries are normally dropped
/// before the diff sees them; this check is the defensive guard
/// for hand-rolled / operator-static entries that bypassed
/// projection. ADR-0059 slice 3.5 PR 3 enabled homogeneous v6
/// alias members alongside v4, so the gate moved from "all v4"
/// to "homogeneous family".
fn all_same_family(entry: &RemoteMacEntry) -> bool {
    let primary_is_v4 = entry.remote_vtep_ip.is_ipv4();
    entry
        .alias_vtep_ips
        .iter()
        .all(|ip| ip.is_ipv4() == primary_is_v4)
}

fn desired_vlan(instances: &EvpnInstanceTable, vni: EvpnInstanceId) -> Option<u16> {
    instances
        .get(vni)
        .and_then(|inst| inst.bridge_vlan.map(rustbgpd_evpn::BridgeVlan::as_u16))
}

/// `true` when the normal diff programs this desired entry through the
/// single-dst path rather than an FDB nexthop group. Mirrors the
/// dispatch in [`compute_diff`] for the shape gates the scoped tracked
/// SELF-leg pass needs; same-key conflicting group intents still take
/// the single-dst arm in the diff without being modelled here.
#[must_use]
pub(crate) fn desired_programs_single_dst(
    entry: &RemoteMacEntry,
    instance: Option<&rustbgpd_evpn::EvpnInstance>,
) -> bool {
    entry.alias_group_key.is_none()
        || instance.is_none_or(|instance| !instance.apply_aliasing_ecmp)
        || !all_same_family(entry)
}

/// Pass 1 / IPv6-fallback emission — emit `AddRemoteFdb` /
/// `UpdateRemoteFdb` for a single-dst entry.
#[expect(
    clippy::too_many_arguments,
    reason = "the pass shares the diff accumulator and its destination context"
)]
fn emit_single_dst_pass(
    vni: EvpnInstanceId,
    mac: MacAddress,
    vlan: Option<u16>,
    entry: &RemoteMacEntry,
    snapshot: &KernelSnapshot,
    foreign: &ForeignFdbEntries,
    last_applied: &OwnedSet,
    groups: &GroupOwnedMap,
    creates: &mut Vec<DataplaneOp>,
    updates: &mut Vec<DataplaneOp>,
    conversions: &mut Vec<DataplaneOp>,
    foreign_blocked: &mut BTreeSet<(EvpnInstanceId, MacAddress)>,
) {
    if foreign.contains(vni, mac, vlan) {
        if snapshot
            .find_fdb_in_vlan(vni, mac, vlan)
            .is_none_or(|row| !row.is_kernel_learned_local())
        {
            foreign_blocked.insert((vni, mac));
        }
        return;
    }
    if let Some(owned) = last_applied.get(vni, mac)
        && owned.vlan != vlan
    {
        // LAN-283: the conversion pair below deletes the row at the
        // owned VLAN and adds at the desired VLAN without consulting
        // the snapshot. If a foreign row sits at either key, emitting
        // would clobber it — fail closed for this MAC instead.
        if foreign.contains(vni, mac, owned.vlan) {
            foreign_blocked.insert((vni, mac));
            return;
        }
        match owned.kind {
            OwnedEntryKind::SingleDst { .. } => conversions.push(DataplaneOp::RemoveRemoteFdb {
                vni,
                mac,
                vlan: owned.vlan,
            }),
            OwnedEntryKind::FdbNhg { group_key } => conversions.push(DataplaneOp::RemoveFdbNhg {
                vni,
                mac,
                vlan: owned.vlan,
                group_key,
            }),
        }
        conversions.push(DataplaneOp::AddRemoteFdb {
            vni,
            mac,
            vlan,
            dst: entry.remote_vtep_ip,
        });
        return;
    }

    // Transition: previously installed as FdbNhg, now wants single-dst
    // (the ES degraded to one PE / lost its backup, or the segment
    // config went away). The kernel rejects converting an nhid row to
    // a dst row in place (-EOPNOTSUPP), so this is an explicit
    // delete→add — emitted as an ADJACENT pair into `conversions` so
    // the per-MAC gap spans one op (ADR-0083 row-shape hazard), and
    // the Remove rides `RemoveFdbNhg` because the group refcount /
    // teardown bookkeeping lives on that path (MACs leave before the
    // group is deleted — never-through-empty). RemoveFdbNhg is
    // idempotent on `ENOENT` (slice 3a `classify_remove_apply_error`),
    // so we emit unconditionally without gating on the kernel
    // snapshot.
    if let Some(owned) = last_applied.get(vni, mac)
        && let OwnedEntryKind::FdbNhg { group_key } = owned.kind
    {
        conversions.push(DataplaneOp::RemoveFdbNhg {
            vni,
            mac,
            vlan,
            group_key,
        });
        // That delete spares a row on any other nexthop, which the kernel
        // won't convert in place either. Clear it like an untracked one.
        let tracked = groups.group(&group_key).map(|group| group.id);
        if snapshot
            .find_fdb_in_vlan(vni, mac, vlan)
            .is_some_and(|row| row.nh_id.is_some() && row.nh_id != tracked)
        {
            conversions.push(DataplaneOp::RemoveRemoteFdb { vni, mac, vlan });
        }
        conversions.push(DataplaneOp::AddRemoteFdb {
            vni,
            mac,
            vlan,
            dst: entry.remote_vtep_ip,
        });
        return;
    }

    match snapshot.find_fdb_in_vlan(vni, mac, vlan) {
        None => {
            creates.push(DataplaneOp::AddRemoteFdb {
                vni,
                mac,
                vlan,
                dst: entry.remote_vtep_ip,
            });
        }
        Some(kernel_entry) => {
            handle_existing_kernel_entry(
                vni,
                mac,
                kernel_entry,
                entry.remote_vtep_ip,
                vlan,
                last_applied,
                updates,
                conversions,
                foreign_blocked,
            );
        }
    }
}

/// Pass 1b emission — `InstallFdbNhg` / `UpdateFdbNhgMembers` /
/// transitions when the entry is FDB-NHG-eligible (all-active
/// aliasing, or ADR-0083 single-active with a backup — the entry's
/// `single_active_backup_vtep_ip` rides every Install/Update so the
/// coordinator can pre-create + pin the backup NH).
#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "the FDB/NHG pass keeps its ordered object reconciliation together"
)]
fn emit_fdb_nhg_pass(
    vni: EvpnInstanceId,
    mac: MacAddress,
    vlan: Option<u16>,
    entry: &RemoteMacEntry,
    linux_key: AliasGroupKey,
    last_applied: &OwnedSet,
    snapshot: &KernelSnapshot,
    foreign: &ForeignFdbEntries,
    groups: &GroupOwnedMap,
    group_seen: &mut BTreeSet<AliasGroupKey>,
    creates: &mut Vec<DataplaneOp>,
    updates: &mut Vec<DataplaneOp>,
    conversions: &mut Vec<DataplaneOp>,
    foreign_blocked: &mut BTreeSet<(EvpnInstanceId, MacAddress)>,
) {
    // LAN-283 fail-closed gate: a foreign row at the desired key (or
    // at the previously-owned VLAN key for the conversion arm) blocks
    // every per-MAC emission below — Install with `convert_from_dst`,
    // the group-key-drift Remove→Install pair, and the drift-repair
    // re-Install would all replace or delete another agent's row.
    // Foreign-entry preservation for the fresh-install arm used to
    // live in a local `fdb_nhg_install_safe` check; this gate
    // subsumes it and extends it to the owned arms. The caller also freezes
    // group mutation when another retained reference is foreign-blocked.
    if foreign.contains(vni, mac, vlan) {
        foreign_blocked.insert((vni, mac));
        tracing::trace!(
            ?vni,
            mac = %mac,
            "FDB-NHG emission skipped: foreign kernel row at this (vni, mac)"
        );
        return;
    }
    if let Some(owned) = last_applied.get(vni, mac)
        && owned.vlan != vlan
        && foreign.contains(vni, mac, owned.vlan)
    {
        foreign_blocked.insert((vni, mac));
        return;
    }

    let canonical = group_members(entry);
    let standby = entry.single_active_backup_vtep_ip;

    // ADR-0083 row-shape hazard: an existing dst-shaped (`NDA_DST`)
    // kernel row cannot be converted to an nhid row in place — the
    // kernel rejects it with -EOPNOTSUPP. When the kernel currently
    // holds a dst row at this MAC, the Install must delete→add per
    // row (`convert_from_dst`).
    let kernel_dst_row = snapshot
        .find_fdb_in_vlan(vni, mac, vlan)
        .is_some_and(|k| k.nh_id.is_none());

    if let Some(owned) = last_applied.get(vni, mac)
        && emit_fdb_nhg_vlan_conversion(
            vni,
            mac,
            vlan,
            owned,
            linux_key,
            &canonical,
            standby,
            kernel_dst_row,
            conversions,
        )
    {
        return;
    }

    let owned_kind = last_applied.get(vni, mac).map(|e| e.kind.clone());
    match owned_kind {
        None => {
            // Fresh install — but `last_applied` empty doesn't mean the
            // kernel is empty: on restart we lose the in-memory owned
            // set, and an operator may have a static row at this MAC.
            // Foreign-entry preservation (the module-level invariant)
            // gates Install on whichever holds:
            //   - no kernel row, OR
            //   - the row is `extern_learn` (our own marker — restart
            //     case or NHG-tagged carryover). An NHG-tagged
            //     carryover heals via NLM_F_REPLACE; a dst-shaped
            //     marker row (the post-upgrade conversion case)
            //     rides `convert_from_dst` because the in-place
            //     REPLACE would be rejected with -EOPNOTSUPP and end
            //     up permanently suppressed.
            // Operator-static / kernel-learned rows are skipped by
            // the LAN-283 foreign gate at the top of this function,
            // the same way `handle_existing_kernel_entry` does for
            // the single-dst path — so any row still present here is
            // ours (restart marker) or absent.
            creates.push(DataplaneOp::InstallFdbNhg {
                vni,
                mac,
                vlan,
                group_key: linux_key,
                members: canonical,
                standby,
                convert_from_dst: kernel_dst_row,
            });
        }
        Some(OwnedEntryKind::SingleDst { .. }) => {
            // Single-dst → FDB-NHG transition. The old dst row must
            // go before the nhid row lands (kernel rejects in-place
            // conversion); `convert_from_dst` performs the
            // delete→add inside this one op, so the gap stays
            // per-MAC even when a whole segment converts in one pass
            // (ADR-0083 row-shape hazard). The flag is gated on the
            // kernel actually holding a dst row — if the row already
            // vanished (interface flap), a plain install suffices.
            creates.push(DataplaneOp::InstallFdbNhg {
                vni,
                mac,
                vlan,
                group_key: linux_key,
                members: canonical,
                standby,
                convert_from_dst: kernel_dst_row,
            });
        }
        Some(OwnedEntryKind::FdbNhg {
            group_key: prev_key,
        }) if prev_key != linux_key => {
            // Group-key drift on the same MAC (ESI change / VNI change).
            // RemoveFdbNhg is idempotent on ENOENT (slice 3a) so
            // unconditional emission is safe. The Remove must run on
            // the RemoveFdbNhg path (old group's refcount teardown),
            // so this is an adjacent conversion pair rather than a
            // `convert_from_dst` install.
            conversions.push(DataplaneOp::RemoveFdbNhg {
                vni,
                mac,
                vlan,
                group_key: prev_key,
            });
            conversions.push(DataplaneOp::InstallFdbNhg {
                vni,
                mac,
                vlan,
                group_key: linux_key,
                members: canonical,
                standby,
                convert_from_dst: kernel_dst_row,
            });
        }
        Some(OwnedEntryKind::FdbNhg { .. }) => {
            // Same key. Per-MAC FDB row already installed.
            let tracked_group_id = groups.group(&linux_key).map(|g| g.id);

            // Per-group member-set + standby diff. Dedupe across MACs
            // that share the group. The group-missing case (our local
            // state doesn't track this `linux_key`) is intentionally
            // *not* healed here — the per-MAC kernel-drift check
            // below emits one Install per MAC, which the apply path
            // dedupes at the group level via `record_group_install`.
            if group_seen.insert(linux_key)
                && let Some(existing) = groups.group(&linux_key)
            {
                let existing_members: Vec<_> = existing.members.iter().copied().collect();
                if existing_members != canonical || existing.standby != standby {
                    updates.push(DataplaneOp::UpdateFdbNhgMembers {
                        group_key: linux_key,
                        members: canonical.clone(),
                        standby,
                    });
                }
            }

            // Per-MAC kernel-snapshot drift check. Re-emit Install
            // when:
            //   - kernel has no FDB row for `(vni, mac)`,
            //   - kernel row is single-dst (no `nh_id`) — rides
            //     `convert_from_dst` (in-place dst→nhid is rejected),
            //   - kernel row points at an `nh_id` that doesn't
            //     match our locally-tracked group ID (manual
            //     `bridge fdb replace`, partial-failure carryover,
            //     or stale state — we'd silently forward via the
            //     wrong group otherwise),
            //   - the bridge-master leg is missing, as on the
            //     single-dst path,
            //   - or we don't track the group locally
            //     (startup-adoption mismatch).
            // `InstallFdbNhg` is idempotent under `NLM_F_REPLACE` so
            // re-emitting when the row is already correct is safe.
            let kernel_row_correct = snapshot.find_fdb_in_vlan(vni, mac, vlan).is_some_and(|k| {
                k.nh_id.is_some() && k.nh_id == tracked_group_id && k.flags.master
            });
            if !kernel_row_correct {
                creates.push(DataplaneOp::InstallFdbNhg {
                    vni,
                    mac,
                    vlan,
                    group_key: linux_key,
                    members: canonical,
                    standby,
                    convert_from_dst: kernel_dst_row,
                });
            }
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "VLAN conversion needs the shared FDB/NHG reconciliation context"
)]
fn emit_fdb_nhg_vlan_conversion(
    vni: EvpnInstanceId,
    mac: MacAddress,
    desired_vlan: Option<u16>,
    owned: &OwnedEntry,
    linux_key: AliasGroupKey,
    members: &[std::net::IpAddr],
    standby: Option<std::net::IpAddr>,
    convert_from_dst: bool,
    conversions: &mut Vec<DataplaneOp>,
) -> bool {
    if owned.vlan == desired_vlan {
        return false;
    }
    match owned.kind {
        OwnedEntryKind::SingleDst { .. } => conversions.push(DataplaneOp::RemoveRemoteFdb {
            vni,
            mac,
            vlan: owned.vlan,
        }),
        OwnedEntryKind::FdbNhg { group_key } => conversions.push(DataplaneOp::RemoveFdbNhg {
            vni,
            mac,
            vlan: owned.vlan,
            group_key,
        }),
    }
    conversions.push(DataplaneOp::InstallFdbNhg {
        vni,
        mac,
        vlan: desired_vlan,
        group_key: linux_key,
        members: members.to_vec(),
        standby,
        convert_from_dst,
    });
    true
}

/// Decide what to do when `desired` wants `(vni, mac) -> dst` and the
/// kernel already has *some* entry there. Splits the six interesting
/// cases:
///
/// 1. We own it (`extern_learn` + `last_applied`) and dst matches — no-op.
/// 2. We own it but dst differs — emit `UpdateRemoteFdb` (mobility).
/// 3. `extern_learn` but NOT in `last_applied` — a crash leftover from
///    a previous daemon lifetime (the in-memory [`OwnedSet`] dies with
///    the process). Emit `UpdateRemoteFdb` unconditionally, even when
///    the kernel dst already matches: the REPLACE is the implicit
///    re-claim (ADR-0079 rule 2) — it flows through apply →
///    `record_success` → [`OwnedSet`], after which the row is ours
///    again and exempt from the adoption reap.
/// 4. `extern_learn` with `nh_id` set — an NHG-shaped marker row
///    (ours, by tag convention) where the desired shape is now a dst
///    row: e.g. the daemon restarted while the ES degraded to one PE.
///    `UpdateRemoteFdb`'s in-place REPLACE would be rejected by the
///    kernel with `-EOPNOTSUPP` ("Cannot replace an existing nexthop
///    fdb with a non nexthop fdb") and end up permanently suppressed,
///    so emit an explicit per-row delete→add conversion pair instead
///    (ADR-0083 row-shape hazard). `RemoveRemoteFdb` deletes by MAC
///    regardless of row shape; there is no tracked group to unref in
///    this lifetime (the drift sweep / adoption cleanup own the
///    leftover NHG objects).
/// 5. Foreign kernel-learned local MAC — log + skip; the upward
///    `LocalMacObservation` handles RFC 7432 §15 mobility resolution at
///    the domain layer.
/// 6. Foreign static / permanent / `self` entry — operator territory;
///    skip without logging at warn level.
#[expect(
    clippy::too_many_arguments,
    reason = "kernel-entry handling needs the entry, desired state, and diff context"
)]
fn handle_existing_kernel_entry(
    vni: EvpnInstanceId,
    mac: MacAddress,
    kernel_entry: &KernelFdbEntry,
    desired_dst: std::net::IpAddr,
    desired_vlan: Option<u16>,
    last_applied: &OwnedSet,
    updates: &mut Vec<DataplaneOp>,
    conversions: &mut Vec<DataplaneOp>,
    foreign_blocked: &mut BTreeSet<(EvpnInstanceId, MacAddress)>,
) {
    if kernel_entry.is_owned_remote() {
        // Case 4: nhid-shaped marker row, dst-shaped desire. The
        // owned-vs-crash-leftover distinction doesn't matter here —
        // an in-place REPLACE is rejected either way; the conversion
        // pair claims the row in the same breath (the Add lands in
        // the OwnedSet via record_success).
        if kernel_entry.nh_id.is_some() {
            conversions.push(DataplaneOp::RemoveRemoteFdb {
                vni,
                mac,
                vlan: desired_vlan,
            });
            conversions.push(DataplaneOp::AddRemoteFdb {
                vni,
                mac,
                vlan: desired_vlan,
                dst: desired_dst,
            });
            return;
        }
        if let Some(owned) = last_applied.get(vni, mac)
            && owned.vlan == desired_vlan
        {
            // A marked row without `dst` or without the bridge-master leg
            // is incomplete — only one of the two rows the write programs
            // survives — so the replace below restores the missing leg.
            if kernel_entry.dst != Some(desired_dst) || !kernel_entry.flags.master {
                updates.push(DataplaneOp::UpdateRemoteFdb {
                    vni,
                    mac,
                    vlan: desired_vlan,
                    dst: desired_dst,
                });
            }
            // else: kernel already matches; no-op.
            return;
        }
        // `extern_learn` is OUR ownership marker by convention — the
        // kernel never sets it on its own learned entries (ADR-0079's
        // marker table) — so a marker row absent from `last_applied`
        // is a crash leftover to re-claim, not a foreign entry to
        // preserve.
        updates.push(DataplaneOp::UpdateRemoteFdb {
            vni,
            mac,
            vlan: desired_vlan,
            dst: desired_dst,
        });
        return;
    }

    if kernel_entry.is_kernel_learned_local() {
        // Mobility race: kernel learned the same MAC locally. Per
        // ADR-0054 §5, we skip programming the remote and let the
        // domain layer resolve via RFC 7432 §15.
        tracing::debug!(
            ?vni,
            mac = %mac,
            "kernel-learned local MAC blocks remote programming; skipping"
        );
        return;
    }

    // Operator-static / `self` / non-extern_learn entry. Skip and
    // record the key as foreign-blocked (LAN-283: the actor logs the
    // transition + bumps the foreign-state counter); the operator
    // owns this entry. The kernel-learned-local case above stays out
    // of the blocked set — that's the expected RFC 7432 §15 mobility
    // race, resolved at the domain layer, not a foreign takeover.
    foreign_blocked.insert((vni, mac));
    tracing::trace!(
        ?vni,
        mac = %mac,
        "foreign FDB entry preserved (not extern_learn, not kernel-learned)"
    );
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use rustbgpd_evpn::{
        BridgeVlan, EvpnInstance, EvpnInstanceId, EvpnInstanceTable, MacAddress, RemoteMacEntry,
        RemoteMacSource, RemoteMacTable, RouteTarget,
    };

    use super::*;
    use crate::snapshot::{
        InstanceProbe, InstanceProbes, KernelFdbEntry, KernelFdbFlags, KernelSnapshot, OwnedEntry,
        OwnedSet,
    };

    #[test]
    fn peer_sync_local_precedence_vlan_withdrawal_and_remote_handoff() {
        let v = vni(100);
        let m = mac(2);
        let vlan = Some(10);
        let mut desired = RemoteMacTable::new();
        desired.set_peer_sync_fdb(v, m, "es0".into());
        let mut snapshot = KernelSnapshot::new();
        snapshot.bridge_ports.insert(
            "es0".into(),
            crate::snapshot::KernelBridgePortInfo {
                ifindex: 12,
                state: Some(3),
            },
        );
        snapshot.insert_link(crate::snapshot::KernelLinkInfo {
            bridge_name: "br100".into(),
            ce_port_ifindexes: vec![12],
            ..Default::default()
        });
        let mut owned = OwnedSet::new();
        let probes = ready_probes(&[v]);
        let instances = instances_with_vlan(10, &[v]);
        let groups = GroupOwnedMap::new();
        let diff = |desired: &RemoteMacTable, snapshot: &KernelSnapshot, owned: &OwnedSet| {
            compute_diff(desired, snapshot, owned, &probes, &groups, &instances)
        };
        assert_eq!(
            diff(&desired, &snapshot, &owned).ops,
            vec![DataplaneOp::AddPeerSyncFdb {
                vni: v,
                mac: m,
                vlan,
                ifindex: 12
            }]
        );
        let mut local = KernelFdbEntry {
            mac: m,
            vlan,
            dst: None,
            nh_id: None,
            protocol: None,
            flags: KernelFdbFlags {
                master: true,
                ..Default::default()
            },
        };
        for permanent in [false, true] {
            local.flags.permanent = permanent;
            snapshot.local_fdb.insert((v, vlan, m), (13, local.clone()));
            assert!(
                diff(&desired, &snapshot, &owned).is_noop(),
                "local learned and foreign static rows win"
            );
        }
        local.flags.extern_learn = true;
        snapshot.local_fdb.insert((v, vlan, m), (12, local));
        owned.peer_sync.insert((v, vlan, m), 12);
        assert!(diff(&desired, &snapshot, &owned).is_noop());
        let remove = DataplaneOp::RemovePeerSyncFdb {
            vni: v,
            mac: m,
            vlan,
            ifindex: 12,
        };
        assert_eq!(
            diff(&RemoteMacTable::new(), &snapshot, &owned).ops,
            vec![remove.clone()]
        );
        let mut overlay = RemoteMacTable::builder();
        overlay.insert(v, m, entry("10.0.0.2", None)).unwrap();
        let overlay = overlay.build();
        assert_eq!(
            diff(&overlay, &snapshot, &owned).ops,
            vec![
                remove,
                DataplaneOp::AddRemoteFdb {
                    vni: v,
                    mac: m,
                    vlan,
                    dst: ip("10.0.0.2")
                }
            ]
        );
        snapshot
            .local_fdb
            .get_mut(&(v, vlan, m))
            .unwrap()
            .1
            .flags
            .extern_learn = false;
        owned.peer_sync.clear();
        assert_eq!(
            diff(&overlay, &snapshot, &owned).ops,
            vec![DataplaneOp::AddRemoteFdb {
                vni: v,
                mac: m,
                vlan,
                dst: ip("10.0.0.2"),
            }],
            "local dynamic peer-sync priority must not suppress ordinary remote mobility"
        );
    }

    fn vni(n: u32) -> EvpnInstanceId {
        EvpnInstanceId::new(n).unwrap()
    }
    fn mac(b: u8) -> MacAddress {
        MacAddress::new([b; 6])
    }
    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn ready_probes(vnis: &[EvpnInstanceId]) -> InstanceProbes {
        let mut p = InstanceProbes::new();
        for &v in vnis {
            p.insert(v, InstanceProbe::Ready);
        }
        p
    }

    /// Build an `EvpnInstanceTable` with one entry per VNI, all
    /// flipped to `apply_aliasing_ecmp = false`. Used by the slice
    /// 3.5 off-switch tests. (Tests that want the production-default
    /// posture pass an empty `EvpnInstanceTable::new()` — unknown
    /// VNIs default to aliasing-enabled.)
    fn instances_disabled(vnis: &[EvpnInstanceId]) -> EvpnInstanceTable {
        let mut t = EvpnInstanceTable::new();
        for &v in vnis {
            let inst = EvpnInstance::new(
                v,
                "65000:1".parse().unwrap(),
                vec!["65000:1".parse::<RouteTarget>().unwrap()],
                "10.0.0.1".parse().unwrap(),
                None,
                false,
            )
            .unwrap()
            .with_apply_aliasing_ecmp(false);
            t.insert(inst).unwrap();
        }
        t
    }

    fn instances_with_vlan(vlan: u16, vnis: &[EvpnInstanceId]) -> EvpnInstanceTable {
        let mut t = EvpnInstanceTable::new();
        for &v in vnis {
            let inst = EvpnInstance::new(
                v,
                "65000:1".parse().unwrap(),
                vec!["65000:1".parse::<RouteTarget>().unwrap()],
                "10.0.0.1".parse().unwrap(),
                Some(format!("br{}", v.as_u32())),
                false,
            )
            .unwrap()
            .with_bridge_vlan(Some(BridgeVlan::new(u32::from(vlan)).unwrap()));
            t.insert(inst).unwrap();
        }
        t
    }

    fn entry(remote: &str, seq: Option<u32>) -> RemoteMacEntry {
        RemoteMacEntry {
            remote_vtep_ip: ip(remote),
            mobility_sequence: seq,
            alias_vtep_ips: Vec::new(),
            alias_group_key: None,
            single_active_backup_vtep_ip: None,
            source: RemoteMacSource::EvpnRibBestPath,
        }
    }

    fn ours(dst: &str) -> KernelFdbEntry {
        KernelFdbEntry {
            mac: mac(0),
            vlan: None,
            dst: Some(ip(dst)),
            nh_id: None,
            protocol: None,
            flags: KernelFdbFlags {
                extern_learn: true,
                master: true,
                ..Default::default()
            },
        }
    }

    fn desired_one(v: EvpnInstanceId, m: MacAddress, e: RemoteMacEntry) -> RemoteMacTable {
        let mut b = RemoteMacTable::builder();
        b.insert(v, m, e).unwrap();
        b.build()
    }

    fn applied_one(v: EvpnInstanceId, m: MacAddress, dst: &str, seq: Option<u32>) -> OwnedSet {
        let mut o = OwnedSet::new();
        o.record_applied(v, m, OwnedEntry::single_dst(ip(dst), seq));
        o
    }

    fn flood_desired(vnis: &[(EvpnInstanceId, &[&str])]) -> RemoteMacTable {
        RemoteMacTable::new().with_flood_vteps(
            vnis.iter()
                .map(|(v, dsts)| (*v, dsts.iter().map(|d| ip(d)).collect()))
                .collect(),
        )
    }

    fn flood_plan(
        desired: &RemoteMacTable,
        snapshot: &KernelSnapshot,
        applied: &OwnedSet,
        ready: &[EvpnInstanceId],
    ) -> Plan {
        compute_diff(
            desired,
            snapshot,
            applied,
            &ready_probes(ready),
            &GroupOwnedMap::new(),
            &EvpnInstanceTable::new(),
        )
    }

    #[test]
    fn flood_appends_each_desired_vtep_and_skips_owned_present_rows() {
        let desired = flood_desired(&[(vni(100), &["10.0.0.2", "10.0.0.3"])]);
        let plan = flood_plan(
            &desired,
            &KernelSnapshot::new(),
            &OwnedSet::new(),
            &[vni(100)],
        );
        assert_eq!(
            plan.ops,
            vec![
                DataplaneOp::AddFloodFdb {
                    vni: vni(100),
                    dst: ip("10.0.0.2"),
                },
                DataplaneOp::AddFloodFdb {
                    vni: vni(100),
                    dst: ip("10.0.0.3"),
                },
            ]
        );

        let mut snapshot = KernelSnapshot::new();
        snapshot.insert_flood_row(vni(100), ip("10.0.0.2"), true);
        snapshot.insert_flood_row(vni(100), ip("10.0.0.3"), true);
        let mut applied = OwnedSet::new();
        applied.record_flood_applied(vni(100), ip("10.0.0.2"));
        // 10.0.0.3 is present but unclaimed (adopted leftover): the
        // idempotent append claims it.
        let plan = flood_plan(&desired, &snapshot, &applied, &[vni(100)]);
        assert_eq!(
            plan.ops,
            vec![DataplaneOp::AddFloodFdb {
                vni: vni(100),
                dst: ip("10.0.0.3"),
            }]
        );
        // NotReady instances get no appends.
        assert!(flood_plan(&desired, &KernelSnapshot::new(), &OwnedSet::new(), &[]).is_noop());
    }

    #[test]
    fn flood_removes_only_owned_undesired_vteps() {
        let mut snapshot = KernelSnapshot::new();
        for dst in ["10.0.0.2", "10.0.0.3"] {
            snapshot.insert_flood_row(vni(100), ip(dst), true);
        }
        let mut applied = OwnedSet::new();
        applied.record_flood_applied(vni(100), ip("10.0.0.2"));
        applied.record_flood_applied(vni(100), ip("10.0.0.3"));
        let desired = flood_desired(&[(vni(100), &["10.0.0.2"])]);
        let plan = flood_plan(&desired, &snapshot, &applied, &[vni(100)]);
        assert_eq!(
            plan.ops,
            vec![DataplaneOp::RemoveFloodFdb {
                vni: vni(100),
                dst: ip("10.0.0.3"),
            }]
        );
        // An instance leaving Ready drains every owned destination.
        let plan = flood_plan(&desired, &snapshot, &applied, &[]);
        assert_eq!(plan.ops.len(), 2);
        // A destination we never owned is never removed.
        let plan = flood_plan(
            &RemoteMacTable::new(),
            &snapshot,
            &OwnedSet::new(),
            &[vni(100)],
        );
        assert!(plan.is_noop());
    }

    #[test]
    fn foreign_flood_entry_withholds_the_whole_vni() {
        let mut snapshot = KernelSnapshot::new();
        snapshot.insert_flood_row(vni(100), ip("10.0.0.2"), false);
        let mut applied = OwnedSet::new();
        applied.record_flood_applied(vni(100), ip("10.0.0.9"));
        let desired = flood_desired(&[
            (vni(100), &["10.0.0.2", "10.0.0.3"]),
            (vni(200), &["10.0.0.3"]),
        ]);
        let plan = flood_plan(&desired, &snapshot, &applied, &[vni(100), vni(200)]);
        assert_eq!(
            plan.ops,
            vec![DataplaneOp::AddFloodFdb {
                vni: vni(200),
                dst: ip("10.0.0.3"),
            }],
            "no append or removal touches the foreign VNI-100 entry"
        );
        assert_eq!(plan.foreign_blocked_flood_vnis, BTreeSet::from([vni(100)]));
    }

    // 1. Empty kernel + one desired entry → one create.
    #[test]
    fn creates_when_kernel_empty() {
        let desired = desired_one(vni(100), mac(1), entry("10.0.0.2", None));
        let snapshot = KernelSnapshot::new();
        let applied = OwnedSet::new();
        let probes = ready_probes(&[vni(100)]);
        let plan = compute_diff(
            &desired,
            &snapshot,
            &applied,
            &probes,
            &GroupOwnedMap::new(),
            &EvpnInstanceTable::new(),
        );
        assert_eq!(
            plan.ops,
            vec![DataplaneOp::AddRemoteFdb {
                vni: vni(100),
                mac: mac(1),
                vlan: None,
                dst: ip("10.0.0.2"),
            }]
        );
    }

    // An owned row whose kernel destination drifted while the route did
    // not move is rewritten. On Linux this needs the dump to decode the
    // bridge-family `NDA_DST`; before that fix every real row arrived with
    // `dst: None` and an owned-dst fallback hid the drift. Without either a
    // destination or a stamp, the surviving master is not ours to repair.
    #[test]
    fn update_when_owned_kernel_dst_drifted_from_unchanged_desire() {
        let desired = desired_one(vni(100), mac(1), entry("10.0.0.2", None));
        for kernel_dst in [Some(ip("10.0.0.9")), None] {
            let mut snapshot = KernelSnapshot::new();
            let mut e = ours("10.0.0.9");
            e.mac = mac(1);
            e.dst = kernel_dst;
            snapshot.insert_fdb(vni(100), e);
            let applied = applied_one(vni(100), mac(1), "10.0.0.2", None);
            let plan = compute_diff(
                &desired,
                &snapshot,
                &applied,
                &ready_probes(&[vni(100)]),
                &GroupOwnedMap::new(),
                &EvpnInstanceTable::new(),
            );
            if kernel_dst.is_none() {
                assert!(
                    plan.ops.is_empty(),
                    "unstamped master-only row must survive"
                );
                assert!(plan.foreign_blocked_keys.contains(&(vni(100), mac(1))));
                continue;
            }
            assert_eq!(
                plan.ops,
                vec![DataplaneOp::UpdateRemoteFdb {
                    vni: vni(100),
                    mac: mac(1),
                    vlan: None,
                    dst: ip("10.0.0.2"),
                }],
                "kernel dst {kernel_dst:?}"
            );
        }
    }

    // 2. Kernel matches desired (same dst, owned) → no-op.
    #[test]
    fn noop_when_kernel_matches_desired() {
        let desired = desired_one(vni(100), mac(1), entry("10.0.0.2", None));
        let mut snapshot = KernelSnapshot::new();
        let mut e = ours("10.0.0.2");
        e.mac = mac(1);
        snapshot.insert_fdb(vni(100), e);
        let applied = applied_one(vni(100), mac(1), "10.0.0.2", None);
        let probes = ready_probes(&[vni(100)]);
        let plan = compute_diff(
            &desired,
            &snapshot,
            &applied,
            &probes,
            &GroupOwnedMap::new(),
            &EvpnInstanceTable::new(),
        );
        assert!(plan.is_noop(), "expected no-op, got {:?}", plan.ops);
    }

    #[test]
    fn update_when_stamped_master_leg_remains_and_desired_dst_changes() {
        let desired = desired_one(vni(100), mac(1), entry("10.0.0.3", None));
        let mut snapshot = KernelSnapshot::new();
        let mut e = ours("10.0.0.2");
        e.mac = mac(1);
        e.dst = None;
        e.protocol = Some(186);
        e.vlan = Some(10);
        snapshot.insert_fdb(vni(100), e);
        let mut applied = OwnedSet::new();
        applied.record_applied(
            vni(100),
            mac(1),
            OwnedEntry::single_dst_in_vlan(ip("10.0.0.2"), None, Some(10)),
        );
        let probes = ready_probes(&[vni(100)]);
        let instances = instances_with_vlan(10, &[vni(100)]);
        let plan = compute_diff(
            &desired,
            &snapshot,
            &applied,
            &probes,
            &GroupOwnedMap::new(),
            &instances,
        );
        assert_eq!(
            plan.ops,
            vec![DataplaneOp::UpdateRemoteFdb {
                vni: vni(100),
                mac: mac(1),
                vlan: Some(10),
                dst: ip("10.0.0.3"),
            }]
        );
    }

    // 3. Mobility — same `(VNI, MAC)`, dst changed → UpdateRemoteFdb.
    #[test]
    fn update_on_vtep_change() {
        let desired = desired_one(vni(100), mac(1), entry("10.0.0.3", None));
        let mut snapshot = KernelSnapshot::new();
        let mut e = ours("10.0.0.2");
        e.mac = mac(1);
        snapshot.insert_fdb(vni(100), e);
        let applied = applied_one(vni(100), mac(1), "10.0.0.2", None);
        let probes = ready_probes(&[vni(100)]);
        let plan = compute_diff(
            &desired,
            &snapshot,
            &applied,
            &probes,
            &GroupOwnedMap::new(),
            &EvpnInstanceTable::new(),
        );
        assert_eq!(
            plan.ops,
            vec![DataplaneOp::UpdateRemoteFdb {
                vni: vni(100),
                mac: mac(1),
                vlan: None,
                dst: ip("10.0.0.3"),
            }]
        );
    }

    // 3b. ADR-0079 implicit re-claim — desired MAC, extern_learn
    //     kernel row with MATCHING dst, but empty OwnedSet (post-crash
    //     restart). The REPLACE is the claim: UpdateRemoteFdb must be
    //     emitted even though the kernel already matches, so the row
    //     flows through apply → record_success → OwnedSet.
    #[test]
    fn crash_leftover_matching_dst_is_reclaimed_via_update() {
        let desired = desired_one(vni(100), mac(1), entry("10.0.0.2", None));
        let mut snapshot = KernelSnapshot::new();
        let mut e = ours("10.0.0.2");
        e.mac = mac(1);
        snapshot.insert_fdb(vni(100), e);
        let applied = OwnedSet::new();
        let probes = ready_probes(&[vni(100)]);
        let plan = compute_diff(
            &desired,
            &snapshot,
            &applied,
            &probes,
            &GroupOwnedMap::new(),
            &EvpnInstanceTable::new(),
        );
        assert_eq!(
            plan.ops,
            vec![DataplaneOp::UpdateRemoteFdb {
                vni: vni(100),
                mac: mac(1),
                vlan: None,
                dst: ip("10.0.0.2"),
            }]
        );
    }

    // 3c. ADR-0079 implicit re-claim with a STALE dst — the VTEP moved
    //     while the daemon was down. The claim must carry the desired
    //     dst, healing the stale row in the same REPLACE.
    #[test]
    fn crash_leftover_stale_dst_is_reclaimed_with_desired_dst() {
        let desired = desired_one(vni(100), mac(1), entry("10.0.0.3", None));
        let mut snapshot = KernelSnapshot::new();
        let mut e = ours("10.0.0.2");
        e.mac = mac(1);
        snapshot.insert_fdb(vni(100), e);
        let applied = OwnedSet::new();
        let probes = ready_probes(&[vni(100)]);
        let plan = compute_diff(
            &desired,
            &snapshot,
            &applied,
            &probes,
            &GroupOwnedMap::new(),
            &EvpnInstanceTable::new(),
        );
        assert_eq!(
            plan.ops,
            vec![DataplaneOp::UpdateRemoteFdb {
                vni: vni(100),
                mac: mac(1),
                vlan: None,
                dst: ip("10.0.0.3"),
            }]
        );
    }

    // 4. Entry no longer desired → RemoveRemoteFdb.
    #[test]
    fn delete_when_no_longer_desired() {
        let desired = RemoteMacTable::new();
        let mut snapshot = KernelSnapshot::new();
        let mut e = ours("10.0.0.2");
        e.mac = mac(1);
        snapshot.insert_fdb(vni(100), e);
        let applied = applied_one(vni(100), mac(1), "10.0.0.2", None);
        let probes = ready_probes(&[vni(100)]);
        let plan = compute_diff(
            &desired,
            &snapshot,
            &applied,
            &probes,
            &GroupOwnedMap::new(),
            &EvpnInstanceTable::new(),
        );
        assert_eq!(
            plan.ops,
            vec![DataplaneOp::RemoveRemoteFdb {
                vni: vni(100),
                mac: mac(1),
                vlan: None,
            }]
        );
    }

    // 5. Instance went NotReady → withdraw owned entries.
    #[test]
    fn delete_when_instance_goes_not_ready() {
        let desired = desired_one(vni(100), mac(1), entry("10.0.0.2", None));
        let mut snapshot = KernelSnapshot::new();
        let mut e = ours("10.0.0.2");
        e.mac = mac(1);
        snapshot.insert_fdb(vni(100), e);
        let applied = applied_one(vni(100), mac(1), "10.0.0.2", None);
        let mut probes = InstanceProbes::new();
        probes.insert(
            vni(100),
            InstanceProbe::NotReady {
                reason: "bridge gone".into(),
            },
        );
        let plan = compute_diff(
            &desired,
            &snapshot,
            &applied,
            &probes,
            &GroupOwnedMap::new(),
            &EvpnInstanceTable::new(),
        );
        assert_eq!(
            plan.ops,
            vec![DataplaneOp::RemoveRemoteFdb {
                vni: vni(100),
                mac: mac(1),
                vlan: None,
            }]
        );
    }

    // 6. Foreign static entry preserved — kernel has a permanent
    //    entry for the same (VNI, MAC), our applied set is empty.
    //    Pass 1 must skip; pass 2 must not emit (no owned key).
    #[test]
    fn preserves_foreign_static_entry_in_same_vni() {
        let desired = desired_one(vni(100), mac(1), entry("10.0.0.2", None));
        let mut snapshot = KernelSnapshot::new();
        snapshot.insert_fdb(
            vni(100),
            KernelFdbEntry {
                mac: mac(1),
                vlan: None,
                dst: Some(ip("10.0.0.99")),
                nh_id: None,
                protocol: None,
                flags: KernelFdbFlags {
                    permanent: true,
                    master: true,
                    ..Default::default()
                },
            },
        );
        let applied = OwnedSet::new();
        let probes = ready_probes(&[vni(100)]);
        let plan = compute_diff(
            &desired,
            &snapshot,
            &applied,
            &probes,
            &GroupOwnedMap::new(),
            &EvpnInstanceTable::new(),
        );
        assert!(
            plan.is_noop(),
            "should not overwrite foreign static, got {:?}",
            plan.ops
        );
        assert!(
            plan.foreign_blocked_keys.contains(&(vni(100), mac(1))),
            "blocked key must be reported for observability (LAN-283)"
        );
    }

    #[test]
    fn foreign_vlan_sibling_blocks_unscoped_add_update_conversion_and_withdrawal() {
        for remote in [
            entry("10.0.0.3", None),
            entry_multi_homed("10.0.0.3", &["10.0.0.4"], 7),
        ] {
            for owned in [
                None,
                Some(OwnedEntry::single_dst(ip("10.0.0.2"), None)),
                Some(OwnedEntry::fdb_nhg(linux_key(100, 7))),
            ] {
                let mut snapshot = KernelSnapshot::new();
                let mut foreign = ours("10.0.0.99");
                foreign.mac = mac(1);
                foreign.vlan = Some(1);
                foreign.flags.extern_learn = false;
                foreign.flags.noarp = true;
                snapshot.insert_fdb(vni(100), foreign);
                let mut applied = OwnedSet::new();
                if let Some(owned) = &owned {
                    let mut row = ours("10.0.0.2");
                    row.mac = mac(1);
                    snapshot.insert_fdb(vni(100), row);
                    applied.record_applied(vni(100), mac(1), owned.clone());
                }
                let desired = desired_one(vni(100), mac(1), remote.clone());
                for intent in [&desired, &RemoteMacTable::new()] {
                    let plan = flood_plan(intent, &snapshot, &applied, &[vni(100)]);
                    assert!(plan.is_noop(), "{owned:?}: {:?}", plan.ops);
                    if !intent.is_empty() || owned.is_some() {
                        assert!(plan.foreign_blocked_keys.contains(&(vni(100), mac(1))));
                    }
                }
                snapshot.remove_fdb_in_vlan(vni(100), mac(1), Some(1));
                assert!(
                    !flood_plan(&desired, &snapshot, &applied, &[vni(100)]).is_noop(),
                    "removing the conflict must restore programming"
                );
                if owned.is_some() {
                    let plan = flood_plan(&RemoteMacTable::new(), &snapshot, &applied, &[vni(100)]);
                    assert!(matches!(
                        plan.ops.as_slice(),
                        [DataplaneOp::RemoveRemoteFdb { .. } | DataplaneOp::RemoveFdbNhg { .. }]
                    ));
                }
            }
        }
    }

    #[test]
    fn foreign_scope_keeps_explicit_vlan_vni_and_mac_isolation() {
        let mut snapshot = KernelSnapshot::new();
        let mut foreign = ours("10.0.0.99");
        foreign.mac = mac(1);
        foreign.vlan = Some(1);
        foreign.flags.extern_learn = false;
        foreign.flags.noarp = true;
        snapshot.insert_fdb(vni(100), foreign);
        for (v, m, instances, blocked) in [
            (vni(100), mac(1), instances_with_vlan(1, &[vni(100)]), true),
            (
                vni(100),
                mac(1),
                instances_with_vlan(10, &[vni(100)]),
                false,
            ),
            (vni(200), mac(1), EvpnInstanceTable::new(), false),
            (vni(100), mac(2), EvpnInstanceTable::new(), false),
        ] {
            let desired = desired_one(v, m, entry("10.0.0.2", None));
            let plan = compute_diff(
                &desired,
                &snapshot,
                &OwnedSet::new(),
                &ready_probes(&[v]),
                &GroupOwnedMap::new(),
                &instances,
            );
            assert_eq!(plan.is_noop(), blocked);
            assert_eq!(plan.foreign_blocked_keys.contains(&(v, m)), blocked);
        }
    }

    // LAN-283 rule 3: an owned single-dst key that is no longer
    // desired, whose kernel row was REPLACED by a foreign permanent
    // entry, must NOT get a RemoveRemoteFdb — the foreign row has to
    // survive our withdrawal.
    #[test]
    fn withdraw_spares_foreign_replaced_single_dst_row() {
        let desired = RemoteMacTable::new();
        let mut snapshot = KernelSnapshot::new();
        snapshot.insert_fdb(
            vni(100),
            KernelFdbEntry {
                mac: mac(1),
                vlan: None,
                dst: Some(ip("10.9.9.9")),
                nh_id: None,
                protocol: None,
                flags: KernelFdbFlags {
                    permanent: true,
                    master: true,
                    ..Default::default()
                },
            },
        );
        let applied = applied_one(vni(100), mac(1), "10.0.0.2", None);
        let probes = ready_probes(&[vni(100)]);
        let plan = compute_diff(
            &desired,
            &snapshot,
            &applied,
            &probes,
            &GroupOwnedMap::new(),
            &EvpnInstanceTable::new(),
        );
        assert!(
            plan.is_noop(),
            "withdrawal must spare the foreign row, got {:?}",
            plan.ops
        );
        assert!(plan.foreign_blocked_keys.contains(&(vni(100), mac(1))));
    }

    // LAN-283 rule 3, NotReady variant: the instance-drain path is
    // the same Pass 2 — a foreign same-key row survives it too.
    #[test]
    fn not_ready_drain_spares_foreign_replaced_row() {
        let desired = desired_one(vni(100), mac(1), entry("10.0.0.2", None));
        let mut snapshot = KernelSnapshot::new();
        snapshot.insert_fdb(
            vni(100),
            KernelFdbEntry {
                mac: mac(1),
                vlan: None,
                dst: Some(ip("10.9.9.9")),
                nh_id: None,
                protocol: None,
                flags: KernelFdbFlags {
                    permanent: true,
                    master: true,
                    ..Default::default()
                },
            },
        );
        let applied = applied_one(vni(100), mac(1), "10.0.0.2", None);
        let mut probes = InstanceProbes::new();
        probes.insert(
            vni(100),
            InstanceProbe::NotReady {
                reason: "bridge gone".into(),
            },
        );
        let plan = compute_diff(
            &desired,
            &snapshot,
            &applied,
            &probes,
            &GroupOwnedMap::new(),
            &EvpnInstanceTable::new(),
        );
        assert!(
            plan.is_noop(),
            "NotReady drain must spare the foreign row, got {:?}",
            plan.ops
        );
        assert!(plan.foreign_blocked_keys.contains(&(vni(100), mac(1))));
    }

    // LAN-283 rule 3, FDB-NHG variant: the "always emit RemoveFdbNhg"
    // bookkeeping rule must not fire when the row at the key is
    // foreign.
    #[test]
    fn withdraw_spares_foreign_replaced_fdb_nhg_row() {
        let desired = RemoteMacTable::new();
        let mut snapshot = KernelSnapshot::new();
        snapshot.insert_fdb(
            vni(100),
            KernelFdbEntry {
                mac: mac(1),
                vlan: None,
                dst: Some(ip("10.9.9.9")),
                nh_id: None,
                protocol: None,
                flags: KernelFdbFlags {
                    permanent: true,
                    master: true,
                    ..Default::default()
                },
            },
        );
        let mut applied = OwnedSet::new();
        applied.record_applied(vni(100), mac(1), OwnedEntry::fdb_nhg(linux_key(100, 0x11)));
        let probes = ready_probes(&[vni(100)]);
        let plan = compute_diff(
            &desired,
            &snapshot,
            &applied,
            &probes,
            &GroupOwnedMap::new(),
            &EvpnInstanceTable::new(),
        );
        assert!(
            plan.is_noop(),
            "FDB-NHG withdrawal must spare the foreign row, got {:?}",
            plan.ops
        );
        assert!(plan.foreign_blocked_keys.contains(&(vni(100), mac(1))));
    }

    #[test]
    fn vlan_scoped_desire_ignores_foreign_row_in_other_vlan() {
        let desired = desired_one(vni(100), mac(1), entry("10.0.0.2", None));
        let mut snapshot = KernelSnapshot::new();
        snapshot.insert_fdb(
            vni(100),
            KernelFdbEntry {
                mac: mac(1),
                vlan: Some(20),
                dst: Some(ip("10.0.0.99")),
                nh_id: None,
                protocol: None,
                flags: KernelFdbFlags {
                    permanent: true,
                    master: true,
                    ..Default::default()
                },
            },
        );
        let applied = OwnedSet::new();
        let probes = ready_probes(&[vni(100)]);
        let instances = instances_with_vlan(10, &[vni(100)]);

        let plan = compute_diff(
            &desired,
            &snapshot,
            &applied,
            &probes,
            &GroupOwnedMap::new(),
            &instances,
        );

        assert_eq!(
            plan.ops,
            vec![DataplaneOp::AddRemoteFdb {
                vni: vni(100),
                mac: mac(1),
                vlan: Some(10),
                dst: ip("10.0.0.2"),
            }]
        );
    }

    #[test]
    fn vlan_scoped_desire_reclaims_marker_row_in_same_vlan() {
        let desired = desired_one(vni(100), mac(1), entry("10.0.0.2", None));
        let mut snapshot = KernelSnapshot::new();
        let mut marker = ours("10.0.0.2");
        marker.mac = mac(1);
        marker.vlan = Some(10);
        snapshot.insert_fdb(vni(100), marker);
        let applied = OwnedSet::new();
        let probes = ready_probes(&[vni(100)]);
        let instances = instances_with_vlan(10, &[vni(100)]);

        let plan = compute_diff(
            &desired,
            &snapshot,
            &applied,
            &probes,
            &GroupOwnedMap::new(),
            &instances,
        );

        assert_eq!(
            plan.ops,
            vec![DataplaneOp::UpdateRemoteFdb {
                vni: vni(100),
                mac: mac(1),
                vlan: Some(10),
                dst: ip("10.0.0.2"),
            }]
        );
    }

    #[test]
    fn vlan_binding_change_converts_owned_row_to_new_vlan() {
        let desired = desired_one(vni(100), mac(1), entry("10.0.0.2", None));
        let mut snapshot = KernelSnapshot::new();
        let mut old = ours("10.0.0.2");
        old.mac = mac(1);
        old.vlan = Some(20);
        snapshot.insert_fdb(vni(100), old);
        let mut applied = OwnedSet::new();
        applied.record_applied(
            vni(100),
            mac(1),
            OwnedEntry::single_dst_in_vlan(ip("10.0.0.2"), None, Some(20)),
        );
        let probes = ready_probes(&[vni(100)]);
        let instances = instances_with_vlan(10, &[vni(100)]);

        let plan = compute_diff(
            &desired,
            &snapshot,
            &applied,
            &probes,
            &GroupOwnedMap::new(),
            &instances,
        );

        assert_eq!(
            plan.ops,
            vec![
                DataplaneOp::RemoveRemoteFdb {
                    vni: vni(100),
                    mac: mac(1),
                    vlan: Some(20),
                },
                DataplaneOp::AddRemoteFdb {
                    vni: vni(100),
                    mac: mac(1),
                    vlan: Some(10),
                    dst: ip("10.0.0.2"),
                },
            ]
        );
    }

    // 7. Foreign kernel-learned local entry — same (VNI, MAC), dynamic,
    //    no extern_learn. Must skip; mobility resolution belongs to
    //    the domain layer.
    #[test]
    fn preserves_foreign_kernel_learned_entry() {
        let desired = desired_one(vni(100), mac(1), entry("10.0.0.2", None));
        let mut snapshot = KernelSnapshot::new();
        snapshot.insert_fdb(
            vni(100),
            KernelFdbEntry {
                mac: mac(1),
                vlan: None,
                dst: None,
                nh_id: None,
                protocol: None,
                flags: KernelFdbFlags::default(),
            },
        );
        let applied = OwnedSet::new();
        let probes = ready_probes(&[vni(100)]);
        let plan = compute_diff(
            &desired,
            &snapshot,
            &applied,
            &probes,
            &GroupOwnedMap::new(),
            &EvpnInstanceTable::new(),
        );
        assert!(plan.is_noop(), "should preserve kernel-learned local");
    }

    // 8. `bridge = None` instance — probe says Unbound; no ops emitted
    //    even if desired entries exist for it.
    #[test]
    fn does_not_emit_op_for_unbound_instance() {
        let desired = desired_one(vni(100), mac(1), entry("10.0.0.2", None));
        let snapshot = KernelSnapshot::new();
        let applied = OwnedSet::new();
        let mut probes = InstanceProbes::new();
        probes.insert(vni(100), InstanceProbe::Unbound);
        let plan = compute_diff(
            &desired,
            &snapshot,
            &applied,
            &probes,
            &GroupOwnedMap::new(),
            &EvpnInstanceTable::new(),
        );
        assert!(plan.is_noop());
    }

    // 9. Idempotency — running compute_diff against (snapshot already
    //    matching desired, applied set populated) yields zero ops.
    #[test]
    fn idempotent_on_repeated_call_with_same_inputs() {
        let desired = desired_one(vni(100), mac(1), entry("10.0.0.2", None));
        let mut snapshot = KernelSnapshot::new();
        let mut e = ours("10.0.0.2");
        e.mac = mac(1);
        snapshot.insert_fdb(vni(100), e);
        let applied = applied_one(vni(100), mac(1), "10.0.0.2", None);
        let probes = ready_probes(&[vni(100)]);
        let plan_a = compute_diff(
            &desired,
            &snapshot,
            &applied,
            &probes,
            &GroupOwnedMap::new(),
            &EvpnInstanceTable::new(),
        );
        let plan_b = compute_diff(
            &desired,
            &snapshot,
            &applied,
            &probes,
            &GroupOwnedMap::new(),
            &EvpnInstanceTable::new(),
        );
        assert!(plan_a.is_noop());
        assert_eq!(plan_a, plan_b);
    }

    // 10. Mobility-sequence advance triggers Update, not Add+Remove.
    //     The diff pass keys on (VNI, MAC) + dst; sequence is recorded
    //     on apply but doesn't fan out into separate ops.
    #[test]
    fn mobility_sequence_advance_triggers_update_not_recreate() {
        let desired = desired_one(vni(100), mac(1), entry("10.0.0.3", Some(2)));
        let mut snapshot = KernelSnapshot::new();
        let mut e = ours("10.0.0.2");
        e.mac = mac(1);
        snapshot.insert_fdb(vni(100), e);
        let applied = applied_one(vni(100), mac(1), "10.0.0.2", Some(1));
        let probes = ready_probes(&[vni(100)]);
        let plan = compute_diff(
            &desired,
            &snapshot,
            &applied,
            &probes,
            &GroupOwnedMap::new(),
            &EvpnInstanceTable::new(),
        );
        assert_eq!(
            plan.ops,
            vec![DataplaneOp::UpdateRemoteFdb {
                vni: vni(100),
                mac: mac(1),
                vlan: None,
                dst: ip("10.0.0.3"),
            }]
        );
    }

    // 11. Owned entry, kernel already lost it (interface flap). Don't
    //     emit a redundant remove; the next successful create-pass
    //     will re-add and clean up the OwnedSet on apply.
    #[test]
    fn owned_entry_already_gone_from_kernel_emits_no_remove() {
        // No longer desired AND kernel doesn't have it → no remove
        // emitted. The actor will drop the owned entry on next
        // successful reconcile.
        let desired = RemoteMacTable::new();
        let snapshot = KernelSnapshot::new();
        let applied = applied_one(vni(100), mac(1), "10.0.0.2", None);
        let probes = ready_probes(&[vni(100)]);
        let plan = compute_diff(
            &desired,
            &snapshot,
            &applied,
            &probes,
            &GroupOwnedMap::new(),
            &EvpnInstanceTable::new(),
        );
        assert!(plan.is_noop());
    }

    // Property-style: every emitted Remove key must exist in the
    // applied set, and every emitted Add/Update key must exist in the
    // desired table. Exhaustive over a hand-rolled cartesian.
    #[test]
    fn emitted_keys_are_always_grounded_in_inputs() {
        let mut desired_b = RemoteMacTable::builder();
        desired_b
            .insert(vni(100), mac(1), entry("10.0.0.2", None))
            .unwrap();
        desired_b
            .insert(vni(200), mac(2), entry("10.0.0.3", None))
            .unwrap();
        let desired = desired_b.build();

        let mut snapshot = KernelSnapshot::new();
        // Foreign static for vni 200, mac 9 — must be ignored.
        snapshot.insert_fdb(
            vni(200),
            KernelFdbEntry {
                mac: mac(9),
                vlan: None,
                dst: Some(ip("10.0.0.99")),
                nh_id: None,
                protocol: None,
                flags: KernelFdbFlags {
                    permanent: true,
                    master: true,
                    ..Default::default()
                },
            },
        );

        let mut applied = OwnedSet::new();
        // Stale ownership of (300, 7) → should produce a Remove only
        // if kernel has it AND probes say its instance is unready/
        // missing. Here it's missing entirely from probes (= NotReady),
        // and snapshot doesn't have it → no emit.
        applied.record_applied(
            vni(300),
            mac(7),
            OwnedEntry::single_dst(ip("10.0.0.4"), None),
        );

        let probes = ready_probes(&[vni(100), vni(200)]);
        let plan = compute_diff(
            &desired,
            &snapshot,
            &applied,
            &probes,
            &GroupOwnedMap::new(),
            &EvpnInstanceTable::new(),
        );

        for op in &plan.ops {
            match op {
                DataplaneOp::AddRemoteFdb { vni: v, mac: m, .. }
                | DataplaneOp::UpdateRemoteFdb { vni: v, mac: m, .. } => {
                    assert!(
                        desired.get(*v, *m).is_some(),
                        "Add/Update key not in desired: {op:?}"
                    );
                }
                DataplaneOp::RemoveRemoteFdb { vni: v, mac: m, .. } => {
                    assert!(
                        applied.contains(*v, *m),
                        "Remove key not in applied: {op:?}"
                    );
                }
                DataplaneOp::AddPeerSyncFdb { .. }
                | DataplaneOp::RemovePeerSyncFdb { .. }
                | DataplaneOp::AddFloodFdb { .. }
                | DataplaneOp::RemoveFloodFdb { .. }
                | DataplaneOp::SetBumPortFlags { .. }
                | DataplaneOp::SetAcPortState { .. }
                | DataplaneOp::CreateManagedBridge { .. }
                | DataplaneOp::RemoveManagedBridge { .. }
                | DataplaneOp::CreateManagedVxlan { .. }
                | DataplaneOp::RemoveManagedVxlan { .. }
                | DataplaneOp::CreateManagedSvdVxlan { .. }
                | DataplaneOp::RemoveManagedSvdVxlan { .. }
                | DataplaneOp::CreateManagedVrf { .. }
                | DataplaneOp::RemoveManagedVrf { .. }
                | DataplaneOp::CreateManagedL3Vxlan { .. }
                | DataplaneOp::RemoveManagedL3Vxlan { .. }
                | DataplaneOp::CreateManagedVlanUpper { .. }
                | DataplaneOp::RemoveManagedVlanUpper { .. }
                | DataplaneOp::AddRemoteIpRoute { .. }
                | DataplaneOp::RemoveRemoteIpRoute { .. }
                | DataplaneOp::AddRemoteIpRouteEcmp { .. }
                | DataplaneOp::RemoveRemoteIpRouteEcmp { .. }
                | DataplaneOp::AddL3Neighbor { .. }
                | DataplaneOp::RemoveL3Neighbor { .. }
                | DataplaneOp::AddL3VxlanFdb { .. }
                | DataplaneOp::RemoveL3VxlanFdb { .. }
                | DataplaneOp::InstallFdbNhg { .. }
                | DataplaneOp::UpdateFdbNhgMembers { .. }
                | DataplaneOp::RemoveFdbNhg { .. }
                | DataplaneOp::InstallL3FdbNhg { .. }
                | DataplaneOp::RemoveL3FdbNhg { .. } => {
                    panic!("compute_diff must only produce L2 FDB ops; got {op:?}");
                }
            }
        }
    }

    // ─── ADR-0059 slice 3b: Pass 1b transitions ────────────────────

    use crate::group_state::AliasGroupKey;
    use rustbgpd_evpn::{EthernetSegmentIdentifier, EthernetTagId};

    fn esi(seed: u8) -> EthernetSegmentIdentifier {
        EthernetSegmentIdentifier::new([seed; 10])
    }

    /// Build a `RemoteMacEntry` with `alias_group_key` set (multi-homed,
    /// FDB-NHG-eligible). `aliases` is the list of alias VTEP IPs beyond
    /// the primary `remote`.
    fn entry_multi_homed(remote: &str, aliases: &[&str], seg: u8) -> RemoteMacEntry {
        RemoteMacEntry {
            remote_vtep_ip: ip(remote),
            mobility_sequence: None,
            alias_vtep_ips: aliases.iter().map(|s| ip(s)).collect(),
            alias_group_key: Some((esi(seg), EthernetTagId(0))),
            single_active_backup_vtep_ip: None,
            source: RemoteMacSource::EvpnRibBestPath,
        }
    }

    fn linux_key(v: u32, seg: u8) -> AliasGroupKey {
        AliasGroupKey::new(vni(v), esi(seg), EthernetTagId(0))
    }

    // LAN-283 rule 1, FDB-NHG drift-repair variant: an owned FdbNhg
    // key whose kernel row was replaced by a foreign permanent dst
    // row must NOT re-Install (`convert_from_dst` would delete→add
    // over the foreign row — a silent adopt-and-overwrite).
    #[test]
    fn foreign_takeover_blocks_fdb_nhg_reinstall() {
        let desired = desired_one(
            vni(100),
            mac(1),
            entry_multi_homed("10.0.0.2", &["10.0.0.3"], 7),
        );
        let mut snapshot = KernelSnapshot::new();
        snapshot.insert_fdb(
            vni(100),
            KernelFdbEntry {
                mac: mac(1),
                vlan: None,
                dst: Some(ip("10.9.9.9")),
                nh_id: None,
                protocol: None,
                flags: KernelFdbFlags {
                    permanent: true,
                    master: true,
                    ..Default::default()
                },
            },
        );
        let mut applied = OwnedSet::new();
        applied.record_applied(vni(100), mac(1), OwnedEntry::fdb_nhg(linux_key(100, 7)));
        let plan = compute_diff(
            &desired,
            &snapshot,
            &applied,
            &ready_probes(&[vni(100)]),
            &GroupOwnedMap::new(),
            &EvpnInstanceTable::new(),
        );
        assert!(
            plan.is_noop(),
            "foreign row must block the FDB-NHG re-install, got {:?}",
            plan.ops
        );
        assert!(plan.foreign_blocked_keys.contains(&(vni(100), mac(1))));
    }

    #[test]
    fn transition_single_dst_owned_to_desired_fdb_nhg() {
        // Last applied: SingleDst → Desired: FdbNhg.
        // Expect: one InstallFdbNhg with `convert_from_dst: true` —
        // the kernel rejects in-place dst→nhid conversion with
        // -EOPNOTSUPP, and the delete→add runs inside the one op so
        // the gap stays per-MAC (ADR-0083 row-shape hazard), never
        // batch-delete-then-batch-add.
        let mut desired = RemoteMacTable::builder();
        desired
            .insert(
                vni(100),
                mac(1),
                entry_multi_homed("10.0.0.2", &["10.0.0.3"], 7),
            )
            .unwrap();
        let desired = desired.build();

        // Kernel still has the prior single-dst row — that presence
        // is what arms `convert_from_dst`.
        let mut snapshot = KernelSnapshot::new();
        let mut e = ours("10.0.0.2");
        e.mac = mac(1);
        snapshot.insert_fdb(vni(100), e);
        let mut applied = OwnedSet::new();
        applied.record_applied(
            vni(100),
            mac(1),
            OwnedEntry::single_dst(ip("10.0.0.2"), None),
        );
        let probes = ready_probes(&[vni(100)]);

        let plan = compute_diff(
            &desired,
            &snapshot,
            &applied,
            &probes,
            &GroupOwnedMap::new(),
            &EvpnInstanceTable::new(),
        );

        // One conversion-flagged Install; no separate batched remove.
        assert!(
            !plan
                .ops
                .iter()
                .any(|o| matches!(o, DataplaneOp::RemoveRemoteFdb { .. })),
            "conversion must not batch a separate remove: {:?}",
            plan.ops,
        );
        assert!(
            plan.ops.iter().any(|o| matches!(
                o,
                DataplaneOp::InstallFdbNhg { vni: v, mac: m, group_key, convert_from_dst, .. }
                    if *v == vni(100) && *m == mac(1) && *group_key == linux_key(100, 7)
                        && *convert_from_dst,
            )),
            "expected InstallFdbNhg with convert_from_dst in {:?}",
            plan.ops,
        );
    }

    #[test]
    fn vlan_scoped_multi_homed_desire_installs_fdb_nhg_in_vlan() {
        let mut desired = RemoteMacTable::builder();
        desired
            .insert(
                vni(100),
                mac(1),
                entry_multi_homed("10.0.0.2", &["10.0.0.3"], 7),
            )
            .unwrap();
        let desired = desired.build();
        let snapshot = KernelSnapshot::new();
        let applied = OwnedSet::new();
        let probes = ready_probes(&[vni(100)]);
        let instances = instances_with_vlan(10, &[vni(100)]);

        let plan = compute_diff(
            &desired,
            &snapshot,
            &applied,
            &probes,
            &GroupOwnedMap::new(),
            &instances,
        );

        assert_eq!(
            plan.ops,
            vec![DataplaneOp::InstallFdbNhg {
                vni: vni(100),
                mac: mac(1),
                vlan: Some(10),
                group_key: linux_key(100, 7),
                members: vec![ip("10.0.0.2"), ip("10.0.0.3")],
                standby: None,
                convert_from_dst: false,
            }]
        );
    }

    #[test]
    fn transition_fdb_nhg_owned_to_desired_single_dst() {
        // Last applied: FdbNhg → Desired: single-dst (alias_group_key None).
        // Expect: RemoveFdbNhg + AddRemoteFdb.
        let mut desired = RemoteMacTable::builder();
        desired
            .insert(vni(100), mac(1), entry("10.0.0.2", None))
            .unwrap();
        let desired = desired.build();

        let snapshot = KernelSnapshot::new();
        let mut applied = OwnedSet::new();
        applied.record_applied(vni(100), mac(1), OwnedEntry::fdb_nhg(linux_key(100, 7)));
        let probes = ready_probes(&[vni(100)]);

        let plan = compute_diff(
            &desired,
            &snapshot,
            &applied,
            &probes,
            &GroupOwnedMap::new(),
            &EvpnInstanceTable::new(),
        );

        assert!(
            plan.ops
                .iter()
                .any(|o| matches!(o, DataplaneOp::RemoveFdbNhg { vni: v, mac: m, .. } if *v == vni(100) && *m == mac(1))),
            "expected RemoveFdbNhg in {:?}",
            plan.ops,
        );
        assert!(
            plan.ops
                .iter()
                .any(|o| matches!(o, DataplaneOp::AddRemoteFdb { vni: v, mac: m, .. } if *v == vni(100) && *m == mac(1))),
            "expected AddRemoteFdb in {:?}",
            plan.ops,
        );
    }

    #[test]
    fn transition_fdb_nhg_group_key_changes_on_same_mac() {
        // Last applied: FdbNhg(esi=7) → Desired: FdbNhg(esi=8).
        // Expect: RemoveFdbNhg(old key) + InstallFdbNhg(new key).
        let mut desired = RemoteMacTable::builder();
        desired
            .insert(
                vni(100),
                mac(1),
                entry_multi_homed("10.0.0.2", &["10.0.0.3"], 8),
            )
            .unwrap();
        let desired = desired.build();

        let snapshot = KernelSnapshot::new();
        let mut applied = OwnedSet::new();
        applied.record_applied(vni(100), mac(1), OwnedEntry::fdb_nhg(linux_key(100, 7)));
        let probes = ready_probes(&[vni(100)]);

        let plan = compute_diff(
            &desired,
            &snapshot,
            &applied,
            &probes,
            &GroupOwnedMap::new(),
            &EvpnInstanceTable::new(),
        );

        // RemoveFdbNhg should carry the OLD key, Install should carry NEW.
        assert!(
            plan.ops.iter().any(|o| matches!(
                o,
                DataplaneOp::RemoveFdbNhg { group_key, .. } if *group_key == linux_key(100, 7),
            )),
            "expected RemoveFdbNhg(old esi=7) in {:?}",
            plan.ops,
        );
        assert!(
            plan.ops.iter().any(|o| matches!(
                o,
                DataplaneOp::InstallFdbNhg { group_key, .. } if *group_key == linux_key(100, 8),
            )),
            "expected InstallFdbNhg(new esi=8) in {:?}",
            plan.ops,
        );
    }

    #[test]
    fn group_key_change_clears_a_live_plain_row() {
        // The delete for the old group spares a plain row, and the kernel
        // rejects a group install over it, so the install clears it first.
        for live_plain in [false, true] {
            let desired = desired_one(
                vni(100),
                mac(1),
                entry_multi_homed("10.0.0.2", &["10.0.0.3"], 8),
            );
            let mut snapshot = KernelSnapshot::new();
            if live_plain {
                let mut row = ours("10.0.0.9");
                row.mac = mac(1);
                snapshot.insert_fdb(vni(100), row);
            }
            let mut applied = OwnedSet::new();
            applied.record_applied(vni(100), mac(1), OwnedEntry::fdb_nhg(linux_key(100, 7)));
            let plan = compute_diff(
                &desired,
                &snapshot,
                &applied,
                &ready_probes(&[vni(100)]),
                &GroupOwnedMap::new(),
                &EvpnInstanceTable::new(),
            );
            let [
                DataplaneOp::RemoveFdbNhg { group_key: old, .. },
                DataplaneOp::InstallFdbNhg {
                    group_key: new,
                    convert_from_dst,
                    ..
                },
            ] = plan.ops.as_slice()
            else {
                panic!("unexpected plan: {:?}", plan.ops);
            };
            assert_eq!((*old, *new), (linux_key(100, 7), linux_key(100, 8)));
            assert_eq!(*convert_from_dst, live_plain);
        }
    }

    #[test]
    fn fdb_nhg_member_set_shrinks_stays_group_backed() {
        // last_applied says FdbNhg(esi=7) with members {10.0.0.2,
        // 10.0.0.3, 10.0.0.4}, groups map reflects same; desired
        // drops one alias keeping {primary 10.0.0.2, alias 10.0.0.3}.
        // Expect UpdateFdbNhgMembers emitted once.
        //
        // The shrink must NOT bring `alias_vtep_ips` to empty — the
        // projection invariant (`empty alias_vtep_ips ⇔
        // alias_group_key.is_none()`) means a fully-drained set would
        // hit the FDB-NHG→single-dst transition, not the
        // UpdateFdbNhgMembers path. The N→1-member-but-still-grouped
        // case can't be reached through the projection layer.
        let mut desired = RemoteMacTable::builder();
        desired
            .insert(
                vni(100),
                mac(1),
                entry_multi_homed("10.0.0.2", &["10.0.0.3"], 7),
            )
            .unwrap();
        let desired = desired.build();

        let snapshot = {
            let mut s = KernelSnapshot::new();
            // Snapshot reports the FDB row still present (with the
            // installed nh_id) so the Pass 1b drift check sees nothing
            // missing for this MAC and skips an Install re-emit.
            s.insert_fdb(
                vni(100),
                KernelFdbEntry {
                    mac: mac(1),
                    vlan: None,
                    dst: None,
                    nh_id: Some(0x4000_0001),
                    protocol: None,
                    flags: KernelFdbFlags {
                        extern_learn: true,
                        master: true,
                        ..Default::default()
                    },
                },
            );
            s
        };

        let mut applied = OwnedSet::new();
        applied.record_applied(vni(100), mac(1), OwnedEntry::fdb_nhg(linux_key(100, 7)));
        let probes = ready_probes(&[vni(100)]);

        let mut groups = GroupOwnedMap::new();
        groups.record_member_install(ip("10.0.0.2"), 0x3000_0001);
        groups.record_member_install(ip("10.0.0.3"), 0x3000_0002);
        groups.record_member_install(ip("10.0.0.4"), 0x3000_0003);
        let mut members = std::collections::BTreeSet::new();
        members.insert(ip("10.0.0.2"));
        members.insert(ip("10.0.0.3"));
        members.insert(ip("10.0.0.4"));
        groups.record_group_install(linux_key(100, 7), 0x4000_0001, members, None);
        groups.record_mac_ref(linux_key(100, 7), vni(100), mac(1));

        let plan = compute_diff(
            &desired,
            &snapshot,
            &applied,
            &probes,
            &groups,
            &EvpnInstanceTable::new(),
        );

        // Member set should shrink to [10.0.0.2, 10.0.0.3].
        let updates: Vec<_> = plan
            .ops
            .iter()
            .filter(|o| matches!(o, DataplaneOp::UpdateFdbNhgMembers { .. }))
            .collect();
        assert_eq!(
            updates.len(),
            1,
            "expected exactly one UpdateFdbNhgMembers; got {:?}",
            plan.ops
        );
        if let DataplaneOp::UpdateFdbNhgMembers { members, .. } = updates[0] {
            assert_eq!(members, &vec![ip("10.0.0.2"), ip("10.0.0.3")]);
        }
        // Also: no InstallFdbNhg / RemoveFdbNhg — N→1 keeps the group.
        assert!(
            !plan
                .ops
                .iter()
                .any(|o| matches!(o, DataplaneOp::InstallFdbNhg { .. }))
        );
        assert!(
            !plan
                .ops
                .iter()
                .any(|o| matches!(o, DataplaneOp::RemoveFdbNhg { .. }))
        );
    }

    #[test]
    fn instance_not_ready_drains_existing_fdb_nhg_rows() {
        // Last applied: FdbNhg, instance probes drop the VNI from
        // Ready → expect RemoveFdbNhg per MAC even though intent
        // still lists it.
        let mut desired = RemoteMacTable::builder();
        desired
            .insert(
                vni(100),
                mac(1),
                entry_multi_homed("10.0.0.2", &["10.0.0.3"], 7),
            )
            .unwrap();
        let desired = desired.build();

        let snapshot = KernelSnapshot::new();
        let mut applied = OwnedSet::new();
        applied.record_applied(vni(100), mac(1), OwnedEntry::fdb_nhg(linux_key(100, 7)));
        // probes is EMPTY → vni(100) is NotReady by default.
        let probes = InstanceProbes::new();

        let plan = compute_diff(
            &desired,
            &snapshot,
            &applied,
            &probes,
            &GroupOwnedMap::new(),
            &EvpnInstanceTable::new(),
        );

        assert!(
            plan.ops
                .iter()
                .any(|o| matches!(o, DataplaneOp::RemoveFdbNhg { vni: v, mac: m, .. } if *v == vni(100) && *m == mac(1))),
            "expected RemoveFdbNhg from NotReady drain in {:?}",
            plan.ops,
        );
        // No Install ops — the instance is NotReady.
        assert!(
            !plan
                .ops
                .iter()
                .any(|o| matches!(o, DataplaneOp::InstallFdbNhg { .. }))
        );
    }

    #[test]
    fn mixed_family_aliases_fall_back_to_single_dst() {
        // Multi-homed entry with mixed-family aliases (v4 primary +
        // v6 alias) → falls back to AddRemoteFdb (single-dst at the
        // primary VTEP). The projection layer normally drops the
        // mismatched alias before the diff sees it, but the
        // defensive arm is exercised here to pin the behavior.
        let mut desired = RemoteMacTable::builder();
        desired
            .insert(
                vni(100),
                mac(1),
                entry_multi_homed("10.0.0.2", &["2001:db8::1"], 7),
            )
            .unwrap();
        let desired = desired.build();

        let snapshot = KernelSnapshot::new();
        let applied = OwnedSet::new();
        let probes = ready_probes(&[vni(100)]);

        let plan = compute_diff(
            &desired,
            &snapshot,
            &applied,
            &probes,
            &GroupOwnedMap::new(),
            &EvpnInstanceTable::new(),
        );

        assert!(
            plan.ops
                .iter()
                .any(|o| matches!(o, DataplaneOp::AddRemoteFdb { vni: v, mac: m, dst, .. } if *v == vni(100) && *m == mac(1) && *dst == ip("10.0.0.2"))),
            "expected AddRemoteFdb fallback in {:?}",
            plan.ops,
        );
        assert!(
            !plan
                .ops
                .iter()
                .any(|o| matches!(o, DataplaneOp::InstallFdbNhg { .. })),
            "must NOT emit InstallFdbNhg for mixed-family entries: {:?}",
            plan.ops,
        );
        // The "fallback keys" set tracks any entry that hit the
        // mixed-family arm.
        assert!(plan.ipv6_alias_fallback_keys.contains(&(vni(100), mac(1))));
    }

    // ─── ADR-0059 slice 3.5 PR 3: IPv6 alias members ───────────────

    #[test]
    fn ipv6_homogeneous_emits_install_fdb_nhg() {
        // All-v6 multi-homed entry → FDB-NHG path, same shape as
        // the all-v4 equivalent, no mixed-family fallback.
        let mut desired = RemoteMacTable::builder();
        desired
            .insert(
                vni(100),
                mac(1),
                entry_multi_homed("2001:db8::2", &["2001:db8::3"], 7),
            )
            .unwrap();
        let desired = desired.build();

        let snapshot = KernelSnapshot::new();
        let applied = OwnedSet::new();
        let probes = ready_probes(&[vni(100)]);

        let plan = compute_diff(
            &desired,
            &snapshot,
            &applied,
            &probes,
            &GroupOwnedMap::new(),
            &EvpnInstanceTable::new(),
        );

        assert!(
            plan.ops
                .iter()
                .any(|o| matches!(o, DataplaneOp::InstallFdbNhg { .. })),
            "expected InstallFdbNhg for all-v6 multi-homed entry, got {:?}",
            plan.ops,
        );
        assert!(
            plan.ipv6_alias_fallback_keys.is_empty(),
            "homogeneous v6 must NOT enter the mixed-family fallback set"
        );
    }

    #[test]
    fn transition_single_dst_owned_to_desired_fdb_nhg_ipv6() {
        // Same shape as the v4 SingleDst → FdbNhg transition test,
        // with v6 primary + v6 alias.
        let mut desired = RemoteMacTable::builder();
        desired
            .insert(
                vni(100),
                mac(1),
                entry_multi_homed("2001:db8::2", &["2001:db8::3"], 7),
            )
            .unwrap();
        let desired = desired.build();

        let mut snapshot = KernelSnapshot::new();
        let mut e = ours("2001:db8::2");
        e.mac = mac(1);
        snapshot.insert_fdb(vni(100), e);
        let mut applied = OwnedSet::new();
        applied.record_applied(
            vni(100),
            mac(1),
            OwnedEntry::single_dst(ip("2001:db8::2"), None),
        );
        let probes = ready_probes(&[vni(100)]);

        let plan = compute_diff(
            &desired,
            &snapshot,
            &applied,
            &probes,
            &GroupOwnedMap::new(),
            &EvpnInstanceTable::new(),
        );

        assert!(
            plan.ops.iter().any(|o| matches!(
                o,
                DataplaneOp::InstallFdbNhg {
                    convert_from_dst: true,
                    ..
                }
            )),
            "expected conversion-flagged InstallFdbNhg in transition, got {:?}",
            plan.ops,
        );
        assert!(
            !plan
                .ops
                .iter()
                .any(|o| matches!(o, DataplaneOp::RemoveRemoteFdb { .. })),
            "conversion must not batch a separate remove: {:?}",
            plan.ops,
        );
    }

    // ─── ADR-0059 slice 3.5: per-VNI apply_aliasing_ecmp off-switch ───

    #[test]
    fn apply_aliasing_ecmp_false_emits_single_dst_for_multihomed_entry() {
        // Multi-homed v4 entry on a VNI whose `apply_aliasing_ecmp` is
        // `false` → AddRemoteFdb at the primary VTEP, no InstallFdbNhg.
        let mut desired = RemoteMacTable::builder();
        desired
            .insert(
                vni(100),
                mac(1),
                entry_multi_homed("10.0.0.2", &["10.0.0.3"], 7),
            )
            .unwrap();
        let desired = desired.build();

        let snapshot = KernelSnapshot::new();
        let applied = OwnedSet::new();
        let probes = ready_probes(&[vni(100)]);
        let instances = instances_disabled(&[vni(100)]);

        let plan = compute_diff(
            &desired,
            &snapshot,
            &applied,
            &probes,
            &GroupOwnedMap::new(),
            &instances,
        );

        assert!(
            plan.ops.iter().any(|o| matches!(
                o,
                DataplaneOp::AddRemoteFdb { vni: v, mac: m, dst, .. }
                    if *v == vni(100) && *m == mac(1) && *dst == ip("10.0.0.2")
            )),
            "expected single-dst AddRemoteFdb fallback, got {:?}",
            plan.ops,
        );
        assert!(
            !plan
                .ops
                .iter()
                .any(|o| matches!(o, DataplaneOp::InstallFdbNhg { .. })),
            "must NOT emit InstallFdbNhg when apply_aliasing_ecmp=false: {:?}",
            plan.ops,
        );
        // IPv6 fallback set should stay empty — this isn't an IPv6
        // alias case, the gate is the operator off-switch.
        assert!(plan.ipv6_alias_fallback_keys.is_empty());
    }

    #[test]
    fn apply_aliasing_ecmp_false_emits_transition_when_last_applied_fdb_nhg() {
        // Pin the diff-algorithm property that an `EvpnInstance` with
        // `apply_aliasing_ecmp = false` plus a previously-installed
        // FDB-NHG emits `RemoveFdbNhg + AddRemoteFdb` (the standard
        // `FdbNhg → SingleDst` transition). Today this only fires
        // across a daemon restart that picks up the flip from the
        // startup config; the test is structured around the diff
        // algorithm, not against a runtime mutation path that doesn't
        // exist yet.
        let mut desired = RemoteMacTable::builder();
        desired
            .insert(
                vni(100),
                mac(1),
                entry_multi_homed("10.0.0.2", &["10.0.0.3"], 7),
            )
            .unwrap();
        let desired = desired.build();

        let snapshot = KernelSnapshot::new();
        let mut applied = OwnedSet::new();
        applied.record_applied(vni(100), mac(1), OwnedEntry::fdb_nhg(linux_key(100, 7)));
        let probes = ready_probes(&[vni(100)]);
        let instances = instances_disabled(&[vni(100)]);

        let plan = compute_diff(
            &desired,
            &snapshot,
            &applied,
            &probes,
            &GroupOwnedMap::new(),
            &instances,
        );

        assert!(
            plan.ops.iter().any(|o| matches!(
                o,
                DataplaneOp::RemoveFdbNhg { vni: v, mac: m, .. }
                    if *v == vni(100) && *m == mac(1)
            )),
            "expected RemoveFdbNhg in transition, got {:?}",
            plan.ops,
        );
        assert!(
            plan.ops.iter().any(|o| matches!(
                o,
                DataplaneOp::AddRemoteFdb { vni: v, mac: m, dst, .. }
                    if *v == vni(100) && *m == mac(1) && *dst == ip("10.0.0.2")
            )),
            "expected AddRemoteFdb in transition, got {:?}",
            plan.ops,
        );
        // Plan-level ordering: deletes precede creates.
        let remove_idx = plan
            .ops
            .iter()
            .position(|o| matches!(o, DataplaneOp::RemoveFdbNhg { .. }))
            .expect("RemoveFdbNhg present");
        let add_idx = plan
            .ops
            .iter()
            .position(|o| matches!(o, DataplaneOp::AddRemoteFdb { .. }))
            .expect("AddRemoteFdb present");
        assert!(
            remove_idx < add_idx,
            "RemoveFdbNhg must precede AddRemoteFdb in {:?}",
            plan.ops,
        );
    }

    #[test]
    fn apply_aliasing_ecmp_unknown_vni_defaults_to_enabled() {
        // A VNI not present in the `EvpnInstanceTable` (e.g.,
        // partially-constructed test intent, or a synthetic
        // `RemoteMacEntry` that references a VNI we don't have
        // an instance config for) defaults to aliasing-enabled —
        // the `probes` readiness gate is the real install /
        // no-install boundary, not the instance-table presence
        // check.
        let mut desired = RemoteMacTable::builder();
        desired
            .insert(
                vni(100),
                mac(1),
                entry_multi_homed("10.0.0.2", &["10.0.0.3"], 7),
            )
            .unwrap();
        let desired = desired.build();

        let snapshot = KernelSnapshot::new();
        let applied = OwnedSet::new();
        let probes = ready_probes(&[vni(100)]);
        let instances = EvpnInstanceTable::new(); // empty

        let plan = compute_diff(
            &desired,
            &snapshot,
            &applied,
            &probes,
            &GroupOwnedMap::new(),
            &instances,
        );

        assert!(
            plan.ops
                .iter()
                .any(|o| matches!(o, DataplaneOp::InstallFdbNhg { .. })),
            "unknown VNI must default to aliasing-enabled (InstallFdbNhg expected), got {:?}",
            plan.ops,
        );
    }

    #[test]
    fn apply_aliasing_ecmp_false_with_ipv6_alias_does_not_record_fallback() {
        // Multi-homed entry with an IPv6 alias on a VNI whose
        // `apply_aliasing_ecmp = false` → routes through single-dst
        // BUT must NOT record the (VNI, MAC) into
        // `ipv6_alias_fallback_keys`. The operator turned aliasing
        // off; the reconcile actor would otherwise emit a
        // misleading "IPv6 alias unsupported" warn even though the
        // single-dst path was the intentional configuration.
        let mut desired = RemoteMacTable::builder();
        desired
            .insert(
                vni(100),
                mac(1),
                entry_multi_homed("10.0.0.2", &["2001:db8::1"], 7),
            )
            .unwrap();
        let desired = desired.build();

        let snapshot = KernelSnapshot::new();
        let applied = OwnedSet::new();
        let probes = ready_probes(&[vni(100)]);
        let instances = instances_disabled(&[vni(100)]);

        let plan = compute_diff(
            &desired,
            &snapshot,
            &applied,
            &probes,
            &GroupOwnedMap::new(),
            &instances,
        );

        assert!(
            plan.ops.iter().any(|o| matches!(
                o,
                DataplaneOp::AddRemoteFdb { vni: v, mac: m, dst, .. }
                    if *v == vni(100) && *m == mac(1) && *dst == ip("10.0.0.2")
            )),
            "expected single-dst AddRemoteFdb at the primary VTEP, got {:?}",
            plan.ops,
        );
        assert!(
            !plan
                .ops
                .iter()
                .any(|o| matches!(o, DataplaneOp::InstallFdbNhg { .. })),
            "off-switch must skip FDB-NHG install: {:?}",
            plan.ops,
        );
        // The key invariant this test pins: no entry in the IPv6
        // fallback set, even though one of the aliases is IPv6.
        assert!(
            plan.ipv6_alias_fallback_keys.is_empty(),
            "off-switch must not record a misleading IPv6 fallback warning; \
             got fallback keys: {:?}",
            plan.ipv6_alias_fallback_keys,
        );
    }

    // ─── ADR-0083 slice 2: single-active backup-path pre-install ───

    /// Single-active entry shape: one-member group key (empty alias
    /// list) + backup intent.
    fn entry_single_active(remote: &str, backup: &str, seg: u8) -> RemoteMacEntry {
        RemoteMacEntry {
            remote_vtep_ip: ip(remote),
            mobility_sequence: None,
            alias_vtep_ips: Vec::new(),
            alias_group_key: Some((esi(seg), EthernetTagId(0))),
            single_active_backup_vtep_ip: Some(ip(backup)),
            source: RemoteMacSource::EvpnRibBestPath,
        }
    }

    #[test]
    fn single_active_entry_emits_one_member_install_with_standby() {
        let desired = desired_one(
            vni(100),
            mac(1),
            entry_single_active("10.0.0.2", "10.0.0.3", 7),
        );
        let snapshot = KernelSnapshot::new();
        let applied = OwnedSet::new();
        let probes = ready_probes(&[vni(100)]);

        let plan = compute_diff(
            &desired,
            &snapshot,
            &applied,
            &probes,
            &GroupOwnedMap::new(),
            &EvpnInstanceTable::new(),
        );

        assert_eq!(
            plan.ops,
            vec![DataplaneOp::InstallFdbNhg {
                vni: vni(100),
                mac: mac(1),
                vlan: None,
                group_key: linux_key(100, 7),
                members: vec![ip("10.0.0.2")],
                standby: Some(ip("10.0.0.3")),
                convert_from_dst: false,
            }],
            "single-active install: one member (the active PE), the backup as standby"
        );
    }

    #[test]
    fn foreign_owned_vlan_does_not_contribute_conflicting_group_intent() {
        let mut desired = RemoteMacTable::builder();
        desired
            .insert(
                vni(100),
                mac(1),
                entry_single_active("10.0.0.2", "10.0.0.3", 7),
            )
            .unwrap();
        desired
            .insert(
                vni(100),
                mac(2),
                entry_single_active("10.0.0.3", "10.0.0.2", 7),
            )
            .unwrap();
        let mut snapshot = KernelSnapshot::new();
        let mut foreign = ours("10.9.9.9");
        foreign.mac = mac(2);
        foreign.vlan = Some(20);
        foreign.flags.extern_learn = false;
        snapshot.insert_fdb(vni(100), foreign);
        let mut applied = OwnedSet::new();
        let mut owned = OwnedEntry::single_dst(ip("10.0.0.3"), None);
        owned.vlan = Some(20);
        applied.record_applied(vni(100), mac(2), owned);
        let plan = compute_diff(
            &desired.build(),
            &snapshot,
            &applied,
            &ready_probes(&[vni(100)]),
            &GroupOwnedMap::new(),
            &instances_with_vlan(10, &[vni(100)]),
        );
        assert_eq!(
            plan.ops,
            vec![DataplaneOp::InstallFdbNhg {
                vni: vni(100),
                mac: mac(1),
                vlan: Some(10),
                group_key: linux_key(100, 7),
                members: vec![ip("10.0.0.2")],
                standby: Some(ip("10.0.0.3")),
                convert_from_dst: false,
            }]
        );
        assert!(plan.foreign_blocked_keys.contains(&(vni(100), mac(2))));
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "keep the shared-group mutation and retained-ownership regression matrix together"
    )]
    fn foreign_blocked_nhg_reference_freezes_shared_group_mutations() {
        // A blocked owner retains its current group's reference even when
        // withdrawn or moving elsewhere. Other MACs must not retarget that
        // row indirectly through either group updates or install-time setup.
        for blocked_intent in ["same group", "withdrawn", "new group"] {
            for existing_peer in [false, true] {
                for change_members in [false, true] {
                    for (owned_vlan, conflict_vlan, desired_vlan) in [
                        (None, Some(1), None),
                        (Some(20), Some(20), Some(10)),
                        (Some(20), Some(10), Some(10)),
                    ] {
                        if blocked_intent == "withdrawn"
                            && owned_vlan.is_some()
                            && owned_vlan != conflict_vlan
                        {
                            continue;
                        }
                        let key = linux_key(100, 7);
                        let next = if change_members {
                            entry_single_active("10.0.0.4", "10.0.0.3", 7)
                        } else {
                            entry_single_active("10.0.0.2", "10.0.0.4", 7)
                        };
                        let mut desired = RemoteMacTable::builder();
                        if blocked_intent != "withdrawn" {
                            let mut blocked = next.clone();
                            if blocked_intent == "new group" {
                                blocked.alias_group_key = Some((esi(8), EthernetTagId(0)));
                            }
                            desired.insert(vni(100), mac(1), blocked).unwrap();
                        }
                        desired.insert(vni(100), mac(2), next).unwrap();
                        desired
                            .insert(
                                vni(100),
                                mac(3),
                                entry_single_active("10.0.0.5", "10.0.0.6", 9),
                            )
                            .unwrap();
                        let desired = desired.build();
                        let mut snapshot = KernelSnapshot::new();
                        let mut applied = OwnedSet::new();
                        let mut groups = GroupOwnedMap::new();
                        groups.record_group_install(
                            key,
                            0x4000_0001,
                            [ip("10.0.0.2")].into_iter().collect(),
                            Some(ip("10.0.0.3")),
                        );
                        for m in [mac(1), mac(2)] {
                            if m == mac(2) && !existing_peer {
                                continue;
                            }
                            let vlan = if m == mac(1) {
                                owned_vlan
                            } else {
                                desired_vlan
                            };
                            let mut row = ours("10.0.0.2");
                            row.mac = m;
                            row.vlan = vlan;
                            row.dst = None;
                            row.nh_id = Some(0x4000_0001);
                            snapshot.insert_fdb(vni(100), row);
                            let mut owned = OwnedEntry::fdb_nhg(key);
                            owned.vlan = vlan;
                            applied.record_applied(vni(100), m, owned);
                            groups.record_mac_ref(key, vni(100), m);
                        }
                        let clean_snapshot = snapshot.clone();
                        let mut foreign = ours("10.9.9.9");
                        foreign.mac = mac(1);
                        foreign.vlan = conflict_vlan;
                        foreign.flags.extern_learn = false;
                        snapshot.insert_fdb(vni(100), foreign);
                        let instances = desired_vlan.map_or_else(EvpnInstanceTable::new, |vlan| {
                            instances_with_vlan(vlan, &[vni(100)])
                        });
                        let probes = ready_probes(&[vni(100)]);
                        let plan = compute_diff(
                            &desired, &snapshot, &applied, &probes, &groups, &instances,
                        );
                        assert!(
                            !plan.ops.iter().any(|op| matches!(
                                op,
                                DataplaneOp::UpdateFdbNhgMembers { group_key, .. }
                                    | DataplaneOp::InstallFdbNhg { group_key, .. }
                                    if *group_key == key
                            )),
                            "blocked={blocked_intent}, peer_owned={existing_peer}, \
                             members={change_members}, vlans={owned_vlan:?}/\
                             {conflict_vlan:?}/{desired_vlan:?}: {:?}",
                            plan.ops,
                        );
                        assert!(!plan.ops.iter().any(|op| matches!(
                            op, DataplaneOp::RemoveFdbNhg { mac: m, .. } if *m == mac(1)
                        )));
                        assert!(
                            plan.ops.iter().any(|op| matches!(
                                op, DataplaneOp::InstallFdbNhg { mac: m, .. } if *m == mac(3)
                            )),
                            "unrelated groups must still progress: {:?}",
                            plan.ops
                        );
                        let resumed = compute_diff(
                            &desired,
                            &clean_snapshot,
                            &applied,
                            &probes,
                            &groups,
                            &instances,
                        );
                        assert!(
                            resumed.ops.iter().any(|op| matches!(
                                op,
                                DataplaneOp::UpdateFdbNhgMembers { group_key, .. }
                                    | DataplaneOp::InstallFdbNhg { group_key, .. }
                                    if *group_key == key
                            )),
                            "removing the conflict must resume group work: {:?}",
                            resumed.ops
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn shared_groups_require_equal_canonical_members_and_standby() {
        let cases = [
            (
                "standby disagreement",
                entry_single_active("10.0.0.2", "10.0.0.3", 7),
                entry_single_active("10.0.0.2", "10.0.0.4", 7),
                false,
            ),
            (
                "standby-free failover disagreement",
                entry_multi_homed("10.0.0.2", &[], 7),
                entry_multi_homed("10.0.0.3", &[], 7),
                false,
            ),
            (
                "mixed single-active and all-active intent",
                entry_single_active("10.0.0.2", "10.0.0.3", 7),
                entry_multi_homed("10.0.0.2", &["10.0.0.3"], 7),
                false,
            ),
            (
                "all-active member disagreement",
                entry_multi_homed("10.0.0.2", &["10.0.0.3"], 7),
                entry_multi_homed("10.0.0.2", &["10.0.0.4"], 7),
                false,
            ),
            (
                "all-active canonical order and dedup",
                entry_multi_homed("10.0.0.2", &["10.0.0.3", "10.0.0.4"], 7),
                entry_multi_homed("10.0.0.4", &["10.0.0.3", "10.0.0.2", "10.0.0.3"], 7),
                true,
            ),
        ];
        for (name, first, second, compatible) in cases {
            let mut desired = RemoteMacTable::builder();
            for (mac, entry) in [(mac(1), first.clone()), (mac(2), second.clone())] {
                desired.insert(vni(100), mac, entry).unwrap();
            }
            let plan = compute_diff(
                &desired.build(),
                &KernelSnapshot::new(),
                &OwnedSet::new(),
                &ready_probes(&[vni(100)]),
                &GroupOwnedMap::new(),
                &EvpnInstanceTable::new(),
            );
            let expected: Vec<_> = [(mac(1), first), (mac(2), second)]
                .into_iter()
                .map(|(mac, entry)| {
                    if compatible {
                        DataplaneOp::InstallFdbNhg {
                            vni: vni(100),
                            mac,
                            vlan: None,
                            group_key: linux_key(100, 7),
                            members: group_members(&entry),
                            standby: entry.single_active_backup_vtep_ip,
                            convert_from_dst: false,
                        }
                    } else {
                        DataplaneOp::AddRemoteFdb {
                            vni: vni(100),
                            mac,
                            vlan: None,
                            dst: entry.remote_vtep_ip,
                        }
                    }
                })
                .collect();
            assert_eq!(plan.ops, expected, "{name}");
            assert!(plan.ipv6_alias_fallback_keys.is_empty(), "{name}");
        }
    }

    #[test]
    fn single_active_upgrade_conversion_sets_convert_from_dst() {
        // Post-upgrade restart shape: the kernel holds the previous
        // release's extern_learn single-dst row for a single-active
        // MAC, OwnedSet is empty. The kernel rejects in-place
        // dst→nhid conversion (-EOPNOTSUPP), so the Install must
        // carry `convert_from_dst` — the per-row delete→add.
        let desired = desired_one(
            vni(100),
            mac(1),
            entry_single_active("10.0.0.2", "10.0.0.3", 7),
        );
        let mut snapshot = KernelSnapshot::new();
        let mut e = ours("10.0.0.2");
        e.mac = mac(1);
        snapshot.insert_fdb(vni(100), e);
        let applied = OwnedSet::new();
        let probes = ready_probes(&[vni(100)]);

        let plan = compute_diff(
            &desired,
            &snapshot,
            &applied,
            &probes,
            &GroupOwnedMap::new(),
            &EvpnInstanceTable::new(),
        );

        assert!(
            plan.ops.iter().any(|o| matches!(
                o,
                DataplaneOp::InstallFdbNhg {
                    convert_from_dst: true,
                    standby: Some(s),
                    ..
                } if *s == ip("10.0.0.3")
            )),
            "upgrade conversion must ride convert_from_dst, got {:?}",
            plan.ops,
        );
        assert!(
            !plan
                .ops
                .iter()
                .any(|o| matches!(o, DataplaneOp::RemoveRemoteFdb { .. })),
            "never batch-delete-then-batch-add: {:?}",
            plan.ops,
        );
    }

    #[test]
    fn single_active_standby_drift_emits_update_with_new_standby() {
        // Group exists with the right one-member set but the derived
        // backup moved (eligible set changed) → UpdateFdbNhgMembers
        // carrying the same members and the NEW standby.
        let desired = desired_one(
            vni(100),
            mac(1),
            entry_single_active("10.0.0.2", "10.0.0.4", 7),
        );
        let snapshot = {
            let mut s = KernelSnapshot::new();
            s.insert_fdb(
                vni(100),
                KernelFdbEntry {
                    mac: mac(1),
                    vlan: None,
                    dst: None,
                    nh_id: Some(0x4000_0001),
                    protocol: None,
                    flags: KernelFdbFlags {
                        extern_learn: true,
                        master: true,
                        ..Default::default()
                    },
                },
            );
            s
        };
        let mut applied = OwnedSet::new();
        applied.record_applied(vni(100), mac(1), OwnedEntry::fdb_nhg(linux_key(100, 7)));
        let probes = ready_probes(&[vni(100)]);

        let mut groups = GroupOwnedMap::new();
        groups.record_member_install(ip("10.0.0.2"), 0x3000_0001);
        groups.record_member_install(ip("10.0.0.3"), 0x3000_0002);
        let mut members = std::collections::BTreeSet::new();
        members.insert(ip("10.0.0.2"));
        groups.record_group_install(
            linux_key(100, 7),
            0x4000_0001,
            members,
            Some(ip("10.0.0.3")),
        );
        groups.record_mac_ref(linux_key(100, 7), vni(100), mac(1));

        let plan = compute_diff(
            &desired,
            &snapshot,
            &applied,
            &probes,
            &groups,
            &EvpnInstanceTable::new(),
        );

        assert_eq!(
            plan.ops,
            vec![DataplaneOp::UpdateFdbNhgMembers {
                group_key: linux_key(100, 7),
                members: vec![ip("10.0.0.2")],
                standby: Some(ip("10.0.0.4")),
            }],
            "standby drift alone must re-emit the group update"
        );
    }

    #[test]
    fn single_active_steady_state_is_noop() {
        // Group + standby tracked exactly as desired, kernel row
        // points at the group → zero ops.
        let desired = desired_one(
            vni(100),
            mac(1),
            entry_single_active("10.0.0.2", "10.0.0.3", 7),
        );
        let snapshot = {
            let mut s = KernelSnapshot::new();
            s.insert_fdb(
                vni(100),
                KernelFdbEntry {
                    mac: mac(1),
                    vlan: None,
                    dst: None,
                    nh_id: Some(0x4000_0001),
                    protocol: None,
                    flags: KernelFdbFlags {
                        extern_learn: true,
                        master: true,
                        ..Default::default()
                    },
                },
            );
            s
        };
        let mut applied = OwnedSet::new();
        applied.record_applied(vni(100), mac(1), OwnedEntry::fdb_nhg(linux_key(100, 7)));
        let probes = ready_probes(&[vni(100)]);

        let mut groups = GroupOwnedMap::new();
        groups.record_member_install(ip("10.0.0.2"), 0x3000_0001);
        groups.record_member_install(ip("10.0.0.3"), 0x3000_0002);
        let mut members = std::collections::BTreeSet::new();
        members.insert(ip("10.0.0.2"));
        groups.record_group_install(
            linux_key(100, 7),
            0x4000_0001,
            members,
            Some(ip("10.0.0.3")),
        );
        groups.record_mac_ref(linux_key(100, 7), vni(100), mac(1));

        let plan = compute_diff(
            &desired,
            &snapshot,
            &applied,
            &probes,
            &groups,
            &EvpnInstanceTable::new(),
        );
        assert!(plan.is_noop(), "expected no-op, got {:?}", plan.ops);
    }

    #[test]
    fn nhg_to_dst_conversion_pair_is_adjacent_per_mac() {
        // Two MACs convert nhid→dst in the same pass (the ES degraded
        // to one PE). Each MAC's RemoveFdbNhg must be IMMEDIATELY
        // followed by its AddRemoteFdb — the gap stays per-MAC, never
        // batch-delete-then-batch-add (ADR-0083 row-shape hazard).
        let mut desired = RemoteMacTable::builder();
        desired
            .insert(vni(100), mac(1), entry("10.0.0.2", None))
            .unwrap();
        desired
            .insert(vni(100), mac(2), entry("10.0.0.2", None))
            .unwrap();
        let desired = desired.build();

        let snapshot = KernelSnapshot::new();
        let mut applied = OwnedSet::new();
        applied.record_applied(vni(100), mac(1), OwnedEntry::fdb_nhg(linux_key(100, 7)));
        applied.record_applied(vni(100), mac(2), OwnedEntry::fdb_nhg(linux_key(100, 7)));
        let probes = ready_probes(&[vni(100)]);

        let plan = compute_diff(
            &desired,
            &snapshot,
            &applied,
            &probes,
            &GroupOwnedMap::new(),
            &EvpnInstanceTable::new(),
        );

        assert_eq!(plan.ops.len(), 4, "two conversion pairs: {:?}", plan.ops);
        for pair in plan.ops.chunks(2) {
            let DataplaneOp::RemoveFdbNhg {
                vni: rv, mac: rm, ..
            } = &pair[0]
            else {
                panic!("pair must start with RemoveFdbNhg: {:?}", plan.ops);
            };
            let DataplaneOp::AddRemoteFdb {
                vni: av, mac: am, ..
            } = &pair[1]
            else {
                panic!("pair must end with AddRemoteFdb: {:?}", plan.ops);
            };
            assert_eq!((rv, rm), (av, am), "pair must target the same MAC");
        }
    }

    #[test]
    fn marker_nhid_row_with_dst_desire_converts_via_pair() {
        // Crash-leftover NHG-shaped marker row + the desired shape is
        // now single-dst (e.g. the ES degraded while the daemon was
        // down). An in-place UpdateRemoteFdb REPLACE would be
        // rejected with -EOPNOTSUPP and permanently suppressed; the
        // diff must emit the explicit RemoveRemoteFdb → AddRemoteFdb
        // pair instead.
        let desired = desired_one(vni(100), mac(1), entry("10.0.0.2", None));
        let mut snapshot = KernelSnapshot::new();
        snapshot.insert_fdb(
            vni(100),
            KernelFdbEntry {
                mac: mac(1),
                vlan: None,
                dst: None,
                nh_id: Some(0x4000_0001),
                protocol: None,
                flags: KernelFdbFlags {
                    extern_learn: true,
                    master: true,
                    ..Default::default()
                },
            },
        );
        let applied = OwnedSet::new();
        let probes = ready_probes(&[vni(100)]);

        let plan = compute_diff(
            &desired,
            &snapshot,
            &applied,
            &probes,
            &GroupOwnedMap::new(),
            &EvpnInstanceTable::new(),
        );

        assert_eq!(
            plan.ops,
            vec![
                DataplaneOp::RemoveRemoteFdb {
                    vni: vni(100),
                    mac: mac(1),
                    vlan: None,
                },
                DataplaneOp::AddRemoteFdb {
                    vni: vni(100),
                    mac: mac(1),
                    vlan: None,
                    dst: ip("10.0.0.2"),
                },
            ],
            "nhid→dst over a marker row must be an adjacent delete→add pair"
        );
    }

    #[test]
    fn single_active_respects_apply_aliasing_ecmp_off_switch() {
        // The per-VNI FDB-NHG off-switch governs single-active
        // indirection too: the operator disabled the NHG machinery,
        // so the entry falls back to a single-dst row at the active
        // PE and no backup NH is pre-created.
        let desired = desired_one(
            vni(100),
            mac(1),
            entry_single_active("10.0.0.2", "10.0.0.3", 7),
        );
        let snapshot = KernelSnapshot::new();
        let applied = OwnedSet::new();
        let probes = ready_probes(&[vni(100)]);
        let instances = instances_disabled(&[vni(100)]);

        let plan = compute_diff(
            &desired,
            &snapshot,
            &applied,
            &probes,
            &GroupOwnedMap::new(),
            &instances,
        );

        assert_eq!(
            plan.ops,
            vec![DataplaneOp::AddRemoteFdb {
                vni: vni(100),
                mac: mac(1),
                vlan: None,
                dst: ip("10.0.0.2"),
            }],
        );
    }

    // ─── ADR-0083 slice 3: the backup-PE swap on mass-withdraw ───

    /// Marker NHG-shaped kernel row pointing at `nh_id`.
    fn nhid_row(m: MacAddress, nh_id: u32) -> KernelFdbEntry {
        KernelFdbEntry {
            mac: m,
            vlan: None,
            dst: None,
            nh_id: Some(nh_id),
            protocol: None,
            flags: KernelFdbFlags {
                extern_learn: true,
                master: true,
                ..Default::default()
            },
        }
    }

    /// Pre-swap tracked state: one single-active group (`seg`, tag 0)
    /// with member 10.0.0.2 + standby 10.0.0.3, ref'd by `macs`.
    fn pre_swap_groups(seg: u8, macs: &[MacAddress]) -> GroupOwnedMap {
        let mut groups = GroupOwnedMap::new();
        groups.record_member_install(ip("10.0.0.2"), 0x3000_0001);
        groups.record_member_install(ip("10.0.0.3"), 0x3000_0002);
        let mut members = std::collections::BTreeSet::new();
        members.insert(ip("10.0.0.2"));
        groups.record_group_install(
            linux_key(100, seg),
            0x4000_0001,
            members,
            Some(ip("10.0.0.3")),
        );
        for &m in macs {
            groups.record_mac_ref(linux_key(100, seg), vni(100), m);
        }
        groups
    }

    /// Swapped single-active entry: the projection retargeted the
    /// one-member group at the backup (`member`); the new standby may
    /// be `None` when the member is the sole survivor.
    fn entry_single_active_swapped(member: &str, standby: Option<&str>, seg: u8) -> RemoteMacEntry {
        RemoteMacEntry {
            remote_vtep_ip: ip(member),
            mobility_sequence: None,
            alias_vtep_ips: Vec::new(),
            alias_group_key: Some((esi(seg), EthernetTagId(0))),
            single_active_backup_vtep_ip: standby.map(ip),
            source: RemoteMacSource::EvpnRibBestPath,
        }
    }

    #[test]
    fn single_active_swap_emits_one_member_replace_macs_untouched() {
        // The payoff shape: two MACs behind the same single-active
        // group; the projection swapped the desired member to the
        // backup (10.0.0.3, sole survivor → no new standby). The plan
        // must be EXACTLY ONE UpdateFdbNhgMembers for the group —
        // no per-MAC row ops, no flushes, no installs. The single
        // NLM_F_REPLACE retargets every MAC behind the group.
        let mut desired = RemoteMacTable::builder();
        desired
            .insert(
                vni(100),
                mac(1),
                entry_single_active_swapped("10.0.0.3", None, 7),
            )
            .unwrap();
        desired
            .insert(
                vni(100),
                mac(2),
                entry_single_active_swapped("10.0.0.3", None, 7),
            )
            .unwrap();
        let desired = desired.build();

        let mut snapshot = KernelSnapshot::new();
        snapshot.insert_fdb(vni(100), nhid_row(mac(1), 0x4000_0001));
        snapshot.insert_fdb(vni(100), nhid_row(mac(2), 0x4000_0001));
        let mut applied = OwnedSet::new();
        applied.record_applied(vni(100), mac(1), OwnedEntry::fdb_nhg(linux_key(100, 7)));
        applied.record_applied(vni(100), mac(2), OwnedEntry::fdb_nhg(linux_key(100, 7)));
        let probes = ready_probes(&[vni(100)]);
        let groups = pre_swap_groups(7, &[mac(1), mac(2)]);

        let plan = compute_diff(
            &desired,
            &snapshot,
            &applied,
            &probes,
            &groups,
            &EvpnInstanceTable::new(),
        );

        assert_eq!(
            plan.ops,
            vec![DataplaneOp::UpdateFdbNhgMembers {
                group_key: linux_key(100, 7),
                members: vec![ip("10.0.0.3")],
                standby: None,
            }],
            "the swap is ONE membership replace per group; MAC rows untouched"
        );
    }

    #[test]
    fn single_active_swap_repins_standby_to_next_survivor() {
        // Three-PE segment: member swaps 10.0.0.2 → 10.0.0.3 and the
        // standby re-pins to the next-lowest survivor 10.0.0.4 in the
        // same op (the coordinator orders the re-pin before member GC).
        let desired = desired_one(
            vni(100),
            mac(1),
            entry_single_active_swapped("10.0.0.3", Some("10.0.0.4"), 7),
        );
        let mut snapshot = KernelSnapshot::new();
        snapshot.insert_fdb(vni(100), nhid_row(mac(1), 0x4000_0001));
        let mut applied = OwnedSet::new();
        applied.record_applied(vni(100), mac(1), OwnedEntry::fdb_nhg(linux_key(100, 7)));
        let probes = ready_probes(&[vni(100)]);
        let groups = pre_swap_groups(7, &[mac(1)]);

        let plan = compute_diff(
            &desired,
            &snapshot,
            &applied,
            &probes,
            &groups,
            &EvpnInstanceTable::new(),
        );

        assert_eq!(
            plan.ops,
            vec![DataplaneOp::UpdateFdbNhgMembers {
                group_key: linux_key(100, 7),
                members: vec![ip("10.0.0.3")],
                standby: Some(ip("10.0.0.4")),
            }],
        );
    }

    #[test]
    fn single_active_swap_is_one_replace_per_ethernet_tag_group() {
        // An ES spanning two Ethernet Tags = two groups: the swap
        // pass emits exactly one membership replace per group, even
        // with multiple MACs behind each.
        let key_tag0 = AliasGroupKey::new(vni(100), esi(7), EthernetTagId(0));
        let key_tag1 = AliasGroupKey::new(vni(100), esi(7), EthernetTagId(1));
        let entry_for = |tag: u32| RemoteMacEntry {
            remote_vtep_ip: ip("10.0.0.3"),
            mobility_sequence: None,
            alias_vtep_ips: Vec::new(),
            alias_group_key: Some((esi(7), EthernetTagId(tag))),
            single_active_backup_vtep_ip: None,
            source: RemoteMacSource::EvpnRibBestPath,
        };
        let mut desired = RemoteMacTable::builder();
        desired.insert(vni(100), mac(1), entry_for(0)).unwrap();
        desired.insert(vni(100), mac(2), entry_for(0)).unwrap();
        desired.insert(vni(100), mac(3), entry_for(1)).unwrap();
        let desired = desired.build();

        let mut snapshot = KernelSnapshot::new();
        snapshot.insert_fdb(vni(100), nhid_row(mac(1), 0x4000_0001));
        snapshot.insert_fdb(vni(100), nhid_row(mac(2), 0x4000_0001));
        snapshot.insert_fdb(vni(100), nhid_row(mac(3), 0x4000_0002));
        let mut applied = OwnedSet::new();
        applied.record_applied(vni(100), mac(1), OwnedEntry::fdb_nhg(key_tag0));
        applied.record_applied(vni(100), mac(2), OwnedEntry::fdb_nhg(key_tag0));
        applied.record_applied(vni(100), mac(3), OwnedEntry::fdb_nhg(key_tag1));
        let probes = ready_probes(&[vni(100)]);

        let mut groups = GroupOwnedMap::new();
        groups.record_member_install(ip("10.0.0.2"), 0x3000_0001);
        groups.record_member_install(ip("10.0.0.3"), 0x3000_0002);
        let mut members = std::collections::BTreeSet::new();
        members.insert(ip("10.0.0.2"));
        groups.record_group_install(key_tag0, 0x4000_0001, members.clone(), Some(ip("10.0.0.3")));
        groups.record_group_install(key_tag1, 0x4000_0002, members, Some(ip("10.0.0.3")));
        groups.record_mac_ref(key_tag0, vni(100), mac(1));
        groups.record_mac_ref(key_tag0, vni(100), mac(2));
        groups.record_mac_ref(key_tag1, vni(100), mac(3));

        let plan = compute_diff(
            &desired,
            &snapshot,
            &applied,
            &probes,
            &groups,
            &EvpnInstanceTable::new(),
        );

        let updates: Vec<_> = plan
            .ops
            .iter()
            .filter(|o| matches!(o, DataplaneOp::UpdateFdbNhgMembers { .. }))
            .collect();
        assert_eq!(
            updates.len(),
            2,
            "one replace per (ESI, EthTag) group, deduped across MACs: {:?}",
            plan.ops,
        );
        assert_eq!(
            plan.ops.len(),
            2,
            "no per-MAC row churn during the swap: {:?}",
            plan.ops,
        );
    }

    #[test]
    fn single_active_swap_respects_off_switch_no_group_resurrection() {
        // Race: the operator flipped `apply_aliasing_ecmp = false`
        // while a swap-window intent is in flight. Desired state from
        // the RIB still carries the swapped group key, but the
        // off-switch governs: the diff converts the rows to single-dst
        // at the (swapped) backup PE and must NOT emit any group
        // install/update — the indirection being torn down is not
        // resurrected by the swap.
        let desired = desired_one(
            vni(100),
            mac(1),
            entry_single_active_swapped("10.0.0.3", None, 7),
        );
        let mut snapshot = KernelSnapshot::new();
        snapshot.insert_fdb(vni(100), nhid_row(mac(1), 0x4000_0001));
        let mut applied = OwnedSet::new();
        applied.record_applied(vni(100), mac(1), OwnedEntry::fdb_nhg(linux_key(100, 7)));
        let probes = ready_probes(&[vni(100)]);
        let groups = pre_swap_groups(7, &[mac(1)]);
        let instances = instances_disabled(&[vni(100)]);

        let plan = compute_diff(&desired, &snapshot, &applied, &probes, &groups, &instances);

        assert_eq!(
            plan.ops,
            vec![
                DataplaneOp::RemoveFdbNhg {
                    vni: vni(100),
                    mac: mac(1),
                    vlan: None,
                    group_key: linux_key(100, 7),
                },
                DataplaneOp::AddRemoteFdb {
                    vni: vni(100),
                    mac: mac(1),
                    vlan: None,
                    dst: ip("10.0.0.3"),
                },
            ],
            "off-switch wins: rows convert to single-dst at the backup; \
             no Install/UpdateFdbNhgMembers may resurrect the group"
        );
        assert!(
            !plan.ops.iter().any(|o| matches!(
                o,
                DataplaneOp::InstallFdbNhg { .. } | DataplaneOp::UpdateFdbNhgMembers { .. }
            )),
            "{:?}",
            plan.ops,
        );
    }
}
