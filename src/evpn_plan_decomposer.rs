//! EVPN runtime plan decomposer (#268, ADR-0063).
//!
//! Turns a *mixed* EVPN runtime candidate — one the converger dispatch
//! rejects as an unsupported composition — into an ordered sequence of
//! already-supported primitive plans. Each step is applied through the
//! unchanged converge path (its own validation, its own generation
//! commit), so one SIGHUP / `ApplyEvpnRuntime` produces **N committed
//! runtime generations**, one per step.
//!
//! # Ordering contract
//!
//! Steps are emitted in a fixed phase order:
//!
//! 1. **deletes** — every deleted L2VNI / IP-VRF / Ethernet Segment in
//!    one step (routing to the existing single-delete or atomic
//!    tenant-teardown shapes). Surviving Ethernet Segments are
//!    member-shrunk by exactly the deleted VNIs.
//! 2. **redefines** — one batch step for L2VNI redefines, then one step
//!    per redefined IP-VRF, then one step per redefined Ethernet
//!    Segment (each primitive validator accepts exactly one). ES
//!    redefines at this phase carry the candidate row with any
//!    *newly added* member VNIs held back for the add step.
//! 3. **relink** — one pure `ip_vrf` relink step moving every surviving
//!    L2VNI's link to its candidate target.
//! 4. **adds** — everything remaining, as one additive build-up (or
//!    single-add) step whose candidate is the operator's candidate
//!    verbatim.
//!
//! Deletes-first frees identities (VNIs, VRF names, table ids, ESIs,
//! ES-member slots) that later adds may reuse; adds-last guarantees
//! every earlier step references only rows that already exist.
//!
//! # Shapes where the fixed order is WRONG (fail closed, no reordering)
//!
//! - **Relink away from a deleted IP-VRF**: the delete step runs before
//!   the relink step, so the surviving L2VNI's link would dangle.
//!   Apply the relink first, then delete the IP-VRF (two changes).
//! - **Relink of an existing L2VNI onto a newly added IP-VRF**: the
//!   relink step runs before the add step, so the target VRF does not
//!   exist yet. Add the IP-VRF first, then relink (two changes).
//! - **Ethernet Segment left memberless mid-sequence**: deleting all of
//!   an ES's current member VNIs while re-membering it with VNIs that
//!   only appear in the add step (or redefining away every
//!   pre-existing member) would leave the ES empty between steps.
//! - Any step that fails its primitive validator (notably an IP-VRF
//!   **L3VNI / device / table identity redefine**, which is
//!   restart-required by design) fails the whole candidate closed with
//!   that validator's error, naming the offending step, before any
//!   step commits.
//!
//! # Failure semantics
//!
//! The precondition simulation below validates every step against the
//! model it would see, *before anything commits*. A residual
//! mid-sequence failure (actor gone, publish failure) is **fail-stop**:
//! generations committed by earlier steps stay committed (no
//! cross-step rollback), the coordinator pins the last good model, and
//! the operator fixes the config and re-SIGHUPs / re-applies — the
//! next attempt replans from the committed model and converges only
//! the remainder.

use std::collections::{BTreeMap, BTreeSet};

use rustbgpd_evpn::{
    EthernetSegment, EvpnInstance, EvpnInstanceId, EvpnInstanceTable, EvpnRuntimeCandidate,
    EvpnRuntimeModel, EvpnRuntimePlan, IpVrf, IpVrfTable,
};
use rustbgpd_wire::EthernetSegmentIdentifier;

use rustbgpd_evpn::runtime_plan_shape::{
    validate_ip_vrf_redefine_identity, validate_supported_plan_shape,
};

#[cfg(test)]
std::thread_local! {
    static DECOMPOSE_ROW_CLONES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static LIVE_DECOMPOSED_STEPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static PEAK_DECOMPOSED_STEPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
#[derive(Debug, Default, PartialEq, Eq)]
struct LiveCandidateGuard;

#[cfg(test)]
impl LiveCandidateGuard {
    fn new() -> Self {
        LIVE_DECOMPOSED_STEPS.with(|live| {
            let next = live.get() + 1;
            live.set(next);
            PEAK_DECOMPOSED_STEPS.with(|peak| {
                if next > peak.get() {
                    peak.set(next);
                }
            });
        });
        Self
    }
}

#[cfg(test)]
impl Clone for LiveCandidateGuard {
    fn clone(&self) -> Self {
        Self::new()
    }
}

#[cfg(test)]
impl Drop for LiveCandidateGuard {
    fn drop(&mut self) {
        LIVE_DECOMPOSED_STEPS.with(|live| {
            live.set(live.get().saturating_sub(1));
        });
    }
}

#[cfg(test)]
pub(crate) fn reset_peak_live_decomposed_steps() {
    LIVE_DECOMPOSED_STEPS.with(|live| {
        let current = live.get();
        PEAK_DECOMPOSED_STEPS.with(|peak| peak.set(current));
    });
}

#[cfg(test)]
pub(crate) fn peak_live_decomposed_steps() -> usize {
    PEAK_DECOMPOSED_STEPS.with(std::cell::Cell::get)
}

#[cfg(test)]
fn note_row_clones(count: usize) {
    DECOMPOSE_ROW_CLONES.with(|cell| cell.set(cell.get() + count));
}

#[cfg(not(test))]
fn note_row_clones(_count: usize) {}

#[cfg(test)]
fn take_decompose_row_clones() -> usize {
    DECOMPOSE_ROW_CLONES.with(|cell| cell.replace(0))
}

/// One primitive step of a decomposed mixed candidate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DecomposedStep {
    /// Operator-facing summary of what this step changes.
    pub(crate) description: String,
    /// Full-model candidate for this step; applied through the
    /// existing converge path and committed as its own generation.
    pub(crate) candidate: EvpnRuntimeCandidate,
    #[cfg(test)]
    _live_guard: LiveCandidateGuard,
}

impl DecomposedStep {
    pub(crate) fn new(description: String, candidate: EvpnRuntimeCandidate) -> Self {
        Self {
            description,
            candidate,
            #[cfg(test)]
            _live_guard: LiveCandidateGuard::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct WorkingModel {
    instances: BTreeMap<EvpnInstanceId, EvpnInstance>,
    vrfs: BTreeMap<String, IpVrf>,
    links: BTreeMap<EvpnInstanceId, String>,
    segments: BTreeMap<EthernetSegmentIdentifier, EthernetSegment>,
}

impl WorkingModel {
    fn from_model(current: &EvpnRuntimeModel, cur_links: BTreeMap<EvpnInstanceId, String>) -> Self {
        let instances: BTreeMap<EvpnInstanceId, EvpnInstance> = current
            .instances()
            .iter()
            .map(|instance| (instance.id, instance.clone()))
            .collect();
        let vrfs: BTreeMap<String, IpVrf> = current
            .ip_vrfs()
            .iter()
            .map(|vrf| (vrf.name.clone(), vrf.clone()))
            .collect();
        let segments: BTreeMap<EthernetSegmentIdentifier, EthernetSegment> = current
            .ethernet_segments()
            .iter()
            .map(|segment| (segment.esi, segment.clone()))
            .collect();
        note_row_clones(instances.len() + vrfs.len() + segments.len());
        Self {
            instances,
            vrfs,
            links: cur_links,
            segments,
        }
    }

    fn row_count(&self) -> usize {
        self.instances.len() + self.vrfs.len() + self.segments.len()
    }

    fn clone_counted(&self) -> Self {
        note_row_clones(self.row_count());
        self.clone()
    }

    fn build_candidate(&self) -> Result<EvpnRuntimeCandidate, EvpnDecomposeError> {
        note_row_clones(self.row_count());
        build_candidate(&self.instances, &self.vrfs, &self.links, &self.segments)
    }

    fn to_runtime_model(&self) -> Result<EvpnRuntimeModel, EvpnDecomposeError> {
        let candidate = self.build_candidate()?;
        Ok(EvpnRuntimeModel::startup(
            candidate.instances().clone(),
            candidate.ip_vrfs().clone(),
            candidate.ethernet_segments().to_vec(),
        ))
    }

    fn matches_candidate(
        &self,
        candidate: &EvpnRuntimeCandidate,
        cand_links: &BTreeMap<EvpnInstanceId, String>,
    ) -> bool {
        self.instances.len() == candidate.instances().len()
            && self
                .instances
                .iter()
                .all(|(id, inst)| candidate.instances().get(*id) == Some(inst))
            && self.vrfs.len() == candidate.ip_vrfs().len()
            && self
                .vrfs
                .iter()
                .all(|(name, vrf)| candidate.ip_vrfs().get(name) == Some(vrf))
            && self.links == *cand_links
            && self.segments.len() == candidate.ethernet_segments().len()
            && candidate
                .ethernet_segments()
                .iter()
                .all(|seg| self.segments.get(&seg.esi) == Some(seg))
    }

    fn apply_delta(&mut self, delta: &StepDelta) {
        match delta {
            StepDelta::Deletes {
                deleted_vnis,
                deleted_vrfs,
                deleted_esis,
                shrunk_segments,
                ..
            } => {
                for vni in deleted_vnis {
                    self.instances.remove(vni);
                    self.links.remove(vni);
                }
                for name in deleted_vrfs {
                    self.vrfs.remove(name);
                }
                for esi in deleted_esis {
                    self.segments.remove(esi);
                }
                for (esi, shrunk) in shrunk_segments {
                    if let Some(segment) = self.segments.get_mut(esi) {
                        segment.member_vnis.clone_from(shrunk);
                    }
                }
            }
            StepDelta::RedefineL2Vnis { rows, .. } => {
                note_row_clones(rows.len());
                for (vni, row) in rows {
                    self.instances.insert(*vni, row.clone());
                }
            }
            StepDelta::RedefineIpVrf { name, row, .. } => {
                note_row_clones(1);
                self.vrfs.insert(name.clone(), row.clone());
            }
            StepDelta::RedefineEthernetSegment { esi, row, .. } => {
                note_row_clones(1);
                self.segments.insert(*esi, row.clone());
            }
            StepDelta::Relink { links, .. } => {
                self.links = links.clone();
            }
            StepDelta::FinalAdds { .. } => {}
            #[cfg(test)]
            StepDelta::Materialized(_) => {}
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum StepDelta {
    Deletes {
        description: String,
        deleted_vnis: Vec<EvpnInstanceId>,
        deleted_vrfs: Vec<String>,
        deleted_esis: Vec<EthernetSegmentIdentifier>,
        shrunk_segments: Vec<(EthernetSegmentIdentifier, BTreeSet<EvpnInstanceId>)>,
    },
    RedefineL2Vnis {
        description: String,
        rows: Vec<(EvpnInstanceId, EvpnInstance)>,
    },
    RedefineIpVrf {
        description: String,
        name: String,
        row: IpVrf,
    },
    RedefineEthernetSegment {
        description: String,
        esi: EthernetSegmentIdentifier,
        row: EthernetSegment,
    },
    Relink {
        description: String,
        links: BTreeMap<EvpnInstanceId, String>,
    },
    FinalAdds {
        description: String,
    },
    #[cfg(test)]
    Materialized(DecomposedStep),
}

impl StepDelta {
    fn description(&self) -> &str {
        match self {
            Self::Deletes { description, .. }
            | Self::RedefineL2Vnis { description, .. }
            | Self::RedefineIpVrf { description, .. }
            | Self::RedefineEthernetSegment { description, .. }
            | Self::Relink { description, .. }
            | Self::FinalAdds { description } => description,
            #[cfg(test)]
            Self::Materialized(step) => &step.description,
        }
    }
}

/// Validated phase-ordered EVPN decomposition plan whose steps materialize
/// lazily one at a time, keeping peak transient memory to O(1) full models
/// instead of holding R full-model candidate clones simultaneously.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DecomposedPlan {
    initial: WorkingModel,
    final_candidate: EvpnRuntimeCandidate,
    deltas: Vec<StepDelta>,
}

impl DecomposedPlan {
    pub(crate) fn len(&self) -> usize {
        self.deltas.len()
    }

    pub(crate) fn descriptions(&self) -> impl Iterator<Item = &str> {
        self.deltas.iter().map(StepDelta::description)
    }

    pub(crate) fn iter_steps(&self) -> DecomposedStepIter<'_> {
        DecomposedStepIter {
            working: self.initial.clone(),
            final_candidate: &self.final_candidate,
            deltas: self.deltas.iter(),
        }
    }

    pub(crate) fn into_steps(self) -> DecomposedStepIntoIter {
        DecomposedStepIntoIter {
            working: self.initial,
            final_candidate: self.final_candidate,
            deltas: self.deltas.into_iter(),
        }
    }

    #[cfg(test)]
    pub(crate) fn from_steps(steps: Vec<DecomposedStep>) -> Self {
        Self {
            initial: WorkingModel {
                instances: BTreeMap::new(),
                vrfs: BTreeMap::new(),
                links: BTreeMap::new(),
                segments: BTreeMap::new(),
            },
            final_candidate: EvpnRuntimeCandidate::new(
                EvpnInstanceTable::new(),
                IpVrfTable::new(),
                Vec::new(),
            ),
            deltas: steps.into_iter().map(StepDelta::Materialized).collect(),
        }
    }

    #[cfg(test)]
    pub(crate) fn collect_steps(self) -> Vec<DecomposedStep> {
        self.into_steps()
            .collect::<Result<Vec<_>, _>>()
            .expect("validated decomposed plan must materialize cleanly")
    }
}

pub(crate) struct DecomposedStepIter<'a> {
    working: WorkingModel,
    final_candidate: &'a EvpnRuntimeCandidate,
    deltas: std::slice::Iter<'a, StepDelta>,
}

impl Iterator for DecomposedStepIter<'_> {
    type Item = Result<DecomposedStep, EvpnDecomposeError>;

    fn next(&mut self) -> Option<Self::Item> {
        let delta = self.deltas.next()?;
        Some(materialize_step(
            &mut self.working,
            self.final_candidate,
            delta,
        ))
    }
}

pub(crate) struct DecomposedStepIntoIter {
    working: WorkingModel,
    final_candidate: EvpnRuntimeCandidate,
    deltas: std::vec::IntoIter<StepDelta>,
}

impl Iterator for DecomposedStepIntoIter {
    type Item = Result<DecomposedStep, EvpnDecomposeError>;

    fn next(&mut self) -> Option<Self::Item> {
        let delta = self.deltas.next()?;
        Some(materialize_step(
            &mut self.working,
            &self.final_candidate,
            &delta,
        ))
    }
}

fn materialize_step(
    working: &mut WorkingModel,
    final_candidate: &EvpnRuntimeCandidate,
    delta: &StepDelta,
) -> Result<DecomposedStep, EvpnDecomposeError> {
    #[cfg(test)]
    if let StepDelta::Materialized(step) = delta {
        return Ok(step.clone());
    }
    working.apply_delta(delta);
    let candidate = match delta {
        StepDelta::FinalAdds { .. } => final_candidate.clone(),
        _ => working.build_candidate()?,
    };
    Ok(DecomposedStep::new(
        delta.description().to_string(),
        candidate,
    ))
}

/// Why a candidate did not decompose.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum EvpnDecomposeError {
    /// The plan is already a supported primitive shape (or a no-op);
    /// decomposition does not apply and the caller's original outcome
    /// stands.
    AlreadyPrimitive,
    /// The candidate cannot decompose into supported primitive steps;
    /// the message names the offending step and embeds the primitive
    /// validator's error. Nothing was committed.
    Unsupported(String),
}

fn unsupported(message: impl Into<String>) -> EvpnDecomposeError {
    EvpnDecomposeError::Unsupported(message.into())
}

fn parse_vnis(raw: &[u32]) -> Result<BTreeSet<EvpnInstanceId>, EvpnDecomposeError> {
    raw.iter()
        .map(|&raw| {
            EvpnInstanceId::new(raw)
                .map_err(|err| unsupported(format!("invalid planned L2VNI {raw}: {err}")))
        })
        .collect()
}

fn build_candidate(
    instances: &BTreeMap<EvpnInstanceId, EvpnInstance>,
    vrfs: &BTreeMap<String, IpVrf>,
    links: &BTreeMap<EvpnInstanceId, String>,
    segments: &BTreeMap<EthernetSegmentIdentifier, EthernetSegment>,
) -> Result<EvpnRuntimeCandidate, EvpnDecomposeError> {
    let mut instance_table = EvpnInstanceTable::new();
    for instance in instances.values() {
        instance_table.insert(instance.clone()).map_err(|err| {
            unsupported(format!(
                "cannot decompose: intermediate L2VNI table invalid: {err}"
            ))
        })?;
    }
    let mut vrf_table = IpVrfTable::new();
    for vrf in vrfs.values() {
        vrf_table.insert(vrf.clone()).map_err(|err| {
            unsupported(format!(
                "cannot decompose: intermediate IP-VRF table invalid: {err}"
            ))
        })?;
    }
    for (vni, name) in links {
        vrf_table.mark_referenced_by_l2vni(name.clone(), *vni);
    }
    for vrf in vrf_table.iter() {
        if vrf.overlay_index_mode == rustbgpd_evpn::OverlayIndexMode::GatewayIp
            && !vrf_table.is_referenced(&vrf.name)
        {
            return Err(unsupported(format!(
                "cannot decompose: gateway_ip IP-VRF {:?} would have no linked L2VNI",
                vrf.name
            )));
        }
    }
    Ok(EvpnRuntimeCandidate::new(
        instance_table,
        vrf_table,
        segments.values().cloned().collect(),
    ))
}

/// Decompose a mixed EVPN runtime candidate into ordered primitive
/// steps (deletes → redefines → relink → adds). See the module doc for
/// the ordering contract and the fail-closed wrong-order shapes.
///
/// # Errors
/// [`EvpnDecomposeError::AlreadyPrimitive`] when the plan is a no-op or
/// already a supported single shape; [`EvpnDecomposeError::Unsupported`]
/// when a wrong-order shape or an unsupported step (e.g. an IP-VRF
/// identity redefine) makes the whole candidate fail closed.
#[expect(
    clippy::too_many_lines,
    reason = "the phase-ordered synthesis reads clearest as one sequence mirroring the module-doc ordering contract"
)]
pub(crate) fn decompose_evpn_runtime_candidate(
    current: &EvpnRuntimeModel,
    candidate: &EvpnRuntimeCandidate,
    plan: &EvpnRuntimePlan,
) -> Result<DecomposedPlan, EvpnDecomposeError> {
    if plan.is_noop() || validate_supported_plan_shape(current, candidate, plan).is_ok() {
        return Err(EvpnDecomposeError::AlreadyPrimitive);
    }

    let deleted_vnis = parse_vnis(&plan.evpn_instances.deleted)?;
    let added_vnis = parse_vnis(&plan.evpn_instances.added)?;
    let redefined_vnis = parse_vnis(&plan.evpn_instances.redefined)?;
    let deleted_vrfs: BTreeSet<&String> = plan.ip_vrfs.deleted.iter().collect();
    let added_vrfs: BTreeSet<&String> = plan.ip_vrfs.added.iter().collect();
    let deleted_esis: BTreeSet<EthernetSegmentIdentifier> =
        plan.ethernet_segments.deleted.iter().copied().collect();

    let cur_links = current.ip_vrfs().l2vni_link_map();
    let cand_links = candidate.ip_vrfs().l2vni_link_map();

    // Wrong-order guard: a surviving L2VNI still linked (in the committed
    // model) to an IP-VRF this candidate deletes would dangle when the
    // delete step (ordered first) runs.
    for (vni, vrf_name) in &cur_links {
        if !deleted_vnis.contains(vni) && deleted_vrfs.contains(vrf_name) {
            return Err(unsupported(format!(
                "cannot decompose: IP-VRF {vrf_name:?} is deleted while surviving L2VNI {vni} \
                 still links to it when the delete step (ordered first) runs; apply the \
                 relink/unlink as its own change first, then delete the IP-VRF"
            )));
        }
    }
    // Wrong-order guard: an existing L2VNI relinking onto an IP-VRF this
    // candidate adds would target a VRF that does not exist until the add
    // step (ordered last).
    for (vni, vrf_name) in &cand_links {
        if !added_vnis.contains(vni) && added_vrfs.contains(vrf_name) {
            return Err(unsupported(format!(
                "cannot decompose: L2VNI {vni} links to IP-VRF {vrf_name:?}, which is added \
                 only in the final add step (relinks are ordered before adds); add the IP-VRF \
                 as its own change first, then relink"
            )));
        }
    }

    // Working state, advanced phase by phase from the committed model.
    let initial = WorkingModel::from_model(current, cur_links);
    let mut working = initial.clone_counted();
    let mut deltas: Vec<StepDelta> = Vec::new();

    // Phase 1: deletes (one step; routes to single-delete or tenant teardown).
    if !deleted_vnis.is_empty()
        || !plan.ip_vrfs.deleted.is_empty()
        || !plan.ethernet_segments.deleted.is_empty()
    {
        let mut shrunk_segments = Vec::new();
        for segment in working.segments.values() {
            if deleted_esis.contains(&segment.esi) {
                continue;
            }
            let shrunk: BTreeSet<EvpnInstanceId> = segment
                .member_vnis
                .iter()
                .filter(|vni| !deleted_vnis.contains(vni))
                .copied()
                .collect();
            if shrunk.len() != segment.member_vnis.len() {
                if shrunk.is_empty() {
                    return Err(unsupported(format!(
                        "cannot decompose: deleting its current member VNIs would leave \
                         Ethernet Segment {} with no members at the delete step (ordered \
                         first); replace the segment's membership in its own change instead",
                        segment.esi
                    )));
                }
                shrunk_segments.push((segment.esi, shrunk));
            }
        }
        let delta = StepDelta::Deletes {
            description: format!(
                "deletes ({} L2VNI, {} IP-VRF, {} Ethernet Segment)",
                deleted_vnis.len(),
                plan.ip_vrfs.deleted.len(),
                plan.ethernet_segments.deleted.len()
            ),
            deleted_vnis: deleted_vnis.iter().copied().collect(),
            deleted_vrfs: plan.ip_vrfs.deleted.clone(),
            deleted_esis: plan.ethernet_segments.deleted.clone(),
            shrunk_segments,
        };
        working.apply_delta(&delta);
        deltas.push(delta);
    }

    // Phase 2a: L2VNI redefines (one batch step; single and batch are both
    // supported primitive shapes).
    if !redefined_vnis.is_empty() {
        let mut rows = Vec::with_capacity(redefined_vnis.len());
        for vni in &redefined_vnis {
            let row = candidate.instances().get(*vni).ok_or_else(|| {
                unsupported(format!(
                    "candidate is missing planned redefined L2VNI {vni}"
                ))
            })?;
            note_row_clones(1);
            rows.push((*vni, row.clone()));
        }
        let delta = StepDelta::RedefineL2Vnis {
            description: format!("L2VNI redefine ({} instance(s))", redefined_vnis.len()),
            rows,
        };
        working.apply_delta(&delta);
        deltas.push(delta);
    }

    // Phase 2b: IP-VRF redefines (one step per VRF; the primitive validator
    // accepts exactly one, and rejects identity redefines fail-closed).
    let mut redefined_vrfs = plan.ip_vrfs.redefined.clone();
    redefined_vrfs.sort();
    if let Some([dup, ..]) = redefined_vrfs.windows(2).find(|pair| pair[0] == pair[1]) {
        return Err(unsupported(format!(
            "cannot decompose: duplicate planned IP-VRF redefine key {dup:?}"
        )));
    }
    let mut active_rds = std::collections::HashSet::new();
    if !redefined_vrfs.is_empty() {
        active_rds.extend(working.vrfs.values().map(|vrf| vrf.rd));
    }
    for name in &redefined_vrfs {
        let row = candidate.ip_vrfs().get(name).ok_or_else(|| {
            unsupported(format!(
                "candidate is missing planned redefined IP-VRF {name:?}"
            ))
        })?;
        if let Some(old) = working.vrfs.get(name) {
            active_rds.remove(&old.rd);
            if !active_rds.insert(row.rd) {
                return Err(unsupported(format!(
                    "cannot decompose: IP-VRF {name:?} reuses a route distinguisher still in use"
                )));
            }
        }
        note_row_clones(1);
        let delta = StepDelta::RedefineIpVrf {
            description: format!("IP-VRF {name:?} redefine"),
            name: name.clone(),
            row: row.clone(),
        };
        working.apply_delta(&delta);
        deltas.push(delta);
    }

    // Phase 2c: Ethernet Segment redefines (one step per ES). Newly added
    // member VNIs are held back for the add step (additive member
    // expansion); a redefine whose only delta is that expansion needs no
    // step here.
    let mut redefined_esis = plan.ethernet_segments.redefined.clone();
    redefined_esis.sort();
    if let Some([dup, ..]) = redefined_esis.windows(2).find(|pair| pair[0] == pair[1]) {
        return Err(unsupported(format!(
            "cannot decompose: duplicate planned Ethernet Segment redefine key {dup}"
        )));
    }
    let candidate_segments: BTreeMap<EthernetSegmentIdentifier, &EthernetSegment> =
        if redefined_esis.is_empty() {
            BTreeMap::new()
        } else {
            candidate
                .ethernet_segments()
                .iter()
                .map(|segment| (segment.esi, segment))
                .collect()
        };
    let mut owners = BTreeMap::new();
    if !redefined_esis.is_empty() {
        for segment in working.segments.values() {
            for &vni in &segment.member_vnis {
                owners.insert(vni, segment.esi);
            }
        }
    }
    for esi in &redefined_esis {
        let cand_row = candidate_segments.get(esi).copied().ok_or_else(|| {
            unsupported(format!(
                "candidate is missing planned redefined Ethernet Segment {esi}"
            ))
        })?;
        let working_seg = working.segments.get(esi).ok_or_else(|| {
            unsupported(format!(
                "planned redefined Ethernet Segment {esi} is not committed"
            ))
        })?;
        note_row_clones(1);
        let mut target = cand_row.clone();
        target.member_vnis = cand_row
            .member_vnis
            .iter()
            .filter(|vni| !added_vnis.contains(vni))
            .copied()
            .collect();
        if target == *working_seg {
            continue;
        }
        if target.member_vnis.is_empty() {
            return Err(unsupported(format!(
                "cannot decompose: every candidate member VNI of Ethernet Segment {esi} is \
                 newly added, so the redefine step (ordered before adds) would leave the \
                 segment with no members; add the member VNIs first, then redefine the segment"
            )));
        }
        for vni in &working_seg.member_vnis {
            owners.remove(vni);
        }
        for &vni in &target.member_vnis {
            if let Some(owner) = owners.insert(vni, *esi) {
                return Err(unsupported(format!(
                    "cannot decompose: VNI {vni} still belongs to Ethernet Segment {owner} when redefining {esi}"
                )));
            }
        }
        let delta = StepDelta::RedefineEthernetSegment {
            description: format!("Ethernet Segment {esi} redefine"),
            esi: *esi,
            row: target,
        };
        working.apply_delta(&delta);
        deltas.push(delta);
    }

    // Phase 3: pure ip_vrf relink for surviving L2VNIs.
    let desired_links: BTreeMap<EvpnInstanceId, String> = cand_links
        .iter()
        .filter(|(vni, _)| working.instances.contains_key(vni))
        .map(|(vni, name)| (*vni, name.clone()))
        .collect();
    if desired_links != working.links {
        let delta = StepDelta::Relink {
            description: "ip_vrf relink".to_string(),
            links: desired_links,
        };
        working.apply_delta(&delta);
        deltas.push(delta);
    }

    // Phase 4: adds — the final step is the operator's candidate verbatim.
    if !working.matches_candidate(candidate, &cand_links) {
        deltas.push(StepDelta::FinalAdds {
            description: format!(
                "adds ({} L2VNI, {} IP-VRF, {} Ethernet Segment)",
                added_vnis.len(),
                plan.ip_vrfs.added.len(),
                plan.ethernet_segments.added.len()
            ),
        });
    }

    if deltas.len() < 2 {
        // A single-step "decomposition" is the original plan; the caller's
        // original outcome (today's fail-closed error) stands.
        return Err(EvpnDecomposeError::AlreadyPrimitive);
    }

    // Precondition: validate every step as a supported primitive shape BEFORE
    // anything commits. Single-row IP-VRF and ES redefines validate in place
    // against the single working state (O(1) / O(members) without cloning the
    // whole model per redefine); structural steps validate against a lazily
    // built EvpnRuntimeModel.
    validate_decomposed_deltas(&initial, current, candidate, &deltas)?;

    Ok(DecomposedPlan {
        initial,
        final_candidate: candidate.clone(),
        deltas,
    })
}

fn describe_ip_vrf_identity_conflicts(
    sim_vrfs: &BTreeMap<String, IpVrf>,
    name: &str,
    row: &IpVrf,
) -> Option<String> {
    let mut conflicts = Vec::new();
    for (other_name, other) in sim_vrfs {
        if other_name == name {
            continue;
        }
        let mut fields = Vec::new();
        if other.id == row.id {
            fields.push(format!("L3VNI {}", row.id.as_u32()));
        }
        if other.vrf_device == row.vrf_device {
            fields.push(format!("vrf_device {:?}", row.vrf_device));
        }
        if other.l3vxlan_device == row.l3vxlan_device {
            fields.push(format!("l3vxlan_device {:?}", row.l3vxlan_device));
        }
        if other.table_id == row.table_id {
            fields.push(format!("table_id {}", row.table_id));
        }
        if !fields.is_empty() {
            conflicts.push(format!("IP-VRF {other_name:?} ({})", fields.join(", ")));
        }
    }
    if conflicts.is_empty() {
        None
    } else {
        Some(format!("conflicts with committed {}", conflicts.join("; ")))
    }
}

fn validate_decomposed_deltas(
    initial: &WorkingModel,
    current: &EvpnRuntimeModel,
    candidate: &EvpnRuntimeCandidate,
    deltas: &[StepDelta],
) -> Result<(), EvpnDecomposeError> {
    let total = deltas.len();
    let mut sim = initial.clone_counted();
    let mut sim_model: Option<EvpnRuntimeModel> = Some(current.clone());
    for (index, delta) in deltas.iter().enumerate() {
        let step_err = |msg: &str| {
            unsupported(format!(
                "mixed EVPN runtime candidate does not decompose into supported primitive \
                 steps: step {}/{} ({}) fails validation: {}",
                index + 1,
                total,
                delta.description(),
                msg
            ))
        };
        match delta {
            StepDelta::RedefineIpVrf { name, row, .. } => {
                let old = sim.vrfs.get(name).ok_or_else(|| {
                    step_err(&format!(
                        "planned redefined IP-VRF {name:?} is not committed"
                    ))
                })?;
                if row.overlay_index_mode == rustbgpd_evpn::OverlayIndexMode::GatewayIp
                    && old.overlay_index_mode != row.overlay_index_mode
                    && !sim.links.values().any(|linked| linked == name)
                {
                    return Err(step_err(
                        "gateway_ip requires a linked L2VNI before the redefine",
                    ));
                }
                if let Err(err) = validate_ip_vrf_redefine_identity(name, old, row) {
                    let detail = match describe_ip_vrf_identity_conflicts(&sim.vrfs, name, row) {
                        Some(conflict) => format!("{}; {conflict}", err.message()),
                        None => err.message().to_string(),
                    };
                    return Err(step_err(&detail));
                }
                sim.apply_delta(delta);
                sim_model = None;
            }
            StepDelta::RedefineEthernetSegment { esi, row, .. } => {
                if !sim.segments.contains_key(esi) {
                    return Err(step_err(&format!(
                        "planned Ethernet Segment {esi} is not committed"
                    )));
                }
                if row.member_vnis.is_empty() {
                    return Err(step_err(&format!(
                        "Ethernet Segment {esi} has no member VNIs"
                    )));
                }
                for vni in &row.member_vnis {
                    if !sim.instances.contains_key(vni) {
                        return Err(step_err(&format!(
                            "Ethernet Segment {esi} references unknown member VNI {}",
                            vni.as_u32()
                        )));
                    }
                }
                sim.apply_delta(delta);
                sim_model = None;
            }
            StepDelta::Deletes { .. }
            | StepDelta::RedefineL2Vnis { .. }
            | StepDelta::Relink { .. }
            | StepDelta::FinalAdds { .. } => {
                let model = match sim_model.take() {
                    Some(model) => model,
                    None => sim.to_runtime_model()?,
                };
                sim.apply_delta(delta);
                let step_candidate = match delta {
                    StepDelta::FinalAdds { .. } => candidate.clone(),
                    _ => sim.build_candidate()?,
                };
                let step_plan = model.plan_candidate(&step_candidate);
                validate_supported_plan_shape(&model, &step_candidate, &step_plan)
                    .map_err(|err| step_err(err.message()))?;
                note_row_clones(
                    step_candidate.instances().len()
                        + step_candidate.ip_vrfs().len()
                        + step_candidate.ethernet_segments().len(),
                );
                sim_model = Some(EvpnRuntimeModel::startup(
                    step_candidate.instances().clone(),
                    step_candidate.ip_vrfs().clone(),
                    step_candidate.ethernet_segments().to_vec(),
                ));
            }
            #[cfg(test)]
            StepDelta::Materialized(_) => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::test_support::{
        assert_tier_authorized_test_config, tier_authorized_uds_test_config,
    };

    fn candidate_from_toml(toml: &str) -> EvpnRuntimeCandidate {
        let config = Config::load_toml_with_diagnostics(toml, "decomposer test config").unwrap();
        assert_tier_authorized_test_config(&config);
        EvpnRuntimeCandidate::new(
            config.resolve_evpn_instances().unwrap(),
            config.resolve_evpn_ip_vrfs().unwrap(),
            config.resolve_ethernet_segments().unwrap(),
        )
    }

    fn model_from_toml(toml: &str) -> EvpnRuntimeModel {
        let candidate = candidate_from_toml(toml);
        EvpnRuntimeModel::startup(
            candidate.instances().clone(),
            candidate.ip_vrfs().clone(),
            candidate.ethernet_segments().to_vec(),
        )
    }

    fn decompose(
        current_toml: &str,
        candidate_toml: &str,
    ) -> Result<Vec<DecomposedStep>, EvpnDecomposeError> {
        let current = model_from_toml(current_toml);
        let candidate = candidate_from_toml(candidate_toml);
        let plan = current.plan_candidate(&candidate);
        decompose_evpn_runtime_candidate(&current, &candidate, &plan)
            .map(DecomposedPlan::collect_steps)
    }

    const HEADER: &str = r#"
[global]
asn = 65000
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"
"#;

    fn with_header(body: &str) -> String {
        tier_authorized_uds_test_config(&format!("{HEADER}{body}"))
    }

    fn vni(raw: u32) -> EvpnInstanceId {
        EvpnInstanceId::new(raw).unwrap()
    }

    // The maintainer's #268 example shape: delete an ES, redefine its
    // (surviving) member L2VNI, and add a new L2VNI — one candidate.
    fn maintainer_example() -> (String, String) {
        let current = with_header(
            r#"
[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.1"

[[ethernet_segments]]
esi = "00:00:00:00:00:00:00:00:00:01"
member_vnis = [100]
originator_ip = "10.0.0.1"
"#,
        );
        let candidate = with_header(
            r#"
[[evpn_instances]]
vni = 100
rd = "65000:101"
route_targets = ["65000:101"]
local_vtep_ip = "10.0.0.1"

[[evpn_instances]]
vni = 200
rd = "65000:200"
route_targets = ["65000:200"]
local_vtep_ip = "10.0.0.1"
"#,
        );
        (current, candidate)
    }

    #[test]
    fn maintainer_example_decomposes_deletes_then_redefine_then_add() {
        let (current, candidate) = maintainer_example();
        let steps = decompose(&current, &candidate).unwrap();
        assert_eq!(
            steps.len(),
            3,
            "expected deletes, redefine, add: {steps:#?}"
        );

        // Step 1: ES delete only; VNI 100 keeps its committed definition.
        assert!(steps[0].description.starts_with("deletes"));
        assert_eq!(steps[0].candidate.ethernet_segments().len(), 0);
        assert_eq!(
            steps[0]
                .candidate
                .instances()
                .get(vni(100))
                .unwrap()
                .rd
                .to_string(),
            "65000:100"
        );
        assert!(steps[0].candidate.instances().get(vni(200)).is_none());

        // Step 2: L2VNI 100 redefined; 200 still absent.
        assert!(steps[1].description.starts_with("L2VNI redefine"));
        assert_eq!(
            steps[1]
                .candidate
                .instances()
                .get(vni(100))
                .unwrap()
                .rd
                .to_string(),
            "65000:101"
        );
        assert!(steps[1].candidate.instances().get(vni(200)).is_none());

        // Step 3: the add; final candidate verbatim.
        assert!(steps[2].description.starts_with("adds"));
        assert!(steps[2].candidate.instances().get(vni(200)).is_some());
    }

    #[test]
    fn redefined_l2vni_non_identity_change_collapses_to_redefine_not_delete_plus_add() {
        // LAN-203: the plan diff (`diff_keyed_maps`) partitions every VNI
        // into exactly one of {deleted, redefined, added} — a VNI can never
        // land in both `deleted` and `added`. A same-VNI "delete + re-add"
        // is therefore structurally a *redefine*, so no "reject if in both
        // lists" guard is reachable. An L2VNI has no restart-required
        // identity field (unlike an IP-VRF's L3VNI/device/table), so even a
        // change to its most device-like attribute (`local_vtep_ip`) is a
        // live redefine — it must decompose to a supported redefine step,
        // not fail closed.
        let current = with_header(
            r#"
[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.1"

[[ethernet_segments]]
esi = "00:00:00:00:00:00:00:00:00:01"
member_vnis = [100]
originator_ip = "10.0.0.1"
"#,
        );
        // Redefine VNI 100's local_vtep_ip AND delete its Ethernet Segment
        // (cross-domain mix, so the candidate is not a supported primitive
        // and must decompose).
        let candidate = with_header(
            r#"
[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.2"
"#,
        );

        let current_model = model_from_toml(&current);
        let candidate_model = candidate_from_toml(&candidate);
        let plan = current_model.plan_candidate(&candidate_model);
        // The crux of LAN-203: VNI 100 is redefined, never simultaneously
        // deleted and added.
        assert_eq!(plan.evpn_instances.redefined, vec![100]);
        assert!(!plan.evpn_instances.deleted.contains(&100));
        assert!(!plan.evpn_instances.added.contains(&100));

        let steps = decompose_evpn_runtime_candidate(&current_model, &candidate_model, &plan)
            .expect("non-identity L2VNI redefine must decompose, not fail closed")
            .collect_steps();
        let redefine = steps
            .iter()
            .find(|step| step.description.starts_with("L2VNI redefine"))
            .expect("a supported L2VNI redefine step is expected");
        assert_eq!(
            redefine
                .candidate
                .instances()
                .get(vni(100))
                .unwrap()
                .local_vtep_ip
                .to_string(),
            "10.0.0.2",
            "the redefine step must carry the changed non-identity attribute"
        );
    }

    #[test]
    fn decompose_imet_key_transfer() {
        let build = |a: u32, b: u32, last: u32| {
            with_header(&format!(
                r#"
[[evpn_instances]]
vni = 100
rd = "65000:{a}"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.1"

[[evpn_instances]]
vni = {last}
rd = "65000:{b}"
route_targets = ["65000:{last}"]
local_vtep_ip = "10.0.0.1"
"#
            ))
        };
        let current = build(100, 200, 200);
        let steps = decompose(&current, &build(100, 200, 300)).unwrap();
        assert_eq!(steps.len(), 2);
        assert!(steps[0].candidate.instances().get(vni(200)).is_none());
        assert!(steps[0].candidate.instances().get(vni(300)).is_none());
        assert!(steps[1].candidate.instances().get(vni(300)).is_some());
        assert!(matches!(
            decompose(&current, &build(200, 100, 200)),
            Err(EvpnDecomposeError::AlreadyPrimitive)
        ));
        let model = model_from_toml(&current);
        let swap = candidate_from_toml(&build(200, 100, 200));
        assert!(
            validate_supported_plan_shape(&model, &swap, &model.plan_candidate(&swap)).is_err()
        );
    }

    #[test]
    fn supported_single_shape_is_already_primitive() {
        let current = with_header("");
        let candidate = with_header(
            r#"
[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.1"
"#,
        );
        assert_eq!(
            decompose(&current, &candidate),
            Err(EvpnDecomposeError::AlreadyPrimitive)
        );
    }

    #[test]
    fn noop_is_already_primitive() {
        let current = with_header("");
        assert_eq!(
            decompose(&current, &current.clone()),
            Err(EvpnDecomposeError::AlreadyPrimitive)
        );
    }

    #[test]
    fn ip_vrf_identity_redefine_fails_closed_naming_the_step() {
        // Mixed: L2VNI add + IP-VRF l3vni (identity) redefine. The whole
        // candidate must fail closed with the identity validator's error,
        // naming the offending step, before anything commits.
        let current = with_header(
            r#"
[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.1"

[[evpn_ip_vrfs]]
name = "tenant-blue"
vni = 5000
rd = "65000:5000"
route_targets = ["65000:5000"]
local_vtep_ip = "10.0.0.1"
router_mac = "02:00:00:00:50:00"
vrf_device = "vrf-blue"
l3vxlan_device = "vxlan5000"
table_id = 100
"#,
        );
        let candidate = with_header(
            r#"
[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.1"

[[evpn_instances]]
vni = 200
rd = "65000:200"
route_targets = ["65000:200"]
local_vtep_ip = "10.0.0.1"

[[evpn_ip_vrfs]]
name = "tenant-blue"
vni = 5001
rd = "65000:5000"
route_targets = ["65000:5000"]
local_vtep_ip = "10.0.0.1"
router_mac = "02:00:00:00:50:00"
vrf_device = "vrf-blue"
l3vxlan_device = "vxlan5000"
table_id = 100
"#,
        );
        let Err(EvpnDecomposeError::Unsupported(message)) = decompose(&current, &candidate) else {
            panic!("identity redefine must fail closed");
        };
        assert!(
            message.contains("step 1/2"),
            "step naming missing: {message}"
        );
        assert!(
            message.contains("restart-required by design"),
            "must carry today's identity-redefine error: {message}"
        );
    }

    #[test]
    fn relink_away_from_deleted_ip_vrf_fails_closed() {
        // VNI 100 linked to tenant-blue; candidate deletes tenant-blue and
        // relinks 100 to tenant-green. Deletes-first would dangle the link.
        let current = with_header(
            r#"
[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.1"
ip_vrf = "tenant-blue"

[[evpn_ip_vrfs]]
name = "tenant-blue"
vni = 5000
rd = "65000:5000"
route_targets = ["65000:5000"]
local_vtep_ip = "10.0.0.1"
router_mac = "02:00:00:00:50:00"
vrf_device = "vrf-blue"
l3vxlan_device = "vxlan5000"
table_id = 100

[[evpn_ip_vrfs]]
name = "tenant-green"
vni = 5001
rd = "65000:5001"
route_targets = ["65000:5001"]
local_vtep_ip = "10.0.0.1"
router_mac = "02:00:00:00:50:01"
vrf_device = "vrf-green"
l3vxlan_device = "vxlan5001"
table_id = 101
"#,
        );
        let candidate = with_header(
            r#"
[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.1"
ip_vrf = "tenant-green"

[[evpn_ip_vrfs]]
name = "tenant-green"
vni = 5001
rd = "65000:5001"
route_targets = ["65000:5001"]
local_vtep_ip = "10.0.0.1"
router_mac = "02:00:00:00:50:01"
vrf_device = "vrf-green"
l3vxlan_device = "vxlan5001"
table_id = 101
"#,
        );
        let Err(EvpnDecomposeError::Unsupported(message)) = decompose(&current, &candidate) else {
            panic!("relink-away-from-deleted-vrf must fail closed");
        };
        assert!(
            message.contains("apply the relink/unlink as its own change first"),
            "wrong-order error expected: {message}"
        );
    }

    #[test]
    fn relink_onto_added_ip_vrf_fails_closed() {
        let current = with_header(
            r#"
[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.1"

[[evpn_instances]]
vni = 200
rd = "65000:200"
route_targets = ["65000:200"]
local_vtep_ip = "10.0.0.1"
"#,
        );
        // Deleting VNI 200 makes this a mixed (delete + relink-onto-added-vrf)
        // candidate; the relink of existing VNI 100 onto the added VRF must
        // fail closed.
        let candidate = with_header(
            r#"
[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.1"
ip_vrf = "tenant-green"

[[evpn_ip_vrfs]]
name = "tenant-green"
vni = 5001
rd = "65000:5001"
route_targets = ["65000:5001"]
local_vtep_ip = "10.0.0.1"
router_mac = "02:00:00:00:50:01"
vrf_device = "vrf-green"
l3vxlan_device = "vxlan5001"
table_id = 101
"#,
        );
        let Err(EvpnDecomposeError::Unsupported(message)) = decompose(&current, &candidate) else {
            panic!("relink-onto-added-vrf must fail closed");
        };
        assert!(
            message.contains("add the IP-VRF as its own change first"),
            "wrong-order error expected: {message}"
        );
    }

    #[test]
    fn decompose_gateway_ip_link_gap() {
        let build = |member: u32, rt: u32| {
            with_header(&format!(
                r#"
[[evpn_instances]]
vni = {member}
rd = "65000:{member}"
route_targets = ["65000:{member}"]
local_vtep_ip = "10.0.0.1"
ip_vrf = "blue"

[[evpn_ip_vrfs]]
name = "blue"
vni = 5000
rd = "65000:5000"
route_targets = ["65000:{rt}"]
local_vtep_ip = "10.0.0.1"
router_mac = "02:00:00:00:50:00"
vrf_device = "vrf-blue"
l3vxlan_device = "vxlan5000"
table_id = 100
overlay_index_mode = "gateway_ip"
"#
            ))
        };
        let candidate = build(200, 5001);
        for mode in ["gateway_ip", "interface_less"] {
            let current = build(100, 5000).replace("gateway_ip", mode);
            let Err(EvpnDecomposeError::Unsupported(message)) = decompose(&current, &candidate)
            else {
                panic!("gateway_ip cannot commit without a link");
            };
            assert!(message.contains("gateway_ip"), "{message}");
        }
    }

    #[test]
    fn es_membership_replacement_fails_closed_when_memberless_mid_sequence() {
        // ES keeps existing but its only member is deleted and replaced by a
        // newly added VNI — the segment would be memberless between the
        // delete step and the add step.
        let current = with_header(
            r#"
[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.1"

[[ethernet_segments]]
esi = "00:00:00:00:00:00:00:00:00:01"
member_vnis = [100]
originator_ip = "10.0.0.1"
"#,
        );
        let candidate = with_header(
            r#"
[[evpn_instances]]
vni = 200
rd = "65000:200"
route_targets = ["65000:200"]
local_vtep_ip = "10.0.0.1"

[[ethernet_segments]]
esi = "00:00:00:00:00:00:00:00:00:01"
member_vnis = [200]
originator_ip = "10.0.0.1"
"#,
        );
        let Err(EvpnDecomposeError::Unsupported(message)) = decompose(&current, &candidate) else {
            panic!("memberless-mid-sequence ES must fail closed");
        };
        assert!(
            message.contains("no members at the delete step"),
            "wrong-order error expected: {message}"
        );
    }

    #[test]
    fn per_phase_grouping_splits_ip_vrf_redefines_and_batches_l2vni_redefines() {
        // Two L2VNI redefines (one batch step) + two IP-VRF non-identity
        // redefines (one step each) + one add (final step) = 4 steps.
        let current = with_header(
            r#"
[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.1"

[[evpn_instances]]
vni = 200
rd = "65000:200"
route_targets = ["65000:200"]
local_vtep_ip = "10.0.0.1"

[[evpn_ip_vrfs]]
name = "tenant-blue"
vni = 5000
rd = "65000:5000"
route_targets = ["65000:5000"]
local_vtep_ip = "10.0.0.1"
router_mac = "02:00:00:00:50:00"
vrf_device = "vrf-blue"
l3vxlan_device = "vxlan5000"
table_id = 100

[[evpn_ip_vrfs]]
name = "tenant-green"
vni = 5001
rd = "65000:5001"
route_targets = ["65000:5001"]
local_vtep_ip = "10.0.0.1"
router_mac = "02:00:00:00:50:01"
vrf_device = "vrf-green"
l3vxlan_device = "vxlan5001"
table_id = 101
"#,
        );
        let candidate = with_header(
            r#"
[[evpn_instances]]
vni = 100
rd = "65000:110"
route_targets = ["65000:110"]
local_vtep_ip = "10.0.0.1"

[[evpn_instances]]
vni = 200
rd = "65000:210"
route_targets = ["65000:210"]
local_vtep_ip = "10.0.0.1"

[[evpn_instances]]
vni = 300
rd = "65000:300"
route_targets = ["65000:300"]
local_vtep_ip = "10.0.0.1"

[[evpn_ip_vrfs]]
name = "tenant-blue"
vni = 5000
rd = "65000:5100"
route_targets = ["65000:5100"]
local_vtep_ip = "10.0.0.1"
router_mac = "02:00:00:00:50:00"
vrf_device = "vrf-blue"
l3vxlan_device = "vxlan5000"
table_id = 100

[[evpn_ip_vrfs]]
name = "tenant-green"
vni = 5001
rd = "65000:5101"
route_targets = ["65000:5101"]
local_vtep_ip = "10.0.0.1"
router_mac = "02:00:00:00:50:01"
vrf_device = "vrf-green"
l3vxlan_device = "vxlan5001"
table_id = 101
"#,
        );
        let steps = decompose(&current, &candidate).unwrap();
        let descriptions: Vec<&str> = steps.iter().map(|s| s.description.as_str()).collect();
        assert_eq!(steps.len(), 4, "{descriptions:?}");
        assert!(
            descriptions[0].starts_with("L2VNI redefine (2"),
            "{descriptions:?}"
        );
        assert!(descriptions[1].contains("tenant-blue"), "{descriptions:?}");
        assert!(descriptions[2].contains("tenant-green"), "{descriptions:?}");
        assert!(descriptions[3].starts_with("adds"), "{descriptions:?}");
    }

    #[test]
    fn delete_plus_relink_of_surviving_vni_orders_delete_then_relink() {
        // Delete VNI 200 and relink surviving VNI 100 between existing VRFs:
        // deletes step, then a pure relink step.
        let current = with_header(
            r#"
[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.1"
ip_vrf = "tenant-blue"

[[evpn_instances]]
vni = 200
rd = "65000:200"
route_targets = ["65000:200"]
local_vtep_ip = "10.0.0.1"

[[evpn_ip_vrfs]]
name = "tenant-blue"
vni = 5000
rd = "65000:5000"
route_targets = ["65000:5000"]
local_vtep_ip = "10.0.0.1"
router_mac = "02:00:00:00:50:00"
vrf_device = "vrf-blue"
l3vxlan_device = "vxlan5000"
table_id = 100

[[evpn_ip_vrfs]]
name = "tenant-green"
vni = 5001
rd = "65000:5001"
route_targets = ["65000:5001"]
local_vtep_ip = "10.0.0.1"
router_mac = "02:00:00:00:50:01"
vrf_device = "vrf-green"
l3vxlan_device = "vxlan5001"
table_id = 101
"#,
        );
        let candidate = with_header(
            r#"
[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.1"
ip_vrf = "tenant-green"

[[evpn_ip_vrfs]]
name = "tenant-blue"
vni = 5000
rd = "65000:5000"
route_targets = ["65000:5000"]
local_vtep_ip = "10.0.0.1"
router_mac = "02:00:00:00:50:00"
vrf_device = "vrf-blue"
l3vxlan_device = "vxlan5000"
table_id = 100

[[evpn_ip_vrfs]]
name = "tenant-green"
vni = 5001
rd = "65000:5001"
route_targets = ["65000:5001"]
local_vtep_ip = "10.0.0.1"
router_mac = "02:00:00:00:50:01"
vrf_device = "vrf-green"
l3vxlan_device = "vxlan5001"
table_id = 101
"#,
        );
        let steps = decompose(&current, &candidate).unwrap();
        assert_eq!(steps.len(), 2, "{steps:#?}");
        assert!(steps[0].description.starts_with("deletes"));
        assert_eq!(steps[1].description, "ip_vrf relink");
        assert!(
            steps[1]
                .candidate
                .ip_vrfs()
                .referenced_l2vnis("tenant-green")
                .is_some_and(|vnis| vnis.contains(&vni(100)))
        );
    }

    // LAN-215 #24 (characterization): the precondition simulation loop
    // rebuilds each step's model with `EvpnRuntimeModel::startup(..)`
    // (see the loop near the end of `decompose_evpn_runtime_candidate`),
    // which resets generation to STARTUP and mutation_state/lifecycle to
    // their startup defaults. No shape validator inspects generation or
    // lifecycle today, so decomposition is invariant to the current
    // model's runtime status. This test PINS that behavior: if a future
    // change makes the decision depend on generation/lifecycle/mutation
    // state, one of the assertions below fails and flags the new coupling.
    #[test]
    fn precondition_simulation_ignores_current_model_runtime_status() {
        let (current_toml, candidate_toml) = maintainer_example();
        let candidate = candidate_from_toml(&candidate_toml);
        let tables = candidate_from_toml(&current_toml);

        // Two "current" models over identical tables but different runtime
        // status: `startup` is Disabled, `coordinator_startup` is Idle.
        let startup_model = EvpnRuntimeModel::startup(
            tables.instances().clone(),
            tables.ip_vrfs().clone(),
            tables.ethernet_segments().to_vec(),
        );
        let coordinator_model = EvpnRuntimeModel::coordinator_startup(
            tables.instances().clone(),
            tables.ip_vrfs().clone(),
            tables.ethernet_segments().to_vec(),
        );
        assert_ne!(
            startup_model.mutation_state(),
            coordinator_model.mutation_state(),
            "the two current models must differ in runtime status"
        );

        let from_startup = decompose_evpn_runtime_candidate(
            &startup_model,
            &candidate,
            &startup_model.plan_candidate(&candidate),
        );
        let from_coordinator = decompose_evpn_runtime_candidate(
            &coordinator_model,
            &candidate,
            &coordinator_model.plan_candidate(&candidate),
        );
        assert!(from_startup.is_ok(), "sanity: the shape must decompose");
        assert_eq!(
            from_startup, from_coordinator,
            "decomposition must not depend on the current model's runtime status"
        );

        // The loop rebuilds via `startup`, so every simulated per-step model
        // is at the STARTUP generation — the real per-step committed
        // generations (2, 3, 4, ...) are never reflected in the simulation.
        let rebuilt = EvpnRuntimeModel::startup(
            candidate.instances().clone(),
            candidate.ip_vrfs().clone(),
            candidate.ethernet_segments().to_vec(),
        );
        assert_eq!(
            rebuilt.generation().as_u64(),
            1,
            "startup rebuild always resets generation to STARTUP"
        );
    }

    // LAN-215 #27: a VLAN-aware bridge bundle (two L2VNIs sharing a Linux
    // bridge, each with its own `bridge_vlan`). Mutating one member's
    // `bridge_vlan` mixed with an Ethernet Segment delete (cross-domain, so
    // it is not a supported primitive) must decompose to a live L2VNI
    // redefine carrying the changed selector — `bridge_vlan` is not a
    // restart-required identity field for an L2VNI (LAN-203), so it must
    // not fail closed or collapse to delete+add.
    #[test]
    fn vlan_aware_bundle_bridge_vlan_change_decomposes_as_live_redefine() {
        let current = with_header(
            r#"
[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.1"
bridge = "br100"
bridge_vlan = 10

[[evpn_instances]]
vni = 200
rd = "65000:200"
route_targets = ["65000:200"]
local_vtep_ip = "10.0.0.1"
bridge = "br100"
bridge_vlan = 20

[[ethernet_segments]]
esi = "00:00:00:00:00:00:00:00:00:01"
member_vnis = [100]
originator_ip = "10.0.0.1"
"#,
        );
        // Change VNI 100's bridge_vlan (10 -> 30) AND delete its Ethernet
        // Segment — a cross-domain mix, so the candidate is not a supported
        // primitive and must decompose. Bundle member VNI 200 is untouched.
        let candidate = with_header(
            r#"
[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.1"
bridge = "br100"
bridge_vlan = 30

[[evpn_instances]]
vni = 200
rd = "65000:200"
route_targets = ["65000:200"]
local_vtep_ip = "10.0.0.1"
bridge = "br100"
bridge_vlan = 20
"#,
        );

        let steps = decompose(&current, &candidate)
            .expect("a VLAN-aware-bundle bridge_vlan change must decompose, not fail closed");
        assert!(
            steps
                .iter()
                .any(|step| step.description.starts_with("deletes")),
            "the deleted Ethernet Segment must be its own step: {steps:#?}"
        );
        let redefine = steps
            .iter()
            .find(|step| step.description.starts_with("L2VNI redefine"))
            .expect("a supported L2VNI redefine step is expected");
        assert_eq!(
            redefine
                .candidate
                .instances()
                .get(vni(100))
                .unwrap()
                .bridge_vlan
                .as_ref()
                .map(ToString::to_string),
            Some("30".to_string()),
            "the redefine step must carry the changed bridge_vlan"
        );
    }

    // LAN-215 #27: an IRB L3VNI mutation. `tenant-blue` is a true IRB VRF
    // (an L2VNI is bound to it via `ip_vrf`); changing its L3VNI is a kernel
    // VRF identity change, restart-required by design. Mixed with an L2VNI
    // add it must fail the whole candidate closed, naming the offending
    // step, before anything commits — the IRB binding must not change that.
    #[test]
    fn irb_l3vni_identity_mutation_fails_closed_naming_the_step() {
        let current = with_header(
            r#"
[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.1"
ip_vrf = "tenant-blue"

[[evpn_ip_vrfs]]
name = "tenant-blue"
vni = 5000
rd = "65000:5000"
route_targets = ["65000:5000"]
local_vtep_ip = "10.0.0.1"
router_mac = "02:00:00:00:50:00"
vrf_device = "vrf-blue"
l3vxlan_device = "vxlan5000"
table_id = 100
"#,
        );
        // Redefine the IRB VRF's L3VNI (5000 -> 5001) AND add L2VNI 200.
        let candidate = with_header(
            r#"
[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.1"
ip_vrf = "tenant-blue"

[[evpn_instances]]
vni = 200
rd = "65000:200"
route_targets = ["65000:200"]
local_vtep_ip = "10.0.0.1"

[[evpn_ip_vrfs]]
name = "tenant-blue"
vni = 5001
rd = "65000:5000"
route_targets = ["65000:5000"]
local_vtep_ip = "10.0.0.1"
router_mac = "02:00:00:00:50:00"
vrf_device = "vrf-blue"
l3vxlan_device = "vxlan5000"
table_id = 100
"#,
        );

        let Err(EvpnDecomposeError::Unsupported(message)) = decompose(&current, &candidate) else {
            panic!("IRB L3VNI identity redefine must fail closed");
        };
        assert!(
            message.contains("restart-required by design"),
            "must carry the identity-redefine error: {message}"
        );
        assert!(
            message.contains("step 1/2"),
            "must name the offending step: {message}"
        );
    }

    // Measures decomposer-only row clones (before step materialization during
    // apply). Peak live candidates across the full apply path are pinned in
    // `evpn_runtime_converger::tests::apply_evpn_runtime_ip_vrf_redefines_keeps_peak_live_candidates_constant`.
    #[test]
    fn decompose_ip_vrf_redefines_decomposer_row_clones_grow_linearly() {
        use std::fmt::Write as _;

        let build_toml = |count: usize, rt_suffix: u32| {
            let mut body = String::new();
            for i in 0..count {
                let vni = 5000 + i;
                let table = 100 + i;
                let _ = writeln!(
                    body,
                    "\n[[evpn_ip_vrfs]]\n\
                     name = \"tenant-{i:04}\"\n\
                     vni = {vni}\n\
                     rd = \"65000:{vni}\"\n\
                     route_targets = [\"65000:{rt_suffix}\"]\n\
                     local_vtep_ip = \"10.0.0.1\"\n\
                     router_mac = \"02:00:00:00:{:02x}:{:02x}\"\n\
                     vrf_device = \"vrf-{i:04}\"\n\
                     l3vxlan_device = \"vxlan{vni}\"\n\
                     table_id = {table}",
                    (i >> 8) & 0xff,
                    i & 0xff
                );
            }
            with_header(&body)
        };

        let measure = |count: usize| {
            let current = model_from_toml(&build_toml(count, 1));
            let candidate = candidate_from_toml(&build_toml(count, 2));
            let plan = current.plan_candidate(&candidate);
            let _ = take_decompose_row_clones();
            let decomposed = decompose_evpn_runtime_candidate(&current, &candidate, &plan)
                .expect("N IP-VRF route-target redefines must decompose");
            let clones = take_decompose_row_clones();
            assert_eq!(decomposed.len(), count);
            (decomposed, clones)
        };

        let (plan_16, clones_16) = measure(16);
        let (_plan_64, clones_64) = measure(64);
        assert!(
            clones_64 <= 6 * clones_16,
            "4x redefine scale-up cloned {clones_64} rows vs {clones_16} (quadratic would be ~16x)"
        );
        assert!(
            clones_64 <= 8 * 64,
            "64 IP-VRF redefines cloned {clones_64} rows (expected O(N) <= 512)"
        );

        // Spot-check that lazy step materialization reproduces every VRF redefine in sorted order.
        let materialized = plan_16.collect_steps();
        assert_eq!(materialized.len(), 16);
        assert_eq!(
            materialized[0].description,
            "IP-VRF \"tenant-0000\" redefine"
        );
        assert_eq!(
            materialized[15].description,
            "IP-VRF \"tenant-0015\" redefine"
        );
    }

    #[test]
    fn decompose_ip_vrf_table_id_swap_names_both_vrfs() {
        let current = with_header(
            r#"
[[evpn_ip_vrfs]]
name = "alpha"
vni = 5001
rd = "65000:5001"
route_targets = ["65000:5001"]
local_vtep_ip = "10.0.0.1"
router_mac = "02:00:00:00:50:01"
vrf_device = "vrf-alpha"
l3vxlan_device = "vxlan5001"
table_id = 100

[[evpn_ip_vrfs]]
name = "beta"
vni = 5002
rd = "65000:5002"
route_targets = ["65000:5002"]
local_vtep_ip = "10.0.0.1"
router_mac = "02:00:00:00:50:02"
vrf_device = "vrf-beta"
l3vxlan_device = "vxlan5002"
table_id = 200
"#,
        );
        let candidate = with_header(
            r#"
[[evpn_ip_vrfs]]
name = "alpha"
vni = 5001
rd = "65000:5001"
route_targets = ["65000:5001"]
local_vtep_ip = "10.0.0.1"
router_mac = "02:00:00:00:50:01"
vrf_device = "vrf-alpha"
l3vxlan_device = "vxlan5001"
table_id = 200

[[evpn_ip_vrfs]]
name = "beta"
vni = 5002
rd = "65000:5002"
route_targets = ["65000:5002"]
local_vtep_ip = "10.0.0.1"
router_mac = "02:00:00:00:50:02"
vrf_device = "vrf-beta"
l3vxlan_device = "vxlan5002"
table_id = 100
"#,
        );
        let duplicate = current.replace("rd = \"65000:5002\"", "rd = \"65000:5001\"");
        let err = Config::load_toml_with_diagnostics(&duplicate, "duplicate RD").unwrap_err();
        assert!(err.contains("duplicate route distinguisher"), "{err}");
        let swapped = current
            .replace("rd = \"65000:5001\"", "rd = \"65000:5003\"")
            .replace("rd = \"65000:5002\"", "rd = \"65000:5001\"")
            .replace("rd = \"65000:5003\"", "rd = \"65000:5002\"");
        let Err(EvpnDecomposeError::Unsupported(reason)) = decompose(&current, &swapped) else {
            panic!("an intermediate duplicate RD must fail closed");
        };
        assert!(reason.contains("route distinguisher"), "{reason}");
        let Err(EvpnDecomposeError::Unsupported(message)) = decompose(&current, &candidate) else {
            panic!("swapping two VRFs' table IDs must fail closed");
        };
        assert!(
            message.contains("restart-required by design"),
            "must explain identity change: {message}"
        );
        assert!(
            message.contains("alpha") && message.contains("beta"),
            "error must name both conflicting VRFs: {message}"
        );
    }

    #[test]
    fn decompose_rejects_duplicate_redefine_keys_in_synthetic_plan() {
        let current = model_from_toml(&with_header(
            r#"
[[evpn_ip_vrfs]]
name = "alpha"
vni = 5001
rd = "65000:5001"
route_targets = ["65000:1"]
local_vtep_ip = "10.0.0.1"
router_mac = "02:00:00:00:50:01"
vrf_device = "vrf-alpha"
l3vxlan_device = "vxlan5001"
table_id = 100
"#,
        ));
        let candidate = candidate_from_toml(&with_header(
            r#"
[[evpn_ip_vrfs]]
name = "alpha"
vni = 5001
rd = "65000:5001"
route_targets = ["65000:2"]
local_vtep_ip = "10.0.0.1"
router_mac = "02:00:00:00:50:01"
vrf_device = "vrf-alpha"
l3vxlan_device = "vxlan5001"
table_id = 100
"#,
        ));
        let mut plan = current.plan_candidate(&candidate);
        plan.ip_vrfs.redefined.push("alpha".to_string());
        let Err(EvpnDecomposeError::Unsupported(message)) =
            decompose_evpn_runtime_candidate(&current, &candidate, &plan)
        else {
            panic!("synthetic duplicate IP-VRF redefine key must fail closed");
        };
        assert!(
            message.contains("alpha"),
            "duplicate refusal must name the VRF: {message}"
        );

        let es_current = model_from_toml(&with_header(
            r#"
[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.1"

[[evpn_instances]]
vni = 200
rd = "65000:200"
route_targets = ["65000:200"]
local_vtep_ip = "10.0.0.1"

[[ethernet_segments]]
esi = "00:00:00:00:00:00:00:00:00:01"
member_vnis = [100]
originator_ip = "10.0.0.1"
"#,
        ));
        let es_candidate = candidate_from_toml(&with_header(
            r#"
[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.1"

[[evpn_instances]]
vni = 200
rd = "65000:200"
route_targets = ["65000:200"]
local_vtep_ip = "10.0.0.1"

[[ethernet_segments]]
esi = "00:00:00:00:00:00:00:00:00:01"
member_vnis = [100, 200]
originator_ip = "10.0.0.1"
"#,
        ));
        let mut es_plan = es_current.plan_candidate(&es_candidate);
        let esi = es_plan.ethernet_segments.redefined[0];
        es_plan.ethernet_segments.redefined.push(esi);
        let Err(EvpnDecomposeError::Unsupported(es_message)) =
            decompose_evpn_runtime_candidate(&es_current, &es_candidate, &es_plan)
        else {
            panic!("synthetic duplicate Ethernet Segment redefine key must fail closed");
        };
        assert!(
            es_message.contains(&esi.to_string()),
            "duplicate refusal must name the ESI: {es_message}"
        );
    }

    #[test]
    fn decompose_ip_vrf_redefines_accepts_descending_esi_order_segments() {
        let build = |rt_suffix: u32| {
            with_header(&format!(
                r#"
[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.1"

[[evpn_instances]]
vni = 200
rd = "65000:200"
route_targets = ["65000:200"]
local_vtep_ip = "10.0.0.1"

[[evpn_ip_vrfs]]
name = "alpha"
vni = 5001
rd = "65000:5001"
route_targets = ["65000:{rt_suffix}"]
local_vtep_ip = "10.0.0.1"
router_mac = "02:00:00:00:50:01"
vrf_device = "vrf-alpha"
l3vxlan_device = "vxlan5001"
table_id = 100

[[evpn_ip_vrfs]]
name = "beta"
vni = 5002
rd = "65000:5002"
route_targets = ["65000:{rt_suffix}"]
local_vtep_ip = "10.0.0.1"
router_mac = "02:00:00:00:50:02"
vrf_device = "vrf-beta"
l3vxlan_device = "vxlan5002"
table_id = 200

[[ethernet_segments]]
esi = "00:00:00:00:00:00:00:00:00:02"
member_vnis = [200]
originator_ip = "10.0.0.1"

[[ethernet_segments]]
esi = "00:00:00:00:00:00:00:00:00:01"
member_vnis = [100]
originator_ip = "10.0.0.1"
"#
            ))
        };

        let swapped = build(1)
            .replace("member_vnis = [200]", "member_vnis = [300]")
            .replace("member_vnis = [100]", "member_vnis = [200]")
            .replace("member_vnis = [300]", "member_vnis = [100]");
        let Err(EvpnDecomposeError::Unsupported(message)) = decompose(&build(1), &swapped) else {
            panic!("a member swap must not commit two owners of VNI 200");
        };
        assert!(message.contains("VNI 200"), "{message}");

        let steps = decompose(&build(1), &build(2))
            .expect("unchanged Ethernet Segments in descending ESI order must not trigger a spurious no-op add step");
        assert_eq!(
            steps.len(),
            2,
            "expected only the two IP-VRF redefine steps"
        );
        assert_eq!(steps[0].description, "IP-VRF \"alpha\" redefine");
        assert_eq!(steps[1].description, "IP-VRF \"beta\" redefine");
    }
}
