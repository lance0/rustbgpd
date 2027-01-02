use std::collections::HashMap;

use serde::ser::{SerializeMap, SerializeSeq};
use serde::{Serialize, Serializer};

use super::{
    BfdProfileConfig, BmpConfig, Config, ConfigEpoch, DynamicNeighborConfig, EthernetSegmentConfig,
    EvpnCoreIsolationConfig, EvpnInstanceConfig, EvpnIpVrfConfig, FibTableConfig, FlowSpecConfig,
    Global, GnmiDialoutConfig, InboundAdmissionConfig, ManagedNetdevsConfig, MrtConfig,
    NeighborList, NetworkConfig, PeerGroupConfig, PolicyConfig, PolicyExplainConfig,
    PolicyRejectRetentionConfig, PolicyStatementConfig, RpkiConfig, SecurityConfig, Srv6Config,
    Srv6LocatorConfig, VrfConfig,
};

const STATEMENT_CHUNK_LEN: usize = 256;
const SENTINEL_ONE: &str = "rustbgpd_bounded_writer_sentinel_one";
const SENTINEL_TWO: &str = "rustbgpd_bounded_writer_sentinel_two";

#[derive(Clone, Copy)]
enum DocumentShape {
    Raw,
    CanonicalBody,
    CanonicalPersisted,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct BoundedRenderStats {
    pub(super) neighbor_import_lanes: usize,
    pub(super) neighbor_export_lanes: usize,
    pub(super) peer_group_import_lanes: usize,
    pub(super) peer_group_export_lanes: usize,
    pub(super) named_policy_lanes: usize,
    pub(super) statements: usize,
    pub(super) max_chunk_statements: usize,
    pub(super) max_chunk_bytes: usize,
}

#[derive(Debug)]
enum LaneLocation {
    NeighborImport(usize),
    NeighborExport(usize),
    PeerGroupImport(String),
    PeerGroupExport(String),
    NamedPolicy(String),
}

#[derive(Debug)]
struct ExtractedLane {
    location: LaneLocation,
    statements: Vec<PolicyStatementConfig>,
    first_sentinel: String,
    second_sentinel: String,
}

impl ExtractedLane {
    fn new(location: LaneLocation, statements: Vec<PolicyStatementConfig>, ordinal: usize) -> Self {
        Self {
            location,
            statements,
            first_sentinel: format!("{SENTINEL_ONE}_{ordinal}_end"),
            second_sentinel: format!("{SENTINEL_TWO}_{ordinal}_end"),
        }
    }
}

/// Temporarily replaces every large statement lane with two tiny markers.
///
/// The exclusive config borrow prevents any other mutation while the lanes are
/// extracted. `Drop` restores the exact vectors (including allocation and
/// order) on success, serialization error, or an injected test failure.
struct StatementExtraction<'a> {
    config: &'a mut Config,
    lanes: Vec<ExtractedLane>,
}

impl<'a> StatementExtraction<'a> {
    fn new(config: &'a mut Config) -> Self {
        let mut lanes = Vec::new();
        // Addressed then interface-only neighbors, the order `lane_mut` indexes.
        for (index, neighbor) in config.neighbors.all_mut().enumerate() {
            extract_lane(
                &mut lanes,
                LaneLocation::NeighborImport(index),
                &mut neighbor.import_policy,
            );
            extract_lane(
                &mut lanes,
                LaneLocation::NeighborExport(index),
                &mut neighbor.export_policy,
            );
        }
        for (name, peer_group) in &mut config.peer_groups {
            extract_lane(
                &mut lanes,
                LaneLocation::PeerGroupImport(name.clone()),
                &mut peer_group.import_policy,
            );
            extract_lane(
                &mut lanes,
                LaneLocation::PeerGroupExport(name.clone()),
                &mut peer_group.export_policy,
            );
        }
        for (name, policy) in &mut config.policy.definitions {
            extract_lane(
                &mut lanes,
                LaneLocation::NamedPolicy(name.clone()),
                &mut policy.statements,
            );
        }
        for lane in &lanes {
            let target = lane_mut(config, &lane.location);
            target.push(sentinel_statement(&lane.first_sentinel));
            target.push(sentinel_statement(&lane.second_sentinel));
        }
        Self { config, lanes }
    }
}

impl Drop for StatementExtraction<'_> {
    fn drop(&mut self) {
        for lane in &mut self.lanes {
            *lane_mut(self.config, &lane.location) = std::mem::take(&mut lane.statements);
        }
    }
}

fn extract_lane(
    lanes: &mut Vec<ExtractedLane>,
    location: LaneLocation,
    statements: &mut Vec<PolicyStatementConfig>,
) {
    if statements.is_empty() {
        return;
    }
    let ordinal = lanes.len();
    lanes.push(ExtractedLane::new(
        location,
        std::mem::take(statements),
        ordinal,
    ));
}

fn lane_mut<'a>(
    config: &'a mut Config,
    location: &LaneLocation,
) -> &'a mut Vec<PolicyStatementConfig> {
    match location {
        LaneLocation::NeighborImport(index) => {
            &mut config
                .neighbors
                .nth_of_all_mut(*index)
                .expect("extracted neighbor")
                .import_policy
        }
        LaneLocation::NeighborExport(index) => {
            &mut config
                .neighbors
                .nth_of_all_mut(*index)
                .expect("extracted neighbor")
                .export_policy
        }
        LaneLocation::PeerGroupImport(name) => {
            &mut config
                .peer_groups
                .get_mut(name)
                .expect("extracted peer group")
                .import_policy
        }
        LaneLocation::PeerGroupExport(name) => {
            &mut config
                .peer_groups
                .get_mut(name)
                .expect("extracted peer group")
                .export_policy
        }
        LaneLocation::NamedPolicy(name) => {
            &mut config
                .policy
                .definitions
                .get_mut(name)
                .expect("extracted policy")
                .statements
        }
    }
}

fn sentinel_statement(action: &str) -> PolicyStatementConfig {
    PolicyStatementConfig {
        action: action.to_string(),
        prefix: None,
        ge: None,
        le: None,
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
        set_next_hop: None,
        set_community_add: Vec::new(),
        set_community_remove: Vec::new(),
        set_as_path_prepend: None,
    }
}

struct LaneProjection<'a> {
    location: &'a LaneLocation,
    statements: &'a [PolicyStatementConfig],
}

struct OneNeighbor<'a>(&'a LaneProjection<'a>);

impl Serialize for OneNeighbor<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut sequence = serializer.serialize_seq(Some(1))?;
        sequence.serialize_element(self.0)?;
        sequence.end()
    }
}

struct SingletonMap<'a> {
    key: &'a str,
    value: &'a LaneProjection<'a>,
}

impl Serialize for SingletonMap<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut map = serializer.serialize_map(Some(1))?;
        map.serialize_entry(self.key, self.value)?;
        map.end()
    }
}

struct Definitions<'a>(&'a SingletonMap<'a>);

impl Serialize for Definitions<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut map = serializer.serialize_map(Some(1))?;
        map.serialize_entry("definitions", self.0)?;
        map.end()
    }
}

impl Serialize for LaneProjection<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut map = serializer.serialize_map(Some(1))?;
        match self.location {
            LaneLocation::NeighborImport(_) | LaneLocation::PeerGroupImport(_) => {
                map.serialize_entry("import_policy", self.statements)?;
            }
            LaneLocation::NeighborExport(_) | LaneLocation::PeerGroupExport(_) => {
                map.serialize_entry("export_policy", self.statements)?;
            }
            LaneLocation::NamedPolicy(_) => {
                map.serialize_entry("statements", self.statements)?;
            }
        }
        map.end()
    }
}

fn render_lane_projection(
    lane: &ExtractedLane,
    statements: &[PolicyStatementConfig],
    header: &str,
) -> Result<String, toml::ser::Error> {
    let projection = LaneProjection {
        location: &lane.location,
        statements,
    };
    let rendered = match &lane.location {
        LaneLocation::NeighborImport(_) | LaneLocation::NeighborExport(_) => {
            let mut root = HashMap::new();
            root.insert("neighbors", OneNeighbor(&projection));
            toml::to_string_pretty(&root)?
        }
        LaneLocation::PeerGroupImport(name) | LaneLocation::PeerGroupExport(name) => {
            let peer_groups = SingletonMap {
                key: name,
                value: &projection,
            };
            let mut root = HashMap::new();
            root.insert("peer_groups", peer_groups);
            toml::to_string_pretty(&root)?
        }
        LaneLocation::NamedPolicy(name) => {
            let policies = SingletonMap {
                key: name,
                value: &projection,
            };
            let policy = Definitions(&policies);
            let mut root = HashMap::new();
            root.insert("policy", policy);
            toml::to_string_pretty(&root)?
        }
    };
    let table = rendered.find(header).ok_or_else(|| {
        serialization_error("statement projection did not reproduce its canonical table header")
    })?;
    Ok(rendered[table..].to_string())
}

#[derive(Debug)]
struct LaneTemplate {
    range: std::ops::Range<usize>,
    header: String,
    separator: String,
}

fn lane_templates(
    skeleton: &str,
    lanes: &[ExtractedLane],
) -> Result<Vec<(usize, LaneTemplate)>, toml::ser::Error> {
    const ACTION: &str = "\naction = \"";
    if lanes.is_empty() {
        return Ok(Vec::new());
    }
    // Extraction order can differ from serialized map order. Index the
    // action lines once; a description or key can also contain marker text.
    let mut positions = HashMap::with_capacity(2 * lanes.len());
    for (offset, _) in skeleton.match_indices(ACTION) {
        let start = offset + ACTION.len();
        if let Some(action) = skeleton[start..]
            .lines()
            .next()
            .and_then(|line| line.strip_suffix('"'))
            && (action.starts_with(SENTINEL_ONE) || action.starts_with(SENTINEL_TWO))
            && positions.insert(action, start).is_some()
        {
            return Err(serialization_error("duplicate statement sentinel"));
        }
    }
    let mut templates = Vec::with_capacity(lanes.len());
    for (index, lane) in lanes.iter().enumerate() {
        let first = positions
            .get(lane.first_sentinel.as_str())
            .ok_or_else(|| serialization_error("missing first statement sentinel"))?;
        let second = positions
            .get(lane.second_sentinel.as_str())
            .ok_or_else(|| serialization_error("missing second statement sentinel"))?;
        templates.push((index, lane_template(skeleton, *first, *second)?));
    }
    Ok(templates)
}

fn lane_template(
    skeleton: &str,
    first: usize,
    second: usize,
) -> Result<LaneTemplate, toml::ser::Error> {
    let header_start = skeleton[..first]
        .rfind("[[")
        .ok_or_else(|| serialization_error("missing first statement header"))?;
    let first_body = skeleton[..first]
        .rfind('\n')
        .map_or(header_start, |index| index + 1);
    let first_end = skeleton[first..]
        .find('\n')
        .map_or(skeleton.len(), |index| first + index + 1);
    let second_header = skeleton[..second]
        .rfind("[[")
        .ok_or_else(|| serialization_error("missing second statement header"))?;
    let second_body = skeleton[..second]
        .rfind('\n')
        .map_or(second_header, |index| index + 1);
    let second_end = skeleton[second..]
        .find('\n')
        .map_or(skeleton.len(), |index| second + index + 1);
    let header = skeleton[header_start..first_body].to_string();
    if first_end > second_header || header != skeleton[second_header..second_body] {
        return Err(serialization_error(
            "statement sentinel headers are not byte-identical",
        ));
    }
    Ok(LaneTemplate {
        range: header_start..second_end,
        header,
        separator: skeleton[first_end..second_header].to_string(),
    })
}

fn serialization_error(message: &str) -> toml::ser::Error {
    <toml::ser::Error as serde::ser::Error>::custom(message)
}

#[derive(Clone, Copy)]
enum OptionalSections {
    IncludeDefaults,
    OmitDefaults,
}

fn optional_section<T: Default + PartialEq>(value: &T, sections: OptionalSections) -> Option<&T> {
    if matches!(sections, OptionalSections::OmitDefaults) && *value == T::default() {
        None
    } else {
        Some(value)
    }
}

fn policy_is_default(value: &PolicyConfig) -> bool {
    let PolicyConfig {
        definitions,
        neighbor_sets,
        import_chain,
        export_chain,
        conditional_advertisements,
        route_flap_dampening,
        explain,
        reject_retention,
        rpol_files,
        rpol_roots,
        rpol_max_graph_bytes,
        require_passing_tests,
        rpol: _,
        datasets,
        dataset_bindings: _,
        dataset_events: _,
        external_sources_digest: _,
    } = value;
    definitions.is_empty()
        && neighbor_sets.is_empty()
        && import_chain.is_empty()
        && export_chain.is_empty()
        && conditional_advertisements.is_empty()
        && route_flap_dampening.is_none()
        && *explain == PolicyExplainConfig::default()
        && *reject_retention == PolicyRejectRetentionConfig::default()
        && rpol_files.is_empty()
        && rpol_roots.is_empty()
        && *rpol_max_graph_bytes == rustbgpd_policy::rpol::DEFAULT_MAX_GRAPH_BYTES
        && !*require_passing_tests
        && datasets.is_empty()
}

/// Borrowed canonical projection used only by durable/effective sinks.
///
/// The large policy and map state remains borrowed. Only `Global` is cloned so
/// the two RFC 8212 effective values can be materialized without mutating the
/// raw candidate representation.
#[derive(Serialize)]
struct CanonicalConfig<'a> {
    config_epoch: ConfigEpoch,
    global: Global,
    #[serde(skip_serializing_if = "Option::is_none")]
    security: Option<&'a SecurityConfig>,
    neighbors: &'a NeighborList,
    #[serde(serialize_with = "super::schema::serialize_sorted_hash_map")]
    peer_groups: &'a std::collections::HashMap<String, PeerGroupConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    policy: Option<&'a PolicyConfig>,
    dynamic_neighbors: &'a [DynamicNeighborConfig],
    rpki: &'a Option<RpkiConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    flowspec: Option<&'a FlowSpecConfig>,
    bmp: &'a Option<BmpConfig>,
    gnmi_dialout: &'a Option<GnmiDialoutConfig>,
    mrt: &'a Option<MrtConfig>,
    evpn_instances: &'a [EvpnInstanceConfig],
    ethernet_segments: &'a [EthernetSegmentConfig],
    evpn_core_isolation: &'a Option<EvpnCoreIsolationConfig>,
    evpn_ip_vrfs: &'a [EvpnIpVrfConfig],
    fib_tables: &'a [FibTableConfig],
    #[serde(skip_serializing_if = "slice_is_empty")]
    vrfs: &'a [VrfConfig],
    #[serde(skip_serializing_if = "Option::is_none")]
    srv6: &'a Option<Srv6Config>,
    #[serde(skip_serializing_if = "slice_is_empty")]
    srv6_locators: &'a [Srv6LocatorConfig],
    #[serde(skip_serializing_if = "slice_is_empty")]
    networks: &'a [NetworkConfig],
    #[serde(skip_serializing_if = "Option::is_none")]
    managed_netdevs: Option<&'a ManagedNetdevsConfig>,
    bfd_profiles: &'a [BfdProfileConfig],
    apply_bum_enforcement: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    inbound_admission: Option<&'a InboundAdmissionConfig>,
}

fn slice_is_empty<T>(values: &&[T]) -> bool {
    values.is_empty()
}

impl<'a> CanonicalConfig<'a> {
    fn new(config: &'a Config, optional_sections: OptionalSections) -> Self {
        let Config {
            config_epoch: _,
            global,
            security,
            neighbors,
            peer_groups,
            policy,
            dynamic_neighbors,
            rpki,
            flowspec,
            bmp,
            gnmi_dialout,
            mrt,
            evpn_instances,
            ethernet_segments,
            evpn_core_isolation,
            evpn_ip_vrfs,
            fib_tables,
            vrfs,
            srv6,
            srv6_locators,
            networks,
            managed_netdevs,
            bfd_profiles,
            apply_bum_enforcement,
            inbound_admission,
            file_path: _,
            source_file_target: _,
        } = config;
        let posture = config.rfc8212_posture();
        let mut canonical_global = global.clone();
        canonical_global.ebgp_requires_policy = Some(posture.policy_effective);
        Self {
            config_epoch: posture.config_epoch_effective,
            global: canonical_global,
            security: optional_section(security, optional_sections),
            neighbors,
            peer_groups,
            policy: if matches!(optional_sections, OptionalSections::OmitDefaults)
                && policy_is_default(policy)
            {
                None
            } else {
                Some(policy)
            },
            dynamic_neighbors,
            rpki,
            flowspec: optional_section(flowspec, optional_sections),
            bmp,
            gnmi_dialout,
            mrt,
            evpn_instances,
            ethernet_segments,
            evpn_core_isolation,
            evpn_ip_vrfs,
            fib_tables,
            vrfs,
            srv6,
            srv6_locators,
            networks,
            managed_netdevs: optional_section(managed_netdevs, optional_sections),
            bfd_profiles,
            apply_bum_enforcement: *apply_bum_enforcement,
            inbound_admission: optional_section(inbound_admission, optional_sections),
        }
    }
}

#[cfg(test)]
pub(super) fn render(config: &Config) -> Result<String, toml::ser::Error> {
    toml::to_string_pretty(&CanonicalConfig::new(
        config,
        OptionalSections::OmitDefaults,
    ))
}

#[cfg(test)]
pub(super) fn render_effective(config: &Config) -> Result<String, toml::ser::Error> {
    toml::to_string_pretty(&CanonicalConfig::new(
        config,
        OptionalSections::IncludeDefaults,
    ))
}

/// Render the one header-bearing document retained by durable config sinks.
///
/// Large statement vectors are moved out under an RAII guard. The ordinary
/// serializer builds only a small sentinel skeleton; each real lane is then
/// serialized in bounded borrowed chunks through the same serializer. Table
/// headers, quoted map keys, separators, and statement bodies therefore remain
/// serializer-owned rather than being formatted here.
pub(super) fn render_document_bounded(
    config: &mut Config,
) -> Result<(String, BoundedRenderStats), toml::ser::Error> {
    render_document_bounded_with_hook(config, DocumentShape::CanonicalPersisted, |_| Ok(()))
}

/// Render the legacy raw `Config` shape without materializing its statement
/// vectors in one serializer graph. Unlike the persisted shape, this preserves
/// absent RFC 8212 fields and carries no maintenance header.
pub(super) fn render_raw_bounded(
    config: &mut Config,
) -> Result<(String, BoundedRenderStats), toml::ser::Error> {
    render_document_bounded_with_hook(config, DocumentShape::Raw, |_| Ok(()))
}

/// Render the effective canonical body from a sentinel-only materialized
/// config while borrowing the source statements in bounded chunks.
pub(super) fn render_effective_bounded(
    config: &mut Config,
) -> Result<(String, BoundedRenderStats), toml::ser::Error> {
    render_effective_bounded_with_hook(config, |_| Ok(()))
}

fn render_document_bounded_with_hook(
    config: &mut Config,
    shape: DocumentShape,
    mut hook: impl FnMut(&'static str) -> Result<(), toml::ser::Error>,
) -> Result<(String, BoundedRenderStats), toml::ser::Error> {
    let extraction = StatementExtraction::new(config);
    hook("after-extraction")?;
    render_extraction_bounded(&extraction, extraction.config, shape, hook)
}

fn render_effective_bounded_with_hook(
    config: &mut Config,
    mut hook: impl FnMut(&'static str) -> Result<(), toml::ser::Error>,
) -> Result<(String, BoundedRenderStats), toml::ser::Error> {
    let extraction = StatementExtraction::new(config);
    hook("after-extraction")?;
    let effective = extraction.config.effective_redacted();
    hook("after-materialization")?;
    render_extraction_bounded(&extraction, &effective, DocumentShape::CanonicalBody, hook)
}

fn render_extraction_bounded(
    extraction: &StatementExtraction<'_>,
    skeleton_config: &Config,
    shape: DocumentShape,
    mut hook: impl FnMut(&'static str) -> Result<(), toml::ser::Error>,
) -> Result<(String, BoundedRenderStats), toml::ser::Error> {
    let skeleton = match shape {
        DocumentShape::Raw => toml::to_string_pretty(skeleton_config)?,
        DocumentShape::CanonicalBody => toml::to_string_pretty(&CanonicalConfig::new(
            skeleton_config,
            OptionalSections::IncludeDefaults,
        ))?,
        DocumentShape::CanonicalPersisted => toml::to_string_pretty(&CanonicalConfig::new(
            skeleton_config,
            OptionalSections::OmitDefaults,
        ))?,
    };
    let mut templates = lane_templates(&skeleton, &extraction.lanes)?;
    templates.sort_by_key(|(_, template)| template.range.start);
    if templates
        .windows(2)
        .any(|pair| pair[0].1.range.end > pair[1].1.range.start)
    {
        return Err(serialization_error("statement sentinel ranges overlap"));
    }

    let mut stats = BoundedRenderStats::default();
    for lane in &extraction.lanes {
        stats.statements += lane.statements.len();
        match lane.location {
            LaneLocation::NeighborImport(_) => stats.neighbor_import_lanes += 1,
            LaneLocation::NeighborExport(_) => stats.neighbor_export_lanes += 1,
            LaneLocation::PeerGroupImport(_) => stats.peer_group_import_lanes += 1,
            LaneLocation::PeerGroupExport(_) => stats.peer_group_export_lanes += 1,
            LaneLocation::NamedPolicy(_) => stats.named_policy_lanes += 1,
        }
    }

    let header_len = match shape {
        DocumentShape::Raw | DocumentShape::CanonicalBody => 0,
        DocumentShape::CanonicalPersisted => super::PERSISTED_CONFIG_HEADER.len() + 1,
    };
    let mut document =
        String::with_capacity(header_len + skeleton.len() + stats.statements.saturating_mul(64));
    if matches!(shape, DocumentShape::CanonicalPersisted) {
        document.push_str(super::PERSISTED_CONFIG_HEADER);
        document.push('\n');
    }
    let mut cursor = 0;
    for (lane_index, template) in templates {
        document.push_str(&skeleton[cursor..template.range.start]);
        let lane = &extraction.lanes[lane_index];
        for (chunk_index, chunk) in lane.statements.chunks(STATEMENT_CHUNK_LEN).enumerate() {
            hook("before-statement-chunk")?;
            let rendered = render_lane_projection(lane, chunk, &template.header)?;
            if chunk_index != 0 {
                document.push_str(&template.separator);
            }
            stats.max_chunk_statements = stats.max_chunk_statements.max(chunk.len());
            stats.max_chunk_bytes = stats.max_chunk_bytes.max(rendered.len());
            document.push_str(&rendered);
        }
        cursor = template.range.end;
    }
    document.push_str(&skeleton[cursor..]);
    Ok((document, stats))
}

#[cfg(test)]
pub(super) fn render_document_bounded_with_test_hook(
    config: &mut Config,
    hook: impl FnMut(&'static str) -> Result<(), toml::ser::Error>,
) -> Result<(String, BoundedRenderStats), toml::ser::Error> {
    render_document_bounded_with_hook(config, DocumentShape::CanonicalPersisted, hook)
}

#[cfg(test)]
pub(super) fn render_raw_bounded_with_test_hook(
    config: &mut Config,
    hook: impl FnMut(&'static str) -> Result<(), toml::ser::Error>,
) -> Result<(String, BoundedRenderStats), toml::ser::Error> {
    render_document_bounded_with_hook(config, DocumentShape::Raw, hook)
}

#[cfg(test)]
pub(super) fn render_effective_bounded_with_test_hook(
    config: &mut Config,
    hook: impl FnMut(&'static str) -> Result<(), toml::ser::Error>,
) -> Result<(String, BoundedRenderStats), toml::ser::Error> {
    render_effective_bounded_with_hook(config, hook)
}

/// Test-only decomposition of [`render`] at the TOML ownership boundaries.
/// The observer runs while the serializer's table graph and then its rendered
/// string are still live, so a release child can attribute their memory.
#[cfg(all(test, target_os = "linux", feature = "jemalloc"))]
pub(super) fn render_with_phase_observer(
    config: &Config,
    mut observe: impl FnMut(&'static str),
) -> Result<String, toml::ser::Error> {
    let canonical = CanonicalConfig::new(config, OptionalSections::OmitDefaults);
    let mut graph = toml::ser::Buffer::new();
    canonical.serialize(toml::ser::Serializer::pretty(&mut graph))?;
    observe("graph-built");
    let rendered = graph.to_string();
    observe("rendered-with-graph");
    drop(graph);
    observe("graph-dropped");
    Ok(rendered)
}
