//! `rustbgpd --check-mrt FILE`: which recorded routes this config accepts.
//!
//! The verdicts come from [`OfflineImport`], the daemon's own import path.
//! This module matches recorded peers to neighbor entries and reports, and
//! names per neighbor what the recording cannot decide.

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::net::IpAddr;
use std::path::Path;

use rustbgpd_mrt::{MessageReader, RecordedEvent};
use rustbgpd_transport::{OfflineImport, OfflineUpdate, TransportConfig};
use serde::Serialize;

use crate::config::{Config, ResolvedNeighbor};

/// Routes held over all neighbors: about 1.2 GiB if every one is rejected.
const MAX_ROUTES: usize = 2_000_000;
const MAX_EXAMPLES: usize = 5;
const ASSUMPTIONS: [&str; 3] = [
    "Each member offers the capabilities and role that its neighbor entry offers.",
    "The file cannot prove that it holds every route: record a full refresh of each member.",
    "Counts are the state at the end of the file: a later UPDATE for the same prefix and path ID replaces an earlier one, and a session end removes that member's routes.",
];
const NOT_CHECKED: &str = "RPKI and ASPA state, prefix limits, families other than IPv4 and IPv6 unicast, neighbors in dynamic ranges, best-path selection and export policy. Accepted does not mean announced to anyone.";

#[derive(Serialize)]
pub(crate) struct Report {
    schema: &'static str,
    input: &'static str,
    records: u64,
    other_records: u64,
    assumptions: [&'static str; 3],
    not_checked: &'static str,
    neighbors: Vec<Neighbor>,
    unmatched_peers: Vec<UnmatchedPeer>,
}

/// `partial` is a result with notes: something could change it.
#[derive(Clone, Copy, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Status {
    Evaluated,
    Partial,
    NotEvaluated,
    NoUpdates,
}

#[derive(Serialize)]
struct Neighbor {
    address: String,
    status: Status,
    updates: u64,
    accepted: usize,
    rejected: usize,
    session_ends: u64,
    reasons: Vec<Rejection>,
    notes: Vec<String>,
    #[serde(skip)]
    import: Option<OfflineImport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    refused: Option<Incident>,
    #[serde(skip_serializing_if = "Option::is_none")]
    would_reset: Option<Incident>,
    #[serde(skip)]
    add_path: bool,
}

#[derive(Serialize)]
struct Rejection {
    reason: &'static str,
    #[serde(skip_serializing_if = "String::is_empty")]
    detail: String,
    count: usize,
    examples: Vec<String>,
}

/// Total refusals or resets for this neighbor, with details of the first only.
#[derive(Serialize)]
struct Incident {
    updates: u64,
    first_record: u64,
    peer_asn: u32,
    reason: String,
}

#[derive(Serialize)]
struct UnmatchedPeer {
    address: IpAddr,
    asn: u32,
    updates: u64,
    in_dynamic_range: bool,
}

impl Report {
    /// At least one configured neighbor was evaluated.
    pub(crate) fn evaluated_any(&self) -> bool {
        self.neighbors
            .iter()
            .any(|neighbor| matches!(neighbor.status, Status::Evaluated | Status::Partial))
    }

    pub(crate) fn json(&self) -> String {
        serde_json::to_string_pretty(self).expect("a report has string keys only") + "\n"
    }

    pub(crate) fn text(&self) -> String {
        let mut out = format!(
            "{} records read, {} not relevant\n",
            self.records, self.other_records
        );
        for neighbor in &self.neighbors {
            let _ = match neighbor.status {
                Status::NoUpdates => writeln!(out, "\n{}: no UPDATE recorded", neighbor.address),
                Status::NotEvaluated => writeln!(out, "\n{}: NOT EVALUATED", neighbor.address),
                Status::Evaluated | Status::Partial => writeln!(
                    out,
                    "\n{}: {} accepted, {} rejected, from {} UPDATEs{}",
                    neighbor.address,
                    neighbor.accepted,
                    neighbor.rejected,
                    neighbor.updates,
                    if neighbor.status == Status::Partial {
                        " (PARTIAL, see notes)"
                    } else {
                        ""
                    }
                ),
            };
            for reason in &neighbor.reasons {
                let _ = writeln!(
                    out,
                    "  {:>7}  {:<44} {}",
                    reason.count,
                    format!("{} {}", reason.reason, reason.detail),
                    reason.examples.join(", ")
                );
            }
            for note in &neighbor.notes {
                let _ = writeln!(out, "  note: {note}");
            }
        }
        if !self.unmatched_peers.is_empty() {
            out.push_str("\nRecorded peers without an evaluable address match (not evaluated):\n");
        }
        for peer in &self.unmatched_peers {
            let range = if peer.in_dynamic_range {
                ", in a dynamic neighbor range"
            } else {
                ""
            };
            let _ = writeln!(
                out,
                "  {} AS{}: {} UPDATEs{range}",
                peer.address, peer.asn, peer.updates
            );
        }
        out.push_str("\nAssumed:\n");
        for assumption in self.assumptions {
            let _ = writeln!(out, "  - {assumption}");
        }
        let _ = writeln!(out, "\nNot checked: {}", self.not_checked);
        out
    }
}

/// Check `file` against `config`. An error means no result at all.
pub(crate) fn run(config: &Config, file: &Path) -> Result<Report, String> {
    // The session arms timers, which need a runtime; nothing opens a socket.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .map_err(|error| error.to_string())?;
    runtime.block_on(evaluate(config, file, MAX_ROUTES))
}

async fn evaluate(config: &Config, file: &Path, max_routes: usize) -> Result<Report, String> {
    let mut reader = MessageReader::open(file).map_err(|error| error.to_string())?;
    let metrics = rustbgpd_telemetry::BgpMetrics::new();
    let mut by_address = HashMap::new();
    let mut neighbors = Vec::new();
    for resolved in config
        .resolved_neighbors_for_comparison()
        .map_err(|error| error.to_string())?
    {
        if resolved.transport_config.peer_interface.is_none() {
            by_address.insert(resolved.transport_config.remote_addr.ip(), neighbors.len());
        }
        neighbors.push(neighbor(config, resolved, &metrics));
    }
    for interface in config.neighbors.interface_only() {
        let interface = interface.interface.as_deref().unwrap_or_default();
        neighbors.push(unscoped(format!("%{interface}")));
    }
    let mut unmatched: HashMap<(IpAddr, u32), UnmatchedPeer> = HashMap::new();
    let mut routes = 0;
    while let Some(message) = reader.next_message().map_err(|error| error.to_string())? {
        let address = message.peer_addr;
        let known = by_address.get(&address).map(|at| &mut neighbors[*at]);
        match (known, message.event) {
            (Some(neighbor), event) => {
                let before = neighbor.accepted + neighbor.rejected;
                neighbor
                    .apply(reader.records(), message.peer_asn, event)
                    .await;
                routes = routes + neighbor.accepted + neighbor.rejected - before;
            }
            (None, RecordedEvent::Update { .. }) => {
                let key = (address, message.peer_asn);
                let peer = unmatched.entry(key).or_insert_with(|| UnmatchedPeer {
                    address,
                    asn: message.peer_asn,
                    updates: 0,
                    in_dynamic_range: crate::peer_manager::in_dynamic_range(config, address),
                });
                peer.updates += 1;
            }
            (None, _) => {}
        }
        if routes + unmatched.len() > max_routes {
            return Err(format!(
                "record {}: more than {max_routes} routes, no result; record fewer neighbors or a shorter time per file",
                reader.records()
            ));
        }
    }
    neighbors.iter_mut().for_each(Neighbor::finish);
    let mut unmatched_peers: Vec<_> = unmatched.into_values().collect();
    unmatched_peers.sort_unstable_by_key(|peer| (peer.address, peer.asn));
    Ok(Report {
        schema: "rustbgpd-check-mrt/1",
        input: "messages",
        records: reader.records(),
        other_records: reader.other_records(),
        assumptions: ASSUMPTIONS,
        not_checked: NOT_CHECKED,
        neighbors,
        unmatched_peers,
    })
}

/// A neighbor known by its interface; a recorded address cannot name it.
fn unscoped(address: String) -> Neighbor {
    Neighbor {
        address,
        status: Status::NotEvaluated,
        updates: 0,
        accepted: 0,
        rejected: 0,
        session_ends: 0,
        reasons: Vec::new(),
        notes: vec!["a recording does not name the interface of a link-local neighbor".into()],
        import: None,
        refused: None,
        would_reset: None,
        add_path: false,
    }
}

/// The entry to evaluate, with the notes its settings call for.
fn neighbor(
    config: &Config,
    resolved: ResolvedNeighbor,
    metrics: &rustbgpd_telemetry::BgpMetrics,
) -> Neighbor {
    let mut transport = resolved.transport_config;
    let mut neighbor = unscoped(transport.peer_label());
    if transport.peer_interface.is_some() {
        return neighbor;
    }
    neighbor.notes.clear();
    let mut note = |applies: bool, text: &str| {
        if applies {
            neighbor.notes.push(text.to_owned());
        }
    };
    let policy = resolved.import_policy;
    note(
        resolved.admin_down.is_some(),
        "the neighbor is administratively down",
    );
    note(
        (policy.as_ref()).is_some_and(rustbgpd_policy::PolicyChain::requires_rpki_validation),
        "the import policy uses RPKI state, which is not available here: every route counts as not found",
    );
    note(
        (policy.as_ref()).is_some_and(rustbgpd_policy::PolicyChain::requires_aspa_validation),
        "the import policy uses ASPA state, which is not available here: every path counts as unknown",
    );
    note(
        has_prefix_limits(&transport),
        "prefix limits are configured but not applied",
    );
    let families = transport.peer.effective_families();
    note(
        families
            .iter()
            .any(|(_, safi)| *safi != rustbgpd_wire::Safi::Unicast),
        "only IPv4 and IPv6 unicast are evaluated, not the other configured families",
    );
    transport.cluster_id = config.cluster_id();
    neighbor.add_path = transport.peer.add_path_receive;
    neighbor.import = OfflineImport::new(transport, policy, metrics.clone());
    neighbor
}

fn has_prefix_limits(transport: &TransportConfig) -> bool {
    transport.max_prefixes_family != rustbgpd_transport::FamilyPrefixLimits::default()
        || [
            transport.max_prefixes,
            transport.max_prefixes_ipv4,
            transport.max_prefixes_ipv6,
            transport.max_prefixes_received_ipv4,
            transport.max_prefixes_received_ipv6,
        ]
        .iter()
        .any(Option::is_some)
}

impl Neighbor {
    async fn apply(&mut self, record: u64, peer_asn: u32, event: RecordedEvent) {
        self.updates += u64::from(matches!(event, RecordedEvent::Update { .. }));
        let Some(import) = self.import.as_mut() else {
            return;
        };
        let outcome = match event {
            RecordedEvent::Open { message } => {
                import.open(&message);
                OfflineUpdate::Processed
            }
            RecordedEvent::SessionBoundary => {
                import.end_session();
                OfflineUpdate::Processed
            }
            RecordedEvent::Update {
                message,
                four_octet_as,
                add_path,
            } => {
                if add_path && !self.add_path {
                    self.add_path = true;
                    self.notes.push(
                        "recorded with Add-Path, which this neighbor does not configure: the member would send one path per prefix".into(),
                    );
                }
                import
                    .update(peer_asn, four_octet_as, add_path, &message)
                    .await
            }
            RecordedEvent::RefreshMarker {
                message,
                four_octet_as,
            } => {
                import
                    .refresh_marker(peer_asn, four_octet_as, &message)
                    .await
            }
        };
        (self.accepted, self.rejected) = (import.accepted(), import.rejected());
        let (incident, reason) = match outcome {
            OfflineUpdate::Processed => return,
            OfflineUpdate::Refused(reason) => (&mut self.refused, reason),
            OfflineUpdate::Reset(reason) => (&mut self.would_reset, reason),
        };
        let first = Incident {
            updates: 0,
            first_record: record,
            peer_asn,
            reason,
        };
        incident.get_or_insert(first).updates += 1;
    }

    /// Turn what happened into reasons, notes and the final status.
    fn finish(&mut self) {
        let Some(import) = self.import.take() else {
            return;
        };
        let mut note = |text: String| self.notes.push(text);
        if let Some(first) = &self.refused {
            note(format!(
                "{} UPDATEs not evaluated in total; first session refusal at record {}: AS{} ({})",
                first.updates, first.first_record, first.peer_asn, first.reason
            ));
        }
        if let Some(first) = &self.would_reset {
            note(format!(
                "{} messages would reset the session, which drops its earlier routes; first at record {}: {}",
                first.updates, first.first_record, first.reason
            ));
        }
        self.session_ends = import.session_ends();
        if self.session_ends > 0 {
            note(format!(
                "session ends in the recording: {}; the counts start after the last one",
                self.session_ends
            ));
        }
        if import.ignored_routes() > 0 {
            note(format!(
                "{} announcements ignored: their address family is not configured for this neighbor or not checked",
                import.ignored_routes()
            ));
        }
        if import.misplaced_routes() > 0 {
            note(format!(
                "{} routes are not counted as their UPDATE sent them, for example paths withheld by the Add-Path limit per prefix",
                import.misplaced_routes()
            ));
        }
        if import.uncertain_removals() > 0 {
            note(format!(
                "{} routes were removed by a route refresh before any recorded End-of-RIB: a session keeps them if the member uses graceful restart and had not sent End-of-RIB yet, and the recording has no OPEN that tells",
                import.uncertain_removals()
            ));
        }
        if import.refresh_open() {
            note(
                "a route refresh began and did not end: routes it did not repeat are still counted"
                    .into(),
            );
        }
        let mut reasons: BTreeMap<_, (usize, Vec<String>)> = BTreeMap::new();
        for (key, mut entry) in import.rejections() {
            let detail = entry.take_rendered_reason_detail();
            let (count, examples) = reasons.entry((entry.reason.as_str(), detail)).or_default();
            *count += 1;
            if examples.len() < MAX_EXAMPLES {
                examples.push(match key.path_id {
                    0 => key.prefix.to_string(),
                    path_id => format!("{} path {path_id}", key.prefix),
                });
            }
        }
        self.reasons = reasons
            .into_iter()
            .map(|((reason, detail), (count, examples))| Rejection {
                reason,
                detail,
                count,
                examples,
            })
            .collect();
        self.status = if self.updates == 0 {
            Status::NoUpdates
        } else if self
            .refused
            .as_ref()
            .is_some_and(|first| first.updates == self.updates)
        {
            Status::NotEvaluated
        } else if self.notes.is_empty() {
            Status::Evaluated
        } else {
            Status::Partial
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Past the cap there is an error that says what to do, never a report
    /// over part of the file.
    #[tokio::test]
    async fn too_many_routes_is_an_error_with_advice() {
        let toml = crate::config::profiles::profile_toml("lab").unwrap();
        let config = Config::load_toml_with_diagnostics(toml, "test").unwrap();
        let file = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/mrt/bird-2.19.3-messages.mrt");
        // Seven IPv4 routes of the configured member, and one other peer.
        assert!(evaluate(&config, &file, 8).await.is_ok());
        let Err(error) = evaluate(&config, &file, 7).await else {
            panic!("reported over the cap");
        };
        assert!(error.contains("more than 7 routes"), "{error}");
        assert!(error.contains("record fewer neighbors"), "{error}");
        // Rejected routes count alone too: all seven here.
        let toml = toml.replacen("\"permit\"", "\"deny\"", 1);
        let config = Config::load_toml_with_diagnostics(&toml, "test").unwrap();
        assert!(evaluate(&config, &file, 6).await.is_err());
        let report = evaluate(&config, &file, 8).await.unwrap();
        let member = &report.neighbors[0];
        assert_eq!((member.accepted, member.rejected), (0, 7));
    }
}
