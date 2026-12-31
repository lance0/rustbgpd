//! Check negotiation from the session. Counts only trigger a bounded look at
//! local rules: a short Adj-RIB-Out does not by itself prove a policy denial.

use std::collections::{BTreeMap, HashMap};
use std::time::Duration;

use crate::proto::{
    AddressFamily, BatchListFlowSpecExportDispositionsRequest,
    BatchListFlowSpecExportDispositionsResponse, LeasedFlowSpecKey, ListFlowSpecRequest,
    NeighborState, PathExportDisposition, SessionState,
};

use super::{
    Check, CheckStatus, Connection, metric_label_of, neighbor_identity, parse_metric_labels,
    peer_identity, rpc_with_timeout,
};

const FAMILIES: [(&str, AddressFamily); 2] = [
    ("ipv4_flowspec", AddressFamily::Ipv4Flowspec),
    ("ipv6_flowspec", AddressFamily::Ipv6Flowspec),
];

pub(super) async fn checks(
    connection: &Connection,
    neighbors: &[NeighborState],
    metrics: Option<&str>,
    read_budget: Duration,
) -> Vec<Check> {
    let (mut checks, edges) = negotiation(neighbors);
    if !edges.is_empty() && metrics.is_some_and(|text| shortfall(text, &edges)) {
        match dispositions(connection, read_budget).await {
            Ok(page) => checks.extend(policy_checks(&page, edges)),
            Err(e) if e.code() == tonic::Code::Unimplemented => {}
            Err(e) => checks.push(Check {
                name: "collect.flowspec_export".into(), status: CheckStatus::Warn,
                // A status message can echo a rule key. Keep it out of the bundle.
                detail: format!("FlowSpec export sample unavailable ({}); compare selected rules with `rbgp flowspec`", e.code()),
            }),
        }
    }
    checks
}

fn negotiation(neighbors: &[NeighborState]) -> (Vec<Check>, Edges) {
    let mut checks = Vec::new();
    let mut edges = HashMap::new();
    for n in neighbors {
        if n.stale
            || n.retention_only == Some(true)
            || n.state != SessionState::Established as i32
            || n.negotiation_available != Some(true)
        {
            continue;
        }
        let (Some(cfg), Some(session)) = (&n.config, &n.negotiated_session) else {
            continue;
        };
        for (family, _) in FAMILIES {
            if session.families.iter().any(|f| f == family) {
                let identity = neighbor_identity(cfg, &n.learned_peer_address);
                edges.insert((metric_label_of(&identity, n), family), identity);
            } else if cfg
                .families
                .iter()
                .chain(&cfg.required_families)
                .any(|f| f == family)
            {
                let identity = neighbor_identity(cfg, &n.learned_peer_address);
                checks.push(Check {
                    name: format!("peer.{identity}.flowspec_not_negotiated.{family}"),
                    status: CheckStatus::Warn,
                    detail: format!("peer {identity} is Established but did not negotiate configured family {family}; compare both OPENs with `rbgp neighbor {identity}`"),
                });
            }
        }
    }
    (checks, edges)
}

// Metric label (possibly interface:<name>) and family -> scoped peer identity.
type Edges = HashMap<(String, &'static str), String>;

fn shortfall(metrics: &str, edges: &Edges) -> bool {
    let mut selected = [0_u64; 2];
    let mut smallest = [u64::MAX; 2];
    for line in metrics.lines() {
        let local = line.starts_with("bgp_rib_loc_prefixes{");
        if !local && !line.starts_with("bgp_rib_adj_out_prefixes{") {
            continue;
        }
        let Some((labels, value)) = line
            .split_once('{')
            .and_then(|(_, row)| row.rsplit_once("} "))
        else {
            continue;
        };
        if !labels.contains("_flowspec") {
            continue;
        }
        let (Some(mut labels), Ok(count)) = (parse_metric_labels(labels), value.parse::<u64>())
        else {
            continue;
        };
        let Some(family) = labels.get("family") else {
            continue;
        };
        let Some(i) = FAMILIES.iter().position(|(name, _)| name == family) else {
            continue;
        };
        if local {
            selected[i] = count;
        } else if let Some(peer) = labels.remove("peer")
            && edges.contains_key(&(peer, FAMILIES[i].0))
        {
            smallest[i] = smallest[i].min(count);
        }
    }
    selected
        .into_iter()
        .zip(smallest)
        .any(|(loc, out)| loc > out)
}

// One page per RPC, independent of the number of peers or routes. No walk,
// no retries and no rule keys in the output. The RPC echoes keys in order.
async fn dispositions(
    connection: &Connection,
    read_budget: Duration,
) -> Result<BatchListFlowSpecExportDispositionsResponse, tonic::Status> {
    const SAMPLE: u32 = 100;
    let mut rib = connection.rib_listing_client();
    let selected = rpc_with_timeout(
        "ListFlowSpecRoutes",
        read_budget,
        rib.list_flow_spec_routes(ListFlowSpecRequest {
            page_size: SAMPLE,
            ..Default::default()
        }),
    )
    .await?
    .into_inner();
    let keys: Vec<_> = selected
        .routes
        .into_iter()
        .take(SAMPLE as usize)
        .filter(|route| route.peer_address == "0.0.0.0" && route.rd.is_empty())
        .map(|route| LeasedFlowSpecKey {
            afi_safi: route.afi_safi,
            components: route.components,
            rd: route.rd,
        })
        .collect();
    if keys.is_empty() {
        return Ok(Default::default());
    }
    let mut client = connection.injection_listing_client();
    rpc_with_timeout(
        "BatchListFlowSpecExportDispositions",
        read_budget,
        client.batch_list_flow_spec_export_dispositions(
            BatchListFlowSpecExportDispositionsRequest {
                keys,
                page_size: 1000,
                ..Default::default()
            },
        ),
    )
    .await
    .map(tonic::Response::into_inner)
}

fn policy_checks(page: &BatchListFlowSpecExportDispositionsResponse, edges: Edges) -> Vec<Check> {
    let mut counts = BTreeMap::new();
    for ((_, family), peer) in edges {
        counts.insert((family, peer), 0_usize);
    }
    for rule in &page.rules {
        if !rule.found || rule.error.is_some() {
            continue;
        }
        let Some(key) = &rule.key else { continue };
        let Some(&(family, _)) = FAMILIES.iter().find(|(_, afi)| *afi as i32 == key.afi_safi)
        else {
            continue;
        };
        for row in &rule.peers {
            if row.disposition == PathExportDisposition::Withheld as i32
                && row.reason == "export_policy"
            {
                let peer = peer_identity(&row.peer_address, &row.peer_interface);
                if let Some(count) = counts.get_mut(&(family, peer)) {
                    *count += 1;
                }
            }
        }
    }
    counts.into_iter().filter(|(_, count)| *count > 0).map(|((family, peer), count)| {
        Check {
            name: format!("peer.{peer}.flowspec_export_policy.{family}"),
            status: CheckStatus::Ok,
            detail: format!("export policy withheld {count} sampled local {family} rule(s) from {peer}; verify intended scope with `rbgp flowspec advertised {peer} --family {family}`"),
        }
    }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::{
        FlowSpecExportDispositions, NegotiatedSessionState, NeighborConfig,
        PathExportDispositionEntry,
    };

    #[test]
    fn only_a_current_negotiation_can_show_a_configured_family_missing() {
        let mut peer = NeighborState {
            config: Some(NeighborConfig {
                address: "fe80::2".into(),
                interface: "eth0".into(),
                families: vec!["ipv6_flowspec".into()],
                ..Default::default()
            }),
            state: SessionState::Established as i32,
            negotiation_available: Some(true),
            negotiated_session: Some(NegotiatedSessionState {
                families: vec!["ipv6_unicast".into()],
                ..Default::default()
            }),
            ..Default::default()
        };
        let check = |peer: &NeighborState| negotiation(std::slice::from_ref(peer)).0;
        let rows = check(&peer);
        assert_eq!(rows[0].status, CheckStatus::Warn);
        assert!(rows[0].detail.contains("rbgp neighbor fe80::2%eth0"));
        peer.stale = true;
        assert!(check(&peer).is_empty());
        peer.stale = false;
        peer.negotiation_available = None;
        assert!(check(&peer).is_empty());
        peer.negotiation_available = Some(true);
        peer.negotiated_session
            .as_mut()
            .unwrap()
            .families
            .push("ipv6_flowspec".into());
        assert!(check(&peer).is_empty());
    }

    #[test]
    fn counts_gate_the_sample_but_only_policy_dispositions_name_a_peer() {
        let edges = Edges::from([
            (
                ("interface:eth0".into(), "ipv4_flowspec"),
                "fe80::1%eth0".into(),
            ),
            (("192.0.2.2".into(), "ipv4_flowspec"), "192.0.2.2".into()),
        ]);
        let sample = |label, out| {
            format!(
                "bgp_rib_adj_out_prefixes{{peer=\"{label}\",family=\"ipv4_flowspec\"}} {out}\nbgp_rib_loc_prefixes{{family=\"ipv4_flowspec\"}} 1"
            )
        };
        assert!(!shortfall(&sample("other", 0), &edges));
        assert!(!shortfall(&sample("interface:eth0", 1), &edges));
        assert!(shortfall(&sample("interface:eth0", 0), &edges));
        let withheld = |addr: &str, scope: &str, reason: &str| PathExportDispositionEntry {
            peer_address: addr.into(),
            peer_interface: scope.into(),
            disposition: PathExportDisposition::Withheld.into(),
            reason: reason.into(),
            ..Default::default()
        };
        let mut page = BatchListFlowSpecExportDispositionsResponse {
            rules: vec![FlowSpecExportDispositions {
                key: Some(LeasedFlowSpecKey {
                    afi_safi: AddressFamily::Ipv4Flowspec.into(),
                    ..Default::default()
                }),
                found: true,
                peers: vec![
                    withheld("fe80::1", "eth0", "export_policy"),
                    withheld("192.0.2.2", "", "not_selected"),
                ],
                error: None,
            }],
            ..Default::default()
        };
        let one = policy_checks(&page, edges.clone());
        assert_eq!(one.len(), 1);
        assert_eq!(one[0].status, CheckStatus::Ok);
        assert!(
            one[0]
                .detail
                .contains("advertised fe80::1%eth0 --family ipv4_flowspec")
        );
        page.rules[0].peers[1].reason = "export_policy".into();
        assert_eq!(policy_checks(&page, edges.clone()).len(), 2);
        page.rules[0].found = false;
        assert!(policy_checks(&page, edges).is_empty());
    }

    #[tokio::test]
    async fn dispositions_decodes_a_reply_over_four_mebibytes() {
        use crate::proto::{FlowSpecRouteEntry, ListFlowSpecResponse, PathExportDisposition};
        use prost::Message as _;

        let server = crate::test_support::spawn_mock_server(None).await;
        let destination = crate::proto::FlowSpecComponent {
            r#type: 1,
            prefix: "192.0.2.0/24".into(),
            ..Default::default()
        };
        let list = ListFlowSpecResponse {
            routes: vec![FlowSpecRouteEntry {
                peer_address: "0.0.0.0".into(),
                afi_safi: AddressFamily::Ipv4Flowspec.into(),
                components: vec![destination.clone()],
                ..Default::default()
            }],
            ..Default::default()
        };
        *server.state.list_flowspec_response.lock().await =
            prost::Message::decode(list.encode_to_vec().as_slice()).unwrap();
        let detail = "policy edge:term denied this route".repeat(150);
        let response = BatchListFlowSpecExportDispositionsResponse {
            rules: vec![FlowSpecExportDispositions {
                key: Some(LeasedFlowSpecKey {
                    afi_safi: AddressFamily::Ipv4Flowspec.into(),
                    components: vec![destination],
                    ..Default::default()
                }),
                found: true,
                peers: (0..1000)
                    .map(|i| PathExportDispositionEntry {
                        peer_address: format!("192.0.2.{}", i % 250 + 1),
                        disposition: PathExportDisposition::Withheld.into(),
                        reason: "export_policy".into(),
                        detail: detail.clone(),
                        ..Default::default()
                    })
                    .collect(),
                error: None,
            }],
            ..Default::default()
        };
        assert!(response.encoded_len() > 4 * 1024 * 1024);
        *server.state.batch_flow_spec_export_response.lock().await =
            Some(prost::Message::decode(response.encode_to_vec().as_slice()).unwrap());
        let connection = crate::connection::connect(&server.addr, None)
            .await
            .unwrap();
        let page = dispositions(&connection, Duration::from_secs(5))
            .await
            .unwrap();
        // Older daemons return the entire table for a zero page size.
        let samples = server.state.list_flowspec_requests.lock().await;
        assert_eq!(samples.len(), 1);
        assert_eq!(samples[0].page_size, 100);
        drop(samples);
        let request = server
            .state
            .last_batch_flow_spec_export
            .lock()
            .await
            .take()
            .unwrap();
        let [key] = request.keys.as_slice() else {
            panic!("expected the selected local rule");
        };
        assert_eq!(key.afi_safi, AddressFamily::Ipv4Flowspec as i32);
        assert!(key.rd.is_empty());
        assert_eq!(key.components.len(), 1);
        assert_eq!(key.components[0].r#type, 1);
        assert_eq!(key.components[0].prefix, "192.0.2.0/24");
        assert_eq!(request.page_size, 1000);
        assert_eq!(page.rules[0].peers.len(), 1000);
        assert_eq!(page.rules[0].peers[999].detail, detail);
    }
}
