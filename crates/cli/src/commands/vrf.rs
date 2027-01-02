//! `rbgp vrf` — read-only status for configured `[[vrfs]]`.

use std::collections::BTreeMap;

use crate::connection::{Connection, read_rpc};
use crate::error::CliError;
use crate::output::{self, outln};
use crate::proto::{ListVrfsRequest, VrfState};

/// List every configured VRF with its table, RD, SIDs, readiness, announced
/// routes and import status. Empty when no `[[vrfs]]` are configured.
pub async fn list(connection: Connection, json: bool) -> Result<(), CliError> {
    let mut client = connection.vrf_listing_client();
    let response = read_rpc("ListVrfs", client.list_vrfs(ListVrfsRequest {}))
        .await?
        .into_inner();

    if json {
        let rows: Vec<serde_json::Value> = response.vrfs.iter().map(vrf_to_json).collect();
        output::print_json_pretty(&rows)?;
    } else if response.vrfs.is_empty() {
        outln!("No VRFs configured")?;
    } else {
        for vrf in &response.vrfs {
            outln!("{}", format_vrf_human(vrf))?;
        }
    }
    Ok(())
}

fn vrf_to_json(vrf: &VrfState) -> serde_json::Value {
    let mut row = serde_json::json!({
        "name": vrf.name,
        "table_id": vrf.table_id,
        "rd": vrf.rd,
        "device": vrf.device,
        "export_route_targets": vrf.export_route_targets,
        "import_route_targets": vrf.import_route_targets,
        "locator": vrf.locator,
        "functions": vrf.functions,
        "sid_behavior": vrf.sid_behavior,
        "sids": vrf.sids,
        "ready": vrf.ready,
        "reason": vrf.reason,
        "announced_routes": vrf.announced_routes,
        "imported_routes": vrf.imported_routes,
        "installed_routes": vrf.installed_routes,
        "waiting_routes": vrf.waiting_routes,
        "rejected_routes": vrf.rejected_routes,
        "waiting_reasons": vrf.waiting_reasons,
        "rejected_reasons": vrf.rejected_reasons,
    });
    if let Some(count) = vrf.fib_installed_routes {
        row["fib_installed_routes"] = count.into();
    }
    row
}

fn format_reason_counts(reasons: &BTreeMap<String, u64>) -> String {
    reasons
        .iter()
        .map(|(reason, count)| format!("{reason}:{count}"))
        .collect::<Vec<_>>()
        .join(",")
}

fn format_vrf_human(vrf: &VrfState) -> String {
    let mut parts = vec![
        format!("name={}", vrf.name),
        format!("table-id={}", vrf.table_id),
        format!("rd={}", vrf.rd),
        format!("device={}", vrf.device),
    ];
    if !vrf.locator.is_empty() {
        parts.push(format!("locator={}", vrf.locator));
    }
    if !vrf.functions.is_empty() {
        parts.push(format!(
            "functions=[{}]",
            vrf.functions
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(",")
        ));
    }
    if !vrf.sid_behavior.is_empty() {
        parts.push(format!("sid-behavior={}", vrf.sid_behavior));
    }
    if !vrf.export_route_targets.is_empty() {
        parts.push(format!(
            "export-route-targets=[{}]",
            vrf.export_route_targets.join(",")
        ));
    }
    if !vrf.import_route_targets.is_empty() {
        parts.push(format!(
            "import-route-targets=[{}]",
            vrf.import_route_targets.join(",")
        ));
    }
    parts.extend([
        format!("sids=[{}]", vrf.sids.join(",")),
        format!("ready={}", vrf.ready),
    ]);
    if !vrf.reason.is_empty() {
        parts.push(format!("reason={}", vrf.reason));
    }
    parts.push(format!("announced-routes={}", vrf.announced_routes));
    parts.push(format!("imported-routes={}", vrf.imported_routes));
    parts.push(format!("installed-routes={}", vrf.installed_routes));
    if let Some(count) = vrf.fib_installed_routes {
        parts.push(format!("fib-installed-routes={count}"));
    }
    parts.push(format!("waiting-routes={}", vrf.waiting_routes));
    parts.push(format!("rejected-routes={}", vrf.rejected_routes));
    if !vrf.waiting_reasons.is_empty() {
        parts.push(format!(
            "waiting-reasons={}",
            format_reason_counts(&vrf.waiting_reasons)
        ));
    }
    if !vrf.rejected_reasons.is_empty() {
        parts.push(format!(
            "rejected-reasons={}",
            format_reason_counts(&vrf.rejected_reasons)
        ));
    }
    parts.join(" ")
}

#[cfg(test)]
mod tests {
    use super::{format_vrf_human, vrf_to_json};
    use crate::proto::VrfState;
    use std::collections::BTreeMap;

    fn ready_row() -> VrfState {
        VrfState {
            name: "red".to_string(),
            table_id: 1001,
            rd: "65000:100".to_string(),
            device: "red".to_string(),
            export_route_targets: vec!["65000:100".to_string()],
            import_route_targets: vec!["65000:100".to_string()],
            locator: "loc1".to_string(),
            functions: vec![1001],
            sid_behavior: "dt46".to_string(),
            sids: vec!["fd00:1::1001".to_string()],
            ready: true,
            reason: String::new(),
            announced_routes: 3,
            imported_routes: 4,
            installed_routes: 2,
            fib_installed_routes: None,
            waiting_routes: 1,
            rejected_routes: 1,
            waiting_reasons: BTreeMap::from([("sid_unreachable".to_string(), 1)]),
            rejected_reasons: BTreeMap::from([("missing_prefix_sid".to_string(), 1)]),
        }
    }

    #[test]
    fn plain_vrf_fib_installs_are_not_srv6_imports() {
        for count in [0, 7] {
            let row = VrfState {
                fib_installed_routes: Some(count),
                ..Default::default()
            };
            let json = vrf_to_json(&row);
            assert_eq!(json["fib_installed_routes"], count);
            assert_eq!(json["installed_routes"], 0);
            assert!(format_vrf_human(&row).contains(&format!("fib-installed-routes={count}")));
        }
        assert!(!format_vrf_human(&ready_row()).contains("fib-installed-routes"));
    }

    #[test]
    fn vrf_json_shape_carries_all_status_fields() {
        let value = vrf_to_json(&ready_row());
        assert_eq!(
            value,
            serde_json::json!({
                "name": "red",
                "table_id": 1001,
                "rd": "65000:100",
                "device": "red",
                "export_route_targets": ["65000:100"],
                "import_route_targets": ["65000:100"],
                "locator": "loc1",
                "functions": [1001],
                "sid_behavior": "dt46",
                "sids": ["fd00:1::1001"],
                "ready": true,
                "reason": "",
                "announced_routes": 3,
                "imported_routes": 4,
                "installed_routes": 2,
                "waiting_routes": 1,
                "rejected_routes": 1,
                "waiting_reasons": {"sid_unreachable": 1},
                "rejected_reasons": {"missing_prefix_sid": 1},
            })
        );
    }

    #[test]
    fn vrf_json_serializes_empty_reason_maps_as_empty_objects() {
        let row = VrfState {
            imported_routes: 0,
            installed_routes: 0,
            waiting_routes: 0,
            rejected_routes: 0,
            waiting_reasons: BTreeMap::new(),
            rejected_reasons: BTreeMap::new(),
            ..ready_row()
        };
        let value = vrf_to_json(&row);
        assert_eq!(value["waiting_reasons"], serde_json::json!({}));
        assert_eq!(value["rejected_reasons"], serde_json::json!({}));
    }

    #[test]
    fn vrf_human_line_shows_reason_only_when_not_ready() {
        let ready = format_vrf_human(&ready_row());
        assert!(ready.contains("name=red"));
        assert!(ready.contains("table-id=1001"));
        assert!(ready.contains("rd=65000:100"));
        assert!(ready.contains("device=red"));
        assert!(ready.contains("locator=loc1"));
        assert!(ready.contains("functions=[1001]"));
        assert!(ready.contains("sid-behavior=dt46"));
        assert!(ready.contains("export-route-targets=[65000:100]"));
        assert!(ready.contains("import-route-targets=[65000:100]"));
        assert!(ready.contains("sids=[fd00:1::1001]"));
        assert!(ready.contains("ready=true"));
        assert!(ready.contains("announced-routes=3"));
        assert!(ready.contains("imported-routes=4"));
        assert!(ready.contains("installed-routes=2"));
        assert!(ready.contains("waiting-routes=1"));
        assert!(ready.contains("rejected-routes=1"));
        assert!(ready.contains("waiting-reasons=sid_unreachable:1"));
        assert!(ready.contains("rejected-reasons=missing_prefix_sid:1"));
        assert!(!ready.contains("reason="));

        let not_ready = VrfState {
            ready: false,
            reason: "VRF device is down".to_string(),
            announced_routes: 0,
            imported_routes: 0,
            installed_routes: 0,
            waiting_routes: 0,
            rejected_routes: 0,
            waiting_reasons: BTreeMap::new(),
            rejected_reasons: BTreeMap::new(),
            ..ready_row()
        };
        let line = format_vrf_human(&not_ready);
        assert!(line.contains("ready=false"));
        assert!(line.contains("reason=VRF device is down"));
        assert!(line.contains("announced-routes=0"));
        assert!(line.contains("imported-routes=0"));
        assert!(line.contains("installed-routes=0"));
        assert!(line.contains("waiting-routes=0"));
        assert!(line.contains("rejected-routes=0"));
        assert!(!line.contains("waiting-reasons="));
        assert!(!line.contains("rejected-reasons="));
    }

    #[test]
    fn vrf_human_line_orders_reason_counts_deterministically() {
        let row = VrfState {
            rejected_routes: 4,
            rejected_reasons: BTreeMap::from([
                ("unsupported_behavior".to_string(), 2),
                ("missing_prefix_sid".to_string(), 2),
            ]),
            ..ready_row()
        };
        let line = format_vrf_human(&row);
        assert!(
            line.contains("rejected-reasons=missing_prefix_sid:2,unsupported_behavior:2"),
            "{line}"
        );
    }
}
