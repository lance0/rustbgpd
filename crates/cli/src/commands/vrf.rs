//! `rbgp vrf` — read-only status for configured `[[vrfs]]`.

use crate::connection::{Connection, read_rpc};
use crate::error::CliError;
use crate::output::{self, outln};
use crate::proto::{ListVrfsRequest, VrfState};

/// List every configured VRF with its table, RD, SIDs, readiness and
/// announced route count. Empty when no `[[vrfs]]` are configured.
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
    serde_json::json!({
        "name": vrf.name,
        "table_id": vrf.table_id,
        "rd": vrf.rd,
        "sids": vrf.sids,
        "ready": vrf.ready,
        "reason": vrf.reason,
        "announced_routes": vrf.announced_routes,
    })
}

fn format_vrf_human(vrf: &VrfState) -> String {
    let mut parts = vec![
        format!("name={}", vrf.name),
        format!("table-id={}", vrf.table_id),
        format!("rd={}", vrf.rd),
        format!("sids=[{}]", vrf.sids.join(",")),
        format!("ready={}", vrf.ready),
    ];
    if !vrf.reason.is_empty() {
        parts.push(format!("reason={}", vrf.reason));
    }
    parts.push(format!("announced-routes={}", vrf.announced_routes));
    parts.join(" ")
}

#[cfg(test)]
mod tests {
    use super::{format_vrf_human, vrf_to_json};
    use crate::proto::VrfState;

    fn ready_row() -> VrfState {
        VrfState {
            name: "red".to_string(),
            table_id: 1001,
            rd: "65000:100".to_string(),
            sids: vec!["fd00:1::1001".to_string()],
            ready: true,
            reason: String::new(),
            announced_routes: 3,
        }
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
                "sids": ["fd00:1::1001"],
                "ready": true,
                "reason": "",
                "announced_routes": 3,
            })
        );
    }

    #[test]
    fn vrf_human_line_shows_reason_only_when_not_ready() {
        let ready = format_vrf_human(&ready_row());
        assert!(ready.contains("name=red"));
        assert!(ready.contains("table-id=1001"));
        assert!(ready.contains("rd=65000:100"));
        assert!(ready.contains("sids=[fd00:1::1001]"));
        assert!(ready.contains("ready=true"));
        assert!(ready.contains("announced-routes=3"));
        assert!(!ready.contains("reason="));

        let not_ready = VrfState {
            ready: false,
            reason: "VRF device is down".to_string(),
            announced_routes: 0,
            ..ready_row()
        };
        let line = format_vrf_human(&not_ready);
        assert!(line.contains("ready=false"));
        assert!(line.contains("reason=VRF device is down"));
        assert!(line.contains("announced-routes=0"));
    }
}
