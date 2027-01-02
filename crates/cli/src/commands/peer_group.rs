//! `rbgp peer-group ...` — wraps PeerGroupService gRPCs.
//!
//! - `list` / `get NAME` / `set NAME --from-file FILE` / `delete NAME`
//!   for named `[[peer_groups]]` entries.
//! - `attach ADDR --group NAME` / `detach ADDR` to bind / unbind a
//!   neighbor to / from a peer group.

use serde::Serialize;

use crate::commands::policy_input::{JsonPeerGroupDefinition, load_json};
use crate::connection::{Connection, SETTLED_MUTATION_RPC_TIMEOUT, mutation_rpc, read_rpc};
use crate::error::CliError;
use crate::output::{self, outln};
use crate::proto::peer_group_service_client::PeerGroupServiceClient;
use crate::proto::{
    ClearNeighborPeerGroupRequest, DeletePeerGroupRequest, GetPeerGroupRequest,
    ListPeerGroupsRequest, SetNeighborPeerGroupRequest, SetPeerGroupRequest,
};

#[derive(Debug, Serialize)]
struct JsonPeerGroupSummary {
    name: String,
    families: Vec<String>,
    has_md5_password: bool,
    add_path_send: bool,
    add_path_send_max: u32,
    import_chain_len: usize,
    export_chain_len: usize,
}

#[derive(Debug, Serialize)]
struct JsonPeerGroupDetail {
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    hold_time: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    min_hold_time: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    send_hold_time: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_prefixes: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_prefix_restart_seconds: Option<u32>,
    has_md5_password: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    ttl_security: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ttl_security_hops: Option<u32>,
    families: Vec<String>,
    required_families: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    graceful_restart: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    gr_restart_time: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    gr_peer_restart_time_max: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    gr_stale_routes_time: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    llgr_stale_time: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    local_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    local_asn: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    local_asn_mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    allow_own_as: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    as_override: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    remote_port: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    passive: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    connect_retry_time: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    local_ipv6_nexthop: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    route_reflector_client: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    orr_vantage: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    route_server_client: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    per_client_best: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    remove_private_as: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    discard_path_attributes: Vec<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    add_path_receive: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    add_path_send: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    add_path_send_max: Option<u32>,
    inline_import_policy_count: usize,
    inline_export_policy_count: usize,
    import_policy_chain: Vec<String>,
    export_policy_chain: Vec<String>,
}

fn json_peer_group_detail(
    name: String,
    def: &crate::proto::PeerGroupDefinition,
) -> JsonPeerGroupDetail {
    JsonPeerGroupDetail {
        name,
        hold_time: def.hold_time,
        min_hold_time: def.min_hold_time,
        send_hold_time: def.send_hold_time,
        max_prefixes: def.max_prefixes,
        max_prefix_restart_seconds: def.max_prefix_restart_seconds,
        has_md5_password: def.md5_password_set.unwrap_or(false),
        ttl_security: def.ttl_security,
        ttl_security_hops: def.ttl_security_hops,
        families: def.families.clone(),
        required_families: def.required_families.clone(),
        graceful_restart: def.graceful_restart,
        gr_restart_time: def.gr_restart_time,
        gr_peer_restart_time_max: def.gr_peer_restart_time_max,
        gr_stale_routes_time: def.gr_stale_routes_time,
        llgr_stale_time: def.llgr_stale_time,
        local_address: def.local_address.clone(),
        local_asn: def.local_asn,
        local_asn_mode: def.local_asn_mode.clone(),
        allow_own_as: def.allow_own_as,
        as_override: def.as_override,
        remote_port: def.remote_port,
        passive: def.passive,
        connect_retry_time: def.connect_retry_time,
        local_ipv6_nexthop: def.local_ipv6_nexthop.clone(),
        route_reflector_client: def.route_reflector_client,
        orr_vantage: def.orr_vantage.clone(),
        route_server_client: def.route_server_client,
        per_client_best: def.per_client_best,
        remove_private_as: def.remove_private_as.clone(),
        discard_path_attributes: def.discard_path_attributes.clone(),
        add_path_receive: def.add_path_receive,
        add_path_send: def.add_path_send,
        add_path_send_max: def.add_path_send_max,
        inline_import_policy_count: def.import_policy.len(),
        inline_export_policy_count: def.export_policy.len(),
        import_policy_chain: def.import_policy_chain.clone(),
        export_policy_chain: def.export_policy_chain.clone(),
    }
}

fn json_peer_group_summary(pg: &crate::proto::NamedPeerGroup) -> JsonPeerGroupSummary {
    let def = pg.definition.as_ref();
    JsonPeerGroupSummary {
        name: pg.name.clone(),
        families: def.map(|d| d.families.clone()).unwrap_or_default(),
        has_md5_password: def.and_then(|d| d.md5_password_set).unwrap_or(false),
        add_path_send: def.and_then(|d| d.add_path_send).unwrap_or(false),
        add_path_send_max: def.and_then(|d| d.add_path_send_max).unwrap_or(0),
        import_chain_len: def.map(|d| d.import_policy_chain.len()).unwrap_or(0),
        export_chain_len: def.map(|d| d.export_policy_chain.len()).unwrap_or(0),
    }
}

pub async fn list(connection: Connection, json: bool) -> Result<(), CliError> {
    let mut client = connection.peer_group_listing_client();
    let mut peer_groups = Vec::new();
    let mut seen_tokens = std::collections::HashSet::new();
    let mut page_token = String::new();
    loop {
        let page = read_rpc(
            "ListPeerGroups",
            client.list_peer_groups(ListPeerGroupsRequest {
                page_size: crate::commands::rib::ROUTE_PAGE_SIZE,
                page_token,
            }),
        )
        .await?
        .into_inner();
        crate::commands::rib::check_page_token(&mut seen_tokens, &page.next_page_token)?;
        peer_groups.extend(page.peer_groups);
        if page.next_page_token.is_empty() {
            break;
        }
        page_token = page.next_page_token;
    }

    if json {
        let out: Vec<JsonPeerGroupSummary> =
            peer_groups.iter().map(json_peer_group_summary).collect();
        output::print_json_pretty(&out)?;
    } else if peer_groups.is_empty() {
        outln!("No peer groups configured")?;
    } else {
        outln!("{:<32} {:<24} IMPORT EXPORT", "NAME", "FAMILIES")?;
        for pg in &peer_groups {
            let def = pg.definition.as_ref();
            let families = def.map(|d| d.families.join(",")).unwrap_or_default();
            let import_len = def.map(|d| d.import_policy_chain.len()).unwrap_or(0);
            let export_len = def.map(|d| d.export_policy_chain.len()).unwrap_or(0);
            outln!(
                "{:<32} {:<24} {:>6} {:>6}",
                pg.name,
                families,
                import_len,
                export_len
            )?;
        }
    }
    Ok(())
}

pub async fn get(connection: Connection, name: &str, json: bool) -> Result<(), CliError> {
    let mut client = connection.peer_group_listing_client();
    let resp = read_rpc(
        "GetPeerGroup",
        client.get_peer_group(GetPeerGroupRequest {
            name: name.to_string(),
        }),
    )
    .await?
    .into_inner();

    let def = resp.definition.unwrap_or_default();
    if json {
        let detail = json_peer_group_detail(resp.name.clone(), &def);
        output::print_json_pretty(&detail)?;
    } else {
        outln!("Name:                  {}", resp.name)?;
        if let Some(h) = def.hold_time {
            outln!("Hold Time:             {h}")?;
        }
        if let Some(h) = def.min_hold_time {
            outln!("Minimum Hold Time:     {h}")?;
        }
        if let Some(h) = def.send_hold_time {
            outln!("Send Hold Time:        {h}")?;
        }
        if let Some(m) = def.max_prefixes {
            outln!("Max Prefixes:          {m}")?;
        }
        if let Some(seconds) = def.max_prefix_restart_seconds {
            outln!("Max Prefix Restart:    {seconds}s")?;
        }
        if def.md5_password_set.unwrap_or(false) {
            outln!("MD5 Password:          (set)")?;
        }
        if let Some(t) = def.ttl_security {
            outln!("TTL Security:          {t}")?;
        }
        if let Some(hops) = def.ttl_security_hops {
            outln!("TTL Security Hops:     {hops}")?;
        }
        if !def.families.is_empty() {
            outln!("Families:              {}", def.families.join(", "))?;
        }
        if !def.required_families.is_empty() {
            outln!(
                "Required Families:     {}",
                def.required_families.join(", ")
            )?;
        }
        if let Some(g) = def.graceful_restart {
            outln!("Graceful Restart:      {g}")?;
        }
        if let Some(t) = def.gr_restart_time {
            outln!("GR Restart Time:       {t}")?;
        }
        if let Some(t) = def.gr_peer_restart_time_max {
            outln!("GR Peer Restart Max:   {t}")?;
        }
        if let Some(t) = def.gr_stale_routes_time {
            outln!("GR Stale Routes Time:  {t}")?;
        }
        if let Some(t) = def.llgr_stale_time {
            outln!("LLGR Stale Time:       {t}")?;
        }
        if let Some(a) = &def.local_address {
            outln!("Local Address:         {a}")?;
        }
        if let Some(asn) = def.local_asn {
            outln!("Local ASN:             {asn}")?;
        }
        if let Some(mode) = &def.local_asn_mode {
            outln!("Local ASN Mode:        {mode}")?;
        }
        if let Some(times) = def.allow_own_as {
            outln!("Allow Own AS:          {times}")?;
        }
        if let Some(on) = def.as_override {
            outln!("AS Override:           {on}")?;
        }
        if let Some(value) = def.remote_port {
            outln!("Remote Port:           {value}")?;
        }
        if let Some(value) = def.passive {
            outln!("Passive:               {value}")?;
        }
        if let Some(value) = def.connect_retry_time {
            outln!("Connect Retry Time:    {value}")?;
        }
        if let Some(n) = &def.local_ipv6_nexthop {
            outln!("Local IPv6 Nexthop:    {n}")?;
        }
        if let Some(rr) = def.route_reflector_client {
            outln!("RR Client:             {rr}")?;
        }
        if let Some(vantage) = &def.orr_vantage {
            outln!("ORR Vantage:           {vantage}")?;
        }
        if let Some(rs) = def.route_server_client {
            outln!("RS Client:             {rs}")?;
        }
        if let Some(pcb) = def.per_client_best {
            outln!("Per-Client Best:       {pcb}")?;
        }
        if let Some(r) = &def.remove_private_as {
            outln!("Remove Private AS:     {r}")?;
        }
        if !def.discard_path_attributes.is_empty() {
            outln!("Discard Attributes:    {:?}", def.discard_path_attributes)?;
        }
        if let Some(b) = def.add_path_receive {
            outln!("Add-Path Receive:      {b}")?;
        }
        if let Some(b) = def.add_path_send {
            outln!("Add-Path Send:         {b}")?;
        }
        if let Some(m) = def.add_path_send_max
            && m > 0
        {
            outln!("Add-Path Send Max:     {m}")?;
        }
        outln!(
            "Inline Import Policy:  {} statements",
            def.import_policy.len()
        )?;
        outln!(
            "Inline Export Policy:  {} statements",
            def.export_policy.len()
        )?;
        outln!(
            "Import Chain:          {}",
            if def.import_policy_chain.is_empty() {
                "(none)".to_string()
            } else {
                def.import_policy_chain.join(" -> ")
            }
        )?;
        outln!(
            "Export Chain:          {}",
            if def.export_policy_chain.is_empty() {
                "(none)".to_string()
            } else {
                def.export_policy_chain.join(" -> ")
            }
        )?;
    }
    Ok(())
}

pub async fn set(
    connection: Connection,
    name: &str,
    from_file: &str,
    json: bool,
) -> Result<(), CliError> {
    let definition: JsonPeerGroupDefinition = load_json(from_file)?;
    let mut client =
        PeerGroupServiceClient::with_interceptor(connection.channel(), connection.interceptor());
    mutation_rpc(
        "SetPeerGroup",
        SETTLED_MUTATION_RPC_TIMEOUT,
        &format!(
            "`rbgp peer-group get {}`",
            super::config::name_argument(name)
        ),
        client.set_peer_group(SetPeerGroupRequest {
            name: name.to_string(),
            definition: Some(definition.into()),
        }),
    )
    .await?;
    output::print_result(
        json,
        "set_peer_group",
        name,
        &format!("Peer group {name} set"),
    )
}

pub async fn delete(connection: Connection, name: &str, json: bool) -> Result<(), CliError> {
    let mut client =
        PeerGroupServiceClient::with_interceptor(connection.channel(), connection.interceptor());
    mutation_rpc(
        "DeletePeerGroup",
        SETTLED_MUTATION_RPC_TIMEOUT,
        &format!(
            "`rbgp peer-group get {}`",
            super::config::name_argument(name)
        ),
        client.delete_peer_group(DeletePeerGroupRequest {
            name: name.to_string(),
        }),
    )
    .await?;
    output::print_result(
        json,
        "delete_peer_group",
        name,
        &format!("Peer group {name} deleted"),
    )
}

pub async fn attach(
    connection: Connection,
    address: &str,
    group: &str,
    json: bool,
) -> Result<(), CliError> {
    let mut client =
        PeerGroupServiceClient::with_interceptor(connection.channel(), connection.interceptor());
    mutation_rpc(
        "SetNeighborPeerGroup",
        SETTLED_MUTATION_RPC_TIMEOUT,
        &format!("`rbgp neighbor {address}`"),
        client.set_neighbor_peer_group(SetNeighborPeerGroupRequest {
            address: address.to_string(),
            peer_group: group.to_string(),
            interface: String::new(),
        }),
    )
    .await?;
    output::print_result_with(
        json,
        "attach_peer_group",
        address,
        Some(("peer_group", group.into())),
        &format!("Neighbor {address} attached to peer-group {group}"),
    )
}

pub async fn detach(connection: Connection, address: &str, json: bool) -> Result<(), CliError> {
    let mut client =
        PeerGroupServiceClient::with_interceptor(connection.channel(), connection.interceptor());
    mutation_rpc(
        "ClearNeighborPeerGroup",
        SETTLED_MUTATION_RPC_TIMEOUT,
        &format!("`rbgp neighbor {address}`"),
        client.clear_neighbor_peer_group(ClearNeighborPeerGroupRequest {
            address: address.to_string(),
            interface: String::new(),
        }),
    )
    .await?;
    output::print_result(
        json,
        "detach_peer_group",
        address,
        &format!("Neighbor {address} detached from its peer-group"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connection::connect;
    use crate::test_support::spawn_mock_server;
    use std::io::Write;

    // Exhaustive generated-message literals intentionally avoid Default so new
    // API fields require an explicit curated-output decision.
    fn peer_group_projection_fixture() -> crate::proto::PeerGroupDefinition {
        crate::proto::PeerGroupDefinition {
            hold_time: Some(101),
            max_prefixes: Some(102),
            max_prefix_restart_seconds: Some(126),
            md5_password: Some("must-not-be-printed".to_string()),
            ttl_security: Some(false),
            ttl_security_hops: Some(130),
            families: vec!["families-value".to_string()],
            graceful_restart: Some(true),
            gr_restart_time: Some(107),
            gr_peer_restart_time_max: Some(127),
            gr_stale_routes_time: Some(u64::MAX),
            llgr_stale_time: Some(109),
            local_address: Some("local_address-value".to_string()),
            local_asn: Some(65100),
            local_asn_mode: Some("keep-global".to_string()),
            allow_own_as: Some(3),
            as_override: Some(true),
            remote_port: Some(1179),
            passive: Some(true),
            connect_retry_time: Some(20),
            local_ipv6_nexthop: Some("local_ipv6_nexthop-value".to_string()),
            route_reflector_client: Some(false),
            route_server_client: Some(true),
            remove_private_as: Some("remove_private_as-value".to_string()),
            add_path_receive: Some(true),
            add_path_send: Some(false),
            add_path_send_max: Some(116),
            import_policy: vec![crate::proto::PolicyStatement::default()],
            export_policy: vec![crate::proto::PolicyStatement::default(); 2],
            import_policy_chain: vec!["import_policy_chain-value".to_string()],
            export_policy_chain: vec![
                "export_policy_chain-value".to_string(),
                "second-chain".to_string(),
            ],
            md5_password_set: Some(true),
            orr_vantage: Some("orr_vantage-value".to_string()),
            send_hold_time: Some(0),
            per_client_best: Some(true),
            paths_limit_receive_max: Some(125),
            required_families: vec!["required_families-value".to_string()],
            min_hold_time: Some(129),
            discard_path_attributes: vec![131],
        }
    }

    #[test]
    fn peer_group_json_projection_covers_curated_definition() {
        let response = crate::proto::GetPeerGroupResponse {
            name: "customers".into(),
            definition: Some(peer_group_projection_fixture()),
        };
        let definition = response.definition.unwrap();
        // The write-only MD5 value is never projected; presence is authoritative.
        // Inline policy bodies are counted, and the raw Paths-Limit preference
        // remains outside this established detail representation.
        let expected: serde_json::Value =
            serde_json::from_str(include_str!("../../tests/fixtures/peer-group-detail.json"))
                .unwrap();
        assert_eq!(
            serde_json::to_value(json_peer_group_detail(response.name, &definition)).unwrap(),
            expected
        );
        let response = crate::proto::ListPeerGroupsResponse {
            peer_groups: vec![crate::proto::NamedPeerGroup {
                name: "customers".to_string(),
                definition: Some(definition),
            }],
            ..Default::default()
        };
        let group = response.peer_groups.into_iter().next().unwrap();
        assert_eq!(
            serde_json::to_value(json_peer_group_summary(&group)).unwrap(),
            serde_json::json!({"name": "customers", "families": ["families-value"],
                "has_md5_password": true, "add_path_send": false, "add_path_send_max": 116,
                "import_chain_len": 1, "export_chain_len": 2})
        );
        let group = crate::proto::NamedPeerGroup {
            definition: None,
            ..group
        };
        assert_eq!(
            serde_json::to_value(json_peer_group_summary(&group)).unwrap(),
            serde_json::json!({"name": "customers", "families": [],
                "has_md5_password": false, "add_path_send": false, "add_path_send_max": 0,
                "import_chain_len": 0, "export_chain_len": 0})
        );
        assert_eq!(
            serde_json::to_value(json_peer_group_detail(
                "empty".to_string(),
                &crate::proto::PeerGroupDefinition::default()
            ))
            .unwrap(),
            serde_json::json!({"name": "empty", "has_md5_password": false,
            "families": [], "required_families": [], "inline_import_policy_count": 0,
            "inline_export_policy_count": 0, "import_policy_chain": [], "export_policy_chain": []})
        );
    }

    /// Load-bearing projection proof: dropping the field from the peer-group
    /// JSON mapper removes it from this serialized operator view.
    #[test]
    fn detail_json_preserves_max_prefix_restart() {
        let definition = crate::proto::PeerGroupDefinition {
            max_prefix_restart_seconds: Some(300),
            ..Default::default()
        };
        let value = serde_json::to_value(json_peer_group_detail(
            "ix-members".to_string(),
            &definition,
        ))
        .unwrap();
        assert_eq!(value["max_prefix_restart_seconds"], 300);
    }

    /// Load-bearing projection proof: dropping the cap from the peer-group
    /// JSON mapper removes the operator's configured value.
    #[test]
    fn detail_json_preserves_gr_peer_restart_time_max() {
        let definition = crate::proto::PeerGroupDefinition {
            gr_peer_restart_time_max: Some(300),
            ..Default::default()
        };
        let value = serde_json::to_value(json_peer_group_detail(
            "ix-members".to_string(),
            &definition,
        ))
        .unwrap();
        assert_eq!(value["gr_peer_restart_time_max"], 300);
    }

    #[test]
    fn detail_json_preserves_ttl_security_hops() {
        let definition = crate::proto::PeerGroupDefinition {
            ttl_security: Some(true),
            ttl_security_hops: Some(9),
            ..Default::default()
        };
        let value =
            serde_json::to_value(json_peer_group_detail("multihop".to_string(), &definition))
                .unwrap();
        assert_eq!(value["ttl_security_hops"], 9);
    }

    #[test]
    fn detail_json_preserves_raw_required_families() {
        // Load-bearing: dropping the raw group field from the mapper removes
        // this exact ordered list from the operator-facing JSON contract.
        let definition = crate::proto::PeerGroupDefinition {
            required_families: vec!["ipv6_unicast".to_string()],
            ..Default::default()
        };
        let value = serde_json::to_value(json_peer_group_detail(
            "ix-members".to_string(),
            &definition,
        ))
        .unwrap();
        assert_eq!(
            value["required_families"],
            serde_json::json!(["ipv6_unicast"])
        );
    }

    #[test]
    fn detail_json_preserves_discard_attributes_and_omits_empty() {
        let populated = crate::proto::PeerGroupDefinition {
            discard_path_attributes: vec![4, 8],
            ..Default::default()
        };
        let value =
            serde_json::to_value(json_peer_group_detail("ix-members".to_string(), &populated))
                .unwrap();
        assert_eq!(value["discard_path_attributes"], serde_json::json!([4, 8]));

        let empty = serde_json::to_value(json_peer_group_detail(
            "ix-members".to_string(),
            &crate::proto::PeerGroupDefinition::default(),
        ))
        .unwrap();
        assert!(empty.get("discard_path_attributes").is_none());
    }

    #[tokio::test]
    async fn list_renders_empty() {
        let server = spawn_mock_server(None).await;
        let connection = connect(&server.addr, None).await.unwrap();
        list(connection, true).await.unwrap();
    }

    #[tokio::test]
    async fn set_reads_json_and_sends_definition() {
        // Mutation-red for min_hold_time: removing JSON/proto mapping rejects
        // the input or captures None instead of 30.
        let server = spawn_mock_server(None).await;
        let connection = connect(&server.addr, None).await.unwrap();

        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        write!(
            tmp,
            r#"{{"hold_time":120,"min_hold_time":30,"families":["ipv4_unicast","ipv6_unicast"],"required_families":["ipv6_unicast"],"import_policy_chain":["a"],"add_path_send":true,"add_path_send_max":4}}"#
        )
        .unwrap();
        tmp.flush().unwrap();

        set(connection, "transit", tmp.path().to_str().unwrap(), true)
            .await
            .unwrap();

        let captured = server
            .state
            .last_set_peer_group
            .lock()
            .await
            .clone()
            .unwrap();
        assert_eq!(captured.name, "transit");
        let def = captured.definition.unwrap();
        assert_eq!(def.hold_time, Some(120));
        assert_eq!(def.min_hold_time, Some(30));
        assert_eq!(
            def.families,
            vec!["ipv4_unicast".to_string(), "ipv6_unicast".to_string()]
        );
        assert_eq!(def.required_families, vec!["ipv6_unicast".to_string()]);
        assert_eq!(def.import_policy_chain, vec!["a".to_string()]);
        assert_eq!(def.add_path_send, Some(true));
        assert_eq!(def.add_path_send_max, Some(4));
    }

    #[tokio::test]
    async fn delete_sends_request() {
        let server = spawn_mock_server(None).await;
        let connection = connect(&server.addr, None).await.unwrap();
        delete(connection, "transit", true).await.unwrap();
        let captured = server
            .state
            .last_delete_peer_group
            .lock()
            .await
            .clone()
            .unwrap();
        assert_eq!(captured.name, "transit");
    }

    #[tokio::test]
    async fn attach_scoped_link_local_sends_scoped_request() {
        let server = spawn_mock_server(None).await;
        let connection = connect(&server.addr, None).await.unwrap();
        attach(connection, "fe80::2%eth0", "transit", true)
            .await
            .unwrap();
        let captured = server
            .state
            .last_set_neighbor_peer_group
            .lock()
            .await
            .clone()
            .unwrap();
        assert_eq!(captured.address, "fe80::2%eth0");
        assert_eq!(captured.peer_group, "transit");
    }

    #[tokio::test]
    async fn detach_scoped_link_local_sends_scoped_request() {
        let server = spawn_mock_server(None).await;
        let connection = connect(&server.addr, None).await.unwrap();
        detach(connection, "fe80::2%eth0", true).await.unwrap();
        let captured = server
            .state
            .last_clear_neighbor_peer_group
            .lock()
            .await
            .clone()
            .unwrap();
        assert_eq!(captured.address, "fe80::2%eth0");
    }
}
