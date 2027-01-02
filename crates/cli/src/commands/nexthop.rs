//! `rbgp nexthop` — next-hop tracker and recursive-resolver state.

use std::collections::HashSet;

use crate::commands::config::format_unix_utc;
use crate::commands::rib::check_page_token;
use crate::connection::{Connection, read_rpc};
use crate::error::CliError;
use crate::output::{self, outln};
use crate::proto::ListNextHopsRequest;

/// List next-hop entries, following every page until the daemon ends the walk.
pub async fn list(
    connection: Connection,
    address: Option<&str>,
    unreachable: bool,
    json: bool,
) -> Result<(), CliError> {
    let mut client = connection.rib_listing_client();
    let mut request = ListNextHopsRequest {
        address: address.unwrap_or_default().to_string(),
        unreachable,
        page_token: String::new(),
    };
    let mut seen_tokens = HashSet::new();
    let mut result = crate::proto::ListNextHopsResponse::default();
    loop {
        let page = read_rpc("ListNextHops", client.list_next_hops(request.clone()))
            .await?
            .into_inner();
        check_page_token(&mut seen_tokens, &page.next_page_token)?;
        result.tracking_enabled = page.tracking_enabled;
        result.entries.extend(page.entries);
        if page.next_page_token.is_empty() {
            break;
        }
        request.page_token = page.next_page_token;
    }
    if json {
        return output::print_json_pretty(&result);
    }
    if !result.tracking_enabled {
        outln!("Next-hop tracking: disabled (recursive resolver entries still listed)")?;
    }
    if result.entries.is_empty() {
        outln!("No matching next hops")?;
    }
    for entry in &result.entries {
        let number = |value: Option<u32>| value.map_or_else(|| "-".into(), |n| n.to_string());
        let table_id = number(entry.table_id);
        let metric = number(entry.metric);
        let changed = match entry.changed_at {
            0 => "-".into(),
            at => format_unix_utc(at).unwrap_or_else(|| at.to_string()),
        };
        outln!(
            "address={} table_id={table_id} state={} reason={} via=[{}] metric={metric} changed_at={changed} routes={}",
            entry.address,
            entry.state,
            entry.reason,
            entry.via.join(","),
            entry.routes
        )?;
        if !entry.prefixes.is_empty() {
            outln!("  prefixes: {}", entry.prefixes.join(" "))?;
        }
    }
    Ok(())
}
