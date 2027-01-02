//! Configured BMP collector status.

use std::fmt::Write as _;

use serde::Serialize;

use crate::connection::{Connection, read_rpc};
use crate::error::CliError;
use crate::output;
use crate::proto::bmp_service_client::BmpServiceClient;
use crate::proto::{ListBmpCollectorsRequest, ListBmpCollectorsResponse};

#[derive(Debug, Serialize)]
struct JsonCollector<'a> {
    address: &'a str,
    connected: bool,
    /// Null while connected and before the first failure.
    last_error: Option<&'a str>,
}

fn render_human(response: &ListBmpCollectorsResponse) -> String {
    let mut rendered = String::new();
    if response.collectors.is_empty() {
        rendered.push_str("BMP collectors: none\n");
    } else {
        writeln!(rendered, "{:<45} State", "Address").unwrap();
        for collector in &response.collectors {
            writeln!(
                rendered,
                "{:<45} {}",
                collector.address,
                if collector.connected {
                    "connected"
                } else {
                    "disconnected"
                }
            )
            .unwrap();
            if let Some(last_error) = &collector.last_error {
                writeln!(rendered, "  Last error: {last_error}").unwrap();
            }
        }
    }
    rendered
}

fn collectors_json(response: &ListBmpCollectorsResponse) -> serde_json::Value {
    let rows: Vec<_> = response
        .collectors
        .iter()
        .map(|collector| JsonCollector {
            address: &collector.address,
            connected: collector.connected,
            last_error: collector.last_error.as_deref(),
        })
        .collect();
    serde_json::json!({ "collectors": rows })
}

pub async fn list(connection: Connection, json: bool) -> Result<(), CliError> {
    let mut client =
        BmpServiceClient::with_interceptor(connection.channel(), connection.interceptor());
    let response = read_rpc(
        "ListCollectors",
        client.list_collectors(ListBmpCollectorsRequest {}),
    )
    .await?
    .into_inner();
    if json {
        output::print_json_pretty(&collectors_json(&response))?;
    } else {
        output::print_text(&render_human(&response))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::BmpCollectorState;

    #[test]
    fn human_output_prints_state_and_last_error() {
        let response = ListBmpCollectorsResponse {
            collectors: vec![
                BmpCollectorState {
                    address: "192.0.2.10:11019".into(),
                    connected: true,
                    last_error: None,
                },
                BmpCollectorState {
                    address: "192.0.2.11:11019".into(),
                    connected: false,
                    last_error: Some("Connection refused (os error 111)".into()),
                },
            ],
        };
        let rendered = render_human(&response);
        assert!(rendered.contains("192.0.2.10:11019"), "{rendered}");
        assert!(rendered.contains("connected"), "{rendered}");
        assert!(rendered.contains("disconnected"), "{rendered}");
        assert!(
            rendered.contains("  Last error: Connection refused (os error 111)"),
            "{rendered}"
        );
        assert_eq!(
            render_human(&ListBmpCollectorsResponse::default()),
            "BMP collectors: none\n"
        );
    }

    #[tokio::test]
    async fn run_lists_collectors_from_daemon() {
        use std::sync::atomic::Ordering;

        use crate::connection::connect;

        let server = crate::test_support::spawn_mock_server(None).await;
        *server.state.bmp_collectors.lock().await = vec![rustbgpd_api::proto::BmpCollectorState {
            address: "192.0.2.10:11019".into(),
            connected: false,
            last_error: Some("connection refused".into()),
        }];
        let connection = connect(&server.addr, None).await.unwrap();
        list(connection, true).await.unwrap();
        assert_eq!(server.state.bmp_calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn json_output_projects_collector_rows() {
        let response = ListBmpCollectorsResponse {
            collectors: vec![
                BmpCollectorState {
                    address: "192.0.2.10:11019".into(),
                    connected: true,
                    last_error: None,
                },
                BmpCollectorState {
                    address: "192.0.2.11:11019".into(),
                    connected: false,
                    last_error: Some("timed out".into()),
                },
            ],
        };
        assert_eq!(
            collectors_json(&response),
            serde_json::json!({
                "collectors": [
                    {"address": "192.0.2.10:11019", "connected": true, "last_error": null},
                    {"address": "192.0.2.11:11019", "connected": false, "last_error": "timed out"}
                ]
            })
        );
    }
}
