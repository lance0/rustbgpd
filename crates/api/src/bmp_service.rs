//! Read-only BMP collector connection diagnostics.

use std::sync::Arc;

use tonic::{Request, Response, Status};

use crate::proto::bmp_service_server::BmpService as BmpServiceTrait;
use crate::proto::{BmpCollectorState, ListBmpCollectorsRequest, ListBmpCollectorsResponse};

/// One configured BMP collector as exposed by `ListCollectors`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BmpCollectorStatus {
    /// Configured collector socket address in canonical form.
    pub address: String,
    /// Whether the daemon has an established connection to the collector.
    pub connected: bool,
    /// Why the last attempt failed or the last connection ended.
    pub last_error: Option<String>,
}

/// Synchronous daemon-owned reader for the current collector status list.
pub type BmpCollectorSnapshotFn = Arc<dyn Fn() -> Vec<BmpCollectorStatus> + Send + Sync>;

/// BMP diagnostic service backed by the manager's shared collector snapshot.
#[derive(Clone)]
pub struct BmpService {
    snapshot: BmpCollectorSnapshotFn,
}

impl BmpService {
    /// Construct the service from the daemon's collector status reader.
    #[must_use]
    pub fn new(snapshot: BmpCollectorSnapshotFn) -> Self {
        Self { snapshot }
    }
}

#[tonic::async_trait]
impl BmpServiceTrait for BmpService {
    async fn list_collectors(
        &self,
        _request: Request<ListBmpCollectorsRequest>,
    ) -> Result<Response<ListBmpCollectorsResponse>, Status> {
        let collectors = (self.snapshot)()
            .into_iter()
            .map(|row| BmpCollectorState {
                address: row.address,
                connected: row.connected,
                last_error: row.last_error,
            })
            .collect();
        Ok(Response::new(ListBmpCollectorsResponse { collectors }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn list_collectors_projects_state_and_last_error() {
        let snapshot: BmpCollectorSnapshotFn = Arc::new(|| {
            vec![
                BmpCollectorStatus {
                    address: "192.0.2.10:11019".into(),
                    connected: true,
                    last_error: None,
                },
                BmpCollectorStatus {
                    address: "192.0.2.11:11019".into(),
                    connected: false,
                    last_error: Some("Connection refused (os error 111)".into()),
                },
            ]
        });
        let response = BmpService::new(snapshot)
            .list_collectors(Request::new(ListBmpCollectorsRequest {}))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            response.collectors,
            vec![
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
            ]
        );
    }
}
