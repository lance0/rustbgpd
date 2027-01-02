//! gRPC `VrfService` — alpha read-only status for configured `[[vrfs]]`.
//!
//! The daemon owns VRF device, table, SID and route state; this service only
//! returns the row snapshot its provider builds. With nothing configured the
//! provider returns an empty list, so the RPC stays an empty read.

use std::sync::Arc;

use tonic::{Request, Response, Status};

use crate::proto;

/// Read-side hook for configured VRF status rows.
pub type VrfStateProvider = Arc<dyn Fn() -> Vec<proto::VrfState> + Send + Sync + 'static>;

/// Read-only VRF status service backed by the daemon's snapshot provider.
pub struct VrfService {
    provider: VrfStateProvider,
}

impl VrfService {
    /// Construct a service over the daemon's VRF status provider.
    #[must_use]
    pub fn new(provider: VrfStateProvider) -> Self {
        Self { provider }
    }
}

#[tonic::async_trait]
impl proto::vrf_service_server::VrfService for VrfService {
    async fn list_vrfs(
        &self,
        _request: Request<proto::ListVrfsRequest>,
    ) -> Result<Response<proto::ListVrfsResponse>, Status> {
        let vrfs = (self.provider)();
        Ok(Response::new(proto::ListVrfsResponse { vrfs }))
    }
}

#[cfg(test)]
mod tests {
    use super::{VrfService, VrfStateProvider};
    use crate::proto;
    use crate::proto::vrf_service_server::VrfService as _;
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use tonic::Request;

    fn row(name: &str, ready: bool) -> proto::VrfState {
        proto::VrfState {
            name: name.to_string(),
            table_id: 1001,
            rd: "65000:100".to_string(),
            sids: vec!["fd00:1::1001".to_string()],
            ready,
            reason: if ready {
                String::new()
            } else {
                "VRF device is down".to_string()
            },
            announced_routes: 3,
            imported_routes: 4,
            installed_routes: 2,
            waiting_routes: 1,
            rejected_routes: 1,
            waiting_reasons: BTreeMap::from([("sid_unreachable".to_string(), 1)]),
            rejected_reasons: BTreeMap::from([("missing_prefix_sid".to_string(), 1)]),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn list_vrfs_returns_provider_rows_in_order() {
        let provider: VrfStateProvider = Arc::new(|| vec![row("red", true), row("blue", false)]);
        let service = VrfService::new(provider);
        let response = service
            .list_vrfs(Request::new(proto::ListVrfsRequest {}))
            .await
            .expect("list_vrfs succeeds")
            .into_inner();
        assert_eq!(response.vrfs, vec![row("red", true), row("blue", false)]);
    }

    #[tokio::test]
    async fn list_vrfs_returns_empty_without_configured_vrfs() {
        let provider: VrfStateProvider = Arc::new(Vec::new);
        let service = VrfService::new(provider);
        let response = service
            .list_vrfs(Request::new(proto::ListVrfsRequest {}))
            .await
            .expect("list_vrfs succeeds")
            .into_inner();
        assert_eq!(response.vrfs, []);
    }
}
