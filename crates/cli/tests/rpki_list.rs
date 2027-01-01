//! Real CLI output, paging and error contracts for `rbgp rpki list`.
use std::sync::Arc;

use rustbgpd_api::proto::{
    self,
    rpki_service_server::{RpkiService, RpkiServiceServer},
};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::{Request, Response, Status};

#[derive(Clone, Default)]
struct Backend {
    requests: Arc<Mutex<Vec<proto::ListVrpsRequest>>>,
}

#[tonic::async_trait]
impl RpkiService for Backend {
    async fn list_caches(
        &self,
        _: Request<proto::ListRpkiCachesRequest>,
    ) -> Result<Response<proto::ListRpkiCachesResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }

    async fn validate_route_origin(
        &self,
        _: Request<proto::ValidateRouteOriginRequest>,
    ) -> Result<Response<proto::ValidateRouteOriginResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }

    async fn lookup_aspa(
        &self,
        _: Request<proto::LookupAspaRequest>,
    ) -> Result<Response<proto::LookupAspaResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }

    async fn verify_as_path(
        &self,
        _: Request<proto::VerifyAsPathRequest>,
    ) -> Result<Response<proto::VerifyAsPathResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }

    async fn list_vrps(
        &self,
        request: Request<proto::ListVrpsRequest>,
    ) -> Result<Response<proto::ListVrpsResponse>, Status> {
        let request = request.into_inner();
        self.requests.lock().await.push(request.clone());
        if request.origin_asn == Some(9) {
            return Err(Status::aborted(
                "VRP table changed during pagination; restart with an empty page_token",
            ));
        }
        if request.origin_asn == Some(7) {
            return Ok(Response::new(proto::ListVrpsResponse::default()));
        }
        let (vrps, next_page_token) = if request.page_token.is_empty() {
            (
                vec![proto::ListedVrp {
                    prefix: "10.0.0.0".to_string(),
                    prefix_length: 8,
                    max_length: 24,
                    origin_asn: 0,
                }],
                "next-page",
            )
        } else if request.page_token == "next-page" {
            (
                vec![proto::ListedVrp {
                    prefix: "2001:db8::".to_string(),
                    prefix_length: 32,
                    max_length: 48,
                    origin_asn: 64_496,
                }],
                "",
            )
        } else {
            return Err(Status::invalid_argument("unexpected page_token"));
        };
        Ok(Response::new(proto::ListVrpsResponse {
            vrps,
            next_page_token: next_page_token.to_string(),
        }))
    }
}

async fn run(address: &str, args: &[&str]) -> std::process::Output {
    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        tokio::process::Command::new(env!("CARGO_BIN_EXE_rbgp"))
            .args(["--addr", address])
            .args(args)
            .kill_on_drop(true)
            .output(),
    )
    .await
    .expect("CLI response deadline")
    .expect("launch rbgp")
}

async fn serve(
    backend: Backend,
) -> (
    String,
    tokio::task::JoinHandle<Result<(), tonic::transport::Error>>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(
        tonic::transport::Server::builder()
            .add_service(RpkiServiceServer::new(backend))
            .serve_with_incoming(TcpListenerStream::new(listener)),
    );
    (address, server)
}

#[tokio::test]
async fn list_real_cli_walks_pages_with_filters_and_prints_exact_text_and_json() {
    let backend = Backend::default();
    let requests = Arc::clone(&backend.requests);
    let (address, server) = serve(backend).await;

    let text = run(
        &address,
        &[
            "rpki",
            "list",
            "192.0.2.129/24",
            "--below",
            "--origin-asn",
            "0",
        ],
    )
    .await;
    assert!(
        text.status.success(),
        "{}",
        String::from_utf8_lossy(&text.stderr)
    );
    assert_eq!(
        String::from_utf8(text.stdout).unwrap(),
        concat!(
            "Prefix                                       MaxLength   Origin ASN\n",
            "10.0.0.0/8                                          24            0\n",
            "2001:db8::/32                                       48        64496\n",
        )
    );
    {
        let requests = requests.lock().await;
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0].prefix, "192.0.2.129");
        assert_eq!(requests[0].prefix_length, Some(24));
        assert!(requests[0].below);
        assert_eq!(requests[0].origin_asn, Some(0));
        assert_eq!(requests[0].page_size, 1000);
        assert_eq!(requests[0].page_token, "");
        assert_eq!(requests[1].prefix, "192.0.2.129");
        assert_eq!(requests[1].prefix_length, Some(24));
        assert!(requests[1].below);
        assert_eq!(requests[1].origin_asn, Some(0));
        assert_eq!(requests[1].page_token, "next-page");
    }

    let json = run(&address, &["--json", "rpki", "list"]).await;
    assert!(
        json.status.success(),
        "{}",
        String::from_utf8_lossy(&json.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&json.stdout).unwrap(),
        serde_json::json!({"vrps":[
            {"prefix":"10.0.0.0/8","max_length":24,"origin_asn":0},
            {"prefix":"2001:db8::/32","max_length":48,"origin_asn":64496}
        ]})
    );
    {
        let requests = requests.lock().await;
        assert_eq!(requests.len(), 4);
        assert_eq!(requests[2].prefix, "");
        assert_eq!(requests[2].prefix_length, None);
        assert!(!requests[2].below);
        assert_eq!(requests[2].origin_asn, None);
    }

    let empty = run(&address, &["--json", "rpki", "list", "--origin-asn", "7"]).await;
    assert!(empty.status.success());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&empty.stdout).unwrap(),
        serde_json::json!({"vrps": []})
    );
    let empty_text = run(&address, &["rpki", "list", "--origin-asn", "7"]).await;
    assert_eq!(
        String::from_utf8(empty_text.stdout).unwrap(),
        "VRPs: none\n"
    );

    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn list_cli_reports_table_change_and_usage_errors() {
    let backend = Backend::default();
    let (address, server) = serve(backend).await;
    let aborted = run(&address, &["rpki", "list", "--origin-asn", "9"]).await;
    assert_eq!(aborted.status.code(), Some(1));
    assert_eq!(aborted.stdout.len(), 0);
    let stderr = String::from_utf8_lossy(&aborted.stderr);
    assert!(
        stderr.contains("VRP table changed during the list; start again"),
        "{stderr}"
    );

    let usage = run("http://127.0.0.1:0", &["rpki", "list", "--below"]).await;
    assert_eq!(usage.status.code(), Some(64));
    assert_eq!(usage.stdout.len(), 0);
    server.abort();
    let _ = server.await;
}
