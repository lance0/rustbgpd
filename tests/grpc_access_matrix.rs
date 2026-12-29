//! Every inventoried RPC, called with an empty request as each kind of caller
//! on each kind of listener of a running daemon. The published inventory says
//! who may call what, so this also catches a listener or service that is
//! served without the authorization layer, and a mutating method whose audit
//! record says nothing about the request.

use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use bytes::Buf as _;
use rustbgpd_api::proto;
use tonic::codec::{Codec, DecodeBuf, Decoder, EncodeBuf, Encoder};
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Endpoint, Identity};
use tonic::{Code, Request, Status};

mod support;

const INVENTORY: &str = include_str!("../docs/reference/grpc-method-inventory.json");
const TOKEN: &str = "access-matrix-token";
const SHUTDOWN: &str = "/rustbgpd.v1.ControlService/Shutdown";
/// Neither served nor inventoried, so treated as `operator_only`.
const UNKNOWN: [&str; 3] = [
    "/grpc.health.v1.Health/Check",
    "/grpc.reflection.v1.ServerReflection/ServerReflectionInfo",
    "/rustbgpd.v1.RibService/NoSuchMethod",
];
/// A removed method: every mapped caller learns that it is gone.
const RETIRED: &str = "/rustbgpd.v1.RibService/ListVpnRoutes";

/// Sends empty messages and ignores the content of replies.
#[derive(Default)]
struct Empty;

impl Codec for Empty {
    type Encode = ();
    type Decode = ();
    type Encoder = Self;
    type Decoder = Self;
    fn encoder(&mut self) -> Self {
        Self
    }
    fn decoder(&mut self) -> Self {
        Self
    }
}

impl Encoder for Empty {
    type Item = ();
    type Error = Status;
    fn encode(&mut self, (): (), _: &mut EncodeBuf<'_>) -> Result<(), Status> {
        Ok(())
    }
}

impl Decoder for Empty {
    type Item = ();
    type Error = Status;
    fn decode(&mut self, buffer: &mut DecodeBuf<'_>) -> Result<Option<()>, Status> {
        buffer.advance(buffer.remaining());
        Ok(Some(()))
    }
}

struct Daemon {
    child: Child,
    dir: support::RetainOnPanic,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Daemon {
    fn start(listeners: impl FnOnce(&Path) -> String) -> Self {
        let dir = support::RetainOnPanic::new(support::private_tempdir());
        let root = dir.path();
        let config = root.join("config.toml");
        fs::write(
            &config,
            format!(
                "[global]\nasn = 65001\nrouter_id = \"127.0.0.1\"\nlisten_port = 0\n\
                 listen_addresses = [\"127.0.0.1\"]\nruntime_state_dir = {:?}\n\
                 [global.telemetry]\nlog_format = \"json\"\n{}",
                root.join("state"),
                listeners(root)
            ),
        )
        .unwrap();
        let output = |name| Stdio::from(fs::File::create(root.join(name)).unwrap());
        let child = Command::new(env!("CARGO_BIN_EXE_rustbgpd"))
            .arg(&config)
            .stdout(output("log"))
            .stderr(output("stderr"))
            .spawn()
            .unwrap();
        Self { child, dir }
    }

    async fn tcp_addr(&mut self) -> String {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let log = fs::read_to_string(self.dir.path().join("log")).unwrap();
            if let Some(addr) = support::bound_grpc_addr(&log) {
                return addr.to_string();
            }
            let stderr = fs::read_to_string(self.dir.path().join("stderr")).unwrap();
            assert!(self.child.try_wait().unwrap().is_none(), "{stderr}\n{log}");
            assert!(Instant::now() < deadline, "no gRPC listener: {log}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    async fn socket(&mut self) -> Channel {
        let path = self.dir.path().join("state/grpc.sock");
        support::wait_until_grpc_socket_accepts(&path, &mut self.child);
        let endpoint = Endpoint::from_shared(format!("unix://{}", path.display())).unwrap();
        endpoint.connect().await.unwrap()
    }
}

/// One kind of caller: the highest tier its role and its listener allow, as
/// indexes into the inventory's tier order.
struct Caller {
    name: &'static str,
    channel: Channel,
    token: Option<&'static str>,
    role: Option<usize>,
    cap: usize,
    /// gNMI is served on the socket and over mTLS only.
    gnmi: bool,
}

fn methods() -> Vec<(String, usize)> {
    let inventory: serde_json::Value = serde_json::from_str(INVENTORY).unwrap();
    let mut methods: Vec<_> = inventory["methods"]
        .as_array()
        .unwrap()
        .iter()
        .map(|method| {
            let tier = match method["tier"].as_str().unwrap() {
                "read" => 0,
                "sensitive_read" => 1,
                "mutating" => 2,
                "operator_only" => 3,
                other => panic!("unknown tier {other}"),
            };
            (method["path"].as_str().unwrap().to_string(), tier)
        })
        .collect();
    assert_eq!(inventory["method_count"], methods.len());
    methods.extend(UNKNOWN.map(|path| (path.to_string(), 3)));
    methods.push((RETIRED.to_string(), 0));
    methods
}

async fn call(caller: &Caller, path: &str) -> Status {
    let mut client = tonic::client::Grpc::new(caller.channel.clone());
    let mut request = Request::new(tokio_stream::once(()));
    if let Some(token) = caller.token {
        let value = format!("Bearer {token}").parse().unwrap();
        request.metadata_mut().insert("authorization", value);
    }
    let path = path.parse().unwrap();
    // Response headers are enough: a watch may never send a message.
    let reply = tokio::time::timeout(Duration::from_secs(30), async {
        client.ready().await.unwrap();
        client.streaming(request, path, Empty).await
    });
    match reply.await.expect("the daemon answers every call") {
        Ok(_) => Status::ok(""),
        Err(status) => status,
    }
}

/// Call everything as `caller` and return each answer that differs from the
/// inventory. `Shutdown` is left out where the caller is allowed to use it.
async fn differences(caller: &Caller) -> Vec<String> {
    let mut wrong = Vec::new();
    for (path, tier) in methods() {
        let refusal = if caller.token.is_some_and(|token| token != TOKEN) {
            Some((Code::Unauthenticated, ""))
        } else if tier > caller.cap {
            Some((Code::PermissionDenied, "listener max_tier"))
        } else {
            match caller.role {
                None => Some((Code::PermissionDenied, "has no [security.grpc.roles] entry")),
                Some(role) if tier > role => Some((Code::PermissionDenied, "has role")),
                Some(_) => None,
            }
        };
        if refusal.is_none() && path == SHUTDOWN {
            continue;
        }
        let status = call(caller, &path).await;
        let as_documented = if let Some((code, text)) = refusal {
            status.code() == code && status.message().contains(text)
        } else {
            let served = path != RETIRED
                && !UNKNOWN.contains(&path.as_str())
                && (caller.gnmi || !path.starts_with("/gnmi."));
            (status.code() != Code::Unimplemented) == served
                && !matches!(
                    status.code(),
                    Code::PermissionDenied
                        | Code::Unauthenticated
                        | Code::Unavailable
                        | Code::Unknown
                )
        };
        if !as_documented {
            wrong.push(format!(
                "{} {path}: expected {refusal:?}, got {status:?}",
                caller.name
            ));
        }
    }
    wrong
}

/// Every handled call's path and request summary in the log, in log order.
fn handled_summaries(log: &str) -> Vec<(String, Option<String>)> {
    log.lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter(|line| line["target"] == "grpc_authz")
        .filter_map(|line| {
            let field = |name: &str| line["fields"][name].as_str().map(str::to_owned);
            field("result")?.strip_prefix("handler_")?;
            Some((field("path")?, field("request_summary")))
        })
        .collect()
}

/// Check actual decision records, not the message text or log level.
fn assert_audit_json_selectors(logs: [&str; 2]) {
    let inventory: serde_json::Value =
        serde_json::from_str(include_str!("../docs/reference/v1-stable-surface.json")).unwrap();
    let audit = &inventory["audit_decisions"];
    let mut tiers = std::collections::BTreeSet::new();
    let mut results = std::collections::BTreeSet::new();
    for line in logs.into_iter().flat_map(str::lines) {
        let Ok(row) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        if row["target"] == audit["target"] && row["fields"]["path"].is_string() {
            tiers.insert(row["fields"]["tier"].as_str().unwrap().to_owned());
            let result = row["fields"]["result"].as_str().unwrap();
            if matches!(
                result,
                "authn_failed" | "listener_tier_denied" | "principal_unmapped" | "role_tier_denied"
            ) {
                assert_eq!(row["fields"]["request_summary"], "", "{result}");
            }
            results.insert(result.to_owned());
        }
    }
    let listed = |key: &str| -> std::collections::BTreeSet<String> {
        audit[key]
            .as_array()
            .unwrap()
            .iter()
            .map(|value| value.as_str().unwrap().to_owned())
            .collect()
    };
    assert_eq!(
        tiers,
        listed("fields.tier"),
        "fields.tier values must equal the inventory in both directions"
    );
    // The classifier test covers the full vocabulary, including gRPC codes
    // that these calls never produce. Keep the live successes and denials.
    assert!(results.is_subset(&listed("fields.result")), "{results:?}");
    for result in [
        "authn_failed",
        "listener_tier_denied",
        "principal_unmapped",
        "role_tier_denied",
        "handler_ok",
        "handler_invalid_argument",
        "handler_failed_precondition",
        "handler_not_found",
        "handler_unimplemented",
    ] {
        assert!(
            results.contains(result),
            "missing live audit result {result}"
        );
    }
}

/// Change the configuration once per service that saves it, as two callers,
/// and return who the history names, newest first.
async fn saved_changes(operator: Channel, automation: Channel) -> Vec<Option<String>> {
    use proto::config_service_client::ConfigServiceClient;
    use proto::neighbor_service_client::NeighborServiceClient;
    use proto::peer_group_service_client::PeerGroupServiceClient;
    use proto::policy_service_client::PolicyServiceClient;

    PolicyServiceClient::new(operator.clone())
        .set_neighbor_set(proto::SetNeighborSetRequest {
            name: "edge".into(),
            definition: Some(proto::NeighborSetDefinition {
                remote_asns: vec![65010],
                ..Default::default()
            }),
        })
        .await
        .unwrap();
    PeerGroupServiceClient::new(operator.clone())
        .set_peer_group(proto::SetPeerGroupRequest {
            name: "members".into(),
            definition: Some(proto::PeerGroupDefinition::default()),
        })
        .await
        .unwrap();
    NeighborServiceClient::new(automation)
        .add_neighbor(proto::AddNeighborRequest {
            intent: Some(proto::NeighborCreateIntent {
                config: Some(proto::NeighborConfig {
                    address: "127.0.0.10".into(),
                    remote_asn: 65010,
                    ..Default::default()
                }),
                override_mask: Some(Default::default()),
            }),
        })
        .await
        .unwrap();
    let history = ConfigServiceClient::new(operator)
        .list_config_history(proto::ListConfigHistoryRequest {})
        .await
        .unwrap()
        .into_inner();
    history
        .entries
        .into_iter()
        .map(|row| row.principal)
        .collect()
}

#[tokio::test]
async fn every_rpc_answers_each_caller_as_the_inventory_says() {
    let mut open = Daemon::start(|root| {
        let certs = root.join("certs");
        let generated = Command::new("bash")
            .arg(
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("tests/interop/scripts/gen-m44-certs.sh"),
            )
            .env("RUSTBGPD_MTLS_CERT_DIR", &certs)
            .output()
            .unwrap();
        assert!(generated.status.success(), "{generated:?}");
        format!(
            "[global.telemetry.grpc_tcp]\naddress = \"127.0.0.1:0\"\n\
             tls_cert_file = {:?}\ntls_key_file = {:?}\ntls_client_ca_file = {:?}\n\
             [security.grpc.roles]\n\"rustbgpd://observer/ci\" = \"observer\"\n\
             \"rustbgpd://automation/ci\" = \"automation\"\n\
             \"rustbgpd://operator/ci\" = \"operator\"\n",
            certs.join("server.pem"),
            certs.join("server.key"),
            certs.join("ca.pem")
        )
    });
    let mut limited = Daemon::start(|root| {
        let token = root.join("token");
        fs::write(&token, TOKEN).unwrap();
        format!(
            "[global.telemetry.grpc_uds]\nmode = 0o660\nprincipal = \"shared\"\n\
             [global.telemetry.grpc_tcp]\naddress = \"127.0.0.1:0\"\ntoken_file = {token:?}\n\
             principal = \"remote\"\nmax_tier = \"sensitive_read\"\n\
             [security.grpc.roles]\nshared = \"automation\"\nremote = \"operator\"\n"
        )
    });

    let mut callers = Vec::new();
    let mut by_name = HashMap::new();
    let addr = open.tcp_addr().await;
    let certs = open.dir.path().join("certs");
    let read = |name: String| fs::read(certs.join(name)).unwrap();
    for (name, role) in [
        ("observer", Some(1)),
        ("automation", Some(2)),
        ("operator", Some(3)),
        ("intruder", None),
    ] {
        let tls = ClientTlsConfig::new()
            .ca_certificate(Certificate::from_pem(read("ca.pem".into())))
            .identity(Identity::from_pem(
                read(format!("{name}.pem")),
                read(format!("{name}.key")),
            ))
            .domain_name("rustbgpd.local");
        let endpoint = Endpoint::from_shared(format!("https://{addr}")).unwrap();
        let channel = endpoint.tls_config(tls).unwrap().connect().await.unwrap();
        by_name.insert(name, channel.clone());
        callers.push((name, channel, None, role, 3, true));
    }
    let endpoint = Endpoint::from_shared(format!("http://{}", limited.tcp_addr().await)).unwrap();
    let tcp = endpoint.connect().await.unwrap();
    let shared = limited.socket().await;
    callers.extend([
        ("shared socket", shared, None, Some(2), 3, true),
        ("token", tcp.clone(), Some(TOKEN), Some(3), 1, false),
        ("wrong token", tcp, Some("wrong"), Some(3), 1, false),
        (
            "default socket",
            open.socket().await,
            None,
            Some(3),
            3,
            true,
        ),
    ]);

    let mut wrong = Vec::new();
    for (name, channel, token, role, cap, gnmi) in callers {
        let caller = Caller {
            name,
            channel,
            token,
            role,
            cap,
            gnmi,
        };
        wrong.extend(differences(&caller).await);
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    for daemon in [&mut open, &mut limited] {
        assert!(daemon.child.try_wait().unwrap().is_none(), "daemon exited");
    }

    let operator = by_name["operator"].clone();
    let recorded = saved_changes(operator.clone(), by_name["automation"].clone()).await;
    let expected =
        ["automation", "operator", "operator"].map(|role| format!("rustbgpd://{role}/ci"));
    assert_eq!(recorded[..3], expected.map(Some));
    assert_eq!(recorded[3].as_deref(), Some(""), "the start has no caller");

    // The last call, so that the log is complete once the daemon has exited.
    let caller = Caller {
        name: "operator",
        channel: operator,
        token: None,
        role: Some(3),
        cap: 3,
        gnmi: true,
    };
    let _ = call(&caller, SHUTDOWN).await;
    let deadline = Instant::now() + Duration::from_secs(30);
    while open.child.try_wait().unwrap().is_none() {
        assert!(Instant::now() < deadline, "the daemon did not shut down");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let mutating: std::collections::BTreeSet<String> = methods()
        .into_iter()
        .filter(|(path, tier)| *tier >= 2 && !UNKNOWN.contains(&path.as_str()))
        .map(|(path, _)| path)
        .collect();
    let log = fs::read_to_string(open.dir.path().join("log")).unwrap();
    let limited_log = fs::read_to_string(limited.dir.path().join("log")).unwrap();
    assert_audit_json_selectors([&log, &limited_log]);
    let mut seen = std::collections::BTreeSet::new();
    let mut unnamed = std::collections::BTreeSet::new();
    for (path, summary) in handled_summaries(&log) {
        if !mutating.contains(&path) {
            continue;
        }
        seen.insert(path.clone());
        if summary.is_none_or(|summary| summary.is_empty()) {
            unnamed.insert(path);
        }
    }
    unnamed.extend(mutating.difference(&seen).cloned());
    let unnamed: Vec<_> = unnamed.into_iter().collect();
    assert!(
        unnamed.is_empty(),
        "mutating calls whose audit record has no request_summary: {unnamed:#?}"
    );
}
