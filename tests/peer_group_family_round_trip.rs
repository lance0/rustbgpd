//! `GetPeerGroup` → `SetPeerGroup` round trips must preserve the
//! address-dependent family default of an empty group `families` list.
//!
//! An empty list is not the same as `["ipv4_unicast"]`: the config resolves it
//! to `["ipv4_unicast"]` for IPv4 members and `["ipv4_unicast",
//! "ipv6_unicast"]` for IPv6 members. A read/modify/write that changes only
//! an unrelated field must not collapse that default, and an unchanged write
//! against a config-file group must leave the group document alone.

mod support;

use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use rustbgpd_api::proto;
use tonic::Request;
use tonic::transport::{Channel, Endpoint};

use support::{RetainOnPanic, bound_grpc_addr};

const TOKEN: &str = "peer-group-round-trip-token";
const PRINCIPAL: &str = "rustbgpd://operator/peer-group-round-trip";
const GROUP: &str = "ix-members";
const IPV6_MEMBER: &str = "2001:db8::2";

struct Daemon {
    child: Child,
    dir: RetainOnPanic,
    addr: SocketAddr,
}

impl Daemon {
    fn logs(&self) -> String {
        fs::read_to_string(self.dir.path().join("daemon.log")).unwrap_or_default()
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn private_tempdir() -> tempfile::TempDir {
    let temp = tempfile::tempdir().expect("create temp dir");
    fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700))
        .expect("make temp dir private");
    temp
}

fn write_config(dir: &Path, group_body: &str) -> std::path::PathBuf {
    let runtime = dir.join("runtime");
    fs::create_dir(&runtime).expect("create runtime dir");
    fs::set_permissions(&runtime, fs::Permissions::from_mode(0o700))
        .expect("make runtime dir private");
    let token = dir.join("grpc-token");
    fs::write(&token, format!("{TOKEN}\n")).expect("write test token");
    let config = format!(
        r#"[security.grpc]
enforcement = "tier"

[security.grpc.roles]
"{PRINCIPAL}" = "operator"

[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 0
runtime_state_dir = "{runtime}"

[global.telemetry]
log_format = "json"

[global.telemetry.grpc_tcp]
address = "127.0.0.1:0"
token_file = "{token}"
principal = "{PRINCIPAL}"

[peer_groups.{GROUP}]
{group_body}

[[neighbors]]
address = "{IPV6_MEMBER}"
remote_asn = 65010
peer_group = "{GROUP}"
"#,
        runtime = runtime.display(),
        token = token.display(),
    );
    let path = dir.join("rustbgpd.toml");
    fs::write(&path, config).expect("write daemon config");
    path
}

fn spawn(dir: RetainOnPanic, config: &Path) -> Daemon {
    let log = fs::File::create(dir.path().join("daemon.log")).expect("create daemon log");
    let stderr = log.try_clone().expect("clone daemon log");
    let child = Command::new(env!("CARGO_BIN_EXE_rustbgpd"))
        .arg(config)
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(stderr))
        .spawn()
        .expect("spawn rustbgpd");
    let mut daemon = Daemon {
        child,
        dir,
        addr: SocketAddr::from(([127, 0, 0, 1], 0)),
    };
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        let logs = daemon.logs();
        if let Some(addr) = bound_grpc_addr(&logs) {
            daemon.addr = addr;
            return daemon;
        }
        if let Ok(Some(status)) = daemon.child.try_wait() {
            panic!("rustbgpd exited before serving gRPC: {status}\n{logs}");
        }
        assert!(
            Instant::now() < deadline,
            "rustbgpd never reported its bound gRPC listener\n{logs}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

async fn channel(addr: SocketAddr) -> Channel {
    Endpoint::from_shared(format!("http://{addr}"))
        .expect("loopback endpoint")
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(10))
        .connect()
        .await
        .expect("connect to daemon gRPC")
}

fn request<T>(message: T) -> Request<T> {
    let mut request = Request::new(message);
    request.metadata_mut().insert(
        "authorization",
        format!("Bearer {TOKEN}").parse().expect("bearer metadata"),
    );
    request
}

async fn wait_for_member(
    client: &mut proto::neighbor_service_client::NeighborServiceClient<Channel>,
) -> proto::NeighborState {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let read = client
            .get_neighbor_state(request(proto::GetNeighborStateRequest {
                address: IPV6_MEMBER.to_string(),
                ..Default::default()
            }))
            .await;
        match read {
            Ok(response) => {
                let state = response.into_inner();
                if state.config.is_some() {
                    return state;
                }
            }
            Err(_) if Instant::now() < deadline => {}
            Err(status) => {
                panic!("GetNeighborState never served {IPV6_MEMBER}: {status}")
            }
        }
        assert!(
            Instant::now() < deadline,
            "GetNeighborState never served {IPV6_MEMBER}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn effective_families(state: &proto::NeighborState) -> Vec<String> {
    let mut families = state
        .config
        .as_ref()
        .expect("served neighbor carries its config")
        .families
        .clone();
    families.sort();
    families
}

async fn effective_group(
    client: &mut proto::config_service_client::ConfigServiceClient<Channel>,
) -> toml::Value {
    let response = client
        .get_effective_config(request(proto::GetEffectiveConfigRequest {}))
        .await
        .expect("GetEffectiveConfig")
        .into_inner();
    let document: toml::Value = toml::from_str(&response.toml)
        .unwrap_or_else(|error| panic!("effective config must parse: {error}\n{}", response.toml));
    document
        .get("peer_groups")
        .and_then(|groups| groups.get(GROUP))
        .cloned()
        .unwrap_or_else(|| {
            panic!(
                "effective config has no peer group {GROUP}:\n{}",
                response.toml
            )
        })
}

#[tokio::test]
async fn round_trip_keeps_ipv6_member_address_dependent_families() {
    let dir = private_tempdir();
    let config = write_config(dir.path(), "");
    let daemon = spawn(RetainOnPanic::new(dir), &config);
    let channel = channel(daemon.addr).await;
    let mut neighbors = proto::neighbor_service_client::NeighborServiceClient::new(channel.clone());
    let mut groups = proto::peer_group_service_client::PeerGroupServiceClient::new(channel);

    let before = wait_for_member(&mut neighbors).await;
    assert_eq!(
        effective_families(&before),
        vec!["ipv4_unicast".to_string(), "ipv6_unicast".to_string()],
        "an empty group family list must resolve to both families for an IPv6 member"
    );

    let definition = groups
        .get_peer_group(request(proto::GetPeerGroupRequest {
            name: GROUP.to_string(),
        }))
        .await
        .expect("GetPeerGroup")
        .into_inner()
        .definition
        .expect("stored peer group has a definition");
    let mut changed = definition;
    changed.hold_time = Some(120);

    groups
        .set_peer_group(request(proto::SetPeerGroupRequest {
            name: GROUP.to_string(),
            definition: Some(changed),
        }))
        .await
        .expect("SetPeerGroup changing only hold_time");

    let after = wait_for_member(&mut neighbors).await;
    assert_eq!(
        effective_families(&after),
        vec!["ipv4_unicast".to_string(), "ipv6_unicast".to_string()],
        "a Get/Set round trip that changes only hold_time must not collapse the \
         address-dependent family default of the IPv6 member\n{}",
        daemon.logs()
    );
}

#[tokio::test]
async fn unchanged_round_trip_preserves_config_file_group() {
    let dir = private_tempdir();
    let config = write_config(dir.path(), "disable_ipv4_unicast = true");
    let daemon = spawn(RetainOnPanic::new(dir), &config);
    let channel = channel(daemon.addr).await;
    let mut neighbors = proto::neighbor_service_client::NeighborServiceClient::new(channel.clone());
    let mut groups = proto::peer_group_service_client::PeerGroupServiceClient::new(channel.clone());
    let mut configs = proto::config_service_client::ConfigServiceClient::new(channel);

    let _ = wait_for_member(&mut neighbors).await;
    let before = effective_group(&mut configs).await;
    assert_eq!(
        before["disable_ipv4_unicast"].as_bool(),
        Some(true),
        "fixture group must keep its config-file disable_ipv4_unicast: {before:?}"
    );

    let definition = groups
        .get_peer_group(request(proto::GetPeerGroupRequest {
            name: GROUP.to_string(),
        }))
        .await
        .expect("GetPeerGroup")
        .into_inner()
        .definition
        .expect("stored peer group has a definition");
    groups
        .set_peer_group(request(proto::SetPeerGroupRequest {
            name: GROUP.to_string(),
            definition: Some(definition),
        }))
        .await
        .expect("an unchanged SetPeerGroup must be a no-op for a config-file group");

    let after = effective_group(&mut configs).await;
    assert_eq!(
        after, before,
        "an unchanged Get/Set round trip must leave the raw group config intact"
    );
    let member = wait_for_member(&mut neighbors).await;
    assert!(
        effective_families(&member)
            .iter()
            .any(|family| family == "ipv6_unicast"),
        "the IPv6 member must keep its IPv6 family after the unchanged round trip\n{}",
        daemon.logs()
    );
}
