"""Reload-matrix rows for global, telemetry, gRPC, security, admission and FlowSpec."""

from core import Case
TCP_PRINCIPAL = "rustbgpd://operator/tcp"
OTHER_PRINCIPAL = "rustbgpd://operator/other"
CERT = "-----BEGIN CERTIFICATE-----\nMIIBkDCCATegAwIBAgIUWBew9zSvvaMDf6NTvWkDQhnqZMowCgYIKoZIzj0EAwIw\nHTEbMBkGA1UEAwwSY2hlY2stb25seS5pbnZhbGlkMCAXDTI2MDkwNjIwNDczMVoY\nDzIxMjYwODEzMjA0NzMxWjAdMRswGQYDVQQDDBJjaGVjay1vbmx5LmludmFsaWQw\nWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQXpxOPohjjciNp9QoIOBbMOcfcvfG8\nHSDVxnJSAh7pMGExMb0MC8eZFIGxIzruHB5P4ngSmaL12b53Ulf8LzP2o1MwUTAd\nBgNVHQ4EFgQUs8OQThYHP98r+3/s2vLfUNDj1TEwHwYDVR0jBBgwFoAUs8OQThYH\nP98r+3/s2vLfUNDj1TEwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNHADBE\nAiBArx1qm8xKbxXK30JD2jdvMVo+XFwWGNDNzwYCRfb60QIgH3Q55VHUZXHwgysl\nYBFeoacrRlcf4t7VyeI4yAEG1q0=\n-----END CERTIFICATE-----\n"
KEY = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgkjGF+oW40C122VHs\ndnnXYQmOuXKiyn5YqHW6HXuPO82hRANCAAQXpxOPohjjciNp9QoIOBbMOcfcvfG8\nHSDVxnJSAh7pMGExMb0MC8eZFIGxIzruHB5P4ngSmaL12b53Ulf8LzP2\n-----END PRIVATE KEY-----\n"
CRL = "-----BEGIN X509 CRL-----\nMIHOMHYCAQEwCgYIKoZIzj0EAwIwHTEbMBkGA1UEAwwSY2hlY2stb25seS5pbnZh\nbGlkFw0yNjEyMTcxMjQ0MzhaGA8yMTI2MTEyMzEyNDQzOFowFTATAgIgABcNMjYx\nMjE3MTI0NDM4WqAPMA0wCwYDVR0UBAQCAhAAMAoGCCqGSM49BAMCA0gAMEUCIQCn\nb/kxShwr9nWjzW3qFE1feCagaS1Taa63uMyHkTNcpAIgXKZp36RzdQnw2f8kOkuH\npsYbLSJ/qj+EzqwnI1ltaBs=\n-----END X509 CRL-----\n"

def prepare(root):
    for name, text in (("grpc.token", "matrix-token-a\n"), ("grpc2.token", "matrix-token-b\n")):
        (root / name).write_text(text)
        (root / name).chmod(0o600)
    for name in ("cert-a.pem", "cert-a-copy.pem", "cert-b.pem"):
        (root / name).write_text(CERT)
    for name in ("key-a.pem", "key-a-copy.pem"):
        (root / name).write_text(KEY)
        (root / name).chmod(0o600)
    for name in ("crl-a.pem", "crl-b.pem"):
        (root / name).write_text(CRL)
def _tcp(port=25101, **over):
    cfg = {"enabled": True, "address": f"127.0.0.1:{port}",
           "token_file": "@DIR@/grpc.token", "principal": TCP_PRINCIPAL}
    cfg.update(over)
    return cfg
def _tcp_patch(cfg, roles=None):
    role_map = {TCP_PRINCIPAL: "operator"}
    role_map.update(roles or {})
    return {"global": {"telemetry": {"grpc_tcp": cfg}},
            "security": {"grpc": {"roles": role_map}}}
def _tls(port, **over):
    cfg = {"enabled": True, "address": f"127.0.0.1:{port}",
           "tls_cert_file": "@DIR@/cert-a.pem", "tls_key_file": "@DIR@/key-a.pem",
           "tls_client_ca_file": "@DIR@/cert-a.pem"}
    cfg.update(over)
    return cfg
def _admission(**over):
    cfg = {"enabled": True, "rate_per_minute": 12, "burst": 5,
           "v4_aggregation_len": 32, "v6_aggregation_len": 64,
           "table_capacity": 4096}
    cfg.update(over)
    return {"inbound_admission": cfg}
def cases():
    # Only tier is legal. Test both spellings and refusal, not a live mode switch.
    yield Case("security.grpc.enforcement", {}, dict(security=dict(grpc=dict(enforcement="invalid"))),
               hup="invalid", default=dict(security=dict(grpc=dict(enforcement="tier"))))
    token = _tcp_patch(_tcp())
    yield Case("global.telemetry.grpc_tcp.credentials", token, token, tx="noop")
    yield Case("config_epoch", {}, {"config_epoch": 2}, hup="restart", tx="reject",
               default={"config_epoch": 1})
    yield Case("global.ebgp_requires_policy", {}, {"global": {"ebgp_requires_policy": True}},
               hup="restart", tx="reject", default={"global": {"ebgp_requires_policy": False}})
    for name, after, default in [
        ("global.asn", {"global": {"asn": 65010}}, None),
        ("global.router_id", {"global": {"router_id": "192.0.2.9"}}, None),
        ("global.listen_port", {"global": {"listen_port": 65180}}, None),
        ("global.listen_addresses", {"global": {"listen_addresses": ["127.0.0.1", "::1"]}}, None),
        ("global.cluster_id", {"global": {"cluster_id": "192.0.2.2"}}, None),
        ("global.install_blackhole_discard", {"global": {"install_blackhole_discard": True}},
         {"global": {"install_blackhole_discard": False}}),
        ("global.allow_blackhole_broad_prefixes",
         {"global": {"allow_blackhole_broad_prefixes": True}},
         {"global": {"allow_blackhole_broad_prefixes": False}}),
        ("global.blackhole_discard_max_active", {"global": {"blackhole_discard_max_active": 1000}}, None),
        ("global.multipath_relax", {"global": {"multipath_relax": True}},
         {"global": {"multipath_relax": False}}),
        ("global.link_bandwidth_weighted", {"global": {"link_bandwidth_weighted": True}},
         {"global": {"link_bandwidth_weighted": False}}),
        ("global.fast_external_failover", {"global": {"fast_external_failover": False}},
         {"global": {"fast_external_failover": True}}),
        ("global.max_as_path_length", {"global": {"max_as_path_length": 512}},
         {"global": {"max_as_path_length": 750}}),
        ("global.worker_threads", {"global": {"worker_threads": 2}},
         {"global": {"worker_threads": 0}}),
        ("global.gr_eor_replay_owners", {"global": {"gr_eor_replay_owners": ["matrix-controller"]}},
         {"global": {"gr_eor_replay_owners": []}}),
        ("global.warm_cache_checkpoint_on_shutdown",
         {"global": {"warm_cache_checkpoint_on_shutdown": True}},
         {"global": {"warm_cache_checkpoint_on_shutdown": False}}),
        ("global.next_hop_tracking", {"global": {"next_hop_tracking": {"ipv4": ["10.239.0.0/24"]}}}, None),
        ("global.runtime_state_dir", {"global": {"runtime_state_dir": "@DIR@"}}, None),
        ("global.unnumbered.router_advertisements",
         {"global": {"unnumbered": {"router_advertisements": False}}},
         {"global": {"unnumbered": {"router_advertisements": True}}}),
        ("global.unnumbered.ra_interval_secs",
         {"global": {"unnumbered": {"ra_interval_secs": 20}}},
         {"global": {"unnumbered": {"ra_interval_secs": 10}}}),
        ("global.telemetry.prometheus_addr",
         {"global": {"telemetry": {"prometheus_addr": "127.0.0.1:29179"}}}, None),
        ("global.telemetry.dataplane_readiness",
         {"global": {"telemetry": {"dataplane_readiness": True}}},
         {"global": {"telemetry": {"dataplane_readiness": False}}}),
        ("global.telemetry.log_format", {"global": {"telemetry": {"log_format": "text"}}}, None),
        ("security.grpc.roles",
         {"security": {"grpc": {"roles": {"rustbgpd://observer/extra": "observer"}}}}, None),
        ("flowspec.validation", {"flowspec": {"validation": "rfc9117"}}, None),
    ]:
        before = {"global": {"telemetry": {"log_format": "json"}}} if name.endswith("log_format") else {}
        yield Case(name, before, after, hup="restart", tx="reject", default=default)
    for name, patch, default in [
        ("global.honor_graceful_shutdown", {"global": {"honor_graceful_shutdown": True}},
         {"global": {"honor_graceful_shutdown": False}}),
        ("global.honor_blackhole", {"global": {"honor_blackhole": True}},
         {"global": {"honor_blackhole": False}}),
        ("global.dynamic_neighbor_limit", {"global": {"dynamic_neighbor_limit": 17}},
         {"global": {"dynamic_neighbor_limit": 100}}),
    ]:
        yield Case(name, {}, patch, hup="live", tx="reject", default=default)
    b = {"global": {"blackhole_discard_install_rate_per_minute": 10,
                    "blackhole_discard_install_burst": 5}}
    yield Case("global.blackhole_discard_install_rate_per_minute", b,
               {"global": {"blackhole_discard_install_rate_per_minute": 20,
                           "blackhole_discard_install_burst": 5}}, hup="restart", tx="reject")
    yield Case("global.blackhole_discard_install_burst", b,
               {"global": {"blackhole_discard_install_rate_per_minute": 10,
                           "blackhole_discard_install_burst": 9}}, hup="restart", tx="reject")
    for name, before, after in [
        ("global.telemetry.grpc_tcp.enabled", _tcp_patch(_tcp(25101, enabled=False)), _tcp_patch(_tcp(25101))),
        ("global.telemetry.grpc_tcp.address", _tcp_patch(_tcp(25102)), _tcp_patch(_tcp(25103))),
        ("global.telemetry.grpc_tcp.max_tier", _tcp_patch(_tcp(25104, max_tier="operator_only")),
         _tcp_patch(_tcp(25104, max_tier="read"))),
        ("global.telemetry.grpc_tcp.token_file", _tcp_patch(_tcp(25105, token_file="@DIR@/grpc.token")),
         _tcp_patch(_tcp(25105, token_file="@DIR@/grpc2.token"))),
        ("global.telemetry.grpc_tcp.principal", _tcp_patch(_tcp(25106), {OTHER_PRINCIPAL: "operator"}),
         _tcp_patch(_tcp(25106, principal=OTHER_PRINCIPAL), {OTHER_PRINCIPAL: "operator"})),
        ("global.telemetry.grpc_tcp.tls_cert_file", _tcp_patch(_tls(25110)),
         _tcp_patch(_tls(25110, tls_cert_file="@DIR@/cert-a-copy.pem"))),
        ("global.telemetry.grpc_tcp.tls_key_file", _tcp_patch(_tls(25111)),
         _tcp_patch(_tls(25111, tls_key_file="@DIR@/key-a-copy.pem"))),
        ("global.telemetry.grpc_tcp.tls_client_ca_file", _tcp_patch(_tls(25112)),
         _tcp_patch(_tls(25112, tls_client_ca_file="@DIR@/cert-b.pem"))),
        ("global.telemetry.grpc_tcp.tls_client_crl_file",
         _tcp_patch(_tls(25114, tls_client_crl_file="@DIR@/crl-a.pem")),
         _tcp_patch(_tls(25114, tls_client_crl_file="@DIR@/crl-b.pem"))),
        ("global.telemetry.grpc_tcp.tls_expiry_warning_seconds",
         _tcp_patch(_tls(25113, tls_expiry_warning_seconds=0)),
         _tcp_patch(_tls(25113, tls_expiry_warning_seconds=3600))),
    ]:
        yield Case(name, before, after, hup="restart", tx="reject")
    tcp = _tcp_patch(_tcp(25121))

    def uds(**settings):
        return {"global": {"telemetry": {"grpc_tcp": tcp["global"]["telemetry"]["grpc_tcp"],
                                         "grpc_uds": settings}}, "security": tcp["security"]}

    yield Case("global.telemetry.grpc_uds.enabled", uds(enabled=True), uds(enabled=False),
               hup="restart", tx="reject")
    yield Case("global.telemetry.grpc_uds.max_tier", uds(max_tier="operator_only"), uds(max_tier="read"),
               hup="restart", tx="reject")
    yield Case("global.telemetry.grpc_uds.path", {},
               {"global": {"telemetry": {"grpc_uds": {"path": "@DIR@/matrix.sock"}}}},
               hup="restart", tx="reject")
    yield Case("global.telemetry.grpc_uds.mode",
               {"global": {"telemetry": {"grpc_uds": {"mode": 384}}}},
               {"global": {"telemetry": {"grpc_uds": {"mode": 448}}}}, hup="restart", tx="reject")
    yield Case("global.telemetry.grpc_uds.principal",
               {"security": {"grpc": {"roles": {OTHER_PRINCIPAL: "operator"}}}},
               {"security": {"grpc": {"roles": {OTHER_PRINCIPAL: "operator"}}},
                "global": {"telemetry": {"grpc_uds": {"principal": OTHER_PRINCIPAL}}}},
               hup="restart", tx="reject")

    yield Case("inbound_admission.enabled", {}, {"inbound_admission": {"enabled": True}},
               hup="restart", tx="reject", default={"inbound_admission": {"enabled": False}})
    for name, over in [
        ("inbound_admission.rate_per_minute", {"rate_per_minute": 24}),
        ("inbound_admission.burst", {"burst": 9}),
        ("inbound_admission.v4_aggregation_len", {"v4_aggregation_len": 24}),
        ("inbound_admission.v6_aggregation_len", {"v6_aggregation_len": 56}),
        ("inbound_admission.table_capacity", {"table_capacity": 8192}),
    ]:
        yield Case(name, _admission(), _admission(**over), hup="restart", tx="reject")
