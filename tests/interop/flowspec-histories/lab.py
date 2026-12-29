"""Daemon lab for random FlowSpec controller histories over gRPC and BGP."""

import json
import os
import re
import socket
import subprocess
import time
from collections import Counter
from http.client import HTTPConnection

import grpc
from refusals import _info

import rustbgpd_pb2 as pb
import rustbgpd_pb2_grpc as rpc
import model as fm
from peer import Peer, IPV4_UNICAST, IPV6_UNICAST, IPV4_FLOWSPEC, IPV6_FLOWSPEC, CONFIG_NAMES
from reference import (LOCAL, AUDIT_RESULT, flow_key, path_key_proto)

TIER = {
    "AddFlowSpec": "operator_only",
    "DeleteFlowSpec": "operator_only",
    "AddLeasedFlowSpec": "operator_only",
    "AddLeasedPath": "operator_only",
    "AddPath": "operator_only",
    "DeletePath": "operator_only",
    "RenewLease": "operator_only",
    "IssueMutationWindow": "operator_only",
    "AddGuardedFlowSpec": "operator_only",
    "DeleteGuardedFlowSpec": "operator_only",
    "RenewGuardedLease": "operator_only",
    "ListFlowSpecRoutes": "sensitive_read",
    "ListPathExportDispositions": "sensitive_read",
    "ListFlowSpecExportDispositions": "sensitive_read",
    "BatchListFlowSpecExportDispositions": "sensitive_read",
    "BatchListPathExportDispositions": "sensitive_read",
    "ListInjectionLeases": "sensitive_read",
    "ListLeasedKeys": "sensitive_read",
    "ListBestRoutes": "sensitive_read",
    "ListReceivedRoutes": "sensitive_read",
    "ListAdvertisedRoutes": "sensitive_read",
    "PlanConfigTransaction": "operator_only",
    "ApplyConfigTransaction": "operator_only",
    "ConfirmConfigTransaction": "operator_only",
    "AbortConfigTransaction": "operator_only",
    "GetConfigTransactionStatus": "sensitive_read",
    "PrepareRestart": "operator_only",
}
INFO_ON_SUCCESS = {"RenewLease", "RenewGuardedLease", "IssueMutationWindow"}


def reserve_port():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    return sock, sock.getsockname()[1]


def eventually(probe, seconds=6, interval=0.002):
    deadline = time.monotonic() + seconds
    while True:
        problem = probe()
        if not problem:
            return
        if time.monotonic() >= deadline:
            raise AssertionError(problem)
        time.sleep(interval)


class PeerSpec:
    def __init__(self, address, families, *, graceful_restart, restart,
                 enhanced=True, policy_chain=False, limit=None):
        self.address = address
        self.families = tuple(families)
        self.graceful_restart = graceful_restart
        self.restart = restart
        self.enhanced = enhanced
        self.policy_chain = policy_chain
        self.limit = limit


def peer_specs(seed=0):
    # Four loopback receivers. Every FlowSpec rule is global SAFI 133.
    return [
        PeerSpec("127.0.0.11", (IPV4_FLOWSPEC, IPV6_FLOWSPEC, IPV4_UNICAST, IPV6_UNICAST),
                 graceful_restart=True, restart=30),
        PeerSpec("127.0.0.12", (IPV4_FLOWSPEC, IPV4_UNICAST),
                 graceful_restart=True, restart=30),
        PeerSpec("127.0.0.13", (IPV4_FLOWSPEC, IPV6_FLOWSPEC, IPV6_UNICAST),
                 graceful_restart=True, restart=0),
        PeerSpec("127.0.0.14", (IPV4_FLOWSPEC, IPV6_FLOWSPEC, IPV4_UNICAST, IPV6_UNICAST),
                 graceful_restart=False, restart=30, policy_chain=True, limit=2),
    ]


class CallResult:
    def __init__(self, code, response=None, reason="", info=None, details=""):
        self.code = code
        self.response = response
        self.reason = reason
        self.info = info
        self.details = details


class Lab:
    def __init__(self, directory, bin_dir, seed, spec, log, policy_on=False):
        from pathlib import Path as _Path
        self.directory = _Path(directory)
        self.bin_dir = _Path(bin_dir)
        self.seed = seed
        self.spec = spec
        self.peers_spec = {p.address: p for p in spec["peers"]}
        self.log = log
        self.policy_on = policy_on
        reserved = []
        while len(reserved) < 2:
            sock, port = reserve_port()
            if any(port == other for _, other in reserved):
                sock.close()
                continue
            reserved.append((sock, port))
        self.reserved_ports = [sock for sock, _ in reserved]
        self.port = reserved[0][1]
        self.metrics_port = reserved[1][1]
        self.config_path = self.directory / "config.toml"
        self.config_path.write_text(self.config_text())
        self.env = dict(os.environ, TOKIO_WORKER_THREADS="2", RUST_LOG="info")
        self.peers = {}
        self.process = None
        self.channels = []
        self.controllers = []
        self.gen = 0
        self.pending_audit = []
        self.unverified_audit = []
        self.audit_counts = Counter()
        self.audit_file_pos = 0
        self.audit_partial = b""
        self.audit_lines = []
        self.log_path = None
        self.http = None
        self.reloads = 0
        self.ctx = {}
        self.check_count = 0

    # ----------------------------------------------------------------- config
    def config_text(self):
        on = self.policy_on
        text = f'''[global]
asn = 64512
router_id = "192.0.2.1"
runtime_state_dir = "{self.directory}"
listen_port = {self.port}
listen_addresses = ["127.0.0.1"]
[global.telemetry]
log_format = "json"
prometheus_addr = "127.0.0.1:{self.metrics_port}"
[policy.definitions.edge]
default_action = "permit"
[[policy.definitions.edge.statements]]
match_community = ["64512:{1 if on else 999}"]
action = "deny"
[[policy.definitions.edge.statements]]
match_community = ["64512:{2 if on else 998}"]
action = "permit"
set_community_add = ["64512:100"]
'''
        for ps in self.spec["peers"]:
            fams = [CONFIG_NAMES[f] for f in ps.families]
            text += f'''[[neighbors]]
address = "{ps.address}"
remote_asn = 64512
hold_time = 90
families = {json.dumps(fams)}
'''
            if ps.graceful_restart:
                text += "graceful_restart = true\ngr_restart_time = 30\n"
            else:
                text += "graceful_restart = false\n"
            if ps.policy_chain:
                text += 'export_policy_chain = ["edge"]\n'
            if ps.limit is not None:
                text += f"max_prefixes_out_ipv4_unicast = {ps.limit}\n"
        return text

    # ------------------------------------------------------------------ start
    def make_peers(self):
        self.peers = {}
        for ps in self.spec["peers"]:
            self.peers[ps.address] = Peer(
                ps.address, ps.families, self.log,
                restart=ps.restart, enhanced=ps.enhanced,
            )

    def connect_channels(self):
        self.channels = []
        self.controllers = []
        for _ in range(2):
            ch = grpc.insecure_channel(
                f"unix://{self.directory}/grpc.sock",
                options=[("grpc.default_authority", "localhost"),
                         ("grpc.use_local_subchannel_pool", 1)],
            )
            grpc.channel_ready_future(ch).result(timeout=6)
            self.channels.append(ch)
            self.controllers.append(rpc.InjectionServiceStub(ch))
        ch = self.channels[0]
        self.rib = rpc.RibServiceStub(ch)
        self.inj = self.controllers[0]
        self.cfg = rpc.ConfigServiceStub(ch)
        self.ctrl = rpc.ControlServiceStub(ch)
        self.admin = rpc.NeighborServiceStub(ch)

    def close_controller_channel(self, index):
        old = self.channels[index]
        if old is not None:
            try:
                old.close()
            except Exception:
                pass
        self.channels[index] = None
        self.controllers[index] = None

    def restart_controller_channel(self, index):
        old = self.channels[index]
        if old is not None:
            try:
                old.close()
            except Exception:
                pass
        ch = grpc.insecure_channel(
            f"unix://{self.directory}/grpc.sock",
            options=[("grpc.default_authority", "localhost"),
                     ("grpc.use_local_subchannel_pool", 1)],
        )
        grpc.channel_ready_future(ch).result(timeout=6)
        self.channels[index] = ch
        self.controllers[index] = rpc.InjectionServiceStub(ch)

    def start(self, *, connect_peers=True, eor=True):
        for sock in self.reserved_ports:
            sock.close()
        self.reserved_ports = []
        self.pending_audit = []
        self.unverified_audit = []
        self.audit_counts = Counter()
        self.audit_file_pos = 0
        self.audit_partial = b""
        self.audit_lines = []
        self.gen += 1
        self.log_path = self.directory / f"daemon-{self.gen}.log"
        with self.log_path.open("w") as out:
            self.process = subprocess.Popen(
                [self.bin_dir / "rustbgpd", self.config_path],
                env=self.env, stdout=out, stderr=subprocess.STDOUT,
            )
        eventually(lambda: None if (self.process.poll() is None
                                   and (self.directory / "grpc.sock").is_socket())
                   else (self.process.poll(), "daemon socket"), 8)
        self.connect_channels()
        self.http = HTTPConnection("127.0.0.1", self.metrics_port, timeout=4)
        if self.peers:
            for peer in self.peers.values():
                peer.close()
        else:
            self.make_peers()
        for peer in self.peers.values():
            peer.updates_seen = 0
        if connect_peers:
            for peer in self.peers.values():
                peer.connect(self.port, eor=eor)

    def prepare_restart_rpc(self):
        return self.call("PrepareRestart", self.ctrl.PrepareRestart,
                         pb.PrepareRestartRequest(), timeout=6,
                         expected_summary=[])

    def stop_daemon(self, prepared, check_audit=True):
        if check_audit:
            self.await_audit()
        if self.http:
            self.http.close()
        for ch in self.channels:
            if ch is None:
                continue
            try:
                ch.close()
            except Exception:
                pass
        for peer in self.peers.values():
            if peer.sock is not None:
                peer.sock.settimeout(5)
        if self.process and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()
                raise
        assert self.process.returncode == 0, self.process.returncode
        for address, peer in self.peers.items():
            if peer.sock is not None:
                ps = self.peers_spec[address]
                no_notification = bool(prepared and ps.graceful_restart and ps.restart > 0)
                peer.stopped(no_notification)

    def stop(self):
        try:
            if self.process and self.process.poll() is None:
                self.process.terminate()
                try:
                    self.process.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    self.process.kill()
                    self.process.wait()
        finally:
            for peer in self.peers.values():
                peer.close()
            for ch in self.channels:
                if ch is None:
                    continue
                try:
                    ch.close()
                except Exception:
                    pass
            if self.http:
                self.http.close()

    # ------------------------------------------------------------------- RPCs
    def audit_level(self, method, result):
        tier = TIER[method]
        if tier == "operator_only":
            if result == "handler_ok" and method in INFO_ON_SUCCESS:
                return "INFO"
            return "WARN"
        return "INFO"

    def default_summary(self, method):
        if method.startswith("List") or method == "GetConfigTransactionStatus":
            return "request=empty" if method == "GetConfigTransactionStatus" else ""
        if method in ("AddFlowSpec", "DeleteFlowSpec", "AddLeasedFlowSpec",
                      "AddGuardedFlowSpec", "DeleteGuardedFlowSpec"):
            return "flowspec="
        if method in ("AddPath", "AddLeasedPath", "DeletePath"):
            return "prefix="
        if method in ("RenewLease", "RenewGuardedLease", "IssueMutationWindow"):
            return "owner="
        if method in ("PlanConfigTransaction", "ApplyConfigTransaction"):
            return "candidate_toml=<redacted>"
        if method in ("ConfirmConfigTransaction", "AbortConfigTransaction"):
            return "confirm_id=hist-tx"
        if method == "PrepareRestart":
            return "cancel=false"
        return None

    def call(self, method, fn, request, *, timeout=6, allow_results=None,
             expected_summary=None):
        if expected_summary is None:
            expected_summary = self.default_summary(method)
        try:
            resp = fn(request, timeout=timeout)
            result = CallResult("OK", response=resp)
        except grpc.RpcError as err:
            info = _info(err)
            result = CallResult(err.code().name, reason=info.reason if info else "", info=info,
                                details=err.details())
        actual_result = AUDIT_RESULT.get(result.code, "handler_internal")
        allowed = allow_results or {result.code}
        ok = result.code in allowed or actual_result in allowed
        assert ok, (method, result.code, allowed, result.reason, result.details)
        self.pending_audit.append({
            "method": method,
            "tier": TIER[method],
            "result": actual_result,
            "results": {actual_result},
            "summary": expected_summary,
        })
        return result

    def expect_call(self, method, results, summary=None):
        if summary is None:
            summary = self.default_summary(method)
        self.pending_audit.append({
            "method": method,
            "tier": TIER[method],
            "result": None,
            "results": set(results),
            "summary": summary,
        })

    def call_error(self, method, fn, request, expected_code, expected_reason=None,
                   reason_required=False, timeout=6, expected_summary=None):
        res = self.call(method, fn, request, timeout=timeout,
                        allow_results={expected_code}, expected_summary=expected_summary)
        assert res.code == expected_code, (
            method, expected_code, res.code, res.reason, res.details)
        if expected_reason is not None:
            assert res.reason == expected_reason, (
                method, expected_reason, res.reason, res.details)
        if reason_required:
            assert res.info is not None and res.reason, (method, res.code, res.details)
        return res

    def call_ok(self, method, fn, request, timeout=6, expected_summary=None):
        res = self.call(method, fn, request, timeout=timeout,
                        allow_results={"OK"}, expected_summary=expected_summary)
        assert res.code == "OK", (method, res.code, res.reason, res.details)
        return res.response

    # ------------------------------------------------------------------ audit
    def read_audit(self):
        with open(self.log_path, "rb") as stream:
            stream.seek(self.audit_file_pos)
            data = stream.read()
            self.audit_file_pos += len(data)
        if self.audit_partial:
            data = self.audit_partial + data
        parts = data.split(b"\n")
        self.audit_partial = parts.pop()
        parsed = []
        for raw in parts:
            line = raw.decode("utf-8", "replace")
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                self.audit_lines.append({"raw": line})
                continue
            self.audit_lines.append(obj)
            if obj.get("target") == "grpc_authz":
                parsed.append(obj)
                self.unverified_audit.append(obj)
                fields = obj.get("fields", {})
                self.audit_counts[fields.get("tier"), fields.get("result")] += 1
        return parsed

    def collect_audit(self):
        return [line for line in self.audit_lines if line.get("target") == "grpc_authz"]

    def await_audit(self):
        pending = self.pending_audit

        def missing():
            self.read_audit()
            if len(self.unverified_audit) < len(pending):
                return ("audit short", len(self.unverified_audit), len(pending))
            return None
        eventually(missing, 5)
        got = list(self.unverified_audit)
        assert len(got) == len(pending), (
            "audit line count", len(got), len(pending),
            [(e.get("fields", {}).get("method"), e.get("fields", {}).get("result"))
             for e in got[-5:]], pending[-3:])
        remaining = list(got)
        for exp in pending:
            found = None
            for line in remaining:
                fields = line.get("fields", {})
                result = fields.get("result")
                if (fields.get("method") == exp["method"]
                        and fields.get("tier") == exp["tier"]
                        and result in exp["results"]
                        and line.get("level") == self.audit_level(exp["method"], result)):
                    summary = fields.get("request_summary", "")
                    if exp["summary"] is not None:
                        if isinstance(exp["summary"], str):
                            if exp["summary"] not in summary:
                                continue
                        elif not all(part in summary for part in exp["summary"]):
                            continue
                    found = line
                    break
            assert found is not None, ("audit record missing", exp, [
                (l.get("level"), l.get("fields", {}).get("method"),
                 l.get("fields", {}).get("tier"), l.get("fields", {}).get("result"),
                 l.get("fields", {}).get("request_summary"))
                for l in remaining])
            fields = found["fields"]
            assert fields.get("principal") == "local-operator", fields
            assert fields.get("authn") == "uds_owner", fields
            assert fields.get("max_tier") == "operator_only", fields
            remaining.remove(found)
        got_counts = Counter()
        for (name, labels), value in self.samples().items():
            if name == "bgp_grpc_authz_decisions_total":
                lab = dict(labels)
                assert lab.get("authn") == "uds_owner", lab
                assert lab.get("listener_max_tier") == "operator_only", lab
                got_counts[lab.get("tier"), lab.get("result")] += int(value)
        assert got_counts == self.audit_counts, (
            "authz metric", got_counts, self.audit_counts)
        self.pending_audit = []
        self.unverified_audit = []

    # ---------------------------------------------------------------- metrics
    def samples(self):
        self.http.request("GET", "/metrics")
        response = self.http.getresponse()
        assert response.status == 200
        body = response.read().decode()
        out = {}
        prefixes = ("bgp_rib_loc_prefixes", "bgp_rib_prefixes",
                    "bgp_rib_adj_out_prefixes", "bgp_messages_sent_total",
                    "bgp_injection_lease", "bgp_sighup_reload_outcomes_total",
                    "bgp_outbound_prefix_", "bgp_grpc_authz_decisions_total")
        for line in body.splitlines():
            if not line.startswith(prefixes):
                continue
            try:
                head, value = line.rsplit(" ", 1)
                value = float(value)
            except ValueError:
                continue
            if "{" in head:
                name = head[:head.index("{")]
                fields = head[head.index("{") + 1 : head.rindex("}")]
                labels = tuple(sorted(re.findall(r'(\w+)="([^"]*)"', fields)))
            else:
                name, labels = head, ()
            out[name, labels] = value
        return out

    def gauge_map(self):
        raw = self.samples()
        flat = {}
        for (name, labels_tuple), value in raw.items():
            labels = dict(labels_tuple)
            if name == "bgp_rib_loc_prefixes":
                flat[(name, "", labels.get("family", ""))] = value
            elif name in ("bgp_rib_prefixes", "bgp_rib_adj_out_prefixes"):
                flat[(name, labels.get("peer", ""), labels.get("family", ""))] = value
            elif name == "bgp_messages_sent_total":
                if labels.get("type") == "update":
                    flat[(name, labels.get("peer", ""), "update")] = value
            elif name == "bgp_injection_lease_expiries_total":
                flat[(name, "", labels.get("owner", ""))] = value
            elif name == "bgp_sighup_reload_outcomes_total":
                flat[(name, "", labels.get("outcome", ""))] = value
            elif name == "bgp_injection_leases":
                flat[(name, "", "")] = value
            elif name in ("bgp_outbound_prefix_usage", "bgp_outbound_prefix_limit",
                          "bgp_outbound_prefix_headroom", "bgp_outbound_prefix_blocking"):
                flat[(name, labels.get("peer", ""), labels.get("family", ""))] = value
        return flat

    # ------------------------------------------------------------------- wire
    def drain_peers(self):
        for peer in self.peers.values():
            if peer.sock is not None:
                peer.drain()

    def expected_wire(self, world):
        out = {}
        for address, peer in self.peers.items():
            if peer.sock is None:
                continue
            out[address] = world.expected_wire(self.peers_spec[address])
        return out

    def compare_wire(self, world):
        problems = []
        expected = self.expected_wire(world)
        for address, peer in self.peers.items():
            if peer.sock is None:
                continue
            if peer.notifications:
                problems.append((address, "unexpected notifications", peer.notifications))
            if peer.refreshing is not None:
                problems.append((address, "refresh incomplete", peer.refreshing))
            if peer.eor != set(peer.families):
                problems.append((address, "EOR incomplete", peer.eor, set(peer.families)))
            exp = expected[address]
            actual_keys = set(peer.table)
            exp_keys = set(exp)
            if actual_keys != exp_keys:
                problems.append((address, "wire keys",
                                 actual_keys - exp_keys, exp_keys - actual_keys))
                continue
            for key in exp_keys:
                row = peer.table[key]
                want = exp[key]
                if want["kind"] == "flowspec":
                    for code, raw in want["raw"].items():
                        if row["raw"].get(code, b"") != raw:
                            problems.append((address, "flowspec attr", code, key,
                                             row["raw"].get(code, b""), raw))
                            break
                else:
                    want_dec = want["decoded"]
                    if row.get("origin") != want_dec["origin"]:
                        problems.append((address, "origin", key, row.get("origin"), want_dec["origin"]))
                    got_path = row.get("as_path", [])
                    if got_path != want_dec["as_path"]:
                        problems.append((address, "as_path", key, got_path, want_dec["as_path"]))
                    if want_dec.get("next_hop") is not None:
                        if row.get("next_hop") != want_dec["next_hop"]:
                            problems.append((address, "next_hop", key, row.get("next_hop"), want_dec["next_hop"]))
                    if "next_hop_hex" in want_dec:
                        got = row.get("mp_reach", {}).get("next_hop")
                        if got is None or not got.startswith(want_dec["next_hop_hex"]):
                            problems.append((address, "v6 next_hop", key, got, want_dec["next_hop_hex"]))
                    for name in ("communities", "large_communities"):
                        if row.get(name, []) != want_dec.get(name, []):
                            problems.append((address, name, key, row.get(name), want_dec.get(name)))
                    want_ext = [int(c).to_bytes(8, "big") for c in want["path"].extended_communities]
                    if row.get("extended_communities", []) != want_ext:
                        problems.append((address, "ext", key, row.get("extended_communities"), want_ext))
                    for opt in ("med", "local_pref"):
                        if opt in want_dec and row.get(opt) != want_dec[opt]:
                            problems.append((address, opt, key, row.get(opt), want_dec[opt]))
        return problems

    # -------------------------------------------------------------- API views
    def check_flow_routes(self, world):
        selected, local, advertised = world.flow_views(self.spec["peers"])
        rotation = self.check_count % 12
        # Every step: all three views with UNSPECIFIED selecting both SAFI 133
        # families, plus a rotating paged walk and rotating explicit family.
        for mode, wanted, extra in (("selected", selected, None),
                                    ("local", local, LOCAL)):
            req = pb.ListFlowSpecRequest(afi_safi=0)
            if extra:
                req.received_peer_address = extra
            rows = self._walk_flow(req, 0)
            self._compare_flow_rows(rows, wanted, mode, world)
        for _index, peer in enumerate(self.spec["peers"]):
            wanted = advertised[peer.address]
            req = pb.ListFlowSpecRequest(afi_safi=0, advertised_peer_address=peer.address)
            rows = self._walk_flow(req, 0)
            self._compare_flow_rows(rows, wanted, "advertised", world)
        # Rotate a paged family-specific walk over every view, peer and family.
        family = (IPV4_FLOWSPEC, IPV6_FLOWSPEC)[rotation % 2]
        slot = rotation // 2
        if slot == 0:
            req = pb.ListFlowSpecRequest(afi_safi=family)
            wanted = [r for r in selected if r.req.afi_safi == family]
            self._compare_flow_rows(self._walk_flow(req, 2), wanted, "selected", world)
        elif slot == 1:
            req = pb.ListFlowSpecRequest(afi_safi=family, received_peer_address=LOCAL)
            wanted = [r for r in local if r.req.afi_safi == family]
            self._compare_flow_rows(self._walk_flow(req, 2), wanted, "local", world)
        else:
            peer = self.spec["peers"][slot - 2]
            req = pb.ListFlowSpecRequest(afi_safi=family,
                                         advertised_peer_address=peer.address)
            wanted = [r for r in advertised[peer.address] if r.afi_safi == family]
            self._compare_flow_rows(self._walk_flow(req, 2), wanted, "advertised", world)
        self._check_flow_batch(world, local)

    def _check_flow_batch(self, world, local):
        if not local:
            return
        keys = [pb.LeasedFlowSpecKey(afi_safi=r.req.afi_safi, components=r.req.components)
                for r in local]
        req = pb.BatchListFlowSpecExportDispositionsRequest(
            keys=keys, include_configured=True, page_size=100)
        resp = self.call_ok("BatchListFlowSpecExportDispositions",
                            self.inj.BatchListFlowSpecExportDispositions, req)
        assert not resp.next_page_token, resp
        assert len(resp.rules) == len(local)
        peers = {p.address: p for p in self.spec["peers"]}
        for rec, row in zip(local, resp.rules):
            assert row.found and not row.HasField("error"), row
            assert row.key.afi_safi == rec.req.afi_safi
            assert list(row.key.components) == list(rec.req.components)
            got = {p.peer_address: (p.disposition, p.reason) for p in row.peers}
            want = {a: world_disposition(world, p, rec) for a, p in peers.items()}
            assert got == want, ("flow batch dispositions", rec.req, got, want)

    def _walk_flow(self, base, page_size):
        rows = []
        req = pb.ListFlowSpecRequest()
        req.CopyFrom(base)
        req.page_size = page_size
        version = None
        total = None
        while True:
            page = self.call_ok("ListFlowSpecRoutes", self.rib.ListFlowSpecRoutes, req)
            if page.received_view:
                assert not page.routes
                assert all(x.selected for x in page.received_routes), (
                    "received rule not selected",
                    [(x.route.afi_safi, x.route.components, x.selected)
                     for x in page.received_routes if not x.selected])
                chunk = [x.route for x in page.received_routes]
            else:
                assert not page.received_routes
                chunk = list(page.routes)
            if base.received_peer_address:
                assert page.received_view and not page.advertised_view
            elif base.advertised_peer_address:
                assert page.advertised_view and not page.received_view
            else:
                assert not page.received_view and not page.advertised_view
            if page_size == 0:
                assert page.next_page_token == "" and not page.HasField("page_version")
                assert page.total_count == 0
            else:
                assert len(chunk) <= page_size, ("page exceeds page_size", len(chunk), page_size)
                assert page.HasField("page_version"), page
                if total is None:
                    total = page.total_count
                else:
                    assert total == page.total_count
                if version is not None:
                    assert version == page.page_version, (version, page.page_version)
                version = page.page_version
            if page.next_page_token:
                assert chunk, ("continuation token on empty page", page)
            rows.extend(chunk)
            if not page.next_page_token:
                break
            assert page_size > 0
            req.page_token = page.next_page_token
        if page_size:
            assert total == len(rows), (total, len(rows))
            groups = [r.afi_safi for r in rows]
            assert groups == sorted(groups), ("AFI order", groups)
        return rows

    def _compare_flow_rows(self, rows, wanted, mode, world):
        got = {flow_key(r): r for r in rows}
        assert len(got) == len(rows), ("duplicate rows", mode, rows)
        want = {}
        for item in wanted:
            if hasattr(item, "req"):
                want[flow_key(item.req)] = (item.req, item)
            else:
                want[flow_key(item)] = (item, None)
        assert set(got) == set(want), (
            mode, "row keys", set(got) - set(want), set(want) - set(got))
        for key, row in got.items():
            req, rec = want[key]
            check_row_fields(req, row, mode, rec, world)

    def _check_flow_dispositions(self, world, rule):
        key = flow_key(rule)
        req = pb.ListFlowSpecExportDispositionsRequest(
            afi_safi=rule.afi_safi, components=rule.components,
            include_configured=True,
        )
        rows = {}
        while True:
            resp = self.call_ok("ListFlowSpecExportDispositions",
                                self.inj.ListFlowSpecExportDispositions, req)
            for row in resp.peers:
                rows[row.peer_address] = row
            if not resp.next_page_token:
                break
            req.page_token = resp.next_page_token
        rec = world.rules[key]
        expected_peers = {p.address: p for p in self.spec["peers"]}
        assert set(rows) == set(expected_peers), ("disposition peers", rows.keys())
        for address, peer in expected_peers.items():
            row = rows[address]
            want_disp, want_reason = world_disposition(world, peer, rec)
            assert (row.disposition, row.reason) == (want_disp, want_reason), (
                "flow disposition", key, address, row.disposition, row.reason,
                want_disp, want_reason)
            assert row.advertised_path_id == 0

    def check_leases(self, world):
        resp = self.call_ok("ListInjectionLeases", self.inj.ListInjectionLeases,
                            pb.ListInjectionLeasesRequest())
        got = {e.owner: e for e in resp.leases}
        assert len(got) == len(resp.leases)
        want = {d: l for d, l in world.leases.items() if l.live()}
        assert set(got) == set(want), (
            "lease owners", set(got) - set(want), set(want) - set(got),
            [(e.owner, e.lease_remaining_ms) for e in resp.leases])
        for display, rec in want.items():
            entry = got[display]
            assert (entry.generation.incarnation, entry.generation.sequence) == (
                rec.generation.incarnation, rec.generation.sequence)
            assert entry.lease_seconds == rec.lease_seconds, (
                display, entry.lease_seconds, rec.lease_seconds)
            approx = rec.remaining() * 1000
            assert entry.lease_remaining_ms > 0
            assert abs(entry.lease_remaining_ms - approx) < 2500, (
                display, entry.lease_remaining_ms, approx)
        owners = set(world.leases)
        for rec in world.rules.values():
            if rec.owner:
                owners.add(rec.owner)
        for rec in world.paths.values():
            if rec.owner:
                owners.add(rec.owner)
        for display in sorted(owners):
            self._check_leased_keys(world, display,
                                    walk_pages=(self.check_count % 4 == 0))

    def _check_leased_keys(self, world, display, walk_pages=False):
        lease = world.leases.get(display)
        live = lease is not None and lease.live()

        def call_keys(page_size, token=""):
            req = pb.ListLeasedKeysRequest(owner=display, page_size=page_size,
                                           page_token=token)
            return self.call_ok("ListLeasedKeys", self.inj.ListLeasedKeys, req)

        # Whole listing first.
        resp = call_keys(100)
        rows = list(resp.keys)
        assert not resp.next_page_token, (display, "more than 100 keys")
        if live:
            assert resp.HasField("generation"), (display, "live walk missing generation")
            assert (resp.generation.incarnation, resp.generation.sequence) == (
                lease.generation.incarnation, lease.generation.sequence)
        else:
            assert not resp.HasField("generation"), (display, resp)
        def key_sig(key):
            if key.WhichOneof("key") == "path":
                return ("path", key.path.prefix, key.path.prefix_length, key.path.path_id)
            return ("flow", key.flow_spec.afi_safi,
                    tuple((c.type, c.prefix, c.value, c.offset)
                          for c in key.flow_spec.components),
                    key.flow_spec.rd)

        # A one-key walk must produce the same fixed key sequence.
        if walk_pages and len(rows) > 1:
            walked = []
            req = pb.ListLeasedKeysRequest(owner=display, page_size=1)
            while True:
                page = self.call_ok("ListLeasedKeys", self.inj.ListLeasedKeys, req)
                assert page.HasField("generation") == resp.HasField("generation"), (
                    display, "paged generation presence differs", page, resp)
                if resp.HasField("generation"):
                    assert page.generation == resp.generation, (
                        display, "paged generation differs", page.generation, resp.generation)
                assert len(page.keys) <= 1, (display, "page exceeds page_size", len(page.keys))
                if page.next_page_token:
                    assert page.keys, (display, "continuation token on empty page")
                walked.extend(page.keys)
                if not page.next_page_token:
                    break
                req.page_token = page.next_page_token
            assert [key_sig(k) for k in walked] == [key_sig(k) for k in rows], (
                display, "paged order differs",
                [key_sig(k) for k in walked], [key_sig(k) for k in rows])
        want_paths, want_rules = world.owner_keys(display)
        want = {}
        for pkey in want_paths:
            want[("path", path_key_proto(pkey).prefix, pkey[2], pkey[3])] = world.paths[pkey]
        for req in want_rules:
            want[("flow", req.afi_safi,
                  tuple((c.type, c.prefix, c.value, c.offset) for c in req.components),
                  req.rd)] = world.rules[flow_key(req)]
        got = {}
        previous_kind = 0
        previous_afi = 0
        for key in rows:
            which = key.WhichOneof("key")
            if which == "path":
                assert previous_kind <= 0, (display, "unicast after flowspec")
                previous_kind = 0
                ident = ("path", key.path.prefix, key.path.prefix_length, key.path.path_id)
                owner_rec = want.get(ident)
                assert owner_rec is not None, (display, "unexpected path key", key.path)
                assert not key.HasField("admission_revision")
            else:
                assert which == "flow_spec", (display, key)
                previous_kind = 1
                assert key.flow_spec.afi_safi >= previous_afi, (display, "AFI order")
                previous_afi = key.flow_spec.afi_safi
                ident = ("flow", key.flow_spec.afi_safi,
                         tuple((c.type, c.prefix, c.value, c.offset)
                               for c in key.flow_spec.components),
                         key.flow_spec.rd)
                owner_rec = want.get(ident)
                assert owner_rec is not None, (display, "unexpected flow key", ident)
            assert ident not in got, (display, "duplicate key", ident)
            got[ident] = key
            assert key.HasField("admission_revision") == (owner_rec.kind == "guarded"), key
            if owner_rec.kind == "guarded":
                assert key.admission_revision == owner_rec.revision
            if live:
                assert (key.generation.incarnation, key.generation.sequence) == (
                    lease.generation.incarnation, lease.generation.sequence)
                assert key.lease_remaining_ms > 0
                assert abs(key.lease_remaining_ms - lease.remaining() * 1000) < 2500
        assert set(got) == set(want), (
            display, "key sets", set(got) - set(want), set(want) - set(got))

    def check_unicast(self, world):
        best = self._walk_routes(pb.ListRoutesRequest(), "ListBestRoutes",
                                 self.rib.ListBestRoutes)
        self._compare_best_rows(world, best)
        for ps in self.spec["peers"]:
            if not world.received.get(ps.address):
                continue
            rows = self._walk_routes(
                pb.ListRoutesRequest(neighbor_address=ps.address),
                "ListReceivedRoutes", self.rib.ListReceivedRoutes)
            self._compare_received_rows(world, rows, ps.address)
        if world.paths:
            rows = self._walk_routes(
                pb.ListRoutesRequest(neighbor_address=LOCAL),
                "ListReceivedRoutes", self.rib.ListReceivedRoutes)
            self._compare_local_path_rows(world, rows)
        for key, rec in world.local_unicast_rows():
            self._check_path_dispositions(world, key, rec)

    def _walk_routes(self, base, method, fn):
        req = pb.ListRoutesRequest()
        req.CopyFrom(base)
        rows = []
        while True:
            resp = self.call_ok(method, fn, req)
            rows.extend(resp.routes)
            if not resp.next_page_token:
                break
            req.page_token = resp.next_page_token
        return rows

    def _compare_best_rows(self, world, rows):
        keyed = {}
        for row in rows:
            key = (row.prefix_length, row.prefix, row.peer_address)
            assert key not in keyed, ("duplicate best", key)
            keyed[key] = row
        want = {}
        for address, table in world.received.items():
            for (_family, prefix), rec in table.items():
                addr, length = prefix.split("/")
                want[(int(length), addr, address)] = ("received", address, rec)
        for key, rec in world.local_unicast_rows():
            want[(rec.req.prefix_length, rec.req.prefix, LOCAL)] = ("local", key, rec)
        assert set(keyed) == set(want), ("best keys", set(keyed) - set(want), set(want) - set(keyed))
        for k, (kind, ident, rec) in want.items():
            if kind == "received":
                check_received_row(rec, keyed[k], ident, selected=True)
            else:
                check_local_path_row(world, rec, keyed[k], selected=True)

    def _compare_received_rows(self, world, rows, source):
        keyed = {}
        for row in rows:
            key = (row.prefix_length, row.prefix, row.peer_address)
            assert key not in keyed, ("duplicate received", key)
            keyed[key] = row
        want = {}
        if source == LOCAL:
            for k, rec in world.local_unicast_rows():
                want[(rec.req.prefix_length, rec.req.prefix, LOCAL)] = ("local", k, rec)
        else:
            for (_family, prefix), rec in world.received.get(source, {}).items():
                addr, length = prefix.split("/")
                want[(int(length), addr, source)] = ("received", source, rec)
        assert set(keyed) == set(want), (
            "received keys", source, set(keyed) - set(want), set(want) - set(keyed))
        for k, (kind, ident, rec) in want.items():
            if kind == "received":
                check_received_row(rec, keyed[k], ident, selected=False)
            else:
                check_local_path_row(world, rec, keyed[k], selected=False)

    def _compare_local_path_rows(self, world, rows):
        want = {(rec.req.prefix_length, rec.req.prefix, rec.req.path_id): (k, rec)
                for k, rec in world.local_unicast_rows()}
        got = {(r.prefix_length, r.prefix, r.path_id): r for r in rows}
        assert len(got) == len(rows), ("duplicate local rows", rows)
        assert set(got) == set(want), (
            "local keys", set(got) - set(want), set(want) - set(got))
        for k, (_pkey, rec) in want.items():
            check_local_path_row(world, rec, got[k], selected=False)

    def _check_path_dispositions(self, world, key, rec):
        req = pb.ListPathExportDispositionsRequest(
            prefix=rec.req.prefix, prefix_length=rec.req.prefix_length,
            path_id=rec.req.path_id, include_configured=True)
        rows = {}
        while True:
            resp = self.call_ok("ListPathExportDispositions",
                                self.inj.ListPathExportDispositions, req)
            for row in resp.peers:
                rows[row.peer_address] = row
            if not resp.next_page_token:
                break
            req.page_token = resp.next_page_token
        assert set(rows) == {p.address for p in self.spec["peers"]}, rows.keys()
        for peer in self.spec["peers"]:
            row = rows[peer.address]
            want_disp, want_reason = path_disposition(world, peer, rec)
            assert (row.disposition, row.reason) == (want_disp, want_reason), (
                "path disposition", key, peer.address, row.disposition, row.reason,
                want_disp, want_reason)
            assert row.advertised_path_id == 0

    # ------------------------------------------------------------ full compare
    def check_metrics(self, world):
        want = world.expected_gauges(self.spec["peers"])
        for peer in self.spec["peers"]:
            want[("bgp_messages_sent_total", peer.address, "update")] = (
                self.peers[peer.address].updates_seen)
            if world.peer_connected(peer.address):
                wire = world.expected_wire(peer)
                for fam, _pair in ((IPV4_UNICAST, (1, 1)), (IPV6_UNICAST, (2, 1))):
                    fam_label = "ipv4_unicast" if fam == IPV4_UNICAST else "ipv6_unicast"
                    usage = sum(1 for (kind, raw) in wire if kind == fam)
                    want[("bgp_outbound_prefix_usage", peer.address, fam_label)] = usage
                    withheld = False
                    for _key, rec in world.paths.items():
                        path_family = IPV4_UNICAST if ":" not in rec.req.prefix else IPV6_UNICAST
                        if path_family != fam:
                            continue
                        out, reason = world.path_exported(peer, rec)
                        if out is None and reason == "outbound_prefix_limit":
                            withheld = True
                    want[("bgp_outbound_prefix_blocking", peer.address, fam_label)] = int(withheld)
                    if peer.limit is not None and fam == IPV4_UNICAST:
                        want[("bgp_outbound_prefix_limit", peer.address, fam_label)] = peer.limit
                        if peer.address in world.admitted:
                            want[("bgp_outbound_prefix_headroom", peer.address, fam_label)] = peer.limit - usage
                    # When this peer is caught up, headroom is the limit minus usage
                    # even before a prefix is withheld.
                    if peer.limit is not None and fam == IPV4_UNICAST:
                        want[("bgp_outbound_prefix_headroom", peer.address, fam_label)] = peer.limit - usage
        want[("bgp_injection_leases", "", "")] = sum(
            1 for l in world.leases.values() if l.live())
        got = self.gauge_map()
        relevant = {
            "bgp_rib_loc_prefixes", "bgp_rib_prefixes", "bgp_rib_adj_out_prefixes",
            "bgp_messages_sent_total", "bgp_injection_lease_expiries_total",
            "bgp_sighup_reload_outcomes_total", "bgp_injection_leases",
            "bgp_outbound_prefix_usage", "bgp_outbound_prefix_limit",
            "bgp_outbound_prefix_headroom", "bgp_outbound_prefix_blocking",
        }
        keys = {k for k in set(got) | set(want) if k[0] in relevant}
        diffs = []
        for k in sorted(keys):
            if got.get(k, 0) != want.get(k, 0):
                diffs.append((k, got.get(k), want.get(k)))
        return diffs

    def await_settled(self, world):
        world.recompute_admissions(self.spec["peers"])

        def probe():
            self.drain_peers()
            problems = self.compare_wire(world)
            if problems:
                return ("wire", problems)
            diffs = self.check_metrics(world)
            if diffs:
                return ("metrics", diffs)
            return None
        eventually(probe, 8)

    def check(self, world):
        self.await_settled(world)
        world.recompute_admissions(self.spec["peers"])
        self.check_count += 1
        self.check_flow_routes(world)
        self.check_leases(world)
        self.check_unicast(world)
        self.await_audit()


# ------------------------------------------------------------------- helpers

def check_row_fields(req, row, mode, rec, world):
    assert row.peer_address == LOCAL, row
    assert row.afi_safi == req.afi_safi and row.rd == req.rd, row
    assert list(row.components) == list(req.components), (row.components, req.components)
    assert not row.as_path and not row.stale and not row.llgr_stale, row
    assert sorted(map(fm.community, req.actions)) == sorted(map(fm.community, row.actions)), (req, row)
    assert list(row.communities) == list(req.communities), (row.communities, req.communities)
    _, ext, ipv6 = fm.attrs(req)
    assert b"".join(int(v).to_bytes(8, "big") for v in row.extended_communities) == ext, (req, row)
    assert b"".join(row.ipv6_extended_communities) == ipv6, row
    if mode == "local":
        if rec.kind == "plain":
            assert row.injection_owner == "" and not row.HasField("lease_generation")
            assert not row.HasField("lease_remaining_ms")
            assert not row.HasField("admission_revision")
        else:
            assert row.injection_owner == rec.owner, (row.injection_owner, rec.owner)
            assert row.HasField("lease_generation")
            lease = world.leases.get(rec.owner)
            if lease is not None and lease.live():
                assert row.lease_generation == lease.generation
                assert row.HasField("lease_remaining_ms") and row.lease_remaining_ms > 0
            if rec.kind == "guarded":
                assert row.admission_revision == rec.revision
            else:
                assert not row.HasField("admission_revision")
    else:
        assert row.injection_owner == "" and not row.HasField("lease_generation")
        assert not row.HasField("lease_remaining_ms")
        assert not row.HasField("admission_revision")


def world_disposition(world, peer, rec):
    if not world.peer_connected(peer.address):
        return pb.PATH_EXPORT_DISPOSITION_NOT_ESTABLISHED, "not_established"
    out, reason = world.flow_exported(peer, rec)
    if out is None:
        return pb.PATH_EXPORT_DISPOSITION_WITHHELD, reason
    return pb.PATH_EXPORT_DISPOSITION_COMMITTED, ""


def path_disposition(world, peer, rec):
    if not world.peer_connected(peer.address):
        return pb.PATH_EXPORT_DISPOSITION_NOT_ESTABLISHED, "not_established"
    out, reason = world.path_exported(peer, rec)
    if out is None:
        return pb.PATH_EXPORT_DISPOSITION_WITHHELD, reason
    return pb.PATH_EXPORT_DISPOSITION_COMMITTED, ""


def check_received_row(rec, row, source, selected):
    assert row.peer_address == source, row
    assert row.local_pref == rec.attrs.get("lp", 100), row
    assert row.origin == rec.attrs.get("origin", 0), row
    assert list(row.as_path) == list(rec.attrs.get("path", [])), row
    assert row.communities == list(rec.attrs.get("comm", [])), row
    assert row.next_hop == rec.attrs.get("nh", ""), row
    assert row.stale == rec.stale, (row.stale, rec.stale)
    assert row.best == selected, (row.best, selected)


def check_local_path_row(world, rec, row, selected):
    r = rec.req
    assert row.peer_address == LOCAL, row
    assert row.prefix == r.prefix and row.prefix_length == r.prefix_length, row
    assert row.path_id == r.path_id, row
    assert row.origin == r.origin, row
    assert list(row.as_path) == list(r.as_path), row
    assert row.local_pref == (r.local_pref if r.HasField("local_pref") else 100), row
    assert row.communities == list(r.communities), row
    assert row.best == selected, row
    if rec.kind != "plain":
        assert row.injection_owner == rec.owner, (row.injection_owner, rec.owner)
        assert row.HasField("lease_generation")
        lease = world.leases.get(rec.owner)
        if lease is not None and lease.live():
            assert row.lease_generation == lease.generation
            assert row.HasField("lease_remaining_ms") and row.lease_remaining_ms > 0
    else:
        assert row.injection_owner == "", row
        assert not row.HasField("lease_generation")
        assert not row.HasField("lease_remaining_ms")
