"""Exercise actual scrapes, dashboards and peer incidents on a private bridge."""

import argparse
import base64
from contextlib import ExitStack
from ipaddress import ip_network
import json
import os
from pathlib import Path
import re
import runpy
import secrets
import subprocess
import tempfile
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from replay import PROMETHEUS, RULES, replay

ROOT = RULES.parents[1]
CONSUMERS = runpy.run_path(str(ROOT / "scripts/check-metric-consumers.py"))
DASHBOARDS = CONSUMERS["DASHBOARD_CHECK"]


def docker(*args):
    return subprocess.check_output(["docker", *args], text=True).strip()


def until(what, check, timeout=45):
    deadline = time.monotonic() + timeout
    while True:
        try:
            result = check()
            if result:
                return result
        except (URLError, ConnectionError) as error:
            result = error
        if time.monotonic() >= deadline:
            raise TimeoutError(f"{what}: {result}")
        time.sleep(0.25)


def api(url, body=None, auth=None):
    headers = {"Content-Type": "application/json"}
    if auth:
        headers["Authorization"] = auth
    req = Request(url, headers=headers, data=json.dumps(body).encode() if body else None)
    try:
        with urlopen(req, timeout=10) as response:
            return json.load(response)
    except HTTPError as error:
        if error.code == 503:
            raise
        raise RuntimeError(f"{url}: {error.read().decode()}") from error


def query(endpoint, expr):
    result = api(endpoint + "/api/v1/query?" + urlencode({"query": expr}))
    if result["status"] != "success":
        raise ValueError(result)
    return result["data"]["result"]


def check_dashboards(grafana, auth, prom, instances, summaries):
    def call(path, body=None):
        return api(grafana + "/api/" + path, body, auth)

    until("Grafana", lambda: call("health")["database"] == "ok")
    uid = call("datasources", {"type": "prometheus", "name": "lab", "url": prom,
                               "access": "proxy", "isDefault": True})["datasource"]["uid"]
    proxy = f"datasources/proxy/uid/{uid}/api/v1/"
    # Compare All with each isolated query at the same scrape instant. A new
    # sample between requests would otherwise change rates and time() gauges.
    instant = time.time()

    def evaluate(expression, instance):
        expr = expression.replace("$instance", instance)
        params = urlencode({"query": expr, "time": instant})
        rows = call(proxy + "query?" + params)["data"]["result"]
        return sorted(rows, key=lambda row: sorted(row["metric"].items()))

    for path in sorted((ROOT / "docs/grafana").glob("*.json")):
        saved = call("dashboards/db", {"dashboard": json.loads(path.read_text())})
        board = call("dashboards/uid/" + saved["uid"])["dashboard"]
        for var in board["templating"]["list"]:
            if var["type"] != "query":
                continue
            parsed = re.fullmatch(r"label_values\((.+), (\w+)\)", var["query"])
            if not parsed:
                raise ValueError(var["query"])
            selector, label = parsed.groups()
            for instance in [*instances, ".*"]:
                match = selector.replace("$instance", instance)
                values = call(proxy + f"label/{label}/values?" + urlencode({"match[]": match}))["data"]
                if label == "instance" and set(values) != set(instances):
                    raise AssertionError(values)
                if label == "peer" and instance != ".*" and set(values) != set(summaries[instance]):
                    raise AssertionError((instance, values))
        empty = []
        count = 0
        for panel in DASHBOARDS.all_panels(board["panels"]):
            for target in panel.get("targets", []):
                count += 1
                key = str(panel["id"]) + target["refId"]
                expr = target["expr"].replace("$__rate_interval", "1m")
                expr = re.sub(r"\$(peer|vrf)\b", ".*", expr)
                rows = evaluate(expr, ".*")
                if not rows:
                    empty.append(key)
                if any(row["metric"].get("instance") not in instances for row in rows):
                    raise AssertionError(f"{key}: lost instance: {expr}: {rows[:2]}")
                for instance in instances:
                    selected = evaluate(expr, instance.replace(".", r"\\."))
                    subset = [r for r in rows if r["metric"].get("instance") == instance]
                    if selected != subset:
                        raise AssertionError(f"{key}: All disagrees with {instance}: {expr}")
                if path.stem == "rustbgpd-overview":
                    compare(panel["title"], target["refId"], rows, summaries)
        print(f"{saved['uid']}: {count} queries; empty: {', '.join(empty)}")


def compare(title, ref, rows, summaries):
    health = {"Peers registered for distribution": "active_peers",
              "Loc-RIB routes (all families)": "total_routes"}
    paths = {"Adj-RIB-In paths per peer": "prefixes_received",
             "Adj-RIB-Out paths per peer": "prefixes_sent"}
    if title in health:
        expected = {i: peers.health[health[title]] for i, peers in summaries.items()}
        actual = {r["metric"]["instance"]: float(r["value"][1]) for r in rows}
    elif title in paths or title in ("Peer administrative / session truth",
                                     "Session truth by member identity", "Slow peers"):
        expected = {}
        for instance, peers in summaries.items():
            for addr, peer in peers.items():
                if title in paths:
                    if peer["state"] != "Established":
                        continue
                    value = peer[paths[title]]
                elif title == "Slow peers":
                    value = peer.get("slow_peer", False)
                elif title == "Peer administrative / session truth" and ref == "A":
                    value = peer["admin_state"] == "enabled"
                else:
                    value = peer["state"] == "Established"
                expected[instance, addr] = value
        actual = {(r["metric"]["instance"], r["metric"]["peer"]): float(r["value"][1]) for r in rows}
    else:
        return
    if actual != expected or len(actual) != len(rows):
        raise AssertionError(f"{title}/{ref}: dashboard {actual}, rbgp {expected}")
    print(title, ref, actual)


class Snapshot(dict):
    def __init__(self, cli, node):
        self.health = cli(node, "health")
        super().__init__((row["address"], row) for row in cli(node, "summary"))


def exercise(stack, work, args):
    network = "monitor-" + secrets.token_hex(5)
    docker("network", "create", "--internal", network)
    stack.callback(docker, "network", "rm", network)
    subnet = ip_network(json.loads(docker("network", "inspect", network))[0]["IPAM"]["Config"][0]["Subnet"])

    def ip(node):
        return str(subnet[node])

    def launch(node, *cmd):
        cid = docker("run", "-d", "--network", network, "--ip", ip(node), *cmd)
        stack.callback(docker, "rm", "-fv", cid)
        return cid

    def config(name, text):
        path = work / name
        path.write_text(text)
        path.chmod(0o644)
        return f"{path}:/{name}:ro"

    def cli(node, *cmd):
        addr = f"unix://{work}/{node}/grpc.sock"
        return json.loads(subprocess.check_output([args.bin_dir / "rbgp", "-s", addr, "--json", *cmd]))

    instances = [f"{ip(node)}:9179" for node in (2, 3)]
    prom = f"http://{ip(6)}:9090"
    source = (RULES / "rustbgpd-alerts.yml").read_text()
    rules = re.sub(r"(?m)^( +interval: )1h$", r"\g<1>1s", source)
    if args.faults:
        rules = re.sub(r"(?m)^( +for: )[1-9]\d*[mh]$", r"\g<1>5s", rules)
        rules = rules.replace("[10m]", "[12s]")
    scrape = f"""global:
  evaluation_interval: 1s
  scrape_interval: {args.scrape}s
  scrape_timeout: 1s
rule_files: [/alerts.yml]
scrape_configs:
  - job_name: rustbgpd
    static_configs:
      - targets: {json.dumps(instances)}
"""
    password = secrets.token_hex(16)
    auth = "Basic " + base64.b64encode(f"admin:{password}".encode()).decode()
    launch(7, "-e", f"GF_SECURITY_ADMIN_PASSWORD={password}", "-e", "GF_PLUGINS_PREINSTALL_DISABLED=true",
           "grafana/grafana:13.4.1@"
           "sha256:5733544633c2af3000acf7cb689848aaa9a87f8562d15e3f27b3f0f1341263a7")
    frr = f"""router bgp 65004
 bgp router-id {ip(4)}
 no bgp ebgp-requires-policy
 no bgp network import-check
 bgp disable-ebgp-connected-route-check
 neighbor {ip(2)} remote-as 65000
 neighbor {ip(2)} passive
 neighbor {ip(3)} remote-as 65000
 neighbor {ip(3)} passive
 address-family ipv4 unicast
  network 192.0.2.0/24
 exit-address-family
"""
    launch(4, "-v", config("bgpd.conf", frr), "quay.io/frrouting/frr@sha256:e995beaa50fdc9edb35eadcfefa29b7f062cc06f2b812613789b68fa541554d2",
           "/usr/lib/frr/bgpd", "-S", "-Z", "-n", "-f", "/bgpd.conf")
    bird_conf = f"""router id {ip(5)};
protocol device {{}}
protocol bgp upstream {{
  local {ip(5)} as 65005; neighbor {ip(2)} as 65000;
  connect retry time 1; connect delay time 1; error wait time 0, 0;
  ipv4 {{ import none; export all; }};
}}
protocol static healthy_routes {{ ipv4;
  route 198.51.100.0/24 blackhole;
}}
protocol static excess {{ disabled; ipv4;
  route 203.0.113.0/24 blackhole;
  route 198.18.0.0/24 blackhole;
}}
"""
    bird_mount = config("bird.conf", bird_conf)
    if args.full_table:
        with (work / "bird.conf").open("a") as table:
            table.write("protocol static full_table { ipv4;\n")
            for i in range(1_000_000):
                table.write(f"route 10.{i >> 16}.{(i >> 8) & 255}.{i & 255}/32 blackhole;\n")
            table.write("}\n")
    bird = launch(5, "-v", bird_mount, "bird:v2.20.1-m104", "bird", "-d", "-c", "/bird.conf")
    launch(6, "-v", config("prometheus.yml", scrape), "-v", config("alerts.yml", rules),
           PROMETHEUS, "--config.file=/prometheus.yml")
    nodes = {}
    for node in (2, 3):
        state = work / str(node)
        state.mkdir(mode=0o700)
        cfg = f"""[global]
asn = 65000
router_id = "{ip(node)}"
listen_port = 179
runtime_state_dir = "/state"
ebgp_requires_policy = true
[global.telemetry]
prometheus_addr = "{ip(node)}:9179"
log_format = "json"
[policy]
import_chain = ["accept"]
export_chain = ["reject"]
[policy.definitions.accept]
default_action = "permit"
[policy.definitions.reject]
default_action = "deny"
[[neighbors]]
address = "{ip(4)}"
remote_asn = 65004
[[neighbors]]
address = "{ip(8)}"
remote_asn = 65008
admin_down = true
"""
        if node == 2:
            cfg += f"""[[neighbors]]
address = "{ip(5)}"
remote_asn = 65005
max_prefixes = {2000000 if args.full_table else 2}
"""
        (state / "config.toml").write_text(cfg)
        nodes[node] = launch(node, "--user", f"{os.getuid()}:{os.getgid()}", "-v", f"{state}:/state",
                             "-v", f"{args.bin_dir}/rustbgpd:/rustbgpd:ro", "ubuntu:26.04",
                             "/rustbgpd", "/state/config.toml")

    def converged():
        if docker("inspect", "-f", "{{.State.Running}}", bird) != "true":
            raise RuntimeError("BIRD exited before convergence")
        rows = query(prom, "sum by (instance) (bgp_rib_loc_prefixes)")
        return {r["metric"]["instance"]: float(r["value"][1]) for r in rows} == {
            instances[0]: 1000002 if args.full_table else 2, instances[1]: 1}

    def scraped():
        up = query(prom, 'up{job="rustbgpd"} == 1')
        return len(up) == len(instances) and not query(prom, 'ALERTS{alertname="RustbgpdDown"}')

    def healthy(restarted=False):
        groups = api(prom + "/api/v1/rules")["data"]["groups"]
        loaded = [r for group in groups for r in group["rules"]]
        if len(loaded) != len(CONSUMERS["rule_expressions"](source)) or any(r["health"] != "ok" for r in loaded):
            raise AssertionError([(r["name"], r.get("lastError")) for r in loaded if r["health"] != "ok"])
        elapsed = max(1, int(time.time() - baseline))
        fired = query(prom, f'max_over_time(ALERTS{{alertstate="firing"}}[{elapsed}s])')
        actual = {(r["metric"]["alertname"], r["metric"]["instance"]) for r in fired}
        expected = {("RustbgpdRestarted", instances[1])} if restarted else set()
        if actual != expected:
            raise AssertionError(f"Expected {expected}, saw {fired}")
        print(f"Healthy: {len(loaded)} rules, no unexpected firing")

    def alert(name, state, peer=None):
        selector = f'ALERTS{{alertname="{name}",alertstate="{state}"'
        if peer:
            selector += f',peer="{ip(peer)}"'
        return query(prom, selector + "}")

    def observe(name, peer=None):
        for state in ("pending", "firing"):
            until(f"{name} {state}", lambda state=state: alert(name, state, peer), 20)
            print(name, state)

    def ended(name):
        until(name + " resolution", lambda: not query(prom, f'ALERTS{{alertname="{name}"}}'))
        print(name, "resolved")

    # Prometheus starts before the daemons and can report them down until then.
    baseline = 0.0

    try:
        until("both targets", scraped)
        baseline = time.time()
        until("first tables", converged, 600 if args.full_table else 60)
        print("Initial convergence", instances)
        if not args.full_table:
            path = work / "2/config.toml"
            path.write_text(path.read_text().replace('export_chain = ["reject"]', 'export_chain = ["accept"]'))
        docker("kill", "-s", "HUP", nodes[2])
        until("successful SIGHUP", lambda: query(prom, 'bgp_sighup_reload_outcomes_total{outcome="complete"} > 0'))
        snapshots = {instance: Snapshot(cli, node) for node, instance in zip(nodes, instances)}
        check_dashboards(f"http://{ip(7)}:3000", auth, prom, instances, snapshots)
        healthy()
        cli(3, "prepare-restart")
        docker("stop", nodes[3])
        docker("start", nodes[3])
        until("planned restart", lambda: alert("RustbgpdRestarted", "firing"), 60)
        until("reconvergence", converged)
        healthy(restarted=True)
        if not args.faults:
            return
        ended("RustbgpdRestarted")
        docker("exec", bird, "birdc", "disable", "healthy_routes")
        observe("BgpPeerAdjRibInEmpty", 5)
        docker("exec", bird, "birdc", "enable", "healthy_routes")
        ended("BgpPeerAdjRibInEmpty")
        docker("exec", bird, "birdc", "disable", "upstream")
        observe("BgpSessionNotEstablished", 5)
        docker("exec", bird, "birdc", "enable", "upstream")
        ended("BgpSessionNotEstablished")
        until("BIRD back", converged)
        docker("exec", bird, "birdc", "enable", "excess")
        for name in ("BgpMaxPrefixLatched", "BgpMaxPrefixLimitExceeded"):
            until(name, lambda name=name: alert(name, "firing", 5), 15)
            print(name, "firing")
        docker("exec", bird, "birdc", "disable", "excess")
        cli(2, "neighbor", ip(5), "enable")
        ended("BgpMaxPrefixLatched")
        until("prefix recovery", converged)
        ended("BgpMaxPrefixLimitExceeded")
        docker("stop", nodes[3])
        observe("RustbgpdDown")
        docker("start", nodes[3])
        ended("RustbgpdDown")
        until("target recovered", converged)
    except Exception:
        for cid in [bird, *nodes.values()]:
            print(docker("logs", "--tail", "6", cid))
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, default=ROOT / "target/debug")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--faults", action="store_true")
    mode.add_argument("--full-table", action="store_true")
    args = parser.parse_args()
    args.bin_dir = args.bin_dir.resolve(strict=True)
    args.scrape = 15 if args.full_table else 1
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        exercise(stack, Path(tmp), args)
    if args.faults:
        replay()


if __name__ == "__main__":
    main()
