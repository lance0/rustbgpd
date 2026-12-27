#!/usr/bin/env python3
"""Two FlowSpec controllers and four real neighbors on one private bridge.

Runs the executable branch probe:
  * IPv4/IPv6 FlowSpec rules injected through each controller's rbgp CLI,
    simultaneously and in staggered order, then withdrawn;
  * rest comparison of selected/local/advertised views, neighbor RIBs and
    metrics;
  * documented graceful-shutdown drain probe;
  * maintenance (drain rules, prepared restart, re-inject) and crash
    (SIGKILL, restart, re-inject) observations with per-neighbor path-count
    durations.

The lab owns its network and containers, publishes no ports and removes them
on exit.  It writes flow-report.json and logs under --output and prints the
summary path.  Run with the built binaries:
  python3 tests/interop/redundant-pair/flow.py --bin-dir target/debug --output flow-lab
"""

import argparse
import hashlib
import json
import re
import shlex
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from flow_neighbors import (  # noqa: E402
    CONTROLLERS, NATIVE, NATIVE_LIMITS, NEIGHBORS, RULES, SUBNET,
    V6_SUBNET, Neighbor, Node, docker, make_network, wait_for,
)
from run import BASE
from flow_wire import WireObserver  # noqa: E402


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _json_or_error(text, label):
    start = min((i for i in (text.find("{"), text.find("[")) if i >= 0), default=-1)
    if start < 0:
        raise RuntimeError(f"{label}: no JSON in {text[:400]!r}")
    return json.loads(text[start:])


class Controller:
    def __init__(self, stack, net, slot, ip, binaries, log_dir):
        self.slot, self.ip, self.binaries, self.log_dir = slot, ip, binaries, log_dir
        mounts = []
        for name in ("rustbgpd", "rbgp"):
            mounts += ["-v", f"{binaries / name}:/usr/local/bin/{name}:ro"]
        self.node = Node(stack, net, int(ip.rsplit(".", 1)[1]), "10.231.142.", "2001:db8:142::",
                         BASE, mounts)
        self.node.exec("mkdir -p -m 700 /state /lab")
        self.node.write(self.config())
        self.started = False
        self.on_stop = None

    def config(self):
        lines = [
            "config_epoch = 2",
            "[global]",
            "asn = 64512",
            f'router_id = "{self.ip}"',
            f'listen_addresses = ["{self.ip}"]',
            "listen_port = 179",
            'runtime_state_dir = "/state"',
            "ebgp_requires_policy = true",
            "[global.telemetry]",
            'prometheus_addr = "0.0.0.0:9179"',
            'log_format = "json"',
        ]
        for key, ip in NEIGHBORS:
            families = ["ipv4_flowspec", "ipv6_flowspec"]
            lines += [
                "[[neighbors]]",
                f'address = "{ip}"',
                "remote_asn = 64512",
                f'description = "flow-{key}"',
                "hold_time = 30",
                f"families = {json.dumps(families)}",
                "graceful_restart = true",
                "gr_restart_time = 10",
                "llgr_stale_time = 30",
            ]
        return "\n".join(lines) + "\n"

    def alive(self):
        try:
            return self.node.exec(
                "test -f /pid && kill -0 $(cat /pid) >/dev/null 2>&1 && echo yes"
            ).strip() == "yes"
        except Exception:
            return False

    def ready(self):
        if not self.alive():
            return False
        try:
            self.node.exec("test -S /state/grpc.sock")
            self.node.exec("rbgp --addr unix:///state/grpc.sock health >/dev/null")
            return True
        except Exception:
            return False

    def launch(self):
        self.node.launch("TOKIO_WORKER_THREADS=2 RUST_LOG=info exec rustbgpd /lab/peer.conf")
        wait_for(self.ready, 20, label=f"controller {self.slot} ready")
        self.started = True

    def cli_raw(self, *args):
        cmd = "rbgp --addr unix:///state/grpc.sock " + " ".join(shlex.quote(str(a)) for a in args)
        return self.node.exec(cmd)

    def cli(self, *args, json_output=True):
        args = list(args)
        if json_output:
            args.insert(0, "-j")
        out = self.cli_raw(*args)
        return _json_or_error(out, f"controller {self.slot} {' '.join(map(str, args))}") \
            if json_output else out

    def rule_action(self, action, rule):
        args = ["flowspec", action, "-a", rule["family"]]
        for match in rule["match"]:
            args += ["--match", match]
        if action == "add":
            for act in rule["action"]:
                args += ["--action", act]
        res = self.cli(*args)
        assert isinstance(res, dict) and res.get("ok") is True, res
        return res.get("outcome")

    def prepare_restart(self):
        out = self.cli_raw("prepare-restart")
        if not out.strip():
            raise RuntimeError(f"controller {self.slot} prepare-restart returned no output")
        if "Restart prepared" in out:
            return out.strip()
        parsed = _json_or_error(out, "prepare-restart")
        if not isinstance(parsed, (dict, list)) or not parsed:
            raise RuntimeError(f"controller {self.slot} prepare-restart returned {out[:300]!r}")
        return parsed

    def stop(self, signal="TERM", prepare=False):
        info = self.prepare_restart() if prepare else None
        pid = self.node.exec("cat /pid").strip()
        self.node.exec(f"kill -{signal} {pid}")
        wait_for(lambda: not self.alive(), 15, label=f"controller {self.slot} exit")
        self.started = False
        if self.on_stop is not None:
            self.on_stop()
        return info

    def neighbors(self):
        rows = self.cli("neighbor")
        if isinstance(rows, dict):
            rows = rows.get("neighbors", [rows])
        return {row.get("address"): row for row in rows}

    def wait_established(self, timeout=25):
        expected = {ip for _, ip in NEIGHBORS}

        def probe():
            rows = self.neighbors()
            return all(rows.get(ip, {}).get("state") == "Established" for ip in expected)

        wait_for(probe, timeout, label=f"controller {self.slot} sessions")

    def neighbor_summary(self):
        out = {}
        for _, ip in NEIGHBORS:
            row = self.cli("neighbor", ip)
            neg = row.get("negotiated_session") or {}
            keys = ("families", "peer_route_refresh", "peer_enhanced_route_refresh",
                    "peer_extended_message", "notification_graceful_restart",
                    "remote_router_id", "four_octet_as")
            out[ip] = {
                "address": row.get("address", ip),
                "state": row.get("state"),
                "remote_asn": row.get("remote_asn"),
                "negotiated_session": {k: neg.get(k) for k in keys} if neg else None,
            }
        return out

    def filtered_metrics(self):
        script = (
            "python3 - <<'EOF'\n"
            "import urllib.request\n"
            "print(urllib.request.urlopen('http://127.0.0.1:9179/metrics', timeout=3).read().decode())\n"
            "EOF\n"
        )
        text = self.node.exec("sh -s", script)
        out = {}
        for line in text.splitlines():
            if not line or line.startswith("#"):
                continue
            m = re.match(r"^([a-zA-Z_:][a-zA-Z0-9_:]*)(\{(.*)\})?\s+(\S+)$", line)
            if not m:
                continue
            name, labels, value = m.group(1), m.group(3) or "", m.group(4)
            if name.endswith("_total") or name.startswith(("process_", "rust_")):
                continue
            if "flowspec" in labels or name in (
                "bgp_rib_loc_prefixes", "bgp_rib_prefixes", "bgp_rib_adj_out_prefixes",
                "bgp_peer_session_established", "bgp_session_established",
            ):
                out[f"{name}{{{labels}}}"] = value
        return out

    def log(self):
        try:
            return self.node.exec("cat /log 2>/dev/null || true")
        except Exception:
            return ""


class Recorder:
    """Continuously sample neighbor RIBs and later fold samples into phases."""

    def __init__(self, lab, interval=0.1):
        self.lab, self.interval = lab, interval
        self.samples = []
        self.errors = []
        self.lock = threading.Lock()
        self.latest = {}
        self.stop_event = threading.Event()
        self.thread = None
        self.pool = ThreadPoolExecutor(max_workers=len(lab.neighbors))

    def sample_once(self):
        futures = {n.key: self.pool.submit(n.sample) for n in self.lab.neighbors}
        raw = {}
        for key, future in futures.items():
            raw[key] = future.result()
        t = time.monotonic()
        state = {}
        for neighbor in self.lab.neighbors:
            per_rule = {}
            for rule in RULES:
                paths = raw.get(neighbor.key, {}).get(rule["id"], {})
                per_rule[rule["id"]] = {
                    "count": len(paths),
                    "stale": sum(1 for p in paths.values() if p.get("stale")),
                    "slots": sorted(paths),
                }
            state[neighbor.key] = per_rule
        with self.lock:
            self.samples.append((t, state))
            self.latest = state
        return state

    def _loop(self):
        while not self.stop_event.is_set():
            try:
                self.sample_once()
            except Exception as exc:
                with self.lock:
                    self.errors.append(repr(exc))
            self.stop_event.wait(self.interval)

    def start(self):
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()
        wait_for(lambda: self.latest, 20, label="first neighbor sample")

    def stop(self):
        self.stop_event.set()
        if self.thread:
            self.thread.join(timeout=10)
        self.pool.shutdown(wait=False)

    def wait_counts(self, expected, timeout=10, label="paths"):
        """expected: {neighbor_key: path_count} applied to every rule."""
        deadline = time.monotonic() + timeout
        while True:
            with self.lock:
                latest = self.latest
            if latest:
                ok = all(
                    latest.get(nkey, {}).get(rule["id"], {}).get("count") == count
                    for nkey, count in expected.items() for rule in RULES
                )
                if ok:
                    return True, time.monotonic() - (deadline - timeout)
            if time.monotonic() >= deadline:
                return False, timeout
            time.sleep(0.05)

    def phase_durations(self, phases):
        with self.lock:
            samples = list(self.samples)
        result = {}
        for phase in phases:
            start, end = phase["start"], phase["end"]
            if end is None:
                continue
            durations, transitions = {}, {}
            intervals = [(max(start, t), min(end, samples[i + 1][0] if i + 1 < len(samples) else end), state)
                         for i, (t, state) in enumerate(samples)
                         if t < end and (i + 1 == len(samples) or samples[i + 1][0] > start)]
            for neighbor in self.lab.neighbors:
                durations[neighbor.key], transitions[neighbor.key] = {}, {}
                for rule in RULES:
                    rid = rule["id"]
                    totals = {"0s": 0.0, "1s": 0.0, "2s": 0.0, "stale_s": 0.0}
                    trans = []
                    prev = None
                    for a, b, state in intervals:
                        st = state[neighbor.key][rid]
                        count, stale = st["count"], st["stale"]
                        totals[f"{count}s"] += b - a
                        totals["stale_s"] += (b - a) if stale else 0.0
                        marker = (count, stale, tuple(st.get("slots", [])))
                        if prev is None or marker != prev:
                            trans.append({"t": round(a - start, 3), "count": count,
                                          "stale": stale, "slots": list(st.get("slots", []))})
                            prev = marker
                    durations[neighbor.key][rid] = {k: round(v, 3) for k, v in totals.items()}
                    transitions[neighbor.key][rid] = trans
            result[phase["name"]] = {
                "duration_s": round(end - start, 3),
                "path_durations_s": durations,
                "transitions": transitions,
            }
        return result


class Lab:
    def __init__(self, stack, binaries, output):
        self.stack, self.binaries, self.output = stack, binaries, output
        self.wire = None
        self.net = "pair-flow-" + __import__("uuid").uuid4().hex[:10]
        make_network(self.net)
        stack.callback(docker, "network", "rm", self.net)
        self.neighbors = []
        for key, ip in NEIGHBORS:
            self.neighbors.append(Neighbor(stack, self.net, key, ip))
        self.by_key = {n.key: n for n in self.neighbors}
        self.controllers = {
            slot: Controller(stack, self.net, slot, ip, binaries, output)
            for slot, ip in CONTROLLERS.items()
        }
        self.events = []

    def start(self):
        for neighbor in self.neighbors:
            neighbor.start()
        self.wire = WireObserver(self.stack, self.net, self.by_key["openbgp"], self.output)
        self.by_key["openbgp"].wire = self.wire
        for slot, controller in self.controllers.items():
            controller.on_stop = lambda slot=slot: self.wire.disconnect(slot)
        for controller in self.controllers.values():
            controller.launch()
        for controller in self.controllers.values():
            controller.wait_established()

    def mark(self, kind, **data):
        self.events.append({"t": round(time.monotonic(), 3), "kind": kind, **data})

    def concurrent(self, action, rules):
        results, errors = {}, {}
        barrier = threading.Barrier(2)

        def run(slot):
            barrier.wait()
            started = time.monotonic()
            try:
                outcomes = []
                for rule in rules:
                    outcomes.append((rule["id"], self.controllers[slot].rule_action(action, rule)))
                results[slot] = {"outcomes": outcomes, "elapsed_s": round(time.monotonic() - started, 3)}
            except Exception as exc:
                errors[slot] = repr(exc)

        threads = [threading.Thread(target=run, args=(slot,)) for slot in self.controllers]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        if errors:
            raise RuntimeError(f"concurrent {action} failed: {errors}")
        return results

    def staggered(self, slot, action, rules):
        started = time.monotonic()
        outcomes = [(rule["id"], self.controllers[slot].rule_action(action, rule)) for rule in rules]
        return {"outcomes": outcomes, "elapsed_s": round(time.monotonic() - started, 3)}

    def rest_snapshot(self, label, recorder):
        snapshot = {"controllers": {}, "differences": []}
        for slot, controller in self.controllers.items():
            entry = {
                "selected": controller.cli("flowspec"),
                "neighbors": controller.neighbor_summary(),
                "advertised": {},
                "metrics": controller.filtered_metrics(),
            }
            entry["local"] = controller.cli("flowspec", "received", "0.0.0.0")
            for _, ip in NEIGHBORS:
                entry["advertised"][ip] = controller.cli("flowspec", "advertised", ip)
            snapshot["controllers"][slot] = entry
        a, b = snapshot["controllers"]["a"], snapshot["controllers"]["b"]
        snapshot["differences_detail"] = {}
        for field in ("selected", "local", "neighbors", "advertised", "metrics"):
            if a[field] != b[field]:
                snapshot["differences"].append(field)
                if field == "metrics":
                    snapshot["differences_detail"]["metrics"] = {
                        key: {"a": a[field].get(key), "b": b[field].get(key)}
                        for key in sorted(set(a[field]) | set(b[field]))
                        if a[field].get(key) != b[field].get(key)
                    }
        # Independent neighbor ground truth and vendor-native chosen paths.
        direct = {}
        for neighbor in self.neighbors:
            direct[neighbor.key] = neighbor.sample()
        snapshot["neighbor_paths"] = direct
        snapshot["neighbor_native"] = {n.key: n.describe() for n in self.neighbors}
        snapshot["chosen"] = {}
        for key in sorted(NATIVE):
            snapshot["chosen"][key] = chosen_paths(key, snapshot["neighbor_native"][key])
        snapshot["chosen"]["openbgp"] = "native FlowSpec RIB/best-path unavailable; wire only"
        if self.wire is not None:
            snapshot["openbgp_wire"] = self.wire.summary()
        snapshot["openbgp_native"] = self.by_key["openbgp"].native_evidence()
        snapshot["neighbor_counts"] = {
            key: {r["id"]: len(direct[key].get(r["id"], {})) for r in RULES}
            for key, _ in NEIGHBORS
        }
        self.output.joinpath(f"rest-{label}.json").write_text(json.dumps(snapshot, indent=2, sort_keys=True))
        return snapshot


def _slot_of_peer(peer):
    return next((slot for slot, ip in CONTROLLERS.items() if ip == peer), None)


def chosen_paths(key, native):
    """Extract the neighbor's selected controller slot per rule where visible."""
    if key == "frr":
        out = {}
        for rid, routes in native.items():
            best = sorted({_slot_of_peer(p.get("peerId")) for paths in routes.values()
                           for p in paths if p.get("bestpath") and _slot_of_peer(p.get("peerId"))})
            out[rid] = best
        return out
    if key == "gobgp":
        out = {}
        for rid, rows in native.items():
            best = sorted({_slot_of_peer(p.get("peer")) for paths in rows.values()
                           for p in paths if p.get("best") and _slot_of_peer(p.get("peer"))})
            out[rid] = best
        return out
    if key == "bird":
        out = {}
        for rid, lines in native.items():
            best = set()
            for line in lines:
                slot = _slot_of_peer(CONTROLLERS["a"] if "10.231.142.2" in line else
                                     CONTROLLERS["b"] if "10.231.142.3" in line else "")
                if slot and (" * " in line or line.rstrip().endswith(" *")):
                    best.add(slot)
            out[rid] = sorted(best)
        return out
    return {}


def gshut_probe(neighbors):
    """Check for GRACEFUL_SHUTDOWN in the neighbor RIBs."""
    checks = {}
    for neighbor in neighbors:
        if neighbor.key not in NATIVE:
            continue
        if neighbor.key == "frr":
            script = ("set -e\necho __MARK__v4; vtysh -c 'show bgp ipv4 flowspec detail-routes json'\n"
                      "echo __MARK__v6; vtysh -c 'show bgp ipv6 flowspec detail-routes json'\n")
        elif neighbor.key == "bird":
            script = ("set -e\necho __MARK__v4; birdc -s /lab/bird.ctl show route table flowtab4 all\n"
                      "echo __MARK__v6; birdc -s /lab/bird.ctl show route table flowtab6 all\n")
        else:
            script = ("set -e\necho __MARK__v4; gobgp global rib -a ipv4-flowspec -j\n"
                      "echo __MARK__v6; gobgp global rib -a ipv6-flowspec -j\n")
        text = neighbor.script(script)
        markers = [tok for tok in ("65535:0", "65535,0", "65535, 0", "4294901760", "GRACEFUL_SHUTDOWN",
                                   "graceful-shutdown", '"graceful_shutdown"', "graceful_shutdown")
                   if tok in text]
        checks[neighbor.key] = {"markers": markers, "snippet": text[:1600]}
    return checks


def validate_rest_snapshot(label, snapshot, fail):
    expected = sorted((rule["family"], rule["match"], rule["action"]) for rule in RULES)

    def check_rules(where, rows):
        actual = sorted((row["afi_safi"], row["components"], row["actions"]) for row in rows)
        if actual != expected:
            fail("rule_mismatch", f"{label} {where}: {actual!r}, expected {expected!r}")

    for slot, ctrl in snapshot["controllers"].items():
        check_rules(f"{slot} selected", ctrl["selected"])
        check_rules(f"{slot} local", [r["route"] for r in ctrl["local"] if r["selected"]])
        for key, ip in NEIGHBORS:
            row = ctrl["neighbors"][ip]
            if row["state"] != "Established":
                fail("neighbor_state", f"{label} {slot} {ip}: {row['state']}")
            check_rules(f"{slot} to {key}", ctrl["advertised"][ip])
    for key, counts in snapshot["neighbor_counts"].items():
        for rid, count in counts.items():
            if count != 2:
                fail("neighbor_path_count", f"{label} {key} {rid}: {count}, expected 2")


def run(args):
    binaries = Path(args.bin_dir).resolve()
    for name in ("rustbgpd", "rbgp"):
        if not (binaries / name).is_file():
            raise SystemExit(f"missing {binaries / name}")
    if args.output:
        output = Path(args.output).resolve()
        if output.exists():
            if not output.is_dir():
                raise SystemExit(f"output path is not a directory: {output}")
            if any(output.iterdir()):
                raise SystemExit(f"output directory is not empty: {output}")
        else:
            output.mkdir(parents=True)
    else:
        output = Path(tempfile.mkdtemp(prefix="pair-flow-"))
    output.chmod(0o700)
    report = {
        "subnet": SUBNET,
        "ipv6_subnet": V6_SUBNET,
        "binaries": {n: {"sha256": digest(binaries / n)} for n in ("rustbgpd", "rbgp")},
        "families": {k: ["ipv4_flowspec", "ipv6_flowspec"] for k, _ in NEIGHBORS},
        "native_limits": NATIVE_LIMITS,
        "rules": RULES,
        "leads": [],
        "failures": [],
        "limitations": [
            "Durations are edge-quantized by the continuous neighbor sampler; actual sample interval is recorded.",
            "OpenBGPD 9.3 negotiates FlowSpec but its native RIB query does not display received FlowSpec; its path counts come from an independent incoming wire capture and are not an install/enforcement claim.",
            "FlowSpec has no ExplainBestPath/ExplainAdvertisedRoute surface; rest comparison covers selected, local, advertised and native neighbor views (wire for OpenBGPD).",
            "FRR/BIRD FlowSpec output did not expose a stale flag in this lab; stale visibility is vendor-dependent.",
            "gshut marker checks use native RIB queries for FRR/BIRD/GoBGP; the OpenBGPD wire observer does not decode communities.",
        ],
    }
    def fail(kind, detail):
        report["failures"].append({"kind": kind, "detail": detail})
    error = None
    recorder = None
    phases = []
    rest_one = rest_two = None
    with ExitStack() as stack:
        lab = Lab(stack, binaries, output)
        try:
            lab.start()
            expected_families = {
                k: ["ipv4_flowspec", "ipv6_flowspec"] for k, _ in NEIGHBORS
            }
            negotiated = {slot: c.neighbor_summary() for slot, c in lab.controllers.items()}
            report["negotiated"] = negotiated
            for slot, rows in negotiated.items():
                for key, ip in NEIGHBORS:
                    row = rows.get(ip, {})
                    got = (row.get("negotiated_session") or {}).get("families")
                    if row.get("state") != "Established":
                        fail("neighbor_state", f"{slot} {key}: {row.get('state')}")
                    if sorted(got or []) != sorted(expected_families[key]):
                        fail("family_negotiation", {
                            "controller": slot, "neighbor": key,
                            "expected": expected_families[key], "got": got,
                            "state": row.get("state"),
                        })
            recorder = Recorder(lab)
            recorder.start()
            current = None

            def begin(name):
                nonlocal current
                if current:
                    current["end"] = time.monotonic()
                current = {"name": name, "start": time.monotonic(), "end": None}
                phases.append(current)
                lab.mark("phase", phase=name)

            def end():
                nonlocal current
                if current:
                    current["end"] = time.monotonic()

            expected_empty = {k: 0 for k, _ in NEIGHBORS}
            expected_one = {k: 1 for k, _ in NEIGHBORS}
            expected_two = {k: 2 for k, _ in NEIGHBORS}

            def wait_expected(expected, timeout, label):
                ok, elapsed = recorder.wait_counts(expected, timeout=timeout, label=label)
                lab.mark("wait", label=label, ok=ok, elapsed_s=round(elapsed, 3),
                         expected=expected)
                if not ok:
                    fail("convergence_timeout", {
                        "label": label, "expected": expected,
                        "elapsed_s": round(elapsed, 3), "latest": recorder.latest,
                    })
                return ok

            begin("empty")
            wait_expected(expected_empty, 10, "empty-start")
            time.sleep(0.4)
            end()

            begin("staggered_add_a")
            lab.mark("action", action="staggered_add_a", result=lab.staggered("a", "add", RULES))
            wait_expected(expected_one, 8, "staggered-add-a")
            time.sleep(0.5); end()

            begin("staggered_add_b")
            lab.mark("action", action="staggered_add_b", result=lab.staggered("b", "add", RULES))
            wait_expected(expected_two, 8, "staggered-add-b")
            time.sleep(0.5); end()

            begin("staggered_withdraw_a")
            lab.mark("action", action="staggered_withdraw_a", result=lab.staggered("a", "delete", RULES))
            wait_expected(expected_one, 8, "staggered-withdraw-a")
            time.sleep(0.5); end()

            begin("staggered_withdraw_b")
            lab.mark("action", action="staggered_withdraw_b", result=lab.staggered("b", "delete", RULES))
            wait_expected(expected_empty, 8, "staggered-withdraw-b")
            time.sleep(0.5); end()

            begin("simultaneous_add")
            lab.mark("action", action="simultaneous_add", result=lab.concurrent("add", RULES))
            wait_expected(expected_two, 8, "simultaneous-add")
            time.sleep(0.7); end()

            rest_one = lab.rest_snapshot("one", recorder)
            validate_rest_snapshot("one", rest_one, fail)
            if rest_one["differences"]:
                report["leads"].append({"kind": "rest_differences", "rest": "one",
                                        "fields": rest_one["differences"],
                                        "detail": rest_one.get("differences_detail", {})})

            begin("simultaneous_withdraw")
            lab.mark("action", action="simultaneous_withdraw", result=lab.concurrent("delete", RULES))
            wait_expected(expected_empty, 8, "simultaneous-withdraw")
            time.sleep(0.7); end()

            begin("simultaneous_readd")
            lab.mark("action", action="simultaneous_readd", result=lab.concurrent("add", RULES))
            wait_expected(expected_two, 8, "simultaneous-readd")
            time.sleep(0.7); end()

            # Documented RFC 8326 graceful-shutdown probe on the selected controller.
            begin("gshut_probe")
            before = {n.key: n.sample() for n in lab.neighbors}
            chosen_before = {n.key: chosen_paths(n.key, n.describe()) for n in lab.neighbors
                             if n.key in NATIVE}
            gshut_out = lab.controllers["a"].cli("gshut", "--all", "--yes")
            lab.mark("action", action="gshut_a", result=gshut_out)
            time.sleep(0.8)
            after_gshut = {n.key: n.sample() for n in lab.neighbors}
            gshut_checks = gshut_probe(lab.neighbors)
            chosen_after = {n.key: chosen_paths(n.key, n.describe()) for n in lab.neighbors
                            if n.key in NATIVE}
            cleared = lab.controllers["a"].cli("gshut", "--all", "--clear", "--yes")
            lab.mark("action", action="gshut_clear", result=cleared)
            time.sleep(0.5)
            chosen_cleared = {n.key: chosen_paths(n.key, n.describe()) for n in lab.neighbors
                              if n.key in NATIVE}
            report["gshut"] = {
                "before": before, "after": after_gshut, "marker_checks": gshut_checks,
                "chosen_before": chosen_before, "chosen_after": chosen_after,
                "chosen_after_clear": chosen_cleared,
            }
            if not any(v["markers"] for v in gshut_checks.values()):
                report["leads"].append({"kind": "gshut_marker_not_observed",
                                        "detail": "no GRACEFUL_SHUTDOWN marker visible in vendor FlowSpec RIBs"})
            report["gshut"]["selection_changed"] = chosen_after != chosen_before
            marked = sorted(k for k, v in gshut_checks.items() if v["markers"])
            if chosen_after != chosen_before:
                report["leads"].append({"kind": "gshut_changed_neighbor_selection",
                                        "before": chosen_before, "after": chosen_after})
            elif marked:
                report["leads"].append({
                    "kind": "gshut_marked_but_selection_unchanged",
                    "detail": "GRACEFUL_SHUTDOWN was visible at " + ", ".join(marked)
                              + " but those neighbors kept the draining controller selected",
                    "before": chosen_before, "after": chosen_after,
                })
            end()

            # Crash before preparing any restart: a still-valid GR marker
            # would make this a second planned start.
            begin("crash_kill")
            lab.controllers["b"].stop(signal="KILL", prepare=False)
            lab.mark("action", action="crash_kill_b")
            time.sleep(1.5); end()

            begin("crash_boot")
            lab.controllers["b"].launch()
            lab.controllers["b"].wait_established()
            time.sleep(1.0); end()

            begin("crash_readd")
            lab.mark("action", action="crash_readd_b", result=lab.staggered("b", "add", RULES))
            wait_expected(expected_two, 8, "crash-readd")
            time.sleep(0.7); end()

            # Maintenance with drain: withdraw B's rules, wait, prepared restart, restart, re-inject.
            begin("maintenance_drain_withdraw")
            lab.mark("action", action="maintenance_drain_withdraw_b",
                     result=lab.staggered("b", "delete", RULES))
            wait_expected(expected_one, 8, "maintenance-drain-withdraw")
            time.sleep(1.0); end()

            begin("maintenance_drain_down")
            prep = lab.controllers["b"].stop(prepare=True)
            lab.mark("action", action="maintenance_prepare_restart_b", result=prep)
            time.sleep(1.5)
            lab.controllers["b"].launch()
            lab.controllers["b"].wait_established()
            time.sleep(0.5); end()

            begin("maintenance_drain_readd")
            lab.mark("action", action="maintenance_drain_readd_b",
                     result=lab.staggered("b", "add", RULES))
            wait_expected(expected_two, 8, "maintenance-drain-readd")
            time.sleep(0.7); end()

            # Prepared restart without drain: rules are process-local and lost.
            begin("maintenance_prepared_stop")
            prep2 = lab.controllers["b"].stop(prepare=True)
            lab.mark("action", action="maintenance_prepared_restart_b", result=prep2)
            time.sleep(1.5); end()

            begin("maintenance_prepared_boot")
            lab.controllers["b"].launch()
            lab.controllers["b"].wait_established()
            time.sleep(1.0); end()

            begin("maintenance_prepared_readd")
            lab.mark("action", action="maintenance_prepared_readd_b",
                     result=lab.staggered("b", "add", RULES))
            wait_expected(expected_two, 8, "maintenance-prepared-readd")
            time.sleep(0.7); end()


            end()
            rest_two = lab.rest_snapshot("two", recorder)
            validate_rest_snapshot("two", rest_two, fail)
            if rest_two["differences"]:
                report["leads"].append({"kind": "rest_differences", "rest": "two",
                                        "fields": rest_two["differences"],
                                        "detail": rest_two.get("differences_detail", {})})
        except BaseException as exc:
            import traceback
            error = f"{type(exc).__name__}: {exc}"
            if isinstance(exc, (KeyboardInterrupt, SystemExit)):
                raise
            fail("exception", error + "\n" + traceback.format_exc())
        finally:
            if recorder is not None:
                recorder.stop()
                report["phases"] = recorder.phase_durations(phases)
                report["events"] = lab.events
                report["rest"] = {"one": rest_one, "two": rest_two}
                report["sample_count"] = len(recorder.samples)
                times = [t for t, _ in recorder.samples]
                gaps = [round(b - a, 4) for a, b in zip(times, times[1:])]
                report["sample_interval_median_s"] = sorted(gaps)[len(gaps) // 2] if gaps else None
                report["sampler_errors"] = recorder.errors[:10]
                for err in recorder.errors[:10]:
                    fail("sampler_error", err)
            else:
                report["events"] = lab.events
            if lab.wire is not None:
                report["openbgp_wire_final"] = lab.wire.summary()
            logs = output / "logs"
            logs.mkdir(exist_ok=True)
            for slot, controller in lab.controllers.items():
                try:
                    (logs / f"controller-{slot}.log").write_text(controller.log())
                except Exception as exc:
                    fail("log_save", f"controller-{slot}: {type(exc).__name__}: {exc}")
            for neighbor in lab.neighbors:
                try:
                    (logs / f"neighbor-{neighbor.key}.log").write_text(neighbor.log())
                except Exception as exc:
                    fail("log_save", f"neighbor-{neighbor.key}: {type(exc).__name__}: {exc}")
    report["done"] = error is None and not report["failures"]
    report_path = output / "flow-report.json"
    report_path.write_text(json.dumps(report, indent=2, sort_keys=True, default=list))
    print(json.dumps({"output": str(output), "report": str(report_path),
                      "phases": list(report.get("phases", {})),
                      "leads": len(report.get("leads", [])),
                      "failures": len(report.get("failures", [])),
                      "done": report["done"]}))
    return 0 if report["done"] else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, default=ROOT / "target/debug")
    parser.add_argument("--output", type=Path, default=None)
    args = parser.parse_args()
    if not __debug__:
        parser.error("enable assertions")
    return run(args)


if __name__ == "__main__":
    raise SystemExit(main())
