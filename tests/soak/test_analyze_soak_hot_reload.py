#!/usr/bin/env python3
"""Planted faults for the hot-reload soak: each one must turn its own gate red."""

import csv
import importlib.util
import io
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest

HERE = Path(__file__).resolve().parent
ANALYZER = HERE / "analyze-soak-hot-reload.py"
sys.path.insert(0, str(HERE))
import hot_reload_soak as soak  # noqa: E402

START, SECONDS, ROUNDS = 1_700_000_000, 14400, 16
KINDS, FLIPPING = soak.KINDS, [o for o in soak.OPERATIONS if o not in ("dataset", "refused")]
PAGED_JOBS = ("first_group_build", "initial_replay", "per_client_best_build",
              "reload_build", "source_departure", "source_retirement")
PAGED_CAUSES = (
    "group_changed", "already_dirty", "scan_repair_limit", "cohort_lag", "change_outside_scan",
    "missing_proof", "peer_limit", "daemon_limit", "allocation_failure", "writer_unavailable",
    "commit_refused", "release_fanout", "forced_resync", "selection_release", "ineligible_shape",
    "ungrouped", "replay_cap", "unpublished_table", "prefix_limit", "retained_proof",
    "orf_pending", "proof_state", "proof_budget", "policy_evaluation", "source_changed",
    "lag", "slot_busy", "clean_transition", "owed_row_cap", "inventory_missing",
    "inventory_incomplete", "inventory_rejected", "rs_control_changed", "rs_control_member",
    "dirty_proof_retired", "exact_export", "small_departure", "outbound_credit", "probe_cache_cap",
)
METRICS = """\
bgp_rib_actor_work_duration_seconds_count{work_unit="source_departure_input"} 40
bgp_rib_actor_work_duration_seconds_count{work_unit="source_departure_private"} 90
bgp_rib_paced_fallback_total{cause="ineligible_shape",job="authoritative_cohort"} 900
""" + "".join(
    f'bgp_rib_paced_fallback_total{{cause="{cause}",job="{job}"}} '
    f'{2 if job == "initial_replay" and cause == "lag" else 0}\n'
    for job in PAGED_JOBS for cause in PAGED_CAUSES
) + "bgp_log_lines_dropped_total 0\n"


DAEMON_BANNER = (
    "\n  rustbgpd 0.69.0 | AS 65000 | router-id 10.0.0.1\n"
    "  |- 12 peers (12 eBGP)\n"
    "  |- 2 named policies\n"
    "  |- grpc: unix:///tmp/flagship/grpc.sock\n"
    "  |- metrics: http://127.0.0.1:9179/metrics\n\n"
)


def log_line(level, message, t, **fields):
    stamp = f"{soak.time.strftime('%Y-%m-%dT%H:%M:%S', soak.time.gmtime(t))}Z"
    return json.dumps({"timestamp": stamp, "level": level, "target": "rustbgpd", "fields": {"message": message, **fields}}) + "\n"


class Run:
    """A clean run; a test changes one thing in it."""

    def __init__(self):
        rows = dict.fromkeys(KINDS, 1000)
        self.meta = {"soak_seconds": SECONDS, "sample_interval_sec": 60, "round_limit_sec": 900}
        self.events = [{"t": START, "event": "start", "clients": soak.CLIENTS, "slice_rows": rows}]
        self.log = DAEMON_BANNER + log_line("INFO", "daemon started", START)
        self.metrics = METRICS
        for number in range(1, ROUNDS + 1):
            self.round(number, START + (number - 1) * SECONDS / ROUNDS)
        self.events.append({"t": START + SECONDS, "event": "end", "seconds": SECONDS + 5, "exit_code": 0})
        self.probe = [
            {"t": t, "event": what, "start": t, "seconds": 0.02}
            for t in range(START, START + SECONDS, 10) for what in ("wait", "readyz")
        ]
        self.samples = [
            {"elapsed_sec": s, "rss_mb": 300, "allocated_mb": 100 + s % 7}
            for s in range(60, SECONDS + 60, 60)
        ]

    def round(self, number, start):
        for i, op in enumerate(soak.OPERATIONS):
            t = start + 20 * i
            event = {"t": t + 19, "event": "op", "op": op, "start": t, "end": t + 5, "announced": [], "done": ["flip"]}
            directions = ["deny" if number % 2 else "permit"]
            event["flips"] = {k: directions for k in KINDS} if op in FLIPPING else {}
            if op == "dataset":
                event["flips"] = {"dataset": directions}
            event["moved"] = {k: [900, 900] for k in KINDS}
            if op == "refused":
                event["door"] = "sighup"
                self.log += log_line("ERROR", "SIGHUP reload rejected without runtime effect", int(t) + 1)
            self.events.append(event)
        self.log += log_line("INFO", "peer entered graceful restart", start, peer="127.0.0.12")
        for kind in [*KINDS, "source"]:
            self.events.append({"t": start, "event": "client", "kind": kind, "what": "return", "start": start, "peers": ["127.0.0.12"], "tables": [{"u": [1, 2], "v": [1, 2], "e": [1, 2]}]})
            self.events.append({"t": start, "event": "client", "kind": kind, "what": "slow", "start": start, "unread": [9000]})
        clients = {a: [k, 100, 100] for a, k in soak.CLIENTS.items()}
        self.events.append({"t": start, "event": "quiet", "round": number, "seconds": 8, "equal": True, "clients": clients, "fewest_prefixes": 12500})
        self.events.append({"t": start + 200, "event": "round", "round": number, "start": start})

    def ops(self, name):
        return [e for e in self.events if e["event"] == "op" and e["op"] == name]

    def verdict(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "run.json").write_text(json.dumps(self.meta))
            (root / "events.jsonl").write_text("".join(json.dumps(e) + "\n" for e in self.events))
            (root / "probe.jsonl").write_text("".join(json.dumps(e) + "\n" for e in self.probe))
            (root / "rustbgpd.log").write_text(self.log)
            (root / "metrics.prom").write_text(self.metrics)
            with (root / "samples.csv").open("w", newline="") as f:
                writer = csv.DictWriter(f, [*self.samples[0]])
                writer.writeheader()
                writer.writerows(self.samples)
            p = subprocess.run([sys.executable, str(ANALYZER), folder], capture_output=True, text=True, check=False)
            return p.returncode, json.loads(p.stdout) if p.stdout else p.stderr


class HotReloadAnalyzer(unittest.TestCase):
    def fails(self, run, *gates):
        code, result = run.verdict()
        self.assertEqual(code, 1, result)
        self.assertEqual({k for k, g in result["gates"].items() if not g["pass"]}, {*gates})
        return result

    def test_clean_run_passes(self):
        code, result = Run().verdict()
        self.assertEqual(code, 0, result)
        self.assertIsNotNone(result["gates"]["allocated_late_slope_per_hour"]["value"])

    def test_fractional_round_minimum_rounds_up(self):
        run = Run()
        run.meta["round_limit_sec"] -= 1
        result = self.fails(run, "rounds", "progress")
        self.assertEqual(result["gates"]["rounds"]["limit"], ROUNDS + 1)

    def test_multiple_tables_in_one_return_do_not_cover_other_rounds(self):
        run = Run()
        returns = [e for e in run.events if e.get("kind") == "own" and e["what"] == "return"]
        returns[0]["tables"] *= ROUNDS
        for event in returns[1:]:
            event["tables"] = [{"u": [1, 0]}]
        self.fails(run, "paged_work")

    def test_only_initial_sample_returns_incomplete_verdict(self):
        run = Run()
        run.samples = [dict(run.samples[0], elapsed_sec=0)]
        self.fails(run, "complete", "allocated_late_slope_per_hour")

    def test_wrong_route(self):
        run = Run()
        next(e for e in run.events if e["event"] == "quiet")["equal"] = False
        run.events.append({"t": START, "event": "finding", "gate": "routes", "text": "127.0.0.31: 1 of 9 rows differ"})
        self.fails(run, "quiet_points", "findings_routes")

    def test_quiet_point_without_a_client_or_too_late(self):
        run = Run()
        next(e for e in run.events if e["event"] == "quiet")["clients"].pop("127.0.0.92")
        self.fails(run, "quiet_points")
        run = Run()
        next(e for e in run.events if e["event"] == "quiet")["seconds"] = 61
        self.fails(run, "quiet_points")

    def test_both_daemons_wrong_in_the_same_way(self):
        for rows in ([99, 100], [0, 0]):
            run = Run()
            next(e for e in run.events if e["event"] == "quiet")["clients"]["127.0.0.92"] = ["ownvpn", *rows]
            self.fails(run, "quiet_points")

    def test_session_loss(self):
        run, loss = Run(), {"event": "loss", "peer": "127.0.0.52", "notification": None}
        op = run.ops("apply")[3]
        run.events.append({**loss, "t": op["start"] + 2, "since": op["start"] + 2})
        self.fails(run, "session_losses")
        op["announced"] = ["127.0.0.51"]  # another peer
        self.fails(run, "session_losses")
        op["announced"] = ["127.0.0.52"]
        self.assertEqual(run.verdict()[0], 0)
        run.probe.append({**loss, "peer": "127.0.0.102", "t": START, "since": START})
        self.fails(run, "session_losses")

    def test_missing_operation(self):
        for name in soak.OPERATIONS:
            with self.subTest(name=name):
                run = Run()
                gone = run.ops(name)
                run.events = [e for e in run.events if e not in gone]
                if name == "refused":  # its log lines have no operation then
                    self.fails(run, "operations", "daemon_log")
                else:
                    self.fails(run, "operations", *(["policy_changes"] if name in FLIPPING else []))

    def test_activity_that_stops(self):
        """Every round ran in the first third of the window; the probes went on."""
        for going_on in (None, "client", "op"):
            run = Run()
            run.events, end = run.events[:1], run.events[-1]
            run.log = DAEMON_BANNER + log_line("INFO", "daemon started", START)
            for number in range(1, ROUNDS + 1):
                run.round(number, START + (number - 1) * SECONDS / ROUNDS / 3)
            if going_on:
                event = next(e for e in run.events if e["event"] == going_on)
                run.events += [{**event, "t": t, "start": t, "end": t} for t in range(START + SECONDS // 3, START + SECONDS, 300)]
            run.events.append(end)
            gaps = self.fails(run, "progress")["gates"]["progress"]["value"]
            self.assertEqual({k for k, v in gaps.items() if v > 900},
                             {None: {"operations", "clients"}, "client": {"operations"}, "op": {"clients"}}[going_on])

    def test_uneven_rounds(self):
        """Extra events of one round do not stand in for missing ones of another."""
        def move(run, match, count=1):
            first, second = [e for e in run.events if e["event"] == "round"][4:6]
            moved = [e for e in run.events if match(e) and e["start"] >= second["start"]][:count]
            self.assertEqual(len(moved), count)
            for e in moved:
                e.update(start=first["start"] + 1, t=first["start"] + 2)
            return second["round"]

        run = Run()
        number = move(run, lambda e: e.get("op") == "confirm")
        self.assertEqual(self.fails(run, "operations")["gates"]["operations"]["missing"], [[number, "confirm"]])
        run = Run()
        number = move(run, lambda e: e.get("kind") == "vpn" and e["what"] == "return")
        self.assertEqual(self.fails(run, "clients_return")["gates"]["clients_return"]["missing"], [[number, "vpn"]])
        run = Run()
        move(run, lambda e: e.get("kind") == "vpn" and e["what"] == "slow")
        self.assertEqual(run.verdict()[0], 0)  # one round may lack it, two may not
        move(run, lambda e: e.get("kind") == "vpn" and e["what"] == "slow" and e["start"] > START + 6 * SECONDS / ROUNDS - 1)
        self.fails(run, "clients_slow")

    def test_first_round_without_a_rollback(self):
        for number in (0, 1):
            run = Run()
            run.events.remove(run.ops("rollback")[number])
            if number:
                self.fails(run, "operations")
            else:
                self.assertEqual(run.verdict()[0], 0)

    def test_policy_changes_that_stop(self):
        run = Run()
        late = [e for e in run.events if e["event"] == "op" and e["start"] >= START + SECONDS / 2]
        for e in late:
            e["flips"].pop("evpn", None)
        self.fails(run, "policy_changes")

    def test_policy_change_without_moved_rows(self):
        run = Run()
        for op in run.ops("abort"):
            op["moved"]["ownvpn"] = [499, 499]
        result = self.fails(run, "policy_changes")
        self.assertIn(["abort ownvpn deny", 0], result["gates"]["policy_changes"]["value"]["rarest"])

    def test_missing_client_events_and_pages(self):
        run = Run()
        run.events = [e for e in run.events if not (e["event"] == "client" and e["kind"] == "evpn" and e["what"] == "slow")]
        self.fails(run, "clients_slow")
        run = Run()
        run.events = [e for e in run.events if not (e["event"] == "client" and e["kind"] == "source")]
        self.fails(run, "clients_return", "restarts_retained")
        run = Run()
        for e in run.events:
            if e.get("kind") == "own":
                e["tables"] = [{"u": [1, 0]}]
        self.fails(run, "paged_work")
        run = Run()
        next(e for e in run.events if e["event"] == "quiet")["fewest_prefixes"] = 9999
        self.fails(run, "paged_work")
        run = Run()
        run.metrics = run.metrics.replace('initial_replay"} 2', 'initial_replay"} 200')
        self.fails(run, "paged_fallbacks")

    def test_fallback_header_is_not_a_zero_count(self):
        name = "bgp_rib_paced_fallback_total"
        run = Run()
        run.metrics = METRICS.replace('initial_replay"} 2', 'initial_replay"} 0')
        self.assertEqual(run.verdict()[0], 0)
        run.metrics = "\n".join(line for line in METRICS.splitlines() if not line.startswith(name))
        run.metrics += f"\n# TYPE {name} counter\n"
        self.fails(run, "paged_fallbacks")
        run.metrics += f'{name}{{cause="lag",job="other"}} 0\n'
        self.fails(run, "paged_fallbacks")
        run.metrics += f'{name}{{cause="lag",job="first_group_build"}} 0\n'
        self.fails(run, "paged_fallbacks")
        run.metrics = METRICS + f'{name}{{cause="overflow",job="initial_replay"}} 0\n'
        self.fails(run, "paged_fallbacks")
        # A cause missing from every paged job is not a complete scrape.
        run = Run()
        run.metrics = "\n".join(
            line for line in METRICS.splitlines() if 'cause="commit_refused"' not in line) + "\n"
        self.fails(run, "paged_fallbacks")
        # The roster in the analyzer must match the daemon's own list.
        spec = importlib.util.spec_from_file_location("hot_reload_analyzer", ANALYZER)
        analyzer = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(analyzer)
        source = (HERE.parents[1] / "crates/telemetry/src/reason_labels.rs").read_text()
        body = source.split("\nimpl PacedFallbackCause {", 1)[1].split("\nimpl ", 1)[0]
        labels = set(re.findall(r'Self::\w+ => "(\w+)"', body))
        self.assertEqual(set(analyzer.PAGED_CAUSES), labels)

    def test_restarts_without_retained_routes(self):
        """The source with graceful restart leaves as every other source does."""
        for lost, passes in ((ROUNDS, False), (ROUNDS // 2 + 1, False), (ROUNDS // 2, True)):
            run = Run()
            run.log = run.log.replace("peer entered graceful restart", "something else", lost)
            if passes:
                self.assertEqual(run.verdict()[0], 0)
            else:
                self.fails(run, "restarts_retained")

    def test_a_cut_off_record_of_a_retained_restart(self):
        run = Run()
        line = log_line("INFO", "peer entered graceful restart", START + SECONDS, peer="127.0.0.12")
        run.log += line[: line.index("restart") + 9]
        self.fails(run, "daemon_log")

    def test_memory_growth(self):
        run = Run()
        for row in run.samples:
            row["allocated_mb"] += 11 * row["elapsed_sec"] / 3600
        self.fails(run, "allocated_late_slope_per_hour")

    def test_early_stop(self):
        run = Run()
        run.events.pop()
        self.fails(run, "complete")
        run = Run()
        run.events[-1]["seconds"] = SECONDS - 100
        self.fails(run, "complete")
        run = Run()  # the driver died in the first half
        half = START + SECONDS / 2
        run.events = [e for e in run.events if e["t"] < half]
        run.samples = run.samples[: len(run.samples) // 2]
        run.log = DAEMON_BANNER + "".join(
            x for x in run.log[len(DAEMON_BANNER):].splitlines(True)
            if soak.time.strftime("%Y-%m-%dT%H:%M", soak.time.gmtime(half)) > x[15:31])
        self.fails(run, "complete", "rounds", "allocated_late_slope_per_hour")

    def test_records_that_stop_or_pause(self):
        for what, gate in (("wait", "unrelated_client"), ("readyz", "readyz")):
            for first, last in ((SECONDS / 2, SECONDS), (3000, 3130)):
                run = Run()
                run.probe = [p for p in run.probe if p["event"] != what or not first <= p["t"] - START < last]
                self.fails(run, gate)
            run = Run()  # a stall of the host
            run.probe = [p for p in run.probe if not 3000 <= p["t"] - START < 3100]
            self.assertEqual(run.verdict()[0], 0)
        for first, last, extra in ((95, 101, ("allocated_late_slope_per_hour",)),
                                   (50, 52, ())):
            run = Run()
            run.samples = [s for s in run.samples if not first <= 100 * s["elapsed_sec"] / SECONDS < last]
            self.fails(run, "complete", *extra)

    def test_waits(self):
        for what, gate in (("wait", "unrelated_client"), ("readyz", "readyz")):
            run = Run()
            op = run.ops("sighup")[0]
            run.probe.append({"t": START, "event": what, "start": op["start"] + 1, "seconds": 1.2})
            result = self.fails(run, gate)
            self.assertEqual(result["gates"][gate]["longest"][0]["during"], ["sighup ['flip']"])
        run = Run()
        run.probe = [p for p in run.probe if p["event"] == "wait"]
        self.fails(run, "readyz")

    def test_missing_startup_banner_fails_daemon_log(self):
        run = Run()
        run.log = run.log.replace(DAEMON_BANNER, "")
        result = self.fails(run, "daemon_log")
        self.assertIn("missing startup banner",
                      result["gates"]["daemon_log"]["value"]["examples"])

    def test_daemon_errors(self):
        run = Run()
        run.log += log_line("ERROR", "something else", START + 41)
        self.fails(run, "daemon_log")
        run = Run()  # the expected message, but no refused reload at that time
        run.log += log_line("ERROR", "SIGHUP reload rejected without runtime effect", START + 1)
        self.fails(run, "daemon_log")
        run = Run()  # a refused reload that the daemon did not report
        run.log = run.log.replace("ERROR", "INFO", 1)
        self.fails(run, "daemon_log")
        for dropped in ("bgp_log_lines_dropped_total 7", ""):
            run = Run()
            run.metrics = run.metrics.replace("bgp_log_lines_dropped_total 0", dropped)
            self.fails(run, "daemon_log")

    def test_unusable_input(self):
        for spoil in (lambda r: r.meta.pop("round_limit_sec"),
                      lambda r: r.samples[3].update(allocated_mb=0),
                      lambda r: r.samples[3].update(allocated_mb=float("inf")),
                      lambda r: r.samples[3].update(elapsed_sec=float("nan")),
                      lambda r: r.probe[0].update(seconds=float("nan")),
                      lambda r: r.probe.__setitem__(0, ["not an object"])):
            run = Run()
            spoil(run)
            self.assertEqual(run.verdict()[0], 2)


class Runner(unittest.TestCase):
    def test_cleanup_kills_a_stopped_driver(self):
        """A stopped driver ignores SIGTERM; it and its daemon must go, and the cleanup must end."""
        with tempfile.TemporaryDirectory() as folder:
            body = f"""
source {HERE}/run-soak-hot-reload.sh
sleep() {{ :; }}
finish_flagship_cleanup() {{ :; }}
trap cleanup EXIT
mkfifo {folder}/pipe
setsid bash -c 'command sleep 60 & echo $! >{folder}/pipe; wait' >/dev/null 2>&1 &
DRIVER_PID=$!
DRIVER_GROUP=$!
read -r daemon <{folder}/pipe
kill -STOP "$DRIVER_PID"
echo "$daemon" "$DRIVER_PID"
exit 143
"""
            p = subprocess.run(["bash", "-c", body], capture_output=True, text=True, timeout=30, check=False)
        self.assertEqual(p.returncode, 143, p.stderr)
        pids = p.stdout.split()[:2]
        self.assertEqual(len(pids), 2)
        for pid in pids:
            stat = Path(f"/proc/{pid}/stat")
            self.assertTrue(not stat.exists() or stat.read_text().rsplit(")", 1)[1].split()[0] == "Z", pid)


class Driver(unittest.TestCase):
    """The codec and the config of the driver, without a daemon."""

    def test_every_route_has_a_key_of_its_own(self):
        for family, count in soak.ROWS.items():
            nlris = [soak.route_nlri(family, i) for i in range(count)]
            keys = [key for key, _ in soak.split(family, b"".join(nlris), False)]
            self.assertEqual(len({*keys}), count)
        with_id = b"\0\0\0\7" + soak.route_nlri(soak.UNICAST, 3)
        self.assertEqual(soak.split(soak.UNICAST, with_id, True), [(b"u" + with_id, b"")])

    def test_only_the_source_with_graceful_restart_marks_its_refresh(self):
        def messages(data):
            while data:
                size, kind = struct.unpack("!HB", data[16:19])
                yield kind, data[19:size]
                data = data[size:]

        for address, (family, *_) in soak.SOURCES.items():
            with self.subTest(address=address):
                sent = []
                peer = soak.SoakPeer(address, 0, dict([*soak.source_routes(address).items()][:300]))  # port 0: it never dials
                peer.stop = True
                peer.send = sent.append
                caps, codes = peer.capabilities(), []
                while caps:
                    codes.append(caps[0])
                    caps = caps[2 + caps[1] :]
                marks = address in soak.RESTARTS
                self.assertEqual((70 in codes, 64 in codes, 2 in codes), (marks, marks, True))
                peer.refresh(family)
                got = [*messages(b"".join(sent))]
                end_of_rib = b"\0\0\0\0" if family == soak.UNICAST else soak.ch.update_message(
                    soak.attribute(0x80, 15, struct.pack("!HB", *family)))[19:]
                if marks:
                    first, last = got.pop(0), got.pop()
                    self.assertEqual([first, last], [(5, struct.pack("!HBB", family[0], n, family[1])) for n in (1, 2)])
                else:
                    self.assertEqual(got.pop(), (2, end_of_rib))
                self.assertTrue(got)
                self.assertEqual({kind for kind, _ in got}, {2})
                self.assertNotIn((2, end_of_rib), got)

    def test_flips(self):
        m = soak.base_model()
        other = soak.copy.deepcopy(m)
        denied = soak.denied_slices(m, "vpn")
        soak.set_policy(other, "vpn", {*sorted(denied)[1:], "65400:105"}, ["65400:901"])
        self.assertEqual(soak.flips(m, other), {"vpn": ["deny", "permit"]})
        self.assertEqual(soak.mark_of(other, "vpn"), ["65400:901"])
        self.assertEqual(soak.flips(m, m), {})

    def test_expected_rows(self):
        m, routes = soak.base_model(), [(soak.VPN, soak.route_nlri(soak.VPN, i)) for i in range(5000)]
        routes += [(soak.UNICAST, soak.route_nlri(soak.UNICAST, i)) for i in range(10000)]
        for kind in ("own", "dataset", "vpn", "ownvpn"):
            soak.set_policy(m, kind, {"65400:103"}, None)
        rows = soak.expected_rows(m, {0, 1, 2}, routes)
        self.assertEqual([rows[k] for k in ("own", "dataset", "vpn", "ownvpn", "evpn")], [9000, 675, 13500, 4500, 0])

    def test_restarted(self):
        m = soak.base_model()
        other = soak.copy.deepcopy(m)
        other["neighbors"]["127.0.0.31"]["description"] = "client 7"
        self.assertEqual(soak.restarted(m, other), set())
        other["neighbors"]["127.0.0.32"]["hold_time"] = 60
        del other["neighbors"][soak.SPARE]
        self.assertEqual(soak.restarted(m, other), {"127.0.0.32", soak.SPARE})

    def test_rollback_keeps_the_closes_of_the_apply_before_it(self):
        """With no row to roll back to, one operation removes a neighbor and then rolls something else back."""
        driver = object.__new__(soak.Soak)
        driver.model, driver.announced, driver.allowed = soak.base_model(), set(), {soak.SPARE, "127.0.0.31"}
        del driver.model["neighbors"][soak.SPARE]
        older = soak.copy.deepcopy(driver.model)
        older["neighbors"]["127.0.0.31"]["hold_time"] = 60
        rows = iter([[], [(1, older)]])
        driver.older_rows = lambda: next(rows)
        driver.op_apply = lambda r: driver.announced.add(soak.SPARE)
        driver.plan = driver.adopt = lambda m: None
        driver.note = lambda *rest: None
        driver.remember_row = lambda: None
        driver.daemon = SimpleNamespace(rbgp=lambda *args: (0, "", ""))
        driver.op_rollback(soak.random.Random(1))
        self.assertEqual(driver.announced, {soak.SPARE, "127.0.0.31"})

    def test_a_thread_that_ends_early_is_a_finding(self):
        driver, found = object.__new__(soak.Soak), []
        driver.find = lambda gate, text: found.append((gate, text))
        driver.work(lambda: 1 / 0)
        self.assertEqual(found[0][0], "driver")
        self.assertIn("ZeroDivisionError", found[0][1])

    def test_delayed_close_is_matched_to_the_announcing_operation(self):
        peer = "127.0.0.52"
        windows = [{"start": 10, "end": 12, "announced": [peer]}, {"start": 13, "end": 16, "announced": []}]
        for since, when, planned in ((14, 14, True), (17, 17, True), (17.1, 17.1, False),
                                     (11, 30, True), (9, 9, False)):
            with self.subTest(since=since, when=when):
                loss = {"peer": peer, "t": when, "since": since}
                self.assertEqual(soak.announced_loss(loss, windows), planned)
                self.assertFalse(soak.announced_loss({**loss, "peer": "127.0.0.53"}, windows))

    def test_run_exits_nonzero_after_a_finding(self):
        class Probe:
            def __init__(self):
                self.done = False

            def poll(self):
                return 0 if self.done else None

            def terminate(self):
                self.done = True

            def wait(self, timeout):
                return 0

            def kill(self):
                self.done = True

        for kind in ("clean", "planned", "loss", "peer-finding", "driver-finding"):
            with self.subTest(kind=kind):
                driver = object.__new__(soak.Soak)
                driver.args = SimpleNamespace(seconds=-1, verbose=False)
                driver.found = False
                driver.findings, driver.trace = [], []
                driver.stopping = soak.threading.Event()
                driver.write_lock, driver.events = soak.threading.Lock(), io.StringIO()
                driver.losses, driver.reset_windows = [], []

                def start(kind=kind, driver=driver):
                    if kind == "driver-finding":
                        driver.find("driver", "planted")
                    elif kind == "peer-finding":
                        driver.event("finding", gate="driver", text="peer thread failed")
                    elif kind in ("planned", "loss"):
                        now = soak.time.time()
                        driver.event("loss", peer="127.0.0.52", since=now, notification=None)
                        if kind == "planned":
                            driver.event("op", start=now - 2, end=now - 1, announced=["127.0.0.52"])

                driver.start = start
                driver.churn = driver.sampler = lambda: None
                driver.probe = Probe()
                driver.peers, driver.others = [SimpleNamespace(stop=False)], []
                driver.daemon = SimpleNamespace(stop=lambda: 0, proc=None)
                driver.fresh = None
                finding = kind not in ("clean", "planned")
                self.assertEqual(driver.run(), 1 if finding else 0)
                events = [json.loads(line) for line in driver.events.getvalue().splitlines()]
                self.assertTrue(any(e["event"] == "end" and e["exit_code"] == 0 for e in events))
                self.assertEqual(any(e["event"] == "finding" for e in events), finding)

    def test_analyzer_knows_the_kinds_and_operations(self):
        spec = importlib.util.spec_from_file_location("hot_reload_analyzer", ANALYZER)
        analyzer = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(analyzer)
        self.assertEqual(analyzer.KINDS, {*soak.KINDS})
        self.assertEqual(analyzer.OPERATIONS, {*soak.OPERATIONS})


if __name__ == "__main__":
    unittest.main()
