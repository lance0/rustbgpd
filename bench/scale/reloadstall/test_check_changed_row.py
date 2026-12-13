import contextlib
import copy
from datetime import datetime, timedelta, timezone
import inspect
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

import check_changed_row as checker
import check_pacing_window as pacing

HERE = Path(__file__).resolve().parent
RUNNER = HERE.parent / "matrix" / "run-matrix.sh"
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
OFFSET = 1_000_000_000_000  # Unix time of each leg's monotonic zero, plus 100 s per leg.
STARTS = (1_010_000, 12_010_000)  # SIGHUPs, between two probes.
ENDS = (11_000_000, 22_000_000)  # Each window's 500th send.
TABLE = 279_879_600  # One full table for every receiver.


def event(stamp, message, **fields):
    when = EPOCH + timedelta(microseconds=stamp)
    return dict(timestamp=when.isoformat(), fields=dict(message=message, **fields))


def window_fields(sends, start):
    """What the harness records for the 500 probes sent from `start`."""
    first = next(i for i, sent in enumerate(sends) if sent >= start)
    reads = [[sends[first + mark - 1], sends[first + mark - 1] + 100_000] for mark in range(25, 500, 25)]
    # The first read finishes before this fixture's reload settles. The second sees it finished.
    return dict(window_end_us=sends[first + 499], first_seq=first + 1, last_seq=first + 500,
                metrics_reads=reads, applied_us=reads[1][1])


def reload_record(number, arm):
    start = STARTS[number]
    med = 1_000 + (number + 1) * (arm == "X")
    # Each X reload also sends every receiver the changed first rows.
    rows = TABLE + 488_601 * (arm == "X")
    window = window_fields([i * 20_000 for i in range(1_200)], start)
    return dict(
        phase=checker.RELOADS[number], start_us=start, window_end_us=window["window_end_us"], probes=500,
        first_seq=window["first_seq"], last_seq=window["last_seq"], metrics_reads=window["metrics_reads"],
        announced_before=TABLE + number * rows, announced_after=TABLE + (number + 1) * rows,
        applied_us=window["applied_us"], wire_end_us=start + 800_000, receivers=700,
        expected_rows=TABLE, wire_rows=TABLE, first_row_meds={str(med): 488_601},
        refresh_requests=700, refresh_replies=700, reply_rows=400_400, reply_messages=2_320,
        reply_markers=700, reply_bytes=1_692_253, rib_eor_turns=700, sighup_applied=1,
        established=700, session_transitions=0,
        fallbacks=dict.fromkeys(sorted(pacing.LABELS["fallbacks"]), 0),
        transitions=dict(committed=1, fallback_handoff=0, fallback_cleanup_error=0),
        groups_before=[2 + number] * 700 + [9, -1], groups_after=[3 + number] * 700 + [9, -1])


def write_json(path, value):
    path.write_text(json.dumps(value))


def write_leg(root, index):
    name, arm = checker.LEGS[index]
    offset = OFFSET + index * 100_000_000
    cell = root / name / "rustbgpd"
    (cell / "scenario").mkdir(parents=True)
    for config in checker.CONFIG:
        (cell / "scenario" / config).write_text(config)
    (cell / "status").write_text("pass\n")
    (cell / "quiet.tsv").write_text("quiet\ntrue\ntrue\n")
    (cell / "vmhwm").write_text("VmHWM:\t101 kB\nVmRSS:\t100 kB\n")
    (cell / "cgroup-memory").write_text("cg_peak: 110 kB\ncg_current: 100 kB\ncg_swap_max: 0\n")
    write_json(cell / "compiler-watch.json", dict(
        observed=0, first_compiler=None,
        samples_unix_us=[offset + second * 1_000_000 for second in range(-2, 28)]))

    sha = "a" * 64
    common = ("bench/scale/provenance.sh", "bench/scale/matrix/run-matrix.sh",
              "bench/scale/matrix/verify-provenance.py", "bench/scale/matrix/rss-sampler.sh",
              "bench/scale/host-quiet.sh", "tests/soak/host-lock.sh")
    inputs = dict(N_PEERS="700", TOTAL_PREFIXES="400400", PORT="1790", RELOADS="2", CONTROL_SECS="30",
                  CHANGED_PEERS="", FLAPSTORM="", BIRD_THREADS="8", PROBE_PREFIXES="",
                  GEN_UPDATE_WAIT="1", RELOADSTALL_UPDATE_WAIT="1",
                  RELOADSTALL_PACING_FIRST_SOURCE_ROWS="200000", RELOADSTALL_CHANGED_ROW=arm)
    write_json(cell / "provenance.json", dict(
        schema=1, cell="rustbgpd", git=dict(commit="a" * 40, tree="b" * 40, dirty=False),
        sources=dict(common=dict.fromkeys(common, sha),
                     generator={"bench/scale/reloadstall/gen-scenario.py": sha},
                     reloadstall=dict(path="target/scale/reloadstall", sha256=sha)),
        workload=dict(binary="target/release/rustbgpd", sha256=sha, inputs=inputs),
        toolchain="rustc", host="Linux"))

    samples = [dict(seq=i + 1, sent_us=i * 20_000, arrived_us=i * 20_000 + 2_000, direct=True)
               for i in range(1_200)]
    records = [("shape", dict(schema=checker.SCHEMA, mode=checker.MODE, arm=arm, peers=700, prefixes=400_400,
                              first_source_rows=200_000, initial_rows=400_400, initial_messages=1_620,
                              initial_bytes=1_676_153)),
               ("pair", dict(source=700, witness=701, established=2, eor=2, train_enabled=True))]
    daemon = []
    for number, phase in enumerate(checker.RELOADS):
        start, observed = STARTS[number], ENDS[number] + 50_000
        records.append(("reload", reload_record(number, arm)))
        op, batch, old = 11 + number, 21 + number, 2 + number
        records.append(("retirement", dict(
            phase=phase, operation_id=op, before=[start - 10, offset + start - 10, start - 10],
            after=[observed, offset + observed, observed], observed_us=observed)))
        at = offset + start
        daemon += [
            event(at + 100_000, pacing.REGISTER, kind="sighup", operation_id=op),
            event(at + 200_000, pacing.DISPOSITION, batch_id=batch, source_group=old, destination_group=old + 1,
                  source_remaining=0, members=700, mode="paged"),
            event(at + 210_000, pacing.BATCH, batch_id=batch, groups=1, outcome="committed"),
            event(at + 220_000, pacing.ACK, operation_id=op, ordinal=1, kind="clean",
                  before=batch - 1, batch_id=batch),
            event(at + 500_000, pacing.COMPLETE, operation_id=op, batches=1),
            event(at + 600_000, pacing.SETTLE, kind="sighup", operation_id=op),
            event(at + 700_000, pacing.RELEASE, batch_id=batch, source_group=old)]
    records += [("sample", sample) for sample in samples]
    records += [("summary", dict(source=700, witness=701, sent=1_200, arrived=1_200, unarrived=0, invalid=0,
                                 coalesced=0, interval_ms=20, witness_other_updates=0)),
                ("lifetime", dict(start_unix_us=offset - 500_000, end_unix_us=offset + 24_500_000,
                                 announced_end=reload_record(1, arm)["announced_after"]))]
    write_log(cell, [(f"changed_row_{kind}", record) for kind, record in records])
    (cell / "daemon.log").write_text("".join(json.dumps(line) + "\n" for line in daemon))


def write_log(cell, records):
    (cell / "reloadstall.log").write_text("".join(f"{k} {json.dumps(v)}\n" for k, v in records))


class ChangedRowCampaign(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.good = Path(tmp.name) / "good"
        for index in range(4):
            write_leg(cls.good, index)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "root"
        self.reset()

    def reset(self):
        shutil.rmtree(self.root, ignore_errors=True)
        shutil.copytree(self.good, self.root)

    def cell(self, leg):
        return self.root / checker.LEGS[leg - 1][0] / "rustbgpd"

    def edit_json(self, leg, name, change):
        path = self.cell(leg) / name
        value = json.loads(path.read_text())
        change(value)
        write_json(path, value)

    def set_input(self, leg, key, value):
        self.edit_json(leg, "provenance.json", lambda p: p["workload"]["inputs"].update({key: value}))

    def edit_log(self, leg, change):
        """`change` takes every (label, record) pair and may return a new list."""
        path = self.cell(leg) / "reloadstall.log"
        records = [(line.partition(" ")[0], json.loads(line.partition(" ")[2]))
                   for line in path.read_text().splitlines()]
        records = change(records) or records
        write_log(self.cell(leg), records)

    def set(self, leg, kind, index=0, **fields):
        def change(records):
            [r for label, r in records if label == f"changed_row_{kind}"][index].update(fields)
        self.edit_log(leg, change)

    def decode_extra(self, leg, first, rows=1):
        """Decode extra rows just before this reading, so every later reading includes them."""
        def change(records):
            reloads = [r for label, r in records if label == "changed_row_reload"]
            end = next(r for label, r in records if label == "changed_row_lifetime")
            readings = [(record, key) for record in reloads for key in ("announced_before", "announced_after")]
            readings.append((end, "announced_end"))
            for record, key in readings[first:]:
                record[key] += rows
        self.edit_log(leg, change)

    def delay_probes(self, leg, seq, by):
        """Send this probe and all later ones late, then record what the harness would."""
        def change(records):
            samples = [r for label, r in records if label == "changed_row_sample"]
            for sample in samples[seq - 1:]:
                sample["sent_us"] += by
                sample["arrived_us"] += by
            for label, record in records:
                if label == "changed_row_reload":
                    record.update(window_fields([s["sent_us"] for s in samples], record["start_us"]))
        self.edit_log(leg, change)

    def edit_daemon(self, leg, change):
        path = self.cell(leg) / "daemon.log"
        lines = [json.loads(line) for line in path.read_text().splitlines()]
        lines = change(lines) or lines
        path.write_text("".join(json.dumps(line) + "\n" for line in lines))

    def invalid(self, reason):
        """The report must be refused for this reason. Start the next case from a good root."""
        with self.assertRaisesRegex(ValueError, reason):
            checker.report(self.root)
        self.reset()

    def main(self):
        out = io.StringIO()
        with mock.patch("sys.argv", ["check_changed_row.py", str(self.root)]), contextlib.redirect_stdout(out):
            code = checker.main()
        return code, json.loads(out.getvalue())

    # The accepted campaign and what it reports.

    def test_standalone_toolchain_matches_cell_provenance(self):
        metadata = "rustc 1.92.0 (fixture)\nhost: x86_64-unknown-linux-gnu\nrelease: 1.92.0"
        for leg in range(1, 5):
            self.edit_json(leg, "provenance.json", lambda p: p.update(toolchain=metadata))
        # Standalone capture writes a memento; passing one in leaves no file.
        memento = self.cell(2).parent / "toolchain.txt"
        memento.write_text(metadata + "\n")
        code, report = self.main()
        self.assertEqual((code, report["status"]), (0, "REPORT_ONLY"), report)

        memento.write_text(metadata.replace("1.92.0", "1.91.0") + "\n")
        with self.assertRaisesRegex(ValueError, "toolchain.txt differs"):
            checker.report(self.root)
        memento.unlink()
        outside = self.root.parent / "toolchain.txt"
        outside.write_text(metadata + "\n")
        memento.symlink_to(outside)
        with self.assertRaisesRegex(ValueError, "toolchain.txt"):
            checker.report(self.root)

    def test_good_campaign_reports_every_reload_separately(self):
        code, result = self.main()
        self.assertEqual((code, result["status"]), (0, "REPORT_ONLY"), result)
        self.assertEqual((result["schema"], result["mode"]), (checker.SCHEMA, checker.MODE))
        self.assertEqual([(leg["leg"], leg["arm"]) for leg in result["legs"]], list(checker.LEGS))
        for leg in result["legs"]:
            self.assertEqual(list(leg["reloads"]), list(checker.RELOADS))
            for number, reload in enumerate(leg["reloads"].values()):
                self.assertEqual((reload["probes"], reload["max_us"], reload["p99_us"]), (500, 2_000, 2_000))
                self.assertEqual((reload["start_us"], reload["window_end_us"]), (STARTS[number], ENDS[number]))
                self.assertEqual(reload["commit_after_sighup_us"], 210_001)
                self.assertEqual(reload["last_daemon_event_after_sighup_us"], 700_001)
                self.assertEqual(reload["med"], 1_000 + (number + 1) * (leg["arm"] == "X"))
                self.assertEqual(reload["waits_of_50_ms_or_more"], [])
        # Identical ranges overlap, so neither reload is decided.
        for comparison in result["comparisons"].values():
            self.assertEqual(comparison["result"], "UNDECIDED")

    def slow(self, leg, number, wait, seq=None):
        """Give one probe in a window this wait."""
        seq = seq or STARTS[number] // 20_000 + 22

        def change(records):
            for label, record in records:
                # A long wait also delays the probes sent after it.
                if label == "changed_row_sample" and record["seq"] >= seq:
                    record["arrived_us"] = max(record["arrived_us"], (seq - 1) * 20_000 + wait)
        self.edit_log(leg, change)

    def test_only_separate_ranges_are_decided_and_nothing_passes_or_fails(self):
        # Per reload: leg 1 S, leg 2 X, leg 3 X, leg 4 S.
        for waits, expected in (((10, 30, 40, 20), "X_ABOVE_S"), ((30, 10, 20, 40), "X_BELOW_S"),
                                ((10, 20, 40, 30), "UNDECIDED"), ((10, 20, 30, 20), "UNDECIDED"),
                                ((10, 90, 80, 20), "X_ABOVE_S"), ((90, 60, 70, 100), "X_BELOW_S")):
            with self.subTest(waits=waits):
                for leg, wait in enumerate(waits, 1):
                    self.slow(leg, 0, wait * 1_000)
                code, result = self.main()
                self.assertEqual((code, result["status"]), (0, "REPORT_ONLY"), result)
                first, second = result["comparisons"]["reload_b"], result["comparisons"]["reload_a"]
                self.assertEqual((first["result"], second["result"]), (expected, "UNDECIDED"))
                self.assertEqual(first["ranges"]["X"], [min(waits[1:3]) * 1_000, max(waits[1:3]) * 1_000])
                self.assertEqual(second["ranges"], {"S": [2_000, 2_000], "X": [2_000, 2_000]})
                self.assertIn("can include observer load", result["limits"])
                self.assertIn("only mean the ranges don't overlap, even if the gap is only 1 microsecond",
                              result["limits"])
                for word in ("verdict", "PASS", "FAIL"):
                    self.assertNotIn(word, json.dumps(result))
                self.reset()

    def test_ranges_one_microsecond_apart_do_not_overlap(self):
        for leg, wait in enumerate((20_000, 20_001, 20_002, 19_000), 1):
            self.slow(leg, 0, wait)
        result = self.main()[1]["comparisons"]["reload_b"]
        self.assertEqual((result["ranges"], result["result"]),
                         ({"S": [19_000, 20_000], "X": [20_001, 20_002]}, "X_ABOVE_S"))

    def test_waits_are_placed_after_sighup_and_commit(self):
        # Commit is 210 ms after SIGHUP. This probe leaves 410 ms after SIGHUP.
        self.slow(2, 1, 60_000, seq=STARTS[1] // 20_000 + 22)
        reload = self.main()[1]["legs"][1]["reloads"]["reload_a"]
        self.assertEqual(reload["waits_of_50_ms_or_more"],
                         [dict(seq=622, wait_us=60_000, sent_after_sighup_us=410_000, sent_after_commit_us=199_999)])
        # The probes sent 260 to 560 ms after commit are 480 to 760 ms after SIGHUP.
        self.assertEqual(reload["sent_260_to_560_ms_after_commit"], dict(probes=15, max_us=2_000))
        self.slow(2, 1, 60_000, seq=626)
        reload = self.main()[1]["legs"][1]["reloads"]["reload_a"]
        self.assertEqual(reload["sent_260_to_560_ms_after_commit"]["max_us"], 60_000)

    def test_window_is_exactly_500_probes_and_never_moves(self):
        # Probes sent just before SIGHUP or just after probe 500 aren't graded.
        for seq in (STARTS[0] // 20_000 + 1, ENDS[0] // 20_000 + 2):
            self.slow(1, 0, 15_000, seq=seq)
        reload = self.main()[1]["legs"][0]["reloads"]["reload_b"]
        self.assertEqual((reload["probes"], reload["max_us"], reload["pending_at_sighup"]), (500, 2_000, 1))
        # The first and last graded probes are.
        for seq in (STARTS[0] // 20_000 + 2, ENDS[0] // 20_000 + 1):
            self.reset()
            self.slow(1, 0, 15_000, seq=seq)
            self.assertEqual(self.main()[1]["legs"][0]["reloads"]["reload_b"]["max_us"], 15_000)

    # One test per INVALID rule.

    def test_rule_hashes(self):
        for change in (lambda p: p["workload"].update(sha256="b" * 64),
                       lambda p: p["sources"]["reloadstall"].update(sha256="b" * 64),
                       lambda p: p["sources"]["generator"].update(
                           {"bench/scale/reloadstall/gen-scenario.py": "b" * 64}),
                       lambda p: p["sources"]["common"].update({"bench/scale/host-quiet.sh": "b" * 64}),
                       lambda p: p["git"].update(commit="c" * 40),
                       lambda p: p.update(toolchain="other"), lambda p: p.update(host="other")):
            self.edit_json(3, "provenance.json", change)
            self.invalid("changed-row-3-X: ValueError: hashes, source")

    def test_rule_config(self):
        for name in checker.CONFIG:
            (self.cell(4) / "scenario" / name).write_text("different")
            self.invalid("changed-row-4-S: ValueError: hashes, source, toolchain, host, config")
        for key in checker.FREE_INPUTS:
            self.set_input(2, key, "9")
            self.invalid("changed-row-2-X: ValueError: hashes, source")

    def test_rule_config_allows_only_this_workload(self):
        for key, value in (("RELOADSTALL_PACING_DENY", "1"), ("RELOADSTALL_PACING_WINDOWS", "1"),
                           ("RELOADSTALL_PACING_EXTENDED", "1"), ("RELOADSTALL_PACING_FIRST_SOURCE_ROWS", "0"),
                           ("GEN_FILTER_COUNT", "1"), ("GEN_UPDATE_WAIT", "0"), ("RELOADSTALL_UPDATE_WAIT", "0"),
                           ("FLAPSTORM", "50"), ("FLAP_ROUNDS", "1"), ("PROBE_PREFIXES", "20.0.0.0/24"),
                           ("CHANGED_PEERS", "600"), ("RELOADS", "3"), ("N_PEERS", "699"),
                           ("TOTAL_PREFIXES", "400399")):
            with self.subTest(key=key):
                # All four legs agree, so only the fixed workload can refuse it.
                for leg in range(1, 5):
                    self.set_input(leg, key, value)
                self.invalid("wrong workload inputs")

    def test_rule_load_matches(self):
        for key in checker.REPLY_LOAD:
            for step in (-1, 1):
                self.set(2, "reload", 1, **{key: checker.REPLY_LOAD[key] + step})
                self.invalid(f"reload_a: wrong load: {key}")
        for key, value in checker.INITIAL.items():
            self.set(3, "shape", **{key: value + 1})
            self.invalid(f"wrong initial load: {key}")
        for key in ("peers", "prefixes", "first_source_rows"):
            self.set(3, "shape", **{key: 1})
            self.invalid(f"wrong shape: {key}")

    def test_rule_load_needs_a_steady_probe_rate(self):
        # Two missed ticks inside the first window, with the same 500 probes.
        self.delay_probes(1, 100, 40_000)
        self.invalid("reload_b: probe source missed the 40 ms cadence guard")

    def edge_gap(self, edge):
        """A gap over 40 ms at one edge of the first window. Exactly 40 ms is allowed."""
        good = reload_record(0, "S")
        seq = good["first_seq"] if edge == "before" else good["last_seq"] + 1
        self.delay_probes(1, seq, 20_001)
        self.invalid("reload_b: probe source missed the 40 ms cadence guard")
        self.delay_probes(1, seq, 20_000)
        reload = checker.report(self.root)["legs"][0]["reloads"]["reload_b"]
        self.assertEqual((reload["max_send_gap_us"], reload["probes"]), (40_000, 500))

    def test_rule_probe_rate_before_the_first_graded_probe(self):
        self.edge_gap("before")

    def test_rule_probe_rate_after_probe_500(self):
        self.edge_gap("after")

    def test_a_probe_sent_in_the_same_microsecond_as_sighup_is_graded(self):
        first = STARTS[0] + 10_000
        self.set(1, "reload", start_us=first)
        reload = checker.report(self.root)["legs"][0]["reloads"]["reload_b"]
        self.assertEqual((reload["start_us"], reload["window_end_us"], reload["probes"]), (first, ENDS[0], 500))
        # One microsecond later, it isn't. The recorded window is then wrong.
        self.set(1, "reload", start_us=first + 1)
        self.invalid("reload_b: wrong grading window")

    def read_at(self, leg, index, finished=None, sent=None):
        def change(records):
            read = next(r for label, r in records if label == "changed_row_reload")["metrics_reads"][index]
            read[:] = [read[0] if sent is None else sent, read[1] if finished is None else finished]
        self.edit_log(leg, change)

    def test_rule_metrics_reads_finish_on_time(self):
        reads = reload_record(0, "X")["metrics_reads"]
        # A middle read must finish before the next mark, and the last before probe 500.
        for index, limit in ((9, reads[10][0]), (18, ENDS[0])):
            for finished in (limit, limit + 1, ENDS[0] + 1):
                self.read_at(2, index, finished=finished)
                self.invalid(f"reload_b: metrics read for .* not before {limit}")
            self.read_at(2, index, finished=limit - 1)
            self.assertEqual(checker.report(self.root)["status"], "REPORT_ONLY")
            self.reset()
        # A read can't finish before its own probe is sent.
        self.read_at(2, 9, finished=reads[9][0] - 1)
        self.invalid("reload_b: metrics read for")

    def test_rule_metrics_reads_follow_the_right_probes(self):
        sent = reload_record(0, "X")["metrics_reads"][9][0]
        for wrong in (sent - 20_000, sent + 1, sent + 20_000):
            self.read_at(2, 9, sent=wrong)
            self.invalid("reload_b: metrics read at the wrong probe")

    def test_rule_applied_time_is_when_a_metrics_read_finished(self):
        for leg, number in ((1, 0), (2, 1)):
            reads = reload_record(number, "S")["metrics_reads"]
            self.set(leg, "reload", number, applied_us=reads[18][1])
            self.assertEqual(checker.report(self.root)["status"], "REPORT_ONLY")
            self.reset()
            # Each of these is inside the window, so the window rule allows it.
            for name, at in (("window end", ENDS[number]), ("just after the last read", reads[18][1] + 1),
                             ("just before the first read", reads[0][1] - 1),
                             ("just after a middle read", reads[9][1] + 1),
                             ("when a read's probe was sent", reads[9][0])):
                with self.subTest(leg=leg, name=name):
                    self.assertTrue(STARTS[number] <= at <= ENDS[number])
                    self.set(leg, "reload", number, applied_us=at)
                    self.invalid(f"{checker.RELOADS[number]}: applied_us isn't when a metrics read finished")

    def test_rule_applied_time_is_not_before_the_reload_settled(self):
        # The first read finishes before this fixture's reload settles.
        for leg, number in ((1, 0), (4, 1)):
            early = reload_record(number, "S")["metrics_reads"][0][1]
            self.set(leg, "reload", number, applied_us=early)
            self.invalid(f"{checker.RELOADS[number]}: applied_us is before the reload could have settled")
        # The limit is the settlement's earliest monotonic time: its daemon
        # stamp less the largest clock offset the leg's samples allow.
        early = reload_record(0, "X")["metrics_reads"][0][1]
        largest_offset = OFFSET + 100_000_000 + 1
        for settle, status in ((early + largest_offset, "REPORT_ONLY"), (early + largest_offset + 1, None)):
            def move(lines, settle=settle):
                index, = (i for i, line in enumerate(lines) if line["fields"]["message"] == pacing.SETTLE
                          and line["fields"]["operation_id"] == 11)
                lines[index] = event(settle, pacing.SETTLE, kind="sighup", operation_id=11)
            self.edit_daemon(2, move)
            self.set(2, "reload", 0, applied_us=early)
            if status:
                self.assertEqual(checker.report(self.root)["status"], status)
                self.reset()
            else:
                self.invalid("reload_b: applied_us is before the reload could have settled")

    def test_rule_metrics_reads_are_19_integer_pairs(self):
        reads = reload_record(0, "X")["metrics_reads"]
        for wrong in (reads[:-1], reads + [reads[-1]], [], {}, [read + [1] for read in reads],
                      [[sent, float(at)] for sent, at in reads], [[sent, None] for sent, at in reads], [1] * 19):
            self.set(2, "reload", metrics_reads=wrong)
            self.invalid("reload_b: wrong metrics reads")

    def test_rule_s_reloads_decode_exactly_one_table(self):
        # An extra or missing row in either S window, though every other reading agrees.
        for leg in (1, 4):
            for first, phase in ((1, "reload_b"), (3, "reload_a")):
                for rows in (1, -1):
                    self.decode_extra(leg, first, rows)
                    self.invalid(f"{phase}: S receivers decoded {TABLE + rows} announced rows, expected {TABLE}")

    def test_rule_no_rows_decoded_between_the_windows(self):
        for leg in (1, 2):
            self.decode_extra(leg, 2)
            self.invalid("receivers decoded fleet rows between the windows")

    def test_rule_no_rows_decoded_after_the_last_window(self):
        for leg in (1, 2):
            self.decode_extra(leg, 4)
            self.invalid("receivers decoded fleet rows after the last window")

    def test_rule_x_reloads_decode_at_least_one_table(self):
        for leg in (2, 3):
            for first, phase in ((1, "reload_b"), (3, "reload_a")):
                with self.subTest(leg=leg, phase=phase):
                    # The fixture's X reloads normally add 488,601 rows beyond the table.
                    for extra in (0, 1, TABLE):
                        self.decode_extra(leg, first, extra - 488_601)
                        reload = checker.report(self.root)["legs"][leg - 1]["reloads"][phase]
                        self.assertEqual(reload["announced_rows"], TABLE + extra)
                        self.reset()
                    self.decode_extra(leg, first, -1 - 488_601)
                    self.invalid(f"{phase}: X receivers decoded {TABLE - 1} announced rows, "
                                 f"expected at least {TABLE}")

    def test_x_rows_are_reported_without_a_required_total(self):
        self.decode_extra(2, 1)
        result = checker.report(self.root)
        rows = [[reload["announced_rows"] for reload in leg["reloads"].values()] for leg in result["legs"]]
        changed = TABLE + 488_601
        self.assertEqual(rows, [[TABLE] * 2, [changed + 1, changed], [changed] * 2, [TABLE] * 2])
        # The running count still can't go down.
        self.set(3, "reload", announced_after=TABLE - 1)
        self.set(3, "reload", 1, announced_before=TABLE - 1)
        self.invalid("reload_b: invalid announced_after")

    def test_rule_probe_count(self):
        for probes in (499, 501):
            self.set(1, "reload", probes=probes)
            self.invalid("wrong probe count")

        def keep(first, last):
            def change(records):
                samples = [dict(r, seq=i + 1) for i, r in enumerate(
                    [r for label, r in records if label == "changed_row_sample"][first:last])]
                records[:] = [(label, r) for label, r in records if label != "changed_row_sample"]
                summary = next(r for label, r in records if label == "changed_row_summary")
                summary.update(sent=len(samples), arrived=len(samples))
                records += [("changed_row_sample", sample) for sample in samples]
            return change
        # The last window has only 500 probes and no later one to bracket it.
        self.edit_log(1, keep(0, 1_101))
        self.invalid("reload_a: the probe train doesn't cover 500 probes")
        # No probe was sent before the first SIGHUP.
        self.edit_log(1, keep(51, None))
        self.invalid("reload_b: the probe train doesn't cover 500 probes")

    def test_rule_grading_windows(self):
        good = reload_record(0, "S")
        for key, value in (("first_seq", good["first_seq"] + 1), ("last_seq", good["last_seq"] + 1),
                           ("window_end_us", good["window_end_us"] + 20_000),
                           ("window_end_us", good["window_end_us"] - 20_000)):
            self.set(1, "reload", **{key: value})
            self.invalid("reload_b: wrong grading window")
        # A second window that starts 50 ms early is consistent in every other way.
        early = ENDS[0] - 50_000
        second = window_fields([i * 20_000 for i in range(1_200)], early)
        self.assertEqual((second["first_seq"], second["window_end_us"]), (549, 20_940_000))
        self.set(1, "reload", 1, start_us=early, **second)
        self.set(1, "retirement", 1, before=[early - 10, OFFSET + early - 10, early - 10])
        self.invalid("overlapping windows")

    def test_rule_work_outside_window(self):
        for key in ("applied_us", "wire_end_us"):
            for number in (0, 1):
                for value in (STARTS[number] - 1, ENDS[number] + 1):
                    self.set(3, "reload", number, **{key: value})
                    self.invalid(f"{checker.RELOADS[number]}: work finished outside the window")
        self.set(3, "reload", applied_us=None)
        self.invalid("invalid applied_us")
        # The last UPDATE can still arrive exactly at the end of the window.
        self.set(3, "reload", wire_end_us=ENDS[0])
        self.assertEqual(self.main()[0], 0)

    def test_rule_daemon_work_outside_window(self):
        offset = OFFSET + 100_000_000

        def release_at(at):
            def change(lines):
                lines[6].update(timestamp=event(offset + at, "")["timestamp"])
            return change
        # The clock samples are one microsecond wide, so the last provable time is one earlier.
        self.edit_daemon(2, release_at(ENDS[0] - 1))
        self.assertEqual(self.main()[0], 0)
        self.reset()
        for at in (ENDS[0], ENDS[0] + 40_000):
            self.edit_daemon(2, release_at(at))
            self.invalid("reload_b: daemon work finished outside the window")
        # Complete, unrelated daemon work before, between and after the windows.
        for at in (STARTS[0] - 500_000, ENDS[0] + 500_000, ENDS[1] + 500_000):
            stray = event(offset + at, pacing.BATCH, batch_id=99, groups=0, outcome="empty")
            self.edit_daemon(2, lambda lines, stray=stray: lines + [stray])
            self.invalid("daemon reload work outside both windows")

    def test_rule_inventories(self):
        for fields in (dict(wire_rows=TABLE - 1), dict(expected_rows=TABLE - 1, wire_rows=TABLE - 1),
                       dict(receivers=699)):
            self.set(4, "reload", 1, **fields)
            self.invalid("reload_a: wrong inventory")

    def test_rule_meds(self):
        for leg, number, meds in (
                (2, 0, {"1000": 488_601}),  # X didn't change it on the first reload
                (2, 1, {"1001": 488_601}),  # or on the second one.
                (1, 0, {"1001": 488_601}),  # S changed it.
                (3, 0, {"1001": 488_600, "1000": 1}),  # One receiver still has the old one
                (3, 0, {"1001": 488_600, "0": 1}),  # or never got the row.
                (3, 0, {"1001": 488_600}), (3, 0, {})):
            self.set(leg, "reload", number, first_row_meds=meds)
            self.invalid("wrong first-row MEDs")

    def test_rule_med_count_is_an_integer(self):
        for count in (488_601.0, "488601", True, None):
            self.set(3, "reload", first_row_meds={"1001": count})
            self.invalid("reload_b: invalid 1001")

    def test_rule_exact_replies_rows_and_markers(self):
        for key, value in checker.REPLIES.items():
            for step in (-1, 1):
                self.set(1, "reload", **{key: value + step})
                self.invalid(f"wrong replies: {key}")

    def test_rule_one_clean_commit(self):
        for count in (0, 2):
            self.set(1, "reload", transitions=dict(committed=count, fallback_handoff=0, fallback_cleanup_error=0))
            self.invalid("expected exactly one commit")
        for applied in (0, 2):
            self.set(1, "reload", sighup_applied=applied)
            self.invalid("wrong reload: sighup_applied")
        # One committed batch that isn't clean, though the counters look right.
        self.edit_daemon(1, lambda lines: lines[3]["fields"].update(kind="authoritative"))
        self.invalid("expected exactly one clean committed batch")

        def two_batches(lines):
            lines[1]["fields"].update(members=300, source_remaining=400, mode="retained")
            extra = copy.deepcopy(lines[1:4])
            extra[0]["fields"].update(members=400, source_remaining=0, mode="paged")
            extra[2]["fields"].update(ordinal=2, before=99)
            for line in extra:
                line["fields"].update(batch_id=100)
            lines[4]["fields"].update(batches=2)
            lines[6]["fields"].update(batch_id=100)
            lines[4:4] = extra
        self.edit_daemon(1, two_batches)
        self.invalid("expected exactly one clean committed batch")
        # A batch that moved nobody can't prove the commit.
        self.edit_daemon(1, lambda lines: lines[2]["fields"].update(outcome="handoff"))
        self.invalid("unexpected moves")

    def test_rule_any_fallback(self):
        label = "clean_transition/inventory_rejected"
        self.set(2, "reload", fallbacks=reload_record(0, "X")["fallbacks"] | {label: 1})
        self.invalid("reload_b: fallback")
        for outcome in ("fallback_handoff", "fallback_cleanup_error"):
            transitions = reload_record(0, "X")["transitions"] | {outcome: 1}
            self.set(2, "reload", transitions=transitions)
            self.invalid("expected exactly one commit")

    def test_rule_swap(self):
        path = self.cell(2) / "cgroup-memory"
        path.write_text(path.read_text().replace("swap_max: 0", "swap_max: 1"))
        self.invalid("swap enabled")

    def test_rule_compiler(self):
        self.edit_json(3, "compiler-watch.json", lambda w: w.update(observed=1, first_compiler="9 rustc"))
        self.invalid("compiler sighting")
        self.edit_json(3, "compiler-watch.json", lambda w: w["samples_unix_us"].__delitem__(slice(5, 8)))
        self.invalid("gap over 2 seconds")
        self.edit_json(3, "compiler-watch.json", lambda w: w["samples_unix_us"].__delitem__(slice(20, None)))
        self.invalid("did not bracket")

    def test_rule_session_change(self):
        self.set(1, "reload", 1, established=699)
        self.invalid("reload_a: session change: established")
        self.set(1, "reload", session_transitions=1)
        self.invalid("session change: session_transitions")
        for key, value in (("established", 1), ("eor", 1), ("source", 1), ("witness", 1)):
            self.set(1, "pair", **{key: value})
            self.invalid(f"wrong source/witness pair: {key}")
        self.set(1, "pair", train_enabled=False)
        self.invalid("probe train disabled")

    def test_rule_missing_files(self):
        for name in ("status", "quiet.tsv", "provenance.json", "vmhwm", "cgroup-memory", "compiler-watch.json",
                     "reloadstall.log", "daemon.log", *(f"scenario/{name}" for name in checker.CONFIG)):
            with self.subTest(name=name):
                (self.cell(4) / name).unlink()
                self.invalid("changed-row-4-S: FileNotFoundError")

    def test_rule_missing_records(self):
        reasons = dict(changed_row_reload="missing, duplicate or unordered reload",
                       changed_row_retirement="missing, duplicate or unordered reload",
                       changed_row_sample="incomplete raw train")
        for label in sorted(checker.LABELS):
            for copies in (0, 2):
                def change(records, label=label, copies=copies):
                    kept = [r for r in records if r[0] != label]
                    return kept + [r for r in records if r[0] == label] * copies
                with self.subTest(label=label, copies=copies):
                    self.edit_log(1, change)
                    self.invalid(reasons.get(label, f"missing or duplicate {label}"))

    def duplicate_key(self, name, key, start=""):
        """Repeat one key with the same value, so only a duplicate check can refuse it."""
        path = self.cell(2) / name
        lines = path.read_text().splitlines(keepends=True)
        index = next(i for i, line in enumerate(lines) if line.startswith(start) and f'"{key}": ' in line)
        # These are all plain strings or integers, so each ends at the next comma or brace.
        pair, = set(re.findall(rf'"{key}": [^,}}]+', lines[index]))
        lines[index] = lines[index].replace(pair, f"{pair}, {pair}", 1)
        path.write_text("".join(lines))
        self.invalid("changed-row-2-X: ValueError: duplicate JSON key")

    def test_rule_duplicate_keys_in_harness_records(self):
        for kind, key in (("shape", "arm"), ("pair", "eor"), ("reload", "start_us"), ("retirement", "phase"),
                          ("sample", "seq"), ("summary", "sent"), ("lifetime", "announced_end")):
            with self.subTest(kind=kind):
                self.duplicate_key("reloadstall.log", key, start=f"changed_row_{kind} ")

    def test_rule_duplicate_keys_in_nested_counts(self):
        path = self.cell(2) / "reloadstall.log"
        text = path.read_text()
        self.assertEqual(text.count('{"1001": 488601}'), 1)
        path.write_text(text.replace('{"1001": 488601}', '{"1001": 1, "1001": 488601}'))
        self.invalid("changed-row-2-X: ValueError: duplicate JSON key")

    def test_rule_duplicate_keys_in_provenance(self):
        self.duplicate_key("provenance.json", "commit")

    def test_rule_duplicate_keys_in_the_compiler_watch(self):
        self.duplicate_key("compiler-watch.json", "observed")

    def test_rule_duplicate_keys_in_daemon_events(self):
        for message in (pacing.REGISTER, pacing.DISPOSITION):
            path = self.cell(2) / "daemon.log"
            text = path.read_text()
            pair = f'"message": "{message}"'
            path.write_text(text.replace(pair, f"{pair}, {pair}", 1))
            self.invalid("changed-row-2-X: ValueError: duplicate JSON key")
        # The checker doesn't parse other lines, so they can't invalidate a leg.
        with (self.cell(2) / "daemon.log").open("a") as handle:
            handle.write('{"a": 1, "a": 2}\nnot JSON\n')
        self.assertEqual(checker.report(self.root)["status"], "REPORT_ONLY")
        # Keep the early check on the same lines as the shared parser.
        line = 'if "policy " not in line and "settlement " not in line:'
        for parser in (checker.check_shared_json, pacing.retirement_events):
            self.assertIn(line, inspect.getsource(parser))

    def test_rule_clean_source(self):
        for dirty in (True, None, 0, "false"):
            with self.subTest(dirty=dirty):
                # All four legs agree, so the matching-hash rule can't refuse it.
                for leg in range(1, 5):
                    self.edit_json(leg, "provenance.json", lambda p, dirty=dirty: p["git"].update(dirty=dirty))
                self.invalid("changed-row-1-S: ValueError: source tree wasn't recorded as clean")
        for leg in range(1, 5):
            self.edit_json(leg, "provenance.json", lambda p: p["git"].pop("dirty"))
        self.invalid("changed-row-1-S: ValueError: source tree wasn't recorded as clean")

    def test_rule_missing_or_null_fields(self):
        for kind in ("shape", "pair", "reload", "retirement", "summary", "lifetime"):
            log = (self.cell(1) / "reloadstall.log").read_text().splitlines()
            line = next(line for line in log if line.startswith(f"changed_row_{kind} "))
            keys = json.loads(line.partition(" ")[2]).keys()
            for key in keys:
                with self.subTest(kind=kind, key=key, how="null"):
                    self.set(1, kind, **{key: None})
                    self.invalid("changed-row-1-S: ")
                with self.subTest(kind=kind, key=key, how="missing"):
                    self.edit_log(1, lambda records, kind=kind, key=key: next(
                        r for label, r in records if label == f"changed_row_{kind}").pop(key) and None)
                    self.invalid("changed-row-1-S: ")

    def test_rule_missing_counter_series(self):
        # A complete older roster is still missing today's series.
        self.set(1, "reload", fallbacks=dict.fromkeys(sorted(pacing.LEGACY_FALLBACKS), 0))
        self.invalid("wrong counter roster")
        good = reload_record(0, "S")
        for key, label in (("fallbacks", "release_selection/lag"), ("transitions", "fallback_cleanup_error")):
            values = good[key].copy()
            del values[label]
            self.set(1, "reload", **{key: values})
            self.invalid("wrong counter roster")

    def test_rule_missing_groups(self):
        self.set(1, "reload", groups_after=[3] * 699 + [9, -1])
        self.invalid("invalid reload group roster")

    def test_rule_missing_daemon_events(self):
        ends = "missing or duplicate reload registration, settlement or batch total"
        reasons = (ends, "unproved actor batch outcome", "missing or duplicate actor batch completion",
                   "wrong reload acknowledgement count", ends, ends,
                   "missing, duplicate or early physical source release")
        for index in reversed(range(14)):
            with self.subTest(index=index):
                self.edit_daemon(1, lambda lines, index=index: lines[:index] + lines[index + 1:])
                self.invalid(reasons[index % 7])

    def test_rule_probe_receipts(self):
        for key, value in (("unarrived", 1), ("invalid", 1), ("witness_other_updates", 1), ("sent", 1_201)):
            self.set(1, "summary", **{key: value})
            self.invalid("changed-row-1-S: ValueError: (missing, invalid|incomplete raw)")
        self.set(1, "sample", 300, arrived_us=None)
        self.invalid("invalid arrived_us")

    def test_rule_cell_status(self):
        (self.cell(1) / "status").write_text("fail rc=1\n")
        self.invalid("unsuccessful matrix cell")
        (self.cell(1) / "quiet.tsv").write_text("quiet\ntrue\nfalse\n")
        self.invalid("host not quiet")
        (self.cell(1).parent / "INVALID").touch()
        self.invalid("leg marked INVALID")
        path = self.cell(1) / "vmhwm"
        path.write_text(path.read_text().replace("101 kB", "99 kB"))
        self.invalid("invalid daemon memory")

    def test_rule_leg_order(self):
        # The folders are right, but the X leg ran before the S leg.
        offsets = [0, 1, 2, 3]
        for a, b in ((0, 1), (1, 2), (2, 3)):
            swapped = offsets.copy()
            swapped[a], swapped[b] = b, a
            shutil.rmtree(self.root)
            for index in range(4):
                with mock.patch(f"{__name__}.OFFSET", OFFSET + (swapped[index] - index) * 100_000_000):
                    write_leg(self.root, index)
            self.invalid("legs ran out of S, X, X, S order")

    # Never mixed with another mode, schema, arm or campaign.

    def test_refuses_other_records_schemas_and_arms(self):
        for label in ("pacing_window", "pacing_sample", "update_wait_summary", "changed_row_other"):
            self.edit_log(2, lambda records, label=label: records + [(label, {})])
            self.invalid(f"record from another mode: {label}")
        for key, value in (("schema", "reloadstall-changed-row-v2"), ("mode", "pacing"), ("arm", "X")):
            self.set(1, "shape", **{key: value})
            self.invalid("wrong schema, mode or arm")
        for leg in (1, 2):
            other = "X" if leg == 1 else "S"
            self.set_input(leg, "RELOADSTALL_CHANGED_ROW", other)
            self.invalid("wrong arm in provenance")
        self.edit_json(1, "provenance.json", lambda p: p["workload"]["inputs"].pop("RELOADSTALL_CHANGED_ROW"))
        self.invalid("KeyError: 'RELOADSTALL_CHANGED_ROW'")

    def test_refuses_extra_missing_or_pooled_legs(self):
        reason = "expected only the real folders .*changed-row-4-S.* in root"
        for name in ("changed-row-5-S", "on", "artifacts"):
            (self.root / name).mkdir()
            self.invalid(reason)
        shutil.rmtree(self.root / "changed-row-4-S")
        self.invalid(reason)
        (self.root / "changed-row-4-S").rename(self.root / "changed-row-4-X")
        self.invalid(reason)

    def test_a_copied_leg_is_not_a_second_leg(self):
        shutil.rmtree(self.root / "changed-row-4-S")
        shutil.copytree(self.root / "changed-row-1-S", self.root / "changed-row-4-S")
        self.invalid("legs ran out of S, X, X, S order")

    def test_refuses_files_and_links_in_the_root(self):
        reason = "expected only the real folders .*changed-row-4-S.* in root"
        for name in ("notes.txt", "INVALID", ".hidden"):
            (self.root / name).touch()
            self.invalid(reason)
        leg = self.root / "changed-row-3-X"
        shutil.rmtree(leg)
        leg.touch()
        self.invalid(reason)
        (self.root / "link").symlink_to(self.good)
        self.invalid(reason)

    def test_refuses_a_linked_leg(self):
        leg = self.root / "changed-row-3-X"
        shutil.rmtree(leg)
        leg.symlink_to(self.good / "changed-row-3-X")
        self.invalid("expected only the real folders .* in root")

    def test_refuses_anything_beside_the_cell_folder(self):
        reason = r"expected only the real folders \['rustbgpd'\] in changed-row-2-X"
        leg = self.root / "changed-row-2-X"
        for name in ("bird", "openbgpd"):
            (leg / name).mkdir()
            self.invalid(reason)
        (leg / "notes.txt").touch()
        self.invalid(reason)
        (leg / "link").symlink_to(self.good)
        self.invalid(reason)
        shutil.rmtree(leg / "rustbgpd")
        self.invalid(reason)

    def test_refuses_a_linked_or_plain_file_cell(self):
        reason = r"expected only the real folders \['rustbgpd'\] in changed-row-2-X"
        cell = self.cell(2)
        shutil.rmtree(cell)
        cell.symlink_to(self.good / "changed-row-2-X" / "rustbgpd")
        self.invalid(reason)
        shutil.rmtree(cell)
        cell.touch()
        self.invalid(reason)

    def test_invalid_report_has_no_results(self):
        self.set(4, "reload", 1, established=699)
        code, result = self.main()
        self.assertEqual((code, sorted(result)), (2, ["mode", "reason", "schema", "status"]))
        self.assertEqual(result["status"], "INVALID")

    def test_older_checker_refuses_these_legs(self):
        on, off = self.cell(1), self.cell(4)
        with self.assertRaises((ValueError, KeyError)):
            pacing.grade(on, off, 700, 400_400, first_source_rows=200_000)
        # Even with older settings, it finds none of its own records.
        with self.assertRaisesRegex(ValueError, "missing or wrong wire-observed shape"):
            pacing.read_log(on / "reloadstall.log", True, 700, 400_400, 200_000)

    # Keep the checker, the harness and the runner in step.

    def test_fixture_fields_match_the_harness_records(self):
        source = (HERE / "src/pacing_windows/changed_row.rs").read_text().split("#[cfg(test)]")[0]
        log = (self.cell(1) / "reloadstall.log").read_text().splitlines()
        for kind in ("shape", "reload", "lifetime"):
            line = next(line for line in log if line.startswith(f"changed_row_{kind} "))
            template, = re.findall(rf'"changed_row_{kind} (.*)",?\n', source)
            self.assertEqual(re.findall(r'\\"(\w+)\\":', template.replace('\\"{med}\\":', "")),
                             list(json.loads(line.partition(" ")[2])))
        self.assertIn(f"WINDOW_PROBES: usize = {checker.PROBES};", source)
        self.assertIn("READ_EVERY: usize = 25;", source)
        self.assertEqual((checker.READ_MARKS, len(checker.READ_MARKS)), (range(25, checker.PROBES, 25), 19))
        self.assertIn("FIRST_MED: u32 = 1_000;", source)
        self.assertIn(f'\\"schema\\":\\"{checker.SCHEMA}\\",\\"mode\\":\\"{checker.MODE}\\"', source)

    def leg_check(self, *cells, **env):
        """Run only the runner's leg check. It always exits before taking the host lock."""
        refused = ("GEN_", "RELOADSTALL_", "RUSTBGPD_", "RUST_LOG", "MALLOC_CONF", "_RJEM_MALLOC_CONF")
        clean = {k: v for k, v in os.environ.items() if not k.startswith(refused)}
        defaults = dict(RELOADSTALL_CHANGED_ROW="S", RELOADS="2", ARTIFACTS_DIR=str(self.root / "changed-row-1-S"))
        return subprocess.run([str(RUNNER), "--self-test-changed-row", *cells],
                              env=clean | defaults | env, capture_output=True, text=True)

    def test_runner_needs_a_new_folder_for_each_leg(self):
        shutil.rmtree(self.root)
        for name, arm in checker.LEGS:
            leg = dict(ARTIFACTS_DIR=str(self.root / name), RELOADSTALL_CHANGED_ROW=arm)
            self.assertEqual(self.leg_check("rustbgpd", **leg).returncode, 0)
            other = leg | dict(RELOADSTALL_CHANGED_ROW="SX".replace(arm, ""))
            self.assertIn("matching RELOADSTALL_CHANGED_ROW", self.leg_check("rustbgpd", **other).stderr)
        for name in ("artifacts", "changed-row-1-X", "changed-row-5-S", "on"):
            result = self.leg_check("rustbgpd", ARTIFACTS_DIR=str(self.root / name))
            self.assertIn("changed-row-{1-S,2-X,3-X,4-S}", result.stderr)
        self.reset()
        self.assertIn("need a new ARTIFACTS_DIR", self.leg_check("rustbgpd").stderr)

    def test_runner_refuses_other_work(self):
        shutil.rmtree(self.root)
        self.assertEqual(self.leg_check("rustbgpd").returncode, 0)
        for cells in ((), ("bird",), ("rustbgpd", "bird")):
            self.assertIn("exactly the native rustbgpd cell", self.leg_check(*cells).stderr)
        for key, value in (("RELOADSTALL_PACING_DENY", "1"), ("RELOADSTALL_PACING_WINDOWS", "1"),
                           ("FLAPSTORM", "50"), ("FLAP_ROUNDS", "1"), ("CHANGED_PEERS", "600"),
                           ("PROBE_PREFIXES", "20.0.0.0/24"), ("RELOADS", "4"),
                           ("RELOADSTALL_CONTAINER_IMAGE_ID", "x")):
            with self.subTest(key=key):
                result = self.leg_check("rustbgpd", **{key: value})
                self.assertIn("with no pacing windows, denial, flap", result.stderr)
                self.assertNotEqual(result.returncode, 0)
        # The membership cell adds joiners. Its own required settings also conflict.
        joiner = dict(RELOADSTALL_MEMBERSHIP_CHURN="1", GEN_DUALSTACK="1", RELOADSTALL_DUALSTACK="1",
                      RELOADSTALL_GTSM="1", CHANGED_PEERS="600", PROBE_PREFIXES="20.0.0.0/24")
        self.assertIn("with no pacing windows, denial, flap", self.leg_check("rustbgpd", **joiner).stderr)

    def test_runner_refuses_daemon_environment_even_if_empty(self):
        shutil.rmtree(self.root)
        for name in ("RUSTBGPD_WORKER_THREADS", "RUST_LOG", "MALLOC_CONF", "_RJEM_MALLOC_CONF",
                     "RUSTBGPD_BENCH_WRITER_POLLS", "RUSTBGPD_BENCH_UNSENT_THRESHOLD_BYTES",
                     "RUSTBGPD_BENCH_CORE", "RUSTBGPD_BENCH_A_LATER_KNOB"):
            for value in ("", "0", "1"):
                with self.subTest(name=name, value=value):
                    result = self.leg_check("rustbgpd", **{name: value})
                    self.assertEqual(result.returncode, 1)
                    self.assertIn(f"refuse {name}, even if it's empty", result.stderr)
        # The runner's own settings and near matches still work.
        for name in ("RUSTBGPD_HOST_LOCK", "RUSTBGPD_HOST_QUIET_TIMEOUT_SECS", "RUSTBGPD_BENCHMARK",
                     "RUST_LOG_STYLE", "MY_MALLOC_CONF"):
            with self.subTest(name=name):
                result = self.leg_check("rustbgpd", **{name: "1"})
                self.assertEqual((result.returncode, result.stderr), (0, ""))
        self.assertFalse(self.root.exists())

    def test_only_changed_row_legs_refuse_daemon_environment(self):
        source = RUNNER.read_text()
        start = source.index("check_changed_row_leg() {")
        check = source[start:source.index("\n}\n", start)]
        # The one allowed setting outside the guard applies to the harness process
        # alone (the daemon never inherits it); any other mention could reach the daemon.
        harness = ('    "${harness_guard[@]}" env "${settlement_env[@]}" _RJEM_MALLOC_CONF=dirty_decay_ms:-1,muzzy_decay_ms:-1 \\\n'
                   '        "$HARNESS" "${hargs[@]}" >"$cdir/reloadstall.log" 2>&1 &\n')
        self.assertEqual(source.count(harness), 1)
        rest = source.replace(harness, "")
        self.assertEqual(rest.count("_RJEM_MALLOC_CONF"), check.count("_RJEM_MALLOC_CONF"))
        self.assertEqual(check.count("_RJEM_MALLOC_CONF"), 1)
        # Only the self-test and the changed-row guard call it. The next test covers the guard.
        calls = [line.strip() for line in source.splitlines() if "check_changed_row_leg " in line]
        self.assertEqual(calls, ['check_changed_row_leg "${@:2}"',
                                 'check_changed_row_leg "${CELLS[@]}" || exit 2'])

    def test_runner_checks_each_leg_before_the_host_lock(self):
        source = RUNNER.read_text()
        call = 'if [[ -v RELOADSTALL_CHANGED_ROW ]]; then\n    check_changed_row_leg "${CELLS[@]}" || exit 2\nfi\n'
        self.assertEqual(source.count(call), 1)
        self.assertLess(source.index(call), source.index("acquire_rustbgpd_host_lock ||"))
        self.assertIn('= 1 ] || [[ -v RELOADSTALL_CHANGED_ROW ]]; then\n'
                      '        settlement_env+=("RELOADSTALL_DAEMON_LOG=$cdir/daemon.log")', source)


if __name__ == "__main__":
    unittest.main()
