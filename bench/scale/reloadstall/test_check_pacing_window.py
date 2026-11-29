import copy
import json
import tempfile
import unittest
from pathlib import Path

import check_pacing_window as checker


class PairedCells(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.on, self.off = (Path(tmp.name) / name / "rustbgpd" for name in ("on", "off"))
        self.shape = {"peers": 10, "prefixes": 99}
        # Nine sources contribute 11 each, the tenth joins receive-only; 8 depart.
        layouts = [(9, 99, 1, 99), (9, 99, 10, 891), (9, 99, 10, 891),
                   (8, 88, 10, 891), (9, 99, 10, 1782), (9, 99, 10, 891), (9, 99, 10, 891), (8, 88, 2, 11)]
        self.windows = [
            dict(phase=name, start_us=i*100_000+30_000, end_us=i*100_000+70_000, exact=True,
                 receivers=r, source_first=0, source_count=k, source_rows=n, expected_rows=total,
                 wire_rows=total, rss_kib=100, hwm_kib=101,
                 transitions={"committed": int(name.startswith("reload")), "fallback_handoff": 0,
                              "fallback_cleanup_error": 0}, fallbacks=dict.fromkeys(checker.LABELS["fallbacks"], 0))
            for i, (name, (k, n, r, total)) in enumerate(zip(checker.PHASES, layouts, strict=True))
        ]
        self.windows[-2].update(start_us=421_000, end_us=585_000)
        self.samples = [dict(seq=i+1, sent_us=i*20_000, arrived_us=i*20_000+500, direct=True)
                        for i in range(40)]
        self.summary = dict(source=10, witness=11, sent=40, arrived=40, unarrived=0, invalid=0,
                            coalesced=0, interval_ms=20, witness_other_updates=0)
        self.write(self.on, True)
        self.write(self.off, False)

    def write(self, cell, probe, windows=None):
        sha = "a"*64
        cell.mkdir(parents=True, exist_ok=True)
        (cell / "status").write_text("pass\n")
        (cell / "quiet.tsv").write_text("quiet\ntrue\ntrue\n")
        (cell / "vmhwm").write_text("VmHWM:\t101 kB\nVmRSS:\t100 kB\n")
        (cell / "cgroup-memory").write_text("cg_peak: 110 kB\ncg_current: 100 kB\ncg_swap_max: 0\n")
        with (cell / "reloadstall.log").open("w") as log:
            print("pacing_shape", json.dumps(dict(self.shape, first_source_rows=11)), file=log)
            print("pacing_pair", json.dumps(dict(train_enabled=probe, established=2, eor=2,
                                                 source=10, witness=11)), file=log)
            for w in self.windows if windows is None else windows:
                print("pacing_window", json.dumps(w), file=log)
                if w["phase"] in ("reload_b", "reload_a"):
                    print("pacing_reload", json.dumps(dict(phase=w["phase"], completed=1, refresh_replies=10, rib_eor_turns=10,
                                                          refresh_nlri=99, wire_end_us=w["end_us"]-1,
                                                          settled_us=w["end_us"])), file=log)
            if probe:
                for s in self.samples:
                    print("pacing_sample", json.dumps(s), file=log)
                print("update_wait_summary", json.dumps(self.summary), file=log)
        # This fixture is verified by the matrix's ordinary offline provenance checker.
        common = ("bench/scale/provenance.sh", "bench/scale/matrix/run-matrix.sh",
                  "bench/scale/matrix/verify-provenance.py", "bench/scale/matrix/rss-sampler.sh",
                  "bench/scale/host-quiet.sh", "tests/soak/host-lock.sh")
        inputs = dict(N_PEERS="10", TOTAL_PREFIXES="99", PORT="1790", RELOADS="2", CONTROL_SECS="30",
                      CHANGED_PEERS="", FLAPSTORM="", BIRD_THREADS="", PROBE_PREFIXES="",
                      RELOADSTALL_PACING_WINDOWS="1", GEN_UPDATE_WAIT="1", RELOADSTALL_UPDATE_WAIT=str(int(probe)))
        provenance = dict(schema=1, cell="rustbgpd", git=dict(commit="a"*40, tree="b"*40, dirty=False),
                          sources=dict(common=dict.fromkeys(common, sha),
                                       generator={"bench/scale/reloadstall/gen-scenario.py": sha},
                                       reloadstall=dict(path="target/scale/reloadstall", sha256=sha)),
                          workload=dict(binary="target/release/rustbgpd", sha256=sha, inputs=inputs),
                          toolchain="rustc", host="Linux")
        (cell / "provenance.json").write_text(json.dumps(provenance))

    def result(self):
        return checker.grade(self.on, self.off, **self.shape)

    def test_complete_smoke_and_split_horizon(self):
        result = self.result()
        self.assertEqual(result["verdict"], "PASS", result)
        self.assertEqual(result["scope"], "smoke")
        self.assertEqual(result["windows"]["departure"]["expected_rows"], 11)
        self.assertEqual(result["windows"]["bulk_announce"]["on"]["wire_rows"], 1782)
        self.assertGreater(result["windows"]["bulk"]["samples"], result["windows"]["bulk_withdraw"]["samples"])

    def test_same_wrong_inventory_on_both_arms(self):
        self.windows[1].update(expected_rows=890, wire_rows=890)
        self.write(self.on, True)
        self.write(self.off, False)
        self.assertEqual(self.result()["windows"]["reload_b"]["verdict"], "INVALID")

    def test_missing_route_or_marker(self):
        for defect in ({"wire_rows": 98}, {"exact": False}):
            windows = copy.deepcopy(self.windows)
            windows[0].update(defect)
            self.write(self.on, True, windows)
            self.assertEqual(self.result()["windows"]["join"]["verdict"], "INVALID")

    def test_ordinary_coalescing_and_carried_in_stall_at_ceiling(self):
        # Send at 20ms (before the join starts at 30ms) and both later UPDATEs
        # coalesce at the receipt of the 60ms UPDATE. Only the first waits 50ms.
        for s in self.samples[1:4]:
            s["arrived_us"] = 70_000
        self.samples[1]["direct"] = self.samples[2]["direct"] = False
        self.summary["coalesced"] = 2
        self.write(self.on, True)
        row = self.result()["windows"]["join"]
        self.assertEqual((row["verdict"], row["max_us"], row["pending_at_start"], row["coalesced"]),
                         ("FAIL", 50_000, 1, 2))

    def test_invalid_train(self):
        for index, key, value in ((2, "seq", 4), (-1, "arrived_us", None), (-1, "direct", False),
                                  (0, "direct", False)):
            with self.subTest(index=index, key=key):
                original = self.samples[index][key]
                self.samples[index][key] = value
                self.write(self.on, True)
                with self.assertRaises(ValueError):
                    self.result()
                self.samples[index][key] = original

    def test_cadence_gap_and_no_sample_inside(self):
        self.samples[2].update(sent_us=59_000, arrived_us=59_500)
        self.samples[1].update(sent_us=18_000, arrived_us=18_100)
        self.windows[1].update(start_us=141_000, end_us=151_000)
        self.write(self.on, True)
        self.write(self.off, False)
        rows = self.result()["windows"]
        self.assertEqual((rows["join"]["verdict"], rows["join"]["max_send_gap_us"]), ("INVALID", 41_000))
        self.assertIn("no marker sent", rows["reload_b"]["reason"])

    def test_changed_path_and_matching_unattributed_fallback(self):
        self.windows[-1]["fallbacks"]["initial_replay/lag"] = 1
        self.write(self.on, True)
        self.assertIn("probe changed", self.result()["windows"]["departure"]["reason"])
        self.write(self.off, False)
        self.assertIn("work attribution", self.result()["windows"]["departure"]["reason"])

    def test_stable_denial_control(self):
        for w in self.windows[:-1]:
            lost = 1 if w["phase"] == "join" else 9
            w.update(wire_rows=w["wire_rows"]-lost, expected_rows=w["expected_rows"]-lost)
        for cell in (self.on, self.off):
            self.write(cell, cell == self.on)
            p = cell / "provenance.json"
            data = json.loads(p.read_text())
            data["workload"]["inputs"]["RELOADSTALL_PACING_DENY"] = "1"
            p.write_text(json.dumps(data))
        actual = checker.grade(self.on, self.off, **self.shape, stable_denial=True)
        self.assertEqual(actual["verdict"], "PASS", actual)
        self.assertEqual(actual["windows"]["join"]["on"]["wire_rows"], 98)
        self.assertEqual(actual["windows"]["departure"]["on"]["wire_rows"], 11)

    def test_aggregate_bulk_interval_is_mandatory(self):
        self.windows[-2].update(start_us=self.windows[-3]["start_us"])
        self.write(self.on, True)
        self.write(self.off, False)
        self.assertIn("incomplete bulk bracket", self.result()["windows"]["bulk"]["reason"])

    def test_unsampled_subwindow_invalidates_whole_bulk(self):
        self.windows[-3].update(start_us=541_000, end_us=551_000)
        self.write(self.on, True)
        self.write(self.off, False)
        rows = self.result()["windows"]
        self.assertIn("no marker sent", rows["bulk_withdraw"]["reason"])
        self.assertIn("subwindow", rows["bulk"]["reason"])

    def test_counter_rosters_cannot_be_truncated_on_both_legs(self):
        for family, key in (("transitions", "fallback_cleanup_error"), ("fallbacks", "source_retirement/lag")):
            with self.subTest(family=family):
                windows = copy.deepcopy(self.windows)
                del windows[-1][family][key]
                self.write(self.on, True, windows)
                self.write(self.off, False, windows)
                row = self.result()["windows"]["departure"]
                self.assertEqual((row["timing_verdict"], row["path_verdict"]), ("PASS", "INVALID"))
                self.assertIn("roster", row["reason"])

    def test_rejects_extra_fallback_series_on_both_legs(self):
        self.assertEqual(len(checker.LABELS["fallbacks"]), 232)
        for jobs in (checker.JOBS[:1], checker.JOBS):
            with self.subTest(jobs=jobs):
                windows = copy.deepcopy(self.windows)
                for row in windows:
                    row["fallbacks"].update({f"{job}/unexpected_cause": 0 for job in jobs})
                self.write(self.on, True, windows)
                self.write(self.off, False, windows)
                row = self.result()["windows"]["departure"]
                self.assertEqual((row["path_verdict"], row["timing_verdict"]), ("INVALID", "PASS"))
                self.assertIn("roster", row["reason"])

    def test_exact_transition_counts(self):
        for i, count in ((0, 1), (1, 0), (1, 2)):
            with self.subTest(phase=self.windows[i]["phase"], count=count):
                windows = copy.deepcopy(self.windows)
                windows[i]["transitions"]["committed"] = count
                self.write(self.on, True, windows)
                self.write(self.off, False, windows)
                row = self.result()["windows"][windows[i]["phase"]]
                self.assertEqual(row["path_verdict"], "INVALID")
                self.assertIn("terminal policy transitions", row["reason"])

    def test_slow_update_is_visible_even_on_an_invalid_path(self):
        for sample in self.samples[1:4]:
            sample["arrived_us"] = 70_000
        self.windows[0]["fallbacks"]["initial_replay/lag"] = 1
        self.write(self.on, True)
        self.write(self.off, False)
        row = self.result()["windows"]["join"]
        self.assertEqual((row["verdict"], row["timing_verdict"], row["path_verdict"]),
                         ("INVALID", "FAIL", "INVALID"))
        self.assertEqual(row["max_us"], 50_000)

    def test_missing_idle_pair_or_wrong_eor(self):
        path = self.off / "reloadstall.log"
        original = path.read_text().splitlines(keepends=True)
        for missing in (True, False):
            changed = [line for line in original if not (missing and line.startswith("pacing_pair "))]
            path.write_text("".join(changed).replace('"eor": 2', '"eor": 1'))
            with self.assertRaisesRegex(ValueError, "source/witness"):
                self.result()

    def test_compiler_watch_requires_pre_inside_post_and_cadence(self):
        path = self.on / "compiler-watch.json"
        life = [dict(start_unix_us=2_000_000, end_unix_us=5_000_000)]
        stamps = [1_000_000, 2_000_000, 3_000_000, 4_000_000, 5_000_000, 6_000_000]
        def check(times, observed=0, first=None, lifetimes=life):
            path.write_text(json.dumps(dict(samples_unix_us=times, first_compiler=first, observed=observed)))
            return checker.compiler_coverage(path, lifetimes, self.windows, required=True)
        self.assertEqual(check(stamps)["samples_in_window"], 2)
        for times, reason in [(stamps[1:], "bracket"), (stamps[:-1], "bracket"),
                              ([1_000_000, 2_000_000, 5_000_000, 6_000_000], "no compiler sample"),
                              ([1_000_000, 3_500_000, 6_000_000], "gap over"),
                              (stamps + [5_000_000], "timestamps"), ([-1] + stamps, "timestamps")]:
            with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, reason):
                check(times)
        with self.assertRaisesRegex(ValueError, "compiler sighting"):
            check(stamps, 1, "123 cargo")
        with self.assertRaisesRegex(ValueError, "compiler sighting"):
            check(stamps, 0, "123 rustc")
        with self.assertRaisesRegex(ValueError, "pacing_lifetime"):
            check(stamps, lifetimes=[])
        with self.assertRaisesRegex(ValueError, "too short"):
            check(stamps, lifetimes=[dict(start_unix_us=2_000_000, end_unix_us=2_000_100)])

    def test_compiler_watch_required_only_on_full_shape(self):
        path = self.on / "compiler-watch.json"
        self.assertEqual(checker.compiler_coverage(path, [], self.windows, required=False)["status"], "not_recorded")
        with self.assertRaisesRegex(ValueError, "pacing_lifetime"):
            checker.compiler_coverage(path, [], self.windows, required=True)
        with self.assertRaises(FileNotFoundError):
            checker.compiler_coverage(path, [dict(start_unix_us=1, end_unix_us=10_000_000)],
                                      self.windows, required=True)
        self.assertEqual(self.result()["compiler_watch"]["off"]["status"], "not_recorded")

    def test_departure_shape_and_nonuniform_remainder(self):
        # At 16 peers, 15 contribute. Of 8000 rows on the other 14, six
        # own 572 and eight own 571. Only the first contributor finally drops.
        for denial in (False, True):
            shape = checker.workload(16, 16000, denial, 8000)
            self.assertEqual(shape["join"], (0, 15, 16000, 1, 16000-int(denial)))
            self.assertEqual(shape["flap"], (0, 14, 15429, 16, 240000-15*int(denial)))
            self.assertEqual(shape["departure"], (0, 1, 8000, 15, 112000))
            self.assertEqual(shape["bulk_announce"], (0, 15, 15990, 16, 479850-15*int(denial)))
        self.assertEqual(checker.workload(700, 400400, False, 200000)["departure"],
                         (0, 1, 200000, 699, 139879200))
        self.assertEqual(checker.workload(700, 400400, False)["departure"][1], 50)
        with self.assertRaisesRegex(ValueError, "200000"):
            checker.workload(700, 400400, False, 199999)

    def test_terminal_departure_checks_calibration_and_daemon_finish(self):
        phase = self.windows[-1]
        receipt = dict(peer="127.1.0.1", before=[729980, 1729981, 729982], after=[770010, 1770012, 770013],
                       wire_end_us=755000, finish_epoch_us=1769998, finish_us=770000,
                       start_epoch_us=1729998, end_epoch_us=1770002)
        path = self.on / "daemon.log"
        def daemon_line(stamp, **changes):
            fields = dict(message="physical source departure setup poll", phase="finish", peer=receipt["peer"],
                          end_epoch_us=stamp)
            return json.dumps({"fields": fields | changes}) + "\n"

        finish = daemon_line(receipt["finish_epoch_us"])
        path.write_text(finish + daemon_line(1729997) + daemon_line(1770003) + daemon_line(1769998, phase="scan")
                        + daemon_line(1769998, peer="127.1.0.2"))
        self.assertEqual(checker.departure_terminal(phase, [receipt], path), receipt)
        # The wire can settle after the actor, including the exact boundary.
        wire_last = dict(receipt, wire_end_us=770000, finish_epoch_us=1729998, finish_us=730000)
        path.write_text(daemon_line(wire_last["finish_epoch_us"]))
        self.assertEqual(checker.departure_terminal(phase, [wire_last], path), wire_last)
        path.write_text(finish)
        for defect in ({"peer": "127.1.0.2"}, {"before": [729980, 1729981, 729979]},
                       {"before": [729800, 1729981, 729982]}, {"before": [-1, 1729981, 1]},
                       {"before": [730010, 1730011, 730012]}, {"after": [760000, 1760000, 760000]},
                       {"after": [770010, 1870012, 770013]}, {"wire_end_us": 770020}, {"finish_us": 769999},
                       {"start_epoch_us": 1729999}, {"end_epoch_us": 1770003},
                       {"finish_epoch_us": 1729997, "finish_us": 729999, "wire_end_us": 770000}):
            with self.subTest(defect=defect), self.assertRaises(ValueError):
                checker.departure_terminal(phase, [receipt | defect], path)
        for logs in ("", finish*2, daemon_line(1769997), finish + daemon_line(1769997), daemon_line("1769998")):
            with self.subTest(logs=logs), self.assertRaises(ValueError):
                path.write_text(logs)
                checker.departure_terminal(phase, [receipt], path)
        for receipts in ([], [receipt, receipt]):
            with self.assertRaisesRegex(ValueError, "pacing_departure"):
                checker.departure_terminal(phase, receipts, path)

    def test_departure_terminal_evidence_is_required_at_full_skew(self):
        path = self.off / "reloadstall.log"
        with path.open("a") as handle:
            print("pacing_departure {}", file=handle)
        row = self.result()["windows"]["departure"]
        self.assertEqual((row["timing_verdict"], row["path_verdict"], row["max_us"]), ("INVALID", "PASS", 500))
        self.assertIn("off:", row["reason"])

        self.write(self.off, False)
        log = path.read_text().replace('"peers": 10', '"peers": 700').replace('"prefixes": 99', '"prefixes": 400400')
        log = log.replace('"first_source_rows": 11', '"first_source_rows": 200000')
        path.write_text(log.replace('"source": 10', '"source": 700').replace('"witness": 11', '"witness": 701'))
        windows, *_ = checker.read_log(path, False, 700, 400400, 200000)
        self.assertIn("missing or duplicate pacing_departure", windows[-1]["terminal_error"])

    def test_skewed_departure_requires_independent_page_activation(self):
        self.windows[3]["source_rows"] = 93
        self.windows[-1].update(source_count=1, source_rows=50, receivers=9, expected_rows=392, wire_rows=392)
        for on_pages, off_pages, verdict in ((3, 7, "PASS"), (0, 7, "INVALID"),
                                              (3, None, "INVALID"), ("missing", 7, "INVALID")):
            with self.subTest(on_pages=on_pages, off_pages=off_pages):
                for cell, pages in ((self.on, on_pages), (self.off, off_pages)):
                    self.windows[-1].pop("departure_input_pages", None)
                    if pages != "missing":
                        self.windows[-1]["departure_input_pages"] = pages
                    self.write(cell, cell == self.on)
                    log = cell / "reloadstall.log"
                    log.write_text(log.read_text().replace('"first_source_rows": 11', '"first_source_rows": 50'))
                    prov = cell / "provenance.json"
                    data = json.loads(prov.read_text())
                    data["workload"]["inputs"]["RELOADSTALL_PACING_FIRST_SOURCE_ROWS"] = "50"
                    prov.write_text(json.dumps(data))
                result = checker.grade(self.on, self.off, **self.shape, first_source_rows=50)
                row = result["windows"]["departure"]
                self.assertEqual((result["verdict"], row["path_verdict"], row["timing_verdict"]),
                                 (verdict, verdict, "PASS"))
                self.assertEqual(row["on"]["departure_input_pages"], None if on_pages == "missing" else on_pages)
                self.assertEqual(row["off"]["departure_input_pages"], off_pages)

    def test_source_zero_assignment_matches_provenance_and_actual_shape(self):
        for cell in (self.on, self.off):
            path = cell / "provenance.json"
            data = json.loads(path.read_text())
            data["workload"]["inputs"]["RELOADSTALL_PACING_FIRST_SOURCE_ROWS"] = "50"
            path.write_text(json.dumps(data))
        with self.assertRaisesRegex(ValueError, "assignment in provenance"):
            self.result()
        with self.assertRaisesRegex(ValueError, "observed source-zero assignment"):
            checker.grade(self.on, self.off, **self.shape, first_source_rows=50)

    def test_reload_requires_full_refresh_and_window_through_settlement(self):
        path = self.off / "reloadstall.log"
        original = path.read_text().splitlines()
        idx = next(i for i,l in enumerate(original) if l.startswith("pacing_reload "))
        for key,bad in (("completed", 2), ("refresh_replies", 9), ("rib_eor_turns", 9), ("refresh_nlri", 98),
                        ("wire_end_us", 0), ("settled_us", 1)):
            lines = original.copy()
            row = json.loads(lines[idx].partition(" ")[2])
            row[key] = bad
            lines[idx] = "pacing_reload " + json.dumps(row)
            path.write_text("\n".join(lines))
            self.assertEqual(self.result()["windows"]["reload_b"]["verdict"], "INVALID", key)
        path.write_text("\n".join(original[:idx]+original[idx+1:]))
        with self.assertRaisesRegex(ValueError, "reload settlement"):
            self.result()

    def test_explicit_changed_peers_selects_different_policy_fixture(self):
        for cell in (self.on, self.off):
            path = cell / "provenance.json"
            data = json.loads(path.read_text())
            data["workload"]["inputs"]["CHANGED_PEERS"] = str(self.shape["peers"])
            path.write_text(json.dumps(data))
        with self.assertRaisesRegex(ValueError, "full import/export policy changes"):
            self.result()

    def test_reject_different_workload_or_missing_memory_evidence(self):
        p = self.off / "provenance.json"
        data = json.loads(p.read_text())
        data["workload"]["sha256"] = "c"*64
        p.write_text(json.dumps(data))
        with self.assertRaisesRegex(ValueError, "workload differs"):
            self.result()
        self.write(self.off, False)
        (self.off / "cgroup-memory").write_text("cg_scope: unavailable\n")
        with self.assertRaisesRegex(ValueError, "cg_peak"):
            self.result()


if __name__ == "__main__":
    unittest.main()
