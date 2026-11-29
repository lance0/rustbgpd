import copy
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from datetime import datetime, timedelta, timezone

import check_pacing_window as checker
import check_probe_path as paths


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

    def write(self, cell, probe, windows=None, *, departures=True, retirements=True, tail=False, group_views=None):
        windows = self.windows if windows is None else windows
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
            for w in windows:
                print("pacing_window", json.dumps(w), file=log)
                if w["phase"] in ("reload_b", "reload_a"):
                    print("pacing_reload", json.dumps(dict(phase=w["phase"], completed=1, refresh_replies=10, rib_eor_turns=10,
                                                          refresh_nlri=99, wire_end_us=w["end_us"]-1, refresh_settled_us=w["end_us"],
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

        (cell / "daemon.log").write_text("")
        if retirements:
            self.add_retirements(cell, windows, tail, group_views)
        if departures:
            receipts, lines = self.departure_records(windows)
            self.add_departures(cell, receipts, lines)

    def result(self):
        return checker.grade(self.on, self.off, **self.shape)

    def test_complete_smoke_and_split_horizon(self):
        result = self.result()
        self.assertEqual(result["verdict"], "PASS", result)
        self.assertEqual(result["scope"], "smoke")
        self.assertEqual(result["windows"]["departure"]["on"]["terminal_coverage"], "verified")
        self.assertEqual(result["windows"]["departure"]["expected_rows"], 11)
        self.assertEqual(result["windows"]["bulk_announce"]["on"]["wire_rows"], 1782)
        self.assertGreater(result["windows"]["bulk"]["samples"], result["windows"]["bulk_withdraw"]["samples"])

    def ipv6_leg(self, cell, *, enabled="1", records=None, native=True):
        probe = cell == self.on
        self.write(cell, probe)
        path = cell / "provenance.json"
        data = json.loads(path.read_text())
        data["workload"]["inputs"]["RELOADSTALL_PACING_IPV6_PROBE"] = enabled
        path.write_text(json.dumps(data))
        seed = dict(train_enabled=probe, source=10, witness=11, seed_sequence=0,
                    seed_announcements=1, ipv6_eors=2, session_count=2, fleet_marker_updates=0)
        with (cell / "reloadstall.log").open("a") as handle:
            for changes in records if records is not None else [{}]:
                print("pacing_ipv6_probe", json.dumps(seed | changes), file=handle)
        if native:
            with (cell / "daemon.log").open("a") as handle:
                for w in self.windows[1:3]:
                    when = datetime(1970,1,1,tzinfo=timezone.utc) + timedelta(microseconds=100003+w["start_us"])
                    fields = dict(message="clean policy transition prestaged payload reconciled", path="unchanged",
                                  dirty_keys=0, touched_rows=0, changed_rows=0, proof_retained=True)
                    print(json.dumps(dict(timestamp=when.isoformat(), target="rustbgpd_rib::clean_export_probe",
                                          fields=fields)), file=handle)

    def ipv6_result(self):
        return checker.grade(self.on, self.off, **self.shape, ipv6_diagnostic=True)

    def test_marker_export_is_diagnostic_only(self):
        self.summary["member_probe_updates"] = 1
        self.write(self.on, True)
        self.assertEqual(self.result()["verdict"], "PASS")
        for cell in (self.on, self.off):
            self.ipv6_leg(cell)
        result = self.ipv6_result()
        self.assertEqual((result["verdict"], result["wire_isolation"]), ("INVALID", "invalid"))
        self.assertIn("fleet marker exports", result["diagnostic_legs"]["on"]["wire_error"])
        self.summary["member_probe_updates"] = 0
        self.ipv6_leg(self.on)
        self.ipv6_leg(self.off, records=[dict(fleet_marker_updates=1)])
        self.assertIn("fleet receiver", self.ipv6_result()["diagnostic_legs"]["off"]["wire_error"])

    def test_ipv6_wire_requires_typed_seed_and_both_legs(self):
        self.summary["member_probe_updates"] = 0
        self.ipv6_leg(self.on)
        self.ipv6_leg(self.off)
        result = self.ipv6_result()
        self.assertEqual((result["measurement_verdict"], result["wire_isolation"], result["scope"]),
                         ("PASS", "verified", "ipv6_diagnostic"))
        self.assertFalse(result["primary_qualification"])
        self.assertEqual(result["path_comparison"], "unverified")
        self.assertEqual(result["verdict"], "INVALID")
        for records in ([], [{}, {}], [{"train_enabled": 0}], [{"train_enabled": True}],
                        [{"source": 11}], [{"witness": 10}], [{"session_count": "2"}], [{"ipv6_eors": 1}],
                        [{"seed_announcements": 2}], [{"seed_sequence": False}], [{"fleet_marker_updates": False}]):
            with self.subTest(records=records):
                self.ipv6_leg(self.off, records=records)
                self.assertEqual(self.ipv6_result()["wire_isolation"], "invalid")

    def test_mixed_address_families_cannot_grade_as_primary_or_diagnostic(self):
        self.ipv6_leg(self.on)
        with self.assertRaisesRegex(ValueError, "provenance"):
            self.result()
        with self.assertRaisesRegex(ValueError, "provenance"):
            self.ipv6_result()
        self.ipv6_leg(self.on, enabled="0")
        with self.assertRaisesRegex(ValueError, "as a primary IPv4 cell"):
            self.result()

    def test_native_reload_comparison_needs_in_window_work_on_both_legs(self):
        self.summary["member_probe_updates"] = 0
        self.ipv6_leg(self.on)
        self.ipv6_leg(self.off)
        self.assertEqual(self.ipv6_result()["native_reload_comparison"], {"reload_a":"matched", "reload_b":"matched"})
        log = self.on / "daemon.log"
        original = log.read_text()
        for before, after, verdict in (( '"path": "unchanged"', '"path": "resize"', "divergent"),
                                       ('"dirty_keys": 0', '"dirty_keys": 1', "divergent"),
                                       ('"dirty_keys": 0', '"dirty_keys": true', "unverified"),
                                       ('rustbgpd_rib::clean_export_probe', 'unrelated', "unverified"),
                                       ('1970-01-01T00:00:00.230003', '1970-01-01T00:00:00.239003', "unverified")):
            with self.subTest(after=after):
                log.write_text("".join(line.replace(before, after) if "clean_export_probe" in line else line
                                       for line in original.splitlines(keepends=True)))
                result = self.ipv6_result()
                self.assertEqual(result["native_reload_comparison"]["reload_b"], verdict)
                self.assertEqual(result["path_comparison"], verdict)
                self.assertEqual((result["measurement_verdict"],result["verdict"]), ("PASS","INVALID"))

    def write_path_controls(self):
        for row in self.windows:
            row["departure_input_pages"] = 0
        v4_on, v4_off = (self.on.parent.parent / name for name in ("v4on", "v4off"))
        self.summary["member_probe_updates"] = 0
        self.ipv6_leg(self.on)
        self.ipv6_leg(self.off)
        for cell, probe in ((v4_on,True), (v4_off,False)):
            self.write(cell, probe)
            with (cell / "daemon.log").open("a") as daemon:
                for line in (self.on / "daemon.log").read_text().splitlines(True):
                    if "clean_export_probe" in line:
                        daemon.write(line)
        for index, cell in enumerate((v4_on,v4_off,self.on,self.off)):
            afi, ticking = ("ipv4" if index < 2 else "ipv6"), index%2 == 0
            digest = hashlib.sha256(Path(paths.__file__).with_name("probe-path.patch").read_bytes()).hexdigest()
            (cell / "probe-control.json").write_text(json.dumps(dict(daemon_sha256="a"*64,observer_sha256="a"*64,
                                                                       overlay_sha256=digest)))
            with (cell / "reloadstall.log").open("a") as log:
                print("pacing_lifetime", json.dumps(dict(start_unix_us=90000, end_unix_us=920000)), file=log)
            with (cell / "daemon.log").open("a") as log:
                def event(message, when, **fields):
                    stamp = datetime(1970,1,1,tzinfo=timezone.utc) + timedelta(microseconds=when)
                    print(json.dumps(dict(timestamp=stamp.isoformat(),target="pacing_control",
                                          fields=dict(message=message, **fields))), file=log)
                for stamp, n in ((80000,0),(110000,0),(900000,3),(950000,3)):
                    event("registration counters", stamp, repairs=n, rewinds=0, marker_repairs=0, marker_rewinds=0)
                for seq in range(0 if afi=="ipv6" else 1, 41 if ticking else 1):
                    fields = dict(prefix=paths.PREFIXES[afi], peer="127.1.0.11", seq=seq)
                    event("marker credit",200000+seq,**fields,charged=1,fleet_rows=0,fleet_enabled=True)
                    event("marker dispatched",200000+seq,**fields,small=True,eligible=True,joined=False)
                    if seq == 1:
                        event("marker overtook",200000+seq,**fields,seam="receive")
                    event("marker distributed",200000+seq,**fields,messages=1,passed_head=seq==1)
        return v4_on,v4_off

    def test_four_control_paths_require_real_matching_evidence(self):
        refs = self.write_path_controls()
        def compare():
            return checker.grade(self.on,self.off,**self.shape,ipv6_diagnostic=True,ipv4_controls=refs)
        result = compare()
        self.assertEqual((result["verdict"],result["path_comparison"],result["primary_qualification"]), ("PASS","matched",False))
        log = self.on / "daemon.log"
        original = log.read_text()
        for before, after, expected in (('"fleet_rows": 0', '"fleet_rows": 1', "divergent"),
                                        ('"repairs": 3', '"repairs": 5', "divergent"),
                                        ('"messages": 1', '"messages": 2', "divergent"),
                                        ('"seam": "receive"', '"seam": "drain"', "divergent"),
                                        ('"charged": 1', '"charged": false', "unverified"),
                                        ('"marker dispatched"', '"lost dispatch"', "unverified"),
                                        ('"prefix": "2001:db8:fffe::1/128"', '"prefix": "2001:db8:fffe::2/128"', "unverified")):
            with self.subTest(before=before):
                log.write_text(original.replace(before,after))
                result = compare()
                self.assertEqual((result["verdict"],result["path_comparison"]), ("INVALID",expected), result["differential"])
        # Even perfectly matching silent FIFO runs do not prove the overtake path.
        log.write_text(original)
        for cell in (self.on,refs[0]):
            path = cell/"daemon.log"
            path.write_text("".join(line.replace('"passed_head": true','"passed_head": false') for line in
                                    path.read_text().splitlines(True) if "marker overtook" not in line))
        result = compare()
        self.assertEqual(result["path_comparison"],"unverified")
        self.assertIn("no positive",result["differential"]["reason"])

    def test_diagnostic_detects_extra_fleet_work_without_changed_wire_or_outcomes(self):
        refs = self.write_path_controls()
        log = self.on / "reloadstall.log"
        log.write_text(log.read_text().replace('"departure_input_pages": 0', '"departure_input_pages": 1', 1))
        result = paths.compare(*refs, self.on, self.off)
        self.assertEqual(result["path_comparison"], "divergent")
        self.assertEqual(result["fleet_work_matches_silent"], {"ipv4": True, "ipv6": False})

    def test_four_legs_share_full_generator_and_driver_inputs(self):
        refs = self.write_path_controls()
        cells = (*refs, self.on, self.off)
        for cell in cells:
            path = cell / "provenance.json"
            original = path.read_text()
            for key, value in (
                ("GEN_EXPORT_PEER_CONTEXT", "1"),
                ("RELOADSTALL_EXPORT_PAIRS", "2"),
                ("GEN_UPDATE_WAIT", "0"),
                ("RELOADSTALL_UPDATE_WAIT", "bogus"),
            ):
                with self.subTest(arm=cell.name, key=key):
                    record = json.loads(original)
                    record["workload"]["inputs"][key] = value
                    path.write_text(json.dumps(record))
                    self.assertEqual(paths.compare(*cells)["path_comparison"], "unverified")
            record = json.loads(original)
            record["sources"]["generator"]["bench/scale/reloadstall/gen-scenario.py"] = "b" * 64
            path.write_text(json.dumps(record))
            self.assertEqual(paths.compare(*cells)["path_comparison"], "unverified")
            path.write_text(original)

    def test_bare_controls_require_launch_inputs(self):
        refs = self.write_path_controls()
        cells = (*refs, self.on, self.off)
        for cell in cells:
            p = cell / "provenance.json"
            record = json.loads(p.read_text())
            p.unlink()
            self.assertEqual(paths.compare(*cells)["path_comparison"], "unverified")
            inputs = record["workload"]["inputs"]
            env = {k: v for k, v in inputs.items() if k.startswith(("GEN_", "RELOADSTALL_"))}
            receipt = dict(
                generator_sha256="a" * 64,
                generator_env=env,
                driver_env=env,
                generator_argv=["10", "scenario", "1790"],
                driver_argv=[
                    "10",
                    "99",
                    "1790",
                    "123",
                    "scenario/member.rpol",
                    "scenario/gen-a.rpol",
                    "scenario/gen-b.rpol",
                    "2",
                    "30",
                ],
            )
            (cell / "probe-fixture.json").write_text(json.dumps(receipt))
            self.assertEqual(paths.compare(*cells)["path_comparison"], "matched")
        p = refs[1] / "probe-fixture.json"
        record = json.loads(p.read_text())
        for field in ("generator_env", "driver_env"):
            changed = {**record, field: dict(record[field], GEN_EXPORT_PEER_CONTEXT="1")}
            p.write_text(json.dumps(changed))
            self.assertEqual(paths.compare(*cells)["path_comparison"], "unverified")

    def test_ipv4_reference_work_must_match_its_silent_leg(self):
        active, silent = self.write_path_controls()
        for file, before, after in (
            ("reloadstall.log", '"departure_input_pages": 0', '"departure_input_pages": 2'),
            ("daemon.log", '"repairs": 3', '"repairs": 4'),
            ("daemon.log", '"marker_repairs": 0', '"marker_repairs": 1'),
            ("daemon.log", '"dirty_keys": 0', '"dirty_keys": 1'),
        ):
            path = active / file
            original = path.read_text()
            with self.subTest(field=before):
                changed = original.replace(before, after)
                if "marker_repairs" in before:
                    changed = "".join(
                        line.replace(before, after) if '"repairs": 3' in line else line
                        for line in original.splitlines(True)
                    )
                self.assertNotEqual(original, changed)
                path.write_text(changed)
                result = paths.compare(active, silent, self.on, self.off)
                self.assertEqual(result["path_comparison"], "divergent")
            path.write_text(original)
        for cell in (active, silent):
            path = cell / "daemon.log"
            path.write_text(path.read_text().replace('"dirty_keys": 0', '"dirty_keys": 2'))
        self.assertEqual(
            paths.compare(active, silent, self.on, self.off)["path_comparison"], "divergent"
        )

    def test_four_control_manifest_and_registration_bounds(self):
        refs = self.write_path_controls()
        cells = (*refs, self.on, self.off)
        manifest = refs[0] / "probe-control.json"
        original = manifest.read_text()
        manifest.unlink()
        self.assertEqual(paths.compare(*cells)["path_comparison"], "unverified")
        manifest.write_text(original.replace("a"*64, "b"*64))
        self.assertIn("matrix provenance", paths.compare(*cells)["reason"])
        manifest.write_text(original)
        samples = [(10,dict.fromkeys(paths.SCAN,0)), (20,dict.fromkeys(paths.SCAN,0)),
                   (30,dict.fromkeys(paths.SCAN,1)), (40,dict.fromkeys(paths.SCAN,1))]
        for start, end in ((10,35), (15,25), (15,40)):
            with self.subTest(start=start,end=end), self.assertRaises(ValueError):
                paths.snapshot_delta(samples,start,end)

    def test_reduced_legs_require_positive_native_settlement(self):
        prefix = ("pacing_departure ", "pacing_groups ", "pacing_retirement ")
        paths = [cell / "reloadstall.log" for cell in (self.on, self.off)]
        originals = [path.read_text().splitlines(keepends=True) for path in paths]
        positive = self.result()
        self.assertEqual(positive["verdict"], "PASS")
        for arm in ("on", "off"):
            self.assertEqual(positive["windows"]["flap"][arm]["terminal_coverage"], "verified")
            self.assertEqual(positive["windows"]["reload_a"][arm]["retirement_coverage"], "verified")
        for stripped in ((True, False), (False, True), (True, True)):
            with self.subTest(stripped=stripped):
                for path, lines, remove in zip(paths, originals, stripped, strict=True):
                    path.write_text("".join(s for s in lines if not (remove and s.startswith(prefix))))
                result = self.result()
                self.assertEqual((result["verdict"], result["scope"]), ("INVALID", "smoke"))
                self.assertEqual(result["lifetime"]["max_us"], 500)
                for phase in ("flap", "departure", "reload_b", "reload_a"):
                    row = result["windows"][phase]
                    self.assertEqual((row["verdict"], row["timing_verdict"], row["max_us"]), ("INVALID", "INVALID", 500))
                    key = "retirement_coverage" if phase.startswith("reload") else "terminal_coverage"
                    for arm, removed in zip(("on", "off"), stripped, strict=True):
                        self.assertEqual(row[arm][key], "unqualified" if removed else "verified")

    def test_legacy_refresh_end_preserves_diagnostic_wait(self):
        for cell in (self.on, self.off):
            log = cell / "reloadstall.log"
            lines = []
            for line in log.read_text().splitlines():
                if line.startswith(("pacing_departure ", "pacing_groups ", "pacing_retirement ")):
                    continue
                if line.startswith("pacing_reload "):
                    reload = json.loads(line.partition(" ")[2])
                    del reload["refresh_settled_us"]
                    line = "pacing_reload " + json.dumps(reload)
                lines.append(line)
            log.write_text("\n".join(lines))
        result = self.result()
        for phase in ("reload_b", "reload_a"):
            row = result["windows"][phase]
            self.assertEqual((result["verdict"], row["verdict"], row["max_us"]), ("INVALID", "INVALID", 500))
            self.assertEqual(row["on"]["retirement_coverage"], "unqualified")
            self.assertIn("pacing_retirement", row["reason"])

    def test_lifetime_includes_interphase_and_trailing_waits(self):
        for w in self.windows[1:]:
            w["start_us"] += 200000
            w["end_us"] += 200000
        self.samples.extend(dict(seq=i+1, sent_us=i*20000, arrived_us=i*20000+500, direct=True)
                            for i in range(40, 60))
        self.summary.update(sent=60, arrived=60)
        for first in (4, 51):
            with self.subTest(first=first):
                for i, sample in enumerate(self.samples):
                    sample["arrived_us"] = sample["sent_us"] + 500
                    if first <= i and sample["sent_us"] <= self.samples[first]["sent_us"] + 150000:
                        sample["arrived_us"] = self.samples[first]["sent_us"] + 150000
                self.write(self.on, True)
                self.write(self.off, False)
                result = self.result()
                self.assertTrue(all(w["verdict"] == "PASS" for w in result["windows"].values()), result)
                life = result["lifetime"]
                self.assertEqual((result["verdict"], life["verdict"], life["max_us"]), ("FAIL", "FAIL", 150000))
                self.assertEqual(life["worst"], self.samples[first])
                self.assertEqual(life["worst_send_phases"], ["between_events" if first == 4 else "after_departure"])
                self.assertEqual(life["end_us"], self.samples[-1]["arrived_us"])

    def test_lifetime_interphase_cadence(self):
        self.samples[31].update(sent_us=600500, arrived_us=601000)
        self.samples[32].update(sent_us=641000, arrived_us=641500)
        self.write(self.on, True)
        result = self.result()
        self.assertTrue(all(w["verdict"] == "PASS" for w in result["windows"].values()))
        self.assertEqual((result["verdict"], result["lifetime"]["max_send_gap_us"]), ("INVALID", 40500))

    def test_markers_must_bracket_each_event(self):
        for idx, key, stamp, reason in ((0, "start_us", 0, "before"), (-1, "end_us", 780000, "after")):
            windows = copy.deepcopy(self.windows)
            windows[idx][key] = stamp
            self.write(self.on, True, windows)
            self.write(self.off, False, windows)
            result = self.result()
            row = result["windows"][windows[idx]["phase"]]
            self.assertIn("missing marker " + reason, row.get("reason", ""))
            self.assertEqual(row["verdict"], "INVALID")

    def test_maximum_and_p99_grade_independently(self):
        for w in self.windows[1:]:
            w["start_us"] += 6000000
            w["end_us"] += 6000000
        self.windows[0]["end_us"] += 6000000
        self.samples = [dict(seq=i+1, sent_us=i*20000, arrived_us=i*20000+500, direct=True) for i in range(341)]
        self.summary.update(sent=341, arrived=341)
        for s in self.samples[50:53]:
            s["arrived_us"] = 1050000
        self.write(self.on, True)
        self.write(self.off, False)
        result = self.result()
        for row in (result["lifetime"], result["windows"]["join"]):
            self.assertEqual((row["p99_us"], row["max_us"], row["verdict"]), (500, 50000, "FAIL"))

    def test_cell_status_quiet_and_external_invalidation(self):
        for name, text, reason in (("status", "aborted", "unsuccessful matrix cell"),
                                   ("quiet.tsv", "quiet\ntrue\nfalse\n", "host quiet"),
                                   ("quiet.tsv", "quiet\ntrue\n", "host quiet")):
            with self.subTest(name=name, text=text):
                self.write(self.off, False)
                (self.off / name).write_text(text)
                with self.assertRaisesRegex(ValueError, reason):
                    self.result()
        self.write(self.off, False)
        (self.off.parent / "INVALID").touch()
        with self.assertRaisesRegex(ValueError, "invalidated matrix cell"):
            self.result()

    def test_leg_and_window_memory_guards(self):
        for name, old, new in (("cgroup-memory", "swap_max: 0", "swap_max: 1"),
                               ("vmhwm", "101 kB", "99 kB")):
            with self.subTest(name=name):
                self.write(self.on, True)
                path = self.on / name
                path.write_text(path.read_text().replace(old, new))
                with self.assertRaisesRegex(ValueError, "memory peak"):
                    self.result()
        self.windows[-1]["hwm_kib"] = 99
        self.write(self.on, True)
        row = self.result()["windows"]["departure"]
        self.assertIn("memory at convergence", row.get("reason", ""))

    def test_phase_order_and_overlap(self):
        self.windows[1]["start_us"] = self.windows[0]["end_us"] - 1
        self.write(self.off, False)
        self.assertIn("overlapping windows", self.result()["windows"]["reload_b"].get("reason", ""))
        self.windows[1]["start_us"] = 130000
        # These adjacent windows carry identical work and inventory fields.
        self.windows[5]["phase"], self.windows[6]["phase"] = "bulk", "bulk_withdraw"
        self.write(self.off, False)
        with self.assertRaisesRegex(ValueError, "out-of-order event"):
            self.result()

    def test_monotone_arrivals_even_for_direct_receipts(self):
        self.samples[1]["arrived_us"] = self.samples[2]["arrived_us"] + 1
        self.write(self.on, True)
        with self.assertRaisesRegex(ValueError, "timestamp at sample 3"):
            self.result()

    def test_coalescing_needs_its_own_witness_and_count(self):
        self.samples[1]["direct"] = False
        self.summary["coalesced"] = 1
        self.write(self.on, True)
        with self.assertRaisesRegex(ValueError, "lacks a later witnessed"):
            self.result()
        self.samples[1]["arrived_us"] = self.samples[2]["arrived_us"]
        self.summary["coalesced"] = 0
        self.write(self.on, True)
        with self.assertRaisesRegex(ValueError, "raw coalescing disagrees"):
            self.result()

    def test_pair_index_and_summary_count(self):
        path = self.off / "reloadstall.log"
        original = path.read_text()
        for key, expected in (("source", 10), ("witness", 11)):
            path.write_text(original.replace(f'"{key}": {expected}', f'"{key}": 99'))
            with self.assertRaisesRegex(ValueError, "wrong source/witness"):
                self.result()
        path.write_text(original + "update_wait_summary {}\n")
        with self.assertRaisesRegex(ValueError, "summary count"):
            self.result()
        path.write_text(original)
        with (self.on / "reloadstall.log").open("a") as log:
            print("update_wait_summary", json.dumps(self.summary), file=log)
        with self.assertRaisesRegex(ValueError, "summary count"):
            self.result()

    def test_probe_and_denial_provenance(self):
        for key, reason in (("RELOADSTALL_UPDATE_WAIT", "wrong probe setting"),
                            ("RELOADSTALL_PACING_DENY", "wrong stable-denial shape"),
                            ("GEN_UPDATE_WAIT", "identical configured witness")):
            for cell in (self.on, self.off):
                self.write(cell, cell == self.on)
                path = cell / "provenance.json"
                data = json.loads(path.read_text())
                data["workload"]["inputs"][key] = "1" if key.endswith("DENY") else "0"
                path.write_text(json.dumps(data))
            with self.assertRaisesRegex(ValueError, reason):
                self.result()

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
        with self.assertRaisesRegex(ValueError, "too short"):
            checker.compiler_coverage(path, life, self.windows, required=True, last_arrival_us=4000000)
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
        receipt = dict(phase="departure", finishes={"127.1.0.1": 1769998}, end_us=770000, peer="127.1.0.1", before=[729980, 1729981, 729982], after=[770010, 1770012, 770013],
                       wire_end_us=755000, finish_epoch_us=1769998, finish_us=770000,
                       start_epoch_us=1729998, end_epoch_us=1770002)
        path = self.on / "daemon.log"
        def daemon_line(stamp, **changes):
            fields = dict(message="physical source departure setup poll", phase="finish", peer=receipt["peer"],
                          end_epoch_us=stamp)
            return json.dumps({"fields": fields | changes}) + "\n"

        finish = daemon_line(receipt["finish_epoch_us"])
        path.write_text(finish + daemon_line(1729997) + daemon_line(1770003) + daemon_line(1769998, phase="scan"))
        self.assertEqual(checker.departure_terminal(phase, [receipt], path, 1), receipt)
        # The wire can settle after the actor, including the exact boundary.
        wire_last = dict(receipt, wire_end_us=770000, finish_epoch_us=1729998, finish_us=730000, finishes={"127.1.0.1": 1729998})
        path.write_text(daemon_line(wire_last["finish_epoch_us"]))
        self.assertEqual(checker.departure_terminal(phase, [wire_last], path, 1), wire_last)
        path.write_text(finish)
        for defect in ({"peer": "127.1.0.2"}, {"before": [729980, 1729981, 729979]},
                       {"before": [729800, 1729981, 729982]}, {"before": [-1, 1729981, 1]},
                       {"before": [730010, 1730011, 730012]}, {"after": [760000, 1760000, 760000]},
                       {"after": [770010, 1870012, 770013]}, {"wire_end_us": 770020}, {"finish_us": 769999},
                       {"start_epoch_us": 1729999}, {"end_epoch_us": 1770003},
                       {"finish_epoch_us": 1729997, "finish_us": 729999, "wire_end_us": 770000}):
            with self.subTest(defect=defect), self.assertRaises(ValueError):
                checker.departure_terminal(phase, [receipt | defect], path, 1)
        for logs in ("", finish*2, daemon_line(1769997), finish + daemon_line(1769997), finish + daemon_line(1769998, peer="127.1.0.2"), daemon_line("1769998")):
            with self.subTest(logs=logs), self.assertRaises(ValueError):
                path.write_text(logs)
                checker.departure_terminal(phase, [receipt], path, 1)
        for receipts in ([], [receipt, receipt]):
            with self.assertRaisesRegex(ValueError, "pacing_departure"):
                checker.departure_terminal(phase, receipts, path, 1)

    def departure_records(self, windows):
        receipts, daemon_lines = [], []
        for phase in (windows[3], windows[-1]):
            start, outer_end = phase["start_us"], phase["end_us"]
            end = outer_end - 1000 if phase["phase"] == "flap" else outer_end
            count = phase["source_count"]
            finishes = {f"127.1.0.{i+1}": end + 1000000 - count + i for i in range(count)}
            receipts.append(dict(phase=phase["phase"], peer=None, finishes=finishes, before=[start-10, 1000000+start-10, start-10],
                                 after=[end+10, 1000000+end+10, end+10], wire_end_us=end-5,
                                 finish_us=end, finish_epoch_us=max(finishes.values()), end_us=end,
                                 start_epoch_us=start+999999, end_epoch_us=end+1000001))
            for peer, epoch in finishes.items():
                fields = dict(message="physical source departure setup poll", phase="finish", peer=peer, end_epoch_us=epoch)
                daemon_lines.append(json.dumps({"fields": fields}))
        return receipts, daemon_lines

    def add_departures(self, cell, records, lines, rejoin=None):
        with (cell / "reloadstall.log").open("a") as handle:
            if rejoin is None and records and records[0]["phase"] == "flap":
                end = records[0]["end_us"]
                rejoin = dict(down_end_us=end, rejoin_start_us=end+1)
            if rejoin is not None:
                print("pacing_flap", json.dumps(rejoin), file=handle)
            for record in records:
                print("pacing_departure", json.dumps(record), file=handle)
        with (cell / "daemon.log").open("a") as handle:
            handle.write("\n".join(lines) + "\n")

    def test_flap_and_departure_settle_every_source(self):
        receipts, daemon_lines = self.departure_records(self.windows)
        def write(cell, records, lines, rejoin=None):
            self.write(cell, cell == self.on, departures=False)
            self.add_departures(cell, records, lines, rejoin)
        write(self.on, receipts, daemon_lines)
        write(self.off, receipts, daemon_lines)
        result = self.result()
        self.assertEqual(result["verdict"], "PASS", result)
        for i, phase in enumerate(("flap", "departure")):
            self.assertEqual(result["windows"][phase]["off"]["terminal"], receipts[i])
        for bad, lines, phase in (
                (receipts[1:], daemon_lines, "flap"),
                (receipts*2, daemon_lines, "departure"),
                ([dict(receipts[0], finishes={"127.1.0.1": 1}), receipts[1]], daemon_lines, "flap"),
                ([dict(receipts[0], finishes=dict(list(receipts[0]["finishes"].items())[1:])), receipts[1]],
                 daemon_lines[1:], "flap"),
                (receipts, daemon_lines[1:], "flap"),
                (receipts, daemon_lines + [daemon_lines[-1]], "departure"),
                ([dict(receipts[0], end_us=self.windows[3]["end_us"]+1), receipts[1]], daemon_lines, "flap"),
                ([receipts[0], dict(receipts[1], end_us=self.windows[-1]["end_us"]-1)], daemon_lines, "departure")):
            with self.subTest(phase=phase):
                write(self.off, bad, lines)
                row = self.result()["windows"][phase]
                self.assertEqual((row["timing_verdict"], row["max_us"]), ("INVALID", 500))
        down = receipts[0]["end_us"]
        for bad in (dict(down_end_us=down, rejoin_start_us=down-1), dict(down_end_us=down-5, rejoin_start_us=down-4)):
            write(self.off, receipts, daemon_lines, rejoin=bad)
            self.assertEqual(self.result()["windows"]["flap"]["timing_verdict"], "INVALID")
        self.write(self.off, False, departures=False)
        self.assertIn("missing or duplicate pacing_departure", self.result()["windows"]["flap"]["reason"])

    def test_departure_terminal_evidence_is_required_at_full_scale(self):
        path = self.off / "reloadstall.log"
        with path.open("a") as handle:
            print("pacing_departure {}", file=handle)
        row = self.result()["windows"]["departure"]
        self.assertEqual((row["timing_verdict"], row["path_verdict"], row["max_us"]), ("INVALID", "PASS", 500))
        self.assertIn("off:", row["reason"])

        self.write(self.off, False, departures=False)
        log = path.read_text().replace('"peers": 10', '"peers": 700').replace('"prefixes": 99', '"prefixes": 400400')
        log = log.replace('"source": 10', '"source": 700').replace('"witness": 11', '"witness": 701')
        for skew, actual_first in ((0, 573), (200000, 200000)):
            with self.subTest(skew=skew):
                path.write_text(log.replace('"first_source_rows": 11', f'"first_source_rows": {actual_first}'))
                windows, *_ = checker.read_log(path, False, 700, 400400, skew)
                for phase in (windows[3], windows[-1]):
                    self.assertIn("missing or duplicate pacing_departure", phase["terminal_error"])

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

    def test_reload_groups_verify_membership_and_continuity(self):
        def write(cell, values):
            self.write(cell, cell == self.on, group_views=values)

        a = [2]*10 + [9, -1]
        b = [3]*10 + [9, -1]
        c = [4]*10 + [9, -1]  # Returning to A may allocate a fresh group ID.
        write(self.on, [(a,b), (b,c)])
        # Independent process used another numerical ID for each group.
        other = [[gid+10 if gid >= 0 else gid for gid in view] for view in (a,b,c)]
        write(self.off, [(other[0],other[1]), (other[1],other[2])])
        self.assertEqual(self.result()["verdict"], "PASS")
        for records, reason in (
                ([(a,b)], "pacing_groups"),
                ([(a[:-1],b), (b,c)], "group roster"),
                ([(a,b), (b,c[:-1]+[-2])], "group roster"),
                ([(a,b), (b,c[:-1]+[9])], "spectator"),
                ([(a,b), (a,c)], "between reloads"),
                ([(a,b), (b,[-1]+c[1:])], "probe changed")):
            with self.subTest(reason=reason):
                write(self.off, records)
                row = self.result()["windows"]["reload_a"]
                self.assertEqual(row["path_verdict"], "INVALID")
                self.assertIn(reason, row["reason"])

    def test_retirement_correlates_every_source_and_physical_release(self):
        # Ten members move with one partial retained move followed by a paged
        # final owner. An additional synchronous source is independently closed.
        groups = dict(before=[7]*8+[8]*2+[11,-1], after=[9]*10+[11,-1])
        phase = dict(phase="reload_b", start_us=1000, end_us=1600,
                     reload=dict(wire_end_us=1250, refresh_settled_us=1450, settled_us=1600))
        receipt = dict(phase="reload_b", operation_id=5, before=[990,100990,990], after=[1600,101600,1600], observed_us=1600)
        def event(message, time, **fields):
            return (message, 100000+time, fields)
        src = dict(source_group=7, destination_group=9)
        rows = [
            event(checker.REGISTER, 1002, operation_id=5, kind="sighup"),
            event(checker.BATCH, 1100, batch_id=5, groups=0, outcome="handoff"),
            event(checker.ACK, 1101, operation_id=5, ordinal=1, before=4, batch_id=5, kind="clean"),
            event(checker.DISPOSITION, 1150, batch_id=6, **src, members=3, source_remaining=5, mode="retained"),
            event(checker.BATCH, 1151, batch_id=6, groups=1, outcome="committed"),
            event(checker.ACK, 1152, operation_id=5, ordinal=2, before=5, batch_id=6, kind="authoritative"),
            event(checker.DISPOSITION, 1200, batch_id=7, **src, members=5, source_remaining=0, mode="paged"),
            event(checker.DISPOSITION, 1201, batch_id=7, source_group=8, destination_group=9,
                  members=2, source_remaining=0, mode="synchronous"),
            event(checker.BATCH, 1252, batch_id=7, groups=2, outcome="committed"),
            event(checker.ACK, 1253, operation_id=5, ordinal=3, before=6, batch_id=7, kind="authoritative"),
            event(checker.COMPLETE, 1260, operation_id=5, batches=3),
            event(checker.SETTLE, 1270, operation_id=5, kind="sighup"),
            event(checker.RELEASE, 1580, batch_id=7, source_group=7),
        ]
        actual = checker.reload_retirement(phase, receipt, groups, rows)
        self.assertEqual(actual["batches"], [5,6,7])
        self.assertEqual((actual["operation_id"], actual["moved_members"], actual["observed_us"]), (5,10,1600))
        self.assertEqual([s[-1] for b in actual["path"] for s in b["sources"]], ["retained","paged","synchronous"])
        for idx in range(len(rows)):
            with self.subTest(missing=idx), self.assertRaises(ValueError):
                checker.reload_retirement(phase, receipt, groups, rows[:idx]+rows[idx+1:])
            with self.subTest(duplicate=idx), self.assertRaises(ValueError):
                checker.reload_retirement(phase, receipt, groups, rows+[rows[idx]])
        for idx, extra in ((0, dict(operation_id=6)), (1, dict(groups=1)), (2, dict(ordinal=2)),
                           (2, dict(before=1)), (2, dict(kind="unknown")), (3, dict(source_remaining=1)),
                           (3, dict(mode="paged")), (3, dict(mode="synchronous")), (6, dict(members=4)), (7, dict(destination_group=11)),
                           (8, dict(outcome="deferred")), (8, dict(outcome="failed")),
                           (8, dict(outcome="handoff")), (8, dict(outcome="empty")),
                           (10, dict(batches=2)), (-1, dict(source_group=8))):
            with self.subTest(broken=(idx,extra)), self.assertRaises(ValueError):
                altered = rows.copy()
                kind, stamp, fields = altered[idx]
                altered[idx] = kind, stamp, fields | extra
                checker.reload_retirement(phase, receipt, groups, altered)
        for broken in (dict(operation_id=6), dict(observed_us=1589), dict(observed_us=1599),
                       dict(after=[1390,101390,1390])):
            with self.subTest(broken=broken), self.assertRaises(ValueError):
                checker.reload_retirement(phase, receipt | broken, groups, rows)
        # A second release for the same batch beyond the consumer's claimed end
        # is evidence of ambiguous closure even when an in-bounds release exists.
        with self.assertRaisesRegex(ValueError, "unbracketed source event"):
            checker.reload_retirement(phase, receipt, groups, rows + [event(checker.RELEASE, 1650, batch_id=7, source_group=7)])

    def add_retirements(self, cell, windows, tail, group_views):
        log = cell / "reloadstall.log"
        if tail:
            lines = log.read_text().splitlines()
            for idx, line in enumerate(lines):
                if line.startswith("pacing_reload "):
                    record = json.loads(line.partition(" ")[2])
                    if record["phase"] == "reload_b":
                        record.update(wire_end_us=140000, refresh_settled_us=150000)
                        lines[idx] = "pacing_reload " + json.dumps(record)
            log.write_text("\n".join(lines) + "\n")
        with log.open("a") as out, (cell / "daemon.log").open("a") as daemon:
            for i, w in enumerate(windows[1:3]):
                start, end = w["start_us"], w["end_us"]
                old, dest, op, batch = i+1, i+2, i+11, i+21
                if group_views is None:
                    before, after = [old]*10+[8,-1], [dest]*10+[8,-1]
                elif i < len(group_views):
                    before, after = group_views[i]
                    old, dest = before[0], after[0]
                if group_views is None or i < len(group_views):
                    print("pacing_groups", json.dumps(dict(phase=w["phase"], before=before, after=after)), file=out)
                receipt = dict(phase=w["phase"], before=[start-1, start+99999, start-1],
                               after=[end,end+100000,end], observed_us=end, operation_id=op)
                print("pacing_retirement", json.dumps(receipt), file=out)
                records = [
                    (checker.REGISTER, dict(kind="sighup", operation_id=op)),
                    (checker.DISPOSITION, dict(batch_id=batch, source_group=old, destination_group=dest,
                                               source_remaining=0, members=10, mode="paged")),
                    (checker.BATCH, dict(batch_id=batch, groups=1, outcome="committed")),
                    (checker.ACK, dict(operation_id=op, ordinal=1, kind="clean", before=batch-1, batch_id=batch)),
                    (checker.COMPLETE, dict(operation_id=op, batches=1)),
                    (checker.SETTLE, dict(kind="sighup", operation_id=op)),
                    (checker.RELEASE, dict(batch_id=batch, source_group=old)),
                ]
                for j,(message, fields) in enumerate(records):
                    when = 250000 if tail and i == 0 and message == checker.RELEASE else start+2+j
                    epoch = datetime(1970,1,1,tzinfo=timezone.utc) + timedelta(microseconds=100000+when)
                    print(json.dumps(dict(timestamp=epoch.isoformat(), fields=fields | {"message":message})), file=daemon)

    def test_reload_rejects_retained_old_source_after_all_members_moved(self):
        self.assertEqual(self.result()["verdict"], "PASS")
        # Both fleet rosters show all ten members moved. The actor reports a
        # consistent partial move and keeps one OLD member instead of retiring.
        for cell in (self.on, self.off):
            log = cell / "daemon.log"
            events = []
            for line in log.read_text().splitlines():
                event = json.loads(line)
                fields = event["fields"]
                if fields.get("batch_id") == 22:  # reload_a
                    if fields["message"] == checker.DISPOSITION:
                        fields.update(members=9, source_remaining=1, mode="retained")
                    elif fields["message"] == checker.RELEASE:
                        continue
                events.append(json.dumps(event))
            log.write_text("\n".join(events) + "\n")
        result = self.result()
        self.assertEqual(result["verdict"], "INVALID")
        for phase, row in result["windows"].items():
            if phase == "reload_a":
                self.assertEqual(row["verdict"], "INVALID")
                self.assertEqual(row["reason"], "on: incomplete OLD source retirement; off: incomplete OLD source retirement")
            else:
                self.assertEqual(row["verdict"], "PASS", phase)

    def test_slow_marker_in_paged_release_tail_fails_reload(self):
        self.windows[1]["end_us"] += 120000
        for w in self.windows[2:]:
            w["start_us"] += 120000
            w["end_us"] += 120000
        self.samples.extend(dict(seq=i+1,sent_us=i*20000,arrived_us=i*20000+500,direct=True) for i in range(40,46))
        self.summary.update(sent=46, arrived=46)
        for s in self.samples[9:13]:
            s["arrived_us"] = 240000  # 60 ms wait after wire and refresh, before OLD release.
        for cell in (self.on, self.off):
            self.write(cell, cell == self.on, tail=True)
        row = self.result()["windows"]["reload_b"]
        wire = row["on"]["reload"]
        self.assertEqual((wire["wire_end_us"], wire["refresh_settled_us"], row["on"]["retirement"]["observed_us"]),
                         (140000, 150000, 290000))
        self.assertEqual((row["path_verdict"], row["timing_verdict"], row["max_us"]), ("PASS", "FAIL", 60000))
        stamps = [s["sent_us"] for s in self.samples]
        early = checker.wait_result(self.samples, stamps, self.windows[1]["start_us"], wire["refresh_settled_us"])
        self.assertEqual(early["max_us"], 500)

    def test_both_reload_retirements_use_raw_daemon_epochs(self):
        for cell in (self.on,self.off):
            self.write(cell, cell == self.on)
        result = self.result()
        self.assertEqual(result["verdict"], "PASS", result)
        for i, phase in enumerate(("reload_b", "reload_a")):
            self.assertEqual(result["windows"][phase]["off"]["retirement"]["operation_id"], 11+i)
        log = self.off / "reloadstall.log"
        original = log.read_text()
        for changed in (original.replace('"operation_id": 12','"operation_id": 11'),
                        original.replace('pacing_retirement ', 'ignore ')):
            log.write_text(changed)
            row = self.result()["windows"]["reload_a"]
            self.assertEqual((row["timing_verdict"],row["max_us"]), ("INVALID",500))
        log.write_text(original)
        daemon = self.off / "daemon.log"
        original = daemon.read_text()
        sync = [line.replace('"mode": "paged"', '"mode": "synchronous"') for line in original.splitlines()
                if checker.RELEASE not in line]
        daemon.write_text("\n".join(sync))
        row = self.result()["windows"]["reload_b"]
        self.assertEqual((row["timing_verdict"], row["path_verdict"]), ("PASS", "INVALID"))
        self.assertIn("retirement path", row["reason"])
        for changed in (original.replace("+00:00", "+01:00"), original.replace("policy source retirement complete","unknown")):
            daemon.write_text(changed)
            self.assertEqual(self.result()["windows"]["reload_b"]["timing_verdict"], "INVALID")

    def test_reload_requires_full_refresh_and_window_through_settlement(self):
        path = self.off / "reloadstall.log"
        original = path.read_text().splitlines()
        idx = next(i for i,l in enumerate(original) if l.startswith("pacing_reload "))
        for key,bad in (("completed", 2), ("refresh_replies", 9), ("rib_eor_turns", 9), ("refresh_nlri", 98),
                        ("wire_end_us", 0), ("refresh_settled_us", 0), ("settled_us", 1)):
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
