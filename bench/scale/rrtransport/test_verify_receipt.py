"""Positive, negative, and live-scope tests for rrtransport v2/v3 receipt verification."""

from __future__ import annotations

import hashlib
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest
import uuid

HERE = pathlib.Path(__file__).resolve().parent
VERIFIER = HERE / "verify_receipt.py"

SHAPE_FULL = (
    "rr1000-v1:peers=1000;prefixes=100000;sources=4;workers=12;"
    "afi=ipv4-unicast;role=ibgp-rr"
)
SHAPE_FULL_DIGEST = hashlib.sha256(SHAPE_FULL.encode()).hexdigest()[:16]
BITMAP_FULL = "7c50a897bc4a4e51"


def has_fenced_user_scope() -> bool:
    unit = f"rrtransport-probe-{uuid.uuid4().hex[:12]}.scope"
    try:
        proc = subprocess.run(
            [
                "systemd-run",
                "--user",
                "--scope",
                "--quiet",
                f"--unit={unit}",
                "-p",
                "MemoryMax=64M",
                "-p",
                "MemorySwapMax=0",
                "--",
                sys.executable,
                "-c",
                (
                    "import pathlib; "
                    "cg=[l[3:] for l in pathlib.Path('/proc/self/cgroup').read_text().splitlines() "
                    "if l.startswith('0::')][0]; "
                    "p=pathlib.Path('/sys/fs/cgroup')/cg.lstrip('/'); "
                    "assert (p/'memory.peak').read_text().strip().isdigit(); "
                    "assert (p/'memory.swap.max').read_text().strip() == '0'; "
                    "assert (p/'memory.max').read_text().strip().isdigit()"
                ),
            ],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return proc.returncode == 0


def raw_status_text(pid: int, vmrss_kib: int, vmhwm_kib: int) -> str:
    return (
        f"Name:\trrtransport\n"
        f"State:\tS (sleeping)\n"
        f"Pid:\t{pid}\n"
        f"VmPeak:\t{vmhwm_kib + 1024} kB\n"
        f"VmSize:\t{vmrss_kib + 1024} kB\n"
        f"VmHWM:\t{vmhwm_kib} kB\n"
        f"VmRSS:\t{vmrss_kib} kB\n"
    )


def write_v2_fixture(directory: pathlib.Path, *, hwms=(105, 115, 125)) -> None:
    def point(rss: int, hwm: int, base: int) -> dict[str, int]:
        return {
            "direct_pid_vmrss_kib": rss,
            "direct_pid_vmhwm_kib": hwm,
            "jemalloc_allocated_bytes": base,
            "jemalloc_active_bytes": base + 100,
            "jemalloc_resident_bytes": base + 200,
            "jemalloc_mapped_bytes": base + 300,
        }

    checkpoints = {
        "established": point(100, hwms[0], 1000),
        "staged": point(110, hwms[1], 2000),
        "wire": point(120, hwms[2], 3000),
    }
    (directory / "phase.json").write_text(
        json.dumps(
            {
                "schema": 2,
                "shape": SHAPE_FULL,
                "shape_digest": SHAPE_FULL_DIGEST,
                "wire_completion": "first_exact_bitmap",
                "sessions": 1000,
                "established_before": 1000,
                "established_after": 1000,
                "prefixes": 100000,
                "sources": 4,
                "workers": 12,
                "groups": 1,
                "initial_eors": 1000,
                "injection_ms": 1,
                "staged_ms": 200,
                "wire_ms": 250,
                "resource_observer_schema": 1,
                "resource_observer": checkpoints,
            }
        )
        + "\n",
        encoding="utf-8",
    )
    _write_common_fixture_files(directory, wire_ms=250)
    (directory / "rss.tsv").write_text(
        "observer\trss_kib\n"
        "process_tree_target_rss_sample\t90\n"
        "process_tree_target_rss_sample\t125\n"
        "direct_pid_established_vmrss\t100\n"
        "direct_pid_staged_vmrss\t110\n"
        "direct_pid_wire_vmrss\t120\n",
        encoding="utf-8",
    )
    (directory / "rss.json").write_text(
        json.dumps(
            {
                "schema": 2,
                "checkpoints": checkpoints,
                "process_tree_sampler_max_rss_kib": 125,
            }
        )
        + "\n",
        encoding="utf-8",
    )


def _write_common_fixture_files(
    directory: pathlib.Path, *, wire_ms: int = 250, binary_sha256: str = "b" * 64
) -> None:
    (directory / "grouped-commit.json").write_text(
        json.dumps(
            {
                "schema": 2,
                "timing": "test_profile_untimed_rpol_community_transition",
                "fixture_peers": 1000,
                "fixture_prefixes": 100000,
                "seed": {
                    "routes_received_dispatches": 1,
                    "routes_received_withdrawals": 0,
                    "envelopes": 1000,
                    "routes_per_envelope": 100000,
                    "shared_group_encode": True,
                    "community": "65000:100",
                },
                "transition": {
                    "fast_path": True,
                    "routes_received_dispatches": 0,
                    "routes_received_withdrawals": 0,
                    "probe_accounting": "policy_transition_receipt",
                    "plan_builds": 1,
                    "full_exact_probes": 100000,
                    "route_shell_materializations": 100000,
                    "authoritative_peer_applies": 0,
                    "envelopes": 1000,
                    "routes_per_envelope": 100000,
                    "shared_encode_proof": "collected",
                    "snapshot_classification": "concrete_transport_session",
                    "snapshot_owner_nonzero": True,
                    "snapshot_generation": 0,
                    "snapshot_max_message_len": 4096,
                    "snapshot_add_path": False,
                    "shared_group_encode_classification": "one_arc_all_members",
                    "shared_announce_classification": "one_arc_all_members",
                    "shared_route_count": 100000,
                    "community": "65000:200",
                    "update_groups": 2,
                    "grouped_peers": 1001,
                    "ungrouped_peers": 0,
                    "dirty_peers": 0,
                    "grouped_unicast_routes": 100000,
                    "private_unicast_routes": 0,
                },
            }
        )
        + "\n",
        encoding="utf-8",
    )
    header = (
        "peer\tstaged\tnlri\tmessages\twithdrawals\tduplicates\toutside\t"
        "decode_failures\tcoverage\tbitmap_digest\tinitial_eor\twire_ms\n"
    )
    rows = [
        f"127.{2 + i // 254}.{1 + i % 254}.1\t100000\t100000\t391\t0\t0\t0\t0\t100000\t{BITMAP_FULL}\ttrue\t{wire_ms}\n"
        for i in range(1000)
    ]
    (directory / "per-peer.tsv").write_text(header + "".join(rows), encoding="utf-8")
    (directory / "provenance.json").write_text(
        json.dumps(
            {
                "commit": "a" * 40,
                "governors": ["performance"],
                "load_before": "0.1",
                "load_after": "0.1",
                "pswpin_before": 0,
                "pswpin_after": 0,
                "pswpout_before": 0,
                "pswpout_after": 0,
                "rustc": "rustc fixture",
                "host": "fixture",
                "competitors": [],
                "rrtransport_binary_sha256": binary_sha256,
            }
        )
        + "\n",
        encoding="utf-8",
    )


def write_v3_fixture(
    directory: pathlib.Path,
    *,
    rss_values=(120_000, 380_000, 370_000),
    hwm_values=(120_000, 382_612, 375_936),
    cg_peaks=(180_000_000, 520_000_000, 540_000_000),
    before_peak=12_000_000,
    after_peak=550_000_000,
    grade_limit_bytes=4 * 1024 * 1024 * 1024,
    enforcement_max_bytes=5 * 1024 * 1024 * 1024,
    staged_ms=280,
    wire_ms=320,
    sampler_max=380_000,
    scope_mode="fenced_cgroup_v2",
) -> None:
    pid = 43210
    start_ticks = 987654
    sup_pid = 43200
    sup_ticks = 987600
    unit = "rrtransport-rr1000-0123456789abcdef.scope"
    cg_rel = f"/user.slice/user-1000.slice/user@1000.service/app.slice/{unit}"
    cg_abs = f"/sys/fs/cgroup{cg_rel}"
    exe_path = "/tmp/fake-rrtransport"
    exe_sha = "b" * 64
    sup_exe = "/usr/bin/python3"

    names = ("established", "staged", "wire")
    mono_times = (10_000_000, 120_000_000, 260_000_000)
    checkpoints = {}
    for idx, name in enumerate(names):
        status_file = f"status-{name}.txt"
        raw = raw_status_text(pid, rss_values[idx], hwm_values[idx])
        (directory / status_file).write_text(raw, encoding="utf-8")
        digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()
        base = (idx + 1) * 10_000_000
        checkpoints[name] = {
            "captured_at_mono_ns": mono_times[idx],
            "pid": pid,
            "start_ticks": start_ticks,
            "raw_status_file": status_file,
            "raw_status_sha256": digest,
            "direct_pid_vmrss_kib": rss_values[idx],
            "direct_pid_vmhwm_kib": hwm_values[idx],
            "cgroup_scope_memory_current_bytes": (
                cg_peaks[idx] - 1_000_000 if scope_mode == "fenced_cgroup_v2" else None
            ),
            "cgroup_scope_memory_peak_bytes": (
                cg_peaks[idx] if scope_mode == "fenced_cgroup_v2" else None
            ),
            "jemalloc_allocated_bytes": base,
            "jemalloc_active_bytes": base + 1000,
            "jemalloc_resident_bytes": base + 2000,
            "jemalloc_mapped_bytes": base + 3000,
        }

    (directory / "phase.json").write_text(
        json.dumps(
            {
                "schema": 3,
                "shape": SHAPE_FULL,
                "shape_digest": SHAPE_FULL_DIGEST,
                "wire_completion": "first_exact_bitmap",
                "sessions": 1000,
                "established_before": 1000,
                "established_after": 1000,
                "prefixes": 100000,
                "sources": 4,
                "workers": 12,
                "groups": 1,
                "initial_eors": 1000,
                "injection_ms": 10,
                "staged_ms": staged_ms,
                "wire_ms": wire_ms,
                "process_identity": {
                    "pid": pid,
                    "start_ticks": start_ticks,
                    "exe_path": exe_path,
                    "cgroup_path": cg_rel,
                },
                "resource_observer_schema": 2,
                "resource_observer": checkpoints,
            }
        )
        + "\n",
        encoding="utf-8",
    )
    _write_common_fixture_files(directory, wire_ms=wire_ms, binary_sha256=exe_sha)
    (directory / "rss.tsv").write_text(
        "observer\trss_kib\n"
        f"process_tree_target_rss_sample\t{sampler_max}\n"
        f"direct_pid_established_vmrss\t{rss_values[0]}\n"
        f"direct_pid_staged_vmrss\t{rss_values[1]}\n"
        f"direct_pid_wire_vmrss\t{rss_values[2]}\n",
        encoding="utf-8",
    )

    sup_proc = {
        "pid": sup_pid,
        "parent_pid": 1,
        "start_ticks": sup_ticks,
        "cgroup": f"0::{cg_rel}\n",
        "executable": sup_exe,
    }
    bin_proc = {
        "pid": pid,
        "parent_pid": sup_pid,
        "start_ticks": start_ticks,
        "cgroup": f"0::{cg_rel}\n",
        "executable": exe_path,
        "exe_sha256": exe_sha,
    }

    def mem_snap(peak: int, current: int) -> dict[str, int]:
        return {
            "memory.max": enforcement_max_bytes,
            "memory.peak": peak,
            "memory.current": current,
            "memory.swap.max": 0,
            "memory.swap.current": 0,
            "memory.swap.peak": 0,
            "memory.stat.anon": current // 2,
            "memory.stat.file": current // 4,
            "memory.stat.file_mapped": current // 8,
            "memory.events.high": 0,
            "memory.events.max": 0,
            "memory.events.oom": 0,
            "memory.events.oom_kill": 0,
            "memory.events.oom_group_kill": 0,
        }

    scope = {
        "schema": 1,
        "unit": unit,
        "scope_mode": scope_mode,
        "cgroup_path": cg_abs,
        "grade_limit_bytes": grade_limit_bytes,
        "enforcement_max_bytes": enforcement_max_bytes,
        "ownership_sampling": "periodic_non_exhaustive",
        "scope_process": sup_proc,
        "binary_process": bin_proc,
        "memory_before": mem_snap(before_peak, before_peak - 1_000_000),
        "memory_after": mem_snap(after_peak, before_peak),
        "exit": 0,
        "timeout": False,
        "error": None,
    }
    (directory / "scope.json").write_text(json.dumps(scope, indent=2) + "\n", encoding="utf-8")

    ownership_samples = [
        {
            "phase": "before",
            "cgroup_procs_raw": f"{sup_pid}\n",
            "members": [sup_pid],
            "processes": [sup_proc],
            "descendants": [],
        },
        {
            "phase": "active",
            "cgroup_procs_raw": f"{sup_pid}\n{pid}\n",
            "members": [sup_pid, pid],
            "processes": [sup_proc, {k: v for k, v in bin_proc.items() if k != "exe_sha256"}],
            "descendants": [],
        },
        {
            "phase": "after",
            "cgroup_procs_raw": f"{sup_pid}\n",
            "members": [sup_pid],
            "processes": [sup_proc],
            "descendants": [],
        },
    ]
    (directory / "ownership.jsonl").write_text(
        "".join(json.dumps(sample, sort_keys=True) + "\n" for sample in ownership_samples),
        encoding="utf-8",
    )

    hwms = list(hwm_values)
    dips = [max(0, prev - curr) for prev, curr in zip(hwms, hwms[1:])]
    max_dip = max(dips)
    (directory / "rss.json").write_text(
        json.dumps(
            {
                "schema": 3,
                "process_identity": {
                    "pid": pid,
                    "start_ticks": start_ticks,
                    "exe_path": exe_path,
                    "cgroup_path": cg_rel,
                },
                "checkpoints": checkpoints,
                "process_tree_sampler_max_rss_kib": sampler_max,
                "cgroup_scope_memory_peak_bytes": (
                    after_peak if scope_mode == "fenced_cgroup_v2" else None
                ),
                "vmhwm_dip_check": {
                    "status": "PASS" if max_dip <= 4096 else "FAIL",
                    "tolerance_kib": 4096,
                    "max_dip_kib": max_dip,
                    "established_to_staged_dip_kib": dips[0],
                    "staged_to_wire_dip_kib": dips[1],
                    "raw_vmhwm_kib": {
                        "established": hwms[0],
                        "staged": hwms[1],
                        "wire": hwms[2],
                    },
                },
            }
        )
        + "\n",
        encoding="utf-8",
    )


def run_verifier(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(VERIFIER), *args],
        capture_output=True,
        text=True,
        check=False,
    )


class VerifyReceiptV3Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _case(self, name: str) -> pathlib.Path:
        path = self.root / name
        path.mkdir()
        return path

    def test_v3_passes_with_raw_vmhwm_dip_reported_separately(self) -> None:
        d = self._case("v3-raw-dip")
        write_v3_fixture(d, hwm_values=(120_000, 382_612, 375_936))
        proc = run_verifier(str(d), "--full")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("PASS:", proc.stdout)
        self.assertIn("raw_vmhwm_dip_4096kib=FAIL", proc.stdout)
        self.assertIn("max_dip=6676 KiB", proc.stdout)
        # Raw VmHWM must never be clamped.
        phase = json.loads((d / "phase.json").read_text())
        self.assertEqual(phase["resource_observer"]["staged"]["direct_pid_vmhwm_kib"], 382_612)
        self.assertEqual(phase["resource_observer"]["wire"]["direct_pid_vmhwm_kib"], 375_936)

    def test_v3_passes_with_clean_vmhwm_dip_status_pass(self) -> None:
        d = self._case("v3-clean-dip")
        write_v3_fixture(d, hwm_values=(120_000, 380_000, 382_000))
        proc = run_verifier(str(d), "--full")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("raw_vmhwm_dip_4096kib=PASS", proc.stdout)

    def test_v2_historical_contract_unchanged(self) -> None:
        ok = self._case("v2-ok")
        write_v2_fixture(ok, hwms=(105, 5000, 904))
        proc = run_verifier(str(ok), "--full")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

        bad = self._case("v2-dip")
        write_v2_fixture(bad, hwms=(120_000, 382_612, 375_936))
        proc = run_verifier(str(bad), "--full")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("VmHWM regression exceeds 4096 KiB accounting tolerance", proc.stdout)

    def test_v3_keeps_all_2gib_rss_and_vmhwm_limits_and_timing_gates(self) -> None:
        limit = 2 * 1024 * 1024

        # VmHWM > 2 GiB must FAIL even when VmRSS and cgroup peak are below limits.
        d_hwm = self._case("v3-vmhwm-over-2g")
        write_v3_fixture(d_hwm, hwm_values=(120_000, limit + 1, limit + 1))
        proc = run_verifier(str(d_hwm), "--full")
        self.assertEqual(proc.returncode, 1, proc.stdout)
        self.assertTrue(proc.stdout.startswith("FAIL:"), proc.stdout)

        # VmRSS > 2 GiB must FAIL.
        d_rss = self._case("v3-vmrss-over-2g")
        write_v3_fixture(
            d_rss,
            rss_values=(120_000, limit + 1, 370_000),
            hwm_values=(120_000, limit + 1, limit + 1),
        )
        proc = run_verifier(str(d_rss), "--full")
        self.assertEqual(proc.returncode, 1, proc.stdout)
        self.assertTrue(proc.stdout.startswith("FAIL:"), proc.stdout)

        # External sampler RSS > 2 GiB must FAIL.
        d_ext = self._case("v3-sampler-over-2g")
        write_v3_fixture(d_ext, sampler_max=limit + 1)
        proc = run_verifier(str(d_ext), "--full")
        self.assertEqual(proc.returncode, 1, proc.stdout)
        self.assertTrue(proc.stdout.startswith("FAIL:"), proc.stdout)

        # Original timing gates remain unchanged (no relaxation).
        d_staged = self._case("v3-staged-slow")
        write_v3_fixture(d_staged, staged_ms=355, wire_ms=360)
        proc = run_verifier(str(d_staged), "--full")
        self.assertEqual(proc.returncode, 1, proc.stdout)
        self.assertIn("staged convergence ceiling exceeded", proc.stdout)

        d_wire = self._case("v3-wire-slow")
        write_v3_fixture(d_wire, staged_ms=300, wire_ms=386)
        proc = run_verifier(str(d_wire), "--full")
        self.assertEqual(proc.returncode, 1, proc.stdout)
        self.assertIn("wire convergence ceiling exceeded", proc.stdout)

    def test_v3_distinguishes_breach_or_oom_fail_from_missing_evidence_invalid(self) -> None:
        # Unclipped peak breach > 4 GiB -> FAIL (exit 1), even if phase.json is missing.
        d_peak = self._case("v3-peak-breach")
        write_v3_fixture(
            d_peak,
            after_peak=4 * 1024 * 1024 * 1024 + 4096,
            enforcement_max_bytes=5 * 1024 * 1024 * 1024,
        )
        (d_peak / "phase.json").unlink()
        proc = run_verifier(str(d_peak), "--full")
        self.assertEqual(proc.returncode, 1, proc.stdout)
        self.assertTrue(proc.stdout.startswith("FAIL:"), proc.stdout)

        # OOM kill with missing child receipt files -> FAIL (exit 1), NEVER INVALID.
        d_oom = self._case("v3-oom-no-receipt")
        write_v3_fixture(d_oom)
        scope = json.loads((d_oom / "scope.json").read_text())
        scope["memory_after"]["memory.events.oom"] = 1
        scope["memory_after"]["memory.events.oom_kill"] = 1
        scope["exit"] = -9
        (d_oom / "scope.json").write_text(json.dumps(scope))
        for fname in ("phase.json", "per-peer.tsv", "rss.json"):
            (d_oom / fname).unlink()
        proc = run_verifier(str(d_oom), "--full")
        self.assertEqual(proc.returncode, 1, proc.stdout)
        self.assertTrue(proc.stdout.startswith("FAIL:"), proc.stdout)

        # memory.events.max > 0 pressure hit -> FAIL (exit 1).
        d_max_ev = self._case("v3-max-pressure-event")
        write_v3_fixture(d_max_ev)
        scope = json.loads((d_max_ev / "scope.json").read_text())
        scope["memory_after"]["memory.events.max"] = 1
        (d_max_ev / "scope.json").write_text(json.dumps(scope))
        proc = run_verifier(str(d_max_ev), "--full")
        self.assertEqual(proc.returncode, 1, proc.stdout)
        self.assertTrue(proc.stdout.startswith("FAIL:"), proc.stdout)

        # Missing child receipt with NO breach/OOM -> INVALID (exit 2).
        d_missing = self._case("v3-missing-no-breach")
        write_v3_fixture(d_missing)
        (d_missing / "phase.json").unlink()
        proc = run_verifier(str(d_missing), "--full")
        self.assertEqual(proc.returncode, 2, proc.stdout)
        self.assertTrue(proc.stdout.startswith("INVALID:"), proc.stdout)

        # Enforcement equal to grade limit (would clip peak) -> INVALID (exit 2).
        d_clipped = self._case("v3-enforcement-at-grade-limit")
        write_v3_fixture(
            d_clipped,
            grade_limit_bytes=4 * 1024 * 1024 * 1024,
            enforcement_max_bytes=4 * 1024 * 1024 * 1024,
        )
        proc = run_verifier(str(d_clipped), "--full")
        self.assertEqual(proc.returncode, 2, proc.stdout)
        self.assertTrue(proc.stdout.startswith("INVALID:"), proc.stdout)

        # unavailable_smoke on --full -> INVALID (exit 2).
        d_unavail = self._case("v3-unavailable-full")
        write_v3_fixture(d_unavail, scope_mode="unavailable_smoke")
        proc = run_verifier(str(d_unavail), "--full")
        self.assertEqual(proc.returncode, 2, proc.stdout)
        self.assertTrue(proc.stdout.startswith("INVALID:"), proc.stdout)

    def test_v3_rejects_swap_peak_dip_identity_status_order_and_ownership_defects(self) -> None:
        # Non-zero swap fence
        d_swap = self._case("v3-swap-fence")
        write_v3_fixture(d_swap)
        scope = json.loads((d_swap / "scope.json").read_text())
        scope["memory_after"]["memory.swap.max"] = 1024
        (d_swap / "scope.json").write_text(json.dumps(scope))
        self.assertEqual(run_verifier(str(d_swap), "--full").returncode, 2)

        # Non-zero swap peak
        d_swappk = self._case("v3-swap-peak")
        write_v3_fixture(d_swappk)
        scope = json.loads((d_swappk / "scope.json").read_text())
        scope["memory_after"]["memory.swap.peak"] = 4096
        (d_swappk / "scope.json").write_text(json.dumps(scope))
        self.assertEqual(run_verifier(str(d_swappk), "--full").returncode, 2)

        # Cgroup peak dip between checkpoints
        d_cg_dip = self._case("v3-cg-dip")
        write_v3_fixture(d_cg_dip, cg_peaks=(180_000_000, 540_000_000, 539_999_000))
        self.assertEqual(run_verifier(str(d_cg_dip), "--full").returncode, 2)

        # Identity mismatch (start_ticks changed mid-run)
        d_id = self._case("v3-id-mismatch")
        write_v3_fixture(d_id)
        phase = json.loads((d_id / "phase.json").read_text())
        phase["resource_observer"]["wire"]["start_ticks"] += 1
        (d_id / "phase.json").write_text(json.dumps(phase))
        rss = json.loads((d_id / "rss.json").read_text())
        rss["checkpoints"]["wire"]["start_ticks"] += 1
        (d_id / "rss.json").write_text(json.dumps(rss))
        self.assertEqual(run_verifier(str(d_id), "--full").returncode, 2)

        # Out-of-order monotonic capture times
        d_ord = self._case("v3-out-of-order")
        write_v3_fixture(d_ord)
        phase = json.loads((d_ord / "phase.json").read_text())
        phase["resource_observer"]["wire"]["captured_at_mono_ns"] = phase["resource_observer"][
            "staged"
        ]["captured_at_mono_ns"]
        (d_ord / "phase.json").write_text(json.dumps(phase))
        rss = json.loads((d_ord / "rss.json").read_text())
        rss["checkpoints"]["wire"]["captured_at_mono_ns"] = rss["checkpoints"]["staged"][
            "captured_at_mono_ns"
        ]
        (d_ord / "rss.json").write_text(json.dumps(rss))
        self.assertEqual(run_verifier(str(d_ord), "--full").returncode, 2)

        # Tampered raw status file (hash mismatch)
        d_raw = self._case("v3-status-tamper")
        write_v3_fixture(d_raw)
        (d_raw / "status-staged.txt").write_text(raw_status_text(43210, 1, 1))
        self.assertEqual(run_verifier(str(d_raw), "--full").returncode, 2)

        # Foreign PID in ownership log
        d_own = self._case("v3-foreign-pid")
        write_v3_fixture(d_own)
        lines = (d_own / "ownership.jsonl").read_text().splitlines()
        active = json.loads(lines[1])
        active["members"].append(99999)
        active["cgroup_procs_raw"] += "99999\n"
        lines[1] = json.dumps(active, sort_keys=True)
        (d_own / "ownership.jsonl").write_text("\n".join(lines) + "\n")
        self.assertEqual(run_verifier(str(d_own), "--full").returncode, 2)

        # Pointwise VmHWM < VmRSS
        d_pt = self._case("v3-pointwise-hwm-lt-rss")
        write_v3_fixture(
            d_pt,
            rss_values=(120_000, 380_000, 370_000),
            hwm_values=(120_000, 379_999, 375_000),
        )
        self.assertEqual(run_verifier(str(d_pt), "--full").returncode, 1)

    @unittest.skipUnless(has_fenced_user_scope(), "fenced systemd user scope unavailable")
    def test_live_controlled_allocation_unclipped_breach_and_oom_fail(self) -> None:
        # 1. Unclipped peak breach above a lowered 24 MiB grade limit inside a 96 MiB MemoryMax scope.
        d_breach = self._case("live-unclipped-breach")
        grade_limit = 24 * 1024 * 1024
        enforcement_max = 96 * 1024 * 1024
        unit = f"rrtransport-rr1000-{uuid.uuid4().hex[:12]}.scope"
        alloc_script = (
            "buf = bytearray(40 * 1024 * 1024)\n"
            "for i in range(0, len(buf), 4096): buf[i] = 1\n"
        )
        proc = subprocess.run(
            [
                "systemd-run",
                "--user",
                "--scope",
                "--quiet",
                f"--unit={unit}",
                "-p",
                f"MemoryMax={enforcement_max}",
                "-p",
                "MemorySwapMax=0",
                "--",
                sys.executable,
                str(VERIFIER),
                "--run-scope",
                str(d_breach),
                unit,
                sys.executable,
                "--grade-limit-bytes",
                str(grade_limit),
                "--enforcement-max-bytes",
                str(enforcement_max),
                "--timeout-secs",
                "30",
                "--",
                "-c",
                alloc_script,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        scope = json.loads((d_breach / "scope.json").read_text())
        self.assertEqual(scope["scope_mode"], "fenced_cgroup_v2")
        self.assertEqual(scope["memory_after"]["memory.swap.max"], 0)
        self.assertEqual(scope["memory_after"]["memory.swap.peak"], 0)
        self.assertEqual(scope["memory_after"]["memory.events.oom_kill"], 0)
        self.assertGreater(scope["memory_after"]["memory.peak"], grade_limit)
        self.assertLess(scope["memory_after"]["memory.peak"], enforcement_max)
        # Even without phase.json, verifier must grade this unclipped breach as FAIL (exit 1).
        verdict = run_verifier(
            str(d_breach),
            "--full",
            "--grade-limit-bytes",
            str(grade_limit),
        )
        self.assertEqual(verdict.returncode, 1, verdict.stdout + verdict.stderr)
        self.assertTrue(verdict.stdout.startswith("FAIL:"), verdict.stdout)

        # 2. Controlled OOM-kill inside a lowered 40 MiB MemoryMax scope (grade limit 24 MiB)
        # where child raises its own oom_score_adj so kernel kills child before writing any receipt.
        d_oom = self._case("live-oom-breach")
        oom_grade = 24 * 1024 * 1024
        oom_max = 40 * 1024 * 1024
        unit_oom = f"rrtransport-rr1000-{uuid.uuid4().hex[:12]}.scope"
        oom_script = (
            "open('/proc/self/oom_score_adj', 'w').write('500')\n"
            "buf = bytearray(96 * 1024 * 1024)\n"
            "for i in range(0, len(buf), 4096): buf[i] = 1\n"
        )
        proc_oom = subprocess.run(
            [
                "systemd-run",
                "--user",
                "--scope",
                "--quiet",
                f"--unit={unit_oom}",
                "-p",
                f"MemoryMax={oom_max}",
                "-p",
                "MemorySwapMax=0",
                "-p",
                "OOMPolicy=continue",
                "--",
                sys.executable,
                str(VERIFIER),
                "--run-scope",
                str(d_oom),
                unit_oom,
                sys.executable,
                "--grade-limit-bytes",
                str(oom_grade),
                "--enforcement-max-bytes",
                str(oom_max),
                "--timeout-secs",
                "30",
                "--",
                "-c",
                oom_script,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_oom.returncode, 0, proc_oom.stdout + proc_oom.stderr)
        scope_oom = json.loads((d_oom / "scope.json").read_text())
        self.assertTrue(
            scope_oom["memory_after"]["memory.events.oom_kill"] > 0
            or scope_oom["memory_after"]["memory.events.max"] > 0
            or scope_oom["memory_after"]["memory.peak"] > oom_grade,
            scope_oom,
        )
        self.assertFalse((d_oom / "phase.json").exists())
        verdict_oom = run_verifier(
            str(d_oom),
            "--full",
            "--grade-limit-bytes",
            str(oom_grade),
        )
        self.assertEqual(verdict_oom.returncode, 1, verdict_oom.stdout + verdict_oom.stderr)
        self.assertTrue(verdict_oom.stdout.startswith("FAIL:"), verdict_oom.stdout)


if __name__ == "__main__":
    unittest.main()
