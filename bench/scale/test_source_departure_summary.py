"""Campaign grading. Synthetic receipts only; no Rust process or cgroup needed."""

from pathlib import Path
import shutil
import tempfile
import unittest

from recovery_memory import write_json
import source_departure_summary as summary

MODES = ("grouped-unicast", "private-unicast")
SCHEDULE = [("aa", "parent")] * 2 + [
    ("abba", arm) for arm in ("parent", "candidate", "candidate", "parent")
] + [("confirmation", "parent"), ("confirmation", "candidate")]


def trial(mode, arm, delay=1_000, convergence=10_000, peak=1 << 30, work=None):
    candidate = arm == "candidate"
    return {
        "mode": mode,
        "repetition": 1,
        "verdict": "PASS",
        "reason": "exact receiver inventory and expected Loc-RIB application order",
        "cgroup_peak_bytes": peak,
        "swap_peak_bytes": 0,
        "observation": {
            "mode": mode,
            "receivers": 150,
            "rows": 37_000,
            "exact": True,
            "rib_withdrawal_rows": 150 * 37_000,
            "update_to_applied_ns": delay // 4 if candidate else delay,
            "convergence_ns": convergence,
            "max_withdrawals_per_poll": (256 if candidate else 5_550_000)
            if work is None
            else work,
            "update_applied_before_departure_complete": candidate,
        },
    }


class SummaryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def campaign(self, edit=None):
        """Write the schedule; `edit(stage, index, arm, receipt)` may mutate a receipt."""
        counts = {}
        for stage, arm in SCHEDULE:
            counts[stage] = counts.get(stage, 0) + 1
            receipt = {
                "arm": arm,
                "shape": "standard",
                "binary_sha256": arm,
                "break_witness": False,
                "trials": [trial(mode, arm) for mode in MODES],
            }
            if edit:
                edit(stage, counts[stage], arm, receipt)
            directory = self.root / f"{stage}-{counts[stage]}"
            directory.mkdir()
            write_json(directory / "receipt.json", receipt)
        return summary.summarize(self.root)

    def reset(self):
        shutil.rmtree(self.root)
        self.root.mkdir()

    def verdicts(self, cells):
        return {name: cell["verdict"] for name, cell in cells.items()}

    def test_scheduled_campaign_passes_each_cell(self):
        cells = self.campaign()
        self.assertEqual(
            self.verdicts(cells),
            {"standard/grouped-unicast": "PASS", "standard/private-unicast": "PASS"},
        )
        ratios = cells["standard/private-unicast"]["ratios"]
        self.assertEqual(ratios["delay"], {"abba": 0.25, "confirmation": 0.25})
        self.assertEqual(ratios["convergence"]["threshold"], 1.02)

    def test_gr_expiry_late_update_is_report_only_but_missing_fire_is_invalid(self):
        def expiry(stage, index, arm, receipt):
            t = receipt["trials"][1]
            t["mode"] = "gr-expiry"
            t["observation"].update(
                mode="gr-expiry", departure_queued_ns=1, expiry_fired_ns=10, update_queued_ns=11,
                detach_started_ns=12, selection_finished_ns=18, source_detach_selection_ns=6,
                rib_last_withdrawal_ns=19, receiver_last_withdrawal_ns=24, loc_rib_applied_ns=25,
                receiver_last_probe_ns=30, update_to_applied_ns=14, convergence_ns=20,
                max_rib_poll_ns=55_000_000, max_withdrawals_per_poll=5_550_000,
                update_applied_before_departure_complete=False,
                post_departure_recovery={**dict.fromkeys(("commit_refusals", "route_drops",
                    "dirty_resync_ticks", "owing_fallbacks", "owing_flips", "owed_drain_steps"), 0),
                    "commit_refusals_by_reason": {}},
            )
            if arm == "candidate":
                t["cgroup_peak_bytes"] *= 2

        cell = self.campaign(expiry)["standard/gr-expiry"]
        self.assertEqual(cell["verdict"], "PASS")
        self.assertEqual(cell["ratios"]["cgroup_peak"]["abba"], 2)
        self.assertEqual(cell["ratios"]["expiry_completion"]["abba"], 1)
        self.reset()

        def missing_fire(stage, index, arm, receipt):
            expiry(stage, index, arm, receipt)
            del receipt["trials"][1]["observation"]["expiry_fired_ns"]

        self.assertEqual(self.campaign(missing_fire)["standard/gr-expiry"]["verdict"], "INVALID")

    def test_candidate_delay_above_half_of_parent_fails(self):
        def slow(stage, index, arm, receipt):
            if arm == "candidate" and stage == "confirmation":
                receipt["trials"][1] = trial(MODES[1], arm, delay=2_400)
        cells = self.campaign(slow)
        self.assertEqual(cells["standard/private-unicast"]["verdict"], "FAIL")
        self.assertIn("UPDATE delay confirmation 0.600", cells["standard/private-unicast"]["reason"])
        self.assertEqual(cells["standard/grouped-unicast"]["verdict"], "PASS")

    def test_cost_fails_only_when_abba_and_confirmation_both_exceed_threshold(self):
        def slower(stages):
            def edit(stage, index, arm, receipt):
                if arm == "candidate" and stage in stages:
                    receipt["trials"][0] = trial(MODES[0], arm, convergence=10_500)
            return edit

        for stages, verdict in ((("abba",), "PASS"), (("abba", "confirmation"), "FAIL")):
            with self.subTest(stages=stages):
                self.reset()
                cells = self.campaign(slower(stages))
                self.assertEqual(cells["standard/grouped-unicast"]["verdict"], verdict)

    def test_noisy_aa_raises_the_cost_threshold(self):
        def noisy(stage, index, arm, receipt):
            if stage == "aa" and index == 2:
                receipt["trials"][0] = trial(MODES[0], arm, peak=(1 << 30) * 21 // 20)
            if arm == "candidate" and stage != "aa":
                receipt["trials"][0] = trial(MODES[0], arm, peak=(1 << 30) * 21 // 20)
        cells = self.campaign(noisy)
        peak = cells["standard/grouped-unicast"]["ratios"]["cgroup_peak"]
        self.assertAlmostEqual(peak["threshold"], 1.06)
        self.assertEqual(cells["standard/grouped-unicast"]["verdict"], "PASS")

    def test_memory_limit_is_symmetric_when_aa_legs_are_swapped(self):
        # Warm-restore peak ratio from #4022: second parent at 93.86% of first.
        high, low = 10_000_000, 9_386_000
        expected_spread = high / low
        expected_threshold = expected_spread + summary.MARGIN

        results = {}
        for label, first_peak, second_peak in (
            ("second_lower", high, low),
            ("second_higher", low, high),
        ):
            self.reset()

            def edit(stage, index, arm, receipt, first=first_peak, second=second_peak):
                if stage == "aa":
                    receipt["trials"][0] = trial(
                        MODES[0], arm, peak=first if index == 1 else second
                    )
                elif stage != "aa":
                    # Candidate at +6% over parent: above 1.02 floor, inside symmetric ~1.0754.
                    receipt["trials"][0] = trial(
                        MODES[0], arm, peak=10_600_000 if arm == "candidate" else 10_000_000
                    )

            cells = self.campaign(edit)
            cell = cells["standard/grouped-unicast"]
            self.assertEqual(cell["verdict"], "PASS", label)
            results[label] = cell["ratios"]["cgroup_peak"]

        self.assertEqual(results["second_lower"]["aa_spread"], expected_spread)
        self.assertEqual(
            results["second_lower"]["aa_spread"], results["second_higher"]["aa_spread"]
        )
        self.assertEqual(results["second_lower"]["threshold"], expected_threshold)
        self.assertEqual(
            results["second_lower"]["threshold"], results["second_higher"]["threshold"]
        )
        self.assertAlmostEqual(results["second_lower"]["aa"], low / high)
        self.assertAlmostEqual(results["second_higher"]["aa"], high / low)

    def test_memory_equal_readings_take_floor_and_regression_beyond_both_limits_fails(self):
        # Equal A/A readings take the 1.02 floor.
        cells = self.campaign()
        peak = cells["standard/grouped-unicast"]["ratios"]["cgroup_peak"]
        self.assertEqual(peak["aa_spread"], 1.0)
        self.assertEqual(peak["threshold"], 1.02)

        # Noisy A/A (93.86% -> ~1.0754 limit): regression beyond both 1.02 and spread+0.01
        # fails only when both ABBA and confirmation exceed the limit.
        high, low = 10_000_000, 9_386_000
        for stages, verdict in (
            (("abba",), "PASS"),
            (("confirmation",), "PASS"),
            (("abba", "confirmation"), "FAIL"),
        ):
            with self.subTest(stages=stages):
                self.reset()

                def edit(stage, index, arm, receipt, stages=stages):
                    if stage == "aa":
                        receipt["trials"][0] = trial(
                            MODES[0], arm, peak=high if index == 1 else low
                        )
                    elif stage in stages and arm == "candidate":
                        receipt["trials"][0] = trial(MODES[0], arm, peak=10_800_000)
                    else:
                        receipt["trials"][0] = trial(MODES[0], arm, peak=10_000_000)

                cells = self.campaign(edit)
                cell = cells["standard/grouped-unicast"]
                self.assertEqual(cell["verdict"], verdict)
                if verdict == "FAIL":
                    self.assertIn("cgroup_peak ABBA 1.080 and confirmation 1.080", cell["reason"])

    def test_missing_or_zero_memory_reading_is_invalid(self):
        for stage, index, label, mutate in (
            ("aa", 2, "missing_aa_key", lambda t: t.pop("cgroup_peak_bytes")),
            ("aa", 2, "none_aa_value", lambda t: t.__setitem__("cgroup_peak_bytes", None)),
            ("aa", 2, "zero_aa_second", lambda t: t.__setitem__("cgroup_peak_bytes", 0)),
            ("abba", 2, "missing_abba_candidate", lambda t: t.pop("cgroup_peak_bytes")),
            (
                "confirmation",
                1,
                "zero_confirmation_parent",
                lambda t: t.__setitem__("cgroup_peak_bytes", 0),
            ),
        ):
            with self.subTest(label=label):
                self.reset()

                def edit(cur_stage, cur_index, arm, receipt, s=stage, i=index, mutate=mutate):
                    if cur_stage == s and cur_index == i:
                        mutate(receipt["trials"][0])

                cells = self.campaign(edit)
                self.assertEqual(cells["standard/grouped-unicast"]["verdict"], "INVALID")
                self.assertEqual(cells["standard/private-unicast"]["verdict"], "PASS")

    def test_timing_remains_directional_when_second_aa_leg_is_faster(self):
        def edit(stage, index, arm, receipt):
            if stage == "aa":
                receipt["trials"][0] = trial(
                    MODES[0], arm, convergence=10_000 if index == 1 else 9_000
                )
            elif arm == "candidate":
                # +5% convergence regression: must still fail under directional 1.02 floor.
                receipt["trials"][0] = trial(MODES[0], arm, convergence=10_500)

        cells = self.campaign(edit)
        cell = cells["standard/grouped-unicast"]
        self.assertEqual(cell["verdict"], "FAIL")
        self.assertEqual(cell["ratios"]["convergence"]["threshold"], 1.02)
        self.assertAlmostEqual(cell["ratios"]["convergence"]["aa"], 0.9)

    def test_relative_memory_helper_covers_peak_and_settled_memory_cases(self):
        # Warm-restore settled memory from #4022: second parent mean at 92.23% of first.
        first_leg = [10_100_000, 9_900_000]  # mean 10_000_000
        second_leg = [9_300_000, 9_146_000]  # mean 9_223_000
        high, low = 10_000_000, 9_223_000
        expected_spread = high / low
        expected_threshold = expected_spread + summary.MARGIN

        failed_a, row_a = summary.grade_relative_memory(
            first_leg,
            second_leg,
            [10_000_000],
            [10_800_000],
            [10_000_000],
            [10_800_000],
            name="settled memory",
        )
        failed_b, row_b = summary.grade_relative_memory(
            second_leg,
            first_leg,
            [10_000_000],
            [10_800_000],
            [10_000_000],
            [10_800_000],
            name="settled memory",
        )
        self.assertFalse(failed_a)
        self.assertFalse(failed_b)
        self.assertEqual(row_a["aa_spread"], expected_spread)
        self.assertEqual(row_a["aa_spread"], row_b["aa_spread"])
        self.assertEqual(row_a["threshold"], expected_threshold)
        self.assertEqual(row_a["threshold"], row_b["threshold"])

        # Candidate regression beyond both the 1.02 floor and ~1.0942 settled limit fails.
        failed, row = summary.grade_relative_memory(
            [high],
            [low],
            [10_000_000],
            [11_000_000],
            [10_000_000],
            [11_000_000],
            name="settled memory",
        )
        self.assertTrue(failed)
        self.assertGreater(row["abba"], row["threshold"])
        self.assertGreater(row["confirmation"], row["threshold"])

        # Equal readings take the 1.02 floor.
        failed_eq, row_eq = summary.grade_relative_memory(
            [10_000_000],
            [10_000_000],
            [10_000_000],
            [10_200_000],
            [10_000_000],
            [10_200_000],
            name="settled memory",
        )
        self.assertFalse(failed_eq)
        self.assertEqual(row_eq["aa_spread"], 1.0)
        self.assertEqual(row_eq["threshold"], 1.02)

        # Missing, empty, zero, negative, float, or boolean readings raise InvalidReceipt.
        for bad in ([], [None], [0], [-1], [1.5], [True]):
            with self.subTest(bad=bad):
                with self.assertRaises(summary.InvalidReceipt):
                    summary.grade_relative_memory(
                        [10_000_000],
                        bad,
                        [10_000_000],
                        [10_000_000],
                        [10_000_000],
                        [10_000_000],
                        name="settled memory",
                    )

    def test_absolute_safeguards_still_fail_inside_symmetric_memory_limit(self):
        def edit(stage, index, arm, receipt):
            if stage == "aa":
                receipt["trials"][0] = trial(
                    MODES[0], arm, peak=10_000_000 if index == 1 else 9_000_000
                )
            elif stage == "abba" and arm == "candidate" and index == 2:
                receipt["trials"][0] = trial(MODES[0], arm, peak=10_000_000)
                receipt["trials"][0]["swap_peak_bytes"] = 4096

        cells = self.campaign(edit)
        self.assertEqual(cells["standard/grouped-unicast"]["verdict"], "FAIL")
        self.assertIn("swap used", cells["standard/grouped-unicast"]["reason"])

    def test_plausible_broken_candidate_fails_its_hard_checks(self):
        breaks = {
            "work": lambda row, t: row.update(max_withdrawals_per_poll=257),
            "order": lambda row, t: row.update(update_applied_before_departure_complete=False),
            "inexact": lambda row, t: row.update(rib_withdrawal_rows=150 * 37_000 - 1),
            "swap": lambda row, t: t.update(swap_peak_bytes=4096),
            "trial": lambda row, t: t.update(verdict="FAIL", reason="duplicate withdrawal"),
        }
        for name, mutate in breaks.items():
            with self.subTest(name=name):
                self.reset()

                def edit(stage, index, arm, receipt, mutate=mutate):
                    if arm == "candidate" and stage == "abba" and index == 3:
                        broken = receipt["trials"][1]
                        mutate(broken["observation"], broken)

                cells = self.campaign(edit)
                self.assertEqual(cells["standard/private-unicast"]["verdict"], "FAIL")
                self.assertIn("abba-3", cells["standard/private-unicast"]["reason"])
                self.assertEqual(cells["standard/grouped-unicast"]["verdict"], "PASS")

    def test_parent_arm_is_not_held_to_the_work_bar(self):
        cells = self.campaign()
        self.assertTrue(all(cell["verdict"] == "PASS" for cell in cells.values()))

    def test_unqualified_campaigns_are_invalid(self):
        def same_binary(stage, index, arm, receipt):
            receipt["binary_sha256"] = "same"

        def swapped(stage, index, arm, receipt):
            if stage == "abba" and index == 1:
                receipt["arm"] = "candidate"

        def skipped(stage, index, arm, receipt):
            if stage == "confirmation":
                receipt["trials"][1] = dict(receipt["trials"][1], verdict="SKIP", reason="room")

        def missing(stage, index, arm, receipt):
            if stage == "aa" and index == 2:
                receipt["trials"] = receipt["trials"][:1]

        def control(stage, index, arm, receipt):
            receipt["break_witness"] = True

        for edit, cell in (
            (same_binary, "campaign"),
            (swapped, "campaign"),
            (control, "campaign"),
            (skipped, "standard/private-unicast"),
            (missing, "standard/private-unicast"),
        ):
            with self.subTest(edit=edit.__name__):
                self.reset()
                cells = self.campaign(edit)
                self.assertEqual(cells[cell]["verdict"], "INVALID")

    def test_observation_from_another_shape_is_invalid(self):
        def smoke(stage, index, arm, receipt):
            if arm == "candidate" and stage == "abba" and index == 2:
                row = receipt["trials"][1]["observation"]
                row.update(receivers=8, rows=1_024, rib_withdrawal_rows=8 * 1_024)

        cells = self.campaign(smoke)
        self.assertEqual(cells["standard/private-unicast"]["verdict"], "INVALID")
        self.assertIn("not standard/private-unicast", cells["standard/private-unicast"]["reason"])
        self.assertEqual(cells["standard/grouped-unicast"]["verdict"], "PASS")

    def test_missing_or_empty_binary_digest_is_invalid(self):
        for digest in (None, "", "drop"):
            with self.subTest(digest=digest):
                self.reset()

                def edit(stage, index, arm, receipt, digest=digest):
                    if stage == "confirmation" and index == 2:
                        if digest == "drop":
                            del receipt["binary_sha256"]
                        else:
                            receipt["binary_sha256"] = digest

                cells = self.campaign(edit)
                self.assertEqual(cells["campaign"]["verdict"], "INVALID")
                self.assertIn("lacks a binary digest", cells["campaign"]["reason"])

    def test_incomplete_schedule_is_invalid(self):
        self.campaign()
        for child in (self.root / "abba-4").iterdir():
            child.unlink()
        (self.root / "abba-4").rmdir()
        self.assertEqual(summary.summarize(self.root)["campaign"]["verdict"], "INVALID")


if __name__ == "__main__":
    unittest.main()
