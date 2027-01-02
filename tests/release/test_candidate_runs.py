"""Run with python3 -m unittest discover -s tests/release."""

import contextlib
import io
import json
from pathlib import Path
import re
import sys
import tempfile
import unittest
from unittest import mock

import candidate

SHA = "a" * 40
OTHER = "b" * 40


class CandidateRunTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.models = sorted(candidate.formal_recipes())[:2]

    @staticmethod
    def fake_build(root, tests, binaries, *args, **kwargs):
        for name in ("rustbgpd", "rbgp"):
            binaries[name] = (Path("/bin/true"), Path("."))
        return "rustbgpd, rbgp and test executables"

    def cli(self, *args, out=True, commit=SHA, **patches):
        argv = ["candidate.py", "--commit", commit]
        if out:
            argv += ["--out", str(self.root / "out" if out is True else out)]
        argv += list(args)
        defaults = {
            "clean": mock.Mock(),
            "output": mock.Mock(return_value="v0.90.4"),
            "build": mock.Mock(side_effect=self.fake_build),
            "contract": mock.Mock(return_value="0 promises, 0 named tests"),
            "named_tests": mock.Mock(return_value="3 named tests"),
            "fib_netns": mock.Mock(return_value="12 namespace tests"),
            "histories": mock.Mock(return_value="12 histories with gRPC edits"),
            "upgrade_history": mock.Mock(return_value="jump and staged"),
            "lab": mock.Mock(return_value="completed"),
            "upgrade": mock.Mock(return_value="v -> candidate -> v"),
            "compare": mock.Mock(return_value="1 history, no unexpected differences"),
            "model": mock.Mock(return_value="completed"),
            "manual_result": mock.Mock(return_value=("PASS", "complete")),
            "run": mock.Mock(return_value="1 models: no listed function changed"),
        }
        defaults.update(patches)
        stdout, stderr = io.StringIO(), io.StringIO()
        with mock.patch.multiple(candidate, **defaults), \
                mock.patch.object(sys, "argv", argv), \
                contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            try:
                status = candidate.main()
            except SystemExit as exc:
                status = exc.code
        return status, stdout.getvalue(), stderr.getvalue()

    def full_pass(self, out, *, model=None):
        status, text, err = self.cli(
            out=out, model=model or mock.Mock(return_value="completed"))
        self.assertEqual(status, 0, text + err)
        return json.loads((Path(out) / "summary.json").read_text())["checks"]

    def resumed_output(self):
        out = self.root / "resumed"
        failed = self.models[1]

        def first_model(root, name, **kwargs):
            if name == failed:
                raise ValueError("first attempt broke")
            return "completed"

        status, text, err = self.cli(
            out=out, model=mock.Mock(side_effect=first_model))
        self.assertEqual(status, 1, text + err)
        self.assertIn("first attempt broke", text)
        again = mock.Mock(return_value="completed")
        status, text, err = self.cli("--resume", out=out, model=again)
        self.assertEqual(status, 0, text + err)
        called = [call.args[1] for call in again.call_args_list]
        self.assertEqual(called, [failed])
        return out, failed, text

    def test_only_accepts_several_names_and_reports_selected_success(self):
        out = self.root / "selected"
        model = mock.Mock(return_value="completed")
        status, text, err = self.cli("--only", *self.models, out=out, model=model)
        self.assertEqual(status, 0, text + err)
        called = [call.args[1] for call in model.call_args_list]
        self.assertEqual(sorted(called), sorted(self.models))
        checks = json.loads((out / "summary.json").read_text())["checks"]
        self.assertEqual({checks[name]["result"] for name in self.models}, {"PASS"})
        self.assertTrue(any(row["result"] == "NOT RUN" for row in checks.values()))
        for name in self.models:
            self.assertIn(name, text)

    def test_selected_failure_exits_1_and_shows_reason(self):
        out = self.root / "failed"
        failed, passed = self.models

        def picky_model(root, name, **kwargs):
            if name == failed:
                raise ValueError("model broke")
            return "completed"

        model = mock.Mock(side_effect=picky_model)
        status, text, err = self.cli("--only", *self.models, out=out, model=model)
        self.assertEqual(status, 1, text + err)
        called = [call.args[1] for call in model.call_args_list]
        self.assertEqual(sorted(called), sorted(self.models))
        self.assertIn(failed, text)
        self.assertIn("FAIL", text)
        self.assertIn("model broke", text)
        checks = json.loads((out / "summary.json").read_text())["checks"]
        self.assertEqual(checks[failed]["result"], "FAIL")
        self.assertEqual(checks[passed]["result"], "PASS")

    def test_resume_skips_passed_rows_and_keeps_the_failed_attempt_visible(self):
        out, failed, resume_text = self.resumed_output()
        checks = json.loads((out / "summary.json").read_text())["checks"]
        self.assertEqual({row["result"] for row in checks.values()}, {"PASS"})

        other = self.root / "other"
        status, text, err = self.cli(
            "--only", self.models[0], out=other,
            model=mock.Mock(return_value="completed"))
        self.assertEqual(status, 0, text + err)
        status, verdict, err = self.cli(
            "--verdict", str(out), str(other), out=False)
        self.assertEqual(status, 0, verdict + err)
        self.assertIn("first attempt broke", verdict)
        for report in (resume_text, verdict):
            self.assertIn(f"{failed} {SHA} attempt 1: FAIL", report)
            self.assertIn(f"{failed} {SHA} attempt 2: PASS", report)

    def test_verdict_lists_every_row_commit_evidence_and_prior_reasons(self):
        out, _, _ = self.resumed_output()
        checks = json.loads((out / "summary.json").read_text())["checks"]
        other = self.root / "other"
        model = mock.Mock(return_value="completed")
        status, text, err = self.cli("--only", self.models[0], out=other, model=model)
        self.assertEqual(status, 0, text + err)

        for dirs in ((out, other), (other, out)):
            status, verdict, err = self.cli(
                "--verdict", *(str(path) for path in dirs), out=False)
            self.assertEqual(status, 0, verdict + err)
            self.assertIn(SHA, verdict)
            self.assertIn("first attempt broke", verdict)
            for name in checks:
                self.assertIn(name, verdict)
            evidence = next(row["logs"] for row in checks.values() if "logs" in row)
            self.assertIn(evidence, verdict)

    def test_verdict_incomplete_exits_3(self):
        first = self.root / "first"
        second = self.root / "second"
        for out, name in ((first, self.models[0]), (second, self.models[1])):
            status, text, err = self.cli(
                "--only", name, out=out,
                model=mock.Mock(return_value="completed"))
            self.assertEqual(status, 0, text + err)
        status, verdict, err = self.cli(
            "--verdict", str(first), str(second), out=False)
        self.assertEqual(status, 3, verdict + err)
        checks = json.loads((first / "summary.json").read_text())["checks"]
        for name in checks:
            self.assertIn(name, verdict)

    def test_split_folders_cover_the_inventory_and_recheck_soaks(self):
        dirs = []
        for group in ("contract labs", "models", "soaks", "package-install"):
            folder = self.root / group
            status, text, err = self.cli("--only", *group.split(), out=folder)
            self.assertEqual(status, 0, text + err)
            dirs.append(str(folder))
        status, text, err = self.cli("--verdict", *dirs, out=False)
        self.assertEqual(status, 0, text + err)
        # New models join by themselves, so only a full count matters.
        self.assertRegex(text, r"\b(\d+) of \1 checks passed")
        bad = mock.Mock(return_value=("FAIL", "different commit"))
        status, _, err = self.cli("--verdict", *dirs, out=False, manual_result=bad)
        self.assertEqual(status, 2)
        self.assertIn("different commit", err)

    def test_list_labels_the_rows_that_need_docker(self):
        status, text, err = self.cli("--list", "--only", "contract", "clear-f", "everything-on",
                                     "tables-vpn", "upgrade-history", "host-and-network-trouble",
                                     f"upgrade-{candidate.OLD[0]}")
        self.assertEqual(status, 3, text + err)
        self.assertCountEqual(re.findall(r"^Docker: (\S+)$", text, re.M), [
            "clear-f", "tables-vpn", "upgrade-history", "host-and-network-trouble",
            f"upgrade-{candidate.OLD[0]}",
        ])

    def test_list_does_not_replace_a_recorded_failure_with_live_success(self):
        failed = mock.Mock(return_value=("FAIL", "missing installation job"))
        self.cli("--only", "package-install", manual_result=failed)
        live = mock.Mock(return_value=("PASS", "new run"))
        status, text, err = self.cli("--list", "--only", "package-install", manual_result=live)
        self.assertEqual(status, 1, text + err)
        self.assertIn("missing installation job", text)
        live.assert_not_called()

    def test_resume_rechecks_passed_soak_receipts(self):
        out = self.root / "soaks"
        status, text, err = self.cli("--out", str(out))
        self.assertEqual(status, 0, text + err)
        status, text, err = self.cli(
            "--resume", "--only", "soaks", out=str(out),
            manual_result=candidate.manual_result)
        self.assertEqual(status, 3, text + err)
        checks = json.loads((out / "summary.json").read_text())["checks"]
        self.assertTrue(all(checks[name]["result"] == "NOT RUN" for name in candidate.SOAKS))

    def test_missing_receipt_is_incomplete(self):
        missing = mock.Mock(return_value=("NOT RUN", "workflow still running"))
        status, text, err = self.cli("--only", "package-install", manual_result=missing)
        self.assertEqual(status, 3, text + err)

    def test_preflight_flags_contract_review_before_build(self):
        build = mock.Mock()
        with mock.patch("candidate_preflight.problems", return_value=[]):
            status, text, err = self.cli("--preflight", "--only", "contract", out=False, build=build)
        self.assertEqual(status, 3, text + err)
        self.assertIn("review promises.md", text)
        build.assert_not_called()

    def test_preflight_expands_selection_without_starting_rows(self):
        build = mock.Mock()
        with mock.patch("candidate_preflight.problems", return_value=["missing image"]) as probe:
            status, text, err = self.cli("--preflight", "--only", "upgrade-history", "clear-f",
                                         out=False, build=build)
        self.assertEqual(status, 3, text + err)
        self.assertIn("missing image", text)
        selected, refs = probe.call_args.args
        self.assertEqual(selected, {"upgrade-history", "clear-f", "build"})
        self.assertIn("ubuntu:24.04", refs)
        self.assertIn(f"ghcr.io/lance0/rustbgpd:{candidate.OLD[0]}", refs)
        build.assert_not_called()

    def test_verdict_failure_in_any_folder_wins_over_a_pass(self):
        passing = self.root / "passing"
        self.full_pass(passing)
        failing = self.root / "failing"
        failed = self.models[0]

        def fail_model(root, name, **kwargs):
            if name == failed:
                raise ValueError("conflicting failure")
            return "completed"

        status, text, err = self.cli(
            out=failing, model=mock.Mock(side_effect=fail_model))
        self.assertEqual(status, 1, text + err)
        status, verdict, err = self.cli(
            "--verdict", str(passing), str(failing), out=False)
        self.assertEqual(status, 1, verdict + err)
        self.assertIn("conflicting failure", verdict)

    def test_verdict_refuses_mixed_commits(self):
        first = self.root / "first"
        second = self.root / "second"
        status, text, err = self.cli(
            "--only", self.models[0], out=first,
            model=mock.Mock(return_value="completed"))
        self.assertEqual(status, 0, text + err)
        status, text, err = self.cli(
            "--only", self.models[0], out=second, commit=OTHER,
            model=mock.Mock(return_value="completed"))
        self.assertEqual(status, 0, text + err)
        status, verdict, err = self.cli(
            "--verdict", str(first), str(second), out=False)
        self.assertEqual(status, 2, verdict + err)
        self.assertIn("belongs to another commit", verdict + err)

    def test_resume_adopts_attempt_summary_after_interrupted_first_publish(self):
        out = self.root / "interrupted"
        failed = self.models[1]

        def first_model(root, name, **kwargs):
            if name == failed:
                raise ValueError("first attempt broke")
            return "completed"

        status, text, err = self.cli(
            "--only", *self.models, out=out, model=mock.Mock(side_effect=first_model))
        self.assertEqual(status, 1, text + err)
        # A stop after the attempt summary is written but before summary.json
        # is replaced leaves exactly that attempt to recover from.
        (out / "summary.json").unlink()
        again = mock.Mock(return_value="completed")
        status, text, err = self.cli(
            "--resume", "--only", *self.models, out=out, model=again)
        self.assertEqual(status, 0, text + err)
        self.assertEqual([call.args[1] for call in again.call_args_list], [failed])

    def test_resume_ignores_unpublished_pending_attempt_beside_older_summary(self):
        out = self.root / "pending"
        first, second = self.models
        status, text, err = self.cli(
            "--only", first, out=out, model=mock.Mock(return_value="completed"))
        self.assertEqual(status, 0, text + err)
        original = Path.replace

        def stop_link(path, target):
            if path.name == "latest":
                raise RuntimeError("stopped before summary publication")
            return original(path, target)

        with mock.patch.object(Path, "replace", stop_link):
            with self.assertRaises(RuntimeError):
                self.cli("--only", second, out=out, model=mock.Mock(return_value="completed"))
        again = mock.Mock(return_value="completed")
        status, text, err = self.cli("--resume", "--only", second, out=out, model=again)
        self.assertEqual(status, 0, text + err)
        self.assertEqual([call.args[1] for call in again.call_args_list], [second])

    def test_preflight_reads_failed_rows_from_existing_summary(self):
        out = self.root / "failed-summary"
        failed = self.models[1]

        def first_model(root, name, **kwargs):
            if name == failed:
                raise ValueError("first attempt broke")
            return "completed"

        status, text, err = self.cli(
            "--only", *self.models, out=out, model=mock.Mock(side_effect=first_model))
        self.assertEqual(status, 1, text + err)
        with mock.patch("candidate_preflight.problems", return_value=[]) as probe:
            status, text, err = self.cli("--preflight", "--only", "failed", out=out)
        self.assertEqual(status, 0, text + err)
        selected, refs = probe.call_args.args
        self.assertEqual(selected, {failed})

    def test_resume_refuses_output_from_another_commit(self):
        out = self.root / "foreign"
        status, text, err = self.cli(
            "--only", self.models[0], out=out, commit=OTHER,
            model=mock.Mock(return_value="completed"))
        self.assertEqual(status, 0, text + err)
        model = mock.Mock(return_value="completed")
        status, text, err = self.cli("--resume", out=out, model=model)
        self.assertEqual(status, 2, text + err)
        self.assertIn("commit", (text + err).lower())
        model.assert_not_called()

    def test_invalid_invocation_exits_2(self):
        status, text, err = self.cli(out=False)
        self.assertEqual(status, 2, text + err)
        self.assertIn("--out", text + err)
        status, text, err = self.cli("--only", "not-a-check")
        self.assertEqual(status, 2, text + err)
        self.assertIn("unknown", (text + err).lower())


if __name__ == "__main__":
    unittest.main()
