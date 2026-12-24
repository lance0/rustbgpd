#!/usr/bin/env python3
"""Tests for the check of the functions that formal models describe."""

from __future__ import annotations

import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name("check-model-functions.py")
SPEC = importlib.util.spec_from_file_location("check_model_functions", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
checker = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(checker)


class ReaderTests(unittest.TestCase):
    def same(self, one: str, other: str) -> None:
        self.assertEqual(checker.bodies(one), checker.bodies(other))

    def differ(self, one: str, other: str) -> None:
        self.assertNotEqual(checker.bodies(one), checker.bodies(other))

    def test_comments_formatting_and_lints_do_not_count(self) -> None:
        self.same(
            "fn f(a: u8, b: u8) -> u8 { g(a, b) }",
            "/// Doc.\n#[inline]\npub(crate) fn f(\n    a: u8, // one\n    b: u8,\n) -> u8 {\n"
            '    #[expect(clippy::x, reason = "}")]\n    /* } { */\n'
            "    g(\n        a,\n        b,\n    )\n}\n",
        )

    def test_code_literals_and_signatures_count(self) -> None:
        base = 'fn f(a: u8) -> bool { a > 1 && s("x // y") }'
        self.differ(base, base.replace(">", ">=", 2).replace("->=", "->"))
        self.differ(base, base.replace("1", "2"))
        self.differ(base, base.replace("// y", "// z"))
        self.differ(base, base.replace("a: u8", "a: u16"))

    def test_braces_in_literals_do_not_end_a_function(self) -> None:
        source = """
        fn f<'a>(x: &'a str) -> char {
            let _ = ("}", '}', b'{', '\\'', '\\u{7d}', "\\"}", r#"}" }"#, br##"}"# "##);
            'outer: loop { break 'outer; }
            '{'
        }
        fn after() {}
        """
        self.assertEqual(list(checker.bodies(source)), ["f", "after"])

    def test_impl_names(self) -> None:
        source = """
        impl A { fn new() -> impl Fn() { || {} } }
        impl<'a, T: Fn(u8) -> B> crate::x::B<'a, T> where T: C { fn new() {} }
        impl<T> From<Vec<T>> for D<T> { fn new() {} }
        impl E for for<'a> fn(&'a u8) {}
        impl fmt::Display for &dyn F { fn new() {} }
        unsafe impl Send for G {}
        trait H { fn new(); fn known() {} }
        const I: fn(u8) -> u8 = inner;
        mod j { impl J { const fn new() { fn nested() {} } } }
        """
        self.assertEqual(
            list(checker.bodies(source)),
            ["A::new", "B::new", "D::new", "F::new", "H::new", "H::known", "J::new"],
        )

    def test_test_copies_are_skipped_and_other_copies_are_joined(self) -> None:
        real = "impl A { fn f() { one() } }"
        self.same(real, real + "#[cfg(test)] mod t { impl A { fn f() { two() } } }")
        self.same(real, real + "impl A { #[cfg(test)] fn f() { two() } }")
        self.same(real, "#[cfg(test)] use x::{y, z};\n#[cfg(test)] const N: u8 = 1;" + real)
        self.differ(real, real + "#[cfg(not(test))] impl A { fn f() { two() } }")
        self.differ(real, real + "impl B for A { fn f() { two() } }")


class CommandTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.repo = Path(temporary.name)
        self.git("init", "-q")
        self.write("src/a.rs", "impl A { fn f() { one() } fn g() {} }")
        for name in ("one", "two"):
            self.write(f"formal/{name}/functions.txt", "reviewed:\nsrc/a.rs A::f\n")
            self.run_check(0, "--renew", name)
        self.commit()

    def git(self, *args: str) -> str:
        return subprocess.run(
            ["git", "-C", str(self.repo), "-c", "user.name=t", "-c", "user.email=t@example.com",
             *args], check=True, capture_output=True, text=True,
        ).stdout

    def commit(self) -> str:
        self.git("add", ".")
        self.git("commit", "-qm", "t")
        return self.git("rev-parse", "HEAD").strip()

    def write(self, path: str, text: str) -> None:
        target = self.repo / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")

    def run_check(self, status: int, *args: str) -> str:
        result = subprocess.run(
            [sys.executable, str(SCRIPT), "--repo", str(self.repo), *args],
            check=False, capture_output=True, text=True,
            env={**os.environ, "GITHUB_STEP_SUMMARY": str(self.repo / "summary")},
        )
        self.assertEqual(result.returncode, status, result.stdout + result.stderr)
        return result.stdout + result.stderr

    def test_change_names_function_and_model_until_each_is_renewed(self) -> None:
        self.write("src/a.rs", "impl A { fn f() { one() } fn g() { other() } }")
        self.run_check(0)
        self.write("src/a.rs", "impl A {\n    fn f() {\n        // why\n        two()\n    }\n}")
        self.assertIn("src/a.rs: A::f changed", self.run_check(1))
        self.commit()
        self.assertIn("formal/one", self.run_check(1))
        output = self.run_check(0, "--renew", "one")
        self.assertRegex(output, r"(?m)^-fn f\(\) \{ one\(\) \}$")
        self.assertRegex(output, r"(?m)^\+        two\(\)$")
        self.assertIn("I read this diff against the model", output)
        output = self.run_check(1)
        self.assertNotIn("formal/one", output)
        self.assertIn("formal/two", output)
        self.assertNotIn("+++", self.run_check(0, "--renew", "one"))

    def test_diff_shows_the_change_and_renews_nothing(self) -> None:
        self.write("src/a.rs", "impl A { fn f() { two() } }")
        self.assertIn("+fn f() { two() }", self.run_check(1, "--diff", "one"))
        self.assertIn("formal/one", self.run_check(1))
        # Without the history there is no diff, but the check still names the function.
        shutil.rmtree(self.repo / ".git")
        self.assertIn("found no reviewed version of A::f", self.run_check(1, "--diff", "one"))
        self.assertIn("src/a.rs: A::f changed", self.run_check(1))

    def test_list_edited_by_hand_needs_a_renewal(self) -> None:
        path = self.repo / "formal/one/functions.txt"
        path.write_text(path.read_text(encoding="utf-8") + "src/a.rs A::g\n", encoding="utf-8")
        output = self.run_check(1)
        self.assertIn("src/a.rs: A::g was never reviewed", output)
        self.assertIn("formal/one/functions.txt: the list changed without", output)
        self.run_check(0, "--renew", "one")
        self.run_check(0)
        header, _, *rest = path.read_text(encoding="utf-8").splitlines()
        path.write_text("\n".join([header, *rest]), encoding="utf-8")
        self.assertIn("the list changed without", self.run_check(1))

    def test_pull_request_gets_a_warning_and_a_summary(self) -> None:
        self.write("src/a.rs", "impl A { fn f() { two() } }")
        self.commit()
        output = self.run_check(0, "--warn", "--since", "HEAD~1")
        for model in ("one", "two"):
            self.assertRegex(output, f"(?m)^::warning file=src/a.rs,title=Formal model {model}::"
                             f"formal/{model}/.*%0A  src/a.rs: A::f changed%0A.*--renew {model}")
        self.assertIn("A::f changed", (self.repo / "summary").read_text(encoding="utf-8"))

    def test_pull_request_that_renews_gets_no_warning(self) -> None:
        self.write("src/a.rs", "impl A { fn f() { two() } }")
        self.run_check(0, "--renew", "one")
        self.commit()
        output = self.run_check(0, "--warn", "--since", "HEAD~1")
        self.assertNotIn("formal/one", output)
        self.assertIn("title=Formal model two", output)
        self.run_check(0, "--renew", "two")
        self.assertNotIn("::warning", self.run_check(0, "--warn", "--since", "HEAD"))

    def test_pull_request_gets_no_warning_for_comments_or_older_changes(self) -> None:
        self.write("src/a.rs", "impl A { fn f() { two() } }")
        self.commit()
        self.run_check(1)
        self.write("src/a.rs", "impl A { fn f() { /* why */ two() } } // more")
        self.write("formal/one/README.md", "text")
        self.commit()
        output = self.run_check(0, "--warn", "--since", "HEAD~1")
        self.assertEqual(output, "2 models: no listed function changed\n")

    def test_error_is_no_warning(self) -> None:
        self.write("src/a.rs", "impl A { fn f() {")
        for args in (("--since", "HEAD"), ("--since", "nowhere"), ()):
            output = self.run_check(1, "--warn", *args)
            self.assertNotRegex(output, "::warning|no listed function changed")

    def test_moved_and_missing_functions_fail_and_cannot_be_renewed(self) -> None:
        self.write("src/a.rs", "")
        self.write("src/b.rs", "impl A { fn f() { one() } }")
        self.assertIn("A::f is gone; `fn f` is in src/b.rs", self.run_check(1))
        self.assertIn("Nothing was renewed", self.run_check(1, "--renew", "one"))
        self.assertIn("A::f is gone", self.run_check(0, "--warn", "--since", "HEAD"))
        self.write("src/b.rs", "")
        self.assertIn("is in no file", self.run_check(1))

    def test_unreadable_input_fails(self) -> None:
        self.write("src/a.rs", "impl A { fn f() {")
        self.assertIn("cannot read as Rust", self.run_check(1))
        self.assertIn("no formal/nowhere/functions.txt", self.run_check(1, "--renew", "nowhere"))
        for text in ("", "src/a.rs A::f\n", "reviewed: x\n", "reviewed: x\nA::f\n"):
            self.write("formal/one/functions.txt", text)
            self.assertIn("expected `reviewed:", self.run_check(1))


if __name__ == "__main__":
    unittest.main()
