#!/usr/bin/env python3
"""Report formal models whose listed Rust functions changed since their review.

Each line of `formal/<model>/functions.txt`, `path name digest`, is a function
that decides what the model states: `function` or `Type::function`. The digest is
that of its text when somebody last compared it with the model. The first line,
`reviewed: digest`, covers the others, so two renewals of one model conflict in Git.
To add a function, write `path name` and renew.

    check-model-functions.py                        name the changed functions
    check-model-functions.py --diff gr              show what changed since the review
    check-model-functions.py --renew gr             show it and mark it as reviewed
    check-model-functions.py --since origin/main    only what differs from a commit too
    check-model-functions.py --warn --since HEAD^1  CI on a pull request

The exit status is 1 for a changed function and for an error. With `--warn` a
changed function is a GitHub warning and the status is 0, but an error still
exits with 1. $GITHUB_STEP_SUMMARY gets the report too. Only `--diff`, `--renew`
and `--since` read the Git history.

Comments, formatting and lint attributes do not count. The reader is lexical. It
does not expand macros or follow calls: a changed helper, constant or type is
noticed only if a listed function changes with it. Nor does it see what stands before
`fn` (`async`, `#[cfg]`) or a tuple's last comma; nested block comments can
report a function that did not change. Functions of one name in a
file (`cfg` variants, two trait impls) count as one. Items under exactly
`#[cfg(test)]` or `#[test]` are skipped; `cfg(any(test, ..))` is not.
"""

from __future__ import annotations

import argparse
import difflib
import hashlib
import os
import re
import subprocess
import sys
from collections.abc import Iterator
from functools import lru_cache
from pathlib import Path

LIST = "functions.txt"
OPEN, CLOSE = "([{", ")]}"
TOKEN = re.compile(
    r"""(?P<skip>//[^\n]*|/\*.*?\*/|\s+)       # comment (not nested), space
    |(?:b|c)?r(?P<hash>\#*)".*?"(?P=hash)      # raw string
    |(?:b|c)?"(?:\\.|[^"\\])*"                 # string
    |b?'(?:\\(?:u\{[^}]*\}|x..|.)|[^\\'])'     # character
    |'\w+|r\#\w+|\w+|->|=>|.                   # lifetime, word, punctuation
    """,
    re.VERBOSE | re.DOTALL,
)
LINT = {"allow", "expect", "warn", "deny", "doc", "inline", "must_use", "rustfmt"}
TEST = (["cfg", "(", "test", ")"], ["test"])


class Token(str):
    """A token that knows its place in the source."""

    span: tuple[int, int]


def tokenize(source: str) -> list[str]:
    """Return the tokens of `source` without comments and whitespace."""
    tokens = []
    for match in TOKEN.finditer(source):
        if not match["skip"]:
            tokens.append(Token(match[0]))
            tokens[-1].span = match.span()
    return tokens


def group_end(tokens: list[str], start: int) -> int:
    """Return the index after the bracket group that opens at `start`."""
    depth = 0
    for index in range(start, len(tokens)):
        if tokens[index] in OPEN:
            depth += 1
        elif tokens[index] in CLOSE:
            depth -= 1
            if depth == 0:
                return index + 1
    raise ValueError("unbalanced brackets")


def body_start(tokens: list[str], start: int) -> int:
    """Return the index of the `{` or `;` that ends an item's header."""
    index = start
    while tokens[index] not in ("{", ";"):
        index = group_end(tokens, index) if tokens[index] in OPEN else index + 1
    return index


def impl_type(header: list[str]) -> str:
    """Return the type name of an `impl` header, without path and generics."""
    depth, name = 0, ""
    for index, token in enumerate(header):
        if token == "<":
            depth += 1
        elif token == ">":
            depth -= 1
        elif depth == 0 and token == "where":
            break
        elif depth == 0 and token == "for" and header[index + 1 : index + 2] != ["<"]:
            name = ""
        elif depth == 0 and token not in ("dyn", "mut") and re.match(r"[^\W\d]", token):
            name = token
    return name


def functions(tokens: list[str], owner: str = "") -> Iterator[tuple[str, list[str]]]:
    """Yield each function outside test code as its name and tokens from `fn` on."""
    index, test, item_start = 0, False, True
    while index < len(tokens):
        token = tokens[index]
        after = index + 1
        if token == "#" and tokens[index + 1 : index + 2] == ["["]:
            after = group_end(tokens, index + 1)
            test = test or tokens[index + 2 : after - 1] in TEST
        elif (token == "fn" and re.match(r"\w", tokens[after])
              or token == "impl" and item_start or token in ("mod", "trait")):
            body = body_start(tokens, after)
            name = impl_type(tokens[after:body]) if token == "impl" else tokens[after]
            after = group_end(tokens, body) if tokens[body] == "{" else body + 1
            if token == "fn" and not test:
                yield owner + name, tokens[index:after]
            elif not test:
                inner = "" if token == "mod" else f"{name}::"
                yield from functions(tokens[body + 1 : after - 1], inner)
            test = False
        elif token in OPEN:
            after = group_end(tokens, index)
            test = test and token != "{"
        elif token == ";":
            test = False
        item_start = token in ("#", "{", ";", "unsafe", "fn", "impl", "mod", "trait")
        index = after


def normalize(tokens: list[str]) -> str:
    """Drop lint attributes and the trailing commas that formatting adds."""
    kept: list[str] = []
    index = 0
    while index < len(tokens):
        if tokens[index : index + 2] == ["#", "["] and tokens[index + 2] in LINT:
            index = group_end(tokens, index + 1)
            continue
        if tokens[index] in CLOSE and kept[-1] == ",":
            kept.pop()
        kept.append(tokens[index])
        index += 1
    return "\n".join(kept)


@lru_cache(maxsize=None)
def bodies(source: str) -> dict[str, str]:
    """Return the text of each function name in one file."""
    found: dict[str, str] = {}
    for name, tokens in functions(tokenize(source)):
        found[name] = found.get(name, "") + normalize(tokens) + "\n"
    return found


@lru_cache(maxsize=None)
def git(repo: Path, *args: str) -> str | None:
    done = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True)
    return done.stdout if done.returncode == 0 else None


def read(repo: Path, commit: str | None, path: str) -> str:
    """Return a file of a commit, or of the work tree. A missing file is empty."""
    if commit:
        return git(repo, "show", f"{commit}:{path}") or ""
    file = repo / path
    return file.read_text(encoding="utf-8") if file.is_file() else ""


def body(repo: Path, commit: str | None, path: str, name: str) -> str | None:
    """Return a function's text in a commit, or in the work tree."""
    try:
        return bodies(read(repo, commit, path)).get(name)
    except (ValueError, IndexError) as error:
        raise SystemExit(f"{path}: cannot read as Rust: {error}") from error


def digest(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()[:16]


def print_diff(repo: Path, path: str, name: str, mark: str) -> None:
    """Print how a function differs from the last version with this digest."""
    commits = (git(repo, "log", "-n200", "--format=%H", "--", path) or "").split() if mark else []
    commit = next((c for c in commits if digest(body(repo, c, path, name) or "") == mark), None)
    if commit is None:
        print(f"{path}: found no reviewed version of {name}, so read all of it")
        return
    old, new = ([line for found, tokens in functions(tokenize(source)) if found == name
                 for line in source[tokens[0].span[0] : tokens[-1].span[1]].splitlines()]
                for source in (read(repo, commit, path), read(repo, None, path)))
    print(*difflib.unified_diff(old, new, f"{path} {name} {commit[:12]}", "now", lineterm=""), sep="\n")


def main() -> int:
    parser = argparse.ArgumentParser(description="Check the functions that formal models describe.")
    parser.add_argument("--repo", type=Path, default=Path(__file__).resolve().parent.parent)
    parser.add_argument("--warn", action="store_true", help="GitHub warnings instead of a failure")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--since", metavar="COMMIT", help="report only what differs from COMMIT too")
    mode.add_argument("--diff", metavar="MODEL", help="show the changes since the last review")
    mode.add_argument("--renew", metavar="MODEL", help="show them and mark them as reviewed: "
                      "you state that you read this diff against the model")
    args = parser.parse_args()
    repo = args.repo.resolve()
    only = args.renew or args.diff
    lists = sorted((repo / "formal").glob(f"{only or '*'}/{LIST}"))
    if not lists:
        raise SystemExit(f"no formal/{only or '*'}/{LIST} found")
    if args.since and git(repo, "rev-parse", "--verify", f"{args.since}^{{commit}}") is None:
        raise SystemExit(f"no commit {args.since} here")
    reports = []
    for path in lists:
        model = path.parent.relative_to(repo)
        first, *lines = path.read_text(encoding="utf-8").splitlines() or [""]
        rows = [line.split() for line in lines]
        if not first.startswith("reviewed:") or not rows or any(len(row) not in (2, 3) for row in rows):
            raise SystemExit(f"{path}: expected `reviewed: digest`, then lines of `path name digest`")
        before = read(repo, args.since, f"{model}/{LIST}").splitlines() if args.since else []
        problems = []
        for line, (file, name, *mark) in zip(lines, rows, strict=True):
            new = body(repo, None, file, name)
            if new is not None and mark == [digest(new)]:
                continue
            if line in before and body(repo, args.since, file, name) == new:
                continue
            if new is None:
                word = f"fn {name.rpartition(':')[2]}"
                files = git(repo, "grep", "--untracked", "-lwF", word, "--", "*.rs") or "no file"
                problems.append(f"{file}: {name} is gone; `{word}` is in {' '.join(files.split())}")
                continue
            problems.append(f"{file}: {name} " + ("changed" if mark else "was never reviewed"))
            if only:
                print_diff(repo, file, name, *mark or [""])
        if first != f"reviewed: {digest(chr(10).join(lines))}" and [first, *lines] != before:
            problems.append(f"{model}/{LIST}: the list changed without `--renew`")
        if args.renew:
            if gone := [problem for problem in problems if " is gone; " in problem]:
                raise SystemExit("\n".join([*gone, f"Correct {model}/{LIST} first. Nothing was renewed."]))
            lines = [f"{file} {name} {digest(body(repo, None, file, name) or '')}" for file, name, *_ in rows]
            path.write_text("\n".join([f"reviewed: {digest(chr(10).join(lines))}", *lines, ""]), encoding="utf-8")
            print(f"Renewed {model}/{LIST}. By committing it you state: I read this diff against the model.")
            return 0
        if problems:
            tool = "scripts/check-model-functions.py"
            reports.append("\n  ".join([
                f"{model}/README.md describes functions that changed since its last review:", *problems,
                f"Read `{tool} --diff {model.name}` against the model. If a rule changed, change",
                f"the model and README and run {model}/check.sh. Then run `{tool} --renew {model.name}`",
                "in the same pull request, and say there why the model holds.",
            ]))
            if args.warn:
                message = reports[-1].replace("%", "%25").replace("\n", "%0A")
                print(f"::warning file={problems[0].partition(':')[0]},title=Formal model {model.name}::{message}")
    report = "\n".join(reports) or f"{len(lists)} models: no listed function changed"
    print(report)
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a", encoding="utf-8") as file:
            file.write(f"### Functions that formal models describe\n\n```text\n{report}\n```\n")
    return int(bool(reports) and not args.warn)


if __name__ == "__main__":
    sys.exit(main())
