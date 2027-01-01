#!/usr/bin/env python3
"""Reflow extracted CHANGELOG release notes for the GitHub release body.

`CHANGELOG.md` is hard-wrapped (~72-80 columns) on purpose: it keeps review
quality high and diffs small (one logical edit is not a whole-paragraph
rewrite). GitHub renders release-note bodies with comment-style Markdown,
where a single newline becomes a hard line break (``<br>``) — so the
hard-wrapped text stacks raggedly on the release page ("cramming"), even
though the same file reads cleanly in-tree.

This script un-hard-wraps each paragraph / list item into a single line so
GitHub soft-wraps it cleanly on the release page, while conservatively
preserving everything that carries meaning across line breaks:

  - blank lines (paragraph / section separators), verbatim;
  - ATX headings (``#`` .. ``######``), verbatim;
  - fenced code blocks (``` ``` ``` / ``~~~``), every line verbatim;
  - table rows (lines starting with ``|``), verbatim;
  - list-item boundaries, including nested bullets (indentation preserved);
  - blockquote paragraphs: consecutive ``> `` lines at the same nesting
    depth join into one line with a single leading marker (inner ``> ``
    stripped); a blank ``>`` line separates quote paragraphs;
  - joining ONLY continuation lines within the same paragraph / list item.

With --version, extract the same section at preflight and publication, and
point links to a heading of the section at the tagged changelog. If
needed, link to one complete category in the tagged changelog instead of
printing it. Never change `CHANGELOG.md`.

Usage:
  python3 scripts/reflow-release-notes.py --version 1.2.3 < CHANGELOG.md > notes.md
  python3 scripts/reflow-release-notes.py --selftest   # check fixtures
"""

from __future__ import annotations

import argparse
import difflib
import pathlib
import re
import sys
from collections.abc import Iterable, Iterator

# A list item: optional indent, a bullet (-, *, +) or ordered marker (1. / 1)),
# then at least one space. Indentation is captured so nested bullets keep it.
LIST_ITEM = re.compile(r"^\s*(?:[-*+]|\d+[.)])\s+\S")
HEADING = re.compile(r"^#{1,6}\s")
TABLE_ROW = re.compile(r"^\s*\|")
FENCE = re.compile(r"^\s*(`{3,}|~{3,})")
# A blockquote prefix: one or more `>` markers, each with an optional space
# (`> `, `>`, `> > `). Nesting depth = number of `>` in the prefix; only
# same-depth lines join, so nested quotes never merge into their parent.
BLOCKQUOTE = re.compile(r"^\s*((?:>\s?)+)")


# GitHub rejects release bodies over 125,000 characters (cli/cli#7705).
# Leave room for a short notice on the release page. Count the Markdown
# sent to GitHub, not UTF-8 bytes, JSON escapes or hard-wrapped input.
BODY_BUDGET = 120_000
SECTION = re.compile(r"^## \[([^\]\n]+)\]")
# A link to a heading of the section, or an inline code span, whose literal
# text is kept (the spans of `assemble-changelog.py`).
ANCHOR_LINK = re.compile(
    r"(?<!\\)(?:\\\\)*(?<!`)(?P<tick>`+)(?!`).*?(?<!`)(?P=tick)(?!`)|\]\(#"
)


def markdown_lines(lines: Iterable[str]) -> Iterator[tuple[str, bool]]:
    """Mark fenced examples so neither release nor category headings split them."""
    token = ""
    for line in lines:
        fence = FENCE.match(line)
        if token:
            if fence and fence[1].startswith(token) and line.strip() == fence[1]:
                token = ""
            yield line, True
        elif fence:
            token = fence[1]
            yield line, True
        else:
            yield line, False


def section_body(changelog: str, name: str) -> str | None:
    """Return the text after the exact version heading, up to the next release."""
    start = None
    offset = 0
    lines = (match[0] for match in re.finditer(r"[^\n]*\n|[^\n]+$", changelog))
    for line, fenced in markdown_lines(lines):
        if not fenced and (heading := SECTION.match(line)):
            if start is not None:
                return changelog[start:offset]
            if heading[1] == name:
                start = offset + len(line)
        offset += len(line)
    return None if start is None else changelog[start:]


def release_body(changelog: str, version: str) -> str:
    body = section_body(changelog, version)
    if body is None:
        raise ValueError(f"CHANGELOG.md has no `## [{version}]` heading (no leading `v`)")
    if not body.strip():
        raise ValueError(f"CHANGELOG.md section `## [{version}]` is empty")
    return reflow(body, tag=f"v{version}")


def reflow(text: str, *, tag: str | None = None) -> str:
    """Reflow release-note Markdown per the conservative rules above."""
    lines = text.split("\n")
    out: list[str] = []
    categories: list[int] = []
    buf: str | None = None  # current logical (joined) line being built
    buf_quote_depth = 0  # blockquote nesting depth of `buf` (0 = not a quote)
    changelog_url = f"https://github.com/lance0/rustbgpd/blob/{tag}/CHANGELOG.md"

    def tagged(line: str) -> str:
        """Point links to a heading at the tagged changelog.

        GitHub gives the headings of a release body no anchors. Takes a joined
        line, since a code span can continue over a hard wrap.
        """
        if tag is None:
            return line
        return ANCHOR_LINK.sub(
            lambda m: m.group() if m.group("tick") else f"]({changelog_url}#", line
        )

    def flush() -> None:
        nonlocal buf, buf_quote_depth
        if buf is not None:
            out.append(tagged(buf))
            buf = None
        buf_quote_depth = 0

    for line, fenced in markdown_lines(lines):
        if fenced:
            flush()
            out.append(line)
            continue

        if line.strip() == "":
            flush()
            out.append(line)
            continue

        if HEADING.match(line) or TABLE_ROW.match(line):
            flush()
            # Only real headings count, not examples inside fenced blocks.
            if line.startswith("### "):
                categories.append(len(out))
            out.append(tagged(line))
            continue

        quote = BLOCKQUOTE.match(line)
        if quote:
            depth = quote.group(1).count(">")
            content = line[quote.end() :].strip()
            if not content:
                # A blank `>` line separates blockquote paragraphs; verbatim.
                flush()
                out.append(line.rstrip())
                continue
            if buf is not None and buf_quote_depth == depth:
                # Continuation of the same blockquote paragraph: join with the
                # inner `> ` marker stripped.
                buf = f"{buf} {content}"
            else:
                flush()
                buf = line.rstrip()
                buf_quote_depth = depth
            continue

        if LIST_ITEM.match(line):
            # New list item (including a nested bullet) starts a fresh logical
            # line; keep its original indentation + marker.
            flush()
            buf = line.rstrip()
            continue

        # Continuation line: join into the current paragraph / list item.
        if buf is None:
            buf = line.rstrip()
        else:
            buf = f"{buf} {line.strip()}"

    flush()
    body = "\n".join(out)
    if tag is None or len(body) <= BODY_BUDGET:
        return body

    # Keep every other category intact, including any new ones. Replace
    # at most one section, never a prefix of a bullet or a list.
    categories.append(len(out))
    candidates = []
    for start, end in zip(categories, categories[1:]):
        if out[start].rstrip() in {"### Fixed", "### Documentation"}:
            size = sum(len(out[i]) + 1 for i in range(start + 1, end))
            candidates.append((size, start, end))
    if candidates:
        _, start, end = max(candidates)
        name = out[start][4:].strip()
        url = f"{changelog_url}#{name.lower()}"
        link = f"[Read the full {name} section in the {tag} changelog]({url})."
        out[start + 1 : end] = ["", link, ""]
        print(f"{tag}: {len(body):,} characters; linking to {name} at {url}", file=sys.stderr)
        body = "\n".join(out)
    if len(body) > BODY_BUDGET:
        raise ValueError(
            f"CHANGELOG.md: {tag} release body still has {len(body):,} characters "
            f"(budget {BODY_BUDGET:,}); shorten the notes before tagging"
        )
    return body


def _selftest() -> int:
    fixtures = pathlib.Path(__file__).parent / "fixtures" / "release-notes"
    inputs = sorted(fixtures.glob("*.in.md"))
    if not inputs:
        print(f"selftest: no fixtures found under {fixtures}", file=sys.stderr)
        return 1
    failures = 0
    for src in inputs:
        expected_path = src.with_name(src.name[: -len(".in.md")] + ".expected.md")
        got = reflow(src.read_text())
        want = expected_path.read_text()
        if got != want:
            failures += 1
            print(f"selftest: MISMATCH for {src.name}", file=sys.stderr)
            diff = difflib.unified_diff(
                want.splitlines(keepends=True),
                got.splitlines(keepends=True),
                fromfile=f"{expected_path.name} (expected)",
                tofile=f"{src.name} (reflowed)",
            )
            sys.stderr.writelines(diff)
        else:
            print(f"selftest: ok {src.name}")
    return 1 if failures else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--selftest", action="store_true")
    parser.add_argument("--version", help="extract this version (without v) from CHANGELOG.md")
    args = parser.parse_args()
    if args.selftest:
        return _selftest()
    text = sys.stdin.read()
    try:
        sys.stdout.write(reflow(text) if args.version is None else release_body(text, args.version))
    except ValueError as error:
        print(error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
