#!/usr/bin/env python3
"""Run locally the checks that otherwise first fail on a release commit.

Hosted CI is where a release commit usually meets these for the first time,
some of them only after the tag is pushed:

  - the metric release-note contract (`public-docs-contract.yml`);
  - each publishable crate: its `CHANGELOG.md` must open with the manifest
    version; every dependency snippet in a crate README or the embedding
    guide, and the required root workspace pin, must name the manifest
    version of the crate it depends on;
    and on a release commit the heading must be dated and the crate README
    must no longer call the version prepared; a release candidate defers those
    two checks because the library crates are published with the stable release;
  - the changelog fragments under `changelog.d/`, which must assemble cleanly
    and, on a release commit, must already have been assembled into the root
    `CHANGELOG.md` by `scripts/assemble-changelog.py`;
  - on a release commit, the root `CHANGELOG.md` section that `release.yml`
    extracts for the workspace version.

The mode is `release` when the root `[Unreleased]` section is empty (it was
rolled into a version section) and no fragment is pending, and `staging`
otherwise; `--mode` overrides the detection. Release-only checks are reported
as skipped in staging mode, never relaxed. `--heavy` adds the advisory audit, the release build, and the
multi-package publish dry-run.
"""

from __future__ import annotations

import argparse
import importlib.util
import re
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ASSEMBLER_SPEC = importlib.util.spec_from_file_location(
    "assemble_changelog", Path(__file__).with_name("assemble-changelog.py")
)
ASSEMBLER = importlib.util.module_from_spec(ASSEMBLER_SPEC)
ASSEMBLER_SPEC.loader.exec_module(ASSEMBLER)
# Staging prose for a not-yet-published version has used many phrasings
# ("prepared in this checkout", "the source tree prepares", "the prepared
# 0.22.0 release"); every one carries a form of "prepare", and released crate
# READMEs use none.
PREPARED_WORDING = re.compile(r"\bprepar\w*", re.IGNORECASE)
SECTION = re.compile(r"(?m)^## \[[^\]\n]+\][^\n]*$")
DATE = re.compile(r"\b\d{4}-\d{2}-\d{2}\b")
EMBEDDING = "docs/reference/embedding.md"
# A Cargo dependency line: `name = "1.2.3"` or `name = { version = "1.2.3", ... }`.
DEPENDENCY = re.compile(
    r'(?m)^([A-Za-z0-9_-]+)[ \t]*=[ \t]*'
    r'(?:"([^"\n]*)"|\{[^}\n]*\bversion[ \t]*=[ \t]*"([^"\n]*)")'
)
# Each versioned dependency line, by crate directory, that a section must keep;
# a deleted line would otherwise leave nothing to compare. Entries naming a
# crate that is not publishable are skipped.
REQUIRED_SNIPPETS = {
    "crates/wire/README.md": {"## Usage": ("wire",)},
    "crates/rpki/README.md": {"## Usage": ("rpki", "wire")},
    EMBEDDING: {"### 3.1 ": ("wire",), "### 3.3 ": ("wire", "fsm"), "### 3.4 ": ("rpki", "wire")},
}
SECTION_END = re.compile(r"(?m)^#{2,3} ")


class PreflightError(Exception):
    """The tree cannot be inspected, as opposed to failing a check."""


def read(root: Path, relative: str) -> str:
    try:
        return (root / relative).read_text(encoding="utf-8")
    except OSError as error:
        raise PreflightError(f"cannot read {relative}: {error.strerror}") from error


def section_body(changelog: str, name: str) -> str | None:
    """Return the body under `## [name]`, as `release.yml` extracts it."""
    heading = re.search(rf"(?m)^## \[{re.escape(name)}\][^\n]*$", changelog)
    if heading is None:
        return None
    rest = changelog[heading.end() :]
    following = SECTION.search(rest)
    return rest if following is None else rest[: following.start()]


def pending_fragments(root: Path) -> list[str]:
    """Return the file names under `changelog.d/` other than its README, unparsed."""
    directory = root / ASSEMBLER.FRAGMENT_DIR
    if not directory.is_dir():
        return []
    return sorted(path.name for path in directory.iterdir() if path.name != ASSEMBLER.README)


def detect_mode(root: Path) -> str:
    unreleased = (section_body(read(root, "CHANGELOG.md"), "Unreleased") or "").strip()
    return "staging" if unreleased or pending_fragments(root) else "release"


def workspace_version(root: Path) -> str:
    try:
        return tomllib.loads(read(root, "Cargo.toml"))["workspace"]["package"]["version"]
    except (KeyError, TypeError, tomllib.TOMLDecodeError) as error:
        raise PreflightError("cannot read [workspace.package] version") from error


def publishable_crates(root: Path) -> dict[str, tuple[str, str]]:
    """Map crate directory name to (package name, version), as semver-checks derives it."""
    crates = {}
    for manifest in sorted(root.glob("crates/*/Cargo.toml")):
        try:
            package = tomllib.loads(manifest.read_text(encoding="utf-8"))["package"]
            if "publish" not in package:
                crates[manifest.parent.name] = (package["name"], package["version"])
        except (OSError, KeyError, TypeError, tomllib.TOMLDecodeError) as error:
            raise PreflightError(f"cannot read {manifest.relative_to(root)}") from error
    if not crates:
        raise PreflightError("no publishable crate found under crates/")
    return crates


def command_errors(root: Path, argv: list[str]) -> list[str]:
    result = subprocess.run(argv, cwd=root, check=False)
    shown = " ".join(argv[1:] if argv[0] == sys.executable else argv)
    return [] if result.returncode == 0 else [f"`{shown}` exited {result.returncode}"]


def metric_release_note_errors(root: Path) -> list[str]:
    return command_errors(
        root, [sys.executable, "-m", "unittest", "scripts/test_check_metric_release_notes.py"]
    ) + command_errors(root, [sys.executable, "scripts/check_metric_release_notes.py"])


def crate_heading_errors(root: Path, crates: dict[str, tuple[str, str]]) -> list[str]:
    errors = []
    for crate, (_, version) in crates.items():
        heading = top_heading(root, crate)
        if not re.match(rf"## \[?{re.escape(version)}\]?(?:\s|$)", heading):
            errors.append(
                f"crates/{crate}/CHANGELOG.md opens with {heading!r}, not the "
                f"manifest version {version}"
            )
    return errors


def top_heading(root: Path, crate: str) -> str:
    changelog = read(root, f"crates/{crate}/CHANGELOG.md")
    return next((line for line in changelog.splitlines() if line.startswith("## ")), "")


def version_copy_errors(root: Path, crates: dict[str, tuple[str, str]]) -> list[str]:
    """Each crate README is packaged with its crate and is the crates.io landing
    page, so every dependency snippet in it must name the manifest version of
    the publishable crate it depends on. The embedding guide's examples are a
    coordinated set, and every publishable crate needs a root workspace pin;
    both must name the manifest versions too. The sections in
    `REQUIRED_SNIPPETS` must keep their dependency lines."""
    versions = dict(crates.values())
    errors = []
    for relative in [*(f"crates/{crate}/README.md" for crate in crates), EMBEDDING]:
        for match in DEPENDENCY.finditer(read(root, relative)):
            name, version = match[1], match[2] if match[2] is not None else match[3]
            if name in versions and version != versions[name]:
                errors.append(
                    f"{relative} names {name} {version!r}, not the manifest "
                    f"version {versions[name]}"
                )
    for relative, sections in REQUIRED_SNIPPETS.items():
        for heading, required in sections.items():
            if not set(required) <= set(crates):
                continue
            text = read(root, relative)
            start = re.search(rf"(?m)^{re.escape(heading)}.*$", text)
            if start is None:
                errors.append(f"{relative} has no `{heading.strip()}` section")
                continue
            end = SECTION_END.search(text, start.end())
            body = text[start.end() : end.start() if end else len(text)]
            named = {match[1] for match in DEPENDENCY.finditer(body)}
            for crate in required:
                if crates[crate][0] not in named:
                    errors.append(
                        f"{relative} `{heading.strip()}` has no versioned "
                        f"{crates[crate][0]} dependency line"
                    )
    try:
        manifest = tomllib.loads(read(root, "Cargo.toml"))
    except tomllib.TOMLDecodeError as error:
        raise PreflightError("cannot parse Cargo.toml") from error
    pins = manifest.get("workspace", {}).get("dependencies", {})
    for name, version in versions.items():
        pin = pins.get(name)
        # Cargo accepts both `name = "1.2.3"` and `name = { version = "1.2.3", ... }`.
        pinned = pin.get("version") if isinstance(pin, dict) else pin
        if pinned != version:
            errors.append(
                f"Cargo.toml workspace pin for {name} is {pinned!r}, "
                f"not the manifest version {version}"
            )
    return errors


def crate_release_errors(root: Path, crates: dict[str, tuple[str, str]]) -> list[str]:
    # Library crates are published with the stable release, not with a
    # candidate, so their dated headings and released README wording are
    # checked once the workspace version has no prerelease part.
    if "-" in workspace_version(root):
        return []
    errors = []
    for crate in crates:
        heading = top_heading(root, crate)
        if "unreleased" in heading.casefold() or not DATE.search(heading):
            errors.append(
                f"crates/{crate}/CHANGELOG.md heading {heading!r} needs the release "
                "date in place of `Unreleased`"
            )
        readme = " ".join(read(root, f"crates/{crate}/README.md").split())
        for match in PREPARED_WORDING.finditer(readme):
            context = readme[max(0, match.start() - 40) : match.end() + 40]
            errors.append(
                f"crates/{crate}/README.md still says {context!r}; it is the "
                "crates.io landing page for the version about to publish"
            )
    return errors


def fragment_errors(root: Path, release: bool) -> list[str]:
    """Fragments must assemble; on a release commit they must already be consumed."""
    try:
        ASSEMBLER.run(root, check=True)
    except (OSError, ValueError) as error:
        return [str(error)]
    pending = pending_fragments(root)
    if release and pending:
        return [
            f"changelog.d/ still holds {', '.join(pending)}; run "
            "`python3 scripts/assemble-changelog.py` before rolling the changelog"
        ]
    return []


def root_changelog_errors(root: Path) -> list[str]:
    version = workspace_version(root)
    body = section_body(read(root, "CHANGELOG.md"), version)
    if body is None:
        return [
            f"CHANGELOG.md has no `## [{version}]` heading (no leading `v`); "
            "release.yml fails closed after the tag is pushed"
        ]
    return [] if body.strip() else [f"CHANGELOG.md section `## [{version}]` is empty"]


def heavy_commands(crates: dict[str, tuple[str, str]]) -> list[list[str]]:
    lock = ["bash", "scripts/build-lock.sh"]
    # The build is release.yml's per-package set, for the host target only.
    # `--workspace` would unify bench-internals into the daemon binary.
    build = "cargo build --locked -p rustbgpd -p rustbgpctl -p rs-config-render -p birdwatcher-adapter --release --features rustbgpd/jemalloc"
    # Dry-run every publishable crate together, so a dependent resolves a wire
    # version that is not registry-visible yet. A dry run only warns about a
    # version that is already on the registry.
    packages = [arg for name, _ in crates.values() for arg in ("-p", name)]
    return [
        ["cargo", "audit"],
        [*lock, *build.split()],
        [*lock, "cargo", "publish", "--locked", "--dry-run", "--all-features", *packages],
    ]


def preflight(
    root: Path, mode: str, heavy: bool
) -> tuple[str, list[tuple[str, str, list[str]]]]:
    """Return the resolved mode and one (status, check, errors) row per check."""
    if mode == "auto":
        mode = detect_mode(root)
    release = mode == "release"
    crates = publishable_crates(root)
    named = ", ".join(f"{crate} {meta[1]}" for crate, meta in crates.items())
    checks = [
        ("metric release notes", True, lambda: metric_release_note_errors(root)),
        (
            f"changelog fragments ({len(pending_fragments(root))} pending)",
            True,
            lambda: fragment_errors(root, release),
        ),
        (
            f"crate changelog headings ({named})",
            True,
            lambda: crate_heading_errors(root, crates),
        ),
        (
            "crate README and embedding snippets and workspace pins name manifest versions",
            True,
            lambda: version_copy_errors(root, crates),
        ),
        (
            f"crate changelog dates and README wording ({named})",
            release,
            lambda: crate_release_errors(root, crates),
        ),
        (
            f"root CHANGELOG section for workspace {workspace_version(root)}",
            release,
            lambda: root_changelog_errors(root),
        ),
    ]
    rows = []
    for name, enabled, check in checks:
        errors = check() if enabled else []
        status = "FAIL" if errors else "ok" if enabled else "skipped [release-only]"
        rows.append((status, name, errors))
    for command in heavy_commands(crates):
        name = " ".join(command[2:] if command[0] == "bash" else command)
        errors = command_errors(root, command) if heavy else []
        rows.append(("FAIL" if errors else "ok" if heavy else "skipped [--heavy]", name, errors))
    return mode, rows


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--mode", choices=("auto", "staging", "release"), default="auto")
    parser.add_argument("--heavy", action="store_true", help="also audit, build, and dry-run")
    parser.add_argument("--root", type=Path, default=ROOT, help=argparse.SUPPRESS)
    args = parser.parse_args()
    try:
        mode, rows = preflight(args.root, args.mode, args.heavy)
    except PreflightError as error:
        print(f"release preflight: {error}", file=sys.stderr)
        return 1
    print(f"release preflight: mode={mode}" + (" (detected)" if args.mode == "auto" else ""))
    for status, name, errors in rows:
        print(f"  {status}: {name}", flush=True)
        for error in errors:
            print(f"      {error}", file=sys.stderr)
    failed = sum(status == "FAIL" for status, _, _ in rows)
    skipped = sum(status.startswith("skipped [release") for status, _, _ in rows)
    if skipped:
        print(
            f"release preflight: {skipped} release-only checks skipped; "
            "use --mode release on the release commit"
        )
    print(f"release preflight: {'FAILED' if failed else 'passed'}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
