#!/usr/bin/env python3
"""Derive crates.io-backed semver-check inputs from Cargo metadata."""

from __future__ import annotations

import http.client
import json
import re
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Callable


CRATES_IO_INDEX = "https://index.crates.io"
USER_AGENT = "rustbgpd-semver-contract/1.0 (https://github.com/lance0/rustbgpd)"
FIRST_PUBLISH = {("rustbgpd-rpki", "0.1.0")}
SUPPORT_PATHS = (
    ".github/workflows/semver-checks.yml",
    "scripts/check_semver_publishable_crates.py",
    "scripts/test_check_semver_publishable_crates.py",
)
NORMAL_VERSION = re.compile(r"^\d+\.\d+\.\d+(?:\+[0-9A-Za-z.-]+)?$")


class ContractError(RuntimeError):
    """The semver workflow cannot establish a fail-closed package set."""


class RegistryState(Enum):
    ABSENT = "absent"
    NORMAL_RELEASE = "normal-release"
    CLAIMED_WITHOUT_NORMAL_RELEASE = "claimed-without-normal-release"


@dataclass(frozen=True)
class Package:
    name: str
    version: str
    directory: str


def _index_prefix(name: str) -> str:
    return "1" if len(name) == 1 else "2" if len(name) == 2 else f"3/{name[0]}" if len(name) == 3 else f"{name[:2]}/{name[2:4]}"


def _normal_release(entries: list[object], name: str) -> bool:
    normal = False
    for line_number, entry in enumerate(entries, 1):
        if not isinstance(entry, dict):
            raise ContractError(
                f"crates.io sparse index entry {line_number} for {name} is not an object"
            )
        if entry.get("name") != name:
            raise ContractError(
                f"crates.io sparse index name mismatch for {name}: "
                f"got {entry.get('name')!r}"
            )
        vers = entry.get("vers")
        if not isinstance(vers, str) or not vers:
            raise ContractError(
                f"crates.io sparse index entry {line_number} for {name} has "
                f"a missing or non-string vers"
            )
        yanked = entry.get("yanked")
        if not isinstance(yanked, bool):
            raise ContractError(
                f"crates.io sparse index entry {line_number} for {name} has "
                f"a missing or non-boolean yanked"
            )
        if yanked is False and NORMAL_VERSION.fullmatch(vers):
            normal = True
    return normal


def registry_state(name: str) -> RegistryState:
    index_name = name.lower()
    request = urllib.request.Request(
        f"{CRATES_IO_INDEX}/{_index_prefix(index_name)}/{index_name}",
        headers={"Accept": "application/json", "User-Agent": USER_AGENT},
    )
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            if response.status != 200:
                raise ContractError(
                    f"crates.io sparse index returned HTTP {response.status} for {name}"
                )
            try:
                body = response.read().decode("utf-8")
            except UnicodeDecodeError as error:
                raise ContractError(
                    f"invalid UTF-8 in crates.io sparse index for {name}"
                ) from error
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return RegistryState.ABSENT
        raise ContractError(
            f"crates.io sparse index returned HTTP {error.code} for {name}"
        ) from error
    except (urllib.error.URLError, OSError, http.client.HTTPException) as error:
        reason = getattr(error, "reason", error)
        raise ContractError(
            f"cannot query crates.io sparse index for {name}: {reason}"
        ) from error

    lines = [line for line in body.splitlines() if line.strip()]
    if not lines:
        raise ContractError(f"crates.io sparse index is empty for {name}")
    entries: list[object] = []
    for line_number, line in enumerate(lines, 1):
        try:
            entries.append(json.loads(line))
        except json.JSONDecodeError as error:
            raise ContractError(
                f"invalid JSON on line {line_number} of the crates.io sparse "
                f"index for {name}"
            ) from error
    if _normal_release(entries, name):
        return RegistryState.NORMAL_RELEASE
    return RegistryState.CLAIMED_WITHOUT_NORMAL_RELEASE


def _publishable(metadata: dict[str, object]) -> list[Package]:
    root = metadata.get("workspace_root")
    packages = metadata.get("packages")
    if not isinstance(root, str) or not isinstance(packages, list):
        raise ContractError("invalid cargo metadata shape")
    root_path = Path(root)
    result = []
    for package in packages:
        if not isinstance(package, dict):
            continue
        # Cargo metadata reports an unrestricted manifest as null and
        # `publish = ["crates-io"]` as that list; both reach crates.io.
        publish = package.get("publish")
        if publish is not None and (
            not isinstance(publish, list) or "crates-io" not in publish
        ):
            continue
        name = package.get("name")
        version = package.get("version")
        manifest = package.get("manifest_path")
        if not all(isinstance(value, str) for value in (name, version, manifest)):
            raise ContractError("publishable package metadata is incomplete")
        try:
            directory = Path(manifest).parent.relative_to(root_path)
        except ValueError as error:
            raise ContractError(
                f"publishable package manifest is outside workspace root: {name}"
            ) from error
        result.append(
            Package(
                name=name,
                version=version,
                directory=str(directory),
            )
        )
    if not result:
        raise ContractError("no publishable crate found; did every manifest disable publish?")
    return sorted(result, key=lambda package: package.name)


def pull_request_paths(workflow: str) -> set[str]:
    """Return `on.pull_request.paths` from block-style workflow YAML.

    Comments are dropped, so a commented-out entry does not count. A flow-style
    or otherwise unrecognised filter yields no entries and fails closed.
    """
    stack: list[tuple[int, str]] = []
    paths = set()
    for raw in workflow.splitlines():
        line = re.sub(r"(^|\s)#.*$", "", raw).rstrip()
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip())
        item = line.lstrip().startswith("- ")
        while stack and (stack[-1][0] > indent or (stack[-1][0] == indent and not item)):
            stack.pop()
        if item:
            if [key for _, key in stack] == ["on", "pull_request", "paths"]:
                paths.add(line.lstrip()[2:].strip().strip("\"'"))
        elif key := re.match(r"\s*([\w-]+):(?:\s|$)", line):
            # Only a bare `key:` opens a mapping or sequence. A key with an
            # inline value (block scalar, flow value) shadows what follows.
            stack.append((indent, key.group(1) if line.endswith(":") else ""))
    return paths


def derive(
    metadata: dict[str, object],
    workflow: str,
    probe: Callable[[str], RegistryState] = registry_state,
) -> tuple[list[Package], list[Package]]:
    publishable = _publishable(metadata)
    required_paths = tuple(package.directory for package in publishable) + SUPPORT_PATHS
    filter_paths = pull_request_paths(workflow)
    missing_paths = [
        path for path in required_paths
        if f"{path}/**" not in filter_paths and path not in filter_paths
    ]
    if missing_paths:
        raise ContractError(
            f"semver pull_request paths filter is missing: {missing_paths}"
        )

    checked = []
    first_publish = []
    for package in publishable:
        state = probe(package.name)
        if state is RegistryState.NORMAL_RELEASE:
            checked.append(package)
        elif (
            state is RegistryState.ABSENT
            and (package.name, package.version) in FIRST_PUBLISH
        ):
            first_publish.append(package)
        elif state is RegistryState.ABSENT:
            raise ContractError(
                f"unpublished crate is not an approved first publish: "
                f"{package.name}@{package.version}"
            )
        else:
            raise ContractError(
                f"crate name is claimed without a normal semver baseline: {package.name}"
            )
    if not checked:
        raise ContractError("no crates.io-published crate remains for semver checking")
    return checked, first_publish


def main() -> int:
    if len(sys.argv) != 3:
        raise SystemExit(
            f"usage: {Path(sys.argv[0]).name} METADATA_JSON SEMVER_WORKFLOW"
        )
    try:
        metadata = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
        workflow = Path(sys.argv[2]).read_text(encoding="utf-8")
        checked, first_publish = derive(metadata, workflow)
    except (OSError, json.JSONDecodeError, ContractError) as error:
        print(error, file=sys.stderr)
        return 1

    print(
        "checked:",
        ", ".join(f"{p.name}@{p.version}" for p in checked),
        file=sys.stderr,
    )
    if first_publish:
        print(
            "first publish (no public semver baseline yet):",
            ", ".join(f"{p.name}@{p.version}" for p in first_publish),
            file=sys.stderr,
        )
    print("packages=" + ",".join(package.name for package in checked))
    print("first_publish=" + ",".join(package.name for package in first_publish))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
