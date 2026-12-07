#!/usr/bin/env python3
"""Fail closed when CI drifts from the failure classes its lab workflows guard.

Each rule has a mutation test in test_check_ci_image_primer_contract.py that
goes red when the rule is removed or weakened.

1. Verified downloads. Every archive digest remaining in the CI surfaces is
   declared in the canonical .github/pinned-archives.sha256. A workflow or
   action step that fetches verifies a SHA-256 in the same
   step; an installer script verifies what it fetches; nothing pipes network
   bytes into tar or a shell. A lab Dockerfile fetches only when its staged
   archive is absent and verifies before it extracts, and a lab job stages the
   same archive version before building that Dockerfile. Lab workflows never
   take bytes from the artifact service.
2. Build inputs. Every external `uses:` is a full commit SHA with a version
   comment, and external Dockerfile bases and workflow containers use digests.
3. Permissions. Token scopes stay read-only apart from reviewed per-job grants, and no
   workflow runs on pull_request_target.
4. Lab wiring. Every lab job needs prime_dev_image, and each run-interop-test
   call's topology and script belong to its label and to the job's name. A
   lab job named for several scenarios runs each of them after an earlier
   failure, checks each teardown before the next deploys, and ends with a report
   naming exactly its scenarios.
5. Aggregate result. Each lab workflow's `check` job runs always() and needs,
   and expects at run time, every other job in the workflow.
6. Classifier checkout. Each lab workflow's `classify_changes` job keeps its
   one-minute cap, checks out shallow (no `fetch-depth` override, which could
   restore full history), and runs the classifier that fetches a pull
   request's complete merge base itself.

Rosters are derived from the workflows, so a lab job that follows the existing
pattern needs no edit here.
"""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path

LAB_WORKFLOWS = ("interop.yml", "kernel-dataplane.yml")
# A multi-scenario job (named `m36_m37_...`) keeps running after a failed
# scenario. Its run and teardown steps carry exactly this guard, naming the
# workflow's last host-setup step: an added `success()` or `failure()` term
# would bring back stop-at-first-failure.
BUNDLE_SETUP_STEP = {"interop.yml": "dev_image", "kernel-dataplane.yml": "dataplane"}
BUNDLE_GUARD = "${{{{ !cancelled() && steps.{}.outcome == 'success' }}}}"
MANIFEST = ".github/pinned-archives.sha256"
# Keep the reviewed action names separate from their pins so Dependabot can
# update a commit and its version comment together.
ACTIONS = frozenset(
    {
        "actions/cache", "actions/cache/restore", "actions/cache/save",
        "actions/checkout", "actions/download-artifact", "actions/upload-artifact",
        "docker/build-push-action", "docker/login-action", "docker/metadata-action",
        "docker/setup-buildx-action", "dtolnay/rust-toolchain",
        "EmbarkStudios/cargo-deny-action", "rustsec/audit-check", "Swatinem/rust-cache",
        "google/clusterfuzzlite/actions/build_fuzzers",
        "google/clusterfuzzlite/actions/run_fuzzers", "lycheeverse/lychee-action",
        "obi1kenobi/cargo-semver-checks-action", "softprops/action-gh-release",
    }
)
COMMIT_REF = re.compile(r"[^@\s]+@[0-9a-f]{40}$")
VERSION_TAG = re.compile(r"v\d+(?:\.\d+){0,2}$")
IMAGE_DIGEST = re.compile(r"[^@\s]+@sha256:[0-9a-f]{64}$")
# Reviewed write grants, keyed by (workflow, job); everything else is read-only.
WRITE_GRANTS = {
    # rustsec/audit-check posts its findings as a check-run.
    ("audit.yml", "audit"): {"checks"},
    # Each platform build pushes its image to GHCR by digest.
    ("container.yml", "build"): {"packages"},
    # The multi-platform manifest list and its tags are pushed to GHCR.
    ("container.yml", "publish-manifest"): {"packages"},
    # softprops/action-gh-release creates the tagged GitHub release.
    ("release.yml", "release"): {"contents"},
}

# A digest right after `sha256:` is an image or manifest reference, not an
# archive checksum; an all-zero digest is a self-test's deliberate mismatch.
DIGEST = re.compile(r"(?<![0-9a-f])(?<!sha256:)(?!0{64})[0-9a-f]{64}(?![0-9a-f])")
FETCH = re.compile(r"(?:^|[;&|(!]|\bthen|\bdo|\bif|\bRUN)\s*(?:sudo\s+)?(?:curl|wget)\s|^ADD\s+https?://", re.M)
STREAM = re.compile(r"\b(?:curl|wget)\b[^\n]*\|\s*(?:sudo\s+)?(?:tar|sh|bash)\b")
VERIFY = re.compile(r"sha256sum\s+(?:--check|-c)\b")
EXTRACT = re.compile(r"\btar\s+(?:-\w*x\w*f|--extract\b.*?--file)\s+\"?([^\s\";]+)")
CHECKED = re.compile(r"[^;|&]*\|\s*sha256sum\s+(?:--check|-c)\b")
LAB_CALL = re.compile(
    r"(?ms)^        uses: \./\.github/actions/run-interop-test\n(.*?)(?=^      - |\Z)"
)
LAB_CALL_INPUT = re.compile(r"(?m)^          (label|topology|script): (.+)$")
LOCAL_ACTION = re.compile(r"uses:\s*\./(\.github/actions/[\w-]+)")
SCRIPT = re.compile(r"\.github/scripts/install-[\w-]+\.sh")
DOCKERFILE = re.compile(r"(?:-f\s+|file:\s+)(\S*Dockerfile[\w.-]*)")


def _jobs(text: str) -> dict[str, str]:
    body = text.split("\njobs:\n", 1)[1] if "\njobs:\n" in text else ""
    matches = list(re.finditer(r"(?m)^  ([\w-]+):\n", body))
    return {
        m.group(1): body[
            m.end() : matches[i + 1].start() if i + 1 < len(matches) else len(body)
        ]
        for i, m in enumerate(matches)
    }


def _yaml_code_and_comment(line: str) -> tuple[str, str]:
    """Split comments outside quoted scalars, including escaped quote characters."""
    single_quoted = double_quoted = escaped = False
    for index, character in enumerate(line):
        if escaped:
            escaped = False
        elif character == "\\" and double_quoted:
            escaped = True
        elif character == '"' and not single_quoted:
            if double_quoted or not line[:index].strip() or line[:index].rstrip().endswith((":", "{", "[", ",", "-")):
                double_quoted = not double_quoted
        elif character == "'" and not double_quoted:
            if single_quoted and line[index + 1:index + 2] == "'":
                escaped = True
            elif single_quoted or not line[:index].strip() or line[:index].rstrip().endswith((":", "{", "[", ",", "-")):
                single_quoted = not single_quoted
        elif character == "#" and not single_quoted and not double_quoted:
            if index == 0 or line[index - 1].isspace():
                return line[:index], line[index + 1:]
    return line, ""


def _check_action_refs(relative: str, text: str, errors: list[str]) -> None:
    for line in text.splitlines():
        code, comment = _yaml_code_and_comment(line)
        # Match block and flow mapping keys, including quoted keys and values.
        for match in re.finditer(
            r'''(?:^|[,{])[ \t]*(?:-[ \t]+)?(?:uses|"uses"|'uses')[ \t]*:[ \t]*("[^"]*"|'[^']*'|[^\s,}#]*)''',
            code,
        ):
            ref = match[1].strip("\"'")
            if ref.startswith("./"):
                continue
            if not COMMIT_REF.fullmatch(ref):
                errors.append(f"{relative}: action ref is not pinned to a full commit SHA: {ref}")
            elif ref.split("@", 1)[0] not in ACTIONS:
                errors.append(f"{relative}: action is not in the reviewed set: {ref}")
            if not comment.split() or not VERSION_TAG.fullmatch(comment.split()[0]):
                errors.append(f"{relative}: action ref needs a trailing version tag comment: {ref}")


def _check_image_ref(relative: str, ref: str, errors: list[str]) -> None:
    if not IMAGE_DIGEST.fullmatch(ref):
        errors.append(f"{relative}: external image is not pinned to a SHA-256 digest: {ref}")


def _check_base_images(relative: str, text: str, errors: list[str]) -> None:
    stages: set[str] = set()
    arguments: dict[str, str] = {}
    before_from = True
    for line in text.replace("\\\n", " ").splitlines():
        line = line.strip()
        frontend = re.fullmatch(r"#\s*syntax\s*=\s*(\S+)", line)
        if frontend:
            _check_image_ref(relative, frontend[1], errors)
        argument = re.fullmatch(r"ARG\s+(\w+)=(\S+)", line, re.I)
        if argument and before_from:
            arguments[argument[1]] = argument[2]
        source = re.fullmatch(r"FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?", line, re.I)
        if not source:
            if re.match(r"FROM\b", line, re.I):
                errors.append(f"{relative}: cannot parse Dockerfile base: {line}")
            continue
        before_from = False
        ref = re.sub(r"\$\{(\w+)\}|\$(\w+)", lambda m: arguments.get(m[1] or m[2], m[0]), source[1])
        local_build = (
            relative == "tests/interop/m126-fastnetmon-rtbh/Dockerfile"
            and ref == "rustbgpd:dev"
        )
        # This lab extends the image built from the checked-out source.
        if ref.lower() not in stages | {"scratch"} and not local_build:
            _check_image_ref(relative, ref, errors)
        if source[2]:
            stages.add(source[2].lower())


def _check_build_inputs(root: Path, errors: list[str]) -> None:
    for path in sorted((root / ".github").rglob("*.y*ml")):
        relative = path.relative_to(root).as_posix()
        text = path.read_text()
        _check_action_refs(relative, text, errors)
        # Scalar job containers and object-form container/service images.
        lines = [_yaml_code_and_comment(line)[0] for line in text.splitlines()]
        for number, code in enumerate(lines):
            for match in re.finditer(
                r'''(?:^|[,{])[ \t]*(container|image|"container"|"image"|'container'|'image')[ \t]*:[ \t]*("[^"]*"|'[^']*'|[^{}\s,#]*)''',
                code,
            ):
                ref = match[2].strip("\"'")
                if ref:
                    _check_image_ref(relative, ref, errors)
                    continue
                if match[1].strip("\"'") == "container":
                    if code[match.end():].lstrip().startswith("{"):
                        continue
                    following = next((line for line in lines[number + 1:] if line.strip()), "")
                    indent = len(code) - len(code.lstrip())
                    if len(following) - len(following.lstrip()) > indent and re.match(
                        r'''(?:[\w-]+|"[^"]+"|'[^']+')[ \t]*:(?:[ \t]|$)|\{''',
                        following.lstrip(),
                    ):
                        continue
                errors.append(f"{relative}: external image must use a same-line digest reference")
    for directory, dirs, files in os.walk(root):
        dirs[:] = [name for name in dirs if name not in {".git", ".claude", "target", "node_modules", ".venv"}]
        for name in files:
            if name == "Dockerfile" or name.startswith("Dockerfile.") and not name.endswith(".dockerignore"):
                path = Path(directory) / name
                _check_base_images(path.relative_to(root).as_posix(), path.read_text(), errors)


def _list_needs(block: str) -> list[str]:
    flow = re.search(r"(?ms)^    needs: \[(.*?)\]\n", block)
    if flow:
        return [value.strip() for value in flow.group(1).split(",") if value.strip()]
    scalar = re.search(r"(?m)^    needs: ([\w-]+)$", block)
    if scalar:
        return [scalar.group(1)]
    match = re.search(r"(?m)^    needs:\n((?:      - [\w-]+\n)+)", block)
    return re.findall(r"(?m)^      - ([\w-]+)$", match.group(1)) if match else []


def _expected_jobs(block: str) -> list[str]:
    match = re.search(r"(?ms)^      EXPECTED_JOBS: >-\n(.*?)^    steps:\n", block)
    return match.group(1).split() if match else []


def _run_blocks(text: str):
    """Yield (line number, body) of every `run:` script in a workflow or action."""
    lines = text.splitlines()
    for number, line in enumerate(lines):
        match = re.match(r"( *)(- )?run:(.*)$", line)
        if not match:
            continue
        indent = len(match.group(1)) + len(match.group(2) or "")
        body = [match.group(3)]
        for following in lines[number + 1 :]:
            if following.strip() and len(following) - len(following.lstrip()) <= indent:
                break
            body.append(following)
        yield number + 1, "\n".join(body)


def _lab_token(label: str) -> str:
    """Scenario token of a lab label: ``M37+IP`` -> ``m37``, ``M43 crash-restart`` -> ``m43``."""
    return re.split(r"[ +-]", label, maxsplit=1)[0].lower()


def _check_lab_calls(prefix: str, job_name: str, job: str, errors: list[str]) -> None:
    calls = LAB_CALL.findall(job)
    if not calls:
        errors.append(f"{prefix}: has no run-interop-test call")
        return
    labels: set[str] = set()
    for call in calls:
        inputs = dict(LAB_CALL_INPUT.findall(call))
        missing = [key for key in ("label", "topology", "script") if key not in inputs]
        if missing:
            errors.append(f"{prefix}: run-interop-test call missing {', '.join(missing)}")
            return
        label = inputs["label"]
        # A space starts a descriptive suffix (``M43 crash-restart``); ``+`` and ``-``
        # join scenario variants (``M37+IP`` is the m37-ip job's own identifier).
        labels.add(label.split(" ", 1)[0].replace("+", "-").upper())
        token = _lab_token(label)
        if not inputs["topology"].startswith(f"tests/interop/{token}-"):
            errors.append(f"{prefix}: {label} topology drifted: {inputs['topology']}")
        if not inputs["script"].startswith(f"tests/interop/scripts/test-{token}-"):
            errors.append(f"{prefix}: {label} script drifted: {inputs['script']}")
    for token in job_name.split("_"):
        if token.upper() not in labels:
            errors.append(f"{prefix}: no run-interop-test call labelled {token.upper()}")


def _check_bundle(prefix: str, job: str, setup: str, errors: list[str]) -> None:
    """A bundle runs every scenario, checks each teardown and names every failure."""
    steps = re.split(r"(?m)^      - ", job)
    if not any(re.search(rf"(?m)^        id: {setup}$", step) for step in steps):
        errors.append(f"{prefix}: has no host-setup step with id {setup}")
    expected: list[str] = []
    for index, step in enumerate(steps):
        if not LAB_CALL.search("      - " + step):
            continue
        inputs = dict(LAB_CALL_INPUT.findall(step))
        label = inputs.get("label", "?")
        step_id = re.search(r"(?m)^        id: ([\w-]+)$", step)
        if not step_id:
            errors.append(f"{prefix}: {label} step has no id")
            continue
        teardown = steps[index + 1] if index + 1 < len(steps) else ""
        for kind, body in (("run", step), ("teardown", teardown)):
            guard = re.search(r"(?m)^        if: (.*)$", body)
            if not guard or " ".join(guard.group(1).split()) != BUNDLE_GUARD.format(setup):
                errors.append(f"{prefix}: {label} {kind} step does not run after an earlier failure")
        want = (
            f"        id: {step_id.group(1)}_teardown\n",
            f"        run: .github/scripts/assert-lab-torn-down.sh '{label}' {inputs.get('topology')}\n",
        )
        if not all(line in teardown for line in want):
            errors.append(f"{prefix}: {label} is not followed by its teardown check")
        expected.append(
            f"{label}=${{{{ steps.{step_id.group(1)}.outcome }}}}"
            f"/${{{{ steps.{step_id.group(1)}_teardown.outcome }}}}"
        )
    report = steps[-1]
    results = re.search(r"(?ms)^          RESULTS: >-\n(.*?)^        run: ", report)
    if not (
        report.startswith("name: Report bundled scenario results\n")
        and "        if: ${{ !cancelled() }}\n" in report
        and report.rstrip().endswith("run: .github/scripts/report-bundled-scenarios.sh")
        and results
    ):
        errors.append(f"{prefix}: does not end with its bundled scenario report")
    elif [line.strip() for line in results.group(1).splitlines()] != expected:
        errors.append(f"{prefix}: bundled scenario report does not name exactly its scenarios")
    if "continue-on-error" in job:
        errors.append(f"{prefix}: a bundle step uses continue-on-error")


def _staged_version(step: str, action: str, fallback: str) -> str:
    """Archive version a stage-*-artifact step stages: its input or default."""
    explicit = re.search(r'(?m)^          version: "?([\w.]+)"?$', step)
    if explicit:
        return explicit.group(1)
    default = re.search(r'(?m)^  version:\n(?:    .*\n)*?    default: "?([\w.]+)"?', action)
    return default.group(1) if default and default.group(1) else fallback


def _check_staged_builds(
    prefix: str, job: str, root: Path, dockerfiles: dict[str, str], bird3_version: str,
    errors: list[str]
) -> None:
    """A build of a staged-archive Dockerfile follows a stage of the same version."""
    staged: list[tuple[str, str, str]] = []
    for step in re.split(r"(?m)^      - ", job):
        stage = re.search(r"uses: \./\.github/actions/stage-([\w-]+)-artifact", step)
        if stage:
            action = root / f".github/actions/stage-{stage.group(1)}-artifact/action.yml"
            text = action.read_text() if action.is_file() else ""
            stage_id = re.search(r"(?m)^        id: ([\w-]+)$", step)
            fallback = bird3_version if stage.group(1) == "bird3" else ""
            staged.append((stage.group(1), _staged_version(step, text, fallback),
                           stage_id.group(1) if stage_id else ""))
        for path in DOCKERFILE.findall(step):
            source = dockerfiles.get(path, "")
            archive = re.search(r"(?m)^COPY ([\w-]+)-archive/", source)
            if not archive:
                continue
            arg = re.search(r"--build-arg \w*_VERSION=([\w.]+)", step)
            yaml_arg = re.search(r"(?m)^\s*BIRD_VERSION=([\d.]+)$", step)
            default = re.search(r"(?m)^(?:ARG|ENV) \w*_VERSION=([\w.]+)", source)
            selected = arg or yaml_arg or default
            version = selected.group(1) if selected else "?"
            output = re.search(
                r"(?m)^\s*BIRD_VERSION=\$\{\{ steps\.([\w-]+)\.outputs\.version \}\}$",
                step,
            )
            if output:
                version = next((v for _, v, stage_id in staged if stage_id == output.group(1)), "?")
            if not any(name == archive.group(1) and staged_version == version
                       for name, staged_version, _ in staged):
                errors.append(
                    f"{prefix}: builds {path} without first staging "
                    f"{archive.group(1)} {version}"
                )
            if Path(path).name in {"Dockerfile.bird3", "Dockerfile.bird-v332"}:
                checksum = re.search(
                    r"(?m)^\s*BIRD_SHA256=\$\{\{ steps\.([\w-]+)\.outputs\.sha256 \}\}$",
                    step,
                )
                if not checksum or not any(
                    name == "bird3" and staged_version == version
                    and stage_id == checksum.group(1)
                    for name, staged_version, stage_id in staged
                ):
                    errors.append(f"{prefix}: builds {path} without its staged BIRD checksum")


def _check_dockerfile(path: str, text: str, errors: list[str]) -> None:
    for instruction in text.replace("\\\n", " ").splitlines():
        if not FETCH.search(instruction):
            continue
        checked = [(m.end(), m.group(0)) for m in CHECKED.finditer(instruction)]
        extracts = list(EXTRACT.finditer(instruction))
        if not checked or any(
            not any(
                end < tar.start() and re.search(rf"\s{re.escape(tar.group(1))}(?![\w.])", seg)
                for end, seg in checked
            )
            for tar in extracts
        ):
            errors.append(f"{path}: fetch is not verified by sha256sum before extraction")
        if "[ ! -f" not in instruction:
            errors.append(f"{path}: fetch is not a fallback behind a staged-archive check")
        if STREAM.search(instruction):
            errors.append(f"{path}: streams network bytes into tar or a shell")


def _unverified_fetches(text: str) -> list[str]:
    """Functions holding installer fetches whose destination never reaches a checksum check.

    A fetch inside a download helper counts as verified when every call of the
    helper outside the self-test verifies the path it passed as the destination.
    """
    text = text.replace("\\\n", " ")
    functions = {
        m.group(1): m for m in re.finditer(r"(?ms)^([\w-]+)\(\) [{(]\n(.*?)^[})]$", text)
    }
    verifiers: set[str] = set()  # functions that check a SHA-256, directly or not
    for _ in range(len(functions) + 1):
        verified = re.compile(rf"{VERIFY.pattern}|\b(?:{'|'.join(verifiers) or '$^'})\b")
        verifiers = {n for n, m in functions.items() if verified.search(m.group(2))}

    def checked(destination: str, start: int) -> bool:
        lines = text[start:].splitlines()
        return any(destination in line and verified.search(line) for line in lines)

    unverified = []
    for fetch in FETCH.finditer(text):
        end = text.find("\n", fetch.end())
        destination = re.search(r"(?:--output|\s-[a-zA-Z]*o)\s+(\S+)", text[fetch.start() : end])
        if destination and checked(destination.group(1), end):
            continue
        owner = next((n for n, m in functions.items() if m.start(2) <= fetch.start() < m.end(2)), "")
        self_test = functions.get("self_test")
        calls = [
            call
            for call in re.finditer(rf"\b{re.escape(owner)}((?:\s+\"[^\"]*\")+)", text) if owner
            if not (self_test and self_test.start(2) <= call.start() < self_test.end(2))
        ]
        if not (calls and all(checked(c.group(1).split()[-1], c.end()) for c in calls)):
            unverified.append(owner or "top level")
    return unverified


def _check_permissions(name: str, text: str, errors: list[str]) -> None:
    if not re.search(r"(?m)^permissions:", text):
        errors.append(f"{name}: no top-level permissions block")
    if "pull_request_target" in text:
        errors.append(f"{name}: runs on pull_request_target")
    for match in re.finditer(r"(?m)^( *)permissions:(.*)\n((?:\1  .*\n)*)", text):
        # A job-level block belongs to the last job key above it.
        jobs = re.findall(r"(?m)^  ([\w-]+):", text[: match.start()]) if match.group(1) else []
        allowed = WRITE_GRANTS.get((name, jobs[-1] if jobs else ""), set())
        if "write" in match.group(2):
            errors.append(f"{name}: grants {match.group(2).strip()}")
        for scope, access in re.findall(r"(?m)^ *([\w-]+): *(\w+)", match.group(3)):
            if access == "write" and scope not in allowed:
                errors.append(f"{name}: grants {scope}: write")


def check(root: Path) -> list[str]:
    errors: list[str] = []
    _check_build_inputs(root, errors)
    texts = {
        path.relative_to(root).as_posix(): path.read_text()
        for path in sorted((root / ".github/workflows").glob("*.y*ml"))
    }
    # Every local action and installer script the workflows reach.
    pending = list(texts.values())
    while pending:
        for action in LOCAL_ACTION.findall(pending.pop()):
            relative = f"{action}/action.yml"
            if relative not in texts and (root / relative).is_file():
                texts[relative] = (root / relative).read_text()
                pending.append(texts[relative])
    scripts = {
        relative: (root / relative).read_text()
        for text in list(texts.values())
        for relative in SCRIPT.findall(text)
        if (root / relative).is_file()
    }
    # A build-push step without `file:` builds `<context>/Dockerfile`.
    defaults = [
        str(Path(context.group(1)) / "Dockerfile")
        for text in texts.values()
        for step in re.split(r"(?m)^ *- ", text)
        if "docker/build-push-action@" in step and "file:" not in step
        for context in [re.search(r"context: (\S+)", step)]
        if context
    ]
    dockerfiles = {
        relative: (root / relative).read_text()
        for relative in [*defaults, *(p for t in texts.values() for p in DOCKERFILE.findall(t))]
        if (root / relative).is_file()
    }

    # 1. Verified downloads.
    manifest = {}
    archives: set[str] = set()
    for line in (root / MANIFEST).read_text().splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        match = re.fullmatch(r"([0-9a-f]{64})  ([\w.-]+)", line)
        if not match or match.group(1) in manifest or match.group(2) in archives:
            errors.append(f"{MANIFEST}: malformed or duplicate entry: {line}")
            continue
        digest, archive = match.groups()
        manifest[digest] = archive
        archives.add(archive)
    bird3_archives = [name for name in archives if name.startswith("bird-3.")]
    if len(bird3_archives) != 1 or not re.fullmatch(r"bird-3\.\d+\.\d+\.tar\.gz", bird3_archives[0]):
        errors.append(f"{MANIFEST}: expected one valid BIRD 3 archive")
        bird3_version = "?"
    else:
        bird3_version = bird3_archives[0].removeprefix("bird-").removesuffix(".tar.gz")
    for relative, source in dockerfiles.items():
        if Path(relative).name not in {"Dockerfile.bird3", "Dockerfile.bird-v332"}:
            continue
        version_default = re.search(r"(?m)^ARG BIRD_VERSION=([^\s]+)$", source)
        if version_default and version_default.group(1) != bird3_version:
            errors.append(f"{relative}: BIRD version default differs from {MANIFEST}")
    # A default digest must be the manifest pin of the archive its own version
    # default selects, not merely some manifest digest: the manifest also keeps
    # pins for older controls, and a cold local build would check one archive
    # against another's checksum. Any default value is captured, so a malformed,
    # empty or differently spelled default fails instead of escaping the match.
    for relative, source in dockerfiles.items():
        for tool, arch, digest in re.findall(
            r"(?m)^(?:ARG|ENV) ([A-Z0-9]+)_(?:([A-Z0-9]+)_)?SHA256=(.*)$", source
        ):
            version = re.search(rf"(?m)^(?:ARG|ENV) {tool}_VERSION=([\w.]+)$", source)
            name = tool.lower()
            if name == "gobgp" and arch == "SOURCE":
                version = re.search(r"(?m)^(?:ARG|ENV) GOBGP_SOURCE_VERSION=([0-9a-f]{40})$", source)
                archive = f"gobgp-source-{version.group(1)}.tar.gz" if version else "?"
            elif name == "bird":
                archive = f"bird-{version.group(1)}.tar.gz" if version else "?"
            else:
                arch = arch.lower() or "amd64"
                archive = f"{name}_{version.group(1)}_linux_{arch}.tar.gz" if version else "?"
            if manifest.get(digest) != archive:
                errors.append(
                    f"{relative}: default digest is not the {MANIFEST} pin for {archive}"
                )
    for relative, text in {**texts, **scripts, **dockerfiles}.items():
        for match in DIGEST.finditer(text):
            if match.group(0) not in manifest:
                line = text.count("\n", 0, match.start()) + 1
                errors.append(f"{relative}:{line}: digest is not in {MANIFEST}")
    for relative, text in texts.items():
        for line, body in _run_blocks(text):
            body = body.replace("\\\n", " ")
            if FETCH.search(body) and not VERIFY.search(body):
                errors.append(f"{relative}:{line}: fetches without verifying a SHA-256")
            if STREAM.search(body):
                errors.append(f"{relative}:{line}: streams network bytes into tar or a shell")
    for relative, text in scripts.items():
        for owner in _unverified_fetches(text):
            errors.append(f"{relative}: fetch in {owner} is not verified by a SHA-256 check")
        if STREAM.search(text.replace("\\\n", " ")):
            errors.append(f"{relative}: streams network bytes into tar or a shell")
    for relative, text in dockerfiles.items():
        _check_dockerfile(relative, text, errors)

    for relative, text in texts.items():
        # 3. Permissions.
        if relative.startswith(".github/workflows/"):
            _check_permissions(Path(relative).name, text, errors)

    for name in LAB_WORKFLOWS:
        text = texts[f".github/workflows/{name}"]
        if "actions/download-artifact@" in text:
            errors.append(f"{name}: a lab dependency flows through the artifact service")
        jobs = _jobs(text)
        # 4. Lab wiring.
        for job_name, job in jobs.items():
            if not (re.match(r"m\d", job_name) or LAB_CALL.search(job)):
                continue
            prefix = f"{name}:{job_name}"
            if "prime_dev_image" not in _list_needs(job):
                errors.append(f"{prefix}: does not need prime_dev_image")
            _check_lab_calls(prefix, job_name, job, errors)
            if "_" in job_name:
                _check_bundle(prefix, job, BUNDLE_SETUP_STEP[name], errors)
            _check_staged_builds(prefix, job, root, dockerfiles, bird3_version, errors)
        # 5. Aggregate result.
        aggregate = jobs.get("check", "")
        others = set(jobs) - {"check"}
        if not re.search(r"(?m)^    if: \$\{\{ always\(\) \}\}$", aggregate):
            errors.append(f"{name}:check must run always()")
        for source, roster in (
            ("needs", set(_list_needs(aggregate))),
            ("EXPECTED_JOBS", set(_expected_jobs(aggregate))),
        ):
            if roster != others:
                missing = ", ".join(sorted(others - roster)) or "-"
                extra = ", ".join(sorted(roster - others)) or "-"
                errors.append(
                    f"{name}:check {source} drifted: missing {missing}; extra {extra}"
                )
        # 6. Classifier checkout.
        classify = jobs.get("classify_changes", "")
        if not re.search(r"(?m)^    timeout-minutes: 1$", classify):
            errors.append(f"{name}:classify_changes must keep timeout-minutes: 1")
        if "fetch-depth:" in classify:
            errors.append(f"{name}:classify_changes overrides the shallow checkout depth")
        if not re.search(r"(?m)^        run: python3 scripts/classify_heavy_ci_paths\.py$", classify):
            errors.append(f"{name}:classify_changes does not run the merge-base classifier")
    return errors


if __name__ == "__main__":
    failures = check(Path(__file__).resolve().parents[1])
    if failures:
        print("CI image-primer contract check failed:", file=sys.stderr)
        for failure in failures:
            print(f"- {failure}", file=sys.stderr)
        raise SystemExit(1)
    print("CI image-primer contract OK")
