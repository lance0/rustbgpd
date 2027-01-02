#!/usr/bin/env python3
"""Offline checks for the Docker Hub retry boundary in the lab workflows."""

import copy
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile
import time
import textwrap
import unittest



ROOT = Path(__file__).resolve().parents[1]
HELPER = ROOT / ".github/scripts/retry-docker-image.sh"
INTEROP = (ROOT / ".github/workflows/interop.yml").read_text()


def primer(label):
    match = re.search(
        rf"(?ms)^      - name: Verify and pull digest-pinned OpenBGPD {label}[^\n]*\n"
        r"(.*?)(?=^      - name: |^  \w+:|\Z)", INTEROP
    )
    assert match, label
    step = match.group(1)
    env = dict(re.findall(r"^          (OPENBGPD_\w+): (\S+)$", step, re.M))
    body = step.split("        run: |\n", 1)[1]
    return env, textwrap.dedent(body)


class RetryDockerImageTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name)
        bin_dir = self.path / "bin"
        bin_dir.mkdir()
        docker = bin_dir / "docker"
        docker.write_text(textwrap.dedent("""\
            #!/usr/bin/env python3
            import json, os, pathlib, sys, time
            base = pathlib.Path(os.environ['FAKE_LOG'])
            args = sys.argv[1:]
            if args and args[0] in ('ps', 'rm'):
                containers = base / 'containers'
                lines = containers.read_text().splitlines() if containers.exists() else []
                entries = [
                    line.split('\\t', 1) if line else ['', '']
                    for line in lines
                ]
                names = [entry[0] for entry in entries]
                if args[0] == 'ps':
                    filters = [
                        args[i + 1] if i + 1 < len(args) else ''
                        for i, arg in enumerate(args) if arg == '--filter'
                    ] + [arg.split('=', 1)[1] for arg in args if arg.startswith('--filter=')]
                    for entry in entries:
                        label = entry[1] if len(entry) > 1 else ''
                        if all(filter_value.startswith('label=') and label == filter_value[6:]
                               for filter_value in filters):
                            print(entry[0])
                    sys.exit(0)
                remove = {a for a in args[1:] if not a.startswith('-')}
                removed = [n for n in names if n in remove]
                remaining = [line for line in lines if line.split('\\t', 1)[0] not in remove]
                containers.write_text('\\n'.join(remaining) + ('\\n' if remaining else ''))
                for name in removed:
                    print(name)
                sys.exit(0 if len(removed) == len(remove) else 1)
            op = args[0] if args[0] in ('pull', 'build') else ('leaf' if args[-1] != os.environ['OPENBGPD_IMAGE'] else 'index')
            count_file = base / op
            count = int(count_file.read_text()) + 1 if count_file.exists() else 1
            count_file.write_text(str(count))
            if op == 'pull' and os.environ.get('FAKE_PULL_HANG'):
                with (base / 'calls').open('a') as log:
                    log.write(json.dumps([args, os.environ.get('DOCKER_CONFIG')]) + '\\n')
                time.sleep(float(os.environ['FAKE_PULL_HANG']))
            with (base / 'calls').open('a') as log:
                log.write(json.dumps([args, os.environ.get('DOCKER_CONFIG')]) + '\\n')
            if count <= int(os.environ.get('FAIL_' + op.upper(), '0')):
                print('partial-' + op)
                print('error-' + op, file=sys.stderr)
                sys.exit(int(os.environ.get('FAIL_CODE', '37')))
            if op == 'pull':
                print('pulled')
            elif op == 'build':
                print('built')
            elif op == 'leaf':
                print(json.dumps({'config': {'digest': os.environ.get('FAKE_CONFIG', os.environ['OPENBGPD_CONFIG'])}}))
            else:
                case = os.environ.get('FAKE_INDEX', 'valid')
                if case == 'malformed':
                    print('{bad json')
                else:
                    leaf = os.environ.get('FAKE_LEAF', os.environ['OPENBGPD_AMD64_MANIFEST'])
                    manifests = [{'platform': {'os': 'linux', 'architecture': 'amd64'}, 'digest': leaf}]
                    if case == 'zero':
                        manifests = []
                    if case == 'multiple':
                        manifests *= 2
                    print(json.dumps({'manifests': manifests}))
            """))
        docker.chmod(0o755)
        sleeper = bin_dir / "sleep"
        sleeper.write_text("#!/bin/sh\nprintf '%s\\n' \"$1\" >>\"$FAKE_LOG/sleeps\"\n")
        sleeper.chmod(0o755)
        self.env = {
            **os.environ,
            "PATH": f"{bin_dir}:{os.environ['PATH']}",
            "FAKE_LOG": str(self.path),
            "DOCKER_CONFIG": str(self.path / "synthetic-docker-config"),
            "OPENBGPD_IMAGE": "openbgpd/openbgpd@sha256:" + "a" * 64,
            "OPENBGPD_AMD64_MANIFEST": "sha256:" + "b" * 64,
            "OPENBGPD_CONFIG": "sha256:" + "c" * 64,
        }

    def run_helper(self, **extra):
        return subprocess.run(
            [str(HELPER), "docker", "buildx", "imagetools", "inspect", "--raw", self.env['OPENBGPD_IMAGE']],
            cwd=ROOT, env={**self.env, **extra}, capture_output=True, text=True, check=False,
        )

    def calls(self):
        path = self.path / "calls"
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []

    def sleeps(self):
        path = self.path / "sleeps"
        return path.read_text().splitlines() if path.exists() else []

    def test_first_attempt_succeeds_without_sleep(self):
        result = self.run_helper()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)['manifests'][0]['digest'], self.env['OPENBGPD_AMD64_MANIFEST'])
        self.assertEqual(result.stderr, "")
        self.assertEqual(self.sleeps(), [])
        self.assertEqual(self.calls(), [[["buildx", "imagetools", "inspect", "--raw", self.env['OPENBGPD_IMAGE']], self.env['DOCKER_CONFIG']]])

    def test_third_attempt_recovers_with_clean_stdout(self):
        result = self.run_helper(FAIL_INDEX="2")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("partial", result.stdout)
        self.assertEqual(result.stderr, "error-index\npartial-index\n" * 2)
        self.assertEqual(self.sleeps(), ["5", "10"])
        self.assertEqual(len(self.calls()), 3)

    def test_last_failure_preserves_exit_code_without_final_sleep(self):
        result = self.run_helper(FAIL_INDEX="3", FAIL_CODE="47")
        self.assertEqual(result.returncode, 47)
        self.assertEqual(result.stdout, "")
        self.assertEqual(result.stderr, "error-index\npartial-index\n" * 3)
        self.assertEqual(self.sleeps(), ["5", "10"])

    def test_both_workflow_bodies_retry_each_network_operation(self):
        for label in ("9.3$", "9.3 image"):
            with self.subTest(label=label):
                for op in ("index", "leaf", "pull"):
                    (self.path / op).unlink(missing_ok=True)
                env, body = primer(label)
                # Keep real per-step pins; fail twice independently at each Docker call.
                result = subprocess.run(
                    ["bash", "-eo", "pipefail", "-c", body], cwd=ROOT,
                    env={**self.env, **env, "FAIL_INDEX": "2", "FAIL_LEAF": "2", "FAIL_PULL": "2"},
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, "pulled\n")
                self.assertEqual(self.sleeps()[-6:], ["5", "10"] * 3)
                self.assertEqual([call[0][0] for call in self.calls()[-9:]], ["buildx"] * 6 + ["pull"] * 3)
                self.assertTrue(all(call[1] == self.env['DOCKER_CONFIG'] for call in self.calls()[-9:]))

    def test_every_docker_hub_network_call_retries(self):
        # GHCR and Quay pulls are outside this boundary; every other pull or
        # registry inspect in the interop workflow and the local actions
        # targets Docker Hub.
        texts = [INTEROP, *(p.read_text() for p in ACTIONS.glob("*/action.yml"))]
        sites = [line for text in texts for line in text.splitlines()
                 if re.search(r"docker (pull|buildx imagetools inspect)\b", line)
                 and not re.search(r"\b(ghcr|quay)\.io/", line)]
        self.assertGreaterEqual(len(sites), 11)
        for line in sites:
            with self.subTest(line=line.strip()):
                self.assertRegex(line, r"\.github/scripts/retry-docker-image\.sh (timeout (--foreground )?\d+ )?docker ")

    def test_retry_delay_scales_backoff(self):
        result = self.run_helper(FAIL_INDEX="2", RETRY_DELAY_SECONDS="10")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.sleeps(), ["10", "20"])

    def test_netns_prebuild_recovers_or_preserves_build_failure(self):
        step = next(s for s in workflow_steps("kernel-dataplane.yml", "netns")
                    if s.get("name") == "Build netns-test harness image")
        for failures, expected in (("0", 0), ("2", 0), ("3", 47)):
            with self.subTest(failures=failures):
                for name in ("build", "calls", "sleeps"):
                    (self.path / name).unlink(missing_ok=True)
                result = subprocess.run(
                    ["bash", "-eo", "pipefail", "-c", step["run"]], cwd=ROOT,
                    env={**self.env, "FAIL_BUILD": failures, "FAIL_CODE": "47"},
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(result.returncode, expected, result.stderr)
                attempts = 1 if failures == "0" else 3
                self.assertEqual([c[0] for c in self.calls()], [["build", "-f",
                    "crates/evpn-linux/tests/docker/Dockerfile", "-t",
                    "rustbgpd-netns-tests:latest", "."]] * attempts)
                self.assertEqual(self.sleeps(), [] if attempts == 1 else ["10", "20"])

    def run_mirror_config(self, **extra):
        step = next(s for s in workflow_steps("kernel-dataplane.yml", "netns")
                    if s.get("name") == "Configure Docker Hub cache mirror")
        body = step["run"]
        path = self.path / "daemon.json"
        helper = ROOT / ".github/scripts/configure-docker-mirror.py"
        command = "python3 .github/scripts/configure-docker-mirror.py"
        self.assertEqual(body.count(command), 1)
        code = f"import runpy; from pathlib import Path; runpy.run_path({str(helper)!r})['configure'](Path({str(path)!r}))"
        body = body.replace(command, shlex.join(["python3", "-c", code]))
        return subprocess.run(
            ["bash", "-eo", "pipefail", "-c", body], cwd=ROOT,
            env={**self.env, **extra}, capture_output=True, text=True, check=False,
        )

    def mirror_tools(self):
        tools = {
            "sudo": '#!/bin/sh\nexec "$@"\n',
            "systemctl": textwrap.dedent("""\
                #!/usr/bin/env python3
                import json, os, pathlib, sys
                base = pathlib.Path(os.environ['FAKE_LOG'])
                config = json.loads((base / 'daemon.json').read_text())
                assert config == json.loads((base / 'candidate').read_text())
                assert config['registry-mirrors'][0] == 'https://mirror.gcr.io'
                with (base / 'restarts').open('a') as log:
                    log.write(' '.join(sys.argv[1:]) + '\\n')
                """),
            "dockerd": textwrap.dedent("""\
                #!/usr/bin/env python3
                import json, os, pathlib, sys
                assert sys.argv[1:3] == ['--validate', '--config-file']
                config = json.loads(pathlib.Path(sys.argv[3]).read_text())
                (pathlib.Path(os.environ['FAKE_LOG']) / 'candidate').write_text(json.dumps(config))
                sys.exit(int(os.environ.get('FAKE_CONFIG_INVALID', '0')))
                """),
        }
        for name, script in tools.items():
            path = self.path / "bin" / name
            path.write_text(script)
            path.chmod(0o755)

    def test_mirror_config_preserves_settings_and_mirrors(self):
        self.mirror_tools()
        path = self.path / "daemon.json"
        for original in (None, {"data-root": "/existing", "features": {"containerd-snapshotter": True},
                               "registry-mirrors": ["https://old.example", "https://mirror.gcr.io"]}):
            with self.subTest(original=original):
                path.unlink(missing_ok=True)
                if original is not None:
                    path.write_text(json.dumps(original))
                result = self.run_mirror_config()
                self.assertEqual(result.returncode, 0, result.stderr)
                expected = {**(original or {}), "registry-mirrors": ["https://mirror.gcr.io"]}
                if original is not None:
                    expected["registry-mirrors"].append("https://old.example")
                self.assertEqual(json.loads(path.read_text()), expected)
                self.assertEqual(json.loads((self.path / "candidate").read_text()), expected)
                before = path.read_text()
                result = self.run_mirror_config()
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(path.read_text(), before)
        self.assertEqual((self.path / "restarts").read_text().splitlines(), ["restart docker"] * 4)

    def test_invalid_mirror_config_fails_without_overwrite_or_restart(self):
        self.mirror_tools()
        path = self.path / "daemon.json"
        for original, rejection in (("{bad", "0"), ("[]", "0"),
                                    ('{"registry-mirrors": null}', "0"),
                                    ('{"registry-mirrors": [1]}', "0"),
                                    ('{"unknown-option": true}', "59")):
            with self.subTest(original=original):
                path.write_text(original)
                result = self.run_mirror_config(FAKE_CONFIG_INVALID=rejection)
                self.assertNotEqual(result.returncode, 0, result.stderr)
                self.assertEqual(path.read_text(), original)
                self.assertFalse((self.path / "restarts").exists())

    def test_buildkit_pre_pull_retries_and_never_fails_the_step(self):
        for action in ("build-rustbgpd-dev", "prime-rustbgpd-dev-cache"):
            body = action_step(action, "Pre-pull BuildKit image")["run"]
            for fail, pulls in (("2", 3), ("3", 3)):
                with self.subTest(action=action, fail=fail):
                    (self.path / "pull").unlink(missing_ok=True)
                    (self.path / "calls").unlink(missing_ok=True)
                    (self.path / "sleeps").unlink(missing_ok=True)
                    result = subprocess.run(
                        ["bash", "-eo", "pipefail", "-c", body], cwd=ROOT,
                        env={**self.env, "FAIL_PULL": fail}, capture_output=True, text=True, check=False,
                    )
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(self.sleeps(), ["10", "20"])
                    self.assertEqual([c[0] for c in self.calls()],
                                     [["pull", "moby/buildkit:buildx-stable-1"]] * pulls)
                    self.assertEqual("::warning::" in result.stdout, fail == "3")

    def lab_env(self):
        """Fake sudo/containerlab and a three-node topology for run-interop-test."""
        (self.path / "bin" / "sudo").write_text('#!/bin/sh\nexec "$@"\n')
        (self.path / "bin" / "containerlab").write_text(textwrap.dedent("""\
            #!/bin/sh
            lab="${FAKE_LAB_NAME:-lab}"
            printf '%s\\n' "$1" >>"$FAKE_LOG/clab"
            if [ "$1" = "deploy" ]; then
              if [ "${FAKE_LAB_FAIL_FIRST_DEPLOY:-}" = "1" ] && [ ! -f "$FAKE_LOG/deploy_failed_once" ]; then
                : >"$FAKE_LOG/deploy_failed_once"
                printf '%s\\tcontainerlab=%s\\n' "clab-${lab}-a" "$lab" >>"$FAKE_LOG/containers"
                exit 1
              fi
              if [ -f "$FAKE_LOG/containers" ] && awk -F '\\t' -v label="containerlab=$lab" '$2 == label { found = 1 } END { exit !found }' "$FAKE_LOG/containers"; then
                echo "Conflict. The container name is already in use" >&2
                exit 1
              fi
            fi
            """))
        for tool in ("sudo", "containerlab"):
            (self.path / "bin" / tool).chmod(0o755)
        topology = self.path / "lab.clab.yml"
        topology.write_text(
            "topology:\n  nodes:\n"
            "    a:\n      image: quay.io/frrouting/frr:10.7.1\n"
            "    b:\n      image: \"quay.io/frrouting/frr:10.7.1\"\n"
            "    c:\n      image: rustbgpd:dev\n"
        )
        script = self.path / "test.sh"
        script.write_text("exit 0\n")
        return {**self.env, "INTEROP_TOPOLOGY": str(topology), "INTEROP_SCRIPT": str(script),
                "INTEROP_MAX_ATTEMPTS": "1", "INTEROP_LABEL": "MX", "GITHUB_STEP_SUMMARY": ""}

    def run_hung(self, body, real, short, env):
        """Run a step body against a pull that never returns, with its budget shortened."""
        self.assertEqual(body.count(real), 1, real)
        start = time.monotonic()
        result = subprocess.run(
            ["bash", "-c", body.replace(real, short)], cwd=ROOT,
            env={**env, "FAKE_PULL_HANG": "600"}, capture_output=True, text=True,
            check=False, timeout=60,
        )
        return result, time.monotonic() - start

    def test_hung_buildkit_pre_pull_stops_at_its_budget(self):
        for action in ("build-rustbgpd-dev", "prime-rustbgpd-dev-cache"):
            with self.subTest(action=action):
                body = action_step(action, "Pre-pull BuildKit image")["run"]
                result, elapsed = self.run_hung(body, "timeout 120 ", "timeout 3 ", self.env)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertLess(elapsed, 10)
                self.assertIn("::warning::BuildKit image pre-pull failed", result.stdout)

    def test_hung_topology_pre_pull_stops_at_its_budget_then_deploys(self):
        body = action_step("run-interop-test", "Run interop test with retry")["run"]
        env = {**self.lab_env(), "FAIL_LEAF": "99"}
        result, elapsed = self.run_hung(body, "pull_budget=240\n", "pull_budget=3\n", env)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        # One deadline for all images: the hung first pull spends it, the next
        # image is skipped without a pull, and deploy still runs.
        self.assertLess(elapsed, 10)
        self.assertEqual(result.stdout.count("ran out of budget"), 2)
        self.assertEqual(len([c for c in self.calls() if c[0][0] == "pull"]), 1)
        self.assertIn("deploy", (self.path / "clab").read_text().split())

    def test_lab_deploy_pre_pulls_missing_topology_images(self):
        body = action_step("run-interop-test", "Run interop test with retry")["run"]
        env = self.lab_env()
        for present, fail, pulls in (("0", "2", []), ("99", "2", ["frr", "rustbgpd"]), ("99", "3", ["frr", "rustbgpd"])):
            with self.subTest(present=present == "0", fail=fail):
                for name in ("pull", "leaf", "calls", "sleeps"):
                    (self.path / name).unlink(missing_ok=True)
                # FAIL_LEAF makes `docker image inspect` report the image as absent.
                result = subprocess.run(
                    ["bash", "-c", body], cwd=ROOT,
                    env={**env, "FAIL_LEAF": present, "FAIL_PULL": fail},
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                pulled = [c[0][1] for c in self.calls() if c[0][0] == "pull"]
                expected = {"frr": "quay.io/frrouting/frr:10.7.1", "rustbgpd": "rustbgpd:dev"}
                # The first image uses all three attempts (two or three failures);
                # the duplicate is pulled once and the next image pulls at once.
                self.assertEqual(pulled, [expected[pulls[0]]] * 3 + [expected[p] for p in pulls[1:]]
                                 if pulls else [])
                self.assertEqual("pre-pull of quay.io" in result.stdout, fail == "3")

    def test_lab_deploy_pre_pull_resolves_parameterized_images(self):
        body = action_step("run-interop-test", "Run interop test with retry")["run"]
        env = self.lab_env()
        # Simulate sudo's default env_reset by clearing the environment before exec.
        (self.path / "bin" / "sudo").write_text(
            '#!/bin/sh\nexec env -i PATH="$PATH" FAKE_LOG="$FAKE_LOG" "$@"\n'
        )
        (self.path / "bin" / "containerlab").write_text(textwrap.dedent("""\
            #!/bin/sh
            printf '%s\\tFRR_IMAGE=%s\\tALT_IMAGE=%s\\tDEF_IMAGE=%s\\n' "$1" "${FRR_IMAGE:-}" "${ALT_IMAGE:-}" "${DEF_IMAGE:-}" >>"$FAKE_LOG/clab_env"
            """))
        for tool in ("sudo", "containerlab"):
            (self.path / "bin" / tool).chmod(0o755)
        topology = self.path / "lab.clab.yml"
        topology.write_text(
            "topology:\n  nodes:\n"
            "    a:\n      image: ${FRR_IMAGE:=quay.io/frrouting/frr:10.7.1}\n"
            "    b:\n      image: ${ALT_IMAGE:-rustbgpd:dev}\n"
            "    c:\n      image: ${DEF_IMAGE:=quay.io/frrouting/frr:10.7.1}\n"
        )
        result = subprocess.run(
            ["bash", "-c", body], cwd=ROOT,
            env={**env, "FAIL_LEAF": "99", "FRR_IMAGE": "frr-run:10.8", "ALT_IMAGE": "rustbgpd:custom"},
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        pulled = [c[0][1] for c in self.calls() if c[0][0] == "pull"]
        self.assertEqual(
            sorted(pulled),
            ["frr-run:10.8", "quay.io/frrouting/frr:10.7.1", "rustbgpd:custom"],
        )
        deploy_lines = [
            line for line in (self.path / "clab_env").read_text().splitlines()
            if line.startswith("deploy\t")
        ]
        self.assertEqual(
            deploy_lines,
            ["deploy\tFRR_IMAGE=frr-run:10.8\tALT_IMAGE=rustbgpd:custom\tDEF_IMAGE="],
        )

    def test_retry_removes_containers_left_after_deploy_timeout(self):
        body = action_step("run-interop-test", "Run interop test with retry")["run"]
        env = {**self.lab_env(), "INTEROP_MAX_ATTEMPTS": "2", "FAKE_LAB_FAIL_FIRST_DEPLOY": "1"}
        (self.path / "containers").write_text(
            "clab-lab-a\tcontainerlab=lab\nclab-other-keep\tcontainerlab=other\n"
        )
        result = subprocess.run(
            ["bash", "-c", body], cwd=ROOT, env=env, capture_output=True, text=True, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("containerlab deploy failed on attempt 1", result.stdout)
        self.assertEqual(
            (self.path / "containers").read_text().splitlines(),
            ["clab-other-keep\tcontainerlab=other"],
        )
        self.assertEqual((self.path / "clab").read_text().splitlines().count("deploy"), 2)

    def test_retry_uses_topology_name_field_for_cleanup(self):
        body = action_step("run-interop-test", "Run interop test with retry")["run"]
        env = self.lab_env()
        original = Path(env["INTEROP_TOPOLOGY"])
        topology = self.path / "file-basename.clab.yml"
        topology.write_text("name: configured-topology\n" + original.read_text())
        env = {
            **env,
            "INTEROP_TOPOLOGY": str(topology),
            "FAKE_LAB_NAME": "configured-topology",
        }
        (self.path / "containers").write_text(
            "clab-configured-topology-a\tcontainerlab=configured-topology\n"
            "clab-configured-topology-extra-foo\tcontainerlab=configured-topology-extra\n"
            "clab-file-basename-a\tcontainerlab=file-basename\n"
        )
        result = subprocess.run(
            ["bash", "-c", body], cwd=ROOT, env=env, capture_output=True, text=True, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(
            (self.path / "containers").read_text().splitlines(),
            [
                "clab-configured-topology-extra-foo\tcontainerlab=configured-topology-extra",
                "clab-file-basename-a\tcontainerlab=file-basename",
            ],
        )

    def test_bad_metadata_fails_before_pull(self):
        for label in ("9.3$", "9.3 image"):
            env, body = primer(label)
            for case in ("malformed", "zero", "multiple", "wrong_leaf", "wrong_config"):
                with self.subTest(label=label, case=case):
                    before = len(self.calls())
                    overrides = {"FAKE_INDEX": case} if case in ("malformed", "zero", "multiple") else {}
                    if case == "wrong_leaf":
                        overrides["FAKE_LEAF"] = "sha256:" + "d" * 64
                    if case == "wrong_config":
                        overrides["FAKE_CONFIG"] = "sha256:" + "e" * 64
                    result = subprocess.run(
                        ["bash", "-eo", "pipefail", "-c", body], cwd=ROOT,
                        env={**self.env, **env, **overrides}, capture_output=True, text=True, check=False,
                    )
                    self.assertNotEqual(result.returncode, 0)
                    calls = self.calls()[before:]
                    self.assertFalse(any(call[0][0] == "pull" for call in calls))
                    self.assertEqual(len(calls), 2 if case == "wrong_config" else 1)


ACTIONS = ROOT / ".github/actions"


def action_steps(action):
    """The steps of a local composite action as flat dicts; `with` stays raw text."""
    text = (ACTIONS / action / "action.yml").read_text().split("\n  steps:\n", 1)[1]
    return parse_steps(text)


def workflow_steps(workflow, job):
    text = (ROOT / ".github/workflows" / workflow).read_text()
    match = re.search(rf"(?ms)^  {job}:\n(.*?)(?=^  \w+:|\Z)", text)
    assert match, job
    text = match.group(1).split("\n    steps:\n", 1)[1]
    return parse_steps(re.sub(r"(?m)^  ", "", text))


def parse_steps(text):
    steps = []
    for chunk in re.split(r"(?m)^    - ", text)[1:]:
        step = dict(re.findall(r"(?m)^(?:      )?(name|uses|id|if|continue-on-error|run): (.+)$", chunk))
        run = re.search(r"(?ms)^      run: \|\n(.*?)(?=^\S|^    \S|\Z)", chunk)
        if run:
            step["run"] = textwrap.dedent(run.group(1))
        inputs = re.search(r"(?ms)^      with:\n(.*?)(?=^      \S|^    \S|\Z)", chunk)
        if inputs:
            step["with"] = inputs.group(1).strip()
        steps.append(step)
    return steps


def action_step(action, name):
    return next(step for step in action_steps(action) if step.get("name") == name)


def build_retry_errors(steps):
    """Every Buildx bootstrap has pull protection and builds have a guarded retry."""
    errors = []
    for index, step in enumerate(steps):
        uses = step.get("uses", "")
        if uses.startswith("docker/setup-buildx-action@"):
            mirror = ["sudo python3 .github/scripts/configure-docker-mirror.py", "sudo systemctl restart docker"]
            if not any(("retry-docker-image.sh" in s.get("run", "") and "moby/buildkit" in s.get("run", ""))
                       or ("if" not in s and s.get("continue-on-error", "false") == "false"
                           and s.get("run", "").strip().splitlines() == mirror) for s in steps[:index]):
                errors.append(f"{step.get('name')}: BuildKit bootstrap has no prior pull protection")
        if uses.startswith("docker/build-push-action@") and "if" not in step:
            retry = f"steps.{step.get('id')}.outcome == 'failure'"
            if step.get("continue-on-error") != "true" or not any(
                s.get("if") == retry and s.get("uses") == uses and s.get("with") == step.get("with")
                for s in steps[index + 1:]
            ):
                errors.append(f"{step.get('name')}: build has no identical guarded retry")
    return errors


class BuildRetryShapeTests(unittest.TestCase):
    def test_ci_netns_build_has_identical_guarded_retry(self):
        steps = workflow_steps("ci.yml", "evpn_bum_filter_kernel")
        setup = next(s for s in steps if s.get("name") == "Set up Docker Buildx")
        self.assertIn('buildkitd-config-inline: |', setup["with"])
        self.assertIn('[registry."docker.io"]', setup["with"])
        self.assertIn('mirrors = ["mirror.gcr.io"]', setup["with"])
        index = next(i for i, s in enumerate(steps)
                     if s.get("name") == "Build netns-test harness image")
        self.assertEqual(build_retry_errors(steps), [])
        preparation = next(s for s in steps if s.get("name") == "Configure Docker Hub cache mirror")
        preparation["continue-on-error"] = "false"
        self.assertEqual(build_retry_errors(steps), [])
        self.assertEqual(steps[index + 1].get("if"), "steps.netns_image.outcome == 'failure'")
        self.assertEqual(steps[index + 1].get("run").strip(), "sleep 30")
        self.assertNotIn("continue-on-error", steps[index + 2])
        validation = next(s for s in steps if s.get("name") == "Run BUM-filter primitive validation")
        self.assertEqual(validation.get("run"), "bash crates/evpn-linux/tests/docker/run-netns-tests.sh")
        self.assertNotIn("retry", validation.get("run"))

    def test_broken_ci_bootstrap_mirror_preparation_fails(self):
        steps = workflow_steps("ci.yml", "evpn_bum_filter_kernel")
        for case in ("missing", "late", "skipped", "tolerated"):
            with self.subTest(case=case):
                broken = copy.deepcopy(steps)
                mirror = next(s for s in broken if s.get("name") == "Configure Docker Hub cache mirror")
                if case in ("missing", "late"):
                    broken.remove(mirror)
                if case == "late":
                    index = next(i for i, s in enumerate(broken) if s.get("name") == "Set up Docker Buildx")
                    broken.insert(index + 1, mirror)
                elif case == "skipped":
                    mirror["if"] = "false"
                elif case == "tolerated":
                    mirror["continue-on-error"] = "true"
                self.assertTrue(any("BuildKit bootstrap" in e for e in build_retry_errors(broken)))

    def test_kernel_netns_selectors_use_prebuilt_image_without_retry(self):
        text = (ROOT / ".github/workflows/kernel-dataplane.yml").read_text()
        job = text.split("\n  netns:\n", 1)[1]
        self.assertIn('    env:\n      SKIP_BUILD: "1"\n', job)
        steps = workflow_steps("kernel-dataplane.yml", "netns")
        names = [s.get("name") for s in steps]
        self.assertLess(names.index("Initialize netns selector receipt"),
                        names.index("Configure Docker Hub cache mirror"))
        self.assertLess(names.index("Configure Docker Hub cache mirror"),
                        names.index("Build netns-test harness image"))
        self.assertLess(names.index("Build netns-test harness image"),
                        names.index("ADR-0059 FDB nexthop group netns tests"))
        selectors = [s for s in steps if "run-netns-tests.sh" in s.get("run", "")]
        self.assertGreater(len(selectors), 20)
        for step in selectors:
            self.assertTrue(step["run"].startswith("bash crates/evpn-linux/tests/docker/run-netns-tests.sh "))
            self.assertNotIn("continue-on-error", step)

    def test_lab_builds_go_through_the_retried_composites(self):
        for workflow in ("interop.yml", "kernel-dataplane.yml"):
            with self.subTest(workflow=workflow):
                text = (ROOT / ".github/workflows" / workflow).read_text()
                self.assertNotIn("docker/setup-buildx-action@", text)
        for action in ("build-rustbgpd-dev", "prime-rustbgpd-dev-cache"):
            with self.subTest(action=action):
                steps = action_steps(action)
                self.assertEqual(build_retry_errors(steps), [])

    def test_broken_retry_shapes_fail(self):
        steps = action_steps("build-rustbgpd-dev")
        cases = {
            "no pre-pull": lambda s: s.pop(0),
            "no continue-on-error": lambda s: s[2].pop("continue-on-error"),
            "continue-on-error false": lambda s: s[2].update({"continue-on-error": "false"}),
            "no retry": lambda s: s.pop(),
            "retry inputs drift": lambda s: s[-1].update({"with": s[-1]["with"] + "\ncache-to: type=gha"}),
            "retry unguarded": lambda s: s[-1].update({"if": "always()"}),
        }
        for case, mutate in cases.items():
            with self.subTest(case=case):
                broken = copy.deepcopy(steps)
                mutate(broken)
                self.assertNotEqual(build_retry_errors(broken), [])


if __name__ == "__main__":
    unittest.main()
