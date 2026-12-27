#!/usr/bin/env python3
"""Mutation proofs for publishable-crate semver derivation."""

import http.client
import io
import json
import unittest
import urllib.error
from unittest.mock import Mock, patch

from scripts.check_semver_publishable_crates import (
    ContractError,
    RegistryState,
    derive,
    registry_state,
)


ROOT = "/repo"
WORKFLOW = """
on:
  push:
    tags: ["v*"]
  pull_request:
    # A comment between the key and its entries.
    paths:
      - "crates/wire/**"
      - "crates/fsm/**"
      - "crates/rpki/**"
      - ".github/workflows/semver-checks.yml"
      - "scripts/check_semver_publishable_crates.py"
      - "scripts/test_check_semver_publishable_crates.py"
  workflow_dispatch:
"""


class FakeResponse:
    """Minimal context-managed response used by the registry tests."""

    def __init__(self, payload: object, status: int = 200) -> None:
        self.status = status
        if isinstance(payload, list):
            text = "".join(json.dumps(entry) + "\n" for entry in payload)
        elif isinstance(payload, bytes):
            text = payload.decode("utf-8")
        elif isinstance(payload, str):
            text = payload
        else:
            text = json.dumps(payload)
        self.body = io.BytesIO(text.encode())

    def read(self, *args: object) -> bytes:
        return self.body.read(*args)

    def __enter__(self) -> "FakeResponse":
        return self

    def __exit__(self, *_args: object) -> bool:
        return False


def metadata(rpki_version: str = "0.1.0") -> dict[str, object]:
    return {
        "workspace_root": ROOT,
        "packages": [
            {
                "name": "rustbgpd-wire",
                "version": "0.18.0",
                "manifest_path": f"{ROOT}/crates/wire/Cargo.toml",
                "publish": None,
            },
            {
                "name": "rustbgpd-fsm",
                "version": "0.5.0",
                "manifest_path": f"{ROOT}/crates/fsm/Cargo.toml",
                "publish": None,
            },
            {
                "name": "rustbgpd-rpki",
                "version": rpki_version,
                "manifest_path": f"{ROOT}/crates/rpki/Cargo.toml",
                "publish": None,
            },
            {
                "name": "rustbgpd",
                "version": "0.67.0",
                "manifest_path": f"{ROOT}/Cargo.toml",
                "publish": [],
            },
        ],
    }


class PublishableCrateContractTests(unittest.TestCase):
    def test_exact_rpki_first_publish_is_excluded_until_registry_visible(self) -> None:
        states = {
            "rustbgpd-wire": RegistryState.NORMAL_RELEASE,
            "rustbgpd-fsm": RegistryState.NORMAL_RELEASE,
            "rustbgpd-rpki": RegistryState.ABSENT,
        }
        checked, first = derive(metadata(), WORKFLOW, states.__getitem__)
        self.assertEqual(
            [package.name for package in checked],
            ["rustbgpd-fsm", "rustbgpd-wire"],
        )
        self.assertEqual([package.name for package in first], ["rustbgpd-rpki"])

    def test_rpki_joins_semver_set_automatically_after_publish(self) -> None:
        checked, first = derive(
            metadata(), WORKFLOW, lambda _name: RegistryState.NORMAL_RELEASE
        )
        self.assertEqual(
            [package.name for package in checked],
            ["rustbgpd-fsm", "rustbgpd-rpki", "rustbgpd-wire"],
        )
        self.assertEqual([], first)

    def test_unapproved_first_publish_version_fails(self) -> None:
        with self.assertRaisesRegex(ContractError, "not an approved first publish"):
            derive(
                metadata("0.1.1"),
                WORKFLOW,
                lambda name: RegistryState.ABSENT
                if name == "rustbgpd-rpki"
                else RegistryState.NORMAL_RELEASE,
            )

    def test_claimed_name_without_normal_release_fails(self) -> None:
        with self.assertRaisesRegex(ContractError, "claimed without a normal"):
            derive(
                metadata(),
                WORKFLOW,
                lambda name: RegistryState.CLAIMED_WITHOUT_NORMAL_RELEASE
                if name == "rustbgpd-rpki"
                else RegistryState.NORMAL_RELEASE,
            )

    def test_unexpected_unpublished_crate_fails(self) -> None:
        changed = metadata()
        changed["packages"].append(
            {
                "name": "rustbgpd-surprise",
                "version": "0.1.0",
                "manifest_path": f"{ROOT}/crates/surprise/Cargo.toml",
                "publish": None,
            }
        )
        workflow = WORKFLOW.replace(
            '      - "crates/rpki/**"\n',
            '      - "crates/rpki/**"\n      - "crates/surprise/**"\n',
        )
        with self.assertRaisesRegex(ContractError, "rustbgpd-surprise@0.1.0"):
            derive(
                changed,
                workflow,
                lambda name: RegistryState.ABSENT
                if name in {"rustbgpd-rpki", "rustbgpd-surprise"}
                else RegistryState.NORMAL_RELEASE,
            )

    def test_manifest_outside_workspace_root_fails_with_contract_error(self) -> None:
        changed = metadata()
        changed["packages"][2]["manifest_path"] = "/outside/crates/rpki/Cargo.toml"
        with self.assertRaisesRegex(
            ContractError,
            "publishable package manifest is outside workspace root: rustbgpd-rpki",
        ):
            derive(changed, WORKFLOW, lambda _name: RegistryState.NORMAL_RELEASE)

    def test_each_publishable_directory_is_required_in_trigger(self) -> None:
        with self.assertRaisesRegex(ContractError, "crates/rpki"):
            derive(
                metadata(),
                WORKFLOW.replace('      - "crates/rpki/**"\n', ""),
                lambda _name: RegistryState.NORMAL_RELEASE,
            )

    def test_helper_and_its_test_are_required_in_trigger(self) -> None:
        for path in (
            "scripts/check_semver_publishable_crates.py",
            "scripts/test_check_semver_publishable_crates.py",
        ):
            with self.subTest(path=path), self.assertRaisesRegex(ContractError, path):
                derive(
                    metadata(),
                    WORKFLOW.replace(f'      - "{path}"\n', ""),
                    lambda _name: RegistryState.NORMAL_RELEASE,
                )

    def test_crates_io_publish_list_is_publishable(self) -> None:
        changed = metadata()
        changed["packages"][0]["publish"] = ["crates-io"]
        checked, _ = derive(
            changed, WORKFLOW, lambda _name: RegistryState.NORMAL_RELEASE
        )
        self.assertIn("rustbgpd-wire", [package.name for package in checked])

    def test_publish_list_without_crates_io_is_not_publishable(self) -> None:
        changed = metadata()
        changed["packages"][0]["publish"] = ["private-registry"]
        checked, _ = derive(
            changed,
            WORKFLOW.replace('      - "crates/wire/**"\n', ""),
            lambda _name: RegistryState.NORMAL_RELEASE,
        )
        self.assertNotIn("rustbgpd-wire", [package.name for package in checked])

    def test_commented_trigger_entry_does_not_count(self) -> None:
        for commented in (
            '      # - "crates/wire/**"\n',
            '      - "crates/fsm/**" # - "crates/wire/**"\n',
        ):
            with self.subTest(commented=commented), self.assertRaisesRegex(
                ContractError, "crates/wire"
            ):
                derive(
                    metadata(),
                    WORKFLOW.replace('      - "crates/wire/**"\n', commented),
                    lambda _name: RegistryState.NORMAL_RELEASE,
                )

    def test_scalar_valued_paths_key_is_not_a_filter(self) -> None:
        for value in ("|", ">-", "[]"):
            with self.subTest(value=value), self.assertRaisesRegex(
                ContractError, "paths filter is missing"
            ):
                derive(
                    metadata(),
                    WORKFLOW.replace("    paths:\n", f"    paths: {value}\n"),
                    lambda _name: RegistryState.NORMAL_RELEASE,
                )

    def test_only_pull_request_paths_count(self) -> None:
        moved = WORKFLOW.replace('      - "crates/wire/**"\n', "").replace(
            '    tags: ["v*"]\n',
            '    tags: ["v*"]\n    paths:\n      - "crates/wire/**"\n',
        )
        with self.assertRaisesRegex(ContractError, "crates/wire"):
            derive(metadata(), moved, lambda _name: RegistryState.NORMAL_RELEASE)

    @patch("scripts.check_semver_publishable_crates.urllib.request.urlopen")
    def test_registry_normal_release_is_accepted(self, urlopen) -> None:
        urlopen.return_value = FakeResponse(
            [{"name": "rustbgpd-rpki", "vers": "0.1.0", "yanked": False}]
        )
        self.assertIs(
            registry_state("rustbgpd-rpki"), RegistryState.NORMAL_RELEASE
        )
        self.assertEqual(
            urlopen.call_args.args[0].full_url,
            "https://index.crates.io/ru/st/rustbgpd-rpki",
        )

    @patch("scripts.check_semver_publishable_crates.urllib.request.urlopen")
    def test_registry_404_is_the_only_absent_response(self, urlopen) -> None:
        urlopen.side_effect = urllib.error.HTTPError(
            "https://index.crates.io", 404, "not found", {}, None
        )
        self.assertIs(registry_state("rustbgpd-rpki"), RegistryState.ABSENT)

    @patch("scripts.check_semver_publishable_crates.urllib.request.urlopen")
    def test_registry_non_200_status_fails_closed(self, urlopen) -> None:
        urlopen.side_effect = urllib.error.HTTPError(
            "https://index.crates.io", 500, "error", {}, None
        )
        with self.assertRaisesRegex(
            ContractError, "sparse index returned HTTP 500 for rustbgpd-rpki"
        ):
            registry_state("rustbgpd-rpki")
        urlopen.side_effect = None
        urlopen.return_value = FakeResponse([], status=503)
        with self.assertRaisesRegex(
            ContractError, "sparse index returned HTTP 503 for rustbgpd-rpki"
        ):
            registry_state("rustbgpd-rpki")

    @patch("scripts.check_semver_publishable_crates.urllib.request.urlopen")
    def test_registry_network_failure_fails_closed(self, urlopen) -> None:
        urlopen.side_effect = urllib.error.URLError("offline")
        with self.assertRaisesRegex(ContractError, "cannot query crates.io"):
            registry_state("rustbgpd-rpki")

    @patch("scripts.check_semver_publishable_crates.urllib.request.urlopen")
    def test_registry_truncated_response_fails_closed(self, urlopen) -> None:
        response = FakeResponse("")
        response.read = Mock(side_effect=http.client.IncompleteRead(b"{", 9))
        urlopen.return_value = response
        with self.assertRaisesRegex(ContractError, "cannot query .*IncompleteRead"):
            registry_state("rustbgpd-rpki")

    @patch("scripts.check_semver_publishable_crates.urllib.request.urlopen")
    def test_registry_invalid_json_line_fails_closed(self, urlopen) -> None:
        urlopen.return_value = FakeResponse(
            '{"name":"rustbgpd-rpki","vers":"0.1.0","yanked":false}\nnot-json\n'
        )
        with self.assertRaisesRegex(ContractError, "invalid JSON on line 2"):
            registry_state("rustbgpd-rpki")

    @patch("scripts.check_semver_publishable_crates.urllib.request.urlopen")
    def test_registry_empty_file_fails_closed(self, urlopen) -> None:
        for payload in ("", "\n\n"):
            with self.subTest(payload=payload):
                urlopen.return_value = FakeResponse(payload)
                with self.assertRaisesRegex(ContractError, "sparse index is empty"):
                    registry_state("rustbgpd-rpki")

    @patch("scripts.check_semver_publishable_crates.urllib.request.urlopen")
    def test_registry_wrong_name_fails_closed(self, urlopen) -> None:
        urlopen.return_value = FakeResponse(
            [{"name": "other", "vers": "0.1.0", "yanked": False}]
        )
        with self.assertRaisesRegex(ContractError, "name mismatch"):
            registry_state("rustbgpd-rpki")

    @patch("scripts.check_semver_publishable_crates.urllib.request.urlopen")
    def test_registry_missing_vers_fails_closed(self, urlopen) -> None:
        urlopen.return_value = FakeResponse(
            [{"name": "rustbgpd-rpki", "yanked": False}]
        )
        with self.assertRaisesRegex(ContractError, "missing or non-string vers"):
            registry_state("rustbgpd-rpki")

    @patch("scripts.check_semver_publishable_crates.urllib.request.urlopen")
    def test_registry_non_string_vers_fails_closed(self, urlopen) -> None:
        urlopen.return_value = FakeResponse(
            [{"name": "rustbgpd-rpki", "vers": 1, "yanked": False}]
        )
        with self.assertRaisesRegex(ContractError, "missing or non-string vers"):
            registry_state("rustbgpd-rpki")

    @patch("scripts.check_semver_publishable_crates.urllib.request.urlopen")
    def test_registry_missing_yanked_fails_closed(self, urlopen) -> None:
        urlopen.return_value = FakeResponse(
            [{"name": "rustbgpd-rpki", "vers": "0.1.0"}]
        )
        with self.assertRaisesRegex(ContractError, "missing or non-boolean yanked"):
            registry_state("rustbgpd-rpki")

    @patch("scripts.check_semver_publishable_crates.urllib.request.urlopen")
    def test_registry_non_boolean_yanked_fails_closed(self, urlopen) -> None:
        urlopen.return_value = FakeResponse(
            [{"name": "rustbgpd-rpki", "vers": "0.1.0", "yanked": 0}]
        )
        with self.assertRaisesRegex(ContractError, "missing or non-boolean yanked"):
            registry_state("rustbgpd-rpki")

    @patch("scripts.check_semver_publishable_crates.urllib.request.urlopen")
    def test_registry_only_yanked_or_prerelease_stays_claimed(self, urlopen) -> None:
        for entries in (
            [{"name": "rustbgpd-rpki", "vers": "0.1.0", "yanked": True}],
            [{"name": "rustbgpd-rpki", "vers": "0.1.0-rc.1", "yanked": False}],
        ):
            with self.subTest(entries=entries):
                urlopen.return_value = FakeResponse(entries)
                self.assertIs(
                    registry_state("rustbgpd-rpki"),
                    RegistryState.CLAIMED_WITHOUT_NORMAL_RELEASE,
                )

    @patch("scripts.check_semver_publishable_crates.urllib.request.urlopen")
    def test_registry_sparse_index_paths(self, urlopen) -> None:
        for name, path in (
            ("a", "1/a"),
            ("ab", "2/ab"),
            ("abc", "3/a/abc"),
            ("abcd", "ab/cd/abcd"),
        ):
            with self.subTest(name=name):
                urlopen.return_value = FakeResponse(
                    [{"name": name, "vers": "0.1.0", "yanked": False}]
                )
                registry_state(name)
                self.assertEqual(
                    urlopen.call_args.args[0].full_url,
                    f"https://index.crates.io/{path}",
                )


if __name__ == "__main__":
    unittest.main()
