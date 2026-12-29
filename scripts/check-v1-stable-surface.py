#!/usr/bin/env python3
"""Fail closed when the pinned RS/RR v1 stable-surface inventory drifts."""

from __future__ import annotations

import contextlib
import copy
import fnmatch
import hashlib
import io
import json
import re
import subprocess
import sys
import tempfile
from functools import lru_cache
from pathlib import Path

if sys.version_info < (3, 11):
    print(
        "v1 stable-surface check failed: Python 3.11 or newer is required "
        "for the standard-library tomllib module",
        file=sys.stderr,
    )
    raise SystemExit(1)

import tomllib

sys.path.insert(0, str(Path(__file__).resolve().parent))
import generate_evidence_index as evidence_index  # noqa: E402


ROOT = Path(__file__).resolve().parents[1]
INVENTORY_PATH = ROOT / "docs/reference/v1-stable-surface.json"
SCHEMA_PATH = ROOT / "docs/reference/rustbgpd.schema.json"
GRPC_INVENTORY_PATH = ROOT / "docs/reference/grpc-method-inventory.json"
WIRE_CAPABILITY_PATH = ROOT / "crates/wire/src/capability.rs"
CONFIGURED_FAMILIES_RE = re.compile(
    r"pub const CONFIGURED_FAMILIES: &\[\(&str, Afi, Safi\)\] = &\[(.*?)\];", re.DOTALL
)
WORKSPACE_MANIFEST_PATH = ROOT / "Cargo.toml"
JSON_TYPES = {"array", "boolean", "null", "number", "object", "string"}
V1_UPGRADE_HISTORY_ORIGIN = (0, 50, 0)
EXPECTED_EFFECTIVE_DEFAULT_PATHS = (
    "Global.cluster_id",
    "Global.dynamic_neighbor_limit",
    "Neighbor.disable_ipv4_unicast",
    "Neighbor.families",
    "Neighbor.gr_peer_restart_time_max",
    "Neighbor.gr_restart_time",
    "Neighbor.gr_stale_routes_time",
    "Neighbor.graceful_restart",
    "Neighbor.hold_time",
    "Neighbor.llgr_stale_time",
    "Neighbor.min_hold_time",
    "Neighbor.send_hold_time",
)
EXPECTED_EFFECTIVE_DEFAULT_ASSERTION_PATHS = tuple(
    path for path in EXPECTED_EFFECTIVE_DEFAULT_PATHS if path != "Neighbor.families"
)
EXPECTED_SCHEMA_REPRESENTATION_DEFAULTS = {
    "Global.dynamic_neighbor_limit": None,
    "Neighbor.families": [],
    "Neighbor.min_hold_time": None,
}
EXPECTED_EFFECTIVE_FAMILY_CASES = (
    '"bare_ipv4",bare.transport_config.peer.families,&[(Afi::Ipv4,Safi::Unicast)]',
    '"bare_ipv6",bare_ipv6.transport_config.peer.families,'
    '&[(Afi::Ipv4,Safi::Unicast),(Afi::Ipv6,Safi::Unicast)]',
    '"group_overrides_address_default",inherited.transport_config.peer.families,'
    '&[(Afi::Ipv6,Safi::Unicast)]',
    '"neighbor_overrides_group",overridden.transport_config.peer.families,'
    '&[(Afi::Ipv4,Safi::Unicast)]',
)
FIXTURES_ROOT = "tests/fixtures/v1-stable"
# Example directory archived per stable role, and the first release that owes
# it. The route-reflector-evpn example shipped long before that role was frozen
# for 1.0, so its chain starts at v0.79.0, the release current at the freeze,
# rather than at the example's first tag.
STABLE_FIXTURE_ROLES = {
    "route-server": V1_UPGRADE_HISTORY_ORIGIN,
    "route-reflector": V1_UPGRADE_HISTORY_ORIGIN,
    "rr-evpn-fabric": (0, 79, 0),
    "flowspec-controller": V1_UPGRADE_HISTORY_ORIGIN,
}
FIXTURE_VALIDATION_LINKAGE = (
    (f'"{INVENTORY_PATH.relative_to(ROOT)}"', "read the stable-surface inventory"),
    ('["fixture_directory"]', "take each exercise's fixture_directory"),
    (f'"{FIXTURES_ROOT}"', "walk the archived fixtures root"),
    ("toml::from_str", "parse config.toml with the current parser"),
    (".load_rpol_files(", "load the fixture's rpol files"),
    (".validate()", "validate the loaded config"),
)
EXPECTED_CONTEXTUAL_POSTURE_PATHS = ("Config.config_epoch", "Global.ebgp_requires_policy")
# The RFC 8212 posture pair's default is contextual (ADR-0119): omission
# resolves through the epoch. Each pinned test must keep touching the cell or
# guard it exists to protect, so gutting a test cannot leave the inventory green.
CONTEXTUAL_POSTURE_LINKAGE = {
    "matrix": (
        (".rfc8212_posture()", "derive the posture through Config::rfc8212_posture"),
        ("Rfc8212PolicySource::ExplicitFalse", "pin the explicit-false cells"),
        ("Rfc8212PolicySource::ExplicitTrue", "pin the explicit-true cells"),
        ("Rfc8212PolicySource::LegacyOmission", "pin the epoch-less and epoch-1 omitted cells"),
        ("Rfc8212PolicySource::Epoch2Default", "pin the epoch-2 omitted cell"),
    ),
    "legacy_advisory": (
        (".advisories()", "read the config advisories"),
        ("rfc8212_secure_default_ready", "name the legacy-omission readiness advisory"),
        ("source=legacy_omission, effective=false", "pin the advisory's retained posture"),
    ),
    "schema_representation": (
        ('epoch["default"], 1', "pin the config_epoch schema representation default"),
        (
            'policy.get("default").is_none()',
            "pin that ebgp_requires_policy, whose default depends on the epoch, has no "
            "schema default",
        ),
    ),
}
EFFECTIVE_DEFAULT_ASSERTION_MACRO = "assert_v1_effective_default"
EFFECTIVE_DEFAULT_ASSERTION_RE = re.compile(
    rf'\b{EFFECTIVE_DEFAULT_ASSERTION_MACRO}!\(\s*"([^"\\]+)"\s*,\s*'
    r"([a-z][a-z0-9_]*)\s*,\s*(None|true|false|\d+|\(\d+\s*,\s*\d+\))\s*\);"
)
EFFECTIVE_FAMILY_ASSERTION_MACRO = "assert_v1_family_case"
EFFECTIVE_FAMILY_ASSERTION_RE = re.compile(
    rf"\b{EFFECTIVE_FAMILY_ASSERTION_MACRO}!\((.*?)\);", re.DOTALL
)


def fail(message: str) -> None:
    print(f"v1 stable-surface check failed: {message}", file=sys.stderr)
    raise SystemExit(1)


def reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict:
    keys = [key for key, _ in pairs]
    duplicates = sorted({key for key in keys if keys.count(key) > 1})
    if duplicates:
        raise json.JSONDecodeError(f"duplicate keys {duplicates}", "", 0)
    return dict(pairs)


def load_json(path: Path) -> dict:
    try:
        return json.loads(path.read_text(), object_pairs_hook=reject_duplicate_keys)
    except (OSError, json.JSONDecodeError) as error:
        fail(f"cannot load {path.relative_to(ROOT)}: {error}")


def require_sorted_unique(values: list[str], label: str) -> None:
    if len(values) != len(set(values)):
        fail(f"{label} contains duplicates")
    if values != sorted(values):
        fail(f"{label} must be sorted for reviewable diffs")


def schema_definition(schema: dict, name: str) -> dict:
    if name == "Config":
        return schema
    try:
        return schema["$defs"][name]
    except KeyError:
        fail(f"config definition {name!r} no longer exists in the JSON Schema")


def strip_descriptions(value):
    if isinstance(value, dict):
        return {
            key: strip_descriptions(child)
            for key, child in value.items()
            if key != "description"
        }
    if isinstance(value, list):
        return [strip_descriptions(child) for child in value]
    return value


def stable_config_object_shape(definition_schema: dict, fields: list[str]) -> dict:
    """Return the compatibility-relevant shape for selected stable fields."""
    properties = definition_schema.get("properties", {})
    return {
        "additionalProperties": strip_descriptions(
            definition_schema.get("additionalProperties", True)
        ),
        "properties": {
            field: strip_descriptions(properties[field]) for field in fields
        },
        "required": sorted(definition_schema.get("required", [])),
    }


def schema_digest(value) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def check_stable_config_object_shape_regressions() -> None:
    fields = ["address", "remote_asn"]
    neighbor = {
        "additionalProperties": False,
        "properties": {
            "address": {"description": "ignored prose", "type": "string"},
            "remote_asn": {"minimum": 0, "type": "integer"},
            "optional_sibling": {"type": "boolean"},
        },
        "required": ["remote_asn", "address"],
    }
    baseline = schema_digest(stable_config_object_shape(neighbor, fields))

    required_changed = {**neighbor, "required": ["address"]}
    if schema_digest(stable_config_object_shape(required_changed, fields)) == baseline:
        fail("internal config-shape regression did not detect required-field drift")

    unknown_fields_allowed = {**neighbor, "additionalProperties": True}
    if schema_digest(stable_config_object_shape(unknown_fields_allowed, fields)) == baseline:
        fail("internal config-shape regression did not detect unknown-field policy drift")

    additive_sibling = {
        **neighbor,
        "properties": {
            **neighbor["properties"],
            "another_optional_sibling": {"default": False, "type": "boolean"},
        },
    }
    if schema_digest(stable_config_object_shape(additive_sibling, fields)) != baseline:
        fail("internal config-shape regression rejected an additive optional sibling")

    required_reordered = {**neighbor, "required": ["address", "remote_asn"]}
    if schema_digest(stable_config_object_shape(required_reordered, fields)) != baseline:
        fail("internal config-shape regression treated required ordering as semantic")


def check_effective_default_assertion_block(
    test_region: str, test: str, values: dict[str, str]
) -> None:
    if not re.search(
        rf"""
        macro_rules!\s+{EFFECTIVE_DEFAULT_ASSERTION_MACRO}\s*\{{\s*
        \(\s*\$path:literal\s*,\s*\$actual:expr\s*,\s*\$expected:expr\s*\)\s*=>\s*\{{\s*
        assert_eq!\(\s*\$actual\s*,\s*\$expected\s*,.*?\);\s*
        \}}\s*;\s*
        \}}
        """,
        test_region,
        flags=re.DOTALL | re.VERBOSE,
    ):
        fail(
            f"effective-default validation test {test!r} has no runtime-vs-expected "
            "assertion macro"
        )
    assertions = EFFECTIVE_DEFAULT_ASSERTION_RE.findall(test_region)
    if [path for path, _, _ in assertions] != list(
        EXPECTED_EFFECTIVE_DEFAULT_ASSERTION_PATHS
    ):
        fail(
            f"effective-default validation test {test!r} must assert exactly the "
            "eleven scalar scoped full paths in sorted order"
        )
    for path, actual, expected in assertions:
        expected = re.sub(r"\s+", "", expected)
        if expected != values[path]:
            fail(
                f"effective-default validation test {test!r} expects {expected} for "
                f"{path!r} but the inventory pins {values[path]}; a contextual "
                "default change is a compatibility decision, not a literal refresh"
            )
        field = path.partition(".")[2]
        runtime_field = (
            "effective_dynamic_neighbor_limit"
            if path == "Global.dynamic_neighbor_limit"
            else field
        )
        extraction = (
            rf"\blet\s+{re.escape(actual)}\s*=\s*"
            rf"[^;]*\b{re.escape(runtime_field)}\b[^;]*;"
        )
        if actual != field or not re.search(extraction, test_region):
            fail(
                f"effective-default validation test {test!r} assertion for {path!r} "
                "is not bound to that runtime field"
            )

    if not re.search(
        rf"""
        macro_rules!\s+{EFFECTIVE_FAMILY_ASSERTION_MACRO}\s*\{{\s*
        \(\s*\$case:literal\s*,\s*\$actual:expr\s*,\s*\$expected:expr\s*\)\s*=>\s*\{{\s*
        assert_eq!\(\s*\$actual\.as_slice\(\)\s*,\s*\$expected\s*,.*?\);\s*
        \}}\s*;\s*
        \}}
        """,
        test_region,
        flags=re.DOTALL | re.VERBOSE,
    ):
        fail(
            f"effective-default validation test {test!r} has no typed "
            "runtime-vs-expected family assertion macro"
        )
    family_cases = tuple(
        re.sub(r"\s+", "", invocation)
        for invocation in EFFECTIVE_FAMILY_ASSERTION_RE.findall(test_region)
    )
    if family_cases != EXPECTED_EFFECTIVE_FAMILY_CASES:
        fail(
            f"effective-default validation test {test!r} must assert exactly the "
            "four typed family-resolution cases"
        )


def check_dynamic_neighbor_limit_linkage(
    config_source: str, peer_manager_source: str
) -> None:
    if not re.search(
        r"pub\(crate\)\s+fn\s+effective_dynamic_neighbor_limit\s*\(\s*&self\s*\)"
        r"\s*->\s*u32\s*\{\s*self\.global\s*\.dynamic_neighbor_limit\s*"
        r"\.unwrap_or\(DEFAULT_DYNAMIC_NEIGHBOR_LIMIT\)\s*\}",
        config_source,
        flags=re.DOTALL,
    ):
        fail(
            "Config::effective_dynamic_neighbor_limit must resolve the shared "
            "DEFAULT_DYNAMIC_NEIGHBOR_LIMIT"
        )
    if not re.search(
        r"dynamic_neighbor_limit:\s*current_config"
        r"\.effective_dynamic_neighbor_limit\(\)",
        peer_manager_source,
    ):
        fail(
            "PeerManager must consume Config::effective_dynamic_neighbor_limit"
        )


def check_effective_defaults(
    inventory: dict, schema: dict, stable_paths: set[str]
) -> None:
    effective = inventory["config"].get("effective_defaults")
    if not isinstance(effective, dict):
        fail("config.effective_defaults must be an object")
    required_keys = {
        "paths",
        "schema_representation_defaults",
        "validation_source",
        "validation_test",
        "values",
    }
    if set(effective) != required_keys:
        fail(
            "config.effective_defaults must contain exactly paths, "
            "schema_representation_defaults, validation_source, validation_test, "
            "and values"
        )

    paths = effective["paths"]
    if not isinstance(paths, list) or not paths or not all(
        isinstance(path, str) and path for path in paths
    ):
        fail("config.effective_defaults.paths must be a non-empty string list")
    require_sorted_unique(paths, "config.effective_defaults.paths")
    if paths != list(EXPECTED_EFFECTIVE_DEFAULT_PATHS):
        fail("config.effective_defaults.paths must match the exact twelve-path scoped set")
    schema_defaults = effective["schema_representation_defaults"]
    if schema_defaults != EXPECTED_SCHEMA_REPRESENTATION_DEFAULTS:
        fail(
            "config.effective_defaults.schema_representation_defaults must match "
            "the exact three-path representation map"
        )
    values = effective["values"]
    if (
        not isinstance(values, dict)
        or list(values) != list(EXPECTED_EFFECTIVE_DEFAULT_ASSERTION_PATHS)
        or not all(isinstance(value, str) and value for value in values.values())
    ):
        fail(
            "config.effective_defaults.values must pin one expected literal for "
            "each of the eleven scalar scoped paths, in sorted order"
        )
    for path in paths:
        definition, separator, field = path.partition(".")
        if not separator or "." in field or path not in stable_paths:
            fail(f"effective default path {path!r} is not a stable config field")
        property_schema = schema_definition(schema, definition)["properties"][field]
        if path in schema_defaults:
            if property_schema.get("default", object()) != schema_defaults[path]:
                fail(
                    f"schema representation default for {path!r} drifted from the "
                    "pinned non-effective value"
                )
        elif "default" in property_schema:
            fail(
                f"contextual effective default {path!r} must not claim a static JSON Schema default"
            )
        description = property_schema.get("description")
        if not isinstance(description, str) or not description.strip():
            fail(f"contextual effective default {path!r} has no schema description")

    source_name = effective["validation_source"]
    test = effective["validation_test"]
    if not isinstance(source_name, str) or not source_name:
        fail("config.effective_defaults.validation_source must be a source path")
    if not isinstance(test, str) or not test:
        fail("config.effective_defaults.validation_test must be a test name")
    source_path = ROOT / safe_relative_path(
        source_name, "effective-default validation source"
    )
    try:
        source = source_path.read_text()
    except OSError as error:
        fail(f"cannot read effective-default validation source {source_name}: {error}")
    test_region = named_rust_test_region(source, test)
    if test_region is None:
        fail(f"effective-default validation test {test!r} is not a live named test")
    check_effective_default_assertion_block(test_region, test, values)
    expect_checker_failure(
        lambda: check_effective_default_assertion_block(
            EFFECTIVE_DEFAULT_ASSERTION_RE.sub("", test_region), test, values
        ),
        "must assert exactly the eleven scalar scoped full paths",
        "missing effective-default runtime assertion block",
    )
    for broken_macro, label in (
        (
            test_region.replace("$actual, $expected", "$expected, $expected"),
            "vacuous macro",
        ),
        (
            re.sub(
                r"assert_eq!\(\s*\$actual\s*,\s*\$expected\s*,.*?\);",
                "",
                test_region,
                count=1,
                flags=re.DOTALL,
            ),
            "no-op macro",
        ),
    ):
        expect_checker_failure(
            lambda broken_macro=broken_macro: check_effective_default_assertion_block(
                broken_macro, test, values
            ),
            "no runtime-vs-expected assertion macro",
            label,
        )
    expect_checker_failure(
        lambda: check_effective_default_assertion_block(
            re.sub(
                r'("Neighbor\.hold_time"\s*,\s*hold_time\s*,\s*)\d+',
                r"\g<1>120",
                test_region,
            ),
            test,
            values,
        ),
        "for 'Neighbor.hold_time' but the inventory pins 90",
        "changed contextual default literal",
    )
    expect_checker_failure(
        lambda: check_effective_default_assertion_block(
            EFFECTIVE_FAMILY_ASSERTION_RE.sub("", test_region), test, values
        ),
        "must assert exactly the four typed family-resolution cases",
        "missing effective-family runtime rows",
    )
    expect_checker_failure(
        lambda: check_effective_default_assertion_block(
            test_region.replace("$actual.as_slice()", "$expected", 1), test, values
        ),
        "no typed runtime-vs-expected family assertion macro",
        "vacuous effective-family macro",
    )
    for linkage in ("parse_strict(", "resolve_neighbor("):
        if linkage not in test_region:
            fail(
                f"effective-default validation test {test!r} does not exercise {linkage[:-1]}"
            )

    config_source = "\n".join(
        (ROOT / path).read_text()
        for path in ("src/config/mod.rs", "src/config/resolution.rs")
    )
    peer_manager_source = (ROOT / "src/peer_manager/mod.rs").read_text()
    check_dynamic_neighbor_limit_linkage(config_source, peer_manager_source)
    expect_checker_failure(
        lambda: check_dynamic_neighbor_limit_linkage(
            config_source.replace(
                ".unwrap_or(DEFAULT_DYNAMIC_NEIGHBOR_LIMIT)",
                ".unwrap_or(100)",
                1,
            ),
            peer_manager_source,
        ),
        "Config::effective_dynamic_neighbor_limit must resolve the shared "
        "DEFAULT_DYNAMIC_NEIGHBOR_LIMIT",
        "literal dynamic-neighbor-limit fallback",
    )
    expect_checker_failure(
        lambda: check_dynamic_neighbor_limit_linkage(
            config_source,
            peer_manager_source.replace(
                "current_config.effective_dynamic_neighbor_limit()",
                "current_config.global.dynamic_neighbor_limit.unwrap_or(100)",
                1,
            ),
        ),
        "PeerManager must consume Config::effective_dynamic_neighbor_limit",
        "bypassed dynamic-neighbor-limit accessor",
    )


def check_contextual_posture_linkage(test_region: str, role: str, test: str) -> None:
    for needle, duty in CONTEXTUAL_POSTURE_LINKAGE[role]:
        if needle not in test_region:
            fail(f"contextual posture {role} test {test!r} does not {duty}")


def check_contextual_posture(inventory: dict, stable_paths: set[str]) -> None:
    posture = inventory["config"].get("contextual_posture")
    if not isinstance(posture, dict) or set(posture) != {
        "paths",
        "validation_source",
        "validation_tests",
    }:
        fail(
            "config.contextual_posture must contain exactly paths, validation_source, "
            "and validation_tests"
        )
    if posture["paths"] != list(EXPECTED_CONTEXTUAL_POSTURE_PATHS):
        fail("config.contextual_posture.paths must be the exact RFC 8212 posture pair")
    for path in posture["paths"]:
        if path not in stable_paths:
            fail(f"contextual posture path {path!r} is not a stable config field")
    tests = posture["validation_tests"]
    if not isinstance(tests, dict) or list(tests) != sorted(CONTEXTUAL_POSTURE_LINKAGE):
        fail(
            "config.contextual_posture.validation_tests must name exactly the "
            f"{', '.join(sorted(CONTEXTUAL_POSTURE_LINKAGE))} tests, sorted"
        )
    source_name = posture["validation_source"]
    source_path = ROOT / safe_relative_path(source_name, "contextual posture source")
    try:
        source = source_path.read_text()
    except OSError as error:
        fail(f"cannot read contextual posture source {source_name}: {error}")
    for role, test in tests.items():
        if not isinstance(test, str) or not test:
            fail(f"config.contextual_posture.validation_tests.{role} must be a test name")
        test_region = named_rust_test_region(source, test)
        if test_region is None:
            fail(f"contextual posture {role} test {test!r} is not a live named test")
        check_contextual_posture_linkage(test_region, role, test)
        for needle, duty in CONTEXTUAL_POSTURE_LINKAGE[role]:
            expect_checker_failure(
                lambda needle=needle, region=test_region, role=role, test=test: (
                    check_contextual_posture_linkage(region.replace(needle, ""), role, test)
                ),
                f"does not {duty}",
                f"contextual posture {role} test that does not {duty}",
            )


def check_config(inventory: dict, schema: dict) -> None:
    stable_entries = inventory["config"]["stable_fields"]
    definitions: set[str] = set()
    stable_paths: set[str] = set()
    for entry in stable_entries:
        definition = entry["definition"]
        if definition in definitions:
            fail(f"stable config definition {definition!r} appears twice")
        definitions.add(definition)
        fields = entry["fields"]
        require_sorted_unique(fields, f"config.{definition}.fields")
        properties = schema_definition(schema, definition).get("properties", {})
        for field in fields:
            if field not in properties:
                fail(f"stable config field {definition}.{field} disappeared")
            stable_paths.add(f"{definition}.{field}")
        pinned_schema = stable_config_object_shape(
            schema_definition(schema, definition), fields
        )
        digest = schema_digest(pinned_schema)
        if digest != entry["schema_sha256"]:
            fail(
                f"stable config schema changed for {definition} ({digest}); review selected "
                "properties, required fields, unknown-field policy, and compatibility before "
                "updating the inventory"
            )

    stable_types = inventory["config"]["stable_types"]
    type_names = [entry["definition"] for entry in stable_types]
    require_sorted_unique(type_names, "config.stable_types")
    for entry in stable_types:
        definition = entry["definition"]
        value = strip_descriptions(schema_definition(schema, definition))
        digest = schema_digest(value)
        if digest != entry["schema_sha256"]:
            fail(
                f"stable config type changed for {definition} ({digest}); review enum values, "
                "constraints, and compatibility before updating the inventory"
            )

    classified_definitions = definitions | set(type_names)
    for entry in stable_entries:
        definition = entry["definition"]
        properties = schema_definition(schema, definition).get("properties", {})
        selected = {field: properties[field] for field in entry["fields"]}
        references = set(re.findall(r"#/\$defs/(\w+)", json.dumps(selected)))
        missing_references = sorted(references - classified_definitions)
        if missing_references:
            fail(
                f"stable config fields in {definition} reference unpinned types: "
                f"{', '.join(missing_references)}"
            )

    unstable = inventory["config"]["explicitly_unstable_roots"]
    unstable_paths = [entry["path"] for entry in unstable]
    require_sorted_unique(unstable_paths, "config.explicitly_unstable_roots")
    for entry in unstable:
        path = entry["path"]
        if entry.get("classification") not in ("alpha", "experimental", "outside_v1"):
            fail(f"explicitly unstable config path {path!r} needs a valid classification")
        definition, separator, field = path.partition(".")
        if not separator or field not in schema_definition(schema, definition).get("properties", {}):
            fail(f"explicitly unstable config path {path!r} does not exist")
        if path in stable_paths:
            fail(f"config path {path!r} is both stable and unstable")

    config_properties = set(schema.get("properties", {}))
    classified_roots = {
        path.removeprefix("Config.")
        for path in stable_paths | set(unstable_paths)
        if path.startswith("Config.")
    }
    missing = sorted(config_properties - classified_roots)
    if missing:
        fail(f"top-level config roots are unclassified: {', '.join(missing)}")
    check_effective_defaults(inventory, schema, stable_paths)
    check_contextual_posture(inventory, stable_paths)


RPC_RE = re.compile(
    r"rpc\s+(\w+)\s*\(\s*(stream\s+)?([\w.]+)\s*\)\s*"
    r"returns\s*\(\s*(stream\s+)?([\w.]+)\s*\)"
)
SERVICE_RE = re.compile(r"^service\s+(\w+)\s*\{(.*?)^\}", re.MULTILINE | re.DOTALL)


@lru_cache(maxsize=None)
def parse_services(proto: str) -> dict[str, list[tuple[str, str, str, bool, bool]]]:
    services: dict[str, list[tuple[str, str, str, bool, bool]]] = {}
    for service_match in SERVICE_RE.finditer(proto):
        rows = []
        for rpc_match in RPC_RE.finditer(service_match.group(2)):
            rows.append(
                (
                    rpc_match.group(1),
                    rpc_match.group(3),
                    rpc_match.group(5),
                    rpc_match.group(2) is not None,
                    rpc_match.group(4) is not None,
                )
            )
        services[service_match.group(1)] = rows
    return services


@lru_cache(maxsize=None)
def strip_proto_comments(proto: str) -> str:
    proto = re.sub(r"/\*.*?\*/", "", proto, flags=re.DOTALL)
    return re.sub(r"//[^\n]*", "", proto)


@lru_cache(maxsize=None)
def parse_proto_definitions(proto: str) -> dict[str, str]:
    """Return normalized top-level message/enum declarations by name."""
    definitions: dict[str, str] = {}
    declaration = re.compile(r"(?m)^(message|enum)\s+(\w+)\s*\{")
    for match in declaration.finditer(proto):
        depth = 1
        cursor = match.end()
        while cursor < len(proto) and depth:
            if proto[cursor] == "{":
                depth += 1
            elif proto[cursor] == "}":
                depth -= 1
            cursor += 1
        if depth:
            fail(f"unterminated protobuf {match.group(1)} {match.group(2)}")
        definitions[match.group(2)] = re.sub(r"\s+", " ", proto[match.start() : cursor]).strip()
    return definitions


def message_graph_digest(
    rows: list[tuple[str, str, str, bool, bool]], definitions: dict[str, str]
) -> str:
    return _message_graph_digest(tuple(rows), tuple(sorted(definitions.items())))


@lru_cache(maxsize=None)
def _message_graph_digest(
    rows: tuple[tuple[str, str, str, bool, bool], ...],
    definitions_key: tuple[tuple[str, str], ...],
) -> str:
    definitions = dict(definitions_key)
    selected = message_graph_names(rows, definitions)
    canonical = "\n".join(f"{name}:{definitions[name]}" for name in sorted(selected))
    return hashlib.sha256(canonical.encode()).hexdigest()


def message_graph_names(rows, definitions: dict[str, str]) -> set[str]:
    pending = [type_name.rsplit(".", 1)[-1] for row in rows for type_name in row[1:3]]
    selected: set[str] = set()
    while pending:
        name = pending.pop()
        if name in selected or name not in definitions:
            continue
        selected.add(name)
        words = set(re.findall(r"\w+", definitions[name]))
        for candidate in definitions:
            if candidate not in selected and candidate in words:
                pending.append(candidate)
    return selected


def signature_digest(rows: list[tuple[str, str, str, bool, bool]]) -> str:
    canonical = "\n".join(
        f"{method}:{request}:{response}:{str(client_streaming).lower()}:{str(server_streaming).lower()}"
        for method, request, response, client_streaming, server_streaming in rows
    )
    return hashlib.sha256(canonical.encode()).hexdigest()


def proto_field_re(field: str) -> str:
    return rf"\b{re.escape(field)}\s*=\s*\d+"


def carve_message_fields(
    definitions: dict[str, str], paths: list[str], label: str
) -> dict[str, str]:
    """Remove exact field declarations before a method set's graph digest.

    A carved field's own message types then leave the graph unless another
    pinned field still references them.
    """
    carved = dict(definitions)
    for path in paths:
        message, separator, field = path.partition(".")
        if not separator or message not in carved or not field or field == "*":
            fail(f"{label} excluded protobuf field {path!r} must name one message field")
        pattern = rf"(?<=[{{;}}])[^{{;}}]*{proto_field_re(field)}[^{{;}}]*;"
        body, count = re.subn(pattern, "", carved[message])
        if count != 1:
            fail(f"{label} excluded protobuf field {path!r} disappeared")
        carved[message] = body
    return carved


def check_request_values(
    profile: dict, rows: list, definitions: dict[str, str], label: str
) -> None:
    """A value profile narrows calls: every method must take the profiled request."""
    if not isinstance(profile, dict):
        fail(f"{label}.stable_request_values must map request fields to values")
    for path, values in profile.items():
        message, separator, field = path.partition(".")
        if not separator or message not in definitions or not re.search(
            proto_field_re(field), definitions[message]
        ):
            fail(f"{label} stable request field {path!r} disappeared")
        if (
            not isinstance(values, list)
            or not values
            or not all(type(value) is int for value in values)
            or values != sorted(set(values))
        ):
            fail(f"{label} stable request values for {path!r} must be sorted unique integers")
        for method, request, *_ in rows:
            if request.rsplit(".", 1)[-1] != message:
                fail(
                    f"{label} method {method} takes {request}, not the profiled request "
                    f"{message}; its calls cannot be narrowed by {path!r}"
                )


METHOD_SET_KEYS = {
    "service",
    "methods",
    "signature_sha256",
    "message_graph_sha256",
    "excluded_message_fields",
    "stable_request_values",
}
# Request messages whose inventoried calls are narrowed to a value profile,
# keyed by message name. Every inventoried method taking one must carry exactly
# this profile (the route-reflector-evpn Types 1-5 boundary).
EXPECTED_STABLE_REQUEST_VALUES = {
    "ListPeerEvpnRoutesRequest": {"ListPeerEvpnRoutesRequest.route_type_filter": [1, 2, 3, 4, 5]},
    "ListBestEvpnRoutesRequest": {"ListBestEvpnRoutesRequest.route_type_filter": [1, 2, 3, 4, 5]},
}


def check_method_sets(inventory: dict, services: dict, definitions: dict[str, str]) -> set[str]:
    stable_paths: set[str] = set()
    unstable_fields = set(inventory["grpc"]["explicitly_unstable_message_fields"])
    for class_name in ("stable_method_sets", "scoped_rr_only_method_sets"):
        for entry in inventory["grpc"][class_name]:
            service = entry["service"]
            if service not in services:
                fail(f"gRPC service {service!r} disappeared")
            methods = entry["methods"]
            if len(methods) != len(set(methods)):
                fail(f"gRPC method set {service} contains duplicates")
            wanted = set(methods)
            rows = [row for row in services[service] if row[0] in wanted]
            found = {row[0] for row in rows}
            missing = sorted(wanted - found)
            if missing:
                fail(f"stable gRPC methods disappeared from {service}: {', '.join(missing)}")
            label = f"grpc.{class_name}.{service}"
            unknown = sorted(set(entry) - METHOD_SET_KEYS)
            if unknown:
                fail(f"{label} has unknown keys {unknown}")
            profile = entry.get("stable_request_values", {})
            check_request_values(profile, rows, definitions, label)
            # A missing or widened profile would silently promote every call.
            # The narrowed requests are pinned here, so dropping, misspelling
            # or widening a profile in the inventory alone fails.
            for _, request, *_ in rows:
                expected = EXPECTED_STABLE_REQUEST_VALUES.get(request.rsplit(".", 1)[-1])
                if expected is not None and profile != expected:
                    fail(
                        f"{label} stable request profile for {request} must be {expected}, "
                        f"got {profile or 'none'}; review the narrowed call contract"
                    )
            excluded = entry.get("excluded_message_fields", [])
            require_sorted_unique(excluded, f"{label}.excluded_message_fields")
            outside_unstable = sorted(set(excluded) - unstable_fields)
            if outside_unstable:
                fail(
                    f"{label} excludes fields that are not explicitly unstable: {outside_unstable}"
                )
            graph_definitions = carve_message_fields(definitions, excluded, label)
            digest = signature_digest(rows)
            if digest != entry["signature_sha256"]:
                fail(
                    f"stable gRPC signature changed for {service} ({digest}); review request/response "
                    "messages, streaming modes, and compatibility before updating the inventory"
                )
            graph_digest = message_graph_digest(rows, graph_definitions)
            if graph_digest != entry["message_graph_sha256"]:
                fail(
                    f"stable protobuf message graph changed for {service} ({graph_digest}); "
                    "review field numbers/types/enums and additive compatibility before updating the inventory"
                )
            for method in methods:
                path = f"/rustbgpd.v1.{service}/{method}"
                if path in stable_paths:
                    fail(f"gRPC method {path} is classified twice")
                stable_paths.add(path)
    return stable_paths


def check_retired_methods(inventory: dict, services: dict) -> None:
    """Protobuf cannot reserve RPC names, so a removed method's name stays retired here."""
    retired = inventory["grpc"]["retired_methods"]
    require_sorted_unique(retired, "grpc.retired_methods")
    for surface in retired:
        service, _, method = surface.partition(".")
        if method in {row[0] for row in services.get(service, [])}:
            fail(f"retired gRPC method {surface!r} must not be reused")


def check_grpc(inventory: dict) -> None:
    proto_path = ROOT / inventory["grpc"]["proto"]
    try:
        proto = strip_proto_comments(proto_path.read_text())
    except OSError as error:
        fail(f"cannot read {proto_path.relative_to(ROOT)}: {error}")
    services = parse_services(proto)
    definitions = parse_proto_definitions(proto)
    check_retired_methods(inventory, services)
    stable_paths = check_method_sets(inventory, services, definitions)
    unstable_fields = inventory["grpc"]["explicitly_unstable_message_fields"]
    require_sorted_unique(unstable_fields, "grpc.explicitly_unstable_message_fields")
    for path in unstable_fields:
        message, separator, field = path.partition(".")
        if not separator or message not in definitions:
            fail(f"explicitly unstable protobuf field {path!r} has no message")
        if field != "*" and not re.search(
            rf"\b{re.escape(field)}\b\s*=\s*\d+", definitions[message]
        ):
            fail(f"explicitly unstable protobuf field {path!r} disappeared")
    outside = inventory["grpc"]["explicitly_outside_v1"]
    if len(outside) != len(set(outside)):
        fail("grpc.explicitly_outside_v1 contains duplicates")
    outside_native: set[tuple[str, str]] = set()
    for surface in outside:
        if surface == "gnmi.gNMI":
            continue
        service, separator, method = surface.partition(".")
        if service not in services:
            fail(f"outside-v1 gRPC service {service!r} disappeared")
        if separator:
            available = {row[0] for row in services[service]}
            if method not in available:
                fail(f"outside-v1 gRPC method {surface!r} disappeared")
            stable_path = f"/rustbgpd.v1.{service}/{method}"
            if stable_path in stable_paths:
                fail(f"gRPC method {surface!r} is both inventoried and outside v1")
            outside_native.add((service, method))
        else:
            outside_native.update((service, row[0]) for row in services[service])
    stable_native = {
        (path.split(".", 2)[2].split("/", 1)[0], path.rsplit("/", 1)[1])
        for path in stable_paths
    }
    all_native = {(service, row[0]) for service, rows in services.items() for row in rows}
    unclassified = sorted(all_native - stable_native - outside_native)
    if unclassified:
        fail(f"native gRPC methods are unclassified: {unclassified}")
    authz_paths = {entry["path"] for entry in load_json(GRPC_INVENTORY_PATH)["methods"]}
    missing_authz = sorted(stable_paths - authz_paths)
    if missing_authz:
        fail(f"stable gRPC methods disappeared from authorization inventory: {missing_authz}")
    check_operator_names(inventory, services, definitions, stable_native, operator_text())


def operator_text() -> str:
    """Do not count machine inventories, test fixtures or release history as help."""
    pages = [ROOT / path for path in (
        "README.md", "SECURITY.md", "SUPPORT.md", "crates/cli/README.md", "docs/README.md",
    )]
    for directory in ("reference", "how-to", "tutorials", "explanation", "cookbook", "grafana"):
        pages.extend((ROOT / "docs" / directory).rglob("*.md"))
    for directory in ("examples", "labs", "integrations", "tools"):
        pages.extend((ROOT / directory).rglob("*.md"))
    return "\n".join(page.read_text() for page in pages)


def check_operator_names(inventory, services, definitions, methods, text):
    """Require a whole-name mention, not a separate page for every use of a name."""
    words = set(re.findall(r"\w+", text))
    missing = []

    def require(page, names):
        absent = sorted(set(names) - words)
        if absent:
            missing.append(f"{page}: {', '.join(absent)}")

    # Drop excluded edges before walking: their message types need not be stable.
    excluded = inventory["grpc"]["explicitly_unstable_message_fields"]
    visible = {name: body for name, body in definitions.items() if f"{name}.*" not in excluded}
    graph = carve_message_fields(visible, [p for p in excluded if not p.endswith(".*")], "docs")
    rows = [row for service, entries in services.items() for row in entries
            if (service, row[0]) in methods]
    api = {method for _, method in methods}
    for name in message_graph_names(rows, graph):
        if graph[name].startswith("message "):
            api.update(re.findall(r"\b(\w+)\s*=\s*\d+", graph[name]))
    api.update(inventory["grpc"]["resource_exhausted_reasons"])
    require("docs/reference/api.md", api)
    keys = (key for item in inventory["config"]["stable_fields"] for key in item["fields"])
    require("docs/reference/configuration.md", keys)
    metrics = inventory["metrics"]
    require("docs/reference/operations.md", (
        item["name"] for item in metrics["stable_series"] + metrics["scoped_rr_only_series"]
    ))
    cli = inventory["cli"]
    for contract in cli["versioned_json_contracts"] + cli["test_pinned_json_contracts"]:
        shapes = [contract, *contract.get("nested_json_contracts", []),
                  *contract.get("record_json_contracts", {}).values()]
        require(f"crates/cli/README.md ({contract['id']})", (
            key for shape in shapes for kind in ("required_json_types", "optional_json_types")
            for key in shape.get(kind, {})
        ))
    # Commands such as `neighbor <addr> enable` take the address before the action.
    commands = " " + re.sub(r"[^\w -]+", " ", text.replace("neighbor <addr> ", "neighbor ")) + " "
    for path in cli["stable_command_paths"] + cli["scoped_rr_only_command_paths"]:
        if f" {path} " not in commands:
            missing.append(f"crates/cli/README.md: {path}")
    if missing:
        fail("stable names missing from operator docs; document in " + "; ".join(missing))


METRIC_TYPES = {"Counter": "counter", "Gauge": "gauge", "Histogram": "histogram"}


@lru_cache(maxsize=None)
def metric_definition(source: str, name: str) -> tuple[str, list[str]] | None:
    """Return the type and label keys of a scalar counter or metric vector."""
    matches = list(
        re.finditer(
            rf'\b(?:(IntCounter)::new\(\s*|(\w+)::new\(\s*(?:Histogram)?Opts::new\(\s*)'
            rf'"{re.escape(name)}"',
            source,
        )
    )
    if len(matches) != 1:
        return None
    match = matches[0]
    if match.group(1):
        return "counter", []
    kind = next((value for key, value in METRIC_TYPES.items() if key in match.group(2)), None)
    # The help string ends at `",`; the first `), &[...]` after it is the label list.
    labels = re.compile(r"\"\s*,?\s*\)\s*,\s*&\[([^\]]*)\]").search(source, match.end())
    if kind is None or labels is None or "::new(" in source[match.end() : labels.start()]:
        return None
    return kind, re.findall(r"\"([^\"]+)\"", labels.group(1))


def production_rust_sources(root: Path) -> dict[str, str]:
    """Comment-stripped non-test Rust sources that can emit metric labels.

    Files under `tests` paths, and files whose `mod` declaration is test-gated
    (with their submodules), are dropped; test-gated items are stripped.
    """
    files = {
        path: strip_rust_comments(path.read_text())
        for path in sorted([*root.glob("src/**/*.rs"), *root.glob("crates/*/src/**/*.rs")])
        if "tests" not in path.relative_to(root).parts
        and path.stem != "tests"
        and not path.stem.endswith("_tests")
    }
    gated: set[Path] = set()
    for path, text in files.items():
        inner = re.match(r"\s*(?:#!\[[^\]]*\]\s*)*#!\[cfg\((.*?)\)\]", text, re.DOTALL)
        if inner and cfg_is_test_only(inner.group(1)):
            gated.add(path)
        directory = path.parent if path.name in {"lib.rs", "main.rs", "mod.rs"} else (
            path.parent / path.stem
        )
        position = 0
        while found := cfg_attribute(text, position):
            predicate, item_start, position = found
            declaration = MOD_DECLARATION_RE.match(text, item_start)
            if declaration and cfg_is_test_only(predicate):
                name = declaration.group(1)
                gated.update({directory / f"{name}.rs", directory / name})
    gated_parts = {tuple(gate.relative_to(root).parts) for gate in gated}
    result: dict[str, str] = {}
    for path, text in files.items():
        relative = path.relative_to(root)
        parts = relative.parts
        if any(parts[:length] in gated_parts for length in range(1, len(parts) + 1)):
            continue
        result[str(relative)] = strip_cfg_test_items(text)
    return result


MOD_DECLARATION_RE = re.compile(
    r"\s*(?:#\[[^\]]*\]\s*)*(?:pub(?:\([^)]*\))?\s+)?mod\s+(\w+)\s*;"
)
CFG_ATTRIBUTE_RE = re.compile(r"#\[cfg\(")


def cfg_attribute(text: str, position: int) -> tuple[str, int, int] | None:
    """Next `#[cfg(...)]` at or after `position`: (predicate, item start, attribute start + 1)."""
    match = CFG_ATTRIBUTE_RE.search(text, position)
    if match is None:
        return None
    depth, cursor = 1, match.end()
    while cursor < len(text) and depth:
        depth += {"(": 1, ")": -1}.get(text[cursor], 0)
        cursor += 1
    close = text.find("]", cursor - 1)
    if close < 0:
        return None
    return text[match.end() : cursor - 1], close + 1, match.start() + 1


def cfg_is_test_only(predicate: str) -> bool:
    """Whether a cfg predicate names the `test` token, other than a bare `not(test)`.

    Deliberately conservative, not a cfg evaluator. `any(test, x)` or
    `not(all(test, x))` items are also treated as test-only, so evidence they
    hold is ignored (fails closed); only a bare `not(test)` is kept.
    """
    compact = re.sub(r"\s+", "", re.sub(r'"[^"]*"', '""', predicate))
    return re.search(r"\btest\b", compact) is not None and compact != "not(test)"


ITEM_KEYWORD_RE = re.compile(
    r"\s*(?:#\[[^\]]*\]\s*)*(?:pub(?:\([^)]*\))?\s+)?(?:(?:async|unsafe|const|extern)\s+)*"
    r"(fn|mod|impl|trait|struct|enum|union)\b"
)


ITEM_DELIMITER_RE = re.compile(r"[()\[\]{};,]")
ELSE_RE = re.compile(r"\s*else\b")


def item_extent(text: str, start: int) -> int:
    """End of the item, statement, field or block that begins at `start`."""
    keyword = ITEM_KEYWORD_RE.match(text, start)
    depth = 0
    delimiters = ITEM_DELIMITER_RE.finditer(text, start)
    for delimiter in delimiters:
        char = delimiter.group()
        if char in "([":
            depth += 1
        elif char in ")]":
            depth -= 1
        elif depth == 0:
            if char == ";" or (char == "," and keyword is None):
                return delimiter.end()
            if char == "}":
                return delimiter.start()
            if char == "{":
                braces = 1
                for inner in delimiters:
                    inner_char = inner.group()
                    if inner_char == "{":
                        braces += 1
                    elif inner_char == "}":
                        braces -= 1
                        if braces == 0:
                            cursor = inner.end()
                            # A gated `if` statement also owns its `else`/`else if` branches.
                            if keyword is None and (branch := ELSE_RE.match(text, cursor)):
                                cursor = branch.end()
                                break
                            return cursor
                else:
                    return len(text)
    return len(text)


@lru_cache(maxsize=None)
def strip_cfg_test_items(text: str) -> str:
    """Drop every attribute-gated item whose cfg predicate is test-only."""
    position = 0
    while found := cfg_attribute(text, position):
        predicate, item_start, position = found
        if cfg_is_test_only(predicate):
            text = text[: position - 1] + text[item_extent(text, item_start) :]
            position -= 1
    return text


def call_arguments(text: str, start: int) -> list[str] | None:
    """Top-level arguments of the call whose `(` ends just before `start`."""
    depth, cursor, index, arguments, in_string = 0, start, start, [], False
    while index < len(text):
        char = text[index]
        if in_string:
            if char == "\\":
                index += 1
            elif char == '"':
                in_string = False
        elif char == '"':
            in_string = True
        elif char in "([{":
            depth += 1
        elif char in ")]}":
            if depth == 0:
                arguments.append(text[cursor:index].strip())
                return [argument for argument in arguments if argument]
            depth -= 1
        elif char == "," and depth == 0:
            arguments.append(text[cursor:index].strip())
            cursor = index + 1
        index += 1
    return None


@lru_cache(maxsize=None)
def _function_open_ends(text: str) -> dict[str, tuple[int, ...]]:
    found: dict[str, list[int]] = {}
    for match in re.finditer(r"(?=\bfn\s+(\w+)\s*\([^)]*\)[^{]*\{())", text):
        found.setdefault(match.group(1), []).append(match.end(2))
    return {name: tuple(ends) for name, ends in found.items()}


@lru_cache(maxsize=None)
def _label_function_values_for(text: str, function: str) -> frozenset[str]:
    values: set[str] = set()
    for open_end in _function_open_ends(text).get(function, ()):
        depth, end = 1, open_end
        while end < len(text) and depth:
            depth += {"{": 1, "}": -1}.get(text[end], 0)
            end += 1
        body = text[open_end:end]
        values.update(re.findall(r"=>\s*\"([^\"]+)\"", body))
        # A label function that delegates to the wire table returns the
        # canonical configuration family labels.
        if re.search(r"\brustbgpd_wire::family_label\s*\(", body):
            values.update(canonical_family_labels())
    return frozenset(values)


def label_function_values(sources: dict[str, str], function: str) -> set[str]:
    """String literals a label function returns from its match arms."""
    values: set[str] = set()
    for text in sources.values():
        values.update(_label_function_values_for(text, function))
    return values


def emitted_label_values(
    metric_source: str, sources: dict[str, str], name: str, label: str, defined_labels: list[str]
) -> set[str]:
    """Label values a production call site passes literally, or through a label function.

    Only the setter's argument in that label's position counts: a literal there,
    or the match-arm literals of the function it calls directly or binds with
    `let`. A `param.method()` element counts the arm of `method` for each
    `Enum::Variant` a caller passes as `param`. Unrelated nearby strings are not
    evidence.
    """
    binding = re.search(
        rf"let\s+(\w+)\s*=\s*\w+::new\(\s*(?:Histogram)?Opts::new\(\s*\"{re.escape(name)}\"",
        metric_source,
    )
    if binding is None:
        return set()
    position = defined_labels.index(label)
    values: set[str] = set()
    setters: list[tuple[str, int, str | None]] = []
    # `&[...]` literally, `&helper(...)`, or `&name` bound by `let name = helper(...);`.
    pattern = (
        rf"\.{re.escape(binding.group(1))}\s*\.with_label_values\(\s*&\s*"
        r"(?:\[([^\]]*)\]|(\w+)\s*\(([^()]*)\)|(\w+)\s*\))"
    )
    # A shape check, not a Rust parser. Each traced identifier must
    # have exactly one binding in the setter (its parameter, its `for` header, or
    # one `let name = helper(..);`); any other `let` or assignment of it, and
    # any shape not matched here, fails closed as no evidence.
    for use in _cached_matches(metric_source, pattern):
        functions = list(_function_matches_before(metric_source, use.start()))
        if not functions:
            continue
        setter = functions[-1]
        body = function_body(metric_source, setter)
        if use.group(1) is not None:
            elements = [element.strip() for element in use.group(1).split(",") if element.strip()]
        else:
            call = (use.group(2), use.group(3)) if use.group(2) else None
            if use.group(4):
                name = use.group(4)
                bound = list(
                    re.finditer(rf"\blet\s+{re.escape(name)}\s*=\s*(\w+)\s*\(([^()]*)\)\s*;", body)
                )
                single = len(bound) == 1 and not rebinds(body.replace(bound[0].group(0), "", 1), name)
                call = bound[0].groups() if single else None
            elements = pass_through_elements(metric_source, *call) if call else []
        if len(elements) != len(defined_labels):
            continue
        element = elements[position]
        if element.startswith('"'):
            values.add(element.strip('"'))
            continue
        # `param.method()`: only a parameter traced to its callers' variants counts.
        via = re.fullmatch(r"(\w+)\s*\.\s*(\w+)\(\s*\)", element)
        element, method = via.groups() if via else (element, None)
        # `for element in CONST { ... }` in the setter emits every value of CONST.
        loops = [] if method else list(
            re.finditer(rf"\bfor\s+{re.escape(element)}\s+in\s+([A-Z][A-Z0-9_]*)\s*\{{", body)
        )
        if loops:
            # Code before the header (e.g. a `state = current` log field) is outside its scope.
            if len(loops) == 1 and not rebinds(body[loops[0].end() :], element):
                # The constant lives beside the setter; a module-local path resolves it.
                values.update(
                    const_label_values(
                        {METRIC_PATH: metric_source}, METRIC_PATH, metric_source, loops[0].group(1)
                    )
                )
            continue
        # A `let`, assignment or other `for` binding shadows the parameter.
        if rebinds(body, element) or re.search(
            rf"\bfor\s+\(?[\w\s,]*\b{re.escape(element)}\b[\w\s,]*\)?\s+in\b", body
        ):
            continue
        parameters = [
            part.split(":", 1)[0].strip()
            for part in setter.group(2).split(",")
            if part.strip() and "self" not in part
        ]
        if element in parameters:
            setters.append((setter.group(1), parameters.index(element), method))
    # (function, parameter index, is method, defining file, label method); a
    # method's file is None because its callers are matched by receiver-free
    # `.name(` alone. A label method maps each caller's `Enum::Variant`.
    pending: list[tuple[str, int, bool, str | None, str | None]] = [
        (setter, index, True, None, via) for setter, index, via in setters
    ]
    seen: set[tuple[str, int, bool, str | None, str | None]] = set()
    while pending:
        item = pending.pop()
        if item in seen:
            continue
        seen.add(item)
        setter, index, method, defined_in, via = item
        for path, text in sources.items():
            for is_method, call_start, call_end, prefix in _source_calls(text).get(setter, ()):
                if is_method != method:
                    continue
                if not method and not calls_function(path, text, prefix, setter, defined_in):
                    continue
                arguments = call_arguments(text, call_end)
                if arguments is None or len(arguments) <= index:
                    continue
                argument = arguments[index]
                if via is not None:
                    variant = re.fullmatch(r"(?:\w+::)*(\w+)::(\w+)", argument)
                    if variant:
                        values.update(variant_label_values(sources, *variant.groups(), via))
                    elif re.fullmatch(r"\w+", argument):
                        through = enclosing_parameter(text, call_start, argument)
                        if through:
                            pending.append((*through, None if through[2] else path, via))
                    continue
                literal = re.fullmatch(r"\"([^\"]+)\"", argument)
                if literal:
                    values.add(literal.group(1))
                    continue
                if re.fullmatch(r"(?:\w+::)*[A-Z][A-Z0-9_]*", argument):
                    values.update(const_label_values(sources, path, text, argument))
                    continue
                label_method = re.fullmatch(r"\w+\s*\.\s*(\w+)\(\s*\)", argument)
                if label_method:
                    values.update(label_method_values(sources, path, label_method.group(1)))
                    continue
                direct = re.fullmatch(r"(\w+)\(.*\)", argument, flags=re.DOTALL)
                bound = re.search(
                    rf"\blet\s+{re.escape(argument)}\s*=\s*(\w+)\(", text[:call_start]
                ) if re.fullmatch(r"\w+", argument) else None
                function = (direct or bound).group(1) if (direct or bound) else None
                if function:
                    values.update(label_function_values(sources, function))
                elif re.fullmatch(r"\w+", argument):
                    # A wrapper passing its own parameter through: follow its callers.
                    through = enclosing_parameter(text, call_start, argument)
                    if through:
                        pending.append((*through, None if through[2] else path, None))
    return values


@lru_cache(maxsize=None)
def _enum_declarations(text: str) -> dict[str, int]:
    counts: dict[str, int] = {}
    for match in re.finditer(r"\benum\s+(\w+)\b", text):
        counts[match.group(1)] = counts.get(match.group(1), 0) + 1
    return counts


@lru_cache(maxsize=None)
def _variant_from_home(home: str, enum: str, variant: str, method: str) -> frozenset[str]:
    impls = list(re.finditer(rf"\bimpl\s+{re.escape(enum)}\s*(?=\{{)", home))
    if len(impls) != 1:
        return frozenset()
    block = function_body(home, impls[0])
    pattern = rf"\bfn\s+{re.escape(method)}\s*\(\s*&?\s*self\s*\)\s*->\s*&'static\s+str(?=\s*\{{)"
    methods = list(re.finditer(pattern, block))
    if len(methods) != 1:
        return frozenset()
    whole = re.fullmatch(r"\s*match\s+self\s*\{(.*)\}\s*", function_body(block, methods[0]), re.DOTALL)
    if whole is None:
        return frozenset()
    path = rf"(?:Self|{re.escape(enum)})::(\w+)"
    arms = []
    for arm in filter(None, split_top_level(whole.group(1), ",")):
        pattern, _, result = arm.partition("=>")
        variants = [part.strip() for part in pattern.split("|")]
        if not result or not all(re.fullmatch(path, part) for part in variants):
            return frozenset()
        if any(re.fullmatch(path, part).group(1) == variant for part in variants):
            arms.append(result.strip())
    if len(arms) != 1:
        return frozenset()
    literal = re.fullmatch(r"\"([^\"]+)\"", arms[0])
    return frozenset({literal.group(1)}) if literal else frozenset()


@lru_cache(maxsize=None)
def _cached_matches(text: str, pattern: str) -> tuple[re.Match[str], ...]:
    return tuple(re.finditer(pattern, text))


@lru_cache(maxsize=None)
def _source_calls(text: str) -> dict[str, tuple[tuple[bool, int, int, str], ...]]:
    calls: dict[str, list[tuple[bool, int, int, str]]] = {}
    for match in re.finditer(
        r"(?<!fn )(?<![\w.:])((?:\w+::)*)(\w+)\s*\(|\.\s*(\w+)\s*\(", text
    ):
        if match.group(3) is not None:
            name = match.group(3)
            entry = (True, match.start(), match.end(), "")
        else:
            name = match.group(2)
            entry = (False, match.start(), match.end(), match.group(1))
        calls.setdefault(name, []).append(entry)
    return {name: tuple(entries) for name, entries in calls.items()}


@lru_cache(maxsize=None)
def _function_matches_before(text: str, position: int) -> tuple[re.Match[str], ...]:
    return tuple(re.finditer(r"\bfn\s+(\w+)\s*\(([^)]*)\)", text[:position]))


def variant_label_values(sources: dict[str, str], enum: str, variant: str, method: str) -> set[str]:
    """The string literal `method` returns for `Enum::Variant`.

    A shape check by name, not a Rust parser. `enum Enum` must be
    declared in exactly one file with exactly one inherent `impl Enum` there,
    holding one `fn method(self) -> &'static str` whose body is one
    `match self { .. }` whose arms are all unguarded or-patterns of the
    enum's own variants, exactly one of them naming the variant and returning
    a string literal. A guard, wildcard or binding arm could make the named
    arm unreachable, so any other shape is no evidence.
    """
    homes = []
    for text in sources.values():
        count = _enum_declarations(text).get(enum, 0)
        if count:
            homes.extend([text] * count)
    if len(homes) != 1:
        return set()
    return set(_variant_from_home(homes[0], enum, variant, method))


# A module-local path for the metric source itself, used to resolve its own constants.
METRIC_PATH = "src/metrics.rs"


@lru_cache(maxsize=None)
def _function_body_from(text: str, definition_end: int) -> str:
    start = text.find("{", definition_end)
    depth, end = 1, start + 1
    while start >= 0 and end < len(text) and depth:
        depth += {"{": 1, "}": -1}.get(text[end], 0)
        end += 1
    return text[start + 1 : end - 1] if start >= 0 else ""


def function_body(text: str, definition: re.Match) -> str:
    """The `{ ... }` body of the function whose signature `definition` starts."""
    return _function_body_from(text, definition.end())


def rebinds(text: str, name: str) -> bool:
    """Whether `text` shadows or assigns `name` (`let ... name`, `name =`, `name[i] +=`)."""
    escaped = re.escape(name)
    return re.search(
        rf"\blet\b[^=;]*\b{escaped}\b|\b{escaped}\s*(?:\[[^\]]*\]\s*)?[-+*/|&^%]?=(?!=)", text
    ) is not None


def split_top_level(text: str, separator: str) -> list[str]:
    """`text` split on `separator` outside brackets and string literals."""
    parts, depth, cursor, index, in_string = [], 0, 0, 0, False
    while index < len(text):
        char = text[index]
        if in_string:
            if char == "\\":
                index += 1
            elif char == '"':
                in_string = False
        elif char == '"':
            in_string = True
        elif char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
        elif char == separator and depth == 0:
            parts.append(text[cursor:index].strip())
            cursor = index + 1
        index += 1
    return [*parts, text[cursor:].strip()]


@lru_cache(maxsize=None)
def pass_through_elements(source: str, helper: str, arguments: str) -> list[str]:
    """A label helper's returned array, rewritten in terms of one call's arguments.

    A shape check, not a Rust parser. The helper must be defined once
    in the metric source, and its body must be `let` statements binding no
    returned identifier and `assert!`-family statements, then one tail array of
    its own parameters or string literals, with no `return`. Any other shape
    yields no elements, so its call sites are no evidence.
    """
    definitions = list(re.finditer(rf"\bfn\s+{re.escape(helper)}\s*(?:<[^>{{]*>)?\s*\(", source))
    if len(definitions) != 1:
        return []
    parameters = [
        part.split(":", 1)[0].strip() for part in call_arguments(source, definitions[0].end()) or []
    ]
    passed = [argument.strip() for argument in arguments.split(",") if argument.strip()]
    body = function_body(source, definitions[0])
    *statements, tail = split_top_level(body, ";")
    returned = re.fullmatch(r"\[([^\[\]]*)\]", tail)
    if returned is None or re.search(r"\breturn\b", body) or len(passed) != len(parameters):
        return []
    elements = [part.strip() for part in returned.group(1).split(",") if part.strip()]
    for statement in statements:
        binding = re.fullmatch(r"let\b([^=]*)=.*", statement, flags=re.DOTALL)
        if binding:
            if any(re.search(rf"\b{re.escape(element)}\b", binding.group(1)) for element in elements):
                return []
        elif not re.fullmatch(r"(?:debug_)?assert(?:_eq|_ne)?!\s*\(.*\)", statement, flags=re.DOTALL):
            return []
    mapped = []
    for element in elements:
        if element in parameters:
            mapped.append(passed[parameters.index(element)])
        elif re.fullmatch(r"\"[^\"]+\"", element):
            mapped.append(element)
        else:
            return []
    return mapped


def label_method_values(sources: dict[str, str], path: str, method: str, depth: int = 0) -> set[str]:
    """String literals a `receiver.method()` label call returns.

    A shape check resolved by name, not receiver type or a Rust parser.
    The method must be the only `fn method(self) -> &'static str` in the calling
    crate, and its body exactly one `match self { .. }` whose arms are each a
    string literal or one delegated `binding.method()` meeting the same rule.
    Any other shape is no evidence.
    """
    origin = rust_module(path)
    if origin is None or depth > 4:
        return set()
    found = [
        (candidate, body)
        for candidate, text in sources.items()
        if (rust_module(candidate) or ("",))[0] == origin[0]
        for body in _label_method_bodies(text, method)
    ]
    if len(found) != 1:
        return set()
    candidate, body = found[0]
    whole = re.fullmatch(r"\s*match\s+self\s*\{(.*)\}\s*", body, re.DOTALL)
    if whole is None:
        return set()
    values: set[str] = set()
    for arm in filter(None, split_top_level(whole.group(1), ",")):
        result = arm.split("=>", 1)[1].strip() if "=>" in arm else ""
        literal = re.fullmatch(r"\"([^\"]+)\"", result)
        delegated = re.fullmatch(r"\w+\s*\.\s*(\w+)\(\s*\)", result)
        found_values = (
            {literal.group(1)} if literal
            else label_method_values(sources, candidate, delegated.group(1), depth + 1)
            if delegated else set()
        )
        if not found_values:
            return set()
        values.update(found_values)
    return values


@lru_cache(maxsize=None)
def _label_method_bodies(text: str, method: str) -> tuple[str, ...]:
    pattern = rf"\bfn\s+{re.escape(method)}\s*\(\s*&?\s*self\s*\)\s*->\s*&'static\s+str(?=\s*\{{)"
    return tuple(_function_body_from(text, match.end()) for match in re.finditer(pattern, text))


@lru_cache(maxsize=None)
def rust_module(path: str) -> tuple[str, tuple[str, ...]] | None:
    """(source root, module path) of a Rust file under a `src` directory."""
    parts = Path(path).parts
    if "src" not in parts:
        return None
    root = parts.index("src")
    module = [*parts[root + 1 : -1], Path(parts[-1]).stem]
    if module[-1] in {"lib", "main", "mod"}:
        module.pop()
    return "/".join(parts[: root + 1]), tuple(module)


@lru_cache(maxsize=None)
def use_imports(text: str) -> dict[str, list[str]]:
    """Names a file's `use` declarations bring into scope, mapped to their paths."""
    imports: dict[str, list[str]] = {}

    def add(prefix: list[str], tree: str) -> None:
        tree = tree.strip()
        braced = re.fullmatch(r"((?:\w+::)*)\{(.*)\}", tree, flags=re.DOTALL)
        if braced:
            inner = [*prefix, *[seg for seg in braced.group(1).split("::") if seg]]
            depth, start = 0, 0
            body = braced.group(2)
            for position, char in enumerate(body + ","):
                if char == "{":
                    depth += 1
                elif char == "}":
                    depth -= 1
                elif char == "," and depth == 0:
                    if body[start:position].strip():
                        add(inner, body[start:position])
                    start = position + 1
            return
        alias = re.fullmatch(r"((?:\w+::)*\w+)\s+as\s+(\w+)", tree)
        target, name = (alias.group(1), alias.group(2)) if alias else (tree, tree.split("::")[-1])
        if re.fullmatch(r"(?:\w+::)*\w+", target):
            imports[name] = [*prefix, *target.split("::")]

    for declaration in re.finditer(r"\buse\s+([^;]+);", text):
        add([], declaration.group(1))
    return imports


def resolve_module(
    path: str, text: str, segments: list[str], depth: int = 0
) -> tuple[str, tuple[str, ...]] | None:
    """The module a `::` path names from one file, or None when it cannot be told."""
    origin = rust_module(path)
    if origin is None or not segments or depth > 4:
        return None
    root, here = origin
    head, rest = segments[0], segments[1:]
    if head == "crate":
        return root, tuple(rest)
    if head in {"self", "super"}:
        module = list(here)
        while segments and segments[0] in {"self", "super"}:
            if segments.pop(0) == "super":
                if not module:
                    return None
                module.pop()
        return root, (*module, *segments)
    imported = use_imports(text).get(head)
    if imported is not None:
        return resolve_module(path, text, [*imported, *rest], depth + 1)
    if re.search(rf"\bmod\s+{re.escape(head)}\s*[;{{]", text):
        return root, (*here, head, *rest)
    return None


def calls_function(
    path: str, text: str, prefix: str, name: str, defined_in: str | None
) -> bool:
    """Whether a free call `prefix name(` resolves to the function in `defined_in`."""
    if defined_in is None:
        return False
    target = rust_module(defined_in)
    if target is None:
        return False
    segments = [segment for segment in prefix.split("::") if segment]
    if segments:
        return resolve_module(path, text, segments) == target
    if path == defined_in:
        return True
    imported = use_imports(text).get(name)
    return imported is not None and resolve_module(path, text, imported[:-1]) == target


def const_label_values(sources: dict[str, str], path: str, text: str, argument: str) -> set[str]:
    """String literals of the one `const` an argument names from the calling file.

    The constant resolves by its path, or its bare name in the calling module
    or through a `use`; a constant that cannot be resolved to a single
    declaration is no evidence.
    """
    segments = argument.split("::")
    name = segments[-1]
    if len(segments) > 1:
        module = resolve_module(path, text, segments[:-1])
    elif re.search(rf"\bconst\s+{name}\b", text):
        module = rust_module(path)
    else:
        imported = use_imports(text).get(name)
        module = resolve_module(path, text, imported[:-1]) if imported else None
    if module is None:
        return set()
    found = [
        value
        for candidate, body in sources.items()
        if rust_module(candidate) == module
        for value in _const_declarations(body).get(name, ())
    ]
    if len(found) != 1:
        return set()
    return set(re.findall(r"\"([^\"]+)\"", found[0]))


@lru_cache(maxsize=None)
def _const_declarations(text: str) -> dict[str, tuple[str, ...]]:
    found: dict[str, list[str]] = {}
    for match in re.finditer(
        r"(?=\bconst\s+(\w+)\s*:[^=]*=\s*(\[[^\]]*\]|\"[^\"]*\")\s*;())", text
    ):
        found.setdefault(match.group(1), []).append(match.group(2))
    return {name: tuple(values) for name, values in found.items()}


def enclosing_parameter(text: str, position: int, identifier: str) -> tuple[str, int, bool] | None:
    """(function, parameter index, is method) when `identifier` passes a parameter through.

    The identifier is a parameter of the function enclosing `position`, or a
    `for` binding that iterates one. Only that function's callers can then
    supply its values, so a `let`, assignment or `for` binding that shadows
    them before the call is no evidence.
    """
    functions = list(re.finditer(r"\bfn\s+(\w+)\s*(?:<[^>{]*>)?\s*\(", text[:position]))
    if not functions:
        return None
    function = functions[-1]
    arguments = call_arguments(text, function.end())
    if arguments is None:
        return None
    method = any(
        re.fullmatch(r"&?\s*(?:'\w+\s+)?(?:mut\s+)?self", argument) for argument in arguments
    )
    parameters = [
        re.sub(r"^mut\s+", "", argument.split(":", 1)[0].strip())
        for argument in arguments
        if ":" in argument
    ]
    source = identifier
    loops = re.findall(
        rf"\bfor\s+\(?\s*{re.escape(identifier)}\b[^{{;]*?\bin\s+(\w+)",
        text[function.end() : position],
    )
    if identifier not in parameters and loops:
        source = loops[-1]
    if source not in parameters:
        return None
    between = text[function.end() : position]
    if rebinds(between, identifier) or rebinds(between, source):
        return None
    # A `for` binding of the parameter itself shadows it at the call.
    if identifier == source and re.search(
        rf"\bfor\s+\(?[\w\s,]*\b{re.escape(identifier)}\b[\w\s,]*\)?\s+in\b", between
    ):
        return None
    return function.group(1), parameters.index(source), method


def check_metrics(
    inventory: dict, source: str | None = None, emission_sources: dict[str, str] | None = None
) -> None:
    section = inventory.get("metrics")
    expected = {*METRIC_SERIES_KEYS, "source", "diagnostic_series"}
    if not isinstance(section, dict) or set(section) != expected:
        fail(f"metrics must be an object with exactly {sorted(expected)}")
    if source is None:
        path = ROOT / safe_relative_path(section["source"], "metric source")
        try:
            source = strip_rust_comments(path.read_text())
        except OSError as error:
            fail(f"cannot read metric source {section['source']}: {error}")
    # Test-only literals in the metric module itself are not emission evidence.
    source = strip_cfg_test_items(source)
    for key in METRIC_SERIES_KEYS:
        emission_sources = check_metric_series(
            f"metrics.{key}", section[key], source, emission_sources
        )
    check_diagnostic_series(section, source)


def check_diagnostic_series(section: dict, source: str) -> None:
    """Diagnostic name patterns each match a registered series and no pinned one."""
    patterns = section["diagnostic_series"]
    if not isinstance(patterns, list) or not patterns:
        fail("metrics.diagnostic_series must list at least one name pattern")
    require_sorted_unique(patterns, "metrics.diagnostic_series")
    registered = set(
        re.findall(
            r'(?:IntCounter::new\(\s*|(?:Histogram)?Opts::new\(\s*)"(\w+)"',
            source,
        )
    )
    pinned = {entry["name"] for key in METRIC_SERIES_KEYS for entry in section[key]}
    for pattern in patterns:
        if not any(fnmatch.fnmatchcase(name, pattern) for name in registered):
            fail(f"metrics.diagnostic_series pattern {pattern!r} matches no registered metric")
        overlap = sorted(name for name in pinned if fnmatch.fnmatchcase(name, pattern))
        if overlap:
            fail(f"metrics.diagnostic_series pattern {pattern!r} matches pinned series {overlap}")


# The RS/RR floor every stable role relies on, and the scoped EVPN reflector set.
METRIC_SERIES_KEYS = ("stable_series", "scoped_rr_only_series")


def check_metric_series(
    key: str, series, source: str, emission_sources: dict[str, str] | None
) -> dict[str, str] | None:
    if not isinstance(series, list) or not series:
        fail(f"{key} must pin at least one series")
    names = [entry.get("name") for entry in series]
    require_sorted_unique(names, key)
    for entry in series:
        name = entry["name"]
        label = f"{key}.{name}"
        unknown = sorted(set(entry) - {"name", "type", "labels", "label_values", "meaning"})
        if unknown:
            fail(f"{label} has unknown keys {unknown}")
        if not isinstance(entry.get("meaning"), str) or not entry["meaning"].strip():
            fail(f"{label} must state its meaning in the pinned role")
        labels = entry.get("labels")
        if not isinstance(labels, list):
            fail(f"{label}.labels must list the label names")
        require_sorted_unique(labels, f"{label}.labels")
        found = metric_definition(source, name)
        if found is None:
            fail(f"pinned metric {name} disappeared or is not one metric definition")
        kind, defined_labels = found
        if kind != entry.get("type"):
            fail(f"pinned metric {name} changed type: inventory {entry.get('type')!r}, source {kind!r}")
        if sorted(defined_labels) != labels:
            fail(f"pinned metric {name} changed labels: inventory {labels}, source {sorted(defined_labels)}")
        for label_name, values in entry.get("label_values", {}).items():
            if label_name not in labels:
                fail(f"{label}.label_values names unknown label {label_name!r}")
            if not isinstance(values, list) or not values:
                fail(f"{label}.label_values.{label_name} must pin at least one value")
            require_sorted_unique(values, f"{label}.label_values.{label_name}")
            if emission_sources is None:
                emission_sources = production_rust_sources(ROOT)
            emitted = emitted_label_values(source, emission_sources, name, label_name, defined_labels)
            missing = [value for value in values if value not in emitted]
            if missing:
                fail(
                    f"pinned metric {name} label {label_name} values {missing} have no production "
                    "call site or label function emitting them"
                )
    return emission_sources


def semantic_toml_sha256(path: Path) -> str:
    with path.open("rb") as source:
        value = tomllib.load(source)
    canonical = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(canonical).hexdigest()


def file_sha256(path: Path) -> str:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError as error:
        fail(f"cannot read {path.relative_to(ROOT)}: {error}")


def safe_relative_path(value: str, label: str) -> Path:
    path = Path(value)
    if path.is_absolute() or ".." in path.parts:
        fail(f"unsafe {label} path {value!r}")
    return path


def workspace_release() -> tuple[str, tuple[int, int, int]]:
    try:
        manifest = tomllib.loads(WORKSPACE_MANIFEST_PATH.read_text())
        raw = manifest["workspace"]["package"]["version"]
    except (OSError, tomllib.TOMLDecodeError, KeyError, TypeError) as error:
        fail(f"cannot read workspace package version: {error}")
    return parse_workspace_version(raw)


def parse_workspace_version(raw: str) -> tuple[str, tuple[int, int, int]]:
    """Return the release tag and the MAJOR.MINOR.PATCH it is or leads to.

    A candidate such as 1.0.0-rc.1 keeps its own tag but counts as 1.0.0, so it
    never starts a release line of its own.
    """
    match = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)(?:-[0-9A-Za-z.-]+)?", raw)
    if not match:
        fail(f"workspace package version {raw!r} is not MAJOR.MINOR.PATCH[-PRERELEASE]")
    return f"v{raw}", tuple(map(int, match.groups()))


@lru_cache(maxsize=None)
def require_git_tag(tag: str) -> None:
    result = subprocess.run(
        ["git", "cat-file", "-e", f"refs/tags/{tag}^{{commit}}"],
        cwd=ROOT,
        check=False,
        capture_output=True,
    )
    if result.returncode != 0:
        fail(f"required release tag {tag!r} is unavailable; fetch tags before validating")


@lru_cache(maxsize=None)
def tagged_file(tag: str, path: str) -> bytes | None:
    result = subprocess.run(
        ["git", "show", f"refs/tags/{tag}:{path}"],
        cwd=ROOT,
        check=False,
        capture_output=True,
    )
    return result.stdout if result.returncode == 0 else None


ReleaseVersion = tuple[int, int, int]
ReleaseTransition = tuple[ReleaseVersion, ReleaseVersion, bool]


def parse_release_tag(tag: str) -> ReleaseVersion:
    match = re.fullmatch(r"v(\d+)\.(\d+)\.(\d+)", tag)
    if not match:
        fail(f"upgrade exercise release must be a full vMAJOR.MINOR.PATCH tag: {tag!r}")
    return tuple(map(int, match.groups()))


def release_line(version: ReleaseVersion) -> ReleaseVersion:
    return (version[0], version[1], 0)


def release_line_chain_error(
    transitions: list[ReleaseTransition], baseline_version: ReleaseVersion
) -> str | None:
    if not transitions:
        return "at least one consecutive-release upgrade exercise is required"
    if transitions[0][0] != V1_UPGRADE_HISTORY_ORIGIN:
        return "upgrade exercise history must retain the canonical v0.50.0 origin"

    targets = [target for _, target, _ in transitions]
    if targets != sorted(targets) or len(targets) != len(set(targets)):
        return "upgrade exercises must be ordered by unique target release"

    for index, (source, target, milestone_jump) in enumerate(transitions):
        if source[2] != 0 or target[2] != 0:
            return "upgrade exercise endpoints must be release-line anchors with patch zero"
        same_major_next_minor = target[0] == source[0] and target[1] == source[1] + 1
        next_major = target[0] == source[0] + 1 and target[1] == 0
        if milestone_jump:
            if same_major_next_minor or next_major:
                return (
                    "declared milestone jump is between consecutive release lines; "
                    "remove the annotation"
                )
            if target <= source:
                return "declared milestone jump must advance to a later release line"
        elif not (same_major_next_minor or next_major):
            return "upgrade exercise is not between consecutive release lines"
        if index == 0 and next_major:
            return "major-boundary exercise must retain its preceding release-line receipt"
        if index and source != transitions[index - 1][1]:
            return "upgrade exercises must form one contiguous release-line chain"

    expected_target = release_line(baseline_version)
    if transitions[-1][1] != expected_target:
        return (
            "latest upgrade exercise must end at the workspace release-line anchor "
            f"v{expected_target[0]}.{expected_target[1]}.{expected_target[2]}"
        )
    return None


def upgrade_exercise_milestone_jump(exercise: dict) -> bool:
    milestone_jump = exercise.get("milestone_jump", False)
    if not isinstance(milestone_jump, bool):
        fail("upgrade exercise milestone_jump must be a boolean")
    rationale = exercise.get("jump_rationale")
    if milestone_jump and (not isinstance(rationale, str) or not rationale.strip()):
        fail("declared milestone jump requires a non-empty jump_rationale")
    if not milestone_jump and rationale is not None:
        fail("jump_rationale requires a declared milestone jump")
    return milestone_jump


def check_release_line_selftests() -> None:
    v0_49 = (0, 49, 0)
    v0_50 = (0, 50, 0)
    v0_51 = (0, 51, 0)
    v0_52 = (0, 52, 0)
    v0_60 = (0, 60, 0)
    v1_0 = (1, 0, 0)
    cases = [
        ("patch baseline", [(v0_50, v0_51, False)], (0, 51, 1), True),
        (
            "major baseline",
            [(v0_50, v0_51, False), (v0_51, v1_0, False)],
            (1, 0, 0),
            True,
        ),
        (
            "major patch baseline",
            [(v0_50, v0_51, False), (v0_51, v1_0, False)],
            (1, 0, 1),
            True,
        ),
        ("lone major transition", [(v0_50, v1_0, False)], (1, 0, 0), False),
        ("nonzero exercise patch", [(v0_50, (0, 51, 1), False)], (0, 51, 1), False),
        ("skipped minor", [(v0_49, v0_51, False)], (0, 51, 0), False),
        (
            "unordered chain",
            [(v0_51, v0_52, False), (v0_50, v0_51, False)],
            (0, 51, 0),
            False,
        ),
        (
            "duplicate target",
            [(v0_50, v0_51, False), (v0_50, v0_51, False)],
            (0, 51, 0),
            False,
        ),
        (
            "disconnected chain",
            [(v0_49, v0_50, False), (v0_51, v0_52, False)],
            (0, 52, 0),
            False,
        ),
        (
            "rewritten history origin",
            [(v0_49, v0_50, False), (v0_50, v1_0, False)],
            (1, 0, 0),
            False,
        ),
        ("stale target", [(v0_50, v0_51, False)], (0, 52, 1), False),
        (
            "declared milestone jump",
            [(v0_50, v0_51, False), (v0_51, v0_60, True)],
            (0, 60, 0),
            True,
        ),
        (
            "undeclared milestone gap",
            [(v0_50, v0_51, False), (v0_51, v0_60, False)],
            (0, 60, 0),
            False,
        ),
        (
            "consecutive declared jump",
            [(v0_50, v0_51, True)],
            (0, 51, 0),
            False,
        ),
        (
            "milestone jump breaks contiguity",
            [(v0_50, v0_51, False), (v0_52, v0_60, True)],
            (0, 60, 0),
            False,
        ),
    ]
    for label, transitions, baseline_version, expected_valid in cases:
        valid = release_line_chain_error(transitions, baseline_version) is None
        if valid != expected_valid:
            fail(f"internal release-line regression self-test failed: {label}")

    for raw, expected in (
        ("1.0.0", ("v1.0.0", v1_0)),
        ("0.51.1", ("v0.51.1", (0, 51, 1))),
        ("1.0.0-rc.1", ("v1.0.0-rc.1", v1_0)),
    ):
        if parse_workspace_version(raw) != expected:
            fail(f"internal release-line regression self-test failed: workspace version {raw}")
    for raw in ("1.0", "1.0.0-", "1.0.0rc1", "v1.0.0"):
        expect_checker_failure(
            lambda raw=raw: parse_workspace_version(raw),
            "is not MAJOR.MINOR.PATCH",
            f"workspace version {raw!r}",
        )
    expect_checker_failure(
        lambda: parse_release_tag("v1.0.0-rc.1"),
        "must be a full vMAJOR.MINOR.PATCH tag",
        "candidate as an upgrade exercise endpoint",
    )

    undeclared_gap = release_line_chain_error(
        [(v0_50, v0_51, False), (v0_51, v0_60, False)], v0_60
    )
    if undeclared_gap != "upgrade exercise is not between consecutive release lines":
        fail(
            "internal release-line regression self-test failed: "
            "undeclared milestone gap message"
        )

    if upgrade_exercise_milestone_jump(
        {"milestone_jump": True, "jump_rationale": "deliberate release-line jump"}
    ) is not True:
        fail(
            "internal release-line regression self-test failed: "
            "declared milestone jump annotation"
        )
    if upgrade_exercise_milestone_jump({}) is not False:
        fail(
            "internal release-line regression self-test failed: "
            "unannotated exercise default"
        )
    for exercise, expected, label in (
        ({"milestone_jump": True}, "non-empty jump_rationale", "jump without rationale"),
        (
            {"milestone_jump": True, "jump_rationale": " "},
            "non-empty jump_rationale",
            "jump with blank rationale",
        ),
        (
            {"jump_rationale": "orphan"},
            "requires a declared milestone jump",
            "rationale without jump",
        ),
    ):
        expect_checker_failure(
            lambda exercise=exercise: upgrade_exercise_milestone_jump(exercise),
            expected,
            label,
        )


def fixture_files(fixture_directory: Path) -> list[str]:
    actual_files = []
    for path in fixture_directory.rglob("*"):
        relative_path = str(path.relative_to(fixture_directory))
        if path.is_symlink():
            fail(f"upgrade fixture {relative_path!r} must not be a symlink")
        if path.is_dir():
            continue
        if not path.is_file():
            fail(f"upgrade fixture {relative_path!r} must be a regular file")
        actual_files.append(relative_path)
    return sorted(actual_files)


def check_archived_fixture_directories(
    fixtures_root: Path, exercised: set[str], tagged=tagged_file
) -> None:
    """Anchor every `<tag>/<role>/` directory no exercise names to its tag.

    A staged next-release fixture, and any role other than the exercised one,
    must equal `<tag>:examples/<role>/` byte for byte. A tag that carries a
    stable role's example, from that role's first owed release on, owes that
    role's fixture directory.
    """
    for tag_directory in sorted(fixtures_root.iterdir()):
        tag = tag_directory.name
        if tag_directory.is_symlink() or not tag_directory.is_dir():
            fail(f"archived fixture entry {FIXTURES_ROOT}/{tag} must be a tag directory")
        version = parse_release_tag(tag)
        require_git_tag(tag)
        for role_directory in sorted(tag_directory.iterdir()):
            role = role_directory.name
            archived = f"{FIXTURES_ROOT}/{tag}/{role}"
            if role_directory.is_symlink() or not role_directory.is_dir():
                fail(f"archived fixture entry {archived} must be a role directory")
            if archived in exercised:
                continue
            file_names = fixture_files(role_directory)
            if "config.toml" not in file_names:
                fail(f"archived fixture directory {archived} must contain config.toml")
            for name in file_names:
                if (role_directory / name).read_bytes() != tagged(
                    tag, f"examples/{role}/{name}"
                ):
                    fail(
                        f"archived fixture {archived}/{name} does not match "
                        f"{tag}:examples/{role}/{name}"
                    )
        for role, first_owed in STABLE_FIXTURE_ROLES.items():
            if (
                version >= first_owed
                and tagged(tag, f"examples/{role}/config.toml") is not None
                and not (tag_directory / role).is_dir()
            ):
                fail(
                    f"{tag} carries examples/{role}/config.toml but "
                    f"{FIXTURES_ROOT}/{tag}/{role} is not archived"
                )


def check_archived_fixture_directory_selftests() -> None:
    """Synthetic tree and tag lookup: independent of what is staged on disk."""
    tag = f"v{'.'.join(map(str, V1_UPGRADE_HISTORY_ORIGIN))}"
    with tempfile.TemporaryDirectory() as scratch:
        root = Path(scratch)
        for role in STABLE_FIXTURE_ROLES:
            (root / tag / role).mkdir(parents=True)
            (root / tag / role / "config.toml").write_bytes(b"tagged")

        def carried(_tag: str, path: str) -> bytes | None:
            return b"tagged" if path.endswith("/config.toml") else None

        check_archived_fixture_directories(root, set(), carried)
        expect_checker_failure(
            lambda: check_archived_fixture_directories(
                root, set(), lambda _tag, path: carried(_tag, path) and b"drifted"
            ),
            f"{tag}/{min(STABLE_FIXTURE_ROLES)}/config.toml does not match",
            "unexercised fixture bytes drifted from the tag",
        )
        (root / tag / "route-server" / "stray.rpol").write_bytes(b"untagged")
        expect_checker_failure(
            lambda: check_archived_fixture_directories(root, set(), carried),
            f"{tag}/route-server/stray.rpol does not match",
            "unexercised fixture file the tag never carried",
        )
        (root / tag / "route-server" / "stray.rpol").unlink()
        (root / tag / "route-reflector" / "config.toml").unlink()
        (root / tag / "route-reflector").rmdir()
        expect_checker_failure(
            lambda: check_archived_fixture_directories(root, set(), carried),
            f"{tag} carries examples/route-reflector/config.toml but",
            "tag carries a stable role example with no archived fixture",
        )

        def without_rr(_tag: str, path: str) -> bytes | None:
            return None if "route-reflector" in path else carried(_tag, path)

        check_archived_fixture_directories(root, set(), without_rr)
        # A role is owed only from its first owed release: the EVPN reflector
        # example carried by the origin tag needs no fixture there, but does
        # beside its first owed release.
        (root / tag / "rr-evpn-fabric" / "config.toml").unlink()
        (root / tag / "rr-evpn-fabric").rmdir()
        check_archived_fixture_directories(root, set(), without_rr)
        owed = f"v{'.'.join(map(str, STABLE_FIXTURE_ROLES['rr-evpn-fabric']))}"
        (root / owed / "route-server").mkdir(parents=True)
        (root / owed / "route-server" / "config.toml").write_bytes(b"tagged")
        expect_checker_failure(
            lambda: check_archived_fixture_directories(root, set(), without_rr),
            f"{owed} carries examples/rr-evpn-fabric/config.toml but",
            "owed EVPN reflector release with no archived fixture",
        )

    # Every role, at a release that owes all of them: an edited or a missing
    # fixture fails and names that role.
    owed = f"v{'.'.join(map(str, max(STABLE_FIXTURE_ROLES.values())))}"
    for role in STABLE_FIXTURE_ROLES:
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            for each in STABLE_FIXTURE_ROLES:
                (root / owed / each).mkdir(parents=True)
                (root / owed / each / "config.toml").write_bytes(b"tagged")
            check_archived_fixture_directories(root, set(), carried)
            (root / owed / role / "config.toml").write_bytes(b"edited")
            expect_checker_failure(
                lambda root=root: check_archived_fixture_directories(root, set(), carried),
                f"{owed}/{role}/config.toml does not match",
                f"edited {role} fixture",
            )
            (root / owed / role / "config.toml").unlink()
            (root / owed / role).rmdir()
            expect_checker_failure(
                lambda root=root: check_archived_fixture_directories(root, set(), carried),
                f"{owed} carries examples/{role}/config.toml but",
                f"missing {role} fixture",
            )


def check_fixture_validation_linkage(test_region: str, test: str) -> None:
    for needle, duty in FIXTURE_VALIDATION_LINKAGE:
        if needle not in test_region:
            fail(f"upgrade validation test {test!r} does not {duty}")


def check_fixture_validation_test(source_name: str, qualified_test: str) -> None:
    """One live test must parse every registered and every on-disk fixture."""
    source_path = ROOT / safe_relative_path(source_name, "upgrade validation source")
    try:
        source = source_path.read_text()
    except OSError as error:
        fail(f"cannot read upgrade validation source {source_name}: {error}")
    test_region = named_rust_test_region(source, qualified_test.rsplit("::", 1)[-1])
    if test_region is None:
        fail(
            f"upgrade validation test {qualified_test!r} disappeared from {source_name}"
        )
    check_fixture_validation_linkage(test_region, qualified_test)
    for needle, duty in FIXTURE_VALIDATION_LINKAGE:
        expect_checker_failure(
            lambda needle=needle: check_fixture_validation_linkage(
                test_region.replace(needle, ""), qualified_test
            ),
            f"does not {duty}",
            f"fixture validation test that does not {duty}",
        )


def check_upgrade_exercises(inventory: dict) -> None:
    baseline, baseline_version = workspace_release()
    if inventory.get("baseline_release") != baseline:
        fail(
            f"baseline_release must match the workspace package version: expected {baseline}, "
            f"found {inventory.get('baseline_release')!r}"
        )
    # The one release that need not be tagged yet; a candidate's is its target.
    pending_release = "v{}.{}.{}".format(*baseline_version)
    exercises = inventory["upgrade_exercises"]
    if not exercises:
        fail("at least one consecutive-release upgrade exercise is required")
    transitions: list[ReleaseTransition] = []
    validation_tests: set[tuple[str, str]] = set()
    for exercise in exercises:
        from_version = parse_release_tag(exercise["from_release"])
        to_version = parse_release_tag(exercise["to_release"])
        transitions.append(
            (from_version, to_version, upgrade_exercise_milestone_jump(exercise))
        )
        if exercise.get("result") not in {
            "accepted_without_config_migration",
            "accepted_with_documented_migration",
        }:
            fail(f"upgrade exercise has no recognized accepted result: {exercise.get('result')!r}")
        require_git_tag(exercise["from_release"])
        if exercise["to_release"] != pending_release:
            require_git_tag(exercise["to_release"])

        fixture_relative = safe_relative_path(
            exercise["fixture_directory"], "upgrade fixture directory"
        )
        fixture_directory = ROOT / fixture_relative
        source_directory = safe_relative_path(
            exercise["source_directory"], "upgrade source directory"
        )
        files = exercise["files"]
        file_names = [entry["path"] for entry in files]
        require_sorted_unique(file_names, "upgrade_exercise.files")
        if "config.toml" not in file_names:
            fail("upgrade exercise must archive config.toml")
        actual_files = fixture_files(fixture_directory)
        if actual_files != file_names:
            fail(
                f"upgrade fixture directory must contain exactly the inventoried files: "
                f"expected {file_names}, found {actual_files}"
            )
        for entry in files:
            relative = safe_relative_path(entry["path"], "upgrade fixture")
            fixture = fixture_directory / relative
            if fixture.is_symlink() or not fixture.is_file():
                fail(f"upgrade fixture {fixture.relative_to(ROOT)} must be a regular file")
            digest = file_sha256(fixture)
            if digest != entry["sha256"]:
                fail(
                    f"immutable upgrade fixture {fixture.relative_to(ROOT)} changed "
                    f"({digest}); archive a new release fixture instead"
                )
            tag_path = str(source_directory / relative)
            tagged = tagged_file(exercise["from_release"], tag_path)
            if tagged is None:
                fail(f"required tag path {exercise['from_release']}:{tag_path} is unavailable")
            tagged_digest = hashlib.sha256(tagged).hexdigest()
            if tagged_digest != entry["sha256"]:
                fail(
                    f"archived fixture {fixture.relative_to(ROOT)} does not match "
                    f"{exercise['from_release']}:{tag_path}"
                )
            if exercise["to_release"] != pending_release and tagged_file(
                exercise["to_release"], tag_path
            ) is None:
                fail(f"required tag path {exercise['to_release']}:{tag_path} is unavailable")

        config_fixture = fixture_directory / "config.toml"
        digest = semantic_toml_sha256(config_fixture)
        expected = exercise["semantic_toml_sha256"]
        if digest != expected:
            fail(
                f"upgrade fixture {config_fixture.relative_to(ROOT)} changed semantically; run and record a new "
                "consecutive-release migration exercise before updating the digest"
            )

        validation_tests.add((exercise["validation_source"], exercise["validation_test"]))

    for validation_source, validation_test in sorted(validation_tests):
        check_fixture_validation_test(validation_source, validation_test)

    check_archived_fixture_directories(
        ROOT / FIXTURES_ROOT,
        {exercise["fixture_directory"] for exercise in exercises},
    )
    check_archived_fixture_directory_selftests()

    if error := release_line_chain_error(transitions, baseline_version):
        fail(error)


def check_json_type_spec(type_spec, label: str) -> None:
    if isinstance(type_spec, str):
        types = [type_spec]
    elif isinstance(type_spec, list):
        types = type_spec
        require_sorted_unique(types, label)
    else:
        fail(f"{label} must be a JSON type or sorted type union")
    if not types:
        fail(f"{label} type union cannot be empty")
    invalid = sorted({value for value in types if value not in JSON_TYPES})
    if invalid:
        fail(f"{label} contains invalid JSON types: {invalid}")


def check_json_type_map(type_map: dict, label: str, *, required: bool) -> None:
    if not isinstance(type_map, dict) or (required and not type_map):
        qualifier = "at least one" if required else "zero or more"
        fail(f"{label} must pin {qualifier} JSON field/type entries")
    require_sorted_unique(list(type_map), label)
    for field, type_spec in type_map.items():
        check_json_type_spec(type_spec, f"{label}.{field}")


def check_json_shape(shape: dict, label: str) -> None:
    required = shape.get("required_json_types")
    optional = shape.get("optional_json_types", {})
    check_json_type_map(required, f"{label}.required_json_types", required=True)
    check_json_type_map(optional, f"{label}.optional_json_types", required=False)
    overlap = sorted(set(required) & set(optional))
    if overlap:
        fail(f"{label} fields are both required and optional: {overlap}")


@lru_cache(maxsize=None)
def strip_rust_comments(source: str) -> str:
    source = re.sub(r"/\*.*?\*/", "", source, flags=re.DOTALL)
    return re.sub(r"//[^\n]*", "", source)


def named_rust_test_region(source: str, name: str) -> str | None:
    source = strip_rust_comments(source)
    match = re.search(rf"\b(?:async\s+)?fn\s+{re.escape(name)}\s*\(", source)
    if not match:
        return None
    attributes_match = re.search(
        r"((?:\s*#\[[^\]]*\])+\s*)$", source[: match.start()], flags=re.DOTALL
    )
    attributes = attributes_match.group(1) if attributes_match else ""
    attribute_bodies = [body.strip() for body in re.findall(r"#\[(.*?)\]", attributes, re.DOTALL)]
    if not any(
        re.fullmatch(r"(?:tokio::)?test(?:\s*\(.*\))?", body, flags=re.DOTALL)
        for body in attribute_bodies
    ):
        return None
    for body in attribute_bodies:
        is_cfg_attr = re.match(r"cfg_attr\b", body) is not None
        if re.match(r"ignore\b", body) or (is_cfg_attr and re.search(r"\bignore\b", body)):
            fail(f"inventory-linked contract test {name!r} must not be ignored")
        if re.match(r"should_panic\b", body) or (
            is_cfg_attr and re.search(r"\bshould_panic\b", body)
        ):
            fail(f"inventory-linked contract test {name!r} must not use should_panic")
    body_start = source.find("{", match.end())
    if body_start < 0:
        return None
    depth = 1
    cursor = body_start + 1
    while cursor < len(source) and depth:
        if source[cursor] == "{":
            depth += 1
        elif source[cursor] == "}":
            depth -= 1
        cursor += 1
    if depth:
        return None
    return source[match.start() : cursor]


def check_contract_command_paths(
    contract: dict, label: str, stable_command_paths: set[str]
) -> None:
    command_paths = contract.get("command_paths")
    if not isinstance(command_paths, list) or not command_paths:
        fail(f"{label}.command_paths must link at least one stable CLI command path")
    canonical = [" ".join(path.split()) for path in command_paths]
    require_sorted_unique(canonical, f"{label}.command_paths")
    if command_paths != canonical:
        fail(f"{label}.command_paths must use canonical single-space separators")
    missing = sorted(set(command_paths) - stable_command_paths)
    if missing:
        fail(f"{label}.command_paths reference unpinned CLI paths: {missing}")


def check_contract_producer_tests(contract: dict, label: str) -> None:
    golden_paths = {golden["path"] for golden in contract.get("golden_files", [])}
    producer_tests = contract.get("producer_tests", [])
    if not golden_paths and producer_tests:
        fail(f"{label}.producer_tests cannot exist without pinned golden files")
    if golden_paths and not producer_tests:
        fail(f"{label} pins golden files without producer-test linkage")

    producer_ids = [producer["id"] for producer in producer_tests]
    require_sorted_unique(producer_ids, f"{label}.producer_tests")
    linked_goldens: list[str] = []
    for producer in producer_tests:
        producer_label = f"{label}.producer_tests.{producer['id']}"
        golden = producer.get("golden")
        if golden not in golden_paths:
            fail(f"{producer_label} references an unpinned golden file")
        linked_goldens.append(golden)

        source_path = ROOT / safe_relative_path(
            producer["source"], "JSON contract producer-test source"
        )
        try:
            source = source_path.read_text()
        except OSError as error:
            fail(f"cannot read producer-test source {producer['source']}: {error}")
        test = producer.get("test")
        test_region = named_rust_test_region(source, test) if test else None
        if not test_region:
            fail(f"{producer_label} has no live named producer test")
        test_linkage = producer.get("test_linkage")
        if not test_linkage or test_linkage not in test_region:
            fail(f"{producer_label} test is not linked to its producer")
        golden_linkage = producer.get("golden_linkage")
        if not golden_linkage or golden_linkage not in test_region:
            fail(f"{producer_label} test is not linked to its pinned golden")

    if len(linked_goldens) != len(set(linked_goldens)):
        fail(f"{label}.producer_tests link a golden file more than once")
    missing_producers = sorted(golden_paths - set(linked_goldens))
    if missing_producers:
        fail(f"{label}.golden_files have no producer test: {missing_producers}")


def check_json_contract(
    contract: dict,
    label: str,
    *,
    require_id_literal: bool,
    stable_command_paths: set[str] | None = None,
) -> None:
    if contract.get("evolution") not in {
        "additive_fields_only",
        "additive_fields_only_except_explicitly_experimental_fields",
        "closed_schema_version_bump_required",
    }:
        fail(f"{label} has no recognized evolution policy")
    source_path = ROOT / safe_relative_path(contract["source"], "JSON contract source")
    try:
        source = source_path.read_text()
    except OSError as error:
        fail(f"cannot read JSON contract source {contract['source']}: {error}")
    if require_id_literal and contract["id"] not in source:
        fail(f"JSON contract {contract['id']!r} disappeared from {contract['source']}")
    test = contract.get("test")
    test_region = named_rust_test_region(source, test) if test else None
    if not test_region:
        fail(f"JSON contract {contract['id']!r} has no live named contract test")
    linkage = contract.get("test_linkage")
    if not linkage or linkage not in test_region:
        fail(f"JSON contract {contract['id']!r} test is not linked to its inventory floor")
    evidence_test = contract.get("evidence_test")
    if evidence_test and named_rust_test_region(source, evidence_test) is None:
        fail(f"JSON contract {contract['id']!r} has no live named evidence test")
    if not contract.get("executable_type_floor"):
        fail(f"JSON contract {contract['id']!r} type floor is not marked executable")
    if "required_json_types" not in source or "optional_json_types" not in source:
        fail(f"JSON contract {contract['id']!r} test source does not consume its type floor")
    golden_files = contract.get("golden_files", [])
    golden_paths = [golden["path"] for golden in golden_files]
    require_sorted_unique(golden_paths, f"{label}.golden_files")
    for golden in golden_files:
        golden_path = ROOT / safe_relative_path(golden["path"], "JSON contract golden")
        if golden_path.is_symlink() or not golden_path.is_file():
            fail(f"JSON contract golden {golden['path']} must be a regular file")
        if file_sha256(golden_path) != golden["sha256"]:
            fail(f"JSON contract golden {golden['path']} changed without an inventory update")
    check_contract_producer_tests(contract, label)
    if stable_command_paths is not None:
        check_contract_command_paths(contract, label, stable_command_paths)
    if "required_json_types" in contract:
        check_json_shape(contract, label)
    elif "record_json_contracts" in contract:
        records = contract["record_json_contracts"]
        require_sorted_unique(list(records), f"{label}.record_json_contracts")
        if not records:
            fail(f"{label} must pin at least one record shape")
        for record, shape in records.items():
            check_json_shape(shape, f"{label}.{record}")
    else:
        fail(f"{label} has no required JSON field/type metadata")
    nested = contract.get("nested_json_contracts", [])
    nested_paths = [shape["path"] for shape in nested]
    require_sorted_unique(nested_paths, f"{label}.nested_json_contracts")
    for shape in nested:
        check_json_shape(shape, f"{label}.{shape['path']}")
    check_experimental_json_fields(contract, label, source)
    for shape in nested:
        check_experimental_json_fields(shape, f"{label}.{shape['path']}", source)


def check_experimental_json_fields(shape: dict, label: str, source: str) -> None:
    """Experimental keys stay out of the pinned floor but must still exist."""
    experimental = shape.get("explicitly_experimental_json_fields", [])
    require_sorted_unique(experimental, f"{label}.explicitly_experimental_json_fields")
    classified = set(shape.get("required_json_types", {})) | set(
        shape.get("optional_json_types", {})
    )
    overlap = sorted(classified & set(experimental))
    if overlap:
        fail(f"{label} fields are both contract-pinned and explicitly experimental: {overlap}")
    for field in experimental:
        if field not in source:
            fail(f"{label} experimental JSON field {field!r} disappeared from its source")


def check_cli(inventory: dict) -> None:
    if inventory["cli"].get("stability_scope") != "command_path_and_name_only":
        fail("CLI stability scope must remain command path/name only")
    stable_paths = inventory["cli"]["stable_command_paths"]
    scoped_paths = inventory["cli"]["scoped_rr_only_command_paths"]
    stable_canonical = [" ".join(path.split()) for path in stable_paths]
    scoped_canonical = [" ".join(path.split()) for path in scoped_paths]
    require_sorted_unique(stable_canonical, "cli.stable_command_paths")
    require_sorted_unique(scoped_canonical, "cli.scoped_rr_only_command_paths")
    if stable_paths != stable_canonical or scoped_paths != scoped_canonical:
        fail("CLI command paths must use canonical single-space separators")
    overlap = sorted(set(stable_canonical) & set(scoped_canonical))
    if overlap:
        fail(f"CLI paths are both stable and scoped RR-only: {overlap}")
    versioned = inventory["cli"]["versioned_json_contracts"]
    versioned_ids = [contract["id"] for contract in versioned]
    require_sorted_unique(versioned_ids, "cli.versioned_json_contracts")
    for contract in versioned:
        check_json_contract(
            contract,
            f"cli.versioned_json_contracts.{contract['id']}",
            require_id_literal=True,
            stable_command_paths=set(stable_canonical),
        )
    check_cli_exit_codes(inventory)
    pinned = inventory["cli"]["test_pinned_json_contracts"]
    pinned_ids = [contract["id"] for contract in pinned]
    require_sorted_unique(pinned_ids, "cli.test_pinned_json_contracts")
    for contract in pinned:
        check_json_contract(
            contract,
            f"cli.test_pinned_json_contracts.{contract['id']}",
            require_id_literal=False,
        )


def rust_str_const(source: str, name: str) -> str | None:
    """The value of `const NAME: &str = "...";`, with continuations and `\\n` decoded."""
    match = re.search(rf'const {re.escape(name)}: &str = "(.*?)";', source, flags=re.DOTALL)
    if not match:
        return None
    return re.sub(r"\\\n\s*", "", match.group(1)).replace("\\n", "\n")


def check_detailed_exit_tests(commands: dict, cli: Path) -> None:
    """Link each non-usage outcome to a live assertion, not just CLI help."""
    config = "tests/config_transaction_exit_codes.rs"
    arguments = "tests/argument_errors.rs"
    doctor = "src/commands/doctor.rs"
    diff = "src/commands/diff.rs"
    documents = "remaining_config_documents_preserve_plain_and_versioned_payloads"
    failures = "detailed_command_failures_exit_one"
    candidate = "candidate_diff_exit_codes_follow_diff1"
    plan = "plan_exits_zero_noop_two_committable_three_rejected"
    apply = "apply_exits_zero_committed_or_noop_and_three_rejected"
    history = "history_preview_prints_redacted_plan_and_exits_zero_one_or_three"
    sources = {}
    covered = {command: set() for command in commands}

    def require(command, code, path, name, *needles):
        if path not in sources:
            try:
                sources[path] = (cli / path).read_text()
            except OSError as error:
                fail(f"cannot read exit-code evidence {path}: {error}")
        region = named_rust_test_region(sources[path], name)
        body = re.sub(r"\s+", "", region or "")
        if not body or any(needle not in body for needle in needles):
            fail(f"{command} exit {code} lacks a live assertion in {path}:{name}")
        covered.setdefault(command, set()).add(code)

    for action in ("abort", "confirm"):
        require(f"config {action}", 0, config, documents,
                f'["config","{action}",', "assert_eq!(plain.status.code(),Some(0)")
    for action in ("abort", "confirm", "plan", "apply"):
        require(f"config {action}", 1, arguments, failures,
                f'["config","{action}",', "assert_eq!(output.status.code(),Some(1)")
    for command, name, outcomes in (
        ("config plan", plan, [(0, "Noop"), (2, "Committable"), (3, "Rejected")]),
        ("config apply", apply, [(0, "Noop"), (3, "Rejected")]),
        ("config diff", history, [(3, "Rejected")]),
    ):
        for code, status in outcomes:
            require(command, code, config, name, f"(Status::{status},{code},",
                    "assert_json_status(&output,code,label)")
    receipt = re.search(r"fn assert_json_status\([^)]*\)\s*\{([^}]*)",
                        strip_rust_comments(sources[config]))
    if not receipt or "assert_eq!(output.status.code(),Some(code)," not in re.sub(
        r"\s+", "", receipt.group(1)
    ):
        fail("assert_json_status must check the process exit code")
    for code, flag in enumerate(("true", "false")):
        require("config diff", code, config, candidate, f"({flag},{code})",
                "assert_eq!(output.status.code(),Some(code)")
    require("config diff", 2, config, candidate, "assert_eq!(output.status.code(),Some(2)")
    require("doctor", 0, doctor, "doctor_bundle_exits_green_for_scoped_administratively_disabled_peer",
            "assert_eq!(code,0,")
    require("doctor", 1, arguments, failures, '["doctor","--output",',
            "assert_eq!(output.status.code(),Some(1)")
    require("doctor", 2, doctor, "doctor_against_down_daemon_still_produces_a_bundle",
            "assert_eq!(code,2,")
    for code, constant, name in (
        (0, "EXIT_IN_SYNC", "in_sync_above_pagination_boundary_exits_zero"),
        (1, "EXIT_DIVERGENT", "divergent_attribute_exits_one"),
        (2, "EXIT_INCOMPARABLE", "zero_deadline_exits_two_before_starting_a_live_rpc"),
    ):
        require("diff advertised", code, diff, name, f"assert_eq!(code,{constant}")
        if f"const {constant}: i32 = {code};" not in strip_rust_comments(sources[diff]):
            fail(f"diff advertised {constant} must be {code}")
    if covered != {command: set(codes) for command, codes in commands.items()}:
        fail("cli.exit_code_contract does not match the tested non-usage outcomes")


def check_cli_exit_codes(inventory: dict) -> None:
    """Pinned exit codes must match the rendered help, and usage errors stay distinct."""
    contract = inventory["cli"]["exit_code_contract"]
    label = "cli.exit_code_contract"
    usage = contract.get("usage_error")
    if not isinstance(usage, int) or isinstance(usage, bool):
        fail(f"{label}.usage_error must be an integer")
    source_path = ROOT / safe_relative_path(contract["source"], "exit-code contract source")
    try:
        source = source_path.read_text()
    except OSError as error:
        fail(f"cannot read exit-code contract source {contract['source']}: {error}")
    if not re.search(rf"const USAGE_EXIT_CODE: i32 = {usage};", source):
        fail(f"{label}.usage_error {usage} is not the CLI's USAGE_EXIT_CODE")
    help_text = rust_str_const(source, "EXIT_CODES_HELP")
    if help_text is None:
        fail(f"{label}: EXIT_CODES_HELP disappeared from {contract['source']}")
    if not re.search(rf"^\s*{usage}\s+parser or usage error", help_text, flags=re.MULTILINE):
        fail(f"{label}: EXIT_CODES_HELP does not document usage errors as {usage}")

    commands = contract.get("command_exit_codes")
    if not isinstance(commands, dict) or not commands:
        fail(f"{label}.command_exit_codes must pin at least one command")
    require_sorted_unique(list(commands), f"{label}.command_exit_codes")
    check_contract_command_paths(
        {"command_paths": list(commands)},
        label,
        set(inventory["cli"]["stable_command_paths"]),
    )
    for command, codes in commands.items():
        if codes != sorted(set(codes)) or 0 not in codes:
            fail(f"{label}.{command} codes must be sorted, unique and include 0")
        if usage in codes:
            fail(f"{label}.{command} reuses the usage-error code {usage}")
        line = re.search(
            rf"^\s*{re.escape(command)}\s{{2,}}(\S.*)$", help_text, flags=re.MULTILINE
        )
        if not line:
            fail(f"{label}.{command} has no EXIT_CODES_HELP line")
        documented = [int(part.split()[0]) for part in line.group(1).split(" / ")]
        if documented != codes:
            fail(f"{label}.{command} pins {codes} but EXIT_CODES_HELP documents {documented}")

    test_path = ROOT / safe_relative_path(contract["test_source"], "exit-code contract test")
    try:
        test_source = test_path.read_text()
    except OSError as error:
        fail(f"cannot read exit-code contract test {contract['test_source']}: {error}")
    region = named_rust_test_region(test_source, contract["test"])
    if not region:
        fail(f"{label} has no live named contract test")
    linkage = contract.get("test_linkage")
    if not linkage or linkage not in region:
        fail(f"{label} test is not linked to its usage-error code")
    if not re.search(rf"const {re.escape(linkage)}: i32 = {usage};", test_source):
        fail(f"{label} test does not assert usage-error code {usage}")
    for command in commands:
        words = ", ".join(f'"{word}"' for word in command.split())
        if f"[{words}" not in region:
            fail(f"{label} test does not exercise a usage error on {command!r}")
    check_detailed_exit_tests(commands, ROOT / "crates/cli")


def expect_checker_failure(action, expected: str, label: str) -> None:
    stderr = io.StringIO()
    failed = False
    with contextlib.redirect_stderr(stderr):
        try:
            action()
        except SystemExit:
            failed = True
    if not failed:
        fail(f"checker self-test {label!r} unexpectedly passed")
    actual = stderr.getvalue()
    if expected not in actual:
        fail(
            f"checker self-test {label!r} failed for the wrong reason; "
            f"expected stderr containing {expected!r}, got {actual!r}"
        )


def check_cli_checker_selftests(inventory: dict) -> None:
    versioned = {
        contract["id"]: contract for contract in inventory["cli"]["versioned_json_contracts"]
    }
    ribsnap = versioned["rbgp-ribsnap/2"]

    expect_checker_failure(
        lambda: check_contract_command_paths(
            versioned["rbgp-ribdiff/1"],
            "selftest.ribdiff",
            set(inventory["cli"]["stable_command_paths"]) - {"diff advertised"},
        ),
        "reference unpinned CLI paths",
        "missing command path classification",
    )

    missing_golden = copy.deepcopy(ribsnap)
    missing_golden["golden_files"] = missing_golden["golden_files"][1:]
    expect_checker_failure(
        lambda: check_contract_producer_tests(missing_golden, "selftest.ribsnap"),
        "references an unpinned golden file",
        "missing golden linkage",
    )

    missing_producer_linkage = copy.deepcopy(ribsnap)
    missing_producer_linkage["producer_tests"][0]["test_linkage"] = (
        "producer_linkage_that_does_not_exist"
    )
    expect_checker_failure(
        lambda: check_contract_producer_tests(
            missing_producer_linkage, "selftest.ribsnap"
        ),
        "test is not linked to its producer",
        "missing producer linkage",
    )


def check_named_rust_test_region_selftests() -> None:
    cases = [
        ('#[test]\n#[ignore = "reason"]', "must not be ignored", "ignore with reason"),
        (
            "#[test]\n#[cfg_attr(test, ignore)]",
            "must not be ignored",
            "cfg_attr ignore",
        ),
        (
            '#[test]\n#[cfg_attr(not(test), ignore = "reason")]',
            "must not be ignored",
            "conditional ignore with reason",
        ),
        ("#[test]\n#[should_panic]", "must not use should_panic", "should_panic"),
        (
            '#[test]\n#[should_panic(expected = "boom")]',
            "must not use should_panic",
            "should_panic with expected message",
        ),
        (
            "#[test]\n#[cfg_attr(test, should_panic)]",
            "must not use should_panic",
            "cfg_attr should_panic",
        ),
    ]
    for attributes, expected, label in cases:
        source = f"{attributes}\nfn contract_probe() {{}}"
        expect_checker_failure(
            lambda source=source: named_rust_test_region(source, "contract_probe"),
            expected,
            label,
        )


@lru_cache(maxsize=None)
def canonical_family_labels() -> set[str]:
    """The configuration family labels, read from the wire crate's table."""
    try:
        source = WIRE_CAPABILITY_PATH.read_text()
    except OSError as error:
        fail(f"cannot read {WIRE_CAPABILITY_PATH.relative_to(ROOT)}: {error}")
    table = CONFIGURED_FAMILIES_RE.search(source)
    labels = re.findall(r'\(\s*"([a-z0-9_]+)"\s*,\s*Afi::', table.group(1)) if table else []
    if not labels:
        fail(f"cannot read CONFIGURED_FAMILIES from {WIRE_CAPABILITY_PATH.relative_to(ROOT)}")
    return set(labels)


def check_role_families(roles: list[dict], canonical: set[str]) -> None:
    for role in roles:
        families = role.get("families")
        if (
            not isinstance(families, list)
            or not families
            or not all(isinstance(family, str) for family in families)
        ):
            fail(f"role {role['id']!r} must list its families as strings")
        if len(families) != len(set(families)):
            fail(f"role {role['id']!r} repeats a family")
        unknown = sorted(set(families) - canonical)
        if unknown:
            fail(
                f"role {role['id']!r} names non-canonical families {unknown}; use the "
                "configuration labels in crates/wire/src/capability.rs CONFIGURED_FAMILIES"
            )


def check_policy(inventory: dict) -> None:
    roles = inventory["roles"]
    role_ids = [role["id"] for role in roles]
    if len(role_ids) != len(set(role_ids)):
        fail("role matrix contains duplicate ids")
    check_role_families(roles, canonical_family_labels())
    classifications = {role["classification"] for role in roles}
    required = {"stable", "scoped_rr_only", "alpha", "experimental"}
    if not required <= classifications:
        fail(f"role matrix must include classifications: {sorted(required)}")
    public_contract_path = ROOT / "docs/reference/v1-stable-contract.md"
    try:
        public_contract = public_contract_path.read_text()
    except OSError as error:
        fail(f"cannot read {public_contract_path.relative_to(ROOT)}: {error}")
    for role_id in role_ids:
        if f"`{role_id}`" not in public_contract:
            fail(f"public role matrix is missing machine role id {role_id!r}")
    compatibility = inventory["compatibility"]
    for key in ("protobuf", "config", "rpol", "metrics", "events", "migration_support"):
        if not compatibility.get(key):
            fail(f"compatibility policy {key!r} is missing")
    window = compatibility["deprecation_window"]
    if window["minimum_minor_releases"] < 2 or window["minimum_days"] < 90:
        fail("v1 deprecation window cannot be shortened below two minors and 90 days")


CAPABILITY_ROW_KEYS = {"id", "scope", "excludes", "roles", "surfaces", "evidence"}
CAPABILITY_ID_RE = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")


def check_capabilities(inventory: dict, legs: dict[str, dict]) -> None:
    """Validate the documentation-only capability rows; they promote nothing."""
    section = inventory.get("capabilities")
    if not isinstance(section, dict) or set(section) != {"purpose", "rows"}:
        fail("capabilities must be an object with exactly 'purpose' and 'rows'")
    if not isinstance(section["purpose"], str) or not section["purpose"].strip():
        fail("capabilities.purpose must state that the section is navigation only")
    rows = section["rows"]
    if not isinstance(rows, list) or not rows:
        fail("capabilities.rows must be a non-empty list")
    role_ids = {role["id"] for role in inventory["roles"]}
    seen: set[str] = set()
    for row in rows:
        if not isinstance(row, dict) or set(row) != CAPABILITY_ROW_KEYS:
            extra = sorted(set(row) - CAPABILITY_ROW_KEYS) if isinstance(row, dict) else row
            fail(
                f"capability row keys must be {sorted(CAPABILITY_ROW_KEYS)}; got {extra or row}: "
                "compatibility is read from the inventory, never written per row"
            )
        row_id = row["id"]
        if not isinstance(row_id, str) or not CAPABILITY_ID_RE.fullmatch(row_id):
            fail(f"capability id {row_id!r} must be a lowercase slug")
        if row_id in seen:
            fail(f"duplicate capability id {row_id!r}")
        seen.add(row_id)
        label = f"capability {row_id}"
        if not isinstance(row["scope"], str) or not row["scope"].strip():
            fail(f"{label} needs a scope")
        for key in ("excludes", "roles", "surfaces"):
            values = row[key]
            if not isinstance(values, list) or not all(
                isinstance(value, str) and value for value in values
            ) or len(values) != len(set(values)):
                fail(f"{label}.{key} must be a list of distinct non-empty strings")
        if not row["excludes"]:
            fail(f"{label} must state what it does not cover")
        for role in row["roles"]:
            if role not in role_ids:
                fail(f"{label} references unknown role {role!r}")
        for surface in row["surfaces"]:
            if evidence_index.surface_classification(inventory, surface) is None:
                fail(f"{label} references surface {surface!r} that is not inventoried")
        evidence = row["evidence"]
        if not isinstance(evidence, list) or not evidence:
            fail(f"{label} needs evidence")
        cited: set[str] = set()
        for item in evidence:
            if not isinstance(item, dict) or set(item) != {"leg", "claims"}:
                fail(f"{label} evidence entries must have exactly 'leg' and 'claims'")
            if not isinstance(item["leg"], str):
                fail(f"{label} evidence leg must be a string, got {item['leg']!r}")
            if item["leg"] in cited:
                fail(f"{label} repeats evidence leg {item['leg']!r}")
            cited.add(item["leg"])
            leg = legs.get(item["leg"])
            if leg is None:
                fail(f"{label} references leg {item['leg']!r} with no driver header")
            claims = item["claims"]
            if (
                not isinstance(claims, list)
                or not claims
                or not all(isinstance(claim, str) for claim in claims)
                or len(claims) != len(set(claims))
            ):
                fail(f"{label} claims must be a non-empty list of distinct strings")
            for claim in claims:
                if claim not in evidence_index.CLAIM_KEYS:
                    fail(
                        f"{label} claim {claim!r} is not a behavior key "
                        f"{list(evidence_index.CLAIM_KEYS)}; stability is never a claim"
                    )
                if claim not in leg["claims"]:
                    fail(
                        f"{label} projects claim {claim!r} that leg {item['leg']} "
                        "does not declare"
                    )


def check_evidence_index(inventory: dict) -> None:
    try:
        legs = evidence_index.load_legs(ROOT)
        check_capabilities(inventory, legs)
        stale = evidence_index.stale_outputs(ROOT)
    except evidence_index.MetadataError as error:
        fail(f"evidence index metadata: {error}")
    if stale:
        fail(
            f"generated evidence index is stale: {', '.join(stale)}; "
            "run `python3 scripts/generate_evidence_index.py --write`"
        )


RPOL_CORPUS_PATH = ROOT / "crates/policy/src/rpol/decision_corpus.rs"
RPOL_GOLDEN_PATH = ROOT / "crates/policy/src/rpol/decision_corpus.golden"
RPOL_DOCS_PATH = ROOT / "docs/reference/rpol-language.md"
RPOL_CONSTRUCTS_RE = re.compile(r"const CONSTRUCTS: &\[&str\] = &\[(.*?)\];", re.DOTALL)
RPOL_NAME_RE = re.compile(r'"((?:ast|ir)\.[a-z0-9.-]+)"')
RPOL_CLASSIFICATIONS = {"v1", "outside_v1"}
RPOL_TABLE_START = "<!-- rpol-construct-inventory:start -->"
RPOL_TABLE_END = "<!-- rpol-construct-inventory:end -->"
RPOL_TABLE_HEADER = ("| Construct | Class | Source form or reason |", "|---|---|---|")


def rpol_corpus_constructs(source: str) -> list[str]:
    """The decision corpus's exhaustive construct list, in `CONSTRUCTS` order.

    The corpus names constructs in match arms that list every enum variant
    without a wildcard, so a new variant does not compile until it is named;
    every name an arm returns must also be in `CONSTRUCTS`.
    """
    block = RPOL_CONSTRUCTS_RE.search(source)
    if block is None:
        fail(f"cannot find CONSTRUCTS in {RPOL_CORPUS_PATH.relative_to(ROOT)}")
    listed = RPOL_NAME_RE.findall(block.group(1))
    if len(listed) != len(set(listed)):
        fail("decision corpus CONSTRUCTS repeats a construct")
    named = set(RPOL_NAME_RE.findall(source[: block.start()] + source[block.end() :]))
    unlisted = sorted(named - set(listed))
    if unlisted:
        fail(f"decision corpus names constructs missing from CONSTRUCTS: {unlisted}")
    unnamed = sorted(set(listed) - named)
    if unnamed:
        fail(f"decision corpus CONSTRUCTS lists constructs no name function returns: {unnamed}")
    return listed


def rpol_golden_constructs(golden: str) -> list[str]:
    section = golden.split("## constructs", 1)
    if len(section) != 2:
        fail(f"cannot find the constructs section of {RPOL_GOLDEN_PATH.relative_to(ROOT)}")
    names = []
    for line in section[1].splitlines()[1:]:
        if not line.strip():
            break
        names.append(line.split()[0])
    return names


def rpol_table_row(entry: dict) -> str:
    reason = entry["reason"].replace("|", "\\|")
    return f"| `{entry['construct']}` | {entry['classification']} | {reason} |"


def check_rpol_inventory(inventory: dict, source: str, golden: str, docs: str) -> None:
    """Every corpus construct is classified once, and the docs table mirrors it."""
    constructs = rpol_corpus_constructs(source)
    if rpol_golden_constructs(golden) != constructs:
        fail(
            "decision_corpus.golden constructs differ from CONSTRUCTS; re-bless with "
            "RPOL_DECISION_GOLDEN_BLESS=1 cargo test -p rustbgpd-policy --lib "
            "corpus_decisions_are_pinned"
        )
    section = inventory.get("rpol")
    if not isinstance(section, dict) or set(section) != {"purpose", "source", "docs", "constructs"}:
        fail("rpol must be an object with exactly 'purpose', 'source', 'docs' and 'constructs'")
    entries = section["constructs"]
    if not isinstance(entries, list):
        fail("rpol.constructs must be a list")
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != {"construct", "classification", "reason"}:
            fail(f"rpol construct entries need exactly construct, classification, reason: {entry!r}")
        if entry["classification"] not in RPOL_CLASSIFICATIONS:
            fail(
                f"rpol construct {entry['construct']!r} has classification "
                f"{entry['classification']!r}; use one of {sorted(RPOL_CLASSIFICATIONS)}"
            )
        reason = entry["reason"]
        if not isinstance(reason, str) or not reason.strip() or "\n" in reason:
            fail(f"rpol construct {entry['construct']!r} needs a one-line reason")
    listed = [entry["construct"] for entry in entries]
    if len(listed) != len(set(listed)):
        fail("rpol inventory repeats a construct")
    missing = [name for name in constructs if name not in set(listed)]
    if missing:
        fail(f"rpol constructs missing from the inventory: {missing}")
    stale = [name for name in listed if name not in set(constructs)]
    if stale:
        fail(f"rpol inventory names constructs that no longer exist: {stale}")
    if listed != constructs:
        fail("rpol inventory must list constructs in CONSTRUCTS order")
    if docs.count(RPOL_TABLE_START) != 1 or docs.count(RPOL_TABLE_END) != 1:
        fail(f"{RPOL_DOCS_PATH.relative_to(ROOT)} needs one rpol construct inventory table")
    table = docs.split(RPOL_TABLE_START, 1)[1].split(RPOL_TABLE_END, 1)[0]
    lines = table.strip("\n").splitlines()
    if any(not line.strip() for line in lines):
        fail(
            f"a blank line splits the rpol construct table in "
            f"{RPOL_DOCS_PATH.relative_to(ROOT)}; keep its rows contiguous"
        )
    if lines[:2] != list(RPOL_TABLE_HEADER):
        fail(
            f"rpol construct table in {RPOL_DOCS_PATH.relative_to(ROOT)} must start with "
            f"the header {list(RPOL_TABLE_HEADER)}"
        )
    # Every other line between the markers is a row, written or not as one.
    rows = lines[2:]
    expected = [rpol_table_row(entry) for entry in entries]
    if rows != expected:
        position = next(
            (i for i, (row, want) in enumerate(zip(rows, expected)) if row != want),
            min(len(rows), len(expected)),
        )
        want = expected[position] if position < len(expected) else "(no row)"
        fail(
            f"rpol construct table in {RPOL_DOCS_PATH.relative_to(ROOT)} differs from the "
            f"inventory at row {position + 1}; expected {want!r}"
        )


def check_rpol(inventory: dict) -> None:
    try:
        source = RPOL_CORPUS_PATH.read_text()
        golden = RPOL_GOLDEN_PATH.read_text()
        docs = RPOL_DOCS_PATH.read_text()
    except OSError as error:
        fail(f"cannot read the rpol inventory inputs: {error}")
    check_rpol_inventory(inventory, source, golden, docs)


def main() -> None:
    check_release_line_selftests()
    check_stable_config_object_shape_regressions()
    check_named_rust_test_region_selftests()
    inventory = load_json(INVENTORY_PATH)
    if inventory.get("schema_version") != 1 or inventory.get("contract") != "rustbgpd-rs-rr-v1":
        fail("unexpected inventory schema or contract id")
    check_policy(inventory)
    check_rpol(inventory)
    check_config(inventory, load_json(SCHEMA_PATH))
    check_grpc(inventory)
    check_metrics(inventory)
    check_cli_checker_selftests(inventory)
    check_cli(inventory)
    check_upgrade_exercises(inventory)
    check_evidence_index(inventory)
    print("v1 stable-surface inventory: OK")


if __name__ == "__main__":
    main()
