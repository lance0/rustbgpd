#!/usr/bin/env python3
"""Require every emitted Prometheus family to have a shipped consumer.

Shipped rules and dashboards must also select only closed-label values that
the daemon source can still emit.
"""

from __future__ import annotations

import functools
import importlib.util
import json
import re
import subprocess
import sys
import tomllib
from collections import Counter
from pathlib import Path
from types import ModuleType


ROOT = Path(__file__).resolve().parents[1]
TELEMETRY = "crates/telemetry/src/metrics.rs"
SETTLEMENT = "crates/api/src/runtime_config_settlement.rs"
CREDENTIALS = "crates/api/src/credentials.rs"
AUTHZ_DECISION = "crates/api/src/authz_runtime/decision.rs"
AUTHZ_LAYER = "crates/api/src/authz_runtime/layer.rs"
DASHBOARD = ROOT / "docs/grafana/rustbgpd-overview.json"
ALERT_RULES = ROOT / "examples/prometheus/rustbgpd-alerts.yml"
ALERT_RULE_TESTS = ROOT / "examples/prometheus/rustbgpd-alerts_test.yml"
CARGO_LOCK = ROOT / "Cargo.lock"

# Decision records, evidence receipts, and point-in-time status documents remain
# part of the public-document spelling check, but they are historical evidence:
# a metric mention there must not keep an otherwise unused family certified.
# The maintained roadmap is a planning document, so it is listed here. CHANGELOG.md
# and the roadmap history are already outside the shared public-document discovery
# surface, so they cannot certify a metric and do not belong here.
HISTORICAL_DOCUMENTS = frozenset(
    {
        "docs/operational-proof.md",
        "docs/receipts.md",
        "docs/how-to/evpn-alpha-soak.md",
        "docs/project/evpn-enablement.md",
        "docs/project/milestones.md",
        "docs/project/roadmap.md",
        "docs/project/upstream-findings.md",
    }
)
HISTORICAL_DOCUMENT_PREFIXES = (
    "docs/adr/",
    "docs/artifacts/",
    "docs/perf/",
    "docs/soaks/",
)

EMITTER_FILES = frozenset({TELEMETRY, SETTLEMENT, CREDENTIALS})
CUSTOM_COLLECTORS = frozenset(
    {
        (TELEMETRY, "JemallocCollector"),
        (TELEMETRY, "OwingFallbacks"),
        (TELEMETRY, "SessionNotificationDepthCollector"),
        (TELEMETRY, "RpkiCacheEndOfDataAgeCollector"),
        (SETTLEMENT, "RuntimeConfigSettlementCollector"),
        (CREDENTIALS, "TlsExpiryCollector"),
    }
)
CUSTOM_COLLECTOR_PREFIXES = {
    (TELEMETRY, "JemallocCollector"): "jemalloc_",
    (TELEMETRY, "SessionNotificationDepthCollector"): "bgp_session_notification_",
    (TELEMETRY, "RpkiCacheEndOfDataAgeCollector"): "bgp_rpki_cache_end_of_data_age_seconds",
    (SETTLEMENT, "RuntimeConfigSettlementCollector"): "bgp_runtime_config_settlement_",
    (CREDENTIALS, "TlsExpiryCollector"): "bgp_grpc_tls_certificate_not_after_seconds",
}
SPECIAL_REGISTRATIONS = {
    CREDENTIALS: ("TlsExpiryCollector::new(self.clone(),listener)?",),
    TELEMETRY: (
        "prometheus::process_collector::ProcessCollector::for_self()",
        "jemalloc_stats::JemallocCollector::new()",
        "OwingFallbacks{descriptor:rib_outbound_owing_fallback,sources:owing_sources,}",
        "SessionNotificationDepthCollector::new(Arc::clone(&session_notification_outstanding_value),Arc::clone(&session_notification_outstanding_high_watermark_value),)",
        "RpkiCacheEndOfDataAgeCollector::new(Arc::clone(&rpki_cache_end_of_data_accepted_at,))",
    ),
    SETTLEMENT: (
        "RuntimeConfigSettlementCollector::new(Arc::clone(&self.registry,))",
    ),
}
PROCESS_COLLECTOR_VERSION = "0.14.0"
PROCESS_FAMILIES = frozenset(
    {
        "process_cpu_seconds_total",
        "process_open_fds",
        "process_max_fds",
        "process_virtual_memory_bytes",
        "process_resident_memory_bytes",
        "process_start_time_seconds",
        "process_threads",
    }
)

# These generic process families intentionally remain raw diagnostics. The
# restart signal has a shipped alert, while these six are useful for ad-hoc
# host/process correlation without prescribing deployment-specific thresholds.
ALLOWLIST = {
    "process_cpu_seconds_total": "generic raw process CPU diagnostic",
    "process_open_fds": "generic raw process file-descriptor diagnostic",
    "process_max_fds": "generic raw process file-descriptor ceiling",
    "process_virtual_memory_bytes": "generic raw process virtual-memory diagnostic",
    "process_resident_memory_bytes": "generic raw process resident-memory diagnostic",
    "process_threads": "generic raw process thread-count diagnostic",
}

# Vacuity guard for the extractors, not a census: adding a family needs no
# edit here. Each sentinel comes from a different extractor (static
# definitions, the jemalloc collector, the session queue-depth and RPKI
# cache-age collectors, settlement, TLS expiry), and the floor catches one
# that goes partly blind.
INVENTORY_FLOOR = 200
SENTINEL_FAMILIES = frozenset(
    {
        "bgp_peer_session_state",
        "jemalloc_resident_bytes",
        "bgp_session_notification_outstanding",
        "bgp_rpki_cache_end_of_data_age_seconds",
        "bgp_runtime_config_settlement_active",
        "bgp_grpc_tls_certificate_not_after_seconds",
    }
)
REASON_LABELS = "crates/telemetry/src/reason_labels.rs"
BLACKHOLE = "src/blackhole.rs"
BLACKHOLE_LIMITS = "src/blackhole/limits.rs"
POLICY_EVAL = "crates/policy/src/eval.rs"
RIB_DISTRIBUTION = "crates/rib/src/manager/distribution/mod.rs"
WIRE_CAPABILITY = "crates/wire/src/capability.rs"
# Every `family` label value is a canonical configuration family label.
CANONICAL_FAMILIES = (("const", WIRE_CAPABILITY, "CONFIGURED_FAMILIES"),)
SETTLEMENT_FAMILIES = (
    "bgp_runtime_config_settlement_active",
    "bgp_runtime_config_settlement_elapsed_seconds",
    "bgp_runtime_config_settlement_budget_seconds",
)

# Labels whose values are deployment data or Grafana variables, never a daemon
# vocabulary. A shipped rule or dashboard selector on any other label needs a
# row in CLOSED_LABEL_SOURCES, so a new closed-label selector cannot go unchecked.
OPEN_LABELS = frozenset({
    "instance", "job", "peer", "vrf",
    # Operator-supplied scrape labels, not daemon metric dimensions.
    "send_only", "continuous_leases", "flowspec_full_export",
})

# Where the daemon defines each closed label vocabulary that a shipped consumer
# selects on. Rows point at Rust source; only a "contract" row lists values:
#   ("fn", file, impl type or None, function): every string literal in a body
#       that returns one label's values and nothing else
#   ("element", file, impl type, function, const): the body is one array of
#       label values ordered as the named const label array; only the literals
#       in the mapped label's element are read
#   ("contract", file, function, values, other literals): a body whose label
#       values are separated from its other literals by control flow. The body's
#       literals must equal both sets together, so any change reopens the row.
#   ("call", method, position): literal arguments of production calls to a
#       telemetry method whose body writes the family
#   ("argument", file, function, position): literal arguments passed to a
#       free function in that file, before forwarding to telemetry
#   ("buckets", file, const): the f64 bounds the histogram is built with,
#       spelled as the daemon emits them
#   ("const", file, const): every string literal of one const table, such as
#       the canonical family labels every family-labeled series draws from
CLOSED_LABEL_SOURCES = (
    (
        ("bgp_grpc_tls_certificate_not_after_seconds",),
        "kind",
        (("fn", CREDENTIALS, "TlsExpiry", "values"),),
    ),
    (
        ("bgp_grpc_authz_decisions_total",),
        "tier",
        (("fn", "crates/api/src/authz.rs", "AuthTier", "as_str"),),
    ),
    (
        ("bgp_grpc_authz_decisions_total",),
        "result",
        (
            ("argument", AUTHZ_LAYER, "record_audit_decision", 5),
            ("fn", AUTHZ_DECISION, "RoleDenial", "result_label"),
            ("fn", AUTHZ_DECISION, None, "audit_result_for_code"),
            ("fn", AUTHZ_DECISION, None, "audit_result_for_response"),
        ),
    ),
    (
        ("bgp_config_transaction_lifecycle_total",),
        "operation",
        (("call", "record_config_transaction_lifecycle", 0),),
    ),
    (
        ("bgp_config_transaction_lifecycle_total",),
        "outcome",
        (("call", "record_config_transaction_lifecycle", 1),),
    ),
    (
        ("bgp_sighup_reload_outcomes_total",),
        "outcome",
        (("fn", TELEMETRY, "SighupReloadOutcome", "as_str"),),
    ),
    (
        SETTLEMENT_FAMILIES,
        "kind",
        (("fn", SETTLEMENT, "RuntimeConfigOperationKind", "as_str"),),
    ),
    (
        SETTLEMENT_FAMILIES,
        "phase",
        (("fn", SETTLEMENT, "RuntimeConfigSettlementPhase", "as_str"),),
    ),
    (
        SETTLEMENT_FAMILIES,
        "response_attached",
        (
            (
                "element", SETTLEMENT, "SettlementMetricSnapshot", "labels",
                "METRIC_LABELS",
            ),
        ),
    ),
    (
        SETTLEMENT_FAMILIES,
        "fence_reason",
        (
            ("fn", SETTLEMENT, "RuntimeConfigFenceReason", "as_str"),
            # The unfenced default literal sits in the label assembly.
            (
                "element", SETTLEMENT, "SettlementMetricSnapshot", "labels",
                "METRIC_LABELS",
            ),
        ),
    ),
    (
        ("bgp_blackhole_discard_rejected_total",),
        "reason",
        (
            # Only candidates marked not installable reach the counter, so the
            # installable default is a literal of the body but never a reason.
            (
                "contract", BLACKHOLE, "derive_desired",
                ("not_ebgp", "broad_prefix"), ("eligible",),
            ),
            ("fn", BLACKHOLE_LIMITS, None, "admit"),
        ),
    ),
    (
        ("bgp_rib_prefixes", "bgp_rib_adj_out_prefixes", "bgp_rib_loc_prefixes"),
        "family",
        CANONICAL_FAMILIES,
    ),
    (
        ("bgp_messages_received_total",),
        "type",
        (("call", "record_message_received", 1),),
    ),
    (("bgp_messages_sent_total",), "type", (("call", "record_message_sent", 1),)),
    (("evpn_df_role",), "role", (("fn", TELEMETRY, None, "set_evpn_df_role"),)),
    (
        ("evpn_es_auto_esi_state",),
        "state",
        (("fn", TELEMETRY, None, "evpn_es_auto_esi_states"),),
    ),
    (
        ("evpn_es_core_isolation_state",),
        "state",
        (("fn", TELEMETRY, None, "evpn_es_core_isolation_states"),),
    ),
    (
        ("bgp_rib_policy_transition_total",),
        "outcome",
        (("fn", TELEMETRY, "RibPolicyTransitionOutcome", "as_str"),),
    ),
    (
        ("bgp_inbound_connections_dropped_total",),
        "reason",
        (("fn", REASON_LABELS, "InboundConnectionDropReason", "as_str"),),
    ),
    (
        ("bgp_rib_policy_transition_actor_poll_duration_seconds",),
        "le",
        (("buckets", TELEMETRY, "RIB_ACTOR_DURATION_BUCKETS"),),
    ),
    (
        ("bgp_rib_policy_transition_actor_poll_duration_seconds",),
        "poll_kind",
        (("fn", RIB_DISTRIBUTION, "CleanPolicyTransitionPollKind", "as_str"),),
    ),
    (
        ("bgp_update_malformed_total",),
        "disposition",
        (("fn", REASON_LABELS, "MalformedUpdateDisposition", "as_str"),),
    ),
    (
        ("bgp_exact_export_rejections_total",),
        "reason",
        (("fn", REASON_LABELS, "ExactExportReason", "as_str"),),
    ),
    (
        ("bgp_outbound_commit_refusals_total",),
        "reason",
        (("fn", REASON_LABELS, "OutboundCommitRefusal", "as_str"),),
    ),
    (
        ("bgp_update_group_recovery_fallback_total",),
        "cause",
        (("fn", REASON_LABELS, "UpdateGroupRecoveryFallbackCause", "as_str"),),
    ),
    (
        ("bgp_exact_export_rejections_total",),
        "family",
        (("fn", TELEMETRY, None, "exact_export_family_label"),),
    ),
    (
        ("bgp_policy_eval_errors_total",),
        "kind",
        (("eval_errors", POLICY_EVAL),),
    ),
)

METRIC_CONSTRUCTOR = re.compile(
    r"\b(?:Int)?(?:Counter|Gauge)(?:Vec)?::(?:new|with_opts)\s*\("
    r"|\bPeer(?:Counter|Gauge)Vec::new\s*\("
    r"|\bHistogram(?:Vec)?::(?:new|with_opts)\s*\("
)
RAW_EMITTER_HINT = re.compile(
    r"(?:Int)?(?:Counter|Gauge)(?:Vec)?::(?:new|with_opts)"
    r"|Histogram(?:Vec)?::(?:new|with_opts)"
    r"|impl\s+Collector\s+for|ProcessCollector::for_self"
    r"|\.register\s*\(\s*Box::new"
)
STATIC_DEFINITION = re.compile(
    r"let\s+(\w+)\s*=\s*"
    r"((?:Int)?(?:Counter|Gauge)(?:Vec)?|Peer(?:Counter|Gauge)Vec|HistogramVec)::new\(\s*"
    r"(?:(?:Opts|HistogramOpts)::new\(\s*)?__RUST_STRING_(\d+)__",
    re.DOTALL,
)
# Process-wide gauges and counters can exist before the first registry. Only
# recognize the literal constructor returned directly by the lazy initializer.
LAZY_DEFINITION = re.compile(
    r"\bstatic\s+(\w+)\s*:\s*LazyLock<(IntGauge|IntCounter)>\s*=\s*"
    r"LazyLock::new\(\|\|\s*\{\s*\2::with_opts\(Opts::new\(\s*__RUST_STRING_(\d+)__\s*,\s*"
    r"__RUST_STRING_\d+__\s*,?\s*\)\)\s*\.expect\(__RUST_STRING_\d+__\)\s*\}\s*\);"
)
RAW_VEC_DEFINITION = re.compile(
    r"let\s+\w+\s*=\s*(IntCounterVec|IntGaugeVec|CounterVec|GaugeVec|HistogramVec)::new\("
    r"(.*?)\)\s*\.(?:expect|unwrap)\(",
    re.DOTALL,
)
CUSTOM_COLLECTOR = re.compile(r"\bimpl\s+Collector\s+for\s+(\w+)")
REGISTER_START = re.compile(r"\.register\s*\(\s*Box::new\s*\(")
VARIABLE_REGISTRATION = re.compile(r"(\w+)\.clone\(\)")
METRIC_TOKEN = re.compile(r"(?<![$\w:])([A-Za-z_:][A-Za-z0-9_:]*)(?![\w:])")
RULE_METRIC_PREFIX = re.compile(
    r"^(?:bfd|bgp|bmp|evpn|gnmi|jemalloc|mrt|process)_"
)
EXTERNAL_RULE_INPUTS = frozenset({"up"})
# A selector body is delimited by braces outside quoted values: a brace inside a
# value (a regex quantifier, a Grafana `${var:format}`) must not end or hide it.
PROMQL_STRING = r'"(?:\\.|[^"\\])*"'
SELECTOR_START = re.compile(r"(?<![$\w:])([A-Za-z_:][A-Za-z0-9_:]*)\s*\{")
SELECTOR_BODY = re.compile(rf'((?:[^{{}}"]|{PROMQL_STRING})*)\}}')
LABEL_MATCHER = re.compile(
    rf"\s*([A-Za-z_][A-Za-z0-9_]*)\s*(=~|!~|!=|=)\s*({PROMQL_STRING})\s*(?:,|$)"
)
LITERAL_ALTERNATION = re.compile(r"[A-Za-z0-9_-]+(?:\|[A-Za-z0-9_-]+)*")
RUST_STRING = re.compile(r"__RUST_STRING_(\d+)__")
BLOCK_SCALARS = frozenset({">", ">-", ">+", "|", "|-", "|+"})
INLINE_CODE = re.compile(r"(?<!`)`([^`\n]+)`(?!`)")


def load_helper(filename: str, module_name: str) -> ModuleType:
    path = ROOT / "scripts" / filename
    spec = importlib.util.spec_from_file_location(module_name, path)
    if spec is None or spec.loader is None:
        raise ValueError(f"cannot load checker helper {path.relative_to(ROOT)}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


DASHBOARD_CHECK = load_helper("check-grafana-dashboard.py", "dashboard_contract")
PUBLIC_DOCS_CHECK = load_helper("check_public_tracker_ids.py", "public_docs_contract")
STABLE_SURFACE_CHECK = load_helper("check-v1-stable-surface.py", "stable_surface_contract")


def production_source(source: str) -> str:
    """Drop the conventional trailing Rust test module from source discovery."""
    return re.split(
        r"\n#\[cfg\(test\)\]\s*\n(?:pub(?:\([^)]*\))?\s+)?mod\s+tests\s*\{",
        source,
        maxsplit=1,
    )[0]


def static_metric_definitions(source: str) -> dict[str, tuple[str, str]]:
    """Return statically named metric constructors keyed by registration variable."""
    source = production_source(source)
    syntax, strings = DASHBOARD_CHECK.rust_lex(source)
    definitions: dict[str, tuple[str, str]] = {}
    names: set[str] = set()
    for variable, constructor, string_index in (
        STATIC_DEFINITION.findall(syntax) + LAZY_DEFINITION.findall(syntax)
    ):
        name = strings[int(string_index)]
        if variable in definitions:
            raise ValueError(f"duplicate metric constructor variable {variable}")
        if name in names:
            raise ValueError(f"duplicate metric family definition {name}")
        definitions[variable] = (
            name,
            "histogram" if constructor == "HistogramVec" else "ordinary",
        )
        names.add(name)

    for rust_kind, body in RAW_VEC_DEFINITION.findall(syntax):
        tokens = [int(index) for index in RUST_STRING.findall(body)]
        if "peer" in (strings[index] for index in tokens[2:]):
            raise ValueError(
                f"metric {strings[tokens[0]]} declares a peer label on a raw "
                f"{rust_kind}; use PeerCounterVec or PeerGaugeVec so peer "
                "deletion removes its series"
            )

    constructor_count = len(METRIC_CONSTRUCTOR.findall(syntax))
    if constructor_count != len(definitions):
        raise ValueError(
            "metric constructor inventory is not fully static: "
            f"found {constructor_count} constructor calls but "
            f"{len(definitions)} literal definitions"
        )
    return definitions


def braced_body(syntax: str, pattern: str, description: str) -> str:
    """Return the single balanced brace body following a matched declaration."""
    matches = list(re.finditer(pattern, syntax))
    if len(matches) != 1:
        raise ValueError(f"expected one {description}, found {len(matches)}")
    opening = syntax.find("{", matches[0].start(), matches[0].end())
    depth = 1
    index = opening + 1
    while index < len(syntax) and depth:
        if syntax[index] == "{":
            depth += 1
        elif syntax[index] == "}":
            depth -= 1
        index += 1
    if depth:
        raise ValueError(f"unterminated {description}")
    return syntax[opening + 1 : index - 1]


def registry_registration_expressions(source: str) -> list[str]:
    """Return every Box::new payload registered in production source."""
    syntax, _ = DASHBOARD_CHECK.rust_lex(production_source(source))
    expressions: list[str] = []
    for match in REGISTER_START.finditer(syntax):
        depth = 1
        index = match.end()
        while index < len(syntax) and depth:
            if syntax[index] == "(":
                depth += 1
            elif syntax[index] == ")":
                depth -= 1
            index += 1
        if depth:
            raise ValueError("unterminated registry Box::new registration")
        if re.match(r"\s*,?\s*\)", syntax[index:]) is None:
            raise ValueError("unsupported registry registration after Box::new payload")
        expression = syntax[match.end() : index - 1].strip()
        expressions.append(expression.removesuffix(",").rstrip())

    registration_count = len(re.findall(r"\.register\s*\(", syntax))
    if registration_count != len(expressions):
        raise ValueError(
            "registry registration is not a supported Box::new expression: "
            f"found {registration_count} registrations but parsed {len(expressions)}"
        )
    return expressions


def custom_collector_metric_inventory(
    source: str, collector: str, metric_prefix: str
) -> tuple[dict[str, str], set[str]]:
    """Map every collected custom-collector field to one literal definition."""
    source = production_source(source)
    syntax, _ = DASHBOARD_CHECK.rust_lex(source)
    definitions = static_metric_definitions(source)
    inherent = braced_body(
        syntax,
        rf"\bimpl\s+{re.escape(collector)}\s*\{{",
        f"inherent impl for {collector}",
    )
    collector_impl = braced_body(
        syntax,
        rf"\bimpl\s+Collector\s+for\s+{re.escape(collector)}\s*\{{",
        f"Collector impl for {collector}",
    )
    collect_body = braced_body(
        collector_impl,
        r"\bfn\s+collect\s*\(\s*&self\s*\)\s*->\s*Vec\s*<\s*MetricFamily\s*>\s*\{",
        f"collect method for {collector}",
    )
    if "MetricFamily" in collect_body:
        raise ValueError(
            f"{collector} collect method constructs MetricFamily values directly"
        )
    unexpected_returns = [
        expression
        for expression in re.findall(r"\breturn\s+([^;]+);", collect_body)
        if re.sub(r"\s+", "", expression) != "Vec::new()"
    ]
    if unexpected_returns:
        raise ValueError(
            f"{collector} returns families outside mapped field collection"
        )
    initial_families = re.findall(
        r"\blet\s+mut\s+families\s*=\s*self\.(\w+)\.collect\(\)\s*;",
        collect_body,
    )
    extended_families = re.findall(
        r"\bfamilies\.extend\(\s*self\.(\w+)\.collect\(\)\s*\)\s*;",
        collect_body,
    )
    if len(initial_families) != 1:
        raise ValueError(
            f"{collector} must initialize families from exactly one mapped field"
        )
    collected_field_sequence = [*initial_families, *extended_families]
    collected_fields = set(collected_field_sequence)
    if len(collected_fields) != len(collected_field_sequence):
        raise ValueError(f"{collector} collects a metric field more than once")
    if len(re.findall(r"\bfamilies\b", collect_body)) != len(collected_fields) + 1:
        raise ValueError(
            f"{collector} assembles families outside mapped field collection"
        )
    if re.search(r"\bfamilies\s*$", collect_body.strip()) is None:
        raise ValueError(f"{collector} does not return its mapped families")
    unexpected_collects = set(
        re.findall(r"self\.(\w+)\.collect\(\)", collect_body)
    ) - collected_fields
    if unexpected_collects:
        raise ValueError(
            f"{collector} has unsupported collected fields: {sorted(unexpected_collects)}"
        )
    if not collected_fields:
        raise ValueError(f"{collector} has no collected metric fields")

    field_variables: dict[str, set[str]] = {}
    for body in re.findall(r"(?<!-> )\bSelf\s*\{([^{}]*)\}", inherent):
        for entry in body.split(","):
            parts = [part.strip() for part in entry.split(":", 1)]
            if not parts or not parts[0]:
                continue
            field, variable = parts[0], parts[-1]
            field_variables.setdefault(field, set()).add(variable)

    emitted: dict[str, str] = {}
    emitted_variables: set[str] = set()
    for field in sorted(collected_fields):
        variables = field_variables.get(field, set())
        if len(variables) != 1:
            raise ValueError(
                f"{collector} collected field {field} has no unique constructor mapping"
            )
        variable = next(iter(variables))
        if variable not in definitions:
            raise ValueError(
                f"{collector} collected field {field} does not map to a literal metric definition"
            )
        name, kind = definitions[variable]
        if not name.startswith(metric_prefix):
            raise ValueError(
                f"{collector} field {field} emits unexpected metric family {name}"
            )
        emitted[name] = kind
        emitted_variables.add(variable)

    custom_variables = {
        variable
        for variable, (name, _) in definitions.items()
        if name.startswith(metric_prefix)
    }
    missing = sorted(custom_variables - emitted_variables)
    if missing:
        raise ValueError(
            f"{collector} literal metric definitions are not collected: {missing}"
        )
    return emitted, emitted_variables


def registered_metric_variables(
    relative: str, source: str, definitions: dict[str, tuple[str, str]]
) -> set[str]:
    """Require every registry payload to be a literal metric or pinned collector."""
    variables: list[str] = []
    specials: list[str] = []
    for expression in registry_registration_expressions(source):
        compact = re.sub(r"\s+", "", expression)
        variable = VARIABLE_REGISTRATION.fullmatch(compact)
        if variable is not None:
            name = variable.group(1)
            if name not in definitions:
                raise ValueError(
                    f"registered variable {name} has no parsed literal metric definition"
                )
            variables.append(name)
        else:
            specials.append(compact)

    expected_specials = Counter(SPECIAL_REGISTRATIONS[relative])
    actual_specials = Counter(specials)
    if actual_specials != expected_specials:
        raise ValueError(
            f"special collector registrations changed: expected {expected_specials}, "
            f"got {actual_specials}"
        )
    duplicates = sorted(name for name, count in Counter(variables).items() if count != 1)
    if duplicates:
        raise ValueError(f"metric variables registered more than once: {duplicates}")
    return set(variables)


def owing_fallback_inventory(source: str, definitions: dict[str, tuple[str, str]]) -> str:
    """The registered legacy counter provides the family and its sample is replaced at scrape."""
    variable = "rib_outbound_owing_fallback"
    syntax, _ = DASHBOARD_CHECK.rust_lex(production_source(source))
    collector = braced_body(syntax, r"\bimpl\s+Collector\s+for\s+OwingFallbacks\s*\{", "OwingFallbacks")
    body = braced_body(collector, r"\bfn\s+collect\s*\([^)]*\)\s*->\s*Vec\s*<\s*MetricFamily\s*>\s*\{", "OwingFallbacks collect")
    compact = re.sub(r"\s+", "", body)
    if (
        definitions.get(variable) != ("bgp_rib_outbound_owing_fallback_total", "ordinary")
        or compact.count("families") != 3
        or "letmutfamilies=self.descriptor.collect();" not in compact
        or not compact.endswith("families[0].mut_metric()[0].set_counter(sample);families")
        or "return" in compact
    ):
        raise ValueError("OwingFallbacks must return its projected counter family")
    return variable


def session_notification_depth_inventory(source: str) -> tuple[dict[str, str], set[str]]:
    """Validate the two fresh local gauges emitted by the atomic depth collector."""
    source = production_source(source)
    syntax, _ = DASHBOARD_CHECK.rust_lex(source)
    collector_impl = braced_body(
        syntax,
        r"\bimpl\s+Collector\s+for\s+SessionNotificationDepthCollector\s*\{",
        "Collector impl for SessionNotificationDepthCollector",
    )
    collect_body = braced_body(
        collector_impl,
        r"\bfn\s+collect\s*\(\s*&self\s*\)\s*->\s*Vec\s*<\s*MetricFamily\s*>\s*\{",
        "collect method for SessionNotificationDepthCollector",
    )
    definitions = static_metric_definitions(source)
    emitted = {
        variable: definition
        for variable, definition in definitions.items()
        if definition[0].startswith("bgp_session_notification_")
    }
    expected = {
        "current_gauge": ("bgp_session_notification_outstanding", "ordinary"),
        "high_watermark_gauge": (
            "bgp_session_notification_outstanding_high_watermark",
            "ordinary",
        ),
    }
    if emitted != expected:
        raise ValueError(
            "SessionNotificationDepthCollector must construct exactly two uniquely "
            f"named local gauges: expected {expected}, got {emitted}"
        )
    if collect_body.count("IntGauge::new(") != 2:
        raise ValueError(
            "SessionNotificationDepthCollector must construct exactly two local IntGauge encoders"
        )
    initial = "let mut families = current_gauge.collect();"
    extension = "families.extend(high_watermark_gauge.collect());"
    if collect_body.count(initial) != 1 or collect_body.count(extension) != 1:
        raise ValueError(
            "SessionNotificationDepthCollector must assemble each local gauge exactly once"
        )
    if re.search(r"\bfamilies\s*$", collect_body.strip()) is None:
        raise ValueError(
            "SessionNotificationDepthCollector must return its assembled families"
        )
    return {name: kind for name, kind in emitted.values()}, set(emitted)


def local_gauge_vector_inventory(
    source: str, collector: str, expected_name: str, label: str,
) -> tuple[dict[str, str], set[str]]:
    """Validate one scrape-time local gauge vector and its named label."""
    source = production_source(source)
    syntax, strings = DASHBOARD_CHECK.rust_lex(source)
    collector_impl = braced_body(
        syntax,
        rf"\bimpl\s+Collector\s+for\s+{re.escape(collector)}\s*\{{",
        f"Collector impl for {collector}",
    )
    collect_body = braced_body(
        collector_impl,
        r"\bfn\s+collect\s*\(\s*&self\s*\)\s*->\s*Vec\s*<\s*MetricFamily\s*>\s*\{",
        f"collect method for {collector}",
    )
    if "MetricFamily" in collect_body:
        raise ValueError(
            f"{collector} constructs MetricFamily values directly"
        )
    unexpected_returns = [
        expression
        for expression in re.findall(r"\breturn\s+([^;]+);", collect_body)
        if re.sub(r"\s+", "", expression) != "Vec::new()"
    ]
    if unexpected_returns:
        raise ValueError(
            f"{collector} returns families outside its local gauge vector"
        )
    constructors = re.findall(
        r"\blet\s+(\w+)\s*=\s*IntGaugeVec::new\(\s*"
        r"Opts::new\(\s*__RUST_STRING_(\d+)__\s*,\s*"
        r"__RUST_STRING_\d+__\s*,?\s*\)\s*,\s*"
        r"&\[\s*__RUST_STRING_(\d+)__\s*\]\s*,?\s*\)",
        collect_body,
    )
    if len(constructors) != 1:
        raise ValueError(
            f"{collector} must construct exactly one local IntGaugeVec"
        )
    variable, name_index, label_index = constructors[0]
    definitions = static_metric_definitions(source)
    expected_definition = (expected_name, "ordinary")
    if (
        strings[int(name_index)] != expected_name
        or definitions.get(variable) != expected_definition
    ):
        raise ValueError(
            f"{collector} must construct exactly one uniquely "
            f"named local gauge vector for {expected_name}"
        )
    if strings[int(label_index)] != label:
        raise ValueError(
            f"{collector} must construct its local IntGaugeVec "
            f"with the {label} label"
        )

    compact = re.sub(r"\s+", "", collect_body)
    population = f"{variable}.with_label_values(&[{label}]).set("
    if compact.count(population) != 1:
        raise ValueError(
            f"{collector} must populate its local gauge vector "
            f"through the {label} label exactly once"
        )
    collect_calls = re.findall(r"\b(\w+)\.collect\(\)", compact)
    if collect_calls != [variable] or not compact.endswith(f"{variable}.collect()"):
        raise ValueError(
            f"{collector} must return its local gauge vector exactly once"
        )
    return {expected_name: "ordinary"}, {variable}


def rpki_cache_end_of_data_age_inventory(source: str) -> tuple[dict[str, str], set[str]]:
    return local_gauge_vector_inventory(
        source, "RpkiCacheEndOfDataAgeCollector",
        CUSTOM_COLLECTOR_PREFIXES[(TELEMETRY, "RpkiCacheEndOfDataAgeCollector")],
        "cache",
    )


def tls_expiry_metric_inventory(source: str) -> dict[str, str]:
    definitions = static_metric_definitions(source)
    registered = registered_metric_variables(CREDENTIALS, source, definitions)
    emitted, variables = local_gauge_vector_inventory(
        source, "TlsExpiryCollector",
        CUSTOM_COLLECTOR_PREFIXES[(CREDENTIALS, "TlsExpiryCollector")], "kind",
    )
    if registered or set(definitions) != variables:
        raise ValueError("TLS expiry definitions must match its sole collector")
    return emitted


def candidate_emitter_sources(root: Path = ROOT) -> dict[str, str]:
    """Discover tracked production Rust files that can define metric families."""
    result = subprocess.run(
        ["git", "ls-files", "-z", "--", "*.rs"],
        cwd=root,
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        detail = result.stderr.strip() or f"git ls-files exited {result.returncode}"
        raise ValueError(f"cannot discover Rust metric emitters: {detail}")

    sources: dict[str, str] = {}
    for relative in (name for name in result.stdout.split("\0") if name):
        path = root / relative
        try:
            source = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as error:
            raise ValueError(f"cannot read tracked Rust source {relative}: {error}") from error
        production = production_source(source)
        # Avoid feeding unrelated Rust syntax to the deliberately small lexer.
        # Any supported or unclassified emitter still carries one of these
        # constructor/collector tokens in code before lexical masking.
        if RAW_EMITTER_HINT.search(production) is None:
            continue
        syntax, _ = DASHBOARD_CHECK.rust_lex(production)
        if (
            METRIC_CONSTRUCTOR.search(syntax)
            or CUSTOM_COLLECTOR.search(syntax)
            or "ProcessCollector::for_self" in syntax
            or REGISTER_START.search(syntax)
        ):
            sources[relative] = production
    if not sources:
        raise ValueError("no production metric emitter sources discovered")
    return sources


def validate_emitter_roster(sources: dict[str, str]) -> None:
    actual_files = set(sources)
    if actual_files != EMITTER_FILES:
        raise ValueError(
            "metric emitter source roster changed: "
            f"expected {sorted(EMITTER_FILES)}, got {sorted(actual_files)}"
        )

    actual_collectors = {
        (relative, collector)
        for relative, source in sources.items()
        for collector in CUSTOM_COLLECTOR.findall(
            DASHBOARD_CHECK.rust_lex(production_source(source))[0]
        )
    }
    if actual_collectors != CUSTOM_COLLECTORS:
        raise ValueError(
            "custom metric collector roster changed: "
            f"expected {sorted(CUSTOM_COLLECTORS)}, got {sorted(actual_collectors)}"
        )


def settlement_metric_inventory(source: str) -> dict[str, str]:
    """Inventory scrape-time families wired through the settlement collector."""
    source = production_source(source)
    definitions = static_metric_definitions(source)
    registered = registered_metric_variables(SETTLEMENT, source, definitions)
    if registered:
        raise ValueError(
            f"runtime settlement unexpectedly registers direct metric variables: {registered}"
        )
    emitted, _ = custom_collector_metric_inventory(
        source,
        "RuntimeConfigSettlementCollector",
        CUSTOM_COLLECTOR_PREFIXES[(SETTLEMENT, "RuntimeConfigSettlementCollector")],
    )
    return emitted


def process_dependency_version(lock_text: str) -> str:
    lock = tomllib.loads(lock_text)
    versions = sorted(
        package.get("version", "")
        for package in lock.get("package", [])
        if package.get("name") == "prometheus"
    )
    if versions != [PROCESS_COLLECTOR_VERSION]:
        raise ValueError(
            "Prometheus dependency version changed; revalidate ProcessCollector families: "
            f"expected {[PROCESS_COLLECTOR_VERSION]}, got {versions}"
        )
    return versions[0]


def workspace_metric_inventory(
    sources: dict[str, str] | None = None, lock_text: str | None = None
) -> dict[str, str]:
    sources = sources or candidate_emitter_sources()
    validate_emitter_roster(sources)
    for relative, source in sources.items():
        try:
            static_metric_definitions(source)
        except ValueError as error:
            raise ValueError(f"{relative}: {error}") from error

    telemetry_definitions = static_metric_definitions(sources[TELEMETRY])
    registered = registered_metric_variables(
        TELEMETRY, sources[TELEMETRY], telemetry_definitions
    )
    jemalloc, jemalloc_variables = custom_collector_metric_inventory(
        sources[TELEMETRY],
        "JemallocCollector",
        CUSTOM_COLLECTOR_PREFIXES[(TELEMETRY, "JemallocCollector")],
    )
    session_depth, session_depth_variables = session_notification_depth_inventory(
        sources[TELEMETRY]
    )
    rpki_cache_age, rpki_cache_age_variables = rpki_cache_end_of_data_age_inventory(
        sources[TELEMETRY]
    )
    owing_variable = owing_fallback_inventory(sources[TELEMETRY], telemetry_definitions)
    expected_registered = (
        set(telemetry_definitions)
        - jemalloc_variables
        - session_depth_variables
        - rpki_cache_age_variables
        - {owing_variable}
    )
    if registered != expected_registered:
        missing = sorted(
            telemetry_definitions[variable][0]
            for variable in expected_registered - registered
        )
        extra = sorted(
            telemetry_definitions[variable][0]
            for variable in registered - expected_registered
        )
        raise ValueError(
            "telemetry registration does not match its definitions: "
            f"unregistered={missing}, undefined={extra}"
        )
    telemetry = {
        telemetry_definitions[variable][0]: telemetry_definitions[variable][1]
        for variable in registered | {owing_variable}
    }
    telemetry.update(jemalloc)
    telemetry.update(session_depth)
    telemetry.update(rpki_cache_age)

    settlement = settlement_metric_inventory(sources[SETTLEMENT])
    expiry = tls_expiry_metric_inventory(sources[CREDENTIALS])
    overlap = sorted((set(telemetry) & set(settlement)) | ((set(telemetry) | set(settlement)) & set(expiry)))
    if overlap:
        raise ValueError(f"duplicate workspace metric families: {overlap}")

    process_dependency_version(lock_text or CARGO_LOCK.read_text(encoding="utf-8"))

    inventory = {**telemetry, **settlement, **expiry}
    for name in PROCESS_FAMILIES:
        if name in inventory:
            raise ValueError(f"process family duplicates workspace family {name}")
        inventory[name] = "ordinary"
    validate_inventory_extraction(inventory)
    return dict(sorted(inventory.items()))


def validate_inventory_extraction(inventory: dict[str, str]) -> None:
    missing = sorted(SENTINEL_FAMILIES - set(inventory))
    if missing:
        raise ValueError(f"metric extractor lost sentinel families: {missing}")
    if len(inventory) < INVENTORY_FLOOR:
        raise ValueError(
            f"metric extractor found {len(inventory)} families, "
            f"below the {INVENTORY_FLOOR} floor"
        )


def normalize_metric(name: str, inventory: dict[str, str]) -> str | None:
    if name in inventory:
        return name
    for suffix in ("_bucket", "_count", "_sum"):
        if name.endswith(suffix):
            base = name.removesuffix(suffix)
            if inventory.get(base) == "histogram":
                return base
    return None


def rule_expressions(text: str) -> list[tuple[int, str]]:
    """Extract only YAML rule expression scalars without needing PyYAML."""
    lines = text.splitlines()
    expressions: list[tuple[int, str]] = []
    index = 0
    while index < len(lines):
        match = re.match(r"^(\s*)expr:\s*(.*)$", lines[index])
        if match is None:
            index += 1
            continue
        line_number = index + 1
        indentation = len(match.group(1))
        remainder = match.group(2).strip()
        index += 1
        if not remainder:
            raise ValueError(f"empty YAML expr scalar at line {line_number}")
        reject_yaml_expr_references(remainder, line_number)
        if remainder.startswith((">", "|")) and remainder not in BLOCK_SCALARS:
            raise ValueError(
                f"unsupported YAML expr block header at line {line_number}: {remainder}"
            )
        if remainder not in BLOCK_SCALARS:
            continuation: list[str] = []
            while index < len(lines):
                line = lines[index]
                current_indent = len(line) - len(line.lstrip())
                if line.strip() and current_indent <= indentation:
                    break
                continuation.append(line.strip())
                index += 1
            scalar = "\n".join([remainder, *continuation])
            decoded = decode_yaml_scalar(scalar, line_number)
            require_nonempty_yaml_expression(decoded, line_number)
            expressions.append((line_number, decoded))
            continue
        body: list[str] = []
        while index < len(lines):
            line = lines[index]
            current_indent = len(line) - len(line.lstrip())
            if line.strip() and current_indent <= indentation:
                break
            body.append(line)
            index += 1
        scalar = "\n".join(body)
        require_nonempty_yaml_expression(scalar, line_number)
        expressions.append((line_number, scalar))
    if not expressions:
        raise ValueError("no Prometheus rule expressions discovered")
    return expressions


def reject_yaml_expr_references(value: str, line_number: int) -> None:
    """Reject dependency-free parser ambiguities around YAML anchors and aliases."""
    syntax = strip_yaml_inline_comment(value)
    syntax = re.sub(r'"(?:\\.|[^"\\])*"|\'(?:\'\'|[^\'])*\'', '""', syntax)
    if re.match(r"\s*!", syntax):
        raise ValueError(f"unsupported YAML expr tag at line {line_number}")
    if re.match(r"\s*[&*][A-Za-z0-9_-]+(?:\s|$)", syntax):
        raise ValueError(f"unsupported YAML expr anchor or alias at line {line_number}")


def decode_yaml_scalar(value: str, line_number: int) -> str:
    """Decode the quoted scalar forms accepted by this dependency-free parser."""
    if not value.startswith(("\"", "'")):
        return value
    match = re.fullmatch(
        r'("(?:\\.|[^"\\])*"|\'(?:\'\'|[^\'])*\')\s*(?:#.*)?', value
    )
    if match is None:
        raise ValueError(f"unsupported quoted YAML expr scalar at line {line_number}")
    scalar = match.group(1)
    if scalar.startswith("'"):
        return scalar[1:-1].replace("''", "'")
    try:
        decoded = json.loads(scalar)
    except json.JSONDecodeError as error:
        raise ValueError(
            f"unsupported double-quoted YAML expr scalar at line {line_number}: {error.msg}"
        ) from error
    if not isinstance(decoded, str):
        raise ValueError(f"non-string YAML expr scalar at line {line_number}")
    return decoded


def strip_yaml_inline_comment(value: str) -> str:
    """Remove a YAML/PromQL comment marker only when it is outside quotes."""
    single_quoted = double_quoted = escaped = False
    for index, character in enumerate(value):
        if escaped:
            escaped = False
            continue
        if character == "\\" and double_quoted:
            escaped = True
            continue
        if character == "\"" and not single_quoted:
            double_quoted = not double_quoted
            continue
        if character == "'" and not double_quoted:
            single_quoted = not single_quoted
            continue
        if (
            character == "#"
            and not single_quoted
            and not double_quoted
            and (index == 0 or value[index - 1].isspace())
        ):
            return value[:index].rstrip()
    return value


def require_nonempty_yaml_expression(value: str, line_number: int) -> None:
    """Reject scalars that are empty after decoding and removing comments."""
    visible = "\n".join(
        strip_yaml_inline_comment(line) for line in value.splitlines()
    ).strip()
    if not visible:
        raise ValueError(f"empty YAML expr scalar at line {line_number}")


def rule_metric_references(
    text: str, inventory: dict[str, str]
) -> dict[str, list[str]]:
    references: dict[str, list[str]] = {}
    unresolved: list[str] = []
    for line_number, expression in rule_expressions(text):
        expression = "\n".join(
            strip_yaml_inline_comment(line) for line in expression.splitlines()
        )
        syntax = re.sub(r'"(?:\\.|[^"\\])*"', '""', expression)
        syntax = "\n".join(
            line for line in syntax.splitlines() if not line.lstrip().startswith("#")
        )
        for token in METRIC_TOKEN.findall(syntax):
            name = normalize_metric(token, inventory)
            if name is not None:
                references.setdefault(name, []).append(f"line {line_number}")
            elif token not in EXTERNAL_RULE_INPUTS and RULE_METRIC_PREFIX.match(token):
                unresolved.append(f"{token} (line {line_number})")
    if unresolved:
        raise ValueError("unregistered Prometheus rule metrics: " + "; ".join(unresolved))
    if not references:
        raise ValueError("no emitted metric references discovered in Prometheus rules")
    return references


@functools.cache
def rust_lexed(source: str) -> tuple[str, list[str]]:
    """Lex one production source once; label discovery revisits telemetry."""
    return DASHBOARD_CHECK.rust_lex(source)


def production_rust_sources(root: Path = ROOT) -> dict[str, str]:
    """Read tracked non-test Rust files that can carry a label vocabulary."""
    result = subprocess.run(
        ["git", "ls-files", "-z", "--", "src/*.rs", "crates/*/src/*.rs"],
        cwd=root,
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        detail = result.stderr.strip() or f"git ls-files exited {result.returncode}"
        raise ValueError(f"cannot discover Rust label sources: {detail}")
    return {
        relative: production_source((root / relative).read_text(encoding="utf-8"))
        for relative in result.stdout.split("\0")
        if relative
        and not relative.endswith("/tests.rs")
        and not any(part in relative for part in ("/tests/", "/benches/", "/fuzz/"))
    }


def function_body(
    source: str, impl_type: str | None, function: str, description: str
) -> tuple[str, list[str]]:
    """Return one uniquely named lexed function body and the source's strings."""
    syntax, strings = rust_lexed(production_source(source))
    return lexed_function_body(syntax, impl_type, function, description), strings


def lexed_function_body(
    syntax: str, impl_type: str | None, function: str, description: str
) -> str:
    """Return one uniquely named function body from already lexed source."""
    if impl_type is not None:
        syntax = braced_body(
            syntax, rf"\bimpl\s+{re.escape(impl_type)}\s*\{{", f"impl {impl_type}"
        )
    return braced_body(
        syntax, rf"\bfn\s+{re.escape(function)}\s*(?:<[^<>]*>\s*)?\([^{{}}]*\{{",
        description,
    )


def syntax_literals(syntax: str, strings: list[str]) -> set[str]:
    return {strings[int(index)] for index in RUST_STRING.findall(syntax)}


def function_literals(
    source: str, impl_type: str | None, function: str, description: str
) -> set[str]:
    """Return the string literals in one uniquely named function body."""
    return syntax_literals(*function_body(source, impl_type, function, description))


def policy_eval_error_labels(source: str) -> set[str]:
    """Require each label to have an error construction in the runtime evaluator.

    Only the runtime functions below count: Display, compiler-only helpers
    and test-gated code cannot stand in for emitters.
    Defensive compiler-bug rails remain runtime emitters even though valid
    compiled policies cannot reach them.
    """
    body, strings = function_body(source, "EvalErrorKind", "label", "EvalErrorKind::label")
    labels = {
        variant: strings[int(index)]
        for variant, index in re.findall(
            r"EvalErrorKind::(\w+)(?:\([^)]*\))?\s*=>\s*__RUST_STRING_(\d+)__",
            body,
        )
    }
    if set(labels.values()) != syntax_literals(body, strings):
        raise ValueError("EvalErrorKind::label contains an unrecognized label mapping")
    runtime_functions = (
        (None, (
            "prepend_limit_error", "eval_value", "arith", "exec_community_var",
            "charge_staged_scan", "local_probe",
        )),
        ("CompiledChain", (
            "evaluate_policy", "eval_for_each", "resolve_computed", "eval_expr",
        )),
    )
    # Strip test-gated items from the whole source first, so a gate on a
    # runtime function or its enclosing module also removes its constructors.
    production = STABLE_SURFACE_CHECK.strip_cfg_test_items(
        rust_lexed(production_source(source))[0]
    )
    syntax = "\n".join(
        lexed_function_body(production, owner, function, f"runtime emitter {function}")
        for owner, functions in runtime_functions
        for function in functions
    )
    emitted = set(re.findall(
        r"(?:\b(?:Err|ok_or|get_or_insert)\s*\(\s*\(?\s*"
        r"|\blet\s+\w+\s*=\s*|\bkind\s*:\s*)EvalErrorKind::(\w+)",
        syntax,
    ))
    if set(labels) != emitted:
        raise ValueError(
            "policy eval-error runtime emitter mismatch: "
            f"labels without emitters {sorted(set(labels) - emitted)}, "
            f"emitters without labels {sorted(emitted - set(labels))}"
        )
    return set(labels.values())


def top_level_elements(syntax: str) -> list[str]:
    """Split the text after an opening bracket at its top-level commas."""
    elements = [""]
    depth = 1
    for character in syntax:
        depth += character in "([{"
        depth -= character in ")]}"
        if not depth:
            break
        if character == "," and depth == 1:
            elements.append("")
        else:
            elements[-1] += character
    return elements


def label_element_literals(
    source: str, impl_type: str, function: str, constant: str, label: str,
    description: str,
) -> set[str]:
    """Return the literals in one label's element of an array-valued body."""
    body, strings = function_body(source, impl_type, function, description)
    names = re.search(
        rf"\bconst\s+{re.escape(constant)}\s*:\s*\[\s*&str\s*;[^\]]*\]\s*=\s*\[([^\]]*)\]",
        rust_lexed(production_source(source))[0],
    )
    body = body.strip()
    if names is None or not (body.startswith("[") and body.endswith("]")):
        raise ValueError(f"{description} is not one array ordered by {constant}")
    labels = [strings[int(index)] for index in RUST_STRING.findall(names.group(1))]
    elements = top_level_elements(body[1:])
    if not elements[-1].strip():
        elements.pop()
    if len(elements) != len(labels) or label not in labels:
        raise ValueError(
            f"{description} has {len(elements)} elements for the {len(labels)} "
            f"labels in {constant}, which must include {label}"
        )
    return syntax_literals(elements[labels.index(label)], strings)


def emitted_bucket_label(literal: str) -> str:
    """Spell one f64 source literal as the daemon's `le` label value.

    The pinned prometheus crate renders a bound with f64 `Display`: the
    shortest round-trip decimal, no exponent, no trailing `.0`. Python's repr
    agrees wherever it does not switch to an exponent, so refuse those bounds.
    """
    try:
        rendered = repr(float(literal.replace("_", "")))
    except ValueError:
        rendered = literal
    if not re.fullmatch(r"[0-9]+\.[0-9]+", rendered):
        raise ValueError(f"cannot render histogram bound {literal} as the daemon does")
    return rendered.removesuffix(".0")


def call_argument_literals(
    sources: dict[str, str], method: str, position: int, *, free_function: bool = False
) -> set[str]:
    """Return literal arguments at one position of production calls."""
    prefix = r"(?<![\w.])" if free_function else r"\.\s*"
    literals: set[str] = set()
    for relative, source in sources.items():
        if method not in source:
            continue
        if re.search(r"""b?'\\?"'""", source):
            raise ValueError(
                f"{relative}: quote character literal defeats call-site label discovery"
            )
        syntax, strings = rust_lexed(source)
        for match in re.finditer(rf"{prefix}{re.escape(method)}\s*\(", syntax):
            arguments = top_level_elements(syntax[match.end() :])
            if position < len(arguments):
                literal = RUST_STRING.fullmatch(arguments[position].strip())
                if literal is not None:
                    literals.add(strings[int(literal.group(1))])
    return literals


def family_constructor(source: str, family: str) -> tuple[str, str]:
    """Return the variable and lexed constructor statement defining a family."""
    syntax, strings = rust_lexed(production_source(source))
    for match in STATIC_DEFINITION.finditer(syntax):
        if strings[int(match.group(3))] == family:
            return match.group(1), syntax[match.start() : syntax.find(";", match.end())]
    raise ValueError(f"no telemetry constructor for {family}")


def closed_label_vocabularies(
    sources: dict[str, str], inventory: dict[str, str]
) -> dict[tuple[str, str], set[str]]:
    """Read every closed label vocabulary from the Rust source that defines it."""
    vocabularies: dict[tuple[str, str], set[str]] = {}
    for families, label, label_sources in CLOSED_LABEL_SOURCES:
        for family in families:
            where = f"closed label source {family}{{{label}}}"
            if family not in inventory:
                raise ValueError(f"{where} names a family the daemon does not emit")
            if (family, label) in vocabularies:
                raise ValueError(f"{where} is listed more than once")
            values: set[str] = set()
            for kind, *location in label_sources:
                if kind != "call" and location[0] not in sources:
                    raise ValueError(f"{where}: {location[0]} is not a production source")
                if kind == "eval_errors":
                    found = policy_eval_error_labels(sources[location[0]])
                elif kind == "fn":
                    relative, impl_type, function = location
                    owner = f"{impl_type}::" if impl_type else ""
                    found = function_literals(
                        sources[relative], impl_type, function,
                        f"fn {owner}{function} in {relative}",
                    )
                elif kind == "element":
                    relative, impl_type, function, constant = location
                    found = label_element_literals(
                        sources[relative], impl_type, function, constant, label,
                        f"fn {impl_type}::{function} in {relative}",
                    )
                elif kind == "contract":
                    relative, function, found, others = location
                    found = set(found)
                    body = function_literals(
                        sources[relative], None, function, f"fn {function} in {relative}"
                    )
                    if body != found | set(others) or found & set(others):
                        raise ValueError(
                            f"{where}: fn {function} in {relative} literals changed: "
                            f"gained {sorted(body - found - set(others))}, "
                            f"lost {sorted((found | set(others)) - body)}"
                        )
                elif kind == "const":
                    relative, constant = location
                    syntax, strings = rust_lexed(production_source(sources[relative]))
                    table = re.search(
                        rf"\bconst\s+{re.escape(constant)}\s*:[^=]*=\s*&?\[(.*?)\];",
                        syntax,
                        re.S,
                    )
                    if table is None:
                        raise ValueError(f"{where}: no const {constant} in {relative}")
                    found = {
                        strings[int(index)]
                        for index in RUST_STRING.findall(table.group(1))
                    }
                elif kind == "argument":
                    relative, function, position = location
                    found = call_argument_literals(
                        {relative: sources[relative]}, function, position, free_function=True
                    )
                elif kind == "call":
                    method, position = location
                    variable, _ = family_constructor(sources[TELEMETRY], family)
                    writer = braced_body(
                        rust_lexed(sources[TELEMETRY])[0],
                        rf"\bfn\s+{re.escape(method)}\s*\([^{{}}]*\{{",
                        f"telemetry method {method}",
                    )
                    if re.search(rf"\.\s*{re.escape(variable)}\b", writer) is None:
                        raise ValueError(f"{where}: {method} does not write {family}")
                    found = call_argument_literals(sources, method, position)
                else:
                    relative, constant = location
                    _, statement = family_constructor(sources[relative], family)
                    bounds = re.search(
                        rf"\bconst\s+{re.escape(constant)}\s*:\s*\[\s*f64\s*;[^\]]*\]"
                        r"\s*=\s*\[([^\]]*)\]",
                        rust_lexed(sources[relative])[0],
                    )
                    if (
                        label != "le"
                        or inventory[family] != "histogram"
                        or bounds is None
                        or re.search(rf"\b{re.escape(constant)}\b", statement) is None
                    ):
                        raise ValueError(f"{where}: {constant} does not bound {family}")
                    found = {"+Inf"} | {
                        emitted_bucket_label(bound.strip())
                        for bound in bounds.group(1).split(",")
                        if bound.strip()
                    }
                if not found:
                    raise ValueError(f"{where} yields no values from {location}")
                values |= found
            vocabularies[(family, label)] = values
    return vocabularies


def check_label_values(
    consumers: dict[str, list[tuple[str | int, str]]],
    vocabularies: dict[tuple[str, str], set[str]],
    inventory: dict[str, str],
    lenient: frozenset[str] = frozenset(),
) -> tuple[int, list[str]]:
    """Require closed-label selector values to be ones the daemon can emit.

    ``consumers`` maps a shipped file to its ``(context, PromQL text)`` pairs; an
    integer context is the text's first line, and selectors are then located by
    their own line.
    Files in ``lenient`` carry synthetic series on every label, so only their
    mapped labels are checked; elsewhere an unmapped closed label is an error.
    Returns the number of values checked and the selectors skipped as too
    complex to enumerate.
    """
    failures: list[str] = []
    skipped: list[str] = []
    used: set[tuple[str, str]] = set()
    checked = 0
    for name, expressions in consumers.items():
        for context, expression in expressions:
            for start in SELECTOR_START.finditer(expression):
                token = start.group(1)
                family = normalize_metric(token, inventory)
                if family is None:
                    continue
                if isinstance(context, int):
                    line = context + expression.count("\n", 0, start.start())
                    place = f"{name} (line {line})"
                else:
                    place = f"{name} ({context})"
                body = SELECTOR_BODY.match(expression, start.end())
                matchers = LABEL_MATCHER.findall(body.group(1)) if body else []
                # Anything the two patterns do not account for (another quoting
                # style, an unterminated value) would otherwise pass unchecked.
                if body is None or LABEL_MATCHER.sub("", body.group(1)).strip():
                    failures.append(
                        f"{place}: {token}{{ opens a selector the checker "
                        "cannot read"
                    )
                    continue
                for label, operator, quoted in matchers:
                    value = quoted[1:-1]
                    key = (family, label)
                    where = f"{place}: {token}{{{label}{operator}\"{value}\"}}"
                    if key not in vocabularies:
                        if label not in OPEN_LABELS and name not in lenient:
                            failures.append(f"{where} selects a label with no closed label source")
                        continue
                    used.add(key)
                    if "$" in value:
                        # A Grafana variable is filled in when the panel renders.
                        skipped.append(where)
                        continue
                    if operator in ("=", "!="):
                        # `!=""` tests that the label is present and names no value.
                        values = [] if operator == "!=" and not value else [value]
                    elif LITERAL_ALTERNATION.fullmatch(value):
                        values = value.split("|")
                    else:
                        skipped.append(where)
                        continue
                    for candidate in values:
                        checked += 1
                        if candidate not in vocabularies[key]:
                            failures.append(
                                f"{where} names value \"{candidate}\" the daemon cannot emit"
                            )
    unused = sorted(f"{family}{{{label}}}" for family, label in set(vocabularies) - used)
    if unused:
        failures.append(f"closed label sources without a shipped selector: {unused}")
    if failures:
        raise ValueError("label selector check: " + "; ".join(failures))
    return checked, skipped


def label_value_consumers() -> dict[str, list[tuple[str | int, str]]]:
    """Collect PromQL text from the shipped rules, their tests, and dashboards."""
    consumers = {
        str(ALERT_RULES.relative_to(ROOT)): [
            (
                f"line {line_number}",
                "\n".join(
                    strip_yaml_inline_comment(line) for line in expression.splitlines()
                ),
            )
            for line_number, expression in rule_expressions(
                ALERT_RULES.read_text(encoding="utf-8")
            )
        ],
        # One text, addressed by line: expected annotations wrap a selector
        # across lines, which a line-at-a-time reading cannot see.
        str(ALERT_RULE_TESTS.relative_to(ROOT)): [
            (
                1,
                "\n".join(
                    strip_yaml_inline_comment(line)
                    for line in ALERT_RULE_TESTS.read_text(encoding="utf-8").splitlines()
                ),
            )
        ],
    }
    for path in (DASHBOARD, DASHBOARD_CHECK.EVPN_DASHBOARD):
        dashboard = json.loads(path.read_text(encoding="utf-8"))
        consumers[str(path.relative_to(ROOT))] = [
            (f"${variable.get('name')}", str(variable.get("query")))
            for variable in dashboard.get("templating", {}).get("list", [])
            if variable.get("type") == "query"
        ] + [
            (f"{panel.get('title')}/{target.get('refId')}", str(target.get("expr")))
            for panel in DASHBOARD_CHECK.all_panels(dashboard.get("panels", []))
            for target in panel.get("targets", [])
        ]
    return consumers


def public_document_references(
    documents: dict[str, str], inventory: dict[str, str]
) -> dict[str, list[str]]:
    references: dict[str, list[str]] = {}
    markdown = {
        relative: text
        for relative, text in documents.items()
        if Path(relative).suffix == ".md"
    }
    if not markdown:
        raise ValueError("no public Markdown documents discovered")
    metric_spellings = {
        spelling: name
        for name, kind in inventory.items()
        for spelling in (
            (name, f"{name}_bucket", f"{name}_count", f"{name}_sum")
            if kind == "histogram"
            else (name,)
        )
    }
    near_misses: list[str] = []
    for relative, text in markdown.items():
        for token in set(METRIC_TOKEN.findall(text)):
            name = normalize_metric(token, inventory)
            if name is not None:
                references.setdefault(name, []).append(relative)
        metric_context = "\n".join(
            [
                *INLINE_CODE.findall(text),
                *(line for line in text.splitlines() if "|" in line),
                *markdown_fenced_code(text),
            ]
        )
        for token in set(METRIC_TOKEN.findall(metric_context)):
            if normalize_metric(token, inventory) is not None:
                continue
            matches = sorted(
                spelling
                for spelling in metric_spellings
                if one_documentation_edit_apart(token, spelling)
            )
            if matches:
                near_misses.append(f"{token} ({relative}; near {matches[0]})")
    if near_misses:
        raise ValueError(
            "near-miss emitted metric names in public docs: " + "; ".join(near_misses)
        )
    return references


def document_evidence_class(relative: str) -> str:
    """Classify a public Markdown path as normative or historical evidence."""
    if relative in HISTORICAL_DOCUMENTS or relative.startswith(
        HISTORICAL_DOCUMENT_PREFIXES
    ):
        return "historical"
    return "normative"


def normative_document_references(
    references: dict[str, list[str]],
) -> set[str]:
    """Return metric names backed by current operator-facing guidance."""
    return {
        name
        for name, documents in references.items()
        if any(
            document_evidence_class(relative) == "normative"
            for relative in documents
        )
    }


def markdown_fenced_code(text: str) -> list[str]:
    """Return fenced Markdown bodies without widening typo checks to prose."""
    bodies: list[str] = []
    opening_character = ""
    opening_length = 0
    body: list[str] = []
    for line in text.splitlines():
        marker = re.match(r"^ {0,3}(`{3,}|~{3,})(.*)$", line)
        if not opening_character:
            if marker is not None:
                opening_character = marker.group(1)[0]
                opening_length = len(marker.group(1))
                body = []
            continue
        closing = re.fullmatch(
            rf" {{0,3}}{re.escape(opening_character)}{{{opening_length},}}\s*", line
        )
        if closing is not None:
            bodies.append("\n".join(body))
            opening_character = ""
            opening_length = 0
            body = []
        else:
            body.append(line)
    if opening_character:
        bodies.append("\n".join(body))
    return bodies


def one_documentation_edit_apart(left: str, right: str) -> bool:
    """Return whether one insertion, deletion, substitution, or swap separates tokens."""
    if left == right or abs(len(left) - len(right)) > 1:
        return False
    if len(left) == len(right):
        mismatches = [
            index for index, pair in enumerate(zip(left, right)) if pair[0] != pair[1]
        ]
        if len(mismatches) == 1:
            return True
        return (
            len(mismatches) == 2
            and mismatches[1] == mismatches[0] + 1
            and left[mismatches[0]] == right[mismatches[1]]
            and left[mismatches[1]] == right[mismatches[0]]
        )
    if len(left) > len(right):
        left, right = right, left
    left_index = right_index = differences = 0
    while left_index < len(left) and right_index < len(right):
        if left[left_index] == right[right_index]:
            left_index += 1
            right_index += 1
        else:
            differences += 1
            right_index += 1
            if differences > 1:
                return False
    return True


def validate_coverage(
    inventory: dict[str, str],
    consumers: set[str],
    allowlist: dict[str, str] = ALLOWLIST,
) -> None:
    empty_reasons = sorted(name for name, reason in allowlist.items() if not reason.strip())
    unknown = sorted(set(allowlist) - set(inventory))
    stale = sorted(set(allowlist) & consumers)
    missing = sorted(set(inventory) - consumers - set(allowlist))
    failures: list[str] = []
    if empty_reasons:
        failures.append(f"allowlist entries without reasons: {empty_reasons}")
    if unknown:
        failures.append(f"allowlist entries are not emitted: {unknown}")
    if stale:
        failures.append(f"allowlist entries now have shipped consumers: {stale}")
    if missing:
        failures.append(f"emitted metric families lack shipped consumers: {missing}")
    if failures:
        raise ValueError("; ".join(failures))


def main() -> int:
    try:
        inventory = workspace_metric_inventory()
        dashboard = json.loads(DASHBOARD.read_text(encoding="utf-8"))
        dashboard_raw = DASHBOARD_CHECK.dashboard_metric_references(dashboard)
        DASHBOARD_CHECK.check_metric_linkage(dashboard_raw, inventory)
        dashboard_refs = {
            normalized
            for name in dashboard_raw
            if (normalized := normalize_metric(name, inventory)) is not None
        }
        rule_refs = set(
            rule_metric_references(
                ALERT_RULES.read_text(encoding="utf-8"), inventory
            )
        )
        documents = PUBLIC_DOCS_CHECK.discover_documents()
        public_doc_refs = public_document_references(documents, inventory)
        doc_refs = normative_document_references(public_doc_refs)
        consumers = dashboard_refs | rule_refs | doc_refs
        validate_coverage(inventory, consumers)
        label_values, skipped_selectors = check_label_values(
            label_value_consumers(),
            closed_label_vocabularies(production_rust_sources(), inventory),
            inventory,
            lenient=frozenset({str(ALERT_RULE_TESTS.relative_to(ROOT))}),
        )
    except (OSError, RuntimeError, ValueError) as error:
        print(f"metric consumer check failed: {error}", file=sys.stderr)
        return 1

    print(
        "metric consumer check passed: "
        f"{len(inventory)} emitted families; "
        f"{len(dashboard_refs)} dashboard, {len(rule_refs)} rules, "
        f"{len(doc_refs)} normative-doc families; {len(consumers)} consumed, "
        f"{len(ALLOWLIST)} justified raw diagnostics; "
        f"{label_values} closed-label selector values emitted by the daemon, "
        f"{len(skipped_selectors)} complex selectors skipped"
    )
    for selector in skipped_selectors:
        print(f"skipped complex label selector: {selector}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
