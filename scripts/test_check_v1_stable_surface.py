"""Exercise the capability-section rules of the v1 stable-surface checker."""

import contextlib
import copy
import hashlib
import importlib.util
import io
import json
import re
import shutil
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest import mock

SCRIPT = Path(__file__).resolve().parent / "check-v1-stable-surface.py"
SPEC = importlib.util.spec_from_file_location("check_v1_stable_surface", SCRIPT)
checker = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(checker)


class OperatorNameTests(unittest.TestCase):
    def test_missing_names_point_to_operator_pages_and_excluded_edges_do_not_count(self):
        inventory = {
            "grpc": {"explicitly_unstable_message_fields": ["Reply.preview"],
                     "resource_exhausted_reasons": ["STREAM_LIMIT"]},
            "cli": {
                "stable_command_paths": ["neighbor delete", "neighbor enable"],
                "scoped_rr_only_command_paths": [],
                "test_pinned_json_contracts": [],
                "versioned_json_contracts": [{
                    "id": "example",
                    "nested_json_contracts": [{"optional_json_types": {"new_key": "string"}}],
                }],
            },
            "metrics": {"stable_series": [{"name": "new_total"}], "scoped_rr_only_series": []},
            "config": {"stable_fields": [{"fields": ["new_setting"]}]},
        }
        definitions = {
            "Reply": "message Reply { Detail detail = 1; Preview preview = 2; }",
            "Detail": "message Detail { int32 new_field = 1; }",
            "Preview": "message Preview { int32 hidden = 1; }",
        }
        methods = {("Test", "NewRead")}
        services = {"Test": [("NewRead", "Empty", "Reply", False, False)]}
        text = "detail new_field_suffix rbgp neighbor <addr> enable; dynamic-neighbor delete"
        args = inventory, services, definitions, methods
        with contextlib.redirect_stderr(io.StringIO()) as stderr, self.assertRaises(SystemExit):
            checker.check_operator_names(*args, text)
        for diagnostic in ("api.md: NewRead, STREAM_LIMIT, new_field", "operations.md: new_total",
                           "configuration.md: new_setting", "README.md (example): new_key",
                           "README.md: neighbor delete"):
            self.assertIn(diagnostic, stderr.getvalue())
        checker.check_operator_names(
            *args, text + " NewRead STREAM_LIMIT new_field new_total new_setting new_key neighbor <addr> delete"
        )


class PolicyFloorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inventory = checker.load_json(checker.INVENTORY_PATH)

    def rejected(self, inventory, expected):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit):
            checker.check_policy(inventory)
        self.assertIn(expected, stderr.getvalue())

    def test_deprecation_window_floor_is_enforced(self):
        for window in (
            {"minimum_minor_releases": 1, "minimum_days": 90},
            {"minimum_minor_releases": 2, "minimum_days": 89},
            {"minimum_minor_releases": 0, "minimum_days": 0},
        ):
            with self.subTest(window=window):
                inventory = copy.deepcopy(self.inventory)
                inventory["compatibility"]["deprecation_window"] = window
                self.rejected(
                    inventory,
                    "v1 deprecation window cannot be shortened below two minors and 90 days",
                )

    def test_compatibility_policy_keys_are_required(self):
        for key in ("protobuf", "config", "rpol", "metrics", "events", "migration_support"):
            with self.subTest(key=key):
                inventory = copy.deepcopy(self.inventory)
                del inventory["compatibility"][key]
                self.rejected(inventory, f"compatibility policy {key!r} is missing")


class CapabilitySectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inventory = checker.load_json(checker.INVENTORY_PATH)
        cls.legs = checker.evidence_index.load_legs(checker.ROOT)

    def rejected(self, inventory, expected):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit):
            checker.check_capabilities(inventory, self.legs)
        self.assertIn(expected, stderr.getvalue())

    def row(self, row_id):
        inventory = copy.deepcopy(self.inventory)
        rows = inventory["capabilities"]["rows"]
        return inventory, next(row for row in rows if row["id"] == row_id)

    def test_live_inventory_passes(self):
        checker.check_capabilities(self.inventory, self.legs)

    def test_row_cannot_write_a_compatibility_label(self):
        inventory, row = self.row("flowspec-controller")
        row["classification"] = "stable"
        self.rejected(inventory, "compatibility is read from the inventory")

    def test_stable_is_not_a_behavior_claim(self):
        inventory, row = self.row("flowspec-controller")
        row["evidence"][0]["claims"].append("stable")
        self.rejected(inventory, "stability is never a claim")

    def test_projection_cannot_exceed_the_leg_declaration(self):
        inventory, row = self.row("bmp-base-export")
        row["evidence"][0]["claims"].append("selected")
        self.rejected(inventory, "projects claim 'selected' that leg m24-bmp-frr does not declare")

    def test_dangling_and_duplicate_references_fail(self):
        cases = [
            (lambda row: row.update(roles=["flowspec"]), "unknown role 'flowspec'"),
            (lambda row: row.update(surfaces=["InjectionService.AddFlowSpecs"]), "not inventoried"),
            (lambda row: row.update(evidence=[{"leg": "m22", "claims": ["stored"]}]),
             "with no driver header"),
            (lambda row: row.update(evidence=row["evidence"] * 2), "repeats evidence leg"),
            (lambda row: row.update(evidence=[]), "needs evidence"),
            (lambda row: row.update(excludes=[]), "must state what it does not cover"),
            (lambda row: row.update(id="FlowSpec"), "must be a lowercase slug"),
            (lambda row: row.update(id="bmp-base-export"), "duplicate capability id"),
        ]
        for mutate, expected in cases:
            with self.subTest(expected=expected):
                inventory, row = self.row("flowspec-controller")
                mutate(row)
                self.rejected(inventory, expected)

    def test_malformed_evidence_values_fail_closed(self):
        cases = [
            ({"leg": ["m14-rr-frr"], "claims": ["stored"]}, "leg must be a string"),
            ({"leg": {"id": "m14-rr-frr"}, "claims": ["stored"]}, "leg must be a string"),
            ({"leg": "m14-rr-frr", "claims": [["stored"]]}, "distinct strings"),
            ({"leg": "m14-rr-frr", "claims": [{"key": "stored"}]}, "distinct strings"),
            ({"leg": "m14-rr-frr", "claims": [1]}, "distinct strings"),
            ({"leg": "m14-rr-frr", "claims": "stored"}, "distinct strings"),
        ]
        for item, expected in cases:
            with self.subTest(item=item):
                inventory, row = self.row("unicast-route-reflection")
                row["evidence"] = [item]
                self.rejected(inventory, expected)

    def test_section_shape(self):
        inventory = copy.deepcopy(self.inventory)
        inventory["capabilities"]["stable"] = []
        self.rejected(inventory, "exactly 'purpose' and 'rows'")
        del inventory["capabilities"]
        self.rejected(inventory, "exactly 'purpose' and 'rows'")

    def test_inventory_rejects_duplicate_json_keys(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "inventory.json"
            path.write_text(json.dumps({"a": 1})[:-1] + ', "a": 2}')
            stderr = io.StringIO()
            original = checker.ROOT
            checker.ROOT = Path(temp)
            try:
                with contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit):
                    checker.load_json(path)
            finally:
                checker.ROOT = original
            self.assertIn("duplicate keys ['a']", stderr.getvalue())


class VpnFlowSpecExclusionTests(unittest.TestCase):
    """VPN scope is additive without changing the pinned global contract."""

    @classmethod
    def setUpClass(cls):
        cls.inventory = checker.load_json(checker.INVENTORY_PATH)
        proto = checker.strip_proto_comments((checker.ROOT / "proto/rustbgpd.proto").read_text())
        cls.services = checker.parse_services(proto)
        cls.definitions = checker.parse_proto_definitions(proto)

    def check(self, definitions):
        checker.check_method_sets(self.inventory, self.services, definitions)

    def rejected(self, definitions):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit):
            self.check(definitions)
        self.assertIn("stable protobuf message graph changed", stderr.getvalue())

    def test_vpn_declarations_leave_stable_hashes_unchanged(self):
        self.check(self.definitions)
        paths = [
            "AddFlowSpecRequest.rd",
            "AddFlowSpecRequest.route_targets",
            "AddressFamily.ADDRESS_FAMILY_L3VPN_IPV4_FLOWSPEC",
            "AddressFamily.ADDRESS_FAMILY_L3VPN_IPV6_FLOWSPEC",
            "DeleteFlowSpecRequest.rd",
            "DeleteGuardedFlowSpecRequest.rd",
            "FlowSpecRouteEntry.rd",
            "FlowSpecRouteEntry.route_targets",
            "LeasedFlowSpecKey.rd",
            "ListFlowSpecExportDispositionsRequest.rd",
        ]
        for path in paths:
            with self.subTest(path=path):
                message, field = path.split(".")
                definitions = dict(self.definitions)
                definitions[message], count = re.subn(
                    checker.proto_field_re(field), f"{field} = 1000", definitions[message]
                )
                self.assertEqual(count, 1)
                self.check(definitions)

    def test_global_fields_and_family_values_remain_pinned(self):
        changes = [
            ("AddFlowSpecRequest", "repeated uint32 communities = 4;",
             "repeated uint64 communities = 4;"),
            ("FlowSpecRouteEntry", "repeated FlowSpecAction actions = 2;",
             "repeated FlowSpecAction actions = 20;"),
            ("AddressFamily", "ADDRESS_FAMILY_IPV4_FLOWSPEC = 3;",
             "ADDRESS_FAMILY_IPV4_FLOWSPEC = 103;"),
        ]
        for message, old, new in changes:
            with self.subTest(message=message):
                definitions = dict(self.definitions)
                self.assertIn(old, definitions[message])
                definitions[message] = definitions[message].replace(old, new)
                self.rejected(definitions)

    def test_undeclared_additive_scope_field_still_fails(self):
        definitions = dict(self.definitions)
        definitions["AddFlowSpecRequest"] = definitions["AddFlowSpecRequest"].removesuffix("}") + (
            "string unchecked_scope = 127; }"
        )
        self.rejected(definitions)


class EvpnReflectorRoleTests(unittest.TestCase):
    """The scoped EVPN reflector set pins Types 1-5 fields, not Type 6/SRv6 views."""

    @classmethod
    def setUpClass(cls):
        cls.inventory = checker.load_json(checker.INVENTORY_PATH)
        proto = checker.strip_proto_comments((checker.ROOT / "proto/rustbgpd.proto").read_text())
        cls.services = checker.parse_services(proto)
        cls.definitions = checker.parse_proto_definitions(proto)
        metrics_path = checker.ROOT / cls.inventory["metrics"]["source"]
        cls.metric_source = checker.strip_rust_comments(metrics_path.read_text())
        cls.emission_sources = checker.production_rust_sources(checker.ROOT)

    def evpn_entry(self, inventory):
        return next(
            entry
            for entry in inventory["grpc"]["scoped_rr_only_method_sets"]
            if "ListReceivedEvpnRoutes" in entry["methods"]
        )

    def check(self, inventory=None, definitions=None):
        # Isolate the EVPN set: the stable EventService graph also reaches
        # EvpnRouteEntry through the alpha BgpEvent.evpn payload.
        inventory = copy.deepcopy(inventory or self.inventory)
        inventory["grpc"]["stable_method_sets"] = []
        inventory["grpc"]["scoped_rr_only_method_sets"] = [self.evpn_entry(inventory)]
        checker.check_method_sets(inventory, self.services, definitions or self.definitions)

    def test_live_method_sets_pass(self):
        checker.check_method_sets(self.inventory, self.services, self.definitions)

    def test_changed_stable_method_type_or_streaming_fails(self):
        for index, value in (
            (1, "EnableNeighborRequest"),
            (2, "EnableNeighborResponse"),
            (3, True),
            (4, True),
        ):
            with self.subTest(index=index, value=value):
                services = copy.deepcopy(self.services)
                rows = services["NeighborService"]
                position = next(i for i, row in enumerate(rows) if row[0] == "DeleteNeighbor")
                row = rows[position]
                rows[position] = row[:index] + (value,) + row[index + 1 :]
                self.rejected(
                    lambda services=services: checker.check_method_sets(
                        self.inventory, services, self.definitions
                    ),
                    "stable gRPC signature changed for NeighborService",
                )

    def test_missing_authorization_method_fails(self):
        inventory = checker.load_json(checker.GRPC_INVENTORY_PATH)
        path = "/rustbgpd.v1.NeighborService/DeleteNeighbor"
        inventory["methods"] = [
            entry for entry in inventory["methods"] if entry["path"] != path
        ]
        with tempfile.TemporaryDirectory() as temp:
            missing = Path(temp) / "grpc-method-inventory.json"
            missing.write_text(json.dumps(inventory))
            with mock.patch.object(checker, "GRPC_INVENTORY_PATH", missing):
                self.rejected(
                    lambda: checker.check_grpc(self.inventory),
                    "stable gRPC methods disappeared from authorization inventory",
                )

    def rejected(self, action, expected):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit):
            action()
        self.assertIn(expected, stderr.getvalue())

    def edited(self, message, old, new):
        definitions = dict(self.definitions)
        self.assertIn(old, definitions[message])
        definitions[message] = definitions[message].replace(old, new)
        return definitions

    def test_live_inventory_passes(self):
        self.check()
        checker.check_metrics(self.inventory, self.metric_source, self.emission_sources)


    def test_promoted_field_change_fails(self):
        for old, new in (("string rd = 2;", ""), ("string mac = 5;", "bytes mac = 5;")):
            with self.subTest(old=old):
                definitions = self.edited("EvpnRouteEntry", old, new)
                self.rejected(
                    lambda definitions=definitions: self.check(definitions=definitions),
                    "stable protobuf message graph changed for RibService",
                )

    def test_change_confined_to_excluded_fields_passes(self):
        definitions = self.edited("EvpnRouteEntry", "EvpnSmetView smet = 18;", "bytes smet = 19;")
        definitions["EvpnSmetView"] += " "
        definitions["PrefixSidView"] = definitions["PrefixSidView"].replace(
            "bytes raw_value = 1;", "string raw_value = 1;"
        )
        self.check(definitions=definitions)

    def test_excluded_field_must_exist_and_stay_explicitly_unstable(self):
        definitions = self.edited("EvpnRouteEntry", "EvpnSmetView smet = 18;", "")
        self.rejected(
            lambda: self.check(definitions=definitions),
            "excluded protobuf field 'EvpnRouteEntry.smet' disappeared",
        )
        inventory = copy.deepcopy(self.inventory)
        inventory["grpc"]["explicitly_unstable_message_fields"].remove("EvpnRouteEntry.smet")
        self.rejected(lambda: self.check(inventory), "not explicitly unstable")

    def test_narrowed_set_cannot_lose_its_request_profile(self):
        cases = [
            (lambda entry: entry.pop("stable_request_values"), "stable request profile"),
            (
                lambda entry: entry.update(
                    stable_request_value=entry.pop("stable_request_values")
                ),
                "unknown keys ['stable_request_value']",
            ),
            (
                lambda entry: entry.update(
                    stable_request_values={
                        "ListPeerEvpnRoutesRequest.route_type_filter": [0, 1, 2, 3, 4, 5, 6]
                    }
                ),
                "stable request profile",
            ),
        ]
        for mutate, expected in cases:
            with self.subTest(expected=expected):
                inventory = copy.deepcopy(self.inventory)
                mutate(self.evpn_entry(inventory))
                self.rejected(
                    lambda inventory=inventory: checker.check_method_sets(
                        inventory, self.services, self.definitions
                    ),
                    expected,
                )

    def test_best_set_cannot_lose_or_widen_its_request_profile(self):
        for profile in [None, {}, {"ListBestEvpnRoutesRequest.route_type_filter": [0, 1, 2, 3, 4, 5, 6]}]:
            with self.subTest(profile=profile):
                inventory = copy.deepcopy(self.inventory)
                entry = next(
                    entry for entry in inventory["grpc"]["scoped_rr_only_method_sets"]
                    if "ListBestEvpnRoutes" in entry["methods"]
                )
                if profile is None:
                    entry.pop("stable_request_values")
                else:
                    entry["stable_request_values"] = profile
                self.rejected(
                    lambda inventory=inventory: checker.check_method_sets(inventory, self.services, self.definitions),
                    "stable request profile",
                )

    def test_profiled_request_field_must_exist(self):
        definitions = self.edited(
            "ListPeerEvpnRoutesRequest", "route_type_filter = 2", "route_types = 2"
        )
        self.rejected(
            lambda: self.check(definitions=definitions),
            "stable request field 'ListPeerEvpnRoutesRequest.route_type_filter' disappeared",
        )

    def test_metric_floor_detects_name_type_and_label_drift(self):
        cases = [
            (self.metric_source.replace('"bgp_rib_prefixes"', '"bgp_rib_paths"'), None,
             "pinned metric bgp_rib_prefixes disappeared"),
            (self.metric_source.replace(
                'PeerGaugeVec::new(\n            Opts::new(\n                "bgp_gr_stale_routes"',
                'PeerCounterVec::new(\n            Opts::new(\n                "bgp_gr_stale_routes"'),
             None, "pinned metric bgp_gr_stale_routes changed type"),
            (self.metric_source, ["peer"], "pinned metric bgp_rib_prefixes changed labels"),
        ]
        for source, labels, expected in cases:
            with self.subTest(expected=expected):
                self.assertNotEqual((source, labels), (self.metric_source, None))
                inventory = copy.deepcopy(self.inventory)
                if labels is not None:
                    series = inventory["metrics"]["scoped_rr_only_series"]
                    next(s for s in series if s["name"] == "bgp_rib_prefixes")["labels"] = labels
                self.rejected(
                    lambda inventory=inventory, source=source: checker.check_metrics(
                        inventory, source, self.emission_sources
                    ),
                    expected,
                )

    def emitted_by(self, path, old, new):
        sources = dict(self.emission_sources)
        self.assertEqual(sources[path].count(old), 1, old)
        sources[path] = sources[path].replace(old, new)
        return sources

    def test_pinned_label_value_must_be_emitted(self):
        # A misspelled inventory value has no emitting call site.
        inventory = copy.deepcopy(self.inventory)
        series = inventory["metrics"]["scoped_rr_only_series"]
        next(s for s in series if s["name"] == "bgp_rib_loc_prefixes")["label_values"] = {
            "family": ["evpnn"]
        }
        self.rejected(
            lambda: checker.check_metrics(inventory, self.metric_source, self.emission_sources),
            "pinned metric bgp_rib_loc_prefixes label family values ['evpnn']",
        )

    def test_changed_emission_fails_while_inventory_stays(self):
        cases = [
            (
                "crates/rib/src/manager/distribution/evpn.rs",
                '.set_loc_rib_prefixes("l2vpn_evpn"',
                '.set_loc_rib_prefixes("evpn"',
                "pinned metric bgp_rib_loc_prefixes label family values ['l2vpn_evpn']",
            ),
            (
                "crates/rib/src/manager/helpers.rs",
                "rustbgpd_wire::family_label(afi, safi)",
                "None::<&str>",
                "pinned metric bgp_route_refresh_stale_entries label family values ['l2vpn_evpn']",
            ),
        ]
        for path, old, new, expected in cases:
            with self.subTest(expected=expected):
                sources = self.emitted_by(path, old, new)
                self.rejected(
                    lambda sources=sources: checker.check_metrics(
                        self.inventory, self.metric_source, sources
                    ),
                    expected,
                )

    # Test-gated Rust is not production emission evidence for a pinned value.
    HELPER ='fn helper(m: &Metrics) {\n    m.set_loc_rib_prefixes("l2vpn_evpn", 1);\n}\n'
    MISSING = "pinned metric bgp_rib_loc_prefixes label family values ['l2vpn_evpn']"

    def without_live_loc_emitter(self):
        return self.emitted_by(
            "crates/rib/src/manager/distribution/evpn.rs",
            '.set_loc_rib_prefixes("l2vpn_evpn"',
            '.set_loc_rib_prefixes("evpn"',
        )

    def check_with(self, extra):
        sources = {**self.without_live_loc_emitter(), **extra}
        checker.check_metrics(self.inventory, self.metric_source, sources)

    def fixture_sources(self, declaration):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "crates/fixture/src"
            source.mkdir(parents=True)
            (source / "lib.rs").write_text(f"{declaration}\nmod live;\n")
            (source / "test_support.rs").write_text(self.HELPER)
            (source / "live.rs").write_text("")
            return checker.production_rust_sources(Path(temp))

    def test_value_emitted_only_in_a_test_gated_module_file_fails(self):
        sources = self.fixture_sources("#[cfg(test)]\nmod test_support;")
        self.assertNotIn("crates/fixture/src/test_support.rs", sources)
        self.assertIn("crates/fixture/src/live.rs", sources)
        self.rejected(lambda: self.check_with(sources), self.MISSING)

    def test_value_emitted_only_in_a_compound_test_gate_fails(self):
        for gate in ('all(test, target_os = "linux")', "any(test, feature = \"x\")", "test"):
            with self.subTest(gate=gate):
                text = checker.strip_cfg_test_items(f"#[cfg({gate})]\n{self.HELPER}")
                self.rejected(
                    lambda text=text: self.check_with({"fixture.rs": text}), self.MISSING
                )

    def test_test_gated_conditional_strips_every_branch(self):
        text = checker.strip_cfg_test_items(
            "#[cfg(test)]\nif a {\n} else if b {\n} else {\n"
            + self.HELPER + "}\nkeep();\n"
        )
        self.assertEqual(text, "\nkeep();\n")

    def test_production_emitter_still_counts(self):
        self.check_with(self.fixture_sources("mod test_support;"))
        for prefix in ("", "#[cfg(not(test))]\n", '#[cfg(feature = "test-utils")]\n'):
            with self.subTest(prefix=prefix):
                text = checker.strip_cfg_test_items(prefix + self.HELPER)
                self.check_with({"fixture.rs": text})


class RetiredMethodTests(unittest.TestCase):
    """Removed RPC names stay retired: protobuf cannot reserve them."""

    @classmethod
    def setUpClass(cls):
        cls.inventory = checker.load_json(checker.INVENTORY_PATH)
        cls.proto = checker.strip_proto_comments(
            (checker.ROOT / "proto/rustbgpd.proto").read_text()
        )

    def rejected(self, action, expected):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit):
            action()
        self.assertIn(expected, stderr.getvalue())

    def test_live_proto_reuses_no_retired_name(self):
        checker.check_retired_methods(self.inventory, checker.parse_services(self.proto))

    def test_every_removed_family_rpc_is_retired(self):
        self.assertEqual(
            self.inventory["grpc"]["retired_methods"],
            [
                "RibService.ListBgpLsRoutes",
                "RibService.ListEvpnRoutes",
                "RibService.ListLabeledRoutes",
                "RibService.ListRtcRoutes",
                "RibService.ListTopologyLinks",
                "RibService.ListTopologyNodes",
                "RibService.ListVpnRoutes",
            ],
        )

    def test_readded_retired_name_fails(self):
        anchor = "service RibService {\n"
        self.assertIn(anchor, self.proto)
        proto = self.proto.replace(
            anchor,
            anchor + "  rpc ListVpnRoutes(ListVpnRibRoutesRequest) returns (ListVpnRibRoutesResponse);\n",
        )
        self.rejected(
            lambda: checker.check_retired_methods(self.inventory, checker.parse_services(proto)),
            "retired gRPC method 'RibService.ListVpnRoutes' must not be reused",
        )

    def test_retired_list_must_stay_sorted(self):
        inventory = copy.deepcopy(self.inventory)
        inventory["grpc"]["retired_methods"].reverse()
        self.rejected(
            lambda: checker.check_retired_methods(inventory, {}),
            "grpc.retired_methods must be sorted",
        )


class MetricFloorTests(unittest.TestCase):
    """The RS/RR floor is checked like the EVPN set; diagnostic patterns stay disjoint."""

    @classmethod
    def setUpClass(cls):
        cls.inventory = checker.load_json(checker.INVENTORY_PATH)
        metrics_path = checker.ROOT / cls.inventory["metrics"]["source"]
        cls.metric_source = checker.strip_rust_comments(metrics_path.read_text())
        cls.emission_sources = checker.production_rust_sources(checker.ROOT)

    def rejected(self, action, expected):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit):
            action()
        self.assertIn(expected, stderr.getvalue())

    def check(self, inventory, sources=None):
        checker.check_metrics(inventory, self.metric_source, sources or self.emission_sources)

    def test_floor_pins_unicast_families_through_the_pair_helper(self):
        series = self.inventory["metrics"]["stable_series"]
        rib = next(entry for entry in series if entry["name"] == "bgp_rib_prefixes")
        self.assertEqual(rib["label_values"], {"family": ["ipv4_unicast", "ipv6_unicast"]})
        # The only unicast emitter is the constant the pair helpers loop over.
        path = "crates/rib/src/manager/helpers.rs"
        old = 'UNICAST_FAMILIES: [&str; 2] = ["ipv4_unicast", "ipv6_unicast"]'
        sources = dict(self.emission_sources)
        self.assertEqual(sources[path].count(old), 1)
        sources[path] = sources[path].replace(old, 'UNICAST_FAMILIES: [&str; 2] = ["ipv4", "ipv6"]')
        self.rejected(
            lambda: self.check(self.inventory, sources),
            # The first floor gauge fed by that constant fails.
            "pinned metric bgp_rib_adj_out_prefixes label family values ['ipv4_unicast', 'ipv6_unicast']",
        )

    def replaced(self, text, old, new, count=1):
        self.assertEqual(text.count(old), count, old)
        return text.replace(old, new)

    def test_max_prefix_and_session_state_values_are_traced(self):
        series = {entry["name"]: entry for entry in self.inventory["metrics"]["stable_series"]}
        self.assertEqual(
            series["bgp_max_prefix_usage"]["label_values"]["stage"], ["accepted", "received"]
        )
        self.assertIn("rtc", series["bgp_max_prefix_blocked_total"]["label_values"]["family"])
        self.assertIn(
            "open_sent", series["bgp_peer_session_state"]["label_values"]["state"]
        )
        # Each edit is seeded at one emission path; the first series it feeds fails.
        metric_cases = [
            # The pass-through helper swaps two labels.
            ("    [peer, family, stage]", "    [peer, stage, family]", 1,
             "pinned metric bgp_max_prefix_blocked_total label family values"),
            # The helper no longer returns an array the checker can map.
            ("    [peer, family, stage]", "    labels_of(peer, family, stage)", 1,
             "pinned metric bgp_max_prefix_blocked_total label family values"),
            # A `let`-bound call to an unknown helper is no evidence.
            ("let labels = max_prefix_label_values(peer, family, stage);",
             "let labels = other_labels(peer, family, stage);", 2,
             "pinned metric bgp_max_prefix_headroom label family values"),
            # A later `let` shadows the helper-bound labels with a literal stage.
            ("let labels = max_prefix_label_values(peer, family, stage);",
             "let labels = max_prefix_label_values(peer, family, stage);\n"
             '        let labels = [labels[0], labels[1], "pre_policy"];', 2,
             "pinned metric bgp_max_prefix_headroom label family values"),
            # The helper shadows a parameter before returning it: the whole site is no evidence.
            ("    [peer, family, stage]", '    let stage = "pre_policy";\n    [peer, family, stage]', 1,
             "pinned metric bgp_max_prefix_blocked_total label family values"),
            ("    [peer, family, stage]", "    let family = stage;\n    [peer, family, stage]", 1,
             "pinned metric bgp_max_prefix_blocked_total label family values"),
            # The setter rebinds a helper argument: direct call, then `let`-bound array.
            ("pub fn record_max_prefix_blocked(&self, peer: &str, family: &str, stage: &str) {\n",
             "pub fn record_max_prefix_blocked(&self, peer: &str, family: &str, stage: &str) {\n"
             '        let stage = "pre_policy";\n', 1,
             "pinned metric bgp_max_prefix_blocked_total label stage values ['accepted', 'received']"),
            ("let labels = max_prefix_label_values(peer, family, stage);\n        let usage =",
             'let stage = "pre_policy";\n'
             "        let labels = max_prefix_label_values(peer, family, stage);\n        let usage =", 1,
             "pinned metric bgp_max_prefix_headroom label stage values ['accepted', 'received']"),
            # The loop variable is shadowed before the emission.
            ("for state in SESSION_STATES {\n            if state != current {",
             'for state in SESSION_STATES {\n            let state = "renamed";\n'
             "            if state != current {", 1,
             "pinned metric bgp_peer_session_state label state values ['active'"),
            # An earlier `return` in the helper bypasses the tail array.
            ("    [peer, family, stage]",
             '    if stage == "received" {\n        return [peer, family, "pre_policy"];\n    }\n'
             "    [peer, family, stage]", 1,
             "pinned metric bgp_max_prefix_blocked_total label family values"),
            # A renamed state in the constant the one-hot loop iterates.
            ('"open_sent",', '"opensent",', 1,
             "pinned metric bgp_peer_session_state label state values ['open_sent']"),
            # A loop the checker cannot resolve to a constant is no evidence.
            ("for state in SESSION_STATES {", "for state in SESSION_STATES.iter().copied() {", 2,
             "pinned metric bgp_peer_session_state label state values ['active'"),
        ]
        for old, new, count, expected in metric_cases:
            with self.subTest(old=old, new=new):
                source = self.replaced(self.metric_source, old, new, count)
                self.rejected(
                    lambda source=source: checker.check_metrics(
                        self.inventory, source, self.emission_sources
                    ),
                    expected,
                )
        # Renamed values in the label methods callers pass to the helper.
        session = "crates/transport/src/session/mod.rs"
        emission_cases = [
            (session, 'Self::Ipv4Received | Self::Ipv6Received => "received"',
             'Self::Ipv4Received | Self::Ipv6Received => "pre_policy"',
             "pinned metric bgp_max_prefix_blocked_total label stage values ['received']"),
            # Reached only through the `Self::Family(family) => family.label()` arm.
            ("crates/transport/src/config.rs", 'Self::Rtc => "rtc"', 'Self::Rtc => "rt_constrain"',
             "pinned metric bgp_max_prefix_blocked_total label family values ['rtc']"),
            # The match is discarded; the method returns another literal.
            (session, '            _ => "accepted",\n        }\n',
             '            _ => "accepted",\n        };\n        "pre_policy"\n',
             "pinned metric bgp_max_prefix_blocked_total label stage values ['accepted', 'received']"),
            # A second same-named label method in the crate makes `scope.stage()` ambiguous.
            (session, "impl MaxPrefixScope {",
             "fn stage(self) -> &'static str { \"other\" }\nimpl MaxPrefixScope {",
             "pinned metric bgp_max_prefix_blocked_total label stage values ['accepted', 'received']"),
        ]
        for path, old, new, expected in emission_cases:
            with self.subTest(path=path, new=new):
                sources = dict(self.emission_sources)
                sources[path] = self.replaced(sources[path], old, new)
                self.rejected(lambda sources=sources: self.check(self.inventory, sources), expected)

    def test_export_family_suppression_values_are_traced_to_their_variant(self):
        series = {entry["name"]: entry for entry in self.inventory["metrics"]["stable_series"]}
        self.assertEqual(
            series["bgp_export_family_suppressed_total"]["label_values"],
            {"family": ["ipv6_unicast"], "reason": ["missing_ipv6_next_hop"]},
        )
        reasons = "crates/telemetry/src/reason_labels.rs"
        callers = ["crates/transport/src/session/fsm.rs", "crates/transport/src/session/mod.rs"]
        reason = "pinned metric bgp_export_family_suppressed_total label reason values"
        family = "pinned metric bgp_export_family_suppressed_total label family values"

        def edited(edits):
            sources = dict(self.emission_sources)
            for path, old, new in edits:
                sources[path] = self.replaced(sources[path], old, new)
            return sources

        cases = [
            # The variant's arm returns a renamed value.
            ([(reasons, 'Self::MissingIpv6NextHop => "missing_ipv6_next_hop"',
               'Self::MissingIpv6NextHop => "no_ipv6_next_hop"')], reason),
            # Every emitter passes another variant: its arm, not the whole match, counts.
            ([(path, "ExactExportReason::MissingIpv6NextHop,\n", "ExactExportReason::Encoding,\n")
              for path in callers], reason),
            # The arm no longer returns a literal.
            ([(reasons, 'Self::MissingIpv6NextHop => "missing_ipv6_next_hop"',
               "Self::MissingIpv6NextHop => Self::Encoding.as_str()")], reason),
            # A guarded arm may never run; a later catch-all would return another value.
            ([(reasons, 'Self::MissingIpv6NextHop => "missing_ipv6_next_hop"',
               'Self::MissingIpv6NextHop if false => "missing_ipv6_next_hop",\n'
               '            _ => "renamed"')], reason),
            # A wildcard arm ahead of the variant's makes it unreachable.
            ([(reasons, "            Self::Encoding => \"encoding\",",
               "            _ => \"renamed\",\n            Self::Encoding => \"encoding\",")], reason),
            # A second same-named enum makes the variant ambiguous.
            ([(reasons, "pub enum ExactExportReason {",
               "pub enum ExactExportReason {}\npub enum ExactExportReason {")], reason),
            # Every emitter passes another family.
            ([(path, f'"ipv6_unicast",\n{indent}', f'"ipv6",\n{indent}')
              for path, indent in zip(callers, [" " * 32 + "ExactExportReason", " " * 12 + "rustbgpd_"])],
             family),
        ]
        for edits, expected in cases:
            with self.subTest(edits=edits):
                sources = edited(edits)
                self.rejected(lambda sources=sources: self.check(self.inventory, sources), expected)
        # The setter element stops being the traced parameter.
        source = self.replaced(
            self.metric_source,
            ".export_family_suppressed\n            .with_label_values(&[peer, family, reason.as_str()])",
            ".export_family_suppressed\n            .with_label_values(&[peer, family, other.as_str()])", 2,
        )
        self.rejected(
            lambda: checker.check_metrics(self.inventory, source, self.emission_sources), reason
        )
        # A renamed label fails against the definition.
        inventory = copy.deepcopy(self.inventory)
        entry = next(
            s for s in inventory["metrics"]["stable_series"]
            if s["name"] == "bgp_export_family_suppressed_total"
        )
        entry["labels"] = ["cause", "family", "peer"]
        entry["label_values"] = {"family": ["ipv6_unicast"]}
        self.rejected(
            lambda: self.check(inventory),
            "pinned metric bgp_export_family_suppressed_total changed labels",
        )

    def test_coalesced_signal_counter_cannot_gain_an_outcome_label(self):
        name = "bgp_sighup_signals_coalesced_total"
        row = next(s for s in self.inventory["metrics"]["stable_series"] if s["name"] == name)
        self.assertEqual(row["labels"], [])
        source = f'IntCounterVec::new(Opts::new("{name}", "Signals"), &["outcome"])'
        self.rejected(
            lambda: checker.check_metric_series("stable_series", [row], source, {}),
            f"pinned metric {name} changed labels",
        )

    def test_floor_series_drift_fails(self):
        inventory = copy.deepcopy(self.inventory)
        series = inventory["metrics"]["stable_series"]
        next(s for s in series if s["name"] == "bgp_max_prefix_usage")["labels"] = ["family", "peer"]
        self.rejected(lambda: self.check(inventory), "pinned metric bgp_max_prefix_usage changed labels")
        inventory = copy.deepcopy(self.inventory)
        del inventory["metrics"]["stable_series"]
        self.rejected(lambda: self.check(inventory), "metrics must be an object with exactly")

    def test_diagnostic_patterns_must_match_and_stay_disjoint(self):
        cases = [
            (["bgp_nonexistent_*"], "pattern 'bgp_nonexistent_*' matches no registered metric"),
            (["bgp_rib_*"], "pattern 'bgp_rib_*' matches pinned series ['bgp_rib_adj_out_prefixes'"),
            (["bgp_runtime_*", "bgp_rib_actor_*"], "metrics.diagnostic_series must be sorted"),
        ]
        for patterns, expected in cases:
            with self.subTest(patterns=patterns):
                inventory = copy.deepcopy(self.inventory)
                inventory["metrics"]["diagnostic_series"] = patterns
                self.rejected(lambda inventory=inventory: self.check(inventory), expected)

    def test_diagnostic_series_finds_scalar_int_counter(self):
        section = {
            "diagnostic_series": ["bgp_scalar_*"],
            "stable_series": [],
            "scoped_rr_only_series": [],
        }
        source = 'let counter = IntCounter::new("bgp_scalar_total", "Help").expect("valid");'
        checker.check_diagnostic_series(section, source)


class PassThroughEmissionTests(unittest.TestCase):
    """A label value counts when a wrapper passes a constant through to the setter.

    Callers and constants resolve by module path: a same-named function or
    constant in another module is no evidence.
    """

    METRIC = (
        'let gauge = IntGaugeVec::new(Opts::new("bgp_x", "help"), &["peer", "family"]).unwrap();\n'
        "pub fn set_x(&self, peer: &str, family: &str, value: i64) {\n"
        "    self.0.gauge.with_label_values(&[peer, family]).set(value);\n"
        "}\n"
    )
    WRAPPER = (
        'pub const PAIR: [&str; 2] = ["fam_a", "fam_b"];\n'
        'pub const OTHER: [&str; 1] = ["fam_c"];\n'
        "pub fn publish(metrics: &M, peer: &str, families: [&str; 2], counts: [usize; 2]) {\n"
        "    for (family, count) in families.into_iter().zip(counts) {\n"
        "        metrics.set_x(peer, family, count);\n"
        "    }\n"
        "}\n"
    )
    # Same names, no metric: neither the function nor its constants emit bgp_x.
    UNRELATED = (
        'pub const PAIR: [&str; 2] = ["old_a", "old_b"];\n'
        "pub fn publish(metrics: &M, peer: &str, families: [&str; 2], counts: [usize; 2]) {}\n"
    )

    def emitted(self, caller, **extra):
        sources = {
            "crates/fixture/src/wrapper.rs": self.WRAPPER,
            "crates/fixture/src/unrelated.rs": self.UNRELATED,
            "crates/fixture/src/caller.rs": caller,
            **extra,
        }
        return checker.emitted_label_values(
            self.METRIC, sources, "bgp_x", "family", ["peer", "family"]
        )

    def test_constant_passed_through_a_loop_parameter_counts(self):
        for caller in (
            'fn caller(m: &M) { crate::wrapper::publish(m, "p", crate::wrapper::PAIR, [1, 2]); }',
            'use crate::wrapper::{publish, PAIR};\n'
            'fn caller(m: &M) { publish(m, "p", PAIR, [1, 2]); }',
            'use crate::wrapper;\n'
            'fn caller(m: &M) { wrapper::publish(m, "p", wrapper::PAIR, [1, 2]); }',
        ):
            with self.subTest(caller=caller):
                self.assertEqual(self.emitted(caller), {"fam_a", "fam_b"})

    def test_unpassed_constant_and_same_named_method_do_not_count(self):
        # OTHER is defined but never passed; `.publish(` is some other method.
        self.assertEqual(
            self.emitted(
                'fn caller(m: &M, x: &X) { x.publish(m, "p", crate::wrapper::OTHER, [1, 2]); }'
            ),
            set(),
        )

    def test_same_named_function_in_another_module_is_no_evidence(self):
        # Only crate::wrapper::publish reaches the metric.
        for caller in (
            'fn caller(m: &M) { crate::unrelated::publish(m, "p", crate::unrelated::PAIR, [1, 2]); }',
            'use crate::unrelated::{publish, PAIR};\n'
            'fn caller(m: &M) { publish(m, "p", PAIR, [1, 2]); }',
        ):
            with self.subTest(caller=caller):
                self.assertEqual(self.emitted(caller), set())

    def test_constant_resolves_to_the_referenced_module_only(self):
        # The live call passes crate::wrapper::PAIR; the unused same-named
        # crate::unrelated::PAIR keeps the old labels and must not count.
        caller = 'fn caller(m: &M) { crate::wrapper::publish(m, "p", crate::wrapper::PAIR, [1, 2]); }'
        self.assertEqual(self.emitted(caller), {"fam_a", "fam_b"})
        renamed = self.WRAPPER.replace('["fam_a", "fam_b"]', '["new_a", "new_b"]')
        emitted = self.emitted(caller, **{"crates/fixture/src/wrapper.rs": renamed})
        self.assertEqual(emitted, {"new_a", "new_b"})

    def test_rebound_wrapper_parameter_is_no_evidence(self):
        # The wrapper's caller passes PAIR, but the value reaching the setter
        # is rebound or reassigned first: the call emits something else.
        caller = 'fn caller(m: &M) { crate::wrapper::publish(m, "p", crate::wrapper::PAIR, [1, 2]); }'
        for old, new in (
            ("    for (family, count)", '    let families = ["fam_z", "fam_y"];\n    for (family, count)'),
            ("        metrics.set_x(", '        let family = "fam_z";\n        metrics.set_x('),
            ("        metrics.set_x(", '        family = "fam_z";\n        metrics.set_x('),
        ):
            with self.subTest(new=new):
                self.assertEqual(self.WRAPPER.count(old), 1)
                wrapper = self.WRAPPER.replace(old, new)
                self.assertEqual(
                    self.emitted(caller, **{"crates/fixture/src/wrapper.rs": wrapper}), set()
                )

    def test_ambiguous_or_unresolvable_constant_is_no_evidence(self):
        caller = 'fn caller(m: &M) { crate::wrapper::publish(m, "p", PAIR, [1, 2]); }'
        # Bare PAIR is neither declared in the caller nor imported.
        self.assertEqual(self.emitted(caller), set())
        twice = self.WRAPPER + 'pub const PAIR: [&str; 1] = ["fam_z"];\n'
        qualified = caller.replace(", PAIR,", ", crate::wrapper::PAIR,")
        self.assertEqual(
            self.emitted(qualified, **{"crates/fixture/src/wrapper.rs": twice}), set()
        )


class VariantEmissionTests(unittest.TestCase):
    """A `param.as_str()` label counts the arm of the variant each caller passes."""

    METRIC = (
        'let counter = IntCounterVec::new(Opts::new("bgp_y", "help"), &["peer", "reason"]).unwrap();\n'
        "pub fn record(&self, peer: &str, reason: Reason) {\n"
        "    self.0.counter.with_label_values(&[peer, reason.as_str()]).inc();\n"
        "}\n"
    )
    REASON = (
        "pub enum Reason { A, B }\n"
        "impl Reason {\n"
        "    pub const fn as_str(self) -> &'static str {\n"
        "        match self {\n"
        '            Self::A => "a",\n'
        '            Self::B => "b",\n'
        "        }\n"
        "    }\n"
        "}\n"
    )
    CALLER = "fn caller(m: &M) { m.record(\"p\", crate::reason::Reason::A); }"

    def emitted(self, metric, caller=CALLER, **extra):
        sources = {
            "crates/fixture/src/reason.rs": self.REASON,
            "crates/fixture/src/caller.rs": caller,
            **extra,
        }
        return checker.emitted_label_values(metric, sources, "bgp_y", "reason", ["peer", "reason"])

    def test_wrapper_passes_its_callers_variant_unless_shadowed(self):
        caller = "fn caller(m: &M) { crate::wrap::emit(m, crate::reason::Reason::A); }"
        plain = "pub fn emit(m: &M, reason: Reason) {\n    m.record(\"p\", reason);\n}\n"
        self.assertEqual(
            self.emitted(self.METRIC, caller, **{"crates/fixture/src/wrap.rs": plain}), {"a"}
        )
        shadowed = (
            "pub fn emit(m: &M, reason: Reason) {\n"
            "    for reason in [Reason::B] {\n        m.record(\"p\", reason);\n    }\n}\n"
        )
        self.assertEqual(
            self.emitted(self.METRIC, caller, **{"crates/fixture/src/wrap.rs": shadowed}), set()
        )

    def test_passed_variant_counts_only_its_arm(self):
        self.assertEqual(self.emitted(self.METRIC), {"a"})

    def test_shadowed_receiver_is_no_evidence(self):
        # The setter emits B's label whatever its caller passes.
        call = "    self.0.counter.with_label_values(&[peer, reason.as_str()]).inc();\n"
        for shadow in (
            f"    for reason in [Reason::B] {{\n    {call}    }}\n",
            f"    let reason = Reason::B;\n{call}",
        ):
            with self.subTest(shadow=shadow):
                self.assertEqual(self.emitted(self.METRIC.replace(call, shadow)), set())


class RoleFamilyTests(unittest.TestCase):
    """Role families must use the configuration labels the daemon accepts."""

    @classmethod
    def setUpClass(cls):
        cls.inventory = checker.load_json(checker.INVENTORY_PATH)
        cls.canonical = checker.canonical_family_labels()

    def rejected(self, roles, expected):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit):
            checker.check_role_families(roles, self.canonical)
        self.assertIn(expected, stderr.getvalue())

    def test_canonical_labels_come_from_the_wire_table(self):
        self.assertLessEqual(
            {"ipv4_unicast", "linkstate", "l3vpn_ipv4_unicast", "rtc"}, self.canonical
        )
        self.assertNotIn("vpnv4_unicast", self.canonical)

    def test_live_roles_pass(self):
        checker.check_role_families(self.inventory["roles"], self.canonical)

    def test_legacy_and_malformed_families_fail(self):
        cases = [
            (["vpnv4_unicast", "vpnv6_unicast"], "non-canonical families ['vpnv4_unicast'"),
            (["bgp_ls"], "non-canonical families ['bgp_ls']"),
            (["ipv4_unicast", "ipv4_unicast"], "repeats a family"),
            ([], "must list its families"),
            ([["ipv4_unicast"]], "must list its families"),
        ]
        for families, expected in cases:
            with self.subTest(families=families):
                roles = copy.deepcopy(self.inventory["roles"])
                next(r for r in roles if r["id"] == "route-reflector-l3vpn")["families"] = families
                self.rejected(roles, expected)


class EvpnReflectorFixtureTests(unittest.TestCase):
    """route-reflector-evpn configuration is archived on the upgrade chain."""

    TAG = "v0.79.0"

    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        shutil.copytree(checker.ROOT / checker.FIXTURES_ROOT / self.TAG, self.root / self.TAG)
        self.fixture = self.root / self.TAG / "rr-evpn-fabric" / "config.toml"

    def rejected(self, expected):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit):
            checker.check_archived_fixture_directories(self.root, set())
        self.assertIn(expected, stderr.getvalue())

    def test_archived_evpn_reflector_example_passes(self):
        self.assertIn('families = ["l2vpn_evpn"]', self.fixture.read_text())
        checker.check_archived_fixture_directories(self.root, set())

    def test_missing_evpn_reflector_fixture_fails(self):
        shutil.rmtree(self.fixture.parent)
        self.rejected(f"{self.TAG} carries examples/rr-evpn-fabric/config.toml but")

    def test_edited_evpn_reflector_fixture_fails(self):
        self.fixture.write_text(self.fixture.read_text().replace("l2vpn_evpn", "ipv4_unicast"))
        self.rejected(f"{self.TAG}/rr-evpn-fabric/config.toml does not match")


class UpgradeExerciseTests(unittest.TestCase):
    def test_registered_fixture_must_match_its_release_tag(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            fixture = root / "tests/fixtures/v1-stable/v0.50.0/route-server/config.toml"
            fixture.parent.mkdir(parents=True)
            contents = b"[global]\nasn = 65001\n"
            fixture.write_bytes(contents)
            inventory = {
                "baseline_release": "v0.51.0",
                "upgrade_exercises": [
                    {
                        "from_release": "v0.50.0",
                        "to_release": "v0.51.0",
                        "fixture_directory": "tests/fixtures/v1-stable/v0.50.0/route-server",
                        "source_directory": "examples/route-server",
                        "files": [
                            {
                                "path": "config.toml",
                                "sha256": hashlib.sha256(contents).hexdigest(),
                            }
                        ],
                        "semantic_toml_sha256": checker.semantic_toml_sha256(fixture),
                        "validation_source": "src/validation.rs",
                        "validation_test": "tests::parse",
                        "result": "accepted_without_config_migration",
                    }
                ],
            }
            tag_path = ("v0.50.0", "examples/route-server/config.toml")
            matching = lambda tag, path: contents if (tag, path) == tag_path else None
            with (
                mock.patch.object(checker, "ROOT", root),
                mock.patch.object(
                    checker, "workspace_release", return_value=("v0.51.0", (0, 51, 0))
                ),
                mock.patch.object(checker, "require_git_tag", lambda _tag: None),
                mock.patch.object(checker, "tagged_file", matching),
                mock.patch.object(
                    checker, "check_fixture_validation_test", lambda *_args: None
                ),
            ):
                checker.check_upgrade_exercises(inventory)
                drifted = lambda tag, path: (
                    b"drifted\n" if (tag, path) == tag_path else None
                )
                with mock.patch.object(checker, "tagged_file", drifted):
                    stderr = io.StringIO()
                    with contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit):
                        checker.check_upgrade_exercises(inventory)
                    self.assertIn(
                        "does not match v0.50.0:examples/route-server/config.toml",
                        stderr.getvalue(),
                    )


class FlowspecControllerFixtureTests(unittest.TestCase):
    """The first release carrying the flowspec-controller example owes its fixture.

    No tag carries it yet, so the tag lookup is simulated: the archived v0.79.0
    tree plus the working-tree example as if v0.79.0 had shipped it.
    """

    TAG = "v0.79.0"
    EXAMPLE = "examples/flowspec-controller/config.toml"

    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        shutil.copytree(checker.ROOT / checker.FIXTURES_ROOT / self.TAG, self.root / self.TAG)
        self.example = (checker.ROOT / self.EXAMPLE).read_bytes()
        self.fixture = self.root / self.TAG / "flowspec-controller" / "config.toml"

    def carried(self, tag, path):
        return self.example if path == self.EXAMPLE else checker.tagged_file(tag, path)

    def archive(self, data):
        self.fixture.parent.mkdir()
        self.fixture.write_bytes(data)

    def rejected(self, expected):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit):
            checker.check_archived_fixture_directories(self.root, set(), self.carried)
        self.assertIn(expected, stderr.getvalue())

    def test_example_carries_only_flowspec_neighbor_families(self):
        config = tomllib.loads(self.example.decode())
        self.assertTrue(config["neighbors"])
        allowed = {"ipv4_flowspec", "ipv6_flowspec"}
        seen_families = set()

        def check_family_lists(owner, label):
            for key in ("families", "required_families"):
                if key not in owner:
                    continue
                values = owner[key]
                self.assertIsInstance(values, list, f"{label}.{key}")
                self.assertLessEqual(set(values), allowed, f"{label}.{key}")
                if key == "families":
                    self.assertTrue(values, f"{label}.families must not be empty")
                    seen_families.update(values)

        peer_groups = config.get("peer_groups", {})
        self.assertIsInstance(peer_groups, dict)
        group_families = {}
        for name, group in peer_groups.items():
            check_family_lists(group, f"peer_groups.{name}")
            if "families" in group:
                group_families[name] = set(group["families"])
        for index, neighbor in enumerate(config["neighbors"]):
            check_family_lists(neighbor, f"neighbors[{index}]")
            if "families" in neighbor:
                effective = set(neighbor["families"])
            else:
                effective = group_families.get(neighbor.get("peer_group"))
                self.assertIsNotNone(
                    effective,
                    f"neighbors[{index}] must carry its own or inherited families",
                )
            self.assertLessEqual(effective, allowed, f"neighbors[{index}]")
        for index, dynamic in enumerate(config.get("dynamic_neighbors", [])):
            check_family_lists(dynamic, f"dynamic_neighbors[{index}]")
            self.assertIn(
                dynamic.get("peer_group"),
                group_families,
                f"dynamic_neighbors[{index}] must select a flowspec peer group",
            )
        self.assertEqual(seen_families, allowed, "example must exercise both FlowSpec families")

        inventory = checker.load_json(checker.INVENTORY_PATH)
        fields = {row["definition"]: row["fields"] for row in inventory["config"]["stable_fields"]}
        schema = checker.load_json(checker.SCHEMA_PATH)

        def check_keys(value, shape):
            if not isinstance(value, (dict, list)):
                return
            if "anyOf" in shape:
                shape = next(item for item in shape["anyOf"] if item.get("type") != "null")
            if "$ref" in shape:
                name = shape["$ref"].split("/")[-1]
                shape = checker.schema_definition(schema, name)
                if isinstance(value, dict) and "properties" in shape:
                    self.assertIn(name, fields)
                    self.assertLessEqual(set(value), set(fields[name]), name)
            if isinstance(value, list):
                for item in value:
                    check_keys(item, shape["items"])
            else:
                for key, child in value.items():
                    prop = shape.get("properties", {}).get(key, shape.get("additionalProperties"))
                    self.assertIsInstance(prop, dict, key)
                    check_keys(child, prop)

        check_keys(config, {"$ref": "#/$defs/Config"})

    def test_archived_example_passes(self):
        self.archive(self.example)
        checker.check_archived_fixture_directories(self.root, set(), self.carried)

    def test_missing_fixture_fails(self):
        self.rejected(f"{self.TAG} carries {self.EXAMPLE} but")

    def test_edited_fixture_fails(self):
        self.archive(self.example.replace(b"ipv6_flowspec", b"ipv6_unicast"))
        self.rejected(f"{self.TAG}/flowspec-controller/config.toml does not match")


class NestedExperimentalJsonFieldTests(unittest.TestCase):
    """Nested JSON shapes may mark keys experimental, but never also pin them."""

    @classmethod
    def setUpClass(cls):
        cls.inventory = checker.load_json(checker.INVENTORY_PATH)

    def neighbor_detail(self):
        contract = next(
            contract
            for contract in copy.deepcopy(self.inventory["cli"]["test_pinned_json_contracts"])
            if contract["id"] == "neighbor-detail-v2"
        )
        nested = next(
            shape for shape in contract["nested_json_contracts"]
            if shape["path"] == "selection_deferral[]"
        )
        return contract, nested

    def rejected(self, contract, expected):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit):
            checker.check_json_contract(contract, "neighbor-detail-v2", require_id_literal=False)
        self.assertIn(expected, stderr.getvalue())

    def test_live_contract_passes(self):
        contract, _ = self.neighbor_detail()
        checker.check_json_contract(contract, "neighbor-detail-v2", require_id_literal=False)

    def test_nested_field_cannot_be_both_pinned_and_experimental(self):
        contract, nested = self.neighbor_detail()
        nested["optional_json_types"]["waiter_session_id"] = "number"
        self.rejected(contract, "both contract-pinned and explicitly experimental")

    def test_nested_experimental_field_must_exist(self):
        contract, nested = self.neighbor_detail()
        nested["explicitly_experimental_json_fields"].append("zz_missing_field")
        self.rejected(contract, "'zz_missing_field' disappeared")



class CliExitCodeContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inventory = checker.load_json(checker.INVENTORY_PATH)

    def contract(self):
        inventory = copy.deepcopy(self.inventory)
        return inventory, inventory["cli"]["exit_code_contract"]

    def rejected(self, inventory, expected):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit):
            checker.check_cli_exit_codes(inventory)
        self.assertIn(expected, stderr.getvalue())

    def test_live_contract_passes(self):
        checker.check_cli_exit_codes(self.inventory)

    def test_rejected_plan_must_assert_exit_three_even_if_help_is_unchanged(self):
        _, contract = self.contract()
        with tempfile.TemporaryDirectory() as directory:
            cli = Path(directory)
            for path in ("tests/config_transaction_exit_codes.rs", "tests/argument_errors.rs"):
                (cli / path).parent.mkdir(exist_ok=True)
                source = (checker.ROOT / "crates/cli" / path).read_text()
                (cli / path).write_text(source.replace("(Status::Rejected, 3,", "(Status::Rejected, 1,"))
            with contextlib.redirect_stderr(io.StringIO()) as stderr, self.assertRaises(SystemExit):
                checker.check_detailed_exit_tests(contract["command_exit_codes"], cli)
            self.assertIn("config plan exit 3 lacks a live assertion", stderr.getvalue())

    def test_usage_code_must_match_the_cli(self):
        inventory, contract = self.contract()
        contract["usage_error"] = 2
        self.rejected(inventory, "is not the CLI's USAGE_EXIT_CODE")

    def test_detailed_code_cannot_reuse_the_usage_code(self):
        inventory, contract = self.contract()
        contract["command_exit_codes"]["doctor"] = [0, 1, 2, 64]
        self.rejected(inventory, "reuses the usage-error code 64")

    def test_pinned_codes_must_match_the_help(self):
        inventory, contract = self.contract()
        contract["command_exit_codes"]["config plan"] = [0, 1, 2]
        self.rejected(inventory, "EXIT_CODES_HELP documents [0, 1, 2, 3]")

    def test_pinned_command_must_be_stable_and_exercised(self):
        inventory, contract = self.contract()
        contract["command_exit_codes"] = dict(
            sorted({**contract["command_exit_codes"], "config import": [0, 1, 2, 3]}.items())
        )
        self.rejected(inventory, "reference unpinned CLI paths: ['config import']")
        inventory, contract = self.contract()
        inventory["cli"]["stable_command_paths"].append("config rollback")
        inventory["cli"]["stable_command_paths"].sort()
        contract["command_exit_codes"] = dict(
            sorted({**contract["command_exit_codes"], "config rollback": [0, 1, 3]}.items())
        )
        self.rejected(inventory, "does not exercise a usage error on 'config rollback'")

    def test_help_text_decoding(self):
        source = 'const X: &str = "Exit codes:\\n  \\\n    64 usage\\n  \\\n    doctor  0 a / 2 b";'
        self.assertEqual(
            checker.rust_str_const(source, "X"), "Exit codes:\n  64 usage\n  doctor  0 a / 2 b"
        )


class RpolInventoryTests(unittest.TestCase):
    """The rpol construct inventory follows the decision corpus's names."""

    @classmethod
    def setUpClass(cls):
        cls.inventory = checker.load_json(checker.INVENTORY_PATH)
        cls.source = checker.RPOL_CORPUS_PATH.read_text()
        cls.golden = checker.RPOL_GOLDEN_PATH.read_text()
        cls.docs = checker.RPOL_DOCS_PATH.read_text()

    def run_check(self, inventory=None, source=None, golden=None, docs=None):
        checker.check_rpol_inventory(
            inventory or self.inventory,
            source or self.source,
            golden or self.golden,
            docs or self.docs,
        )

    def rejected(self, expected, **inputs):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit):
            self.run_check(**inputs)
        self.assertIn(expected, stderr.getvalue())

    def with_new_construct(self, name):
        """The corpus source and golden as they read once a new enum
        variant is named in its arm and listed in CONSTRUCTS."""
        last = '    "ir.mod.ext-community-remove",\n];'
        self.assertIn(last, self.source)
        source = self.source.replace(last, f'    "ir.mod.ext-community-remove",\n    "{name}",\n];')
        source += f'\nfn probe() -> &\'static str {{ "{name}" }}\n'
        golden = re.sub(
            r"(\nir\.mod\.ext-community-remove \d+\n)", rf"\g<1>{name} 1\n", self.golden, count=1
        )
        self.assertEqual(checker.rpol_golden_constructs(golden)[-1], name)
        return source, golden

    def test_live_inventory_passes(self):
        self.run_check()

    def test_named_variant_must_join_constructs(self):
        source = self.source + '\nfn probe() -> &\'static str { "ast.stmt.while" }\n'
        self.rejected("names constructs missing from CONSTRUCTS: ['ast.stmt.while']", source=source)

    def test_unlisted_construct_fails(self):
        source, golden = self.with_new_construct("ast.stmt.while")
        self.rejected(
            "rpol constructs missing from the inventory: ['ast.stmt.while']",
            source=source,
            golden=golden,
        )

    def test_unblessed_golden_fails(self):
        source, _ = self.with_new_construct("ast.stmt.while")
        self.rejected("constructs differ from CONSTRUCTS; re-bless", source=source)

    def test_stale_entry_fails(self):
        inventory = copy.deepcopy(self.inventory)
        inventory["rpol"]["constructs"].append(
            {"construct": "ast.stmt.goto", "classification": "v1", "reason": "removed"}
        )
        self.rejected(
            "rpol inventory names constructs that no longer exist: ['ast.stmt.goto']",
            inventory=inventory,
        )

    def test_classification_and_reason_are_required(self):
        inventory = copy.deepcopy(self.inventory)
        inventory["rpol"]["constructs"][0]["classification"] = "stable"
        self.rejected("use one of ['outside_v1', 'v1']", inventory=inventory)
        inventory = copy.deepcopy(self.inventory)
        inventory["rpol"]["constructs"][0]["reason"] = " "
        self.rejected("needs a one-line reason", inventory=inventory)

    def test_docs_table_mirrors_the_inventory(self):
        row = checker.rpol_table_row(self.inventory["rpol"]["constructs"][0])
        self.assertIn(row, self.docs)
        changed = self.docs.replace(row, row.replace("| v1 |", "| outside_v1 |"), 1)
        self.rejected("differs from the inventory at row 1", docs=changed)
        dropped = self.docs.replace(row + "\n", "", 1)
        self.rejected("differs from the inventory at row 1", docs=dropped)
        unquoted = self.docs.replace(row, "| ast.stmt.while | v1 | bogus |\n" + row, 1)
        self.rejected("differs from the inventory at row 1", docs=unquoted)
        prose = self.docs.replace(row, "Not a row.\n" + row, 1)
        self.rejected("differs from the inventory at row 1", docs=prose)
        last = checker.rpol_table_row(self.inventory["rpol"]["constructs"][-1])
        appended = self.docs.replace(last, last + "\n| ast.stmt.while | v1 | bogus |", 1)
        count = len(self.inventory["rpol"]["constructs"])
        self.rejected(f"differs from the inventory at row {count + 1}", docs=appended)
        headless = self.docs.replace("| Construct | Class |", "| Name | Class |", 1)
        self.rejected("must start with the header", docs=headless)
        split = self.docs.replace(row + "\n", row + "\n\n", 1)
        self.rejected("a blank line splits the rpol construct table", docs=split)
        inventory = copy.deepcopy(self.inventory)
        inventory["rpol"]["constructs"][-1]["reason"] += " (edited)"
        count = len(inventory["rpol"]["constructs"])
        self.rejected(f"differs from the inventory at row {count}", inventory=inventory)



class PreFreezeNamingTests(unittest.TestCase):
    """Names and classifications settled before the v1 freeze stay pinned."""

    @classmethod
    def setUpClass(cls):
        cls.inventory = checker.load_json(checker.INVENTORY_PATH)
        proto = checker.strip_proto_comments((checker.ROOT / "proto/rustbgpd.proto").read_text())
        cls.services = checker.parse_services(proto)
        cls.definitions = checker.parse_proto_definitions(proto)

    def rejected(self, definitions, service):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit):
            checker.check_method_sets(self.inventory, self.services, definitions)
        self.assertIn(f"stable protobuf message graph changed for {service}", stderr.getvalue())

    def test_guarded_requests_write_the_name_reads_return(self):
        for message in ("AddGuardedFlowSpecRequest", "DeleteGuardedFlowSpecRequest"):
            with self.subTest(message=message):
                self.assertIn("uint64 admission_revision = 4;", self.definitions[message])
                definitions = dict(self.definitions)
                definitions[message] = definitions[message].replace(
                    "uint64 admission_revision = 4;", "uint64 revision = 4;"
                )
                self.rejected(definitions, "InjectionService")

    def test_unstable_config_roots_require_a_classification(self):
        schema = checker.load_json(checker.SCHEMA_PATH)
        for invalid in (None, "stable", "unsupported"):
            with self.subTest(classification=invalid):
                inventory = copy.deepcopy(self.inventory)
                entry = inventory["config"]["explicitly_unstable_roots"][0]
                if invalid is None:
                    del entry["classification"]
                else:
                    entry["classification"] = invalid
                with contextlib.redirect_stderr(io.StringIO()) as stderr, self.assertRaises(SystemExit):
                    checker.check_config(inventory, schema)
                self.assertIn("needs a valid classification", stderr.getvalue())

    def test_unstable_config_roots_integrity_checks_every_entry(self):
        schema = checker.load_json(checker.SCHEMA_PATH)

        def rejected(inventory, expected):
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit):
                checker.check_config(inventory, schema)
            self.assertIn(expected, stderr.getvalue())

        # Every entry, not only the first, needs a valid classification.
        inventory = copy.deepcopy(self.inventory)
        inventory["config"]["explicitly_unstable_roots"][-1]["classification"] = "stable"
        rejected(inventory, "needs a valid classification")

        # A path cannot be both stable and explicitly unstable.
        inventory = copy.deepcopy(self.inventory)
        stable = next(
            entry
            for entry in inventory["config"]["stable_fields"]
            if entry["definition"] == "AddPathConfig"
        )
        overlap = f"{stable['definition']}.{stable['fields'][-1]}"
        inventory["config"]["explicitly_unstable_roots"][0]["path"] = overlap
        rejected(inventory, "is both stable and unstable")

        # Entries must exist, stay sorted, and remain unique.
        inventory = copy.deepcopy(self.inventory)
        roots = inventory["config"]["explicitly_unstable_roots"]
        roots[-1]["path"] = roots[0]["path"]
        rejected(inventory, "contains duplicates")

        inventory = copy.deepcopy(self.inventory)
        roots = inventory["config"]["explicitly_unstable_roots"]
        roots[-1]["path"] = "PeerGroupConfig.nonexistent_path"
        rejected(inventory, "does not exist")

        inventory = copy.deepcopy(self.inventory)
        roots = inventory["config"]["explicitly_unstable_roots"]
        roots[0], roots[1] = roots[1], roots[0]
        rejected(inventory, "must be sorted")

        # Every top-level config root needs a classification.
        inventory = copy.deepcopy(self.inventory)
        inventory["config"]["stable_fields"] = [
            entry
            for entry in inventory["config"]["stable_fields"]
            if entry["definition"] != "Config"
        ]
        rejected(inventory, "top-level config roots are unclassified")

    def test_neighbor_interface_read_is_stable_and_configuring_it_stays_alpha(self):
        unstable = self.inventory["grpc"]["explicitly_unstable_message_fields"]
        self.assertNotIn("NeighborConfig.interface", unstable)
        roots = [root["path"] for root in self.inventory["config"]["explicitly_unstable_roots"]]
        self.assertIn("Neighbor.interface", roots)
        definitions = dict(self.definitions)
        definitions["NeighborConfig"] = definitions["NeighborConfig"].replace(
            "string interface = 13;", "string interface_name = 13;"
        )
        self.rejected(definitions, "NeighborService")

    def test_neighbor_naming_requests_keep_the_interface_selector(self):
        requests = {
            "NeighborService": (
                "DeleteNeighborRequest",
                "GetNeighborStateRequest",
                "EnableNeighborRequest",
                "DisableNeighborRequest",
                "ResetNeighborRequest",
                "SoftResetInRequest",
                "RefreshOutboundRequest",
                "ReplayOutboundRequest",
                "SetGracefulShutdownRequest",
            ),
            "PeerGroupService": (
                "SetNeighborPeerGroupRequest",
                "ClearNeighborPeerGroupRequest",
            ),
        }
        for service, messages in requests.items():
            for message in messages:
                with self.subTest(service=service, message=message):
                    self.assertRegex(
                        self.definitions[message],
                        r"\bstring interface\s*=\s*\d+;",
                    )
                    if message == "ReplayOutboundRequest":
                        continue
                    definitions = dict(self.definitions)
                    definitions[message] = re.sub(
                        r"\bstring interface(\s*=\s*\d+;)",
                        r"string interface_name\1",
                        definitions[message],
                        count=1,
                    )
                    self.rejected(definitions, service)

if __name__ == "__main__":
    unittest.main()
