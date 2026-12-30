"""Run with `python -m unittest -v test_connect` after generating the stubs."""

import argparse
import json
import tempfile
import threading
import types
import unittest
from pathlib import Path
from unittest.mock import DEFAULT, Mock, patch

import explain
import controller


class ConnectTests(unittest.TestCase):
    def test_invalid_tls_options_fail_before_credentials_or_channels(self):
        for ca, cert, key, token in (
            (None, "client.pem", None, "token"),
            (None, None, "client.key", "token"),
            (None, "client.pem", "client.key", "token"),
            ("ca.pem", "client.pem", None, "token"),
            ("ca.pem", None, "client.key", "token"),
            ("", None, None, None),
            (None, "", None, None),
            (None, None, "", None),
            (None, None, None, ""),
        ):
            with self.subTest(ca=ca, cert=cert, key=key, token=token), patch.multiple(
                explain.Path, read_text=DEFAULT, read_bytes=DEFAULT
            ) as files, patch.multiple(
                explain.grpc,
                insecure_channel=DEFAULT,
                secure_channel=DEFAULT,
                ssl_channel_credentials=DEFAULT,
                local_channel_credentials=DEFAULT,
                metadata_call_credentials=DEFAULT,
                composite_channel_credentials=DEFAULT,
            ) as grpc_calls:
                args = argparse.Namespace(
                    target="localhost:50051", tls_ca=ca, tls_cert=cert,
                    tls_key=key, token_file=token,
                )
                with self.assertRaises(ValueError):
                    explain.connect(args)
                for mocked in (*files.values(), *grpc_calls.values()):
                    mocked.assert_not_called()

    def test_valid_connection_modes(self):
        for ca, cert, key, token, target in (
            (None, None, None, None, "localhost:50051"),
            ("ca.pem", None, None, None, "localhost:50051"),
            ("ca.pem", "client.pem", "client.key", None, "localhost:50051"),
            (None, None, None, "token", "unix:///var/lib/rustbgpd/grpc.sock"),
        ):
            with self.subTest(ca=ca, cert=cert, token=token), patch.object(
                explain.Path, "read_bytes", return_value=b"pem"
            ), patch.object(explain.Path, "read_text", return_value="token\n"), patch.multiple(
                explain.grpc, insecure_channel=DEFAULT, secure_channel=DEFAULT,
                ssl_channel_credentials=DEFAULT, local_channel_credentials=DEFAULT,
                metadata_call_credentials=DEFAULT, composite_channel_credentials=DEFAULT,
            ) as grpc_calls:
                args = argparse.Namespace(
                    target=target, tls_ca=ca, tls_cert=cert, tls_key=key, token_file=token,
                )
                channel = explain.connect(args)
                selected = "secure_channel" if ca or token else "insecure_channel"
                self.assertIs(channel, grpc_calls[selected].return_value)
                grpc_calls[selected].assert_called_once()
                other = "insecure_channel" if ca or token else "secure_channel"
                grpc_calls[other].assert_not_called()
                if ca:
                    grpc_calls["ssl_channel_credentials"].assert_called_once_with(
                        root_certificates=b"pem", private_key=b"pem" if key else None,
                        certificate_chain=b"pem" if cert else None,
                    )
                if token:
                    grpc_calls["local_channel_credentials"].assert_called_once_with(
                        explain.grpc.LocalConnectionType.UDS
                    )
                    grpc_calls["composite_channel_credentials"].assert_called_once()

    def test_describe_decodes_rustbgpd_error_info(self):
        from google.protobuf import any_pb2
        from google.rpc import error_details_pb2, status_pb2
        import grpc

        detail = any_pb2.Any()
        detail.Pack(error_details_pb2.ErrorInfo(reason="GENERATION_NOT_LIVE", domain="rustbgpd"))
        rich = status_pb2.Status(code=9, message="lease expired", details=[detail])

        class FakeRpcError(grpc.RpcError):
            def code(self):
                return grpc.StatusCode.FAILED_PRECONDITION

            def details(self):
                return "lease expired"

            def trailing_metadata(self):
                return (("grpc-status-details-bin", rich.SerializeToString()),)

        self.assertEqual(
            explain.describe(FakeRpcError()),
            "FAILED_PRECONDITION: lease expired [GENERATION_NOT_LIVE]",
        )


class ControllerTests(unittest.TestCase):
    def test_load_desired_normalizes_and_rejects_duplicates(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "routes.json"
            path.write_text(json.dumps([
                {"prefix": "198.51.100.7/24", "next_hop": "192.0.2.1",
                 "communities": [20, 10], "med": 5},
            ]), encoding="utf-8")
            desired = controller.load_desired(
                argparse.Namespace(desired=str(path), allow_empty=False))
            self.assertEqual(list(desired), [("198.51.100.0", 24, 0)])
            item = desired[("198.51.100.0", 24, 0)]
            self.assertEqual(item["next_hop"], "192.0.2.1")
            self.assertEqual(item["communities"], [10, 20])
            self.assertEqual(item["med"], 5)
            self.assertIsNone(item["local_pref"])

            path.write_text(json.dumps([
                {"prefix": "198.51.100.0/24", "next_hop": "192.0.2.1"},
                {"prefix": "198.51.100.1/24", "next_hop": "192.0.2.2"},
            ]), encoding="utf-8")
            with self.assertRaises(ValueError):
                controller.load_desired(
                    argparse.Namespace(desired=str(path), allow_empty=False))

            path.write_text(json.dumps([
                {"prefix": "2001:db8::1/48", "next_hop": "0.0.0.0"},
            ]), encoding="utf-8")
            single = controller.load_desired(
                argparse.Namespace(desired=str(path), allow_empty=False))
            item = single[("2001:db8::", 48, 0)]
            self.assertEqual(item["prefix"], "2001:db8::")
            self.assertTrue(controller.same_address(item["next_hop"], "::"))

            path.write_text("[]", encoding="utf-8")
            with self.assertRaises(ValueError):
                controller.load_desired(
                    argparse.Namespace(desired=str(path), allow_empty=False))
            self.assertEqual(controller.load_desired(
                argparse.Namespace(desired=str(path), allow_empty=True)), {})

    def test_load_desired_normalizes_large_communities_and_rejects_bad_values(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "routes.json"
            args = argparse.Namespace(desired=str(path), allow_empty=False)

            def load(attributes):
                path.write_text('[{"prefix": "198.51.100.0/24", "next_hop": "192.0.2.1", '
                                + attributes + "}]", encoding="utf-8")
                return controller.load_desired(args)[("198.51.100.0", 24, 0)]

            item = load('"large_communities": ["065001:01:02"]')
            self.assertEqual(item["large_communities"], ["65001:1:2"])
            for attributes in (
                '"med": -1', '"med": 4294967296', '"med": 1e309', '"med": "10"', '"med": 1.5',
                '"local_pref": -1', '"path_id": -1', '"origin": 4294967296',
                '"path_id": []', '"path_id": null', '"path_id": true', '"path_id": "10"',
                '"origin": false', '"as_path": null', '"as_path": "65001"', '"as_path": [-1]',
                '"as_path": {}', '"communities": false', '"communities": null',
                '"communities": [null]', '"extended_communities": 1',
                '"extended_communities": [18446744073709551616]',
                '"large_communities": {}', '"large_communities": ["1:2"]',
                '"large_communities": ["1:2:4294967296"]', '"large_communities": "1:2:3"',
            ):
                with self.subTest(attributes=attributes), self.assertRaises(ValueError):
                    load(attributes)

    def test_lease_is_renewed_during_slow_reads_and_long_delete_turns(self):
        pb2 = controller.rustbgpd_pb2
        generation = pb2.LeaseGeneration(incarnation=7, sequence=1)
        keys = [pb2.LeasedPathKey(prefix=f"198.51.100.{i}", prefix_length=32) for i in range(8)]
        clock, deadline = [0.0], [5.0]

        def answer(seconds, response):
            def call(request, timeout):
                clock[0] += seconds
                self.assertLess(clock[0], deadline[0], "the lease expired")
                return response(request)
            return call

        def renew(request):
            self.assertEqual(request.generation, generation)
            deadline[0] = clock[0] + request.lease_seconds

        control, rib, injection = Mock(), Mock(), Mock()
        control.CheckLiveness = answer(0, lambda _: pb2.CheckLivenessResponse(incarnation=7))
        injection.ListLeasedKeys = answer(0, lambda _: pb2.ListLeasedKeysResponse(
            generation=generation, keys=[
                pb2.LeasedKey(path=key, generation=generation, lease_remaining_ms=5000)
                for key in keys]))
        rib.ListReceivedRoutes = answer(2.4, lambda request: pb2.ListRoutesResponse(
            next_page_token="" if request.page_token else "second"))
        injection.DeletePath = answer(1, lambda _: pb2.DeletePathResponse())
        injection.RenewLease = answer(0, renew)
        injection.MarkReplayComplete = answer(0, lambda _: pb2.MarkReplayCompleteResponse())
        args = argparse.Namespace(
            owner="controller", lease_seconds=5, timeout=5.0,
            mutations_per_second=0, refused_retry_seconds=300,
        )
        with patch.object(controller.time, "monotonic", lambda: clock[0]), patch.object(
            controller, "load_desired", return_value={}
        ), patch.multiple(
            controller.rustbgpd_pb2_grpc,
            ControlServiceStub=Mock(return_value=control),
            RibServiceStub=Mock(return_value=rib),
            InjectionServiceStub=Mock(return_value=injection),
        ), patch("builtins.print"):
            self.assertEqual(controller.reconcile(object(), args, threading.Event(), {}), 0)
        self.assertGreater(clock[0], 12)

    def test_renewer_replays_after_a_new_lease_and_ends_on_a_final_error(self):
        import grpc

        class Final(grpc.RpcError):
            def code(self):
                return grpc.StatusCode.INVALID_ARGUMENT

            def details(self):
                return "bad lease"

            def trailing_metadata(self):
                return ()

        injection = Mock()
        injection.RenewLease.side_effect = Final()
        args = argparse.Namespace(owner="controller", lease_seconds=5, timeout=1.0)
        renewer = controller.LeaseRenewer(injection, args, threading.Event())
        renewer.added((1, 1))
        renewer.added((1, 1))
        with patch("builtins.print"), self.assertRaises(controller.ReplayNeeded):
            renewer.added((1, 2))
        # An RpcError would count as a refusal of the route being added.
        with self.assertRaisesRegex(RuntimeError, "lease renewal failed: INVALID_ARGUMENT"):
            renewer.renew()

    def test_route_matches_detects_attribute_and_next_hop_changes(self):
        item = {
            "prefix": "198.51.100.0", "length": 24, "next_hop": "::",
            "path_id": 0, "origin": 0, "as_path": [], "communities": [],
            "extended_communities": [], "large_communities": [],
            "local_pref": None, "med": 10,
        }
        route = controller.rustbgpd_pb2.Route(
            prefix="198.51.100.0", prefix_length=24, next_hop="0.0.0.0",
            path_id=0, origin=0, med_attr=10)
        self.assertTrue(controller.route_matches(route, item))
        route.med_attr = 20
        self.assertFalse(controller.route_matches(route, item))
        route.med_attr = 10
        route.next_hop = "192.0.2.1"
        self.assertFalse(controller.route_matches(route, item))

    def test_rpc_retries_unavailable_but_not_final_errors(self):
        import grpc

        class FakeRpcError(grpc.RpcError):
            def __init__(self, code, reason=None):
                self._code = code
                self._reason = reason

            def code(self):
                return self._code

            def details(self):
                return "test failure"

            def trailing_metadata(self):
                if self._reason is None:
                    return ()
                from google.protobuf import any_pb2
                from google.rpc import error_details_pb2, status_pb2
                detail = any_pb2.Any()
                detail.Pack(error_details_pb2.ErrorInfo(
                    reason=self._reason, domain="rustbgpd"))
                rich = status_pb2.Status(code=9, message="test failure", details=[detail])
                return (("grpc-status-details-bin", rich.SerializeToString()),)

        stop = threading.Event()
        calls = []

        def flaky():
            calls.append(1)
            if len(calls) < 4:
                raise FakeRpcError(grpc.StatusCode.UNAVAILABLE)
            return "ok"

        self.assertEqual(controller.rpc(flaky, stop), "ok")
        self.assertEqual(len(calls), 4)

        calls.clear()

        def refused():
            calls.append(1)
            raise FakeRpcError(grpc.StatusCode.FAILED_PRECONDITION)

        with self.assertRaises(FakeRpcError):
            controller.rpc(refused, stop)
        self.assertEqual(len(calls), 1)
        self.assertTrue(controller.route_refusal(
            FakeRpcError(grpc.StatusCode.INVALID_ARGUMENT)))
        self.assertTrue(controller.route_refusal(
            FakeRpcError(grpc.StatusCode.ALREADY_EXISTS)))
        self.assertTrue(controller.route_refusal(
            FakeRpcError(grpc.StatusCode.RESOURCE_EXHAUSTED, "LEASE_KEY_LIMIT")))
        self.assertTrue(controller.route_refusal(
            FakeRpcError(grpc.StatusCode.FAILED_PRECONDITION, "OWNER_MISMATCH")))
        self.assertFalse(controller.route_refusal(
            FakeRpcError(grpc.StatusCode.FAILED_PRECONDITION, "GENERATION_NOT_LIVE")))
        self.assertFalse(controller.route_refusal(
            FakeRpcError(grpc.StatusCode.PERMISSION_DENIED)))

    def test_watch_authentication_failure_is_final(self):
        import grpc

        class Denied(grpc.RpcError):
            def code(self):
                return grpc.StatusCode.UNAUTHENTICATED

            def details(self):
                return "token mismatch"

            def trailing_metadata(self):
                return ()

        for before_headers in (True, False):
            with self.subTest(before_headers=before_headers), patch.object(
                controller.rustbgpd_pb2_grpc, "EventServiceStub"
            ) as stub:
                watch = stub.return_value.WatchEvents
                if before_headers:
                    watch.side_effect = Denied()
                else:
                    stream = watch.return_value
                    stream.is_active.return_value = False
                    stream.code.return_value = grpc.StatusCode.UNAUTHENTICATED
                    stream.details.return_value = "token mismatch"
                stop = Mock(is_set=Mock(return_value=False))
                wakeup = threading.Event()
                state = {}
                controller.watch_events(object(), argparse.Namespace(), stop, wakeup, state)
                stop.wait.assert_not_called()
                self.assertIn("UNAUTHENTICATED", state["fatal"])
                self.assertTrue(wakeup.is_set())

    def test_paged_listings_restart_after_a_refused_later_page_token(self):
        import grpc

        class InvalidToken(grpc.RpcError):
            def code(self):
                return grpc.StatusCode.INVALID_ARGUMENT

        pb2 = controller.rustbgpd_pb2
        args = argparse.Namespace(owner="controller", timeout=1.0)
        generation = pb2.LeaseGeneration(incarnation=7, sequence=1)
        path = pb2.LeasedPathKey(prefix="198.51.100.1", prefix_length=32)
        keys = pb2.ListLeasedKeysResponse(
            generation=generation, next_page_token="stale",
            keys=[pb2.LeasedKey(path=path, generation=generation)],
        )
        routes = pb2.ListRoutesResponse(
            next_page_token="stale",
            routes=[pb2.Route(prefix=path.prefix, prefix_length=32, injection_owner=args.owner)],
        )
        for stub, method, walk, first, empty in [
            ("InjectionServiceStub", "ListLeasedKeys", controller.list_leased_keys, keys, (set(), set())),
            ("RibServiceStub", "ListReceivedRoutes", controller.list_local_routes, routes, {}),
        ]:
            with self.subTest(method=method), patch.object(
                controller.rustbgpd_pb2_grpc, stub
            ) as service, patch("builtins.print"):
                rpc = getattr(service.return_value, method)
                rpc.side_effect = [first, InvalidToken(), type(first)(), InvalidToken()]
                self.assertEqual(walk(object(), args, threading.Event()), empty)
                with self.assertRaises(InvalidToken):
                    walk(object(), args, threading.Event())
                self.assertEqual(
                    [call.args[0].page_token for call in rpc.call_args_list],
                    ["", "stale", "", ""],
                )

    def test_watch_reconnect_does_not_wake_before_stream_is_active(self):
        with patch.object(controller.rustbgpd_pb2_grpc, "EventServiceStub") as stub:
            stream = stub.return_value.WatchEvents.return_value
            stream.is_active.return_value = False
            stop = Mock(is_set=Mock(return_value=False))
            stop.wait.return_value = True
            wakeup = threading.Event()
            controller.watch_events(object(), argparse.Namespace(), stop, wakeup, {})
            stop.wait.assert_called_once()
            self.assertFalse(wakeup.is_set())

    def test_reconcile_withholds_replay_signal_until_refused_route_applies(self):
        import grpc

        class Refusal(grpc.RpcError):
            def code(self):
                return grpc.StatusCode.FAILED_PRECONDITION

            def details(self):
                return "key is unowned"

            def trailing_metadata(self):
                return ()

        first = ("198.51.100.1", 32, 0)
        second = ("198.51.100.2", 32, 0)
        item = {"prefix": "198.51.100.0", "next_hop": "192.0.2.1"}
        changed = {"prefix": "198.51.100.0", "next_hop": "192.0.2.1", "med": 5}
        args = argparse.Namespace(
            owner="controller", lease_seconds=60, timeout=1.0,
            mutations_per_second=0, refused_retry_seconds=300,
        )
        stop = threading.Event()
        injection = Mock()
        injection.MarkReplayComplete.return_value = types.SimpleNamespace(
            outcome=controller.rustbgpd_pb2.REPLAY_COMPLETE_OUTCOME_NOT_HOLDING,
            awaiting=[],
        )
        state = {}
        with patch.object(
            controller, "load_desired",
            side_effect=[{first: item, second: item},
                         {first: changed, second: item}],
        ), patch.object(
            controller, "list_leased_keys",
            return_value=(set(), set()),
        ), patch.object(
            controller, "list_local_routes", return_value={}
        ), patch.object(
            controller, "apply_add",
            side_effect=[controller.RouteRefused("add", Refusal())] + [(None, (1, 2))] * 3,
        ), patch.object(
            controller, "pace"
        ), patch.object(
            controller, "LeaseRenewer"
        ), patch.object(
            controller.rustbgpd_pb2_grpc, "ControlServiceStub"
        ) as control, patch.object(
            controller.rustbgpd_pb2_grpc, "InjectionServiceStub",
            return_value=injection,
        ), patch("builtins.print"):
            control.return_value.CheckLiveness.return_value.incarnation = 7
            refused = controller.reconcile(object(), args, stop, state)
            self.assertEqual(refused, 1)
            injection.MarkReplayComplete.assert_not_called()
            self.assertNotIn("signalled_incarnation", state)
            refused = controller.reconcile(object(), args, stop, state)
            self.assertEqual(refused, 0)
            injection.MarkReplayComplete.assert_called_once()
            self.assertEqual(state["signalled_incarnation"], 7)


if __name__ == "__main__":
    unittest.main()
