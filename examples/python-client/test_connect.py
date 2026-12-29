"""Run with `python -m unittest -v test_connect` after generating the stubs."""

import argparse
import json
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import DEFAULT, patch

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
            FakeRpcError(grpc.StatusCode.FAILED_PRECONDITION, "OWNER_MISMATCH")))
        self.assertFalse(controller.route_refusal(
            FakeRpcError(grpc.StatusCode.FAILED_PRECONDITION, "GENERATION_NOT_LIVE")))
        self.assertFalse(controller.route_refusal(
            FakeRpcError(grpc.StatusCode.PERMISSION_DENIED)))


if __name__ == "__main__":
    unittest.main()
