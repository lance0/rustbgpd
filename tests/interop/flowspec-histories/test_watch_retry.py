#!/usr/bin/env python3
"""Negative control for the preflight's replacement WatchEvents retry."""

import ast
import time
import types
import unittest
from pathlib import Path

RUN = Path(__file__).with_name("run.py")


def replacement_watch_stream():
    tree = ast.parse(RUN.read_text())
    node = next(item for item in tree.body
                if isinstance(item, ast.FunctionDef) and item.name == "replacement_watch_stream")

    class RpcError(Exception):
        def __init__(self, code, details):
            super().__init__(details)
            self._code = code
            self._details = details

        def code(self):
            return self._code

        def details(self):
            return self._details

    class StatusCode:
        RESOURCE_EXHAUSTED = "RESOURCE_EXHAUSTED"

    namespace = {
        "time": time,
        "grpc": types.SimpleNamespace(RpcError=RpcError, StatusCode=StatusCode),
        "_info": lambda error: types.SimpleNamespace(
            reason="WATCH_EVENTS_STREAM_LIMIT" if error.code() == StatusCode.RESOURCE_EXHAUSTED
            else "",
            metadata={"limit": "64"},
        ),
    }
    exec(compile(ast.Module(body=[node], type_ignores=[]), str(RUN), "exec"), namespace)
    return namespace["replacement_watch_stream"], RpcError, StatusCode


class ReplacementWatchRetry(unittest.TestCase):
    def test_refused_stream_is_consumed_and_retried(self):
        replacement_watch_stream_fn, RpcError, StatusCode = replacement_watch_stream()

        class RefusedStream:
            def __init__(self):
                self.consumed = False

            def initial_metadata(self):
                return ()

            def is_active(self):
                return False

            def __next__(self):
                self.consumed = True
                raise RpcError(StatusCode.RESOURCE_EXHAUSTED, "watch limit")

        class ActiveStream:
            def initial_metadata(self):
                return ()

            def is_active(self):
                return True

        refused, active = RefusedStream(), ActiveStream()

        class Events:
            def __init__(self):
                self.streams = [refused, active]

            def WatchEvents(self, request, timeout):
                return self.streams.pop(0)

        result = replacement_watch_stream_fn(Events(), object())
        self.assertIs(result, active)
        self.assertTrue(refused.consumed)


if __name__ == "__main__":
    unittest.main()
