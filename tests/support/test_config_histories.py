"""Run with python3 -m unittest tests/support/test_config_histories.py."""

from pathlib import Path
import random
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import config_histories as ch  # noqa: E402

FILE_ONLY = {"retain_pre_policy": True, "max_prefixes_out_ipv4_unicast": 40}


class SetPeerGroup(unittest.TestCase):
    def test_file_only_settings_stay_and_are_not_sent(self):
        history = object.__new__(ch.History)
        # The API carries hold_time and add_path, so a call without them clears them.
        group = {"hold_time": 30, "add_path": {"receive": True}, **FILE_ONLY}
        history.model = {"peer_groups": {g: dict(group) for g in ("core", "grpc-group")}}
        history.valid = lambda m: True
        history.diff_allowed = lambda m: set()
        calls = []
        history.grpc_result = lambda *args: calls.append(args)

        class Choices(random.Random):
            def choice(self, options):
                return "group-set" if "group-set" in options else super().choice(options)

        for seed in range(20):
            history.grpc_one(Choices(seed), None)
        self.assertEqual(len(calls), 20)
        for method, payload, model, *_ in calls:
            self.assertTrue(method.endswith("/SetPeerGroup"))
            sent = payload["definition"]
            self.assertFalse(sent.keys() & {*FILE_ONLY, "add_path"})
            self.assertEqual(model["peer_groups"][payload["name"]], FILE_ONLY | sent)


if __name__ == "__main__":
    unittest.main()
