"""Check how a confirmed apply handles a changed runtime snapshot.

Run: python3 -B -m unittest discover -s tests/interop/redundant-pair
"""

import json
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

import cd_server
import day_rr

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / 'exchange-filters'), str(HERE.parents[1] / 'support')]
import xd_server  # noqa: E402

STALE = (
    'Error: precondition failed: runtime config snapshot changed: '
    'expected runtime:1, current runtime:2; plan again\n'
)


class Reflector:
    """Answer the CLI calls of one confirmed step; refuse the first applies."""

    frr = False
    name = 'rr2'
    local = '198.18.245.2'

    def __init__(self, *refusals):
        self.refusals = list(refusals)
        self.plans, self.applied = 0, None

    def exec(self, command, text=None):
        return ''

    def cli(self, command):
        if command.startswith('config plan'):
            self.plans += 1
            return json.dumps(
                {'plan_token': f'p{self.plans}', 'runtime_snapshot_token': f'r{self.plans}'}
            )
        if command.startswith('config apply'):
            if self.refusals:
                raise subprocess.CalledProcessError(1, command, self.refusals.pop(0))
            self.applied = command
            return json.dumps({'confirmation': {'status': 'pending'}})
        if command == 'config status':
            handle = self.applied.split('--confirm-id ')[1].split()[0]
            return json.dumps({'confirmation': {'status': 'auto_reverted', 'confirm_id': handle}})
        self.queries = getattr(self, 'queries', 0) + 1
        return day_rr.MARK if self.queries == 1 else ''


class ConfirmedPolicy(unittest.TestCase):
    def test_plans_again_after_the_snapshot_changed(self):
        node = Reflector(STALE, STALE)
        day_rr.policy(node, confirm=True)
        self.assertEqual(node.plans, 3)
        self.assertIn('--plan-token p3 ', node.applied)
        self.assertIn('--expected-runtime-snapshot-token r3', node.applied)

    def test_the_other_labs_plan_again_too(self):
        node = Reflector(STALE)
        server = object.__new__(xd_server.Server)
        server.n, server.slot, server.bird = node, 2, False
        with mock.patch.object(node, 'exec', lambda command, text=None: (
                node.cli(command.removeprefix(xd_server.CLI)) if command.startswith(xd_server.CLI) else '')):
            server.expire(True)
        self.assertEqual(node.plans, 2)
        self.assertIn(f'--confirm-id {server.handle} ', node.applied)

        node = Reflector(STALE)
        speaker = object.__new__(cd_server.Speaker)
        speaker.node, speaker.config = node, lambda deny: ''
        speaker.cli = lambda *args: json.loads(node.cli(' '.join(args)))
        filtered = mock.Mock()
        speaker.maintain('expire', filtered, None)
        self.assertEqual(node.plans, 2)
        filtered.assert_called_once_with()

    def test_any_other_refusal_stops_the_step(self):
        node = Reflector('Error: precondition failed: another transaction is pending\n')
        with self.assertRaises(subprocess.CalledProcessError):
            day_rr.policy(node, confirm=True)
        self.assertEqual(node.plans, 1)

    def test_a_snapshot_that_keeps_changing_stops_the_step(self):
        node = Reflector(*[STALE] * 100)
        clock = iter(range(0, 1000, 4))
        with mock.patch.object(day_rr.time, 'monotonic', lambda: next(clock)):
            with self.assertRaises(subprocess.CalledProcessError):
                day_rr.policy(node, confirm=True)
        self.assertLess(node.plans, 10)


if __name__ == '__main__':
    unittest.main()
