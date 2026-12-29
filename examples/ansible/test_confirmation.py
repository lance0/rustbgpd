"""Exercise the playbook's status conditions with rbgp -j config status results."""

from datetime import datetime
import json
from pathlib import Path
import unittest

import jinja2
import yaml


def status_condition(file, key):
    tasks = yaml.safe_load((Path(__file__).parent / 'tasks' / file).read_text())
    if file == 'change.yml':
        tasks = next(task['rescue'] for task in tasks if 'rescue' in task)
    task = next(task for task in tasks if task.get('register') == 'rustbgpd_status')
    env = jinja2.Environment(undefined=jinja2.StrictUndefined)
    env.filters['from_json'] = json.loads
    return env.compile_expression(task[key])


class ConfirmationTest(unittest.TestCase):
    def test_confirm_id_is_fresh_per_attempt(self):
        tasks = yaml.safe_load((Path(__file__).parent / 'tasks' / 'change.yml').read_text())
        facts = next(task['ansible.builtin.set_fact'] for task in tasks
                     if 'ansible.builtin.set_fact' in task)
        env = jinja2.Environment(undefined=jinja2.StrictUndefined)
        # Two attempts in one second, with a distinct draw for each.
        env.globals['now'] = lambda: datetime(2026, 1, 1)
        draws = iter([12, 34])
        env.filters['random'] = lambda values: values[next(draws)]
        template = env.from_string(facts['rustbgpd_confirm_id'])
        first, second = template.render(), template.render()
        self.assertTrue(first.startswith('ansible-'))
        self.assertNotEqual(first, second)

    def test_rollout_and_recovery(self):
        refuse = status_condition('plan.yml', 'failed_when')
        undone = status_condition('change.yml', 'until')
        for status, change, blocked, restored in [
            ('pending', 'a', True, False),
            ('abort_failed', 'a', True, False),
            ('auto_revert_failed', 'a', True, False),
            ('none', 'a', True, False),
            ('none', '', False, False),
            ('confirmed', 'a', False, False),
            ('aborted', 'a', False, True),
            ('auto_reverted', 'a', False, True),
            ('aborted', 'b', False, False),
            ('unspecified', '', True, False),
        ]:
            with self.subTest(status=status, change=change):
                output = json.dumps({'confirmation': {'status': status, 'confirm_id': change}})
                args = dict(rustbgpd_status={'rc': 0, 'stdout': output}, rustbgpd_confirm_id='a')
                self.assertEqual((refuse(**args), undone(**args)), (blocked, restored))


if __name__ == '__main__':
    unittest.main()
