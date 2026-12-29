"""Exercise the playbook's status conditions with rbgp -j config status results."""

from datetime import datetime
import json
from pathlib import Path
import types
import unittest

import jinja2
import yaml


def environment():
    env = jinja2.Environment(undefined=jinja2.StrictUndefined)
    env.filters['from_json'] = json.loads
    env.filters['difference'] = lambda a, b: [item for item in a if item not in b]
    return env


def load_tasks(file):
    return yaml.safe_load((Path(__file__).parent / 'tasks' / file).read_text())


def expression(text):
    return environment().compile_expression(text)


def value(text, context):
    inner = text.strip()
    if inner.startswith('{{') and inner.endswith('}}'):
        inner = inner[2:-2].strip()
    result = expression(inner)(**context)
    return list(result) if isinstance(result, types.GeneratorType) else result


def render(text, context):
    return environment().from_string(text).render(**context)


def status_condition(file, key):
    tasks = load_tasks(file)
    if file == 'change.yml':
        tasks = next(task['rescue'] for task in tasks if 'rescue' in task)
    task = next(task for task in tasks if task.get('register') == 'rustbgpd_status')
    return expression(task[key])


class ConfirmationTest(unittest.TestCase):
    def neighbors_before(self):
        return [
            {'address': '198.51.100.41', 'prefixes_received': 100},
            {'address': '198.51.100.42', 'prefixes_received': 100},
        ]

    def neighbors_now(self, prefixes):
        return {'rc': 0, 'stdout': json.dumps([
            {'address': '198.51.100.41', 'state': 'Established',
             'prefixes_received': prefixes},
            {'address': '198.51.100.42', 'state': 'Established',
             'prefixes_received': prefixes},
            {'address': '198.51.100.43', 'state': 'Established',
             'prefixes_received': 1000},
        ])}

    def test_stops_when_installed_file_matches_neither_daemon_nor_new_config(self):
        tasks = load_tasks('change.yml')
        compare = next(task for task in tasks
                       if task.get('name') == 'Compare the installed config file with the running daemon')
        self.assertEqual(compare['when'], 'rustbgpd_file.rc != 0')
        self.assertEqual(
            render(compare['ansible.builtin.command'], {'rustbgpd_config': '/etc/rustbgpd/config.toml'}),
            'rbgp -j config plan /etc/rustbgpd/config.toml',
        )
        stop = next(task for task in tasks if task.get('name') ==
                    'Stop if the installed config file differs from both the daemon and the new config')
        condition = expression(stop['ansible.builtin.assert']['that'])
        for file_rc, running, allowed in [
            (0, {'skipped': True}, True),
            (1, {'rc': 0}, True),
            (1, {'rc': 2}, False),
            (1, {'rc': 3}, False),
        ]:
            with self.subTest(file_rc=file_rc, running=running):
                self.assertEqual(bool(condition(rustbgpd_file={'rc': file_rc},
                                                 rustbgpd_running_file=running)), allowed)

    def test_backup_keeps_file_only_when_it_is_not_the_new_config(self):
        tasks = load_tasks('change.yml')
        backup = next(task for task in tasks if task.get('name') == 'Keep the present config file')
        when = expression(backup['when'])
        self.assertTrue(when(rustbgpd_file={'rc': 1}))
        self.assertFalse(when(rustbgpd_file={'rc': 0}))

    def test_retained_backup_must_match_daemon_before_reload_or_restart(self):
        tasks = load_tasks('change.yml')
        compare = next(task for task in tasks if task.get('name') ==
                       'Compare the retained backup with the daemon when the installed file is already the new config')
        self.assertEqual(compare['when'], [
            'rustbgpd_file.rc == 0',
            "rustbgpd_action in ['reload', 'restart']",
        ])
        self.assertEqual(compare['register'], 'rustbgpd_running_backup')
        self.assertEqual(
            render(compare['ansible.builtin.command'], {'rustbgpd_config': '/etc/rustbgpd/config.toml'}),
            'rbgp -j config plan /etc/rustbgpd/config.toml.before-ansible',
        )
        stop = next(task for task in tasks if task.get('name') ==
                    'Stop if the retained backup does not match the daemon')
        self.assertEqual(stop['when'], compare['when'])
        check = expression(stop['ansible.builtin.assert']['that'])
        for rc, allowed in [(0, True), (1, False), (2, False), (3, False)]:
            with self.subTest(rc=rc):
                self.assertEqual(bool(check(rustbgpd_running_backup={'rc': rc})), allowed)
        self.assertFalse(bool(check(rustbgpd_running_backup={'skipped': True})))

    def test_routes_count_only_neighbors_seen_before(self):
        tasks = load_tasks('wait-healthy.yml')
        task = next(task for task in tasks if task.get('register') == 'rustbgpd_now')
        until = expression(task['until'])
        for prefixes, allowed in [(50, False), (90, True)]:
            with self.subTest(prefixes=prefixes):
                context = {
                    'rustbgpd_now': self.neighbors_now(prefixes),
                    'rustbgpd_before': self.neighbors_before(),
                    'rustbgpd_min_routes_percent': 90,
                }
                context['up'] = value(task['vars']['up'], context)
                self.assertEqual(bool(until(**context)), allowed)

    def test_rescue_routes_count_only_neighbors_seen_before(self):
        tasks = load_tasks('change.yml')
        rescue = next(task['rescue'] for task in tasks if 'rescue' in task)
        task = next(task for task in rescue if task.get('name') == 'Show what is missing')
        context = {
            'rustbgpd_now': self.neighbors_now(50),
            'rustbgpd_before': self.neighbors_before(),
        }
        context['up'] = value(task['vars']['up'], context)
        line = next(line for line in task['ansible.builtin.debug']['msg']
                    if line.startswith('Routes now:'))
        self.assertEqual(render(line, context), 'Routes now: 100')

    def test_confirm_id_is_fresh_per_attempt(self):
        tasks = load_tasks('change.yml')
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
