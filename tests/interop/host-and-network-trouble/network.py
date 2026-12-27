"""All links and filters live in the daemon's network namespace."""

from contextlib import contextmanager, ExitStack
import os
import re
import subprocess


def run(*cmd):
    return subprocess.check_output(cmd, text=True)


@contextmanager
def fault(name, value):
    with ExitStack() as undo:
        if name == 'down':
            run('ip', 'link', 'set', 'eth0', 'down')
            undo.callback(run, 'ip', 'link', 'set', 'eth0', 'up')
        elif name == 'address':
            addr = os.environ['LAN4'] + '1/24'
            run('ip', 'addr', 'del', addr, 'dev', 'eth0')
            undo.callback(run, 'ip', 'addr', 'add', addr, 'dev', 'eth0')
        elif name in ('loss', 'duplicate', 'reorder'):
            # Default traffic uses band one. Only BGP egress enters netem.
            tc = ('tc', 'qdisc', 'add', 'dev', 'eth0')
            run(*tc, 'root', 'handle', '1:', 'prio', 'priomap', *(['0'] * 16))
            undo.callback(run, 'tc', 'qdisc', 'del', 'dev', 'eth0', 'root')
            delay = ['delay', '20ms'] if name == 'reorder' else []
            run(*tc, 'parent', '1:3', 'handle', '30:', 'netem', *delay, name, f'{value}%')
            run('tc', 'filter', 'add', 'dev', 'eth0', 'parent', '1:', 'protocol', 'ip',
                'u32', 'match', 'ip', 'protocol', '6', '0xff', 'match', 'ip', 'sport',
                '179', '0xffff', 'flowid', '1:3')
        else:
            assert name in ('mtu', 'oneway')
            for direction, chain, port in [('in', 'INPUT', '--dport'), ('out', 'OUTPUT', '--sport')]:
                if name == 'oneway' and value != direction:
                    continue
                rule = [chain, '-p', 'tcp', port, '179']
                if name == 'mtu':
                    rule.extend(['-m', 'length', '--length', f'{value + 1}:65535'])
                run('iptables', '-A', *rule, '-j', 'DROP')
                undo.callback(run, 'iptables', '-D', *rule, '-j', 'DROP')
        yield
        if name in ('mtu', 'oneway'):
            stats = run('iptables', '-nvxL')
            assert re.search(r'^\s*[1-9]\d*\s+\d+\s+DROP', stats, re.M), stats
        elif name not in ('address', 'down'):
            stats = run('tc', '-s', 'qdisc', 'show', 'dev', 'eth0')
            assert re.search(r'netem 30:.*\n Sent [1-9]', stats), stats
