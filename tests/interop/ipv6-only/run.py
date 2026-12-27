"""Run from the checkout after building rustbgpd and rbgp, or set BIN_DIR."""
import json
import secrets
import time

from lab import Lab


def management(lab):
    lab.start('router', 2)
    lab.start('client', 3)
    address = lab.ip(2)
    token = secrets.token_hex(24)
    for node in ('router', 'client'):
        lab.put(node, '/tmp/token', token)
        lab.run(node, 'chmod', '600', '/tmp/token')
    config = f'''config_epoch = 2
[global]
asn = 64512
router_id = "192.0.2.17"
listen_port = 0
ebgp_requires_policy = true
[global.telemetry]
log_format = "text"
prometheus_addr = "[{address}]:9179"
[global.telemetry.grpc_tcp]
address = "[::]:50051"
token_file = "/tmp/token"
principal = "lab"
[security.grpc.roles]
lab = "operator"
'''
    path = '/tmp/router.toml'
    lab.put('router', path, config.replace('router_id = "192.0.2.17"', ''))
    missing = lab.exec('router', 'rustbgpd', '--check', path, check=False)
    if missing.returncode != 1 or 'router_id' not in missing.stderr:
        raise AssertionError(missing)
    lab.put('router', path, config)
    lab.run('router', 'rustbgpd', '--check', '--strict', path)
    lab.exec('router', 'sh', '-c', f'exec rustbgpd {path} >/tmp/log 2>&1', detach=True)
    deadline = time.monotonic() + 15
    while True:
        response = lab.exec('client', 'rbgp', '-j', '-s', f'[{address}]:50051',
                            '--token-file', '/tmp/token', 'global', check=False)
        if response.returncode == 0:
            break
        if 'cannot reach' not in response.stderr or time.monotonic() >= deadline:
            raise RuntimeError(response.stderr + lab.run('router', 'cat', '/tmp/log'))
        time.sleep(0.2)
    state = json.loads(response.stdout)
    if state['router_id'] != '192.0.2.17' or state['asn'] != 64512:
        raise AssertionError(state)
    # A scoped literal identifies the IPv6 wildcard even when the kernel
    # assigns different BGP ports to the two families.
    scoped = f"{lab.link_local('router')}%eth0"
    lab.link_local('client')
    report = json.loads(lab.run('client', 'rbgp', '-j', '-s', f'[{scoped}]:50051',
                                '--token-file', '/tmp/token', 'doctor'))
    listener = next(c for c in report['checks'] if c['name'] == 'bgp.listener')
    if listener['status'] != 'ok' or f'[{scoped}]:' not in listener['detail']:
        raise AssertionError(listener)
    lab.run('client', 'python3', '-c', f'''
import http.client
conn = http.client.HTTPConnection('{address}', 9179, timeout=5)
conn.request('GET', '/metrics')
r = conn.getresponse()
if r.status != 200 or b'bgp_' not in r.read():
    raise RuntimeError('expected BGP metrics')
''')


if __name__ == '__main__':
    import frr
    import rs

    for strict in (False, True):
        for label, test in [('management', management), ('route server', rs.test), ('FRR', frr.test)]:
            with Lab(strict) as lab:
                test(lab)
            print(f'PASS {label}, IPv4 loopback={not strict}', flush=True)
