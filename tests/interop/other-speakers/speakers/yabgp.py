"""YABGP 1.0.0 neighbor adapter (active TCP client plus REST control)."""
import json

VERSION = '1.0.0'
IMAGE = 'rustbgpd-older-yabgp:1.0.0'
FAMILIES = ['ipv4_unicast']
ACTIVE_ONLY = True
SINGLE_PEER = True
NO_ADDPATH = True
WIRE_ONLY_IPV6 = True
TIMEOUT = 40

REST = r'''import base64, json, sys, urllib.request
method, path = sys.argv[1], sys.argv[2]
body = sys.argv[3].encode() if len(sys.argv) > 3 else None
req = urllib.request.Request('http://127.0.0.1:8801/v1' + path, data=body, method=method)
req.add_header('Authorization', 'Basic ' + base64.b64encode(b'admin:admin').decode())
req.add_header('Content-Type', 'application/json')
try:
    print(urllib.request.urlopen(req, timeout=15).read().decode())
except Exception as err:
    print(json.dumps({'status': False, 'error': str(err)}))
'''


def image(_version):
    return IMAGE


def rest(x, method, path, body=None):
    import shlex
    args = f"{method} {shlex.quote(path)}" + (f" {shlex.quote(json.dumps(body))}" if body is not None else '')
    return json.loads(x.exec(f'python3 /lab/rest.py {args}'))


def config(x):
    return ''


def start(x):
    x.write(REST, '/lab/rest.py')
    v6 = ':' in x.ip
    afi = 'ipv6' if v6 else 'ipv4'
    x.launch(
        'exec yabgpd '
        f'--bgp-local_addr={x.ip} --bgp-local_as={x.asn} '
        f'--bgp-remote_addr={x.server} --bgp-remote_as={x.other} '
        f'--bgp-afi_safi={afi} --bgp-rib --bgp-local_add_path={afi}_both '
        '--time-hold_time=30 --time-keep_alive_time=10 --time-connect_retry_time=2 '
        '--time-idle_hold_time=1 --time-bgp_peer_call_later_time=1 '
        '--rest-bind_host=127.0.0.1 --rest-bind_port=8801 '
        '--rest-username=admin --rest-password=admin '
        '--log-file=/lab/yabgp.log --log-dir=/lab')
    x.exec('i=0; until python3 /lab/rest.py GET / 2>/dev/null | grep -q stable; do '
           'kill -0 $(cat /pid) || { cat /log; exit 1; }; i=$((i+1)); [ $i -lt 200 ] || exit 1; sleep .05; done')


def after_established(r, peers):
    x = peers[0]
    if not x.routes:
        return
    path = [[2, [64496]]] if x.asn == x.other else [[2, [x.asn]]]
    attrs = {
        '1': 0,
        '2': path,
        '4': 7,
        '8': ['64500:1', '64500:2'],
        '32': ['64500:1:1', '64500:2:2'],
    }
    if ':' in x.ip:
        attrs['14'] = {'afi_safi': [2, 1], 'nexthop': x.local6, 'nlri': sorted(x.routes)}
        result = rest(x, 'POST', f'/peer/{x.server}/send/update', {'attr': attrs, 'nlri': []})
    else:
        attrs['3'] = x.ip
        result = rest(x, 'POST', f'/peer/{x.server}/send/update',
                      {'attr': attrs, 'nlri': sorted(x.routes)})
    assert result.get('status'), result


def received(x, expected):
    family = 'ipv6' if ':' in x.ip else 'ipv4'
    result = rest(x, 'POST', f'/peer/{x.server}/adj-rib-in?afi_safi={family}',
                  {'data': sorted(expected)})
    assert result.get('status'), result
    data = result.get('data', {})
    return {prefix for prefix, attr in data.items() if attr}


def routes(x):
    return received(x, x.routes)
