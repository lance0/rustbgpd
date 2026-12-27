"""BIRD scoped sessions, independently controlled BFD and TCP-AO."""

import re
from pathlib import Path

IMAGE = 'bird:v3.3.3-m101'


def config(l, successor=False):
    bfd = f'''protocol bfd detect {{
  interface "eth0" {{ interval 300 ms; multiplier 3; }};
  neighbor {l.local} dev "eth0";
}}''' if l.bfd else ''
    iface = 'interface "eth0";' if l.scoped else ''
    enhe = 'extended next hop on;' if l.scoped else ''
    auth = ''
    if l.kind == 'ao':
        suffix = '-successor' if successor else ''
        fixture = Path(__file__).resolve().parents[1] / 'configs' / f'bird-m43-tcp-ao{suffix}.conf'
        auth = 'authentication ao;' + fixture.read_text().split('authentication ao;')[1].split('ipv4 {')[0]
    return f'''log stderr all;
router id 192.0.2.2;
protocol device {{ scan time 1; }}
protocol static orig {{ ipv4; route {l.received} blackhole; }}
{bfd}
protocol bgp rustbgpd {{
  {iface}
  {'bfd on;' if l.bfd else ''}
  local {l.peer} as {l.remote};
  neighbor {l.local} as {l.asn};
  hold time 6;
  keepalive time 2;
  connect retry time 1;
  connect delay time 0;
  error wait time 0, 0;
  graceful restart on;
  graceful restart time 23;
  enable extended messages {'on' if l.ext else 'off'};
  {auth}
  ipv4 {{ {enhe} import all; export where source = RTS_STATIC; }};
}}
'''


def start(l):
    l.write(config(l))
    l.launch('exec bird -d -c /lab/peer.conf')


def select(l):
    l.write(config(l, True))
    result = l.exec('birdc configure')
    assert 'Reconfigured' in result or 'Reconfiguration in progress' in result, result


def check(l, up):
    out = l.exec('timeout 2 birdc show protocols all rustbgpd')

    def field(label):
        match = re.search(rf'^\s*{label}:\s+(\S+)', out, re.M)
        assert match, (label, out)
        return match[1]

    assert (field('BGP state') == 'Established') == up, out
    if not up:
        return
    assert field('Neighbor address') == l.local + ('%eth0' if l.scoped else ''), out
    assert (int(field('Neighbor AS')), int(field('Local AS'))) == (l.asn, l.remote), out
    assert field('Hold timer').endswith('/6') and field('Source address') == l.peer, out
    assert re.findall(r'AF announced:\s*([^\n]+)', out) == ['ipv4', 'ipv4 ipv6' if l.scoped else 'ipv4'], out
    if l.scoped:
        assert out.count('Extended next hop') == 2, out
    assert re.findall(r'Restart time:\s*(\d+)', out) == ['23', '17'], out
    assert out.count('4-octet AS numbers') == 2 and out.count('Extended message') == 1 + l.ext, out
    if l.kind == 'ao':
        assert field('Current key') in ('12', '13') and field('RNext key') in ('2', '3'), out
        assert int(field('Good packets')) > 0 and field('Bad packets') == '0', out
    route = l.exec(f'timeout 2 birdc show route {l.sent} protocol rustbgpd')
    assert re.findall(r'^\s*via\s+([^%\s]+)', route, re.M) == [l.local], route
