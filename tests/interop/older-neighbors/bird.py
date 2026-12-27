"""BIRD neighbor configurations, from 1.6.8 through current BIRD 2 and 3."""
import json
import re
from images import build, DEBIAN

VERSIONS = {
    'bird1.6.8': '6c61ab5d2ef59d2559a8735b8252b5a0238013b43e5fb8a96c5d9d06e7bc00b2',
    'bird2.0.8': '19d2de83ee25a307b9e5b9e58797dd68766d439bcee33e3ac617ed502370e7f6',
    'bird2.0.12': '3ec462a237d06d1f4455d6ec00a42f0b1686061fc988e5c89a841d01dd753b53',
    'bird2.13': '8d895e3e311880e9efb888b4386cbec2f7e18bfb8334e8d4c8ca7c4341092638',
    'bird2.15': '7a6458fa41109c005531b23e3f7abd63d7000a99d195db4944ebccb539ed02f0',
    'bird2.20.1': '553dca02a9b324e3787b1d71334896d7f4afe00dad4c758c401a532bb3e86be2',
    'bird3.4.1': '7f56164eead51c2d16aea85cef784376e13fb58afd167587027e91e401b38209',
}

_DEPS = '''RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \\
    bison build-essential ca-certificates curl flex iproute2 libncurses-dev libreadline-dev m4 perl pkg-config \\
    && rm -rf /var/lib/apt/lists/*'''
_EXTRA = {
    'l3vpn_ipv4_unicast': ('vpn4', 'vpntab4', 'vpn4 mpls'),
    'l3vpn_ipv6_unicast': ('vpn6', 'vpntab6', 'vpn6 mpls'),
    'ipv4_flowspec': ('flow4', 'flowtab4', 'flow4'),
    'ipv6_flowspec': ('flow6', 'flowtab6', 'flow6'),
}


def image(version):
    v = version.removeprefix('bird')
    builds = ['', '--enable-ipv6 --with-suffix=6'] if v == '1.6.8' else ['']
    recipe = f'''FROM {DEBIAN}
{_DEPS}
RUN curl -fsSL https://bird.nic.cz/download/bird-{v}.tar.gz -o /tmp/bird.tgz && \\
    echo "{VERSIONS[version]}  /tmp/bird.tgz" | sha256sum --check --strict
'''
    for flags in builds:
        suffix = '6' if flags else ''
        recipe += f'''RUN set -eu; mkdir /tmp/src; cd /tmp/src; tar xzf /tmp/bird.tgz --strip-components=1; \\
    CFLAGS=-fcommon ./configure --prefix=/usr --sysconfdir=/etc/bird{suffix} --localstatedir=/run/bird{suffix} {flags}; \\
    make -j1; make install; test "$(bird{suffix} --version 2>&1)" = "BIRD version {v}"; rm -rf /tmp/src
'''
    return build('bird:' + v, recipe)


def _filter(routes, family):
    rules = ''.join(f'if net = {p} then bgp_med = {med};\n'
                    for p, med in routes.items() if (':' in p) == (family == 6))
    return 'export filter { if source != RTS_STATIC then reject;\n' + rules + 'accept; };'


def config(x):
    version = x.version
    v1 = version == 'bird1.6.8'
    routes = x.routes
    auth = []
    if x.password:
        auth.append(f'  password {json.dumps(x.password)};')
    if x.gtsm:
        auth.append('  ttl security on;')
    common = [
        f'  local {x.ip} as {x.asn};',
        f'  neighbor {x.server} as {x.other};',
        '  direct;',
        '  passive on;',
        '  hold time 30;',
        '  keepalive time 10;',
        '  connect retry time 1;',
        '  connect delay time 0;',
        '  error wait time 0, 0;',
        *auth,
        '  graceful restart on;',
        '  graceful restart time 30;',
        '  long lived graceful restart on;',
        '  long lived stale time 60;',
        '  enable route refresh on;',
        '  enable extended messages on;',
    ]
    if v1:
        static = ''
        if routes:
            static = 'protocol static own {\n' + ''.join(
                f'  route {p} blackhole;\n' for p in sorted(routes)) + '}\n'
        return (f'log stderr all;\nrouter id {x.local};\nprotocol device {{ scan time 10; }}\n{static}'
                'protocol bgp rustbgpd {\n' + '\n'.join([*common, '  add paths on;']) +
                '\n  gateway direct;\n  import all;\n'
                + _filter(routes, 6 if x.v6 else 4) + '\n}\n')
    families = x.families
    tables = ''
    for family in _EXTRA:
        if family in families:
            nettype, table, _ = _EXTRA[family]
            tables += f'{nettype} table {table};\n'
    static = tables
    for af, name in ((4, 'own4'), (6, 'own6')):
        members = [p for p in sorted(routes) if (':' in p) == (af == 6)]
        if members:
            static += f'protocol static {name} {{\n  {"ipv4" if af == 4 else "ipv6"};\n'
            static += ''.join(f'  route {p} blackhole;\n' for p in members) + '}\n'
    extra = []
    if not x.rr:
        extra.append('  enforce first as off;')
    if version != 'bird2.0.8' and not x.rr:
        extra.append('  local role rs_client;')
    channels = []
    for af in (4, 6):
        name = 'ipv4' if af == 4 else 'ipv6'
        opts = ['    gateway direct;']
        if af == 4:
            opts.append('    extended next hop on;')
        opts.append('    add paths on;')
        opts.extend(['    import all;', _filter(routes, af)])
        channels.append(f'  {name} {{\n' + '\n'.join(opts) + '\n  };')
    for family, (_, table, channel) in _EXTRA.items():
        if family in families:
            channels.append(f'  {channel} {{\n    table {table};\n    import all;\n'
                            '    export filter { reject; };\n  };')
    return (f'log stderr all;\nrouter id {x.local};\nprotocol device {{ scan time 10; }}\n{static}'
            'protocol bgp rustbgpd {\n' + '\n'.join([*common, *extra, *channels]) + '\n}\n')


def start(x):
    x.write(config(x))
    if x.v6:
        x.exec('while ip -6 addr show dev eth0 scope link | grep -q tentative; do sleep .05; done')
    binary = 'bird6' if x.v6 else 'bird'
    x.launch(f'exec {binary} -d -c /lab/peer.conf -s /lab/bird.ctl -P /lab/bird.pid')


def routes(x):
    cli = 'birdc6' if x.v6 else 'birdc'
    out = x.exec(f'timeout 3 {cli} -s /lab/bird.ctl show route protocol rustbgpd')
    return set(re.findall(r'(?m)^\s*([0-9a-fA-F:.]+/\d+)\s', out)) - set(x.routes)
