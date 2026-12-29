"""bio-rd 0.1.10 neighbor adapter."""
import json

VERSION = '0.1.10'
IMAGE = 'rustbgpd-older-bio-rd:0.1.10'
EXA_SOURCE = True
FAMILIES = ['ipv4_unicast']
WIRE_ONLY_IPV6 = True


def image(_version):
    return IMAGE


def config(x):
    families = [name for name in ('ipv4', 'ipv6') if f'{name}_unicast' in x.families]
    group_fams = ''.join(
        f"        {name}:\n"
        "          add_path:\n"
        "            receive: true\n"
        "            send:\n"
        "              multipath: true\n"
        "              path_count: 4\n"
        for name in families
    )
    mp_line = '            advertise_ipv4_multiprotocol: true\n' if 'ipv4' in families else ''
    auth = f'        authentication_key: {json.dumps(x.password)}\n' if x.password else ''
    lines = f'''routing_options:
  autonomous_system: {x.asn}
  router_id: {x.local}
policy_options:
  policy_statements:
    - name: ACCEPT_ALL
      terms:
        - name: accept
          then:
            accept: true
protocols:
  bgp:
    groups:
      - name: rustbgpd
        local_address: {x.ip}
        peer_as: {x.other}
        hold_time: 30
        passive: {str(x.ours_open).lower()}
{auth}{group_fams}        neighbors:
          - peer_address: {x.server}
{mp_line}            import: [ACCEPT_ALL]
            export: [ACCEPT_ALL]
'''
    if getattr(x, 'source_ip', None):
        lines += f'''      - name: source
        local_address: {x.local}
        peer_as: {x.source_asn}
        hold_time: 30
        passive: false
{group_fams}        neighbors:
          - peer_address: {x.source_ip}
{mp_line}            import: [ACCEPT_ALL]
            export: [ACCEPT_ALL]
'''
    return lines


def start(x):
    x.write(config(x))
    x.launch('exec bio-rd -config.file /lab/peer.conf -grpc_port 5566 -metrics_port 55667')
    x.exec('i=0; until grep -qiE ":15BE" /proc/net/tcp /proc/net/tcp6 2>/dev/null; do '
           'kill -0 $(cat /pid) || { cat /log; exit 1; }; i=$((i+1)); [ $i -lt 200 ] || exit 1; sleep .05; done')


def routes(x):
    import ipaddress
    import re
    out = x.exec(f'bio-rdc -bio-rd 127.0.0.1:5566 -cmd "show routes receive-protocol bgp {x.server}"')
    found = set()
    for token in re.findall(r'[0-9A-Fa-f:.]+/\d{1,3}', out):
        try:
            found.add(str(ipaddress.ip_network(token, strict=False)))
        except ValueError:
            pass
    return found - set(x.routes)
