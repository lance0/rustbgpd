"""VPN, EVPN and FlowSpec reflection between two GoBGP clients."""

import json
import subprocess
import time
import wire
from m105_capture_oracle import update

FAMILIES = [
    "l3vpn_ipv4_unicast",
    "l3vpn_ipv6_unicast",
    "l2vpn_evpn",
    "ipv4_flowspec",
    "ipv6_flowspec",
]

# (family key, GoBGP family, route arguments, rbgp listing, marker)
ROUTES = [
    ("l3vpn_ipv4_unicast", "vpnv4",
     "198.18.241.0/24 label 241 rd 65000:241 rt 65000:241 nexthop 192.0.2.240",
     "rib vpn -a vpnv4 --neighbor {source}"),
    ("l3vpn_ipv6_unicast", "vpnv6",
     "2001:db8:f241::/48 label 242 rd 65000:242 rt 65000:242 nexthop 2001:db8:ffff::240",
     "rib vpn -a vpnv6 --neighbor {source}"),
    ("l2vpn_evpn", "evpn",
     "macadv 02:aa:f6:40:41:01 198.18.242.1 etag 240 label 24001 rd 65000:243 "
     "rt 65000:243 encap vxlan nexthop 192.0.2.240",
     "evpn --neighbor {source}"),
     ("ipv4_flowspec", "ipv4-flowspec",
      "match destination 198.18.243.0/24 protocol =tcp destination-port =443 "
      "then rate-limit 1000 nexthop 192.0.2.240",
      "flowspec -a ipv4_flowspec"),
     ("ipv6_flowspec", "ipv6-flowspec",
      "match destination 2001:db8:f243::/48 protocol =tcp destination-port =443 "
      "then rate-limit 1000 nexthop 2001:db8:ffff::240",
      "flowspec -a ipv6_flowspec"),
]

OLD, NEW = "65000:4242", "65000:4243"


def settle(probe, seconds=24):
    deadline = time.monotonic() + seconds
    while True:
        try:
            return probe()
        except (AssertionError, subprocess.CalledProcessError):
            if time.monotonic() >= deadline:
                raise
            time.sleep(.1)


def _paths(x, family):
    doc = json.loads(x.exec(f"gobgp neighbor {x.server} adj-in -a {family} -j"))
    return [path for paths in doc.values() for path in paths if not path.get("withdrawal")]


def _communities(path):
    return [value for attr in path.get("attrs", []) if attr.get("type") == 8
            for value in attr.get("communities", [])]


def _gobgp_state(x, family, community):
    def probe():
        paths = _paths(x, family)
        if community is None:
            assert not paths, paths
            return
        assert len(paths) == 1, paths
        path = paths[0]
        peer = path.get("peer-address") or path.get("neighbor-ip")
        assert peer in (None, x.server), (peer, x.server)
        assert _communities(path) == [int(community.split(":")[0]) << 16 | int(community.split(":")[1])], path
    settle(probe)


def _rust_state(cli, listing, source, community):
    def probe():
        rows = json.loads(cli(listing.format(source=source)))
        rows = [row for row in rows if row.get("peer_address") == source]
        if community is None:
            assert not rows, rows
            return
        assert len(rows) == 1, rows
        assert community in rows[0].get("communities", []), rows[0]
    settle(probe)


def exercise(a, b, cli):
    for key, family, route, listing in ROUTES:
        for source, receiver in ((a, b), (b, a)):
            for value in (OLD, NEW, None):
                op = 'add' if value else 'del'
                source.exec(f'gobgp global rib {op} -a {family} {route} community {value or NEW}')
                _gobgp_state(receiver, family, value)
                _rust_state(cli, listing, source.ip, value)
        print(f"multiprotocol {key}", flush=True)


def reflected(text, src, dst, afi, add=False):
    for sender, receiver, _, _, body in wire.events(text, (2,)):
        if (sender, receiver) != (src, dst):
            continue
        attrs = update(body)[1]
        for code in (14, 15):
            value = attrs.get(code, (0, b''))[1]
            if value[:3] == afi:
                nlri = value[5+value[3]:] if code == 14 else value[3:]
                if nlri:
                    if add:
                        nlri = nlri[4:]
                    if code == 15 and afi[2] == 128:
                        # RFC 8277: withdrawal label is not part of the VPN key.
                        nlri = nlri[:1] + nlri[4:]
                    if code == 15 and afi[2] == 70:
                        # The Type 2 key excludes the advertised VNI (RFC 7432 §7.2).
                        nlri = nlri[:-3]
                    yield code, nlri, attrs.get(8)


def delivery(a, b, r, negotiated, add_send):
    # Compare the actual NLRI and community on both legs, not just capability bits.
    for (key, family, route, listing), tag in zip(ROUTES, ('000180','000280','001946','000185','000285')):
        if key not in negotiated:
            print(key, 'not negotiated')
            continue
        for count, value in enumerate((OLD, NEW, None), 1):
            op = 'add' if value else 'del'
            a.exec(f'gobgp global rib {op} -a {family} {route} community {value or NEW}')
            _rust_state(r.cli, listing, a.ip, value)
            def probe(tag=tag, key=key, count=count):
                text = r.exec('cat /tap')
                incoming = list(reflected(text, a.ip, a.server, bytes.fromhex(tag)))
                outgoing = list(reflected(text, b.server, b.ip, bytes.fromhex(tag), key in add_send))
                assert len(incoming) == count and incoming == outgoing, (key, incoming, outgoing)
            settle(probe)
        print('wire add/change/withdraw', key, flush=True)
    assert json.loads(r.cli('neighbor ' + b.ip))['flap_count'] == 0
