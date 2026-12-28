"""Read both paths, including the non-best one, from each router's own RIB."""

import json
import re
import struct
from ipaddress import ip_network

from flow_neighbors import CONTROLLERS, Neighbor, _marker_script, _segments

SLOTS = {ip: slot for slot, ip in CONTROLLERS.items()}
FAMILIES = ('fs4', 'fs6', 'bh4', 'bh6')


class Edge(Neighbor):
    unicast = True

    def snapshot(self):
        table = {}
        for slot, family, prefix, value in getattr(self, self.key)():
            net = ip_network(prefix)
            key = slot, family[:2], str(net)
            assert net.version == int(family[-1]) and key not in table, key
            table[key] = value
        return table

    def frr(self):
        commands = [(f, f"vtysh -c 'show bgp ipv{f[-1]} {safi} detail-routes json'")
                    for f, safi in zip(FAMILIES, ('flowspec', 'flowspec', 'unicast', 'unicast'), strict=True)]
        parts = _segments(self.script(_marker_script(commands)))
        for family in FAMILIES:
            for nlri, paths in json.loads(parts[family])['routes'].items():
                for path in paths:
                    # During GR selection deferral FRR displays withdrawn paths
                    # as Removed even after the peer's accepted count drops.
                    if path.get('removed'):
                        assert not path['valid'], path
                        continue
                    slot = SLOTS[path['peer']['peerId']]
                    if family.startswith('fs'):
                        match = re.fullmatch(r'to (\S+?)(?:/off 0)?/\d+', nlri)
                        assert match, nlri
                        prefix = match[1]
                        action = path['extendedCommunity']['string']
                        assert action.startswith('FS:rate ') and not path.get('extendedIpv6Community'), path
                        value = float(action.split(' ', 1)[1])
                    else:
                        prefix = nlri
                        tags = path['community']['list']
                        value = 666 if {'blackhole', '65535:666'}.intersection(tags) else tags
                    if path.get('stale') or not path.get('valid'):
                        value = 'stale or invalid'
                    yield slot, family, prefix, value

    def bird(self):
        commands = [(s + f, f'birdc -s /lab/bird.ctl show route protocol peer_rs{i} table {name} all')
                    for i, s in enumerate(CONTROLLERS, 1)
                    for f, name in zip(FAMILIES, ('flowtab4', 'flowtab6', 'master4', 'master6'), strict=True)]
        parts = _segments(self.script(_marker_script(commands)))
        for label, _ in commands:
            slot, family = label[0], label[1:]
            for block in re.split(r'(?m)(?=^\S)', parts[label]):
                if not block or block.startswith(('BIRD ', 'Table ')):
                    continue
                assert '[peer_rs' in block, block
                if family.startswith('fs'):
                    match = re.match(r'flow[46] \{ dst (\S+); \}', block)
                    assert match, block
                    prefix = match[1]
                    bits = re.search(r'(?m)bgp_ext_community:\s*\(generic, 0x80060000, (0x\w+)\)\s*$', block)
                    assert bits, block
                    value, = struct.unpack('!f', int(bits[1], 16).to_bytes(4, 'big'))
                else:
                    prefix = block.split()[0]
                    value = 666 if re.search(r'\(65535,\s*666\)', block) else block
                yield slot, family, prefix, 'stale' if 'stale' in block.lower() else value

    def gobgp(self):
        commands = [(f, f'gobgp global rib -a ipv{f[-1]}{suffix} -j')
                    for f, suffix in zip(FAMILIES, ('-flowspec', '-flowspec', '', ''), strict=True)]
        parts = _segments(self.script(_marker_script(commands)))
        for family in FAMILIES:
            for nlri, paths in json.loads(parts[family]).items():
                for path in paths:
                    slot = SLOTS[path['peer-address']]
                    attrs = {a['type']: a for a in path['attrs']}
                    if family.startswith('fs'):
                        dst, = path['nlri']['value']
                        assert dst['type'] == 1 and not dst.get('offset') and 25 not in attrs, path
                        prefix = dst['value']['prefix']
                        action, = attrs[16]['value']
                        value = action['rate']
                        assert action == {'type': 128, 'subtype': 6, 'as': 0, 'rate': value}, action
                    else:
                        prefix = nlri
                        tags = attrs[8]['communities']
                        value = 666 if 0xffff029a in tags else tags
                    yield slot, family, prefix, 'stale' if path.get('stale') else value
