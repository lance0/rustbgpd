"""RFC 6396 TABLE_DUMP_V2 and RFC 8050 Add-Path records, independent of the writer."""
import gzip
from ipaddress import ip_address, ip_network
import json
from struct import pack
import subprocess
import time

import rustbgpd_pb2 as pb
import rustbgpd_pb2_grpc as rpc
from layout import asn, ip
from tables import difference, indexed
import wire


def attributes(raw):
    # RFC 6396 §4.3.4 omits AFI, SAFI, reserved and NLRI in MP_REACH.
    reader = wire._Reader(raw)
    ordinary = bytearray()
    hop = None
    while reader:
        start = reader.pos
        flags, code = reader.num(), reader.num()
        value = reader.block(2 if flags & 0x10 else 1)
        if code == 14:
            assert hop is None and value[0] == len(value) - 1
            hop = str(ip_address(value[1:]))
        else:
            ordinary.extend(raw[start:reader.pos])
    attrs, mp = wire._read_attrs(wire._Reader(bytes(ordinary)))
    assert not mp
    if hop:
        assert 'nh' not in attrs
        attrs['nh'] = hop
    return attrs


def snapshot(path, s):
    known = {ip(i): asn(i) for i in s.peers}
    peers, routes = [], {}
    with gzip.open(path, 'rb') as stream:
        data = wire._Reader(stream.read())
    while data:
        data.take(4)  # timestamp
        assert data.num(2) == 13
        subtype = data.num(2)
        record = wire._Reader(data.block(4))
        if subtype == 1:
            assert not peers
            record.take(4)  # collector ID
            record.block(2)  # view name
            for _ in range(record.num(2)):
                flags = record.num()
                rid = str(ip_address(record.take(4)))
                addr = str(ip_address(record.take(16 if flags & 1 else 4)))
                number = record.num(4 if flags & 2 else 2)
                assert addr not in peers and (rid, number) == (addr, known[addr]), (addr, rid, number)
                peers.append(addr)
        else:
            assert peers and subtype in (2, 4, 8, 10), subtype
            family, width = ('v4', 4) if subtype in (2, 8) else ('v6', 16)
            record.take(4)  # sequence number
            mask = record.num()
            prefix = str(ip_network((record.take((mask + 7) // 8).ljust(width, b'\0'), mask)))
            ids = set()
            for _ in range(record.num(2)):
                source = peers[record.num(2)]
                record.take(4)  # originated time
                pid = record.num(4) if subtype >= 8 else 0
                ids.add(pid)
                k = source, family, prefix, pid
                assert k not in routes, ('duplicate MRT row', k)
                routes[k] = attributes(record.block(2))
            assert bool(any(ids)) == (subtype >= 8), (prefix, ids, subtype)
        assert not record, 'trailing MRT data'
    assert peers
    return routes


class Mrt:
    def __init__(self, s):
        self.dump = rpc.ControlServiceStub(s.channel).TriggerMrtDump

    def check(self, lab, best, received):
        path = self.dump(pb.TriggerMrtDumpRequest(), timeout=10).file_path
        diff = difference('MRT', indexed(received), snapshot(path, lab.s))
        assert not diff, diff
        return True

    def check_updates(self, lab):
        # BGP4MP is input only. Replay the actual Add-Path speaker; unlike
        # the RS clients it is unaffected by the offline check's lack of RTR.
        s = lab.s
        path = s.root / 'updates.mrt'
        header = pack('!IIHH4s4s', asn(5), 65000, 0, 1, ip_address(ip(5)).packed, ip_address(s.host).packed)
        with path.open('wb') as out:
            for frame in lab.frames:
                out.write(pack('!IHHI', int(time.time()), 16, 9, len(header) + len(frame)))
                out.write(header + frame)
        data = subprocess.check_output([lab.args.daemon, '--check-mrt', path, '--json', lab.path], timeout=10)
        report = json.loads(data)
        assert report['records'] == len(lab.frames) and not report['unmatched_peers'], report
        peer = next(n for n in report['neighbors'] if n['address'] == ip(5))
        assert peer['status'] == 'partial' and all(
            any(name in note for note in peer['notes']) for name in ('RPKI', 'ASPA')), peer
        assert peer['updates'] == sum(f[18] == 2 for f in lab.frames), peer
        assert (peer['accepted'], peer['rejected']) == (len(s.sent[5]), 0), peer
