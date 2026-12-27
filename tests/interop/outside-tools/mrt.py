"""MRT table dumps and recorded updates, verified with three real readers."""
import gzip, ipaddress, json, re, struct, subprocess, time
from pathlib import Path

import mrtparse
import wire

BGPDUMP, BGPKIT = "bgpdump", "bgpkit-parser"
DUMP_NAME = re.compile(r"rib\.\d{8}\.\d{6}\.\d{9}\.mrt\.gz")
def _net(text):
    try: return str(ipaddress.ip_network(text, strict=False))
    except ValueError: return None
def _run(argv):
    p = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60)
    assert p.returncode == 0, f"{Path(argv[0]).name}: {p.stderr[-300:]}"
    return p.stdout
class Reader:
    def __init__(self, lab):
        self.lab = lab
        self.mrt_dir = lab.root / "mrt"
        self._dumps = []
    def config(self):
        return (f'\n[mrt]\noutput_dir = {json.dumps(str(self.mrt_dir))}\ndump_interval = 3600\n'
                'compress = true\nfile_prefix = "rib"\nmax_files = 2\n')
    def start(self): pass
    def close(self): pass
    def _raw(self, path):
        opener = gzip.open if path.name.endswith(".gz") else open
        with opener(path, "rb") as fh: data = fh.read()
        out, pos = [], 0
        while pos < len(data):
            assert len(data) - pos >= 12, f"short MRT header at {pos}"
            ts, kind, sub, length = struct.unpack_from("!IHHI", data, pos)
            assert pos + 12 + length <= len(data), f"short MRT payload at {pos}"
            out.append((ts, kind, sub, data[pos + 12:pos + 12 + length]))
            pos += 12 + length
        return out
    def _trigger(self):
        before = time.time()
        path = Path(self.lab.cli("mrt-dump")["file_path"])
        after = time.time()
        self._dumps.append(path.name)
        return path, before, after
    def _bgpdump(self, path, updates=False):
        rows = []
        for line in _run([BGPDUMP, "-m", "-q", str(path)]).splitlines():
            if not line.strip(): continue
            f = line.split("|")
            if updates:
                assert f[0] in ("BGP4MP_ET", "BGP4MP_ET_AP"), f[0]
                rows.append(f)
            else:
                assert f[0] in ("TABLE_DUMP2", "TABLE_DUMP2_AP"), f[0]
                ap = f[0].endswith("_AP")
                rows.append((int(f[1]), _net(f[5]), int(f[6]) if ap else 0,
                             int(f[11]) if ap else int(f[10]), f[3], int(f[4])))
        return rows
    def _bgpkit(self, path):
        text = _run([BGPKIT, "-F", "json", "-L", "records", str(path)])
        return [json.loads(l) for l in text.splitlines() if l.strip()]
    def _views(self, path, raw, allow_generic=False):
        generic = sum(1 for r in raw if r[2] == 6)
        dump = self._bgpdump(path)
        rows = self._bgpkit(path)
        assert len(rows) == len(raw) - generic, f"bgpkit emitted {len(rows)}/{len(raw) - generic}"
        peers, routes, collector, view = [], [], None, None
        for row in rows:
            h, msg = row["common_header"], row["message"]["TableDumpV2Message"]
            assert h["entry_type"] == "TABLE_DUMP_V2" and h["microsecond_timestamp"] is None
            if "PeerIndexTable" in msg:
                pit = msg["PeerIndexTable"]
                collector, view = pit["collector_bgp_id"], pit["view_name"]
                peers = [(e["peer_ip"], int(e["peer_asn"]), e["peer_bgp_id"])
                         for _, e in sorted((pit["id_peer_map"] or {}).items(), key=lambda kv: int(kv[0]))]
                continue
            assert "RibAfi" in msg, list(msg)
            ra, ap = msg["RibAfi"], h["entry_subtype"] in (8, 10)
            pfx = _net(ra["prefix"])
            assert pfx is not None
            for ent in ra["rib_entries"]:
                assert (ent["path_id"] is not None) == ap
                attrs = [a["value"] for a in ent["attributes"]]
                med = next((int(v["MultiExitDiscriminator"]) for v in attrs if "MultiExitDiscriminator" in v), 0)
                assert any("NextHop" in v or "MpReachNlri" in v for v in attrs), f"bgpkit {pfx} no next hop"
                peer = peers[ent["peer_index"]]
                routes.append((pfx, int(ent["path_id"]) if ap else 0, med, peer[0], peer[1]))
        kit = {"collector": collector, "view": view, "peers": peers, "routes": routes}
        peers, routes, collector, view, seen, bad_generic = [], [], None, None, 0, 0
        for rec in mrtparse.Reader(str(path)):
            seen += 1
            d = rec.data
            sub = next(iter(d["subtype"])) if "subtype" in d else None
            if rec.err:
                assert allow_generic and sub == 6, f"mrtparse {sub}: {rec.err_msg}"
                bad_generic += 1
                continue
            assert d["type"] == {13: "TABLE_DUMP_V2"}, d.get("type")
            if sub == 1:
                collector, view = d["collector_bgp_id"], d["view_name"]
                peers = [(e["peer_ip"], int(e["peer_as"]), e["peer_bgp_id"]) for e in d["peer_entries"]]
            elif sub == 6:
                assert allow_generic, "unexpected RIB_GENERIC"
            else:
                assert sub in (2, 4, 8, 10), sub
                pfx, ap = _net(f"{d['prefix']}/{d['length']}"), sub in (8, 10)
                assert pfx is not None
                for ent in d["rib_entries"]:
                    assert (not ap) or "path_id" in ent
                    attrs = [(next(iter(a["type"])), a["value"]) for a in ent["path_attributes"]]
                    med = next((int(v) for c, v in attrs if c == 4), 0)
                    assert any(c in (3, 14) for c, _ in attrs), f"mrtparse {pfx} no next hop"
                    peer = peers[ent["peer_index"]]
                    routes.append((pfx, int(ent.get("path_id", 0)) if ap else 0, med, peer[0], peer[1]))
        assert seen == len(raw), f"mrtparse read {seen}/{len(raw)} records"
        mrt = {"collector": collector, "view": view, "peers": peers, "routes": routes,
               "generic_errors": bad_generic}
        return dump, kit, mrt
    def _check_dump(self, path, state, before, after):
        raw = self._raw(path)
        assert raw and all(r[1] == 13 for r in raw) and raw[0][2] == 1, "not TABLE_DUMP_V2"
        ts = raw[0][0]
        assert all(r[0] == ts for r in raw) and int(before) - 1 <= ts <= int(after) + 1, "dump timestamp"
        rib = raw[1:]
        assert all(r[2] in (2, 4, 8, 10) for r in rib), f"unexpected subtypes {[r[2] for r in rib]}"
        assert [int.from_bytes(r[3][:4], "big") for r in rib] == list(range(len(rib))), "RIB sequence"
        routes = state.accepted
        assert len(rib) == len({p for p, _ in routes}), "RIB record count"
        exp = sorted((p, pid, med, str(self.lab.peers["a"]), int(self.lab.asn("a")))
                     for (p, pid), med in routes.items())
        peers = []
        for name in state.up:
            ip, asn = str(self.lab.peers[name]), int(self.lab.asn(name))
            peers.append((ip, asn, '10.254.0.3' if name == 'b' else ip))
        dump, kit, mrt = self._views(path, raw)
        plain = [row[1:] for row in dump]
        assert all(r[0] == ts for r in dump)
        for name, v in (("bgpkit", kit), ("mrtparse", mrt)):
            assert v["collector"] == "10.254.0.1" and v["view"] == "", (name, v["collector"], v["view"])
            assert sorted(v["peers"]) == sorted(peers), (name, v['peers'], peers)
        for name, rows in [('bgpdump', plain), ('bgpkit', kit['routes']), ('mrtparse', mrt['routes'])]:
            rows.sort()
            self.compare(name, rows, exp)
            if self.lab.reverse:
                self.lab.reject(name, self.compare, name, rows, exp[1:])

    @staticmethod
    def compare(name, rows, expected):
        assert rows == expected, (name, rows[:5], expected[:5])

    def reverse(self, wrong):
        self.lab.reject('dump', self.check, wrong)

    def _check_rotation(self, dump):
        names = sorted(p.name for p in self.mrt_dir.iterdir())
        assert all(DUMP_NAME.fullmatch(n) for n in names), f"unexpected MRT files {names}"
        assert names == sorted(self._dumps)[-min(len(self._dumps), 2):], "MRT rotation"
        assert dump.name in names
    def _write_updates(self, frames, state):
        assert all(isinstance(f, bytes) and len(f) >= 19 and f[:16] == b"\xff" * 16 for f in frames)
        a_ip, a_asn = str(self.lab.peers["a"]), int(self.lab.asn("a"))
        local_ip, local_asn = str(self.lab.host), 65000
        aa, la = ipaddress.ip_address(a_ip), ipaddress.ip_address(local_ip)
        assert aa.version == la.version
        sub, records, times = (9 if state.add else 4), [], []
        for frame in frames:
            ns = time.time_ns()
            sec, usec = ns // 1_000_000_000, ns % 1_000_000_000 // 1000
            body = (struct.pack("!I", usec) + struct.pack("!IIH", a_asn, local_asn, 0)
                    + struct.pack("!H", 1 if aa.version == 4 else 2) + aa.packed + la.packed + frame)
            records.append(struct.pack("!IHHI", sec, 17, sub, len(body)) + body)
            times.append((sec, usec))
        path = self.lab.root / "updates.mrt"
        path.write_bytes(b"".join(records))
        return path, times, sub, a_ip, a_asn, local_ip, local_asn
    @staticmethod
    def _kit_ops(upd):
        item = lambda x: (x, 0) if isinstance(x, str) else (x["prefix"], int(x["path_id"]))
        ops = [(op, _net(item(x)[0]), item(x)[1]) for op, key in (("A", "announced_prefixes"), ("W", "withdrawn_prefixes")) for x in upd[key]]
        for a in upd["attributes"]:
            v = a["value"]
            for key, op in (("MpReachNlri", "A"), ("MpUnreachNlri", "W")):
                ops += [(op, _net(item(x)[0]), item(x)[1]) for x in (v.get(key) or {}).get("prefixes") or []]
        return ops
    def _check_updates(self, data, frames, add):
        path, times, sub, a_ip, a_asn, local_ip, local_asn = data
        raw = self._raw(path)
        assert len(raw) == len(frames), (len(raw), len(frames))
        for (ts, kind, ksub, payload), (sec, usec) in zip(raw, times):
            assert (kind, ksub, ts, int.from_bytes(payload[:4], "big")) == (17, sub, sec, usec)
        rows = self._bgpkit(path)
        assert len(rows) == len(frames)
        kit_ops = []
        for row, (sec, usec) in zip(rows, times):
            h = row["common_header"]
            assert (h["entry_type"], h["entry_subtype"], h["timestamp"], h["microsecond_timestamp"]) == (
                "BGP4MP_ET", sub, sec, usec)
            b = row["message"]["Bgp4Mp"]["Message"]
            assert b["msg_type"] == ("MessageAs4Addpath" if sub == 9 else "MessageAs4")
            assert (b["peer_ip"], b["peer_asn"], b["local_ip"], b["local_asn"]) == (
                a_ip, a_asn, local_ip, local_asn)
            kit_ops += [(sec, usec, *op) for op in self._kit_ops(b["bgp_message"]["Update"])]
        dump_ops = []
        for f in self._bgpdump(path, updates=True):
            assert f[0] == ("BGP4MP_ET_AP" if sub == 9 else "BGP4MP_ET")
            sec, usec = f[1].split(".")
            assert (f[3], int(f[4])) == (a_ip, a_asn)
            assert f[2] in ("A", "W")
            dump_ops.append((int(sec), int(usec), f[2], _net(f[5]), int(f[6]) if sub == 9 else 0))
        # Each operation carries the time of its own frame.
        expected = [(*when, 'W' if attrs is None else 'A', prefix, pid)
                    for when, frame in zip(times, frames) for _, prefix, pid, attrs in wire.parse_update(frame[19:], add)]
        assert sorted(dump_ops) == sorted(kit_ops) == sorted(expected), (dump_ops, kit_ops, expected)
        ops = []
        for rec, (sec, usec) in zip(mrtparse.Reader(str(path)), times, strict=True):
            assert rec.err is None, rec.err_msg
            d = rec.data
            assert d["type"] == {17: "BGP4MP_ET"} and next(iter(d["subtype"])) == sub
            assert next(iter(d["timestamp"])) == sec and d["microsecond_timestamp"] == usec
            assert (int(d["peer_as"]), d["peer_ip"], int(d["local_as"]), d["local_ip"]) == (
                a_asn, a_ip, local_asn, local_ip)
            msg = d["bgp_message"]
            assert msg["type"] == {2: "UPDATE"}
            for part in [msg] + [a['value'] for a in msg['path_attributes'] if 14 in a['type'] or 15 in a['type']]:
                for op, key in [('A', 'nlri'), ('W', 'withdrawn_routes')]:
                    ops.extend((sec, usec, op, f"{r['prefix']}/{r['length']}", r.get('path_id', 0)) for r in part.get(key, []))
        assert sorted(ops) == sorted(expected), (ops, expected)
    def check(self, state):
        path, before, after = self._trigger()
        self._check_dump(path, state, before, after)
        self._check_rotation(path)
        if state.frames:
            self._check_updates(self._write_updates(state.frames, state), state.frames, state.add)

    def during_change(self, key, med):
        # One prefix can be observed on either side of its replacement.
        state = self.lab.state
        before = time.time()
        with subprocess.Popen([*self.lab.command, '-j', 'mrt-dump'], stdout=subprocess.PIPE) as dump:
            try:
                self.lab.send([key], med)
                output, _ = dump.communicate(timeout=15)
            finally:
                dump.kill()  # only reaches a dump that still runs; leaving the block reaps it
            assert dump.returncode == 0
        path = Path(json.loads(output)['file_path'])
        self._dumps.append(path.name)
        matching = [m for _, p, i, m, *_ in self._bgpdump(path) if (p, i) == key]
        assert matching in ([state.accepted[key]], [med]), matching
        state.accepted[key] = matching[0]
        self._check_dump(path, state, before, time.time())
        self._check_rotation(path)

    def archive(self, sends):
        path, _, _ = self._trigger()
        raw = self._raw(path)
        assert [r[1:3] for r in raw] == [(13, 1)] + [(13, 6)] * 5
        # None of the pinned readers emits EVPN rows. Check the actual
        # speaker NLRI, sole entry, and RFC 6396 §4.3.4 reduced MP_REACH.
        dump, kit, mrt = self._views(path, raw, allow_generic=True)
        assert not dump and not kit["routes"] and not mrt["routes"] and mrt["generic_errors"] == 5
        assert kit["peers"] == mrt["peers"]
        source = kit["peers"].index(('127.77.0.5', 65000, '127.77.0.5'))
        expected = {wire._evpn(k): wire.update(f, [(k, 0)], [], a) for f, k, a in sends if f == 'evpn'}
        for seq, (ts, _, _, body) in enumerate(raw[1:]):
            assert struct.unpack_from('!IHB', body) == (seq, 25, 70)
            end = 9 + body[8]
            frame = expected.pop(body[7:end])
            count, peer, epoch, size = struct.unpack_from('!HHIH', body, end)
            assert (count, peer, size) == (1, source, len(body) - end - 10) and 0 < epoch <= ts
            # Speaker puts short MP_REACH first after the 23-byte UPDATE header.
            assert frame[23:25] == b'\x80\x0e'
            assert body[end+10:] == frame[26+frame[25]:] + b'\x80\x0e\x05' + frame[29:34]
