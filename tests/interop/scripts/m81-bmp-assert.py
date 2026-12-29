#!/usr/bin/env python3
"""M81 byte-level BMP assertions over the raw-sink JSONL captures.

Each subcommand checks one wire property of the BMPv4 TLV framing
(draft-ietf-grow-bmp-tlv-21) against the raw bytes
recorded by bmp-raw-sink.py, and exits 0 (pass) / 1 (fail) with a
one-line diagnostic. The v3 stream (port 11019) serves as the
byte-reference for the "v4 differs only in framing" comparisons.

These are offset-level checks against the drafts' wire figures — the
independent dissector oracle for the same bytes is tshark 4.4 (driven
from the test script); the semantic v3 oracles are pmacct and gobmp.
"""

import json
import sys

V3_FILE = "/tmp/bmp-raw-11019.jsonl"
V4_FILE = "/tmp/bmp-raw-11020.jsonl"

PER_PEER_LEN = 42
RM, STATS, PEER_DOWN, PEER_UP, INIT, TERM = 0, 1, 2, 3, 4, 5

TLV_BGP_MESSAGE = 4   # tlv-21 §5.2
STATS_TLV_STATS = 1   # tlv-21 §5.4


def load(path):
    msgs = []
    try:
        with open(path) as f:
            for line in f:
                # Only the live sink files can end mid-write.
                if path in (V3_FILE, V4_FILE) and not line.endswith("\n"):
                    break
                m = json.loads(line)
                m["raw"] = bytes.fromhex(m["hex"])
                msgs.append(m)
    except FileNotFoundError:
        pass
    return msgs


def u16(b, o):
    return (b[o] << 8) | b[o + 1]


def u32(b, o):
    return (b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]


def peer_hdr(m):
    """(peer_type, flags, peer_ip_str) from the per-peer header."""
    b = m["raw"]
    ptype, flags = b[6], b[7]
    addr = b[16:32]
    if flags & 0x80:  # V flag: IPv6 address
        ip = ":".join(f"{u16(addr, i):x}" for i in range(0, 16, 2))
    else:
        ip = ".".join(str(x) for x in addr[12:16])
    return ptype, flags, ip


def walk_rm_tlvs(m):
    """[(type, index, value_bytes)] for a v4 RM message. Raises on
    malformed framing (walk must consume the message exactly)."""
    b = m["raw"]
    off = 6 + PER_PEER_LEN
    tlvs = []
    while off < len(b):
        t, ln = u16(b, off), u16(b, off + 2)
        idx = u16(b, off + 4)
        val = b[off + 6 : off + 6 + ln]
        if len(val) != ln:
            raise ValueError(f"truncated TLV type {t} at offset {off}")
        tlvs.append((t, idx, val))
        off += 6 + ln
    if off != len(b):
        raise ValueError(f"TLV walk overran message by {off - len(b)}")
    return tlvs


def rm_pdu(m):
    """The BGP UPDATE PDU bytes of an RM message (either version)."""
    if m["version"] == 4:
        for t, _idx, val in walk_rm_tlvs(m):
            if t == TLV_BGP_MESSAGE:
                return val
        raise ValueError("v4 RM without BGP Message TLV 4")
    return m["raw"][6 + PER_PEER_LEN :]


def pdu_kind(pdu):
    """'announce' | 'withdraw' | 'eor' for a BGP UPDATE PDU."""
    wlen = u16(pdu, 19)
    palen = u16(pdu, 21 + wlen)
    if wlen == 0 and palen == 0:
        return "eor"
    if wlen > 0:
        return "withdraw"
    # Walk path attributes for MP_REACH(14) / MP_UNREACH(15).
    off, end = 23 + wlen, 23 + wlen + palen
    kinds = set()
    while off < end:
        flags, atype = pdu[off], pdu[off + 1]
        if flags & 0x10:
            alen, off2 = u16(pdu, off + 2), off + 4
        else:
            alen, off2 = pdu[off + 2], off + 3
        if atype == 15:
            kinds.add("eor" if alen <= 3 else "withdraw")
        if atype == 14:
            kinds.add("announce")
        off = off2 + alen
    if "announce" in kinds:
        return "announce"
    if "withdraw" in kinds:
        return "withdraw"
    if "eor" in kinds:
        return "eor"
    return "announce" if len(pdu) > end else "eor"


def fail(msg):
    print(f"FAIL: {msg}")
    sys.exit(1)


def ok(msg):
    print(f"OK: {msg}")
    sys.exit(0)


# ── subcommands ──────────────────────────────────────────────────────


def cmd_versions(port, expect):
    msgs = load(f"/tmp/bmp-raw-{port}.jsonl")
    if not msgs:
        fail(f"no messages on :{port}")
    bad = [m for m in msgs if m["version"] != int(expect)]
    if bad:
        fail(f":{port} has {len(bad)} messages with version != {expect}")
    types = {m["type"] for m in msgs}
    need = {RM, PEER_UP, INIT}
    if not need <= types:
        fail(f":{port} missing message types {need - types}")
    ok(f"all {len(msgs)} messages on :{port} carry version {expect} "
       f"(types seen: {sorted(types)})")


def _only_version_differs(a, b):
    return (
        len(a) == len(b)
        and a[0] == 3
        and b[0] == 4
        and a[1:] == b[1:]
    )


def cmd_init_equal():
    v3 = [m for m in load(V3_FILE) if m["type"] == INIT]
    v4 = [m for m in load(V4_FILE) if m["type"] == INIT]
    if not v3 or not v4:
        fail("missing Initiation on a sink port")
    if not _only_version_differs(v3[0]["raw"], v4[0]["raw"]):
        fail("v4 Initiation is not byte-identical-except-version to v3")
    ok(f"Initiation v3/v4 byte-identical except version byte "
       f"({len(v3[0]['raw'])} bytes)")


def cmd_peerup_equal(peer_ip):
    v3 = [m for m in load(V3_FILE) if m["type"] == PEER_UP and peer_hdr(m)[2] == peer_ip]
    v4 = [m for m in load(V4_FILE) if m["type"] == PEER_UP and peer_hdr(m)[2] == peer_ip]
    if not v3 or not v4:
        fail(f"missing PeerUp for {peer_ip} on a sink port")
    a, b = v3[0]["raw"], v4[0]["raw"]
    if not _only_version_differs(a, b):
        fail(f"v4 PeerUp for {peer_ip} not byte-identical-except-version "
             f"(v3 {len(a)}B vs v4 {len(b)}B)")
    ok(f"PeerUp for {peer_ip} v3/v4 byte-identical except version byte")


def cmd_rm_bgp_tlv():
    msgs = [m for m in load(V4_FILE) if m["type"] == RM]
    if not msgs:
        fail("no v4 RM messages")
    for m in msgs:
        tlvs = walk_rm_tlvs(m)  # raises if the walk doesn't consume exactly
        bgp = [(i, t) for i, (t, _x, _v) in enumerate(tlvs) if t == TLV_BGP_MESSAGE]
        if len(bgp) != 1:
            fail(f"RM seq {m['seq']} conn {m['conn']}: {len(bgp)} BGP Message TLVs")
        t, idx, val = tlvs[bgp[0][0]]
        if idx != 0:
            fail(f"RM seq {m['seq']}: BGP Message TLV index {idx} != 0")
        pdu_len = u16(val, 16)
        if pdu_len != len(val):
            fail(f"RM seq {m['seq']}: TLV length {len(val)} != BGP PDU "
                 f"length field {pdu_len} (length must exclude the index)")
    ok(f"all {len(msgs)} v4 RM messages: exact TLV walk, single BGP Message "
       f"TLV type 4 index 0, TLV length == PDU length (excludes index)")


def cmd_rm_pdu_equality():
    def pdus(msgs, want):
        out = []
        for m in msgs:
            if m["type"] != RM:
                continue
            ptype, flags, _ip = peer_hdr(m)
            cat = "locrib" if ptype == 3 else ("ribout" if flags & 0x10 else "ribin")
            if cat == want:
                out.append(rm_pdu(m).hex())
        return sorted(set(out))

    v3, v4 = load(V3_FILE), load(V4_FILE)
    for cat in ("ribin", "ribout", "locrib"):
        a, b = pdus(v3, cat), pdus(v4, cat)
        if not a or not b:
            fail(f"{cat}: no RM PDUs in v3={len(a)} v4={len(b)}; byte equality "
                 "over an empty category proves nothing")
        if a != b:
            only3 = set(a) - set(b)
            only4 = set(b) - set(a)
            fail(f"{cat}: PDU sets differ between v3 and v4 streams "
                 f"(v3-only {len(only3)}, v4-only {len(only4)})")
    ok("rib-in / rib-out / loc-rib RM PDU sets are present and byte-equal "
       "across the v3 stream and the v4 BGP Message TLVs")


def cmd_stats_v4_wrap():
    v4 = [m for m in load(V4_FILE) if m["type"] == STATS]
    v3 = [m for m in load(V3_FILE) if m["type"] == STATS]
    if not v4 or not v3:
        fail(f"missing stats reports (v3 {len(v3)}, v4 {len(v4)})")
    v3_bodies = {m["raw"][6 + PER_PEER_LEN :] for m in v3}
    for m in v4:
        b = m["raw"]
        off = 6 + PER_PEER_LEN
        t, ln = u16(b, off), u16(b, off + 2)
        if t != STATS_TLV_STATS:
            fail(f"v4 stats seq {m['seq']}: first TLV type {t} != 1")
        val = b[off + 4 :]
        if len(val) != ln:
            fail(f"v4 stats seq {m['seq']}: Stats TLV length {ln} != "
                 f"remaining {len(val)}")
        if val not in v3_bodies:
            fail(f"v4 stats seq {m['seq']}: unwrapped Stats TLV value not "
                 f"found among v3 stats bodies")
    ok(f"all {len(v4)} v4 Stats Reports wrap Stats Count + data in Stats "
       f"TLV code 1; unwrapped values byte-match v3 stats bodies")


def _stat_types(body):
    """Stat type codes in an RFC 7854 stats body (count + TLVs)."""
    return [stat_type for stat_type, _payload in _stats(body)]


def _stats(body):
    """(type, payload) entries in an RFC 7854 stats body."""
    if len(body) < 4:
        fail(f"truncated stats count: need 4 bytes, have {len(body)}")
    count = u32(body, 0)
    off, entries = 4, []
    for index in range(count):
        if off + 4 > len(body):
            fail(f"truncated stats entry {index} header at offset {off}: "
                 f"need 4 bytes, have {len(body) - off}")
        t, ln = u16(body, off), u16(body, off + 2)
        value_start, value_end = off + 4, off + 4 + ln
        if value_end > len(body):
            fail(f"truncated stats entry {index} type {t} value at offset "
                 f"{value_start}: need {ln} bytes, have {len(body) - value_start}")
        payload = body[value_start:value_end]
        entries.append((t, payload))
        off = value_end
    if off != len(body):
        fail(f"stats body has {len(body) - off} trailing bytes")
    return entries


def cmd_stats_locrib_counts():
    msgs = [m for m in load(V3_FILE) if m["type"] == STATS]
    loc = [m for m in msgs if peer_hdr(m)[0] == 3]
    peer = [m for m in msgs if peer_hdr(m)[0] == 0]
    if not loc:
        fail("no stats report for the Loc-RIB instance peer (type 3)")
    types = _stat_types(loc[-1]["raw"][6 + PER_PEER_LEN :])
    if 8 not in types or 10 not in types:
        fail(f"loc-rib stats types {types} missing 8 and/or 10")
    if not peer:
        fail("no stats report for a regular peer")
    ptypes = _stat_types(peer[-1]["raw"][6 + PER_PEER_LEN :])
    for required in (19, 21, 22, 23):
        if required not in ptypes:
            fail(f"peer stats types {ptypes} missing RFC 9972 type {required}")
    if 20 in ptypes:
        fail(f"peer stats types {ptypes} carry type 20 despite negotiated VPNv4")
    legacy_end = max((i for i, t in enumerate(ptypes) if t in (15, 17)), default=-1)
    rfc_start = min(i for i, t in enumerate(ptypes) if t >= 18)
    if legacy_end >= rfc_start:
        fail(f"peer stats types {ptypes}: RFC 9972 block precedes legacy block")
    rfc_types = ptypes[rfc_start:]
    if rfc_types != sorted(rfc_types):
        fail(f"peer RFC 9972 stats block is not sorted by type: {rfc_types}")
    if (ptypes.count(19) != 2 or ptypes.count(20) != 0 or ptypes.count(21) != 2
            or ptypes.count(22) != 2 or ptypes.count(23) != 2):
        fail(f"peer stats types {ptypes}: expected no global type 20 and two family gauges")
    entries = _stats(peer[-1]["raw"][6 + PER_PEER_LEN :])
    family_19 = [payload for stat_type, payload in entries if stat_type == 19]
    family_21 = [payload for stat_type, payload in entries if stat_type == 21]
    family_22 = [payload for stat_type, payload in entries if stat_type == 22]
    family_23 = [payload for stat_type, payload in entries if stat_type == 23]
    for stat_type, rows in ((19, family_19), (21, family_21), (22, family_22),
                            (23, family_23)):
        if any(len(row) != 11 for row in rows):
            fail(f"RFC 9972 type {stat_type} rows do not all have length 11")
        families = [(u16(row, 0), row[2]) for row in rows]
        if families != [(1, 1), (2, 1)]:
            fail(f"RFC 9972 type {stat_type} families {families} != v4/v6 unicast")
    if family_21 != family_23:
        fail("RFC 9972 accepted-route type 21/23 family payloads differ")
    _assert_pre_policy_rows(entries)
    ok(f"stats: loc-rib peer carries types 8+10 ({types}); regular peer "
       f"carries exact pre-policy type 19 and family gauges 21/23 without "
       f"global 7/18/20 (VPNv4 negotiated) ({ptypes})")


def _assert_pre_policy_rows(entries):
    """Type 19 rows equal type 21 plus type 22 per family, with no 7/18.

    Both PEs negotiate VPNv4, which has no exact global pre-policy or
    post-policy count, so global types 7/18 and 20 must be absent. The
    topology has no loop, OTC, or next-hop-ownership rejections, so the exact
    pre-policy count is accepted (21) plus policy-rejected (22).
    """
    types = [stat_type for stat_type, _payload in entries]
    for omitted in (7, 18):
        if omitted in types:
            fail(f"stats types {types} carry global pre-policy type {omitted} "
                 "despite a negotiated VPNv4 family")
    if 20 in types:
        fail(f"stats types {types} carry global post-policy type 20 "
             "despite a negotiated VPNv4 family")
    rows = {
        stat_type: {(u16(p, 0), p[2]): int.from_bytes(p[3:], "big")
                    for t, p in entries if t == stat_type and len(p) == 11}
        for stat_type in (19, 21, 22)
    }
    if list(rows[19]) != [(1, 1), (2, 1)]:
        fail(f"RFC 9972 type 19 families {list(rows[19])} != v4/v6 unicast")
    for family, pre in rows[19].items():
        expected = rows[21].get(family, 0) + rows[22].get(family, 0)
        if pre != expected:
            fail(f"RFC 9972 type 19 family {family} value {pre} != "
                 f"type 21 + type 22 = {expected}")


def _stats_bodies_for_peer(peer_ip):
    def v3_body(m):
        return m["raw"][6 + PER_PEER_LEN :]

    def v4_body(m):
        b = m["raw"]
        off = 6 + PER_PEER_LEN
        if u16(b, off) != STATS_TLV_STATS:
            return None
        length = u16(b, off + 2)
        value = b[off + 4 :]
        return value if len(value) == length else None

    v3 = [
        v3_body(m)
        for m in load(V3_FILE)
        if m["type"] == STATS and peer_hdr(m)[2] == peer_ip
    ]
    v4 = [
        body
        for m in load(V4_FILE)
        if m["type"] == STATS and peer_hdr(m)[2] == peer_ip
        if (body := v4_body(m)) is not None
    ]
    return v3, v4


def cmd_stats_policy_reject_counts(peer_ip):
    def exact_type22(body):
        rows = [payload for stat_type, payload in _stats(body) if stat_type == 22]
        if len(rows) != 2 or any(len(row) != 11 for row in rows):
            return False
        decoded = [
            (u16(row, 0), row[2], int.from_bytes(row[3:], "big"))
            for row in rows
        ]
        return decoded == [(1, 1, 1), (2, 1, 1)] and len(set(decoded)) == 2

    v3, v4 = _stats_bodies_for_peer(peer_ip)
    exact_v3 = [body for body in v3 if exact_type22(body)]
    exact_v4 = [body for body in v4 if exact_type22(body)]
    if not exact_v3 or not exact_v4:
        fail(f"peer {peer_ip}: no v3/v4 Stats pair with exact type-22 "
             "IPv4/IPv6-unicast value-1 rows")
    if not set(exact_v3).intersection(exact_v4):
        fail(f"peer {peer_ip}: exact type-22 Stats bodies differ across v3/v4")
    for body in exact_v3:
        _assert_pre_policy_rows(_stats(body))
    ok(f"peer {peer_ip}: exactly two unique type-22 length-11 rows "
       "[(1,1,1), (2,1,1)] with byte-equal v3/v4 Stats body; pre-policy "
       "type 19 = type 21 + type 22 per family, no 7/18/20")


def cmd_stats_rpki_counts(peer_ip):
    def exact_rpki_rows(body):
        expected = {
            35: [(1, 1, 1), (2, 1, 1)],
            36: [(1, 1, 1), (2, 1, 1)],
            37: [(1, 1, 1), (2, 1, 1)],
        }
        for stat_type, want in expected.items():
            rows = [payload for candidate, payload in _stats(body)
                    if candidate == stat_type]
            if len(rows) != 2 or any(len(row) != 11 for row in rows):
                return False
            decoded = [
                (u16(row, 0), row[2], int.from_bytes(row[3:], "big"))
                for row in rows
            ]
            if decoded != want or len(set(decoded)) != 2:
                return False
        return True

    v3, v4 = _stats_bodies_for_peer(peer_ip)
    exact_v3 = [body for body in v3 if exact_rpki_rows(body)]
    exact_v4 = [body for body in v4 if exact_rpki_rows(body)]
    if not exact_v3 or not exact_v4:
        fail(f"peer {peer_ip}: no v3/v4 Stats pair with exact type-35/36/37 "
             "IPv4/IPv6-unicast value-1 rows")
    if not set(exact_v3).intersection(exact_v4):
        fail(f"peer {peer_ip}: exact RPKI Stats bodies differ across v3/v4")
    ok(f"peer {peer_ip}: types 35/36/37 each carry exactly two unique "
       "length-11 rows [(1,1,1), (2,1,1)] with byte-equal v3/v4 Stats body")


def cmd_no_path_marking():
    msgs = [m for m in load(V4_FILE) if m["type"] == RM]
    checked = 0
    for m in msgs:
        tlv_types = [t for t, _i, _v in walk_rm_tlvs(m)]
        if tlv_types != [TLV_BGP_MESSAGE]:
            fail(f"RM seq {m['seq']}: TLVs {tlv_types} != [4]; type 5 is "
                 "reserved for Sequence Number in draft-21")
        checked += 1
    if checked == 0:
        fail("no RM messages on the v4 stream")
    ok(f"all {checked} v4 RM messages carry only BGP Message TLV type 4; "
       "no ambiguous type-5 Path Marking is emitted")


def cmd_dump(conn_arg):
    """Post-reconnect loc-rib dump on the v4 port: PeerUp, then
    unmarked announces closed by exactly 4 End-of-RIB RMs
    (ipv4u/ipv6u/vpnv4/vpnv6)."""
    conn = int(conn_arg)
    msgs = [m for m in load(V4_FILE) if m["conn"] == conn]
    if not msgs:
        fail(f"no messages on v4 conn {conn}")
    if not any(m["type"] == PEER_UP and peer_hdr(m)[0] == 3 for m in msgs):
        fail(f"v4 conn {conn}: no loc-rib PeerUp in the reconnect dump")
    eor = 0
    dump_ann = 0
    for m in msgs:
        if m["type"] != RM or peer_hdr(m)[0] != 3:
            continue
        if eor >= 4:
            break  # live phase after the dump closed
        kind = pdu_kind(rm_pdu(m))
        if kind == "eor":
            eor += 1
            continue
        if kind != "announce":
            fail(f"v4 conn {conn} dump: unexpected {kind} before EoR #4")
        dump_ann += 1
        if [t for t, _i, _v in walk_rm_tlvs(m)] != [TLV_BGP_MESSAGE]:
            fail(f"v4 conn {conn} dump announce seq {m['seq']}: "
                 "unexpected optional TLV")
    if eor != 4:
        fail(f"v4 conn {conn} dump: {eor} End-of-RIB markers (want 4)")
    if dump_ann == 0:
        fail(f"v4 conn {conn} dump: no announces before EoR")
    ok(f"v4 conn {conn} reconnect dump: loc-rib PeerUp, {dump_ann} "
       f"unmarked announces, exactly 4 EoRs")


def cmd_term(port):
    msgs = load(f"/tmp/bmp-raw-{port}.jsonl")
    if not msgs or msgs[-1]["type"] != TERM:
        fail(f":{port} last message type is not Termination "
             f"({msgs[-1]['type'] if msgs else 'none'})")
    ok(f":{port} stream closed with a Termination message")


def cmd_locrib_peerdown_reason6(port):
    msgs = load(f"/tmp/bmp-raw-{port}.jsonl")
    for m in msgs:
        if m["type"] == PEER_DOWN and peer_hdr(m)[0] == 3:
            reason = m["raw"][6 + PER_PEER_LEN]
            if reason == 6:
                ok(f":{port} loc-rib instance PeerDown carries reason 6")
            fail(f":{port} loc-rib PeerDown reason {reason} != 6")
    fail(f":{port} no PeerDown for the loc-rib instance peer")


def main():
    cmds = {
        "versions": cmd_versions,
        "init_equal": cmd_init_equal,
        "peerup_equal": cmd_peerup_equal,
        "rm_bgp_tlv": cmd_rm_bgp_tlv,
        "rm_pdu_equality": cmd_rm_pdu_equality,
        "stats_v4_wrap": cmd_stats_v4_wrap,
        "stats_locrib_counts": cmd_stats_locrib_counts,
        "stats_policy_reject_counts": cmd_stats_policy_reject_counts,
        "stats_rpki_counts": cmd_stats_rpki_counts,
        "no_path_marking": cmd_no_path_marking,
        "dump": cmd_dump,
        "term": cmd_term,
        "locrib_peerdown_reason6": cmd_locrib_peerdown_reason6,
    }
    if len(sys.argv) < 2 or sys.argv[1] not in cmds:
        print(f"usage: {sys.argv[0]} <{'|'.join(cmds)}> [args]")
        sys.exit(2)
    try:
        cmds[sys.argv[1]](*sys.argv[2:])
    except Exception as e:  # malformed framing surfaces as a failure
        fail(f"{sys.argv[1]}: {type(e).__name__}: {e}")


if __name__ == "__main__":
    main()
