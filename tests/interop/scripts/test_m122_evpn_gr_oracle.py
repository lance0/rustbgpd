#!/usr/bin/env python3
"""M122 must reject plausible broken wire/state evidence."""

import copy
import ipaddress
import json
import shutil
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import m122_evpn_gr_oracle as oracle
import run_m122_evpn_gr as runner
from m122_fsm_trace import parse_logs


def message(t, body):
    return b"\xff" * 16 + struct.pack("!HB", len(body) + 19, t) + body


def open_body(restart=False, forwarding=False, llgr_time=30, family=25, asn=65001):
    caps = bytes.fromhex("010400190046")
    gr = struct.pack("!HHBB", 60 | (0x8000 if restart else 0), family, 70, 0x80 if forwarding else 0)
    caps += bytes([64, len(gr)]) + gr
    if llgr_time is not None:
        llgr = struct.pack("!HBB", 25, 70, 0) + llgr_time.to_bytes(3, "big")
        caps += bytes([71, len(llgr)]) + llgr
    optional = bytes([2, len(caps)]) + caps
    return b"\x04" + struct.pack("!HH", asn, 90) + ipaddress.IPv4Address(oracle.SOURCE).packed + bytes([len(optional)]) + optional


def attr(code, data, flags=None, extended=False):
    if flags is None:
        flags = 0xC0 if code in (8, 16, 22) else 0x80
    if extended:
        return bytes([flags | 0x10, code]) + len(data).to_bytes(2, "big") + data
    return bytes([flags, code, len(data)]) + data


def update_body(attributes):
    return bytes(2) + len(attributes).to_bytes(2, "big") + attributes


def announce(t, s, reflected=False, llgr=False):
    reach = bytes.fromhex("00194604") + ipaddress.IPv4Address(oracle.SOURCE).packed + b"\x00" + oracle.nlri(t, s)
    attrs = attr(14, reach) + attr(16, oracle.RT.to_bytes(8, "big") + oracle.VXLAN.to_bytes(8, "big"))
    if t == 3:
        attrs += attr(22, b"\x00\x06" + oracle.LABEL.to_bytes(3, "big") + ipaddress.IPv4Address(oracle.SOURCE).packed)
    if reflected:
        attrs += attr(9, ipaddress.IPv4Address(oracle.SOURCE).packed) + attr(10, ipaddress.IPv4Address(oracle.RR).packed)
    if llgr:
        attrs += attr(8, oracle.LLGR_STALE.to_bytes(4, "big"))
    return message(2, update_body(attrs))


def withdraw(types, s):
    return message(2, update_body(attr(15, bytes.fromhex("001946") + b"".join(oracle.nlri(t, s) for t in types))))


def fixture(restart_forwarding=True, include_eor=True):
    initial = message(1, open_body()) + b"".join(announce(t, s) for s in (1, 2) for t in range(1, 6))
    restart = message(1, open_body(True, restart_forwarding)) + b"".join(announce(t, 1) for t in range(1, 6))
    if include_eor:
        restart += message(2, update_body(attr(15, bytes.fromhex("001946"))))
    client = message(1, open_body()) + b"".join(announce(t, s, True) for s in (1, 2) for t in range(1, 6))
    client += message(2, update_body(attr(15, bytes.fromhex("001946") + b"".join(oracle.nlri(t, 2) for t in range(1, 6)))))
    client += b"".join(announce(t, 1, True, True) for t in range(1, 6))
    client += message(2, update_body(attr(15, bytes.fromhex("001946") + b"".join(oracle.nlri(t, 1) for t in range(1, 6)))))
    streams = [("0", oracle.SOURCE, oracle.RR, initial), ("2", oracle.SOURCE, oracle.RR, restart),
               ("1", oracle.RR_CLIENT, oracle.CLIENT, client)]
    return [f"{stream}\t{src}\t{dst}\t100\t{raw.hex()}" for stream, src, dst, raw in streams]


def trace_fixture(closer=oracle.SOURCE, consumed=False):
    peer = oracle.RR if closer == oracle.SOURCE else oracle.SOURCE
    local_port, remote_port = (179, 41234) if closer == oracle.SOURCE else (41234, 179)
    endpoints = {"tcp_local": f"{closer}:{local_port}", "tcp_remote": f"{peer}:{remote_port}"}
    rows = []
    if closer == oracle.SOURCE:
        sequence = [("connection_open", "pre_established")]
        if consumed:
            sequence.append(("keepalive_received", "established"))
        state = "established" if consumed else "pre_established"
        sequence.extend([("collision_close", state), ("connection_closed", state)])
        for number, (event, state) in enumerate(sequence, 1):
            rows.append({"msg": "M122 FSM trace", "event": event, "state": state,
                         "process_id": 12, "connection_id": 2, "sequence": number, **endpoints})
        name = "source.log"
    else:
        rows.append({"message": "session state changed", "from": "connect", "to": "open_sent"})
        rows.append({"message": "session state changed", "from": "open_sent", "to": "open_confirm"})
        if consumed:
            rows.extend([{"message": "FSM event", "event": "KeepaliveReceived", "state": "open_confirm"},
                         {"message": "session state changed", "from": "open_confirm", "to": "established"}])
        rows.append({"message": "BGP NOTIFICATION", "code": 6, "subcode": 7, "direction": "sent",
                     "collision_state": "established" if consumed else "open_confirm"})
        rows = [{"fields": {"session_id": 123, **endpoints, **row}} for row in rows]
        name = "rr.log"
    return {name: "\n".join(json.dumps(row) for row in rows)}


def collision_rows(closer=oracle.SOURCE, coalesced=False):
    peer = oracle.RR if closer == oracle.SOURCE else oracle.SOURCE
    local_port, remote_port = (179, 41234) if closer == oracle.SOURCE else (41234, 179)
    open_ = message(1, open_body())
    keepalive = message(4, b"")
    cease = message(3, b"\x06\x07")
    def row(src, dst, source_port, destination_port, raw, seq=100):
        return f"9\t{src}\t{dst}\t{seq}\t{raw.hex()}\t{source_port}\t{destination_port}"
    rows = [row(closer, peer, local_port, remote_port, open_),
            row(peer, closer, remote_port, local_port, open_ + keepalive)]
    if coalesced:
        rows.append(row(closer, peer, local_port, remote_port, keepalive + cease, 100 + len(open_)))
    else:
        rows.extend([row(closer, peer, local_port, remote_port, keepalive, 100 + len(open_)),
                     row(closer, peer, local_port, remote_port, cease, 100 + len(open_) + len(keepalive))])
    return rows


def rr_fixture():
    rows = []
    for t in range(1, 6):
        row = {"route_type": t, "rd": f"65001:{t}1", "peer_address": oracle.SOURCE, "next_hop": oracle.SOURCE,
               "tunnel_type": 8, "extended_communities": [oracle.RT, oracle.VXLAN], "communities": [],
               "ethernet_tag": "0", "esi": ":".join(f"{b:02x}" for b in oracle.esi(1)), "label": oracle.LABEL,
               "mac": "02:00:00:00:12:01", "ip": "192.0.2.1" if t == 2 else oracle.SOURCE,
               "prefix": "203.0.113.1/32", "gateway": "0.0.0.0"}
        rows.append(row)
    return rows


class OracleTests(unittest.TestCase):
    def test_driver_failure_collects_final_tsv_and_logs(self):
        cases = ((False, False, "daemon log\n"), (True, False, "daemon log\n"),
                 (True, True, "daemon log\n"), (False, False, "null\n"),
                 (False, False, '{"fields": null}\n'))
        for stale, extraction_fails, daemon_log in cases:
            with self.subTest(stale=stale, extraction_fails=extraction_fails, daemon_log=daemon_log), tempfile.TemporaryDirectory() as directory:
                out = Path(directory)
                if stale:
                    (out / "capture.tsv").write_text("old live sample")
                calls = []

                def run_command(args, *, calls=calls, extraction_fails=extraction_fails, daemon_log=daemon_log, **_kwargs):
                    calls.append(args)
                    if args[1] == "run":
                        self.assertIn(["docker", "wait", runner.CAPTURE], calls[:-1])
                        if extraction_fails:
                            raise subprocess.CalledProcessError(1, args)
                        return subprocess.CompletedProcess(args, 0, stdout="final flushed capture\n")
                    if args[1] == "wait":
                        return subprocess.CompletedProcess(args, 0, stdout="0\n")
                    if args[1] == "cp":
                        Path(args[-1]).write_text(daemon_log)
                    return subprocess.CompletedProcess(args, 0, stdout="capture diagnostics\n")

                original = ValueError("early driver failure")
                with patch.object(runner, "OUT", out), \
                        patch.object(runner, "provenance"), \
                        patch.object(runner, "command", return_value=""), \
                        patch.object(runner, "wait", side_effect=original), \
                        patch.object(runner.subprocess, "run", side_effect=run_command):
                    with self.assertRaises(ValueError) as raised:
                        runner.run()
                    self.assertIs(raised.exception, original)
                if extraction_fails:
                    self.assertFalse((out / "capture.tsv").exists())
                else:
                    self.assertEqual((out / "capture.tsv").read_text(), "final flushed capture\n")
                for name in ("capture.log", "rr.log", "source.log", "client.log"):
                    self.assertTrue((out / name).read_text())
                self.assertEqual(calls[-1], ["docker", "rm", "-f", runner.CAPTURE])

    def test_unclean_capture_exit_retains_payloads_but_cannot_pass(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(runner, "OUT", Path(directory)):
            out = Path(directory)
            def run_command(args, **_kwargs):
                if args[1] == "wait":
                    return subprocess.CompletedProcess(args, 0, stdout="137\n")
                if args[1] == "run":
                    return subprocess.CompletedProcess(args, 0, stdout="\n".join(fixture()))
                if args[1] == "cp":
                    Path(args[-1]).write_text("")
                return subprocess.CompletedProcess(args, 0, stdout="capture diagnostics\n")
            with patch.object(runner.subprocess, "run", side_effect=run_command):
                complete = runner.collect_evidence()
            self.assertFalse(complete)
            self.assertTrue((out / "capture.tsv").read_text())
            with self.assertRaisesRegex(ValueError, "clean exit"):
                runner.finalize_evidence(complete)
            self.assertFalse((out / "verdict.json").exists())

    def test_capture_exit_snapshot_never_replaces_failed_wait(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(runner, "OUT", Path(directory)):
            out, calls = Path(directory), []
            state = {"Running": False, "Status": "exited", "ExitCode": 0,
                     "FinishedAt": "2026-11-14T17:35:50Z", "Error": ""}
            def run_command(args, **_kwargs):
                calls.append(args)
                if args[1] == "wait":
                    raise subprocess.TimeoutExpired(args, 15)
                if args[1] == "inspect":
                    return subprocess.CompletedProcess(args, 0, stdout=json.dumps(state))
                if args[1] == "cp":
                    Path(args[-1]).write_text("")
                return subprocess.CompletedProcess(args, 0, stdout="capture diagnostics\n")
            with patch.object(runner.subprocess, "run", side_effect=run_command):
                complete = runner.collect_evidence()
            self.assertFalse(complete)
            self.assertEqual(json.loads((out / "capture-state.json").read_text()), state)
            self.assertLess(next(i for i, args in enumerate(calls) if args[1] == "inspect"),
                            next(i for i, args in enumerate(calls) if args[1] == "rm"))
            with self.assertRaisesRegex(ValueError, "clean exit"):
                runner.finalize_evidence(complete)
            self.assertFalse((out / "verdict.json").exists())

    def test_failed_final_extraction_cannot_reuse_undeletable_live_tsv(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(runner, "OUT", Path(directory)):
            out = Path(directory)
            live_tsv = "\n".join(fixture())
            (out / "capture.tsv").write_text(live_tsv)
            def run_command(args, **_kwargs):
                if args[1] == "wait":
                    return subprocess.CompletedProcess(args, 0, stdout="0\n")
                if args[1] == "run":
                    raise subprocess.CalledProcessError(1, args)
                if args[1] == "cp":
                    Path(args[-1]).write_text("")
                return subprocess.CompletedProcess(args, 0, stdout="capture diagnostics\n")
            with patch.object(runner.subprocess, "run", side_effect=run_command), \
                    patch.object(Path, "unlink", side_effect=OSError("seeded unlink failure")):
                complete = runner.collect_evidence()
            self.assertFalse(complete)
            self.assertEqual((out / "capture.tsv").read_text(), live_tsv)
            with self.assertRaisesRegex(ValueError, "clean exit"):
                runner.finalize_evidence(complete)
            self.assertFalse((out / "verdict.json").exists())

    def test_collision_trace_requires_matching_cease_frame(self):
        for closer in (oracle.SOURCE, oracle.RR):
            for consumed in (False, True):
                with self.subTest(closer=closer, consumed=consumed), self.assertRaisesRegex(ValueError, "matching captured Cease"):
                    oracle.analyze_wire(fixture(), parse_logs(trace_fixture(closer, consumed)))

    def test_crossed_collision_closes_need_one_captured_cease(self):
        # Each end closes the same connection; only one Cease reaches the wire.
        for closer, other in ((oracle.SOURCE, oracle.RR), (oracle.RR, oracle.SOURCE)):
            lines = fixture() + collision_rows(closer)
            with self.subTest(closer=closer):
                traces = parse_logs({**trace_fixture(closer), **trace_fixture(other)})
                self.assertEqual(len(oracle.analyze_wire(lines, traces)["collision_closes"]), 1)
                traces = parse_logs({**trace_fixture(closer), **trace_fixture(other, True)})
                with self.assertRaisesRegex(ValueError, "Established"):
                    oracle.analyze_wire(lines, traces)

    def test_ten_unique_routes_and_complete_lifecycle(self):
        self.assertEqual(len(oracle.expected_nlri([1, 2])), 10)
        result = oracle.analyze_wire(fixture())
        self.assertEqual(len(result["llgr_nlri"]), 5)
        self.assertEqual(len(result["withdrawn_nlri"]), 10)

    def test_survivor_withdrawal_before_llgr_promotion_fails(self):
        lines = fixture()
        first = announce(1, 1, True, True).hex()
        lines[2] = lines[2].replace(first, withdraw(range(1, 6), 1).hex() + first, 1)
        with self.assertRaisesRegex(ValueError, "survivor withdrawal"):
            oracle.analyze_wire(lines)

    def test_survivor_withdrawal_requires_all_five_promotions(self):
        lines = fixture()
        last = announce(5, 1, True, True).hex()
        lines[2] = lines[2].replace(last, withdraw([1], 1).hex() + last, 1)
        with self.assertRaisesRegex(ValueError, "survivor withdrawal"):
            oracle.analyze_wire(lines)

    def test_no_reannouncement_after_expiry_withdrawal(self):
        lines = fixture()
        lines[2] += announce(1, 1, True, True).hex()
        with self.assertRaisesRegex(ValueError, "reannounces"):
            oracle.analyze_wire(lines)

    def test_same_update_cannot_promote_and_withdraw_a_key(self):
        lines = fixture()
        original = announce(1, 1, True, True)
        attrs = original[23:] + attr(15, bytes.fromhex("001946") + oracle.nlri(1, 1))
        lines[2] = lines[2].replace(original.hex(), message(2, update_body(attrs)).hex(), 1)
        with self.assertRaisesRegex(ValueError, "same UPDATE"):
            oracle.analyze_wire(lines)

    def test_omitted_withdrawal_must_follow_source_eor(self):
        lines = fixture()
        with self.assertRaisesRegex(ValueError, "complete source EoR"):
            oracle.analyze_wire([lines[0], lines[2], lines[1]])

    def test_eor_completion_waits_for_fragments_and_preceding_gaps(self):
        lines = fixture()
        restart = bytes.fromhex(lines[1].split("\t")[4])
        eor_length = len(message(2, update_body(attr(15, bytes.fromhex("001946")))))
        for split, tail_first in ((len(restart) - 1, False), (len(restart) - eor_length, True)):
            head = f"2\t{oracle.SOURCE}\t{oracle.RR}\t100\t{restart[:split].hex()}"
            tail = f"2\t{oracle.SOURCE}\t{oracle.RR}\t{100 + split}\t{restart[split:].hex()}"
            first, last = (tail, head) if tail_first else (head, tail)
            with self.subTest(tail_first=tail_first):
                with self.assertRaisesRegex(ValueError, "complete source EoR"):
                    oracle.analyze_wire([lines[0], first, lines[2], last])
                result = oracle.analyze_wire([lines[0], first, last, lines[2]])
                self.assertEqual(result["client_order"]["source_eor_completion"][0], 3)

    def test_message_completion_uses_first_complete_tcp_prefix(self):
        raw = message(4, b"") * 3
        segments = [(119, raw[19:38], 1), (100, raw[:10], 2), (138, raw[38:], 3),
                    (110, raw[10:19], 4), (100, raw[:19], 5)]
        decoded = list(oracle.completed_messages(segments))
        self.assertEqual([position for position, _, _ in decoded], [(4, 19), (4, 38), (4, 57)])
        self.assertTrue(all(typ == 4 and body == b"" for _, typ, body in decoded))

    def test_legitimate_refresh_before_expiry_remains_accepted(self):
        lines = fixture()
        final = withdraw(range(1, 6), 1).hex()
        lines[2] = lines[2].replace(final, announce(1, 1, True, True).hex() + final, 1)
        oracle.analyze_wire(lines)

    def test_zero_label_withdrawals_keep_complete_route_identity(self):
        for t in (1, 2, 5):
            advertised = oracle.nlri(t, 1)
            withdrawn = advertised[:-3] + bytes(3)
            self.assertEqual(oracle.nlri_key(advertised.hex()), oracle.nlri_key(withdrawn.hex()))
            wrong = bytearray(withdrawn)
            wrong[9] ^= 1  # Different RD, despite the same Type/label.
            self.assertNotEqual(oracle.nlri_key(advertised.hex()), oracle.nlri_key(wrong.hex()))

    def test_withdrawal_key_keeps_esi_tag_mac_ip_prefix_originator(self):
        for t, offsets in {1: [10, 20], 2: [20, 25, 32], 3: [10, 15], 4: [10, 21], 5: [20, 24, 25]}.items():
            raw = oracle.nlri(t, 1)
            for offset in offsets:
                wrong = bytearray(raw)
                wrong[offset] ^= 1
                self.assertNotEqual(oracle.nlri_key(raw.hex()), oracle.nlri_key(wrong.hex()))
        with self.assertRaises(ValueError):
            oracle.nlri_key((b"\x06" + oracle.nlri(5, 1)[1:]).hex())

    def test_non_llgr_ebgp_withdrawals_are_bound_to_its_tcp_direction(self):
        pair = (oracle.RR_EBGP, oracle.EBGP)
        row = f"4\t{pair[0]}\t{pair[1]}\t100\t{withdraw([1], 1).hex()}"
        # The LLGR client already withdrew all ten. Its capture cannot fill
        # missing eBGP withdrawals.
        self.assertEqual(oracle.client_withdrawals(fixture() + [row], pair),
                         {oracle.nlri_key(oracle.nlri(1, 1).hex())})
        with self.assertRaisesRegex(ValueError, "stream absent"):
            oracle.client_withdrawals(fixture(), pair)

    def test_withdrawal_wrong_family_fails(self):
        lines = fixture()
        original = attr(15, bytes.fromhex("001946") + b"".join(oracle.nlri(t, 2) for t in range(1, 6))).hex()
        broken = attr(15, bytes.fromhex("000146") + b"".join(oracle.nlri(t, 2) for t in range(1, 6))).hex()
        lines[2] = lines[2].replace(original, broken, 1)
        self.assertNotEqual(lines, fixture())
        with self.assertRaises(ValueError):
            oracle.analyze_wire(lines)

    def test_evpn_specific_admission_and_positive_timer(self):
        oracle.admit_open(open_body())
        for body in (open_body(family=1), open_body(llgr_time=0)):
            with self.assertRaises(ValueError):
                oracle.admit_open(body)

    def test_non_llgr_admission_checks_both_open_directions_and_remote_as(self):
        links = ((oracle.SOURCE, oracle.RR), (oracle.CLIENT, oracle.RR_CLIENT),
                 (oracle.IBGP, oracle.RR_IBGP), (oracle.EBGP, oracle.RR_EBGP))
        rows = []
        for stream, link in enumerate(links):
            for src, dst in (link, link[::-1]):
                timer = None if src in (oracle.IBGP, oracle.EBGP) else 30
                asn = 65002 if src == oracle.EBGP else 65001
                body = open_body(llgr_time=timer, asn=asn)
                rows.append(f"{stream}\t{src}\t{dst}\t100\t{message(1, body).hex()}")
        self.assertEqual(len(runner.live_admission(rows)), 8)
        with self.assertRaisesRegex(ValueError, "incomplete"):
            runner.live_admission(rows[:-1])
        for src, asn in ((oracle.IBGP, 65001), (oracle.EBGP, 65002)):
            with self.assertRaisesRegex(ValueError, "advertised LLGR"):
                oracle.admit_open(open_body(asn=asn), src)
            with self.assertRaisesRegex(ValueError, "OPEN AS"):
                oracle.admit_open(open_body(llgr_time=None, asn=65003), src)

    def test_restart_requires_forwarding_bit_and_real_eor(self):
        for lines in (fixture(False), fixture(include_eor=False)):
            with self.assertRaises(ValueError):
                oracle.analyze_wire(lines)

    def test_mp_flags_and_extended_length_encoding(self):
        for code in (14, 15):
            for flags in (0x00, 0x40, 0xA0, 0xC0):
                with self.assertRaises(ValueError):
                    oracle.validate_attributes({code: (flags, b"\x00\x19\x46")})
        lines = fixture()
        old = message(2, update_body(attr(15, bytes.fromhex("001946")))).hex()
        bad = message(2, update_body(attr(15, bytes.fromhex("001946"), flags=0x40))).hex()
        lines[1] = lines[1].replace(old, bad)
        with self.assertRaises(ValueError):
            oracle.analyze_wire(lines)
        lines = fixture()
        extended = message(2, update_body(attr(15, bytes.fromhex("001946"), extended=True))).hex()
        lines[1] = lines[1].replace(old, extended)
        oracle.analyze_wire(lines)

    def test_communities_flags_and_complete_values(self):
        marker = oracle.LLGR_STALE.to_bytes(4, "big")
        oracle.validate_attributes({8: (0xC0, marker)})
        oracle.validate_attributes({8: (0xF0, marker)})
        for flags, value in ((0x80, marker), (0x40, marker), (0xC0, b""), (0xC0, marker + b"\x00")):
            with self.assertRaises(ValueError):
                oracle.validate_attributes({8: (flags, value)})
        lines = fixture()
        # Mutate a genuine complete announcement rather than a standalone attribute.
        original = announce(5, 1, True, True).hex()
        attrs = announce(5, 1, True, True)[23:]
        broken = message(2, update_body(attrs.replace(attr(8, marker), attr(8, marker + b"\x00")))).hex()
        lines[2] = lines[2].replace(original, broken)
        with self.assertRaises(ValueError):
            oracle.analyze_wire(lines)

    def test_flags_on_every_exact_evidence_attribute(self):
        source = ipaddress.IPv4Address(oracle.SOURCE).packed
        cases = [(16, 1, False, oracle.RT.to_bytes(8, "big") + oracle.VXLAN.to_bytes(8, "big")),
                 (22, 3, False, b"\x00\x06" + oracle.LABEL.to_bytes(3, "big") + source),
                 (9, 1, True, source), (10, 1, True, ipaddress.IPv4Address(oracle.RR).packed)]
        for code, route_type, reflected, value in cases:
            original = announce(route_type, 1, reflected)
            legal = (0x80, 0x90) if code in (9, 10) else (0xC0, 0xD0, 0xE0, 0xF0)
            invalid = (0x00, 0x40, 0xA0, 0xC0, 0x81) if code in (9, 10) else (0x00, 0x40, 0x80, 0xA0, 0xC1)
            for flags in legal + invalid:
                with self.subTest(code=code, flags=flags):
                    replacement = attr(code, value, flags=flags, extended=bool(flags & 0x10))
                    attrs = original[23:].replace(attr(code, value), replacement, 1)
                    changed = message(2, update_body(attrs))
                    lines = fixture()
                    index = 2 if reflected else 0
                    self.assertIn(original.hex(), lines[index])
                    lines[index] = lines[index].replace(original.hex(), changed.hex(), 1)
                    if flags in invalid:
                        with self.assertRaisesRegex(ValueError, f"attribute {code} flags"):
                            oracle.analyze_wire(lines)
                    else:
                        oracle.analyze_wire(lines)

    def test_restart_cannot_fill_missing_initial_route(self):
        lines = fixture()
        lines[0] = lines[0].replace(announce(5, 1).hex(), "", 1)
        with self.assertRaises(ValueError):
            oracle.analyze_wire(lines)

    def test_raw_route_rt_next_hop_and_notification_corruption_fail(self):
        mutations = [
            (oracle.nlri(1, 2).hex(), (oracle.nlri(1, 2)[:-3] + bytes(3)).hex()),
            (oracle.RT.to_bytes(8, "big").hex(), (oracle.RT + 1).to_bytes(8, "big").hex()),
            ("001946040a007a02", "001946040a007a63"),
        ]
        for original, broken in mutations:
            lines = fixture()
            self.assertIn(original, lines[0])
            lines[0] = lines[0].replace(original, broken, 1)
            with self.assertRaises(ValueError):
                oracle.analyze_wire(lines)
        lines = fixture()
        lines[0] += message(3, b"\x06\x00").hex()
        with self.assertRaises(ValueError):
            oracle.analyze_wire(lines)

    def test_only_pre_established_collision_cease_is_allowed(self):
        open_ = message(1, open_body()).hex()
        keepalive = message(4, b"").hex()

        def row(src, dst, *raw, seq=100):
            ports = (179, 41234) if src == oracle.SOURCE else (41234, 179)
            return f"9\t{src}\t{dst}\t{seq}\t{''.join(raw)}\t{ports[0]}\t{ports[1]}"

        def collided(notification, rr_sends_keepalive=False, source_sends=()):
            # The RR's own connection to the source, closed by the source.
            sent = (open_, keepalive) if rr_sends_keepalive else (open_,)
            return fixture()[:1] + [row(oracle.RR, oracle.SOURCE, *sent),
                                    row(oracle.SOURCE, oracle.RR, open_, *source_sends, notification)] + fixture()[1:]

        cease = message(3, b"\x06\x07").hex()
        oracle.analyze_wire(collided(message(3, b"\x06\x07").hex()), parse_logs(trace_fixture()))
        oracle.analyze_wire(collided(message(3, b"\x06\x07").hex(), rr_sends_keepalive=True), parse_logs(trace_fixture()))
        cases = {
            "other Cease subcode": collided(message(3, b"\x06\x02").hex()),
            "FSM error": collided(message(3, b"\x05\x00").hex()),
            "ambiguous after both KEEPALIVEs": collided(message(3, b"\x06\x07").hex(), True, (keepalive,)),
            # An early 6/7 must not excuse a later ambiguous one on the stream.
            "second Cease after both KEEPALIVEs": collided(cease)
            + [row(oracle.RR, oracle.SOURCE, keepalive, seq=100 + len(open_) // 2),
               row(oracle.SOURCE, oracle.RR, keepalive, seq=100 + (len(open_) + len(cease)) // 2),
               row(oracle.SOURCE, oracle.RR, cease, seq=100 + (len(open_) + len(cease) + len(keepalive)) // 2)],
            "UPDATE on the stream": collided(message(3, b"\x06\x07").hex(), source_sends=(announce(1, 1).hex(),)),
        }
        for name, lines in cases.items():
            with self.subTest(name), self.assertRaises(ValueError):
                oracle.analyze_wire(lines)

    @unittest.skipUnless(shutil.which("tshark"), "tshark is not installed")
    def test_capture_keeps_reverse_tuple_without_peer_bgp_payload(self):
        # resolve_collision can close the primary in OpenSent from an OPEN on
        # the other connection. The primary's peer has sent only SYN/ACK here.
        open_ = message(1, open_body())
        packets = [(oracle.RR, oracle.SOURCE, 41234, 179, 99, 0, 0x02, b""),
                   (oracle.SOURCE, oracle.RR, 179, 41234, 199, 100, 0x12, b""),
                   (oracle.RR, oracle.SOURCE, 41234, 179, 100, 200, 0x10, b""),
                   (oracle.RR, oracle.SOURCE, 41234, 179, 100, 200, 0x18, open_),
                   (oracle.RR, oracle.SOURCE, 41234, 179, 100 + len(open_), 200, 0x18,
                    message(3, b"\x06\x07"))]
        capture = struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
        for index, (src, dst, sport, dport, seq, ack, flags, payload) in enumerate(packets):
            tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 0x50, flags, 65535, 0, 0) + payload
            ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), index, 0, 64, 6, 0,
                             ipaddress.IPv4Address(src).packed, ipaddress.IPv4Address(dst).packed)
            frame = bytes.fromhex("0200000000030200000000020800") + ip + tcp
            capture += struct.pack("<IIII", index + 1, 0, len(frame), len(frame)) + frame
        logs = trace_fixture(oracle.RR)["rr.log"].splitlines()
        traces = parse_logs({"rr.log": logs[0] + "\n" + logs[-1].replace("open_confirm", "open_sent")})
        # Keep the independent, complete route lifecycle on different streams.
        admitted = [str(int(line[0]) + 10) + line[1:] for line in fixture()]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "open-sent-collision.pcap"
            path.write_bytes(capture)
            args = list(runner.CAPTURE_FIELDS)
            args[args.index("-r") + 1] = str(path)
            rows = subprocess.run(["tshark", *args], text=True, capture_output=True,
                                  check=True, timeout=15).stdout.splitlines()
        result = oracle.analyze_wire(admitted + rows, traces)
        self.assertEqual(len(rows), 5)
        self.assertEqual([oracle.capture_row(row)[4] for row in rows[:3]], ["", "", ""])
        self.assertEqual(result["collision_closes"][0]["state"], "pre_established")
        with self.assertRaisesRegex(ValueError, "reverse tuple"):
            oracle.analyze_wire(admitted + [row for row in rows if oracle.capture_row(row)[4]], traces)
        fields = rows[1].split("\t")
        fields[-1] = "41235"
        with self.assertRaisesRegex(ValueError, "reverse tuple"):
            oracle.analyze_wire(admitted + [rows[0], "\t".join(fields), *rows[2:]], traces)
        with self.assertRaisesRegex(ValueError, "closing FSM trace missing"):
            oracle.analyze_wire(admitted + rows)

    def test_crossing_keepalive_bytes_require_actual_closing_fsm_state(self):
        for closer in (oracle.SOURCE, oracle.RR):
            for coalesced in (False, True):
                with self.subTest(closer=closer, coalesced=coalesced):
                    lines = fixture() + collision_rows(closer, coalesced)
                    before = parse_logs(trace_fixture(closer))
                    result = oracle.analyze_wire(lines, before)
                    self.assertEqual(result["collision_closes"][0]["state"], "pre_established")
                    with self.assertRaisesRegex(ValueError, "closing FSM trace missing"):
                        oracle.analyze_wire(lines)
                    # The SAME packet bytes fit both local event schedules.
                    after = parse_logs(trace_fixture(closer, consumed=True))
                    with self.assertRaisesRegex(ValueError, "Established"):
                        oracle.analyze_wire(lines, after)

    def test_connection_trace_rejects_wrong_direction_other_connection_and_reuse(self):
        for closer in (oracle.SOURCE, oracle.RR):
            rows = fixture() + collision_rows(closer)
            original = parse_logs(trace_fixture(closer))
            for mutation in ("reverse", "other port", "missing start", "missing close", "unknown state", "reused owner", "duplicate start", "extra event", "contradictory close"):
                traces = copy.deepcopy(original)
                for event in traces:
                    if mutation == "reverse":
                        event["connection"] = event["connection"][2:] + event["connection"][:2]
                    elif mutation == "other port":
                        event["connection"][1] += 1
                    elif mutation == "unknown state" and event["event"] == "collision_close":
                        event["state"] = "unknown"
                if mutation == "missing start":
                    traces = traces[1:]
                elif mutation == "missing close":
                    traces = [event for event in traces if event["event"] != "collision_close"]
                elif mutation == "reused owner":
                    other = copy.deepcopy(traces[0])
                    other["owner"][-1] += 1
                    traces.append(other)
                elif mutation == "duplicate start":
                    traces.insert(1, copy.deepcopy(traces[0]))
                elif mutation == "extra event":
                    traces.insert(1, copy.deepcopy(traces[-1]))
                    for index, event in enumerate(traces, 1):
                        event["sequence"] = index
                elif mutation == "contradictory close":
                    traces[-1]["state"] = "open_sent" if closer == oracle.RR else "established"
                with self.subTest(closer=closer, mutation=mutation), self.assertRaises(ValueError):
                    oracle.analyze_wire(rows, traces)
            for mutation in ("no ports", "reused stream", "wrong reverse port", "changing port"):
                lines = collision_rows(closer)
                if mutation == "no ports":
                    lines = ["\t".join(line.split("\t")[:5]) for line in lines]
                elif mutation == "reused stream":
                    lines.extend([line.replace("9\t", "10\t", 1) for line in lines])
                else:
                    fields = lines[1 if mutation == "wrong reverse port" else -1].split("\t")
                    fields[-1] = str(int(fields[-1]) + 1)
                    lines[1 if mutation == "wrong reverse port" else -1] = "\t".join(fields)
                with self.subTest(closer=closer, mutation=mutation), self.assertRaises(ValueError):
                    oracle.analyze_wire(fixture() + lines, original)

    def test_gobgp_trace_requires_contiguous_sequence_and_terminal_close(self):
        original = parse_logs(trace_fixture())
        for mutation in ("missing terminal", "sequence gap", "duplicate sequence", "unknown identity", "contradiction"):
            traces = copy.deepcopy(original)
            if mutation == "missing terminal":
                traces.pop()
            elif mutation == "sequence gap":
                traces[-1]["sequence"] += 1
            elif mutation == "duplicate sequence":
                traces[-1]["sequence"] = traces[-2]["sequence"]
            elif mutation == "unknown identity":
                for event in traces:
                    event["owner"][-1] = 0
            else:
                traces[-1]["state"] = "established"
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                oracle.analyze_wire(fixture() + collision_rows(), traces)

    def test_consumed_keepalive_cannot_be_contradicted_by_pre_established_close(self):
        for closer in (oracle.SOURCE, oracle.RR):
            traces = parse_logs(trace_fixture(closer, True))
            for event in traces:
                if event["event"] in ("collision_close", "connection_closed"):
                    event["state"] = "pre_established" if closer == oracle.SOURCE else "open_confirm"
            with self.subTest(closer=closer), self.assertRaisesRegex(ValueError, "contradictory"):
                oracle.analyze_wire(fixture() + collision_rows(closer), traces)

    def test_log_parser_rejects_truncated_log_and_received_notification_is_not_close(self):
        for closer in (oracle.SOURCE, oracle.RR):
            logs = trace_fixture(closer)
            name = next(iter(logs))
            logs[name] = logs[name][:-1]
            with self.subTest(closer=closer), self.assertRaisesRegex(ValueError, "incomplete/non-JSON"):
                parse_logs(logs)
        logs = {name: text.replace('"direction": "sent"', '"direction": "received"')
                for name, text in trace_fixture(oracle.RR).items()}
        with self.assertRaisesRegex(ValueError, "unique collision close"):
            oracle.analyze_wire(fixture() + collision_rows(oracle.RR), parse_logs(logs))

    def test_complete_m122_startup_banner_preserves_trace_lines(self):
        startup = json.dumps({"target": "rustbgpd", "fields": {
            "message": "starting rustbgpd", "version": "0.82.0"}}) + "\n"
        banner = "\n  rustbgpd 0.82.0 | AS 65001 | router-id 10.0.122.1\n" \
            "  |- 4 peers (1 eBGP, 3 iBGP)\n  |- 1 named policy\n" \
            "  |- grpc: tcp://0.0.0.0:50051 (token auth)\n" \
            "  |- grpc: unix:///var/lib/rustbgpd/grpc.sock\n" \
            "  |- metrics: http://0.0.0.0:9179/metrics\n\n"
        trace = trace_fixture(oracle.RR)["rr.log"]
        text = startup + banner + trace
        receiver_logs = {"ibgp.log": "", "ebgp.log": ""}
        events = parse_logs({"rr.log": text, **receiver_logs})
        archived = text.replace("4 peers (1 eBGP, 3 iBGP)\n  |- 1 named policy", "2 peers (2 iBGP)")
        self.assertEqual(parse_logs({"rr.log": archived})[0]["line"], 9)
        with self.assertRaises(ValueError):
            parse_logs({"rr.log": archived, **receiver_logs})
        self.assertEqual(events[0]["line"], 10)
        result = oracle.analyze_wire(fixture() + collision_rows(oracle.RR), events)
        self.assertEqual(result["collision_closes"][0]["close_line"], 12)
        for broken in (text.replace("4 peers (1 eBGP, 3 iBGP)", "3 peers (3 iBGP)"),
                       text.replace("  |- metrics: http://0.0.0.0:9179/metrics\n", ""),
                       text.replace("  rustbgpd 0.82.0", "  rustbgpd 0.81.0"),
                       banner + trace, startup + banner + banner + trace,
                       text + "\nunexpected stderr warning\n", text[:-1]):
            with self.subTest(broken=broken), self.assertRaises(ValueError):
                parse_logs({"rr.log": broken, **receiver_logs})
        with self.assertRaises(ValueError):
            parse_logs({"source.log": text})

    def test_driver_verdict_requires_final_capture_and_logs(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(runner, "OUT", Path(directory)):
            out = Path(directory)
            for name in ("rr.log", *runner.PEER_LOGS.values()):
                (out / name).write_text(trace_fixture().get(name, ""))
            # Final capture catches the late close even if the live phase passed.
            (out / "capture.tsv").write_text("\n".join(fixture() + collision_rows()))
            runner.finalize_evidence(True)
            self.assertTrue((out / "verdict.json").exists())
            (out / "verdict.json").unlink()
            (out / "source.log").write_text(trace_fixture(consumed=True)["source.log"])
            with self.assertRaisesRegex(ValueError, "Established"):
                runner.finalize_evidence(True)
            self.assertFalse((out / "verdict.json").exists())
            (out / "capture.tsv").unlink()
            with self.assertRaises(FileNotFoundError):
                runner.finalize_evidence(True)

    def test_closing_side_update_is_positive_established_evidence(self):
        open_ = message(1, open_body())
        keepalive = message(4, b"")
        cease = message(3, b"\x06\x07")
        for closer, peer in ((oracle.SOURCE, oracle.RR), (oracle.RR, oracle.SOURCE)):
            for sender in (closer, peer):
                with self.subTest(closer=closer, update_sender=sender):
                    closing = open_ + keepalive
                    other = open_ + keepalive
                    if sender == closer:
                        closing += announce(1, 1)
                    else:
                        other += announce(1, 1)
                    rows = [f"9\t{peer}\t{closer}\t100\t{other.hex()}",
                            f"9\t{closer}\t{peer}\t100\t{(closing + cease).hex()}"]
                    diagnostic = "after its own UPDATE" if sender == closer else "carries an UPDATE"
                    with self.assertRaisesRegex(ValueError, diagnostic):
                        oracle.analyze_wire(fixture() + rows, parse_logs(trace_fixture(closer)))

    def test_eor_before_all_five_refreshed_routes_fails(self):
        restart = message(1, open_body(True, True)) + b"".join(announce(t, 1) for t in range(1, 5))
        restart += message(2, update_body(attr(15, bytes.fromhex("001946"))))
        lines = fixture()
        lines[1] = f"2\t{oracle.SOURCE}\t{oracle.RR}\t100\t{restart.hex()}"
        with self.assertRaises(ValueError):
            oracle.analyze_wire(lines)

    def test_rr_exact_fields_reject_wrong_key_vni_rt_and_next_hop(self):
        original = rr_fixture()
        oracle.check_rr(original, [1])
        for field, value in (("rd", "65001:12"), ("label", 999), ("extended_communities", [oracle.RT]), ("next_hop", "10.0.122.99"),
                             ("peer_address", "10.0.122.99")):
            rows = copy.deepcopy(original)
            rows[0][field] = value
            with self.assertRaises(ValueError):
                oracle.check_rr(rows, [1])

    def test_rr_reads_either_peer_key(self):
        # Receipts captured before the rename call the source column peer.
        rows = rr_fixture()
        for row in rows:
            row["peer"] = row.pop("peer_address")
        oracle.check_rr(rows, [1])
        rows[0]["peer"] = "10.0.122.99"
        with self.assertRaises(ValueError):
            oracle.check_rr(rows, [1])
        rows[0]["peer_address"] = oracle.SOURCE
        oracle.check_rr(rows, [1])

    def test_rr_reads_rbgp_extended_community_strings(self):
        # rbgp prints extended communities as strings; older receipts hold integers.
        rows = rr_fixture()
        for row in rows:
            row["extended_communities"] = ["RT:65001:122", "0x030c000000000008"]
        oracle.check_rr(rows, [1])
        for wrong in ("RT:65001:123", "RT:65000:4294967418"):
            # The second spills its local administrator into the ASN field.
            rows[0]["extended_communities"] = [wrong, "0x030c000000000008"]
            with self.assertRaises(ValueError):
                oracle.check_rr(rows, [1])

    def test_missing_per_route_stale_fields_are_not_read(self):
        rows = rr_fixture()
        self.assertTrue(all("stale" not in r and "llgr_stale" not in r for r in rows))
        oracle.check_rr(rows, [1])
        with self.assertRaises(ValueError):
            oracle.check_rr(rows, [1], llgr=True)

    def test_client_absence_requires_successful_exact_query(self):
        oracle.check_client({}, [])
        for rows in (None, [], {oracle.client_key(2, 2): [{"attrs": []}]}):
            with self.assertRaises(ValueError):
                oracle.check_client(rows, [])
        with patch.object(runner, "command", side_effect=subprocess.CalledProcessError(1, "docker")):
            with self.assertRaises(subprocess.CalledProcessError):
                runner.wait("absence", runner.sink_rows, lambda rows: oracle.check_client(rows, []))

    def test_client_llgr_requires_community_on_every_identity(self):
        rows = {oracle.client_key(t, 1): [{"attrs": [{"type": 8, "communities": [oracle.LLGR_STALE]}]}] for t in range(1, 6)}
        oracle.check_client(rows, [1], llgr=True)
        rows[oracle.client_key(4, 1)][0]["attrs"] = []
        with self.assertRaises(ValueError):
            oracle.check_client(rows, [1], llgr=True)

    def test_non_llgr_ibgp_requires_both_communities_and_explicit_zero_on_every_path(self):
        communities = [oracle.LLGR_STALE, oracle.NO_EXPORT]
        attrs = [{"type": 8, "communities": communities}, {"type": 5, "value": 0}]
        rows = {oracle.client_key(t, 1): [{"attrs": attrs}] for t in range(1, 6)}
        oracle.check_client(rows, [1], llgr=True, partial=True)
        for broken in ([attrs[0]], [attrs[0], {"type": 5, "value": 100}],
                       [{"type": 8, "communities": [oracle.LLGR_STALE]}, attrs[1]],
                       [{"type": 8, "communities": [oracle.NO_EXPORT]}, attrs[1]]):
            rows[oracle.client_key(4, 1)][0]["attrs"] = broken
            with self.subTest(broken=broken), self.assertRaises(ValueError):
                oracle.check_client(rows, [1], llgr=True, partial=True)

    def test_missing_stale_metric_never_becomes_zero(self):
        with patch.object(runner, "docker", return_value=""):
            with self.assertRaises(ValueError):
                runner.metric("bgp_gr_stale_routes")
        with patch.object(runner, "docker", return_value=f'bgp_gr_stale_routes{{peer="{oracle.SOURCE}"}} 0\n'):
            self.assertEqual(runner.metric("bgp_gr_stale_routes"), 0)

    def test_snapshot_requires_llgr_and_eor_stale_gauges(self):
        original_wait = runner.wait
        for phase, llgr, expected in (("llgr-five", True, 5), ("eor-five", False, 0)):
            rr = rr_fixture()
            communities = [oracle.LLGR_STALE] if llgr else []
            for row in rr:
                row["communities"] = ["LLGR_STALE"] if llgr else []
            sink = {oracle.client_key(t, 1): [{"attrs": [{"type": 8, "communities": communities}]}] for t in range(1, 6)}
            ibgp = copy.deepcopy(sink)
            for paths in ibgp.values():
                if llgr:
                    paths[0]["attrs"][0]["communities"].append(oracle.NO_EXPORT)
                paths[0]["attrs"].append({"type": 5, "value": 0 if llgr else 100})
            sinks = {runner.SINK: sink, runner.IBGP_SINK: ibgp, runner.EBGP_SINK: {} if llgr else sink}
            for gauge in (0, 5):
                with self.subTest(phase=phase, gauge=gauge), \
                        patch.object(runner, "rr_rows", return_value=rr), \
                        patch.object(runner, "sink_rows", side_effect=lambda container=runner.SINK, rows=sinks: rows[container]), \
                        patch.object(runner, "flaps", return_value=0), \
                        patch.object(runner, "metric", return_value=gauge), \
                        patch.object(runner, "save") as saved, \
                        patch.object(runner, "wait", side_effect=lambda label, read, check: original_wait(label, read, check, timeout=0)):
                    if gauge != expected:
                        with self.assertRaises(ValueError):
                            runner.snapshot(phase, [1], llgr)
                        saved.assert_not_called()
                    else:
                        runner.snapshot(phase, [1], llgr)
                        self.assertEqual(saved.call_args.args[1]["source_stale"], expected)


if __name__ == "__main__":
    unittest.main()
