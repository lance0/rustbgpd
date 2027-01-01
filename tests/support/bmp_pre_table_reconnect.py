"""Run in an isolated container: python3 bmp_pre_table_reconnect.py --daemon /abs/rustbgpd."""
import argparse
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest

DAEMON = 'rustbgpd'
PREFIX_REJECTED = bytes.fromhex('18cb0071')   # 203.0.113.0/24
PREFIX_ACCEPTED = bytes.fromhex('18c63364')   # 198.51.100.0/24
PREFIX_OLD = bytes.fromhex('18c61300')        # 198.19.0.0/24
PREFIX_LIVE1 = bytes.fromhex('18c00002')      # 192.0.2.0/24
PREFIX_LIVE2 = bytes.fromhex('19c0000280')    # 192.0.2.128/25


def bgp(kind, body=b''):
    return b'\xff' * 16 + struct.pack('!HB', 19 + len(body), kind) + body


def read(sock, size):
    data = sock.recv(size, socket.MSG_WAITALL)
    if len(data) != size:
        raise EOFError('short frame')
    return data


def peer(address):
    end = time.monotonic() + 8
    while True:
        try:
            s = socket.create_connection(('127.0.0.1', 1179), 3, (address, 0))
            break
        except ConnectionRefusedError:
            if time.monotonic() >= end:
                raise
            time.sleep(.05)
    caps = bytes.fromhex('020c01040001000141040000fde9')
    s.sendall(bgp(1, struct.pack('!BHH4sB', 4, 65001, 90, socket.inet_aton(address), len(caps)) + caps))
    hdr = read(s, 19)
    assert hdr[18] == 1
    read(s, int.from_bytes(hdr[16:18]) - 19)
    s.sendall(bgp(4))
    assert read(s, 19) == bgp(4)
    return s


def update(attrs, prefix):
    return bgp(2, struct.pack('!HH', 0, len(attrs)) + attrs + prefix)


def next_message(conn, deadline):
    conn.settimeout(max(.01, deadline - time.monotonic()))
    try:
        header = read(conn, 6)
    except TimeoutError:
        return None
    body = read(conn, int.from_bytes(header[1:5]) - 6)
    return header[5], body


def check_pre(conn):
    up = rejected = accepted = eor = False
    end = time.monotonic() + 6
    while time.monotonic() < end:
        msg = next_message(conn, end)
        if msg is None:
            break
        kind, body = msg
        if kind not in (0, 2, 3):
            continue
        if body[22:26] == socket.inet_aton('127.0.0.3'):
            if kind == 0:
                raise AssertionError(f'unretained peer route in pre table: {body[42:].hex()}')
            continue
        if body[22:26] != socket.inet_aton('127.0.0.2'):
            continue
        if kind == 3:
            up = True
        elif kind == 0:
            assert body[1] & 0x50 == 0, 'unexpected post-policy or outbound flags'
            pdu = body[42:]
            rejected |= pdu.endswith(PREFIX_REJECTED)
            accepted |= pdu.endswith(PREFIX_ACCEPTED)
            if pdu == bgp(2, bytes(4)):
                eor = True
                break
    assert (up, accepted, rejected, eor) == (True, True, True, True), \
        (up, accepted, rejected, eor)


def wait_live(conn, expected, forbidden):
    end = time.monotonic() + 6
    while time.monotonic() < end:
        msg = next_message(conn, end)
        if msg is None:
            break
        kind, body = msg
        if kind not in (0, 2, 3):
            continue
        if body[22:26] != socket.inet_aton('127.0.0.3') or kind != 0:
            continue
        pdu = body[42:]
        assert pdu != bgp(2, bytes(4)), 'unretained peer got End-of-RIB'
        assert not any(pdu.endswith(p) for p in forbidden), f'old unretained route replayed: {pdu.hex()}'
        assert pdu.endswith(expected), f'unexpected unretained route: {pdu.hex()}'
        return
    raise AssertionError(f'live route {expected.hex()} never reached collector')


class Reconnect(unittest.TestCase):
    def test_retained_pre_table_and_unretained_live(self):
        with tempfile.TemporaryDirectory() as directory:
            conf = Path(directory) / 'lab.toml'
            conf.write_text(f'''[global]
runtime_state_dir = "{directory}"
asn = 65001
router_id = "10.0.0.1"
listen_port = 1179
cluster_id = "10.0.0.1"
[global.telemetry]
log_format = "json"
prometheus_addr = "127.0.0.1:9179"
[bmp]
sys_name = "lab"
''' + ''.join(f'''[[bmp.collectors]]
address = "127.0.0.1:{port}"
monitor = ["rib_in_pre"]
reconnect_interval = 1
''' for port in (11019, 11020)) + '''[[neighbors]]
address = "127.0.0.2"
remote_asn = 65001
route_reflector_client = true
retain_pre_policy = true

[[neighbors.import_policy]]
prefix = "203.0.113.0/24"
action = "deny"

[[neighbors.import_policy]]
prefix = "0.0.0.0/0"
le = 32
action = "permit"

[[neighbors]]
address = "127.0.0.3"
remote_asn = 65001
route_reflector_client = true

[[neighbors]]
address = "127.0.0.4"
remote_asn = 65001
''')
            daemon = subprocess.Popen([DAEMON, '--runtime-state-dir', directory, str(conf)])
            try:
                with peer('127.0.0.2') as src, peer('127.0.0.3') as live, peer('127.0.0.4') as dst:
                    attrs = bytes.fromhex('4001010040020602010000fdf2400304c000020140050400000064')
                    src.sendall(update(attrs, PREFIX_REJECTED))
                    src.sendall(update(attrs, PREFIX_ACCEPTED))
                    src.sendall(bgp(2, bytes(4)))
                    live.sendall(update(attrs, PREFIX_OLD))
                    live.sendall(bgp(2, bytes(4)))
                    # Wait for both peers' input to reach the reflector before
                    # opening either BMP listener. No BGP change drives the dump.
                    pending = {PREFIX_ACCEPTED, PREFIX_OLD}
                    while pending:
                        hdr = read(dst, 19)
                        body = read(dst, int.from_bytes(hdr[16:18]) - 19)
                        self.assertNotIn(PREFIX_REJECTED, body)
                        pending = {prefix for prefix in pending if prefix not in body}

                    listeners = [socket.create_server(('127.0.0.1', port)) for port in (11019, 11020)]
                    for listener in listeners:
                        listener.settimeout(10)
                        self.addCleanup(listener.close)
                    old = [PREFIX_OLD]
                    for prefix in (PREFIX_LIVE1, PREFIX_LIVE2):
                        connections = [listener.accept()[0] for listener in listeners]
                        try:
                            for conn in connections:
                                check_pre(conn)
                            live.sendall(update(attrs, prefix))
                            for conn in connections:
                                wait_live(conn, prefix, old)
                            old.append(prefix)
                        finally:
                            for conn in connections:
                                conn.close()
            finally:
                daemon.terminate()
                daemon.wait(timeout=10)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--daemon', default=os.environ.get('RUSTBGPD_BIN', 'rustbgpd'))
    DAEMON = parser.parse_args().daemon
    unittest.main(argv=[sys.argv[0]])
