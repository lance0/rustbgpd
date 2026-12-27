#!/usr/bin/env python3
"""Fixed BGP inputs for the vendor trials. No vendor software on this node."""

from ipaddress import ip_address, ip_network
from pathlib import Path
from select import select
import socket
from struct import pack, unpack
import sys
import time

from m105_capture_oracle import capabilities


V4, V6 = (1, 1), (2, 1)
EVPN, LS, RTC = (25, 70), (16388, 71), (1, 132)
RD = pack('!HHI', 0, 65000, 100)
RT = bytes.fromhex('0002fde800000064')
VXLAN = bytes.fromhex('030c000000000008')
ESI = bytes.fromhex('00020000000005000001')


def message(kind, body=b''):
    return b'\xff' * 16 + pack('!HB', 19 + len(body), kind) + body


def attr(flags, code, value):
    if len(value) > 255:
        return pack('!BBH', flags | 16, code, len(value)) + value
    return bytes([flags, code, len(value)]) + value


def prefix(text):
    net = ip_network(text)
    return bytes([net.prefixlen]) + net.network_address.packed[:(net.prefixlen + 7) // 8]


def tlv(code, value):
    return pack('!HH', code, len(value)) + value


def fixtures(rr, asn, ip, v6, link_local, enhe):
    """Yield (AFI/SAFI, description, UPDATE); each has one NLRI."""
    def announce(family, name, nlri, nh, extra=b'', path=()):
        seq = (() if rr else (asn,)) + path
        path_bytes = bytes([2, len(seq)]) + b''.join(pack('!I', n) for n in seq) if seq else b''
        attrs = attr(64, 1, b'\0') + attr(64, 2, path_bytes)
        if rr:
            attrs += attr(64, 5, pack('!I', 100))
        if family == V4 and nh == ip:
            attrs += attr(64, 3, ip)
        else:
            reach = pack('!HBB', *family, len(nh)) + nh + b'\0' + nlri
            attrs += attr(128, 14, reach)
            nlri = b''
        attrs += extra
        return family, name, message(2, pack('!HH', 0, len(attrs)) + attrs + nlri)

    for index, extra in [
        (10, attr(192, 8, pack('!HHHH', 65000, 10, 65000, 20))),
        (11, attr(192, 32, pack('!III', 4200000005, 100, 1))),
        (12, attr(192, 16, RT)),
        (13, attr(192, 8, pack('!HH', 65535, 666))),
        (14, attr(192, 8, pack('!HH', 65535, 0))),
        (15, attr(192, 250, b'vendor-stimulus')),
        (16, b''),
        (18, attr(128, 4, pack('!I', 50))),
    ]:
        name = f'203.0.113.{index}/32'
        path = tuple(range(64512, 64592)) if index == 16 else ()
        yield announce(V4, name, prefix(name), ip, extra, path)
    if enhe:
        yield announce(V4, 'RFC8950', prefix('203.0.113.17/32'), v6)
    yield announce(V6, 'global', prefix('2001:db8:5:1::/64'), v6)
    yield announce(V6, 'global + link-local', prefix('2001:db8:5:2::/64'), v6 + link_local)
    if not rr:
        return

    yield announce(RTC, 'target:65000:100', b'\x60' + pack('!I', asn) + RT, ip)
    for afi, nh, vpn, labeled in [(1, ip, '203.0.113.128/25', '203.0.113.64/32'),
                                   (2, v6, '2001:db8:5:100::/64', '2001:db8:5:200::/64')]:
        for safi, name, rd, label in [(128, vpn, RD, 99 + afi), (4, labeled, b'', 199 + afi)]:
            p = prefix(name)
            stack = ((label << 4) | 1).to_bytes(3, 'big') + rd
            nlri = bytes([p[0] + 8 * len(stack)]) + stack + p[1:]
            yield announce((afi, safi), name, nlri, bytes(len(rd)) + nh, attr(192, 16, RT) if rd else b'')

    vni = (100).to_bytes(3, 'big')
    tag = pack('!I', 100)
    for kind, value, communities, extra in [
        (1, ESI + tag + vni, RT, b''),
        (2, bytes(10) + tag + bytes.fromhex('3002000000000520cb007137') + vni, RT, b''),
        (3, tag + b'\x20' + ip, RT, attr(192, 22, b'\x00\x06' + vni + ip)),
        (4, ESI + b'\x20' + ip, bytes.fromhex('0602020000000005'), b''),
        (5, bytes(14) + prefix('203.0.113.65/32') + bytes(4) + vni, RT, b''),
    ]:
        nlri = bytes([kind, len(RD + value)]) + RD + value
        yield announce(EVPN, f'EVPN {kind}', nlri, ip, attr(192, 16, communities + VXLAN) + extra)
    descriptors = tlv(512, pack('!I', asn)) + tlv(515, bytes.fromhex('000000000001'))
    node = tlv(1, pack('!BQ', 2, 1) + tlv(256, descriptors))
    yield announce(LS, 'IS-IS node', node, ip, attr(128, 29, tlv(1026, b'vendor-stimulus')))


def receive(sock):
    def read_exactly(n):
        data = bytearray()
        while len(data) < n:
            part = sock.recv(n - len(data))
            if not part:
                raise ConnectionError('closed')
            data.extend(part)
        return bytes(data)
    length, kind = unpack('!HB', read_exactly(19)[16:])
    body = read_exactly(length - 19)
    if kind == 3:
        raise ConnectionError('NOTIFICATION ' + body.hex())
    return kind, body


def session(sock, rr, local, v6, link_local):
    ip = ip_address(local).packed
    asn = 4200000001 if rr else 4200000005
    families = [V4, V6] + ([(1, 4), (2, 4), (1, 128), (2, 128), RTC, EVPN, LS] if rr else [])
    caps = b''.join(pack('!BBHBB', 1, 4, afi, 0, safi) for afi, safi in families)
    caps += bytes.fromhex('02000506000100010002') + pack('!BBI', 65, 4, asn)
    sock.sendall(message(1, pack('!BHH4sBBB', 4, 23456, 45, ip, len(caps) + 2, 2, len(caps)) + caps))
    kind, body = receive(sock)
    if kind != 1:
        raise ValueError('expected OPEN')
    offered = capabilities(body)
    negotiated = {(int.from_bytes(mp[:2], 'big'), mp[3]) for mp in offered[1]}
    enhe = any(bytes.fromhex('000100010002') in value for value in offered.get(5, []))
    sock.sendall(message(4))
    if receive(sock)[0] != 4:
        raise ValueError('expected KEEPALIVE')
    routes = list(fixtures(rr, asn, ip, v6, link_local, enhe))
    for family, name, data in routes:
        if family in negotiated:
            sock.sendall(data)
            print('sent', family, name, data.hex())
    deadline = time.monotonic()
    while True:
        if time.monotonic() >= deadline:
            sock.sendall(message(4))
            deadline = time.monotonic() + 8
        if not select([sock], [], [], max(0, deadline - time.monotonic()))[0]:
            continue
        kind, body = receive(sock)
        if kind == 5:
            afi, _, safi = unpack('!HBB', body[:4])
            for family, name, data in routes:
                if family != (afi, safi) or family not in negotiated:
                    continue
                if name == '203.0.113.18/32':
                    # One write, two messages. A changed MED distinguishes
                    # the new announcement from a stale pre-refresh entry.
                    nlri = prefix(name)
                    withdraw = message(2, pack('!H', len(nlri)) + nlri + b'\0\0')
                    data = withdraw + data[:-6] + b'\x33' + data[-5:]
                    print('withdraw and replace', name, data.hex())
                sock.sendall(data)


def main(rr):
    net = 72 if rr else 71
    local = f'10.203.{net}.5'
    v6 = ip_address(f'2001:db8:{net}::5').packed
    link_local = next(bytes.fromhex(row.split()[0]) for row in Path('/proc/net/if_inet6').read_text().splitlines()
                      if row.startswith('fe80') and row.endswith('eth1'))
    while True:
        try:
            with socket.create_connection((f'10.203.{net}.1', 179), 10, (local, 0)) as sock:
                session(sock, rr, local, v6, link_local)
        except OSError as error:
            print(error)
            time.sleep(1)


if __name__ == '__main__':
    main(sys.argv[1] == 'rr')
