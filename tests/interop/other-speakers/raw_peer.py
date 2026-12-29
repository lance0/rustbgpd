"""Raw BGP peer for attribute and encoding checks."""
import socket
import struct
import sys
import time

MARKER = b'\xff' * 16


def msg(mtype, body=b''):
    return MARKER + struct.pack('!HB', len(body) + 19, mtype) + body


def open_msg(asn, router_id, caps):
    opt = b''
    for code, value in caps:
        opt += bytes([2, len(value) + 2, code, len(value)]) + value
    body = struct.pack('!BHHIB', 4, 23456 if asn > 65535 else asn, 30,
                       struct.unpack('!I', socket.inet_aton(router_id))[0], len(opt)) + opt
    return msg(1, body)


class Reader:
    """Buffer partial messages so a timeout does not lose consumed bytes."""

    def __init__(self, sock):
        self.sock = sock
        self.buffer = bytearray()

    def read(self, n):
        while len(self.buffer) < n:
            part = self.sock.recv(4096)
            if not part:
                raise EOFError
            self.buffer.extend(part)

    def message(self):
        self.read(19)
        if self.buffer[:16] != MARKER:
            raise ValueError('bad marker')
        length, mtype = struct.unpack('!HB', self.buffer[16:19])
        # Our OPEN advertises Extended Message; the length is already a u16.
        if length < 19:
            raise ValueError('bad length')
        self.read(length)
        body = bytes(self.buffer[19:length])
        del self.buffer[:length]
        return mtype, body


def main():
    mode, server, asn, router_id, local6 = sys.argv[1:6]
    asn = int(asn)
    caps = [
        (1, struct.pack('!HBB', 1, 0, 1)),
        (1, struct.pack('!HBB', 2, 0, 1)),
        (1, struct.pack('!HBB', 1, 0, 1)),
        (65, struct.pack('!I', asn)),
        (65, struct.pack('!I', asn)),
        (2, b''),
        (2, b''),
        (6, b''),
        (200, b'\xaa\xbb'),
        (200, b'\xaa\xbb'),
    ]
    s = socket.create_connection((server, 179), timeout=10)
    s.settimeout(0.5)
    reader = Reader(s)
    s.sendall(open_msg(asn, router_id, caps))
    saw_open = False
    saw_keepalive = False
    deadline = time.time() + 10
    while not (saw_open and saw_keepalive) and time.time() < deadline:
        try:
            mtype, body = reader.message()
        except socket.timeout:
            continue
        if mtype == 1:
            saw_open = True
        elif mtype == 4:
            saw_keepalive = True
        elif mtype == 3:
            print('NOTIFICATION', body.hex(), flush=True)
            return 2
    if not (saw_open and saw_keepalive):
        print('no handshake', flush=True)
        return 3
    s.sendall(msg(4))
    if mode == 'send':
        with open('/lab/send.hex') as f:
            for line in f:
                line = line.strip()
                if line:
                    s.sendall(bytes.fromhex(line))
        end = time.time() + 2
        while time.time() < end:
            try:
                mtype, body = reader.message()
                if mtype == 3:
                    print('NOTIFICATION', body.hex(), flush=True)
            except socket.timeout:
                continue
            except EOFError:
                print('EOF', flush=True)
                break
    elif mode == 'recv':
        open('/lab/ready', 'w').close()
        log = open('/lab/rx.log', 'w')
        end = time.time() + 12
        while time.time() < end:
            try:
                mtype, body = reader.message()
            except socket.timeout:
                continue
            except EOFError:
                log.write('EOF\n')
                break
            log.write(f'{mtype} {body.hex()}\n')
            log.flush()
        log.write('DONE\n')
        log.close()
    s.close()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
