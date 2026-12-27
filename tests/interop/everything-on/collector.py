"""Reconstruct pre-policy input from BMP v3 peer and route monitoring records."""
import socket
import threading
from struct import unpack

from layout import add, ip
import special
import wire


class BMP:
    def __init__(self, s):
        self.s = s
        self.peers = {ip(i): i for i in s.peers}
        self.routes = {}
        self.lock = threading.Lock()
        self.listener = socket.create_server((s.host, s.bmp))
        self.listener.settimeout(.1)
        self.done = False
        self.error = None
        self.thread = threading.Thread(target=self.receive, daemon=True)
        self.thread.start()

    def receive(self):
        try:
            while not self.done:
                try:
                    conn, _ = self.listener.accept()
                except socket.timeout:
                    continue
                with conn, conn.makefile('rb') as stream:
                    with self.lock:
                        self.routes.clear()
                    while header := stream.read(6):
                        version, length, kind = unpack('!BIB', header)
                        if version != 3 or length < 6:
                            raise ValueError(header)
                        body = stream.read(length-6)
                        if kind not in (0, 2) or body[0] or body[1] & 0x50:
                            continue
                        i = self.peers[socket.inet_ntoa(body[22:26])]
                        if kind == 2:
                            with self.lock:
                                self.routes.pop(i, None)
                            continue
                        typ, data = wire.parse_msg(body[42:])
                        if typ != 2:
                            raise ValueError(typ)
                        rows = special.flow_parse(data) if i in (9, 10) else None
                        if rows is None:
                            rows = wire.parse_update(data, add(i))
                        with self.lock:
                            table = self.routes.setdefault(i, {})
                            for f, key, pid, attrs in rows:
                                if not key:
                                    continue
                                if attrs is None:
                                    table.pop((f, key, pid), None)
                                else:
                                    table[f, key, pid] = attrs
        except Exception as error:
            self.error = error

    def check(self):
        if self.error:
            raise self.error
        with self.lock:
            for i in self.s.peers:
                want = {} if i in self.s.down else self.s.sent[i]
                got = self.routes.get(i, {})
                if want != got:
                    for key in want.keys() | got.keys():
                        if got.get(key) != want.get(key):
                            self.why = (i, key, want.get(key), got.get(key), len(want), len(got))
                            return False
        return True

    def close(self):
        self.done = True
        self.listener.close()
        self.thread.join(timeout=2)
