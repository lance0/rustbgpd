"""Private RTR and BMP listeners. Keep ports reserved through outages."""

import json
import socket
import socketserver
import struct
import threading

import wire


def pdu(version, kind, session, body=b''):
    return struct.pack('!BBHI', version, kind, session, len(body) + 8) + body


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        server = self.server
        with server.lock:
            if not server.online:
                return
            server.clients.add(self.request)
        try:
            if server.cache:
                self.answer()
            else:
                self.collect()
        except (EOFError, ConnectionError):
            pass
        finally:
            with server.lock:
                server.clients.discard(self.request)
                server.ready.discard(self.request)

    def answer(self):
        while True:
            version, kind, sid, length = struct.unpack('!BBHI', wire.exact(self.request, 8))
            assert version in (1, 2) and kind in (1, 2) and length in (8, 12)
            wire.exact(self.request, length - 8)
            epoch = self.server.epoch
            if kind == 1 and sid != epoch:
                self.request.sendall(pdu(version, 8, 0))
                continue
            data = pdu(version, 3, epoch)
            if kind == 2:
                data += pdu(version, 4, 0, struct.pack('!BBBxII', 1, 8, 32, 20 << 24, 64511))
            self.request.sendall(data + pdu(version, 7, epoch, struct.pack('!IIII', 1, 5, 1, 600)))

    def collect(self):
        while True:
            version, size, kind = struct.unpack('!BIB', wire.exact(self.request, 6))
            assert version == 3 and 6 <= size <= 1 << 20
            wire.exact(self.request, size - 6)
            if kind == 4:
                with self.server.lock:
                    self.server.ready.add(self.request)


class Listener(socketserver.ThreadingTCPServer):
    daemon_threads = True

    def __init__(self, cache):
        super().__init__(('127.0.0.1', 0), Handler)
        self.cache, self.online, self.epoch = cache, True, 1
        self.lock = threading.Lock()
        self.clients, self.ready = set(), set()
        self.error = False
        self.address = '127.0.0.1:%d' % self.server_address[1]
        threading.Thread(target=self.serve_forever, args=(.02,), daemon=True).start()

    def handle_error(self, request, client_address):
        self.error = True
        super().handle_error(request, client_address)

    def drop(self):
        with self.lock:
            self.online = False
            self.epoch += 1
            for conn in self.clients:
                conn.shutdown(socket.SHUT_RDWR)
            self.ready.clear()


class Services:
    def __init__(self):
        self.cache, self.bmp = Listener(True), Listener(False)
        self.config = f'''
[rpki]
cache_servers = [{{ address = "{self.cache.address}", refresh_interval = 5, retry_interval = 1, expire_interval = 600 }}]
[bmp]
collectors = [{{ address = "{self.bmp.address}", reconnect_interval = 1 }}]
'''

    def ready(self, x):
        def connected():
            assert not self.cache.error and not self.bmp.error
            row, = x.call('ListCaches').caches
            return (self.bmp.ready and row.connected and row.accepted.session_id == self.cache.epoch
                    and row.accepted.serial == 1 and row.accepted.vrp_v4_count == 1)
        x.until(connected)

    def prepare(self, event, x):
        if event == 'cache-return':
            self.cache.drop()
            x.until(lambda: not x.call('ListCaches').caches[0].connected)

    def begin(self, event):
        if event == 'collector-gone':
            self.bmp.drop()
        elif event == 'cache-loss':
            self.cache.drop()
        else:
            self.cache.online = True

    def restarting(self, x):
        self.fallback = not self.cache.online
        if not self.fallback:
            x.until(lambda: x.call('ListCaches').caches[0].accepted.protocol_version == 2)
            return

        # The same cache served v2 before the restart. A closed TCP
        # connection cannot tell the operator what versions it supports.
        def diagnosis():
            for line in x.log_lines():
                if 'falling back to v1' in line:
                    return json.loads(line)['fields']

        fields = x.until(diagnosis)
        assert 'does not support' not in fields['message'] and fields.get('error'), fields

    def recover(self, x):
        self.cache.online = self.bmp.online = True
        self.ready(x)
        version = 1 if x.boot == 2 and self.fallback else 2
        assert x.call('ListCaches').caches[0].accepted.protocol_version == version

    def close(self):
        for server in (self.cache, self.bmp):
            server.shutdown()
            server.server_close()
