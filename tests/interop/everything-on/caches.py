"""Two independent RTR v2 caches. A new session ID forces a new full transfer."""
import socket
from struct import pack, unpack
import threading
import rustbgpd_pb2 as pb
import rustbgpd_pb2_grpc as rpc


def config(s):
    return '[rpki]\nlocal_revalidation = true\n' + ''.join(f'''
[[rpki.cache_servers]]
address = "{s.host}:{port}"
retry_interval = 1
''' for port in s.rtr)


class Cache:
    def __init__(self, host, port, invalid, session):
        self.port, self.session = port, session
        self.invalid = invalid
        self.lock = threading.Lock()
        self.synced = False
        self.done = False
        self.client = None
        self.listener = socket.create_server((host, port))
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self):
        while not self.done:
            try:
                conn, _ = self.listener.accept()
                with conn, conn.makefile('rb') as stream:
                    with self.lock:
                        if self.done:
                            return
                        self.client = conn
                    while header := stream.read(8):
                        version, kind, session, size = unpack('!BBHI', header)
                        body = stream.read(size-8)
                        if version != 2 or kind not in (1, 2):
                            raise ValueError((header, body))
                        with self.lock:
                            if kind == 1 and session != self.session:
                                conn.sendall(pack('!BBHI', 2, 8, 0, 8))
                                continue
                            data = pack('!BBHI', 2, 3, self.session, 8)
                            if kind == 2:
                                data += pack('!BBHIBBBx4sI', 2, 4, 0, 20, 1, 24, 24,
                                             socket.inet_aton('10.40.0.0'), 65200 + self.invalid)
                                data += pack('!BBBxIII', 2, 11, 1, 16, 65200, 65101)
                            conn.sendall(data + pack('!BBHIIIII', 2, 7, self.session, 24, 1, 600, 1, 7200))
                            self.synced = True
            except OSError:
                if not self.done and not self.client:
                    raise
            finally:
                with self.lock:
                    self.client = None
                    self.synced = False

    def change(self, invalid):
        with self.lock:
            self.invalid = invalid
            self.session += 1
            self.synced = False
            assert self.client is not None
            self.client.sendall(pack('!BBHII', 2, 0, self.session, 12, 1))

    def close(self):
        with self.lock:
            self.done = True
            self.listener.shutdown(socket.SHUT_RDWR)
            self.listener.close()
            if self.client and self.client.fileno() >= 0:
                self.client.shutdown(socket.SHUT_RDWR)
        self.thread.join()


class Caches:
    def __init__(self, s):
        self.s = s
        self.servers = [Cache(s.host, port, s.invalid, i) for i, port in enumerate(s.rtr, 1)]

    def change(self):
        for server in self.servers:
            server.change(self.s.invalid)

    def restart(self):
        server = self.servers.pop(0)
        server.close()
        self.servers.append(Cache(self.s.host, server.port, self.s.invalid, server.session+1))

    def check(self):
        if not all(server.synced for server in self.servers):
            return False
        state = rpc.RpkiServiceStub(self.s.channel).ListCaches(pb.ListRpkiCachesRequest(), timeout=3)
        return state.complete and len(state.caches) == 2 and {
            (c.address, c.accepted.session_id) for c in state.caches if c.connected and
            c.accepted.protocol_version == 2 and c.accepted.vrp_v4_count == c.accepted.aspa_count == 1
        } == {(f'{self.s.host}:{server.port}', server.session) for server in self.servers}

    def close(self):
        for server in self.servers:
            server.close()
