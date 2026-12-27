"""Inbound loopback sessions for the two lab configurations."""

import select
import socket
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "daemon-comparison"))
import wire


def receive(sock):
    head = sock.recv(19, socket.MSG_WAITALL)
    if len(head) != 19:
        raise EOFError(f"{sock.getsockname()} disconnected")
    size = int.from_bytes(head[16:18], "big")
    kind, payload = wire.parse_msg(head + sock.recv(size - 19, socket.MSG_WAITALL))
    if kind == 3:
        raise RuntimeError(f"{sock.getsockname()} received NOTIFICATION {payload[:2].hex()}")
    return kind


def maintain(sockets, stop):
    # Both lab configs negotiate 90 seconds. Keep draining UPDATEs while the
    # foreground client runs, including during a slow operation.
    deadline = time.monotonic() + 25
    while not stop.is_set():
        for sock in select.select(sockets, [], [], 0.1)[0]:
            receive(sock)
        if time.monotonic() >= deadline:
            for sock in sockets:
                sock.sendall(wire.msg(4))
            deadline += 25


@contextmanager
def peers(config, count):
    if not count:
        yield
        return
    sockets = []
    with ExitStack() as stack:
        for peer in config["neighbors"]:
            addr = peer["address"]
            if ":" in addr or peer.get("md5_password"):
                continue
            sock = stack.enter_context(socket.socket())
            sock.settimeout(10)
            sock.bind((addr, 0))
            sock.connect(("127.0.0.1", config["global"]["listen_port"]))
            rs = peer.get("route_server_client")
            families = ["v4"] if rs else ["v4", "v6"]
            sock.sendall(wire.open_msg(peer["remote_asn"], addr, families, False, role=2 if rs else None))
            assert receive(sock) == 1, addr
            sock.sendall(wire.msg(4))
            assert receive(sock) == 4, addr
            sockets.append(sock)
            if len(sockets) == count:
                break
        assert len(sockets) == count
        stop = threading.Event()
        with ThreadPoolExecutor(1) as pool:
            reader = pool.submit(maintain, sockets, stop)
            try:
                yield
            finally:
                stop.set()
                reader.result()
