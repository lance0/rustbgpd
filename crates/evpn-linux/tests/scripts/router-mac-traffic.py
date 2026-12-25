"""Send UDP packets from `vrf-test` and watch them leave on `uplink`.

Arguments: 4 or 6, the source address, then HOST=VTEP for each destination.
Prints "ready", runs until stdin closes, then prints for each host:
HOST, packets to its VTEP, packets to another VTEP, longest gap in ms.
"""

import ipaddress
import socket
import struct
import sys
import threading
import time

V6 = sys.argv[1] == "6"
GOOD = dict(arg.split("=") for arg in sys.argv[3:])
# Length of the IP header and place of the destination address in it.
IP, DST = (40, slice(24, 40)) if V6 else (20, slice(16, 20))
stop = threading.Event()
seen = {host: [] for host in GOOD}
wrong = {host: 0 for host in GOOD}

capture = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
capture.setsockopt(socket.SOL_SOCKET, 33, 64 << 20)  # SO_RCVBUFFORCE
capture.bind(("uplink", 0))
capture.settimeout(0.3)


def address(header):
    return str(ipaddress.ip_address(header[DST]))


def watch():
    while True:
        try:
            frame = capture.recv(2048)
        except TimeoutError:
            if stop.is_set():
                return
            continue
        now = time.monotonic()
        outer = frame[14:]
        inner = outer[IP + 8 + 8 + 14 :]  # after UDP, VXLAN and Ethernet
        if len(inner) < IP + 8 + 8 or (host := address(inner)) not in GOOD:
            continue
        if address(outer) == GOOD[host]:
            seen[host].append(now)
        else:
            wrong[host] += 1


def send():
    family = socket.AF_INET6 if V6 else socket.AF_INET
    sender = socket.socket(family, socket.SOCK_DGRAM)
    sender.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"vrf-test")
    sender.bind((sys.argv[2], 0))
    sender.setblocking(False)
    number = 0
    while not stop.is_set():
        number += 1
        for host in GOOD:
            try:
                sender.sendto(struct.pack("!Q", number), (host, 9))
            except OSError:
                pass  # no route or no neighbor at this moment
        time.sleep(0.0002)


threads = [threading.Thread(target=watch), threading.Thread(target=send)]
for thread in threads:
    thread.start()
print("ready", flush=True)
sys.stdin.read()
stop.set()
for thread in threads:
    thread.join()
for host, times in seen.items():
    gap = max((b - a for a, b in zip(times, times[1:])), default=0)
    print(host, len(times), wrong[host], f"{gap * 1000:.2f}", flush=True)
