#!/usr/bin/env python3
"""Require Peer De-configured on removal, using only loopback and Python."""

from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

from vendor_stimulus import message, receive


def main():
    binary = Path(sys.argv[1]).resolve()
    with tempfile.TemporaryDirectory() as directory:
        config = Path(directory) / 'lab.toml'
        base = f'''config_epoch = 2
[global]
asn = 65000
router_id = "192.0.2.1"
listen_addresses = ["127.0.0.1"]
listen_port = 11790
runtime_state_dir = "{directory}"
[global.telemetry]
log_format = "json"
'''
        config.write_text(base + '''[[neighbors]]
address = "127.0.0.2"
remote_asn = 65000
''')
        client = None
        daemon = subprocess.Popen([binary, config], stdout=subprocess.DEVNULL)
        try:
            for _ in range(100):
                if daemon.poll() is not None:
                    raise RuntimeError('daemon exited before OPEN')
                try:
                    client = socket.create_connection(('127.0.0.1', 11790), 5, ('127.0.0.2', 0))
                    break
                except ConnectionRefusedError:
                    time.sleep(.05)
            if client is None:
                raise TimeoutError('no BGP listener')
            # AS 65000, hold 90, ID 192.0.2.2, no capabilities (no GR wrapper).
            client.sendall(message(1, bytes.fromhex('04fde8005ac000020200')))
            if receive(client)[0] != 1 or receive(client)[0] != 4:
                raise ValueError('OPEN handshake failed')
            client.sendall(message(4))
            cli = [binary.with_name('rbgp'), '-s', f'unix://{directory}/grpc.sock']
            for _ in range(50):
                state = subprocess.check_output([*cli, 'neighbor', '127.0.0.2', '-j'], text=True)
                if '"Established"' in state:
                    break
                time.sleep(.1)
            else:
                raise ValueError('session never established')
            config.write_text(base)
            subprocess.run([*cli, 'reload'], check=True)
            try:
                while True:
                    receive(client)
            except ConnectionError as exc:
                if str(exc) != 'NOTIFICATION 0603':
                    raise AssertionError(f'expected NOTIFICATION 0603, got {exc}') from exc
                print('PASS: Cease / Peer De-configured (0603)')
        finally:
            if client:
                client.close()
            daemon.terminate()
            daemon.wait(timeout=10)


if __name__ == '__main__':
    main()
