"""Single-helper regression. No other source can delay the helper's End-of-RIB."""
import asyncio
import subprocess
from time import monotonic

from driver import CONFIG, STATE, cli
from peers import wire
from saved import PREFIX


async def establish(process):
    while process.poll() is None:
        try:
            reader, writer = await asyncio.open_connection('127.0.0.1', 1179, local_addr=('127.82.0.5', 0))
            break
        except ConnectionRefusedError:
            await asyncio.sleep(.01)
    else:
        raise RuntimeError('service exited before accepting the helper')
    writer.write(wire.open_msg(65000, '192.0.2.5', ['v4'], False, restart=30))
    restarting = None
    while True:
        header = await reader.readexactly(19)
        body = await reader.readexactly(int.from_bytes(header[16:18], 'big') - 19)
        kind, body = wire.parse_msg(header + body)
        if kind == 1:
            restarting = wire.parse_open(body, details=True)[-1]['restarting']
            writer.write(wire.msg(4))
        elif kind == 4:
            writer.write(wire.eor('v4'))
        elif kind == 2 and body == bytes(4):
            return restarting, reader, writer
        else:
            raise AssertionError((kind, body))


async def main():
    STATE.mkdir(mode=0o700)
    CONFIG.write_text('''config_epoch = 2
[global]
asn = 65000
router_id = "192.0.2.2"
listen_port = 1179
listen_addresses = ["127.0.0.1"]
runtime_state_dir = "/state"
[global.telemetry]
log_format = "text"
[global.telemetry.grpc_uds]
path = "/state/grpc.sock"
[[neighbors]]
address = "127.82.0.5"
remote_asn = 65000
families = ["ipv4_unicast"]
graceful_restart = true
gr_restart_time = 30
gr_eor_grace_time = 3
''')
    # First crash: no marker. Second crash: inside the previous restart window.
    for action, marked in [('kill', False), ('prepare', False), ('kill', True), ('end', True)]:
        start = monotonic()
        with subprocess.Popen(['rustbgpd', CONFIG]) as process:
            try:
                restarting, reader, writer = await asyncio.wait_for(establish(process), 10)
                elapsed = monotonic() - start
                print(f'{action}: R={restarting} EOR={elapsed:.3f}s', flush=True)
                if restarting != marked or (marked and elapsed < 3):
                    raise AssertionError((action, restarting, elapsed))
                # No bulk feed here: a full ring cannot evict the evidence.
                if PREFIX in cli('events', '--prefix', PREFIX):
                    raise AssertionError('route history crossed a restart')
                if action == 'kill':
                    cli('rib', 'add', PREFIX, '--next-hop', '192.0.2.33', '--as-path', '64496')
                    if PREFIX not in cli('events', '--prefix', PREFIX):
                        raise AssertionError('missing event before crash')
                if action == 'prepare':
                    cli('prepare-restart')
                    process.terminate()
                    if await asyncio.wait_for(reader.read(), 3):
                        raise AssertionError('expected silent close')
                    writer.close()
                    if process.wait(timeout=5):
                        raise RuntimeError('prepared stop failed')
            finally:
                process.kill()
        writer.close()


if __name__ == '__main__':
    asyncio.run(main())
