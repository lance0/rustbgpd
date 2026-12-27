"""Loopback daemon and an RTR cache with a fixed serial."""
import asyncio
from pathlib import Path
from struct import pack, unpack
from peers import HOST, address


def config(role, peers, vrps, bgp, metrics, rtr):
    policies, datasets = max(3, vrps // 500), max(1, vrps // 2000)
    units = (datasets + 15) // 16
    files = []
    for i in range(units):
        ids = range(i * 16, min(datasets, i * 16 + 16))
        text = ''.join(f'dataset prefix-set d{j}\n' for j in ids)
        text += f'policy p{policies - units + i} {{\n'
        text += ''.join(f' term t{j} {{ if route.prefix in d{j} {{ reject }} }}\n' for j in ids)
        files.append(f'policy{i}.rpol')
        Path(files[-1]).write_text(text + ' term rest { accept }\n}\n')
    cwd = Path.cwd()
    mode = 'route_server_client' if role == 'rs' else 'route_reflector_client'
    cluster = f'cluster_id = "{HOST}"' if role == 'rr' else ''
    out = f'''[global]
asn = 65000
router_id = "{HOST}"
listen_port = {bgp}
listen_addresses = ["{HOST}"]
runtime_state_dir = "{cwd}/state"
{cluster}
[global.telemetry]
log_format = "json"
prometheus_addr = "{HOST}:{metrics}"
[global.telemetry.grpc_uds]
path = "{cwd}/api.sock"
[[rpki.cache_servers]]
address = "{HOST}:{rtr}"
[mrt]
output_dir = "{cwd}/mrt"
dump_interval = 86400
compress = false
[peer_groups.g]
hold_time = 0
graceful_restart = false
families = ["ipv4_unicast"]
{mode} = true
[policy]
import_chain = ["p0"]
export_chain = ["p0"]
rpol_files = {files}
[policy.explain]
enabled = true
cache_size = 1000000
[policy.neighbor_sets.n]
peer_groups = ["g"]
'''
    for i in range(datasets):
        Path(f'd{i}.list').write_text(f'10.0.{i}.0/32\n')
        out += f'[policy.datasets.d{i}]\npath = "d{i}.list"\n'
    for i in range(policies - units):
        out += f'''[policy.definitions.p{i}]
default_action = "{'deny' if i == 1 else 'permit'}"
[[policy.definitions.p{i}.statements]]
action = "permit"
match_community = ["64512:42"]
'''
    for n in range(1, peers + 1):
        asn = 65000 if role == 'rr' else (65001 if n in (1, 3) else 65002)
        out += f'[[neighbors]]\naddress = "{address(n)}"\nremote_asn = {asn}\npeer_group = "g"\n'
        if n in (1, 5):
            out += 'families = ["ipv4_unicast", "l3vpn_ipv4_unicast", "l2vpn_evpn"]\n'
        if n == 1:
            out += 'add_path = { receive = true }\nretain_pre_policy = true\n'
        if n == 4:
            out += 'export_policy_chain = ["p1"]\n'
    return out


async def cache(reader, writer, vrps):
    try:
        while True:
            v, kind, sid, length = unpack('!BBHI', await reader.readexactly(8))
            if v not in (1, 2) or (kind, length) not in ((1, 12), (2, 8)):
                break
            query = await reader.readexactly(length - 8)
            writer.write(pack('!BBHI', v, 3, 1, 8))
            if kind == 2 or sid != 1 or int.from_bytes(query) != 1:
                writer.write(b''.join(pack('!BBHIBBBBII', v, 4, 0, 20, 1, 24, 32, 0,
                                           0x0a000000 + i * 256, 65001) for i in range(vrps)))
            writer.write(pack('!BBHIIIII', v, 7, 1, 24, 1, 3600, 600, 7200))
            await writer.drain()
    except (asyncio.IncompleteReadError, ConnectionError):
        pass
    finally:
        writer.close()
