"""One isolated client per case. Generated modules live in the run directory."""
import json
import os
import socket
import sys
from time import monotonic

import grpc
from google.protobuf.json_format import ParseDict
from google.protobuf.message_factory import GetMessageClass
import rustbgpd_pb2 as api
from github.com.openconfig.gnmi.proto.gnmi import gnmi_pb2 as gnmi
from peers import address

methods = {m.name: m for module in (api, gnmi)
           for service in module.DESCRIPTOR.services_by_name.values() for m in service.methods}


def connect(wide=False):
    return grpc.insecure_channel(os.environ['RUSTBGPD_ADDR'], options=[
        ('grpc.default_authority', 'localhost'), ('grpc.max_receive_message_length', (64 if wide else 4) << 20)])


def call(channel, name, body, timeout=30.0):
    method = methods[name]
    request = GetMessageClass(method.input_type)
    response = GetMessageClass(method.output_type)
    mode = lambda stream: 'stream' if stream else 'unary'
    bind = getattr(channel, mode(method.client_streaming) + '_' + mode(method.server_streaming))
    rpc = bind('/' + method.containing_service.full_name + '/' + name,
               request.SerializeToString, response.FromString)
    if method.client_streaming and isinstance(body, dict):
        body = [body]
    data = (ParseDict(b, request()) for b in body) if method.client_streaming else ParseDict(body, request())
    return rpc(data, timeout=timeout)


def walk(channel, name, body, rows):
    # Check the generated key space, not just the daemon's own totals.
    # The probe comes from peer 3. Peer 1 supplies only bulk paths.
    probe = (name in ('ListBestRoutes', 'ListAdvertisedRoutes')
             or (name == 'ListReceivedRoutes' and 'neighbor_address' not in body))
    bulk = rows - int(probe)
    seen = bytearray(rows)
    total = size = largest = 0
    while True:
        page = call(channel, name, body)
        n = page.ByteSize()
        size += n
        largest = max(largest, n)
        if page.total_count != rows:
            raise ValueError(f'{page.total_count=} expected {rows}')
        for row in (page.neighbors if name == 'ListNeighbors' else page.routes):
            if name == 'ListNeighbors':
                key = int.from_bytes(socket.inet_aton(row.config.address)) - 0x7f650001
            elif name == 'ListBestEvpnRoutes':
                key = int(row.mac.replace(':', ''), 16) - (2 << 40)
            else:
                ip = row.prefix.partition('/')[0]
                key = int.from_bytes(socket.inet_aton(ip), 'big') - 0x0a000000
                if probe and ip == '198.51.100.9':
                    key = bulk
                elif not 0 <= key < bulk:
                    raise ValueError(f'unexpected prefix {ip}')
            if not 0 <= key < rows or seen[key]:
                raise ValueError(f'invalid or duplicate {key}')
            seen[key] = 1
            total += 1
        if not page.next_page_token:
            break
        body['page_token'] = page.next_page_token
    if total != rows:
        raise ValueError(f'{total=} expected {rows}')
    return size, largest


def subscriptions(channel, count, peers):
    from cases import GN_CHANGE
    sub = dict(path=GN_CHANGE, mode='ON_CHANGE')
    req = [dict(subscribe=dict(subscription=[sub], encoding='JSON_IETF'))]
    streams = [call(channel, 'Subscribe', req) for _ in range(count)]
    return read_streams(streams, 'Subscribe', peers)


def read_streams(streams, name, peers=None):
    size = largest = 0
    try:
        for stream in streams:
            updates = 0
            for msg in stream:
                n = msg.ByteSize()
                size += n
                largest = max(largest, n)
                if name == 'WatchEvents' or msg.sync_response:
                    break
                updates += len(msg.update.update)
            else:
                raise ValueError('missing event or sync response')
            if peers is not None and updates != peers:
                raise ValueError(f'incomplete snapshot: {updates}/{peers}')
    finally:
        for stream in streams:
            stream.cancel()
    return size, largest


def measure(channel, name, body, action, count):
    if action == 'walk':
        return walk(channel, name, body.copy(), count)
    if action == 'all':
        for i in reversed(range(1, count + 1)):
            call(channel, name, dict(address=address(i)))
        return 0, 0
    if action.startswith('snapshot'):
        return subscriptions(channel, int(action.split(':')[1]), count)
    result = call(channel, name, body, 0.001 if action == 'deadline' else 30)
    return read_streams([result], name) if methods[name].server_streaming else (result.ByteSize(),) * 2


if __name__ == '__main__':
    name, body, action, count = json.loads(input())
    with connect(action == 'wide') as channel:
        grpc.channel_ready_future(channel).result(10)
        for line in sys.stdin:
            start = monotonic()
            n = size = largest = 0
            status = 'ok'
            try:
                while n < 1 or (line.startswith('loop') and (n < 2 or monotonic() - start < .08)):
                    size, largest = measure(channel, name, body, action, count)
                    n += 1
            except grpc.RpcError as e:
                status = e.code().name + ': ' + (e.details() or '')[:180]
            except ValueError as e:
                status = str(e)[:180]
            end = monotonic()
            result = dict(ms=round(1000 * (end - start), 3), calls=n, size=size, largest=largest, status=status)
            if action == 'deadline':
                call(channel, 'ListBestRoutes', dict(page_size=1))
                result['next_page_ms'] = round(1000 * (monotonic() - end), 3)
            print(json.dumps(result), flush=True)
