"""A single-VRP RTR cache, a BMP receiver and an unread event stream."""

import asyncio
from contextlib import asynccontextmanager
import os
import struct

import grpc
import rustbgpd_pb2 as pb
import rustbgpd_pb2_grpc as rpc


HOST = os.environ['LAN4'] + '2'


def pdu(kind, field, body=b''):
    return struct.pack('!BBHI', 2, kind, field, len(body) + 8) + body


class Services:
    config = f'''
[rpki]
cache_servers = [{{ address = "{HOST}:3323", refresh_interval = 5, retry_interval = 1, expire_interval = 600 }}]
[bmp]
collectors = [{{ address = "{HOST}:11019", reconnect_interval = 1 }}]
'''

    async def start(self):
        self.gate, self.waiting = asyncio.Event(), asyncio.Event()
        self.gate.set()
        self.session = self.serial = 1
        self.cache, self.collector = set(), {}
        self.rtr = await asyncio.start_server(self.answer, HOST, 3323)
        self.bmp = await asyncio.start_server(self.collect, HOST, 11019)

    async def answer(self, reader, writer):
        self.cache.add(writer)
        try:
            while True:
                ver, kind, sid, size = struct.unpack('!BBHI', await reader.readexactly(8))
                assert ver == 2 and kind in (1, 2) and size in (8, 12), (ver, kind, sid, size)
                await reader.readexactly(size - 8)
                self.waiting.set()
                await self.gate.wait()
                self.waiting.clear()
                if kind == 1 and sid != self.session:
                    writer.write(pdu(8, 0))  # Cache Reset
                    continue
                writer.write(pdu(3, self.session))
                if kind == 2:
                    writer.write(pdu(4, 0, struct.pack('!BBBxII', 1, 24, 24, 0xc0000200, 65000)))
                writer.write(pdu(7, self.session, struct.pack('!IIII', self.serial, 5, 1, 600)))
                await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            self.cache.discard(writer)
            writer.close()

    async def collect(self, reader, writer):
        self.collector[writer] = 0
        try:
            while True:
                ver, size, kind = struct.unpack('!BIB', await reader.readexactly(6))
                assert ver == 3 and 6 <= size <= 1 << 20
                await reader.readexactly(size - 6)
                if kind == 0:
                    self.collector[writer] += 1
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            del self.collector[writer]
            writer.close()

    async def healthy(self, api):
        # Sending End of Data does not show that the daemon accepted it.
        return any(self.collector.values()) and await api.accepted(self.session, self.serial)

    @asynccontextmanager
    async def fault(self, name):
        if name == 'slow-rtr':
            self.serial += 1
            self.gate.clear()
            for writer in self.cache:
                writer.write(pdu(0, self.session, struct.pack('!I', self.serial)))
            await asyncio.wait_for(self.waiting.wait(), 7)
            try:
                yield
            finally:
                self.gate.set()
        elif name == 'restart-rtr':
            self.session += 1
            for writer in self.cache:
                writer.close()
            yield
        elif name == 'bmp':
            for writer in self.collector:
                writer.transport.pause_reading()
                self.collector[writer] = 0
            try:
                yield
            finally:
                for writer in self.collector:
                    writer.transport.resume_reading()
        else:
            assert name == 'stream'
            async with grpc.aio.insecure_channel('unix:/run/lab/grpc.sock') as channel:
                call = rpc.EventServiceStub(channel).WatchEvents(pb.WatchEventsRequest(categories=[1]))
                await asyncio.wait_for(call.initial_metadata(), 5)
                assert not call.done()
                yield
                call.cancel()
