"""Expected IPv4 exports, independent of rustbgpd's RIB and counters."""
import struct
from functools import lru_cache
from ipaddress import IPv4Address
from time import monotonic

SOURCE = 3
LOCAL = (4, 5, 6)
VENDORS = tuple(range(10, 15))
NAMES = dict(zip((SOURCE, *LOCAL, *VENDORS),
                 ('source', 'plain-GR', 'LLGR', 'no-GR', 'FRR', 'BIRD2', 'BIRD3', 'GoBGP', 'OpenBGPD')))
BASE = int(IPv4Address('20.0.0.0'))
CHURN = int(IPv4Address('22.0.0.1'))
API = int(IPv4Address('198.51.100.99'))


@lru_cache(maxsize=4)
def fixed(vendor, filtered):
    # Two other slots: an incarnation-specific route and a changing MED.
    return frozenset(range(BASE + int(filtered), BASE + (128 if vendor else 99_998)))


def witness(epoch):
    return int(IPv4Address('21.0.0.0')) + epoch


def cidr(ip):
    return f'{IPv4Address(ip)}/32'


def spans(ips):
    """Lossless, inclusive ranges even if a whole table is missing."""
    runs = []
    for ip in sorted(ips):
        if runs and runs[-1][1] == ip - 1:
            runs[-1][1] = ip
        else:
            runs.append([ip, ip])
    return [cidr(lo) if lo == hi else f'{IPv4Address(lo)}-{IPv4Address(hi)}' for lo, hi in runs]


def wanted(epoch, filtered):
    return {cidr(ip) for ip in fixed(True, filtered) | {witness(epoch), CHURN}}


def nlri(data):
    for length, ip in struct.iter_unpack('!BI', data):
        if length != 32:
            raise ValueError(f'unexpected prefix length {length}')
        yield ip


def decode(body):
    end = 2 + int.from_bytes(body[:2], 'big')
    withdrawn = body[2:end]
    pos = end + 2
    end = pos + int.from_bytes(body[pos-2:pos], 'big')
    advertised = body[end:]
    med = None
    while pos < end:
        flags, code = body[pos:pos+2]
        pos += 2
        width = 2 if flags & 16 else 1
        size = int.from_bytes(body[pos:pos+width], 'big')
        pos += width
        data = body[pos:pos+size]
        pos += size
        if code == 4:
            med = int.from_bytes(data, 'big')
        elif code in (14, 15):
            if data[:3] != b'\0\1\1':
                raise ValueError('unexpected MP family')
            if code == 14:
                advertised = data[5+data[3]:]
            else:
                withdrawn = data[3:]
    if pos != end or end > len(body):
        raise ValueError('invalid attribute length')
    return withdrawn, advertised, med


class View:
    """Fresh announcements only. Kept routes cannot mask incomplete replay."""

    def __init__(self, key, epoch, filtered):
        self.key = key
        self.fixed = fixed(key in VENDORS, filtered) if key != SOURCE else frozenset()
        self.expected = self.fixed | {witness(epoch), CHURN} if key != SOURCE else set()
        self.routes = set()
        self.events = {}
        self.med = None
        self.withdrawn = set()
        self.up = set()

    def frame(self, outbound, kind, body):
        now = monotonic()
        if kind == 1:
            self.events['open' if outbound else 'remote'] = body.hex()
        elif kind == 4:
            self.up.add(outbound)
            if len(self.up) == 2:
                self.events.setdefault('session', now)
                if self.key == SOURCE:
                    self.events.setdefault('right', now)
        elif kind == 3:
            self.events['cease' if outbound else 'notification'] = body.hex()
        elif kind == 2 and body == bytes(4):
            if outbound:
                if 'eor' in self.events:
                    raise AssertionError(f'duplicate EOR at {self.key}')
                self.events['eor_missing'] = spans(self.expected - self.routes)
                self.events['eor_extra'] = spans(self.routes - self.expected)
            self.events.setdefault('eor' if outbound else 'sent_eor', now)
        elif kind == 2 and outbound:
            down, up, med = decode(body)
            for ip in nlri(down):
                self.routes.discard(ip)
                if ip in self.fixed or ip == CHURN:
                    self.withdrawn.add(ip)
            for ip in nlri(up):
                self.routes.add(ip)
                if ip == CHURN:
                    self.med = med
            if len(self.routes) == len(self.expected) and 'right' not in self.events:
                if self.routes == self.expected:
                    self.events['right'] = now

    def result(self):
        return dict(self.events, withdrawn=sorted(map(cidr, self.withdrawn)), med=self.med,
                    missing=sorted(map(cidr, self.expected - self.routes)),
                    extra=sorted(map(cidr, self.routes - self.expected)))
