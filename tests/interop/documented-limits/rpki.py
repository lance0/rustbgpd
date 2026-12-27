"""RPKI: refuse a cache update, keep the prior snapshot and accept a smaller reset."""
import re
import struct

from lab import Lab, config, pb, refused, until
from rs_config_render_rpki_export import RtrCache


class Cache(RtrCache):
    def serve(self, stream, version, since):
        # Short retry timer for the full-table request after a refusal.
        with self.lock:
            serial = len(self.tables) - 1
            old = set() if since is None else self.tables[since]
            table = self.tables[serial]
        stream.sendall(struct.pack('!BBHI', version, 3, 1, 8)
                       + b''.join(self.prefix_pdu(version, row in table, row) for row in old ^ table)
                       + struct.pack('!BBHIIIII', version, 7, 1, 24, serial, 600, 1, 7200))
        self.full_tables_served += since is None


def case_rpki():
    rows = [('192.0.2.0', 24, 24, n) for n in range(1, 259)]
    cache = Cache(rows[:255])
    with Lab(config(f'''[rpki]
max_records_per_cache=257
max_records_total=257
[[rpki.cache_servers]]
address="127.0.0.1:{cache.port}"''')) as d:
        service = d.service('Rpki')
        def count():
            return service.ListCaches(pb.ListRpkiCachesRequest()).caches[0].accepted.vrp_v4_count
        for n in (255, 256, 257):
            if n > 255:
                cache.publish(rows[:n])
            until(lambda expected=n: count() == expected)
            result = service.ValidateRouteOrigin(pb.ValidateRouteOriginRequest(
                prefix='192.0.2.0', prefix_length=24, origin_asn=n))
            assert result.validation == pb.ROUTE_ORIGIN_VALIDATION_VALID
            assert len(result.covering_vrps) == min(n, 256) and result.complete == (n <= 256)
            assert result.omitted == max(0, n-256)
        cache.publish(rows)
        def refused_limit(name):
            until(lambda: re.search(r'bgp_rpki_rtr_record_limit_refusals_total\{[^}]*limit="'
                                    + name + r'"[^}]*\} [1-9]', d.metrics()))
            assert count() == 257
        refused_limit('per_cache')
        # The replacement counts alongside the retained table. Only an empty reset fits.
        cache.publish(rows[:1])
        refused_limit('total')
        cache.publish([])
        until(lambda: count() == 0)
        assert cache.full_tables_served >= 3
        cache.publish(rows[:1])
        until(lambda: count() == 1)
        report = d.doctor()
        assert 'max_records_per_cache' in report and 'max_records_total' in report, report
        for n in (4095, 4096, 4097, 1):
            for size in (1, n):
                req = pb.VerifyAsPathRequest(neighbor_asn=1, local_role=pb.ASPA_LOCAL_ROLE_PEER,
                    segments=[pb.AspaPathSegment(kind=pb.ASPA_SEGMENT_KIND_SEQUENCE, asns=[1]*size)]*(n//size))
                if n > 4096:
                    with refused('INVALID_ARGUMENT', '4096 segments' if size == 1 else '4096 ASNs'):
                        service.VerifyAsPath(req)
                else:
                    assert service.VerifyAsPath(req).validation
