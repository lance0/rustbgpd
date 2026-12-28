"""The controller renews its lease while nothing changes. Needs grpcio-tools."""

import importlib.util
import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

if importlib.util.find_spec('grpc_tools'):
    import cd_client


@unittest.skipUnless(importlib.util.find_spec('grpc_tools'), 'needs grpcio-tools')
class Lease(unittest.TestCase):
    def test_a_quiet_controller_renews_well_inside_the_lease(self):
        wanted, clock, renewals = {'fs 192.0.2.2/32': 0}, [0.0], []

        def renew(request, **_):
            renewals.append((clock[0], request.owner, request.generation, request.lease_seconds))
            return cd_client.pb.RenewLeaseResponse(generation=request.generation)

        with tempfile.TemporaryDirectory() as folder, mock.patch.object(time, 'monotonic', lambda: clock[0]):
            client = cd_client.Client(Path(folder), 'b', '192.0.2.9')
            client.file.write_text(json.dumps(wanted))
            client.generation = cd_client.pb.LeaseGeneration(incarnation=7, sequence=1)
            client.metadata, client.failure, client.blackholes, client.sessions = [], None, set(), {}
            client.table = lambda peer: wanted
            client.service = mock.Mock(RenewLease=renew)
            for clock[0] in range(0, 1200, 20):
                self.assertIsNone(client.check([]))
            client.calls.close()
        times = [t for t, *_ in renewals]
        self.assertLessEqual(max(b - a for a, b in zip([0, *times], [*times, 1200])), cd_client.LEASE / 2)
        self.assertEqual({fields[1:2] + fields[3:] for fields in renewals}, {('mitigation-b', cd_client.LEASE)})
        self.assertTrue(all(fields[2] == client.generation for fields in renewals))


if __name__ == '__main__':
    unittest.main()
