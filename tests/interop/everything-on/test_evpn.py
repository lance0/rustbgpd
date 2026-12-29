"""Compare the fixture and reconstructed API keys with EVPN wire bytes."""
from ipaddress import ip_address
from pathlib import Path
from struct import pack
import sys
from types import SimpleNamespace
import unittest

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / 'daemon-comparison')]

import layout  # noqa: E402
import special  # noqa: E402
import wire  # noqa: E402


class EvpnFixture(unittest.TestCase):
    def test_type4_es_import_matches_the_esi(self):
        state = SimpleNamespace(sent={7: {}, 8: {}, 9: {}})
        special.special(state)
        body = wire._evpn(special.ES_ROUTE)[2:]
        attrs = state.sent[7]['evpn', '4:' + body.hex(), 0]
        # Skip RD and ESI type to read the system MAC.
        self.assertIn('0602' + body[9:15].hex(), attrs['ext'])

    def test_type4_rejects_es_import_from_another_esi(self):
        attrs = special._route(7, [65400], ext=[special.RT, '0602020000000002'])
        with self.assertRaisesRegex(ValueError, 'ES-Import'):
            special._canonical('evpn', '4:5', attrs)

    def test_originator_keys(self):
        esi = bytes.fromhex('03020000000004000001')
        for text, rd in [('65000:4', pack('!HHI', 0, 65000, 4)),
                         ('192.0.2.1:100', pack('!H4sH', 1, ip_address('192.0.2.1').packed, 100)),
                         ('4200000000:100', pack('!HIH', 2, 4200000000, 100))]:
            for address, bits in [('198.51.100.4', 32), ('2001:db8::4', 128)]:
                for kind, field in [(3, pack('!I', 4)), (4, esi)]:
                    with self.subTest(rd=text, address=address, kind=kind):
                        entry = SimpleNamespace(route_type=kind, rd=text, ip=address,
                                                ethernet_tag='4', esi=esi.hex(':'))
                        body = rd + field + bytes([bits]) + ip_address(address).packed
                        raw = bytes([kind, len(body)]) + body
                        expected = wire._read_evpn(wire._Reader(raw), None)[0]
                        self.assertEqual(layout.evpn_key(entry), expected)


if __name__ == '__main__':
    unittest.main()
