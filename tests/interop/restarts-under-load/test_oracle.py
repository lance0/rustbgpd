"""Run with python3 -B -m unittest discover -s tests/interop/restarts-under-load."""
import unittest
from struct import pack

from campaign import observations
from oracle import BASE, CHURN, View, wanted, witness
from peers import Stream, wire
from summarize import investigate


def update(ips, down=()):
    removed = b''.join(pack('!BI', 32, ip) for ip in down)
    return pack('!H', len(removed)) + removed + bytes(2) + b''.join(pack('!BI', 32, ip) for ip in ips)


class Replay(unittest.TestCase):
    def test_same_count_wrong_generation_then_early_eor(self):
        view = View(10, 2, True)
        view.frame(True, 2, update([*range(BASE+1, BASE+128), CHURN, witness(1)]))
        self.assertNotIn('right', view.events)
        view.frame(True, 2, bytes(4))
        view.frame(True, 2, update([witness(2)], [witness(1)]))
        self.assertEqual(view.events['eor_missing'], ['21.0.0.2/32'])
        self.assertEqual(view.events['eor_extra'], ['21.0.0.1/32'])
        self.assertLessEqual(view.events['eor'], view.events['right'])

    def test_loss_not_erased_by_reannouncement(self):
        view = View(11, 2, False)
        view.frame(True, 2, update([BASE, CHURN]))
        view.frame(True, 2, update([], [BASE, CHURN]))
        view.frame(True, 2, update([BASE, CHURN]))
        self.assertEqual(view.result()['withdrawn'], ['20.0.0.0/32', '22.0.0.1/32'])

    def test_outstanding_source_only_holds_helper_on_marked_start(self):
        def hello(restart):
            return wire.open_msg(65000, '192.0.2.2', ['v4'], False, restart=30,
                                 restarting=restart)[19:].hex()
        peer = dict(open=hello(True), remote=hello(False), eor=1, sent_eor=2, withdrawn=[])
        row = dict(peers={'4': peer}, marker=True, tables={})
        self.assertEqual(list(investigate(row)), [('plain-GR', 'EOR before last helper input')])
        peer['remote'] = hello(True)
        self.assertEqual(list(investigate(row)), [])
        peer.update(open=hello(False), remote=hello(False))
        row['marker'] = False
        self.assertEqual(list(investigate(row)), [])

    def test_sample_straddling_eor_does_not_prove_late_retention(self):
        before, after = wanted(1, False), wanted(2, True)
        row = dict(epoch=2, filtered=True, peers={'11': dict(session=1, eor=3, right=2)})
        # The policy removes the first fixed route. Only the changing route
        # is unexpectedly absent. One sample straddles the marker.
        samples = {11: [(2, 4, before - {'22.0.0.1/32'}), (5, 6, after | {'21.0.0.1/32'}),
                        (7, 8, after)]}
        table = observations(samples, row, before)[11]
        self.assertEqual(table['missing'], ['22.0.0.1/32'])
        self.assertEqual(table['stale_after_eor'], ['21.0.0.1/32'])
        self.assertEqual((table['last_stale'], table['right']), (6, 8))

    def test_split_retransmitted_eor_and_gap(self):
        stream = Stream()
        message = wire.eor('v4')
        self.assertEqual(list(stream.frames(2**32-16, message[:18])), [])
        self.assertEqual(list(stream.frames(0, message[16:])), [(2, bytes(4))])
        with self.assertRaisesRegex(ValueError, 'gap'):
            list(stream.frames(9, message))
