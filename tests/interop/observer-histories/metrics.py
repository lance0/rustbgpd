"""Check path gauges, session lifetimes and UPDATE counters at quiet points."""
from collections import Counter
import re

import rustbgpd_pb2 as pb
import rustbgpd_pb2_grpc as rpc
from config_mix import CONFIG_FAMILY
from layout import ip
from tables import key
from views import LABEL

SAMPLE = re.compile(r'^bgp_(rib_(?:loc_|adj_out_)?prefixes|messages_(?:received|sent)_total|'
                    r'peer_session_established|session_(?:established|flaps|down)_total)\{([^}]+)\} (\S+)', re.M)


class Metrics:
    def __init__(self, s):
        self.get = rpc.ControlServiceStub(s.channel).GetMetrics

    def check(self, lab, best, received):
        s = lab.s
        want, seen = Counter(), Counter()
        for r in best:
            want['rib_loc_prefixes', '', CONFIG_FAMILY[key(r)[0]]] += 1
        for r in received:
            want['rib_prefixes', r.peer_address, CONFIG_FAMILY[key(r)[0]]] += 1
        for i, table in lab.table.items():
            for f, _, _ in table:
                want['rib_adj_out_prefixes', ip(i), CONFIG_FAMILY[f]] += 1
        for i in s.peers:
            if i not in s.removed:
                want['peer_session_established', ip(i), ''] = int(i not in s.down)
                want['session_established_total', ip(i), ''] = s.sessions[i]
                for name in ('session_flaps_total', 'session_down_total'):
                    want[name, ip(i), ''] = s.sessions[i] - int(i not in s.down)
            if i in s.clean:
                want['messages_received_total', ip(i), 'update'] = s.sent_updates[i]
                want['messages_sent_total', ip(i), 'update'] = s.outbound_updates[i]
        removed = {ip(i) for i in s.removed}
        clean = {ip(i) for i in s.clean}
        for name, raw, value in SAMPLE.findall(self.get(pb.MetricsRequest(), timeout=5).prometheus_text):
            labels = dict(LABEL.findall(raw))
            addr = labels.get('peer', '')
            if addr in removed:
                self.why = 'series after removal', name, addr
                return False
            if name.startswith('messages_') and (addr not in clean or labels['type'] != 'update'):
                continue
            seen[name, addr, labels.get('family', labels.get('type', ''))] += int(value)
        if want != seen:
            self.why = 'missing', (want-seen).most_common(3), 'extra', (seen-want).most_common(3)
            return False
        return True
