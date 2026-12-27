"""Ethernet A-D and ES routes alongside MAC/IP, IMET and IP prefixes."""

from random import Random

import frr
import gopeer
import rustpeer
from histories import ASNS
from lifecycle import evpn_communities, session_history
from sessions import SessionRun

DAEMONS = {"rust": rustpeer, "frr": frr, "go": gopeer}


def render(daemon, role, addr, peers, *, sessions=False, deny=False):
    return DAEMONS[daemon].render("vpn", addr, peers, sessions=sessions, deny=deny)


class Lab(SessionRun):
    def configure(self, s):
        s.families = {"vpn", "evpn"}

    def history(self, seed):
        peers = self.settings["peers"]
        if self.settings["sessions"]:
            return session_history(self.role, seed, peers)

        r = Random(seed)
        events = []

        def change(kind, i, remove=False):
            source = "abc"[i % 3]
            rows = [[f"{kind}:{i}", 0]]
            attrs: dict = dict(
                nh=peers[source], path=[ASNS[source], 64496], origin=r.randrange(3),
                med=r.randrange(1, 200), lp=100, ext=evpn_communities(kind, i),
            )
            if kind == 3:
                tunnel = bytes([0, 6]) + ((1000 + i) << 4).to_bytes(3, "big") + bytes([198, 51, 100, i])
                attrs["unknown"] = [[192, 22, tunnel.hex()]]
            events.append(["change", source, "evpn", [] if remove else rows,
                           rows if remove else [], {} if remove else attrs])

        for kind in range(1, 6):
            change(kind, 1)
        events.append(["join", "z"])
        for kind in (1, 4):
            change(kind, 2)
            change(kind, 2)
            change(kind, 2, remove=True)
        while len(events) < 60:
            if len(events) in (18, 46):
                events.append(["refresh", r.choice("xyz"), "evpn"])
            elif len(events) == 30:
                peer = r.choice("xyz")
                events.extend([["down", peer], ["up", peer]])
            else:
                change(r.choice((1, 4)), r.randrange(2, 12), r.randrange(4) == 0)
        return events
