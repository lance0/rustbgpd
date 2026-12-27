"""Five MP-BGP families on the same IPv4 route-reflector sessions."""

from random import Random
from struct import pack

from histories import ASNS, RT, transport6
from known import canonical
from lifecycle import session_events
from sessions import SessionRun

DAEMONS = ("rust", "frr", "bird3", "bird2", "go")
_LABELED = ("lu4", "lu6", "vpn6")
_ALL = (*_LABELED, "ls", "lsvpn")


def families(daemon):
    if daemon == "rust":
        return set(_ALL)
    if daemon == "go":
        return {*_LABELED, "ls"}
    if daemon in ("bird2", "bird3", "frr"):
        # FRR 10.7.1 has a link-state channel but no route-reflector-client
        # there. Its standalone bgpd needs -x for IPv6 over this IPv4 session.
        return set(_LABELED)
    raise ValueError(daemon)


def _tlv(kind, value):
    return pack("!HH", kind, len(value)) + value


def _route(family, tag, index, peer):
    # Destinations 1 and 2 differ only in RD in the two VPN families.
    vpn = family in ("vpn6", "lsvpn")
    rd = 2 if vpn and index == 2 else 1
    i = 1 if rd == 2 else index
    if family in ("ls", "lsvpn"):
        # RFC 9552 §5.2: OSPFv2 Node NLRI, area 0, IGP Router-ID.
        local = _tlv(512, pack("!I", 65000)) + _tlv(514, bytes(4))
        local += _tlv(515, bytes([10, tag, 0, i]))
        body = pack("!BQ", 3, tag) + _tlv(256, local)
        if vpn:
            body = pack("!HHI", 0, 65000, rd) + body
        return _tlv(1, body).hex()
    # A winner change also changes the binding, not the destination. Keep
    # each source's spelling stable across withdrawals and session replay.
    label = 1000 + ("abc".index(peer) << 16) + index
    if family == "lu4":
        return f"{label}|10.{tag}.{i}.128/25"
    prefix = f"2001:db8:{tag:x}:{i:x}:8000::/65"
    return (f"65000:{rd}|" if vpn else "") + f"{label}|{prefix}"


class Lab(SessionRun):
    def configure(self, s):
        s.asn = 65000
        s.families = families(s.daemon)

    def history(self, seed):
        r = Random(seed)
        tag = r.randrange(1, 224)
        peers = self.settings["peers"]

        def change(
            peer, family, index, *, remove=False, community=None, many=(), withdraw=(), lp=None
        ):
            def row(i):
                return [_route(family, tag, i, peer), 0]

            if remove:
                return ["change", peer, family, [], [row(index)], {}]
            # Disjoint residues make LOCAL_PREF decisive even in random contests.
            if lp is None:
                lp = 10 * r.randrange(9, 13) + "abc".index(peer)
            nh = peers[peer]
            attrs = dict(
                nh=transport6(nh) if family in ("lu6", "vpn6") else nh,
                path=[ASNS[peer], 64496],
                origin=r.randrange(3),
                med=r.randrange(1, 200),
                lp=lp,
                comm=[community if community is not None else (64496 << 16) + r.randrange(1, 300)],
            )
            if family in ("vpn6", "lsvpn"):
                attrs["ext"] = [RT]
            if family in ("ls", "lsvpn"):
                # Node Name changes independently of the NLRI. A packed set
                # of distinct nodes shares Node Flag Bits instead of a name.
                if many:
                    value = _tlv(1024, b"\x00")
                else:
                    value = _tlv(1026, f"node-{tag}-{index}-{attrs['med']}".encode())
                attrs["unknown"] = [[0x80, 29, value.hex()]]
            ann = [row(index), *(row(i) for i in many)]
            return ["change", peer, family, ann, [row(i) for i in withdraw], attrs]

        if self.settings["sessions"]:
            return session_events(r, seed, _ALL, change)

        events = []
        order = list(_ALL)
        r.shuffle(order)
        for f in order:
            events.append(change("a", f, 1, lp=100))
            events.append(change("b", f, 2))
            events.append(change("c", f, 3, many=range(4, 10)))
        events.append(["join", "z"])
        for f in reversed(order):
            events.append(change("a", f, 1, lp=100))
            events.append(change("b", f, 1, lp=201))
            events.append(change("b", f, 1, remove=True))
            events.append(change("b", f, 10, withdraw=[2]))
            events.append(change("a", f, 99, remove=True))
        events.extend([["refresh", "x", order[0]], ["refresh", "y", order[1]]])
        # SessionRun reserves loss of a for GR recovery. Lose a source with
        # a live table, then let Session replay it on an ordinary connection.
        peer = r.choice("bc")
        events.extend([["down", peer], ["up", peer]])
        while len(events) < 60:
            p, f = r.choice("abc"), r.choice(_ALL)
            events.append(change(p, f, r.randrange(1, 6), remove=r.randrange(4) == 0))
        return events

    def expected(self, ss, name):
        if self.settings["sessions"]:
            # Like the original lifecycle, each destination has a single owner.
            return super().expected(ss, name)
        winners = {}
        for peer, routes in self.routes.items():
            if not ss[peer].pump:
                continue
            for (f, key, _), attrs in routes.items():
                if f not in ss[name].families:
                    continue
                old = winners.get((f, key))
                if old is None or attrs["lp"] > old["lp"]:
                    winners[f, key] = attrs
        return {key: [canonical(attrs)] for key, attrs in winners.items()}
