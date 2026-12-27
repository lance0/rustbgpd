"""Sixty operations, with independent prefixes for the single-rule witnesses."""

from random import Random

ASNS = dict(zip("abcxyz", (65101, 65101, 65103, 65104, 65105, 65106)))
ROUTER = "10.254.0.1"
RT = "0002fde800000001"


def transport6(ip):
    return "fd42:1234::42:" + ip.rsplit(".", 1)[1]


def history(role, seed, peers):
    r = Random(seed)
    rs = role == "rs"
    vpn = role == "vpn"
    add = role == "add"
    events = []
    tag = r.randrange(1, 225)

    def route(f, i):
        if f == "v4":
            return f"10.{tag}.{i}.0/24"
        if f == "v6":
            return f"2001:db8:{tag:x}:{i:x}::/64"
        if f == "vpn":
            return f"65000:1|100|10.{tag}.{i}.0/24"
        if f == "evpn":
            return f"{(2, 3, 5)[i % 3]}:{i}"
        return "*" if not i else f"65000|65000:{i}"

    def change(peer, f, i, *, pid=1, remove=(), many=(), **overrides):
        attrs = {
            "nh": peers[peer] if f != "v6" else transport6(peers[peer]),
            "path": [] if f == "rtc" else [ASNS[peer], 64496],
            "origin": 0,
        }
        if not rs:
            attrs["lp"] = 100
        if f in ("vpn", "evpn"):
            attrs["ext"] = [RT]
        if f == "evpn" and i is not None and i % 3 == 1:
            # IMET: ingress replication, tunnel ID = originating router.
            pmsi = bytes([0, 6]) + ((1000 + i) << 4).to_bytes(3, "big") + bytes([198, 51, 100, i])
            attrs["unknown"] = [[0xC0, 22, pmsi.hex()]]
        attrs.update(overrides)
        before = [[route(f, k), pid if add else 0] for k in remove]
        after = [[route(f, k), pid if add else 0] for k in ([i, *many] if i is not None else [])]
        events.append(["change", peer, f, after, before, attrs if after else {}])

    def drop(p, f, i, pid=1):
        change(p, f, None, pid=pid, remove=[i])

    def random_route():
        p = r.choice("abc")
        f = r.choice(("vpn", "evpn") if vpn else ("v4", "v6"))
        i = r.randrange(40, 46)
        pid = r.choice([1, 2]) if add else 1
        if r.randrange(5) == 0:
            drop(p, f, i, pid)
            return
        attrs = {
            "origin": r.randrange(3),
            "med": r.randrange(5) * 10,
            "comm": [(64512 << 16) + r.randrange(1, 100)],
        }
        if not rs:
            attrs["lp"] = r.choice((90, 100, 110))
        change(p, f, i, pid=pid, **attrs)

    if vpn:
        change("x", "rtc", 0)
        change("y", "rtc", 1)
        change("a", "vpn", 1)
        for n in (3, 4, 5):
            change("b", "evpn", n)
        change("a", "vpn", 1, med=40)
        change("c", "vpn", 1, med=5)
        drop("c", "vpn", 1)
        change("a", "vpn", 7, many=range(8, 15))
        change("b", "vpn", 16, remove=[100])
        drop("a", "vpn", 98)
        drop("b", "evpn", 4)
        change("a", "rtc", 2)
        drop("a", "rtc", 2)
        for _ in range(r.randrange(3, 9)):
            random_route()
        events.append(["join", "z"])
        change("z", "rtc", 0)
        drop("y", "rtc", 1)
        change("y", "rtc", 1)
        events.append(["refresh", "x", "vpn"])
        events.append(["refresh", "y", "evpn"])
    else:
        # Two distinct MED comparisons. The low MED competes with the low ID.
        high = r.randrange(101, 500)
        change("a", "v4", 1, med=high)
        change("c", "v4", 1, med=10)
        change("a", "v6", 2, med=high)
        change("b", "v6", 2, med=20)
        change("a", "v4", 3)
        change("a", "v4", 4, remove=[3])
        change("b", "v4", 5, unknown=[[0xC0, 241, "1100ff"]])
        change("b", "v4", 37, unknown=[[0x80, 242, "2233"]])
        if not rs:
            change("a", "v4", 6, cluster=[ROUTER])
            change("b", "v4", 7, oid=ROUTER, cluster=["10.254.0.2"])
            change("a", "v4", 8, oid=peers["x"], cluster=["10.254.0.2"])
            change("a", "v6", 9, oid="192.0.2.31", cluster=["192.0.2.30"])
            change("a", "v4", 10, lp=90)
            change("c", "v4", 10, lp=130)
        change("a", "v4", 11, comm=[0xFFFFFF01])
        change("b", "v4", 12, comm=[0xFFFFFF02])
        change("a", "v4", 13, comm=[(64496 << 16) + tag], large=[[64496, 2, tag]], ext=[RT])
        change("b", "v4", 14, path=[65101, 65000])
        change("c", "v4", 15, nh=peers["x"])
        change("a", "v4", 16, aset=[64501, 64502])
        change("a", "v4", 17, origin=2)
        change("a", "v4", 17, origin=1, med=tag)
        change("b", "v4", 17, origin=0)
        drop("b", "v4", 17)
        drop("c", "v6", 99)
        change("c", "v4", 18, many=range(19, 19 + r.randrange(8, 19)))
        if add:
            change("a", "v4", 1, pid=2, med=15)
            drop("a", "v4", 1, pid=2)
        for _ in range(r.randrange(2, 7)):
            random_route()
        events.append(["join", "z"])
        events.append(["refresh", "x", "v4"])
        events.append(["refresh", "y", "v6"])
    for _ in range(r.randrange(2, 7)):
        random_route()
    peer = r.choice("abc")
    events.append(["down", peer])
    events.append(["up", peer])
    while len(events) < 60:
        random_route()
    assert len(events) == 60
    return events
