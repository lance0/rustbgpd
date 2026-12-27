"""Session histories with distinct destinations so each route has a known owner."""

from random import Random

from histories import ASNS, RT, transport6

TAG = 64512 << 16 | 700
NO_LLGR = 0xFFFF0007
LLGR_STALE = 0xFFFF0006
SCENARIOS = (
    "early",
    "late",
    "one",
    "no-f",
    "expiry",
    "llgr",
    "return",
    "pause",
    "reload",
    "restart",
)


def evpn_communities(kind, i):
    if kind == 4:
        # RFC 7432 §7.6: high six octets of the type-3 ESI value.
        return [f"06020200000000{i:02x}"]
    if kind == 1 and i & 2:
        return [RT, f"0601000000{(2000 + i) << 4:06x}"]  # all-active ESI label
    return [RT]


def session_history(role, seed, peers):
    r = Random(seed)
    vpn = role in ("vpn", "evpn")
    add = role == "add"
    families = ("vpn", "evpn") if vpn else ("v4", "v6")
    tag = r.randrange(1, 224)

    def change(peer, family, index, *, remove=False, pid=1, community=None):
        if family == "evpn":
            kind = (4, 1)[index % 2] if role == "evpn" else (2, 3, 5)[index % 3]
            key = f"{kind}:{index}"
        elif family == "v6":
            key = f"2001:db8:{tag:x}:{index:x}::/64"
        else:
            key = ("65000:1|100|" if vpn else "") + f"10.{tag}.{index}.0/24"
        route = [[key, pid if add else 0]]
        if remove:
            return ["change", peer, family, [], route, {}]
        attrs = dict(
            nh=transport6(peers[peer]) if family == "v6" else peers[peer],
            path=[ASNS[peer], 64496],
            origin=r.randrange(3),
            med=r.randrange(1, 200),
            comm=[community if community is not None else (64496 << 16) + r.randrange(1, 300)],
        )
        if role != "rs":
            attrs["lp"] = r.choice((90, 100, 110))
        if vpn:
            attrs["ext"] = [RT]
            if family == "evpn" and role == "evpn":
                attrs["ext"] = evpn_communities(kind, index)
            elif family == "evpn" and index % 3 == 1:
                tunnel = (
                    bytes([0, 6])
                    + ((1000 + index) << 4).to_bytes(3, "big")
                    + bytes([198, 51, 100, index])
                )
                attrs["unknown"] = [[192, 22, tunnel.hex()]]
        return ["change", peer, family, route, [], attrs]

    return session_events(r, seed, families, change, add=add)


def session_events(r, seed, families, change, *, add=False):
    """Exercise one session scenario over the supplied families and route factory."""
    scenario = SCENARIOS[seed % len(SCENARIOS)]
    events = []

    def churn():
        i = r.randrange(40, 53)
        events.append(change("ab"[i % 2], r.choice(families), i, remove=r.randrange(5) == 0))

    events.append(["join", "z"])
    for f in families:
        for i in (3, 4, 5):
            events.append(
                change("a", f, i, community=NO_LLGR if i == 5 and scenario == "llgr" else None)
            )
        events.append(change("b", f, 6, community=TAG))
        events.append(change("b", f, 7))
        events.append(change("c", f, 8))
    if add:
        events.append(change("a", "v4", 3, pid=2))
    for _ in range(r.randrange(2, 10)):
        churn()
    # Enhanced where negotiated on x, plain on y. Each gets two distinct
    # completed requests, then two requests around a replacement without a wait.
    for observer in "xy":
        f = r.choice(families)
        events.extend([["refresh", observer, f] for _ in range(2)])
        events.append(["overlap", observer, f, change("b", f, 7)])
    if add and scenario in ("return", "pause", "reload", "restart"):
        events.append(change("a", "v4", 3, pid=2, remove=True))
    # Leave room for both observers' seven-event return sequences, or a
    # loss, recovery and one replacement/EOR pair per negotiated family.
    reserve = max(14, 2 + 2 * len(families))
    for _ in range(min(r.randrange(2, 11), 60 - len(events) - reserve)):
        churn()
    if scenario in ("return", "pause"):
        for observer in "xy":
            f = r.choice(families)
            actions = [change("b", f, 7), change("a", f, 4, remove=True), change("a", f, 9)]
            if scenario == "pause":
                events.append(["pause", observer, actions])
            else:
                events.append(["down", observer])
                events.extend(actions)
                events.append(["up", observer])
            events.extend([change("a", f, 4), change("a", f, 9, remove=True)])
    elif scenario == "reload":
        events.append(["policy", True])
        events.append(change("a", families[0], 3, community=TAG))
        churn()
        events.append(["policy", False])
    elif scenario == "restart":
        missing = r.choice("abc")
        returning = [p for p in "abc" if p != missing]
        r.shuffle(returning)
        events.append(["restart", missing, returning])
        # Leave the source missing until the last checkpoint.
        while len(events) < 60:
            i = r.randrange(70, 100)
            events.append(change(returning[i % 2], r.choice(families), i))
    else:
        if scenario == "one":
            # Check the unswept family before implementations' independent
            # local stale timers can expire.
            while len(events) < 56:
                churn()
        events.append(["down", "a"])
        if scenario in ("expiry", "llgr"):
            events.append(["expire", "a", "gr"])
            if scenario == "llgr" and seed // 10 % 2:
                events.append(["expire", "a", "llgr"])
        subset = ("all", "some", "none")[seed // 10 % 3]
        events.append(["recover", "a", subset, scenario])
        if scenario in ("late", "no-f"):
            for f in reversed(families):
                events.append(change("b", f, 7))
                events.append(["eor", "a", f])
        elif scenario == "one":
            events.append(["eor", "a", r.choice(families)])
    while len(events) < 60:
        churn()
    assert len(events) == 60
    return events
