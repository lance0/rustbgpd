"""Deterministic route-server histories and the clean pair's expected answer.

A history is a sequence of wire-level events sent to both daemons of a real
pair.  The same event list is applied to a local model of each peer's
Adj-RIB-In; the model computes the expected Loc-RIB best path and per-member
Adj-RIB-Out for the clean pair comparison.  Attributes that differ between
peers include a peer-unique community, so best-path ties are explicit events.
"""

from copy import deepcopy
from ipaddress import IPv4Address
from random import Random

ROUTER_ASN = 65000
PEERS = {
    "a": {"asn": 65101, "ip": "127.231.143.11", "rid": "192.0.2.11",
          "nh": ("192.0.2.11", "192.0.2.111")},
    "b": {"asn": 65102, "ip": "127.231.143.12", "rid": "192.0.2.12",
          "nh": ("192.0.2.12", "192.0.2.112")},
    "c": {"asn": 65103, "ip": "127.231.143.13", "rid": "192.0.2.13",
          "nh": ("192.0.2.13", "192.0.2.113")},
    "d": {"asn": 65104, "ip": "127.231.143.14", "rid": "192.0.2.14",
          "nh": ("192.0.2.14", "192.0.2.114")},
}
PEER_ORDER = tuple(PEERS)
PREFIXES = (
    "10.231.143.0/25",
    "10.231.143.128/25",
    "10.231.143.0/26",
    "10.231.143.64/26",
    "10.231.143.128/26",
    "10.231.143.192/26",
    "10.231.143.224/28",
    "10.231.143.240/28",
)
DENY_PREFIX = "10.231.143.240/28"
NO_EXPORT = 0xFFFFFF01
NO_ADVERTISE = 0xFFFFFF02
IMPORT_DENY = (64512 << 16) | 666
EXPORT_DENY = (64512 << 16) | 999


def _community(asn, value):
    return (asn << 16) | value


def _attrs(rng, peer, *, tie=None):
    if tie is not None:
        return {
            "origin": tie["origin"],
            "path": [PEERS[peer]["asn"]],
            "nh": PEERS[peer]["nh"][0],
            "med": tie["med"],
            "comm": list(tie["comm"]),
        }
    extra = rng.choice((0, 0, 0, 1, 2))
    path = [PEERS[peer]["asn"]] + [PEERS[peer]["asn"]] * extra
    attrs = {
        "origin": rng.choice((0, 0, 0, 1, 2)),
        "path": path,
        "nh": rng.choice(PEERS[peer]["nh"]),
    }
    if rng.random() < 0.75:
        attrs["med"] = rng.choice((0, 5, 10, 20, 50, 100, 200, 500))
    comm = [_community(64512, 100 + PEER_ORDER.index(peer))]
    roll = rng.random()
    if roll < 0.07:
        comm.append(NO_ADVERTISE)
    elif roll < 0.14:
        comm.append(NO_EXPORT)
    elif roll < 0.22:
        comm.append(EXPORT_DENY)
    elif roll < 0.30:
        comm.append(IMPORT_DENY)
    elif roll < 0.48:
        comm.append(_community(64512, rng.randrange(200, 240)))
    attrs["comm"] = sorted(comm)
    if rng.random() < 0.35:
        attrs["large"] = sorted(
            {(64512, rng.randrange(1, 5), rng.randrange(1, 100))
             for _ in range(rng.randrange(1, 3))}
        )
    return attrs


def generate(seed):
    """Return a deterministic list of BGP events for one history seed."""
    rng = Random(seed)
    events = []
    present = {peer: set() for peer in PEER_ORDER}

    def update(peer, announce=(), withdraw=(), attrs=None):
        announce = tuple(dict.fromkeys(announce))
        withdraw = tuple(dict.fromkeys(withdraw))
        if not announce and not withdraw:
            return
        if announce and attrs is None:
            attrs = _attrs(rng, peer)
        events.append(("update", peer, announce, withdraw,
                       attrs if announce else {}))
        for prefix in withdraw:
            present[peer].discard(prefix)
        for prefix in announce:
            present[peer].add(prefix)

    # Every member starts with a few routes, overlapping on the first prefixes.
    for peer in PEER_ORDER:
        count = rng.randrange(2, 4)
        picked = rng.sample(PREFIXES[:5], count)
        update(peer, picked, attrs=_attrs(rng, peer))

    # An explicit equal-attribute contest exercises the deterministic tie-break.
    if seed % 3 == 0:
        prefix = rng.choice(PREFIXES[:6])
        first, second = rng.sample(PEER_ORDER, 2)
        tie = {"origin": rng.choice((0, 1, 2)), "med": rng.choice((0, 50, 100)),
               "comm": [_community(64512, 555)]}
        update(first, [prefix], attrs=_attrs(rng, first, tie=tie))
        update(second, [prefix], attrs=_attrs(rng, second, tie=tie))

    target = rng.randrange(24, 42)
    while len(events) < target:
        roll = rng.random()
        peer = rng.choice(PEER_ORDER)
        if roll < 0.62:
            prefix = rng.choice(PREFIXES)
            announce = [prefix]
            if rng.random() < 0.35:
                announce.append(rng.choice(PREFIXES))
            withdraw = []
            if present[peer] and rng.random() < 0.18:
                withdraw = [rng.choice(sorted(present[peer]))]
                announce = [p for p in announce if p not in withdraw]
            update(peer, announce, withdraw, _attrs(rng, peer))
        elif roll < 0.76:
            pool = sorted(present[peer]) or list(PREFIXES)
            withdraw = rng.sample(pool, min(len(pool), rng.randrange(1, 3)))
            update(peer, withdraw=withdraw)
        elif roll < 0.88:
            gone = sorted(present[peer])[:1]
            came = rng.sample(PREFIXES, rng.randrange(1, 3))
            update(peer, came, gone, _attrs(rng, peer))
        elif roll < 0.94:
            events.append(("refresh", peer))
        else:
            # Drop one member, let another member change routes, then bring it
            # back with its surviving table replayed on the new session.
            other = rng.choice([p for p in PEER_ORDER if p != peer])
            events.append(("down", peer))
            update(other, [rng.choice(PREFIXES)], attrs=_attrs(rng, other))
            events.append(("up", peer))

    return events


def final_state(events):
    """Return {peer: {prefix: attrs}} after applying the event list."""
    active = {peer: {} for peer in PEER_ORDER}
    for event in events:
        if event[0] != "update":
            continue
        _, peer, announce, withdraw, attrs = event
        for prefix in withdraw:
            active[peer].pop(prefix, None)
        for prefix in announce:
            active[peer][prefix] = deepcopy(attrs)
    return active


def imported_denied(attrs):
    return IMPORT_DENY in attrs.get("comm", ())


def best_key(peer, attrs):
    """rustbgpd's documented unicast comparison order for eBGP inputs."""
    return (
        -100,  # LOCAL_PREF: absent -> default 100
        len(attrs["path"]),
        attrs["origin"],
        attrs.get("med", 0),
        0,  # eBGP over iBGP; every input is eBGP
        IPv4Address(PEERS[peer]["rid"]).packed,
        IPv4Address(PEERS[peer]["ip"]).packed,
        0,  # inbound Add-Path identifier
    )


def wire_view(attrs):
    """Attributes as rustbgpd's wire encoder/decoder represents them."""
    view = {"origin": attrs["origin"], "path": list(attrs["path"]),
            "nh": attrs["nh"]}
    if "med" in attrs:
        view["med"] = attrs["med"]
    if attrs.get("comm"):
        view["comm"] = sorted(attrs["comm"])
    if attrs.get("large"):
        view["large"] = sorted([list(item) for item in attrs["large"]])
    return view


def export_denied(attrs, prefix):
    if prefix == DENY_PREFIX:
        return True
    # A member's NO_ADVERTISE passes: interpret_rfc1997 is off for all of them.
    return EXPORT_DENY in attrs.get("comm", ())


def expected(active):
    """Compute accepted Adj-RIB-In, best paths and expected Adj-RIB-Out."""
    accepted = {
        peer: {prefix: attrs for prefix, attrs in routes.items()
               if not imported_denied(attrs)}
        for peer, routes in active.items()
    }
    best = {}
    prefixes = sorted({prefix for routes in accepted.values() for prefix in routes})
    for prefix in prefixes:
        candidates = [(peer, routes[prefix])
                      for peer, routes in accepted.items() if prefix in routes]
        peer, attrs = min(candidates, key=lambda item: best_key(item[0], item[1]))
        best[prefix] = (peer, attrs)
    exports = {peer: {} for peer in PEER_ORDER}
    for prefix, (origin, attrs) in best.items():
        for target in PEER_ORDER:
            if target == origin or export_denied(attrs, prefix):
                continue
            exports[target][prefix] = wire_view(attrs)
    return accepted, best, exports


def route_tuple(attrs):
    return (
        attrs["nh"],
        tuple(attrs["path"]),
        attrs["origin"],
        attrs.get("med"),
        tuple(sorted(attrs.get("comm", ()))),
        tuple(sorted(tuple(item) for item in attrs.get("large", ()))),
    )


def expected_received(accepted):
    """Shape expected received routes like the CLI JSON (without a best flag)."""
    return {
        peer: {prefix: route_tuple(attrs) for prefix, attrs in routes.items()}
        for peer, routes in accepted.items()
    }


def expected_best(best):
    """Shape the global best-path table like the CLI JSON."""
    return {
        prefix: (PEERS[origin]["ip"], *route_tuple(attrs))
        for prefix, (origin, attrs) in best.items()
    }
