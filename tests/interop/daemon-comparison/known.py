"""Recognize observed differences, not whole prefixes, roles or daemons."""

from ipaddress import IPv4Address
import json

from histories import ROUTER, RT
from lifecycle import LLGR_STALE, TAG
import wire

# Only listed labels affect --strict. Keep observations in tables.jsonl.
KNOWN = {
    "bird-recipient-hop": "RFC 4271 §5.1.3; RFC 4456 §10; RFC 7947 §2.2.1",
    "bird3-nontransitive": "RFC 4271 §5; RFC 7606 §3(c)",
    "rs-no-advertise": "RFC 1997 (NO_ADVERTISE); RFC 7947 §2.2.4",
    "go-partial": "RFC 4271 §§5, 9",
    "go-rs-nontransitive": "RFC 4271 §§5, 9",
    "go-as-set": "RFC 9774 §3",
    "go-nonclient-switch": "RFC 4456 §6; RFC 4271 §9.1.3",
    "rtc-next-hop": "RFC 4684 §3.2(i)",
    "rtc-default": "RFC 4684 §4",
    "rtc-sender": "RFC 4684 §3.2(i)",
    "frr-no-rtc": "RFC 4684 §§5–6",
    "frr-type2": "RFC 7432 §15",
    "frr-llgr-originator": "FRR 10.7.1; RFC 4456 §8; RFC 9494 §4.6",
    "frr-labeled-gr": "FRR 10.7.1; RFC 4724 §4.2; RFC 9494 §4.2",
    "bird3-secondary-refresh": "BIRD 3.3.3; RFC 2918 §4; RFC 7947 §2.3.2",
    "bird3-secondary-withdraw": "BIRD 3.3.3; RFC 2918 §4; RFC 7313 §4.2",
    "bird3-secondary-reload": "BIRD 3.3.3; RFC 4271 §9.1.3; RFC 7947 §2.3.2",
    "frr-prior-rov": "FRR 10.7.1; RFC 6811 §4",
    "bird2-retired-aspa": "BIRD 2.19.3; RFC 8210 §5.4; draft-ietf-sidrops-8210bis-30 §§5.4, 5.12",
    "go-denied-replacement": "RFC 4271 §9.2; RFC 7911 §5",
}


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def duplicate_replays(fields):
    # A refresh withdrawal also fails the replay check. Only recognize
    # duplicates when every missed path is in a known withdrawal row.
    withdrawals = {
        tuple(row[:4])
        for i, row in enumerate(fields["new"])
        if fields["known"].get(i, "").startswith("bird3-secondary-withdraw:")
    }
    return [
        i for i, (daemon, peer, family, kind, missed) in enumerate(fields["violations"])
        if kind == "replay" and missed and all(
            f == family and pid == 0 and (daemon, peer, family, key) in withdrawals
            for f, key, pid in missed
        )
    ]


def session_difference(run, event, row):
    daemon, peer, family, key, expected, received = row
    if run.role in ("rpki-rs", "rpki-rr"):
        if daemon == "frr" and family == "v4" and event[0] in ("vrp", "cache-restart", "join", "up"):
            old = run.expected(run.sessions[daemon], peer, at_import=True)
            if old.get((family, key), []) == received:
                return "frr-prior-rov"
        if daemon == "bird2" and len(expected) == 1 and not received:
            attrs = json.loads(expected[0])
            if "oid" not in attrs:
                path = attrs["path"]
                for provider, customer in zip(path, path[1:]):
                    previous = run.cache.retired.get(customer)
                    if previous and provider != customer and provider not in previous:
                        return "bird2-retired-aspa"
    if run.role == "pcb" and daemon == "bird3" and expected:
        if event == ["refresh", peer, family]:
            if not received and (family, key, 0) not in run.sessions[daemon][peer].seen:
                return "bird3-secondary-withdraw"
            if run.secondary_replay(peer, family, key, received):
                return "bird3-secondary-refresh"
        if event[0] in ("policy", "change") and (family, key, 0) in run.reload_keys:
            if run.secondary_replay(peer, family, key, received):
                return "bird3-secondary-reload"
            if not received and (
                event[0] == "policy"
                or event[2] == family and ([key, 0] in event[3] or [key, 0] in event[4])
            ):
                return "bird3-secondary-reload"
    if (
        daemon == "frr" and run.role == "mp" and family in ("lu4", "lu6")
        and (event == ["down", "a"] or run.long_stale and event == ["expire", "a", "gr"])
        and expected and not received
    ):
        retained = [
            path for f, k, path in run.stale_paths(run.sessions["frr"])
            if (f, k) == (family, key)
        ]
        if expected == sorted(retained):
            return "frr-labeled-gr"
    if daemon == "frr" and run.role != "rs" and run.long_stale and event == ["expire", "a", "gr"]:
        paths = [json.loads(p) for p in expected]
        if paths and all(
            p.get("oid") == run.settings["peers"]["a"] and LLGR_STALE in p.get("comm", ())
            for p in paths
        ):
            if received == sorted(canonical(dict(p, oid="0.0.0.0")) for p in paths):
                return "frr-llgr-originator"
    if daemon == "go" and run.role == "add" and run.deny and event[0] == "change":
        # Only while the denied replacement is still the source's route.
        for (peer, *route), old in run.replaced.items():
            held = run.routes[peer].get(tuple(route), {})
            if route[:2] == [family, key] and TAG in held.get("comm", ()):
                if received == sorted([*expected, old]):
                    return "go-denied-replacement"
    return None


def _rtc(run, peer, key, ours, theirs):
    addresses = run.settings["addresses"]
    default = dict(origin=0, path=[], lp=100)
    reflected = dict(default, oid=ROUTER, cluster=[ROUTER])
    if theirs != dict(reflected, nh=addresses["go"]):
        return None
    if key == "*" and ours == dict(default, nh=addresses["rust"]):
        return "rtc-default"
    if key in ("65000|65000:1", "65000|65000:2"):
        if ours == dict(reflected, nh=addresses["rust"]):
            return "rtc-next-hop"
        if not ours and peer == "y" and ("rtc", key, 0) in run.sessions["rust"][peer].sent:
            return "rtc-sender"
    return None


def _frr_vpn(run, event, peer, family, key, ours, theirs):
    if theirs.get("ext") != [RT]:
        return None
    # With no RTC on FRR, the uninterested peer receives the same path as x.
    if not ours and (
        peer == "z"
        and event == ["join", "z"]
        or peer == "y"
        and event[:5] == ["change", "y", "rtc", [], [["65000|65000:1", 0]]]
    ):
        sent = run.sessions["rust"][peer].sent
        if ("rtc", "*", 0) in sent or ("rtc", "65000|65000:1", 0) in sent:
            return None
        advertised = run.sessions["frr"]["x"].table.get((family, key, 0))
        if advertised and json.loads(advertised) == theirs:
            return "frr-no-rtc"
    if not (
        family == "evpn"
        and key.startswith("2:")
        and ours.get("ext") == [RT]
        and ours.get("esi") == theirs.get("esi") == "0" * 20
        and ours.get("labels") == theirs.get("labels")
    ):
        return None
    # Check both complete candidates, including their encoded label and ESI.
    candidates = []
    for source in "abc":
        session = run.sessions["rust"][source]
        if not session.pump:
            continue
        for (f, nlri, pid), attrs in session.sent.items():
            if f != family or not nlri.startswith("2:"):
                continue
            raw = wire.update(f, [(nlri, pid)], [], attrs, False)
            ((_, route, _, values),) = wire.parse_update(raw[19:], False)
            if key == route and values is not None:
                candidates.append(dict(values, oid=session.local, cluster=[ROUTER]))
    if (
        ours in candidates
        and theirs in candidates
        and IPv4Address(theirs["nh"]) == min(IPv4Address(c["nh"]) for c in candidates)
        and IPv4Address(theirs["nh"]) < IPv4Address(ours["nh"])
    ):
        return "frr-type2"
    return None


def table_difference(run, event, row):
    daemon, peer, family, key, left, right = row
    if len(left) > 1 or len(right) > 1:
        return None
    ours = json.loads(left[0]) if left else {}
    theirs = json.loads(right[0]) if right else {}
    if run.role == "vpn":
        if daemon == "go" and family == "rtc":
            return _rtc(run, peer, key, ours, theirs)
        if daemon == "frr" and family in ("vpn", "evpn"):
            return _frr_vpn(run, event, peer, family, key, ours, theirs)
        return None

    peers = run.settings["peers"]
    rs = run.role == "rs"
    identity = (family, key, int(run.role == "add"))
    if daemon == "go" and run.role == "rr" and peer == "y" and not ours:
        # The former client may have withdrawn or replaced the route. Match
        # its last full advertisement, not merely a previously seen prefix.
        winner = run.sessions["rust"]["x"].table.get(identity)
        if (
            winner
            and winner == run.sessions["go"]["x"].table.get(identity)
            and json.loads(winner).get("oid") == peers["c"]
            and theirs.get("oid") in (peers["a"], peers["b"])
            and right == [run.previous_y.get(identity)]
        ):
            return "go-nonclient-switch"
    for source in "abc":
        session = run.sessions["rust"][source]
        attrs = session.sent.get(identity)
        if not session.pump or not attrs:
            continue
        path = attrs if rs else dict(attrs, oid=peers[source], cluster=[ROUTER])
        if family != "v4":
            continue
        if (
            daemon in ("bird2", "bird3")
            and source == "c"
            and peer == "x"
            and attrs["nh"] == peers[peer]
            and ours == path
            and not theirs
        ):
            return "bird-recipient-hop"
        if (
            rs
            and source == "b"
            and attrs.get("comm") == [0xFFFFFF02]
            and not ours
            and theirs == path
        ):
            return "rs-no-advertise"
        if (
            daemon == "go"
            and source == "a"
            and attrs.get("aset") == [64501, 64502]
            and not ours
            and theirs == path
        ):
            return "go-as-set"
        if source != "b":
            continue
        if attrs.get("unknown") == [[0xC0, 241, "1100ff"]]:
            if (
                daemon == "go"
                and theirs == path
                and ours == dict(path, unknown=[[0xE0, 241, "1100ff"]])
            ):
                return "go-partial"
        if attrs.get("unknown") == [[0x80, 242, "2233"]] and ours == {
            k: v for k, v in path.items() if k != "unknown"
        }:
            if daemon == "bird3" and not theirs:
                return "bird3-nontransitive"
            if daemon == "go" and rs and theirs == path:
                return "go-rs-nontransitive"
    return None
