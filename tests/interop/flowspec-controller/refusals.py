"""Documented FlowSpec refusal probes.

Returns [(case, code, reason)]; code is the gRPC status or "OK"; reason is
ErrorInfo.reason (domain rustbgpd) when sent, or the OK outcome / per-key code.
Only the separate capacity fixture fills tables. Sources: docs/reference/
api.md (FlowSpec injection, leased/guarded mutations, listings, read-back,
paging) and proto comments.
"""
import grpc
from google.rpc import error_details_pb2, status_pb2
import rustbgpd_pb2 as pb

V4, V6 = pb.ADDRESS_FAMILY_IPV4_FLOWSPEC, pb.ADDRESS_FAMILY_IPV6_FLOWSPEC
VPN4, VPN6 = pb.ADDRESS_FAMILY_L3VPN_IPV4_FLOWSPEC, pb.ADDRESS_FAMILY_L3VPN_IPV6_FLOWSPEC

def _info(err):
    raw = dict(err.trailing_metadata() or ()).get("grpc-status-details-bin")
    if not raw: return None
    for d in status_pb2.Status.FromString(raw).details:
        if d.type_url.endswith("google.rpc.ErrorInfo"):
            info = error_details_pb2.ErrorInfo.FromString(d.value)
            if info.domain == "rustbgpd": return info
    return None

def _reason(err):
    info = _info(err)
    return info.reason if info else ""

def c(t, prefix="", value="", offset=0): return pb.FlowSpecComponent(type=t, prefix=prefix, value=value, offset=offset)
def rule(comps=(), family=V4, actions=(), **kw): return pb.AddFlowSpecRequest(afi_safi=family, components=list(comps), actions=list(actions), **kw)
def vpn(comps, family=VPN4, **kw): return rule(comps, family, rd="65000:1", route_targets=["65000:2"], **kw)
def dele(comps, family=V4, **kw): return pb.DeleteFlowSpecRequest(afi_safi=family, components=list(comps), **kw)
rate = lambda v, f="traffic_rate": pb.FlowSpecAction(**{f: {"rate": v}})
act = lambda field, **v: pb.FlowSpecAction(**{field: v})

def check_limits(injection, events):
    """Fill a disposable daemon. The lab already holds one session watch."""
    seen = []

    def check(case, call, reason, limit):
        try:
            call()
        except grpc.RpcError as err:
            info = _info(err)
            assert err.code() == grpc.StatusCode.RESOURCE_EXHAUSTED, (case, err)
            assert info and info.reason == reason and info.metadata.get("limit") == str(limit), (case, info)
            seen.append((case, err.code().name, info.reason))
        else:
            raise AssertionError(f"{case}: unexpectedly admitted")

    def watch():
        return events.WatchEvents(pb.WatchEventsRequest(event_types=[11]), timeout=15)

    streams = []
    try:
        for _ in range(63):
            stream = watch()
            streams.append(stream)
            stream.initial_metadata()
            assert stream.is_active()
        check("watch-streams", lambda: next(watch()), "WATCH_EVENTS_STREAM_LIMIT", 64)
    finally:
        for stream in streams:
            stream.cancel()

    def add(owner, port):
        req = pb.AddLeasedFlowSpecRequest(
            rule=rule([c(1, "203.0.113.240/32"), c(4, value=f"={port}")]),
            lease=pb.InjectionLease(owner=f"owner{owner}", lease_seconds=3600))
        injection.AddLeasedFlowSpec(req, timeout=15)

    for port in range(1, 16385):
        add(0, port)
    check("leased-keys", lambda: add(0, 16385), "LEASE_KEY_LIMIT", 16384)
    for owner in range(1, 64):
        add(owner, 16384 + owner)
    check("live-owners", lambda: add(64, 16448), "LEASE_OWNER_LIMIT", 64)

    def issue(owner):
        injection.IssueMutationWindow(pb.IssueMutationWindowRequest(
            owner=f"owner{owner}", window_seconds=120), timeout=15)

    for owner in range(64):
        for _ in range(64):
            issue(owner)
        if owner == 0:
            check("owner-windows", lambda: issue(0), "OWNER_WINDOW_LIMIT", 64)
    check("global-windows", lambda: issue(64), "GLOBAL_WINDOW_LIMIT", 4096)
    check("both-window-limits", lambda: issue(0), "GLOBAL_WINDOW_LIMIT", 4096)
    return seen

def check_refusals(injection, rib):
    seen, failed = [], []
    dst = c(1, "203.0.113.240/32"); r4 = rule([dst])
    IA, IL, IG = injection.AddFlowSpec, injection.AddLeasedFlowSpec, injection.AddGuardedFlowSpec
    ID, DG, RL, RG = injection.DeleteFlowSpec, injection.DeleteGuardedFlowSpec, injection.RenewLease, injection.RenewGuardedLease
    IE, IB, LK, LR = injection.ListFlowSpecExportDispositions, injection.BatchListFlowSpecExportDispositions, injection.ListLeasedKeys, rib.ListFlowSpecRoutes
    del_ok = lambda r: pb.FlowSpecDeleteOutcome.Name(r.outcome).removeprefix("FLOW_SPEC_DELETE_OUTCOME_")
    def check(case, rpc, req, code, reason=None, ok=None):
        try:
            resp = rpc(req, timeout=15); got, why = "OK", ok(resp) if ok else ""
        except grpc.RpcError as e:
            got, why = e.code().name, _reason(e)
        seen.append((case, got, why))
        if got != code or (reason is not None and why != reason): failed.append((case, code, reason, got, why))

    for n, req in [
        ("family-unspecified", rule([dst], 0)), ("family-non-flowspec", rule([dst], 1)), ("empty-components", rule()),
        ("component-order", rule([c(4, value="==80"), dst])), ("component-repeat", rule([dst, c(1, "198.51.100.0/24")])),
        ("component-type", rule([c(99, value="1")])), ("v4-prefix-len", rule([c(1, "203.0.113.0/33")])),
        ("v4-prefix-offset", rule([c(1, "203.0.113.0/24", offset=1)])), ("v6-prefix-len", rule([c(1, "2001:db8::/129")], V6)),
        ("v6-prefix-offset", rule([c(1, "2001:db8::/16", offset=16)], V6)), ("v6-ipv4-prefix", rule([dst], V6)),
        ("port-range", rule([c(4, value="65536")])), ("dscp-range", rule([c(11, value="64")])),
        ("flowlabel-range", rule([c(13, value="1048576")], V6)), ("fragment-df-v6", rule([c(12, value="0x01")], V6)),
        ("update-over-65535", rule([dst], communities=[64512 << 16] * 16384)),
        ("global-rd", rule([dst], rd="65000:1")), ("vpn-no-rd", rule([dst], VPN4)), ("vpn-no-rt", rule([dst], VPN4, rd="65000:1")),
        ("vpn-bad-rd", rule([dst], VPN4, rd="bad", route_targets=["65000:2"])), ("vpn4-v6-prefix", vpn([c(1, "2001:db8::/48")])),
        ("vpn4-flowlabel", vpn([c(13, value="1")])), ("vpn6-v4-prefix", vpn([dst], VPN6)),
        ("vpn-dup-rt", rule([dst], VPN4, rd="65000:1", route_targets=["65000:2", "65000:2"])),
    ]: check("add-" + n, IA, req, "INVALID_ARGUMENT")

    ra = lambda *a: rule([dst], actions=list(a))
    for n, req in [
        ("rate-neg", ra(rate(-1.0))), ("rate-nan", ra(rate(float("nan")))), ("prate-neg", ra(rate(-0.5, "traffic_rate_packets"))),
        ("mark-dscp", ra(act("traffic_marking", dscp=64))), ("rate-twice", ra(rate(0.0), rate(1.0))),
        ("redir-twice", ra(act("redirect", route_target="64512:1"), act("redirect", route_target="64512:1"))),
        ("redir-rt", ra(act("redirect", route_target="bogus"))), ("redip-twice", ra(act("redirect_ip", address="192.0.2.1"), act("redirect_ip", address="192.0.2.1"))),
        ("ipv6-ec-len", rule([dst], ipv6_extended_communities=[bytes(19)])), ("raw-rate-neg", rule([dst], extended_communities=[0x80060000BF800000])),
    ] + [("redip-" + a, ra(act("redirect_ip", address=a))) for a in
         ("router.example", "0.0.0.0", "224.0.0.1", "255.255.255.255", "192.0.2.1/32", "fe80::1%eth0")]:
        check("add-" + n, IA, req, "INVALID_ARGUMENT")

    for n, req in [("family", dele([dst], 0)), ("empty", dele([])), ("vpn-no-rd", dele([dst], VPN4)), ("bad-owner", dele([dst], owner="bad owner"))]:
        check("delete-" + n, ID, req, "INVALID_ARGUMENT")
    check("delete-missing", ID, dele([dst]), "NOT_FOUND")
    check("delete-missing-allow", ID, dele([dst], allow_missing=True), "OK", "NOT_PRESENT", del_ok)

    for n, req in [
        ("list-both-selectors", pb.ListFlowSpecRequest(received_peer_address="192.0.2.1", advertised_peer_address="192.0.2.2")),
        ("list-received-bad-peer", pb.ListFlowSpecRequest(received_peer_address="not-an-ip")),
        ("list-advertised-bad-peer", pb.ListFlowSpecRequest(advertised_peer_address="not-an-ip")),
        ("list-non-flowspec-family", pb.ListFlowSpecRequest(afi_safi=1)), ("list-malformed-default-token", pb.ListFlowSpecRequest(page_token="x")),
        ("list-malformed-token", pb.ListFlowSpecRequest(page_size=1, page_token="x")),
        ("disposition-empty-components", pb.ListFlowSpecExportDispositionsRequest(afi_safi=V4)),
        ("disposition-vpn-no-rd", pb.ListFlowSpecExportDispositionsRequest(afi_safi=VPN4, components=[dst])),
        ("disposition-bad-token", pb.ListFlowSpecExportDispositionsRequest(afi_safi=V4, components=[dst], page_size=1, page_token="x")),
    ]: check(n, LR if n.startswith("list-") else IE, req, "INVALID_ARGUMENT")
    check("disposition-absent", IE, pb.ListFlowSpecExportDispositionsRequest(afi_safi=V4, components=[dst]), "NOT_FOUND")

    good = pb.LeasedFlowSpecKey(afi_safi=V4, components=[dst]); badkey = pb.LeasedFlowSpecKey(afi_safi=VPN4, components=[dst])
    for n, req in [
        ("batch-empty", pb.BatchListFlowSpecExportDispositionsRequest()),
        ("batch-over-1000", pb.BatchListFlowSpecExportDispositionsRequest(keys=[good] * 1001)),
        ("batch-duplicate-key", pb.BatchListFlowSpecExportDispositionsRequest(keys=[good, good])),
        ("batch-bad-token", pb.BatchListFlowSpecExportDispositionsRequest(keys=[good], page_size=1, page_token="x")),
    ]: check(n, IB, req, "INVALID_ARGUMENT")

    LO, GO = "refusal-probe", "refusal-guard"
    ls = lambda o=LO, s=30: {"owner": o, "lease_seconds": s}
    gen = {"incarnation": 1, "sequence": 1}; win = {"incarnation": 1, "sequence": 1}
    add_leased = lambda rule=r4, lease=None: pb.AddLeasedFlowSpecRequest(rule=rule, lease=lease)
    for n, req in [
        ("owner-empty", add_leased(lease=ls(""))), ("owner-chars", add_leased(lease=ls("bad owner"))),
        ("owner-long", add_leased(lease=ls("a" * 65))), ("seconds-4", add_leased(lease=ls(s=4))),
        ("seconds-3601", add_leased(lease=ls(s=3601))), ("missing-lease", add_leased()),
        ("missing-rule", add_leased(rule=None, lease=ls())), ("bad-rule", add_leased(rule=rule(), lease=ls())),
    ]: check("leased-" + n, IL, req, "INVALID_ARGUMENT")

    lease_go = ls(GO)
    gadd = lambda rule=r4, lease=lease_go, window=win, rev=1: pb.AddGuardedFlowSpecRequest(rule=rule, lease=lease, window=window, admission_revision=rev)
    gdel = lambda owner=GO, rev=1, comps=(dst,): pb.DeleteGuardedFlowSpecRequest(afi_safi=V4, components=list(comps), owner=owner, admission_revision=rev)
    grenew = lambda owner=GO, secs=30, gen_=gen, window=win: pb.RenewGuardedLeaseRequest(owner=owner, lease_seconds=secs, generation=gen_, window=window)
    for n, rpc, req in [
        ("guarded-add-owner", IG, gadd(lease=ls("bad owner"))), ("guarded-add-seconds-4", IG, gadd(lease=ls(GO, 4))),
        ("guarded-add-seconds-3601", IG, gadd(lease=ls(GO, 3601))), ("guarded-add-no-lease", IG, gadd(lease=None)),
        ("guarded-add-no-rule", IG, gadd(rule=None)), ("guarded-add-bad-rule", IG, gadd(rule=rule())),
        ("guarded-add-no-window", IG, gadd(window=None)), ("guarded-add-rev-0", IG, gadd(rev=0)),
        ("guarded-del-owner", DG, gdel(owner="")), ("guarded-del-key", DG, gdel(comps=[])), ("guarded-del-rev-0", DG, gdel(rev=0)),
        ("guarded-renew-owner", RG, grenew(owner="bad owner")), ("guarded-renew-seconds-4", RG, grenew(secs=4)),
        ("guarded-renew-no-gen", RG, grenew(gen_=None)), ("guarded-renew-no-window", RG, grenew(window=None)),
    ]: check(n, rpc, req, "INVALID_ARGUMENT")

    for n, rpc, req in [
        ("renew-bad-seconds", RL, pb.RenewLeaseRequest(owner=LO, generation=gen, lease_seconds=4)),
        ("renew-missing-generation", RL, pb.RenewLeaseRequest(owner=LO, lease_seconds=30)),
        ("leased-keys-bad-owner", LK, pb.ListLeasedKeysRequest(owner="bad owner")),
        ("leased-keys-bad-token", LK, pb.ListLeasedKeysRequest(owner=LO, page_token="bad")),
    ]: check(n, rpc, req, "INVALID_ARGUMENT")
    check("renew-dead-generation", RL, pb.RenewLeaseRequest(owner=LO, generation=gen, lease_seconds=30), "FAILED_PRECONDITION", "GENERATION_NOT_LIVE")
    check("guarded-add-dead-window", IG, gadd(), "FAILED_PRECONDITION", "WINDOW_NOT_LIVE")
    check("guarded-renew-dead-window", RG, grenew(), "FAILED_PRECONDITION", "WINDOW_NOT_LIVE")
    check("guarded-delete-absent", DG, gdel(), "OK", "NOT_PRESENT", del_ok)

    seen.append(("batch-bad-entry", "OK", "invalid_key"))
    try:
        r = IB(pb.BatchListFlowSpecExportDispositionsRequest(keys=[good, badkey]), timeout=15).rules
        if not (len(r) == 2 and not r[0].HasField("error") and r[1].key.afi_safi == VPN4 and not r[1].found
                and not r[1].peers and r[1].error.code == "invalid_key" and r[1].error.message.startswith("keys[1]:")):
            failed.append(("batch-bad-entry", "OK", "invalid_key", "bad_reply", str([(x.found, x.error.code, x.error.message) for x in r])))
    except grpc.RpcError as e:
        seen[-1] = ("batch-bad-entry", e.code().name, _reason(e))
        failed.append(("batch-bad-entry", "OK", "invalid_key", e.code().name, _reason(e)))
    if failed: raise AssertionError("refusal contract mismatch: " + "; ".join(f"{x[0]}: expected {x[1]} {x[2] or ''}, got {x[3]} {x[4] or ''}" for x in failed))
    return seen
