"""Stable, reflector-only and diagnostic reads, watches and control operations."""

from functools import partial
from pathlib import Path

import grpc
import rustbgpd_pb2 as pb

from sessions import _injected_route, _static_session


def config(lab):
    directory = lab.state / "mrt"
    directory.mkdir(mode=0o700)
    return f'''[mrt]
output_dir = "{directory}"
dump_interval = 86400
file_prefix = "repeat-reads"
max_files = 2
'''


def subscribers(lab):
    text = lab.rpc("GetMetrics").prometheus_text
    return sum(int(line.rsplit(" ", 1)[1]) for line in text.splitlines()
               if line.startswith("bgp_event_stream_subscribers{") and 'service="watch_events"' in line)


def watch(lab):
    before = subscribers(lab)
    stream = lab.rpc("WatchEvents")
    try:
        lab.wait(lambda: subscribers(lab) > before)
    finally:
        stream.cancel()
    lab.wait(lambda: subscribers(lab) == before)


def explain(lab, method):
    prefix = "198.18.255.0"
    with _injected_route(lab, prefix + "/24"):
        if method == "ExplainAdvertisedRoute":
            with _static_session(lab) as peer:
                peer.pump_until(lambda p: prefix + "/24" in p.routes, what="local route")
                result = lab.rpc(method, peer_address=lab.peer, prefix=prefix, prefix_length=24)
                assert result.decision == pb.EXPLAIN_DECISION_ADVERTISE, result
        else:
            result = lab.rpc(method, prefix=prefix, prefix_length=24)
            assert result.best_route.prefix == prefix, result


def shutdown(lab, cli):
    # A terminal RPC cannot be repeated against one PID. Reap each fresh child.
    with lab.child() as child:
        if cli:
            child.cli("shutdown", "--yes", "--reason", "repeat")
        else:
            child.rpc("Shutdown", reason="repeat")
        assert child.process.wait(timeout=10) == 0


def prepare(lab, cli):
    if cli:
        lab.cli("prepare-restart")
        lab.cli("prepare-restart", "--cancel")
    else:
        assert lab.rpc("PrepareRestart").valid_seconds > 0
        assert lab.rpc("PrepareRestart", cancel=True).valid_seconds == 0


def dump(lab, cli):
    if cli:
        path = lab.cli("mrt-dump").split("MRT dump written:", 1)[1].strip()
    else:
        path = lab.rpc("TriggerMrtDump").file_path
    assert Path(path).is_file(), path
    assert len(list((lab.state / "mrt").iterdir())) <= 2


def validate(lab, method, **fields):
    try:
        lab.rpc(method, **fields)
    except grpc.RpcError as error:
        # Individual read trials have no cache; the mixed trial has one.
        kind = "VRP" if method == "ValidateRouteOrigin" else "ASPA"
        codes = (grpc.StatusCode.FAILED_PRECONDITION, grpc.StatusCode.UNAVAILABLE)
        if error.code() not in codes or f"no authoritative {kind} snapshot" not in (error.details() or ""):
            raise


def operations(lab):
    requests = {name: {} for name in (
        "GetGlobal", "ListBlackholeDiscards", "ListFibRoutes", "ListFibTables", "ListOrrStatus",
        "GetBfdSessions", "CheckLiveness", "GetHealth", "GetMetrics", "ListCaches",
    )}
    for name in ("ListReceivedRoutes", "ListBestRoutes", "ListAdvertisedRoutes"):
        requests[name] = dict(afi_safi=pb.ADDRESS_FAMILY_IPV4_UNICAST, page_size=10)
    requests["ListAdvertisedRoutes"]["neighbor_address"] = lab.peer
    requests["ListFlowSpecRoutes"] = dict(afi_safi=pb.ADDRESS_FAMILY_IPV4_FLOWSPEC)
    for name in ("ListVpnRibRoutes", "ListLabeledRibRoutes", "ListRtcRibRoutes", "ListBgpLsRibRoutes"):
        requests[name] = dict(view=pb.FAMILY_ROUTE_VIEW_BEST, page_size=10)
    for name in ("ListReceivedEvpnRoutes", "ListAdvertisedEvpnRoutes", "ListBestEvpnRoutes"):
        requests[name] = dict(route_type_filter=1, page_size=10)
        if name != "ListBestEvpnRoutes":
            requests[name]["neighbor_address"] = lab.peer
    requests["ExplainEvpnRoute"] = dict(key=pb.EvpnRouteSelector(
        rd="65001:1", ip_prefix=pb.EvpnIpPrefixSelector(prefix="203.0.113.0/24")))
    for name in ("ListOrrTopologyNodes", "ListOrrTopologyLinks"):
        requests[name] = dict(page_size=10)
    for kind in ("Route", "Evpn", "Session", "Policy"):
        requests[f"List{kind}Events"] = dict(limit=10)
    ops = {name: partial(lab.rpc, name, **fields) for name, fields in requests.items()}
    for method in ("ExplainBestPath", "LookupBestPath", "ExplainAdvertisedRoute"):
        ops[f"AddPath+{method}+DeletePath"] = partial(explain, lab, method)
    for method, command, cycle in (("Shutdown", "shutdown", shutdown),
                                    ("PrepareRestart", "prepare-restart", prepare),
                                    ("TriggerMrtDump", "mrt-dump", dump)):
        ops[method] = partial(cycle, lab, False)
        ops[f"cli:{command}"] = partial(cycle, lab, True)
    ops["WatchEvents"] = partial(watch, lab)
    ops["ValidateRouteOrigin"] = partial(validate, lab, "ValidateRouteOrigin", prefix="192.0.2.0",
                                         prefix_length=24, origin_asn=65001)
    ops["LookupAspa"] = partial(validate, lab, "LookupAspa", customer_asn=65001)
    ops["VerifyAsPath"] = partial(validate, lab, "VerifyAsPath", neighbor_asn=65001,
                                  local_role=pb.ASPA_LOCAL_ROLE_PEER,
                                  segments=[pb.AspaPathSegment(kind=pb.ASPA_SEGMENT_KIND_SEQUENCE,
                                                               asns=[65001])])
    return ops
