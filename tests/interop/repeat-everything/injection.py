"""InjectionService operations: stable, leased, guarded, and alpha RPCs."""

import time

import rustbgpd_pb2 as pb

V4 = pb.ADDRESS_FAMILY_IPV4_FLOWSPEC

LIST_OWNER = "repeat-list"
PATH_OWNER = "repeat-leased-path"
FLOW_OWNER = "repeat-leased-flow"
RENEW_OWNER = "repeat-renew"
GUARD_OWNER = "repeat-guard"

FIXTURE_PATH = "198.51.100.0"
FIXTURE_FLOW = "203.0.113.0/24"
LIST_PATH = "198.51.100.64"
LIST_FLOW = "203.0.113.64/26"
PATH_PRIME = "198.51.100.128"
FLOW_PRIME = "203.0.113.128/27"
RENEW_PRIME = "198.51.100.160"
GUARD_PRIME_FLOW = "10.240.0.1/32"
NEXT_HOP = "192.0.2.1"

def _next(state, name):
    value = state.get("count:" + name, 0)
    state["count:" + name] = value + 1
    return value


def _flow_components(prefix):
    return [pb.FlowSpecComponent(type=1, prefix=prefix)]


def _flow_actions():
    return [pb.FlowSpecAction(traffic_rate=pb.FlowSpecTrafficRate(rate=0.0))]


def _flow_request(prefix):
    return pb.AddFlowSpecRequest(
        afi_safi=V4,
        components=_flow_components(prefix),
        actions=_flow_actions(),
    )


def _add_flow(lab, prefix):
    return lab.rpc(
        "AddFlowSpec",
        afi_safi=V4,
        components=_flow_components(prefix),
        actions=_flow_actions(),
    )


def _delete_flow(lab, prefix, owner=""):
    fields = {
        "afi_safi": V4,
        "components": _flow_components(prefix),
    }
    if owner:
        fields["owner"] = owner
    return lab.rpc("DeleteFlowSpec", **fields)


def _add_leased_path(lab, owner, prefix, length):
    return lab.rpc(
        "AddLeasedPath",
        path=pb.AddPathRequest(
            prefix=prefix,
            prefix_length=length,
            next_hop=NEXT_HOP,
            path_id=0,
        ),
        lease=pb.InjectionLease(owner=owner, lease_seconds=3600),
    )


def _delete_leased_path(lab, owner, prefix, length):
    return lab.rpc(
        "DeletePath",
        prefix=prefix,
        prefix_length=length,
        path_id=0,
        owner=owner,
    )


def _vary_host(second_octet, n):
    return f"198.{second_octet}.{(n >> 8) & 255}.{n & 255}"


def _vary_flow(block, n):
    return f"10.{block}.{(n >> 8) & 255}.{n & 255}/32"


def _issue_guard_window(lab, state):
    reply = lab.rpc(
        "IssueMutationWindow",
        owner=GUARD_OWNER,
        window_seconds=120,
    )
    assert reply.window_remaining_ms == 120000, reply
    assert reply.window.incarnation == state["incarnation"], reply
    state["window"] = reply.window
    state["window_deadline"] = time.monotonic() + 119.5
    return reply


def _ensure_window(lab, state):
    window = state.get("window")
    if window is not None and time.monotonic() < state["window_deadline"] - 30.0:
        return
    _issue_guard_window(lab, state)


def _guard_add_delete(lab, state, prefix, revision=1):
    reply = lab.rpc(
        "AddGuardedFlowSpec",
        rule=_flow_request(prefix),
        lease=pb.InjectionLease(owner=GUARD_OWNER, lease_seconds=60),
        window=state["window"],
        admission_revision=revision,
    )
    assert reply.result.outcome == pb.FLOW_SPEC_INJECT_OUTCOME_CREATED, reply
    assert reply.generation.incarnation == state["incarnation"], reply
    deleted = lab.rpc(
        "DeleteGuardedFlowSpec",
        afi_safi=V4,
        components=_flow_components(prefix),
        owner=GUARD_OWNER,
        admission_revision=revision,
    )
    assert deleted.outcome == pb.FLOW_SPEC_DELETE_OUTCOME_DELETED, deleted
    state["guard_generation"] = reply.generation
    state["guard_deadline"] = min(
        time.monotonic() + 59.0,
        state["window_deadline"],
    )
    return reply


def _ensure_guarded_lease(lab, state):
    if time.monotonic() < state.get("guard_deadline", 0.0):
        return
    _ensure_window(lab, state)
    _guard_add_delete(lab, state, GUARD_PRIME_FLOW)


def setup(lab):
    state = lab.injection = {}

    reply = lab.rpc(
        "AddPath",
        prefix=FIXTURE_PATH,
        prefix_length=24,
        next_hop=NEXT_HOP,
        path_id=0,
    )
    assert reply.outcome == pb.PATH_INJECT_OUTCOME_CREATED, reply

    reply = _add_flow(lab, FIXTURE_FLOW)
    assert reply.outcome == pb.FLOW_SPEC_INJECT_OUTCOME_CREATED, reply

    reply = _add_leased_path(lab, LIST_OWNER, LIST_PATH, 26)
    assert reply.result.outcome == pb.PATH_INJECT_OUTCOME_CREATED, reply
    reply = lab.rpc(
        "AddLeasedFlowSpec",
        rule=_flow_request(LIST_FLOW),
        lease=pb.InjectionLease(owner=LIST_OWNER, lease_seconds=3600),
    )
    assert reply.result.outcome == pb.FLOW_SPEC_INJECT_OUTCOME_CREATED, reply

    reply = _add_leased_path(lab, PATH_OWNER, PATH_PRIME, 26)
    assert reply.result.outcome == pb.PATH_INJECT_OUTCOME_CREATED, reply
    deleted = _delete_leased_path(lab, PATH_OWNER, PATH_PRIME, 26)
    assert deleted.outcome == pb.PATH_DELETE_OUTCOME_DELETED, deleted

    reply = lab.rpc(
        "AddLeasedFlowSpec",
        rule=_flow_request(FLOW_PRIME),
        lease=pb.InjectionLease(owner=FLOW_OWNER, lease_seconds=3600),
    )
    assert reply.result.outcome == pb.FLOW_SPEC_INJECT_OUTCOME_CREATED, reply
    deleted = _delete_flow(lab, FLOW_PRIME, owner=FLOW_OWNER)
    assert deleted.outcome == pb.FLOW_SPEC_DELETE_OUTCOME_DELETED, deleted

    reply = _add_leased_path(lab, RENEW_OWNER, RENEW_PRIME, 27)
    assert reply.result.outcome == pb.PATH_INJECT_OUTCOME_CREATED, reply
    deleted = _delete_leased_path(lab, RENEW_OWNER, RENEW_PRIME, 27)
    assert deleted.outcome == pb.PATH_DELETE_OUTCOME_DELETED, deleted
    state["renew_generation"] = reply.generation
    state["renew_deadline"] = time.monotonic() + 3599.0
    assert reply.generation.incarnation != 0, reply
    state["incarnation"] = reply.generation.incarnation

    _issue_guard_window(lab, state)
    _guard_add_delete(lab, state, GUARD_PRIME_FLOW)

    state["list_deadline"] = time.monotonic() + 1800


def operations(lab):
    state = lab.injection

    def maintain_fixture():
        # A mixed trial lasts longer than the maximum one-hour lease.
        if time.monotonic() >= state["list_deadline"]:
            row = lab.rpc("ListInjectionLeases", owner=LIST_OWNER).leases[0]
            lab.rpc("RenewLease", owner=LIST_OWNER, generation=row.generation, lease_seconds=3600)
            state["list_deadline"] = time.monotonic() + 1800

    def add_delete_path():
        n = _next(state, "add_path")
        prefix = _vary_host(19, n)
        path_id = n & 1
        reply = lab.rpc(
            "AddPath",
            prefix=prefix,
            prefix_length=32,
            next_hop=NEXT_HOP,
            path_id=path_id,
        )
        assert reply.outcome == pb.PATH_INJECT_OUTCOME_CREATED, reply
        deleted = lab.rpc(
            "DeletePath",
            prefix=prefix,
            prefix_length=32,
            path_id=path_id,
        )
        assert deleted.outcome == pb.PATH_DELETE_OUTCOME_DELETED, deleted

    def list_path_export_dispositions():
        reply = lab.rpc(
            "ListPathExportDispositions",
            prefix=FIXTURE_PATH,
            prefix_length=24,
            path_id=0,
            include_configured=True,
        )
        assert not reply.next_page_token, reply
        assert any(row.peer_address == lab.peer for row in reply.peers), reply

    def batch_list_path_export_dispositions():
        key = pb.LeasedPathKey(
            prefix=FIXTURE_PATH,
            prefix_length=24,
            path_id=0,
        )
        reply = lab.rpc(
            "BatchListPathExportDispositions",
            keys=[key],
            include_configured=True,
        )
        assert not reply.next_page_token, reply
        assert len(reply.routes) == 1, reply
        route = reply.routes[0]
        assert route.found, route
        assert any(row.peer_address == lab.peer for row in route.peers), route

    def add_delete_flow_spec():
        n = _next(state, "add_flow")
        prefix = _vary_flow(220, n)
        reply = _add_flow(lab, prefix)
        assert reply.outcome == pb.FLOW_SPEC_INJECT_OUTCOME_CREATED, reply
        deleted = _delete_flow(lab, prefix)
        assert deleted.outcome == pb.FLOW_SPEC_DELETE_OUTCOME_DELETED, deleted

    def list_flow_spec_export_dispositions():
        reply = lab.rpc(
            "ListFlowSpecExportDispositions",
            afi_safi=V4,
            components=_flow_components(FIXTURE_FLOW),
            include_configured=True,
        )
        assert not reply.next_page_token, reply
        assert any(row.peer_address == lab.peer for row in reply.peers), reply

    def batch_list_flow_spec_export_dispositions():
        key = pb.LeasedFlowSpecKey(
            afi_safi=V4,
            components=_flow_components(FIXTURE_FLOW),
        )
        reply = lab.rpc(
            "BatchListFlowSpecExportDispositions",
            keys=[key],
            include_configured=True,
        )
        assert not reply.next_page_token, reply
        assert len(reply.rules) == 1, reply
        rule = reply.rules[0]
        assert rule.found, rule
        assert any(row.peer_address == lab.peer for row in rule.peers), rule

    def add_delete_leased_path():
        n = _next(state, "leased_path")
        prefix = _vary_host(18, n)
        reply = _add_leased_path(lab, PATH_OWNER, prefix, 32)
        assert reply.result.outcome == pb.PATH_INJECT_OUTCOME_CREATED, reply
        assert reply.generation.incarnation == state["incarnation"], reply
        deleted = _delete_leased_path(lab, PATH_OWNER, prefix, 32)
        assert deleted.outcome == pb.PATH_DELETE_OUTCOME_DELETED, deleted

    def add_delete_leased_flow_spec():
        n = _next(state, "leased_flow")
        prefix = _vary_flow(221, n)
        reply = lab.rpc(
            "AddLeasedFlowSpec",
            rule=_flow_request(prefix),
            lease=pb.InjectionLease(owner=FLOW_OWNER, lease_seconds=3600),
        )
        assert reply.result.outcome == pb.FLOW_SPEC_INJECT_OUTCOME_CREATED, reply
        assert reply.generation.incarnation == state["incarnation"], reply
        deleted = _delete_flow(lab, prefix, owner=FLOW_OWNER)
        assert deleted.outcome == pb.FLOW_SPEC_DELETE_OUTCOME_DELETED, deleted

    def renew_lease():
        if time.monotonic() >= state["renew_deadline"]:
            reply = _add_leased_path(lab, RENEW_OWNER, RENEW_PRIME, 27)
            assert reply.result.outcome == pb.PATH_INJECT_OUTCOME_CREATED, reply
            deleted = _delete_leased_path(lab, RENEW_OWNER, RENEW_PRIME, 27)
            assert deleted.outcome == pb.PATH_DELETE_OUTCOME_DELETED, deleted
            state["renew_generation"] = reply.generation
            state["renew_deadline"] = time.monotonic() + 3599.0
        generation = state["renew_generation"]
        reply = lab.rpc(
            "RenewLease",
            owner=RENEW_OWNER,
            generation=generation,
            lease_seconds=3600,
        )
        assert reply.generation.incarnation == generation.incarnation, reply
        assert reply.generation.sequence == generation.sequence, reply
        assert reply.lease_remaining_ms > 0, reply
        state["renew_deadline"] = (
            time.monotonic() + reply.lease_remaining_ms / 1000.0 - 1.0
        )

    def list_injection_leases():
        maintain_fixture()
        reply = lab.rpc("ListInjectionLeases", owner=LIST_OWNER)
        rows = [row for row in reply.leases if row.owner == LIST_OWNER]
        assert len(rows) == 1, reply
        row = rows[0]
        assert row.generation.incarnation == state["incarnation"], row
        assert row.lease_seconds == 3600, row
        assert row.lease_remaining_ms > 0, row

    def list_leased_keys():
        maintain_fixture()
        reply = lab.rpc(
            "ListLeasedKeys",
            owner=LIST_OWNER,
            page_size=0,
        )
        assert not reply.next_page_token, reply
        assert reply.generation.incarnation == state["incarnation"], reply
        assert len(reply.keys) == 2, reply
        kinds = {key.WhichOneof("key") for key in reply.keys}
        assert kinds == {"path", "flow_spec"}, kinds

    def issue_mutation_window():
        last = state.get("window_issue_last", 0.0)
        wait = last + 0.0005 - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        state["window_issue_last"] = time.monotonic()
        n = _next(state, "issue_window")
        owner = f"repeat-window-{n & 63}"
        reply = lab.rpc(
            "IssueMutationWindow",
            owner=owner,
            window_seconds=1,
        )
        assert reply.window_remaining_ms == 1000, reply
        assert reply.window.incarnation == state["incarnation"], reply
        assert reply.window.sequence != 0, reply

    def add_delete_guarded_flow_spec():
        _ensure_window(lab, state)
        n = _next(state, "guarded_flow")
        _guard_add_delete(lab, state, _vary_flow(230, n))

    def renew_guarded_lease():
        _ensure_window(lab, state)
        _ensure_guarded_lease(lab, state)
        generation = state["guard_generation"]
        reply = lab.rpc(
            "RenewGuardedLease",
            owner=GUARD_OWNER,
            generation=generation,
            lease_seconds=60,
            window=state["window"],
        )
        assert reply.generation.incarnation == generation.incarnation, reply
        assert reply.generation.sequence == generation.sequence, reply
        assert reply.lease_remaining_ms > 0, reply
        state["guard_deadline"] = (
            time.monotonic() + reply.lease_remaining_ms / 1000.0 - 0.5
        )

    def add_delete_evpn_route():
        n = _next(state, "evpn")
        kind = n % 3
        third = (n >> 8) & 255
        fourth = n & 255
        if kind == 0:
            mac = (
                f"02:00:00:{(n >> 16) & 255:02x}:"
                f"{(n >> 8) & 255:02x}:{n & 255:02x}"
            )
            ip = f"10.200.{third}.{fourth}"
            lab.rpc(
                "AddEvpnRoute",
                route_type=2,
                rd="65000:100",
                ethernet_tag=0,
                mac=mac,
                ip=ip,
                label=100,
                next_hop="10.0.0.2",
                route_targets=["65000:100"],
            )
            lab.rpc(
                "DeleteEvpnRoute",
                route_type=2,
                rd="65000:100",
                ethernet_tag=0,
                mac=mac,
                ip=ip,
            )
        elif kind == 1:
            ip = f"10.201.{third}.{fourth}"
            lab.rpc(
                "AddEvpnRoute",
                route_type=3,
                rd="65000:300",
                ethernet_tag=0,
                ip=ip,
                next_hop=ip,
            )
            lab.rpc(
                "DeleteEvpnRoute",
                route_type=3,
                rd="65000:300",
                ethernet_tag=0,
                ip=ip,
            )
        else:
            prefix = f"10.202.{third}.0"
            lab.rpc(
                "AddEvpnRoute",
                route_type=5,
                rd="65000:5000",
                ethernet_tag=0,
                label=5000,
                next_hop="192.0.2.10",
                route_targets=["65000:5000"],
                prefix=prefix,
                prefix_length=24,
                router_mac="02:00:00:00:50:00",
            )
            lab.rpc(
                "DeleteEvpnRoute",
                route_type=5,
                rd="65000:5000",
                ethernet_tag=0,
                prefix=prefix,
                prefix_length=24,
            )

    def mark_replay_complete():
        n = _next(state, "replay")
        owner = f"repeat-replay-{n & 7}"
        reply = lab.rpc(
            "MarkReplayComplete",
            owner=owner,
            incarnation=state["incarnation"],
        )
        assert reply.outcome in (
            pb.REPLAY_COMPLETE_OUTCOME_NOT_EXPECTED,
            pb.REPLAY_COMPLETE_OUTCOME_NOT_HOLDING,
        ), reply
        assert not reply.awaiting, reply

    return {
        "AddPath+DeletePath": add_delete_path,
        "ListPathExportDispositions": list_path_export_dispositions,
        "BatchListPathExportDispositions": batch_list_path_export_dispositions,
        "AddFlowSpec+DeleteFlowSpec": add_delete_flow_spec,
        "ListFlowSpecExportDispositions": list_flow_spec_export_dispositions,
        "BatchListFlowSpecExportDispositions": batch_list_flow_spec_export_dispositions,
        "AddLeasedPath+DeletePath": add_delete_leased_path,
        "AddLeasedFlowSpec+DeleteFlowSpec": add_delete_leased_flow_spec,
        "RenewLease": renew_lease,
        "ListInjectionLeases": list_injection_leases,
        "ListLeasedKeys": list_leased_keys,
        "IssueMutationWindow": issue_mutation_window,
        "AddGuardedFlowSpec+DeleteGuardedFlowSpec": add_delete_guarded_flow_spec,
        "RenewGuardedLease": renew_guarded_lease,
        "AddEvpnRoute+DeleteEvpnRoute": add_delete_evpn_route,
        "MarkReplayComplete": mark_replay_complete,
    }
