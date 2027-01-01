#!/usr/bin/env python3
"""Random FlowSpec controller histories against the real daemon over gRPC.

The model lives in reference.py, built from the v1 contract, the API reference
and RFC 8955/8956. Each seed runs one daemon, two controller channels and four
loopback receivers; after every step the API views, lease tables, export
dispositions, audit lines, metrics and decoded receiver wire tables are
compared with the model. At the end a fresh daemon receives only the surviving
rules and must match.
"""

import argparse
import copy
import json
import random
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]


def bootstrap():
    here = str(Path(__file__).resolve().parent)
    if here not in sys.path:
        sys.path.insert(0, here)
    for extra in (ROOT / "tests/interop/daemon-comparison",
                  ROOT / "tests/interop/flowspec-controller"):
        if str(extra) not in sys.path:
            sys.path.append(str(extra))
    try:
        import rustbgpd_pb2  # noqa: F401
        import rustbgpd_pb2_grpc  # noqa: F401
    except ModuleNotFoundError:
        gen = Path(tempfile.mkdtemp(prefix="flow-hist-pb-"))
        subprocess.run([
            sys.executable, "-m", "grpc_tools.protoc",
            "-I", str(ROOT / "proto"),
            f"--python_out={gen}", f"--grpc_python_out={gen}",
            str(ROOT / "proto/rustbgpd.proto"),
            str(ROOT / "proto/rustbgpd_dialout.proto"),
        ], check=True)
        sys.path.insert(0, str(gen))


bootstrap()

import grpc
import rustbgpd_pb2 as pb
import model as fm
from lab import Lab, peer_specs, eventually
from refusals import _info, check_limits
from peer import (IPV4_UNICAST, IPV6_UNICAST, IPV4_FLOWSPEC, IPV6_FLOWSPEC)
from reference import (World, deep_copy, flow_key, path_key, LOCAL)

FLOW_FAMILIES = (IPV4_FLOWSPEC, IPV6_FLOWSPEC)


def rule_for(index, variant=0, family=None):
    family = family or (IPV4_FLOWSPEC if index % 2 == 0 else IPV6_FLOWSPEC)
    k = index // 2
    base = 4 * k + (0 if family == IPV4_FLOWSPEC else 1)
    return fm.rule(base, variant)


def path_for(i, family=None, *, path_id=0, variant=0, leased=False):
    family = family or (IPV4_UNICAST if i % 2 == 0 else IPV6_UNICAST)
    if family == IPV4_UNICAST:
        prefix = f"198.51.{100 + i}.0"
        nh = f"192.0.2.{10 + (i % 40)}"
    else:
        prefix = f"2001:db8:{i:x}::"
        nh = f"2001:db8:ffff::{10 + (i % 40):x}"
    communities = [((64512 << 16) | (1 + variant))]
    req = pb.AddPathRequest(prefix=prefix, prefix_length=24 if family == IPV4_UNICAST else 48,
                            next_hop=nh, as_path=[64512, 64513] if variant else [],
                            origin=0, local_pref=100 + variant, communities=communities,
                            med=variant + 5, path_id=path_id)
    return req


def flow_probe_gen(world, owner, guarded=False):
    display = world.owner_display(owner, guarded)
    lease = world.leases.get(display)
    if lease is not None and lease.live():
        return deep_copy(lease.generation)
    inc = world.process_incarnation or 0x123456789ABCDEF
    seq = (lease.generation.sequence + 1) if lease is not None else 1
    return pb.LeaseGeneration(incarnation=inc, sequence=seq)


def spec_for(seed):
    return {
        "peers": peer_specs(seed),
        "initial_policy": bool(seed & 1),
        "limit": 2,
    }


# ------------------------------------------------------------------ handlers

def h_add_plain(lab, world, step):
    ctrl = step[1] if len(step) > 1 else 0
    req = step[2] if len(step) > 2 else rule_for(step[1] if len(step) > 1 else 0)
    probe = copy.deepcopy(world)
    code, expected = probe.add_plain(req)
    if code == "OK":
        res = lab.call("AddFlowSpec", lab.controllers[ctrl].AddFlowSpec, req)
        assert res.code == "OK", (res.code, res.reason, res.details)
        assert res.response.outcome == expected, (res.response.outcome, expected)
    else:
        lab.call_error("AddFlowSpec", lab.controllers[ctrl].AddFlowSpec, req,
                       code, expected or None)
    real = world.add_plain(req)
    assert real == (code, expected)
    return f"AddFlowSpec c{ctrl} {req.afi_safi} {flow_key(req)[1].hex()[:16]} -> {code} {expected}"


def h_delete_plain(lab, world, step):
    ctrl, req = step[1], step[2]
    allow_missing = step[3] if len(step) > 3 else False
    owner = step[4] if len(step) > 4 else ""
    override = step[5] if len(step) > 5 else False
    probe = copy.deepcopy(world)
    pcode, pout, premoved = probe.delete_plain(req, allow_missing, owner, override)
    request = pb.DeleteFlowSpecRequest(afi_safi=req.afi_safi, components=req.components,
                                       allow_missing=allow_missing, owner=owner,
                                       override_owner=override)
    if pcode == "OK":
        res = lab.call("DeleteFlowSpec", lab.controllers[ctrl].DeleteFlowSpec, request)
        assert res.code == "OK", (res.code, res.reason)
        assert res.response.outcome == pout, (res.response.outcome, pout)
    else:
        lab.call_error("DeleteFlowSpec", lab.controllers[ctrl].DeleteFlowSpec, request,
                       pcode, pout or None)
    real = world.delete_plain(req, allow_missing, owner, override)
    assert real == (pcode, pout, premoved)
    return f"DeleteFlowSpec c{ctrl} -> {pcode} {pout}"


def h_add_leased(lab, world, step):
    ctrl, req, owner, seconds = step[1], step[2], step[3], step[4]
    step[5] if len(step) > 5 else owner
    request = pb.AddLeasedFlowSpecRequest(
        rule=req, lease=pb.InjectionLease(owner=owner, lease_seconds=seconds))
    probe = copy.deepcopy(world)
    if not world.validate_owner(owner) or not (5 <= seconds <= 3600):
        pcode, pout = probe._check_lease_add(owner, seconds, False)
    else:
        pcode, pout = probe.add_leased(req, owner, seconds, flow_probe_gen(probe, owner))
    if pcode in ("INVALID_ARGUMENT", "FAILED_PRECONDITION", "RESOURCE_EXHAUSTED"):
        lab.call_error("AddLeasedFlowSpec", lab.controllers[ctrl].AddLeasedFlowSpec,
                       request, pcode, pout or None)
        assert world.add_leased(req, owner, seconds, None) == (pcode, pout)
        return f"AddLeasedFlowSpec {owner} -> {pcode} {pout}"
    res = lab.call("AddLeasedFlowSpec", lab.controllers[ctrl].AddLeasedFlowSpec, request)
    assert res.code == "OK", (res.code, res.reason, res.details)
    assert res.response.result.outcome == pout, (res.response.result.outcome, pout)
    real = world.add_leased(req, owner, seconds, res.response.generation)
    assert real == (pcode, pout), (real, pcode, pout)
    return f"AddLeasedFlowSpec c{ctrl} {owner} -> {pout}"


def h_renew_lease(lab, world, step):
    ctrl, owner, generator, seconds = step[1], step[2], step[3], step[4]
    gen = generator(world) if callable(generator) else generator
    probe = copy.deepcopy(world)
    pcode, preason = probe.renew_lease(owner, gen, seconds, seconds * 1000)
    request = pb.RenewLeaseRequest(owner=owner, generation=gen, lease_seconds=seconds)
    if pcode != "OK":
        lab.call_error("RenewLease", lab.controllers[ctrl].RenewLease, request,
                       pcode, preason or None)
        assert world.renew_lease(owner, gen, seconds, seconds * 1000) == (pcode, preason)
        return f"RenewLease {owner} -> {pcode} {preason}"
    res = lab.call("RenewLease", lab.controllers[ctrl].RenewLease, request)
    assert res.code == "OK", (res.code, res.reason, res.details)
    real = world.renew_lease(owner, gen, seconds, res.response.lease_remaining_ms)
    assert real == (pcode, preason)
    return f"RenewLease {owner} -> OK"


def resolve_window(lab, window):
    if isinstance(window, str):
        return lab.ctx["win"][window]
    return window


def h_issue_window(lab, world, step):
    ctrl, owner, seconds = step[1], step[2], step[3]
    name = step[4] if len(step) > 4 else None
    probe = copy.deepcopy(world)
    pcode, preason = probe.issue_window(
        owner, seconds,
        pb.MutationWindow(incarnation=probe.process_incarnation or 0x123456789ABCDEF,
                          sequence=1),
        seconds * 1000)
    request = pb.IssueMutationWindowRequest(owner=owner, window_seconds=seconds)
    if pcode != "OK":
        lab.call_error("IssueMutationWindow", lab.controllers[ctrl].IssueMutationWindow,
                       request, pcode, preason or None)
        assert world.issue_window(owner, seconds, None, seconds * 1000) == (pcode, preason)
        return f"IssueMutationWindow {owner} -> {pcode} {preason}"
    res = lab.call("IssueMutationWindow", lab.controllers[ctrl].IssueMutationWindow, request)
    assert res.code == "OK", (res.code, res.reason, res.details)
    assert res.response.window_remaining_ms == seconds * 1000
    real_code, rec = world.issue_window(owner, seconds, res.response.window, seconds * 1000)
    assert real_code == "OK"
    if name is not None:
        lab.ctx.setdefault("win", {})[name] = rec.window
    return rec.window


def h_add_guarded(lab, world, step):
    ctrl, req, owner, seconds, window, revision = step[1:7]
    window = resolve_window(lab, window)
    request = pb.AddGuardedFlowSpecRequest(
        rule=req, lease=pb.InjectionLease(owner=owner, lease_seconds=seconds),
        window=window, admission_revision=revision)
    probe = copy.deepcopy(world)
    pcode, pout = probe.add_guarded(req, owner, seconds, window, revision,
                                    flow_probe_gen(probe, owner, True))
    if pcode != "OK":
        lab.call_error("AddGuardedFlowSpec", lab.controllers[ctrl].AddGuardedFlowSpec,
                       request, pcode, pout or None)
        assert world.add_guarded(req, owner, seconds, window, revision, None) == (pcode, pout)
        return f"AddGuardedFlowSpec {owner} -> {pcode} {pout}"
    res = lab.call("AddGuardedFlowSpec", lab.controllers[ctrl].AddGuardedFlowSpec, request)
    assert res.code == "OK", (res.code, res.reason, res.details)
    assert res.response.result.outcome == pout, (res.response.result.outcome, pout)
    real = world.add_guarded(req, owner, seconds, window, revision, res.response.generation)
    assert real == (pcode, pout)
    return f"AddGuardedFlowSpec {owner} rev={revision} -> {pout}"


def h_delete_guarded(lab, world, step):
    ctrl, req, owner, revision = step[1:5]
    request = pb.DeleteGuardedFlowSpecRequest(
        afi_safi=req.afi_safi, components=req.components, owner=owner,
        admission_revision=revision)
    probe = copy.deepcopy(world)
    pcode, pout = probe.delete_guarded(req, owner, revision)
    if pcode != "OK":
        lab.call_error("DeleteGuardedFlowSpec", lab.controllers[ctrl].DeleteGuardedFlowSpec,
                       request, pcode, pout or None)
        assert world.delete_guarded(req, owner, revision) == (pcode, pout)
        return f"DeleteGuardedFlowSpec {owner} -> {pcode} {pout}"
    res = lab.call("DeleteGuardedFlowSpec", lab.controllers[ctrl].DeleteGuardedFlowSpec, request)
    assert res.code == "OK", (res.code, res.reason, res.details)
    assert res.response.outcome == pout
    assert world.delete_guarded(req, owner, revision) == (pcode, pout)
    return f"DeleteGuardedFlowSpec {owner} -> {pout}"


def h_renew_guarded(lab, world, step):
    ctrl, owner, generator, seconds, window = step[1:6]
    window = resolve_window(lab, window)
    gen = generator(world) if callable(generator) else generator
    request = pb.RenewGuardedLeaseRequest(owner=owner, generation=gen,
                                          lease_seconds=seconds, window=window)
    probe = copy.deepcopy(world)
    pcode, preason = probe.renew_guarded(owner, gen, seconds, window, seconds * 1000)
    if pcode != "OK":
        lab.call_error("RenewGuardedLease", lab.controllers[ctrl].RenewGuardedLease,
                       request, pcode, preason or None)
        assert world.renew_guarded(owner, gen, seconds, window, seconds * 1000) == (pcode, preason)
        return f"RenewGuardedLease {owner} -> {pcode} {preason}"
    res = lab.call("RenewGuardedLease", lab.controllers[ctrl].RenewGuardedLease, request)
    assert res.code == "OK", (res.code, res.reason, res.details)
    assert world.renew_guarded(owner, gen, seconds, window, res.response.lease_remaining_ms) == (pcode, preason)
    return f"RenewGuardedLease {owner} -> OK"


def h_add_path(lab, world, step):
    ctrl, req = step[1], step[2]
    owner = step[3] if len(step) > 3 else None
    seconds = step[4] if len(step) > 4 else None
    if owner is None:
        probe = copy.deepcopy(world)
        pcode, pout, _ = probe.add_path(req)
        if pcode != "OK":
            lab.call_error("AddPath", lab.controllers[ctrl].AddPath, req, pcode, pout or None)
            world.add_path(req)
        else:
            res = lab.call("AddPath", lab.controllers[ctrl].AddPath, req)
            assert res.code == "OK", (res.code, res.reason)
            assert res.response.outcome == pout
            world.add_path(req)
        return f"AddPath -> {pcode} {pout}"
    request = pb.AddLeasedPathRequest(
        path=req, lease=pb.InjectionLease(owner=owner, lease_seconds=seconds))
    probe = copy.deepcopy(world)
    pcode, pout, _ = probe.add_path(req, owner, seconds, flow_probe_gen(probe, owner))
    if pcode != "OK":
        lab.call_error("AddLeasedPath", lab.controllers[ctrl].AddLeasedPath, request,
                       pcode, pout or None)
        assert world.add_path(req, owner, seconds, None)[:2] == (pcode, pout)
        return f"AddLeasedPath {owner} -> {pcode} {pout}"
    res = lab.call("AddLeasedPath", lab.controllers[ctrl].AddLeasedPath, request)
    assert res.code == "OK", (res.code, res.reason, res.details)
    assert res.response.result.outcome == pout
    assert world.add_path(req, owner, seconds, res.response.generation)[:2] == (pcode, pout)
    return f"AddLeasedPath {owner} -> {pout}"


def h_delete_path(lab, world, step):
    ctrl, key, allow_missing, owner, override = step[1:6]
    probe = copy.deepcopy(world)
    pcode, pout, premoved = probe.delete_path(key, allow_missing, owner, override)
    request = pb.DeletePathRequest(prefix=key[1], prefix_length=key[2], path_id=key[3],
                                   allow_missing=allow_missing, owner=owner,
                                   override_owner=override)
    if pcode != "OK":
        lab.call_error("DeletePath", lab.controllers[ctrl].DeletePath, request,
                       pcode, pout or None)
        world.delete_path(key, allow_missing, owner, override)
    else:
        res = lab.call("DeletePath", lab.controllers[ctrl].DeletePath, request)
        assert res.code == "OK", (res.code, res.reason)
        assert res.response.outcome == pout
        world.delete_path(key, allow_missing, owner, override)
    return f"DeletePath {key} -> {pcode} {pout}"


def h_announce(lab, world, step):
    address, family, prefix, attrs = step[1:5]
    peer = lab.peers[address]
    withdraw = step[5] if len(step) > 5 else []
    peer.send_update(family, announce=[(prefix, 0)] if prefix else [],
                     withdraw=withdraw, attrs=attrs)
    if prefix:
        if withdraw:
            for pfx in withdraw:
                world.received[address].pop((family, pfx), None)
        world.received[address][(family, prefix)] = world_received(world, family, prefix, attrs)
    return f"Announce {address} {prefix}"


def world_received(world, family, prefix, attrs):
    from reference import ReceivedUnicast
    return ReceivedUnicast(family, prefix, dict(attrs), stale=False)


def h_withdraw_announce(lab, world, step):
    address, family, prefix = step[1:4]
    peer = lab.peers[address]
    peer.send_update(family, withdraw=[(prefix, 0)],
                     attrs={"origin": 0, "path": [], "nh": "192.0.2.1"})
    world.received[address].pop((family, prefix), None)
    return f"Withdraw {address} {prefix}"


def h_disconnect_peer(lab, world, step):
    address, cease = step[1], step[2]
    peer = lab.peers[address]
    ps = lab.peers_spec[address]
    ret = None
    if not cease and ps.graceful_restart and ps.restart > 0:
        # GR retain the peer's received routes stale.
        for _key, row in world.received[address].items():
            row.stale = True
        ret = "stale"
    else:
        world.received[address].clear()
        ret = "withdrawn"
    peer.leave(cease)
    world.peers_connected[address] = False
    return f"Leave {address} cease={cease} -> {ret}"


def h_reconnect_peer(lab, world, step):
    address = step[1]
    peer = lab.peers[address]
    world.peers_connected[address] = True
    peer.connect(lab.port, eor=True)
    # Receiver re-announces its configured announcements after reconnect.
    for (family, prefix), rec in list(world.received.get(address, {}).items()):
        rec.stale = False
        peer.send_update(family, announce=[(prefix, 0)], attrs=rec.attrs)
    return f"Reconnect {address}"


def h_reload(lab, world, step):
    lab.policy_on = not lab.policy_on
    world.policy_on = lab.policy_on
    lab.config_path.write_text(lab.config_text())
    lab.process.send_signal(1)  # SIGHUP
    world.sighup_reloads += 1
    eventually(lambda: None if lab.gauge_map().get(
        ("bgp_sighup_reload_outcomes_total", "", "complete"), 0) >= world.sighup_reloads
        else ("reload", world.sighup_reloads), 6)
    return f"SIGHUP policy={lab.policy_on}"


def h_restart(lab, world, step):
    prepared = step[1]
    lab.ctx["old_gens"] = {
        d: deep_copy(l.generation) for d, l in world.leases.items() if not l.guarded
    }
    g60 = lab.ctx.get("win", {}).get("g60")
    if g60 is not None:
        lab.ctx["old_window"] = deep_copy(g60)
    else:
        lab.ctx.pop("old_window", None)
    if prepared:
        res = lab.prepare_restart_rpc()
        assert res.code == "OK", (res.code, res.reason, res.details)
        assert res.response.valid_seconds > 0, res.response
    lab.stop_daemon(prepared)
    world.peers_connected = {p.address: True for p in lab.spec["peers"]}
    world.new_process_state()
    lab.start(connect_peers=True, eor=True)
    for address, peer in lab.peers.items():
        for (family, prefix), rec in list(world.received.get(address, {}).items()):
            rec.stale = False
            peer.send_update(family, announce=[(prefix, 0)], attrs=rec.attrs)
    return f"Restart prepared={prepared}"


def wait_until(deadline):
    while True:
        left = deadline - time.monotonic()
        if left <= 0:
            return
        time.sleep(min(left, 0.02))


def h_expire_lease(lab, world, step):
    ctrl, display, boundary = step[1], step[2], step[3]
    lease = world.leases.get(display)
    assert lease is not None, (display, world.leases)
    # Await the known clock deadline, then the daemon's expired/pending state
    # and expiry pass. The renewal at the boundary must lose and resurrect
    # nothing.
    wait_until(lease.deadline + 0.01)
    if boundary:
        gen = lease.generation
        request = pb.RenewLeaseRequest(owner=display, generation=gen, lease_seconds=30)
        lab.call_error("RenewLease", lab.controllers[ctrl].RenewLease, request,
                       "FAILED_PRECONDITION", "GENERATION_NOT_LIVE")
        assert world.renew_lease(display, gen, 30, 30000) == (
            "FAILED_PRECONDITION", "GENERATION_NOT_LIVE")
    deadline = time.monotonic() + 9
    saw_pending = False
    while True:
        resp = lab.call_ok("ListInjectionLeases", lab.inj.ListInjectionLeases,
                           pb.ListInjectionLeasesRequest(owner=display))
        entries = [e for e in resp.leases if e.owner == display]
        if entries:
            if entries[0].lease_remaining_ms == 0:
                saw_pending = True
        else:
            break
        if time.monotonic() > deadline:
            raise AssertionError(("lease did not expire", display, entries))
        time.sleep(0.01)
    assert world.expire_if_due(display), (display, lease.deadline - time.monotonic())
    return f"ExpireLease {display} boundary={boundary} pending={saw_pending}"


def h_channel_loss(lab, world, step):
    index = step[1]
    lab.close_controller_channel(index)
    return f"Controller channel {index} closed"


def h_channel_reconnect(lab, world, step):
    index = step[1]
    lab.restart_controller_channel(index)
    return f"Controller channel {index} reopened"


def h_config_tx(lab, world, step):
    mode = step[1]
    old = world.policy_on
    target = not old
    lab.policy_on = target
    candidate = lab.config_text()
    plan = lab.call_ok("PlanConfigTransaction", lab.cfg.PlanConfigTransaction,
                       pb.PlanConfigTransactionRequest(candidate_toml=candidate))
    assert plan.status == pb.CONFIG_TRANSACTION_PLAN_STATUS_COMMITTABLE, plan
    confirm_id = "hist-tx" if mode in ("confirm", "abort", "timeout") else ""
    timeout = 5 if mode == "timeout" else 0
    req = pb.ApplyConfigTransactionRequest(
        candidate_toml=candidate,
        expected_runtime_snapshot_token=plan.runtime_snapshot_token,
        confirm_id=confirm_id,
        confirm_timeout_seconds=timeout,
    )
    applied = lab.call_ok("ApplyConfigTransaction", lab.cfg.ApplyConfigTransaction, req)
    assert applied.status == pb.CONFIG_TRANSACTION_PLAN_STATUS_COMMITTABLE, applied
    assert applied.committed_sections, applied
    world.policy_on = target
    if mode in ("abort", "timeout"):
        # The candidate policy must be live while confirmation is pending.
        lab.check(world)
    if mode == "confirm":
        reply = lab.call_ok("ConfirmConfigTransaction", lab.cfg.ConfirmConfigTransaction,
                            pb.ConfirmConfigTransactionRequest(confirm_id=confirm_id))
        assert reply.confirmation.status == pb.CONFIG_TRANSACTION_CONFIRMATION_STATUS_CONFIRMED, reply
    elif mode == "abort":
        reply = lab.call_ok("AbortConfigTransaction", lab.cfg.AbortConfigTransaction,
                            pb.AbortConfigTransactionRequest(confirm_id=confirm_id))
        assert reply.confirmation.status == pb.CONFIG_TRANSACTION_CONFIRMATION_STATUS_ABORTED, reply
        world.policy_on = old
        lab.policy_on = old
    elif mode == "timeout":
        deadline = time.monotonic() + timeout + 8
        while True:
            reply = lab.call_ok("GetConfigTransactionStatus",
                                lab.cfg.GetConfigTransactionStatus,
                                pb.GetConfigTransactionStatusRequest())
            status = reply.confirmation.status
            if status == pb.CONFIG_TRANSACTION_CONFIRMATION_STATUS_AUTO_REVERTED:
                break
            assert status in (pb.CONFIG_TRANSACTION_CONFIRMATION_STATUS_PENDING,
                              pb.CONFIG_TRANSACTION_CONFIRMATION_STATUS_NONE), reply
            if time.monotonic() > deadline:
                raise AssertionError(("config transaction did not expire", reply))
            time.sleep(0.05)
        world.policy_on = old
        lab.policy_on = old
    else:
        raise AssertionError(mode)
    return f"ConfigTransaction {mode} policy={world.policy_on}"


def h_add_both(lab, world, step):
    req = step[1]
    order = step[2] if len(step) > 2 else (0, 1)
    for ctrl in order:
        h_add_plain(lab, world, ("add", ctrl, req))
    return f"AddFlowSpec both controllers {flow_key(req)[1].hex()[:12]}"


def poll_rule_visible(lab, key, timeout=5):
    req = pb.ListFlowSpecRequest(received_peer_address=LOCAL)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        view = lab.call_ok("ListFlowSpecRoutes", lab.rib.ListFlowSpecRoutes, req)
        keys = {flow_key(x.route) for x in view.received_routes}
        if key in keys:
            return True
        time.sleep(0.002)
    raise AssertionError(("rule did not become visible after lost-answer candidate", key))


def h_lost(lab, world, step):
    kind, ctrl, req = step[1], step[2], step[3]
    stub = lab.controllers[ctrl]
    key = flow_key(req)
    if kind == "plain":
        fut = stub.AddFlowSpec.future(req, timeout=5)
        poll_rule_visible(lab, key)
        fut.cancel()
        lab.expect_call("AddFlowSpec", {"handler_ok", "handler_cancelled"})
        world.add_plain(req)
        retry = lab.call_ok("AddFlowSpec", stub.AddFlowSpec, req)
        assert retry.outcome == pb.FLOW_SPEC_INJECT_OUTCOME_UNCHANGED, retry
        return "LostAddFlowSpec retry -> UNCHANGED"
    if kind == "leased":
        owner, seconds = step[4], step[5]
        request = pb.AddLeasedFlowSpecRequest(
            rule=req, lease=pb.InjectionLease(owner=owner, lease_seconds=seconds))
        fut = stub.AddLeasedFlowSpec.future(request, timeout=5)
        poll_rule_visible(lab, key)
        fut.cancel()
        lab.expect_call("AddLeasedFlowSpec", {"handler_ok", "handler_cancelled"})
        retry = lab.call_ok("AddLeasedFlowSpec", stub.AddLeasedFlowSpec, request)
        assert retry.result.outcome == pb.FLOW_SPEC_INJECT_OUTCOME_UNCHANGED, retry
        gen = retry.generation
        world.note_generation(gen)
        lease = world.leases.get(owner)
        now = time.monotonic()
        if lease is None:
            from reference import LeaseRecord, RuleRecord
            world.leases[owner] = LeaseRecord(owner, owner, False, gen, seconds, now + seconds)
        else:
            assert lease.generation == gen, (lease.generation, gen)
            lease.deadline = max(lease.deadline, now + seconds)
            lease.lease_seconds = seconds
        from reference import RuleRecord
        world.rules[key] = RuleRecord(req, "leased", owner, None, gen)
        return f"LostAddLeasedFlowSpec {owner} retry -> UNCHANGED"
    if kind == "guarded":
        owner, seconds, window, revision = step[4], step[5], step[6], step[7]
        window = resolve_window(lab, window)
        request = pb.AddGuardedFlowSpecRequest(
            rule=req, lease=pb.InjectionLease(owner=owner, lease_seconds=seconds),
            window=window, admission_revision=revision)
        fut = stub.AddGuardedFlowSpec.future(request, timeout=5)
        poll_rule_visible(lab, key)
        fut.cancel()
        lab.expect_call("AddGuardedFlowSpec", {"handler_ok", "handler_cancelled"})
        retry = lab.call_ok("AddGuardedFlowSpec", stub.AddGuardedFlowSpec, request)
        assert retry.result.outcome == pb.FLOW_SPEC_INJECT_OUTCOME_UNCHANGED, retry
        display = f"guarded:{owner}"
        gen = retry.generation
        world.note_generation(gen)
        from reference import LeaseRecord, RuleRecord
        rec = world.find_window(owner, window)
        now = time.monotonic()
        lease = world.leases.get(display)
        capped = min(now + seconds, rec.expiry) if rec else now + seconds
        if lease is None:
            world.leases[display] = LeaseRecord(display, owner, True, gen, seconds, capped)
        else:
            assert lease.generation == gen, (
                "live guarded retry returned another generation", lease.generation, gen)
            lease.deadline = max(lease.deadline, capped)
        world.rules[key] = RuleRecord(req, "guarded", display, revision, gen)
        return f"LostAddGuardedFlowSpec {owner} retry -> UNCHANGED"
    raise AssertionError(kind)


def h_renew_old(lab, world, step):
    ctrl, owner, seconds = step[1], step[2], step[3]
    gen = lab.ctx["old_gens"][owner]
    request = pb.RenewLeaseRequest(owner=owner, generation=gen, lease_seconds=seconds)
    lab.call_error("RenewLease", lab.controllers[ctrl].RenewLease, request,
                   "FAILED_PRECONDITION", "GENERATION_NOT_LIVE")
    assert world.renew_lease(owner, gen, seconds, 30000) == (
        "FAILED_PRECONDITION", "GENERATION_NOT_LIVE")
    return f"RenewLease old generation {owner} -> GENERATION_NOT_LIVE"


def h_guarded_old_window(lab, world, step):
    ctrl, req, owner, seconds, revision = step[1:6]
    window = lab.ctx["old_window"]
    request = pb.AddGuardedFlowSpecRequest(
        rule=req, lease=pb.InjectionLease(owner=owner, lease_seconds=seconds),
        window=window, admission_revision=revision)
    lab.call_error("AddGuardedFlowSpec", lab.controllers[ctrl].AddGuardedFlowSpec,
                   request, "FAILED_PRECONDITION", "WINDOW_NOT_LIVE")
    assert world.add_guarded(req, owner, seconds, window, revision, None) == (
        "FAILED_PRECONDITION", "WINDOW_NOT_LIVE")
    return "AddGuardedFlowSpec previous-process window -> WINDOW_NOT_LIVE"


def h_wait_window(lab, world, step):
    owner = step[1]
    recs = world.windows.get(owner, [])
    assert recs, ("no window to await", owner)
    last = max(r.expiry for r in recs)
    wait_until(last + 0.01)
    return f"Window clock expiry awaited for {owner}"


def _c(t, prefix="", value="", offset=0):
    return pb.FlowSpecComponent(type=t, prefix=prefix, value=value, offset=offset)


def invalid_cases():
    V4D = "198.51.250.0/24"
    V6D = "2001:db8:eeee::/48"
    dst = _c(1, V4D)
    dst6 = _c(1, V6D)
    cases = []
    def add(name, method, request, code, reason=None, fn=None):
        cases.append((name, method, request, code, reason, fn))
    add("add-family0", "AddFlowSpec",
        pb.AddFlowSpecRequest(afi_safi=0, components=[dst]), "INVALID_ARGUMENT")
    add("add-family1", "AddFlowSpec",
        pb.AddFlowSpecRequest(afi_safi=1, components=[dst]), "INVALID_ARGUMENT")
    add("add-empty", "AddFlowSpec",
        pb.AddFlowSpecRequest(afi_safi=3), "INVALID_ARGUMENT")
    add("add-order", "AddFlowSpec",
        pb.AddFlowSpecRequest(afi_safi=3, components=[_c(4, value="==80"), dst]), "INVALID_ARGUMENT")
    add("add-repeat", "AddFlowSpec",
        pb.AddFlowSpecRequest(afi_safi=3, components=[dst, _c(1, "203.0.113.0/24")]), "INVALID_ARGUMENT")
    add("add-type99", "AddFlowSpec",
        pb.AddFlowSpecRequest(afi_safi=3, components=[_c(99, value="1")]), "INVALID_ARGUMENT")
    add("add-unused-value", "AddFlowSpec",
        pb.AddFlowSpecRequest(afi_safi=3, components=[_c(1, V4D, "==80")]), "INVALID_ARGUMENT")
    add("add-unused-prefix", "AddFlowSpec",
        pb.AddFlowSpecRequest(afi_safi=3, components=[_c(5, V4D, "==80")]), "INVALID_ARGUMENT")
    add("add-v4-len", "AddFlowSpec",
        pb.AddFlowSpecRequest(afi_safi=3, components=[_c(1, "203.0.113.0/33")]), "INVALID_ARGUMENT")
    add("add-v4-offset", "AddFlowSpec",
        pb.AddFlowSpecRequest(afi_safi=3, components=[_c(1, "203.0.113.0/24", offset=1)]), "INVALID_ARGUMENT")
    add("add-v6-len", "AddFlowSpec",
        pb.AddFlowSpecRequest(afi_safi=4, components=[_c(1, "2001:db8::/129")]), "INVALID_ARGUMENT")
    add("add-v6-offset", "AddFlowSpec",
        pb.AddFlowSpecRequest(afi_safi=4, components=[_c(1, "2001:db8::/16", offset=16)]), "INVALID_ARGUMENT")
    add("add-v6-ipv4", "AddFlowSpec",
        pb.AddFlowSpecRequest(afi_safi=4, components=[dst]), "INVALID_ARGUMENT")
    add("add-v4-ipv6", "AddFlowSpec",
        pb.AddFlowSpecRequest(afi_safi=3, components=[dst6]), "INVALID_ARGUMENT")
    add("add-v4-flowlabel", "AddFlowSpec",
        pb.AddFlowSpecRequest(afi_safi=3, components=[dst, _c(13, value="==1")]), "INVALID_ARGUMENT")
    add("add-v6-df", "AddFlowSpec",
        pb.AddFlowSpecRequest(afi_safi=4, components=[dst6, _c(12, value="0x01")]), "INVALID_ARGUMENT")
    add("add-port-range", "AddFlowSpec",
        pb.AddFlowSpecRequest(afi_safi=3, components=[dst, _c(4, value="==65536")]), "INVALID_ARGUMENT")
    add("add-dscp-range", "AddFlowSpec",
        pb.AddFlowSpecRequest(afi_safi=3, components=[dst, _c(11, value="==64")]), "INVALID_ARGUMENT")
    add("add-flowlabel-range", "AddFlowSpec",
        pb.AddFlowSpecRequest(afi_safi=4, components=[dst6, _c(13, value="==1048576")]), "INVALID_ARGUMENT")
    add("add-proto-range", "AddFlowSpec",
        pb.AddFlowSpecRequest(afi_safi=3, components=[dst, _c(3, value="==256")]), "INVALID_ARGUMENT")
    add("add-packetlen-range", "AddFlowSpec",
        pb.AddFlowSpecRequest(afi_safi=3, components=[dst, _c(10, value="==65536")]), "INVALID_ARGUMENT")
    long_terms = " & ".join("==65535" for _ in range(2100))
    add("add-nlri-over4095", "AddFlowSpec",
        pb.AddFlowSpecRequest(afi_safi=3, components=[dst, _c(4, value=long_terms)]), "INVALID_ARGUMENT")
    add("add-update-over65535", "AddFlowSpec",
        pb.AddFlowSpecRequest(afi_safi=3, components=[dst], communities=[64512 << 16] * 16384),
        "INVALID_ARGUMENT")
    add("add-action-unset", "AddFlowSpec",
        pb.AddFlowSpecRequest(afi_safi=3, components=[dst], actions=[pb.FlowSpecAction()]),
        "INVALID_ARGUMENT")
    add("add-rate-neg", "AddFlowSpec",
        pb.AddFlowSpecRequest(afi_safi=3, components=[dst],
                              actions=[pb.FlowSpecAction(traffic_rate={"rate": -1.0})]),
        "INVALID_ARGUMENT")
    add("add-rate-nan", "AddFlowSpec",
        pb.AddFlowSpecRequest(afi_safi=3, components=[dst],
                              actions=[pb.FlowSpecAction(traffic_rate={"rate": float("nan")})]),
        "INVALID_ARGUMENT")
    add("add-prate-neg", "AddFlowSpec",
        pb.AddFlowSpecRequest(afi_safi=3, components=[dst],
                              actions=[pb.FlowSpecAction(traffic_rate_packets={"rate": -0.5})]),
        "INVALID_ARGUMENT")
    add("add-mark-dscp64", "AddFlowSpec",
        pb.AddFlowSpecRequest(afi_safi=3, components=[dst],
                              actions=[pb.FlowSpecAction(traffic_marking={"dscp": 64})]),
        "INVALID_ARGUMENT")
    add("add-rate-twice", "AddFlowSpec",
        pb.AddFlowSpecRequest(afi_safi=3, components=[dst],
                              actions=[pb.FlowSpecAction(traffic_rate={"rate": 0.0}),
                                       pb.FlowSpecAction(traffic_rate={"rate": 1.0})]),
        "INVALID_ARGUMENT")
    add("add-redirect-twice", "AddFlowSpec",
        pb.AddFlowSpecRequest(afi_safi=3, components=[dst],
                              actions=[pb.FlowSpecAction(redirect={"route_target": "64512:1"}),
                                       pb.FlowSpecAction(redirect={"route_target": "64512:1"})]),
        "INVALID_ARGUMENT")
    add("add-redirect-rt", "AddFlowSpec",
        pb.AddFlowSpecRequest(afi_safi=3, components=[dst],
                              actions=[pb.FlowSpecAction(redirect={"route_target": "bogus"})]),
        "INVALID_ARGUMENT")
    for label, addr in (("unspecified", "0.0.0.0"), ("multicast", "224.0.0.1"),
                        ("broadcast", "255.255.255.255"), ("hostname", "router.example"),
                        ("cidr", "192.0.2.1/32"), ("scoped", "fe80::1%eth0")):
        add("add-redirect-ip-" + label, "AddFlowSpec",
            pb.AddFlowSpecRequest(afi_safi=3, components=[dst],
                                  actions=[pb.FlowSpecAction(redirect_ip={"address": addr})]),
            "INVALID_ARGUMENT")
    add("add-raw-rate-neg", "AddFlowSpec",
        pb.AddFlowSpecRequest(afi_safi=3, components=[dst],
                              extended_communities=[0x80060000BF800000]), "INVALID_ARGUMENT")
    add("add-ipv6-ec-len", "AddFlowSpec",
        pb.AddFlowSpecRequest(afi_safi=3, components=[dst],
                              ipv6_extended_communities=[bytes(19)]), "INVALID_ARGUMENT")
    add("add-global-rd", "AddFlowSpec",
        pb.AddFlowSpecRequest(afi_safi=3, components=[dst], rd="65000:1"), "INVALID_ARGUMENT")
    add("add-vpn-no-rd", "AddFlowSpec",
        pb.AddFlowSpecRequest(afi_safi=13, components=[dst]), "INVALID_ARGUMENT")
    add("add-vpn-no-rt", "AddFlowSpec",
        pb.AddFlowSpecRequest(afi_safi=13, components=[dst], rd="65000:1"), "INVALID_ARGUMENT")
    add("add-vpn4-v6-prefix", "AddFlowSpec",
        pb.AddFlowSpecRequest(afi_safi=13, components=[dst6], rd="65000:1",
                              route_targets=["65000:2"]), "INVALID_ARGUMENT")
    add("delete-family", "DeleteFlowSpec",
        pb.DeleteFlowSpecRequest(afi_safi=0, components=[dst]), "INVALID_ARGUMENT")
    add("delete-empty", "DeleteFlowSpec",
        pb.DeleteFlowSpecRequest(afi_safi=3), "INVALID_ARGUMENT")
    add("delete-bad-owner", "DeleteFlowSpec",
        pb.DeleteFlowSpecRequest(afi_safi=3, components=[dst], owner="bad owner"), "INVALID_ARGUMENT")
    add("delete-absent", "DeleteFlowSpec",
        pb.DeleteFlowSpecRequest(afi_safi=3, components=[dst]), "NOT_FOUND")
    add("delete-absent-allow", "DeleteFlowSpec",
        pb.DeleteFlowSpecRequest(afi_safi=3, components=[dst], allow_missing=True), "OK",
        fn=check_flow_delete_not_present)
    good_lease = pb.InjectionLease(owner="badprobe", lease_seconds=30)
    good_rule = pb.AddFlowSpecRequest(afi_safi=3, components=[dst])
    add("leased-missing-rule", "AddLeasedFlowSpec",
        pb.AddLeasedFlowSpecRequest(lease=good_lease), "INVALID_ARGUMENT")
    add("leased-missing-lease", "AddLeasedFlowSpec",
        pb.AddLeasedFlowSpecRequest(rule=good_rule), "INVALID_ARGUMENT")
    for label, owner in (("empty", ""), ("bad", "bad owner"), ("long", "a" * 65),
                         ("guarded", "guarded:edge")):
        add("leased-owner-" + label, "AddLeasedFlowSpec",
            pb.AddLeasedFlowSpecRequest(rule=good_rule,
                                        lease=pb.InjectionLease(owner=owner, lease_seconds=30)),
            "INVALID_ARGUMENT")
    add("leased-seconds4", "AddLeasedFlowSpec",
        pb.AddLeasedFlowSpecRequest(rule=good_rule,
                                    lease=pb.InjectionLease(owner="badprobe", lease_seconds=4)),
        "INVALID_ARGUMENT")
    add("leased-seconds3601", "AddLeasedFlowSpec",
        pb.AddLeasedFlowSpecRequest(rule=good_rule,
                                    lease=pb.InjectionLease(owner="badprobe", lease_seconds=3601)),
        "INVALID_ARGUMENT")
    add("leased-bad-rule", "AddLeasedFlowSpec",
        pb.AddLeasedFlowSpecRequest(rule=pb.AddFlowSpecRequest(afi_safi=3), lease=good_lease),
        "INVALID_ARGUMENT")
    add("renew-bad-owner", "RenewLease",
        pb.RenewLeaseRequest(owner="bad owner", lease_seconds=30,
                             generation=pb.LeaseGeneration(incarnation=1, sequence=1)),
        "INVALID_ARGUMENT")
    add("renew-seconds4", "RenewLease",
        pb.RenewLeaseRequest(owner="badprobe", lease_seconds=4,
                             generation=pb.LeaseGeneration(incarnation=1, sequence=1)),
        "INVALID_ARGUMENT")
    add("renew-seconds3601", "RenewLease",
        pb.RenewLeaseRequest(owner="badprobe", lease_seconds=3601,
                             generation=pb.LeaseGeneration(incarnation=1, sequence=1)),
        "INVALID_ARGUMENT")
    add("renew-missing-generation", "RenewLease",
        pb.RenewLeaseRequest(owner="badprobe", lease_seconds=30), "INVALID_ARGUMENT")
    add("renew-dead-generation", "RenewLease",
        pb.RenewLeaseRequest(owner="badprobe", lease_seconds=30,
                             generation=pb.LeaseGeneration(incarnation=1, sequence=1)),
        "FAILED_PRECONDITION", "GENERATION_NOT_LIVE")
    add("window-owner-empty", "IssueMutationWindow",
        pb.IssueMutationWindowRequest(owner="", window_seconds=10), "INVALID_ARGUMENT")
    add("window-owner-bad", "IssueMutationWindow",
        pb.IssueMutationWindowRequest(owner="bad owner", window_seconds=10), "INVALID_ARGUMENT")
    add("window-owner-guarded", "IssueMutationWindow",
        pb.IssueMutationWindowRequest(owner="guarded:edge", window_seconds=10), "INVALID_ARGUMENT")
    add("window-seconds0", "IssueMutationWindow",
        pb.IssueMutationWindowRequest(owner="badprobe", window_seconds=0), "INVALID_ARGUMENT")
    add("window-seconds121", "IssueMutationWindow",
        pb.IssueMutationWindowRequest(owner="badprobe", window_seconds=121), "INVALID_ARGUMENT")
    win = pb.MutationWindow(incarnation=1, sequence=1)
    add("guarded-missing-rule", "AddGuardedFlowSpec",
        pb.AddGuardedFlowSpecRequest(lease=good_lease, window=win, admission_revision=1),
        "INVALID_ARGUMENT")
    add("guarded-missing-lease", "AddGuardedFlowSpec",
        pb.AddGuardedFlowSpecRequest(rule=good_rule, window=win, admission_revision=1),
        "INVALID_ARGUMENT")
    add("guarded-missing-window", "AddGuardedFlowSpec",
        pb.AddGuardedFlowSpecRequest(rule=good_rule, lease=good_lease, admission_revision=1),
        "INVALID_ARGUMENT")
    add("guarded-owner-guarded", "AddGuardedFlowSpec",
        pb.AddGuardedFlowSpecRequest(rule=good_rule, window=win, admission_revision=1,
                                     lease=pb.InjectionLease(owner="guarded:edge", lease_seconds=30)),
        "INVALID_ARGUMENT")
    add("guarded-seconds4", "AddGuardedFlowSpec",
        pb.AddGuardedFlowSpecRequest(rule=good_rule, window=win, admission_revision=1,
                                     lease=pb.InjectionLease(owner="badprobe", lease_seconds=4)),
        "INVALID_ARGUMENT")
    add("guarded-seconds3601", "AddGuardedFlowSpec",
        pb.AddGuardedFlowSpecRequest(rule=good_rule, window=win, admission_revision=1,
                                     lease=pb.InjectionLease(owner="badprobe", lease_seconds=3601)),
        "INVALID_ARGUMENT")
    add("guarded-rev0", "AddGuardedFlowSpec",
        pb.AddGuardedFlowSpecRequest(rule=good_rule, lease=good_lease, window=win,
                                     admission_revision=0), "INVALID_ARGUMENT")
    add("guarded-bad-rule", "AddGuardedFlowSpec",
        pb.AddGuardedFlowSpecRequest(rule=pb.AddFlowSpecRequest(afi_safi=3),
                                     lease=good_lease, window=win, admission_revision=1),
        "INVALID_ARGUMENT")
    add("guarded-dead-window", "AddGuardedFlowSpec",
        pb.AddGuardedFlowSpecRequest(rule=good_rule, lease=good_lease, window=win,
                                     admission_revision=1),
        "FAILED_PRECONDITION", "WINDOW_NOT_LIVE")
    add("delete-guarded-owner-empty", "DeleteGuardedFlowSpec",
        pb.DeleteGuardedFlowSpecRequest(afi_safi=3, components=[dst], owner="",
                                        admission_revision=1), "INVALID_ARGUMENT")
    add("delete-guarded-rev0", "DeleteGuardedFlowSpec",
        pb.DeleteGuardedFlowSpecRequest(afi_safi=3, components=[dst], owner="badprobe",
                                        admission_revision=0), "INVALID_ARGUMENT")
    add("delete-guarded-bad-key", "DeleteGuardedFlowSpec",
        pb.DeleteGuardedFlowSpecRequest(afi_safi=3, components=[], owner="badprobe",
                                        admission_revision=1), "INVALID_ARGUMENT")
    add("delete-guarded-absent", "DeleteGuardedFlowSpec",
        pb.DeleteGuardedFlowSpecRequest(afi_safi=3, components=[dst], owner="badprobe",
                                        admission_revision=1), "OK",
        fn=check_flow_delete_not_present)
    gen1 = pb.LeaseGeneration(incarnation=1, sequence=1)
    add("renew-guarded-bad-owner", "RenewGuardedLease",
        pb.RenewGuardedLeaseRequest(owner="bad owner", generation=gen1, lease_seconds=30,
                                    window=win), "INVALID_ARGUMENT")
    add("renew-guarded-seconds4", "RenewGuardedLease",
        pb.RenewGuardedLeaseRequest(owner="badprobe", generation=gen1, lease_seconds=4,
                                    window=win), "INVALID_ARGUMENT")
    add("renew-guarded-missing-gen", "RenewGuardedLease",
        pb.RenewGuardedLeaseRequest(owner="badprobe", lease_seconds=30, window=win),
        "INVALID_ARGUMENT")
    add("renew-guarded-missing-window", "RenewGuardedLease",
        pb.RenewGuardedLeaseRequest(owner="badprobe", generation=gen1, lease_seconds=30),
        "INVALID_ARGUMENT")
    add("renew-guarded-dead-window", "RenewGuardedLease",
        pb.RenewGuardedLeaseRequest(owner="badprobe", generation=gen1, lease_seconds=30,
                                    window=win), "FAILED_PRECONDITION", "WINDOW_NOT_LIVE")
    add("list-both-selectors", "ListFlowSpecRoutes",
        pb.ListFlowSpecRequest(received_peer_address="192.0.2.1",
                               advertised_peer_address="192.0.2.2"), "INVALID_ARGUMENT")
    add("list-bad-received", "ListFlowSpecRoutes",
        pb.ListFlowSpecRequest(received_peer_address="not-an-ip"), "INVALID_ARGUMENT")
    add("list-bad-advertised", "ListFlowSpecRoutes",
        pb.ListFlowSpecRequest(advertised_peer_address="not-an-ip"), "INVALID_ARGUMENT")
    add("list-family1", "ListFlowSpecRoutes",
        pb.ListFlowSpecRequest(afi_safi=1), "INVALID_ARGUMENT")
    add("list-family5", "ListFlowSpecRoutes",
        pb.ListFlowSpecRequest(afi_safi=5), "INVALID_ARGUMENT")
    add("list-malformed-default-token", "ListFlowSpecRoutes",
        pb.ListFlowSpecRequest(page_token="x"), "INVALID_ARGUMENT")
    add("list-malformed-token", "ListFlowSpecRoutes",
        pb.ListFlowSpecRequest(page_size=1, page_token="x"), "INVALID_ARGUMENT")
    add("list-unknown-peer", "ListFlowSpecRoutes",
        pb.ListFlowSpecRequest(advertised_peer_address="192.0.2.250"), "NOT_FOUND")
    add("fdisp-empty-components", "ListFlowSpecExportDispositions",
        pb.ListFlowSpecExportDispositionsRequest(afi_safi=3), "INVALID_ARGUMENT")
    add("fdisp-family0", "ListFlowSpecExportDispositions",
        pb.ListFlowSpecExportDispositionsRequest(afi_safi=0, components=[dst]), "INVALID_ARGUMENT")
    add("fdisp-absent", "ListFlowSpecExportDispositions",
        pb.ListFlowSpecExportDispositionsRequest(afi_safi=3, components=[dst]), "NOT_FOUND")
    add("fdisp-bad-token", "ListFlowSpecExportDispositions",
        pb.ListFlowSpecExportDispositionsRequest(afi_safi=3, components=[dst],
                                                 page_size=1, page_token="x"), "INVALID_ARGUMENT")
    add("batch-empty", "BatchListFlowSpecExportDispositions",
        pb.BatchListFlowSpecExportDispositionsRequest(), "INVALID_ARGUMENT")
    k = pb.LeasedFlowSpecKey(afi_safi=3, components=[dst])
    add("batch-over-1000", "BatchListFlowSpecExportDispositions",
        pb.BatchListFlowSpecExportDispositionsRequest(keys=[k] * 1001, page_size=100),
        "INVALID_ARGUMENT")
    add("batch-duplicate", "BatchListFlowSpecExportDispositions",
        pb.BatchListFlowSpecExportDispositionsRequest(keys=[k, k]), "INVALID_ARGUMENT")
    add("batch-bad-token", "BatchListFlowSpecExportDispositions",
        pb.BatchListFlowSpecExportDispositionsRequest(keys=[k], page_size=1, page_token="x"),
        "INVALID_ARGUMENT")
    add("leased-keys-empty-owner", "ListLeasedKeys",
        pb.ListLeasedKeysRequest(owner=""), "INVALID_ARGUMENT")
    add("leased-keys-bad-owner", "ListLeasedKeys",
        pb.ListLeasedKeysRequest(owner="bad owner"), "INVALID_ARGUMENT")
    add("leased-keys-bad-token", "ListLeasedKeys",
        pb.ListLeasedKeysRequest(owner="badprobe", page_token="bad"), "INVALID_ARGUMENT")
    add("leased-keys-unknown-owner", "ListLeasedKeys",
        pb.ListLeasedKeysRequest(owner="nobody"), "OK",
        fn=check_empty_leased_keys)
    add("leases-bad-owner", "ListInjectionLeases",
        pb.ListInjectionLeasesRequest(owner="bad owner"), "INVALID_ARGUMENT")
    add("leases-unknown-owner", "ListInjectionLeases",
        pb.ListInjectionLeasesRequest(owner="nobody"), "OK",
        fn=check_empty_leases)
    add("path-v4-len33", "AddPath",
        pb.AddPathRequest(prefix="198.51.251.0", prefix_length=33, next_hop="192.0.2.1"),
        "INVALID_ARGUMENT")
    add("path-as-zero", "AddPath",
        pb.AddPathRequest(prefix="198.51.251.0", prefix_length=24, next_hop="192.0.2.1",
                          as_path=[64512, 0]), "INVALID_ARGUMENT")
    add("path-origin3", "AddPath",
        pb.AddPathRequest(prefix="198.51.251.0", prefix_length=24, next_hop="192.0.2.1",
                          origin=3), "INVALID_ARGUMENT")
    add("leased-path-missing-lease", "AddLeasedPath",
        pb.AddLeasedPathRequest(path=pb.AddPathRequest(prefix="198.51.251.0", prefix_length=24,
                                                       next_hop="192.0.2.1")),
        "INVALID_ARGUMENT")
    add("delete-path-absent", "DeletePath",
        pb.DeletePathRequest(prefix="198.51.251.0", prefix_length=24, path_id=0), "NOT_FOUND")
    add("delete-path-absent-allow", "DeletePath",
        pb.DeletePathRequest(prefix="198.51.251.0", prefix_length=24, path_id=0,
                             allow_missing=True), "OK",
        fn=check_path_delete_not_present)
    return cases


def check_flow_delete_not_present(response):
    assert response.outcome == pb.FLOW_SPEC_DELETE_OUTCOME_NOT_PRESENT, response


def check_path_delete_not_present(response):
    assert response.outcome == pb.PATH_DELETE_OUTCOME_NOT_PRESENT, response


def check_empty_leases(response):
    assert not response.leases, response


def check_empty_leased_keys(response):
    assert not response.keys and not response.next_page_token, response
    assert not response.HasField("generation"), response


def _stub_fn(lab, method):
    if method in ("AddFlowSpec", "DeleteFlowSpec", "AddLeasedFlowSpec", "RenewLease",
                  "IssueMutationWindow", "AddGuardedFlowSpec", "DeleteGuardedFlowSpec",
                  "RenewGuardedLease", "ListInjectionLeases", "ListLeasedKeys",
                  "ListFlowSpecExportDispositions", "BatchListFlowSpecExportDispositions",
                  "ListPathExportDispositions", "AddPath", "AddLeasedPath", "DeletePath"):
        return getattr(lab.inj, method)
    if method == "ListFlowSpecRoutes":
        return lab.rib.ListFlowSpecRoutes
    raise KeyError(method)


def h_invalid(lab, world, step):
    name = step[1]
    cases = {c[0]: c for c in invalid_cases()}
    _, method, request, code, reason, check = cases[name]
    res = lab.call_error(method, _stub_fn(lab, method), request, code, reason)
    if check is not None:
        check(res.response)
    return f"Invalid {name} -> {code} {reason or ''}"


# ------------------------------------------------------------------- writer

STEPS = {
    "add": h_add_plain,
    "delete": h_delete_plain,
    "leased": h_add_leased,
    "renew": h_renew_lease,
    "window": h_issue_window,
    "guarded": h_add_guarded,
    "delete_guarded": h_delete_guarded,
    "renew_guarded": h_renew_guarded,
    "add_path": h_add_path,
    "delete_path": h_delete_path,
    "announce": h_announce,
    "withdraw_announce": h_withdraw_announce,
    "leave": h_disconnect_peer,
    "connect": h_reconnect_peer,
    "reload": h_reload,
    "restart": h_restart,
    "expire_lease": h_expire_lease,
    "channel_loss": h_channel_loss,
    "channel_reconnect": h_channel_reconnect,
    "config_tx": h_config_tx,
    "add_both": h_add_both,
    "lost": h_lost,
    "renew_old": h_renew_old,
    "guarded_old_window": h_guarded_old_window,
    "wait_window": h_wait_window,
    "invalid": h_invalid,
}


def run_history(seed, args):
    directory = Path(tempfile.mkdtemp(prefix=f"fsh-{seed}-"))
    spec = spec_for(seed)
    log = (directory / "updates").open("w")
    lab = Lab(directory, args.bin_dir, seed, spec, log, policy_on=spec["initial_policy"])
    world = World(spec)
    world.policy_on = spec["initial_policy"]
    records = []
    try:
        lab.start()
        lab.check(world)
        for n, step in enumerate(history(seed), 1):
            records.append(step)
            print(n, describe(step), file=log, flush=True)
            result = STEPS[step[0]](lab, world, step)
            lab.check(world)
            print(n, "OK", result, file=log, flush=True)
        compare_fresh(lab, world, args)
    except BaseException:
        (directory / "steps.json").write_text(json.dumps(records, default=str))
        print("FAIL", seed, directory, records[-1:] if records else [], file=sys.stderr, flush=True)
        raise
    finally:
        lab.stop()
        log.close()
    if args.keep:
        print(directory)
    else:
        shutil.rmtree(directory, ignore_errors=True)


def describe(step):
    op = step[0]
    if op in ("add", "delete", "reload", "restart"):
        return f"{op} {step[1:]}"
    return f"{op} {str(step[1:])[:160]}"


def history(seed):
    rng = random.Random(seed)
    steps = []
    used_rules = set()
    used_paths = set()

    def fresh_rule(variant=None):
        for _ in range(200):
            idx = rng.randrange(0, 32)
            v = rng.randrange(2) if variant is None else variant
            r = rule_for(idx, v)
            k = flow_key(r)
            if k not in used_rules:
                used_rules.add(k)
                return r, idx, v
        raise AssertionError("rule pool exhausted")

    def fresh_path(family=None, variant=None):
        for _ in range(200):
            i = rng.randrange(0, 60)
            fam = family or (IPV4_UNICAST if rng.randrange(2) == 0 else IPV6_UNICAST)
            key = (i, fam)
            if key in used_paths:
                continue
            v = rng.randrange(2) if variant is None else variant
            req = path_for(i, fam, variant=v)
            used_paths.add(key)
            return req
        raise AssertionError("path pool exhausted")

    # 1. Plain add/replace/repeat/delete from both controllers.
    r, idx, v = fresh_rule()
    steps.append(("add_both", r, (0, 1) if seed % 2 == 0 else (1, 0)))
    steps.append(("add", rng.randrange(2), r))
    r_rep = rule_for(idx, 1 - v)
    steps.append(("add", rng.randrange(2), r_rep))
    steps.append(("delete", rng.randrange(2), r_rep, False, "", False))
    steps.append(("delete", rng.randrange(2), r_rep, True, "", False))
    r_absent, _, _ = fresh_rule()
    steps.append(("delete", rng.randrange(2), r_absent, False, "", False))

    # 2. Leases and mixed unicast leases.
    owner_a = "ctl-a" if seed % 2 == 0 else "ctl-b"
    owner_b = "ctl-b" if owner_a == "ctl-a" else "ctl-a"
    ctrl_a, ctrl_b = (0, 1) if owner_a == "ctl-a" else (1, 0)
    r_lease, _, _ = fresh_rule()
    p_lease = fresh_path(family=IPV6_UNICAST)
    steps.append(("add_path", ctrl_a, p_lease, owner_a, 300))
    steps.append(("leased", ctrl_a, r_lease, owner_a, 300))
    steps.append(("leased", ctrl_b, r_lease, owner_a, 300))
    steps.append(("leased", ctrl_b, r_lease, owner_b, 300))
    steps.append(("add", ctrl_b, r_lease))
    steps.append(("renew", ctrl_a, owner_a,
                  lambda w, o=owner_a: w.leases[o].generation, 60))
    steps.append(("delete", ctrl_b, r_lease, False, owner_b, False))
    r_owned_path_del = fresh_path(family=IPV6_UNICAST, variant=1)
    steps.append(("add_path", ctrl_b, r_owned_path_del, owner_b, 120))
    steps.append(("delete_path", ctrl_a, path_key(r_owned_path_del),
                  False, owner_a, False))
    steps.append(("delete_path", ctrl_a, path_key(r_owned_path_del),
                  False, "", True))

    # 3. Guarded rules and mutation windows.
    owner_g = "guard"
    r_g1, idx_g1, v_g1 = fresh_rule()
    r_g2, _, _ = fresh_rule()
    r_g3, _, _ = fresh_rule()
    steps.append(("window", ctrl_a, owner_g, 60, "g60"))
    steps.append(("guarded", ctrl_a, r_g1, owner_g, 300, "g60", 11))
    steps.append(("guarded", ctrl_b, r_g1, owner_g, 300, "g60", 11))
    steps.append(("guarded", ctrl_b, rule_for(idx_g1, 1 - v_g1), owner_g, 300, "g60", 11))
    steps.append(("guarded", ctrl_a, r_g1, owner_g, 300, "g60", 12))
    steps.append(("delete_guarded", ctrl_a, r_g1, owner_g, 12))
    steps.append(("renew_guarded", ctrl_b, owner_g,
                  lambda w: w.leases["guarded:guard"].generation, 120, "g60"))
    steps.append(("delete_guarded", ctrl_a, r_g1, owner_g, 11))
    steps.append(("delete_guarded", ctrl_b, r_g1, owner_g, 11))
    steps.append(("guarded", ctrl_a, r_g2, owner_g, 300, "g60", 13))
    steps.append(("window", ctrl_b, "otherg", 60, "o60"))
    steps.append(("guarded", ctrl_a, r_g3, owner_g, 300, "o60", 14))

    # 4. Lost answer and idempotent retry.
    if seed % 3 == 0:
        steps.append(("lost", "plain", ctrl_b, fresh_rule()[0]))
    elif seed % 3 == 1:
        steps.append(("lost", "leased", ctrl_b, fresh_rule()[0], owner_a, 300))
    else:
        steps.append(("lost", "guarded", ctrl_b, fresh_rule()[0], owner_g, 300, "g60", 22))

    # 5. Unicast paths, outbound limit on receiver 4, announcements.
    p1 = path_for(0, IPV4_UNICAST)
    p2 = path_for(2, IPV4_UNICAST)
    p3 = path_for(4, IPV4_UNICAST)
    steps.append(("add_path", ctrl_a, p1))
    steps.append(("add_path", ctrl_b, p2))
    steps.append(("add_path", ctrl_a, p3))
    steps.append(("delete_path", ctrl_b, path_key(p1), False, "", False))
    p_v6 = path_for(1, IPV6_UNICAST)
    steps.append(("add_path", ctrl_b, p_v6))
    base = (seed % 200) + 1
    remote = {
        "127.0.0.11": [
            (IPV4_UNICAST, f"203.0.{base}.0/24",
             {"origin": 0, "path": [], "nh": "192.0.2.11", "comm": [64512 << 16 | 2]}),
            (IPV6_UNICAST, f"2001:db8:{0xf000 + base:x}::/48",
             {"origin": 0, "path": [], "nh": "2001:db8::11", "comm": [64512 << 16 | 1]}),
        ],
        "127.0.0.12": [
            (IPV4_UNICAST, f"198.18.{base}.0/24",
             {"origin": 0, "path": [], "nh": "192.0.2.12", "comm": [64512 << 16 | 1]}),
        ],
        "127.0.0.13": [
            (IPV6_UNICAST, f"2001:db8:{0xe000 + base:x}::/48",
             {"origin": 0, "path": [], "nh": "2001:db8::13", "comm": []}),
        ],
        "127.0.0.14": [
            (IPV4_UNICAST, f"192.0.2.{base}/32",
             {"origin": 0, "path": [], "nh": "192.0.2.14", "comm": [64512 << 16 | 2]}),
        ],
    }
    for address, rows in remote.items():
        for family, prefix, attrs in rows:
            steps.append(("announce", address, family, prefix, attrs))
    leaves = ["127.0.0.11", "127.0.0.12", "127.0.0.13", "127.0.0.14"]
    if seed != 0:
        leaves = rng.sample(leaves, 2)
    for address in leaves:
        cease = (address == "127.0.0.12") or (address == "127.0.0.11" and seed % 4 == 3)
        steps.append(("leave", address, cease))
        steps.append(("connect", address))
    steps.append(("withdraw_announce", "127.0.0.11", IPV6_UNICAST,
                  remote["127.0.0.11"][1][1]))

    # 6. Export policy reload while leases run.
    steps.append(("reload",))

    # 7. Config transaction while leases run.
    modes = ["confirm", "abort", "timeout"]
    if seed == 0:
        for mode in modes:
            steps.append(("config_tx", mode))
    else:
        steps.append(("config_tx", modes[seed % 3]))

    # 8. Lease expiry at the boundary and window/guarded expiry (few seeds).
    if seed == 0 or seed % 128 == 0:
        short = f"short-{seed % 7}"
        r_short, _, _ = fresh_rule()
        p_short = fresh_path(family=IPV6_UNICAST)
        steps.append(("leased", ctrl_a, r_short, short, 5))
        steps.append(("add_path", ctrl_b, p_short, short, 5))
        steps.append(("channel_loss", ctrl_b))
        steps.append(("expire_lease", ctrl_a, short, True))
        steps.append(("channel_reconnect", ctrl_b))
    if seed == 0 or seed % 64 == 0:
        r_wexp, _, _ = fresh_rule()
        steps.append(("window", ctrl_a, "shortwin", 1, "sw1"))
        steps.append(("wait_window", "shortwin"))
        steps.append(("guarded", ctrl_a, r_wexp, "shortwin", 30, "sw1", 31))
        r_life, _, _ = fresh_rule()
        steps.append(("window", ctrl_b, "life", 3, "life1"))
        steps.append(("guarded", ctrl_b, r_life, "life", 5, "life1", 32))
        steps.append(("expire_lease", ctrl_b, "guarded:life", False))

    # 9. Daemon restart with and without prepare-restart.
    if seed in (0, 1) or seed % 4 == 0:
        prepared = seed % 2 == 0
        r_old, _, _ = fresh_rule()
        steps.append(("guarded", ctrl_a, r_old, owner_g, 300, "g60", 41))
        steps.append(("restart", prepared))
        steps.append(("leased", ctrl_a, fresh_rule()[0], owner_a, 120))
        steps.append(("renew_old", ctrl_a, owner_a, 30))
        steps.append(("guarded_old_window", ctrl_a, fresh_rule()[0], owner_g, 300, 42))

    # 10. Invalid input against the live daemon, then final survivors.
    names = [c[0] for c in invalid_cases()]
    steps.append(("invalid", rng.choice(names)))
    r_final, _, _ = fresh_rule()
    steps.append(("add", rng.randrange(2), r_final))
    p_final = fresh_path(family=IPV6_UNICAST)
    steps.append(("add_path", ctrl_b, p_final))
    return steps


def raw_call(method, fn, request, timeout=6):
    try:
        return fn(request, timeout=timeout)
    except grpc.RpcError as exc:
        raise AssertionError((method, exc.code().name, exc.details()))


def replacement_watch_stream(events, request):
    deadline = time.monotonic() + 5
    while True:
        replacement = events.WatchEvents(request, timeout=5)
        try:
            replacement.initial_metadata()
            # Synchronous gRPC returns metadata even when the stream is already
            # refused; consuming the inactive stream raises the terminal error.
            if not replacement.is_active():
                next(replacement)
        except grpc.RpcError as err:
            info = _info(err)
            why = info.reason if info else ""
            assert err.code() == grpc.StatusCode.RESOURCE_EXHAUSTED and (
                why == "WATCH_EVENTS_STREAM_LIMIT"), (err.code(), why)
            assert info is not None and info.metadata.get("limit") == "64"
            assert time.monotonic() < deadline, "watch stream slot was never released"
            time.sleep(0.05)
            continue
        return replacement


def capacity_snapshot(api):
    leases = raw_call("ListInjectionLeases", api.ListInjectionLeases,
                      pb.ListInjectionLeasesRequest())
    lease_sig = sorted((e.owner, e.lease_seconds, e.generation.incarnation,
                        e.generation.sequence) for e in leases.leases)
    req = pb.ListLeasedKeysRequest(owner="owner0", page_size=1000)
    rows = []
    while True:
        page = raw_call("ListLeasedKeys", api.ListLeasedKeys, req)
        for k in page.keys:
            row = deep_copy(k)
            row.ClearField("lease_remaining_ms")
            rows.append(row.SerializeToString())
        if not page.next_page_token:
            break
        req.page_token = page.next_page_token
    return lease_sig, rows


def inject_fresh(flab, fworld, world):
    # Re-send the surviving receiver announcements first.
    for address, table in sorted(world.received.items()):
        for (family, prefix), rec in table.items():
            assert not rec.stale, ("fresh compare expects live receivers", address, prefix)
            flab.peers[address].send_update(family, announce=[(prefix, 0)],
                                            attrs=rec.attrs)
            fworld.received[address][(family, prefix)] = world_received(
                fworld, family, prefix, rec.attrs)
    # Re-inject surviving local paths in original insertion order.
    windows = {}
    for _key, rec in world.paths.items():
        req = deep_copy(rec.req)
        if rec.kind == "plain":
            resp = flab.call_ok("AddPath", flab.inj.AddPath, req)
            code, out, _ = fworld.add_path(req)
            assert code == "OK" and out == pb.PATH_INJECT_OUTCOME_CREATED, (code, out)
        else:
            lease = world.leases[rec.owner]
            request = pb.AddLeasedPathRequest(
                path=req,
                lease=pb.InjectionLease(owner=rec.owner, lease_seconds=lease.lease_seconds))
            resp = flab.call_ok("AddLeasedPath", flab.inj.AddLeasedPath, request)
            code, out, _ = fworld.add_path(req, rec.owner, lease.lease_seconds,
                                           resp.generation)
            assert code == "OK" and out == pb.PATH_INJECT_OUTCOME_CREATED, (code, out)
    for _key, rec in world.rules.items():
        req = deep_copy(rec.req)
        if rec.kind == "plain":
            resp = flab.call_ok("AddFlowSpec", flab.inj.AddFlowSpec, req)
            code, out = fworld.add_plain(req)
            assert code == "OK" and out == pb.FLOW_SPEC_INJECT_OUTCOME_CREATED, (code, out)
            assert resp.outcome == out
        elif rec.kind == "leased":
            lease = world.leases[rec.owner]
            request = pb.AddLeasedFlowSpecRequest(
                rule=req,
                lease=pb.InjectionLease(owner=rec.owner, lease_seconds=lease.lease_seconds))
            resp = flab.call_ok("AddLeasedFlowSpec", flab.inj.AddLeasedFlowSpec, request)
            code, out = fworld.add_leased(req, rec.owner, lease.lease_seconds,
                                          resp.generation)
            assert code == "OK" and out == pb.FLOW_SPEC_INJECT_OUTCOME_CREATED, (code, out)
            assert resp.result.outcome == out
        else:
            bare = rec.owner.removeprefix("guarded:")
            lease = world.leases[rec.owner]
            if bare not in windows:
                wresp = flab.call_ok("IssueMutationWindow", flab.inj.IssueMutationWindow,
                                     pb.IssueMutationWindowRequest(owner=bare, window_seconds=60))
                windows[bare] = wresp.window
                code, _ = fworld.issue_window(bare, 60, wresp.window,
                                              wresp.window_remaining_ms)
                assert code == "OK"
            request = pb.AddGuardedFlowSpecRequest(
                rule=req,
                lease=pb.InjectionLease(owner=bare, lease_seconds=lease.lease_seconds),
                window=windows[bare], admission_revision=rec.revision)
            resp = flab.call_ok("AddGuardedFlowSpec", flab.inj.AddGuardedFlowSpec, request)
            code, out = fworld.add_guarded(req, bare, lease.lease_seconds, windows[bare],
                                           rec.revision, resp.generation)
            assert code == "OK" and out == pb.FLOW_SPEC_INJECT_OUTCOME_CREATED, (code, out)
            assert resp.result.outcome == out


def norm_flow_row(row, strip_generation=True):
    out = deep_copy(row)
    if strip_generation:
        out.ClearField("lease_generation")
        out.lease_remaining_ms = 0 if out.HasField("lease_remaining_ms") else 0
        out.ClearField("lease_remaining_ms")
    return out


def list_flow_raw(lab, req):
    rows = []
    while True:
        page = raw_call("ListFlowSpecRoutes", lab.rib.ListFlowSpecRoutes, req)
        rows.extend((x.route for x in page.received_routes) if page.received_view else page.routes)
        if not page.next_page_token:
            return rows
        req.page_token = page.next_page_token


def compare_fresh(lab, world, args):
    fresh_dir = Path(tempfile.mkdtemp(prefix=f"fsh-fresh-{lab.seed}-"))
    log2 = (fresh_dir / "updates").open("w")
    flab = Lab(fresh_dir, lab.bin_dir, lab.seed, lab.spec, log2,
               policy_on=world.policy_on)
    fworld = World(lab.spec)
    fworld.policy_on = world.policy_on
    try:
        flab.start()
        inject_fresh(flab, fworld, world)
        flab.check(fworld)
        # Compare the original daemon's settled observable state with the
        # fresh daemon's, ignoring process-local lease remaining times and
        # generations.
        lab.drain_peers()
        flab.drain_peers()
        def wire_sig(peer):
            out = {}
            for (family, raw), attrs in peer.table.items():
                if family in (IPV4_FLOWSPEC, IPV6_FLOWSPEC):
                    out[(family, raw)] = {
                        code: attrs["raw"].get(code, b"") for code in (8, 16, 25)
                    }
                else:
                    nh = attrs.get("next_hop")
                    if nh is None and attrs.get("mp_reach"):
                        nh = attrs["mp_reach"]["next_hop"]
                    out[(family, raw)] = {
                        "origin": attrs.get("origin"),
                        "as_path": attrs.get("as_path", []),
                        "next_hop": nh,
                        "med": attrs.get("med"),
                        "local_pref": attrs.get("local_pref"),
                        "communities": attrs.get("communities", []),
                        "extended_communities": attrs.get("extended_communities", []),
                        "ipv6_extended_communities": attrs.get("ipv6_extended_communities", []),
                        "large_communities": attrs.get("large_communities", []),
                    }
            return out
        for address in lab.peers:
            o, f = wire_sig(lab.peers[address]), wire_sig(flab.peers[address])
            assert o == f, ("fresh wire differs", address, o, f)
        # FlowSpec views: selected, retained local intent, advertised per peer.
        views = [("selected", None, None), ("local", LOCAL, None)]
        for peer in lab.spec["peers"]:
            views.append(("advertised", None, peer.address))
        for mode, received, advertised in views:
            for family in (0, IPV4_FLOWSPEC, IPV6_FLOWSPEC):
                def fetch(api, page_size, family=family, received=received, advertised=advertised):
                    req = pb.ListFlowSpecRequest(afi_safi=family, page_size=page_size)
                    if received:
                        req.received_peer_address = received
                    if advertised:
                        req.advertised_peer_address = advertised
                    return list_flow_raw(api, req)
                orig = sorted((norm_flow_row(r) for r in fetch(lab, 2)),
                              key=lambda r: r.SerializeToString())
                fresh = sorted((norm_flow_row(r) for r in fetch(flab, 2)),
                               key=lambda r: r.SerializeToString())
                assert orig == fresh, ("fresh flow view differs", mode, family, advertised)
        # Leases
        ol = raw_call("ListInjectionLeases", lab.inj.ListInjectionLeases,
                      pb.ListInjectionLeasesRequest())
        nl = raw_call("ListInjectionLeases", flab.inj.ListInjectionLeases,
                      pb.ListInjectionLeasesRequest())
        surviving_owners = {rec.owner for rec in list(world.rules.values())
                            + list(world.paths.values()) if rec.owner}
        def lease_sig(resp):
            return sorted((e.owner, e.lease_seconds, e.lease_remaining_ms > 0)
                          for e in resp.leases if e.owner in surviving_owners)
        assert lease_sig(ol) == lease_sig(nl), ("fresh leases differ", lease_sig(ol), lease_sig(nl))
        # Leased keys for every surviving owner.
        owners = set(surviving_owners)
        for owner in sorted(owners):
            def keys_sig(api, owner=owner):
                req = pb.ListLeasedKeysRequest(owner=owner, page_size=3)
                out = []
                while True:
                    resp = raw_call("ListLeasedKeys", api, req)
                    for k in resp.keys:
                        which = k.WhichOneof("key")
                        if which == "path":
                            out.append(("path", k.path.prefix, k.path.prefix_length,
                                        k.path.path_id, None, k.lease_remaining_ms > 0))
                        else:
                            out.append(("flow", k.flow_spec.afi_safi,
                                        tuple((c.type, c.prefix, c.value, c.offset)
                                              for c in k.flow_spec.components),
                                        k.flow_spec.rd,
                                        k.admission_revision if k.HasField("admission_revision") else None,
                                        k.lease_remaining_ms > 0))
                    if not resp.next_page_token:
                        return out, resp.HasField("generation")
                    req.page_token = resp.next_page_token
            ok, og = keys_sig(lab.inj.ListLeasedKeys)
            nk, ng = keys_sig(flab.inj.ListLeasedKeys)
            assert (ok, og) == (nk, ng), ("fresh leased keys differ", owner, ok, nk)
        # Dispositions for every surviving rule and path
        for rec in world.rules.values():
            req = pb.ListFlowSpecExportDispositionsRequest(
                afi_safi=rec.req.afi_safi, components=rec.req.components,
                include_configured=True)
            def disp(api, req=req):
                resp = raw_call("ListFlowSpecExportDispositions",
                                api.ListFlowSpecExportDispositions, req)
                return sorted((p.peer_address, p.disposition, p.reason) for p in resp.peers)
            od = disp(lab.inj)
            fd = disp(flab.inj)
            assert od == fd, ("fresh flow dispositions differ", rec.req, od, fd)
        for key, rec in world.paths.items():
            req = pb.ListPathExportDispositionsRequest(
                prefix=rec.req.prefix, prefix_length=rec.req.prefix_length,
                path_id=rec.req.path_id, include_configured=True)
            def pdisp(api, req=req):
                resp = raw_call("ListPathExportDispositions",
                                api.ListPathExportDispositions, req)
                return sorted((p.peer_address, p.disposition, p.reason) for p in resp.peers)
            od = pdisp(lab.inj)
            fd = pdisp(flab.inj)
            assert od == fd, ("fresh path dispositions differ", key, od, fd)
    finally:
        flab.stop()
        log2.close()
        if not args.keep:
            shutil.rmtree(fresh_dir, ignore_errors=True)


# ---------------------------------------------------------------- preflight

def raw_result(lab, method, fn, request):
    try:
        resp = fn(request, timeout=10)
        return "OK", resp, "", None
    except grpc.RpcError as exc:
        info = _info(exc)
        return exc.code().name, None, info.reason if info else "", info


def strip_remain(obj):
    out = deep_copy(obj)
    if out.HasField("lease_remaining_ms"):
        out.ClearField("lease_remaining_ms")
    return out


def norm_flow_state(rows):
    return sorted((strip_remain(r).SerializeToString() for r in rows))


def preflight_snapshot(lab, owners, path_keys):
    sel = list_flow_raw(lab, pb.ListFlowSpecRequest(afi_safi=0, page_size=100))
    local_req = pb.ListFlowSpecRequest(afi_safi=0, page_size=100,
                                       received_peer_address=LOCAL)
    local = list_flow_raw(lab, local_req)
    leases = raw_call("ListInjectionLeases", lab.inj.ListInjectionLeases,
                      pb.ListInjectionLeasesRequest())
    lease_sig = sorted((e.owner, e.lease_seconds, e.generation.incarnation,
                        e.generation.sequence) for e in leases.leases)
    key_sig = {}
    for owner in owners:
        resp = raw_call("ListLeasedKeys", lab.inj.ListLeasedKeys,
                        pb.ListLeasedKeysRequest(owner=owner, page_size=100))
        rows = []
        for k in resp.keys:
            base = [k.WhichOneof("key")]
            if k.WhichOneof("key") == "path":
                base += [k.path.prefix, k.path.prefix_length, k.path.path_id]
            else:
                base += [k.flow_spec.afi_safi,
                         tuple((c.type, c.prefix, c.value, c.offset)
                               for c in k.flow_spec.components)]
            base += [k.admission_revision if k.HasField("admission_revision") else None]
            rows.append(tuple(base))
        key_sig[owner] = (rows, resp.HasField("generation"))
    best = raw_call("ListBestRoutes", lab.rib.ListBestRoutes,
                    pb.ListRoutesRequest())
    local_paths = raw_call("ListReceivedRoutes", lab.rib.ListReceivedRoutes,
                           pb.ListRoutesRequest(neighbor_address=LOCAL))
    disps = {}
    for key in path_keys:
        resp = raw_call("ListPathExportDispositions", lab.inj.ListPathExportDispositions,
                        pb.ListPathExportDispositionsRequest(
                            prefix=key[1], prefix_length=key[2], path_id=key[3],
                            include_configured=True))
        disps[key] = sorted((p.peer_address, p.disposition, p.reason) for p in resp.peers)
    return {
        "selected": norm_flow_state(sel),
        "local": norm_flow_state(local),
        "leases": lease_sig,
        "keys": key_sig,
        "best": sorted(strip_remain(r).SerializeToString() for r in best.routes),
        "local_paths": sorted(strip_remain(r).SerializeToString()
                              for r in local_paths.routes),
        "dispositions": disps,
    }


def preflight_invalid(args):
    """Run every documented invalid input with a state unchanged check."""
    d = Path(tempfile.mkdtemp(prefix="fsh-preflight-"))
    spec = spec_for(0)
    log = (d / "updates").open("w")
    lab = Lab(d, args.bin_dir, 0, spec, log, policy_on=False)
    world = World(spec)
    world.policy_on = False
    try:
        lab.start(connect_peers=False)
        # Existing state for ownership, lease and guarded refusals.
        r0 = rule_for(0, 0)
        r1 = rule_for(1, 0)
        r2 = rule_for(2, 0)
        p0 = path_for(0, IPV4_UNICAST)
        p1 = path_for(2, IPV4_UNICAST)
        assert raw_call("AddFlowSpec", lab.inj.AddFlowSpec, r0).outcome == 1
        lresp = raw_call(
            "AddLeasedFlowSpec", lab.inj.AddLeasedFlowSpec,
            pb.AddLeasedFlowSpecRequest(
                rule=r1, lease=pb.InjectionLease(owner="pre", lease_seconds=300)))
        assert lresp.result.outcome == 1
        presp = raw_call(
            "AddLeasedPath", lab.inj.AddLeasedPath,
            pb.AddLeasedPathRequest(
                path=p0, lease=pb.InjectionLease(owner="pre", lease_seconds=300)))
        assert presp.result.outcome == pb.PATH_INJECT_OUTCOME_CREATED
        wresp = raw_call("IssueMutationWindow", lab.inj.IssueMutationWindow,
                         pb.IssueMutationWindowRequest(owner="preguard",
                                                       window_seconds=60))
        gresp = raw_call(
            "AddGuardedFlowSpec", lab.inj.AddGuardedFlowSpec,
            pb.AddGuardedFlowSpecRequest(
                rule=r2, lease=pb.InjectionLease(owner="preguard", lease_seconds=30),
                window=wresp.window, admission_revision=5))
        assert gresp.result.outcome == 1
        assert raw_call("AddPath", lab.inj.AddPath, p1).outcome == 1
        owners = ["pre", "guarded:preguard"]
        path_keys = [path_key(p0), path_key(p1)]
        base = preflight_snapshot(lab, owners, path_keys)
        cases = invalid_cases()
        checked = []
        for name, method, request, code, reason, check in cases:
            got, resp, got_reason, info = raw_result(lab, method, _stub_fn(lab, method), request)
            assert got == code, (name, code, got, got_reason, info)
            if reason is not None:
                assert got_reason == reason, (name, reason, got_reason)
            if check is not None:
                check(resp)
            after = preflight_snapshot(lab, owners, path_keys)
            if after != base:
                diffs = {k: (base[k], after[k]) for k in base if base[k] != after[k]}
                raise AssertionError(("invalid input changed state", name, diffs))
            checked.append(name)
        assert checked == [case[0] for case in cases] and len(set(checked)) == len(checked)
        # Paging token refusals are read-only and change nothing.
        first = pb.ListFlowSpecRequest(afi_safi=0, page_size=1)
        page = raw_call("ListFlowSpecRoutes", lab.rib.ListFlowSpecRoutes, first)
        token = page.next_page_token
        assert token
        for bad_req, what in (
            (pb.ListFlowSpecRequest(afi_safi=IPV4_FLOWSPEC, page_size=1, page_token=token),
             "family"),
            (pb.ListFlowSpecRequest(afi_safi=0, page_size=1, page_token=token + "x"),
             "tampered"),
            (pb.ListFlowSpecRequest(afi_safi=0, page_size=1, page_token=token,
                                    received_peer_address=LOCAL), "view"),
        ):
            got, _, why, _ = raw_result(lab, "ListFlowSpecRoutes",
                                        lab.rib.ListFlowSpecRoutes, bad_req)
            assert got == "INVALID_ARGUMENT", (what, got, why)
        assert preflight_snapshot(lab, owners, path_keys) == base
        # A changed table aborts the old token with WALK_INVALIDATED.
        extra = rule_for(4, 0)
        raw_call("AddFlowSpec", lab.inj.AddFlowSpec, extra)
        got, _, why, info = raw_result(
            lab, "ListFlowSpecRoutes", lab.rib.ListFlowSpecRoutes,
            pb.ListFlowSpecRequest(afi_safi=0, page_size=1, page_token=token))
        assert (got, why) == ("ABORTED", "WALK_INVALIDATED"), (got, why, info)
        # Leased key token bound to owner, generation and process.
        kreq = pb.ListLeasedKeysRequest(owner="pre", page_size=1)
        kpage = raw_call("ListLeasedKeys", lab.inj.ListLeasedKeys, kreq)
        ktok = kpage.next_page_token
        assert ktok
        got, _, why, _ = raw_result(
            lab, "ListLeasedKeys", lab.inj.ListLeasedKeys,
            pb.ListLeasedKeysRequest(owner="other", page_size=1, page_token=ktok))
        assert got == "INVALID_ARGUMENT", (got, why)
        # Token from a previous daemon process is not accepted.
        lab.stop_daemon(False, check_audit=False)
        world.new_process_state()
        lab.start(connect_peers=False)
        got, _, why, info = raw_result(
            lab, "ListLeasedKeys", lab.inj.ListLeasedKeys,
            pb.ListLeasedKeysRequest(owner="pre", page_size=1, page_token=ktok))
        assert (got, why) == ("ABORTED", "WALK_INVALIDATED"), (got, why, info)
        print(f"PREFLIGHT invalid={len(checked)} token=ok", flush=True)
    finally:
        lab.stop()
        log.close()
    # Fill the limits once, then reuse the full tables to check refusal atomicity.
    d2 = Path(tempfile.mkdtemp(prefix="fsh-limits-"))
    spec2 = spec_for(0)
    log2 = (d2 / "updates").open("w")
    lab2 = Lab(d2, args.bin_dir, 0, spec2, log2, policy_on=False)
    try:
        lab2.start(connect_peers=False)
        import rustbgpd_pb2_grpc as grpc_mod
        events = grpc_mod.EventServiceStub(lab2.channels[0])
        base_stream = events.WatchEvents(
            pb.WatchEventsRequest(event_types=[11]), timeout=120)
        base_stream.initial_metadata()
        try:
            seen = check_limits(lab2.inj, events)
        finally:
            base_stream.cancel()
        expected = {"watch-streams", "leased-keys", "live-owners",
                    "owner-windows", "global-windows", "both-window-limits"}
        assert sorted(row[0] for row in seen) == sorted(expected), seen
        print("capacity cases:", *sorted(expected), "LEASE_KEY_LIMIT", "LEASE_OWNER_LIMIT",
              "GLOBAL_WINDOW_LIMIT", flush=True)
        for row in seen:
            print("capacity passed:", row[0], flush=True)
        # Refused capacity calls must leave the lease table and keys alone.
        cap_base = capacity_snapshot(lab2.inj)
        def cap_refuse(name, fn, request, code, reason, limit):
            got, _, why, info = raw_result(lab2, name, fn, request)
            assert (got, why) == (code, reason), (name, got, why, info)
            assert info is not None and info.metadata.get("limit") == str(limit), (
                name, info)
            assert capacity_snapshot(lab2.inj) == cap_base, (
                "capacity refusal changed state", name)
            print("capacity passed:", reason, flush=True)
        rule_probe = pb.AddFlowSpecRequest(
            afi_safi=3, components=[_c(1, "203.0.113.240/32"),
                                    _c(4, value="==20000")])
        cap_refuse("AddLeasedFlowSpec", lab2.inj.AddLeasedFlowSpec,
                   pb.AddLeasedFlowSpecRequest(
                       rule=rule_probe,
                       lease=pb.InjectionLease(owner="owner0", lease_seconds=3600)),
                   "RESOURCE_EXHAUSTED", "LEASE_KEY_LIMIT", 16384)
        rule_probe2 = pb.AddFlowSpecRequest(
            afi_safi=3, components=[_c(1, "203.0.113.240/32"),
                                    _c(4, value="==20001")])
        cap_refuse("AddLeasedFlowSpec", lab2.inj.AddLeasedFlowSpec,
                   pb.AddLeasedFlowSpecRequest(
                       rule=rule_probe2,
                       lease=pb.InjectionLease(owner="owner64", lease_seconds=3600)),
                   "RESOURCE_EXHAUSTED", "LEASE_OWNER_LIMIT", 64)
        cap_refuse("IssueMutationWindow", lab2.inj.IssueMutationWindow,
                   pb.IssueMutationWindowRequest(owner="owner0", window_seconds=120),
                   "RESOURCE_EXHAUSTED", "GLOBAL_WINDOW_LIMIT", 4096)
        # A refused stream leaves its slot free: 64 streams allowed, the 65th
        # refused, and one closed stream admits a replacement.
        streams = []
        try:
            for _ in range(64):
                stream = events.WatchEvents(pb.WatchEventsRequest(event_types=[11]),
                                            timeout=30)
                stream.initial_metadata()
                assert stream.is_active()
                streams.append(stream)
            extra = events.WatchEvents(pb.WatchEventsRequest(event_types=[11]),
                                       timeout=30)
            try:
                next(extra)
            except grpc.RpcError as err:
                info = _info(err)
                assert err.code() == grpc.StatusCode.RESOURCE_EXHAUSTED
                assert info and info.reason == "WATCH_EVENTS_STREAM_LIMIT", info
                assert info.metadata.get("limit") == "64"
            else:
                raise AssertionError("65th WatchEvents stream was admitted")
            streams.pop().cancel()
            replacement = replacement_watch_stream(
                events, pb.WatchEventsRequest(event_types=[11]))
            assert replacement.is_active()
            replacement.cancel()
        finally:
            for stream in streams:
                stream.cancel()
        print("PREFLIGHT streams=free", flush=True)
    finally:
        lab2.stop()
        log2.close()
        if not args.keep:
            shutil.rmtree(d, ignore_errors=True)
            shutil.rmtree(d2, ignore_errors=True)


def run_seed_job(job):
    seed, args = job
    start = time.monotonic()
    run_history(seed, args)
    return seed, time.monotonic() - start


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, default=ROOT / "target/debug")
    parser.add_argument("--seed", type=int, default=0)
    parser.add_argument("--count", type=int, default=1)
    parser.add_argument("--jobs", type=int, default=1)
    parser.add_argument("--short", action="store_true")
    parser.add_argument("--skip-preflight", action="store_true")
    parser.add_argument("--keep", action="store_true")
    args = parser.parse_args()
    if not __debug__ or min(args.count, args.jobs) < 1:
        parser.error("enable assertions and use positive --count and --jobs")
    if args.short and args.count == 1:
        args.count = 3
    start = time.monotonic()
    if not args.skip_preflight:
        preflight_invalid(args)
    seeds = list(range(args.seed, args.seed + args.count))
    if args.jobs > 1 and len(seeds) > 1:
        import types
        from concurrent.futures import ProcessPoolExecutor
        with ProcessPoolExecutor(max_workers=args.jobs) as pool:
            futures = []
            for seed in seeds:
                worker_args = types.SimpleNamespace(**vars(args))
                futures.append((seed, pool.submit(run_seed_job, (seed, worker_args))))
            for seed, fut in futures:
                _, elapsed = fut.result()
                print(f"PASS seed={seed} elapsed={elapsed:.2f}s", flush=True)
    else:
        for seed in seeds:
            s0 = time.monotonic()
            run_history(seed, args)
            print(f"PASS seed={seed} elapsed={time.monotonic()-s0:.2f}s", flush=True)
    print(f"PASS histories={len(seeds)} elapsed={time.monotonic()-start:.2f}s", flush=True)

if __name__ == "__main__":
    main()
