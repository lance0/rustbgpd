"""Repeatable ConfigService and ``rbgp config`` operations."""

import hashlib
import itertools
import json
import os
import tomllib

import grpc
import rustbgpd_pb2 as pb

PROBE = "repeat_everything_probe"
CHUNK_BYTES = 512
CONFIRM_TIMEOUT_SECONDS = 120
CANDIDATE_NAME = "transactions-candidate.toml"

_ids = itertools.count(1)
_probes = itertools.count(1)

PLAN_COMMITTABLE = pb.CONFIG_TRANSACTION_PLAN_STATUS_COMMITTABLE
PLAN_NOOP = pb.CONFIG_TRANSACTION_PLAN_STATUS_NOOP
PLAN_REJECTED = pb.CONFIG_TRANSACTION_PLAN_STATUS_REJECTED

CONFIRM_PENDING = pb.CONFIG_TRANSACTION_CONFIRMATION_STATUS_PENDING
CONFIRM_CONFIRMED = pb.CONFIG_TRANSACTION_CONFIRMATION_STATUS_CONFIRMED
CONFIRM_ABORTED = pb.CONFIG_TRANSACTION_CONFIRMATION_STATUS_ABORTED
PERMITTED_CONFIRMATION_STATUSES = {
    pb.CONFIG_TRANSACTION_CONFIRMATION_STATUS_NONE,
    CONFIRM_PENDING,
    CONFIRM_CONFIRMED,
    CONFIRM_ABORTED,
    pb.CONFIG_TRANSACTION_CONFIRMATION_STATUS_AUTO_REVERTED,
    pb.CONFIG_TRANSACTION_CONFIRMATION_STATUS_AUTO_REVERT_FAILED,
    pb.CONFIG_TRANSACTION_CONFIRMATION_STATUS_ABORT_FAILED,
}
PLAN_STATUSES = {PLAN_COMMITTABLE, PLAN_NOOP, PLAN_REJECTED}
HISTORY_PROVENANCE_STATUSES = {
    pb.CONFIG_HISTORY_PROVENANCE_STATUS_RECORDED,
    pb.CONFIG_HISTORY_PROVENANCE_STATUS_UNREADABLE,
    pb.CONFIG_HISTORY_PROVENANCE_STATUS_METADATA_ONLY,
}
RELOAD_OUTCOMES = {"complete", "rejected_no_effect", "known_partial", "task_failed"}
CLI_CONFIRMATION_STATUSES = {
    "none",
    "pending",
    "confirmed",
    "aborted",
    "auto_reverted",
    "auto_revert_failed",
    "abort_failed",
}


def _next_id(prefix):
    return f"{prefix}-{os.getpid()}-{next(_ids):08d}"


def _require(condition, message):
    if not condition:
        raise AssertionError(message)


def _config_text(lab):
    text = lab.config.read_text(encoding="utf-8")
    _require(text.strip(), "daemon config file is empty")
    return text


def _changed_text(lab, original=None):
    """Return a catalog-only candidate and its unique unreferenced definition."""
    if original is None:
        original = _config_text(lab)
    while True:
        name = f"{PROBE}_{next(_probes):08d}"
        if name not in original:
            break
    candidate = (
        original
        + f'\n[policy.definitions.{name}]\ndefault_action = "permit"\n'
    )
    return candidate, name


def _candidate_file(lab):
    """Write a changed candidate for CLI commands and return (path, name)."""
    candidate, name = _changed_text(lab, _config_text(lab))
    path = lab.root / CANDIDATE_NAME
    path.write_text(candidate, encoding="utf-8")
    return path, name


def _plan(lab, candidate):
    plan = lab.rpc("PlanConfigTransaction", candidate_toml=candidate)
    _require(
        plan.status == PLAN_COMMITTABLE,
        f"probe plan was not committable: status={plan.status} {plan.human_text!r}",
    )
    _require(plan.runtime_snapshot_token, "plan returned no runtime snapshot token")
    _require(plan.supported_sections, "committable plan listed no supported sections")
    _require(
        not plan.unsupported_sections and not plan.restart_required_sections,
        f"probe plan classified as unsupported/restart-required: "
        f"{list(plan.unsupported_sections)} {list(plan.restart_required_sections)}",
    )
    _require(plan.diff.has_any_changes, "probe plan reported no diff changes")
    _require(plan.diff.has_actionable_changes, "probe plan reported no actionable changes")
    _require(plan.human_text.strip(), "probe plan returned no human text")
    return plan


def _apply(lab, candidate, token, *, confirm_id="", confirm_timeout_seconds=0):
    return lab.rpc(
        "ApplyConfigTransaction",
        candidate_toml=candidate,
        expected_runtime_snapshot_token=token,
        client_request_id=_next_id("apply"),
        comment="repeat configuration transaction",
        confirm_id=confirm_id,
        confirm_timeout_seconds=confirm_timeout_seconds,
    )


def _check_apply(result):
    _require(
        result.status == PLAN_COMMITTABLE,
        f"probe apply was not committable: status={result.status} {result.human_text!r}",
    )
    _require(result.runtime_snapshot_token, "apply returned no runtime snapshot token")
    _require(result.committed_sections, "committable apply listed no committed sections")
    _require(result.human_text.strip(), "probe apply returned no human text")
    return result


def _rollback(lab, token):
    result = lab.rpc(
        "RollbackConfigTransaction",
        index=1,
        expected_runtime_snapshot_token=token,
        client_request_id=_next_id("rollback"),
        comment="repeat configuration rollback",
    )
    _require(
        result.status == PLAN_COMMITTABLE,
        f"rollback to the prior snapshot was not committable: "
        f"status={result.status} {result.human_text!r}",
    )
    _require(result.human_text.strip(), "rollback returned no human text")
    return result


def _plan_frames(candidate, expected_token=""):
    data = candidate.encode("utf-8")
    meta_kwargs = {"version": 1}
    if expected_token:
        meta_kwargs["expected_runtime_snapshot_token"] = expected_token
    request = pb.StreamPlanConfigTransactionRequest
    frames = [request(metadata=pb.StreamPlanConfigMetadata(**meta_kwargs))]
    for offset in range(0, len(data), CHUNK_BYTES):
        frames.append(request(candidate_chunk=data[offset : offset + CHUNK_BYTES]))
    frames.append(
        request(
            end=pb.StreamPlanConfigEnd(
                candidate_length=len(data),
                candidate_sha256=hashlib.sha256(data).digest(),
            )
        )
    )
    return frames


def _apply_frames(metadata, candidate):
    data = candidate.encode("utf-8")
    request = pb.StreamApplyConfigTransactionRequest
    frames = [request(metadata=metadata)]
    for offset in range(0, len(data), CHUNK_BYTES):
        frames.append(request(candidate_chunk=data[offset : offset + CHUNK_BYTES]))
    frames.append(
        request(
            end=pb.StreamPlanConfigEnd(
                candidate_length=len(data),
                candidate_sha256=hashlib.sha256(data).digest(),
            )
        )
    )
    return frames


def _cli_json(lab, *args, ok=(0,)):
    output = lab.cli("--json", *args, ok=ok)
    try:
        return json.loads(output)
    except json.JSONDecodeError as error:
        raise AssertionError(f"rbgp --json {' '.join(args)} returned non-JSON: {output!r}") from error


def _cli_plan(lab, path):
    plan = _cli_json(lab, "config", "plan", str(path), ok=(2,))
    _require(
        plan.get("status") == "committable",
        f"CLI plan was not committable: {plan!r}",
    )
    _require(plan.get("runtime_snapshot_token"), "CLI plan returned no snapshot token")
    _require(plan.get("plan_token"), "CLI plan returned no streamed plan token")
    _require(plan.get("supported_sections"), "CLI plan listed no supported sections")
    _require(plan.get("human_text", "").strip(), "CLI plan returned no human text")
    return plan


def _cli_rollback(lab, token):
    result = _cli_json(
        lab,
        "config",
        "rollback",
        "1",
        "--expected-runtime-snapshot-token",
        token,
        "--client-request-id",
        _next_id("cli-rollback"),
        "--comment",
        "repeat CLI configuration rollback",
        ok=(0,),
    )
    _require(
        result.get("status") == "committable",
        f"CLI rollback was not committable: {result!r}",
    )
    _require(result.get("human_text", "").strip(), "CLI rollback returned no human text")
    return result


def _reload_effects(record):
    return [(effect.bucket, effect.target) for effect in record.applied]


def _require_config_reload_effect(record, label):
    effects = _reload_effects(record)
    _require(
        record.unapplied_total == 0,
        f"{label} left unapplied operations",
    )
    _require(
        any(bucket != "grpc_credentials.reload" for bucket, _ in effects)
        and record.applied_total == len(effects),
        f"{label} applied no configuration operation: {effects}",
    )


def setup(lab):
    """Ensure at least two history rows exist before preview/read operations."""
    entries = lab.rpc("ListConfigHistory").entries
    if len(entries) >= 2:
        return
    original = _config_text(lab)
    candidate, name = _changed_text(lab, original)
    lab.config.write_text(candidate, encoding="utf-8")
    try:
        response = lab.reload()
        _require(response.HasField("record"), "setup reload published no record")
        _require(
            response.record.outcome == "complete",
            f"setup reload ended {response.record.outcome!r}",
        )
        _require_config_reload_effect(response.record, "setup reload")
        _require(name in _config_text(lab), "setup reload lost the candidate file")
    finally:
        lab.config.write_text(original, encoding="utf-8")
        restored = lab.reload()
        _require(restored.HasField("record"), "setup restore reload published no record")
        _require(
            restored.record.outcome == "complete",
            f"setup restore reload ended {restored.record.outcome!r}",
        )
        _require_config_reload_effect(restored.record, "setup restore reload")
    _require(_config_text(lab) == original, "setup did not restore the config file")
    _require(name not in _config_text(lab), "setup restore left the probe")


def _op_diff(lab):
    candidate, name = _changed_text(lab, _config_text(lab))
    response = lab.rpc("DiffRuntimeConfig", candidate_toml=candidate)
    _require(response.has_any_changes, "changed candidate diff reported no changes")
    _require(response.has_actionable_changes, "changed candidate diff reported no actionable changes")
    _require(response.human_text.strip(), "changed candidate diff returned no human text")
    try:
        parsed = json.loads(response.diff_json)
    except json.JSONDecodeError as error:
        raise AssertionError("DiffRuntimeConfig returned invalid diff JSON") from error
    _require(isinstance(parsed, dict), "DiffRuntimeConfig JSON was not an object")
    _require(name not in _config_text(lab), "diff mutated the active config")


def _op_plan(lab):
    candidate, name = _changed_text(lab, _config_text(lab))
    _plan(lab, candidate)
    _require(name not in _config_text(lab), "plan mutated the active config")


def _op_stream_plan(lab):
    candidate, name = _changed_text(lab, _config_text(lab))
    response = lab.rpc("StreamPlanConfigTransaction", _plan_frames(candidate))
    plan = response.plan
    _require(
        plan.status == PLAN_COMMITTABLE,
        f"stream plan was not committable: status={plan.status} {plan.human_text!r}",
    )
    _require(response.plan_token, "stream plan returned no plan token")
    _require(plan.runtime_snapshot_token, "stream plan returned no snapshot token")
    _require(plan.supported_sections, "stream plan listed no supported sections")
    _require(plan.human_text.strip(), "stream plan returned no human text")
    _require(name not in _config_text(lab), "stream plan mutated the active config")


def _op_stream_apply_cycle(lab):
    original = _config_text(lab)
    candidate, name = _changed_text(lab, original)
    planned = lab.rpc("StreamPlanConfigTransaction", _plan_frames(candidate))
    plan = planned.plan
    _require(
        plan.status == PLAN_COMMITTABLE,
        f"stream plan was not committable: status={plan.status} {plan.human_text!r}",
    )
    _require(planned.plan_token, "stream plan returned no plan token")
    metadata = pb.StreamApplyConfigMetadata(
        version=1,
        plan_token=planned.plan_token,
        expected_runtime_snapshot_token=plan.runtime_snapshot_token,
        client_request_id=_next_id("stream-apply"),
        comment="repeat streamed configuration transaction",
        confirm_id="",
        confirm_timeout_seconds=0,
    )
    applied = lab.rpc("StreamApplyConfigTransaction", _apply_frames(metadata, candidate))
    try:
        _check_apply(applied)
        _require(name in _config_text(lab), "stream apply did not write the probe")
    finally:
        if applied.status == PLAN_COMMITTABLE:
            _rollback(lab, applied.runtime_snapshot_token)
    _require(name not in _config_text(lab), "stream apply rollback left the probe")


def _op_apply_cycle(lab):
    original = _config_text(lab)
    candidate, name = _changed_text(lab, original)
    plan = _plan(lab, candidate)
    applied = _apply(lab, candidate, plan.runtime_snapshot_token)
    try:
        _check_apply(applied)
        _require(name in _config_text(lab), "apply did not write the probe")
    finally:
        if applied.status == PLAN_COMMITTABLE:
            _rollback(lab, applied.runtime_snapshot_token)
    _require(name not in _config_text(lab), "apply rollback left the probe")


def _op_confirm_cycle(lab):
    original = _config_text(lab)
    candidate, name = _changed_text(lab, original)
    plan = _plan(lab, candidate)
    confirm_id = _next_id("confirm")
    confirmed = False
    try:
        applied = _apply(
            lab,
            candidate,
            plan.runtime_snapshot_token,
            confirm_id=confirm_id,
            confirm_timeout_seconds=CONFIRM_TIMEOUT_SECONDS,
        )
        _check_apply(applied)
        confirmation = applied.confirmation
        _require(applied.HasField("confirmation"), "confirmed apply returned no confirmation")
        _require(
            confirmation.status == CONFIRM_PENDING,
            f"confirmed apply was not pending: status={confirmation.status}",
        )
        _require(confirmation.confirm_id == confirm_id, "pending confirmation used a different id")
        _require(
            confirmation.timeout_seconds == CONFIRM_TIMEOUT_SECONDS,
            f"pending confirmation timeout was {confirmation.timeout_seconds}",
        )
        _require(confirmation.deadline_unix_seconds > 0, "pending confirmation had no deadline")
        _require(name in _config_text(lab), "pending apply did not write the probe")
        result = lab.rpc("ConfirmConfigTransaction", confirm_id=confirm_id)
        _require(result.HasField("confirmation"), "confirm returned no confirmation")
        _require(
            result.confirmation.status == CONFIRM_CONFIRMED,
            f"confirm status was {result.confirmation.status}",
        )
        _require(result.confirmation.confirm_id == confirm_id, "confirm returned a different id")
        _require(
            result.confirmation.runtime_snapshot_token == applied.runtime_snapshot_token,
            "confirm changed the committed snapshot token",
        )
        _require(result.human_text.strip(), "confirm returned no human text")
        confirmed = True
        _rollback(lab, result.confirmation.runtime_snapshot_token)
        _require(name not in _config_text(lab), "confirm rollback left the probe")
    finally:
        if not confirmed:
            try:
                lab.rpc("AbortConfigTransaction", confirm_id=confirm_id)
            except grpc.RpcError:
                pass


def _op_abort_cycle(lab):
    original = _config_text(lab)
    candidate, name = _changed_text(lab, original)
    plan = _plan(lab, candidate)
    confirm_id = _next_id("abort")
    aborted = False
    try:
        applied = _apply(
            lab,
            candidate,
            plan.runtime_snapshot_token,
            confirm_id=confirm_id,
            confirm_timeout_seconds=CONFIRM_TIMEOUT_SECONDS,
        )
        _check_apply(applied)
        _require(applied.HasField("confirmation"), "confirmed apply returned no confirmation")
        _require(applied.confirmation.status == CONFIRM_PENDING, "abort setup was not pending")
        _require(name in _config_text(lab), "pending apply did not write the probe")
        result = lab.rpc("AbortConfigTransaction", confirm_id=confirm_id)
        _require(result.HasField("confirmation"), "abort returned no confirmation")
        _require(
            result.confirmation.status == CONFIRM_ABORTED,
            f"abort status was {result.confirmation.status}",
        )
        _require(result.confirmation.confirm_id == confirm_id, "abort returned a different id")
        _require(result.runtime_snapshot_token, "abort returned no restored snapshot token")
        _require(result.human_text.strip(), "abort returned no human text")
        aborted = True
        _require(name not in _config_text(lab), "abort left the probe")
    finally:
        if not aborted:
            try:
                lab.rpc("AbortConfigTransaction", confirm_id=confirm_id)
            except grpc.RpcError:
                pass


def _op_status(lab):
    response = lab.rpc("GetConfigTransactionStatus")
    _require(response.human_text.strip(), "transaction status returned no human text")
    _require(response.HasField("confirmation"), "transaction status returned no confirmation")
    _require(
        response.confirmation.status in PERMITTED_CONFIRMATION_STATUSES,
        f"transaction status returned {response.confirmation.status}",
    )


def _op_last_reload(lab):
    response = lab.rpc("GetLastSighupReload")
    if response.HasField("record"):
        record = response.record
        _require(
            record.outcome in RELOAD_OUTCOMES,
            f"last reload returned outcome {record.outcome!r}",
        )
        _require(
            record.finished_unix_millis >= record.started_unix_millis,
            "last reload finished before it started",
        )


def _op_effective(lab):
    response = lab.rpc("GetEffectiveConfig")
    _require(response.toml.strip(), "effective config was empty")
    parsed = tomllib.loads(response.toml)
    _require(isinstance(parsed.get("global"), dict), "effective config has no [global] table")


def _op_history(lab):
    response = lab.rpc("ListConfigHistory")
    entries = response.entries
    _require(response.human_text.strip(), "config history returned no human text")
    _require(len(entries) >= 2, f"config history kept only {len(entries)} rows after setup")
    _require(len(entries) <= 20, f"config history kept {len(entries)} rows, above its 20-row cap")
    for expected_index, entry in enumerate(entries):
        _require(
            entry.index == expected_index,
            f"config history index {entry.index} at position {expected_index}",
        )
        _require(
            entry.provenance_status in HISTORY_PROVENANCE_STATUSES,
            f"config history row {entry.index} has provenance {entry.provenance_status}",
        )


def _op_preview_rollback(lab):
    response = lab.rpc("PreviewConfigRollback", index=1)
    _require(
        response.status in PLAN_STATUSES,
        f"rollback preview returned status {response.status}",
    )
    _require(response.runtime_snapshot_token, "rollback preview returned no snapshot token")
    _require(response.human_text.strip(), "rollback preview returned no human text")


def _op_reload_changed(lab):
    original = _config_text(lab)
    candidate, name = _changed_text(lab, original)
    applied_changed = False
    lab.config.write_text(candidate, encoding="utf-8")
    try:
        response = lab.reload()
        _require(response.HasField("record"), "changed reload published no record")
        record = response.record
        applied_changed = record.outcome == "complete"
        _require(
            record.outcome == "complete",
            f"changed reload ended {record.outcome!r}: {record.reason_code!r}",
        )
        _require_config_reload_effect(record, "changed reload")
        _require(name in _config_text(lab), "changed reload lost the candidate file")
    finally:
        lab.config.write_text(original, encoding="utf-8")
        restored = lab.reload()
        _require(restored.HasField("record"), "restore reload published no record")
        _require(
            restored.record.outcome == "complete",
            f"restore reload ended {restored.record.outcome!r}: {restored.record.reason_code!r}",
        )
        if applied_changed:
            _require_config_reload_effect(restored.record, "restore reload")
    _require(_config_text(lab) == original, "changed reload did not restore the config file")
    _require(name not in _config_text(lab), "changed reload restore left the probe")


def _op_reload_noop(lab):
    original = _config_text(lab)
    lab.config.write_text(original, encoding="utf-8")
    response = lab.reload()
    _require(response.HasField("record"), "no-op reload published no record")
    record = response.record
    _require(record.outcome == "complete", f"no-op reload ended {record.outcome!r}")
    _require(record.unapplied_total == 0, "no-op reload left unapplied operations")
    effects = _reload_effects(record)
    _require(
        all(bucket == "grpc_credentials.reload" for bucket, _ in effects)
        and record.applied_total == len(effects),
        f"no-op reload reported config effects: {effects}",
    )
    _require(_config_text(lab) == original, "no-op reload changed the config file")


def _op_reload_refused(lab):
    original = _config_text(lab)
    lab.config.write_text(original + "\n[unterminated table\n", encoding="utf-8")
    try:
        response = lab.reload()
        _require(response.HasField("record"), "refused reload published no record")
        record = response.record
        _require(
            record.outcome == "rejected_no_effect",
            f"refused reload ended {record.outcome!r}",
        )
        _require(
            record.failure_bucket == "parse.preflight",
            f"refused reload failed in {record.failure_bucket!r}",
        )
        _require(record.failure_detail.strip(), "refused reload returned no failure detail")
        _require(record.applied_total == 0, "refused reload recorded applied operations")
    finally:
        lab.config.write_text(original, encoding="utf-8")
    _require(_config_text(lab) == original, "refused reload did not restore the config file")


def _op_cli_diff(lab):
    path, name = _candidate_file(lab)
    output = lab.cli("config", "diff", str(path), ok=(1,))
    _require(output.strip(), "CLI config diff returned no output")
    _require(name not in _config_text(lab), "CLI config diff mutated the active config")


def _op_cli_diff_history(lab):
    result = _cli_json(lab, "config", "diff", "--history", "1", ok=(0, 1, 3))
    _require(
        result.get("status") in ("noop", "committable", "rejected"),
        f"CLI config diff --history returned status {result.get('status')!r}",
    )
    _require(result.get("human_text", "").strip(), "CLI config diff --history returned no human text")


def _op_cli_plan(lab):
    path, name = _candidate_file(lab)
    _cli_plan(lab, path)
    _require(name not in _config_text(lab), "CLI config plan mutated the active config")


def _op_cli_apply_cycle(lab):
    path, name = _candidate_file(lab)
    plan = _cli_plan(lab, path)
    applied = _cli_json(
        lab,
        "config",
        "apply",
        str(path),
        "--expected-runtime-snapshot-token",
        plan["runtime_snapshot_token"],
        "--plan-token",
        plan["plan_token"],
        "--client-request-id",
        _next_id("cli-apply"),
        "--comment",
        "repeat CLI configuration apply",
        ok=(0,),
    )
    try:
        _require(
            applied.get("status") == "committable",
            f"CLI apply was not committable: {applied!r}",
        )
        _require(applied.get("committed_sections"), "CLI apply listed no committed sections")
        _require(applied.get("runtime_snapshot_token"), "CLI apply returned no snapshot token")
        _require(name in _config_text(lab), "CLI apply did not write the probe")
    finally:
        if applied.get("status") == "committable":
            _cli_rollback(lab, applied.get("runtime_snapshot_token", ""))
    _require(name not in _config_text(lab), "CLI apply rollback left the probe")


def _op_cli_confirm_cycle(lab):
    path, name = _candidate_file(lab)
    plan = _cli_plan(lab, path)
    confirm_id = _next_id("cli-confirm")
    confirmed = False
    try:
        applied = _cli_json(
            lab,
            "config",
            "apply",
            str(path),
            "--expected-runtime-snapshot-token",
            plan["runtime_snapshot_token"],
            "--plan-token",
            plan["plan_token"],
            "--client-request-id",
            _next_id("cli-apply-confirm"),
            "--comment",
            "repeat CLI confirmed apply",
            "--confirm-id",
            confirm_id,
            "--confirm-timeout",
            str(CONFIRM_TIMEOUT_SECONDS),
            ok=(0,),
        )
        _require(applied.get("status") == "committable", "CLI confirmed apply was not committable")
        confirmation = applied.get("confirmation") or {}
        _require(
            confirmation.get("status") == "pending",
            f"CLI apply confirmation was {confirmation!r}",
        )
        _require(
            confirmation.get("confirm_id") == confirm_id,
            "CLI apply returned a different confirm id",
        )
        _require(
            confirmation.get("timeout_seconds") == CONFIRM_TIMEOUT_SECONDS,
            "CLI apply used a different confirm timeout",
        )
        _require(name in _config_text(lab), "CLI confirmed apply did not write the probe")
        result = _cli_json(lab, "config", "confirm", confirm_id, ok=(0,))
        confirmation = result.get("confirmation") or {}
        _require(confirmation.get("status") == "confirmed", f"CLI confirm was {confirmation!r}")
        _require(confirmation.get("confirm_id") == confirm_id, "CLI confirm returned a different id")
        _require(result.get("human_text", "").strip(), "CLI confirm returned no human text")
        confirmed = True
        token = confirmation.get("runtime_snapshot_token") or applied.get("runtime_snapshot_token", "")
        _cli_rollback(lab, token)
        _require(name not in _config_text(lab), "CLI confirm rollback left the probe")
    finally:
        if not confirmed:
            try:
                lab.cli("--json", "config", "abort", confirm_id, ok=(0,))
            except Exception:
                pass


def _op_cli_abort_cycle(lab):
    path, name = _candidate_file(lab)
    plan = _cli_plan(lab, path)
    confirm_id = _next_id("cli-abort")
    aborted = False
    try:
        applied = _cli_json(
            lab,
            "config",
            "apply",
            str(path),
            "--expected-runtime-snapshot-token",
            plan["runtime_snapshot_token"],
            "--plan-token",
            plan["plan_token"],
            "--client-request-id",
            _next_id("cli-apply-abort"),
            "--comment",
            "repeat CLI aborted apply",
            "--confirm-id",
            confirm_id,
            "--confirm-timeout",
            str(CONFIRM_TIMEOUT_SECONDS),
            ok=(0,),
        )
        _require(applied.get("status") == "committable", "CLI abort setup was not committable")
        _require(
            (applied.get("confirmation") or {}).get("status") == "pending",
            "CLI abort setup was not pending",
        )
        _require(name in _config_text(lab), "CLI pending apply did not write the probe")
        result = _cli_json(lab, "config", "abort", confirm_id, ok=(0,))
        confirmation = result.get("confirmation") or {}
        _require(confirmation.get("status") == "aborted", f"CLI abort was {confirmation!r}")
        _require(confirmation.get("confirm_id") == confirm_id, "CLI abort returned a different id")
        _require(result.get("runtime_snapshot_token"), "CLI abort returned no restored token")
        _require(result.get("human_text", "").strip(), "CLI abort returned no human text")
        aborted = True
        _require(name not in _config_text(lab), "CLI abort left the probe")
    finally:
        if not aborted:
            try:
                lab.cli("--json", "config", "abort", confirm_id, ok=(0,))
            except Exception:
                pass


def _op_cli_status(lab):
    result = _cli_json(lab, "config", "status", ok=(0,))
    _require(result.get("human_text", "").strip(), "CLI config status returned no human text")
    confirmation = result.get("confirmation")
    _require(isinstance(confirmation, dict), "CLI config status returned no confirmation")
    _require(
        confirmation.get("status") in CLI_CONFIRMATION_STATUSES,
        f"CLI config status returned {confirmation.get('status')!r}",
    )


def _op_cli_last_reload(lab):
    result = _cli_json(lab, "config", "last-reload", ok=(0,))
    _require("record" in result and "convergence" in result, "CLI last-reload JSON is incomplete")
    record = result["record"]
    if record is not None:
        _require(record.get("outcome") in RELOAD_OUTCOMES, f"CLI last-reload outcome {record!r}")


def _op_cli_history(lab):
    result = _cli_json(lab, "config", "history", ok=(0,))
    entries = result.get("entries")
    _require(isinstance(entries, list), "CLI config history returned no entries list")
    _require(len(entries) >= 2, f"CLI config history listed {len(entries)} rows after setup")
    _require(len(entries) <= 20, f"CLI config history listed {len(entries)} rows")
    _require(entries[0].get("index") == 0, "CLI config history is not newest first")
    _require(result.get("human_text", "").strip(), "CLI config history returned no human text")


def _op_cli_effective(lab):
    output = lab.cli("config", "effective", ok=(0,))
    _require(output.strip(), "CLI config effective returned no output")
    parsed = tomllib.loads(output)
    _require(isinstance(parsed.get("global"), dict), "CLI effective config has no [global] table")


def operations(lab):
    return {
        "DiffRuntimeConfig": lambda: _op_diff(lab),
        "PlanConfigTransaction": lambda: _op_plan(lab),
        "StreamPlanConfigTransaction": lambda: _op_stream_plan(lab),
        "StreamPlanConfigTransaction+StreamApplyConfigTransaction+RollbackConfigTransaction":
            lambda: _op_stream_apply_cycle(lab),
        "PlanConfigTransaction+ApplyConfigTransaction+RollbackConfigTransaction":
            lambda: _op_apply_cycle(lab),
        "PlanConfigTransaction+ApplyConfigTransaction+ConfirmConfigTransaction+RollbackConfigTransaction":
            lambda: _op_confirm_cycle(lab),
        "PlanConfigTransaction+ApplyConfigTransaction+AbortConfigTransaction":
            lambda: _op_abort_cycle(lab),
        "GetConfigTransactionStatus": lambda: _op_status(lab),
        "GetLastSighupReload": lambda: _op_last_reload(lab),
        "GetEffectiveConfig": lambda: _op_effective(lab),
        "ListConfigHistory": lambda: _op_history(lab),
        "PreviewConfigRollback": lambda: _op_preview_rollback(lab),
        "lab:reload-changed": lambda: _op_reload_changed(lab),
        "lab:reload-noop": lambda: _op_reload_noop(lab),
        "cli:reload": lambda: lab.cli("reload", "--timeout", "8"),
        "lab:reload-refused": lambda: _op_reload_refused(lab),
        "cli:config diff": lambda: _op_cli_diff(lab),
        "cli:config diff --history": lambda: _op_cli_diff_history(lab),
        "cli:config plan": lambda: _op_cli_plan(lab),
        "cli:config plan+cli:config apply+cli:config rollback":
            lambda: _op_cli_apply_cycle(lab),
        "cli:config plan+cli:config apply+cli:config confirm+cli:config rollback":
            lambda: _op_cli_confirm_cycle(lab),
        "cli:config plan+cli:config apply+cli:config abort":
            lambda: _op_cli_abort_cycle(lab),
        "cli:config status": lambda: _op_cli_status(lab),
        "cli:config last-reload": lambda: _op_cli_last_reload(lab),
        "cli:config history": lambda: _op_cli_history(lab),
        "cli:config effective": lambda: _op_cli_effective(lab),
    }
