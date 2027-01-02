#!/usr/bin/env python3
"""Strict instrumentation and evidence checks for the recovery memory receipt."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import statistics
import subprocess
import sys
import time

BASELINE = "c862af9338aa828b7462f3cf85781f63b0e79fe8"
INTERMEDIATE = "bdb7bc34dfe0e6a66fc8c0f1d56d3e57184dea00"
SCAN_SCHEMA = "rustbgpd.recovery-scan.v3"
SCAN_PROFILES = {"full-uc": 1_230_000, "full-vpn": 1_230_000, "evpn-soak": 37_500}
SHARED_STRATEGY = {"full-uc": "uc-slab-shared", "full-vpn": "vpn-pool-shared",
                   "evpn-soak": "evpn-dense-slots"}
# EVPN provenance has one representation, so both arms of an EVPN cell run
# the same capture path: its ratio is a run-to-run control, and the cost
# against the earlier universe design is a separate component comparison.
SINGLE_REPRESENTATION = {"evpn-soak"}
SCAN_DISPATCH = (
    "mod recovery_scan;\n",
    '    if mode == "recovery-scan" {\n        recovery_scan::main(&args[2..]);\n        return;\n    }\n',
)
RETIREMENT_DISPATCH = (
    "mod recovery_retirement;\n",
    '    if mode == "recovery-retirement" {\n        recovery_retirement::main(&args[2..]);\n        return;\n    }\n',
)
# The source-departure cell needs bench-only RIB probes the fixed controls lack.
DEPARTURE_DISPATCH = (
    "mod source_departure;\nmod source_departure_receivers;\n",
    '    if mode == "source-departure" {\n        source_departure::main(&args[2..]);\n        return;\n    }\n',
)
# The cold-join churn cell needs the bench-only initial-replay observer.
COLD_JOIN_DISPATCH = (
    "mod cold_join_churn;\n",
    '            "cold-join-churn" => {\n'
    '                if let Err(error) = cold_join_churn::run(&args[2..]).await {\n'
    '                    eprintln!("cold-join-churn: {error}");\n'
    '                    std::process::exit(1);\n'
    '                }\n'
    '            }\n',
)
COMPONENT_DISPATCH = (*SCAN_DISPATCH, *RETIREMENT_DISPATCH, *DEPARTURE_DISPATCH, *COLD_JOIN_DISPATCH)
RETIREMENT_SOURCE = "crates/rib/src/manager/distribution/vpn.rs"
RETIREMENT_LIMIT = 12 * 1024**3
RETIREMENT_ORDER = ("old-drop", "candidate", "candidate", "old-drop")
RETIREMENT_CELLS = (
    "retirement-empty", "retirement-full",
    "retirement-adj-out-empty", "retirement-adj-out-full",
    "retirement-regroup-empty", "retirement-regroup-full",
)
CELLS = ("dataset-reevaluate", "peer-down", "widen", "unsynchronized-dirty")
FAMILIES = ("ipv4_unicast", "ipv6_unicast", "vpnv4", "vpnv6")
PROFILES = {
    "ipv4-100k": ((100000, 0, 0, 0), (0, 0, 0, 0)),
    "full-uc": ((1000000, 230000, 0, 0), (0, 0, 0, 0)),
    "full-vpn": ((0, 0, 1000000, 230000), (0, 0, 100000, 23000)),
    "mixed-widen": ((1000000, 230000, 0, 0), (0, 0, 100000, 23000)),
    "smoke-uc": ((160, 40, 0, 0), (0, 0, 0, 0)),
    "smoke-vpn": ((0, 0, 160, 40), (0, 0, 16, 4)),
    "smoke-mixed": ((160, 40, 0, 0), (0, 0, 16, 4)),
}


def campaign_cases(
    phase: str, profiles: list[str] | None = None, selected_cell: str = "all"
) -> list[dict]:
    require(phase in ("pilot", "qualified"), "unknown campaign phase")
    require(selected_cell in ("all", *CELLS), "unknown campaign cell")
    selected = (
        profiles
        if profiles is not None
        else (
            ["full-uc", "full-vpn"]
            if phase == "pilot"
            else ["ipv4-100k", "full-uc", "full-vpn", "mixed-widen"]
        )
    )
    require(
        isinstance(selected, list)
        and bool(selected)
        and len(selected) == len(set(selected))
        and set(selected) <= {"ipv4-100k", "full-uc", "full-vpn", "mixed-widen"},
        "invalid campaign profiles",
    )
    cases = []
    for profile in selected:
        clients = 4 if phase == "pilot" else (256 if profile == "ipv4-100k" else 100)
        cells = ["widen"] if profile == "mixed-widen" else ["dataset-reevaluate", "peer-down"]
        if profile == "full-vpn" and phase == "qualified":
            cells.append("widen")
        if profile in ("full-uc", "full-vpn"):
            cells.append("unsynchronized-dirty")
        require(
            selected_cell == "all" or selected_cell in cells, "unsupported profile/cell selection"
        )
        for cell in cells:
            if selected_cell != "all" and cell != selected_cell:
                continue
            cases.append({"profile": profile, "clients": clients, "cell": cell})
    require(bool(cases), "empty campaign selection")
    return cases


PHASES = ("population_ready", "retained", "operation_end", "settled")
GAUGES = (
    "bgp_update_group_recovery_entries",
    "bgp_update_group_recovery_bytes",
    "bgp_update_group_recovery_peak_bytes",
)
SCALARS = (
    "memory.current",
    "memory.peak",
    "memory.swap.max",
    "memory.swap.current",
    "memory.swap.peak",
)
FILES = (*SCALARS, "memory.max", "memory.stat", "memory.events")
VARIANT = """    TestQueryOutboundHealth {
        /// Response channel: dirty peers, forced peers, group-dirty members,
        /// group tombstones, regroup baselines, and carried extra-withdraw
        /// residue, respectively.
        reply: oneshot::Sender<(usize, usize, usize, usize, usize, usize)>,
    },"""
HANDLER = """            RibUpdate::TestQueryOutboundHealth { reply } => {
                let group_dirty = self
                    .group_ribs
                    .values()
                    .map(|group| group.dirty_members.len())
                    .sum();
                let group_tombstones = self
                    .group_ribs
                    .values()
                    .map(|group| group.tombstones.len() + group.vpn_tombstones.len())
                    .sum();
                let _ = reply.send((
                    self.dirty_peers.len(),
                    self.force_outbound_peers.len(),
                    group_dirty,
                    group_tombstones,
                    self.pending_regroup_baseline.len(),
                    self.pending_extra_withdraws.len(),
                ));
            }"""

RIB_UPDATE_DECLARATION = (
    "/// Messages sent from peer sessions to the RIB manager.\npub enum RibUpdate {"
)
BENCH_ACKNOWLEDGEMENT = """// The actor input is borrowed across awaits, so its owned bench receiver needs Sync.
#[cfg(feature = "bench-internals")]
type BenchCreditAcknowledgement = std::sync::Mutex<std::sync::mpsc::Receiver<Result<(), String>>>;"""

BENCH_VARIANT = """    /// Benchmark-only transaction: grant one owned receiver credit, then run
    /// the ordinary VPN receipt handler without an intervening retry timer.
    #[cfg(feature = "bench-internals")]
    BenchVpnAdmissionWithCredit {
        /// Each receiver acknowledges exactly one harmless queue filler drain.
        grants: Vec<(oneshot::Sender<()>, BenchCreditAcknowledgement)>,
        /// Must be an ordinary `VpnRoutesReceived` input, never a nested transaction.
        update: Box<RibUpdate>,
        /// Reply after the ordinary handler has observed queue admission.
        reply: oneshot::Sender<Result<(), RibCommandError>>,
    },"""
BENCH_HANDLER = """            #[cfg(feature = "bench-internals")]
            RibUpdate::BenchVpnAdmissionWithCredit {
                grants,
                update,
                reply,
            } => {
                let result = (|| {
                    if !matches!(&*update, RibUpdate::VpnRoutesReceived { .. }) {
                        return Err(crate::update::RibCommandError::internal(
                            "benchmark credit requires a VPN receipt",
                        ));
                    }
                    for (grant, acknowledged) in grants {
                        grant.send(()).map_err(|()| {
                            crate::update::RibCommandError::internal("benchmark receiver closed")
                        })?;
                        // Benchmark consumers run on a separate runtime. This bounded
                        // one-shot wait prevents a retry timer stealing the granted credit.
                        acknowledged
                            .lock()
                            .map_err(|error| {
                                crate::update::RibCommandError::internal(error.to_string())
                            })?
                            .recv_timeout(std::time::Duration::from_secs(30))
                            .map_err(|error| {
                                crate::update::RibCommandError::internal(error.to_string())
                            })?
                            .map_err(crate::update::RibCommandError::internal)?;
                    }
                    self.handle_update(*update);
                    Ok(())
                })();
                let _ = reply.send(result);
            }"""


class InvalidReceipt(ValueError):
    """An input is insufficient to qualify the fixed memory receipt."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise InvalidReceipt(message)


def uint(value: object, name: str) -> int:
    require(
        isinstance(value, int) and not isinstance(value, bool) and value >= 0,
        f"missing or invalid {name}",
    )
    return value


def read_object(path: Path) -> dict:
    value = json.loads(path.read_text(encoding="utf-8"))
    require(isinstance(value, dict), f"{path.name} is not a JSON object")
    return value


def is_sha(value: object, length: int = 40) -> bool:
    return isinstance(value, str) and re.fullmatch(f"[0-9a-f]{{{length}}}", value) is not None


def write_json(path: Path, value: object) -> None:
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def retirement_control(source: str) -> str:
    begin = "            stage.retire_with(&mut |force| {\n"
    end = "            drop(stage);\n"
    require(source.count(begin) == source.count(end) == 1, "VPN retirement control anchor drift")
    start, stop = source.index(begin), source.index(end)
    require(start < stop and source[start:stop].count("stage.retire_with(") == 1,
            "VPN retirement control does not replace exactly one stage retirement")
    return source[:start] + source[stop:]


def instrument_observer(tree: Path) -> None:
    """Freeze two observer gates and one feature-only atomic credit transaction."""
    changes = []
    for name, anchor, indent in (
        ("crates/rib/src/update.rs", VARIANT, "    "),
        ("crates/rib/src/manager/mod.rs", HANDLER, "            "),
    ):
        path = tree / name
        text = path.read_text(encoding="utf-8")
        require(text.count(anchor) == 1, f"unexpected observer body in {name}")
        old = indent + "#[cfg(test)]\n" + anchor
        new = indent + '#[cfg(any(test, feature = "bench-internals"))]\n' + anchor
        require(text.count(old) + text.count(new) == 1, f"unexpected observer gate in {name}")
        text = text.replace(old, new)
        if name.endswith("update.rs"):
            require(text.count(RIB_UPDATE_DECLARATION) == 1, "unexpected RibUpdate declaration")
            installed = "BenchVpnAdmissionWithCredit" in text
            has_alias = "type BenchCreditAcknowledgement" in text
            require(
                installed == has_alias
                and (not has_alias or text.count(BENCH_ACKNOWLEDGEMENT) == 1),
                "unexpected credit acknowledgement alias",
            )
            if not installed:
                text = text.replace(
                    RIB_UPDATE_DECLARATION, BENCH_ACKNOWLEDGEMENT + "\n\n" + RIB_UPDATE_DECLARATION
                )
        seam = BENCH_VARIANT if name.endswith("update.rs") else BENCH_HANDLER
        if "BenchVpnAdmissionWithCredit" in text:
            require(text.count(seam) == 1, f"unexpected credit transaction body in {name}")
        else:
            text = text.replace(anchor, anchor + "\n" + seam)
        changes.append((path, text))
    # Validate both before changing either file.
    for path, text in changes:
        path.write_text(text, encoding="utf-8")


REEVALUATE_VARIANT = "    ReevaluatePeerExportPolicies {\n"
HARNESS_SWAPS = "                swaps: None,\n"
HARNESS_MEMBER_FULL_PASS = "                    .with_member_full_pass()\n"
MEMBER_FULL_PASS_BUILDER = "pub fn with_member_full_pass("


PEER_ID_EXPORTS = (
    "pub use peer_id::PeerId;",
    "pub use peer_id::{PeerEndpoint, PeerId};",
    "pub use peer_id::{PeerEndpoint, PeerId, PeerScope};",
)
# Keep literals opaque so their braces and semicolons cannot start a root item.
RUST_TOKEN = re.compile(
    r'//[^\n]*|/\*|(?:br|cr|r)(?P<fence>#*)".*?"(?P=fence)|"(?:\\.|[^"\\])*"'
    r"|'(?:\\(?:u\{[\w]+\}|x[\da-fA-F]{2}|.)|[^'\\\n])'|\w+|\S",
    re.DOTALL,
)
BLOCK_COMMENT_DELIMITER = re.compile(r"/\*|\*/")
DOC_OR_LINT_ATTRIBUTE = re.compile(r"#\s*\[\s*(?:doc|allow|warn|deny|forbid|expect)\s*(?=[(=\]])")
# Outbound envelopes that carry a group's shared withdrawals beside their own.
SHARED_WITHDRAW_FIELD = "    pub shared_withdraw: "
HARNESS_SHARED_WITHDRAW_ROWS = (
    "        for (prefix, path_id) in update\n"
    "            .shared_withdraw\n"
    "            .iter()\n"
    "            .copied()\n"
    "            .chain(update.withdraw)\n"
    "        {\n"
)
CONTROL_WITHDRAW_ROWS = "        for (prefix, path_id) in update.withdraw {\n"
HARNESS_SHARED_WITHDRAW_EMPTY = "            && update.shared_withdraw.is_empty()\n"
HARNESS_DRAINED_WITHDRAWALS = "update.unicast_withdrawals().count()"
CONTROL_DRAINED_WITHDRAWALS = "update.withdraw.len()"
SUPERSEDES_FIELD = "        supersedes: Option<"
HARNESS_PATH_STATUS = "status: rustbgpd_rib::route::PathStatus::default(),"
HARNESS_SUPERSEDES = re.compile(r"^[ \t]*supersedes: None,\n", re.M)
SOLE_NEIGHBOR_FIELD = "        sole_neighbor: bool,\n"
HARNESS_SOLE_NEIGHBOR = re.compile(r"^[ \t]*sole_neighbor: false,\n", re.M)
ADD_PATH_SEND_MAX_FIELD = "        add_path_send_max: u32,\n"
HARNESS_ADD_PATH_FAMILIES = re.compile(
    r"^(?P<indent>[ \t]*)add_path_send_families: Vec::new\(\),\n", re.M
)
PEER_ID_IMPORT = re.compile(r"^[ \t]*use rustbgpd_rib::PeerId;\n", re.M)
PEER_ID_FROM_ADDR = "PeerId::from_addr("
PEER_ID_ADDR = "peer.addr()"


def exports_peer_id(lib: str) -> bool:
    """Accept an unconditional root export, or a control predating the peer_id module."""
    if "PeerId" not in lib and "peer_id" not in lib:
        return False
    index = depth = 0
    item_start = True
    attribute = None
    previous = ""
    while token := RUST_TOKEN.search(lib, index):
        value = token[0]
        index = token.end()
        if value.startswith("//"):
            continue
        if value == "/*":
            nesting = 1
            for delimiter in BLOCK_COMMENT_DELIMITER.finditer(lib, index):
                nesting += 1 if delimiter[0] == "/*" else -1
                if nesting == 0:
                    index = delimiter.end()
                    break
            else:
                raise InvalidReceipt("unterminated block comment in RIB crate root")
            continue
        if item_start and value == "pub" and lib.startswith(PEER_ID_EXPORTS, token.start()):
            return True
        if item_start and value == "#" and DOC_OR_LINT_ATTRIBUTE.match(lib, token.start()):
            attribute = "outer"
        elif depth == 0 and previous == "#" and value == "!":
            attribute = "inner"
        if attribute == "inner" and depth == 1 and value in ("cfg", "cfg_attr"):
            break
        if value in ("{", "[", "("):
            depth += 1
        elif value in ("}", "]", ")"):
            depth -= 1
            require(depth >= 0, "unmatched delimiter in RIB crate root")
        item_start = depth == 0 and value in (";", "}")
        if attribute and depth == 0 and value == "]":
            item_start = True
            attribute = None
        previous = value
    raise InvalidReceipt("unexpected PeerId export in the control")


def unwrap_peer_ids(text: str) -> str:
    """Rewrite one harness source for a control whose RIB keys peers by address.

    Before `PeerId`, the RIB took and returned the bare address, so
    `PeerId::from_addr(x)` is `x` and `peer.addr()` is `peer`. Anything else
    naming `PeerId` or calling `.addr()` has no one-to-one mapping and refuses.
    """
    text = PEER_ID_IMPORT.sub("", text)
    out = []
    rest = text
    while (start := rest.find(PEER_ID_FROM_ADDR)) >= 0:
        out.append(rest[:start])
        depth = 1
        index = start + len(PEER_ID_FROM_ADDR)
        while depth:
            require(index < len(rest), "unbalanced PeerId::from_addr in the harness")
            depth += {"(": 1, ")": -1}.get(rest[index], 0)
            index += 1
        out.append(rest[start + len(PEER_ID_FROM_ADDR):index - 1])
        rest = rest[index:]
    text = "".join(out) + rest
    text = text.replace(PEER_ID_ADDR, "peer")
    require("PeerId" not in text, "a historical control cannot map this PeerId use")
    require(".addr()" not in text, "a historical control cannot map this PeerId::addr use")
    return text


def derive_control_api(tree: Path) -> None:
    """Fit the shared harness to a control's RIB request API.

    A control whose RibUpdate predates dataset swaps drops `swaps: None`:
    `None` selects full re-evaluation, which is all such a control can do. A
    control without the per-member full-pass hook drops the hook: the
    per-member resync is the only full pass it has. A control whose RIB
    predates `PeerId` keys peers by address, so the harness's
    `PeerId::from_addr`/`addr` conversions become identities there. Every role
    therefore still runs the same operation. A control whose outbound
    envelope predates shared group withdrawals carries every withdrawal in
    its own vector, so the harness reads only that vector there. A control
    whose `PeerUp` predates the superseded-session field drops
    `supersedes: None`: `None` is the collision handling, the only one such a
    control has. A control whose `PeerUp` predates the sole-neighbor field
    drops `sole_neighbor: false`, the only behavior it has. A control whose
    `PeerUp` still carries the scalar
    `add_path_send_max` field gets `add_path_send_max: 0`: the harness
    negotiates no Add-Path families there. A control whose routes predate
    `PathStatus` gets `is_llgr_stale: false`, the same default state.
    """
    update = (tree / "crates/rib/src/update.rs").read_text(encoding="utf-8")
    require(update.count(REEVALUATE_VARIANT) == 1, "unexpected export re-evaluation request")
    start = update.index(REEVALUATE_VARIANT)
    variant = update[start:update.index("\n    },\n", start)]
    manager = (tree / "crates/rib/src/manager/mod.rs").read_text(encoding="utf-8")
    harness = tree / "bench/scale/rrharness/src/recovery_memory.rs"
    text = harness.read_text(encoding="utf-8")
    require(text.count("with_member_full_pass") == text.count(HARNESS_MEMBER_FULL_PASS) == 1,
            "unexpected per-member full-pass hook in the harness")
    if MEMBER_FULL_PASS_BUILDER not in manager:
        text = text.replace(HARNESS_MEMBER_FULL_PASS, "")
    if "        swaps: " not in variant:
        require(text.count("swaps:") == text.count(HARNESS_SWAPS),
                "a historical control cannot drop non-default dataset swaps")
        text = text.replace(HARNESS_SWAPS, "")
    entrypoint = tree / "bench/scale/rrharness/src/main.rs"
    main = entrypoint.read_text(encoding="utf-8")
    if SHARED_WITHDRAW_FIELD not in update:
        require(text.count("shared_withdraw") == text.count(HARNESS_SHARED_WITHDRAW_ROWS)
                + text.count(HARNESS_SHARED_WITHDRAW_EMPTY)
                and "unicast_withdrawals" not in text
                and main.count("unicast_withdrawals") == main.count(HARNESS_DRAINED_WITHDRAWALS)
                and "shared_withdraw" not in main,
                "unexpected shared withdrawal use in the harness")
        text = (text.replace(HARNESS_SHARED_WITHDRAW_ROWS, CONTROL_WITHDRAW_ROWS)
                .replace(HARNESS_SHARED_WITHDRAW_EMPTY, ""))
        main = main.replace(HARNESS_DRAINED_WITHDRAWALS, CONTROL_DRAINED_WITHDRAWALS)
    if SUPERSEDES_FIELD not in update:
        require(all(source.count("supersedes") == len(HARNESS_SUPERSEDES.findall(source))
                    for source in (text, main)),
                "a historical control cannot name a superseded session")
        text, main = HARNESS_SUPERSEDES.sub("", text), HARNESS_SUPERSEDES.sub("", main)
    if SOLE_NEIGHBOR_FIELD not in update:
        require(all(source.count("sole_neighbor") == len(HARNESS_SOLE_NEIGHBOR.findall(source))
                    for source in (text, main)),
                "a historical control cannot name a sole neighbor")
        text, main = HARNESS_SOLE_NEIGHBOR.sub("", text), HARNESS_SOLE_NEIGHBOR.sub("", main)
    if ADD_PATH_SEND_MAX_FIELD in update:
        def add_scalar_limit(source: str) -> str:
            require("add_path_send_max" not in source,
                    "a historical control cannot name a per-family Add-Path limit")
            anchors = HARNESS_ADD_PATH_FAMILIES.findall(source)
            require(source.count("RibUpdate::PeerUp {") == len(anchors) > 0,
                    "a historical control cannot set a missing Add-Path limit anchor")
            return HARNESS_ADD_PATH_FAMILIES.sub(
                lambda match: (match.group(0)
                               + match.group("indent") + "add_path_send_max: 0,\n"),
                source,
            )
        text, main = add_scalar_limit(text), add_scalar_limit(main)
    route = tree / "crates/rib/src/route.rs"
    if not route.is_file() or "pub struct PathStatus" not in route.read_text(encoding="utf-8"):
        text, main = (source.replace(HARNESS_PATH_STATUS, "is_llgr_stale: false,")
                      for source in (text, main))
        require("PathStatus" not in text + main,
                "a historical control cannot set a path status")
    changes = [(harness, text), (entrypoint, main)]
    lib = (tree / "crates/rib/src/lib.rs").read_text(encoding="utf-8")
    if not exports_peer_id(lib):
        changes = [(path, unwrap_peer_ids(source)) for path, source in changes]
    # Validate every file before changing any.
    for path, source in changes:
        path.write_text(source, encoding="utf-8")


def key_values(text: str, name: str) -> dict[str, int]:
    result = {}
    for line in text.splitlines():
        words = line.split()
        require(
            len(words) == 2 and words[1].isdigit() and words[0] not in result, f"malformed {name}"
        )
        result[words[0]] = int(words[1])
    return result


def scope_values(path: Path) -> dict[str, int]:
    values = {}
    for name in SCALARS:
        text = (path / name).read_text(encoding="utf-8").strip()
        require(text.isdigit(), f"missing numeric cgroup capability {name}")
        values[name] = int(text)
    # memory.max may be unbounded; retain it but do not confuse it with swap.max.
    limit = (path / "memory.max").read_text(encoding="utf-8").strip()
    require(limit == "max" or (limit.isdigit() and int(limit) > 0), "invalid memory.max")
    require(values["memory.swap.max"] == 0, "missing swap fence")
    require(
        values["memory.swap.current"] == values["memory.swap.peak"] == 0,
        "actual swap invalidates the receipt",
    )
    require(values["memory.peak"] >= values["memory.current"], "invalid memory.peak")
    for name, keys in (
        ("memory.stat", ("anon", "file", "file_mapped")),
        ("memory.events", ("oom", "oom_kill", "oom_group_kill")),
    ):
        parsed = key_values((path / name).read_text(encoding="utf-8"), name)
        for key in keys:
            require(key in parsed, f"missing {name} {key}")
            require(name != "memory.events" or parsed[key] == 0, "OOM invalidates the receipt")
            values[f"{name}.{key}"] = parsed[key]
    return values


def snapshot_scope(path: Path, output: Path) -> dict[str, int]:
    output.mkdir(parents=True, exist_ok=False)
    # Keep every raw file even when capability/OOM validation fails.
    for name in FILES:
        source = path / name
        if source.is_file():
            shutil.copyfile(source, output / name)
    values = scope_values(path)
    write_json(output / "values.json", values)
    return values


def proc_identity(pid: int, *, executable_digest: bool = False) -> dict[str, object]:
    stat = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
    fields = stat.rsplit(")", 1)[1].split()
    identity = {
        "pid": pid,
        "parent_pid": int(fields[1]),
        "start_ticks": int(fields[19]),
        "cgroup": Path(f"/proc/{pid}/cgroup").read_text(encoding="utf-8"),
        "executable": os.readlink(f"/proc/{pid}/exe"),
    }
    if executable_digest:
        # Ties each leg to the binary it actually executed. Streamed so the
        # checker does not charge a whole executable to the measured scope.
        with open(f"/proc/{pid}/exe", "rb") as executable:
            identity["exe_sha256"] = hashlib.file_digest(executable, "sha256").hexdigest()
    return identity


def check_ownership(sample: dict, expected: dict[int, dict], cgroup: str) -> None:
    """Compare raw membership against frozen process/start identities."""
    members = sample["members"]
    require(
        [int(line) for line in sample["cgroup_procs_raw"].splitlines()] == members,
        "scope membership raw evidence differs",
    )
    require(set(members) == set(expected), "foreign or missing scoped process")
    require(len(members) == len(set(members)), "duplicate scope process identity")
    actual = {row["pid"]: row for row in sample["processes"]}
    require(
        set(actual) == set(expected) and len(sample["processes"]) == len(expected),
        "incomplete scope process identities",
    )
    for pid, prior in expected.items():
        row = actual[pid]
        require(
            row["start_ticks"] == prior["start_ticks"]
            and row["executable"] == prior["executable"]
            and row["cgroup"].strip() == "0::" + cgroup.removeprefix("/sys/fs/cgroup"),
            "scoped process identity or membership changed",
        )
    require(
        all(
            not row["procs"].strip() and not row["threads"].strip() for row in sample["descendants"]
        ),
        "populated descendant cgroup",
    )


def require_workload_exit(workload: subprocess.Popen) -> None:
    """Distinguish a disappearing exited child from a live child leaving its scope."""
    if workload.poll() is None:
        try:
            status = workload.wait(timeout=0.25)
        except subprocess.TimeoutExpired as error:
            raise InvalidReceipt("missing scoped workload did not exit") from error
        require(isinstance(status, int), "missing scoped workload lacks terminal status")


def capture_ownership(
    cgroup: Path,
    output: Path,
    expected: dict[int, dict],
    phase: str,
    workload: subprocess.Popen | None = None,
    previous: dict | None = None,
) -> dict:
    sample = {
        "phase": phase,
        "cgroup_procs_raw": "",
        "members": [],
        "processes": [],
        "descendants": [],
    }

    def read_membership() -> list[int]:
        raw = (cgroup / "cgroup.procs").read_text(encoding="utf-8")
        members = [int(line) for line in raw.splitlines()]
        sample.update({"cgroup_procs_raw": raw, "members": members, "descendants": []})
        for path in sorted(cgroup.rglob("cgroup.procs")):
            if path.parent == cgroup:
                continue
            sample["descendants"].append(
                {
                    "path": str(path.parent.relative_to(cgroup)),
                    "procs": path.read_text(encoding="utf-8"),
                    "threads": path.with_name("cgroup.threads").read_text(encoding="utf-8"),
                }
            )
        required = set(expected)
        if workload is not None:
            required.discard(workload.pid)
        require(required <= set(members) <= set(expected), "foreign or missing scoped process")
        require(
            all(
                not row["procs"].strip() and not row["threads"].strip()
                for row in sample["descendants"]
            ),
            "populated descendant cgroup",
        )
        return members

    try:
        members = read_membership()
        if workload is not None and workload.pid not in members:
            require_workload_exit(workload)
            expected = {pid: row for pid, row in expected.items() if pid != workload.pid}
            sample["phase"] = "after"
            members = read_membership()
        try:
            sample["processes"] = [proc_identity(pid) for pid in members]
        except FileNotFoundError:
            # The one owned child may exit between membership and its stat read.
            if workload is None:
                raise
            require_workload_exit(workload)
            expected = {pid: row for pid, row in expected.items() if pid != workload.pid}
            sample["phase"] = "after"
            members = read_membership()
            sample["processes"] = [proc_identity(pid) for pid in members]
        check_ownership(sample, expected, str(cgroup))
    finally:

        def stable_view(row: dict) -> dict:
            return {
                "phase": row["phase"],
                "members": sorted(row["members"]),
                "processes": sorted(row["processes"], key=lambda process: process["pid"]),
                "descendants": row["descendants"],
            }

        # Validate every poll, retaining raw changes instead of charging an
        # ownership log whose page-cache growth depends on operation duration.
        if previous is None or stable_view(sample) != stable_view(previous):
            with (output / "ownership.jsonl").open("a", encoding="utf-8") as log:
                log.write(json.dumps(sample, sort_keys=True) + "\n")
    return sample


def run_scope(
    binary: Path,
    output: Path,
    cell: str,
    cgroup: Path,
    profile: str,
    clients: int,
    scan: bool = False,
    shuffled_old: bool = False,
    retirement: bool = False,
) -> None:
    """Run inside the already fenced scope; capture before its owner exits."""
    output.mkdir(parents=True, exist_ok=True)
    checker = proc_identity(os.getpid())
    launcher = proc_identity(os.getppid())
    require(
        launcher["executable"] == str(Path(shutil.which("bash")).resolve()),
        "scoped launcher is not Bash",
    )
    require(
        checker["executable"] == str(Path(sys.executable).resolve()), "scope checker is not Python"
    )
    write_json(output / "scope-process.json", checker)
    write_json(output / "launcher-process.json", launcher)
    owned = {checker["pid"]: checker, launcher["pid"]: launcher}
    (output / "cgroup-path.txt").write_text(str(cgroup) + "\n", encoding="utf-8")
    snapshot_scope(cgroup, output / "before")
    capture_ownership(cgroup, output, owned, "before")
    require(not (scan and retirement), "conflicting component receipt modes")
    if retirement:
        require(not shuffled_old and cell in RETIREMENT_CELLS
                and clients == (1 if cell in RETIREMENT_CELLS[:2] else 2)
                and profile in ("full-uc", "full-vpn"), "invalid retirement cell")
        require((cgroup / "memory.max").read_text().strip() == str(RETIREMENT_LIMIT),
                "retirement cgroup memory limit differs")
        command = [str(binary), "recovery-retirement", cell, profile]
    elif scan:
        require(profile in SCAN_PROFILES and cell == "capture-scan", "invalid scan profile")
        command = [str(binary), "recovery-scan", profile]
        if shuffled_old:
            command.append("--shuffled-old")
    else:
        require(not shuffled_old, "shuffled OLD is only valid for component scans")
        require(profile in PROFILES and clients > 0, "invalid workload profile")
        command = [str(binary), "recovery-memory", cell, str(clients), profile]
    write_json(output / "command.json", command)
    env = dict(os.environ, RRHARNESS_RECOVERY_CGROUP=str(cgroup))
    status = {"exit": None, "timeout": False, "cgroup_valid": False, "ownership_valid": False}
    startup = {"stdin": subprocess.PIPE} if retirement else {}
    try:
        with (output / "harness.log").open("w", encoding="utf-8") as log:
            with subprocess.Popen(command, env=env, stdout=log, stderr=subprocess.STDOUT, **startup) as child:
                try:
                    workload = proc_identity(child.pid, executable_digest=True)
                    write_json(output / "binary-process.json", workload)
                    require(
                        workload["parent_pid"] == checker["pid"], "workload has a foreign parent"
                    )
                    active = owned.copy()
                    active[child.pid] = workload
                    deadline = time.monotonic() + 1830
                    previous = capture_ownership(cgroup, output, active, "active", child)
                    if retirement:
                        require(previous["phase"] == "active", "missing active retirement startup ownership")
                        require(child.stdin is not None, "missing retirement ownership acknowledgment pipe")
                        require(child.stdin.write(b"1") == 1, "incomplete retirement ownership acknowledgment")
                        child.stdin.flush()
                        child.stdin.close()
                    while True:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            raise subprocess.TimeoutExpired(command, 1830)
                        try:
                            status["exit"] = child.wait(timeout=min(0.25, remaining))
                            break
                        except subprocess.TimeoutExpired:
                            previous = capture_ownership(
                                cgroup, output, active, "active", child, previous
                            )
                    capture_ownership(cgroup, output, owned, "after")
                    status["ownership_valid"] = True
                except subprocess.TimeoutExpired:
                    status["timeout"] = True
                    child.terminate()
                    try:
                        child.wait(timeout=30)
                    except subprocess.TimeoutExpired:
                        child.kill()
                        child.wait()
                    status["exit"] = child.returncode
                except BaseException:
                    # Identity capture must not leave a started cell running.
                    if child.poll() is None:
                        child.kill()
                    child.wait()
                    raise
    finally:
        try:
            snapshot_scope(cgroup, output / "after")
            status["cgroup_valid"] = True
        finally:
            write_json(output / "status.json", status)
    require(status["exit"] == 0 and not status["timeout"], "harness did not complete")


def validate_log(
    path: Path, role: str, cell: str, clients: int = 256, profile: str = "ipv4-100k"
) -> dict[str, object]:
    samples, completed, identities, unsynchronized = [], [], [], []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.startswith("recovery_sample "):
            samples.append(json.loads(line.removeprefix("recovery_sample ")))
        elif line.startswith("recovery_complete "):
            completed.append(json.loads(line.removeprefix("recovery_complete ")))
        elif line.startswith("recovery_identity "):
            identities.append(json.loads(line.removeprefix("recovery_identity ")))
        elif line.startswith("recovery_unsynchronized "):
            require(len(samples) == 1 and not completed, "unsynchronized pass outside retained preparation")
            unsynchronized.append(json.loads(line.removeprefix("recovery_unsynchronized ")))
    require(
        [row.get("phase") for row in samples] == list(PHASES),
        "missing, duplicate or unordered phase barriers",
    )
    require(len(completed) == 1, "missing completion barrier")
    require(len(identities) == 1, "missing workload identity")
    identity = identities[0]
    require(
        uint(identity.get("pid"), "workload PID") > 0
        and uint(identity.get("start_ticks"), "workload start time") > 0,
        "invalid workload identity",
    )
    require(
        isinstance(identity.get("cgroup"), str)
        and identity["cgroup"].startswith("/sys/fs/cgroup/")
        and identity["cgroup"].endswith(".scope"),
        "workload is not in a scope",
    )
    require(
        is_sha(identity.get("source_sha")),
        "missing compiled source identity",
    )
    require(profile in PROFILES and cell in CELLS and clients > 0, "unknown receipt shape")
    seed, additions = PROFILES[profile]
    additions = additions if cell == "widen" else (0, 0, 0, 0)
    pulse_family = next(f for f, n in enumerate(seed) if n)
    if cell == "unsynchronized-dirty":
        additions = tuple(clients if f == pulse_family else 0 for f in range(4))
        require(len(unsynchronized) == clients, "missing unsynchronized dirty pass barriers")
        for index, progress in enumerate(unsynchronized):
            paused = index + 1
            for name in ("pass", "clients", "dirty_peers", "group_dirty_members"):
                uint(progress.get(name), name)
            require(
                progress.get("pass") == index
                and progress.get("clients") == clients
                and progress.get("profile") == profile
                and progress.get("dirty_peers") == progress.get("group_dirty_members") == paused,
                "missing actual progressive dirty overlap",
            )
            for field, expected in (
                ("paused_families", tuple(paused * seed[f] + (paused * (paused - 1) // 2 if f == pulse_family else 0) for f in range(4))),
                ("active_families", tuple((clients - paused) * (seed[f] + (paused if f == pulse_family else 0)) for f in range(4))),
            ):
                values = progress.get(field)
                require(isinstance(values, dict) and set(values) == set(FAMILIES), "missing unsynchronized family inventory")
                for name, value in values.items():
                    uint(value, name)
                require(values == dict(zip(FAMILIES, expected)), "wrong unsynchronized actual receiver inventory")
    else:
        require(not unsynchronized, "unexpected unsynchronized pass barriers")
    require(cell != "widen" or sum(additions) > 0, "profile cannot widen")
    limits = tuple(a + b for a, b in zip(seed, additions))
    gauges_absent = role == "baseline"
    require(
        identity["source_sha"] == (BASELINE if role == "baseline" else INTERMEDIATE)
        if role in ("baseline", "intermediate")
        else identity["source_sha"] not in (BASELINE, INTERMEDIATE),
        "wrong role source identity",
    )
    previous_peak = 0
    for row in samples:
        require(
            row.get("schema") == "rustbgpd.recovery-memory.v2" and row.get("cell") == cell,
            "wrong sample schema or cell",
        )
        require(
            row.get("clients") == clients
            and row.get("profile") == profile
            and row.get("seed") == dict(zip(FAMILIES, seed))
            and row.get("additions") == dict(zip(FAMILIES, additions)),
            "wrong receipt shape",
        )
        require(row.get("receiver_queue_capacity") == 8, "wrong receiver queue capacity")
        require(
            row.get("receiver_bitmap_bytes") == clients * sum((n + 63) // 64 * 8 for n in limits),
            "unexpected receiver storage",
        )
        phase = row["phase"]
        families = row.get("families")
        require(
            isinstance(families, dict) and set(families) == set(FAMILIES),
            "missing exact family inventory",
        )
        for f, name in enumerate(FAMILIES):
            actual = families[name]
            present = uint(actual.get("present"), "family present")
            announces = uint(actual.get("announces"), "family announces")
            withdrawals = uint(actual.get("withdrawals"), "family withdrawals")
            target = (
                0
                if phase == "settled" and cell == "peer-down"
                else clients * (limits[f] if phase == "settled" else seed[f])
            )
            if cell == "unsynchronized-dirty" and phase in ("retained", "operation_end") and f == pulse_family:
                target += clients * (clients - 1) // 2
            require(present == target, "nonconverged exact family receiver inventory")
            require(
                withdrawals
                == (clients * seed[f] if phase == "settled" and cell == "peer-down" else 0),
                "withdrawal inventory mismatch or unchanged-policy flap",
            )
            require(
                announces >= max(target, clients * seed[f]),
                "population did not deliver all family routes",
            )
            if limits[f] == 0:
                require(announces == 0, "unexpected family announcement")
        for scalar, field in (
            ("folded_routes", "present"),
            ("announces", "announces"),
            ("withdrawals", "withdrawals"),
        ):
            require(
                uint(row.get(scalar), scalar) == sum(families[name][field] for name in FAMILIES),
                "nonconverged aggregate/family inventory mismatch",
            )
        dirty = clients if phase in ("retained", "operation_end") else 0
        require(
            row.get("dirty_peers") == row.get("group_dirty_members") == dirty,
            "missing actual simultaneous dirty overlap",
        )
        metrics = row.get("metrics")
        require(isinstance(metrics, dict), "missing metrics")
        for name, value in metrics.items():
            uint(value, name)
        causes = row.get("fallback_causes")
        require(
            isinstance(causes, dict)
            and set(causes)
            == {"peer_limit", "daemon_limit", "allocation_failure", "missing_proof"},
            "missing fixed fallback causes",
        )
        require(
            sum(uint(value, name) for name, value in causes.items())
            == metrics.get("bgp_update_group_recovery_fallback_total", 0),
            "fallback causes do not match the scalar total",
        )
        require(
            metrics.get("bgp_evpn_recovery_provenance_exhausted_total", 0) == 0,
            "unexpected EVPN recovery activation in the plain RR cell",
        )
        if gauges_absent:
            require(
                not any(name in metrics for name in GAUGES),
                "baseline unexpectedly includes candidate gauges",
            )
        else:
            for name in GAUGES:
                uint(metrics.get(name), name)
            if phase in ("population_ready", "settled"):
                require(metrics[GAUGES[0]] == 0, "recovery keys remain in a healthy phase")
            if phase == "settled":
                require(
                    metrics[GAUGES[1]] == samples[0]["metrics"][GAUGES[1]],
                    "settled recovery charge did not restore the initial empty-proof charge",
                )
        if role == "candidate":
            require(sum(causes.values()) == 0, "candidate budget/proof fallback disqualifies shape")
            if phase in ("retained", "operation_end"):
                require(
                    metrics[GAUGES[0]] == (
                        clients * sum(seed) + clients * (clients - 1) // 2
                        if cell == "unsynchronized-dirty" else clients * sum(limits)
                    ),
                    "candidate lacks complete admitted recovery proofs",
                )
        elif (
            role == "intermediate"
            and profile in ("full-uc", "full-vpn", "mixed-widen")
            and phase in ("retained", "operation_end")
        ):
            require(
                sum(causes.values()) > 0, "intermediate full-table refusal control did not refuse"
            )
        require("bgp_update_group_residue_entries" in metrics, "missing ordinary residue gauge")
        if phase == "settled":
            require(
                metrics["bgp_update_group_residue_entries"] == 0,
                "ordinary residue remains after settlement",
            )
        cg = row.get("cgroup")
        require(isinstance(cg, dict), "missing cgroup accounting")
        for name in (
            "memory.current",
            "memory.peak",
            "memory.swap.max",
            "memory.swap.current",
            "memory.swap.peak",
            "memory.stat.anon",
            "memory.stat.file",
            "memory.stat.file_mapped",
            "memory.events.oom",
            "memory.events.oom_kill",
            "memory.events.oom_group_kill",
        ):
            uint(cg.get(name), name)
        require(cg["memory.peak"] >= cg["memory.current"], "invalid phase peak")
        require(cg["memory.peak"] >= previous_peak, "decreasing phase memory peak")
        previous_peak = cg["memory.peak"]
        require(
            cg["memory.swap.current"] == cg["memory.swap.peak"] == 0,
            "phase swap invalidates the receipt",
        )
        require(cg["memory.swap.max"] == 0, "phase swap fence missing")
        require(
            all(cg[f"memory.events.{key}"] == 0 for key in ("oom", "oom_kill", "oom_group_kill")),
            "phase OOM invalidates the receipt",
        )
    terminal = (0, 0, 0, 0) if cell == "peer-down" else limits
    require(
        completed[0]
        == {
            "cell": cell,
            "profile": profile,
            "expected_families_per_receiver": dict(zip(FAMILIES, terminal)),
            "actual_receivers": clients,
        },
        "wrong terminal completion",
    )
    return {
        "cell": cell,
        "role": role,
        "profile": profile,
        "recovery_gauges": "absent-baseline" if gauges_absent else "required-present",
        "evpn_reset_counter": "present-inactive-zero"
        if "bgp_evpn_recovery_provenance_exhausted_total" in samples[0]["metrics"]
        else "absent",
        "workload_identity": identity,
        "unsynchronized_passes": len(unsynchronized),
        "samples": samples,
    }


def check_peak_coverage(before: dict, samples: list[dict], after: dict) -> None:
    # This runs even when a historical control failed its route/proof contract.
    # A failed route assertion never licenses invalid phase memory accounting.
    previous = before["memory.peak"]
    for row in samples:
        cg = row.get("cgroup")
        require(isinstance(cg, dict), "missing phase cgroup accounting")
        for name in (
            *SCALARS,
            "memory.events.oom",
            "memory.events.oom_kill",
            "memory.events.oom_group_kill",
        ):
            uint(cg.get(name), name)
        require(
            cg["memory.peak"] >= cg["memory.current"] and cg["memory.peak"] >= previous,
            "decreasing phase memory peak",
        )
        previous = cg["memory.peak"]
        require(
            cg["memory.swap.max"] == cg["memory.swap.current"] == cg["memory.swap.peak"] == 0,
            "phase swap invalidates the receipt",
        )
        require(
            all(cg[f"memory.events.{key}"] == 0 for key in ("oom", "oom_kill", "oom_group_kill")),
            "phase OOM invalidates the receipt",
        )
    require(
        after["memory.peak"]
        >= max([before["memory.peak"], *(row["cgroup"]["memory.peak"] for row in samples)]),
        "scope peak lost a before/phase high-water mark",
    )


def validate_ownership_log(directory: Path, cgroup: str, workload: dict) -> None:
    checker = read_object(directory / "scope-process.json")
    launcher = read_object(directory / "launcher-process.json")
    require(
        checker["parent_pid"] == launcher["pid"] and workload["parent_pid"] == checker["pid"],
        "foreign scoped parent chain",
    )
    require(
        len({launcher["pid"], checker["pid"], workload["pid"]}) == 3, "reused process role identity"
    )
    for row in (launcher, checker, workload):
        require(uint(row["start_ticks"], "process start time") > 0, "invalid scoped start identity")
    require(Path(launcher["executable"]).name == "bash", "launcher is not Bash")
    require(Path(checker["executable"]).name.startswith("python"), "checker is not Python")
    owned = {row["pid"]: row for row in (launcher, checker)}
    active = owned.copy()
    active[workload["pid"]] = workload
    samples = [
        json.loads(line)
        for line in (directory / "ownership.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    require(
        samples
        and samples[0]["phase"] == "before"
        and samples[-1]["phase"] == "after"
        and any(row["phase"] == "active" for row in samples),
        "missing ownership lifetime evidence",
    )
    ended = False
    for row in samples:
        require(row["phase"] in ("before", "active", "after"), "unknown ownership phase")
        require(not ended or row["phase"] == "after", "workload ownership restarted after exit")
        check_ownership(row, active if row["phase"] == "active" else owned, cgroup)
        ended = ended or row["phase"] == "after"


def summarize(root: Path) -> dict:
    manifest = read_object(root / "manifest.json")
    require(
        manifest.get("schema") == "rustbgpd.recovery-memory.campaign.v2", "wrong campaign schema"
    )
    require(
        manifest["baseline"] == BASELINE and manifest["intermediate"] == INTERMEDIATE,
        "wrong historical controls",
    )
    require(
        is_sha(manifest.get("candidate"))
        and manifest["candidate"] not in (BASELINE, INTERMEDIATE),
        "candidate is not a distinct source SHA",
    )
    cases = campaign_cases(manifest["phase"], manifest["profiles"], manifest.get("selected_cell"))
    require(
        manifest.get("cases") == cases
        and manifest.get("build_jobs") == 4
        and manifest.get("comparators") == ["baseline", "intermediate"]
        and manifest.get("order_per_cell") == ["control", "candidate", "candidate", "control"],
        "campaign shape or build/order fence differs",
    )
    for role in ("baseline", "intermediate", "candidate"):
        require(
            (root / f"{role}.sha").read_text(encoding="utf-8").strip() == manifest[role],
            "source SHA receipt mismatch",
        )
        require(
            (root / f"{role}-build.exit").read_text(encoding="utf-8").strip() == "0", "build failed"
        )
    before_oom = (root / "host-oom.before").read_text(encoding="utf-8").strip()
    after_oom = (root / "host-oom.after").read_text(encoding="utf-8").strip()
    require(before_oom.isdigit() and before_oom == after_oom, "host OOM invalidates the receipt")
    rows = []
    scopes, workloads = set(), set()
    candidate_failures = []
    legs = (
        (case, comparator, index, role)
        for case in cases
        for comparator in ("baseline", "intermediate")
        for index, role in enumerate((comparator, "candidate", "candidate", comparator))
    )
    for case, comparator, index, role in legs:
        cell, profile, clients = case["cell"], case["profile"], case["clients"]
        directory = root / f"{profile}-{cell}-{comparator}-{index + 1}-{role}"
        status = read_object(directory / "status.json")
        require(
            set(status) == {"exit", "timeout", "cgroup_valid", "ownership_valid"}
            and status["timeout"] is False
            and status["cgroup_valid"] is True
            and status["ownership_valid"] is True
            and isinstance(status["exit"], int),
            f"invalid scope lifetime {directory.name}",
        )
        strict_error = None
        try:
            require(status["exit"] == 0, f"workload failed with exit {status['exit']}")
            result = validate_log(directory / "harness.log", role, cell, clients, profile)
        except InvalidReceipt as error:
            strict_error = str(error)
            lines = (directory / "harness.log").read_text(encoding="utf-8").splitlines()
            identities = [
                json.loads(line.removeprefix("recovery_identity "))
                for line in lines
                if line.startswith("recovery_identity ")
            ]
            require(len(identities) == 1, "failed control lacks workload identity")
            result = {
                "cell": cell,
                "profile": profile,
                "role": role,
                "samples": [
                    json.loads(line.removeprefix("recovery_sample "))
                    for line in lines
                    if line.startswith("recovery_sample ")
                ],
                "workload_identity": identities[0],
            }
            if role == "candidate":
                candidate_failures.append(f"{directory.name}: {error}")
        result["strict_validation"] = {"passed": strict_error is None, "error": strict_error}
        identity = result["workload_identity"]
        process = read_object(directory / "binary-process.json")
        require(identity["source_sha"] == manifest[role], "compiled role source identity mismatch")
        require(
            (identity["pid"], identity["start_ticks"]) == (process["pid"], process["start_ticks"]),
            "workload identity differs from the launched binary",
        )
        expected_cgroup = (directory / "cgroup-path.txt").read_text(encoding="utf-8").strip()
        require(
            identity["cgroup"] == expected_cgroup,
            "workload scope differs from the observed scope",
        )
        require(
            process["cgroup"].strip() == "0::" + expected_cgroup.removeprefix("/sys/fs/cgroup"),
            "launched binary is not in the observed unified scope",
        )
        validate_ownership_log(directory, expected_cgroup, process)
        workload_key = (identity["pid"], identity["start_ticks"])
        require(
            expected_cgroup not in scopes and workload_key not in workloads,
            "reused scope or workload identity across legs",
        )
        scopes.add(expected_cgroup)
        workloads.add(workload_key)
        launcher_exit = (directory / "launcher.exit").read_text(encoding="utf-8").strip()
        require(
            launcher_exit.isdigit() and (launcher_exit == "0" or strict_error is not None),
            "scope launcher failed without retained workload failure",
        )
        before = scope_values(directory / "before")
        end = scope_values(directory / "after")
        check_peak_coverage(before, result["samples"], end)
        result.update(
            {
                "leg": index + 1,
                "comparator": comparator,
                "clients": clients,
                "scope_memory_peak_bytes": end["memory.peak"],
                "scope_memory_current_bytes": end["memory.current"],
            }
        )
        rows.append(result)
    summaries = []
    for case in cases:
        for comparator in ("baseline", "intermediate"):
            selected = [
                row
                for row in rows
                if row["cell"] == case["cell"]
                and row["profile"] == case["profile"]
                and row["comparator"] == comparator
            ]
            peaks = {
                role: [row["scope_memory_peak_bytes"] for row in selected if row["role"] == role]
                for role in (comparator, "candidate")
            }
            require(
                all(value > 0 for values in peaks.values() for value in values),
                "missing positive scope peaks",
            )
            passed = all(row["strict_validation"]["passed"] for row in selected)
            summaries.append(
                {
                    **case,
                    "comparator": comparator,
                    "peaks_bytes": peaks,
                    # A failed control suppresses its ratio rather than promoting it.
                    "candidate_to_control_mean_peak_ratio": sum(peaks["candidate"])
                    / sum(peaks[comparator])
                    if passed
                    else None,
                    "all_strict_checks_passed": passed,
                }
            )
    return {
        "phase": manifest["phase"],
        "primary": "scope memory.peak bytes",
        "scope": "manager-direct RIB, production exact-export preflight, harness consumers; no final wire/TCP",
        "rows": rows,
        "summaries": summaries,
        "verdict": "FAIL" if candidate_failures else "PASS",
        "reason": "candidate qualification failed: " + "; ".join(candidate_failures)
        if candidate_failures
        else f"all {len(rows) // 2} candidate legs passed strict recovery checks",
    }


def conclude(root: Path, schema: str, summary, driver_exit: int | None = None) -> bool:
    """Write PASS, FAIL or INVALID with a one-line reason; only PASS exits zero."""
    try:
        if driver_exit is None:
            result = summary(root)
        else:
            require(driver_exit != 0, "failure finalization requires a nonzero driver exit")
            # A failed invocation keeps the summarizer's own red verdict; partial
            # legs are never validated, and no earlier PASS survives.
            prior = root / "comparison.json"
            result = read_object(prior) if prior.is_file() else {}
            require(
                isinstance(result, dict) and result.get("verdict") in ("FAIL", "INVALID"),
                f"driver invocation failed with exit {driver_exit}; raw evidence is unqualified",
            )
    except (InvalidReceipt, OSError, ValueError, KeyError) as error:
        result = {"verdict": "INVALID", "reason": str(error)}
    except (TypeError, AttributeError, IndexError) as error:
        # Every summarizer input is untrusted evidence: a wrong JSON type fails closed.
        result = {"verdict": "INVALID", "reason": f"malformed evidence: {type(error).__name__}: {error}"}
    if driver_exit:
        result["driver_invocation_exit"] = driver_exit
    root.mkdir(parents=True, exist_ok=True)
    write_json(root / "comparison.json", {**result, "schema": schema})
    stream = sys.stdout if result["verdict"] == "PASS" else sys.stderr
    print(f"{result['verdict']}: {result.get('reason')}", file=stream)
    return result["verdict"] == "PASS"


def memory_dispatch_snippets(source: str) -> tuple[str, ...]:
    require(all(source.count(block) == 1 for block in SCAN_DISPATCH),
            "component dispatch anchor drift")
    blocks = SCAN_DISPATCH
    for name, optional in (("retirement", RETIREMENT_DISPATCH),
                           ("source-departure", DEPARTURE_DISPATCH),
                           ("cold-join-churn", COLD_JOIN_DISPATCH)):
        counts = tuple(source.count(block) for block in optional)
        require(counts in ((0, 0), (1, 1)), f"partial or duplicate {name} dispatch")
        if counts == (1, 1):
            blocks = (*blocks, *optional)
    return blocks


PPROF_MANIFEST_BASELINE = 'pprof = "0.15"'
PPROF_MANIFEST_FRAME_POINTER = 'pprof = { version = "0.15", features = ["frame-pointer"] }'


def normalize_harness_manifest(source: str) -> str:
    """Normalize only the profiling-only pprof frame-pointer feature in [dependencies]."""
    lines = source.splitlines(keepends=True)
    section = None
    normalized = []
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            section = stripped
        if section == "[dependencies]" and stripped == PPROF_MANIFEST_FRAME_POINTER:
            normalized.append(
                line.replace(PPROF_MANIFEST_FRAME_POINTER, PPROF_MANIFEST_BASELINE, 1)
            )
        else:
            normalized.append(line)
    return "".join(normalized)


def check_harness_manifest_parity(candidate: Path, control: Path) -> None:
    """Require rrharness manifests to match apart from the profiling-only pprof unwinder feature."""
    require(
        normalize_harness_manifest(candidate.read_text(encoding="utf-8"))
        == normalize_harness_manifest(control.read_text(encoding="utf-8")),
        "harness manifest drift would confound the shared harness",
    )


def normalize_memory_entrypoint(path: Path) -> None:
    """Derive the same memory-only main for all historical/candidate roles."""
    source = path.read_text()
    for block in memory_dispatch_snippets(source):
        source = source.replace(block, "", 1)
    path.write_text(source)


def validate_scan_log(path: Path, profile: str, old_order: str = "sorted") -> dict:
    """Qualify complete component evidence, never CPU-cost or release acceptance."""
    require(profile in SCAN_PROFILES, "unknown scan profile")
    require(old_order in ("sorted", "shuffled"), "unknown OLD key order")
    groups = {name: [] for name in (
        "recovery_scan", "recovery_scan_environment", "recovery_scan_complete", "recovery_identity"
    )}
    for line in path.read_text(encoding="utf-8").splitlines():
        prefix, _, body = line.partition(" ")
        if prefix in groups:
            groups[prefix].append(json.loads(body))
    environment = groups["recovery_scan_environment"]
    require(len(environment) == 1 and environment[0].get("schema") == SCAN_SCHEMA,
            "missing scan environment")
    environment = environment[0]
    require(environment.get("old_order") == old_order, "scan environment OLD order mismatch")
    require(environment.get("phase_passes") ==
            "shape independently invoked; cold anchor and warm capture are separate intervals"
            and environment.get("fixture_lineage") ==
            "common families use one actual AdjRibOut; order is insertion order; sparse mutation reuses and appends slots"
            and environment.get("cold_scope") ==
            "common anchor begin/full helper/seal; identical policy before both warm arms; no attributable cold arm ratio; EVPN cold unmeasured"
            and environment.get("credit_scope") ==
            "logical daemon ledger reservation; excludes input fixtures, allocator overhead and RSS",
            "scan phases, lineage or credit scope are not qualified")
    ticks = uint(environment.get("cpu_ticks_per_second"), "CPU tick rate")
    require(ticks > 0, "missing measured CPU tick rate")
    require(len(groups["recovery_identity"]) == 1, "missing scan process identity")
    require(groups["recovery_scan_complete"] == [{"profile": profile, "cells": 6, "legs": 24}],
            "incomplete scan campaign")
    samples = groups["recovery_scan"]
    require(len(samples) == 24, "wrong scan leg count")
    summaries = []
    cursor = 0
    for records in (2, 64, 480):
        for layout in ("dense", "older-sparse"):
            rows = samples[cursor:cursor + 4]
            cursor += 4
            qualified = []
            for leg, (row, arm) in enumerate(zip(rows, ("flat", "candidate", "candidate", "flat"))):
                require(row.get("schema") == SCAN_SCHEMA and row.get("profile") == profile
                        and row.get("old_order") == old_order
                        and row.get("vpn_negotiated") is (profile == "full-vpn")
                        and row.get("keys") == SCAN_PROFILES[profile]
                        and row.get("records") == records and row.get("layout") == layout
                        and row.get("leg") == leg and row.get("arm") == arm
                        and row.get("measured") is True, "scan shape/order/mode mismatch")
                require(row.get("comparison_counter_scope") == (
                    "none-dense-slot-capture" if profile == "evpn-soak"
                    else "typed-full-old-shape"), "comparison counter scope differs")
                refusal = row.get("refusal")
                require(refusal is None or refusal in (
                    "peer_limit", "daemon_limit", "allocation_failure", "missing_proof",
                    "capture_unavailable", "admission_invariant", "anchor_not_shared"
                ), "unknown scan refusal")
                for key in ("old_keys", "additions", "shape_callbacks", "comparisons", "proof_keys",
                            "retained_bytes", "peak_bytes", "empty_bytes", "settled_bytes",
                            "mismatches", "source_slots"):
                    uint(row.get(key), key)
                if refusal is not None:
                    qualified.append(False)
                    continue
                keys = SCAN_PROFILES[profile]
                require(row["old_keys"] == row["proof_keys"] == keys, "incomplete scan proof")
                single = profile in SINGLE_REPRESENTATION
                expected_shared = single or arm == "candidate"
                expected_strategy = SHARED_STRATEGY[profile] if expected_shared else "exact-flat"
                expected_reason = ("single-representation" if single
                                   else "explicit-flat-control" if arm == "flat" else "eligible")
                require(row.get("selected_strategy") in (*SHARED_STRATEGY.values(), "exact-flat")
                        and row.get("selection_reason") in (
                            "explicit-flat-control", "eligible", "sharing-disabled",
                            "missing-index", "slot-churn", "representation", "share-refused",
                            "single-representation"),
                        "unknown capture selection")
                selection_ok = row["selected_strategy"] == expected_strategy and row["selection_reason"] == expected_reason
                # EVPN has no other storage to select, so another one is not
                # a refused comparison but a receipt from the wrong design.
                require(selection_ok or not single,
                        "EVPN receipt is not the single dense-slot representation")
                require(row.get("shared") is (row["selected_strategy"] != "exact-flat"),
                        "selected storage and shared flag disagree")
                qualified.append(selection_ok)
                sparse = records if layout == "older-sparse" else 0
                if selection_ok:
                    require(row["additions"] == (sparse if expected_shared else 0),
                            "incorrect OLD sparse classification")
                if profile == "full-uc":
                    require(row["source_slots"] == keys + sparse // 2,
                            "OLD slab lineage lost its reused slots, appended slots or holes")
                    require(row["shape_callbacks"] == row["source_slots"] + row["comparisons"],
                            "slot visits and exact-key comparisons disagree")
                    if selection_ok and expected_shared:
                        require(row["mismatches"] == sparse
                                and keys - sparse <= row["comparisons"] <= keys + sparse * (keys.bit_length() + 3),
                                "missing slot validation or excessive lookup work")
                elif profile == "full-vpn":
                    require(row["source_slots"] == 0 and row["mismatches"] == 0,
                            "VPN pool path reported slot work")
                    # Each sparse miss reads one empty bucket besides its comparisons.
                    require(row["shape_callbacks"] == keys + row["comparisons"] + row["additions"],
                            "bucket visits and exact-key comparisons disagree")
                    if selection_ok and expected_shared:
                        if layout == "dense":
                            require(row["comparisons"] == 0,
                                    "a current VPN pool must admit its keys without probing")
                        else:
                            require(row["comparisons"] <= 8 * sparse,
                                    "VPN key churn must look up only the logged keys")
                else:
                    require(row["source_slots"] == 0 and row["mismatches"] == 0,
                            "non-slab path reported slot work")
                    # Dense-slot capture orders no keys and walks no shape;
                    # its only callbacks are index rebuilds, one per 1024 slots.
                    require(row["comparisons"] == 0 and row["shape_callbacks"] <= 4 * (keys // 1024 + 1),
                            "EVPN capture ordered keys or walked a per-key shape")
                if row["selected_strategy"] == "exact-flat":
                    require(row["comparisons"] == 0 or not selection_ok,
                            "flat path performed indexed classification")
                require(row["mismatches"] <= 4097, "unbounded slot-mismatch classification")
                require(row["settled_bytes"] == row["empty_bytes"] > 0
                        and row["empty_bytes"] < row["retained_bytes"] <= row["peak_bytes"],
                        "proof charge or last-owner retirement differs")
                phases = row.get("phases")
                require(isinstance(phases, dict) and set(phases) == (
                    {"capture", "cold_anchor_capture"} if profile in SINGLE_REPRESENTATION
                    else {"shape", "capture", "cold_anchor_capture"}),
                        "missing measured capture phases")
                if profile == "evpn-soak":
                    require(phases["cold_anchor_capture"] is None
                            and row.get("cold_anchor_strategy") == "not-measured"
                            and row.get("cold_anchor_unavailable_reason") == "evpn-not-production-cold-path",
                            "unavailable cold phase must be explicit null")
                else:
                    require(phases["cold_anchor_capture"] is not None
                            and row.get("cold_anchor_strategy") == SHARED_STRATEGY[profile]
                            and row.get("cold_anchor_unavailable_reason") is None,
                            "common cold anchor policy differs between warm arms")
                for phase in phases.values():
                    if phase is None:
                        continue
                    require(set(phase) == {"wall_ns", "cpu_ticks"}, "unknown phase fields")
                    require(uint(phase["wall_ns"], "phase wall") > 0, "empty timing phase")
                    uint(phase["cpu_ticks"], "phase CPU")
            eligible = all(qualified)
            ratios = {}
            if eligible:
                for phase in (("capture",) if profile in SINGLE_REPRESENTATION else ("shape", "capture")):
                    ratios[phase] = {}
                    for quantity in ("wall_ns", "cpu_ticks"):
                        flat = sum(rows[i]["phases"][phase][quantity] for i in (0, 3))
                        candidate = sum(rows[i]["phases"][phase][quantity] for i in (1, 2))
                        ratios[phase][quantity] = candidate / flat if flat else None
            summaries.append({"records": records, "layout": layout, "eligible": eligible,
                              "candidate_over_flat": ratios if eligible else None})
    return {"schema": SCAN_SCHEMA, "profile": profile, "old_order": old_order, "samples": samples,
            "comparisons": summaries, "cpu_ticks_per_second": ticks,
            "arm_scope": ("both arms run the single dense-slot path; the ratio is a run-to-run control"
                          if profile in SINGLE_REPRESENTATION else "flat control against shared candidate"),
            "phase_passes": environment["phase_passes"], "fixture_lineage": environment["fixture_lineage"],
            "cold_scope": environment["cold_scope"], "credit_scope": environment["credit_scope"],
            "workload_identity": groups["recovery_identity"][0],
            "scope": "component scans/capture only; no daemon, fleet, readiness or wire qualification"}


def summarize_scan(root: Path) -> dict:
    manifest = read_object(root / "manifest.json")
    require(manifest.get("schema") == "rustbgpd.recovery-scan.campaign.v3", "wrong scan manifest")
    require(manifest.get("profile") in SCAN_PROFILES and manifest.get("build_jobs") == 4,
            "wrong scan profile/build")
    require(manifest.get("old_order") in ("sorted", "shuffled"), "wrong scan OLD order")
    require(manifest.get("order_per_cell") == ["flat", "candidate", "candidate", "flat"],
            "wrong scan comparison order")
    require(is_sha(manifest.get("candidate")), "wrong scan source")
    require((root / "candidate-build.exit").read_text().strip() == "0", "scan build failed")
    require((root / "candidate.sha").read_text().strip() == manifest["candidate"], "scan source mismatch")
    directory = root / "scan"
    require((directory / "launcher.exit").read_text().strip() == "0", "scan launcher failed")
    status = read_object(directory / "status.json")
    require(status == {"exit": 0, "timeout": False, "cgroup_valid": True, "ownership_valid": True},
            "scan workload/scope failed")
    result = validate_scan_log(directory / "harness.log", manifest["profile"], manifest["old_order"])
    identity = result["workload_identity"]
    process = read_object(directory / "binary-process.json")
    require(identity["source_sha"] == manifest["candidate"]
            and (identity["pid"], identity["start_ticks"]) == (process["pid"], process["start_ticks"]),
            "scan compiled/process identity mismatch")
    cgroup = (directory / "cgroup-path.txt").read_text().strip()
    require(identity["cgroup"] == cgroup
            and process["cgroup"].strip() == "0::" + cgroup.removeprefix("/sys/fs/cgroup"),
            "scan scope identity mismatch")
    validate_ownership_log(directory, cgroup, process)
    check_peak_coverage(scope_values(directory / "before"), [], scope_values(directory / "after"))
    before = (root / "host-oom.before").read_text().strip()
    require(before.isdigit() and before == (root / "host-oom.after").read_text().strip(),
            "host OOM invalidates scan receipt")
    refused_legs = sum(row["refusal"] is not None for row in result["samples"])
    passed = refused_legs == 0 and all(cell["eligible"] for cell in result["comparisons"])
    result["verdict"] = "PASS" if passed else "FAIL"
    result["reason"] = (
        "all 6 scan cells have complete, proof-checked non-refused comparisons" if passed else
        f"all 6 scan cells must have complete, proof-checked non-refused comparisons; {refused_legs} refused legs")
    return result


def validate_receiver_retirement(row: dict, profile: str, cell: str, measured: bool) -> None:
    """Receiver-owned frees keep source, selected routes and witness alive."""
    full = cell.endswith("-full")
    private = cell.startswith("retirement-adj-out-")
    original = PROFILES[profile][0]
    keys = sum(original) if full else 0
    seed = tuple(int(count > 0) for count in original) if private else (original if full else (0,) * 4)
    require(row.get("profile") == profile and row.get("cell") == cell
            and row.get("measured") is measured and uint(row.get("receivers"), "receivers") == 2
            and uint(row.get("keys"), "retired keys") == keys, "receiver retirement shape differs")
    first = next(index for index, count in enumerate(original) if count)
    zero = {"present": 0, "announces": 0, "withdrawals": 0}
    for boundary in ("initial", "settled"):
        require(set(row.get(boundary, {})) == {"target", "witness"}, "receiver fold roster differs")
        for receiver in ("target", "witness"):
            actual = row[boundary][receiver]
            require(set(actual) == set(FAMILIES), "receiver family roster differs")
            for index, (family, count) in enumerate(zip(FAMILIES, seed, strict=True)):
                churn = 4 if not private and boundary == "settled" and index == first else 0
                expected = {"present": count, "announces": count + churn, "withdrawals": churn}
                require(set(actual[family]) == set(expected)
                        and {name: uint(value, name) for name, value in actual[family].items()} == expected,
                        "receiver initial/folded wire inventory differs")
    evpn = row.get("private_evpn", {})
    require(set(evpn) == {"initial", "settled"}, "private EVPN boundary roster differs")
    for boundary in ("initial", "settled"):
        require(set(evpn[boundary]) == {"target", "witness"}, "private EVPN receiver roster differs")
        for receiver in ("target", "witness"):
            actual = evpn[boundary][receiver]
            expected = ({"present": keys, "announces": max(keys, 1), "withdrawals": int(not full)}
                        if private else zero)
            require(set(actual) == set(expected)
                    and {name: uint(value, name) for name, value in actual.items()} == expected,
                    "private EVPN exact fold differs")
    prep = row.get("preparation", {})
    expected = {"inputs": 0 if private else 8, "target_queue_capacity": 8 if private else 0,
                "dirty_peers": int(not private), "group_dirty_members": int(not private),
                "regroup_baselines": int(not private)}
    require(set(prep) == set(expected)
            and {name: uint(value, name) for name, value in prep.items()} == expected,
            "real queue/regroup preparation differs")
    survivors = row.get("survivors", {})
    require(set(survivors) == {"target_group_before", "witness_group_before", "target_group_after",
            "witness_group_after", "source_group_before", "source_group_after", "source_fold",
            "source_evpn_fold", "selected", "evpn_received_best", "health"},
            "receiver survivor proof roster differs")
    group = survivors["target_group_before"]
    require(isinstance(group, str) and re.fullmatch(r"group:[0-9]+", group) is not None
            and survivors["witness_group_before"] == survivors["witness_group_after"] == group
            and survivors["target_group_after"] == ""
            and isinstance(survivors["source_group_after"], str)
            and survivors["source_group_before"] == survivors["source_group_after"]
            and re.fullmatch(r"group:[0-9]+", survivors["source_group_after"]) is not None,
            "receiver departure changed surviving registration/group identity")
    require(set(survivors["source_fold"]) == set(FAMILIES)
            and all(set(fold) == set(zero) and {name: uint(value, name) for name, value in fold.items()} == zero
                    for fold in survivors["source_fold"].values())
            and set(survivors["source_evpn_fold"]) == set(zero)
            and {name: uint(value, name) for name, value in survivors["source_evpn_fold"].items()} == zero
            and isinstance(survivors["selected"], list)
            and [uint(value, "selected") for value in survivors["selected"]] == list(seed)
            and isinstance(survivors["evpn_received_best"], list)
            and [uint(value, "EVPN received/best") for value in survivors["evpn_received_best"]]
                == [keys if private else 0] * 2
            and isinstance(survivors["health"], list)
            and [uint(value, "health") for value in survivors["health"]] == [0] * 6,
            "receiver departure lost selected/source state or retained dirty work")
    active_ns = 0
    for phase in ("vpn_stage", "adj_rib_in", "adj_rib_out", "regroup_baseline"):
        actual = row.get(phase, {})
        require(set(actual) == {"calls", "keys", "groups", "elapsed_ns"}, "missing receiver retirement phase")
        eligible = phase == "adj_rib_out" or (phase == "regroup_baseline" and not private)
        retired = keys if phase == ("adj_rib_out" if private else "regroup_baseline") else 0
        require(uint(actual["calls"], "calls") == int(eligible)
                and uint(actual["keys"], "keys") == retired
                and uint(actual["groups"], "groups") == 0,
                "receiver retirement phase missing or wrong cardinality")
        if measured and eligible:
            elapsed = uint(actual["elapsed_ns"], "elapsed_ns")
            require(elapsed > 0, "zero receiver retirement duration is not a measurement")
            active_ns += elapsed
        else:
            require(actual["elapsed_ns"] is None, "unmeasured receiver clock must be null")
    if measured:
        require(uint(row.get("operation_to_barrier_ns"), "operation duration") >= active_ns > 0,
                "receiver phases exceed their containing actor operation")
    else:
        require(row.get("operation_to_barrier_ns") is None, "correctness receiver clock must be null")


def validate_retirement_readiness(row: dict, measured: bool) -> list[str]:
    """Raise for malformed evidence; return predeclared readiness bar breaches."""
    breaches = []
    data = row.get("readiness")
    require(isinstance(data, dict) and set(data) == {"probe", "owners"}, "missing retirement readiness evidence")
    probe = data["probe"]
    require(isinstance(probe, dict) and isinstance(data["owners"], dict), "invalid readiness objects")
    counts = {"attempts", "admitted", "replied", "errors", "max_inflight",
              "before_capture_replies", "after_barrier_replies"}
    clocks = {"max_reserve_wait_ns", "max_enqueue_reply_ns", "max_attempt_reply_ns", "max_refill_gap_ns"}
    require(set(probe) == counts | clocks, "readiness probe roster differs")
    values = {name: uint(probe[name], name) for name in counts}
    require(values["attempts"] == values["admitted"] == values["replied"] >= 2
            and values["errors"] == 0 and values["max_inflight"] == 1
            and values["before_capture_replies"] == values["after_barrier_replies"] == 1,
            "readiness probe errors, missing coverage or unbounded concurrency")
    if measured:
        timing = {name: uint(probe[name], name) for name in clocks}
        require(timing["max_enqueue_reply_ns"] <= timing["max_attempt_reply_ns"]
                and timing["max_reserve_wait_ns"] <= timing["max_attempt_reply_ns"],
                "inconsistent readiness reply intervals")
        if timing["max_attempt_reply_ns"] > 200_000_000:
            breaches.append("RIB readiness component exceeded unchanged 200 ms deadline")
    else:
        require(all(probe[name] is None for name in clocks), "correctness readiness clocks must be null")
    target = ("private_outbound_cleanup" if row["cell"].startswith("retirement-adj-out-") else
              "regroup_baseline_cleanup" if row["cell"].startswith("retirement-regroup-") else
              "received_cleanup_including_gc")
    names = {"received_cleanup_including_gc", "private_outbound_cleanup", "regroup_baseline_cleanup"}
    require(set(data["owners"]) == names, "readiness owner roster differs")
    counters = {"owners", "invalid_owners", "callbacks", "body_callbacks", "admitted", "serviced", "replied", "body_replied"}
    owner_clocks = {"max_checkpoint_interval_ns", "max_eligible_opportunity_gap_ns", "service_budget_ns"}
    owner_replies = owner_admissions = 0
    for name, owner in data["owners"].items():
        require(set(owner) == counters | owner_clocks | {"overlap", "eligible"}, "readiness owner fields differ")
        v = {field: uint(owner[field], field) for field in counters}
        require(v["owners"] <= 1 and v["invalid_owners"] == 0
                and v["body_replied"] <= v["replied"] <= v["admitted"] <= v["serviced"],
                "mixed/cross-boundary or invalid owner replies")
        owner_replies += v["replied"]
        owner_admissions += v["admitted"]
        require((v["callbacks"] >= v["body_callbacks"] + 2) if v["owners"] else
                all(value == 0 for value in v.values()), "missing owner entry/body/exit coverage")
        keys = row["keys"] if name == target else 0
        if name == target:
            require(v["owners"] == 1 and v["body_callbacks"] >= keys, "missing productive cleanup callbacks")
        overlap = (keys > 0 and v["owners"] == 1 and v["body_callbacks"] >= keys
                   and v["admitted"] > 0 and v["replied"] == v["admitted"] and v["body_replied"] > 0)
        require(owner["overlap"] is overlap and owner["eligible"] is (measured and overlap),
                "false readiness overlap or eligibility")
        if measured and name == target and keys > 0:
            require(overlap, "full cleanup lacks real in-owner admission/reply overlap at a nonforced cleanup callback")
        if measured and v["owners"]:
            actual = {field: uint(owner[field], field) for field in owner_clocks}
            require(actual["service_budget_ns"] == 25_000_000, "readiness service budget changed")
            if owner["eligible"]:
                require(actual["max_checkpoint_interval_ns"] > 0, "empty cleanup checkpoint interval")
                if actual["max_checkpoint_interval_ns"] > 25_000_000:
                    breaches.append(f"{name} uninterrupted instrumented cleanup exceeded 25 ms budget")
            # Eligible-opportunity gaps include the service budget plus overshoot;
            # they are evidence, not a second strict 25 ms assertion.
        else:
            require(all(owner[field] is None for field in owner_clocks), "unmeasured owner clocks must be null")
    # The sole producer completes one request before capture and starts its
    # final request after the FIFO barrier. Neither can belong to an owner.
    # Other interior requests may be served outside owners, so these are bounds,
    # not equalities. Serviced also includes requests queued before owner entry.
    boundary_replies = values["before_capture_replies"] + values["after_barrier_replies"]
    require(owner_replies <= values["replied"] - boundary_replies,
            "owner replies exceed interior producer replies")
    require(owner_admissions <= values["admitted"] - boundary_replies,
            "owner admissions exceed interior producer admissions")
    return breaches


def validate_retirement_log(path: Path, profile: str, cell: str, *, measured: bool = True) -> dict:
    require(profile in ("full-uc", "full-vpn") or
            (not measured and profile in ("smoke-uc", "smoke-vpn")), "unknown retirement profile")
    require(cell in RETIREMENT_CELLS, "unknown retirement cell")
    rows, identities = [], []
    for line in path.read_text().splitlines():
        if line.startswith("retirement_receipt "):
            rows.append(json.loads(line.removeprefix("retirement_receipt ")))
        elif line.startswith("recovery_identity "):
            identities.append(json.loads(line.removeprefix("recovery_identity ")))
    require(len(rows) == 1 and len(identities) == int(measured), "missing or duplicate retirement completion/identity")
    row = rows[0]
    result = {"sample": row, "identity": identities[0] if measured else None,
              "breaches": validate_retirement_readiness(row, measured)}
    if cell not in RETIREMENT_CELLS[:2]:
        validate_receiver_retirement(row, profile, cell, measured)
        return result
    seed = PROFILES[profile][0] if cell == "retirement-full" else (0, 0, 0, 0)
    keys = sum(seed)
    require(row.get("profile") == profile and row.get("cell") == cell
            and row.get("measured") is measured and uint(row.get("receivers"), "receivers") == 1
            and uint(row.get("keys"), "retired keys") == keys, "retirement shape differs")
    for boundary in ("initial", "settled"):
        require(set(row.get(boundary, {})) == set(FAMILIES), "retirement family roster differs")
        for family, count in zip(FAMILIES, seed, strict=True):
            expected = {"present": count if boundary == "initial" else 0,
                        "announces": count, "withdrawals": 0 if boundary == "initial" else count}
            actual = row[boundary][family]
            require(set(actual) == set(expected)
                    and {name: uint(actual[name], name) for name in actual} == expected,
                    "retirement initial/folded wire inventory differs")
    active_ns = 0
    for name in ("vpn_stage", "adj_rib_in"):
        phase = row.get(name, {})
        require(set(phase) == {"calls", "keys", "groups", "elapsed_ns"}, "missing retirement phase")
        calls, retired, groups = (uint(phase[field], field) for field in ("calls", "keys", "groups"))
        eligible = name == "adj_rib_in" or (cell == "retirement-full" and "vpn" in profile)
        # The VPN stage retires once per group; older builds retired all groups at once.
        allowed = {1, groups} if name == "vpn_stage" and eligible else {int(eligible)}
        require(calls in allowed and retired == (keys if eligible else 0),
                "retirement phase missing, empty or wrong cardinality")
        require((1 <= groups <= 2) if name == "vpn_stage" and eligible else groups == 0,
                "retirement group inventory differs")
        if measured and eligible:
            duration = uint(phase["elapsed_ns"], "retirement elapsed_ns")
            require(duration > 0, "zero retirement duration is not a measurement")
            active_ns += duration
        else:
            require(phase["elapsed_ns"] is None, "unmeasured retirement clock must be null")
    if measured:
        require(uint(row.get("operation_to_barrier_ns"), "operation duration") >= active_ns > 0,
                "retirement phases exceed their containing actor operation")
    else:
        require(row.get("operation_to_barrier_ns") is None, "correctness operation clock must be null")
    return result


def summarize_retirement(root: Path) -> dict:
    manifest = read_object(root / "manifest.json")
    require(manifest.get("schema") == "rustbgpd.retirement-timing.campaign.v3"
            and manifest.get("profile") in ("full-uc", "full-vpn")
            and manifest.get("order") == list(RETIREMENT_ORDER)
            and manifest.get("cells") == list(RETIREMENT_CELLS)
            and manifest.get("memory_max") == RETIREMENT_LIMIT, "retirement manifest differs")
    require(is_sha(manifest.get("candidate")), "retirement source is not exact")
    require((root / "driver.exit").read_text().strip() == "0", "retirement driver/cleanup failed")
    # The control is the candidate tree plus one derived stage-retirement change.
    require((root / "candidate-source.patch").read_text() == "",
            "retirement candidate differs from the committed source")
    require(re.findall(r"(?m)^diff --git a/(\S+) b/", (root / "old-drop-source.patch").read_text())
            == [RETIREMENT_SOURCE], "retirement control changed unrelated sources")
    binary_hashes = {}
    for role in ("candidate", "old-drop"):
        require((root / f"{role}-build.exit").read_text().strip() == "0", "retirement build failed")
        binary_hashes[role] = (root / f"{role}-binary.sha256").read_text().strip()
        require(is_sha(binary_hashes[role], 64), "missing retirement binary hash")
    require(binary_hashes["candidate"] != binary_hashes["old-drop"],
            "retirement source controls used the same binary")
    expected_dirs = {f"{cell}-{leg}-{role}" for cell in manifest["cells"]
                     for leg, role in enumerate(RETIREMENT_ORDER)}
    require({path.name for path in root.glob("retirement-*") if path.is_dir()} == expected_dirs,
            "retirement cell/leg roster differs")
    samples, breaches = [], []
    scopes, workloads = set(), set()
    for cell in manifest["cells"]:
        for leg, role in enumerate(RETIREMENT_ORDER):
            directory = root / f"{cell}-{leg}-{role}"
            require((directory / "launcher.exit").read_text().strip() == "0", "retirement launcher failed")
            require(read_object(directory / "status.json") ==
                    {"exit": 0, "timeout": False, "cgroup_valid": True, "ownership_valid": True},
                    "retirement workload/scope failed")
            result = validate_retirement_log(directory / "harness.log", manifest["profile"], cell)
            identity, sample = result["identity"], result["sample"]
            breaches += [f"{directory.name}: {breach}" for breach in result["breaches"]]
            process = read_object(directory / "binary-process.json")
            # Both arms embed the candidate SHA, so only the executed binary
            # proves that this leg ran its own arm.
            require(process.get("exe_sha256") == binary_hashes[role],
                    "retirement leg did not execute its arm's binary")
            require(identity["source_sha"] == manifest["candidate"]
                    and (identity["pid"], identity["start_ticks"]) == (process["pid"], process["start_ticks"]),
                    "retirement compiled/process identity differs")
            cgroup = (directory / "cgroup-path.txt").read_text().strip()
            require(identity["cgroup"] == cgroup and process["cgroup"].strip() ==
                    "0::" + cgroup.removeprefix("/sys/fs/cgroup"), "retirement scope identity differs")
            validate_ownership_log(directory, cgroup, process)
            workload_key = (identity["pid"], identity["start_ticks"])
            require(cgroup not in scopes and workload_key not in workloads,
                    "reused scope or workload identity across legs")
            scopes.add(cgroup)
            workloads.add(workload_key)
            for boundary in ("before", "after"):
                require((directory / boundary / "memory.max").read_text().strip() == str(RETIREMENT_LIMIT),
                        "retirement memory limit differs")
            check_peak_coverage(scope_values(directory / "before"), [], scope_values(directory / "after"))
            require(json.loads((directory / "command.json").read_text())[1:] ==
                    ["recovery-retirement", cell, manifest["profile"]],
                    "retirement actual command differs")
            samples.append({"arm": role, "leg": leg, **sample})
    before = (root / "host-oom.before").read_text().strip()
    require(before.isdigit() and before == (root / "host-oom.after").read_text().strip(),
            "host OOM invalidates retirement receipt")
    summaries = []
    phases = {"vpn_stage": "retirement-full", "adj_rib_in": "retirement-full",
              "adj_rib_out": "retirement-adj-out-full", "regroup_baseline": "retirement-regroup-full"}
    for phase, full_cell in phases.items():
        for role in ("old-drop", "candidate"):
            values = [row[phase]["elapsed_ns"] for row in samples
                      if row["cell"] == full_cell and row["arm"] == role
                      and row[phase]["elapsed_ns"] is not None]
            summaries.append({"phase": phase, "arm": role, "eligible": bool(values),
                              "observations": len(values),
                              "median_ns": statistics.median(values) if values else None,
                              "max_ns": max(values) if values else None})
    return {"candidate": manifest["candidate"], "profile": manifest["profile"],
            "scope": "instrumented component attribution; no complete HTTP/fleet qualification; "
                     "receiver cleanup is identical in both arms, with no cleanup improvement comparison; "
                     "instrumented cleanup callback intervals <=25 ms and one-inflight RIB replies <=200 ms",
            "samples": samples, "summaries": summaries,
            "verdict": "FAIL" if breaches else "PASS",
            "reason": "readiness bar exceeded: " + "; ".join(breaches) if breaches else
                      f"all {len(samples)} retirement legs passed inventory, phase and readiness checks; "
                      "no timing pass bar"}


SUMMARIES = {
    "summarize": ("rustbgpd.recovery-memory.comparison.v2", summarize),
    "summarize-scan": (SCAN_SCHEMA, summarize_scan),
    "summarize-retirement": ("rustbgpd.retirement-timing.v3", summarize_retirement),
}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    observer = sub.add_parser("instrument-observer")
    observer.add_argument("tree", type=Path)
    control_api = sub.add_parser("derive-control-api")
    control_api.add_argument("tree", type=Path)
    normalize = sub.add_parser("normalize-memory-entrypoint")
    normalize.add_argument("path", type=Path)
    manifest = sub.add_parser("check-harness-manifest")
    manifest.add_argument("candidate", type=Path)
    manifest.add_argument("control", type=Path)
    old_drop = sub.add_parser("derive-retirement-control")
    old_drop.add_argument("path", type=Path)
    scope = sub.add_parser("scope-check")
    scope.add_argument("path", type=Path)
    snapshot = sub.add_parser("scope-snapshot")
    snapshot.add_argument("path", type=Path)
    snapshot.add_argument("output", type=Path)
    run = sub.add_parser("run-scope")
    run.add_argument("binary", type=Path)
    run.add_argument("output", type=Path)
    run.add_argument("cell", choices=(*CELLS, "capture-scan", *RETIREMENT_CELLS))
    run.add_argument("cgroup", type=Path)
    run.add_argument("profile", choices=(*PROFILES, "evpn-soak"))
    run.add_argument("clients", type=int)
    run.add_argument("--scan", action="store_true")
    run.add_argument("--retirement", action="store_true")
    run.add_argument("--shuffled-old", action="store_true")
    for name in SUMMARIES:
        summary = sub.add_parser(name)
        summary.add_argument("root", type=Path)
        summary.add_argument("--failed-driver-exit", type=int)
    args = parser.parse_args()
    if args.command in SUMMARIES:
        schema, summary = SUMMARIES[args.command]
        sys.exit(0 if conclude(args.root, schema, summary, args.failed_driver_exit) else 1)
    try:
        if args.command == "instrument-observer":
            instrument_observer(args.tree)
        elif args.command == "derive-control-api":
            derive_control_api(args.tree)
        elif args.command == "normalize-memory-entrypoint":
            normalize_memory_entrypoint(args.path)
        elif args.command == "check-harness-manifest":
            check_harness_manifest_parity(args.candidate, args.control)
        elif args.command == "derive-retirement-control":
            args.path.write_text(retirement_control(args.path.read_text()))
        elif args.command == "scope-check":
            print(json.dumps(scope_values(args.path), sort_keys=True))
        elif args.command == "scope-snapshot":
            snapshot_scope(args.path, args.output)
        else:
            run_scope(
                args.binary,
                args.output,
                args.cell,
                args.cgroup,
                args.profile,
                args.clients,
                scan=args.scan,
                shuffled_old=args.shuffled_old,
                retirement=args.retirement,
            )
    except (InvalidReceipt, OSError, ValueError, KeyError) as error:
        print(f"invalid recovery receipt: {error}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
