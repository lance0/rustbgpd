#!/usr/bin/env python3
"""Generate the daemon-side scenario the reloadstall harness drives.

The harness (`src/main.rs`) is only the client side: N real BGP stub
sessions that dial a *running* rustbgpd route server. This script emits the
route server it dials — a config with N route-server-client neighbors and
the two `.rpol` policy generations the harness alternates on each SIGHUP —
so the receipt in `docs/perf/reload-stall-2026-07.md` reproduces from the
repo alone.

Addressing MUST match `src/main.rs`: stub `i` binds source
`127.1.(i//200).(i%200+1)` (`stub_addr`) with ASN `64512+i` (`stub_asn`)
and BGP-id `240.1.x.y` (higher than the daemon's router-id, so the inbound
connection wins RFC 4271 §6.8 collision resolution against the daemon's
active dial to the unreachable stub port 179). The base table lives in
`20.0.0.0 .. 26.x` (`base_prefix`). In historical mode, the import-chain
reject prefix changes between two out-of-table values, so the import change is
content-real and fires Route Refresh but remains output-neutral. In explicit
`changed_peers` mode, `member-in` is byte-for-byte stable and only the selected
observers' effective export chain changes.

Both generations define the same policy names. `member-out` changes body;
`member-in` changes only in historical mode, and explicit mixed mode also
defines a content-stable `stable-out`. Only one file is loaded at a time
(copied over the live file per reload), so there is no shared-namespace
collision and the TOML chain-name references stay valid across swaps.

Usage:
    gen-scenario.py <n_peers> <out_dir> [listen_port] [changed_peers]

Emits into <out_dir>: config.toml, member.rpol (live, starts as gen-a),
gen-a.rpol (community 65400:1000), gen-b.rpol (community 65400:2000).
Marker communities deliberately avoid the RS ASN's administrator space:
rs_control_communities defaults on for the route-server-client neighbors,
and RS-administered standard communities are control forms scrubbed from
the wire (which would hide the generation markers from the observers).
The optional `changed_peers` selects the first N neighbors whose effective
export chain changes. The remaining neighbors receive a content-stable
per-neighbor `stable-out` chain, while the import chain remains content-stable
for every neighbor. Omitting it preserves the historical changed-import-plus-
export scenario. The mixed export-only receipt uses 700 peers, 600 changed
peers, 400400 total prefixes (harness arg), and port 1790.

Soak extension (route-server flagship soak): setting BOTH
`GEN_TRIP_MAX_PREFIXES` and `GEN_TRIP_RESTART_SECONDS` in the environment adds
`max_prefixes` / `max_prefix_restart_seconds` to neighbor 0 — the harness's
designated max-prefix trip member. Absent (the default), the emitted config is
byte-for-byte the historical one.

Soak extension (route-reflector flagship soak): setting `GEN_IBGP_RR_ASN`
(1..=65535 — the harness stubs OPEN with it as a u16 `my_as`) emits an iBGP
route-reflector scenario instead: `asn = <value>` with `cluster_id` set to the
router-id, every neighbor `remote_asn = <value>` + `route_reflector_client =
true` (never `route_server_client`), and NO `[policy]` section — iBGP is
outside RFC 8212's default-deny, reflection needs no policy, and the RR soak
runs zero reloads (the `.rpol` files are still written to satisfy the
harness's positional arg contract; the daemon never loads them). Mutually
exclusive with the trip knobs. Absent (the default), the emitted config is
byte-for-byte the historical one.

EVPN route-reflector extension (EVPN RR soak): `GEN_EVPN=1` together with
`GEN_IBGP_RR_ASN` gives every neighbor `families = ["l2vpn_evpn"]` and a
`description` ending in the reload generation, and additionally writes
`config-gen-a.toml` (identical to `config.toml`) and `config-gen-b.toml`,
whose only difference is the description suffix. Copying one over
`config.toml` and sending SIGHUP is a content-real, session-neutral reload: a
description edit is a hot neighbor update. The clients are
`bench/evpn-load`'s `evpn-rr-soak` driver, which uses the same addressing.

Dual-stack extension: setting `GEN_DUALSTACK=1` gives every neighbor
`families = ["ipv4_unicast", "ipv6_unicast"]`, matching the harness's
`RELOADSTALL_DUALSTACK=1` stubs (IPv6 base table `3001:HHHH:LLLL::/48`,
`base_prefix6`). Absent, the emitted config is byte-for-byte the historical
IPv4-only one. Inventory counts belong to the harness: its optional
`RELOADSTALL_IPV4_PREFIXES` changes the mix without changing this config.

Update-wait extension: `GEN_UPDATE_WAIT=1` adds two route-server neighbors after
the fleet for the harness's `RELOADSTALL_UPDATE_WAIT=1` probe: a source (stub
index `n_peers`) whose import chain admits only `198.18.0.0/24` and whose
export chain rejects everything, and a witness (`n_peers + 1`) with the
reverse. Only the pair's own chains isolate it: fleet chains get no probe
term, because any export denial in a member's group rules out the daemon's
clean shared reload transition. The pair's chains are identical in both
generations, so no reload touches them. It defaults to
`RELOADSTALL_UPDATE_WAIT`. Absent, the emitted files are byte-for-byte the
historical ones.

Quiet-probe extension: `GEN_QUIET_PROBE=1` (default `RELOADSTALL_QUIET_PROBE`,
requires `GEN_UPDATE_WAIT=1`) adds a quiet source at stub index `n_peers + 2`
beside the update-wait pair. It admits only `198.18.1.0/24` and sends nothing
back, so fleet rows never reach it; the witness export chain admits both probe
prefixes while its import chain still sends nothing. A pacing leg turns the
runtime train off (`RELOADSTALL_UPDATE_WAIT=0`), leaving the same three
sessions silent. Fleet chains gain no probe term, export denial, control
community or named set, and the trio's chains are identical in both
generations. Absent, the emitted files are byte-for-byte the historical ones.

Filtering extension: setting `GEN_FILTER_COUNT=K` (K >= 1) makes generation B
a filtering change instead of a permit-set-preserving one: `member-out`
rejects the named prefix-set `filtered` (base indexes `0..K` of every emitted
family, i.e. the head of member 0's slice) before tagging, while generation A
stays permit-everything. Matches the harness's `RELOADSTALL_FILTER_COUNT=K`
withdraw/leak/bystander accounting. Absent, both generations are
permit-set-preserving as before.

RPKI extension: setting `GEN_RPKI_CACHE` to a numeric IPv4 `address:port` or
bracketed IPv6 `[address]:port` adds that RTR cache and rejects RPKI-invalid
routes in the shared import policy for every route-server member. It does not
start a cache or inject VRP updates. It is incompatible with iBGP-RR mode,
which has no import policy.

Heterogeneous export extension: `GEN_EXPORT_PAIRS=G` (mixed mode only,
1 <= G <= changed_peers) splits the changed peers into G contiguous groups
(quotient/remainder: the first `changed_peers % G` groups get one extra peer).
Group 0 keeps the global `member-out`; group k >= 1 gets a per-neighbor
`member-out-k` chain that adds the generation community plus the constant
`65401:k`, so every group is a distinct export-policy pair for the daemon's
cohort selection. The initial cohort is group 0 (`ceil(changed_peers / G)`
peers, when that is at least 2). Other pairs can each run a clean transition
inside the remainder: G=7 at 700 changed gives cohort 100 and remainder 600;
G=changed_peers gives cohort 0 and remainder changed_peers.
Pairs with the harness's `RELOADSTALL_EXPORT_PAIRS=G`. G=1 or absent emits
the historical files byte-for-byte.

Ungrouped export extension: `GEN_EXPORT_PEER_CONTEXT=1` (mixed mode only)
puts a first `peer-gate` term in `member-out` and every `member-out-k`, in
both generations, that rejects routes toward peer AS 64496, which no stub
uses. The term reads peer context, so the daemon never update-groups a changed
peer: the cohort cannot take the shared transitions and goes through the
authoritative batch's per-member path, the cohort shape of ungrouped,
per-client-best and private-family peers. Stable peers keep `stable-out` and
stay grouped. Absent or 0 emits the files unchanged.

MRT extension: `GEN_MRT=1` adds an `[mrt]` section writing uncompressed dumps
to `<out_dir>/mrt` with a one-day interval, so a run takes dumps only when it
asks for one with `rbgp mrt-dump`. Works with every other shape. Absent or 0,
the emitted config is unchanged.

`RELOADSTALL_NEIGHBOR_CHURN=1` reserves the next stub address for a dynamic
GR source in the IPv4 route-server soak. It receives no table.

Converged-rejoin extension: `GEN_CONVERGED_REJOIN=1` explicitly enables IPv4
GR helper retention with a 180-second disconnected window and 360-second
post-reconnect EoR window, matching `--converged-rejoin`. This is a harness
control-plane fixture, not evidence of forwarding survival.
"""
import ipaddress
import os
import pathlib
import sys

if len(sys.argv) < 3:
    sys.exit(__doc__)

n_peers = int(sys.argv[1])
out = pathlib.Path(sys.argv[2])
port = int(sys.argv[3]) if len(sys.argv) > 3 else 1790
changed_peers = int(sys.argv[4]) if len(sys.argv) > 4 else n_peers
if not 0 < changed_peers <= n_peers:
    sys.exit(f"changed_peers must be in 1..={n_peers}, got {changed_peers}")
mixed_export_only = len(sys.argv) > 4
trip_max_prefixes = os.environ.get("GEN_TRIP_MAX_PREFIXES")
trip_restart_seconds = os.environ.get("GEN_TRIP_RESTART_SECONDS")
if (trip_max_prefixes is None) != (trip_restart_seconds is None):
    sys.exit("GEN_TRIP_MAX_PREFIXES and GEN_TRIP_RESTART_SECONDS must be set together")
if trip_max_prefixes is not None:
    trip_max_prefixes = int(trip_max_prefixes)
    trip_restart_seconds = int(trip_restart_seconds)
    if trip_max_prefixes < 1 or trip_restart_seconds < 1:
        sys.exit("GEN_TRIP_MAX_PREFIXES and GEN_TRIP_RESTART_SECONDS must be positive")
flagship = os.environ.get("RELOADSTALL_FLAGSHIP") == "1"
dualstack = flagship or os.environ.get("GEN_DUALSTACK") == "1"
filter_count = int(os.environ.get("GEN_FILTER_COUNT", "0"))
if filter_count < 0:
    sys.exit("GEN_FILTER_COUNT must be non-negative")
ibgp_rr_asn = os.environ.get("GEN_IBGP_RR_ASN")
if ibgp_rr_asn is not None:
    ibgp_rr_asn = int(ibgp_rr_asn)
    if not 0 < ibgp_rr_asn < 65536:
        sys.exit("GEN_IBGP_RR_ASN must be in 1..=65535 (stub OPENs carry it as u16)")
    if trip_max_prefixes is not None:
        sys.exit("GEN_IBGP_RR_ASN is mutually exclusive with the GEN_TRIP_* knobs")
evpn = os.environ.get("GEN_EVPN", "0")
if evpn not in ("0", "1"):
    sys.exit("GEN_EVPN must be 0 or 1")
evpn = evpn == "1"
if evpn and (ibgp_rr_asn is None or dualstack or filter_count):
    sys.exit("GEN_EVPN requires GEN_IBGP_RR_ASN and excludes GEN_DUALSTACK/GEN_FILTER_COUNT")
# Defaults to the harness knob, so one variable configures both sides.
update_wait = os.environ.get("GEN_UPDATE_WAIT", os.environ.get("RELOADSTALL_UPDATE_WAIT", "0"))
if update_wait not in ("0", "1"):
    sys.exit("GEN_UPDATE_WAIT must be 0 or 1")
update_wait = update_wait == "1"
neighbor_churn = os.environ.get("RELOADSTALL_NEIGHBOR_CHURN", "0")
if neighbor_churn not in ("0", "1"):
    sys.exit("RELOADSTALL_NEIGHBOR_CHURN must be 0 or 1")
neighbor_churn = neighbor_churn == "1"
if neighbor_churn and (trip_max_prefixes is None or (dualstack and not flagship)
                       or update_wait or n_peers >= 51200):
    sys.exit("neighbor churn needs IPv4 trip mode and one free stub address")
# Defaults to the harness knob, so one variable configures both sides.
quiet_probe = os.environ.get("GEN_QUIET_PROBE", os.environ.get("RELOADSTALL_QUIET_PROBE", "0"))
if quiet_probe not in ("0", "1"):
    sys.exit("GEN_QUIET_PROBE must be 0 or 1")
quiet_probe = quiet_probe == "1"
if quiet_probe and not update_wait:
    sys.exit("GEN_QUIET_PROBE requires GEN_UPDATE_WAIT=1")
if quiet_probe and ibgp_rr_asn is not None:
    sys.exit("GEN_QUIET_PROBE needs the route-server policy section; it excludes GEN_IBGP_RR_ASN")
if update_wait and ibgp_rr_asn is not None:
    sys.exit("GEN_UPDATE_WAIT needs the route-server policy section; it excludes GEN_IBGP_RR_ASN")
converged_rejoin = os.environ.get("GEN_CONVERGED_REJOIN", "0")
if converged_rejoin not in ("0", "1"):
    sys.exit("GEN_CONVERGED_REJOIN must be 0 or 1")
converged_rejoin = converged_rejoin == "1"
rpki_cache = os.environ.get("GEN_RPKI_CACHE")
mrt = os.environ.get("GEN_MRT", "0")
if mrt not in ("0", "1"):
    sys.exit("GEN_MRT must be 0 or 1")
mrt = mrt == "1"
if converged_rejoin and (dualstack or filter_count or ibgp_rr_asn is not None
                         or trip_max_prefixes is not None or mixed_export_only
                         or rpki_cache is not None):
    sys.exit("GEN_CONVERGED_REJOIN requires the disjoint all-peer IPv4 route-server shape")
if rpki_cache is not None:
    if ibgp_rr_asn is not None:
        sys.exit("GEN_RPKI_CACHE is incompatible with GEN_IBGP_RR_ASN")
    try:
        if rpki_cache.startswith("["):
            host, port_text = rpki_cache[1:].split("]:", 1)
            if "%" in host:
                raise ValueError("scoped IPv6 addresses are not supported")
            ipaddress.IPv6Address(host)
        else:
            host, port_text = rpki_cache.rsplit(":", 1)
            ipaddress.IPv4Address(host)
        port_number = int(port_text) if port_text.isascii() and port_text.isdecimal() else 0
        if not 1 <= port_number <= 65535:
            raise ValueError("port must be in 1..=65535")
    except ValueError:
        sys.exit("GEN_RPKI_CACHE must be numeric IPv4 address:port or "
                 "[IPv6 address]:port with port in 1..=65535")
export_pairs = int(os.environ.get("GEN_EXPORT_PAIRS", "1"))
export_peer_context = os.environ.get("GEN_EXPORT_PEER_CONTEXT", "0")
if export_peer_context not in ("0", "1"):
    sys.exit("GEN_EXPORT_PEER_CONTEXT must be 0 or 1")
export_peer_context = export_peer_context == "1"
if export_peer_context and not (mixed_export_only and ibgp_rr_asn is None):
    sys.exit("GEN_EXPORT_PEER_CONTEXT requires mixed mode (changed_peers given, no GEN_IBGP_RR_ASN)")
if export_pairs != 1 and not (mixed_export_only and ibgp_rr_asn is None
                              and 1 <= export_pairs <= changed_peers):
    sys.exit(f"GEN_EXPORT_PAIRS requires mixed mode (changed_peers given, no GEN_IBGP_RR_ASN) "
             f"and 1..={changed_peers}, got {export_pairs}")
# Changed peer i -> export pair: contiguous quotient/remainder groups.
pair_quotient, pair_extra = divmod(changed_peers, export_pairs)
pair_of = [k for k in range(export_pairs) for _ in range(pair_quotient + (k < pair_extra))]
# The initial cohort is the largest group (group 0 wins ties by peer key).
export_cohort = len([k for k in pair_of if k == 0])
export_cohort = export_cohort if export_cohort >= 2 else 0
out.mkdir(parents=True, exist_ok=True)
rundir = out.resolve()

# The gRPC UDS path lives under rundir and is bound with bind(2), which caps
# sun_path at ~108 bytes (SUN_LEN). A long out_dir (e.g. a deep scratchpad)
# makes the daemon fail to bind and shut down; fail here instead. Keep out_dir
# short, e.g. /tmp/rls/full.
sock = f"{rundir}/grpc.sock"
if len(sock.encode()) > 100:
    sys.exit(f"grpc.sock path too long for SUN_LEN ({len(sock)} bytes): {sock}\n"
             f"pass a shorter <out_dir> (e.g. /tmp/rls/full).")

# RFC 6996 private four-octet ASN, disjoint from every supported stub ASN.
GLOBAL_ASN = 4200000000


def stub_addr(i: int) -> str:
    return f"127.1.{i // 200}.{i % 200 + 1}"


def stub_asn(i: int) -> int:
    return 64512 + i


# Base-table prefix for global route index `idx`; MUST match the harness's
# `base_prefix` / `base_prefix6`.
def base_prefix(idx: int) -> str:
    return f"{20 + (idx >> 16)}.{(idx >> 8) & 0xFF}.{idx & 0xFF}.0/24"


def base_prefix6(idx: int) -> str:
    return f"3001:{idx >> 16:x}:{idx & 0xFFFF:x}::/48"


# Named filter set for the filtering generation: the first `filter_count`
# base indexes of every emitted family (member 0's slice head).
filtered_prefixes = [base_prefix(i) for i in range(filter_count)]
if dualstack:
    filtered_prefixes += [base_prefix6(i) for i in range(filter_count)]


# (filename, import-reject prefix, export community) per generation. The mixed
# mode deliberately keeps the import body equal so its selected changed-member
# cohort is genuinely export-only.
#
# Marker communities MUST NOT be RFC 7947 §2.3.2 control forms: the config's
# route-server-client neighbors default rs_control_communities on, and
# standard communities under administrator 0 or a 16-bit RS ASN, plus large
# communities under the four-octet GLOBAL_ASN, are scrubbed from the wire
# toward enabled members. 65400 may be a stub ASN; it is neither 0 nor
# GLOBAL_ASN (a four-octet ASN cannot administer a standard community), so the
# harness markers pass through.
GENERATIONS = [
    ("gen-a.rpol", "192.0.2.0/24", "65400:1000"),
    (
        "gen-b.rpol",
        "192.0.2.0/24" if mixed_export_only else "198.51.100.0/24",
        "65400:2000",
    ),
]

pacing_deny = os.environ.get("RELOADSTALL_PACING_DENY", "0")
if pacing_deny not in ("0", "1") or (pacing_deny == "1" and os.environ.get("RELOADSTALL_PACING_WINDOWS") != "1"):
    sys.exit("RELOADSTALL_PACING_DENY requires the pacing windows cell")

for fname, reject_prefix, community in GENERATIONS:
    if mixed_export_only:
        policy_description = f"""# member-in is byte-for-byte stable across generations.
# Only the first {changed_peers} observers use member-out, whose community changes;
# the remaining observers use the content-stable stable-out chain."""
    else:
        policy_description = f"""# member-in rejects one out-of-table prefix ({reject_prefix} is outside the
# announced 20.0.0.0-26.x base table), so the import chain is content-real:
# reinstalled per peer, Route Refreshes fire, and routes re-enter the new chain.
# member-out tags every advertised route with the generation community."""
    # Filtering generation (B only): reject the named set before tagging, so
    # observers must see those prefixes withdrawn and everything else re-tagged.
    filtering = fname == "gen-b.rpol" and filter_count > 0
    filter_set = (
        f"prefix-set filtered {{ {', '.join(filtered_prefixes)} }}\n\n" if filtering else ""
    )
    filter_term = (
        "    term drop-filtered { if route.prefix in filtered { reject } }\n" if filtering else ""
    )
    if pacing_deny == "1":
        filter_term += "    term stable-denial { if route.prefix == 20.0.0.0/24 { reject } }\n"
    for i, prefix in enumerate(os.environ.get("GEN_IXP_DENIED", "").split()):
        filter_term += f"    term ixp-{i} {{ if route.prefix == {prefix} {{ reject }} }}\n"
    # Reads peer context, so no changed peer is update-grouped; matches no stub.
    if export_peer_context:
        filter_term = "    term peer-gate { if peer.asn == 64496 { reject } }\n" + filter_term
    # Every changed pair rejects the filtered set, like member-out.
    pair_policies = "".join(
        f"""
policy member-out-{k} {{
{filter_term}    term tag {{ add community {community}; add community 65401:{k}; accept }}
}}
"""
        for k in range(1, export_pairs)
    )
    stable_policy = pair_policies + """

policy stable-out {
    term tag { add community 65400:9000; accept }
}
""" if mixed_export_only else ""
    if flagship and ibgp_rr_asn is None:
        stable_policy += f"""
prefix-set contested {{ 198.19.0.0/24, 198.19.1.0/24 }}
policy selective-out {{
    term deny-winner {{ if route.prefix in contested && route.origin-as == {stub_asn(4)} {{ reject }} }}
    term tag {{ add community {community}; accept }}
}}
"""
    probe_policies = ""
    if update_wait:
        probe_policies = """
policy probe-only {
    term probe { if route.prefix == 198.18.0.0/24 { accept } }
    term rest { reject }
}
"""
        if quiet_probe:
            probe_policies += """
policy quiet-only {
    term quiet { if route.prefix == 198.18.1.0/24 { accept } }
    term rest { reject }
}

policy probe-forward {
    term probe { if route.prefix == 198.18.0.0/24 { accept } }
    term quiet { if route.prefix == 198.18.1.0/24 { accept } }
    term rest { reject }
}
"""
    if update_wait or neighbor_churn:
        probe_policies += """
policy probe-none {
    term rest { reject }
}
"""
    rpki_term = (
        "    term reject-rpki-invalid { if route.rpki == invalid { reject } }\n"
        if rpki_cache is not None else ""
    )
    (out / fname).write_text(
        f"""# reload-stall policy generation - generated by gen-scenario.py.
#
{policy_description}
# The harness samples the export community to confirm the live generation.
{filter_set}policy member-in {{
    term drop-blocked {{ if route.prefix == {reject_prefix} {{ reject }} }}
{rpki_term}    term default {{ accept }}
}}

policy member-out {{
{filter_term}    term tag {{ add community {community}; accept }}
}}
{stable_policy}{probe_policies}
"""
    )

# The live file starts as generation A; the harness copies gen-a/gen-b over it.
(out / "member.rpol").write_text((out / "gen-a.rpol").read_text())

config = [
    "# reload-stall route-server scenario — generated by gen-scenario.py."
    if ibgp_rr_asn is None
    else "# reload-stall iBGP route-reflector scenario — generated by gen-scenario.py.",
    "# Stock daemon config: worker_threads unset => min(CPU, 8), matching the",
    "# receipt. Start load-gated (1-min loadavg < 2.0), --release.",
    "",
    # Declare the existing posture explicitly so strict checks are clean.
    "config_epoch = 1" if ibgp_rr_asn is None and rpki_cache is None else "config_epoch = 2",
    "",
    "[global]",
    f"asn = {GLOBAL_ASN if ibgp_rr_asn is None else ibgp_rr_asn}",
    'router_id = "10.0.0.1"',  # < 240.1.x.y so the stubs win collision resolution
    *([] if ibgp_rr_asn is None else ['cluster_id = "10.0.0.1"']),
    "ebgp_requires_policy = false"
    if ibgp_rr_asn is None and rpki_cache is None else "ebgp_requires_policy = true",
    f"listen_port = {port}",
    f'runtime_state_dir = "{rundir}"',
    "",
    "[global.telemetry]",
    'log_format = "json"',  # reload wall time comes from the JSON "config reload complete" line
    # /metrics + /readyz endpoint. The actor-poll histogram
    # (bgp_rib_policy_transition_actor_poll_duration_seconds, partitioned by
    # poll_kind bounded/prefix_snapshot/finalize) and the 200 ms core-readiness
    # probe are scraped here for the actor-ceiling receipt.
    'prometheus_addr = "127.0.0.1:9179"',
    "",
    "[global.telemetry.grpc_uds]",
    # The `rbgp health` control-query probe dials this owner-only socket and
    # authorizes as the implicit local-operator — no [security.grpc] needed.
    f'path = "{rundir}/grpc.sock"',
    "",
    # iBGP-RR mode: no [policy] section at all. iBGP is outside RFC
    # 8212's default-deny, reflection needs no export chain, and the RR
    # soak runs zero policy reloads.
    *(
        [
            "[policy]",
            'rpol_files = ["member.rpol"]',
            'import_chain = ["member-in"]',
            'export_chain = ["member-out"]',
            "",
        ]
        if ibgp_rr_asn is None
        else []
    ),
    *(
        ["[rpki]", "[[rpki.cache_servers]]", f'address = "{rpki_cache}"', ""]
        if rpki_cache is not None else []
    ),
    *(
        ["[mrt]", f'output_dir = "{rundir}/mrt"', "dump_interval = 86400", ""]
        if mrt else []
    ),
]
for i in range(n_peers):
    neighbor = [
        "[[neighbors]]",
        f'address = "{stub_addr(i)}"',
        f"remote_asn = {stub_asn(i) if ibgp_rr_asn is None else ibgp_rr_asn}",
        "route_server_client = true" if ibgp_rr_asn is None
        else "route_reflector_client = false" if flagship and i in (4, 5)
        else "route_reflector_client = true",
        'families = ["l2vpn_evpn"]' if evpn
        else 'families = ["ipv4_unicast", "ipv6_unicast"]' if dualstack
        else 'families = ["ipv4_unicast"]',
        "hold_time = 180",
    ]
    if flagship:
        if i == 2:
            neighbor.append("graceful_restart = false")
        else:
            neighbor += ["graceful_restart = true", "gr_peer_restart_time_max = 30",
                         "gr_stale_routes_time = 60", f"llgr_stale_time = {0 if i == 3 else 60}"]
        if ibgp_rr_asn is None and i in (6, 9):
            neighbor.append("per_client_best = true")
            if i == 6:
                neighbor.append('export_policy_chain = ["selective-out"]')
        if ibgp_rr_asn is not None and i == 6:
            neighbor.append("add_path = { send = true, send_max = 2 }")
    if evpn:
        neighbor.append(f'description = "evpn-rr-client-{i} gen-a"')
    if converged_rejoin:
        neighbor += ["graceful_restart = true", "gr_peer_restart_time_max = 180",
                     "gr_stale_routes_time = 360"]
    if i == 0 and trip_max_prefixes is not None:
        # The soak's designated trip member: the harness announces over
        # this bound and rides the Cease teardown + timed restart.
        neighbor.append(f"max_prefixes = {trip_max_prefixes}")
        neighbor.append(f"max_prefix_restart_seconds = {trip_restart_seconds}")
    if i >= changed_peers:
        neighbor.append('export_policy_chain = ["stable-out"]')
    elif pair_of[i] > 0:
        neighbor.append(f'export_policy_chain = ["member-out-{pair_of[i]}"]')
    config += neighbor + [""]
if update_wait:
    # Train source, witness, then quiet source; route-server transparency keeps
    # the sequence MED. The witness admits both probe prefixes and sends none.
    pairs = [(n_peers, ("probe-only", "probe-none")),
             (n_peers + 1, ("probe-none", "probe-forward" if quiet_probe else "probe-only"))]
    if quiet_probe:
        pairs.append((n_peers + 2, ("quiet-only", "probe-none")))
    for i, (import_chain, export_chain) in pairs:
        config += [
            "[[neighbors]]",
            f'address = "{stub_addr(i)}"',
            f"remote_asn = {stub_asn(i)}",
            "route_server_client = true",
            'families = ["ipv4_unicast", "ipv6_unicast"]' if dualstack
            else 'families = ["ipv4_unicast"]',
            "hold_time = 180",
            f'import_policy_chain = ["{import_chain}"]',
            f'export_policy_chain = ["{export_chain}"]',
            "",
        ]
if neighbor_churn:
    config += [
        "[peer_groups.churn]",
        "route_server_client = true",
        'families = ["ipv4_unicast"]',
        "graceful_restart = true",
        "max_prefixes = 2",
        'export_policy_chain = ["probe-none"]',
        "",
        "[[dynamic_neighbors]]",
        f'prefix = "{stub_addr(n_peers)}/32"',
        f"remote_asn = {stub_asn(n_peers)}",
        'peer_group = "churn"',
        "",
    ]
(out / "config.toml").write_text("\n".join(config))
if evpn:
    text = "\n".join(config)
    (out / "config-gen-a.toml").write_text(text)
    (out / "config-gen-b.toml").write_text(text.replace(' gen-a"', ' gen-b"'))

trip_note = (
    f", trip_member_0(max_prefixes={trip_max_prefixes}, "
    f"max_prefix_restart_seconds={trip_restart_seconds})"
    if trip_max_prefixes is not None
    else ""
)
rr_note = (
    f", ibgp_rr(asn={ibgp_rr_asn}, cluster_id=10.0.0.1, no policy section)"
    if ibgp_rr_asn is not None
    else ""
)
dualstack_note = ", dualstack(ipv4_unicast+ipv6_unicast)" if dualstack else ""
if evpn:
    dualstack_note += ", evpn(l2vpn_evpn, config-gen-a.toml, config-gen-b.toml)"
filter_note = (
    f", filter(gen-b rejects {len(filtered_prefixes)} named prefixes: base indexes 0..{filter_count} per family)"
    if filter_count > 0
    else ""
)
if export_peer_context:
    filter_note += ", export_peer_context(changed chains ungrouped)"
if update_wait:
    filter_note += f", update_wait(source={stub_addr(n_peers)}, witness={stub_addr(n_peers + 1)})"
if quiet_probe:
    filter_note += (f", quiet_probe(source={stub_addr(n_peers + 2)}, "
                    f"witness={stub_addr(n_peers + 1)})")
if export_pairs > 1:
    filter_note += (
        f", export_pairs={export_pairs}(cohort={export_cohort}, "
        f"remainder={changed_peers - export_cohort})"
    )
print(
    f"wrote {rundir}/config.toml ({n_peers} neighbors), member.rpol, "
    f"gen-a.rpol, gen-b.rpol; listen_port={port}, changed_peers={changed_peers}, "
    f"stable_peers={n_peers - changed_peers}, grpc_uds={rundir}/grpc.sock{trip_note}{rr_note}{dualstack_note}{filter_note}"
)
