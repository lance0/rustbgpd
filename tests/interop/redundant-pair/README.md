# Compare two daemons during maintenance

Run from the repository root on Linux with Python 3.11 or newer. Use fresh
output directories under a private directory. The rollout needs a separate
0.90.4 release executable. Both builds can report the same version, so the
lab prints the binary digests and rejects identical files.

```sh
cargo build --locked --bin rustbgpd --bin rbgp
lab=tests/interop/redundant-pair
out=$(mktemp -d)
python3 -B "$lab/rollout.py" "$out/rollout" "$RELEASE_BINARY"
python3 -B "$lab/histories.py" --out "$out/histories" --seed 1000 --count 300
python3 -B "$lab/validation.py" --output "$out/validation"
python3 -B "$lab/unicast.py" --out "$out/unicast"
python3 -B "$lab/rr_cutover.py" --out "$out/cutover"
python3 -B "$lab/flow.py" --output "$out/flow"
```

The last four commands need Docker. Leave `10.231.141.0/24`,
`10.231.142.0/24`, `10.231.144.0/24`, `10.231.146.0/24`,
`2001:db8:141::/64`, `2001:db8:142::/64` and `2001:db8:146::/64` free. The
vendor labs use the
[older-neighbor adapters](../older-neighbors/) for FRR 10.7.1, BIRD 3.4.1,
GoBGP 4.12.0 and OpenBGPD 9.3. The first run may fetch or build images.

- `rollout.py` upgrades one reflector at a time. It reverses arrival order,
  changes an export policy, checks a refused apply and rolls back one side.
  A post-policy BMP capture tests the [empty member case](../../../docs/cookbook/paired-route-servers.md#inter-rs-consistency-rbgp-diff-advertised).
- `histories.py` feeds four members' updates, withdrawals, refreshes and
  reconnects to two route servers. A clean pair gets only the final inputs.
  Compare received routes, winners and client wire tables at convergence.
  Replay one history with `--seed N --count 1`.
- `validation.py` queries both route servers through a loopback HTTP looking
  glass. Two StayRTR caches start with equal counts and different records.
  Check `result.json` for the validation and export changes after they agree.
- `unicast.py` tests independent route servers and all four combinations
  of shared or distinct cluster IDs with or without an inter-reflector
  session. `rr_cutover.py` runs the [route-reflector cutover and rollback](../../../docs/cookbook/route-reflector.md#cutover-and-rollback)
  procedure from an FRR 10.7.1 reflector pair to a rustbgpd pair across all
  four cluster-ID and inter-pair-session combinations with FRR and BIRD
  clients, IPv4/IPv6/VPNv4 routes, and 10 ms bidirectional UDP probes.
  `flow.py` tests two controllers adding and withdrawing the same
  IPv4 and IPv6 rules, including replay after process loss.
  For OpenBGPD the controller lab counts matching announcements on the
  receiver's interface, clearing the count at controller stop or a new OPEN.
  This measures wire delivery, not the receiver's retained table.

Read zero-, one- and two-path durations as sampled control-plane observations.
A retained path may be stale. A zero-length gap in the report does not rule
out a shorter interruption between samples or establish forwarding behavior.

## Two routers in front of a cluster

Run the [cluster guide](../../../docs/cookbook/kubernetes-clusters.md)
maintenance procedure with real Linux forwarding. This lab uses static
eBGP sessions to two BIRD nodes, one FRR node and one FRR upstream. It
does not run Kubernetes. Use the debug binaries built above and Docker
on Linux. Leave `198.18.147.0/24` and `fd00:147::/64` free or set `--lan`.

```sh
python3 -B "$lab/router.py" --out "$out/router" --seed 7117
python3 -B "$lab/router.py" --out "$out/bulk" --groups 0 --scale
```

Set `--groups N` to change the default of 108 groups. Each block of 18 groups
covers all actions in random order. Use `--actions drift link` to run
specific groups. Read `events.jsonl` for the order, checks and packet counts.
The lab compares both kernel tables, including old table numbers, with
the announced prefixes and expected gateways. It checks the native paths
at each neighbor, `rbgp rib fib`, the table settings, metrics and doctor.

The upstream sends ICMP echo requests every 50 ms per address family.
`best` follows its routing table. Separate marked streams force paths
through router 10 and router 11, including during their downtime. Compare
only `best` with the guide's two-router maintenance results. An echo probes
IP delivery, not application readiness.

`--scale` adds 100,000 IPv4 host routes and a burst of kernel changes.
Allow more time and memory for this run. The lab changes forwarding and
routing rules only in its containers. The routers need `NET_ADMIN` and
the FRR containers also need `SYS_ADMIN` for zebra.

## Overlapping maintenance on two route reflectors

Set `RELEASE_BINARY` to the 0.90.4 executable. Build `rustbgpd` and `rbgp`
with `--release` or pass `--bin target/debug` for the build above. Run one
short history from the repository root:

```sh
python3 -B tests/interop/redundant-pair/day.py \
  --previous "$RELEASE_BINARY" --out "$out/day" --seed 4456
```

Use a Linux host with Docker, VRF, dummy interfaces and `tc` support. The
11 containers share one internal bridge. They need `NET_ADMIN`; the FRR
containers running zebra also need `SYS_ADMIN`. Leave `198.18.245.0/24` and
`fd00:245::/64` free or select a different subnet number with `--lan`.
The first run can build the pinned BIRD and GoBGP images.

Eight clients peer with both reflectors. FRR supplies two exits, a passive
client, a graceful-restart client and a VPN source. BIRD sends unicast routes
and receives Add-Path through a small TCP window. Two GoBGP clients use
RT-Constrain, VPNv4, VPNv6 and EVPN. A ninth client joins and leaves.

Each seed orders four groups of three concurrent operations. They include
a policy reload, an expired confirmed change, a VRF target change, an EVPN
host move, a prepared restart, an upgrade and rollback, graceful shutdown,
a one-second silent link cut, a client restart, a VPNv4 refresh and a
20-second pause. Each group restores the initial inputs. The lab compares
the clients' native paths and attributes with two matching captures from
the fresh pair. It ignores clocks, local path IDs and selection annotations.
It also checks both reflectors' selected routes and `rbgp doctor`.

Read `events.jsonl` in the output directory for the checker mutations,
operation times, path counts and UDP loss per group. Two senders probe
opposite preferred exits every 10 ms. The lab excludes the last 10 ms
of sends and flags any history with a sampling gap over 100 ms. This
checks IPv4 delivery, not VPN or EVPN forwarding.

Use `--size 10000` for 10,000 routes per bulk family instead of 50, and
`--count N` for consecutive seeds. To compare forwarding with FRR reflectors,
replace `--previous "$RELEASE_BINARY"` with `--frr` and use a new output
directory. FRR uses a fixed route-target filter, ordinary process restarts
and a timed policy undo in place of RT-Constrain, version changes,
`prepare-restart` and confirmed apply.

## Overlapping maintenance on two route servers

Build the three binaries and supply the separate 0.90.4 executable as above:

```sh
cargo build --locked --release -p rustbgpd -p rustbgpctl -p rs-config-render \
  --bin rustbgpd --bin rbgp --bin rs-config-render
python3 -B tests/interop/redundant-pair/exchange.py \
  --previous "$RELEASE_BINARY" --out "$out/exchange" --seed 7100
```

The six containers use one internal bridge (`10.78.143.0/24` and
`fd78:143::/64`, adjustable with `--lan`). Use the reflector lab's vendor
images, `NET_ADMIN` and `SYS_ADMIN` for FRR's zebra. Each server has its own RTR cache and
[rendered filters](../../../docs/cookbook/ixp-filter-pipeline.md). FRR, BIRD,
GoBGP and 27 scripted members peer with both servers over IPv4 and IPv6.
Two members send `--size` prefixes per family (default 50); the rest send
one or two accepted prefixes each.

A seed orders five triples. During each triple one small member sends a
marked route once a second to the server that stays up. Another small
member records receipt. A looking glass reads rejected routes throughout.
The lab restores the inputs after each triple, compares all member paths
and both server tables with the fresh pair, checks the four deliberate
rejections and runs `rbgp doctor`. It compares decoded wire attributes
or native router output, excluding clocks, local IDs and selection annotations.
`events.jsonl` records checker mutations, groups and marker delays in
nanoseconds. These include local scheduling and decoding, not forwarding.
`checks2.jsonl` and `checks3.jsonl` retain the doctor reports. Five recent
deliberate session losses can turn a flap check red. The lab requires the
reported count for that address to match the scheduled disconnects.

Use `--count N` for consecutive seeds. To replay selected triples, pass
`--replay` a JSON file such as `[[7100, ["cold", "deny", "slow"]]]`.
Replace `--previous "$RELEASE_BINARY"` with `--bird` for the
[BIRD 2 control](../exchange-filters/). Use a new output directory.
BIRD uses its own fresh tables, ordinary restarts and explicit undo in
place of upgrades and confirmed rollback.

## Overlapping work on two FlowSpec controllers

Use the release binaries and `RELEASE_BINARY` above, Docker on Linux and
the `flow.py` subnets and images. FRR needs `SYS_ADMIN` for zebra.
Leave the bridge gateway free for a
scripted router. The lab keeps the API listeners on the internal bridge.
Run one seed (six groups) from the repository root:

```sh
python3 -m venv .venv
. .venv/bin/activate
pip install grpcio-tools
python -B tests/interop/redundant-pair/controller.py \
  --previous "$RELEASE_BINARY" --out "$out/controller" --seed 8100
```

Each controller keeps its own `wanted-*.json` and injects leased IPv4 and
IPv6 rules. During a burst of 10 to 200 rules, one controller can lose an
RPC reply or stop mid-burst. The other rotates credentials, restarts its
speaker, changes versions or changes export policy. Other events include
a manual deletion, a duplicate, a rate change, overlapping rules, matching
blackhole routes, slow reads, a rule limit and restarts with and without GR.
After the recording router sends Cease at its rule limit, the operator
clears the speaker's [reconnect backoff](../../../docs/reference/operations.md#reset-a-peer-session)
in Idle with `neighbor enable` before the router reconnects.

Before and after withdrawal, compare local intent, selected and advertised
routes with FRR, BIRD, GoBGP and the recording router. Check the source,
destination and traffic rate or BLACKHOLE community. `WatchEvents` covers
sessions and unicast changes. Read the FlowSpec tables after reconnecting
and to detect manual deletions: there is no per-rule FlowSpec event.

`events.jsonl` records the three checker mutations, the groups and sampled
delays in nanoseconds. `add` and `withdraw` are the longest call-to-observation
delays in a group. `last` runs from the end of the burst to the last observed
removal. Sampling includes time spent reading router tables. These checks
say nothing about forwarding. Use `--count 25` for 150 groups or `--replay`
with a JSON array of `begin` objects from the log to isolate a group.
