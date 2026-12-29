# Random histories for the FlowSpec controller role

Run from the repository root on Linux with Python 3.11 or newer:

```sh
cargo build --locked --bin rustbgpd
python3 -m venv .venv
. .venv/bin/activate
pip install grpcio-tools googleapis-common-protos
python tests/interop/flowspec-histories/run.py --short
python tests/interop/flowspec-histories/run.py --seed 42 --count 1 --keep
python tests/interop/flowspec-histories/run.py --seed 0 --count 2000 --jobs 16
```

The short form runs the documented-limit preflight and seeds 0 through 2 in
under a minute. The long form runs at least 2,000 fixed-seed histories.

Each history starts an isolated daemon, two controller channels and four
loopback BGP receivers (IPv4 and IPv6 FlowSpec SAFI 133, mixed with IPv4/IPv6
unicast). It covers plain, leased and guarded rules from both controllers;
lease renewal, boundary expiry and a controller channel loss; mutation windows
used, reused and expired; lost answers with idempotent retry; unicast and
FlowSpec leases in one owner; receiver leaves with and without Cease, with
Graceful Restart on and off; a receiver without one family; an outbound unicast
prefix limit; SIGHUP export-policy reloads; config transactions that confirm,
abort or time out while leases run; prepared and unprepared daemon restarts;
and invalid inputs.

The reference model in `reference.py` is built from
`docs/reference/v1-stable-contract.md`, `docs/reference/api.md`, the protobuf
comments and RFC 8955/8956. After every step it compares:

- the call outcomes, gRPC codes and `ErrorInfo` reasons;
- `ListFlowSpecRoutes` selected, retained-local-intent and advertised views,
  including paging and all three family selectors;
- `ListInjectionLeases`, `ListLeasedKeys` and
  `ListPathExportDispositions`/`BatchListFlowSpecExportDispositions`;
- the decoded wire table of each receiver through the independent Python
  decoder in `tests/interop/daemon-comparison/wire.py`;
- Prometheus gauges/counters and the structured `grpc_authz` audit lines,
  including request summaries.

At the end a fresh daemon receives the surviving receiver announcements and
local rules, and its wire tables, listings, lease keys and export dispositions
must match the original daemon.

The preflight runs every documented invalid input once with a state-unchanged
check and reuses the shared capacity probe for the 64 owner, 16,384 key, 64
owner-window, 4,096 global-window and 64 watch-stream limits. It checks that
neither a refused key/owner/window call nor a refused stream changes state or
consumes a stream slot.

On failure the seed, directory, executed step prefix, daemon log and captured
UPDATEs are kept. `--skip-preflight` shortens a rerun after the preflight has
already passed, and `--bin-dir` selects binaries outside `target/debug`.
