# bench/scale

Scale/perf harnesses that back the published perf receipts in `docs/perf/`.

The four harness crates are root-workspace members excluded from
`default-members`. Plain `cargo build` does not build them; `--workspace`
and explicit `-p` commands do. They share the root [`Cargo.lock`](../../Cargo.lock),
so a workspace version bump needs only one lockfile update. CI compiles and
tests each crate explicitly so API drift cannot leave a receipt harness
broken on `main`.

Measured scale binaries use the root `scale` profile, which matches the
standalone workspace's release code generation and debug line tables. They
land in `target/scale/`; debug smoke binaries land in
`target/debug/`.

| Harness | Measures | Backs |
|---|---|---|
| [`rrharness/`](rrharness/) | RibManager flood/churn CPU + memory profiling (manager task in isolation, folded-stack output) | `docs/perf/rebaseline-2026-07.md`, LAN-348 re-profile |
| [`rrtransport/`](rrtransport/) | Fixed real-transport RR correctness smoke plus a gated 1,000-peer × 100,000-route measurement instrument with exact staged/wire classification | CI foundation and LAN-694 measurement campaign; no published claim yet |
| [`reloadstall/`](reloadstall/) | Policy-reload UPDATE-stall at route-server scale (real BGP stub clients vs a running daemon) | `docs/perf/reload-stall-2026-07.md` (LAN-333) |
| [`matrix/`](matrix/) | Sequential same-host rustbgpd, BIRD, and OpenBGPD reload-stall comparison driver, and its [rerun kit](../../docs/how-to/rerun-ixp-matrix.md) for other hosts, which adds GoBGP | `docs/perf/ixp-matrix-2026-07.md` |
| [`enhanced-route-refresh/`](enhanced-route-refresh/) | Real-session one-peer × 100,000-prefix RFC 7313 inventory and memory receipt | `docs/perf/enhanced-route-refresh-2026-07.md` |
| [`irrreload/`](irrreload/) | Full IRR-policy reload matrix plus a two-run, one-collector RFC 9069 dump/live-buffer boundary receipt | IRR reload evidence and BMP Loc-RIB buffer measurement; no general capacity claim |
| [`headline/`](headline/run-campaign.sh) | Multi-arm driver for the headline matrix, IRR reload, and RR1000 cells, plus the extractor for its summary and receipt table | `docs/perf/headline-refresh-*` receipts from 2026-09 onward |
| [`route-server-1000/`](route-server-1000/) | Fixed-shape 1,000-peer rustbgpd route-server retained receipt driver | LAN-508 ([retained receipt](../../docs/perf/route-server-1000-2026-07.md)) |

Build (from repo root):

```text
cargo build --profile scale --locked -p rrharness
cargo build --profile scale --locked -p reloadstall
```

See each harness's `README.md` for its arg contract and run shapes.

These are deliberate manual performance harnesses: CI compiles, lints, and
unit-tests every member (and executes only the `rrtransport` smoke tripwire),
but the measured runs are operator-initiated. The retired
`outbound-prefix-limits`, `config-persistence`, and
`outbound-prefix-limit-scale` members live on as workspace integration tests
(`tests/outbound_prefix_limits.rs`, `tests/config_persistence_lifecycle.rs`)
or as archive pointers in their sealed receipts under `docs/perf/`.

The deterministic CPU and DHAT classifiers, fixtures, and revision-pinned
receipt procedure live in [`rebaseline/`](rebaseline/).

## Quiet-host checks

The EVPN qualification and terminal-debt drivers sample for Rust compilers
during each timed cell. Five other scale drivers use `host-quiet.sh` only at
admission. An accepted quiet TSV from these drivers cannot rule out a compiler
that ran during measurement.

| Driver | Quiet-host sampling |
|---|---|
| `matrix/run-matrix.sh` | Before each selected cell |
| `irrreload/run-irr-reload.sh` | Before each measured cell |
| `enhanced-route-refresh/run-receipt.sh` | Once before daemon launch |
| `reloadstall/run-converged-rejoin.sh` | Before each cell with the quiet gate enabled |
| `rrtransport/run-credit-cells.sh` | Before each measured credit cell |
