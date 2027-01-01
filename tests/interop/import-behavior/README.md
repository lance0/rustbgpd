# Compare an import with its source daemon

Run from the repository root on Linux with Python 3.11+, Docker, TCP MD5
support and an unused private /24. Build `rbgp` and `rustbgpd` for Linux.
Have the images in [daemon-comparison](../daemon-comparison/compare.py)
locally: FRR 10.7.1, BIRD 2.20.1 and 3.4.1, GoBGP 4.12.0, Ubuntu 24.04
and Python 3.12 slim. The driver never pulls images.

```sh
cargo build --locked --bin rustbgpd --bin rbgp -p rustbgpd -p rustbgpctl
python3 tests/interop/import-behavior/run.py results --bin-dir target/debug
```

The default runs three cases per source concurrently across sources. Use a
new output directory each time. Add `--count 150 --lanes 4` for the full
matrix (up to 48 containers). Replay one case with `--sources frr --start 52
--count 1`. Sources: `frr`, `bird2`, `bird3`, `go`. Change `--prefix 10.236.126`
if needed. The internal network also uses a derived IPv6 subnet for FRR.

Each case gets fresh daemon processes. The probe offers both unicast families,
a 600-second hold time and bidirectional Add-Path. It sends two IPv4 prefixes,
then two more, to cross small limits. Only peers negotiating IPv4 receive
those updates. IPv6 is checked at session negotiation, not for route delivery.

Read `SOURCE-LANE/INDEX/result.json` alongside `report`, `import.toml`,
`runtime.toml`, `check`, the daemon logs and raw RIB snapshots. `import.toml`
is the unchanged importer output checked by `--check`. `runtime.toml` is the
lab copy used by the imported daemon: only explicit peer or peer-group
`local_address` literals equal to the source transport endpoint are rebound
to the imported container's endpoint; all other bytes, and any other value,
stay as emitted. `a` injects, `x` observes;
`routes` records what each peer received, `accepted` the test prefixes in
the daemon's RIB. `caps.hold` is the daemon's OPEN offer. Increase `--settle`
(seconds per snapshot) for slow machines. These are snapshots, not a proof
of convergence, timer expiry, or restart recovery.

Import errors, failed checks and lab failures exit nonzero. Differences are
observations: compare each with the report and the [migration guide](../../../docs/cookbook/route-server-migration.md).
The lab keeps the default denial of eBGP routes without policy. Untranslated
roles can leave both export views empty.
