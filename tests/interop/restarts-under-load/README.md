# Restart under changing IPv4 routes

Compare what rustbgpd sends with what its neighbors report during repeated route-server and route-reflector restarts. Run from the repository root on a disposable Linux Docker host with Python 3.11 or newer. The [older-neighbor adapters](../older-neighbors/run.py) fetch or build the pinned images. Each history uses a new internal bridge and publishes no ports.

```sh
cargo build --locked --profile ci --bin rustbgpd --bin rbgp
lab=tests/interop/restarts-under-load
python3 -B -m unittest discover -s "$lab"
python3 -Bu "$lab/campaign.py" results --jobs 4
python3 -B "$lab/summarize.py" results/*/rows.jsonl
```

Use a new output directory. For a single history, add `--role rr --first 0 --rounds 1`. Seed 472400 plus twice the round number (plus one for `rr`) sets the order and starting MED. The default runs 14 rounds per role. Each history has 11 completed recoveries and one interrupted start. Docker addresses and reconnect jitter vary. Concurrent histories share the host, so these are observations, not deadlines.

For a separate crash check, use a single helper with no bulk feed. That isolates the three-second grace window from the returning-source wait and the event history from eviction during replay.

```sh
docker run --rm --init --network none --memory=1g \
  -v "$PWD/tests/interop:/interop:ro" \
  -v "$PWD/target/ci/rustbgpd:/usr/local/bin/rustbgpd:ro" \
  -v "$PWD/target/ci/rbgp:/usr/local/bin/rbgp:ro" \
  python@sha256:b70a7fb3e60ceaf202ec9643be7d05cfddd334840ec58c54cda64242d743e41d \
  python -B /interop/restarts-under-load/grace.py
```

## What runs

A supervisor keeps the peers alive and starts the same binary with the same state directory. It uses SIGTERM for an ordinary service restart and runs `rbgp prepare-restart` before a planned one. It also kills the process without warning and enforces a 100 ms stop deadline against a process suspended before SIGTERM. This tests the signals and persistence, not the packaging or systemd unit. See the [package lab](../package-upgrades/README.md) for those.

The first crash has no restart marker. The middle cases include two prepared restarts separated by convergence, a second crash with the source still away, SIGTERM after SIGHUP starts a policy change, a policy change while stopped, a rejected startup followed by a corrected configuration, and a crash with a pending confirmed change. The ordinary stop comes last. Repeated administrative shutdowns can leave a passive peer in Idle beyond the next restart window.

The source offers 99,998 fixed /32s, one new /32 per start and a /32 with a changing MED. Its clock advances at 20 ticks per second, including during outages. It sends the current value after each table dump and keeps updating it while connected. An export policy alternately removes or restores `20.0.0.0/32`. Three small receivers (plain GR, LLGR with a one-second replay window, and no GR) take the full export. Five external neighbors take the first 128 fixed prefixes, the generation prefix and the changing route, subject to that policy. A separate API route and a drain on the non-GR receiver exercise runtime state. Each recovered service must also retain configuration history. The rollback case compares the restored file with the saved normalized snapshot and the backup with the unconfirmed candidate.

## Reading the evidence

`rows.jsonl` contains monotonic times, both OPENs, close notifications, route differences at End-of-RIB, and state checks. In `returning`, `first` records the interrupted start. Its missing source is intentional. The timing table starts at the final stop signal and ends at the two initial KEEPALIVEs (`Up`) or the first exact fresh prefix set (`Right`). The source receives an empty export. For the five external neighbors, `Right` also requires a matching table sample. The driver separately requires a newer MED after replay. The small receivers check fresh messages, not a forwarding table.

The observer samples FRR and GoBGP global tables, BIRD protocol routes and OpenBGPD inbound routes, waiting 50 ms between queries. Gaps shorter than a query interval can escape detection. `missing` lists routes expected on both sides of a restart. `stale_after_eor` records old prefixes in samples begun after the marker crossed the link. A sample can precede the neighbor's processing of that marker. Neither a sample nor an OPEN proves what traffic did.

The summary also shows `returning (both stops)` from the first signal. An ordinary restart that misses the 45-second wire check gets another 90 seconds of observation. `late` lists receivers without a complete fresh export at the first check. A timeout ends the history; keep the failed log alongside the completed rows. The summary only includes completed rows.

Review flagged rows against the [restart rules](../../../docs/reference/configuration.md#planned-restart-wait-for-returning-neighbors). A cold start, a receiver advertising Restart State, and a session without GR do not owe the same wait as a returning helper. A successful final comparison does not clear a transient difference.
