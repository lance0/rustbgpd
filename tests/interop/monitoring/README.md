# Live monitoring checks

Run from the repository root on Linux with Docker, Python 3.11+ and PyYAML.
The host must be able to reach containers on a private Docker bridge. The
lab publishes no ports. It uses `prom/prometheus:v3.17.0`,
`grafana/grafana:13.4.1`, `quay.io/frrouting/frr@sha256:e995beaa50fdc9edb35eadcfefa29b7f062cc06f2b812613789b68fa541554d2`, `ubuntu:26.04`
and the local BIRD image:

```sh
docker build -t bird:v2.20.1-m104 -f tests/interop/Dockerfile.bird2 tests/interop
cargo build --locked --bin rustbgpd --bin rbgp
python3 tests/interop/monitoring/monitor.py
```

Pass `--bin-dir target/release` to use a different pair of binaries. The
daemon must run in the Ubuntu image and the CLI must run on the host.

The short run scrapes two daemons once a second, with a shared neighbor and
an administratively disabled peer. It checks reload and planned restart,
imports both dashboards, runs their queries through Grafana, compares All
with each instance, and checks peer and route counts against `rbgp --json`.
Empty targets print as panel ID plus query letter. Optional features and
exception counters can have no samples. A planned restart should alert.

- `--faults`: withdraw routes, drop a session, exceed a prefix limit and
  stop a daemon. In a temporary rule copy, use five-second holds and
  twelve-second windows in place of ten minutes. Check recovery, then run
  the shipped rule fixtures with their original timing and check expiry.
- `--full-table`: load a million synthetic IPv4 host routes from BIRD with
  a 15-second scrape interval. Allow several minutes and several GiB of RAM.
- `python3 tests/interop/monitoring/replay.py`: run just the fixture checks.

All live runs evaluate the hourly prefix-limit group once a second on the
lab's short history. They check Prometheus alert state, not notification delivery.
