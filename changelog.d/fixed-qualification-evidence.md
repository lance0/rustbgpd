### Fixed

- The [matrix rerun kit](../docs/how-to/rerun-ixp-matrix.md) checks saved
  passes against the current builds and stops if a measured round is missing.
  Keep `manifest.txt`, `builds.txt` and each leg's `provenance.json` with the logs.
- When rechecking [soaks](../tests/soak/README.md), keep `run.json` beside
  `samples.csv`. Gate 8b uses the planned duration and flip interval to check
  the cycle count. An incomplete drain or a ping that stopped before recovery
  no longer counts as a successful M67 cycle.
