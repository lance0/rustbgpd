### Fixed

- [Soak checks](../tests/soak/README.md) now reject incomplete runs. Keep
  `run.json` with `samples.csv`. Gate 8b checks cycles against duration and
  flip interval. M67 requires a measured recovery for each drain and fails
  if the ping probe stops early.
