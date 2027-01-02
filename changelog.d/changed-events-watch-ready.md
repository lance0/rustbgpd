### Changed

- `rbgp events watch` writes `watching` to stderr once the daemon has
  subscribed, including with `--json`. Wait for that line before taking a
  snapshot. Event output on stdout is unchanged.
