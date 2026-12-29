### Fixed

- `rbgp neighbor add --help` now says that `--hold-time 0` and
  `--max-prefixes 0` inherit the peer-group or default value rather than
  disabling the hold timer or imposing a zero bound as in TOML.
  `--send-hold-time 0` still disables that timer. The request encoding is
  unchanged.
