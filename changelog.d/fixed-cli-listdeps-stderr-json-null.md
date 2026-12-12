### Fixed

- `rbgp policy check --list-deps` now refuses `--deny-lints`,
  `--coverage-min`, `--coverage-matched-min` and `--fail-on-empty` instead
  of accepting and ignoring them.
- Diagnostics on direct-exit paths no longer abort with exit status 101 when
  stderr's reader has closed; the command's own exit status is preserved.
- The operations guide now says explain JSON reports `null` for
  `cache_size` and `evictions_since_reset` when a daemon predates them or no
  enabled cache answered, while gRPC leaves them unset.
