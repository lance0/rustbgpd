### Removed

- The migration message for `[security.grpc] enforcement = "legacy"` is
  gone. That value has not booted since v0.63.0; a config that still sets
  it now fails with the ordinary unknown-variant error at boot, `--check`
  and reload. `rbgp doctor` no longer has a dedicated legacy-mode arm and
  reports the value as an unrecognized enforcement mode.
