### Fixed

- `rbgp doctor` now reads the daemon's config path past the value of
  `--runtime-state-dir`, `--diff` and `--init-config`. With the packaged
  systemd unit, `daemon.config_freshness` compared the runtime state directory
  with the config marker, so the check stayed yellow on every packaged install
  and could hide a real unapplied edit.
- `rbgp doctor` skips the `state_dir.*` checks and the `crashes.recent` sweep
  for a remote TCP daemon instead of inspecting the CLI host's disk. Human
  output prints one `skip` line and the JSON report records
  `sections.crashes` as skipped; run doctor on the daemon host for those
  checks. Doctor's state-dir text no longer says MRT dumps write there; they
  go to `[mrt] output_dir`.
