### Fixed

- `rbgp doctor` `evpn.es.<interface>.core_isolation` advice for
  `ownership_ambiguous` prints the complete stop-hook command,
  `rustbgpd --release-core-isolation --runtime-state-dir DIR`, using the
  configured `runtime_state_dir`; the previous truncated form exited 2
  without the required directory argument.
