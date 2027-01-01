### Fixed

- `rbgp doctor` `evpn.es.<interface>.core_isolation` advice for
  `ownership_ambiguous` prints the complete stop-hook command,
  `rustbgpd --release-core-isolation --runtime-state-dir DIR`, using the
  configured `runtime_state_dir`. If the effective config is unavailable,
  check the instance's directory; doctor no longer guesses the default.
