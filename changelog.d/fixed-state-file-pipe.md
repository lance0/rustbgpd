### Fixed

- A named pipe left where a state file belongs no longer blocks the daemon,
  the configuration renderer or doctor during startup or inspection. The
  reader refuses the pipe. Startup removes an invalid `gr-restart.toml`
  and can replace `config-last-persist` with a fresh marker. Doctor also
  ignores a device or an oversized file in place of `config-last-persist`.
