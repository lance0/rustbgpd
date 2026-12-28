### Fixed

- A named pipe left where a state file belongs no longer blocks the daemon,
  the configuration renderer or doctor during startup or inspection. The
  reader refuses the path and leaves the pipe in place. Doctor also ignores a
  device or an oversized file in place of `config-last-persist`.
