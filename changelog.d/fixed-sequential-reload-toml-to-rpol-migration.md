### Fixed

- Moving a named policy from inline TOML into an `.rpol` file under the same
  name during a sequential SIGHUP reload no longer fails with a false
  `still referenced` error or reports completion while live peers and newly
  accepted dynamic sessions keep running the retired TOML definition until they
  reconnect ([Reload matrix](../docs/reference/reload-matrix.md)).
