### Fixed

- `rbgp` now verifies the server certificate for a scoped HTTPS address
  such as `[fe80::1%eth0]:50051` against `fe80::1`. The interface still
  selects the outgoing link. An explicit `--tls-server-name` takes precedence.
