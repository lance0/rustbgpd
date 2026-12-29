### Fixed

- gNMI dial-out can now connect to `[fe80::1%eth0]:57400` with a collector
  certificate for `fe80::1` without setting `tls_server_name`. The daemon
  uses the zone for the connection and the address for certificate checks.
