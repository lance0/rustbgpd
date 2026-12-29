### Upgrade notes

- `rustbgpd-mcp` now uses the same TLS and token flag names as `rbgp`:
  `--tls-ca`, `--tls-cert`, `--tls-key`, `--tls-server-name`, and
  `--token-file`. The old `--grpc-tls-ca-file`, `--grpc-tls-cert-file`,
  `--grpc-tls-key-file`, `--grpc-tls-server-name`, and `--grpc-token-file`
  names are removed; using one exits with a usage error that names its
  replacement. `--grpc-addr` and the `RUSTBGPD_GRPC_*` environment variable
  names are unchanged. Update existing MCP host configurations, or regenerate
  them with `--print-config`.
