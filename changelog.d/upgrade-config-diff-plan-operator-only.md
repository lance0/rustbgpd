### Upgrade notes

- `rbgp config diff <candidate>` and `rbgp config plan` (and their gRPC
  methods) now need an operator credential. Monitoring listeners capped at
  `max_tier = "sensitive_read"` and observer or automation principals get
  `PERMISSION_DENIED`; point those callers at an operator listener or map
  their principal to `operator` in `[security.grpc.roles]`.
  `rs-config-render` recovery and `keep-current` run `rbgp config diff`
  through `--rbgp-addr`, so that address needs operator access too; the
  owner-only Unix socket used in its examples already has it. Successful
  calls to these methods now log their `grpc_authz` audit line at WARN, like
  other `operator_only` methods.
