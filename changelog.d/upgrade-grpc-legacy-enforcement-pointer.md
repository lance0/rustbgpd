### Upgrade notes

- A config that still sets `[security.grpc] enforcement = "legacy"` now
  fails with a generic `unknown variant` error instead of the migration
  steps. Delete the whole `[security.grpc]` block when clients only use the
  owner-only UDS socket, or set `enforcement = "tier"` and map each listener
  principal in `[security.grpc.roles]`. See
  [`[security.grpc]`](../docs/reference/configuration.md).
