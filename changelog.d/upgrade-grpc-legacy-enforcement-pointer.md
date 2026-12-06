### Upgrade notes

- A config that still sets `[security.grpc] enforcement = "legacy"` now
  fails with a generic `unknown variant` error instead of the migration
  steps. Delete the whole `[security.grpc]` block only when the sole gRPC
  listener is an owner-only UDS socket (no group or world mode bits) without
  an explicit `grpc_uds.principal`, and no TCP listener is enabled; those
  clients are the implicit `local-operator`. Otherwise set
  `enforcement = "tier"` and keep or add a `[security.grpc.roles]` entry for
  each listener principal. See
  [`[security.grpc]`](../docs/reference/configuration.md).
