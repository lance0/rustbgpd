### Upgrade notes

- Regenerate gRPC clients to check presence of `NeighborConfig.max_prefixes`
  (field 5, still `uint32`). On neighbor reads, absent means unlimited and
  present zero means a limit of zero. Older daemons omitted both; check the
  aggregate `inbound_prefix_limits` row on a fresh session before assuming
  unlimited. On `AddNeighbor`, absent and zero still inherit the group limit.
