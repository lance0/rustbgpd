### Documentation

- The [API reference](../docs/reference/api.md) now says which enum values the
  daemon never returns. `AddressFamily` values 8 through 12 are valid only in
  requests.
- To clear a drain, call `SetGracefulShutdown` with `enabled = false`. The API
  reference used to name a `clear` field that does not exist. An enable or
  disable event for a neighbor does not prove that an operator acted.
- An empty `injection_owner` in `ExplainBestPath` does not mean that the route
  has no lease. The section on
  [leased injection](../docs/reference/api.md#leased-injection) names the
  replies that report the owner.
- The [gNMI reference](../docs/reference/gnmi.md) lists the request options
  that the daemon accepts but ignores.
- The
  [policy quickstart](../docs/cookbook/policy-quickstart.md#eight-filters-to-adapt)
  now includes eight import and export filters to adapt. If you write your own
  prepend policy for route-server clients, do not read the large communities
  `RS:101`, `RS:102` or `RS:103` in it. The daemon acts on them itself, so the
  path is prepended twice.
