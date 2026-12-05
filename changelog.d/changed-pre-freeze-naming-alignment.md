### Changed

- The RPKI VRP gauge is now `bgp_rpki_vrps`, replacing `bgp_rpki_vrp_count`,
  whose `_count` suffix Prometheus reserves for histogram and summary
  samples.
- EVPN route rows in `rbgp` JSON name their source `peer_address`, like
  every other route row, instead of `peer`.
- Guarded FlowSpec requests take the admission revision as
  `admission_revision`, the name `FlowSpecRouteEntry` and `LeasedKey` already
  return it under.
- `rbgp config diff` follows `diff`(1), like `rbgp diff advertised` and
  `rustbgpd --diff`: 0 no changes, 1 changes, 2 an error. Every `rbgp diff`
  error, including argument validation after parsing, exits 2. The v1
  exit-code inventory now also pins `diff advertised`.
- The v1 stable surface covers `NeighborConfig.interface` as a read: a
  listed or fetched neighbor reports its interface there. Configuring an
  interface-only neighbor and Router Advertisement discovery stay alpha. See
  the [v1 stable contract](../docs/reference/v1-stable-contract.md).
