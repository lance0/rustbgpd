### Changed

- A client with an `orr_vantage`, and a client with Add-Path send or an
  `orr_vantage` that joins after a planned restart while only one of its IPv4
  and IPv6 unicast families still waits, now gets its first table in small
  steps from 10,000 routes, as other Add-Path clients do. Before, the whole
  table went out in one step, and other neighbors and `rbgp` waited for it:
  about 1.2 s with 400,000 IPv4 routes in a test. The steps of these
  tables, and those of Add-Path clients, are also smaller now when prefixes
  have many paths. The routes and their order before End-of-RIB are as before.
  A client with an outbound prefix limit still gets its table in one step. See
  [RIB lifecycle](../docs/reference/rib-lifecycle.md#session-comes-up).
