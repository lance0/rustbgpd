### Changed

- A client that keeps its own IPv4 or IPv6 unicast table, because its export
  policy reads the client (its address, ASN, peer group or neighbor set) or
  because it has conditional advertisements, now gets its first table in pages
  from 10,000 routes, as Add-Path and ORR clients do. So does a client that
  slow-peer isolation keeps out of its update group. Before, the whole table
  went out in one step. With 400,000 routes that step took 1.0 s, or 1.4 s with
  `per_client_best`, and the updates of every other neighbor waited for it. Now
  they wait about 50 ms, also when several such clients join together, and the
  table of one client is complete about a third sooner. A client with an
  outbound prefix limit, or one whose table waits for its outbound route filter,
  still gets it in one step. See
  [RIB lifecycle](../docs/reference/rib-lifecycle.md#session-comes-up).
- A client that is marked slow, or no longer slow, during such a first table
  keeps its pages if it still has its own table. Before, the rest of the table
  went out in one step.
