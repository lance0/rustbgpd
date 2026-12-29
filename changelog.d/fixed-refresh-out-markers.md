### Fixed

- `rbgp neighbor ADDRESS refresh-out` now removes routes that the neighbor
  should no longer have. With Enhanced Route Refresh, the neighbor gets each
  address family between the start and end markers that RFC 7313 requires, and
  drops what was not sent again. FRR 10.7.1 does this. Before, the markers were
  missing and the neighbor kept such a route. Neighbors without Enhanced Route
  Refresh get their routes as before. For those with it, a table with 10,000 or
  more routes now goes out in one step, as when the neighbor asks for it, and
  no longer in pages. See
  [operations](../docs/reference/operations.md#refresh-outbound-re-send-a-peers-adj-rib-out).
