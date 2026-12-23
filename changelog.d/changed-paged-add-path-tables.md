### Changed

- A client with Add-Path send for IPv4 or IPv6 unicast now gets its first table
  [in pages](../docs/reference/rib-lifecycle.md#session-comes-up) from 10,000
  routes, including while a resync of that table keeps arriving and through a
  one-message send queue. The RIB handles other work between pages, where one
  such client used to hold it for one long turn. Clients that join together get
  their tables in join order, and one that stops reading does not delay the
  others. A client with an outbound prefix limit, a family waiting for its ORF
  or another restart selection hold still gets its table in one turn. If a
  resync starts the pages over too often, the rest of the table goes out in one
  turn. See the
  [rib lifecycle](../docs/reference/rib-lifecycle.md#session-comes-up) for the
  cases and details.
