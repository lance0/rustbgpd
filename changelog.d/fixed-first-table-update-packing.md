### Fixed

- A client's first table goes out in prefix order again, so neighboring
  prefixes with equal attributes share UPDATEs. Since large first tables go
  out in pages, each page held prefixes from all over the table, and most
  UPDATEs carried only a route or two. In a test with 10,240 routes in 1,280
  attribute sets of eight neighboring prefixes, a client gets 1,280 UPDATEs
  instead of 9,475. The number of routes sent does not change.
  **Operator-visible:** a client that joins has far fewer messages to parse
  where neighboring prefixes share attributes. This covers IPv4 and IPv6
  unicast tables that update groups send in pages. When the export policy
  denies routes, a joining client's pass also reads the RIB for them.
  [Details](../docs/reference/rib-lifecycle.md#session-comes-up).
