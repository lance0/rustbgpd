### Changed

- A client with Add-Path send for IPv4 or IPv6 unicast now gets its first table
  [in pages](../docs/reference/rib-lifecycle.md#session-comes-up) from 10,000
  routes. The RIB handles other work between pages, where one such client used
  to hold it for one long turn. Clients that join together get their tables in
  join order, and one that stops reading does not delay the others. The table
  still goes out in one turn if the client has an outbound prefix limit, waits
  for its ORF, or has another family held after a restart. So does the rest of
  a table whose pages had to start over too often, for example after repeated
  export-policy changes.
