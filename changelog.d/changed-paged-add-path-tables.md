### Changed

- A client with Add-Path send for IPv4 or IPv6 unicast now gets its first table
  [in pages](../docs/reference/rib-lifecycle.md#session-comes-up) from 10,000
  routes. The RIB handles other work every 25 ms or so, where one such client
  used to hold it for one long turn. Clients that join together get their
  tables in join order, and one that stops reading does not delay the others. A
  client with an outbound prefix limit still gets its table in one turn. An
  export-policy change or an operator's outbound refresh during the first table
  starts its pages over, up to eight times. After that the rest of the table
  goes out in one turn.
