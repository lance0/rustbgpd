### Fixed

- An Add-Path client that joins while routing updates never pause no longer
  waits indefinitely for its first table. Its private IPv4 or IPv6 unicast
  table goes out in pages, so it joins after the same bounded number of RIB
  turns as a grouped client, including with a blocking BGP Role, ORR, or
  per-client best. An Add-Path client with an outbound prefix limit, ORF, a
  restart selection hold, or any other negotiated family except an empty
  FlowSpec table still waits for a pause. See the
  [rib lifecycle](../docs/reference/rib-lifecycle.md#session-comes-up).
