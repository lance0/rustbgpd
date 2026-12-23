### Fixed

- An Add-Path client that joins while routing updates never pause no longer
  waits indefinitely for its first table. Its private IPv4 or IPv6 unicast
  table goes out in pages, so it joins after the same bounded number of RIB
  turns as a grouped client. An Add-Path client with an outbound prefix
  limit, ORF, a restart selection hold, or a family other than IPv4 or IPv6
  unicast still waits for a pause. See the
  [rib lifecycle](../docs/reference/rib-lifecycle.md#session-comes-up).
