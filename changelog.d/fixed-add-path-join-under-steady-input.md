### Fixed

- An Add-Path client that joins while routing updates never pause no longer
  waits indefinitely for its first table. Its private IPv4 or IPv6 unicast
  table goes out in pages, so it joins after the same bounded number of RIB
  turns as a grouped client, including with a blocking BGP Role, ORR, or
  per-client best. An Add-Path client still waits for a pause with an outbound
  prefix limit, until its first ROUTE-REFRESH if it negotiated ORF, during a
  restart selection hold, or with any other negotiated family except an empty
  FlowSpec table. See the
  [rib lifecycle](../docs/reference/rib-lifecycle.md#session-comes-up).
- A joining client's first table no longer reads the RIB tables of address
  families that are not sent to it. Before, a client with only IPv4 unicast
  whose table went out in one turn also paid for every VPN, EVPN, labeled
  unicast, FlowSpec, BGP-LS and RT-Constrain route in the RIB, and other
  updates waited meanwhile.
