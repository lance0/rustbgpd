### Fixed

- An IPv4 UPDATE with no routes and only an ignored attribute no longer counts
  as End-of-RIB.
- With debug logging, the log now also shows the full UPDATE and its prefixes
  when an undecodable attribute resets the session. Look for `malformed UPDATE
  captured in full`.
- Labeled unicast and VPN routes now ignore the reserved bits next to the label
  and send them as zero.
- A BGP-LS route is no longer withdrawn when only the Partial bit on its BGP-LS
  Attribute is wrong. The daemon drops the attribute and keeps the route. Routes
  of other address families no longer carry that attribute.
- Local EVPN Type 2 routes for `sticky_macs` now always carry MAC Mobility
  sequence zero (RFC 7432 §15.2). Before, the number could rise after a port
  move, a competing remote route or a sync with an Ethernet segment peer. Other
  MACs keep their sequence numbers.
