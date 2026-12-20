### Changed

- When a peer reconnects, rustbgpd can reuse an UPDATE size check across
  EVPN or VPN routes from different sources if their attributes and wire
  layout match. It still validates each route separately. The next hop
  and originator ID on the wire are unchanged.
