### Changed

- Sending EVPN and L3VPN routes to reflection clients repeats less work for
  every client and route. The daemon no longer looks up whether a route's
  source is a client when the receiver is one itself, and no longer reads a
  route's attributes for an export policy that is not set; the second also
  holds for labeled unicast. L3VPN clients in one update group that encode
  messages the same way now share one check that each route fits in a
  message, and the daemon lists the routes a client held before only when
  that check refuses one. The routes sent, the policy counters and the
  explain output are unchanged.
