### Fixed

- A provider, peer or route server could keep a route that Only-to-Customer
  (OTC) forbids sending to it. It took a neighbor with an RFC 9234 role that
  had received the route without OTC, was too slow to accept an update, and
  left its update group before it caught up, because `slow_peer_isolation`
  moved it or its export policy changed. If the best path then carried OTC,
  the route was never withdrawn from that neighbor, not even after its source
  withdrew it, until the session was reset. The neighbor now gets the
  withdrawal. v0.60.0 and later are affected.
