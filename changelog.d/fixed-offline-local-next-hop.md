### Fixed

- Offline MRT import now rejects an UPDATE whose next hop equals the
  configured local address or local IPv6 next hop, matching a live session
  instead of accepting the route in `rustbgpd --check-mrt`.
