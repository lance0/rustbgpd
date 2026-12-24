### Fixed
- Held initial End-of-RIB for up to 60 seconds until the peer's first
  `ROUTE-REFRESH` on a Graceful Restart helper's first session after a planned
  restart when Outbound Route Filtering (RFC 5291) is negotiated, preventing
  the helper from dropping stale routes before its filter table is sent.
