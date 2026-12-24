### Fixed
- After a planned restart, End-of-RIB toward a Graceful Restart helper that
  negotiated Outbound Route Filtering (RFC 5291) now waits for the helper's
  first `ROUTE-REFRESH`, for up to 60 seconds, on its first session too. The
  helper could delete the routes it had kept before rustbgpd sent them again.
