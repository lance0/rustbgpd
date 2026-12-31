### Fixed

- Peer-scoped gRPC reads and dry runs now return retryable `UNAVAILABLE`, not
  `NOT_FOUND`, during the startup window before the configured-peer roster is
  installed when a scoped selector would otherwise miss the published roster.
  This restores the documented startup answer for `GetNeighborState`,
  `GetNeighborPolicyChains`, scoped `GetPolicyStats`, `ExplainAdvertisedRoute`,
  peer-scoped route listings, EVPN explain and `GetBfdSessions`.
