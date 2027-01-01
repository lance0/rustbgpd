### Fixed

- Scoped gRPC reads and dry runs missing a peer during startup return
  retryable `UNAVAILABLE`, not `NOT_FOUND`, including interface-only
  `GetNeighborState`, `GetNeighborPolicyChains`, `GetPolicyStats`,
  `ExplainAdvertisedRoute`, route lists, EVPN explain and `GetBfdSessions`.
  `GetNeighborState` rejects `compare_interface` alone with
  `INVALID_ARGUMENT`. Link-local selectors accept `:` aliases and `%`
  alternative names.
