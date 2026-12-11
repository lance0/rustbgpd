### Fixed

- Enabling route-reflection mode through a derived `cluster_id` now requires a
  restart instead of silently reflecting nothing. With `[global].cluster_id`
  unset, a SIGHUP that adds the first `route_reflector_client` keeps the
  running RIB reflection mode and reports `cluster_id (derived)` as
  restart-required on every reload until a restart. A runtime edit that would
  derive it — `AddNeighbor` (addressed or interface-only), `SetPeerGroup`,
  `SetNeighborPeerGroup`, `ClearNeighborPeerGroup`, or `AddDynamicNeighbor` —
  returns `FAILED_PRECONDITION` (restart required), and a config transaction
  that itself enables it is rejected. Deleting clients stays allowed.
