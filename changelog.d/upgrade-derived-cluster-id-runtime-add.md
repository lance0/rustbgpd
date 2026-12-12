### Upgrade notes

- A runtime edit that would enable route reflection through a derived
  `cluster_id` (`AddNeighbor`, `SetPeerGroup`, `SetNeighborPeerGroup`,
  `ClearNeighborPeerGroup`, `AddDynamicNeighbor`) now fails with
  `FAILED_PRECONDITION` (restart required) instead of succeeding with
  reflection disabled in the RIB. A SIGHUP still applies the file but reports
  `cluster_id (derived)`: restart rustbgpd to make the mode live. Set
  `[global].cluster_id` explicitly at boot to enable route reflection.
