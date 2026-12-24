### Upgrade notes

- Ordinary graceful restart (GR) no longer lowers a route's best-path rank.
  This applies to ECMP, Add-Path, per-client ordering and EVPN Type 2 sticky
  selection. Previously, a fresh path with lower `LOCAL_PREF` could take over
  as soon as the neighbor went down. Long-lived stale routes and routes
  received with `LLGR_STALE` remain least preferred.
  **Operator-visible:** clients receive fewer UPDATEs during a restart.
  Traffic can stay on a neighbor that never returns until its advertised
  Restart Time ends, even when another neighbor has a working path. With
  Long-Lived Graceful Restart (LLGR), its routes can then still carry traffic
  as a last resort until the LLGR stale timer expires.
  **Action:** to move traffic sooner, use BFD with the neighbor, or lower
  `gr_peer_restart_time_max` (default 4095 seconds). A BFD failure withdraws
  the neighbor's routes without waiting for either timer, so leave BFD off
  where it stops with the restarting process and routes must be kept.
