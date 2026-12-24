### Upgrade notes

- Ordinary graceful restart (GR) no longer lowers a route's best-path rank.
  This applies to ECMP, Add-Path, per-client ordering and EVPN Type 2 sticky
  selection. Previously, a fresh path with lower `LOCAL_PREF` could take over
  as soon as the neighbor went down. Long-lived stale routes and routes
  received with `LLGR_STALE` remain least preferred.
  **Operator-visible:** clients receive fewer UPDATEs during a restart.
  Traffic can still go to a neighbor that has stopped forwarding. If it stays
  down, its routes keep their normal rank until the restart timer expires.
  With Long-Lived Graceful Restart (LLGR), eligible routes can still carry
  traffic as a last resort until the LLGR stale timer expires. BFD Down
  ends the session and withdraws retained routes without waiting for either
  timer.
