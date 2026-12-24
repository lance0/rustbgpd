### Upgrade notes

- A neighbor's routes kept during an ordinary graceful restart now keep their
  normal best-path rank, including ECMP grouping, Add-Path and per-client
  ordering, and EVPN Type 2 sticky selection. Before, they ranked below every
  fresh route. Traffic can stay on a restarting neighbor until it returns or
  its restart timer expires; before, it could move to another path as soon as
  the neighbor went down. Long-lived stale routes, and routes received with
  `LLGR_STALE`, remain least preferred.
  **Operator-visible:** clients receive fewer updates during a neighbor's
  restart. With BFD attached, a BFD Down ends the session without retaining
  the neighbor's routes and withdraws those already retained, so they do not
  wait for the restart timer.
