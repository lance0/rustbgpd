### Fixed

- After a planned restart, rustbgpd now tells the kernel route sync when it
  starts to wait for End-of-RIB. Before, an equal-cost next hop could stay in
  the kernel after its neighbor disconnected, until another route change or
  the periodic sync, normally within 30 seconds. This needed a FIB table that
  allows more than one path and equal-cost neighbors that the restart does not
  wait for, such as dynamic neighbors or those with
  `graceful_restart = false`.
