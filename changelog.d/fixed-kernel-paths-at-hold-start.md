### Fixed

- After a planned restart, the kernel could keep a next hop of a multipath
  route for up to about 30 seconds after the neighbor behind it was gone, so
  part of the traffic to that prefix was lost. This needed a FIB table with
  `maximum_paths` of 2 or more and equal-cost neighbors that the restart does
  not wait for, such as dynamic neighbors or those with
  `graceful_restart = false`. While rustbgpd waits for End-of-RIB it installs
  only the best path of such a route, and it now updates the kernel as soon as
  that wait begins.
