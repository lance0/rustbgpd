### Fixed

- EVPN now retries the `proto bgp` ownership mark when IPv6 recovers during
  an L3 neighbor install. A temporary MTU drop could leave that neighbor and
  all later neighbors unmarked, so rustbgpd skipped them after a restart.
