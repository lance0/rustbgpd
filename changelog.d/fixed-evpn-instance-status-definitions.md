### Fixed

- `ListEvpnInstances` and `rbgp evpn instances` no longer report readiness,
  not-ready reasons, or apply failures from an earlier definition of an EVPN
  instance after a live L2VNI redefine. Status rows are joined only when the
  definitions that produced them match the current instance; unmatched rows
  surface as unknown or unbound without stale failure counts.
  A late report for the previous binding also cannot originate or withdraw
  the new binding's SVI MAC route.
