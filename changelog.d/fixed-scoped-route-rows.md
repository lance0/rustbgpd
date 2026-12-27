### Fixed

- `rbgp --json rib received PEER --pre-policy` now includes the interface in
  each link-local route source, for example `fe80::1%eth0`. `rbgp events watch`
  also includes the interface of the target neighbor in policy-filtered route
  summaries, both live and with `--backfill`. Route and EVPN event text
  identifies current and previous link-local peers. `rbgp diff advertised` keeps
  the interface in reports when a single live neighbor matches without an
  explicit `--neighbor`.
