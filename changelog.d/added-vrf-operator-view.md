### Added

- `rbgp health` and `rbgp doctor` separate global and per-VRF best routes.
  `rbgp vrf` shows installed unicast rows separately from SRv6 imports.
  Use `rbgp rib --vrf NAME fib` to see the VRF's installation decisions.
  Neighbor detail, doctor and advertised-route explanations identify IPv6
  export withheld for lack of a next hop. `rustbgpd --check` now warns on
  link-local eBGP when neither IPv6 next-hop option is configured, so
  `--strict` can fail on a previously clean configuration.
