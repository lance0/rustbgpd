### Fixed

- The [examples](../examples/) were run against live neighbors and corrected.
  - `ddos-mitigation` accepted every route from an edge router and sent it to
    the other one. It now accepts only host routes tagged `BLACKHOLE`, and no
    FlowSpec rules. Keep `unicast-only.rpol` next to its `config.toml`.
  - `envoy-mtls` refused `rbgp`, because Envoy's default key-exchange groups do
    not include one that `rbgp` offers.
  - `hosting-provider` gave the commented remote client a role that may not
    inject routes.
  - `hosting-provider`, `rr-evpn-fabric` and `evpn-vtep-leaf` set
    `ebgp_requires_policy = true`, and more examples have a prefix limit.
  - The metrics address of `route-collector` and the listen address in the
    `birdwatcher-adapter` guide are loopback.
