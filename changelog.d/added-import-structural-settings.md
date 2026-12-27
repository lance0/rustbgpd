### Added

- `rbgp config import` preserves FRR `remote-as external` for static peers
  and `bgp bestpath as-path multipath-relax`. It resolves simple BIRD
  `define` constants for AS numbers and IP addresses and preserves explicit
  graceful restart switches. Review the [migration notes](../docs/cookbook/route-server-migration.md)
  before enabling sessions that earlier imports omitted.
