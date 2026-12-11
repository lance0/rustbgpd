### Added

- `rs-config-render` accepts `arouteserver template-context` output from
  arouteserver 1.24 through 1.27 as well as 1.23.2. A client's own
  remote-blackholing community (`blackhole_filtering.client_community`, new
  in 1.27) is rendered into its blackhole export policy, with both the `add`
  and `replace` actions, and the new internal ASPA communities are scrubbed on
  entry. `filtering.allow_as_set: True` and an enabled
  `filtering.rpki_aspa_verification` are refused by name, general or per
  client. See the
  [supported versions](../docs/cookbook/ixp-filter-pipeline.md).
