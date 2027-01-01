### Fixed

- `rbgp doctor --pre-upgrade` fails `upgrade.settlement` with "malformed
  settlement metric" when a `bgp_runtime_config_settlement_active` line
  cannot be parsed, instead of treating the unreadable evidence as an idle
  daemon with no active owner.
