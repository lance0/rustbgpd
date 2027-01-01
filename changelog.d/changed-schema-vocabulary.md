### Changed

- [`rustbgpd.schema.json`](../docs/reference/rustbgpd.schema.json) narrows
  generated types, not valid configs: neighbor and group `log_level`, TCP-AO
  `algorithm`, EVPN `df_algorithm` and `redundancy_mode`, policy
  `match_route_type`, `match_rpki_validation`, `match_aspa_validation`,
  `action` and `default_action` (`permit`, `deny`), `families` (including
  `fib_tables`), `required_families`, `max_prefix_action` (`shutdown`,
  `block`, `warning`) and `remove_private_as` (`remove`, `all`, `replace`).
