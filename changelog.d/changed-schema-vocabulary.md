### Changed

- [`rustbgpd.schema.json`](../docs/reference/rustbgpd.schema.json) now lists the
  closed config vocabularies for neighbor and peer-group `log_level`, TCP-AO
  `algorithm`, EVPN segment `df_algorithm` and `redundancy_mode`, policy
  `match_route_type`, `match_rpki_validation`, `match_aspa_validation`, the
  `families` and `required_families` address-family labels, and
  `[[fib_tables]].families`. Editors reject
  other spellings; existing valid files are unchanged.
