### Changed

- [`rustbgpd.schema.json`](../docs/reference/rustbgpd.schema.json) now lists the
  closed config vocabularies for neighbor and peer-group `log_level`, TCP-AO
  `algorithm`, EVPN segment `df_algorithm` and `redundancy_mode`, policy
  `match_route_type`, `match_rpki_validation`, `match_aspa_validation`, the
  `families` and `required_families` address-family labels, and
  `[[fib_tables]].families`. It also lists policy `action` and `default_action`
  (`permit`, `deny`), `max_prefix_action` (`shutdown`, `block`, `warning`)
  and `remove_private_as` (`remove`, `all`, `replace`). Generated types
  may narrow. Existing valid configurations still work with these choices.
