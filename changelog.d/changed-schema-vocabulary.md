### Changed

- [`rustbgpd.schema.json`](../docs/reference/rustbgpd.schema.json) narrows
  generated types, not valid configs: neighbor and group `log_level`, TCP-AO
  `algorithm`, EVPN `df_algorithm` and `redundancy_mode`, policy route and
  validation matches and actions, `families`, `required_families`,
  `max_prefix_action` and `remove_private_as`. It checks `remote_asn`,
  `member_vnis` and `discard_path_attributes` against daemon limits and leaves
  `ebgp_requires_policy` to the config epoch.
