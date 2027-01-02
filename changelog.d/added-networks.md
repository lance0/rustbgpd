### Added

- Announce your own IPv4 and IPv6 prefixes from the config file with
  [`[[networks]]`](../docs/reference/configuration.md#networks),
  optionally with communities, `LOCAL_PREF`, MED and a next hop. Your route
  for such a prefix wins over every received one. The prefixes come
  back after a restart, before End-of-RIB. A reload or a config transaction
  changes the list without touching a session, and one transaction can add a
  neighbor, its policy and the prefix for it. `rbgp rib` shows `config` as
  their path ID, and JSON has `"configured": true`. Injecting a route with
  path ID 4294967295 is now refused.
