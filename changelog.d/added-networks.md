### Added

- Originate IPv4/IPv6 prefixes with
  [`[[networks]]`](../docs/reference/configuration.md#networks), optionally
  setting communities, `LOCAL_PREF`, MED and next hop. They beat received
  routes and return before End-of-RIB after restart. Reload or transact
  without session resets, even adding a peer and policy together. `rbgp rib`
  shows path ID `config` (`"configured": true` in JSON). ID 4294967295 is
  reserved.
