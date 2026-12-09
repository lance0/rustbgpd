### Fixed

- With `honor_blackhole` on, a `BLACKHOLE` community added by EBGP import
  policy (for example, `set_community_add = ["BLACKHOLE"]` translating a
  customer's blackhole community) now gets the implicit tail's
  `NO_ADVERTISE`. The tail previously matched only received communities, so
  such a route could install a local discard and still be exported to every
  peer with `BLACKHOLE` and no scope. `honor_graceful_shutdown` likewise now
  sets `LOCAL_PREF` to 0 on a policy-added `GRACEFUL_SHUTDOWN`. Both tails
  read the received communities plus earlier import policy's adds; an add
  that a later policy removes does not count, and an operator remove still
  cannot hide a received marker. `rbgp policy explain` and policy dry runs
  follow the same rule. See
  [`honor_blackhole`](../docs/reference/configuration.md#honor_blackhole--rfc-7999-receiver-scoping).
