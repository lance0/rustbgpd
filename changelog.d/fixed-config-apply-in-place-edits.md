### Fixed

- `rbgp config apply` no longer resets a BGP session when it changes only a
  static neighbor's `description`, `admin_down_reason`, `log_level`,
  `gr_eor_grace_time`, `gr_peer_restart_time_max`, `gr_stale_routes_time`,
  `local_ipv6_nexthop` or `remove_private_as`. The edit is applied in place, as
  SIGHUP does, and so is its undo when a confirmed transaction is aborted or
  times out. `log_level` is saved and takes effect at the next SIGHUP or restart.
  A `description` edit of an interface-only neighbor also keeps the
  session, on SIGHUP and in a transaction.
  **Operator-visible:** other direct neighbor edits, such as a prefix limit,
  still reset the session in a transaction. The plan now names that: its
  supported sections include `effective neighbor session reshape`, as for a
  peer-group edit, and the text of `rbgp config plan` ends with the number of
  sessions that will reset. See
  [the reload matrix](../docs/reference/reload-matrix.md#neighbor-fields-that-keep-the-session).
