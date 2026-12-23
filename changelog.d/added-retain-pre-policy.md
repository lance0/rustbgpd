### Added

- Set `retain_pre_policy = true` on a neighbor or peer group to keep the IPv4
  and IPv6 unicast routes it sends as they were before import policy. While
  the kept routes are complete, an import policy or dataset change runs over
  them without a ROUTE-REFRESH, also for a peer that does not support one;
  `rbgp rib received PEER --pre-policy` lists them, and
  `rbgp policy compare --direction import` compares an import policy before
  it is applied. The setting is off by default, outside the v1 inventory and
  applied without a session reset. A kept route costs about 210 bytes besides
  its attributes, so set a received-prefix limit with it. Kept routes above
  the limit are dropped; if a policy change was still running over them and
  the peer cannot send them again, the session is reset. A reload that turns
  the setting off frees the kept routes last, so they are still there if the
  reload fails and is rolled back. The new
  `bgp_import_retained_routes{peer}` metric counts the kept routes. See
  [the configuration reference](../docs/reference/configuration.md#keep-pre-policy-routes-retain_pre_policy).
