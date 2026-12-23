### Added

- Set `retain_pre_policy = true` on a neighbor or peer group to keep the IPv4
  and IPv6 unicast routes it sends as they were before import policy. While
  the kept routes are complete, an import policy or dataset change runs over
  them without a ROUTE-REFRESH. A peer without Route Refresh can therefore
  change import policy while connected if no other negotiated family needs a
  refresh. A dataset, RPKI or ASPA change also runs over the routes sent since
  a graceful restart, before End-of-RIB; routes from before the restart keep
  their results until End-of-RIB, or until they expire as stale.
  `rbgp rib received PEER --pre-policy` lists the kept routes, and
  `rbgp policy compare --direction import` compares an import policy before
  it is applied. The setting is off by default, outside the v1 inventory and
  applied without a session reset. Under `max_prefix_action = "block"`, a route
  an accepted-prefix or path limit withholds is kept too, and accepted once
  there is room. Under `"shutdown"`, these limits allow for the previously
  accepted routes until the kept routes have been evaluated again, for at most
  five minutes. With a received-prefix limit, new routes that it or the path
  limit withholds are not kept; routes kept from before the limit stay.
  The import policy of a peer without Route Refresh can change all the same;
  such routes stay missing until the limit is raised and the peer announces
  them again or its session resets. A kept route costs about 210 bytes besides
  its attributes, so set a received-prefix limit with it.
  All kept routes of a family above
  the limit are dropped; if a policy change was still running over them and
  the peer cannot send them again, the session is reset. A reload that turns
  the setting off frees the kept routes last, so they are still there if the
  reload fails and is rolled back. The new
  `bgp_import_retained_routes{peer}` metric counts the kept routes. See
  [the configuration reference](../docs/reference/configuration.md#keep-pre-policy-routes-retain_pre_policy).
