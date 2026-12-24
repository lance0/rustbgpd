### Added

- Set `retain_pre_policy = true` on a neighbor or peer group to keep the IPv4
  and IPv6 unicast routes it sends as they were before import policy. An import
  policy, dataset, RPKI or ASPA change then runs over the kept routes without a
  ROUTE-REFRESH. A peer without Route Refresh can therefore change import
  policy while connected if no other negotiated family needs a refresh. The
  setting is off by default, outside the v1 inventory and applied without a
  session reset. See
  [the configuration reference](../docs/reference/configuration.md#keep-pre-policy-routes-retain_pre_policy).
  - A kept route costs about 210 bytes besides its attributes, so set a
    received-prefix limit with it. Without one, a family keeps at most
    2,097,152 routes. Unless `max_prefix_action = "block"` withholds it, a new
    route above the bound drops all kept routes of the family. If a policy
    change was still running over them and the peer cannot send them again, the
    session is reset.
  - `rbgp rib received PEER --pre-policy` and the
    [`ListPrePolicyRoutes`](../docs/reference/api.md#list-a-peers-pre-policy-routes)
    RPC list the kept routes. They also show whether each family is complete
    and, if not, how to complete it. Until then, a policy change asks the peer
    for a route refresh as before. If only routes withheld by a limit are
    missing, the import policy of a peer without Route Refresh can still change;
    it runs over the kept routes.
  - `rbgp policy compare --direction import` compares an import policy before
    it is applied. `bgp_import_retained_routes{peer}` counts the kept routes.
  - Under `"block"`, a route that an accepted-prefix or path limit withholds is
    kept too, and accepted once there is room. With a received-prefix limit, a
    new route beyond that limit or beyond `add_path.receive_max` is not kept:
    raise the limit that withheld it, and the route comes back when the peer
    announces it again or its session resets.
  - Under `"shutdown"`, the accepted-prefix limits allow for the previously
    accepted routes until the kept routes have been evaluated again, for about
    five minutes at most. The received-prefix limit has no such allowance.
