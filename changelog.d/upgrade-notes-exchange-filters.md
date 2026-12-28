### Upgrade notes

- Before you activate a new `rs-config-render` result, check which routes its
  filters reject. The other members lose those routes when the daemon has checked
  them again after the reload.
- For IXP Manager data, the filters now reject every prefix on the martian list
  of IXP Manager v7.4, also from members without registry filtering. This
  includes IPv4 prefixes shorter than /8, `200::/7`, `64:ff9b::/48` and 6to4
  prefixes with private IPv4 addresses. A member with registry filtering is
  affected if such a prefix is registered or RPKI-valid.
- Upgrade the birdwatcher adapter together with the renderer. The looking glass
  then shows these routes with reason 3 (`BOGON`), unless an earlier filter
  rejected them for another reason. An older adapter shows no reason.
- For ARouteServer data, the filters now reject all IPv6 prefixes outside
  `2000::/3`, including shorter prefixes that cover it. Before, this depended on
  your bogon list.
- `rs-config-render` now refuses these errors (exit 2) instead of writing a
  config that the daemon can reject. For ARouteServer data, correct invalid
  prefixes or length bounds, duplicate member addresses and passwords over 80
  bytes. For both formats, correct members that use the route server's own AS
  number and session addresses such as `0.0.0.0` or IPv6 link-local.
- `rs-config-render` now warns if an ARouteServer client can send blackhole
  requests but has no registered prefix in its session's address family. All
  those requests are rejected. See
  [Blackhole requests](../tools/rs-config-render/README.md#blackhole-requests).
- If you copied the [route-server example](../examples/route-server/README.md),
  your copy does not change by itself. Copy the prefix set
  `outside-routing-table` and the policy `reject-outside-routing-table` from the
  new `hygiene.rpol`, and add the policy to `import_chain` after
  `reject-special-purpose`. It rejects IPv4 prefixes shorter than /8, IPv6
  prefixes shorter than /16, multicast, IPv6 outside `2000::/3`, 6to4 prefixes
  longer than /16 and the former 6bone range. Then reload.
- A member's own `import_policy_chain` replaces `import_chain`. The member
  examples in the earlier migration guide left out `reject-special-purpose` and
  `reject-long-prefixes`. If you copied one, remove the member's chain or list
  every filter in it.
