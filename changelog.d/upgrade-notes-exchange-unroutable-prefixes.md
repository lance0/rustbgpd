### Upgrade notes

- If you copied `examples/route-server/`, add the new filter by hand. Copy the
  prefix set `outside-routing-table` and the policy
  `reject-outside-routing-table` from the current `hygiene.rpol`, and name the
  policy in `import_chain` after `reject-special-purpose`. Do the same in any
  member's own `import_policy_chain`, because that replaces the global chain.
  Then reload.
- After the next render, exchanges that use IXP Manager data reject the
  prefixes in IXP Manager's martian list, and exchanges that use ARouteServer
  data reject IPv6 prefixes outside `2000::/3`. Routes already accepted are
  withdrawn from the other members. Members with registry filtering are only
  affected if such a prefix is registered (or, with IXP Manager, RPKI-valid).
  Upgrade the birdwatcher adapter together with the renderer: an older one
  shows the new IXP Manager rejections without a reason.
