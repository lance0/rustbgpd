### Fixed

- `next_hop_ownership = "strict_peer"`, which `rs-config-render` sets on every
  member session, accepts a member's own global IPv6 next hop with a
  link-local address beside it. BIRD and FRR members on a shared LAN send this
  form, so a rendered route server rejected nearly all of their IPv6 routes.
  The link-local address is dropped and reaches no other member; a foreign
  global next hop is still rejected. See
  [next-hop ownership](../docs/reference/configuration.md#next_hop-ownership-enforcement-next_hop_ownership-adr-0107).
