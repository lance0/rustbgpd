### Changed

- A route reflector now sends its table to another reflector in pages. This
  covers an iBGP neighbor that is not a route-reflector client and negotiated
  IPv4 or IPv6 unicast, alone or with FlowSpec, for its first table and for a
  resynchronization. The RIB used to build and send the whole table in one
  step, and other neighbors' updates waited for it.
  **Operator-visible:** if a neighbor with retained routes becomes a client,
  or stops being one, while the first table is being built, the build starts
  again and `bgp_rib_paced_fallback_total` counts
  `first_group_build/source_changed`. A policy change of such a neighbor still
  takes one step.
