### Changed

- A client that negotiated FlowSpec next to IPv4 or IPv6 unicast now gets its
  unicast table in pages, for its first table and for a resynchronization,
  while the RIB has at most 1,024 FlowSpec rules. The rules go out in one
  update when the pages start. The RIB used to do this only for a client that
  joined an existing group while there was no rule at all, and other neighbors'
  updates waited for the rest. With more rules, the table still goes out in
  one step, and `bgp_rib_paced_fallback_total` counts `ineligible_shape`.
