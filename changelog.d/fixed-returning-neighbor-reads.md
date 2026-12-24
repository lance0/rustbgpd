### Fixed

- Reads now agree on a dynamic neighbor whose routes a graceful restart keeps.
  Before, while it was down, `rbgp rib received` and the other route reads for
  its address answered "not found", although `rbgp neighbor` listed it, and
  `rbgp policy test` on its input evaluated no routes. While it was
  reconnecting, the neighbor list had two rows for it, or lost one between two
  pages. After two simultaneous connections, route reads for it could stay
  empty until the next change of the neighbor set. Routing was not affected.
