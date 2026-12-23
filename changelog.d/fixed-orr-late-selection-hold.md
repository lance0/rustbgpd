### Fixed

- After a planned restart, two route reflector clients with the same
  `orr_vantage` could get different best paths while BGP-LS route selection was
  held. It happened when a neighbor without graceful restart sent the topology
  before the first graceful restart neighbor with BGP-LS connected. Now every
  client uses the ordinary best path from the start of the hold until its end.
