### Fixed

- After a planned restart, two route reflector clients with the same
  `orr_vantage` could get different best paths while BGP-LS route selection was
  held. It happened when a neighbor without graceful restart sent the topology
  before the first graceful restart neighbor with BGP-LS connected. Now every
  client uses the ordinary best path from the start of the hold until its end.
  A client that sends that best path itself has its other path withdrawn until
  then. While a route refresh after a session collision is open, each reconnect
  of a held neighbor switches clients back to the shared best path again,
  until the selection timer ends.
