### Fixed

- Neighbor checks reject `::` like `0.0.0.0`, including `AddNeighbor`, and NUL
  in scoped names. Linux alternative names work for discovery, carrier changes
  and daemon and doctor IPv6 checks.
- After a name moves ports, an inbound link-local connection cannot sustain
  the old interface-only session. The peer relearns before dialing; static
  scoped peers still follow the name. Re-added peers await fresh discovery or
  inbound contact even during BFD cleanup.
- Interface peers inherit outbound limits before the first startup feed.
  Rebound inbound-only endpoints stop blocking the next router when session
  and retention end.
