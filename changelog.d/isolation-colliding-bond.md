### Fixed

- When a bond loses ESI ownership in a collision, core isolation forgets
  the bond’s previous peers and ignores the winning segment’s peers.
  Neither set can trigger a hold on the bond.
