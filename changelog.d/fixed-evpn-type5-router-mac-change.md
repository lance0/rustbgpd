### Fixed

- When EVPN Type 5 routes change only their Router MAC, the kernel routes now
  stay. rustbgpd removed them all and added the same routes again, so traffic
  to these prefixes was lost for a moment that grew with their number. The FDB
  row of the new MAC is now written before the neighbor row. If one of the two
  writes fails, the old MAC stays in use until a retry works.
