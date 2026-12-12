### Fixed

- Confirm owned EVPN remote MAC FDB entries with a keyed bridge and VXLAN
  lookup before relinquishing ownership or retiring a record when a full
  kernel FDB dump returns only a partial row. Under heavy local-port flaps,
  Linux `AF_BRIDGE` dumps can silently omit a live VXLAN row; previously,
  that leaked withdrawn VXLAN FDB entries and reported false takeovers on
  still-wanted MACs. Adopted-row cleanup and shutdown drain confirm skipped
  entries the same way.
