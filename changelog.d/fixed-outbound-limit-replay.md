### Fixed

- Raising or removing an outbound prefix limit no longer repeats the peer's
  unicast table when the peer is up to date and the limit withheld nothing.
  Peers that need to catch up can still receive the whole affected family.
