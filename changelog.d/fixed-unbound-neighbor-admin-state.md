### Fixed

- `rbgp neighbor`, the API and `rbgp doctor` now show the right administrative
  state for an interface-only neighbor that has no peer address, for example
  while its link is down. Before, a neighbor configured `admin_down` that an
  operator had enabled showed as disabled by configuration, and one whose
  `admin_down` a reload had cleared showed as disabled by an operator, although
  both run as soon as a peer address is found.
