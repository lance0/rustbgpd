### Fixed

- `rbgp config import` now warns when a BIRD peer has no BGP channel,
  even after template inheritance. The imported peer can establish a
  session and accept routes on default families. The report distinguishes
  an EVPN-only channel from a missing channel.
