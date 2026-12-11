### Fixed

- The periodic BMP Loc-RIB statistics query (RFC 9069 stat types 8/10,
  reported once per 60-second tick per `loc_rib`-monitoring collector) is
  built from the Loc-RIB's maintained per-family counts instead of
  walking the entire best-route and VPN tables on every tick. The reply
  is unchanged: the same per-AFI/SAFI counts, field order and zero
  handling as the walk produced.
