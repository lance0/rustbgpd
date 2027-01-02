### Changed

- Startup now exits 1 on `failed to install configured outbound prefix maxima
  or own prefixes — exiting` instead of running without limits. It also exits
  1 on `invalid interface-only FIB restart configuration` if it cannot resolve
  a neighbor for the restart roster.
