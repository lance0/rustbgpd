### Changed

- A daemon that cannot install its configured outbound prefix maxima at
  startup now logs `failed to install configured outbound prefix maxima —
  exiting` and exits 1 instead of continuing without them. Startup also logs
  `invalid interface-only FIB restart configuration` and exits 1 when it
  cannot resolve an interface-only neighbor for the FIB restart roster.
