### Fixed

- Do not run BFD for a neighbor that is administratively down at startup.
  It sends no control packets, including no answer to a packet already queued
  on the prebound socket. A disabled interface-only neighbor stays silent
  when it learns its first address or moves to a new one.
