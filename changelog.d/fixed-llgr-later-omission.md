### Fixed

- After consecutive restarts, rustbgpd now withdraws long-lived stale routes
  as soon as the returning peer omits their address family from its LLGR
  capability. Routes refreshed between restarts keep their normal GR window.
