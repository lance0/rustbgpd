### Fixed

- `rbgp config last-reload` and `rbgp neighbor` now show pending
  work while a private VPNv4 or VPNv6 client still needs changes from a
  dataset reload. A full writer could leave a withdrawal in the RIB
  even though the reload showed `converged`.
