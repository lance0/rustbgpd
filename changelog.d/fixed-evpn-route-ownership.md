### Fixed

- **EVPN injection API ownership boundary:** `RibManager` now tracks which
  local EVPN route keys were injected via `InjectionService.AddEvpnRoute`
  separately from daemon-originated EVPN routes (IMET, local Type 2, SVI
  gateway, Type 5 IP-VRF, and Ethernet Segment Type 1/4). `AddEvpnRoute` and
  `DeleteEvpnRoute` now return `FAILED_PRECONDITION` without modifying the
  RIB when targeting a daemon-originated key, native origination at an
  API-injected key replaces the route, takes ownership, and logs a warning
  naming the key, and a native withdrawal at an API-injected key returns
  `NotFound` without removing the API route.
