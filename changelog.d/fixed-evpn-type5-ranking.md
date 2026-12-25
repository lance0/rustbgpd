### Fixed

- When two PEs advertise the same prefix in EVPN Type 5 routes with different
  RDs, the kernel route now goes to the better one. Before, an arbitrary route
  won, even a long-lived stale route of a PE that was down, and LOCAL_PREF was
  ignored. The EVPN best-path order now decides among the routes that can be
  installed. There is still one next hop per prefix; see
  [Several Type 5 routes for one prefix](../docs/how-to/evpn-vtep-setup.md#several-type-5-routes-for-one-prefix).
