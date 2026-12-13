### Fixed

- Single-destination repair now treats a missing EVPN instance as aliasing
  enabled, matching the normal diff, so a repaired self leg follows the same
  path as the rest of the VNI.
