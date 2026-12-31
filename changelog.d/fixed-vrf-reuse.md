### Fixed

- An IP-VRF that reuses an L3VNI after a name, table, VRF device or VXLAN device change
  waits for fresh routes instead of advertising the previous tenant’s prefixes.
