### Fixed

- `rbgp diff snapshot from-bgp`, `rbgp diff snapshots` and
  `rbgp diff advertised` refuse a `+` inside a hexadecimal value. They read
  `+7` as `07`, so a capture or snapshot with that damage was compared under a
  changed value instead of being refused.
