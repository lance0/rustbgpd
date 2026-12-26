### Fixed

- A GR helper client that kept a deleted blackhole after its session was
  replaced ended before reading our End-of-RIB could miss the withdrawal on its
  returning session during a planned restart. The RIB now carries the exempt
  key to the next session so the deleted route is withdrawn inside the wait.
