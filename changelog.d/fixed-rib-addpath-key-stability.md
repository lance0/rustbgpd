### Fixed

- Unicast Add-Path send now matches received routes to their advertised outbound
  path IDs by `(source peer, inbound path ID)` instead of source peer alone.
  Surviving paths from a multi-path source peer keep their outbound path IDs
  when a sibling leaves, changes rank, or is rejected by exact-export encoding.
