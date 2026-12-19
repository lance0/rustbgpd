### Fixed

- Unicast Add-Path send now matches received routes to their advertised outbound
  path IDs by `(source peer, inbound path ID)` instead of source peer alone.
  Surviving paths from a multi-path source peer keep their outbound path IDs
  when a sibling leaves, changes rank, or is rejected by exact-export encoding.
- `ExplainAdvertisedRoute` and `ExplainBestPath` no longer report a unicast
  Add-Path route as advertised when the peer's exact wire encoder rejects it
  after an earlier withdrawal emptied the peer's advertised table for that
  prefix.
