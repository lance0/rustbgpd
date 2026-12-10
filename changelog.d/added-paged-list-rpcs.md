### Added

- `NeighborService.ListNeighbors`, `NeighborService.ListDynamicNeighbors`,
  `PeerGroupService.ListPeerGroups`, and `PolicyService.ListRejectedRoutes`
  now support additive keyset pagination via `page_size`, `page_token`,
  `next_page_token`, and `total_count`, following the `ListFlowSpecRoutes`
  contract: `page_size = 0` preserves the whole-view response (requiring an
  empty `page_token`), and `page_size > 0` returns at most `page_size` rows
  (clamped to 1,000) in canonical order with an opaque process-local signed
  continuation token (`INVALID_ARGUMENT` on malformed, cross-RPC, or
  cross-peer tokens). `ListRejectedRoutes` slices the sorted key order inside
  the session so each page clones only its returned rows. `rbgp` CLI, TUI,
  Birdwatcher adapter, and MCP callers now page until `next_page_token` is
  empty with unchanged output.
