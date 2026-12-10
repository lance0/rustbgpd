### Added

- `NeighborService.ListNeighbors`, `NeighborService.ListDynamicNeighbors`,
  `PeerGroupService.ListPeerGroups`, and `PolicyService.ListRejectedRoutes`
  now support additive keyset pagination via `page_size`, `page_token`,
  `next_page_token`, and `total_count`: `page_size = 0` preserves the
  whole-view response (requiring an empty `page_token`), and `page_size > 0`
  returns at most `page_size` rows (clamped to 1,000 and trimmed to ~3 MiB
  encoded size, always keeping at least one row) in canonical order with an
  opaque process-local signed continuation token (`INVALID_ARGUMENT` on
  malformed, cross-RPC, or cross-peer tokens). Keyset pagination has no
  snapshot generation and no `ABORTED` path: a row whose key does not change
  appears exactly once, while a row whose key changes mid-walk (for example,
  an unnumbered neighbor that binds to an address) can be missed.
  `ListRejectedRoutes` selects each page in O(N) inside the session without
  sorting or cloning the rest of the store. `rbgp` CLI, TUI, Birdwatcher
  adapter, and MCP callers now page until `next_page_token` is empty with
  unchanged output.
