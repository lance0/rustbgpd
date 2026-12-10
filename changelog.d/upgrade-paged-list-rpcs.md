### Upgrade notes

- Large neighbor rosters, dynamic-neighbor tables, peer-group inventories, or
  retained rejected-route stores can exceed a client's default 4 MiB gRPC
  message limit when `ListNeighbors`, `ListDynamicNeighbors`,
  `ListPeerGroups`, or `ListRejectedRoutes` returns them whole; set
  `page_size` (up to 1,000) and follow `next_page_token`. `page_size = 0`
  retains whole-view responses for existing unpaged clients, and older daemons
  ignore `page_size` and return an empty token, so paging clients remain
  backward-compatible.
