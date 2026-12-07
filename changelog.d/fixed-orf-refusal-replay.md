### Fixed

- If the RIB refuses a peer's entire first IMMEDIATE outbound route filter
  for exceeding the 4096-entry limit, the family stays gated. Previously
  the peer received the unfiltered table. It now gets only End-of-RIB (at
  PeerUp, or at the 60-second cap for a GR restarter or stale-holding helper).
  A plain ROUTE-REFRESH or an accepted IMMEDIATE filter within the limit
  releases the routes. Look for the entry-limit warning and
  `bgp_orf_capacity_rejections_total`.
