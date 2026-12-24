### Changed

- Export policy reloads for route-server clients with per-client best paths
  build the new shared table in pages from 10,000 routes, as single-best
  groups already do, and other peers' route updates are applied between the
  pages. When the clients move together, the old table is freed in pages as
  well. The final comparison and commit are still one turn, and so is each
  client that has to move alone. A policy outside the paged build's limits, a
  smaller table, or clients that move from several groups still build in one
  turn. If the new policy denies more paths than there are routes, the final
  turn can move only some of the clients. The others keep their old policy
  until their own step and count as `ineligible_shape` under
  `authoritative_cohort` in `bgp_rib_paced_fallback_total`.
