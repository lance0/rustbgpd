### Changed

- A paged export policy reload now compares the old and new tables of the
  group while it builds the new one, a page at a time. Its last turn no longer
  reads either table, so it depends on the routes that change and on the
  clients, not on the size of the table. The clients' records of denied paths,
  and their `policy_filtered` events, now follow in pages after the move
  instead of all in that turn. A path that is withdrawn before its page gets
  no event. Clients no longer keep their old policy until a step of their own
  because the new policy denies many paths; that case no longer counts as
  `ineligible_shape` under `authoritative_cohort` in
  `bgp_rib_paced_fallback_total`.
