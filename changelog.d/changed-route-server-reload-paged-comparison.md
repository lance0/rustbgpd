### Changed

- An export policy reload that runs in batches now compares the old and new
  tables of the group while it builds the new one, one batch at a time. Its
  last step no longer reads either table, so it depends on the routes that
  change and on the clients, not on the size of the table. Each client's record
  of denied paths, and its `policy_filtered` events, now follow in batches
  after the clients have moved, instead of all in that last step. A path that
  is withdrawn before its batch gets no event. Clients no longer keep their old
  policy until a separate step of their own because the new policy denies many
  paths; that case no longer counts as `cause="ineligible_shape"` with
  `job="authoritative_cohort"` in `bgp_rib_paced_fallback_total`.
