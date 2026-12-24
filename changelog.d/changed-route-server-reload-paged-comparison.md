### Changed

- During an export policy reload that runs in batches, rustbgpd now compares
  the old and new tables of the group while it builds the new one, instead of
  reading both in a final batch. That final batch depends on the routes that
  change and on the clients, not on the size of the table. Each client's record
  of denied paths, and its `policy_filtered` events, now follow in batches
  after the move instead of all in that batch. A path that is withdrawn before
  its batch gets no event. Clients no longer keep their old policy until a
  separate update because the new policy denies many paths; that case no
  longer counts as `cause="ineligible_shape"` with `job="authoritative_cohort"`
  in `bgp_rib_paced_fallback_total`.
