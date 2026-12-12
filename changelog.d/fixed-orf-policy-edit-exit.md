### Fixed

- An import-policy, export-policy or prefix-limit edit no longer makes the
  daemon exit (code 70) when the neighbor has just sent several prefix filters
  (ORF) and the RIB is busy. The session waited up to 500 ms for the RIB after
  each filter and could not answer the edit or its undo meanwhile. Only
  neighbors with `prefix_orf_receive = true` were affected.
  **Operator-visible:** the session now processes one prefix filter at a time
  without waiting, and leaves the neighbor's later messages unread until the
  RIB has finished the filter. The session warnings `RIB rejected ORF update`,
  `RIB dropped ORF update reply` and `RIB ORF update reply timed out` are gone;
  the RIB still logs a filter it refuses or resets.
- A route refresh that a neighbor sends right after a deferred prefix filter
  is no longer merged into an earlier refresh that is answered without the
  filter.
