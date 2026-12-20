### Fixed

- Preserve a completed prepared export destination table across a pre-commit
  clean-transition fallback instead of discarding and rebuilding it in the
  authoritative path (including next-hop-only policy changes that hand members
  on to the paced per-member walk). The RIB still drops the prestaged inventory
  proof and change logs before fallback, stages any owed seam route changes
  into the kept memberless table, and returns the exact preparation batch ID so
  the table is settled once on normal completion, closed reply, timeout,
  rollback, cold adoption or eviction, peer departure, or shutdown; partial
  tables and mismatched batch IDs are never handed over.
  **Operator-visible:** Export-policy reloads that fall back from the clean
  transition after destination preparation no longer discard the prepared table
  and rebuild it again (eliminating the duplicate build on filter-denial edits
  and reducing next-hop-only changes from three builds to one).
