### Changed

- FlowSpec adds, deletes and export-disposition queries reject unused fields
  with `INVALID_ARGUMENT` naming type and field. Ignoring them could broaden
  matches. Use separate components for new matches, not to delete old rules:
  an extra component selects a different rule (`NOT_FOUND` or `NOT_PRESENT`
  with `allow_missing`), leaving the original active.
