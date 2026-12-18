### Fixed

- Yield once before entering `advance_destination_prestage`,
  `advance_optional_destination_retirement`, `advance_pending_initial_registration`,
  or `advance_first_group_build` whenever the current RIB actor poll has already
  run primary updates without suspending, preventing paced work pages from
  stacking onto the end of a primary drain burst.
