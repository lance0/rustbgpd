### Fixed

- Policy reloads now handle session events and BFD Down while the RIB
  prepares a shared export destination. The reload timing log splits
  `cohort_prestage_session_apply_us` into `cohort_prestage_us` and
  `cohort_session_apply_us` and keeps the combined field.
