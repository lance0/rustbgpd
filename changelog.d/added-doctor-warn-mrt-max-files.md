### Added

- `rbgp doctor` now emits an advisory `mrt.retention` warning (exit status 0)
  when `[mrt]` is configured without `max_files`, reminding operators that
  every periodic and on-demand MRT dump is otherwise retained indefinitely on
  disk.
