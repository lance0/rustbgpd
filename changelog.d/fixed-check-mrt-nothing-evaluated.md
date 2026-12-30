### Fixed

- `rustbgpd --check-mrt` now exits 2 when no configured neighbor was
  evaluated (all neighbors are `no_updates` or `not_evaluated`), while still
  printing the report and an error line. Rejected routes and `partial`
  results keep exiting 0. **Operator-visible:** a recording that evaluates no
  configured neighbor now fails CI or migration gates instead of reporting
  success.
