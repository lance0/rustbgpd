### Fixed

- A clean stop no longer leaves a `[[fib_tables]]` route in the kernel without
  a record when Linux left that route out of the last route read. The daemon
  reads up to three times. A route that no read shows stays in
  `fib-owned.json` for the next start, and the log counts it in
  `remaining_owned_rows`.
