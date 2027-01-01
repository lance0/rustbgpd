### Fixed

- `ComparePolicy` (`rbgp policy compare`) now enforces the same 255-ASN
  cumulative `AS_PATH` prepend bound as configuration load and
  `rbgp policy check` through the shared `ChainNodeBudget` check, returning
  `INVALID_ARGUMENT` instead of compiling an oversized chain and reporting
  routes as `newly_rejected` at evaluation time.
