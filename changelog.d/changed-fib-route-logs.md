### Changed

- Expect `changed general FIB routes` lines with counts instead of one INFO line
  per kernel route: one line for each table (ID and metric) and address family
  that an update changed. An update that a route event starts logs them at DEBUG
  if it has fewer than 1,000 changes in total; startup, table changes and the
  30-second pass always use INFO. Per-route lines move to DEBUG: set
  `RUST_LOG=info,rustbgpd::fib_runtime=debug`. A large table no longer fills the
  journal's rate limit, which dropped other daemon messages. Warnings about
  saved routes that a start could not use appear once with `routes` and an
  example, and those about routes that a stop could not remove once for each of
  its up to three kernel reads. A removal without an answer, which ends the
  stop's cleanup, has its own warning. [Log
  reference](../docs/reference/operations.md#key-log-messages).
