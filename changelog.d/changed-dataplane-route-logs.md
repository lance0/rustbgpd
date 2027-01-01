### Changed

- BLACKHOLE discard changes and EVPN restart cleanup now log counts at INFO
  instead of one line per route. Warnings group failures by cause and
  include an example. If you match individual routes in the log, set
  `RUST_LOG=info,rustbgpd::blackhole=debug` or
  `RUST_LOG=info,rustbgpd_evpn_linux::reconcile=debug`. See the
  [log reference](../docs/reference/operations.md#key-log-messages).
