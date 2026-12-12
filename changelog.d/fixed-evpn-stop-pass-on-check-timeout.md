### Fixed

- **EVPN reconciler pass timeout on silent kernel checks**: pre-write FDB
  target and foreign-row checks now return `DataplaneError::Unanswered` on a
  timeout or closed reply stream, stopping further FDB writes (and shutdown
  FDB drain) for the current pass after the first wait instead of waiting out
  the deadline for every remaining MAC. Missing-device (`ENODEV`) and stale
  target errors remain ordinary per-op failures that do not stop other VNIs or
  MACs, and skipped MACs are retried cleanly on the next pass without
  recording an unconfirmed write.
