### Fixed

- `WatchEvents` now refuses a link-local neighbor filter with an interface
  scope using retryable `UNAVAILABLE` while the configured-peer roster is
  still pending at startup. Before, the selector was accepted against the
  empty startup roster and could open a stream that the installed roster
  would reject as `NOT_FOUND`. Unscoped and unfiltered watches stay admitted,
  and malformed selectors still return `INVALID_ARGUMENT`.
