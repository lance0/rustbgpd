### Fixed

- gNMI no longer reports a stale neighbor session-state placeholder as `IDLE`:
  renders that need session-dependent neighbor data return `UNAVAILABLE` without
  inventing values or deleting delivered leaves, while manager-owned leaves and
  other healthy neighbors remain available. `STREAM` rejects a second
  `SubscriptionList` with `INVALID_ARGUMENT` while preserving a client
  half-close, `Get` and `Subscribe` reject unexpected keys on `global`,
  `neighbors`, and `messages`, and `established-transitions` now counts
  transitions into `Established`.
