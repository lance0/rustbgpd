### Fixed

- gNMI no longer reports an unknown session state as `IDLE`. `SAMPLE` and
  `ON_CHANGE` heartbeats skip unknown leaves without deleting them or
  interrupting other neighbors' updates. `Get`, `ONCE`, `POLL`, and the
  initial `ON_CHANGE` snapshot return `UNAVAILABLE` when they need an unknown
  value. `STREAM` rejects a second
  `SubscriptionList` with `INVALID_ARGUMENT` while preserving a client
  half-close, `Get` and `Subscribe` reject unexpected keys on `global`,
  `neighbors`, and `messages`, and `established-transitions` now counts
  transitions into `Established`.
