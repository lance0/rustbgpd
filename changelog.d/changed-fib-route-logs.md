### Changed

- Per-route logs move from INFO to DEBUG to avoid journal rate limits. Set
  `RUST_LOG` as in Upgrade notes. BLACKHOLE discard changes and EVPN restart
  cleanup log INFO counts and group warnings by cause with an example.
  `changed general FIB routes` counts changes per table (ID and metric) and
  family at INFO, except route events with fewer than 1,000 changes total
  (DEBUG). Startup, table changes and 30-second passes stay at INFO. Expect
  one warning with `routes` and an example for unusable saved routes at
  startup, one per shutdown pass with failed removals (up to three kernel
  reads), and a separate warning if an unanswered removal ends cleanup. See
  [log levels](../docs/reference/operations.md#key-log-messages).
