### Fixed

- `max_records_per_cache` above the 4,000,000-record default now raises
  the RTR client's per-transaction record cap with it, instead of being
  silently capped at the default: a cache configured for 5,000,000
  records previously had a 4,000,001-record transaction refused with
  `TransactionLimit`. The wire-byte budget (256 MiB, about 13M IPv4
  PDUs) continues to bound worst-case collection memory.
