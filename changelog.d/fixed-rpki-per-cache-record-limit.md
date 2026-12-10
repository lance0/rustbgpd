### Fixed

- `max_records_per_cache` above the 4,000,000-record default now raises
  the RTR client's per-transaction record cap with it, instead of being
  silently capped at the default: a cache configured for 5,000,000
  records previously had a 4,000,001-record transaction refused with
  `TransactionLimit`. The wire-byte budget (256 MiB) backstops the
  raise only once both caps exceed about 22M records: the smallest PDU
  is the 12-byte ASPA withdrawal, and staging costs about 2.7x wire
  size, so the bound is about 716 MB of staged records, or up to about
  1 GB with Vec growth.
