### Fixed

- `max_records_per_cache` above the 4,000,000-record default now raises
  the RTR client's per-transaction record cap with it, instead of being
  silently capped at the default: a cache configured for 5,000,000
  records previously had a 4,000,001-record transaction refused with
  `TransactionLimit`. The wire-byte budget (256 MiB) still backstops
  the raise, and how early it binds depends on the PDU mix: at most
  22M records fit in it (the 12-byte ASPA withdrawal PDU, the
  smallest), and larger PDUs hit it sooner (8.4M of the 32-byte IPv6
  Prefix PDU), so a 9M-record transaction can still fail on bytes
  with a 10M cap.
