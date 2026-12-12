### Fixed

- A peer that repeats ORF updates no longer floods WARN logs: the RIB reply,
  capacity, malformed-entry and unmatchable-entry warnings follow a
  per-session power-of-two schedule, and the unmatchable warning lists at
  most three examples plus a count. The unmatchable message is now "ORF
  entries installed but can never match", and its log fields changed from
  `entries` to `examples` plus `omitted`; update any log matchers. Counters
  and metrics still count every occurrence.
