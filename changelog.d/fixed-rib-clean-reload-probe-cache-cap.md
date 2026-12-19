### Fixed

- RIB shared exact-export probe cache: raised the capacity for length-less
  folded-maximum entries used by clean and authoritative policy transitions to
  128 wire profiles per payload variant (256 per group), tracked independently
  from the 8-per-variant / 16-per-group cap for entries that retain per-row
  encoded lengths, so reloads across peering-LAN cohorts with more than eight
  distinct export profiles reuse repeated profiles instead of re-probing every
  member.
