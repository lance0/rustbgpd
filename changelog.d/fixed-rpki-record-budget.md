### Fixed

- RPKI caches no longer run out of record budget from repeated serial
  updates that leave the same amount of data. Both limits now count the
  VRPs and ASPA providers each cache retains after an update. A full
  refresh still needs space for both copies in `max_records_total`.
