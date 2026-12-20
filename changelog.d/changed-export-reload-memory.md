### Changed

- Export policy reloads use less temporary memory when peers apply the same
  edit to a route. In a full-table replay with four monitors, mean peak
  memory fell by 117 MiB, but the mean of the longest RIB polls rose from
  16.6 to 18.6 ms. [The comparison](https://github.com/lance0/rustbgpd/pull/4563)
  covers that workload only.
