### Fixed

- A SIGHUP whose TCP-AO edit is pinned to the live startup snapshot no longer
  silently reverts unrelated hot-applied changes. `[global]`
  `dynamic_neighbor_limit` changes now apply on the same reload, and a pinned
  neighbor or dynamic range keeps every co-edited field (admin state,
  description, prefix limits, GTSM, range `bfd` and limits) while only
  `tcp_ao` and the neighbor's `md5_password`/`peer_group` authentication
  boundary stay at their live values. Previously the whole `[global]`,
  neighbor or range record was restored to the running snapshot, so an
  operator who changed the dynamic admission cap during accept churn was
  ignored with only a TCP-AO restart notice.
