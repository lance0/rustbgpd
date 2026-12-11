### Fixed

- A SIGHUP whose TCP-AO edit is pinned to the live startup snapshot no longer
  silently reverts unrelated hot-applied changes. `[global]`
  `dynamic_neighbor_limit` changes now apply on the same reload. A pinned
  neighbor keeps every co-edited field (admin state, description, prefix
  limits, GTSM, `bfd`, ...) and a pinned dynamic range keeps its description,
  peer group, remote ASN and `bfd`, while only `tcp_ao` and the neighbor's
  `md5_password`/`peer_group` authentication boundary stay at their live
  values. Previously the whole `[global]`, neighbor or range record was
  restored to the running snapshot, so an operator who changed the dynamic
  admission cap during accept churn was ignored with only a TCP-AO restart
  notice.
