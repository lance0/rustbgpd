### Fixed

- Withdrawing an IPv6 BLACKHOLE discard route could delete a foreign IPv6
  unicast `proto bgp` route at metric 1024 that had replaced rustbgpd's route,
  even when an unrelated discard existed at another metric. During withdrawal
  rustbgpd now checks that the kernel still has its blackhole marker
  (`RTPROT_BGP` + `RTN_BLACKHOLE`, at metric 1024 for IPv6) before deleting
  the route; if the route is gone or replaced it stops owning the prefix
  without deleting it. If the kernel dump fails, the withdrawal is deferred as
  `failed/dump_failed` until the next route event or the 30-second reconcile
  pass. A replacement between the check and the delete is still possible.
  **Operator-visible:** withdrawing an IPv6 BLACKHOLE route no longer deletes
  a replacement foreign IPv6 unicast `proto bgp` route at metric 1024
  (including when an unrelated discard exists at another metric).
