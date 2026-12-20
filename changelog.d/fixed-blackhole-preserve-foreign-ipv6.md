### Fixed

- BLACKHOLE discard withdrawal, shutdown drain, and degraded-dump passes now
  verify kernel marker presence (`RTPROT_BGP` + `RTN_BLACKHOLE`, at metric 1024
  for IPv6) before sending IPv6 `RTM_DELROUTE`: rows observed absent or
  replaced by a foreign route release ownership without delete, dump failures
  defer removals as `failed/dump_failed` until the next event or 30-second
  reconcile pass, and shutdown cancels any in-flight reconcile dump (retiring
  the socket), deletes confirmed IPv4 discard routes directly, and runs one
  bounded dump for IPv6 cleanup within the five-second shutdown window
  (keeping receipts on timeout). A replacement between dump and delete remains
  possible.
  **Operator-visible:** withdrawing an IPv6 BLACKHOLE route or shutting down
  `rustbgpd` no longer deletes a replacement foreign IPv6 unicast `proto bgp`
  route at metric 1024 (including when an unrelated discard exists at another
  metric), and a slow kernel dump no longer wedges shutdown cleanup past its
  five-second budget.
