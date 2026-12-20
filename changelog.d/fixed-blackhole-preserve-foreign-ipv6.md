### Fixed

- BLACKHOLE discard withdrawal, shutdown drain, and degraded-dump passes now
  require fresh kernel marker evidence before sending `RTM_DELROUTE`: rows
  observed absent or replaced by a non-marker foreign route release ownership
  without deleting the kernel entry, and dump failures defer removals until
  the next successful dump.
  **Operator-visible:** withdrawing an IPv6 BLACKHOLE route or shutting down
  `rustbgpd` no longer deletes a replacement foreign IPv6 unicast `proto bgp`
  route at metric 1024 (which Linux IPv6 `RTM_DELROUTE` otherwise matches
  without checking `RTN_BLACKHOLE`).
