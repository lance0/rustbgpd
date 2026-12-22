### Fixed

- After a planned restart, a Graceful Restart helper that reconnects with
  IPv6 Add-Path now gets the correct path ID when rustbgpd withdraws a
  deleted blackhole or host route, even without a usable local IPv6 next
  hop. On a scoped link-local session without Extended Next Hop, IPv4
  withdrawals wait for a capable reconnect during the hold. Otherwise the
  helper clears the stale route at IPv4 End-of-RIB.
