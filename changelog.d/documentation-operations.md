### Documentation

- The [deployment guide](../docs/how-to/deployment.md) now covers IPv6-only
  hosts, comparing reports across an upgrade, preparing a restart and rolling
  back. Besides `rbgp doctor --pre-upgrade`, always check the config file with
  the new binary (`rustbgpd --check --strict`). Check your neighbors' routes
  before a second restart.
- [Older BGP neighbors](../docs/reference/older-neighbors.md) lists the tested
  FRR, BIRD, GoBGP, OpenBGPD and ExaBGP releases and their limits.
- The runbooks for [reflector](../docs/cookbook/rr-pair-day2.md) and
  [route server](../docs/cookbook/paired-route-servers.md) pairs compare each
  host with its own candidate config. When you compare route servers, name every
  member with `--neighbor`, or a member with no exports can be missed. A
  [FlowSpec procedure](../docs/reference/operations.md#restart-one-of-two-flowspec-controllers)
  covers restarting one of two controllers.
- The [route server recipe](../docs/cookbook/route-server.md#before-the-first-rpki-table-arrives)
  explains that invalid routes can pass until the first RPKI table arrives, and
  how to keep that time short.
- [Known issues](../docs/reference/known-issues.md#open-issues) covers two cases.
  A client that reads too slowly can wait indefinitely for a ROUTE-REFRESH, even
  after End-of-RIB. An injected unicast route also goes to the iBGP or
  route-server client that is its next hop: withhold it from that client. The
  new next-hop check covers received routes only.
- The [API reference](../docs/reference/api.md) says which route pages and counts
  scan the whole table. BMP collectors, like RPKI caches, need a numeric
  address, not a DNS name.
- Use `rbgp` v0.82.0 or later for `doctor` with a daemon from v0.82.0 on. Older
  clients can warn about a config change that the daemon saved itself. Use
  v0.83.0 or later for
  [`evpn`, `evpn diagnose` and `rib vpn|labeled|rtc`](../docs/how-to/deployment.md#bounded-family-reads)
  with a daemon from v0.86.0 on.
- `rbgp prepare-restart` needs v0.90.1 or later on the client and the daemon.
  Before a [rollback](../docs/how-to/deployment.md#rollback) to v0.80.0 or
  v0.80.1, drain traffic if a Graceful Restart neighbor will stay down.
- Compare FlowSpec rules by key: `ListFlowSpecRoutes` without `page_size` has no
  fixed order. Monitor `bgp_max_prefix_latched`, not the `last_error` text,
  which changed for the aggregate prefix limit in v0.90.0.
