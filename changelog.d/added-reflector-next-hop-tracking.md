### Added

- **Linux next hops (alpha).** `rbgp nexthop [ADDRESS] [--unreachable]`
  and [RibService.ListNextHops](../docs/reference/api.md#list-next-hop-state)
  (`sensitive_read`) show reachability and counts. An exact address gives
  up to eight example prefixes. `--json` walks all pages.
  - [Reflector tracking](../docs/reference/configuration.md#next-hop-tracking)
    (off by default, restart) excludes FIB and BLACKHOLE installs. On a
    pure reflector, reachable paths for received global unicast and VPN
    beat known-down paths even if retained.
    If all are down, selection proceeds normally.
    Kernel events trigger checks. Loss takes two reads 200 ms apart, recovery
    about five seconds. [Test exit loss](../docs/cookbook/route-reflector.md#prepare-for-the-failure-of-an-exit).
    Check `next_hop_unreachable` in `rbgp rib --prefix PREFIX --explain`.
  - Watch `bgp_next_hop_tracking_watched`, `bgp_next_hop_tracking_unreachable`
    and `bgp_next_hop_tracking_degraded`. Failed reads or a stopped reader
    set the last to 1. After 10 seconds without a full read, normal ranking
    resumes. After a minute at 1, `BgpNextHopTrackingDegraded` fires.
  - With tracking off, the same commands show recursive FIB lookups by table.
