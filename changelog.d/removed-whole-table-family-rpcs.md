### Removed

- The whole-table `RibService` reads `ListVpnRoutes`, `ListLabeledRoutes`,
  `ListRtcRoutes`, `ListBgpLsRoutes`, `ListEvpnRoutes`, `ListTopologyNodes`
  and `ListTopologyLinks` are removed; a call returns `UNIMPLEMENTED`. Each
  scanned and cloned a whole table in one actor turn, and each has a bounded
  replacement. This reverses the earlier note that these deprecated methods
  would not be removed, and waives the 90-day half of their deprecation
  notice: they had been deprecated for four minor releases but not 90 days.
  The stable-surface inventory lists the names as retired, and its checker
  refuses a `RibService` that defines one again. The VPN query benchmark and
  campaign that measured `ListVpnRoutes` are retired with them.
