### Fixed

- Bridge-port `permanent` FDB entries (including every enslaved access port's
  own hardware MAC) and non-VXLAN `self` entries are no longer advertised as
  locally learned EVPN Type 2 hosts; turning an existing learned host entry
  `permanent` now withdraws the route cleanly while preserving learned hosts on
  other VLAN keys of a VLAN-unaware bridge. Entries added with
  `bridge fdb add … master` without a keyword default to `permanent` in Linux
  and are no longer advertised; pass `static` (`bridge fdb add … master
  static`) to advertise a static host MAC
  ([EVPN VTEP setup](../docs/how-to/evpn-vtep-setup.md)).
