### Fixed

- **Linux EVPN:** Keep a remote MAC relinquished to another writer across
  route changes, drift cleanup, and VXLAN targets that cannot be read. Leave a
  replacement Router MAC with a different VTEP or nexthop group in place on
  withdrawal. After a lost IP-VRF write reply, adopt only entries that match
  the attempted write.
