### Fixed

- EVPN forwarding updates no longer stop for good when the kernel's reply to a
  remote MAC write on a multihomed (nexthop group) segment is lost. This could
  happen while a busy access port went up and down: the daemon waited for the
  reply forever and programmed no further EVPN changes until it was restarted.
  These writes now have a two-second limit, and after a lost reply the daemon
  reads the forwarding table to see what the write did before it continues.
- EVPN no longer deletes another controller's nexthop-group forwarding entry
  for a remote MAC that it stops using itself. The daemon now checks the entry's
  nexthop before the delete. It also restores a group entry whose bridge half is
  missing.
