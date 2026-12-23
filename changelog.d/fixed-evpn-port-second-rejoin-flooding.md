### Fixed

- A non-DF Ethernet Segment port that leaves its bridge twice in quick
  succession no longer keeps flooding. If the second leave fell within the
  daemon's write, Linux answered as if it could not turn flooding off, and the
  daemon did not try again. It now counts the port as unable to do so only after
  three refused writes in a row. This also applies to the first write after a
  start.
- A refused write to block a port no longer outlives a change of role. If Linux
  refused it for good and the port then became forwarding again without a new
  write, the daemon never tried to block the port again and did not report it.
  Likewise, the daemon now tries again to create a managed device that Linux
  refused for good if the device appeared and went away in between.
- An incomplete kernel link list no longer counts as proof that an Ethernet
  Segment port or a managed device is gone. The failure of a port or device
  that such a list hides stays in `evpn_current_apply_failures` and
  `rbgp evpn diagnose`, and its retry keeps the backoff. A peer-sync MAC
  row that is withdrawn while its port is hidden is now removed once the port is
  visible again, instead of staying in the kernel.
