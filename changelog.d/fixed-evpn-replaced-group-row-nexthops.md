### Fixed

- After a restart, an ordinary EVPN Type 5 route can replace the kernel entry of
  an old route over several VTEPs with the same Router MAC. The unused nexthop
  objects of the old entry are now deleted. Before, they stayed in the kernel
  until the next restart.
