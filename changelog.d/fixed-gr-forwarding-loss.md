### Fixed

- Keep GR and LLGR forwarding bits clear during restart for families drained
  at shutdown or recovered for cleanup. Removing a kernel table, EVPN instance
  or SRv6 VRF, at run time or while stopped, or crashing again after cleanup,
  could make the next OPEN claim that forwarding survived. The bits stay clear
  for as long as a neighbor may hold the old routes, with LLGR also after the
  restart window.
