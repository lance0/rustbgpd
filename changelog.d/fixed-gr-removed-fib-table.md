### Fixed

- After a crash, if startup recovers routes to withdraw from a removed
  FIB table, or from a family removed from a table, rustbgpd keeps the GR
  and LLGR forwarding-state bits clear for their address families until
  the next start, even after a reload.
