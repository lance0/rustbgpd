### Fixed

- After a reload or `SetPeerGroup` restores the previous settings, rustbgpd
  requests a restart for a neighbor stopped solely by a tighter inbound
  prefix limit. The disconnect still occurs. Dynamic neighbors must
  reconnect, and BFD holds still apply. The rejection names neighbors
  left disabled as well as those re-enabled. A failed restart request
  preserves the scheduled restart and reports how to retry manually.
