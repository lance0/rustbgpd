### Fixed

- A peer whose Enhanced Route Refresh timed out (Beginning-of-RIB-Refresh
  with no End-of-RIB-Refresh) and whose connection then closed without a
  NOTIFICATION, while its received routes were still waiting for the RIB, no
  longer trips a false max-prefix shutdown. The UPDATEs read from the closed
  connection were counted before the timed-out refresh dropped the prefixes
  the peer had not re-announced, so a peer inside its limit could exceed it.
  The false breach latched the peer down until an explicit enable and sent a
  Cease, so a restarting peer's routes were flushed instead of retained
  through graceful restart. The timed-out refresh is now applied before those
  UPDATEs are counted; a peer still over the limit trips as before.
