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
- A new Beginning-of-RIB-Refresh that is still waiting for the RIB is no
  longer ended by the timeout of the refresh it replaces. Past the
  daemon-wide ingest bound, the old refresh's timeout could be queued behind
  it, and the RIB then ended the new refresh at once and removed the peer's
  routes it had not yet re-announced.
