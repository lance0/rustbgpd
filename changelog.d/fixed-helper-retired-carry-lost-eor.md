### Fixed

- After a planned restart, a client that is a Graceful Restart helper could
  keep a deleted blackhole or a deleted injected FlowSpec rule until
  End-of-RIB. This happened when its previous session ended before the client
  read the End-of-RIB that rustbgpd had queued for it. rustbgpd now remembers
  the deleted route across that session and withdraws it when the client
  returns while End-of-RIB is held.
