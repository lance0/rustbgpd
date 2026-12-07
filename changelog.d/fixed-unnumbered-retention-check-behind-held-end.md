### Fixed

- An interface-only neighbor no longer loses its graceful-restart retention
  and its link-local binding early when it reconnected while its previous
  session's restart end was still waiting for the daemon-wide ingest bound,
  and the new session then failed its handshake. At router-advertisement
  expiry the retention check could reach the RIB before that held restart
  end, find no retained routes, and release the binding, which purged the
  routes graceful restart would have kept. The check now waits, within its
  existing bound, for the earlier session's held messages to reach the RIB;
  a check that runs out retries and keeps the binding.
