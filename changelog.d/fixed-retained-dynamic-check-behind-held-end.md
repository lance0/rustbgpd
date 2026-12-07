### Fixed

- A retained dynamic neighbor no longer loses its graceful-restart retention
  when its last session's received routes were still waiting for the
  daemon-wide ingest bound as the session went idle. The first retention
  check could reach the RIB before that session's held restart end, find no
  retained routes, and mark the neighbor as holding none. The neighbor could
  then be evicted at the dynamic-neighbor limit or deleted once our side's
  hold lapsed, which purged the routes the RIB had since retained. The
  check now waits, within its existing bound, for the ended session's held
  messages to reach the RIB; a check that runs out retries as before and
  keeps the retention.
