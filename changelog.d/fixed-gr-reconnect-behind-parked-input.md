### Fixed

- A graceful-restart peer that reconnected while its previous session's
  received routes were still waiting for the daemon-wide ingest bound no
  longer loses its retained routes. This includes a dynamic neighbor whose
  identity was retained after its session went idle. When the old
  session's shutdown ran out its deadline, the replacement's registration
  could reach the RIB ahead of the old session's held routes and its
  restart end, so the RIB reset the old session's routes instead of
  keeping them stale, and every receiver withdrew them until the peer
  re-advertised them. The replacement now registers only after the old
  session's held messages are delivered. Peers without graceful restart
  are still withdrawn as before.
