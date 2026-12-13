### Fixed

- A neighbor that reconnects during graceful restart keeps its stale routes in
  one more case: the previous session's last messages still wait for a busy
  RIB, and the new session's task crashes before it is established. The
  session started after the crash could register with the RIB ahead of those
  messages. The RIB then withdrew the neighbor's routes instead of keeping
  them until the neighbor sent them again. That session now registers only
  after the previous session's messages are delivered.
  **Operator-visible:** a session crash can still withdraw retained routes in
  other cases, as before: for example when the session that received them is
  the one that crashes.
