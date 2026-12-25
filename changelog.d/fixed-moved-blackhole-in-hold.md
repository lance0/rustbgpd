### Fixed

- After a planned restart, a client could keep a deleted blackhole route until
  the wait for returning neighbors ended, or lose a learned route before that.
  It needed a policy reload before the wait began for that address family. If
  the reload sent the client an injected blackhole, a delete or a lapsed lease
  during the wait did not reach the client. If the reload took the blackhole
  away and a later one sent a learned route for the same prefix, that route's
  withdrawal was not held back. A reload now brings each client's record of
  injected routes up to date. A deleted blackhole also reaches a client that
  asked for its routes again during the wait and whose record of sent routes
  then ran out of room.
