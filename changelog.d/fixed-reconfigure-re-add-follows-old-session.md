### Fixed

- A neighbor re-added under its existing RIB peer by a reconfigure, a config
  transaction or its replay, a SIGHUP reload, a reload generation or a
  rollback restore now names the session it replaces and waits for that
  session's end. When the old session's shutdown ran out its bound behind a
  full RIB mailbox and was aborted, the new session's `PeerUp` could reach
  the RIB before the old session's `PeerDown`. The RIB then kept the dead
  session live beside the new one, could keep its routes during graceful
  restart retention, and could fail the new session's registration over to
  it when the new session ended.
