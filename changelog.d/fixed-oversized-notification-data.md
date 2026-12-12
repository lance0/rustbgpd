### Fixed

- A session reset no longer sends a NOTIFICATION larger than the peer can
  receive. When the diagnostic data would exceed the peer's limit, the
  NOTIFICATION keeps its code and subcode and drops the data, so the peer
  sees why the session ended instead of a bare close. The session records
  the NOTIFICATION as sent only after it reaches the connection.
