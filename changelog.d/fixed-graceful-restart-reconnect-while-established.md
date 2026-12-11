### Fixed

- A Graceful Restart peer that reconnects while its old session still looks
  Established is no longer refused until the old session times out. When the
  old session negotiated Graceful Restart and the new connection's OPEN
  carries the capability, the old connection is closed without a
  NOTIFICATION, its routes are kept stale as for a lost connection, and the
  new session takes over, as RFC 4724 §4.2 requires. This affects peers that
  restart without closing their TCP connection (a fast reboot, a VM restart,
  or a lost RST), especially with TCP-AO, where the old session previously
  lasted until its hold time expired. Other reconnects to an Established
  session, including any from a `[[dynamic_neighbors]]` member, are still
  refused. See
  [RFC implementation notes](../docs/reference/rfc-notes.md#42--procedures-for-the-receiving-speaker).
