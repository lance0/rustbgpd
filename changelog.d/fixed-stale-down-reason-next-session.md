### Fixed

- A send-hold expiry from a connection stopped moments earlier no longer
  labels the next session's BMP Peer Down as a local close. The old reason is
  cleared when a session starts, so a remote close without a NOTIFICATION is
  reported as a remote close.
