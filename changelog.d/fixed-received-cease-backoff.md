### Fixed

- A reset or configuration change on the peer no longer delays reconnection
  for up to five minutes. Administrative Shutdown, Peer De-configured and
  Connection Rejected slow outbound retries to at most 60 seconds without
  adding to the error count that blocks incoming connections.
