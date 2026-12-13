### Fixed

- A dynamic neighbor that disconnects before sending OPEN now releases its
  slot instead of leaving the daemon retrying the connection. A reconnect
  that fails at this stage keeps the original graceful restart deadline.
  A second inbound connection that closes before OPEN no longer blocks
  further reconnects, including for configured neighbors.
