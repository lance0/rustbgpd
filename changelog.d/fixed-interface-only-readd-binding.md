### Fixed

- Removing and re-adding an interface-only neighbor no longer reuses a
  link-local address learned before removal, even if BFD cleanup is still
  pending. The neighbor waits for a new advertisement or inbound connection.
