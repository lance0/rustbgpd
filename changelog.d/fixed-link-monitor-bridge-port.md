### Fixed

- Fast external failover no longer closes healthy sessions after an interface
  leaves a bridge. The link monitor took the end of the bridge membership for
  the removal of the interface and lost its addresses until the next complete
  read. A session on that interface closed with `local address removed`, and a
  link-local one closed again on every later link change.
- The link monitor treats a list of interfaces or addresses as unknown, and
  reads it again after a second, when the kernel reports changes during every
  attempt to read it. Such a list can lack a live interface or address, which
  also closed healthy sessions.
