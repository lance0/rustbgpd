### Fixed

- **After a crash of the session with a neighbor that was just coming back from
  a graceful restart, the next session could leave an old route in use although
  it refused the new version.** It could also do so although an operator
  disabled the neighbor, BFD failed or the link went down, before or after the
  crash was handled, or although repeated crashes had latched the neighbor
  disabled.
