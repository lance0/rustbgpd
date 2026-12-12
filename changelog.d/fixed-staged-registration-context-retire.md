### Fixed

- A session stopped while it was registering with the RIB now tells the RIB
  to discard the registration context it had already staged. Previously a
  later session for the same peer could be held back by that leftover, and an
  import-policy rollback that asked whether the ended session was gone could
  fail and leave the daemon fenced as an ambiguous outcome. A newer session's
  settings are not affected.
