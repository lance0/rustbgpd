### Fixed

- A SIGHUP that raises an outbound prefix limit and changes peer settings
  now waits for the peer manager to accept the change before advertising
  extra prefixes. A rejected change can restore the old limit without
  forcing the daemon to exit because those prefixes filled the new slots.
