### Fixed

- When a local BGP probe fails after the daemon reported a successful
  startup bind, `rbgp doctor` now points to the current listener, firewall
  and kernel resource limits instead of suggesting a bind permission error.
