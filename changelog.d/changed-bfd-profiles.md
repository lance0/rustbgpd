### Changed

- Add BFD profiles or edit and remove unused ones without restarting.
  SIGHUP can attach a new profile in the same reload. Config transactions
  accept profile definitions alone. SIGHUP keeps profiles used by the
  running configuration and reports their edits as pending restart.
  SIGHUP refuses a profile edit together with `[[dynamic_neighbors]]`,
  `[[fib_tables]]`, EVPN table, honor-knob, TCP-AO or listener MD5/GTSM edits;
  apply the profile edit first.
