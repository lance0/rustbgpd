### Changed

- Add BFD profiles or edit and remove unused ones without restarting.
  SIGHUP can attach a new profile in the same reload. Config transactions
  accept profile definitions alone. SIGHUP keeps profiles used by the
  running configuration. If the reload removes the last user, reload
  again to apply that profile edit. Otherwise it waits for restart.
  SIGHUP can change just `bfd` on an existing range while adding a profile
  or editing an unused one. It refuses those profile changes with other
  `[[dynamic_neighbors]]` edits or changes to `[[fib_tables]]`, EVPN tables,
  `honor_graceful_shutdown`, `honor_blackhole`, TCP-AO keys or listener
  MD5/GTSM. In those cases reload the profile first.
