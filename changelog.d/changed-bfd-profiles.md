### Changed

- SIGHUP can add and attach BFD profiles, edit or remove unused ones and
  change an existing range's `bfd` at the same time. Reload again after moving
  the last user. See upgrade notes for changes that must go separately.
  Transactions accept profile definitions alone.
