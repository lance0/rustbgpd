### Fixed

- A SIGHUP reload refused because an existing dataset file is malformed or
  unreadable now records the failure reason on the live dataset, shown by
  `rbgp policy stats`, while keeping the prior snapshot and generation in
  service. A later clean reload with unchanged content clears the error; a
  reload refused for another reason, a dry run, or a config check leaves the
  dataset status untouched.
