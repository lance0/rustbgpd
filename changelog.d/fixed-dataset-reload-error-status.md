### Fixed

- A SIGHUP reload refused because an existing dataset file is malformed or
  unreadable now records the failure reason on the live dataset, shown by
  `rbgp policy stats` (bounded to 512 bytes), while keeping the prior
  snapshot and generation in service. A later accepted reload with unchanged
  content clears the error without entering the generation route; a reload
  refused for any reason, a dry run, or a config check leaves the dataset
  status untouched.
