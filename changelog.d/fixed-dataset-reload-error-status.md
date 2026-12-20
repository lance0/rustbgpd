### Fixed

- A SIGHUP reload refused because an existing dataset file is malformed or
  unreadable now records the failure reason on the live dataset, shown by
  `rbgp policy stats` (bounded to 512 bytes), while keeping the prior
  snapshot and generation in service. A later accepted reload with unchanged
  content clears the error. A reload refused for another reason, a dry run
  and a config check leave the dataset status as it was.
