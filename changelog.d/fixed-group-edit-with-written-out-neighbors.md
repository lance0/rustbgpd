### Fixed

- `rbgp config apply` accepts a peer-group edit in the same file as neighbors
  that only write out the settings they already have, such as the output of
  `rbgp config effective`. It used to refuse the file (`mixed transaction
  families`).
