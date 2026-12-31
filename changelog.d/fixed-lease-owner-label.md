### Fixed

- The lease expiry counter and `rbgp doctor` use `literal:_other` for the
  owner named `_other` within the first 64 owners. The `_other` label still
  combines later owners. Update metric filters for the literal name only.
