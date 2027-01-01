### Added

- Add static neighbors with their new peer groups, policies and neighbor sets in
  [one config transaction](../docs/reference/reload-matrix.md#adding-static-neighbors-with-their-group-and-policy).
  Existing members must be unaffected, and each address must be free across
  all links. Abort or expiry removes the additions together. To remove them
  after confirmation, delete the neighbors first, then remove the unused
  groups, policies and sets.
