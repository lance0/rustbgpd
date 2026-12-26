### Changed

- `rbgp rib --json-lines` now declares `rbgp-rib/1.2` to identify support
  for the optional `route.lease` object. Readers that check the exact header
  version should accept 1.2. Some 1.1 streams already include lease data.
