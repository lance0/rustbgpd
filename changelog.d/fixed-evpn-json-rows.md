### Fixed

- `rbgp -j evpn` now formats one route at a time instead of keeping a second
  copy of the whole table as JSON objects. It still collects all route pages
  before printing the listing.
