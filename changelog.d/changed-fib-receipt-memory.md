### Changed

- Large Linux FIB tables use less temporary memory when saving route
  ownership. The daemon now encodes one route at a time instead of building
  a second list of all routes. The file format and crash recovery are
  unchanged.
