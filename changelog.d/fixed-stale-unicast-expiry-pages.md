### Fixed

- When all unicast routes retained from a disconnected peer expire together,
  the RIB can withdraw them in pages rather than processing the whole table in
  one turn. The path does not shorten a grace period or discard routes refreshed
  before expiry.
