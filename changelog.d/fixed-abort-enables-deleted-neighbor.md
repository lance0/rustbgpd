### Fixed

- A neighbor that a confirmed config transaction deletes now comes back from an
  abort or a timeout with the runtime state it had: disabled by an operator,
  stopped by a prefix limit or by repeated session crashes, or draining. Before,
  it came back enabled and undrained, and started a session. This also covers
  interface-only neighbors. If a dynamic peer took the address meanwhile, the
  last drain, undrain, disable or enable given there counts. Confirming the
  transaction still discards the state.
