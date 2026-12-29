### Fixed

- `ExplainBestPath` returns `NOT_FOUND` with a `rustbgpd`
  `google.rpc.ErrorInfo` reason: `PEER_NOT_REGISTERED` when the scoped
  `peer_address` is not registered, or `NO_PATHS` when the prefix has no
  candidate paths. `rbgp` uses the reason to add its rejected-routes hint and
  keeps the message fallback for older daemons.
