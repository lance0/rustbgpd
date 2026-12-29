### Added

- After an import policy change, the `info` line `graceful restart withheld`
  names the peer and the families still waiting for replay when the session
  drops. With basic Route Refresh, rustbgpd waits five minutes after sending
  the request. It then assumes replay finished unless a family still has routes
  and sent no UPDATE during that window. A silent family can prevent retention
  for the rest of the session. See
  [import replay](../docs/reference/reload-matrix.md#import-replay-and-graceful-restart).
