### Changed

- A route reflector client with `orr_vantage` that connects or disconnects no
  longer makes the daemon rebuild the BGP-LS topology and recompute the
  shortest paths of every vantage in use. A client whose vantage is already in
  use costs no calculation, and a new vantage costs one. After a restart, N
  clients with N vantages now cost N calculations, not about N squared / 2.
