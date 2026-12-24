### Changed

- `rbgp config abort` and an expired confirmation timer no longer enable a
  neighbor that an operator disabled, before the transaction or during it, when
  they take back an `admin_down` that the transaction set. Before, clearing
  `admin_down` this way enabled the neighbor and started a session. This covers
  static and interface-only neighbors, with or without a peer address. A reload
  or a transaction that clears `admin_down` still enables the neighbor.
