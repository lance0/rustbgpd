### Fixed

- `Shutdown` and `ShutdownUnlessEstablished` commands in `OpenSent` and
  `OpenConfirm` now send a BGP Cease/Administrative Shutdown NOTIFICATION
  (6/2) before closing TCP instead of dropping the connection silently.
