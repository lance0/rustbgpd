### Added

- RPKI caches accept `host:port` (numeric only for TCP-MD5/TCP-AO).
  Inventory and metrics keep the name. Each attempt resolves it. A new
  address triggers a full transfer and retries RTR v2. Check
  `last_error` in `rbgp rpki caches` or `ListCaches`.
