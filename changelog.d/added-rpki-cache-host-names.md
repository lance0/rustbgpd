### Added

- Set RPKI caches by `host:port` (except TCP-MD5/TCP-AO: use numbers).
  Inventory and metrics keep the name and port. Each attempt resolves the
  name. A changed address triggers a full transfer and retries RTR v2 even
  after v1 fallback. `rbgp rpki caches` and `ListCaches` show `last_error` for
  failed host-name connections until success.
