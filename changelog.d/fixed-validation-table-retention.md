### Fixed

- Replaced VRP and ASPA validation tables are no longer kept alive by route
  batches waiting for route selection, including batches in a session's
  backlog or the chunked-insert queue. The documented bound of five tables of
  each kind now covers the route-ingestion path as well as table delivery.
