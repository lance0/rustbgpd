### Fixed

- The RPKI-to-Router client now falls back to version 1 when a cache keeps
  the connection open but never answers a version 2 query. Before, it kept
  asking with version 2, so a version 1 cache that ignores such queries
  delivered no VRPs on a first connection, or after its data had expired
  once. A cache that is only slow to start may now be used at version 1,
  without ASPA records, until the client tries version 2 again an hour later.
