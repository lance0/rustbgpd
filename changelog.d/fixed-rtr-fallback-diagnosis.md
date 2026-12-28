### Fixed

- The RTR client now logs the negotiation error when it falls back to v1.
  A disconnect or timeout no longer produces a claim that the cache lacks
  v2 support. The retry rules have not changed.
