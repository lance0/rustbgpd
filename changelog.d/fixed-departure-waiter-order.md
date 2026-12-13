### Fixed

- A client waiting for its End-of-RIB could wait without limit while sources
  kept disconnecting and clients with lower addresses kept reconnecting.
  Waiting clients now take turns.
