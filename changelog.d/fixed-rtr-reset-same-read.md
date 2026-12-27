### Fixed

- The RPKI cache client keeps its data when a cache sends a new session ID
  directly behind an unexpected Cache Reset. It depended on packet boundaries
  whether the client took the new ID for a conflict and cleared the data.
