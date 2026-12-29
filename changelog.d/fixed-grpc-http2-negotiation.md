### Fixed

- A TLS listener that does not negotiate HTTP/2 now produces a TLS error
  instead of a generic connection failure. The MCP server no longer advises
  retrying the same connection.
