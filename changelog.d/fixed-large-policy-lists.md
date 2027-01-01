### Fixed

- CLI, TUI and doctor accept 64 MiB per policy, neighbor, route, event or
  config reply, including `policy list` and `neighbor-set list`. MCP keeps 4
  MiB. CLI errors name the reply limit and distinguish unsupported compression
  from missing methods. MCP suggests narrower queries. A refused oversized
  request changes nothing; request limits stay the same. Verify changes after
  oversized, truncated or unreadable replies (unknown outcome; temporary
  failure in MCP for the latter two).
