### Fixed

- CLI, TUI and doctor accept 64 MiB per policy, neighbor, route, event or
  config listing reply, including `policy list` and `neighbor-set list`.
  `config effective` allows 384 MiB of TOML plus 6 bytes of framing.
  `config history`, `config last-reload` and MCP keep the 4 MiB limit.
  CLI errors name the reply limit and distinguish unsupported compression
  from missing methods. MCP suggests narrower queries. A refused oversized
  request changes nothing; request limits stay the same. Verify changes after
  oversized, truncated or unreadable replies (unknown outcome; temporary
  failure in MCP for the latter two).
