### Fixed

- CLI, TUI and doctor allow 64 MiB listing replies. `config effective` allows
  384 MiB plus framing. History, last reload and MCP retain 4 MiB limits.
  Request limits stay unchanged. Verify changes after oversized, truncated or
  unreadable replies: the outcome is unknown.
