### Fixed

- `rbgp policy list` and `rbgp neighbor-set list` no longer fail when the
  catalog exceeds 4 MiB. The CLI, TUI and doctor now accept up to 64 MiB per
  reply for large policy, neighbor, route, event and configuration listings.
  The CLI names the reply limit for the command. If a change returns an
  oversized reply, check the outcome before retrying. A request the daemon
  refuses for size makes no change. The MCP server keeps its 4 MiB reply
  limit and names the arguments that narrow the answer. Request limits and
  page sizes have not changed.
