### Fixed

- `rbgp policy list` and `rbgp neighbor-set list` no longer fail when the
  catalog exceeds 4 MiB. The CLI, TUI and doctor now accept up to 64 MiB per
  reply for large policy, neighbor, route, event and configuration replies. An
  oversized CLI reply names the 64 MiB limit and how to narrow the request, and
  changing calls report an unknown outcome. The MCP server keeps the 4 MiB
  limit and names the arguments that narrow an oversized reply. Request limits
  and page sizes have not changed.
