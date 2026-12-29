### Fixed

- `rbgp policy list` and `rbgp neighbor-set list` no longer fail when the
  catalog exceeds 4 MiB. The CLI, TUI and doctor now accept up to 64 MiB per
  reply for large policy, neighbor, route, event and configuration listings.
  The CLI names the reply limit for the command. A reply that is cut off or
  cannot be decoded after a change reports an unknown outcome; a reply with
  an unsupported compression is not described as an unsupported daemon
  method. If a change returns an oversized reply, check the outcome before
  retrying. A request the daemon refuses for size makes no change. The MCP
  server keeps its 4 MiB reply limit, names the arguments that narrow the
  answer, and reports a cut-off or unreadable reply as a temporary failure.
  Request limits and page sizes have not changed.
