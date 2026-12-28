### Fixed

- Bearer token files now follow one rule in the daemon and in every client:
  after trailing whitespace is trimmed, the text must be non-empty and contain
  only printable ASCII and tab. Non-ASCII text and embedded control characters
  are now refused at config load, daemon startup, SIGHUP and `rustbgpd --check`.
  Before, such a file passed startup, and no authenticated client could use it
  even though a listener that did not ask for a token ignored it. `rbgp`, the
  MCP server, the GoBGP bridge and the birdwatcher adapter apply the same rule
  before sending a request. `rbgp`, `rustbgpd-mcp` and the adapter name the
  token file when they cannot read it. The config error names the field and the
  file, and no error prints the token text.
