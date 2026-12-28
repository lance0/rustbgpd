### Upgrade notes

- A `grpc_tcp.token_file` or `grpc_uds.token_file` must contain one line of
  non-empty printable ASCII, plus tab, after trailing whitespace is trimmed.
  A file containing non-ASCII text or an embedded control character other than
  tab previously passed config load, SIGHUP and `rustbgpd --check` but could
  not authenticate any client; it now fails there, and `rbgp`, the MCP server,
  the GoBGP bridge and the birdwatcher adapter refuse it before sending.
  Rewrite the token file before upgrading.
