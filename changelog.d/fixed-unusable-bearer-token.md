### Fixed

- Bearer token files whose text a client cannot send, such as non-ASCII text,
  invalid UTF-8, or an embedded control character, are refused at config load,
  daemon startup, SIGHUP and `rustbgpd --check` instead of being accepted and
  refusing every authenticated client. The error names the listener, the
  config field and the file, and never prints the token text. `rbgp`, the MCP
  server and the GoBGP bridge apply the same rule before sending a request.
