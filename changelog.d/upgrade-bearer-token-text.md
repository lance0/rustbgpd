### Upgrade notes

- A `grpc_tcp.token_file` or `grpc_uds.token_file` must contain one line of
  printable ASCII after trailing whitespace is trimmed. A file containing
  non-ASCII text, invalid UTF-8, or an embedded control character previously
  passed startup but could not authenticate any client; it now fails config
  load, SIGHUP and `rustbgpd --check`. Rewrite the token file before upgrading.
