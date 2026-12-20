### Fixed

- gNMI dial-out targets now bound complete connection establishment,
  TLS handshake included, use six-minute HTTP/2 keepalive with TCP keepalive,
  and reconnect when the local subscription queue makes no outbound progress
  for 120 seconds. Receive-only collectors may omit response headers and
  `PublishResponse`; session exit aborts transport tasks, the queue gauge
  remains accurate after producer exit, and stalls or transport failures keep
  growing the retry backoff.
