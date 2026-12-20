### Fixed

- gNMI dial-out targets now bound TCP and TLS establishment to ten seconds, use
  six-minute HTTP/2 keepalive with TCP keepalive, mark connected only after
  Publish response headers or handed-over data on a one-tick-old session, and
  reconnect when the local subscription queue makes no outbound progress for
  600 seconds. Receive-only collectors may omit response headers and
  `PublishResponse`; session exit aborts transport tasks, the queue gauge
  remains accurate after producer exit, refused streams grow the retry backoff
  without a resync, and a long healthy session resets the retry delay and
  warning.
