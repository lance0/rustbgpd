### Fixed

- A gRPC client that vanished without closing its TCP connection kept its
  `WatchEvents` and gNMI `Subscribe` slots for good, so 64 lost streams locked
  every other watcher out. TCP listeners now send an HTTP/2 PING after 30
  seconds without request data and end the connection's RPCs if no answer
  arrives within 20 seconds. `rbgp` over TCP does the same toward the daemon
  while an RPC is open, so `rbgp watch` ends when the daemon's host is gone.
  **Operator-visible:** a remote client that is suspended or cut off for
  longer than about 50 seconds loses its streams and must reconnect, and so
  does an `rbgp watch` over TCP whose output stays blocked that long. Idle
  streams and slow readers stay connected, and Unix sockets are unchanged. See
  the [gRPC API reference](../docs/reference/api.md).
- `rbgp` reports every connection that breaks during an RPC as "connection to
  the daemon lost before the reply was complete", instead of a daemon error or
  "temporarily unavailable". For a change it adds that the outcome is unknown
  and how to check, and for `rbgp mrt-dump` where to look for the file.
