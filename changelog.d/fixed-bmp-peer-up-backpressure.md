### Fixed

- A full BMP queue no longer stalls BGP session startup, route exchange, Stop,
  or the hold timer. The daemon retries Peer Up before sending more monitoring
  events for the peer. While it waits, `bmp_stream_diverged` is 1, skipped
  mirrors and statistics count as source drops, and `replay-out` asks you to
  retry. See [BMP monitoring](../docs/reference/operations.md#bmp-collector-unreachable).
