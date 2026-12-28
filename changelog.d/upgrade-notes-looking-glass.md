### Upgrade notes

- The birdwatcher adapter now exits at startup if `--grpc-addr` or
  `BIRDWATCHER_ADAPTER_GRPC_ADDR` starts with `https://`. It never supported
  TLS, so every request returned HTTP 502. Before you upgrade, change the
  address to `unix:///absolute/path` or to an `http://` listener on loopback
  that requires a token.
- Without protocol aliases, the accepted and filtered `master` tables now
  include IPv4 and IPv6 unicast routes even if all sessions use IPv6. If a table
  now returns HTTP 403, raise `--max-routes` if the error starts with
  `Number of routes`, or `--max-scan-routes` if it starts with `Route scan`.
  With aliases, a table still contains only the address family of its sessions.
- `/routes/table/{table}` no longer returns HTTP 502 after a neighbor repeats an
  unchanged route. It shows the time of the latest announcement.
- If you copied the [Envoy mTLS example](../examples/envoy-mtls/README.md), add
  `alpn_protocols: [h2]` under `common_tls_context` of the listener. Without it,
  gRPC clients that require ALPN cannot connect.
