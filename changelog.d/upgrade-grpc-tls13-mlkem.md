### Upgrade notes

- The native gRPC mTLS listener and `rbgp`'s `https://` client now negotiate
  TLS 1.3 only. A TLS 1.2-only client is refused during the handshake with a
  `protocol_version` alert; upgrade or reconfigure such clients before
  upgrading the daemon.
- The listener offers exactly two key-exchange groups: the post-quantum
  hybrid `X25519MLKEM768`, then P-384. Plain X25519 and P-256 key exchange are
  gone. A TLS 1.3 client without ML-KEM support that also lists P-384 (Go
  programs built with Go 1.23 or earlier, OpenSSL 3.0, and rustls with the
  ring provider do) is moved to it with one HelloRetryRequest and keeps
  working; a client restricted to X25519 or P-256 fails with a
  `handshake_failure` alert. Refusals are logged and counted in
  `bgp_grpc_tls_handshake_failures_total{reason="tls_error"}`, and the
  `grpc_tls_client_certificate` log event now reports each accepted
  connection's `key_exchange_group`.
- Certificate key types are unchanged: ECDSA P-256 and P-384, Ed25519, and
  RSA from 2048 to 8192 bits still work. For new certificates use ECDSA P-384
  or RSA with at least 3072 bits. See
  [TLS protocol and key exchange](../docs/reference/security.md#grpc-tls-protocol-and-key-exchange).
