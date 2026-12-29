# rustbgpd-tls

The TLS policy shared by rustbgpd's native gRPC mTLS listener and the `rbgp`
client: TLS 1.3 only, with the `X25519MLKEM768` post-quantum hybrid key
exchange preferred and P-384 as the only classical group.

Signatures, certificate verification, both groups and the cipher suites
come from the rustls `aws-lc-rs` provider — the default rustls crypto stack.

`connect` dials the listener for `rbgp` and `rustbgpd-mcp`. It returns only after
the listener has accepted the client certificate, so a refused certificate is a
TLS error and not a lost connection.

Part of [rustbgpd](https://github.com/lance0/rustbgpd).
