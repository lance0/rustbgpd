# rustbgpd-tls

The TLS policy shared by rustbgpd's native gRPC mTLS listener and the `rbgp`
client: TLS 1.3 only, with the `X25519MLKEM768` post-quantum hybrid key
exchange preferred and P-384 as the only classical group.

Signatures, certificate verification, both groups and the cipher suites
come from the rustls `aws-lc-rs` provider — the default rustls crypto stack.

Part of [rustbgpd](https://github.com/lance0/rustbgpd).
