# rustbgpd-tls

The TLS policy shared by rustbgpd's native gRPC mTLS listener and the `rbgp`
client: TLS 1.3 only, with the `X25519MLKEM768` post-quantum hybrid key
exchange preferred and P-384 as the only classical group.

Signatures, certificate verification, P-384 and the cipher suites come from
the rustls `ring` provider. The hybrid group combines ring's X25519 with
ML-KEM-768 from `libcrux-ml-kem`.

Part of [rustbgpd](https://github.com/lance0/rustbgpd).
