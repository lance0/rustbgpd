### Security

- The native gRPC mTLS listener and the `rbgp` TLS client negotiate TLS 1.3
  with the post-quantum hybrid key exchange `X25519MLKEM768`, falling back
  only to P-384. Recorded sessions between `rbgp` (or any client that offers
  the hybrid) and the daemon are no longer protected by a classical key
  exchange alone. Signatures, certificates, P-384 and the cipher suites stay
  on rustls with the ring provider; the hybrid group adds ML-KEM-768 from the
  pure-Rust `libcrux-ml-kem`, with no new C build dependency. See
  [TLS protocol and key exchange](../docs/reference/security.md#grpc-tls-protocol-and-key-exchange).
