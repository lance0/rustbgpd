### Security

- The native gRPC mTLS listener and the `rbgp` TLS client negotiate TLS 1.3
  with the post-quantum hybrid key exchange `X25519MLKEM768`, falling back
  only to P-384. Sessions where the client actually negotiates the hybrid
  (`rbgp` does; a client that offers both groups but sends a P-384 share
  negotiates P-384) are no longer protected by a classical key exchange
  alone. Signatures, certificates, both groups and the cipher suites
  come from rustls with the aws-lc-rs provider, the rustls default crypto
  stack (one BoringSSL-derived C and assembly codebase, compiled everywhere
  TLS is used). See
  [TLS protocol and key exchange](../docs/reference/security.md#grpc-tls-protocol-and-key-exchange).
