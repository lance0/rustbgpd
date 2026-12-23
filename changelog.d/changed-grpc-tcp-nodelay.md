### Changed

- gRPC responses over TCP, plaintext and mTLS, no longer wait for the client's
  delayed ACK. With a 1500-byte MTU on a busy host, listing 100,000 routes
  with `rbgp rib --json` was 7.3 times faster in plaintext and 4.8 times
  faster over mTLS.
