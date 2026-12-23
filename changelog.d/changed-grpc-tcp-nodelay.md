### Changed

- gRPC responses over TCP, plaintext and mTLS, no longer wait for the client's
  delayed ACK. Listing 100,000 routes with `rbgp rib --json` over a 1500-byte
  MTU took 7.3 times less time in plaintext and 4.8 times less over mTLS, on a
  busy host.
