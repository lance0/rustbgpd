### Fixed

- The Envoy mTLS example now advertises HTTP/2 over ALPN so gRPC clients
  that require protocol negotiation can connect.
