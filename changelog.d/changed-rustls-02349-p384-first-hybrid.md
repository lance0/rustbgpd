### Changed

- rustls was updated from 0.23.48 to 0.23.49. A TLS 1.3 client that supports
  the `X25519MLKEM768` post-quantum hybrid now negotiates it even when it
  lists P-384 first. A client that sends both key shares negotiates the
  hybrid without a retry; the retry happens only when the first ClientHello
  has no hybrid share, where a client that sends only a P-384 share is moved
  to the hybrid with one HelloRetryRequest. P-384-only clients still negotiate
  P-384 without a retry.
  **Operator-visible:** a P-384-first client that sends only a P-384 share
  gets one extra round trip to reach the hybrid; clients that send both
  shares do not, and logs still show the negotiated group.
