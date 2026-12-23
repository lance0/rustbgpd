### Changed

- rustls was updated from 0.23.48 to 0.23.49. A TLS 1.3 client that supports
  the `X25519MLKEM768` post-quantum hybrid now negotiates it even when it
  lists P-384 first and sends only a P-384 key share, using one
  HelloRetryRequest. P-384-only clients still negotiate P-384 without a retry.
  **Operator-visible:** a P-384-first client that also supports the hybrid
  now gets the hybrid key exchange and one extra round trip; logs still show
  the negotiated group.
