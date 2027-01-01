### Changed

- A client certificate that `rbgp` cannot use is now called the client
  certificate; the message was `invalid peer certificate`, which reads like a
  fault of the daemon. A certificate that is not X.509 version 3 is reported
  as that, for the daemon's server certificate too. The
  [security page](../docs/reference/security.md#issue-certificates-with-openssl)
  has commands for a CA, a server and a client certificate.
