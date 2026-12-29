### Upgrade notes

- `rustbgpd-mcp` now speaks TLS 1.3 only, with the key exchanges X25519MLKEM768
  and P-384, like the daemon and `rbgp`. If it reaches the daemon through a TLS
  proxy, check that the proxy supports one of the two. A proxy that has only
  TLS 1.2, or only X25519 and P-256, now refuses the connection.
