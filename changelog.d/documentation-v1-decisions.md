### Documentation

- The [v1 contract](../docs/reference/v1-stable-contract.md) now says what a
  route server does with each path attribute, which state files a newer 1.x
  release reads from an older one, and when a security fix may break a stable
  interface.
- The [RFC notes](../docs/reference/rfc-notes.md#operational-differences) list
  four more differences: labeled routes are never checked against RPKI data, and
  RPKI expiry, restart timers and KEEPALIVE spacing can shift under load.
