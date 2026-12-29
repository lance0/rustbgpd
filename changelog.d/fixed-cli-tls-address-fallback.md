### Fixed

- `rbgp` over `https://` to a host name with IPv6 and IPv4 addresses now tries
  the second address family after 0.3 seconds when the first does not answer.
  One silent address used to take the whole 5-second connection time.
