### Fixed

- `rbgp reload` now says when it sent SIGHUP but could not read the result.
  If the reload rotated the socket's bearer token, use the new token with
  `rbgp config last-reload` before sending another signal.
