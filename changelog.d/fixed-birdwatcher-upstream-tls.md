### Fixed

- The Birdwatcher adapter rejects an unsupported `https://` upstream at
  startup instead of returning HTTP 502 on every request. Use a Unix socket
  or an authenticated `http://` listener on loopback.
