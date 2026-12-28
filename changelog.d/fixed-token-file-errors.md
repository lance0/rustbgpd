### Fixed

- The birdwatcher adapter and `rustbgpd-mcp` name the token file when they
  cannot read it. The adapter now uses the same rule for the content of that
  file as the daemon, `rbgp` and `rustbgpd-mcp`. It accepts the same files as
  before.
