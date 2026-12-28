### Fixed

- `rbgp` refuses a token file with non-ASCII text before it connects, and
  names the file. Before, it sent the token, and a listener that requires one
  answered `authorization metadata must be ASCII`. A listener that does not
  ask for a token ignored such a file; `rbgp` now refuses it there too.
  `rustbgpd-mcp` makes the same check when it starts.
