### Fixed

- Candidate-source protection keeps a bounded history of superseded published
  config inodes, so a hardlink to a former config file stays refused as an
  `.rpol` or dataset source after the daemon publishes a replacement.
