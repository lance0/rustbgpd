### Fixed

- Candidate-source protection keeps the eight most recent replaced config files
  open and refused as `.rpol` or dataset hardlinks across a replacement or
  SIGHUP; older ones and history from before a restart are not protected.
