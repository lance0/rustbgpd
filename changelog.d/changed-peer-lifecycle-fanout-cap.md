### Changed

- Peer-manager purge-reset and automatic max-prefix restart sweeps now run at
  most 64 per-peer command chains in flight instead of starting one unbounded
  send per peer.
