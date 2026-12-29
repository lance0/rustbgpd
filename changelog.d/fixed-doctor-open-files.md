### Fixed

- `rbgp doctor` now reports when the local daemon has no free file
  descriptors. If the daemon cannot answer through its Unix socket, doctor
  saves local evidence instead of waiting for each RPC to time out.
