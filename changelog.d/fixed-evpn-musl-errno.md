### Fixed

- On musl, unsupported EVPN bridge-port operations now report the same
  `KernelTooOld` or transient failure as on glibc.
