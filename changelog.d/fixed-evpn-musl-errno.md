### Fixed

- Classify Linux EVPN bridge-port `RTM_SETLINK` NACKs in `bum_filter` and
  `ac_gate` by numeric kernel errno rather than matching glibc `strerror`
  phrases such as `"operation not supported"`.
  **Operator-visible:** On musl hosts (where `strerror(EOPNOTSUPP)` is
  `"Not supported"`), unsupported bridge-port operations now report the same
  `KernelTooOld` / transient bridge-port classification as glibc builds.
