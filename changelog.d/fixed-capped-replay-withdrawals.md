### Fixed

- During GR or LLGR replay, rustbgpd now withdraws a stale path when the
  Add-Path receive cap or a per-family prefix limit blocks its replacement.
  Previously the stale path could remain selected until End-of-RIB or expiry.
