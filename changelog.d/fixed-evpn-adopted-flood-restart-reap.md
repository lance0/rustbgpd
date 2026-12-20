### Fixed

- An adopted zero-MAC EVPN flood destination left from a previous daemon
  lifetime is no longer forgotten when its VXLAN target is missing at the
  adoption-reap deadline or disappears again after the probe. The receipt is
  kept until a later pass with a resolved target removes the kernel row.
