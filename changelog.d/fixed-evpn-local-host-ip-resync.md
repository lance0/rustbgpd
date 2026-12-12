### Fixed

- **EVPN local host IP comparison and immediate failure withdrawal**: the
  periodic and startup local-host comparison now dumps `AF_INET` and
  `AF_INET6` bridge and VLAN-upper neighbor tables alongside the bridge FDB,
  confirming unseen or moved held IPs with single-entry `RTM_GETNEIGH` lookups
  before withdrawing (keeping `DELAY`/`PROBE` entries and kernels before 5.0),
  and originating pre-learned hosts directly as MAC+IP without a MAC-only step.
  Live `NUD_FAILED` and `RTM_DELNEIGH` notifications without `NDA_LLADDR` now
  resolve their owning MAC in the originator's IP index so bindings discovered
  by comparison also withdraw immediately.
