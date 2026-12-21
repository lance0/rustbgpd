### Fixed

- When a renumbered neighbor's old and new identities briefly held routes for
  the same prefix from the same address, best-path selection could choose
  either route depending on iteration order. Selection now breaks the
  remaining tie by the stable neighbor identity, so the winner is
  deterministic for unicast, VPN, labeled-unicast, and EVPN routes.
