### Fixed

- Kernel FIB routes routed via a scoped IPv6 link-local gateway (both IPv6
  unicast and RFC 8950 IPv4-via-IPv6-link-local) now recover promptly after an
  interface goes down and comes back up while the BGP session remains
  established. Previously, re-adding the route while the interface was down
  returned `ENETDOWN`, which was treated as a permanent apply failure, leaving
  the route missing until the 30-second periodic reconcile or an unrelated RIB
  change. The FIB reconciler now holds scoped link-local `ENETDOWN` failures as
  `unresolved` (while keeping deleted interfaces returning `ENODEV` as
  `failed`), matches `RTA_OIF` on `fe80::/64` route notifications, and
  subscribes to `RTNLGRP_LINK` so link-up on the matching interface wakes a
  debounced retry even when no `fe80::/64` route notification is emitted.
