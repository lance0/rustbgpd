### Fixed

- Giving an eBGP neighbor its first `local_ipv6_nexthop` over a full RIB
  queue no longer times out after 500 ms and exits the daemon with code 70.
  The session now acknowledges `UpdateRuntimeConfig` at once and keeps
  `PeerFamilySendable` in its ordered RIB backlog until queue room returns,
  and the peer manager no longer sends a separate `ConfirmPeerOutbound`
  barrier that could overtake the held unlock. Follow-up edits (including
  undoing `local_ipv6_nexthop`) succeed while the unlock is held, IPv6 routes
  still wait for RIB admission and are exported once, and a closed RIB
  channel restores prior export knobs and returns an error.
