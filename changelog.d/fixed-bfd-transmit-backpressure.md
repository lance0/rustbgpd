### Fixed

- A full UDP send buffer no longer stalls timers for other BFD sessions or
  delays reloads. Single-hop and multihop BFD drop packets that cannot be
  sent immediately and continue with the next scheduled transmission.
  `bfd_transmit_drops_total` counts local send failures across all sessions.
