### Fixed

- VPN, EVPN and other updates wait less behind a large departure, even after
  many policy reloads. Policy changes and end markers still wait. During
  refresh a small unicast change can pass small replies from other sessions,
  including VPN and EVPN, even while retiring an export table. Session and
  prefix order hold.
- Joins, reconnects and reloads skip retired groups. IDs remain unique;
  `bgp_update_group_keys` counts allocations since startup. Sessions release
  route accounting memory at `SessionDown`.
