### Fixed

- Locally originated EVPN Type 2 routes for `sticky_macs` now advertise MAC
  Mobility sequence zero after port moves, remote contention, and peer
  synchronization (RFC 7432 §15.2). Dynamic MACs keep their learned sequences.
