### Fixed

- BMP collectors now get a Peer Down (reason 2, FSM code 0) for a session
  that disappeared while the BMP queue was full, instead of showing the peer
  as up. Collectors with `loc_rib` reconnect for a fresh table if a live
  Loc-RIB change is lost. An Adj-RIB view on the same connection restarts
  empty. A best route too large to encode now withdraws the previous copy
  and counts as `encode_error` in `bmp_loc_rib_source_drops_total`. The
  Loc-RIB OPEN advertises extended messages and IPv6 next hops for IPv4
  unicast and VPNv4.
- `rustbgpd --check-mrt` now recognizes a change of AS number width on a
  refresh marker, separates refusal totals from the first sender's details,
  and no longer calls unmatched scoped neighbors unconfigured.
