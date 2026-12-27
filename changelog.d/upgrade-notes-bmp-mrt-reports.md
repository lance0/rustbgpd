### Upgrade notes

- Expect BMP collectors with `loc_rib` to reconnect when the daemon loses a
  live Loc-RIB change. A Peer Down with reason 2 and FSM code 0 doesn't say
  why a session ended. The daemon also sends it when the session's own Peer
  Down was lost, or to restart a collector's view without a BGP flap.
  `bmp_loc_rib_source_drops_total` has a new `reason` value, `encode_error`.
- Read an `unmatched_peers` entry of `rustbgpd --check-mrt` as an address
  without a match that can be evaluated. The neighbor can still be
  configured, for example with an interface scope. Exit codes and JSON keys
  are unchanged.
