### Upgrade notes

- If the daemon loses a live Loc-RIB change, it now closes the connection to
  each BMP collector that monitors `loc_rib`, connects again and sends a new
  dump. Before, those collectors kept an outdated table. Any `rib_in_pre` or
  `rib_out_post` view on the same connection starts empty.
- Do not read a BMP Peer Down with reason 2 and FSM code 0 as proof of a BGP
  flap. The daemon also sends it to restart a collector's view. It now also
  sends it when a session's own Peer Down was lost in a full queue. Before,
  collectors kept showing that neighbor as up.
- `bmp_loc_rib_source_drops_total` has a new value, `reason="encode_error"`, and
  the `BmpLocRibSourceDrops` alert fires on it. A unicast or VPN best route was
  too large to encode. The collector now gets a withdrawal instead of keeping
  the previous route.
- The OPEN in the Loc-RIB Peer Up now also lists extended messages, and IPv6 next
  hops for IPv4 unicast and VPNv4.
- `rustbgpd --check-mrt` now also starts a new session when the AS number width
  changes at an enhanced route refresh marker, not only at an UPDATE.
- In the `--check-mrt` report, `refused.updates` counts all refused UPDATEs of a
  neighbor. The AS number, reason and record describe only the first.
- A neighbor in `unmatched_peers` can still be configured: a recording does not
  name the interface of a link-local neighbor. If nothing matches, the error now
  reads `no UPDATE with an evaluable address match`. JSON keys and exit codes
  stay the same.
