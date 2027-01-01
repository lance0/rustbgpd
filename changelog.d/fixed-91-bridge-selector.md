### Fixed

- EVPN stops advertising hosts from an old bridge or VLAN despite queued
  events or stale kernel reads. It leaves a newly created mismatched VLAN in
  place and reports it. A VXLAN port without a local address counts toward the
  single-port limit. If the only port loses its local address, pending FDB
  and flood removals retry when the address returns.
- Another bridge using the VNI or a new tunnel destination without a bridge
  move no longer withdraws local Type 2 routes. Remote Type 2 leaves entries
  targeting other VNIs intact. Replacing an L2VNI withdraws a reused flood
  route first.
- EVPN removes stale remote MACs missed by a bridge dump at startup grace
  expiry. A MAC move just after quarantine re-advertises all live IPs. Local
  sticky MACs use sequence zero.
