### Fixed

- `next_hop_ownership = "strict_peer"` accepts a member's own global IPv6
  next hop paired with a link-local address. It drops the link-local part.
- A new inbound connection can replace one that died during OPEN, including
  a second reconnect during Graceful Restart. This could take four minutes.
  After an outbound attempt, the wait is usually five seconds. The unknown
  peer warning suggests checking the source address.
- In a range that accepts any AS, another AS at the same address no longer
  inherits routes or counters. Disabling a member holds.
- `rbgp neighbor ADDRESS refresh-out` sends Enhanced Route Refresh markers
  after initial End-of-RIB to peers that advertised capability 70. It skips
  families waiting for the peer's first ORF or plain ROUTE-REFRESH.
  Even tables of 10,000 or more routes go out in one step for those peers.
- A resend requested during unicast selection release no longer misses
  that release. Selection holds and initial End-of-RIB can still delay
  `refresh-out` until the [restart window](../docs/reference/configuration.md#planned-restart-window) ends.
- `rbgp prepare-restart` uses the shortest negotiated stale time. Allow
  dynamic peers time to dial back. Kernel routes can disappear during
  restart. JSON and gRPC add `is_dynamic` and `kernel_routes`. Older daemons
  omit both (JSON `null`, not false) and skip the disk check.
- The new daemon refuses restart preparation if the state directory is full
  or unwritable, the marker is a directory or the disk takes over 5 seconds.
  With `rbgp prepare-restart && systemctl restart rustbgpd` the daemon keeps
  running. Fix the [disk](../docs/how-to/deployment.md#full-or-read-only-disk)
  first. Startup can fail with `the directory of the socket … is not writable`.
- When a large client disconnects, other clients' EVPN and VPN updates no
  longer wait for all its withdrawals.
- For iBGP and eBGP with `accept_origin_validation_state = true`, only
  the highest RFC 8097 state survives. Values above 2 cause a warning and
  are discarded. Route-server clients keep all states.
- A BGP-LS attribute with only a bad Partial bit is dropped, not its route.
  Other families lose the attribute. Local EVPN `sticky_macs` always use
  MAC Mobility sequence zero. An empty IPv4 UPDATE with an ignored attribute
  no longer counts as End-of-RIB.
- After an L2VNI edit, `rbgp evpn instances` drops old status and errors.
  Late reports no longer announce or withdraw the new SVI MAC route.
- BFD times shorter intervals from the last successful send, can report
  state changes between sends and polls before slowing down. A delayed
  Final cannot acknowledge an unsent Poll.
