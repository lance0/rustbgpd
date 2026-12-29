### Fixed

- With `next_hop_ownership = "strict_peer"`, a member's own global IPv6 next hop
  with a link-local address beside it is accepted. BIRD and FRR members on a
  shared LAN send this form, so a rendered route server rejected nearly all of
  their IPv6 routes. The link-local address is dropped.
- A neighbor that vanished while its session was opening can reconnect at once
  if it had opened the old connection; before, this could take 4 minutes. If the
  daemon had opened it, this usually takes 5 seconds. See
  [known issues](../docs/reference/known-issues.md#limitations-by-design-not-bugs).
- In a neighbor range that accepts any AS, a speaker with another AS no longer
  gets the routes and counters of the last neighbor at its address, and
  disabling a member holds.
- `rbgp neighbor ADDRESS refresh-out` now sends the Enhanced Route Refresh
  markers to neighbors that advertised that capability (code 70), so they drop
  routes they should no longer have. For such neighbors a table of 10,000 or
  more routes goes out in one step.
- After a planned restart, `refresh-out`, a graceful-shutdown toggle, an ORF
  request or a dataset change could wait until the end of the
  [restart window](../docs/reference/configuration.md#planned-restart-window)
  (v0.84.0 to v0.90.4).
- `rbgp prepare-restart` no longer promises more time than a neighbor keeps the
  routes. It flags dynamic neighbors and `routes installed in the kernel`; JSON
  and API add `is_dynamic` and `kernel_routes`.
- `rbgp prepare-restart` now fails if the state directory is full or not
  writable, if the marker path is a directory, or if its disk does not answer
  within 5 seconds. Before, it reported
  success, and the stop then sent every neighbor a Cease. With
  `rbgp prepare-restart && systemctl restart rustbgpd` the daemon keeps running;
  fix the [disk](../docs/how-to/deployment.md#full-or-read-only-disk) first. A
  start on such a disk now fails with
  `the directory of the socket … is not writable`.
- When a client with a large table disconnects, EVPN and VPN updates of other
  clients no longer wait until all its routes are withdrawn.
- Only the RFC 8097 Origin Validation State community with the greatest state is
  kept from iBGP peers and from eBGP peers with
  `accept_origin_validation_state = true`. A state above 2 is discarded with a
  warning. Route-server clients keep every state unchanged.
- A BGP-LS route stays when only the Partial bit of its attribute is wrong.
  Local EVPN routes for `sticky_macs` always carry MAC Mobility sequence zero.
  An IPv4 UPDATE with only an ignored attribute no longer counts as End-of-RIB.
- After a live change of an EVPN L2VNI, `rbgp evpn instances` no longer shows
  the status and apply errors of the old definition, and a late report can no
  longer announce or withdraw the SVI MAC route of the new one.
- BFD measures shorter intervals from the last sent packet.
