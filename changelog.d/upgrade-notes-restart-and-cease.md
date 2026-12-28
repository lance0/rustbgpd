### Upgrade notes

- Expect routes from some neighbors to be withdrawn and announced again when
  their session drops and comes back. If the new OPEN has the Forwarding State
  bit clear for a family, rustbgpd now removes that family's stale routes at
  once. Before, it used them until End-of-RIB or the stale timer. Long-Lived
  Graceful Restart has its own bit, which works the same way. Many routers
  clear the bit after a plain connection loss.
- To find these neighbors, look for `peer did not preserve` in the log after a
  reconnect. `rbgp neighbor` does not show the bit. Only if forwarding on the
  neighbor survives, set the bit there, for example with
  `bgp graceful-restart preserve-fw-state` in FRR. See
  [restart behavior](../docs/reference/rfc-notes.md#all-gr-families-retained).
- If you match log text, replace `re-established session does not list` and
  `re-established session omits` with `peer did not preserve`. The `peer down
  during` messages are now `graceful restart retention ended without
  End-of-RIB` and `LLGR retention ended without End-of-RIB`. These two can
  also mean that a returning neighbor preserved nothing.
- Update alerts and peer settings that match Administrative Shutdown (6/2)
  from rustbgpd, such as BIRD's `disable after cease` with a list of reasons.
  Removing a neighbor now sends Peer De-configured (6/3), inside Hard Reset
  (6/9) with Notification Graceful Restart. A change that rebuilds a static
  session sends Other Configuration Change (6/6), without Hard Reset. Disabling
  a neighbor, stopping the daemon, and reconnecting a dynamic neighbor after a
  peer-group change still send 6/2.
