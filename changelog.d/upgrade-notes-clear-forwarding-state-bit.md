### Upgrade notes

- Expect the routes of some neighbors to be withdrawn and announced again when
  their session drops and comes back. This happens if the new OPEN has the
  Forwarding State bit clear for the family. Many routers send it that way
  after a plain connection loss. Until now their routes stayed until
  End-of-RIB. To see which neighbors do it, look for `peer did not preserve`
  in the log after a reconnect; `rbgp neighbor` does not show the bit. If the
  forwarding of such a neighbor does survive, have it set the bit, for example
  with `bgp graceful-restart preserve-fw-state` in FRR. See
  [RFC notes](../docs/reference/rfc-notes.md#all-gr-families-retained).
- If you match log text, four lines changed. `re-established session does not
  list a retained family` and `re-established session omits a retained family
  from GR` now begin with `peer did not preserve a retained family`. `peer down
  during graceful restart — aborting GR` is now `graceful restart retention
  ended without End-of-RIB`, and `peer down during LLGR — aborting LLGR` is
  `LLGR retention ended without End-of-RIB`. The last two also appear when a
  returning neighbor preserved nothing.
