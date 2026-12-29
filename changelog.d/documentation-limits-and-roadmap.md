### Documentation

- [Known issues](../docs/reference/known-issues.md) states the restart needed
  after an unconfirmed withdrawal, limits the reconnect wait to connections
  that rustbgpd opened, and lists when live sessions keep the outbound prefix
  maxima of a failed reload and what repeated Begin-of-RIB-Refresh markers cost.
- The [stability guide](../docs/reference/stability.md) lists the Linux 5.0
  and 4.20 floors for L3VXLAN Router-MAC writes and bridge FDB reads.
- The [roadmap](../docs/project/roadmap.md) matches the shipped interface-only
  neighbors, gNMI `Set` scope, peer-group conditional advertisements, policy
  statement traces, and eight fuzz crates.
- [Operations](../docs/reference/operations.md#key-log-messages) lists the exact
  shutdown and GR restart marker messages.
