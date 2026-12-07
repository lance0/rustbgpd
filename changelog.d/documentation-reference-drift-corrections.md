### Documentation

- Corrected operator reference claims that disagreed with the code. The
  [`[managed_netdevs]`](../docs/reference/configuration.md#managed_netdevs)
  example now passes `rustbgpd --check`: it includes the `[[evpn_instances]]`
  row that SVD VXLAN and VLAN upper rows need and uses distinct L2 and L3
  VNIs. The
  [policy resolution order](../docs/reference/configuration.md#policy-resolution-order)
  now includes the peer-group level, which replaces the global chain for
  group members. `sticky_macs` is described as marking locally learned and
  SVI MACs, not as originating listed MACs. The RA discovery drop reason is
  `unspecified_source_with_lladdr`. Known issues now list IPv4/IPv6 VPN
  FlowSpec as opt-in controller origination and no longer list the RFC 4684
  §6 End-of-RIB hold as deferred. Dynamic neighbors document that idle
  members kept for graceful restart retention hold their
  `dynamic_neighbor_limit` slot, and the `--check` warning list names all
  counted conditions.
