### Fixed

- VPN, labeled-unicast, RT-Constrain, BGP-LS and FlowSpec routes now name the
  [interface of a link-local neighbor](../docs/reference/api.md#scoped-neighbor-identity)
  (`fe80::1%eth0`), so two neighbors with the same address can be told apart.
  The RPC reports it in the new field `peer_interface` of each route message.
  `rbgp rib --prefix P advertised PEER --explain` names it for the source of a
  VPN or labeled route too.
