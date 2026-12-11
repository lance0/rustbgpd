### Changed

- Upgrade `rustbgpd-wire` to 0.29.0, `rustbgpd-fsm` to 0.16.0, and
  `rustbgpd-rpki` to 0.11.0 together when sharing wire types. VPN FlowSpec
  callers now pass the address family explicitly. RTR clients and the VRP
  manager now exchange updates through the cache inventory attachment.
