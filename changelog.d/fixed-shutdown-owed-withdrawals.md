### Fixed

- At shutdown, the RIB sends the FlowSpec withdrawals still owed to a client
  that had fallen too far behind, before its session closes. Previously they
  were dropped, so a client that keeps routes across a restart could keep
  applying a withdrawn rule. Unicast, labeled unicast, VPN and EVPN
  withdrawals are covered for clients sent at most 4,096 routes of the family.
