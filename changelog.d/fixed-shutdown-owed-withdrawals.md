### Fixed

- At shutdown, the RIB now tries to send the FlowSpec withdrawals still owed
  to a client that had fallen too far behind, before its session closes.
  Previously it dropped them without trying, so a client that keeps routes
  across a restart could keep applying a withdrawn rule. It tries once: a
  client whose outbound channel is full, or whose session closes first, can
  still miss them. The same attempt covers unicast, labeled unicast, VPN and
  EVPN withdrawals for a client sent at most 4,096 routes of that kind, IPv4
  and IPv6 counted together.
