### Fixed

- At shutdown, rustbgpd now tries to send the outstanding withdrawals of IPv4
  and IPv6 FlowSpec rules, including VPN FlowSpec, to neighbors waiting for a
  full resync. Previously a neighbor that kept routes across a restart could
  keep filtering traffic with a withdrawn rule. The daemon waits up to five
  seconds for the RIB to queue withdrawals before closing sessions. A full
  outbound queue or a session that closes before delivery can still prevent the
  withdrawal.
