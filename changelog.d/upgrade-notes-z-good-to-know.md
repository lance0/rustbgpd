### Upgrade notes

#### Good to know

- If an iBGP peer sends IPv4 routes without NEXT_HOP, the daemon now
  withdraws them instead of using the peer's address. The session stays up.
- If you receive unicast prefixes inside `224.0.0.0/4` or `ff00::/8`, expect
  withdrawals. The daemon no longer accepts these multicast destinations.
- On VPN and labeled withdrawals, nonzero reserved bits no longer reset
  the session. Only the named paths disappear.
- If an RTR v2 cache lists an ASPA customer as its own provider, the daemon
  rejects the whole transfer, including VRPs, with code 9. It keeps the
  previous data until expiry.
- If you use multiple ASPA caches, provider AS 0 appears only when no
  cache lists another provider. It means the customer has no providers.
- If a BMP collector misses a Loc-RIB change, expect a reconnect and a new
  dump. Other views on that connection start empty. Peer Down reason 2
  with FSM code 0 does not prove a BGP flap.
- During [MRT checks](../docs/how-to/offline-import-check.md), a change in
  ASN width at a refresh marker starts a new session.
- In MRT reports, `unmatched_peers` can include configured peers. Exit 2
  can mean no UPDATE matched an address the checker could evaluate.
