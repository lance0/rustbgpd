### Upgrade notes

- With `next_hop_ownership = "strict_peer"`, IPv6 routes that were rejected
  as `unverified_link_local_companion` are now accepted if their global next
  hop is the member's session address. Expect more received and advertised
  IPv6 routes, and check that `max_prefixes` limits leave room for them. On
  IPv4 or global or unique-local IPv6 sessions, a pair with a foreign global next hop
  is now counted and listed as `foreign_next_hop`; only IPv6 link-local
  sessions still report `unverified_link_local_companion`.
