### Upgrade notes

- Check received next hops against the local address of each BGP session.
  A next hop pointing back to that address now withdraws the route. The
  check runs before import policy, so a policy that sets another next hop no
  longer saves the route. Have the peer send a reachable gateway. Sessions
  with identical endpoint addresses are exempt. Move multicast prefixes out
  of IPv4 and IPv6 unicast feeds; they no longer install, and replacements
  remove the old path.
- With `honor_blackhole = true`, remove Communities (8) from the effective
  `discard_path_attributes` list, including lists inherited from a peer
  group. Configuration validation now rejects this combination.
- Replace negative or NaN FlowSpec byte or packet rates in policy additions before
  loading or testing the policy. Use zero only if you intend to discard all
  matching traffic. Received rate communities still pass through unchanged.
