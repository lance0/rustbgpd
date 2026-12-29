### Upgrade notes

- A labeled-unicast or VPN withdrawal with reserved bits set in the
  `0x800000` or `0x000000` compatibility field no longer resets the
  session with NOTIFICATION 3/9. Only the named routes are withdrawn.
- Check for neighbors that send your own address as the next hop. The daemon
  now withdraws these routes in every address family, before import policy can
  set another next hop. Your own address is the local address of the BGP
  session, the `[global] listen_addresses` entry used for the neighbor, or
  `local_ipv6_nexthop`. The second address of an IPv6 next-hop pair counts too.
  Have the neighbor send a reachable gateway. The log says `local next hop;
  treating affected routes as withdrawn`. Sessions with the same address at
  both ends are exempt.
- Remove multicast prefixes from IPv4 and IPv6 unicast feeds. The daemon no
  longer accepts prefixes inside `224.0.0.0/4` or `ff00::/8`. One that replaces
  an accepted route withdraws it.
- Use `rbgp rib received PEER --rejected` to find unicast routes that these two
  rules rejected. The rows show reason `treat_as_withdraw`, detail
  `local_next_hop` or `multicast_destination`, and the next hop.
- Remove negative and NaN FlowSpec byte and packet rates from `.rpol` files.
  These are `add ext-community` values that start with `0x8006` or `0x800c`. A
  file that adds one no longer loads. Use zero only to discard all matching
  traffic. Received rates still pass through unchanged.
- If you set `prefix_orf_receive`, check neighbors that remove single filter
  entries. A `REMOVE` with an invalid length range now clears the neighbor's
  whole prefix filter for that address family. Export policy still applies. A
  `DEFER` request with no accepted filter type no longer starts a plain
  refresh: there is no table replay or End-of-RIB.
- Check that no ASPA record from your RTR v2 caches lists the customer as its
  own provider. The daemon now refuses the whole transfer, VRPs included, with
  Error Report code 9. It keeps the data it holds until that expires. The log
  says `RTR ASPA PDU with invalid provider list` and names the customer ASN.
- Update scripts that read providers from `rbgp rpki aspa` or `LookupAspa`. AS 0
  is no longer listed if any cache names another provider. AS 0 alone still
  means no providers.
