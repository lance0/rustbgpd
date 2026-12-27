### Upgrade notes

- IPv4 unicast routes received over an IPv6 session without Extended Next Hop
  now keep the received next hop when import policy sets next-hop self, in the
  RIB and FIB as well as toward peers. If peers cannot reach that address, set
  an explicit IPv4 address with `set_next_hop`, or set next-hop self in the
  export policy of the IPv4 sessions.
