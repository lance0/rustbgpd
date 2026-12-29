### Upgrade notes

- Set `local_ipv6_nexthop` on iBGP neighbors and route-server clients that get
  IPv6 unicast routes with next-hop self, unless the session itself uses a
  global or unique-local IPv6 address. Without one, rustbgpd now withholds these
  routes, and withdraws those already sent. Before, it sent them with the
  received next hop. A link-local session can use its own address if both sides
  negotiated Link-Local Next Hop.
- To find withheld routes, look for the reason `missing_ipv6_next_hop` in
  `bgp_exact_export_rejections_total`, and for the log warning
  `session cannot export routes with this next hop`. It now appears once per
  session and family for each cause, not only for the first.
- `rustbgpd --check` now warns about such static neighbors on IPv4 transport if
  a TOML export policy sets next-hop self on an ordinary external IPv6 route.
  `--strict` then exits 1. Check by hand: policies that match only certain
  routes, for example by community; chains with an `.rpol` policy; link-local
  sessions; and `[[dynamic_neighbors]]` ranges.
- Check import policies that set next-hop self on IPv4 unicast routes received
  over an IPv6 session without Extended Next Hop. These routes now keep the
  received next hop, in the RIB and FIB as well as toward peers. Before, they
  got an IPv6 next hop, and iBGP peers and route-server clients without
  Extended Next Hop did not get them. If peers cannot reach the received
  address, set an IPv4 address with `set_next_hop`, or set next-hop self in the
  export policy of the IPv4 sessions.
