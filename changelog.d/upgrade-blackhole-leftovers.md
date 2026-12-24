### Upgrade notes

- Blackhole routes that an older version left in the kernel and no longer
  tracked stay after the upgrade. List them, compare them with
  `rbgp rib blackholes`, and delete the ones that are not wanted. Another
  routing daemon, such as FRR, can also install routes with `proto bgp`: check
  first that a route is not one of its own.

  ```sh
  ip -4 route show table main type blackhole proto bgp
  ip -6 route show table main type blackhole proto bgp
  ip -4 route del blackhole PREFIX proto bgp
  ip -6 route del blackhole PREFIX dev lo proto bgp metric 1024
  ```
