### Upgrade notes

- **Linux unicast FIB:** Before restarting, change `metric = 0` in each
  `[[fib_tables]]` entry to a value from `1` through `4294967295`.
  Config loads and `SetFibTable` now reject zero. Leave `fib-owned.json`
  in place. On restart rustbgpd saves a copy as `fib-owned.json.stale`
  when it encounters an old metric-zero table. It keeps ownership for
  unchanged tables but leaves any surviving routes from the old metric-zero
  table in the kernel, even after an interrupted table change.
  With rustbgpd stopped, pause other writers and inspect both families:
  `ip -4 route show table 1000 proto bgp` and
  `ip -6 route show table 1000 proto bgp`. Remove only routes you can
  identify as rustbgpd's old installs: IPv4 with no metric shown and IPv6
  with metric `1024`. For example, substitute the actual table, prefix,
  gateway and device in `ip -4 route del 192.0.2.0/24 via 198.51.100.1 dev eth0 table 1000 proto bgp`
  and `ip -6 route del 2001:db8:1::/48 via fe80::1 dev eth0 table 1000 proto bgp metric 1024`.
  The IPv4 delete can match **any** metric. Do not run it if another route
  matches those selectors. The BGP protocol tag alone does not prove ownership.
