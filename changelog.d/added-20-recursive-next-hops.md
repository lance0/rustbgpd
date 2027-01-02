### Added

- Resolve a non-direct BGP next hop for `[[fib_tables]]` with
  `resolve_via_table`, `rbgp fib-table set --resolve-via-table`, and the
  `SetFibTable` field of the same name. Off when omitted; choose a Linux
  routing table other than 255 (`local`) and at most 4294967295. The kernel
  gateway is installed on its interface (`onlink` in `ip route`) and shown in
  `rbgp rib fib`; an unreachable next hop is `unresolved` and logged. The
  lookup never uses a default route, and a lookup table may equal the
  destination `table_id`. Linux forwarding remains alpha.
- `bgp_fib_next_hop_lookup_failing` and the doctor check `fib.next_hop_lookup`
  report that this lookup fails and routes keep their last gateways.
