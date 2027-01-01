### Fixed

- Unicast FIB withdrawals recheck missing routes instead of risking deletion
  of another program's IPv6 nexthop-object route. During an IPv6 reread,
  additions or replacements in the table or lost notifications cause
  `dump_failed`. The daemon keeps the receipt and retries.
- After a crash, a recorded but never installed route can no longer bypass
  `max_routes`.
