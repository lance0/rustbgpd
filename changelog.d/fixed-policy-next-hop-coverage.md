### Fixed

- `rbgp policy check` no longer reports an unmatched term when an
  IPv4 test takes the last of two `set next-hop` actions. The IPv6
  fallback is not a condition in the source policy.
