### Documentation

- The [`--check` warning list](../docs/reference/operations.md#config-validation)
  now includes the warning for `ipv4_unicast` toward eBGP neighbors on IPv6
  transport. The best-path module documentation no longer says that
  unconditional MED comparison matches GoBGP's default; GoBGP compares MED
  that way only with `always-compare-med` set.
