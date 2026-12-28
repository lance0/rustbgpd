### Fixed

- The looking glass includes both unicast families in the accepted and
  filtered `master` tables when no protocol aliases are configured. IPv4
  routes no longer disappear when every peer connects over IPv6.
  A dump that now includes the second family counts both toward
  `--max-routes`; raise the limit if such a table answers 403.
