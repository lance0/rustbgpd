### Fixed

- EVPN Type 5 gateway routes rank the original advertisers just like the MAC table. If
  the winner loses segment reachability, traffic uses its single-active backup.
