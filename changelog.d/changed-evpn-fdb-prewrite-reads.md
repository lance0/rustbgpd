### Changed

- Linux EVPN checks live FDB entries for the affected MAC instead of reading
  the entire host FDB before each remote-MAC or peer-sync update. On kernels
  that lack the required FDB or VLAN lookup, it retains the full-dump check.
