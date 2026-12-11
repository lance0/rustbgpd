### Changed

- Linux EVPN no longer reads the entire host FDB before each remote-MAC
  or peer-sync update. It still checks the live forwarding entries for the
  affected MAC before writing, including VLAN copies on unscoped updates.
