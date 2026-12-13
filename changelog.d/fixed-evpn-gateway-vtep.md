### Fixed

- Changing an EVPN instance's `local_vtep_ip` no longer makes a local host
  sharing the bridge MAC appear to move between sites. The old local MAC
  route also stays out of the remote forwarding table during the change.
