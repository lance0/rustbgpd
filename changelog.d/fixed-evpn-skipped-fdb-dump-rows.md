### Fixed
- **EVPN Linux dataplane:** EVPN no longer leaves withdrawn remote MACs in the
  kernel's forwarding table when local ports go up and down. In that situation
  Linux can leave out live entries when the daemon reads the table. The daemon
  then forgot entries it had installed, or reported that another program had
  taken them over. It now looks up the single MAC before it decides either.
