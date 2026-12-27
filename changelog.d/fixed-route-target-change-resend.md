### Fixed

- When a client changes its Route Targets (RT-Constrain), the daemon compares
  and sends only VPN and EVPN routes. A client without a VPN update group used
  to get all its other routes again too, for example the whole IPv4 table, on
  every change. For a VPN client in an update group, the daemon no longer
  copies the list of sent routes on every change. A client that is behind,
  waits for a restart to finish or still gets a table in pages is resent as
  before.
