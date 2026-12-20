### Fixed

- Setting or clearing `gshut` during route selection deferral now refreshes
  previously advertised labeled-unicast, EVPN, BGP-LS, RT-Constrain and
  FlowSpec routes when the hold ends. Neighbors could otherwise keep the old
  graceful-shutdown setting until a route changed or the session restarted.
