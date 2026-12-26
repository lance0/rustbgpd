### Fixed

- With `slow_peer_isolation`, a client that has its own table for another
  reason, such as Add-Path send, ORR or an export policy that reads the client,
  no longer gets a whole resync each time it is marked slow or no longer slow.
  Nothing that the client gets depends on the mark. Before, the RIB evaluated
  every route for the client again in one step and sent it every FlowSpec rule
  again. With 400,000 IPv4 routes that step took 0.7 s to 1.2 s, and the
  updates of every other neighbor waited for it. A client that is behind still
  gets the routes that it is owed. `bgp_rib_paced_fallback_total` counted the
  step as `grouped_resync` with cause `ineligible_shape`, and no longer does.
