### Fixed

- After a planned restart, resending VPN routes to a client in an update
  group could make the advertised count include routes the client had not
  received yet. This could also cause rustbgpd to refuse a new outbound
  prefix limit that the client did not exceed.
