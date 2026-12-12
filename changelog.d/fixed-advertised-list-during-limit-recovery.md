### Fixed

- The advertised-route list could show no routes for a client whose sent
  routes were still being reconciled, for example after a first outbound
  prefix limit on a client that also has VPN routes, or after a client with a
  limit changed update groups. The list now answers that a resync is in
  progress. Unicast export explain does the same when the daemon has no
  record of what the client was sent.
