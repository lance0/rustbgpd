### Fixed

- A route-server client with `rs_control_communities` could keep withdrawn
  routes after it moved between update groups. It took another neighbor's
  session going down while the client was too slow to accept the withdrawals, a
  control community hiding the replacement paths from that client, and then an
  export policy change that denied those prefixes, or `slow_peer_isolation`
  moving the client, before the withdrawals were retried. When memory for
  recovery records ran short, an ordinary withdrawal or a changed control
  community could take the place of the lost session. The move now carries the
  missed withdrawals along. v0.60.0 and later are affected.
