### Fixed

- For global and VPN FlowSpec, rustbgpd ignores a nonempty next-hop field
  in `MP_REACH_NLRI` instead of resetting the session (RFC 8955 §4,
  erratum 7654). The field must fit inside the attribute. Export still
  writes length 0.
