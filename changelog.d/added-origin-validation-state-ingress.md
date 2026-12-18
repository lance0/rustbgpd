### Added

- Add per-neighbor and per-peer-group `accept_origin_validation_state`
  (default `false`) for RFC 8097 Origin Validation State Extended Communities
  received from external BGP peers. Ordinary eBGP sessions now remove the
  communities before import policy and RIB insertion; iBGP peers and
  route-server clients preserve them, and setting the knob to `true` retains
  them from an explicitly trusted eBGP peer.
