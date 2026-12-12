### Fixed

- A session task that ends without its ordinary shutdown transition — a
  panic or abort while Established — now counts as one flap: the
  `bgp_session_flaps_total` counter, the
  `bgp_session_state_transitions_total{from="established",to="idle"}` row,
  and the neighbor's operator-facing `flap_count` each advance once. They
  previously missed every crash teardown, and a normal teardown is not
  counted twice. `rbgp doctor`'s flap warning and the `BgpSessionFlapping`
  alert therefore include crash teardowns too, as does a shutdown that times
  out and is aborted.
