### Fixed

- From iBGP peers, and from eBGP peers with
  `accept_origin_validation_state = true`, rustbgpd now keeps only the RFC 8097
  Origin Validation State community with the greatest state. It discards a
  state above 2 and logs a warning. Before, all of them reached import policy
  and other peers. Communities of route-server clients still pass unmodified.
- After RTR version negotiation, a PDU with a version above 2 now draws Error
  Report code 8 (Unexpected Protocol Version) instead of code 4.
