### Fixed

- Without classic IPv4 announcements, a bad `NEXT_HOP` such as `0.0.0.0` no
  longer withdraws MP routes or resets withdrawal-only sessions ([RFC
  4760](../docs/reference/rfc-notes.md#3--mp_reach_nlri-type-14)).
- Reset notifications include the whole bad MP_REACH next-hop attribute or
  PMSI Tunnel attribute. PMSI reports Attribute Length Error or Optional
  Attribute Error, not Malformed Attribute List.
- In `rustbgpd-wire`, `encode_path_attributes` and `UpdateMessage::try_build`
  fail before writing with `EncodeError::ValueOutOfRange` for mismatched MP
  unicast families, IPv4 hops under IPv6 AFI or unencodable second link-local
  hops. Unknown MULTI_PROTOCOL families preserve and compare the reserved
  octet in `Capability::Unknown`.
